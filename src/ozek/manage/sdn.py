# SPDX-License-Identifier: BUSL-1.1
"""SDN of a cluster — zones, VNets, subnets, their apply and rollback (1.26.0, docs/STAGE26.md): the core of the
console's «Сеть → SDN» and of the integration API.

Each change is written twice, as the console always did: EVI first (pending until applied), the seed after — checked on
a copy before EVI is touched; a failure of the seed's write is a note (``В seed не записано: …``), not an undo. What
the seed generates (its VLAN list, the fabric, the IPAM of the fabric) and the default zone are not changed or deleted
here. A zone of a site with several clusters that is not bound to the nodes of one cluster goes into every cluster:
its changes need the right at «/». An apply waits while a node has a pending network of its own (the platform would
apply it with SDN, without the rollback of «Сеть узлов»)."""
from __future__ import annotations

import asyncio
import copy
import ipaddress
import re
from typing import Any

from tulpar import pvenames

from .. import topology
from ..guests.core import Caller, Env, Outcome, Refused, Run, conflict, invalid, not_found, refusal, require
from ..pve import PveApiError
from ..security import rbac

CLUSTER_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
SDNID_RE = re.compile(r"^[a-z][a-z0-9]{0,7}$")
SUBNET_ID_RE = re.compile(r"^[a-z][a-z0-9]{0,7}-[0-9.]{7,15}-[0-9]{1,2}$")
SUBNET_KEY_RE = re.compile(r"^[0-9A-Fa-f.:]{2,45}-[0-9]{1,3}$")  # the API's name of a subnet: «10.20.0.0-24»
IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,14}$")
ZONE_TYPES = {"simple": "Простая (без изоляции, на узле)", "vlan": "VLAN", "qinq": "QinQ", "vxlan": "VXLAN",
              "evpn": "EVPN"}
NEW_ZONE_TYPES = ("simple", "vlan", "qinq", "vxlan")     # EVPN needs the controller and the fabric of the seed
WHAT = {"zones": "zone", "vnets": "vnet", "subnets": "subnet"}


# --- the seed --------------------------------------------------------------------------------------------------------

def sdn_section(seed: dict) -> dict:
    sdn = seed.setdefault("components", {}).setdefault("sdn", {})
    for k in ("zones", "vnets", "subnets"):
        sdn.setdefault(k, [])
    return sdn


def norm_cidr(c: Any) -> str | None:
    try:
        return str(ipaddress.ip_network(str(c), strict=False))
    except ValueError:
        return None


def seed_view(seed: dict | None, cfg: dict) -> dict[str, Any]:
    """What of the SDN of the model is written in the seed explicitly, and what the seed generates (the VLAN list,
    the fabric) — those are changed in the seed, not here."""
    raw = ((seed or {}).get("components") or {}).get("sdn") or {}
    model = (cfg.get("components") or {}).get("sdn") or {}
    zones = {z.get("id") for z in raw.get("zones") or []}
    vnets = {v.get("id") for v in raw.get("vnets") or []}
    subnets = {(s.get("vnet"), norm_cidr(s.get("cidr"))) for s in raw.get("subnets") or []}
    default_zone = model.get("default_zone") or "vlan"
    ipam = ((raw.get("fabric") or {}).get("ipam")) or {}
    return {
        "enabled": bool(model.get("enabled")),
        "ipam": {s.get("id") for s in ipam.get("segments") or []} | {t.get("name") for t in ipam.get("tenants") or []},
        "default_zone": default_zone,
        "gen_zones": {z["id"] for z in model.get("zones") or []} - zones - {default_zone},
        "gen_vnets": {v["id"] for v in model.get("vnets") or []} - vnets,
        "gen_subnets": {(s["vnet"], s["cidr"]) for s in model.get("subnets") or []} - subnets,
        "zone_nodes": {z["id"]: list(z.get("nodes") or []) for z in model.get("zones") or []},
        "vnet_zone": {v["id"]: v.get("zone") for v in model.get("vnets") or []},
    }


def line(value: Any, limit: int = 200) -> str:
    """Free text for a configuration of the platform (a comment, an alias): one line — line breaks and tabs become
    spaces, other control characters are dropped. A comment goes into cluster.fw or /etc/network/interfaces, where a
    line break would start a rule or a stanza of its own."""
    text = re.sub(r"[\r\n\t]+", " ", str(value or ""))
    return "".join(ch for ch in text if ch >= " " and ch != "\x7f").strip()[:limit]


def subnet_cidr(subnet_id: str) -> str:
    """«vlan-10.20.0.0-24» → «10.20.0.0/24» (the platform's id of a subnet)."""
    head, _s, mask = subnet_id.rpartition("-")
    return f"{head.split('-', 1)[1]}/{mask}" if "-" in head else subnet_id


def site_wide(cfg: dict, view: dict, zone: str | None, nodes: list[str] | None = None) -> bool:
    """A zone of a site with several clusters whose seed entry is not bound to the nodes of one cluster: its VNets and
    subnets are deployed into every cluster."""
    if len(topology.cluster_names(cfg)) < 2:
        return False
    bound = nodes if nodes is not None else view["zone_nodes"].get(zone or "", [])
    return not bound


def _seed(env: Env) -> dict | None:
    """The seed as written (not resolved): what of SDN it holds explicitly."""
    from tulpar.config import SeedError, load_seed_file
    p = env.app["tk"].seed_path
    if not p.exists():
        return None
    try:
        return load_seed_file(str(p))
    except (OSError, SeedError):
        return None


def seed_check(env: Env, mutate) -> None:
    """The seed accepts the change (checked on a copy before the cluster is touched)."""
    from tulpar import config as tconfig
    raw = _seed(env)
    if raw is None:
        return
    trial = copy.deepcopy(raw)
    mutate(trial)
    try:
        tconfig.resolve(trial)      # looked up at call time (a test may replace the resolver)
    except tconfig.SeedError as exc:
        raise invalid("seed площадки не примет это изменение: " + "; ".join(map(str, exc.errors[:3]))) from None


def seed_write(env: Env, caller: Caller, mutate, action: str, **details: Any) -> str | None:
    """Write the change into the seed (with its .bak copy and an audit record). The cluster already has it: a failure
    is reported, not undone."""
    from tulpar.lifecycle import Lifecycle, LifecycleError
    tk = env.app["tk"]
    try:
        Lifecycle(tk.seed_path, state_dir=tk.state_dir).update_seed(mutate, user=caller.name, action=action,
                                                                     component="sdn", **details)
        return None
    except (LifecycleError, ValueError, KeyError, OSError) as exc:
        return f"{exc}" + (": " + "; ".join(map(str, getattr(exc, "details", None) or []))
                           if getattr(exc, "details", None) else "")


def _written(env: Env, run: Run, mutate, action: str, **details: Any) -> None:
    if run.dry:
        return
    err = seed_write(env, run.caller, mutate, action, **details)
    if err:
        run.notes.append(f"В seed не записано: {err}")


# --- the checks of the console ----------------------------------------------------------------------------------------

def _refuse_generated(view: dict, kind: str, key: Any) -> None:
    if key in view[f"gen_{kind}"]:
        what = {"zones": "Зона", "vnets": "VNet", "subnets": "Подсеть"}[kind]
        if (key[0] if kind == "subnets" else key) in view.get("ipam", ()):
            raise conflict(f"{what} выделена IPAM фабрики — меняйте и освобождайте её в «Сеть» → «IPAM фабрики» "
                           "(/network/ipam), иначе seed и кластеры разойдутся")
        raise conflict(f"{what} задана в seed списком VLAN (components.sdn.vlans) или фабрикой SDN — меняйте её там "
                       "(«Площадка» → seed), иначе следующее развёртывание SDN вернёт прежнее")


def _require_site_wide(caller: Caller, priv: str, cfg: dict, view: dict, zone: str | None,
                       nodes: list[str] | None = None) -> None:
    if site_wide(cfg, view, zone, nodes) and not caller.grants.allowed(priv, ()):
        raise Refused(403, "forbidden",
                      f"зона «{zone}» общая для всех кластеров площадки: её объекты попадут в каждый кластер при "
                      f"развёртывании SDN — нужно право «Сеть» на всю платформу («/»): {priv}")


def _place(env: Env, caller: Caller, cluster: str, priv: str | None) -> tuple[dict, Any, tuple[str, ...]]:
    """(the model, the cluster's EVI client, the cluster's scopes) for a caller who may read its network (404
    otherwise) and holds ``priv`` there."""
    if not CLUSTER_RE.fullmatch(str(cluster)):
        raise not_found("нет такого кластера")
    cfg = env.model()
    if cluster not in topology.cluster_names(cfg):
        raise not_found("нет такого кластера")
    where = rbac.scopes_of(cluster)
    if not caller.grants.allowed("network.read", where):
        raise not_found(f"кластер {cluster} не найден или вне ваших областей")
    if priv is not None:
        require(caller, priv, where)
    return cfg, env.client(cluster), where


def _members(cfg: dict, cluster: str) -> dict[str, dict]:
    return {n: v for n, v in topology.node_map(cfg).items() if v.get("cluster") == cluster}


async def _get(api: Any, path: str, **params: Any) -> list:
    try:
        return await api.get(path, **params) or []
    except (PveApiError, ValueError) as exc:
        raise refusal(exc) from None


def merged(obj: dict | None) -> dict:
    """An SDN object as it will be once applied (its pending values over the current ones)."""
    obj = obj or {}
    return {**obj, **(obj.get("pending") or {})}


# --- reads -----------------------------------------------------------------------------------------------------------

async def state(env: Env, caller: Caller, cluster: str) -> dict:
    """The SDN of a cluster as EVI has it (``pending`` — what waits to be applied) and what of it the seed generates."""
    cfg, api, _where = _place(env, caller, cluster, None)
    zones = await _get(api, "/cluster/sdn/zones", pending=1)
    vnets = await _get(api, "/cluster/sdn/vnets", pending=1)
    subnets: list[dict] = []
    for v in vnets:
        for s in await _get(api, f"/cluster/sdn/vnets/{v['vnet']}/subnets", pending=1):
            subnets.append({**s, "vnet": s.get("vnet") or v["vnet"]})
    view = seed_view(_seed(env), cfg)

    def row(obj: dict, oid: str, generated: bool) -> dict:
        out = {k: v for k, v in obj.items() if k not in ("digest",)}
        out["generated"] = generated
        out["pending_state"] = obj.get("state")
        return out
    return {"cluster": cluster, "default_zone": view["default_zone"],
            "zones": [row(z, z.get("zone"), z.get("zone") in view["gen_zones"] or z.get("zone") == view["default_zone"])
                      for z in zones],
            "vnets": [row(v, v.get("vnet"), v.get("vnet") in view["gen_vnets"]) for v in vnets],
            "subnets": [row(s, s.get("subnet"), (s.get("vnet"), subnet_cidr(str(s.get("subnet"))))
                            in view["gen_subnets"]) for s in subnets]}


# --- changes ---------------------------------------------------------------------------------------------------------

def _int(spec: dict, key: str) -> int | None:
    v = spec.get(key)
    if v is None or v == "":
        return None
    if isinstance(v, bool) or not str(v).strip().isdigit():
        raise ValueError(key)
    return int(str(v).strip())


async def _exists(api: Any, path: str, key: str, oid: str) -> bool:
    return any(x.get(key) == oid for x in await _get(api, path, pending=1))


async def zone(env: Env, caller: Caller, run: Run, cluster: str, zid: Any, spec: dict, *,
               existing: bool | None = None) -> Outcome:
    """A zone created or changed (``existing`` — None: as EVI has it): its kind (simple, VLAN, QinQ, VXLAN), the
    nodes' bridge (VLAN, QinQ), the S-tag (QinQ), the peers (VXLAN: the cluster's nodes by default), MTU, its nodes."""
    priv = rbac.PLATFORM_OPS["sdn.zone"]
    cfg, api, _where = _place(env, caller, cluster, priv)
    view = seed_view(_seed(env), cfg)
    members = _members(cfg, cluster)
    zid = str(zid or "").strip()
    if not SDNID_RE.fullmatch(zid):
        raise invalid("имя зоны: строчные латинские буквы и цифры, с буквы, до 8 символов")
    _refuse_generated(view, "zones", zid)
    ztype = str(spec.get("type") or "")
    if ztype not in NEW_ZONE_TYPES:
        raise invalid("вид зоны: простая, VLAN, QinQ или VXLAN (зоны EVPN описываются в seed вместе с фабрикой)")
    params: dict[str, Any] = {}
    fields: dict[str, Any] = {}
    if ztype in ("vlan", "qinq"):
        bridge = str(spec.get("bridge") or "").strip()
        if not IFACE_RE.fullmatch(bridge):
            raise invalid("мост узлов для зоны VLAN/QinQ")
        params["bridge"] = fields["bridge"] = bridge
    if ztype == "qinq":
        try:
            tag = _int(spec, "tag")
        except ValueError:
            tag = 0
        if tag is None or not 1 <= tag <= 4094:
            raise invalid("сервисный VLAN (S-tag) зоны QinQ: 1–4094")
        params["tag"] = fields["tag"] = tag
    if ztype == "vxlan":
        raw = spec.get("peers") or []
        peers = [str(p) for p in (raw if isinstance(raw, list) else str(raw).replace(",", " ").split()) if p]
        for p in peers:
            try:
                ok = ipaddress.ip_address(p).version == 4
            except ValueError:
                ok = False
            if not ok:
                raise invalid("адреса узлов VXLAN — IPv4")
        peers = peers or [members[n]["ip"] for n in sorted(members) if members[n].get("ip")]
        params["peers"] = ",".join(peers)
        fields["peers"] = peers
    try:
        mtu = _int(spec, "mtu")
    except ValueError:
        mtu = 0
    if mtu is not None:
        if not 576 <= mtu <= 65520:
            raise invalid("MTU: 576–65520")
        params["mtu"] = fields["mtu"] = mtu
    nodes = [str(n) for n in spec.get("nodes") or [] if n]
    if any(n not in members for n in nodes):
        raise invalid("узлы зоны — только узлы этого кластера")
    if nodes:
        params["nodes"] = ",".join(nodes)
    seed_nodes = nodes or (sorted(members) if len(topology.cluster_names(cfg)) > 1 and spec.get("this_cluster")
                           else [])
    if seed_nodes:
        fields["nodes"] = seed_nodes
    _require_site_wide(caller, priv, cfg, view, zid, seed_nodes)

    def put(seed: dict) -> None:
        sdn_ = sdn_section(seed)
        old = next((z for z in sdn_["zones"] if z.get("id") == zid), None)
        entry = {**(old or {}), "id": zid, "type": ztype}
        for k in ("bridge", "tag", "peers", "mtu", "nodes"):
            entry.pop(k, None)
        entry.update(fields)
        sdn_["zones"] = [z for z in sdn_["zones"] if z.get("id") != zid] + [entry]
    seed_check(env, put)
    if existing is None:
        existing = await _exists(api, "/cluster/sdn/zones", "zone", zid)
    obj = f"sdn:{cluster}:zone:{zid}"
    if existing:
        delete = [k for k in ("mtu", "nodes") if k not in params]
        await run.call(cluster, "network.sdn.zone.update", obj, "PUT", f"/cluster/sdn/zones/{zid}", **params,
                       **({"delete": ",".join(delete)} if delete else {}))
    else:
        await run.call(cluster, "network.sdn.zone.create", obj, "POST", "/cluster/sdn/zones", zone=zid, type=ztype,
                       ipam="pve", **params)
    _written(env, run, put, "sdn-zone-saved", zone=zid, cluster=cluster)
    return Outcome(message=f"Зона {zid} сохранена — изменение ждёт применения.", obj=obj,
                   scopes=rbac.scopes_of(cluster))


async def vnet(env: Env, caller: Caller, run: Run, cluster: str, vid: Any, spec: dict, *,
               existing: bool | None = None) -> Outcome:
    """A VNet created or changed: its zone, its tag (VLAN or VNI — required in a zone of tags), alias, VLAN-aware,
    isolated ports."""
    priv = rbac.PLATFORM_OPS["sdn.vnet"]
    cfg, api, _where = _place(env, caller, cluster, priv)
    view = seed_view(_seed(env), cfg)
    vid = str(vid or "").strip()
    if not SDNID_RE.fullmatch(vid):
        raise invalid("имя VNet: строчные латинские буквы и цифры, с буквы, до 8 символов")
    zone = str(spec.get("zone") or "").strip()
    if not SDNID_RE.fullmatch(zone):
        raise invalid("выберите зону")
    _refuse_generated(view, "vnets", vid)
    if zone in view.get("ipam", ()):
        raise conflict(f"зона «{zone}» — арендатор IPAM фабрики: сегменты в ней выделяет «Сеть» → «IPAM фабрики»")
    _require_site_wide(caller, priv, cfg, view, zone)
    zones = await _get(api, "/cluster/sdn/zones", pending=1)
    z = merged(next((x for x in zones if x.get("zone") == zone), None))
    if not z:
        raise invalid(f"нет зоны «{zone}»")
    fields: dict[str, Any] = {}
    hi = 4094 if z.get("type") in ("vlan", "qinq") else 16777215
    try:
        tag = _int(spec, "tag")
    except ValueError:
        raise invalid(f"тег: 1–{hi}") from None
    if tag is not None:
        if not 1 <= tag <= hi:
            raise invalid(f"тег: 1–{hi}")
        fields["tag"] = tag
    elif z.get("type") in ("vlan", "qinq", "vxlan", "evpn"):
        raise invalid(f"VNet в зоне {z.get('type')} требует тег (VLAN или VNI)")
    alias = line(spec.get("alias"), 256)
    if alias:
        fields["alias"] = alias
    vlanaware, isolate = bool(spec.get("vlanaware")), bool(spec.get("isolate_ports"))
    # the platform takes an ASCII alias only (pvenames): the seed keeps the operator's text, the model and the
    # cluster get it transliterated — the deployment of SDN sends the same
    safe = pvenames.pve_alias(alias)
    params: dict[str, Any] = {**{k: v for k, v in fields.items() if k != "alias"},
                              **({"alias": safe} if safe else {}), **({"vlanaware": 1} if vlanaware else {}),
                              **({"isolate-ports": 1} if isolate else {})}

    def put(seed: dict) -> None:
        sdn_ = sdn_section(seed)
        old = next((v for v in sdn_["vnets"] if v.get("id") == vid), None)
        entry = {**(old or {}), "id": vid, "zone": zone}
        for k in ("tag", "alias", "vlanaware", "isolate_ports"):
            entry.pop(k, None)
        entry.update(fields)
        if vlanaware:
            entry["vlanaware"] = True
        if isolate:
            entry["isolate_ports"] = True
        sdn_["vnets"] = [v for v in sdn_["vnets"] if v.get("id") != vid] + [entry]
    seed_check(env, put)
    if existing is None:
        existing = await _exists(api, "/cluster/sdn/vnets", "vnet", vid)
    obj = f"sdn:{cluster}:vnet:{vid}"
    if existing:
        delete = [k for k, on in (("vlanaware", vlanaware), ("isolate-ports", isolate), ("alias", bool(safe)),
                                  ("tag", tag is not None)) if not on]
        await run.call(cluster, "network.sdn.vnet.update", obj, "PUT", f"/cluster/sdn/vnets/{vid}", zone=zone,
                       **params, **({"delete": ",".join(delete)} if delete else {}))
    else:
        await run.call(cluster, "network.sdn.vnet.create", obj, "POST", "/cluster/sdn/vnets", vnet=vid, zone=zone,
                       **params)
    _written(env, run, put, "sdn-vnet-saved", vnet=vid, cluster=cluster)
    return Outcome(message=f"VNet {vid} сохранён — изменение ждёт применения.", obj=obj,
                   scopes=rbac.scopes_of(cluster))


def cidr_of(key: Any) -> str:
    """The API's name of a subnet («10.20.0.0-24») → its CIDR (400 for anything else)."""
    key = str(key or "")
    if not SUBNET_KEY_RE.fullmatch(key):
        raise invalid("подсеть — адрес и длина маски через дефис, например 10.20.0.0-24")
    addr, _s, mask = key.rpartition("-")
    return f"{addr}/{mask}"


def key_of(cidr: str) -> str:
    """A subnet's CIDR → its name in the API's paths («10.20.0.0/24» → «10.20.0.0-24»)."""
    addr, _s, mask = str(cidr).rpartition("/")
    return f"{addr}-{mask}" if addr else str(cidr)


async def subnet_sid(env: Env, caller: Caller, cluster: str, vnet_id: Any, cidr: str) -> str:
    """EVI's id of the subnet ``cidr`` of a VNet (404 when it has none)."""
    _cfg, api, _where = _place(env, caller, cluster, None)
    if not SDNID_RE.fullmatch(str(vnet_id)):
        raise not_found("нет такой подсети")
    got = await _get(api, f"/cluster/sdn/vnets/{vnet_id}/subnets", pending=1)
    sid = next((str(s.get("subnet")) for s in got if subnet_cidr(str(s.get("subnet"))) == norm_cidr(cidr)), None)
    if sid is None:
        raise not_found("нет такой подсети")
    return sid


async def subnet(env: Env, caller: Caller, run: Run, cluster: str, vnet: Any, cidr: Any, spec: dict, *,
                 existing: bool | None = None) -> Outcome:
    """A subnet of a VNet created or changed (``existing`` — None: as EVI has it): the gateway, SNAT, the ranges of
    DHCP. IPv4 here (IPv6 is described in the seed)."""
    priv = rbac.PLATFORM_OPS["sdn.subnet"]
    cfg, api, _where = _place(env, caller, cluster, priv)
    view = seed_view(_seed(env), cfg)
    vnet = str(vnet or "").strip()
    if not SDNID_RE.fullmatch(vnet):
        raise invalid("выберите VNet")
    try:
        net = ipaddress.ip_network(str(cidr or "").strip(), strict=True)
    except ValueError as exc:
        raise invalid(str(exc)) from None
    if net.version != 4:
        raise invalid("подсети SDN в консоли — IPv4 (IPv6 описывается в seed)")
    cidr = str(net)
    _refuse_generated(view, "subnets", (vnet, cidr))
    if vnet in view.get("ipam", ()):
        raise conflict(f"VNet «{vnet}» — сегмент IPAM фабрики: его подсеть задаёт IPAM («Сеть» → «IPAM фабрики»)")
    _require_site_wide(caller, priv, cfg, view, view["vnet_zone"].get(vnet))
    fields: dict[str, Any] = {}
    params: dict[str, Any] = {}
    gw = str(spec.get("gateway") or "").strip()
    if gw:
        try:
            ip = ipaddress.ip_address(gw)
        except ValueError:
            ip = None
        if ip is None or ip not in net or ip in (net.network_address, net.broadcast_address):
            raise invalid("шлюз — адрес узла внутри подсети")
        params["gateway"] = fields["gateway"] = gw
    snat = bool(spec.get("snat"))
    if snat:
        params["snat"] = 1
        fields["snat"] = True
    ranges, raw_ranges = [], []
    raw = spec.get("dhcp_range") or []
    for r in (raw if isinstance(raw, list) else str(raw).replace(",", " ").split()):
        r = str(r)
        a, _s, b = r.partition("-")
        try:
            lo, hi = ipaddress.ip_address(a), ipaddress.ip_address(b)
        except ValueError:
            raise invalid(f"диапазон DHCP «{r}»: начало-конец, например 10.20.0.100-10.20.0.199") from None
        if lo not in net or hi not in net or lo > hi:
            raise invalid(f"диапазон DHCP «{r}» — внутри подсети, начало не больше конца")
        ranges.append(f"start-address={lo},end-address={hi}")
        raw_ranges.append(f"{lo}-{hi}")
    if ranges:
        params["dhcp-range"] = ranges
        fields["dhcp_range"] = raw_ranges

    def put(seed: dict) -> None:
        sdn_ = sdn_section(seed)
        old = next((s for s in sdn_["subnets"] if (s.get("vnet"), norm_cidr(s.get("cidr"))) == (vnet, cidr)),
                   None)
        entry = {**(old or {}), "vnet": vnet, "cidr": cidr}
        for k in ("gateway", "snat", "dhcp_range"):
            entry.pop(k, None)
        entry.update(fields)
        sdn_["subnets"] = [s for s in sdn_["subnets"]
                           if (s.get("vnet"), norm_cidr(s.get("cidr"))) != (vnet, cidr)] + [entry]
    seed_check(env, put)
    sid = None
    if existing is not False:
        got = await _get(api, f"/cluster/sdn/vnets/{vnet}/subnets", pending=1)
        sid = next((str(s.get("subnet")) for s in got if subnet_cidr(str(s.get("subnet"))) == cidr), None)
        if existing and sid is None:
            raise not_found("нет такой подсети")
    obj = f"sdn:{cluster}:subnet:{cidr}"
    if sid:
        delete = [k for k, on in (("gateway", bool(gw)), ("snat", snat), ("dhcp-range", bool(ranges))) if not on]
        await run.call(cluster, "network.sdn.subnet.update", obj, "PUT", f"/cluster/sdn/vnets/{vnet}/subnets/{sid}",
                       **params, **({"delete": ",".join(delete)} if delete else {}))
    else:
        await run.call(cluster, "network.sdn.subnet.create", obj, "POST", f"/cluster/sdn/vnets/{vnet}/subnets",
                       subnet=cidr, type="subnet", **params)
    _written(env, run, put, "sdn-subnet-saved", vnet=vnet, cidr=cidr, cluster=cluster)
    return Outcome(message=f"Подсеть {cidr} сохранена — изменение ждёт применения.", obj=obj,
                   scopes=rbac.scopes_of(cluster))


async def delete(env: Env, caller: Caller, run: Run, cluster: str, what: str, oid: Any, *,
                 vnet: str | None = None) -> Outcome:
    """A zone, a VNet (its subnets too) or a subnet deleted — not the default zone, not what the seed generates."""
    kind = {"zone": "zones", "vnet": "vnets", "subnet": "subnets"}[what]
    priv = rbac.PLATFORM_OPS[f"sdn.{what}"]
    cfg, api, _where = _place(env, caller, cluster, priv)
    view = seed_view(_seed(env), cfg)
    oid = str(oid or "")
    if kind == "zones":
        if not SDNID_RE.fullmatch(oid):
            raise not_found("нет такой зоны")
        _refuse_generated(view, "zones", oid)
        if oid == view["default_zone"]:
            raise conflict(f"зона {oid} — зона SDN по умолчанию (components.sdn.default_zone): в неё попадают VLAN "
                           "из seed, и развёртывание SDN создаёт её всегда — её можно изменить, но не удалить")
        _require_site_wide(caller, priv, cfg, view, oid)

        def drop(seed: dict) -> None:
            sdn_ = sdn_section(seed)
            sdn_["zones"] = [z for z in sdn_["zones"] if z.get("id") != oid]
        path = f"/cluster/sdn/zones/{oid}"
    elif kind == "vnets":
        if not SDNID_RE.fullmatch(oid):
            raise not_found("нет такого VNet")
        _refuse_generated(view, "vnets", oid)
        _require_site_wide(caller, priv, cfg, view, view["vnet_zone"].get(oid))

        def drop(seed: dict) -> None:
            sdn_ = sdn_section(seed)
            sdn_["vnets"] = [v for v in sdn_["vnets"] if v.get("id") != oid]
            sdn_["subnets"] = [s for s in sdn_["subnets"] if s.get("vnet") != oid]
        path = f"/cluster/sdn/vnets/{oid}"
    else:
        vnet = str(vnet or "")
        if not SDNID_RE.fullmatch(vnet) or not SUBNET_ID_RE.fullmatch(oid):
            raise not_found("нет такой подсети")
        cidr = subnet_cidr(oid)
        _refuse_generated(view, "subnets", (vnet, cidr))
        _require_site_wide(caller, priv, cfg, view, view["vnet_zone"].get(vnet))

        def drop(seed: dict) -> None:
            sdn_ = sdn_section(seed)
            sdn_["subnets"] = [s for s in sdn_["subnets"]
                               if (s.get("vnet"), norm_cidr(s.get("cidr"))) != (vnet, cidr)]
        path = f"/cluster/sdn/vnets/{vnet}/subnets/{oid}"
    seed_check(env, drop)
    obj = f"sdn:{cluster}:{what}:{oid}"
    await run.call(cluster, f"network.sdn.{what}.delete", obj, "DELETE", path)
    _written(env, run, drop, f"sdn-{what}-deleted", id=oid, cluster=cluster)
    return Outcome(message="Удалено — изменение ждёт применения.", obj=obj, scopes=rbac.scopes_of(cluster))


async def apply(env: Env, caller: Caller, run: Run, cluster: str) -> Outcome:
    """The pending SDN of a cluster applied on every node (an EVI task) — not while a node has a pending network of
    its own: the platform would apply it too, without the rollback of «Сеть узлов» (``ozek.sdnguard``)."""
    from .. import sdnguard
    _cfg, api, where = _place(env, caller, cluster, rbac.PLATFORM_OPS["sdn.apply"])
    obj = f"sdn:{cluster}"
    try:
        await asyncio.get_running_loop().run_in_executor(None, sdnguard.sdn_apply_guard, api.client)
    except (sdnguard.OpError, PveApiError, ValueError) as exc:
        run.journal("network.sdn.apply", obj, "refused", error=str(exc))
        raise conflict(str(exc)) from None
    res = await run.call(cluster, "network.sdn.apply", obj, "PUT", "/cluster/sdn")
    upid = res if isinstance(res, str) and res.startswith("UPID:") else None
    return Outcome(message="Изменения SDN применяются на всех узлах кластера", obj=obj, upid=upid,
                   node=upid.split(":")[1] if upid else None, scopes=where, cluster=cluster)


async def rollback(env: Env, caller: Caller, run: Run, cluster: str) -> Outcome:
    """The pending SDN of a cluster dropped. What the seed holds stays: the next deployment of SDN brings it back."""
    _cfg, _api, where = _place(env, caller, cluster, rbac.PLATFORM_OPS["sdn.apply"])
    obj = f"sdn:{cluster}"
    await run.call(cluster, "network.sdn.rollback", obj, "POST", "/cluster/sdn/rollback")
    run.notes.append("В seed они записаны — если они не нужны, удалите эти объекты здесь же (или в seed), иначе "
                     "развёртывание SDN их вернёт.")
    return Outcome(message="Отложенные изменения SDN кластера отменены.", obj=obj, scopes=where)
