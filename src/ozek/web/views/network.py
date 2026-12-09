# SPDX-License-Identifier: BUSL-1.1
"""Сеть (docs/STAGE11.md §7): the network of a cluster by objects.

* SDN — zones, VNets and subnets created, changed and deleted one by one; the EVI API keeps them pending until
  «Применить» (or «Отменить изменения»). Every change is also written into the seed (the description of the site),
  so that a deployment of the SDN component keeps it; a change the seed would not accept is refused before it reaches
  the cluster. Objects the seed generates (the VLAN list, the SDN fabric) are changed there, not here.
* Межсетевой экран — of the cluster (options, rules, security groups, IP sets, aliases), of a node and of a VM.
  Защита от ошибочных действий: the input policy DROP/REJECT for the hosts only with the platform's group in the rules
  (the nodes and networks of the platform among themselves, the console, the VDI gateways) and the cluster's name typed
  in; a VM's firewall that would close every inbound connection asks for a confirmation.
* Сеть узлов — bridges, bonds, VLANs, MTU through the EVI API (pending in interfaces.new), applied by ``tulpar net``
  on the node with a dead man's switch: the console confirms only once it reaches the node again and the cluster
  sees it; otherwise the node returns to its previous network by itself.
* Сеть ВМ — the firewall of a VM (its NICs — model, bridge, VLAN, trunks, MTU, rate, queues, MAC, link — are edited on
  the VM's page).

1.39.0: the pages read the integration API (the person's token) — SDN ``/sdn/{cluster}``, the firewall
``/firewall/{cluster}`` with its groups and IP sets, a node's network ``/nodes/{node}/network`` (the list:
``net=false``, the nodes are not asked) and firewall, a guest's ``/{plural}/{cluster}/{vmid}/firewall``; no EVI call of
their own, as their changes since 1.26.0–1.27.0."""

from __future__ import annotations

import asyncio
import logging
import re
import urllib.parse
from typing import Any

from aiohttp import web

from ... import topology
from ...manage import firewall as fw_core
from ...manage import netnodes
from ...manage import sdn as sdn_core
from ...manage.sdn import IFACE_RE, NEW_ZONE_TYPES, SUBNET_ID_RE, ZONE_TYPES, seed_view, subnet_cidr
from ...pve.api import PveConfigError
from .. import access, apiclient, data, guestdata, render
from .pve import (
    CLUSTER_RE,
    NODE_RE,
    _api_change,
    _api_kind,
    _Fail,
    _fail,
    _if_match,
    _model,
    _require,
    job_page,
)

# the core's own (1.26.0: SDN is ozek.manage.sdn — the console and the integration API alike)
_line = sdn_core.line
_norm_cidr = sdn_core.norm_cidr
_merged = sdn_core.merged

log = logging.getLogger("ozek.web.network")
HELP = (
    "Сеть кластера по объектам. SDN: зоны, VNet и подсети создаются и меняются по одной; платформа держит изменения "
    "отложенными до кнопки «Применить» (или «Отменить изменения»). Каждое изменение записывается и в seed площадки, "
    "чтобы развёртывание компонента SDN его сохранило; изменение, которое seed не примет, отклоняется до кластера.\n"
    "Межсетевой экран: кластер (параметры, правила, группы безопасности, наборы IP, псевдонимы), узлы и ВМ. Входящая "
    "политика DROP для узлов — только с группой платформы в правилах (узлы и сети платформы между собой, консоль, "
    "шлюзы VDI) и подтверждением именем кластера.\n"
    "Сеть узлов: мосты, агрегаты, VLAN, MTU. Изменения копятся как отложенные и применяются с автоматическим откатом: "
    "если после применения консоль не достучалась до узла или кластер его не видит, узел сам вернётся к прежней сети."
)
# 1.27.0: the firewall is ozek.manage.firewall — the console and the integration API alike
GROUP_RE, IPSET_RE, CIDR_RE = fw_core.GROUP_RE, fw_core.IPSET_RE, fw_core.CIDR_RE
ACTIONS, LOG_LEVELS, RULE_FIELDS = fw_core.ACTIONS, fw_core.LOG_LEVELS, fw_core.RULE_FIELDS
# 1.27.0: the network of nodes is ozek.manage.netnodes — the console and the integration API alike
IFACE_TYPES, BOND_MODES, HASH_POLICIES = netnodes.IFACE_TYPES, netnodes.BOND_MODES, netnodes.HASH_POLICIES
PLATFORM_GROUP, PLATFORM_IPSET = fw_core.PLATFORM_GROUP, fw_core.PLATFORM_IPSET


def _cluster(request: web.Request) -> tuple[dict, str]:
    cfg = _model(request)
    cluster = request.match_info.get("cluster", "")
    if not CLUSTER_RE.fullmatch(cluster) or cluster not in topology.cluster_names(cfg):
        raise web.HTTPNotFound(text="нет такого кластера")
    return cfg, cluster


def _members(cfg: dict, cluster: str) -> dict[str, dict]:
    return {n: v for n, v in topology.node_map(cfg).items() if v.get("cluster") == cluster}


async def _read(request: web.Request, path: str, params: dict | None = None, *,
                main: bool = True) -> tuple[dict | None, str | None]:
    """A read of the API for a page (1.39.0) → (its answer, None) or (None, its words). The page's own object
    (``main``) refused to the person or absent — the console's 403 or 404; anything else is a line of the page."""
    try:
        body, note = await apiclient.read(request, path, params)
    except apiclient.ApiProblem as p:
        if main and p.status == 403 and p.code != "licence":
            raise web.HTTPForbidden(text=p.detail) from None
        if main and p.status == 404:
            raise web.HTTPNotFound(text=p.detail) from None
        if main and p.code == "cluster-not-ready":         # not deployed yet: the console's page «Кластер недоступен»
            raise PveConfigError(p.detail) from None
        return None, p.detail
    guestdata.noted(request, note)
    return body, None


def _scoped_clusters(request: web.Request, cfg: dict) -> list[str]:
    from .. import nodedata
    return nodedata.cluster_names(request, cfg)


def _page(request: web.Request, template: str, title: str, cluster: str | None, tab: str, **ctx: Any) -> web.Response:
    cfg = _model(request)
    tabs = [("sdn", "SDN"), ("firewall", "Межсетевой экран"), ("nodes", "Сеть узлов")]
    return render.page(request, template, title=title, active="network", help=HELP, cluster=cluster, tab=tab,
                       tabs=tabs, base=f"/network/{cluster}" if cluster else "/network",
                       clusters=_scoped_clusters(request, cfg), **ctx)


def _back(cluster: str, tail: str = "") -> str:
    return f"/network/{cluster}{tail}"


def _root_may(request: web.Request, priv: str) -> bool:
    g = request.get("grants")
    return g is None or g.allowed(priv, ())


# --- SDN (1.26.0: ozek.manage.sdn, changed through the integration API) ---------------------------------------

async def overview(request: web.Request) -> web.Response:
    cfg = _model(request)
    from .. import nodedata

    async def row(cluster: str) -> dict:
        st, err = await _read(request, f"/sdn/{cluster}", main=False)
        fw, _e = await _read(request, f"/firewall/{cluster}", main=False) if st is not None else (None, None)
        zones, vnets = (st or {}).get("zones") or [], (st or {}).get("vnets") or []
        return {"cluster": cluster, "zones": len(zones), "vnets": len(vnets),
                "pending": sum(1 for x in zones + vnets if x.get("state")), "fw": (fw or {}).get("options") or {},
                "error": err, "nodes": sorted(_members(cfg, cluster))}
    # the clusters of the session's bindings (1.13)
    rows = list(await asyncio.gather(*(row(c) for c in nodedata.cluster_names(request, cfg))))
    return _page(request, "network.html", "Сеть", None, "", rows=rows)


async def sdn(request: web.Request) -> web.Response:
    cfg, cluster = _cluster(request)
    st, err = await _read(request, f"/sdn/{cluster}")
    zones, vnets, subnets = ((st or {}).get(k) or [] for k in ("zones", "vnets", "subnets"))
    view = seed_view(data.seed(request), cfg)
    members = _members(cfg, cluster)
    bridges = sorted({(cfg.get("network") or {}).get("management", {}).get("bridge") or "vmbr0"} |
                     {z.get("bridge") for z in zones if z.get("bridge")})
    pending = [{"what": "зона", "id": x.get("zone"), "state": x["state"]} for x in zones if x.get("state")] + \
        [{"what": "VNet", "id": x.get("vnet"), "state": x["state"]} for x in vnets if x.get("state")] + \
        [{"what": "подсеть", "id": subnet_cidr(str(x.get("subnet"))), "state": x["state"]} for x in subnets
         if x.get("state")]
    zone_type = {z["zone"]: (z.get("pending") or {}).get("type") or z.get("type") for z in zones}
    edit = None
    if request.query.get("zone"):
        edit = ("zone", next((z for z in zones if z.get("zone") == request.query["zone"]), None))
    elif request.query.get("vnet"):
        edit = ("vnet", next((v for v in vnets if v.get("vnet") == request.query["vnet"]), None))
    elif request.query.get("subnet"):
        edit = ("subnet", next((s for s in subnets if s.get("subnet") == request.query["subnet"]), None))
    return _page(request, "network.html", f"SDN кластера {cluster}", cluster, "sdn", zones=zones,
                 vnets=vnets, subnets=subnets, pending=pending, errors=[err] if err else [],
                 zone_types=ZONE_TYPES, new_zone_types=NEW_ZONE_TYPES, bridges=bridges, view=view,
                 multi=len(topology.cluster_names(cfg)) > 1, members=sorted(members), zone_type=zone_type,
                 edit=edit, merged=_merged, cidr_of=subnet_cidr, dhcp_text=dhcp_text)


def dhcp_text(value: Any) -> str:
    """DHCP ranges of a subnet as the platform returns them (strings «start-address=…,end-address=…» or objects)."""
    out = []
    for r in value if isinstance(value, list) else ([value] if value else []):
        kv = r if isinstance(r, dict) else dict(x.split("=", 1) for x in str(r).split(",") if "=" in x)
        if kv.get("start-address") and kv.get("end-address"):
            out.append(f"{kv['start-address']}-{kv['end-address']}")
    return " ".join(out)


def _sdn_path(*parts: str) -> str:
    """A path of the API's SDN with the names as the form gave them (each part quoted; an empty one is «-», which no
    name is — the core says what the name must be)."""
    return "/sdn/" + "/".join(urllib.parse.quote(str(x), safe="") or "-" for x in parts)


def _filled(form: Any, *keys: str) -> dict[str, Any]:
    return {k: str(form.get(k, "")).strip() for k in keys if str(form.get(k, "")).strip()}


async def zone_save(request: web.Request) -> web.Response:
    cfg, cluster = _cluster(request)
    form = await request.post()
    body: dict[str, Any] = {"type": str(form.get("type", "")), "existing": str(form.get("existing", "")) == "1",
                            **_filled(form, "bridge", "tag", "peers", "mtu")}
    nodes = [str(n) for n in form.getall("nodes", []) if n]
    if nodes:
        body["nodes"] = nodes
    if form.get("this_cluster"):
        body["this_cluster"] = True
    raise await _api_change(request, cluster, "PUT", _sdn_path(cluster, "zones", str(form.get("zone", "")).strip()),
                            body, form=form, back=_back(cluster, "/sdn"), refusals="flash")


async def vnet_save(request: web.Request) -> web.Response:
    cfg, cluster = _cluster(request)
    form = await request.post()
    body: dict[str, Any] = {"zone": str(form.get("zone", "")).strip()[:16],
                            "existing": str(form.get("existing", "")) == "1", **_filled(form, "tag")}
    if form.get("alias"):
        body["alias"] = str(form.get("alias"))[:1000]
    for k in ("vlanaware", "isolate_ports"):
        if form.get(k):
            body[k] = True
    raise await _api_change(request, cluster, "PUT", _sdn_path(cluster, "vnets", str(form.get("vnet", "")).strip()),
                            body, form=form, back=_back(cluster, "/sdn"), refusals="flash")


async def subnet_save(request: web.Request) -> web.Response:
    cfg, cluster = _cluster(request)
    form = await request.post()
    back = _back(cluster, "/sdn")
    cidr = str(form.get("cidr", "")).strip()
    sid = str(form.get("subnet", "")).strip()
    if sid and (not SUBNET_ID_RE.fullmatch(sid) or subnet_cidr(sid) != _norm_cidr(cidr)):
        raise _fail(request, back, _Fail("подсеть не меняет свой адрес — удалите её и создайте новую"))
    body: dict[str, Any] = {"existing": bool(sid), **_filled(form, "gateway")}
    if form.get("snat"):
        body["snat"] = True
    dhcp = str(form.get("dhcp", "")).replace(",", " ").split()
    if dhcp:
        body["dhcp_range"] = dhcp[:64]
    path = _sdn_path(cluster, "vnets", str(form.get("vnet", "")).strip(), "subnets", sdn_core.key_of(cidr))
    raise await _api_change(request, cluster, "PUT", path, body, form=form, back=back, refusals="flash")


async def sdn_delete(request: web.Request) -> web.Response:
    cfg, cluster = _cluster(request)
    kind, oid = request.match_info["kind"], request.match_info["id"]
    form = await request.post()
    back = _back(cluster, "/sdn")
    if kind == "subnets":
        if not SUBNET_ID_RE.fullmatch(oid):
            raise _fail(request, back, _Fail("нет такой подсети"))
        path = _sdn_path(cluster, "vnets", str(form.get("vnet", "")), "subnets", sdn_core.key_of(subnet_cidr(oid)))
    else:
        path = _sdn_path(cluster, kind, oid)
    raise await _api_change(request, cluster, "DELETE", path, None, form=form, back=back, refusals="flash")


async def sdn_apply(request: web.Request) -> web.Response:
    """Apply (an EVI task: its page) or drop the pending SDN of the cluster — through the API (its guard: a node's
    own pending network waits)."""
    cfg, cluster = _cluster(request)
    form = await request.post()
    raise await _api_change(request, cluster, "POST", _sdn_path(cluster, request.match_info["action"]), {},
                            form=form, back=_back(cluster, "/sdn"), refusals="flash")


# --- firewall --------------------------------------------------------------------------------------------------------

def _rule_body(form: Any) -> dict[str, Any]:
    """A rule of a form as the API and the core take it: the fields given, ``enable`` — the form's checkbox."""
    body: dict[str, Any] = {k: str(form.get(k)) for k in ("type", "action", "group", *RULE_FIELDS)
                            if str(form.get(k) or "").strip()}
    body["enable"] = bool(form.get("enable"))
    return body


def _lists(st: dict) -> dict[str, Any]:
    """The names the rules refer to, from the API's read of the cluster's firewall, as the templates name them (EVI's
    fields): its security groups, IP sets, aliases and macros."""
    groups = [{"group": g.get("name"), "comment": g.get("comment") or ""} for g in st.get("groups") or []
              if g.get("name")]
    ipsets = [{"name": s.get("name"), "comment": s.get("comment") or ""} for s in st.get("ipsets") or []
              if s.get("name")]
    aliases = [{"name": a.get("name"), "cidr": a.get("cidr"), "comment": a.get("comment") or ""}
               for a in st.get("aliases") or [] if a.get("name")]
    return {"groups": groups, "ipsets": ipsets, "aliases": aliases, "group_names": [g["group"] for g in groups],
            "macros": [str(m) for m in st.get("macros") or []],
            "refs": [f"+{s['name']}" for s in ipsets] + [a["name"] for a in aliases]}


def _rules(got: dict | None) -> list[dict]:
    """A list's rules as the page's forms address them: each with the list's digest (as EVI gives its rows) — a rule
    is changed by its position under the digest of the list the page was drawn from."""
    got = got or {}
    return [dict(r, digest=got.get("digest")) for r in got.get("rules") or [] if isinstance(r, dict)]


async def _cluster_fw(request: web.Request, cluster: str, *, main: bool = False) -> tuple[dict, str | None]:
    """The cluster's firewall as the API reads it → (it, or {} and why not)."""
    st, err = await _read(request, f"/firewall/{cluster}", main=main)
    return st or {}, err


def _edit_rule(request: web.Request, rules: list[dict] | None) -> dict | None:
    return next((r for r in rules or [] if str(r.get("pos")) == request.query.get("rule")), None)


_has_platform = fw_core.has_platform
platform_networks = fw_core.platform_networks
platform_rules = fw_core.platform_rules
POS_RE = re.compile(r"^[0-9]{1,4}$")


async def firewall(request: web.Request) -> web.Response:
    cfg, cluster = _cluster(request)
    st, err = await _cluster_fw(request, cluster, main=True)
    rules = _rules(st)
    ipset = request.query.get("ipset")
    entries = None
    if ipset and IPSET_RE.fullmatch(ipset):
        got, _e = await _read(request, f"/firewall/{cluster}/ipsets/{ipset}", main=False)
        entries = got.get("entries") or [] if got is not None else None
    lists = _lists(st)
    return _page(request, "network.html", f"Межсетевой экран кластера {cluster}", cluster, "firewall",
                 opts=st.get("options") or {}, rules=rules, errors=[err] if err else [], platform=_has_platform(rules),
                 platform_group=PLATFORM_GROUP, platform_ipset=PLATFORM_IPSET, actions=ACTIONS,
                 log_levels=LOG_LEVELS, rules_base=_back(cluster, "/firewall/rules"), scope="cluster",
                 ipset=ipset if entries is not None else None, entries=entries or [],
                 platform_nets=platform_networks(cfg), edit_rule=_edit_rule(request, rules), **lists)


async def platform_group(request: web.Request) -> web.Response:
    """The platform's group (before any DROP policy) — through the API (``ozek.manage.firewall.platform``)."""
    _cfg, cluster = _cluster(request)
    form = await request.post()
    raise await _api_change(request, cluster, "POST", f"/firewall/{cluster}/platform", {}, form=form,
                            back=_back(cluster, "/firewall"), refusals="flash")


async def firewall_options(request: web.Request) -> web.Response:
    """The cluster's firewall on or off, its policies — through the API (a policy other than ACCEPT: the platform's
    group among the rules and the cluster's name typed in)."""
    _cfg, cluster = _cluster(request)
    form = await request.post()
    body: dict[str, Any] = {"enable": bool(form.get("enable")), "policy_in": str(form.get("policy_in") or "ACCEPT"),
                            "policy_out": str(form.get("policy_out") or "ACCEPT")}
    confirm = str(form.get("confirm") or "").strip()
    if confirm:
        body["confirm"] = confirm
    raise await _api_change(request, cluster, "PUT", f"/firewall/{cluster}/options", body, form=form,
                            back=_back(cluster, "/firewall"), refusals="flash")


async def _rule_change(request: web.Request, scope: str) -> web.Response:
    """Add, change, delete or move a rule of the cluster, a security group, a node or a guest — through the API (by
    position: the digest of the list the page was drawn from is its ``If-Match``)."""
    cfg, cluster = _cluster(request)
    if scope == "group":
        group = request.match_info["group"]
        path, back = f"/firewall/{cluster}/groups/{group}/rules", _back(cluster, f"/firewall/groups/{group}")
    elif scope == "node":
        node = request.match_info["node"]
        _node_of(cfg, cluster, node)
        path, back = f"/nodes/{node}/firewall/rules", _back(cluster, f"/nodes/{node}#firewall")
    elif scope == "vm":
        vmid = request.match_info["vmid"]
        plural = await _api_kind(request, cfg, cluster, vmid, "vm.config.firewall")
        path, back = f"/{plural}/{cluster}/{vmid}/firewall/rules", f"/guests/{cluster}/{vmid}/firewall"
    else:
        path, back = f"/firewall/{cluster}/rules", _back(cluster, "/firewall")
    form = await request.post()
    op = request.match_info.get("op", "save")
    pos = str(form.get("pos", "")).strip()
    if op in ("delete", "move") and not POS_RE.fullmatch(pos):
        raise _fail(request, back, _Fail("неверная позиция правила"))
    if op == "delete":
        raise await _api_change(request, cluster, "DELETE", f"{path}/{pos}", None, form=form, back=back,
                                headers=_if_match(form), refusals="flash")
    if op == "move":
        to = str(form.get("to", "")).strip()
        if not POS_RE.fullmatch(to):
            raise _fail(request, back, _Fail("неверная позиция правила"))
        raise await _api_change(request, cluster, "POST", f"{path}/{pos}/move", {"to": int(to)}, form=form,
                                back=back, headers=_if_match(form), refusals="flash")
    body = _rule_body(form)
    if POS_RE.fullmatch(pos):
        raise await _api_change(request, cluster, "PUT", f"{path}/{pos}", body, form=form, back=back,
                                headers=_if_match(form), refusals="flash")
    if form.get("last"):
        body["last"] = True
    raise await _api_change(request, cluster, "POST", path, body, form=form, back=back, refusals="flash")


def _scoped(scope: str):
    async def handler(request: web.Request) -> web.Response:
        return await _rule_change(request, scope)
    handler.__name__ = f"rule_change_{scope}"
    return handler


async def group_page(request: web.Request) -> web.Response:
    _cfg, cluster = _cluster(request)
    group = request.match_info["group"]
    got, err = await _read(request, f"/firewall/{cluster}/groups/{group}", main=False)
    if got is None:
        raise _fail(request, _back(cluster, "/firewall"), _Fail(err or "нет такой группы"))
    rules, comment = _rules(got), got.get("comment") or ""
    lists = _lists((await _cluster_fw(request, cluster))[0])
    return _page(request, "network_fw_group.html", f"Группа безопасности {group}", cluster, "firewall", group=group,
                 comment=comment, rules=rules, actions=ACTIONS, log_levels=LOG_LEVELS, platform_group=PLATFORM_GROUP,
                 rules_base=_back(cluster, f"/firewall/groups/{group}/rules"), scope="group",
                 edit_rule=_edit_rule(request, rules), **lists)


async def fw_object(request: web.Request) -> web.Response:
    """Security groups, IP sets (and their addresses) and aliases of the cluster: create or change, delete — through
    the API."""
    _cfg, cluster = _cluster(request)
    what, op = request.match_info["what"], request.match_info.get("op", "create")
    form = await request.post()
    name = str(form.get("name", "")).strip()
    comment = str(form.get("comment") or "")
    fw = f"/firewall/{cluster}"
    if what == "groups":
        if not GROUP_RE.fullmatch(name):
            raise _fail(request, _back(cluster, "/firewall"),
                        _Fail("имя группы: латиница, цифры, «_», «-», 2–18 символов, с буквы"))
        if op == "delete":
            raise await _api_change(request, cluster, "DELETE", f"{fw}/groups/{name}", None, form=form,
                                    back=_back(cluster, "/firewall"), refusals="flash")
        raise await _api_change(request, cluster, "PUT", f"{fw}/groups/{name}", {"comment": comment}, form=form,
                                back=_back(cluster, "/firewall"), done=_back(cluster, f"/firewall/groups/{name}"),
                                refusals="flash")
    if what == "ipsets":
        if not IPSET_RE.fullmatch(name):
            raise _fail(request, _back(cluster, "/firewall"), _Fail("имя набора: латиница, цифры, «_», «-», с буквы"))
        back = _back(cluster, f"/firewall?ipset={name}#ipsets")
        if op == "delete":
            raise await _api_change(request, cluster, "DELETE", f"{fw}/ipsets/{name}", None, form=form, back=back,
                                    done=_back(cluster, "/firewall#ipsets"), refusals="flash")
        if op == "entry":
            cidr = str(form.get("cidr", "")).strip()
            if not CIDR_RE.fullmatch(cidr):
                raise _fail(request, back, _Fail("адрес или подсеть"))
            if form.get("remove"):
                raise await _api_change(request, cluster, "DELETE",
                                        f"{fw}/ipsets/{name}/entries/{cidr.replace('/', '-')}", None, form=form,
                                        back=back, refusals="flash")
            raise await _api_change(request, cluster, "POST", f"{fw}/ipsets/{name}/entries",
                                    {"cidr": cidr, "nomatch": bool(form.get("nomatch")), "comment": comment},
                                    form=form, back=back, refusals="flash")
        raise await _api_change(request, cluster, "PUT", f"{fw}/ipsets/{name}", {"comment": comment}, form=form,
                                back=back, refusals="flash")
    if not IPSET_RE.fullmatch(name):
        raise _fail(request, _back(cluster, "/firewall"), _Fail("имя псевдонима: латиница, цифры, «_», «-», с буквы"))
    back = _back(cluster, "/firewall#aliases")
    if op == "delete":
        raise await _api_change(request, cluster, "DELETE", f"{fw}/aliases/{name}", None, form=form, back=back,
                                refusals="flash")
    raise await _api_change(request, cluster, "PUT", f"{fw}/aliases/{name}",
                            {"cidr": str(form.get("cidr", "")).strip(), "comment": comment}, form=form, back=back,
                            refusals="flash")


# --- node network ----------------------------------------------------------------------------------------------------

def _node_of(cfg: dict, cluster: str, node: str) -> dict:
    n = topology.node_map(cfg).get(node)
    if not NODE_RE.fullmatch(node or "") or n is None or n.get("cluster") != cluster:
        raise web.HTTPNotFound(text="нет такого узла в кластере")
    return n


async def nodes_page(request: web.Request) -> web.Response:
    cfg, cluster = _cluster(request)
    members = _members(cfg, cluster)
    got = await asyncio.gather(*(_read(request, f"/nodes/{n}/network", {"net": "false"}, main=False)
                                 for n in sorted(members)))
    rows = []
    for n, (st, err) in zip(sorted(members), got, strict=True):
        ifaces = (st or {}).get("ifaces") or []
        rows.append({"node": n, "ip": members[n].get("ip"), "error": err,
                     "bridges": [i["iface"] for i in ifaces if i.get("type") == "bridge"],
                     "bonds": [i["iface"] for i in ifaces if i.get("type") == "bond"],
                     "vlans": [i["iface"] for i in ifaces if i.get("type") == "vlan"],
                     "pending": any(not i.get("active") and i.get("type") != "eth" for i in ifaces)})
    return _page(request, "network.html", f"Сеть узлов кластера {cluster}", cluster, "nodes", node_rows=rows)


async def node_page(request: web.Request) -> web.Response:
    """A node's interfaces and the node's own record of its changes (``tulpar net status``, asked by the API), its
    firewall."""
    cfg, cluster = _cluster(request)
    node = request.match_info["node"]
    n = _node_of(cfg, cluster, node)
    (st, err), (fwst, _e), (cst, _c) = await asyncio.gather(
        _read(request, f"/nodes/{node}/network", main=False), _read(request, f"/nodes/{node}/firewall", main=False),
        _cluster_fw(request, cluster))
    order = {"bridge": 0, "bond": 1, "vlan": 2, "eth": 3}
    rows = sorted((st or {}).get("ifaces") or [], key=lambda x: (order.get(x.get("type"), 9), x.get("iface", "")))
    mgmt = netnodes.mgmt_iface(rows, n)
    edit = next((i for i in rows if i.get("iface") == request.query.get("iface")), None)
    fwrules = _rules(fwst)
    return _page(request, "network_node.html", f"Сеть узла {node}", cluster, "nodes", node=node, n=n, ifaces=rows,
                 net_state=(st or {}).get("net") or {}, net_error=(st or {}).get("error") if st is not None else err,
                 errors=[err] if err else [], types=IFACE_TYPES, bond_modes=BOND_MODES, hash_policies=HASH_POLICIES,
                 fwopts=(fwst or {}).get("options") or {}, fwrules=fwrules, actions=ACTIONS, log_levels=LOG_LEVELS,
                 mgmt=mgmt, edit=edit,
                 new_type=request.query.get("new") if request.query.get("new") in IFACE_TYPES else None,
                 rules_base=_back(cluster, f"/nodes/{node}/firewall/rules"), scope="node",
                 ports=[i["iface"] for i in rows if i.get("type") in ("eth", "bond")],
                 edit_rule=_edit_rule(request, fwrules), **_lists(cst))


async def iface_change(request: web.Request) -> web.Response:
    """A bridge, a bond or a VLAN of a node created, changed or deleted — pending, through the API."""
    cfg, cluster = _cluster(request)
    node = request.match_info["node"]
    _node_of(cfg, cluster, node)
    form = await request.post()
    back = _back(cluster, f"/nodes/{node}")
    iface = str(form.get("iface", "")).strip()
    if not IFACE_RE.fullmatch(iface):
        raise _fail(request, back, _Fail("имя интерфейса: vmbr1, bond0, vmbr0.20 …"))
    path = f"/nodes/{node}/network/{iface}"
    if request.match_info.get("op") == "delete":
        raise await _api_change(request, cluster, "DELETE", path, None, form=form, back=back,
                                done=f"{back}?saved=1", refusals="flash")
    body: dict[str, Any] = {k: str(form.get(k)) for k in IFACE_FIELDS if str(form.get(k) or "").strip()}
    body.update({k: bool(form.get(k)) for k in ("bridge_vlan_aware", "autostart")})
    raise await _api_change(request, cluster, "PUT", path, body, form=form, back=back, refusals="flash")


IFACE_FIELDS = ("type", "cidr", "gateway", "mtu", "bridge_ports", "bridge_vids", "slaves", "bond_mode",
                "bond_xmit_hash_policy", "bond_primary", "vlan_raw_device", "vlan_id", "comments")


async def node_action(request: web.Request) -> web.Response:
    """A node's pending network applied (with the dead man's switch: its job's page), reverted, or the node returned
    to a saved configuration — through the API."""
    cfg, cluster = _cluster(request)
    node = request.match_info["node"]
    _node_of(cfg, cluster, node)
    action = request.match_info["action"]
    form = await request.post()
    back = _back(cluster, f"/nodes/{node}")
    body = {"stamp": str(form.get("stamp", ""))[:32]} if action == "rollback" else {}
    raise await _api_change(request, cluster, "POST", f"/nodes/{node}/network/{action}", body, form=form, back=back,
                            done=job_page if action == "apply" else None, refusals="flash")


async def node_fw_options(request: web.Request) -> web.Response:
    """A node's firewall: on or off, its filters and the levels of its journal — through the API."""
    cfg, cluster = _cluster(request)
    node = request.match_info["node"]
    _node_of(cfg, cluster, node)
    form = await request.post()
    body: dict[str, Any] = {k: bool(form.get(k)) for k in fw_core.NODE_FLAGS}
    body.update({k: str(form.get(k) or "nolog") for k in fw_core.LEVELS})
    raise await _api_change(request, cluster, "PUT", f"/nodes/{node}/firewall/options", body, form=form,
                            back=_back(cluster, f"/nodes/{node}#firewall"), refusals="flash")


# --- the firewall of a VM --------------------------------------------------------------------------------------------

async def vm_firewall(request: web.Request) -> web.Response:
    cfg, cluster = _cluster(request)
    vmid = request.match_info["vmid"]
    g = await guestdata.guest_of(request, cluster, vmid)          # the API's guest: absent or not the person's — 404
    _require(request, "view", cfg, cluster, g["node"], g.get("pool"))
    base = f"/{g['plural']}/{cluster}/{vmid}/firewall"
    (st, err), (cst, _c) = await asyncio.gather(_read(request, base, main=False), _cluster_fw(request, cluster))
    st = st or {}
    ipset = request.query.get("ipset")
    entries = None
    if ipset and IPSET_RE.fullmatch(ipset):
        got, _e = await _read(request, f"{base}/ipsets/{ipset}", main=False)
        entries = got.get("entries") or [] if got is not None else None
    ipsets = st.get("ipsets") or []
    lists = _lists(cst)
    lists.pop("ipsets")             # the cluster's; the page shows the guest's own (refs keep both)
    lists["refs"] = [f"+{s.get('name')}" for s in ipsets if s.get("name")] + lists["refs"]
    rules = _rules(st)
    return _page(request, "network_vm_fw.html", f"Межсетевой экран: {g.get('name') or vmid}", cluster, "vm",
                 vmid=vmid, g=g, name=g.get("name") or vmid, opts=st.get("options") or {}, rules=rules,
                 ipsets=ipsets, nics=st.get("nics") or [], nofw=st.get("nics_without_firewall") or [],
                 errors=[err] if err else [], cluster_enabled=bool(st.get("cluster_enabled")), actions=ACTIONS,
                 log_levels=LOG_LEVELS, rules_base=f"/guests/{cluster}/{vmid}/firewall/rules", scope="vm",
                 ipset=ipset if entries is not None else None, entries=entries or [],
                 edit_rule=_edit_rule(request, rules), **lists)


async def vm_fw_options(request: web.Request) -> web.Response:
    """A guest's firewall: on or off, its policies and filters — through the API (a DROP with no allowing rule: only
    with «Понимаю, входящие соединения будут закрыты»)."""
    cfg, cluster = _cluster(request)
    vmid = request.match_info["vmid"]
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.config.firewall")
    form = await request.post()
    body: dict[str, Any] = {k: bool(form.get(k)) for k in fw_core.GUEST_FLAGS}
    body.update(policy_in=str(form.get("policy_in") or "DROP"), policy_out=str(form.get("policy_out") or "ACCEPT"))
    if form.get("closed_ok"):
        body["closed_ok"] = True
    raise await _api_change(request, cluster, "PUT", f"/{plural}/{cluster}/{vmid}/firewall/options", body, form=form,
                            back=f"/guests/{cluster}/{vmid}/firewall", refusals="flash")


async def vm_ipset(request: web.Request) -> web.Response:
    """A guest's IP sets (an IP filter — ipfilter-net0 …) and their addresses — through the API."""
    cfg, cluster = _cluster(request)
    vmid = request.match_info["vmid"]
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.config.firewall")
    form = await request.post()
    op = request.match_info.get("op", "create")
    name = str(form.get("name", "")).strip()
    page = f"/guests/{cluster}/{vmid}/firewall"
    if not IPSET_RE.fullmatch(name):
        raise _fail(request, f"{page}#ipsets",
                    _Fail("имя набора: латиница, цифры, «_», «-», с буквы (для фильтра IP — ipfilter-net0 …)"))
    back, base = f"{page}?ipset={name}#ipsets", f"/{plural}/{cluster}/{vmid}/firewall/ipsets/{name}"
    if op == "delete":
        raise await _api_change(request, cluster, "DELETE", base, None, form=form, back=back, done=f"{page}#ipsets",
                                refusals="flash")
    if op == "entry":
        cidr = str(form.get("cidr", "")).strip()
        if not CIDR_RE.fullmatch(cidr):
            raise _fail(request, back, _Fail("адрес или подсеть"))
        if form.get("remove"):
            raise await _api_change(request, cluster, "DELETE", f"{base}/entries/{cidr.replace('/', '-')}", None,
                                    form=form, back=back, refusals="flash")
        raise await _api_change(request, cluster, "POST", f"{base}/entries",
                                {"cidr": cidr, "nomatch": bool(form.get("nomatch")),
                                 "comment": str(form.get("comment") or "")}, form=form, back=back, refusals="flash")
    raise await _api_change(request, cluster, "PUT", base, {"comment": str(form.get("comment") or "")}, form=form,
                            back=back, refusals="flash")


# --- routes and rules ------------------------------------------------------------------------------------------------

C = "/network/{cluster:[a-z][a-z0-9-]{0,14}}"
N = "/nodes/{node:[A-Za-z0-9][A-Za-z0-9.-]{0,62}}"
G = "/guests/{cluster:[a-z][a-z0-9-]{0,14}}/{vmid:[1-9][0-9]{2,8}}"
GROUP = "{group:[A-Za-z][A-Za-z0-9_-]{1,17}}"

access.register("R", "view", "/network", "/network/{cluster}/sdn", "/network/{cluster}/firewall",
                "/network/{cluster}/firewall/groups/{group}", "/network/{cluster}/nodes",
                "/network/{cluster}/nodes/{node}", "/guests/{cluster}/{vmid}/firewall")
access.register("W", "network.manage", "/network/{cluster}/sdn/zones", "/network/{cluster}/sdn/vnets",
                "/network/{cluster}/sdn/subnets", "/network/{cluster}/sdn/{kind}/{id}/delete",
                "/network/{cluster}/sdn/{action}", "/network/{cluster}/firewall/options",
                "/network/{cluster}/firewall/platform", "/network/{cluster}/firewall/rules",
                "/network/{cluster}/firewall/rules/{op}", "/network/{cluster}/firewall/groups/{group}/rules",
                "/network/{cluster}/firewall/groups/{group}/rules/{op}", "/network/{cluster}/firewall/{what}",
                "/network/{cluster}/firewall/{what}/{op}", "/network/{cluster}/nodes/{node}/ifaces",
                "/network/{cluster}/nodes/{node}/ifaces/{op}", "/network/{cluster}/nodes/{node}/{action}",
                "/network/{cluster}/nodes/{node}/firewall/options", "/network/{cluster}/nodes/{node}/firewall/rules",
                "/network/{cluster}/nodes/{node}/firewall/rules/{op}")
VM_FW = [f"/guests/{{cluster}}/{{vmid}}/firewall/{t}" for t in ("options", "rules", "rules/{op}", "ipsets",
                                                                "ipsets/{op}")]
access.register("W", "vm.config", *VM_FW)
access.SITE_CHECKED.update({"/guests/{cluster}/{vmid}/firewall", *VM_FW})


def routes() -> list:
    return [
        web.get("/network", overview),
        web.get(f"{C}/sdn", sdn), web.post(f"{C}/sdn/zones", zone_save), web.post(f"{C}/sdn/vnets", vnet_save),
        web.post(f"{C}/sdn/subnets", subnet_save),
        web.post(C + "/sdn/{kind:zones|vnets|subnets}/{id:[a-z0-9.-]{1,40}}/delete", sdn_delete),
        web.post(C + "/sdn/{action:apply|rollback}", sdn_apply),
        web.get(f"{C}/firewall", firewall), web.post(f"{C}/firewall/options", firewall_options),
        web.post(f"{C}/firewall/platform", platform_group),
        web.post(f"{C}/firewall/rules", _scoped("cluster")),
        web.post(C + "/firewall/rules/{op:delete|move}", _scoped("cluster")),
        web.get(f"{C}/firewall/groups/{GROUP}", group_page),
        web.post(f"{C}/firewall/groups/{GROUP}/rules", _scoped("group")),
        web.post(C + f"/firewall/groups/{GROUP}" + "/rules/{op:delete|move}", _scoped("group")),
        web.post(C + "/firewall/{what:groups|ipsets|aliases}", fw_object),
        web.post(C + "/firewall/{what:groups|ipsets|aliases}/{op:delete|entry}", fw_object),
        web.get(f"{C}/nodes", nodes_page),
        web.get(C + N, node_page),
        web.post(C + N + "/ifaces", iface_change), web.post(C + N + "/ifaces/{op:delete}", iface_change),
        web.post(C + N + "/{action:apply|revert|rollback}", node_action),
        web.post(C + N + "/firewall/options", node_fw_options),
        web.post(C + N + "/firewall/rules", _scoped("node")),
        web.post(C + N + "/firewall/rules/{op:delete|move}", _scoped("node")),
        web.get(G + "/firewall", vm_firewall), web.post(G + "/firewall/options", vm_fw_options),
        web.post(G + "/firewall/rules", _scoped("vm")), web.post(G + "/firewall/rules/{op:delete|move}", _scoped("vm")),
        web.post(G + "/firewall/ipsets", vm_ipset), web.post(G + "/firewall/ipsets/{op:delete|entry}", vm_ipset),
    ]
