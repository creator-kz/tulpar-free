# SPDX-License-Identifier: BUSL-1.1
"""Seed (site.yaml) loading, validation and resolution.

The *seed* is what a human writes (minimal, see examples/site-minimal.yaml).
The *resolved model* is what Ansible roles and the web UI consume: every
default applied, every IP / VMID / placement decided deterministically.

Determinism rules (important for idempotent re-runs):
  * service guests use FIXED slots relative to ``network.management.services_start``
    (default: network address + 20) and ``guests.vmid_base`` (default 9000);
    enabling another component later never shifts already-allocated addresses;
  * placement of instance *i* of a component is ``nodes[(i + offset) % n]``.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import platform
import re
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

import jsonschema
import yaml

from .. import ext, pvenames
from .racks import resolve_racks

API_VERSION = "tulpar/v1"

# --- fixed slots -----------------------------------------------------------
# offset from services_start (IP) and from vmid_base (VMID)
SLOTS: dict[str, int] = {
    "lb_vip": 0,
    "lb01": 1, "lb02": 2,
    "dns01": 3, "dns02": 4,
    "dc01": 5, "dc02": 6,
    "pbs01": 7,
    "controller_vip": 8,       # the console's address with the multi-controller (docs/STAGE20.md §4)
    "k8s_api_vip": 10,
    "k8s-cp01": 11, "k8s-cp02": 12, "k8s-cp03": 13, "k8s-cp04": 14, "k8s-cp05": 15, "k8s-cp06": 16, "k8s-cp07": 17,
    # workers: 20..29 (k8s-w01…w10), then 40..61 (k8s-w11…w32); k8s LoadBalancer pool: 30..39
}
WORKER_SLOT0 = 20
WORKER_SLOT_EXTRA = 40      # workers 11…32 (the first ten keep 20..29)
K8S_MAX_WORKERS = 32
K8S_CP_COUNTS = (1, 3, 5, 7)
# names of the Kubernetes VMs (components.devops.node_names): «ordinal» — master1…N and worker1…N (release 1.11.0 and
# later), «legacy» — k8s-cp01…/k8s-w01… of the sites deployed before (``tulpar seed migrate`` pins them: a live node of
# Kubernetes is renamed only by draining it, removing it from the cluster and joining it again). The IP and VMID slots
# are the same under both names.
K8S_NODE_NAMES = ("ordinal", "legacy")


def k8s_vm_name(role: str, n: int, naming: str = "ordinal") -> str:
    """The name of the ``n``-th (1-based) control plane (``role`` "cp") or worker of the Kubernetes cluster."""
    if naming == "legacy":
        return f"k8s-cp{n:02d}" if role == "cp" else f"k8s-w{n:02d}"
    return f"master{n}" if role == "cp" else f"worker{n}"
K8S_INGRESS_NS = "tulpar-ingress"
K8S_MW_TYPES = ("redirect_https", "ip_allow", "basic_auth", "headers", "strip_prefix", "rate_limit")
LB_POOL_SLOT0 = 30
DS_POOL_OFFSET = 100        # data services: their default address pool starts at services_start + 100
LB_POOL_SIZE = 10
SLOT_SPAN = 40
TEMPLATE_VMID_OFFSET = 900  # cloud-image template per node: vmid_base + 900 + node index

DEFAULT_SIZES = {
    "powerdns": {"cores": 1, "memory_mb": 1024, "disk_gb": 8},
    "samba_ad": {"cores": 2, "memory_mb": 2048, "disk_gb": 16},
    "lb": {"cores": 1, "memory_mb": 512, "disk_gb": 8},
    "pbs": {"cores": 2, "memory_mb": 4096, "disk_gb": 16},
    "k8s_cp": {"cores": 2, "memory_mb": 4096, "disk_gb": 40},
    "k8s_worker": {"cores": 4, "memory_mb": 12288, "disk_gb": 80},
}

DEFAULT_VERSIONS = {
    "ceph": "tentacle",
    # Checked 2026-11-03. 1.35 is the newest minor supported by all of: GitLab chart 10.5 (1.35-1.37),
    # Cilium 1.20 (1.33-1.36), cert-manager 1.21 (1.33-1.36), ceph-csi 3.18 (1.34-1.36) and containerd 1.7
    # from Debian trixie (Kubernetes 1.36 drops containerd 1.x).
    "k8s": "1.35",
    "cilium": "1.20.4",
    "helm": "4.3.1",          # GitLab chart 10.x requires Helm >= 4.0
    "gitlab_chart": "10.5.7",  # GitLab 19.5.6 (SUP-05: 10.5.4 brought 19.5.3, fixed in 19.5.4 and later)
    "harbor_chart": "1.19.4",  # Harbor 2.15.4
}

ARCH_MAP = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


class SeedError(Exception):
    """Raised when the seed is invalid. ``errors`` holds human readable messages."""

    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclass
class Resolved:
    config: dict[str, Any]
    warnings: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(self.config, indent=2, sort_keys=False, ensure_ascii=False)


# --- loading ---------------------------------------------------------------

def load_schema() -> dict[str, Any]:
    return json.loads(resources.files("tulpar.config").joinpath("schema.json").read_text("utf-8"))


def load_seed_text(text: str) -> dict[str, Any]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:  # pragma: no cover - message passthrough
        raise SeedError([f"YAML: {exc}"]) from exc
    if not isinstance(data, dict):
        raise SeedError(["seed должен быть YAML-объектом (mapping)"])
    return data


def load_seed_file(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return load_seed_text(fh.read())


_END_ANCHOR = re.compile(r"(?<!\\)\$$")


def _strict_pattern(validator, patrn: str, instance: Any, schema: dict):
    """«pattern» whose final ``$`` is the very end of the value: Python's ``$`` also matches before a final line
    break, so «evi01\\n» passed ``^[a-z0-9-]+$`` and reached configuration files."""
    if not validator.is_type(instance, "string"):
        return
    if not re.search(_END_ANCHOR.sub(r"\\Z", patrn), instance):
        yield jsonschema.ValidationError(f"{instance!r} does not match {patrn!r}")


StrictValidator = jsonschema.validators.extend(jsonschema.Draft202012Validator, {"pattern": _strict_pattern})


def strict_validator(schema: dict, **kw: Any) -> Any:
    """A JSON Schema 2020-12 validator with :func:`_strict_pattern` (used for the seed and the console settings)."""
    return StrictValidator(schema, **kw)


def validate_schema(seed: dict[str, Any]) -> list[str]:
    validator = strict_validator(load_schema(), format_checker=jsonschema.FormatChecker())
    errors = []
    for err in sorted(validator.iter_errors(seed), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path) or "(корень)"
        errors.append(f"{where}: {err.message}")
    return errors


# --- helpers ---------------------------------------------------------------

def _host_arch() -> str:
    return ARCH_MAP.get(platform.machine(), "amd64")


def _deep_get(d: dict, *keys, default=None):
    cur: Any = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def _size(base: dict, override: dict | None) -> dict:
    out = dict(base)
    out.update(override or {})
    return out


def _reverse_zone_for(net: ipaddress.IPv4Network) -> str:
    """Classful-ish reverse zone: /24 boundary (or wider prefix rounded down to octet)."""
    octets = max(1, min(3, net.prefixlen // 8))
    parts = str(net.network_address).split(".")[:octets]
    return ".".join(reversed(parts)) + ".in-addr.arpa"


def _ptr_name(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa."


class _Ctx:
    """Mutable resolution context collecting errors/warnings and used IPs."""

    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.used_ips: dict[str, str] = {}
        self.used_vmids: dict[int, str] = {}

    def claim_ip(self, ip: str, owner: str) -> None:
        if ip in self.used_ips and self.used_ips[ip] != owner:
            self.errors.append(f"IP {ip} занят дважды: {self.used_ips[ip]} и {owner}")
        else:
            self.used_ips[ip] = owner

    def claim_vmid(self, vmid: int, owner: str) -> None:
        if vmid in self.used_vmids and self.used_vmids[vmid] != owner:
            self.errors.append(f"VMID {vmid} занят дважды: {self.used_vmids[vmid]} и {owner}")
        else:
            self.used_vmids[vmid] = owner


# --- main entry ------------------------------------------------------------

def _yaml_onoff(seed: dict[str, Any]) -> None:
    """YAML 1.1 reads an unquoted «off»/«on» as false/true: in the fields whose values are the words «on»/«off» a
    boolean is taken as the word the administrator wrote (``idle_power: off``, ``mode: off``)."""
    word = {False: "off", True: "on"}
    prov = ((seed.get("components") or {}).get("provision") or {}) if isinstance(seed.get("components"), dict) else {}
    if isinstance(prov, dict) and isinstance(prov.get("mode"), bool):
        prov["mode"] = word[prov["mode"]]
    vdi = seed.get("vdi")
    for p in (vdi.get("pools") or [] if isinstance(vdi, dict) else []):
        if isinstance(p, dict) and isinstance(p.get("idle_power"), bool):
            p["idle_power"] = word[p["idle_power"]]



_TEMPLATE_MARKERS = ("{{", "{%", "{#")


def _reject_templates(obj, ctx, path="") -> None:
    """CORE-01 defence in depth: the whole resolved model is handed to Ansible as extra-vars, where every string
    is a trusted Jinja template (ansible-core >= 2.19 templates values from -e @file). No resolved value should
    itself be a template, so reject template markers in any string of the model regardless of which field carried
    it (serial/uuid from an unauthenticated PXE client are the reachable case; this also covers future ones)."""
    if isinstance(obj, str):
        if any(mk in obj for mk in _TEMPLATE_MARKERS):
            ctx.errors.append(f"{path or 'значение'}: недопустимая подстановка шаблона «{{{{…}}}}» в строке seed")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _reject_templates(v, ctx, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _reject_templates(v, ctx, f"{path}[{i}]")


def resolve(seed_in: dict[str, Any], *, arch: str | None = None) -> Resolved:
    """Validate and resolve a seed. Raises SeedError with all problems found."""
    seed = copy.deepcopy(seed_in)
    _yaml_onoff(seed)
    errors = validate_schema(seed)
    if errors:
        raise SeedError(errors)
    ctx = _Ctx()

    site = _resolve_site(seed, arch)
    mgmt = _resolve_mgmt(seed, ctx)
    if ctx.errors:
        raise SeedError(ctx.errors)
    nodes = _resolve_nodes(seed, site, mgmt, ctx)
    network = _resolve_networks(seed, mgmt, nodes, ctx)
    guests_cfg = _resolve_guests_defaults(seed, mgmt, site)
    install = _resolve_install(seed, mgmt, ctx)
    site_disks = bool((seed.get("install") or {}).get("disk_list") or (seed.get("install") or {}).get("disk_filter"))
    for n_in, n in zip(seed["nodes"], nodes, strict=True):
        n["install"] = (_node_install(install, site_disks, n_in["install"], n["name"], ctx) if n_in.get("install")
                        else None)

    comps_in = seed.get("components") or {}
    # sites and clusters first: everything below is placed inside them
    n_err = len(ctx.errors)
    sites = _resolve_sites(seed, nodes, ctx)
    if len(ctx.errors) > n_err:
        raise SeedError(ctx.errors)
    cluster_in = comps_in.get("cluster") or {}
    cluster_enabled = cluster_in.get("enabled", len(nodes) > 1)
    topology = _resolve_topology(seed, nodes, sites, cluster_in, site, mgmt, cluster_enabled, ctx)
    if len(ctx.errors) > n_err:
        raise SeedError(ctx.errors)
    _place_ceph(comps_in.get("ceph") or {}, topology, nodes, ctx)
    # service guests live in the controller's cluster (listed first): the guest role drives them
    # through the local PVE API of the controller
    home = topology["clusters"][0]
    home_nodes = [n for n in nodes if n["cluster"] == home["name"]]

    comps: dict[str, Any] = {}
    comps["cluster"] = {"enabled": cluster_enabled, "name": home["name"]}
    # stage 2: node tuning defaults to on (profile balanced); SAN is on when the seed has a storage section
    comps["tuning"] = {"enabled": bool((comps_in.get("tuning") or {}).get("enabled", True))}
    comps["san"] = {"enabled": bool((comps_in.get("san") or {}).get("enabled", bool(seed.get("storage"))))}
    # stage 6: the metrics platform is a core component (installed with the first host)
    comps["metrics"] = _resolve_metrics(seed, nodes, topology, ctx)
    comps["ceph"] = _resolve_ceph(comps_in.get("ceph") or {}, home["ceph"], network, site, ctx)
    # service guests (fixed slots)
    alloc = _Allocator(mgmt, guests_cfg, home_nodes, ctx, cluster=home["name"], all_names={n["name"] for n in nodes})
    comps["powerdns"] = _resolve_powerdns(comps_in.get("powerdns") or {}, site, mgmt, alloc, ctx)
    pdns_ips = [i["ip"] for i in comps["powerdns"]["instances"]] if comps["powerdns"]["enabled"] else []
    guest_ns = pdns_ips or site["dns_servers"]
    comps["samba_ad"] = _resolve_samba(comps_in.get("samba_ad") or {}, site, alloc, guest_ns, pdns_ips, ctx)
    comps["lb"] = _resolve_lb(comps_in.get("lb") or {}, site, home_nodes, alloc, guest_ns, ctx)
    comps["pbs"] = _resolve_pbs(comps_in.get("pbs") or {}, site, alloc, guest_ns, comps["ceph"], ctx)
    comps["devops"] = _resolve_devops(comps_in.get("devops") or {}, site, mgmt, alloc, guest_ns,
                                      comps, ctx, network, home)
    comps["hoststore"] = _resolve_hoststore(comps_in.get("hoststore") or {}, site, nodes, comps, ctx)
    comps["sdn"] = _resolve_sdn(comps_in.get("sdn") or {}, site, mgmt, nodes, comps, ctx,
                                fabric_env={"seed": seed, "network": network, "topology": topology})
    _link_lb_k8s(comps, ctx)
    comps["dataservices"] = _resolve_dataservices(comps_in.get("dataservices") or {}, site, mgmt, guests_cfg,
                                                  home, home_nodes, guest_ns, ctx)
    mig = comps_in.get("migrator") or {}
    comps["migrator"] = {"enabled": bool(mig.get("enabled", False)),
                         "file_roots": mig.get("file_roots") or ["/var/lib/vz/import", "/mnt/pve", "/srv/import"]}
    groups = _resolve_availability_groups(seed, topology, sites, nodes, ctx)
    groups += _k8s_groups(comps["devops"], home["name"], {g["name"] for g in groups}, ctx)
    groups += _ds_groups(comps["dataservices"], home["name"], {g["name"] for g in groups}, ctx)
    storage = _resolve_storage(seed, nodes, topology, comps, ctx)
    tuning = _resolve_tuning(seed, ctx)
    drs = _resolve_drs(seed, nodes, topology, ctx)
    comps["provision"] = _resolve_provision(comps_in.get("provision") or {}, mgmt, nodes, ctx)
    controller_ha = _resolve_controller_ha(seed.get("controller_ha") or {}, nodes, home, home_nodes, mgmt, alloc, ctx,
                                           site["domain"])
    vdi = _resolve_vdi(seed, topology, ctx)
    backup = _resolve_backup(seed, comps_in.get("backup") or {}, nodes, comps, ctx)
    comps["backup"] = {"enabled": backup["enabled"]}
    vm_storage = _resolve_vm_storage(comps, groups, drs, vdi, ctx)
    pools = _resolve_resource_pools(seed, topology, ctx)
    folders = _resolve_folders(seed, ctx)
    # 1.52.0: the site's racks («Стойки»); 1.53.0: a storage names its LUNs — by the SAN's own normaliser
    racks, rack_errors = resolve_racks(seed, sites, nodes, san_luns=storage["san"]["luns"],
                                       normalize=getattr(ext.module("tulpar.san"), "normalize_wwid", None),
                                       warnings=ctx.warnings)
    ctx.errors += rack_errors
    api = _resolve_api(seed.get("api") or {}, mgmt, ctx)

    # explicit IPs from instances are claimed inside the allocator; finally check
    # collisions with nodes/gateway were recorded in ctx.
    if ctx.errors:
        raise SeedError(ctx.errors)

    controller = next(n["name"] for n in nodes if n["controller"])
    config: dict[str, Any] = {
        "apiVersion": API_VERSION,
        "site": site,
        "install": install,
        "network": network,
        "nodes": nodes,
        "controller": controller,
        "controller_ha": controller_ha,
        "sites": sites,
        "topology": topology,
        "availability_groups": groups,
        "resource_pools": pools,
        "folders": folders,
        "tag_colors": {k: v.lower() for k, v in sorted((seed.get("tag_colors") or {}).items())},
        "racks": racks,
        "api": api,
        "guests": guests_cfg,
        "storage": storage,
        "tuning": tuning,
        "drs": drs,
        "vdi": vdi,
        "backup": backup,
        "components": comps,
        "vm_storage": vm_storage,
    }
    _reject_templates(config, ctx)
    if ctx.errors:
        raise SeedError(ctx.errors)
    config["derived"] = _derive(config)
    return Resolved(config=config, warnings=ctx.warnings)


def resolve_text(text: str, **kw) -> Resolved:
    return resolve(load_seed_text(text), **kw)


def _resolve_controller_ha(c: dict, nodes: list[dict], home: dict, home_nodes: list[dict], mgmt: dict,
                           alloc: _Allocator, ctx: _Ctx, domain: str) -> dict:
    """The multi-controller (docs/STAGE20.md): the candidates — nodes of the controller's cluster (the cluster's lock
    elects among them), the controller of the seed first — the console's floating address, and the names and addresses
    of its certificate (the console's names of the zone, the candidates': a direct visit to the active node)."""
    if not c.get("enabled", False):
        return {"enabled": False, "nodes": [], "address": None}
    controller = next(n["name"] for n in nodes if n["controller"])
    names = [n["name"] for n in home_nodes]
    want = list(c.get("nodes") or names)
    known = {n["name"] for n in nodes}
    for name in want:
        if name not in known:
            ctx.errors.append(f"controller_ha.nodes: неизвестный узел {name}")
        elif name not in names:
            ctx.errors.append(f"controller_ha.nodes: узел {name} не в кластере контроллера {home['name']} — "
                              "кандидатов объединяет блокировка этого кластера")
    if controller not in want:
        ctx.errors.append(f"controller_ha.nodes: нет узла контроллера {controller} — он активный, пока роль не "
                          "перешла к другому")
    if len(set(want)) < 2:
        ctx.errors.append(f"controller_ha: в кластере контроллера {home['name']} нужен хотя бы ещё один кандидат — "
                          "иначе роль подхватить некому")
    address = alloc.ip("controller_vip", "controller_ha.address", c.get("address"))
    ordered = [controller] + [n for n in want if n != controller]
    by = {n["name"]: n for n in nodes}
    return {"enabled": True, "nodes": ordered, "address": address, "prefix": mgmt["prefix"],
            "bridge": mgmt["bridge"],
            "names": [f"tulpar.{domain}", f"evi.{domain}", *(by[n]["fqdn"] for n in ordered if n in by)],
            "ips": [by[n]["ip"] for n in ordered if n in by]}


# --- sections --------------------------------------------------------------

def _resolve_site(seed: dict, arch: str | None) -> dict:
    s = seed["site"]
    mgmt_gw = seed["network"]["management"]["gateway"]
    want_arch = s.get("arch", "auto")
    if want_arch == "auto":
        want_arch = ARCH_MAP.get(arch or "", None) or _host_arch()
    return {
        "name": s["name"],
        "domain": s["domain"],
        "timezone": s.get("timezone", "Asia/Almaty"),
        "country": s.get("country", "kz"),
        "keyboard": s.get("keyboard", "en-us"),
        "mailto": s.get("mailto", f"root@{s['domain']}"),
        "ntp_servers": s.get("ntp_servers") or ["0.pool.ntp.org", "1.pool.ntp.org", "2.pool.ntp.org"],
        "dns_servers": s.get("dns_servers") or [mgmt_gw],
        "mode": s.get("mode", "online"),
        "repository": s.get("repository", "no-subscription"),
        "arch": want_arch,
    }


def _resolve_mgmt(seed: dict, ctx: _Ctx) -> dict:
    m = seed["network"]["management"]
    try:
        iface = ipaddress.ip_interface(m["cidr"])
    except ValueError as exc:
        ctx.errors.append(f"network.management.cidr: {exc}")
        return {}
    net = iface.network
    if net.version != 4:
        ctx.errors.append("network.management.cidr: поддерживается только IPv4 для сети управления")
        return {}
    gw = ipaddress.ip_address(m["gateway"])
    if gw not in net:
        ctx.errors.append(f"шлюз {gw} вне сети управления {net}")
    ctx.claim_ip(str(gw), "gateway")
    if "services_start" in m:
        start = ipaddress.ip_address(m["services_start"])
    else:
        start = net.network_address + 20
    end = start + (SLOT_SPAN - 1)
    if start not in net or end not in net or end >= net.broadcast_address:
        ctx.errors.append(
            f"блок служебных адресов {start}–{end} (40 шт.) не помещается в {net}; "
            "задайте network.management.services_start или увеличьте подсеть")
    return {
        "cidr": str(net),
        "prefix": net.prefixlen,
        "netmask": str(net.netmask),
        "gateway": str(gw),
        "vlan": m.get("vlan"),
        "bridge": m.get("bridge", "vmbr0"),
        "mtu": m.get("mtu", 1500),
        "services_start": str(start),
        "services_end": str(end),
        "_net": net,  # removed before output
    }


def _resolve_nodes(seed: dict, site: dict, mgmt: dict, ctx: _Ctx) -> list[dict]:
    net: ipaddress.IPv4Network = mgmt["_net"]
    nodes_out = []
    names = set()
    any_ctrl = any(n.get("controller") for n in seed["nodes"])
    for idx, n in enumerate(seed["nodes"]):
        name = n["name"]
        if name in names:
            ctx.errors.append(f"узел {name} указан дважды")
        names.add(name)
        ip = ipaddress.ip_address(n["ip"])
        if ip not in net:
            ctx.errors.append(f"узел {name}: IP {ip} вне сети управления {net}")
        ctx.claim_ip(str(ip), f"node:{name}")
        nodes_out.append({
            "name": name,
            "fqdn": f"{name}.{site['domain']}",
            "ip": str(ip),
            "index": idx,
            "controller": bool(n.get("controller")) if any_ctrl else idx == 0,
            "site": None,     # set by _resolve_sites
            "zone": None,
            "cluster": None,  # set by _resolve_topology
            "match": n.get("match") or {},
            "links_in": n.get("links") or [],
            "ceph_public_ip": n.get("ceph_public_ip"),
            "ceph_cluster_ip": n.get("ceph_cluster_ip"),
            "ceph_osd_devices": n.get("ceph_osd_devices", "auto"),
            "interfaces": n.get("interfaces") or {},
            "fabric": None,   # set by _resolve_fabric: {loopback, tunnel, endpoint, interfaces} of the SDN fabric
        })
    ctrls = [n for n in nodes_out if n["controller"]]
    if len(ctrls) != 1:
        ctx.errors.append("должен быть ровно один узел с controller: true")
    _check_match(nodes_out, ctx)
    # services block must not overlap nodes
    start = ipaddress.ip_address(mgmt["services_start"])
    for n in nodes_out:
        ip = ipaddress.ip_address(n["ip"])
        if start <= ip < start + SLOT_SPAN:
            ctx.errors.append(
                f"узел {n['name']} ({ip}) попадает в служебный блок {mgmt['services_start']}–"
                f"{mgmt['services_end']}; измените IP узла или services_start")
    return nodes_out


def _check_match(nodes: list[dict], ctx: _Ctx) -> None:
    """``nodes[].match`` tells servers apart (first boot of the ISO, automatic provisioning): one MAC, serial or UUID
    belongs to one node, and a placeholder of the firmware («To be filled by O.E.M.», zeros) identifies nothing."""
    from ..serverid import JUNK_IDS, norm_mac
    owner: dict[tuple[str, str], str] = {}
    for n in nodes:
        m = n.get("match") or {}
        keys = [("MAC", norm_mac(x) or str(x).lower()) for x in m.get("mac") or []]
        for k in ("serial", "uuid"):
            v = str(m.get(k) or "").strip()
            if k in m and JUNK_IDS.match(v):
                ctx.errors.append(f"узел {n['name']}: match.{k} «{v}» — типовое значение-заполнитель из прошивки, оно "
                                  f"не отличает серверы; укажите MAC")
                continue
            if v:
                keys.append((k, v.lower()))
        for key in dict.fromkeys(keys):
            if key in owner and owner[key] != n["name"]:
                ctx.errors.append(f"match: {key[0]} {key[1]} указан у узлов {owner[key]} и {n['name']} — "
                                  f"у сервера одно место в seed")
            owner.setdefault(key, n["name"])


def _host_offset(ip: str, net: ipaddress.IPv4Network) -> int:
    return int(ipaddress.ip_address(ip)) - int(net.network_address)


def _same_offset(ip: str, src: ipaddress.IPv4Network, dst: ipaddress.IPv4Network) -> str:
    cand = dst.network_address + _host_offset(ip, src)
    if cand not in dst or cand in (dst.network_address, dst.broadcast_address):
        raise ValueError(f"нельзя вывести адрес для {ip} в сети {dst}")
    return str(cand)


def _resolve_networks(seed: dict, mgmt: dict, nodes: list[dict], ctx: _Ctx) -> dict:
    n_in = seed["network"]
    net: ipaddress.IPv4Network = mgmt["_net"]
    corosync = [{"cidr": str(ipaddress.ip_network(c["cidr"], strict=False))}
                for c in n_in.get("corosync") or []]
    links_nets = [net] + [ipaddress.ip_network(c["cidr"]) for c in corosync]
    for node in nodes:
        links = list(node.pop("links_in"))
        if not links:
            links = [node["ip"]]
            for extra in links_nets[1:]:
                try:
                    links.append(_same_offset(node["ip"], net, extra))
                except ValueError as exc:
                    ctx.errors.append(f"узел {node['name']}: {exc}")
        node["links"] = links

    def _net_or_mgmt(key: str) -> dict:
        v = n_in.get(key)
        if not v:
            return {"cidr": mgmt["cidr"], "vlan": None, "dedicated": False}
        return {"cidr": str(ipaddress.ip_network(v["cidr"], strict=False)), "vlan": v.get("vlan"),
                "dedicated": True}

    ceph_public = _net_or_mgmt("ceph_public")
    ceph_cluster = _net_or_mgmt("ceph_cluster") if n_in.get("ceph_cluster") else dict(ceph_public)
    pub_net = ipaddress.ip_network(ceph_public["cidr"])
    clu_net = ipaddress.ip_network(ceph_cluster["cidr"])
    for node in nodes:
        try:
            node["ceph_public_ip"] = node["ceph_public_ip"] or _same_offset(node["ip"], net, pub_net)
            node["ceph_cluster_ip"] = node["ceph_cluster_ip"] or _same_offset(node["ip"], net, clu_net)
        except ValueError as exc:
            ctx.errors.append(f"узел {node['name']}: {exc}")
    migration = n_in.get("migration")
    return {
        "management": {k: v for k, v in mgmt.items() if not k.startswith("_")},
        "corosync": corosync,
        "ceph_public": ceph_public,
        "ceph_cluster": ceph_cluster,
        "migration": ({"cidr": migration["cidr"], "type": migration.get("type", "secure")}
                      if migration else None),
        "manage": bool(n_in.get("manage", True)),
    }


def _resolve_guests_defaults(seed: dict, mgmt: dict, site: dict) -> dict:
    g = seed.get("guests") or {}
    return {
        "storage": g.get("storage", "auto"),
        "bridge": g.get("bridge", mgmt["bridge"]),
        "vlan": g.get("vlan", mgmt.get("vlan")),
        "vmid_base": g.get("vmid_base", 9000),
        "lxc_template": g.get("lxc_template", "auto"),
        "cloud_image": g.get("cloud_image", "auto"),
        "ha": g.get("ha", True),
        "gateway": mgmt["gateway"],
        "prefix": mgmt["prefix"],
        "searchdomain": site["domain"],
    }


RAID_MIN_DISKS = {"raid0": 1, "raid1": 2, "raid10": 4, "raidz-1": 3, "raidz-2": 4, "raidz-3": 5}
FIRST_DISK = {"DEVNAME": "/dev/*"}


def _check_disks(inst: dict, where: str, ctx: _Ctx) -> None:
    """The disk choice the PVE installer accepts (``proxmox-auto-install-assistant validate-answer``): ext4/xfs on one
    disk — the installer refuses a list of several; zfs/btrfs on disks named or filtered explicitly — never «every disk
    of the server» (the disks of Ceph among them); a RAID level with enough disks."""
    fs, dl, df = inst["filesystem"], inst["disk_list"], inst["disk_filter"]
    if dl and df:
        ctx.errors.append(f"{where}: либо disk_list, либо disk_filter")
    if fs in ("ext4", "xfs"):
        if len(dl) > 1:
            ctx.errors.append(f"{where}.disk_list: для {fs} — один диск (установщик EVI отклоняет список из "
                              f"нескольких); выбор по признаку — disk_filter, например модель загрузочного модуля")
        if not dl and not df:
            inst["disk_filter"] = dict(FIRST_DISK)
            ctx.warnings.append(f"{where}: диск установки не задан — установщик возьмёт первый диск сервера, а "
                                f"автопилот такой узел не ставит; задайте disk_filter (например "
                                f"{{ID_MODEL: \"*BOSS*\"}}) или disk_list")
        return
    raid = inst["zfs_raid"] if fs == "zfs" else inst["btrfs_raid"]
    if not dl and not df:
        ctx.errors.append(f"{where}: для {fs} задайте disk_list или disk_filter — иначе установщик взял бы все диски "
                          f"сервера, в том числе диски Ceph")
    elif dl and len(dl) < RAID_MIN_DISKS[raid]:
        ctx.errors.append(f"{where}.disk_list: {fs} {raid} — нужно дисков не меньше {RAID_MIN_DISKS[raid]}")
    elif dl and raid == "raid10" and len(dl) % 2:
        ctx.errors.append(f"{where}.disk_list: {fs} raid10 — чётное число дисков")


def _resolve_install(seed: dict, mgmt: dict, ctx: _Ctx) -> dict:
    i = seed.get("install") or {}
    net: ipaddress.IPv4Network = mgmt["_net"]
    out = {
        "filesystem": i.get("filesystem", "ext4"),
        "zfs_raid": i.get("zfs_raid", "raid1"),
        "btrfs_raid": i.get("btrfs_raid", "raid1"),
        "disk_list": list(i.get("disk_list") or []),
        "disk_filter": dict(i.get("disk_filter") or {}),
        "hdsize_gb": i.get("hdsize_gb"),
        "swap_gb": i.get("swap_gb"),
        "network": i.get("network", "dhcp"),
        "install_ip": i.get("install_ip", str(net.broadcast_address - 1)),
        "root_password_hash": i.get("root_password_hash"),
        "ssh_authorized_keys": i.get("ssh_authorized_keys") or [],
        "serial_console": i.get("serial_console", True),
    }
    _check_disks(out, "install", ctx)
    return out


def _node_install(site: dict, site_disks: bool, own: dict, name: str, ctx: _Ctx) -> dict:
    """The installation of one server: the site's install.* with the server's own disks and file system
    (``nodes[].install``); disks named for the server replace the site's choice."""
    out = dict(site, disk_list=list(site["disk_list"]) if site_disks else [],
               disk_filter=dict(site["disk_filter"]) if site_disks else {})
    if "disk_list" in own or "disk_filter" in own:
        out["disk_list"], out["disk_filter"] = list(own.get("disk_list") or []), dict(own.get("disk_filter") or {})
    for k in ("filesystem", "zfs_raid", "btrfs_raid", "hdsize_gb", "swap_gb"):
        if k in own:
            out[k] = own[k]
    _check_disks(out, f"узел {name}: install", ctx)
    return out


# --- topology: sites, clusters, quorum, Ceph placement ----------------------
#
# Facts (Proxmox VE 9, checked 2026-11): corosync needs < 5 ms RTT between all nodes of a
# cluster; default corosync settings are tested up to ~24 nodes (beyond that Proxmox
# advises to split), 32 is the hard limit here. `pvecm qdevice setup` supports even node
# counts only (ffsplit, +1 vote); on odd counts it needs --force and switches to the
# "lms" algorithm (QDevice gets N-1 votes, discouraged) — so a QDevice is attached to
# even-sized clusters only and always adds exactly one vote.

DEFAULT_SITE = "main"
MAX_CLUSTER_NODES = 24     # default topology.max_cluster_nodes; warning above
HARD_CLUSTER_NODES = 32    # error above
LATENCY_MAX_MS = 5.0
CLUSTER_NAME_MAX = 15      # corosync cluster_name / `pvecm create` limit
PVE_API_PORT = 8006


def _ordered_nodes(nodes: list[dict]) -> list[dict]:
    """Inventory order: controller first, then seed order."""
    return sorted(nodes, key=lambda n: (not n["controller"], n["index"]))


def _resolve_sites(seed: dict, nodes: list[dict], ctx: _Ctx) -> list[dict]:
    """Physical sites; sets ``site``/``zone`` on every node."""
    sites: list[dict] = []
    declared: dict[str, bool] = {}  # site name -> the seed lists its zones
    for s in seed.get("sites") or [{"name": DEFAULT_SITE}]:
        name = s["name"]
        if name in declared:
            ctx.errors.append(f"sites: площадка {name} указана дважды")
            continue
        zones = list(s.get("zones") or [])
        for z in sorted({z for z in zones if zones.count(z) > 1}):
            ctx.errors.append(f"площадка {name}: зона {z} указана дважды")
        declared[name] = bool(zones)
        sites.append({"name": name, "title": s.get("title") or name, "zones": list(dict.fromkeys(zones)),
                      "nodes": []})
    by_name = {s["name"]: s for s in sites}
    for n_in, node in zip(seed["nodes"], nodes, strict=True):
        sname = n_in.get("site", sites[0]["name"])
        zone = n_in.get("zone")
        node["site"], node["zone"] = sname, zone
        s = by_name.get(sname)
        if s is None:
            ctx.errors.append(f"узел {node['name']}: неизвестная площадка {sname} (площадки: {', '.join(by_name)})")
        elif zone is not None and zone not in s["zones"]:
            if declared[sname]:
                ctx.errors.append(f"узел {node['name']}: зона {zone} не описана на площадке {sname} "
                                  f"(зоны: {', '.join(s['zones'])})")
            else:
                s["zones"].append(zone)  # the site lists no zones: take them from its nodes
    for s in sites:  # a zone is identified by site + zone: the same zone name may repeat on another site
        no_zone = [n["name"] for n in nodes if n["site"] == s["name"] and n["zone"] is None]
        if declared[s["name"]] and no_zone:
            ctx.warnings.append(f"площадка {s['name']} разделена на зоны ({', '.join(s['zones'])}), "
                                f"но у части узлов зона не указана: {', '.join(no_zone)}")
    for n in _ordered_nodes(nodes):
        if n["site"] in by_name:
            by_name[n["site"]]["nodes"].append(n["name"])
    return sites


def _auto_cluster_name(base: str, k: int) -> str:
    suffix = f"-{k}"
    return (base[: CLUSTER_NAME_MAX - len(suffix)].rstrip("-") or "c") + suffix


def _auto_split(ordered: list[dict], sites: list[dict], max_nodes: int, base: str) -> list[tuple[str, list[str]]]:
    """``ceil(n / max)`` clusters; nodes dealt round-robin site by site (controller's site and the
    controller first), so cluster sizes and every site's share differ by at most one."""
    k = -(-len(ordered) // max_nodes)
    if k <= 1:
        return [(base, [n["name"] for n in ordered])]
    first_site = ordered[0]["site"]  # the controller's
    site_order = [first_site] + [s["name"] for s in sites if s["name"] != first_site]
    deck = [n["name"] for s in site_order for n in ordered if n["site"] == s]
    buckets: list[list[str]] = [[] for _ in range(k)]
    for i, name in enumerate(deck):
        buckets[i % k].append(name)
    return [(_auto_cluster_name(base, j + 1), b) for j, b in enumerate(buckets)]


def _explicit_clusters(seed: dict, nodes: list[dict], declared: list[dict], ctx: _Ctx) -> list[tuple[str, list[str]]]:
    """``topology.clusters[].nodes`` and/or ``nodes[].cluster``: every node in exactly one cluster."""
    known = {n["name"] for n in nodes}
    members: dict[str, list[str]] = {}
    member_of: dict[str, str] = {}

    def put(node: str, cname: str, listed: bool) -> None:
        if node in member_of:
            if member_of[node] != cname:
                ctx.errors.append(f"узел {node} указан в двух кластерах: {member_of[node]} и {cname}")
            elif listed:
                ctx.errors.append(f"кластер {cname}: узел {node} указан дважды")
            return
        member_of[node] = cname
        members[cname].append(node)

    for c in declared:
        if c["name"] in members:
            ctx.errors.append(f"topology.clusters: кластер {c['name']} указан дважды")
            continue
        members[c["name"]] = []
        for node in c.get("nodes") or []:
            if node not in known:
                ctx.errors.append(f"topology.clusters[{c['name']}]: неизвестный узел {node}")
            else:
                put(node, c["name"], True)
    for n_in in seed["nodes"]:
        cname = n_in.get("cluster")
        if cname is None:
            continue
        if cname not in members:
            if declared:
                ctx.errors.append(f"узел {n_in['name']}: неизвестный кластер {cname} "
                                  f"(кластеры: {', '.join(c['name'] for c in declared)})")
                continue
            members[cname] = []  # clusters named by the nodes themselves, in order of appearance
        put(n_in["name"], cname, False)
    for n in nodes:
        if n["name"] not in member_of:
            ctx.errors.append(f"узел {n['name']} не входит ни в один кластер — укажите nodes[].cluster "
                              "или перечислите узел в topology.clusters[].nodes")
    for cname, names in members.items():
        if not names:
            ctx.errors.append(f"кластер {cname} не содержит узлов")
        elif len(names) > HARD_CLUSTER_NODES:
            ctx.errors.append(f"кластер {cname}: {len(names)} узлов — больше {HARD_CLUSTER_NODES} "
                              "(предел для одного кластера EVI)")
    return list(members.items())


def _quorum(by_site: dict[str, list[str]], qdevice: dict | None) -> dict:
    """corosync votequorum: one vote per node (+1 QDevice), quorum = votes // 2 + 1. A site loss
    takes its node votes; the QDevice is outside the sites."""
    site_votes = {s: len(v) for s, v in by_site.items()}
    votes = sum(site_votes.values()) + (1 if qdevice else 0)
    needed = votes // 2 + 1
    survives = {s: votes - sv >= needed for s, sv in site_votes.items()}
    return {"votes": votes, "needed": needed, "site_votes": site_votes, "survives_site_loss": survives,
            "survives_any_site_loss": bool(survives) and all(survives.values())}


def _resolve_topology(seed: dict, nodes: list[dict], sites: list[dict], cluster_in: dict, site: dict,
                      mgmt: dict, enabled: bool, ctx: _Ctx) -> dict:
    t = seed.get("topology") or {}
    max_nodes = t.get("max_cluster_nodes", MAX_CLUSTER_NODES)
    latency = float(t.get("latency_max_ms", LATENCY_MAX_MS))
    if latency > LATENCY_MAX_MS:
        ctx.warnings.append(f"topology.latency_max_ms = {latency:g} мс — больше {LATENCY_MAX_MS:g} мс: EVI "
                            f"требует RTT corosync меньше {LATENCY_MAX_MS:g} мс между узлами кластера")
    qdevice = {"host": t["qdevice"]["host"]} if t.get("qdevice") else None
    if qdevice:
        ip = ipaddress.ip_address(qdevice["host"])
        start = ipaddress.ip_address(mgmt["services_start"])
        if start <= ip < start + SLOT_SPAN:
            ctx.errors.append(f"topology.qdevice: {ip} попадает в служебный блок {mgmt['services_start']}–"
                              f"{mgmt['services_end']}")
        ctx.claim_ip(str(ip), "qdevice")
    ordered = _ordered_nodes(nodes)
    by_name = {n["name"]: n for n in nodes}
    rank = {n["name"]: i for i, n in enumerate(ordered)}
    base = cluster_in.get("name", site["name"][:CLUSTER_NAME_MAX])
    explicit = bool(t.get("clusters")) or any(n_in.get("cluster") for n_in in seed["nodes"])
    n_err = len(ctx.errors)
    if explicit:
        members = _explicit_clusters(seed, nodes, t.get("clusters") or [], ctx)
    else:
        members = _auto_split(ordered, sites, max_nodes, base)
    if len(ctx.errors) > n_err:
        return {}  # the caller raises SeedError
    controller = ordered[0]["name"]
    members.sort(key=lambda m: controller not in m[1])  # the controller's cluster first (stable)
    clusters = []
    for cname, names in members:
        cnodes = sorted(names, key=rank.__getitem__)  # inventory order: the controller / lowest index first
        head = cnodes[0]
        by_site = {s["name"]: [x for x in cnodes if by_name[x]["site"] == s["name"]] for s in sites}
        cq = qdevice if qdevice and len(cnodes) % 2 == 0 else None
        for x in cnodes:
            by_name[x]["cluster"] = cname
        clusters.append({
            "name": cname,
            "nodes": cnodes,
            "head": head,
            "sites": {s: v for s, v in by_site.items() if v},
            "qdevice": dict(cq) if cq else None,
            "quorum": _quorum({s: v for s, v in by_site.items() if v}, cq),
            "ceph": {},  # filled by _place_ceph
            "api": {"host": by_name[head]["ip"], "port": PVE_API_PORT},
        })
    n = len(nodes)
    profile = ("single" if n == 1 else "multi-cluster" if len(clusters) > 1
               else "two-node" if n == 2 else "cluster")
    if explicit and "name" in cluster_in and cluster_in["name"] != clusters[0]["name"]:
        ctx.warnings.append(f"components.cluster.name ({cluster_in['name']}) не используется: при явном "
                            f"распределении узлов первым кластером считается {clusters[0]['name']}")
    if enabled:
        if not explicit and len(clusters) > 1:
            ctx.warnings.append(f"узлы распределены по {len(clusters)} кластерам автоматически — после "
                                "развёртывания закрепите распределение (nodes[].cluster): иначе добавление "
                                "узлов в seed изменит состав кластеров")
        for c in clusters:
            _quorum_warnings(c, qdevice, ctx)
    return {
        "max_cluster_nodes": max_nodes,
        "latency_max_ms": latency,
        "auto_split": not explicit,
        "profile": profile,
        "qdevice": qdevice,
        "clusters": clusters,
    }


def _quorum_warnings(c: dict, qdevice: dict | None, ctx: _Ctx) -> None:
    name, n, q = c["name"], len(c["nodes"]), c["quorum"]
    if n > MAX_CLUSTER_NODES:
        ctx.warnings.append(f"кластер {name}: {n} узлов — больше {MAX_CLUSTER_NODES}; corosync с настройками "
                            f"по умолчанию проверен примерно до {MAX_CLUSTER_NODES} узлов, EVI рекомендует "
                            "разделить кластер")
    if qdevice and not c["qdevice"]:
        ctx.warnings.append(f"кластер {name}: нечётное число узлов ({n}) — QDevice {qdevice['host']} для него "
                            "не настраивается: EVI поддерживает QDevice только при чётном числе узлов")
    if n == 2 and not c["qdevice"]:
        ctx.warnings.append(f"кластер {name} из 2 узлов не имеет кворума при отказе одного узла — "
                            "добавьте QDevice (topology.qdevice) или третий узел")
        return
    if len(c["sites"]) < 2:
        return
    lost = [s for s, ok in q["survives_site_loss"].items() if not ok]
    if len(c["sites"]) == 2 and not c["qdevice"]:
        hint = ("сделайте число узлов чётным, чтобы подключить QDevice" if qdevice
                else "разместите QDevice (topology.qdevice) на третьей площадке")
        where = f"любой из площадок ({', '.join(lost)})" if len(lost) > 1 else f"площадки {lost[0]}"
        ctx.warnings.append(f"кластер {name} размещён на 2 площадках без QDevice: при отказе {where} кворум "
                            f"будет потерян — {hint}")
        return
    for s in lost:
        ctx.warnings.append(f"кластер {name}: площадка {s} держит {q['site_votes'][s]} из {q['votes']} голосов "
                            "(≥ 50 %) — её отказ остановит кластер; распределите узлы между площадками "
                            "равномернее")


def _site_mons(by_site: dict[str, list[str]], n: int) -> set[str]:
    """MONs of a multi-site cluster: one per site; 2+2+1 over 3 sites from 5 nodes on (largest sites
    first, only when both get two nodes); over 2 sites 2+1 (site loss is not covered anyway)."""
    largest = sorted(by_site, key=lambda s: -len(by_site[s]))  # stable: declaration order on ties
    per = dict.fromkeys(by_site, 1)
    if len(by_site) == 3 and n >= 5 and len(by_site[largest[1]]) >= 2:
        per[largest[0]] = per[largest[1]] = 2
    elif len(by_site) == 2:
        per[largest[0]], per[largest[1]] = (2, 1) if n >= 3 else (1, 0)
    return {x for s, names in by_site.items() for x in names[: per[s]]}


def _place_ceph(c: dict, topology: dict, nodes: list[dict], ctx: _Ctx) -> None:
    """Per-cluster Ceph placement (one Ceph cluster per PVE cluster) into ``clusters[].ceph``."""
    enabled = bool(c.get("enabled", False))
    known = {n["name"] for n in nodes}
    for key in ("mons", "mds"):
        for m in c.get(key) or []:
            if m not in known:
                ctx.errors.append(f"ceph.{key}: неизвестный узел {m}")
    index = {n["name"]: n["index"] for n in nodes}
    multi = len(topology["clusters"]) > 1
    for cl in topology["clusters"]:
        cl["ceph"] = _ceph_for(cl, c, index, enabled, multi, ctx)


def _ceph_for(cl: dict, c: dict, index: dict[str, int], enabled: bool, multi: bool, ctx: _Ctx) -> dict:
    name = cl["name"]
    where = f"кластер {name}: " if multi else ""
    names = sorted(cl["nodes"], key=index.__getitem__)  # seed order (as before stage 1)
    by_site = {s: sorted(v, key=index.__getitem__) for s, v in cl["sites"].items()}
    n, n_sites = len(names), len(by_site)
    cephfs = bool((c.get("cephfs") or {}).get("enabled", True))
    if n_sites >= 3:
        fd, size, min_size = "datacenter", 3, 2  # one replica per site
    elif n >= 3:
        fd, size, min_size = "host", 3, 2
    elif n == 2:
        fd, size, min_size = "host", 2, 1
    else:
        fd, size, min_size = "osd", 1, 1
    if n_sites >= 2:
        chosen = _site_mons(by_site, n)
        auto_mons = [x for x in names if x in chosen]
    else:
        auto_mons = names[: min(3, n) if n != 2 else 1]
    # explicit components.ceph.mons / mds: each cluster takes the listed nodes that belong to it
    explicit_mons = [m for m in c.get("mons") or [] if m in cl["nodes"]]
    if c.get("mons") and not explicit_mons and enabled and multi:
        ctx.errors.append(f"ceph.mons: в кластере {name} нет ни одного монитора из списка — добавьте узлы этого "
                          "кластера")
    mons = explicit_mons or auto_mons
    if n_sites >= 2:  # one MDS per site (on its first MON): CephFS keeps a standby on every site
        first_mon = {next((m for m in mons if m in v), None) for v in by_site.values()}
        auto_mds = [x for x in names if x in first_mon] if cephfs else []
    else:
        auto_mds = mons[:2] if cephfs else []
    explicit_mds = [m for m in c.get("mds") or [] if m in cl["nodes"]]
    if c.get("mds") and not explicit_mds and enabled and cephfs and multi:
        ctx.errors.append(f"ceph.mds: в кластере {name} нет ни одного MDS из списка — добавьте узлы этого кластера")
    mds = explicit_mds or auto_mds
    pools = []
    for p in c.get("pools") or [{"name": "vm"}]:
        psize = p.get("size", size)
        pmin = p.get("min_size", min(min_size, psize))
        if enabled and fd == "host" and psize > n:
            ctx.errors.append(f"{where}ceph pool {p['name']}: size={psize} больше числа узлов ({n})")
        if enabled and fd == "datacenter" and psize > n_sites:
            ctx.errors.append(f"{where}ceph pool {p['name']}: size={psize} больше числа площадок ({n_sites}) — при "
                              "домене отказа datacenter каждая копия хранится на своей площадке")
        pools.append({
            "name": p["name"],
            "size": psize,
            "min_size": pmin,
            "application": p.get("application", "rbd"),
            "device_class": p.get("device_class"),
            "storage_id": p.get("storage_id", f"ceph-{p['name']}"),
            "content": p.get("content", ["images", "rootdir"]),
            "target_size_ratio": p.get("target_size_ratio"),
        })
    if enabled:
        if n == 2:
            ctx.warnings.append(f"{where}Ceph на 2 узлах: size=2/min_size=1 — риск потери данных, только для стенда")
        elif n == 1:
            ctx.warnings.append(f"{where}Ceph на 1 узле: size=1, домен отказа osd — только для стенда")
        if n_sites == 2:
            ctx.warnings.append(f"Ceph в кластере {name}: 2 площадки — домен отказа host, отказ площадки не "
                                "покрывается (stretch-режим Ceph не поддерживается)")
        if n_sites >= 3:
            need = len(mons) // 2 + 1
            lost = [s for s, v in by_site.items() if len(mons) - len(set(mons) & set(v)) < need]
            if lost:
                ctx.warnings.append(f"Ceph в кластере {name}: мониторы {', '.join(mons)} — отказ площадки "
                                    f"{', '.join(lost)} лишит Ceph кворума мониторов")
    return {"mons": mons, "mgrs": list(mons), "mds": mds, "failure_domain": fd,
            "pool_size": size, "pool_min_size": min_size, "pools": pools}


CEPH_DB_SIZE_PERCENT = 2      # block.db per HDD OSD, % of the HDD (RBD workloads; 4 for object storage)
CEPH_MEMORY_FRACTION = 0.25   # share of node RAM all OSDs of a node may use together


def _resolve_ceph(c: dict, first: dict, network: dict, site: dict, ctx: _Ctx | None = None) -> dict:
    """``components.ceph``: common settings; placement and pool sizes are those of the first cluster
    (legacy keys for roles written before stage 1). Stage 2 profile keys (docs/STAGE2.md §2, §5):
    ``osd.db_wal``, ``osd.db_size_percent``, ``memory_fraction`` and ``pools_by_class`` — the effective
    value: ``auto`` only without explicit pools (``pools_explicit`` tells the role which case it is)."""
    fs = c.get("cephfs") or {}
    osd = c.get("osd") or {}
    explicit_pools = bool(c.get("pools"))
    by_class = c.get("pools_by_class", "auto")
    if by_class == "auto" and explicit_pools and "pools_by_class" in c and ctx is not None and c.get("enabled"):
        ctx.warnings.append("ceph.pools_by_class: auto не применяется — пулы заданы явно (components.ceph.pools); "
                            "для пулов по классам дисков укажите device_class у пулов")
    return {
        "enabled": bool(c.get("enabled", False)),
        "version": c.get("version", DEFAULT_VERSIONS["ceph"]),
        "repository": site["repository"],
        "mons": list(first["mons"]),
        "mgrs": list(first["mgrs"]),
        "mds": list(first["mds"]),
        "osd": {
            "devices": osd.get("devices", "auto"),
            "min_size_gb": osd.get("min_size_gb", 50),
            "device_class": osd.get("device_class", "auto"),
            "include_rotational": osd.get("include_rotational", True),
            "db_device": osd.get("db_device"),
            "encrypted": osd.get("encrypted", False),
            "db_wal": osd.get("db_wal", "auto"),
            "db_size_percent": osd.get("db_size_percent", CEPH_DB_SIZE_PERCENT),
        },
        "memory_fraction": c.get("memory_fraction", CEPH_MEMORY_FRACTION),
        "pools": copy.deepcopy(first["pools"]),
        "pools_by_class": "auto" if by_class == "auto" and not explicit_pools else "off",
        "pools_explicit": explicit_pools,
        "cephfs": {
            "enabled": bool(fs.get("enabled", True)),
            "name": fs.get("name", "cephfs"),
            "storage_id": fs.get("storage_id", "cephfs"),
        },
        "failure_domain": first["failure_domain"],
        "public_network": network["ceph_public"]["cidr"],
        "cluster_network": network["ceph_cluster"]["cidr"],
    }


POOL_QUOTA_KEYS = ("vcpus", "memory_gib", "disk_gib", "guests")
POOL_PRIORITY = {"low": 50, "normal": 100, "high": 200}     # cpuunits (the CPU weight of cgroup v2; EVI's default 100)


def _resolve_resource_pools(seed: dict, topology: dict, ctx: _Ctx) -> list[dict]:
    """Resource pools (docs/STAGE14.md §2): the cluster filled in, parents defined, a quota not above the parent's."""
    clusters = [c["name"] for c in topology["clusters"]]
    out: list[dict] = []
    by_key: dict[tuple[str, str], dict] = {}
    for p in seed.get("resource_pools") or []:
        name = p["name"]
        where = f"пул ресурсов {name}"
        cname = p.get("cluster")
        if cname is None:
            if len(clusters) > 1:
                ctx.errors.append(f"{where}: укажите cluster — кластеров несколько ({', '.join(clusters)})")
                continue
            cname = clusters[0]
        elif cname not in clusters:
            ctx.errors.append(f"{where}: неизвестный кластер {cname} (кластеры: {', '.join(clusters)})")
            continue
        if (cname, name.casefold()) in {(c, n.casefold()) for c, n in by_key}:
            ctx.errors.append(f"{where} указан дважды в кластере {cname}")
            continue
        prio = p.get("priority")
        entry = {"name": name, "cluster": cname, "title": p.get("title", ""),
                 "priority": prio, "cpuunits": POOL_PRIORITY.get(prio, prio) if prio is not None else None,
                 "quota": {k: int(v) for k, v in (p.get("quota") or {}).items() if k in POOL_QUOTA_KEYS},
                 "alert_pct": int(p.get("alert_pct", 90)),
                 "parent": name.rsplit("/", 1)[0] if "/" in name else None}
        by_key[(cname, name)] = entry
        out.append(entry)
    for e in out:
        if e["parent"] is None:
            continue
        parent = by_key.get((e["cluster"], e["parent"]))
        if parent is None:
            ctx.errors.append(f"пул ресурсов {e['name']}: в кластере {e['cluster']} нет пула {e['parent']} — "
                              "сначала опишите его")
            continue
        for k, v in e["quota"].items():
            # the nearest pool above with a quota of this resource (review 1.14.0: a pool between them without one
            # let a sub-pool's quota stand above its grandparent's)
            up = parent
            while up is not None and k not in up["quota"]:
                up = by_key.get((e["cluster"], up["parent"])) if up["parent"] else None
            if up is not None and v > up["quota"][k]:
                ctx.errors.append(f"пул ресурсов {e['name']}: квота {k} = {v} больше, чем у пула {up['name']} "
                                  f"({up['quota'][k]})")
    return out


def _resolve_folders(seed: dict, ctx: _Ctx) -> list[dict]:
    """The folder tree (docs/STAGE14.md §4.1): unique ids, parents defined, no cycles, unique names in a folder."""
    raw = seed.get("folders") or []
    ids = [f["id"] for f in raw]
    for i in sorted({i for i in ids if ids.count(i) > 1}):
        ctx.errors.append(f"папка с id {i} указана дважды")
    known = {f["id"]: f for f in raw}
    out: list[dict] = []
    names: set[tuple[int | None, str]] = set()
    for f in raw:
        parent = f.get("parent")
        where = f"папка «{f['name']}» (id {f['id']})"
        if parent is not None and parent not in known:
            ctx.errors.append(f"{where}: нет родительской папки с id {parent}")
        seen, cur = {f["id"]}, parent
        while cur is not None and cur in known:
            if cur in seen:
                ctx.errors.append(f"{where}: папка оказывается внутри самой себя")
                break
            seen.add(cur)
            cur = known[cur].get("parent")
        if len(seen) > 8:
            ctx.errors.append(f"{where}: вложенность больше 8 уровней")
        key = (parent, f["name"].strip().casefold())
        if not f["name"].strip():
            ctx.errors.append(f"{where}: пустое имя")
        elif key in names:
            ctx.errors.append(f"{where}: в этой папке уже есть папка с таким именем")
        names.add(key)
        out.append({"id": f["id"], "name": f["name"].strip(), "parent": parent})
    return out


AG_POLICIES_STRICT = ("pin_site", "pin_nodes", "spread_sites", "spread_zones")  # become node-affinity rules


def _resolve_availability_groups(seed: dict, topology: dict, sites: list[dict], nodes: list[dict],
                                 ctx: _Ctx) -> list[dict]:
    """Availability groups (become PVE 9 HA rules in Ozek): validation and defaults."""
    clusters = {c["name"]: c for c in topology["clusters"]}
    site_names = {s["name"] for s in sites}
    zone_of = {n["name"]: (n["site"], n["zone"]) if n["zone"] else None for n in nodes}  # site + zone
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for g in seed.get("availability_groups") or []:
        name, policy = g["name"], g["policy"]
        where = f"группа доступности {name}"
        cname = g.get("cluster")
        if cname is None:
            if len(clusters) > 1:
                ctx.errors.append(f"{where}: укажите cluster — кластеров несколько ({', '.join(clusters)})")
                continue
            cname = topology["clusters"][0]["name"]
        elif cname not in clusters:
            ctx.errors.append(f"{where}: неизвестный кластер {cname} (кластеры: {', '.join(clusters)})")
            continue
        if (cname, name) in seen:
            ctx.errors.append(f"{where} указана дважды в кластере {cname}")
        seen.add((cname, name))
        cl = clusters[cname]
        members = g.get("members") or {}
        tags = list(dict.fromkeys(members.get("tags") or []))
        vmids = list(dict.fromkeys(members.get("vmids") or []))
        if not tags and not vmids:
            ctx.errors.append(f"{where}: в members укажите tags или vmids")
        gsite, gnodes, strict = g.get("site"), list(g.get("nodes") or []), bool(g.get("strict", False))
        if gsite is not None and policy != "pin_site":
            ctx.errors.append(f"{where}: site задаётся только для policy: pin_site")
        if gnodes and policy != "pin_nodes":
            ctx.errors.append(f"{where}: nodes задаются только для policy: pin_nodes")
        if strict and policy not in AG_POLICIES_STRICT:
            ctx.errors.append(f"{where}: strict применяется только к политикам {', '.join(AG_POLICIES_STRICT)}")
        if policy == "pin_site":
            if gsite is None:
                ctx.errors.append(f"{where}: для policy: pin_site укажите site")
            elif gsite not in site_names:
                ctx.errors.append(f"{where}: неизвестная площадка {gsite}")
            elif gsite not in cl["sites"]:
                ctx.errors.append(f"{where}: в кластере {cname} нет узлов на площадке {gsite}")
            elif strict and len(cl["sites"][gsite]) == 1:
                ctx.warnings.append(f"{where}: strict: true оставляет единственный узел ({cl['sites'][gsite][0]}) — "
                                    "при его отказе участники не будут запущены на других узлах")
        elif policy == "pin_nodes":
            if not gnodes:
                ctx.errors.append(f"{where}: для policy: pin_nodes укажите nodes (по убыванию приоритета)")
            for x in sorted({x for x in gnodes if gnodes.count(x) > 1}):
                ctx.errors.append(f"{where}: узел {x} указан дважды")
            for x in dict.fromkeys(gnodes):
                if x not in zone_of:
                    ctx.errors.append(f"{where}: неизвестный узел {x}")
                elif x not in cl["nodes"]:
                    ctx.errors.append(f"{where}: узел {x} не входит в кластер {cname}")
            if strict and len(set(gnodes)) == 1:
                ctx.warnings.append(f"{where}: strict: true оставляет единственный узел ({gnodes[0]}) — "
                                    "при его отказе участники не будут запущены на других узлах")
        elif policy == "spread_sites" and len(cl["sites"]) < 2:
            ctx.errors.append(f"{where}: policy: spread_sites требует кластер на нескольких площадках, а {cname} "
                              f"размещён только на {', '.join(cl['sites'])}")
        elif policy == "spread_zones" and len({zone_of[x] for x in cl["nodes"] if zone_of[x]}) < 2:
            ctx.errors.append(f"{where}: policy: spread_zones требует, чтобы узлы кластера {cname} были не меньше "
                              "чем в двух зонах (sites[].zones, nodes[].zone)")
        out.append({
            "name": name,
            "cluster": cname,
            "members": {"tags": tags, "vmids": vmids},
            "policy": policy,
            "site": gsite if policy == "pin_site" else None,
            "nodes": list(dict.fromkeys(gnodes)) if policy == "pin_nodes" else [],
            "strict": strict,
            "state": g.get("state", "started"),
            "description": g.get("description", ""),
        })
    return out


# --- stage 2: SAN (shared LVM on LUNs, iSCSI, NVMe-oF) and node tuning ------------------------------------
#
# docs/STAGE2.md §2. Every LUN gets ``cluster`` and ``nodes``; WWIDs are normalized to the form multipath
# uses (``3`` + NAA hex for SCSI LUNs; ``eui.``/``uuid.``/``nvme.`` for NVMe namespaces).

SAN_MIN_PATHS = 2
ISCSI_PORT = 3260
NVMEOF_PORT = 4420
ALIAS_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
PVE_STORAGE_RE = re.compile(r"^[a-z][a-z0-9\-_.]*[a-z0-9]$", re.IGNORECASE)
VG_RE = re.compile(r"^[A-Za-z0-9_+][A-Za-z0-9_.+-]{0,126}$")
SECRET_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
CHAP_USER_RE = re.compile(r"^\S{1,255}$")
IQN_PREFIX_RE = re.compile(r"^iqn\.\d{4}-(0[1-9]|1[0-2])\.[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[a-z0-9][a-z0-9.:-]*)?$")
TARGET_RE = re.compile(r"^(iqn\.\d{4}-\d{2}\.[a-z0-9][a-z0-9.-]*(:\S+)?"
                       r"|eui\.[0-9a-f]{16}|naa\.[0-9a-f]{16}([0-9a-f]{16})?)$")
NQN_RE = re.compile(r"^nqn\.\d{4}-\d{2}\.[a-z0-9][a-z0-9.-]*(:\S+)?$")
NVME_DISCOVERY_NQN = "nqn.2014-08.org.nvmexpress.discovery"
FC_TRADDR_RE = re.compile(r"^nn-0x[0-9a-f]{16}:pn-0x[0-9a-f]{16}$")
HOST_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$", re.IGNORECASE)
TUNING_RULE_RE = re.compile(r"^TUN-[A-Z0-9]+(-[A-Z0-9]+)*$")
RESERVED_VGS = {"pve"}
LOCAL_STORAGES = {"local", "local-lvm", "local-zfs", "local-btrfs"}


def valid_address(text: str) -> bool:
    """An IP address, or a DNS name of a host: labels of 1–63 letters, digits and «-» (not at either end) and 253
    characters in all, the last label not all digits (``999.1.1.1`` is no address and no name). A name a resolver
    would choke on (an empty label: ``a..b``, a label of 64 characters) never reaches one."""
    t = str(text or "").strip()
    try:
        ipaddress.ip_address(t)
        return True
    except ValueError:
        pass
    return 0 < len(t) <= 253 and HOST_RE.fullmatch(t) is not None and not t.rsplit(".", 1)[-1].isdigit()


def _default_alias(storage_id: str) -> str:
    cand = re.sub(r"[^a-z0-9-]+", "-", storage_id.lower()).strip("-")
    if not cand or not cand[0].isalpha():
        cand = "lun-" + cand
    return cand[:31].rstrip("-")


def _portal(text: str) -> tuple[str, int] | None:
    """``10.0.0.1``, ``10.0.0.1:3261``, ``[fd00::1]:3260``, ``fd00::1``, ``san.example.kz:3260`` → (host, port)."""
    s = text.strip()
    host, port = s, ISCSI_PORT
    if s.startswith("["):
        m = re.fullmatch(r"^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?$", s)
        if not m:
            return None
        host, port = m.group(1), int(m.group(2) or ISCSI_PORT)
    elif s.count(":") == 1:
        host, _, p = s.partition(":")
        if not p.isdigit():
            return None
        port = int(p)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if ":" in host or not HOST_RE.fullmatch(host):
            return None
    if not 1 <= port <= 65535:
        return None
    return host, port


def _portal_text(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _reserved_secret(name: str) -> bool:
    from ..secrets import reserved
    return reserved(name)


def _target_nodes(where: str, wanted: list[str] | None, default: list[str], known: set[str], ctx: _Ctx) -> list[str]:
    if not wanted:
        return list(default)
    out = []
    for n in dict.fromkeys(wanted):
        if n not in known:
            ctx.errors.append(f"{where}: неизвестный узел {n}")
        else:
            out.append(n)
    return out


def _model_storage_ids(comps: dict) -> dict[str, str]:
    """PVE storage ids the model creates itself (a SAN storage must not reuse them) → owner text."""
    out = {s: "встроенное хранилище EVI" for s in LOCAL_STORAGES}
    ceph = comps["ceph"]
    for p in ceph["pools"]:
        out[p["storage_id"]] = f"хранилище Ceph (пул {p['name']})"
    if ceph["cephfs"]["enabled"]:
        out[ceph["cephfs"]["storage_id"]] = "хранилище CephFS"
    if comps["pbs"]["enabled"]:
        out[comps["pbs"]["storage_id"]] = "хранилище EVI Backup Server"
    hs = comps.get("hoststore") or {}
    if hs.get("enabled"):
        out[hs["storage_id"]] = "хранилище HostStore"
    return out


HOSTSTORE_CATALOG = ((1, 2), (3, 2), (4, 2), (3, 3), (2, 4))
HOSTSTORE_LAB_DISKS = 6


def _hoststore_initial_ec(n: int) -> tuple[int, int]:
    """The widest catalog scheme for n HDDs (two disk failures survived); the HostStore advisor may refine it on a
    new node (tulpar.hoststore.initial_ec — the same rule)."""
    return (4, 2) if n >= 6 else (3, 2) if n == 5 else (1, 2)


def _resolve_hoststore(c: dict, site: dict, nodes: list[dict], comps: dict, ctx: _Ctx) -> dict:
    """HostStore SDS on the disks of the nodes (HostStore ADR 0009): a local EVI storage, volumes over NBD."""
    enabled = bool(c.get("enabled", False))
    storage_id = c.get("storage_id", "hoststore")
    ec_text = c.get("ec", "auto")
    out: dict[str, Any] = {"enabled": enabled, "storage_id": storage_id, "ec": ec_text, "nodes": []}
    if not enabled:
        return out
    if site["arch"] != "amd64":
        ctx.errors.append("components.hoststore: HostStore SDS собран только для amd64 (статические бинарники "
                          "x86_64) — на arm64 компонент недоступен")
    taken = _model_storage_ids(dict(comps, hoststore={}))
    if storage_id in taken:
        what = taken[storage_id]
        ctx.errors.append(f"components.hoststore.storage_id: {storage_id} уже занят — {what}")
    explicit = None
    if ec_text != "auto":
        k, m = (int(x) for x in ec_text.split("+"))
        explicit = (k, m)
    by_name = {n["name"]: n for n in nodes}
    specs = c.get("nodes") or {}
    if not specs:
        ctx.errors.append("components.hoststore.nodes: укажите узлы и их диски (или lab: true для стенда)")
    ids: dict[int, str] = {}
    for name, spec in specs.items():
        where = f"components.hoststore.nodes.{name}"
        node = by_name.get(name)
        if node is None:
            ctx.errors.append(f"{where}: неизвестный узел {name} (узлы: {', '.join(sorted(by_name))})")
            continue
        lab = bool(spec.get("lab", False))
        log, hdd = spec.get("log"), list(spec.get("hdd") or [])
        if lab and (log or hdd):
            ctx.errors.append(f"{where}: lab: true — каталоги на системном диске, без дисков; уберите log и hdd "
                              f"или lab")
        if not lab:
            if not log or len(hdd) < 3:
                ctx.errors.append(f"{where}: нужны log (диск журнала, NVMe) и hdd (хотя бы 3 диска); для стенда без "
                                  f"дисков — lab: true")
            if log and log in hdd:
                ctx.errors.append(f"{where}: {log} указан и как журнал, и как HDD")
            bare = [d for d in [log, *hdd] if d and not d.startswith("/dev/disk/by-")]
            if bare:
                ctx.warnings.append(f"{where}: {', '.join(bare)} — имена /dev/sdX меняются между загрузками; "
                                    f"надёжнее /dev/disk/by-id/…")
        else:
            ctx.warnings.append(f"{where}: стенд (lab) — каталоги на системном диске, EC не защищает от отказа "
                                f"диска; не для продуктива")
        n_hdd = HOSTSTORE_LAB_DISKS if lab else len(hdd)
        ec = explicit or _hoststore_initial_ec(n_hdd)
        if explicit and sum(explicit) > n_hdd:
            ctx.errors.append(f"{where}: схема EC {ec_text} не помещается на {n_hdd} HDD (нужно {sum(explicit)}); "
                              f"для {n_hdd} дисков — {'+'.join(map(str, _hoststore_initial_ec(n_hdd)))} или ec: auto")
        hid = (int(hashlib.sha256(name.encode()).hexdigest()[:8], 16) % 1_000_000) + 1
        if hid in ids:
            ctx.errors.append(f"{where}: номер узла HostStore совпал с {ids[hid]} — переименуйте узел")
        ids[hid] = name
        out["nodes"].append({"name": name, "id": hid, "cluster": node.get("cluster"), "lab": lab,
                             "log": None if lab else log, "hdd": [] if lab else hdd, "ec": list(ec),
                             "ec_auto": explicit is None})
    return out


VM_STORAGE_TEXT = {"ceph": "Ceph (общее хранилище кластера)", "hoststore": "HostStore (диски самих узлов)",
                   "local": "локальные хранилища EVI узлов"}


def _resolve_vm_storage(comps: dict, groups: list[dict], drs: dict, vdi: dict, ctx: _Ctx) -> dict:
    """The storage of VM disks is one choice of the site (docs/STAGE10.md §4): Ceph, HostStore or neither (the
    local storages of EVI). Both at once are refused: services and templates would land on one or the other by
    chance, and HostStore's limits (a volume lives on its node: no live migration or HA between nodes, no
    snapshots or clones) would hit guests nobody meant to put there."""
    ceph, hs = comps["ceph"], comps.get("hoststore") or {}
    if ceph.get("enabled") and hs.get("enabled"):
        ctx.errors.append("Хранилище дисков ВМ — одно: включены и components.ceph, и components.hoststore. Выберите "
                          "Ceph (общее хранилище: живая миграция и HA между узлами) или HostStore (диски самих "
                          "узлов: том живёт на своём узле) и выключите другое")
    if ceph.get("enabled"):
        ids = [p["storage_id"] for p in ceph.get("pools") or [] if p.get("application", "rbd") == "rbd"]
        return {"sds": "ceph", "storage_id": ids[0] if ids else None, "shared": True,
                "text": VM_STORAGE_TEXT["ceph"]}
    if hs.get("enabled"):
        if groups:
            ctx.warnings.append("HostStore: том живёт на своём узле — группы доступности (HA) не перезапустят ВМ с "
                                "дисками на HostStore на другом узле; для них нужен Ceph")
        if any(e.get("enabled") and e.get("allow_local_disks") for e in (drs.get("clusters") or {}).values()):
            ctx.warnings.append("HostStore: DRS с allow_local_disks будет переносить ВМ с дисками на HostStore "
                                "копированием дисков между узлами — тома HostStore живут на своём узле; выключите "
                                "allow_local_disks")
        if any(p.get("type") == "automated" and p.get("clone", "linked") == "linked" for p in vdi.get("pools") or []):
            ctx.warnings.append("HostStore: снимков и клонов нет — шаблоны пулов VDI со связанными клонами держите на "
                                "хранилище с клонами (ZFS, LVM-thin), а на HostStore — только полные клоны "
                                "(clone: full, storage: " + str(hs["storage_id"]) + ")")
        return {"sds": "hoststore", "storage_id": hs["storage_id"], "shared": False,
                "text": VM_STORAGE_TEXT["hoststore"]}
    return {"sds": "local", "storage_id": None, "shared": False, "text": VM_STORAGE_TEXT["local"]}


def _resolve_storage(seed: dict, nodes: list[dict], topology: dict, comps: dict, ctx: _Ctx) -> dict:
    san = ext.module("tulpar.san")               # the SAN: a closed module (docs/STAGE17.md §4)
    st = seed.get("storage") or {}
    if san is None and st:
        ctx.warnings.append("storage: СХД (SAN) не входит в эту редакцию — раздел не применяется")
        st = {}
    is_nvme_wwid = getattr(san, "is_nvme_wwid", None)
    normalize_wwid = getattr(san, "normalize_wwid", None)
    san_in = st.get("san") or {}
    known = {n["name"] for n in nodes}
    clusters = {c["name"]: c for c in topology["clusters"]}
    all_nodes = [n["name"] for n in _ordered_nodes(nodes)]
    model_ids = _model_storage_ids(comps)
    seen: dict[str, dict[str, str]] = {"wwid": {}, "alias": {}, "vg": {}, "storage_id": {}}
    luns: list[dict] = []
    for i, lun in enumerate(san_in.get("luns") or []):
        where = f"storage.san.luns[{i}]"
        raw = str(lun["wwid"])
        wwid = normalize_wwid(raw)
        if wwid is None:
            ctx.errors.append(f"{where}: WWID «{raw}» не распознан — укажите его как в `multipath -ll` "
                              "(например 3600a098038314f6b5d5d4f6c46705a41) или /dev/disk/by-id/wwn-0x…")
            wwid = raw
        where = f"{where} ({wwid})"
        sid = str(lun["storage_id"])
        if not PVE_STORAGE_RE.fullmatch(sid):
            ctx.errors.append(f"{where}: storage_id «{sid}» — имя хранилища EVI: латиница, цифры, «-», «_», «.», "
                              "с буквы, не короче 2 символов")
        elif sid in model_ids:
            what = model_ids[sid]
            ctx.errors.append(f"{where}: storage_id {sid} уже занят — {what}")
        alias = lun.get("alias") or _default_alias(sid)
        if not ALIAS_RE.fullmatch(alias):
            ctx.errors.append(f"{where}: alias «{alias}» — латиница в нижнем регистре, цифры и «-», с буквы, "
                              "до 31 символа")
        elif alias == "boot":
            ctx.errors.append(f"{where}: alias boot зарезервирован для загрузочного LUN")
        vg = lun.get("vg") or "vg_" + re.sub(r"[^A-Za-z0-9_]+", "_", sid)
        if not VG_RE.fullmatch(vg) or vg in (".", ".."):
            ctx.errors.append(f"{where}: vg «{vg}» — недопустимое имя группы томов LVM")
        elif vg in RESERVED_VGS or vg.startswith("ceph-"):
            ctx.errors.append(f"{where}: vg {vg} — системная группа томов (EVI/Ceph), выберите другое имя")
        for key, val in (("wwid", wwid), ("alias", alias), ("vg", vg), ("storage_id", sid)):
            if val in seen[key]:
                ctx.errors.append(f"{where}: {key} {val} уже указан в {seen[key][val]}")
            seen[key].setdefault(val, f"storage.san.luns[{i}]")
        cname = lun.get("cluster")
        if cname is None:
            if len(clusters) > 1:
                ctx.errors.append(f"{where}: укажите cluster — кластеров несколько ({', '.join(clusters)})")
                continue
            cname = topology["clusters"][0]["name"]
        elif cname not in clusters:
            ctx.errors.append(f"{where}: неизвестный кластер {cname} (кластеры: {', '.join(clusters)})")
            continue
        members = clusters[cname]["nodes"]
        lun_nodes = _target_nodes(where, lun.get("nodes"), members, known, ctx)
        for n in lun_nodes:
            if n not in members:
                ctx.errors.append(f"{where}: узел {n} не входит в кластер {cname} — общий LVM доступен только "
                                  "узлам одного кластера")
        chain = bool(lun.get("snapshot_as_volume_chain", False))
        if chain:
            ctx.warnings.append(f"{where}: snapshot_as_volume_chain — предварительная функция EVI 9 (снимки как "
                                "цепочки томов qcow2); для продуктивной нагрузки не рекомендуется")
        luns.append({
            "wwid": wwid,
            "alias": alias,
            "vg": vg,
            "storage_id": sid,
            "create": bool(lun.get("create", False)),
            "cluster": cname,
            "nodes": [n for n in members if n in lun_nodes],  # cluster order
            "content": list(dict.fromkeys(lun.get("content") or ["images", "rootdir"])),
            "snapshot_as_volume_chain": chain,
            # SCSI LUNs (FC/iSCSI/SAS) go to dm-multipath; NVMe namespaces use native NVMe multipath (ANA)
            "dm_multipath": not is_nvme_wwid(wwid),
        })

    iscsi_in = st.get("iscsi") or {}
    prefix = iscsi_in.get("initiator_prefix")
    if prefix is not None:
        prefix = str(prefix).strip()
        if not IQN_PREFIX_RE.fullmatch(prefix):
            ctx.errors.append(f"storage.iscsi.initiator_prefix: «{prefix}» — ожидается iqn.ГГГГ-ММ.<обратный домен> "
                              "в нижнем регистре, например iqn.2026-01.kz.example")
        elif len(prefix) + 1 + max((len(x) for x in known), default=0) > 223:
            ctx.errors.append("storage.iscsi.initiator_prefix: IQN узла длиннее 223 символов")
    targets: list[dict] = []
    seen_portals: dict[tuple[str, str], tuple[str, set[str]]] = {}
    for i, t in enumerate(iscsi_in.get("targets") or []):
        where = f"storage.iscsi.targets[{i}]"
        iqn = t.get("target")
        if iqn is not None:
            iqn = str(iqn).strip()
            if iqn.lower().startswith("iqn."):
                iqn = iqn.lower()  # RFC 3720: IQNs are case-insensitive, normalized to lower case
            if not TARGET_RE.fullmatch(iqn):
                ctx.errors.append(f"{where}: target «{iqn}» — ожидается IQN (iqn.ГГГГ-ММ.домен:имя), eui.… или naa.…")
        portals: list[str] = []
        for p in t["portals"]:
            parsed = _portal(str(p))
            if parsed is None:
                ctx.errors.append(f"{where}: портал «{p}» — ожидается адрес IPv4/IPv6 или имя узла, порт "
                                  "необязателен (10.50.0.10:3260, [fd00::10]:3260)")
                continue
            text = _portal_text(*parsed)
            if text in portals:
                ctx.errors.append(f"{where}: портал {text} указан дважды")
                continue
            portals.append(text)
        chap = None
        if t.get("chap"):
            user, secret = str(t["chap"]["user"]), str(t["chap"]["secret"])
            if not CHAP_USER_RE.fullmatch(user):
                ctx.errors.append(f"{where}: chap.user не должен содержать пробелов")
            if not SECRET_NAME_RE.fullmatch(secret):
                ctx.errors.append(f"{where}: chap.secret «{secret}» — это имя секрета Tulpar (ключ в "
                                  "/etc/tulpar/secrets.json): латиница в нижнем регистре, цифры и «_», с буквы, "
                                  "до 64 символов; сам пароль в seed не пишется")
            elif _reserved_secret(secret):
                ctx.errors.append(f"{where}: chap.secret {secret} — служебный секрет Tulpar; заведите отдельный "
                                  "секрет (например iscsi_chap_san)")
            chap = {"user": user, "secret": secret}
        t_nodes = _target_nodes(where, t.get("nodes"), all_nodes, known, ctx)
        for text in portals:
            key = (iqn or "*", text)
            prev = seen_portals.get(key)
            if prev and prev[1] & set(t_nodes):
                ctx.errors.append(f"{where}: портал {text} цели {iqn or '(все цели)'} уже указан в {prev[0]} "
                                  "для тех же узлов")
            seen_portals.setdefault(key, (where, set(t_nodes)))
        targets.append({"portals": portals, "target": iqn, "chap": chap,
                        "nodes": [n for n in all_nodes if n in t_nodes]})

    nvme_in = st.get("nvmeof") or {}
    subsystems: list[dict] = []
    seen_nqn: dict[str, tuple[str, set[str]]] = {}
    for i, t in enumerate(nvme_in.get("targets") or []):
        where = f"storage.nvmeof.targets[{i}]"
        transport = t.get("transport", "tcp")
        nqn = str(t["subnqn"]).strip()
        if nqn == NVME_DISCOVERY_NQN or not NQN_RE.fullmatch(nqn.lower()):
            ctx.errors.append(f"{where}: subnqn «{nqn}» — ожидается NQN подсистемы (nqn.ГГГГ-ММ.домен:имя)")
        addresses: list[str] = []
        for a in t["addresses"]:
            a = str(a).strip()
            if transport == "fc":
                ok = bool(FC_TRADDR_RE.fullmatch(a.lower()))
                a = a.lower()
            else:
                try:
                    ipaddress.ip_address(a)
                    ok = True
                except ValueError:
                    ok = False
            if not ok:
                hint = "nn-0x<WWNN>:pn-0x<WWPN>" if transport == "fc" else "IPv4/IPv6-адрес"
                ctx.errors.append(f"{where}: адрес «{a}» — для транспорта {transport} ожидается {hint}")
            elif a in addresses:
                ctx.errors.append(f"{where}: адрес {a} указан дважды")
            else:
                addresses.append(a)
        if transport == "fc" and "port" in t:
            ctx.warnings.append(f"{where}: port не используется транспортом fc")
        t_nodes = _target_nodes(where, t.get("nodes"), all_nodes, known, ctx)
        prev = seen_nqn.get(nqn)
        if prev and prev[1] & set(t_nodes):
            ctx.errors.append(f"{where}: подсистема {nqn} уже описана в {prev[0]} для тех же узлов")
        seen_nqn.setdefault(nqn, (where, set(t_nodes)))
        subsystems.append({"transport": transport, "addresses": addresses,
                           "port": None if transport == "fc" else int(t.get("port", NVMEOF_PORT)),
                           "subnqn": nqn, "nodes": [n for n in all_nodes if n in t_nodes]})
    return {
        "san": {"boot_multipath": san_in.get("boot_multipath", "auto"),
                "min_paths": int(san_in.get("min_paths", SAN_MIN_PATHS)),
                "luns": luns},
        "iscsi": {"initiator_prefix": prefix, "targets": targets},
        "nvmeof": {"targets": subsystems},
    }


def _tuning_catalogue() -> set[str] | None:
    """Rule ids of ``tulpar.tuning.rules()`` when that module is available (validation of enable/disable)."""
    tuning_mod = ext.module("tulpar.tuning")    # the optimization of nodes: a closed module
    if tuning_mod is None:
        return None
    try:
        ids = set()
        for r in tuning_mod.rules():
            rid = r.get("id") if isinstance(r, dict) else getattr(r, "id", None)
            if rid:
                ids.add(str(rid))
        return ids or None
    except Exception:  # noqa: BLE001 - optional module of another engineer; never breaks seed resolution
        return None


def _resolve_tuning(seed: dict, ctx: _Ctx) -> dict:
    t = seed.get("tuning") or {}
    enable = list(dict.fromkeys(str(x) for x in t.get("enable") or []))
    disable = list(dict.fromkeys(str(x) for x in t.get("disable") or []))
    known = _tuning_catalogue() if (enable or disable) else None
    for key, ids in (("enable", enable), ("disable", disable)):
        for rid in ids:
            if not TUNING_RULE_RE.fullmatch(rid):
                ctx.errors.append(f"tuning.{key}: «{rid}» — идентификатор правила вида TUN-<ИМЯ> (например TUN-SWAP)")
            elif known is not None and rid not in known:
                ctx.errors.append(f"tuning.{key}: неизвестное правило {rid} (правила: {', '.join(sorted(known))})")
    for rid in sorted(set(enable) & set(disable)):
        ctx.errors.append(f"tuning: правило {rid} указано и в enable, и в disable")
    return {"profile": t.get("profile", "balanced"), "enable": enable, "disable": disable}


METRICS_DEFAULTS = {"retention_days": 31, "interval_s": 30, "queue_max_mb": 1024,
                    "data_dir": "/var/lib/victoria-metrics", "max_disk_pct": 60}


def _resolve_metrics(seed: dict, nodes: list[dict], topology: dict, ctx: _Ctx) -> dict:
    """``components.metrics`` (docs/STAGE6.md §1.2): the TSDB replicas — the controller and, with two replicas, a
    second node of the controller's cluster, on another site when there is one — and the settings of ``metrics``."""
    m = seed.get("metrics") or {}
    names = {n["name"] for n in nodes}
    ctrl = next(n for n in nodes if n["controller"])
    home = [n for n in nodes if n["cluster"] == topology["clusters"][0]["name"]]
    explicit = list(m.get("tsdb_nodes") or [])
    for t in explicit:
        if t not in names:
            ctx.errors.append(f"metrics.tsdb_nodes: узла «{t}» нет в nodes")
    if explicit:
        tsdb = explicit
    else:
        replicas = int(m.get("replicas") or (2 if len(home) >= 2 else 1))
        tsdb = [ctrl["name"]]
        if replicas == 2:
            others = [n for n in home if n["name"] != ctrl["name"]]
            # another site first (the data survive the loss of the controller's site), then any node of the cluster
            other_site = [n for n in others if n.get("site") != ctrl.get("site")]
            pick = (other_site or others)[:1]
            if not pick:
                ctx.warnings.append("metrics.replicas: 2 — в кластере контроллера один узел, реплика TSDB не создаётся")
            tsdb += [n["name"] for n in pick]
    out = {"enabled": True, "tsdb_nodes": tsdb}
    for k, v in METRICS_DEFAULTS.items():
        out[k] = m.get(k, v)
    return out


DRS_DEFAULTS: dict[str, Any] = {"enabled": True, "automation": "manual", "threshold": 3, "interval_min": 5,
                                "mode": "assigned",
                                "predictive": False, "allow_local_disks": False, "cpu_target_pct": 80,
                                "mem_target_pct": 90, "concurrency": {"cluster": 2, "node": 1}}
DRS_POLICY_KEYS = tuple(DRS_DEFAULTS)


PROVISION_PORTS_TAKEN = {22, 80, 443, 3128, 5480, 5900, 8006, 8007, 8089, 8427, 8428, 8429, 8443, 8444, 9100, 9283,
                         9342}
API_PORT = 8444                     # 1.24.0: the integration API (ozek-api) on the console's address
APPS_PORTS = range(8450, 8500)      # the console's web management of applications (its firewall rule 8450:8499)


def _resolve_api(a: dict, mgmt: dict, ctx: _Ctx) -> dict:
    """``api`` (docs/STAGE24.md): the port of the integration API and the networks it is open to — the management
    network unless the seed names others."""
    port = int(a.get("port", API_PORT))
    if port != API_PORT and port in PROVISION_PORTS_TAKEN:
        ctx.errors.append(f"api.port: порт {port} занят службой узла или консоли")
    elif port in APPS_PORTS:
        ctx.errors.append("api.port: порты 8450–8499 — веб-управление прикладным ПО в консоли, выберите другой")
    if "allow" in a and not a["allow"]:
        ctx.errors.append("api.allow: пустой список закрывает API — уберите ключ, чтобы взять сеть управления")
    allow = []
    for x in a.get("allow") or [mgmt.get("cidr")]:
        try:
            allow.append(str(ipaddress.ip_network(str(x), strict=False)))
        except ValueError:
            ctx.errors.append(f"api.allow: «{x}» — не сеть (CIDR) и не адрес")
    out = {"port": port, "allow": list(dict.fromkeys(allow))}
    if a.get("limits"):                          # 1.25.0: the applications' limits — absent: the API's own defaults
        out["limits"] = {k: int(v) for k, v in a["limits"].items()}
    return out


def _resolve_provision(p: dict, mgmt: dict, nodes: list[dict], ctx: _Ctx) -> dict:
    """``components.provision`` (docs/STAGE7.md): PXE mode and range, the HTTP port of the boot files, the image,
    the approval policy and the BMCs. The dhcp range must lie in the management network and hold no node, gateway
    or service address."""
    enabled = bool(p.get("enabled", False))
    mode = p.get("mode", "proxy")
    out = {"enabled": enabled, "mode": mode, "interface": p.get("interface") or mgmt.get("bridge") or "vmbr0",
           "range": list(p.get("range") or []), "http_port": int(p.get("http_port", 8090)),
           "image": p.get("image"), "approval": p.get("approval", "planned"),
           # CORE-03: the join waits for a person who compared the server's SSH key with its own screen
           "confirm_host_key": bool(p.get("confirm_host_key", True)),
           "bmc": [dict(b, insecure=bool(b.get("insecure", False))) for b in p.get("bmc") or []]}
    if out["http_port"] in PROVISION_PORTS_TAKEN:
        ctx.errors.append(f"components.provision.http_port: порт {out['http_port']} занят службой узла")
    if mode == "dhcp":
        if len(out["range"]) != 2:
            ctx.errors.append("components.provision.range: для mode: dhcp укажите первый и последний адрес")
        else:
            net = mgmt["_net"]
            a, b = (ipaddress.ip_address(x) for x in out["range"])
            if a not in net or b not in net:
                ctx.errors.append(f"components.provision.range: {a}–{b} вне сети управления {net}")
            elif a > b:
                ctx.errors.append("components.provision.range: первый адрес больше последнего")
            else:
                taken = [f"{n['name']} ({n['ip']})" for n in nodes if a <= ipaddress.ip_address(n["ip"]) <= b]
                if a <= ipaddress.ip_address(mgmt["gateway"]) <= b:
                    taken.append(f"шлюз ({mgmt['gateway']})")
                ss, se = ipaddress.ip_address(mgmt["services_start"]), ipaddress.ip_address(mgmt["services_end"])
                if a <= se and ss <= b:
                    taken.append(f"служебные адреса {ss}–{se}")
                if taken:
                    listed = ", ".join(taken)
                    ctx.errors.append(f"components.provision.range {a}–{b} пересекает занятые адреса: {listed}")
    names = {n["name"] for n in nodes}
    seen = set()
    for b in out["bmc"]:
        a = str(b["address"]).strip()
        host = a[1:].partition("]")[0] if a.startswith("[") else a.partition(":")[0] if a.count(":") == 1 else a
        if not valid_address(host):
            ctx.errors.append(f"components.provision.bmc: адрес «{a[:60]}» — не IP-адрес и не имя узла (метки из "
                              "букв, цифр и «-» длиной 1–63 символа, без пустых)")
        if b["address"] in seen:
            ctx.errors.append(f"components.provision.bmc: BMC {b['address']} указан дважды")
        seen.add(b["address"])
        if b.get("node") and b["node"] not in names:
            ctx.errors.append(f"components.provision.bmc {b['address']}: узла {b['node']} нет в seed")
    out["autopilot"] = _resolve_autopilot(p.get("autopilot") or {}, enabled, ctx)
    return out


def _resolve_autopilot(a: dict, provision_on: bool, ctx: _Ctx) -> dict:
    """``components.provision.autopilot`` (docs/STAGE15.md §4): the policy with its defaults. A component of firmware
    named twice and a BIOS profile with nothing in it are errors of the seed; the autopilot on with provisioning off
    — a warning (no server is ever discovered)."""
    autopilot = ext.module("tulpar.autopilot")   # the autopilot of servers: a closed module
    REQUIRE = autopilot.REQUIRE if autopilot is not None else {}  # noqa: N806 - the module's name
    where = "components.provision.autopilot"
    bios = a.get("bios")
    if isinstance(bios, str):
        bios = {"profile": bios, "attributes": {}}
    elif isinstance(bios, dict):
        bios = {"profile": bios.get("profile"), "attributes": dict(bios.get("attributes") or {})}
        if not bios["profile"] and not bios["attributes"]:
            ctx.errors.append(f"{where}.bios: укажите profile: virtualization или настройки в attributes")
    out = {"enabled": bool(a.get("enabled", False)), "parallel": int(a.get("parallel", 4)),
           "require": {**REQUIRE, **(a.get("require") or {})},
           "firmware": [{"component": str(f["component"]).strip(), "min": str(f["min"]),
                         "level": f.get("level", "fail")} for f in a.get("firmware") or []],
           "bios": bios, "burnin_minutes": int(a.get("burnin_minutes", 30))}
    seen: set[str] = set()
    for f in out["firmware"]:
        key = f["component"].lower()
        if key in seen:
            ctx.errors.append(f"{where}.firmware: «{f['component']}» указан дважды")
        seen.add(key)
    if out["enabled"] and not provision_on:
        ctx.warnings.append(f"{where}.enabled: автопилот работает при components.provision.enabled: true — сейчас "
                            "серверы не обнаруживаются")
    return out


def _resolve_drs(seed: dict, nodes: list[dict], topology: dict, ctx: _Ctx) -> dict:
    """``drs`` (docs/STAGE6.md §7): the settings of every cluster (site defaults + per-cluster overrides), the
    rules (checked against the clusters and their nodes) and per-guest exclusions."""
    d = seed.get("drs") or {}
    base = {k: d.get(k, v) for k, v in DRS_DEFAULTS.items()}
    base["concurrency"] = {**DRS_DEFAULTS["concurrency"], **(d.get("concurrency") or {})}
    clusters = {c["name"]: c for c in topology["clusters"]}
    per = d.get("clusters") or {}
    for name in per:
        if name not in clusters:
            ctx.errors.append(f"drs.clusters: кластера «{name}» нет в topology")
    eff = {}
    for name in clusters:
        o = per.get(name) or {}
        e = {k: o.get(k, base[k]) for k in DRS_POLICY_KEYS}
        e["concurrency"] = {**base["concurrency"], **(o.get("concurrency") or {})}
        eff[name] = e
    rules, seen = [], set()
    for r in d.get("rules") or []:
        c = clusters.get(r["cluster"])
        where = f"drs.rules «{r['name']}»"
        if c is None:
            ctx.errors.append(f"{where}: кластера «{r['cluster']}» нет в topology")
            continue
        if (r["cluster"], r["name"]) in seen:
            ctx.errors.append(f"{where}: имя правила повторяется в кластере «{r['cluster']}»")
        seen.add((r["cluster"], r["name"]))
        extra = [n for n in r.get("nodes") or [] if n not in c["nodes"]]
        if extra:
            ctx.errors.append(f"{where}: узлы {', '.join(extra)} не входят в кластер «{r['cluster']}»")
        if r["type"] == "node" and not r.get("nodes"):
            ctx.errors.append(f"{where}: для правила «ВМ — узлы» нужен список nodes")
        if r["type"] in ("together", "apart") and len(r["guests"]) < 2:
            ctx.errors.append(f"{where}: в правиле «{r['type']}» нужно не меньше двух ВМ")
        rules.append({"name": r["name"], "cluster": r["cluster"], "type": r["type"], "guests": list(r["guests"]),
                      "nodes": list(r.get("nodes") or []), "policy": r.get("policy", "must"),
                      "negative": bool(r.get("negative", False)), "enabled": bool(r.get("enabled", True)),
                      "comment": r.get("comment", "")})
    for name, c in clusters.items():
        ctx.errors.extend(_drs_rule_conflicts([r for r in rules if r["cluster"] == name], list(c["nodes"])))
    overrides = [{"cluster": o["cluster"], "vmid": int(o["vmid"]), "enabled": bool(o.get("enabled", False))}
                 for o in d.get("overrides") or []]
    return {**base, "exclude_tag": d.get("exclude_tag", "drs-off"), "clusters": eff, "rules": rules,
            "overrides": overrides}


VDI_PORTAL_DEFAULTS: dict[str, Any] = {"title": "Рабочие места", "providers": ["local"], "session_hours": 10,
                                       "html5": True, "lockout_fails": 5, "lockout_min": 15}
VDI_CLIENTS_DEFAULTS: dict[str, Any] = {"enabled": True, "require_device": True, "browser": True,
                                        "enrollment_ttl_h": 24, "heartbeat_s": 60, "default_policy": "standard"}
# what a managed VDI client does (ozek.vdi.clients.POLICY_DEFAULTS mirrors it for old models)
VDI_CLIENT_POLICY_DEFAULTS: dict[str, Any] = {"autoconnect": "", "protocols": ["spice", "rdp"], "usb": False,
                                              "clipboard": True, "audio": True, "fullscreen": True, "multimon": False,
                                              "idle_logout_min": 15, "on_disconnect": "menu", "rdp_cert": "ignore",
                                              "keyboard": "us,ru"}
VDI_GATEWAY_DEFAULTS: dict[str, Any] = {"enabled": False, "address": None, "port": 3129}
VDI_RDP_GATEWAY_DEFAULTS: dict[str, Any] = {"enabled": False, "address": None, "port": 3389, "probe_min": 5}
VDI_STATION_DEFAULTS: dict[str, Any] = {"assignment": "floating", "port": 3389, "sso": True, "enabled": True}
VDI_WAKE_DEFAULTS: dict[str, Any] = {"port": 9, "wait_s": 90}
# a station never is the console's own host: «any address» and loopback in every spelling
VDI_LOCAL_ADDRESSES = frozenset({"localhost", "::1", "::", "0.0.0.0"})  # noqa: S104  # nosec B104 - compared, never bound
VDI_POLICY_DEFAULTS: dict[str, Any] = {"reserve_min": 10, "logoff_grace_s": 120, "logoff_after_disconnect_min": 60,
                                       "interval_s": 20, "concurrency": 4, "ready_wait_min": 15}
# ports of the controller's own services: the SPICE gateway must not take them
VDI_PORTS_TAKEN = PROVISION_PORTS_TAKEN | {8090}


def _resolve_vdi(seed: dict, topology: dict, ctx: _Ctx) -> dict:
    """``vdi`` (docs/STAGE8.md): pools of desktops, RDS farms, published applications and entitlements, with every
    default filled in, checked against the clusters, their nodes and each other («защита от ошибочных действий»): a
    pool that could never work (no template, a range that collides with another pool or with service guests, refresh of
    a persistent desktop, an application on a farm that does not exist) is an error of the seed, not of the night
    shift."""
    v = seed.get("vdi") or {}
    clusters = {c["name"]: c for c in topology["clusters"]}
    out: dict[str, Any] = {
        "enabled": bool(v.get("enabled", False)),
        "portal": {**VDI_PORTAL_DEFAULTS, **(v.get("portal") or {})},
        "gateway": {**VDI_GATEWAY_DEFAULTS, **(v.get("gateway") or {})},
        "policies": {**VDI_POLICY_DEFAULTS, **(v.get("policies") or {})},
        "rdp_gateway": {**VDI_RDP_GATEWAY_DEFAULTS, **(v.get("rdp_gateway") or {})},
        "pools": [], "farms": [], "apps": [], "stations": [], "entitlements": []}
    gw = out["gateway"]
    if gw["enabled"] and not gw.get("address"):
        ctx.errors.append("vdi.gateway: для шлюза укажите address — имя или адрес, по которому клиенты SPICE "
                          "достают до консоли снаружи")
    if gw["enabled"] and int(gw["port"]) in VDI_PORTS_TAKEN:
        ctx.errors.append(f"vdi.gateway.port: порт {gw['port']} занят службой контроллера")
    if not out["portal"]["providers"]:
        ctx.errors.append("vdi.portal.providers: пусто — на портал никто не сможет войти (local — учётные записи "
                          "EVI, иначе id каталога LDAP/AD консоли)")
    # the console's pages own these words (/vdi/pools/new, /vdi/stations/probe): an object of that name has no page
    names: dict[str, str] = {w: "слово зарезервировано консолью" for w in ("new", "probe")}
    ranges: list[tuple[int, int, str]] = []
    taken: dict[int, str] = {}                      # VMIDs of manual pools and farm hosts
    for p in v.get("pools") or []:
        where = f"vdi.pools «{p['name']}»"
        if p["name"] in names:
            what = names[p["name"]]
            ctx.errors.append(f"{where}: имя уже занято ({what})")
        names[p["name"]] = "пул"
        c = clusters.get(p["cluster"])
        if c is None:
            ctx.errors.append(f"{where}: кластера «{p['cluster']}» нет в topology")
            continue
        typ = p["type"]
        assignment = p.get("assignment", "floating")
        refresh = p.get("refresh", "on_logoff" if typ == "automated" and assignment == "floating" else "never")
        q: dict[str, Any] = {
            "name": p["name"], "title": p.get("title") or p["name"], "cluster": p["cluster"], "type": typ,
            "assignment": assignment, "refresh": refresh,
            "idle_power": p.get("idle_power", "on"), "idle_after_min": int(p.get("idle_after_min", 30)),
            "protocols": list(p.get("protocols") or ["spice", "html5"]),
            "nodes": list(p.get("nodes") or []), "enabled": bool(p.get("enabled", True))}
        extra = [n for n in q["nodes"] if n not in c["nodes"]]
        if extra:
            ctx.errors.append(f"{where}: узлы {', '.join(extra)} не входят в кластер «{p['cluster']}»")
        if refresh == "on_logoff" and assignment == "dedicated":
            ctx.errors.append(f"{where}: постоянное рабочее место (dedicated) не обновляется после выхода — "
                              "пользователь потерял бы свои данные; refresh: never")
        if typ == "automated":
            for k in ("template", "naming"):
                if not p.get(k):
                    ctx.errors.append(f"{where}: для автоматического пула нужен {k}")
            if p.get("vms"):
                ctx.errors.append(f"{where}: vms — только у ручного пула (type: manual)")
            mx, mn = int(p.get("max", 10)), int(p.get("min", 1))
            spare = int(p.get("spare", 1 if assignment == "floating" else 0))
            start = int(p.get("vmid_start", 0) or 0)
            if mn > mx:
                ctx.errors.append(f"{where}: min ({mn}) больше max ({mx})")
            if spare > mx:
                ctx.errors.append(f"{where}: spare ({spare}) больше max ({mx})")
            if not start:
                ctx.errors.append(f"{where}: укажите vmid_start — с какого VMID нумеровать рабочие места пула")
            if p.get("template") and start and start <= int(p["template"]) < start + mx:
                ctx.errors.append(f"{where}: шаблон {p['template']} внутри диапазона VMID пула "
                                  f"{start}–{start + mx - 1}")
            if p.get("clone", "linked") == "linked" and p.get("storage"):
                ctx.errors.append(f"{where}: storage — только для полных клонов (связанный клон лежит рядом с "
                                  "шаблоном)")
            if start:
                ranges.append((start, start + mx - 1, p["name"]))
            q.update({"template": int(p.get("template") or 0), "clone": p.get("clone", "linked"),
                      "storage": p.get("storage"), "naming": p.get("naming") or "", "vmid_start": start,
                      "max": mx, "min": mn, "spare": spare, "vms": []})
        else:
            for k in ("template", "naming", "vmid_start", "max", "min", "spare", "clone", "storage"):
                if k in p:
                    ctx.errors.append(f"{where}: {k} — только у автоматического пула; ручной пул состоит из vms")
            if refresh == "on_logoff":
                ctx.errors.append(f"{where}: обновление после выхода (on_logoff) — только у автоматического пула: "
                                  "ручной пул состоит из ваших ВМ, их не пересоздают")
            if not p.get("vms"):
                ctx.errors.append(f"{where}: ручному пулу нужен список vms")
            for vm in p.get("vms") or []:
                if vm in taken:
                    what = taken[vm]
                    ctx.errors.append(f"{where}: ВМ {vm} уже в {what}")
                taken[int(vm)] = f"пуле «{p['name']}»"
            q.update({"template": 0, "clone": None, "storage": None, "naming": "", "vmid_start": 0,
                      "max": len(p.get("vms") or []), "min": 0, "spare": 0,
                      "vms": [int(x) for x in p.get("vms") or []]})
        out["pools"].append(q)
    for f in v.get("farms") or []:
        where = f"vdi.farms «{f['name']}»"
        if f["name"] in names:
            what = names[f["name"]]
            ctx.errors.append(f"{where}: имя уже занято ({what})")
        names[f["name"]] = "ферма"
        if f["cluster"] not in clusters:
            ctx.errors.append(f"{where}: кластера «{f['cluster']}» нет в topology")
            continue
        for h in f["hosts"]:
            if h in taken:
                what = taken[h]
                ctx.errors.append(f"{where}: ВМ {h} уже в {what}")
            taken[int(h)] = f"ферме «{f['name']}»"
        out["farms"].append({"name": f["name"], "title": f.get("title") or f["name"], "cluster": f["cluster"],
                             "hosts": [int(h) for h in f["hosts"]], "max_sessions": int(f.get("max_sessions", 30)),
                             "enabled": bool(f.get("enabled", True))})
    farms = {f["name"] for f in v.get("farms") or []}     # declared ones: an error above is not repeated below
    for a in v.get("apps") or []:
        where = f"vdi.apps «{a['name']}»"
        if a["name"] in names:
            what = names[a["name"]]
            ctx.errors.append(f"{where}: имя уже занято ({what})")
        names[a["name"]] = "приложение"
        if a["farm"] not in farms:
            ctx.errors.append(f"{where}: фермы «{a['farm']}» нет в vdi.farms")
        out["apps"].append({"name": a["name"], "title": a.get("title") or a["name"], "farm": a["farm"],
                            "program": a["program"], "args": a.get("args", ""),
                            "enabled": bool(a.get("enabled", True))})
    for lo, hi, owner in ranges:
        for vm, what in taken.items():
            if lo <= vm <= hi:
                ctx.errors.append(f"vdi.pools «{owner}»: диапазон VMID {lo}–{hi} включает ВМ {vm} из {what}")
        for vm, who in ctx.used_vmids.items():
            if lo <= vm <= hi:
                ctx.errors.append(f"vdi.pools «{owner}»: диапазон VMID {lo}–{hi} включает VMID {vm} ({who})")
    for i, (lo, hi, a) in enumerate(ranges):
        for lo2, hi2, b in ranges[i + 1:]:
            if lo <= hi2 and lo2 <= hi:
                ctx.errors.append(f"vdi.pools: диапазоны VMID пулов «{a}» ({lo}–{hi}) и «{b}» ({lo2}–{hi2}) "
                                  "пересекаются")
    _resolve_vdi_stations(seed, v, out, names, ctx)
    targets = {f"pool:{p['name']}" for p in v.get("pools") or []} | {f"farm:{f}" for f in farms} | \
        {f"app:{a['name']}" for a in v.get("apps") or []} | {f"station:{g['name']}" for g in v.get("stations") or []}
    for e in v.get("entitlements") or []:
        if e["to"] not in targets:
            ctx.errors.append(f"vdi.entitlements: «{e['to']}» — нет такого пула, фермы, приложения или группы "
                              "станций")
        out["entitlements"].append({"to": e["to"], "subjects": list(e["subjects"])})
    out["clients"] = _resolve_vdi_clients(v.get("clients") or {}, targets, ctx)
    if out["enabled"] and not out["pools"] and not out["farms"] and not out["stations"]:
        ctx.warnings.append("vdi: включён, но нет ни одного пула, фермы или группы станций")
    used = {t for e in out["entitlements"] for t in [e["to"]]}
    for t in sorted(targets - used):
        ctx.warnings.append(f"vdi: «{t}» никому не назначен — на портале его никто не увидит")
    return out


BACKUP_GFS = ("last", "hourly", "daily", "weekly", "monthly", "yearly")
BACKUP_SYSTEM_DIRS = ("/", "/etc", "/usr", "/var", "/boot", "/root", "/home", "/proc", "/sys", "/dev", "/run",
                      "/var/lib/vz", "/var/lib/tulpar")


def _resolve_backup(seed: dict, comp: dict, nodes: list[dict], comps: dict, ctx: _Ctx) -> dict:
    """``backup`` (docs/STAGE9.md): disk repositories made by the component (EVI storages with content backup), copy
    targets (S3, removable disks, tape), media pools, copy policies and restore tests. Everything that could never
    work is refused here: an unknown node or name, a source a copy node cannot read, a schedule EVI would not
    accept, a pool on something that is not tape."""
    calendar = ext.module("tulpar.backup.calendar")   # backups: a closed module (docs/STAGE17.md §4)
    b = seed.get("backup") or {}
    enabled = bool(comp.get("enabled", False))
    node_names = {n["name"]: n for n in nodes}
    controller = next((n["name"] for n in nodes if n.get("controller")), nodes[0]["name"])
    out: dict[str, Any] = {
        "enabled": enabled, "node": b.get("node") or controller, "rpo_hours": int(b.get("rpo_hours", 26)),
        "rotate_days": int(b.get("rotate_days", 7)), "staging": b.get("staging"),
        "repositories": [], "targets": [], "pools": [], "copies": [], "restore_tests": []}
    if b.get("node") and b["node"] not in node_names:
        ctx.errors.append(f"backup.node: неизвестный узел {b['node']}")
    names: dict[str, str] = {}

    def claim(name: str, what: str) -> None:
        if name in names:
            kind = names[name]
            ctx.errors.append(f"backup: имя «{name}» уже занято ({kind}) — у хранилищ, целей и пулов "
                              "имена разные")
        names[name] = what

    taken = _model_storage_ids(comps)
    for r in b.get("repositories") or []:
        r = dict(r)
        where = f"backup.repositories «{r['name']}»"
        claim(r["name"], "хранилище копий")
        if r["name"] in taken:
            what = taken[r["name"]]
            ctx.errors.append(f"{where}: имя совпадает с хранилищем EVI ({what})")
        t = r["type"]
        need = {"dir": ("node", "path"), "nfs": ("server", "export"), "smb": ("server", "share"),
                "lun": ("node", "device")}[t]
        for k in need:
            if not r.get(k):
                ctx.errors.append(f"{where}: для типа {t} нужен {k}")
        if r.get("node") and r["node"] not in node_names:
            ctx.errors.append(f"{where}: неизвестный узел {r['node']}")
        for n in r.get("nodes") or []:
            if n not in node_names:
                ctx.errors.append(f"{where}: неизвестный узел {n} в nodes")
        if t == "dir" and r.get("path"):
            path = r["path"].rstrip("/") or "/"
            if path in BACKUP_SYSTEM_DIRS or ".." in path.split("/"):
                ctx.errors.append(f"{where}: каталог {r['path']} — системный; укажите отдельный, например "
                                  "/srv/backup")
        if t == "lun" and r.get("device") and not re.match(r"^/dev/(disk/by-id/|mapper/)", r["device"]):
            ctx.warnings.append(f"{where}: {r['device']} — имя может смениться после перезагрузки; надёжнее "
                                "/dev/disk/by-id/… или /dev/mapper/<wwid>")
        if t == "smb" and not r.get("username"):
            ctx.warnings.append(f"{where}: без username — гостевой доступ к общей папке")
        r["shared"] = t in ("nfs", "smb")
        r["path"] = (r.get("path") if t == "dir" else f"/var/lib/tulpar/backup/{r['name']}" if t == "lun"
                     else f"/mnt/pve/{r['name']}")
        r["nodes"] = r.get("nodes") or ([r["node"]] if r.get("node") else [])
        out["repositories"].append(r)
    for x in b.get("targets") or []:
        x = dict(x)
        where = f"backup.targets «{x['name']}»"
        claim(x["name"], "цель копий")
        t = x["type"]
        if t == "s3":
            for k in ("endpoint", "bucket", "access_key"):
                if not x.get(k):
                    ctx.errors.append(f"{where}: для S3 нужен {k}")
            if str(x.get("endpoint", "")).startswith("http://"):
                ctx.warnings.append(f"{where}: адрес без TLS — ключи доступа и копии идут открытым каналом "
                                    "(копии зашифрованы, но лучше https://)")
            x.setdefault("region", "us-east-1")
            x.setdefault("path_style", True)
            x.setdefault("immutable_days", 0)
            x["node"] = x.get("node") or out["node"]
        else:
            if not x.get("node"):
                ctx.errors.append(f"{where}: укажите node — узел, к которому подключены "
                                  f"{'диски' if t == 'usb' else 'библиотека или привод'}")
        if x.get("node") and x["node"] not in node_names:
            ctx.errors.append(f"{where}: неизвестный узел {x['node']}")
        if t == "tape":
            x.setdefault("changer", "auto")
            x.setdefault("drives", ["auto"])
            x.setdefault("block_kib", 256)
            if "auto" in x["drives"] and len(x["drives"]) > 1:
                ctx.errors.append(f"{where}: drives — либо [auto], либо пути приводов по порядку библиотеки")
        out["targets"].append(x)
    tgt_by = {x["name"]: x for x in out["targets"]}
    for pl in b.get("pools") or []:
        pl = dict(pl)
        where = f"backup.pools «{pl['name']}»"
        claim(pl["name"], "пул носителей")
        tg = tgt_by.get(pl["target"])
        if tg is None or tg["type"] != "tape":
            ctx.errors.append(f"{where}: target «{pl['target']}» — не ленточная цель из backup.targets")
        pl.setdefault("media_set", "week")
        pl.setdefault("retention_days", 35)
        pl.setdefault("offsite", False)
        pl.setdefault("barcodes", "*")
        out["pools"].append(pl)
    pool_by = {p["name"]: p for p in out["pools"]}
    repo_by = {r["name"]: r for r in out["repositories"]}
    for c in b.get("copies") or []:
        c = dict(c)
        where = f"backup.copies «{c['name']}»"
        claim(c["name"], "копирование")
        if c["to"] in tgt_by and tgt_by[c["to"]]["type"] == "tape":
            ctx.errors.append(f"{where}: на ленту копируют в пул носителей — укажите пул из backup.pools, "
                              f"а не «{c['to']}»")
            dest = None
        elif c["to"] in pool_by:
            dest = tgt_by.get(pool_by[c["to"]]["target"])
            if c.get("keep"):
                ctx.warnings.append(f"{where}: на ленте срок хранения задаёт пул «{c['to']}» "
                                    f"(retention_days), keep не действует")
        elif c["to"] in tgt_by:
            dest = tgt_by[c["to"]]
        else:
            ctx.errors.append(f"{where}: to «{c['to']}» — нет такой цели S3, набора дисков или пула лент")
            dest = None
        if not c["from"]:
            ctx.errors.append(f"{where}: from — хотя бы одно хранилище копий")
        copy_node = (dest or {}).get("node")
        for src in c["from"]:
            r = repo_by.get(src)
            if r is None:
                ctx.warnings.append(f"{where}: «{src}» — не хранилище компонента; копии возьмутся из хранилища "
                                    "EVI с таким именем, если оно есть на узле копирования")
            elif not r["shared"] and copy_node and copy_node not in r["nodes"]:
                ctx.errors.append(f"{where}: хранилище «{src}» есть только на {', '.join(r['nodes'])}, а копию "
                                  f"делает узел {copy_node} — используйте NFS/SMB или цель на том же узле")
        g = c.get("guests") or {"all": True}
        if not (g.get("all") or g.get("names") or g.get("tags") or g.get("pools")):
            ctx.errors.append(f"{where}: guests — all: true или имена, метки, пулы ВМ")
        if g.get("random"):
            ctx.errors.append(f"{where}: guests.random — только для проверок восстановлением")
        c["guests"] = g
        c.setdefault("select", "latest")
        c.setdefault("enabled", True)
        c["keep"] = {k: v for k, v in (c.get("keep") or {}).items() if v}
        try:
            if calendar is not None:
                calendar.parse(c["schedule"])
        except calendar.CalendarError as exc:
            ctx.errors.append(f"{where}: {exc}")
        c["target_type"] = (dest or {}).get("type")
        c["node"] = copy_node
        out["copies"].append(c)
    for t in b.get("restore_tests") or []:
        t = dict(t)
        where = f"backup.restore_tests «{t['name']}»"
        claim(t["name"], "проверка восстановлением")
        src = t["from"]
        if src not in repo_by and src not in pool_by and not (src in tgt_by and tgt_by[src]["type"] in ("s3", "usb")):
            ctx.warnings.append(f"{where}: from «{src}» — не хранилище, цель или пул компонента; копии возьмутся "
                                "из хранилища EVI с таким именем")
        g = t.get("guests") or {"random": 1}
        if not (g.get("names") or g.get("random") or g.get("all") or g.get("tags") or g.get("pools")):
            ctx.errors.append(f"{where}: guests — имена или random: N")
        t["guests"] = g
        if t.get("node") and t["node"] not in node_names:
            ctx.errors.append(f"{where}: неизвестный узел {t['node']}")
        t.setdefault("boot", True)
        t.setdefault("enabled", True)
        try:
            if calendar is not None:
                calendar.parse(t["schedule"])
        except calendar.CalendarError as exc:
            ctx.errors.append(f"{where}: {exc}")
        out["restore_tests"].append(t)
    if enabled and not (out["copies"] or out["repositories"] or out["targets"]):
        ctx.warnings.append("backup: компонент включён, но хранилищ, целей и копирований нет — задания резервного "
                            "копирования EVI работают и без него")
    return out


def _own_address(addr: str, platform: set[str]) -> bool:
    """Loopback, «any» or a node of the platform in another spelling (``0:0:0:0:0:0:0:1``, ``::ffff:127.0.0.1``,
    ``::ffff:10.10.0.11``) — code review of 1.10.0: the plain string compare let them through to the gateway."""
    try:
        ip = ipaddress.ip_address(addr.strip("[]"))
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return any(a is not None and (a.is_loopback or a.is_unspecified or str(a) in platform) for a in (ip, mapped))


def _resolve_vdi_stations(seed: dict, v: dict, out: dict, names: dict[str, str], ctx: _Ctx) -> None:
    """``vdi.rdp_gateway`` and ``vdi.stations`` (docs/STAGE10.md): groups of physical stations reached over RDP
    through the console's gateway. Refused: a gateway without an address or on a port of the controller's services
    or of the SPICE gateway; stations without the gateway (they are reached only through it); a station in two
    groups or twice in one; an address of the platform's own nodes or of the console itself (the gateway would
    relay RDP to it); an owner of a floating group, two stations of one owner in a group."""
    rg = out["rdp_gateway"]
    groups = v.get("stations") or []
    if rg["enabled"] and not rg.get("address"):
        ctx.errors.append("vdi.rdp_gateway: укажите address — имя или адрес, по которому клиенты RDP достают до "
                          "консоли (его получат файлы .rdp)")
    if rg["enabled"] and int(rg["port"]) in VDI_PORTS_TAKEN:
        ctx.errors.append(f"vdi.rdp_gateway.port: порт {rg['port']} занят службой контроллера")
    if rg["enabled"] and out["gateway"]["enabled"] and int(rg["port"]) == int(out["gateway"]["port"]):
        ctx.errors.append(f"vdi.rdp_gateway.port: порт {rg['port']} уже у шлюза SPICE (vdi.gateway.port)")
    if groups and not rg["enabled"]:
        ctx.errors.append("vdi.stations: физические станции доступны только через RDP-шлюз консоли — включите "
                          "vdi.rdp_gateway (enabled: true, address)")
    if rg["enabled"] and not groups:
        ctx.warnings.append("vdi.rdp_gateway: шлюз включён, но групп станций нет — через него некуда подключаться")
    platform = {str(n.get("ip")) for n in seed.get("nodes") or [] if n.get("ip")}
    seen: dict[tuple[str, int], str] = {}
    for g in groups:
        where = f"vdi.stations «{g['name']}»"
        if g["name"] in names:
            what = names[g["name"]]
            ctx.errors.append(f"{where}: имя уже занято ({what})")
        names[g["name"]] = "группа станций"
        q = {**VDI_STATION_DEFAULTS, **{k: g[k] for k in ("assignment", "port", "sso", "enabled") if k in g},
             "name": g["name"], "title": g.get("title") or g["name"], "wake": None, "hosts": []}
        if g.get("wake"):
            q["wake"] = {**VDI_WAKE_DEFAULTS, **g["wake"]}
        dedicated = q["assignment"] == "dedicated"
        host_names: set[str] = set()
        owners: dict[str, str] = {}
        macs = 0
        for h in g["hosts"]:
            what = f"{where}, станция «{h['name']}»"
            if h["name"] in host_names:
                ctx.errors.append(f"{what}: имя уже есть в группе")
            host_names.add(h["name"])
            addr = str(h["address"])
            port = int(h.get("port") or q["port"])
            low = addr.lower()
            if not valid_address(addr):
                ctx.errors.append(f"{what}: адрес «{addr[:60]}» — не IP-адрес и не имя узла (метки из букв, цифр и «-» "
                                  "длиной 1–63 символа, без пустых)")
            elif low in VDI_LOCAL_ADDRESSES or low.startswith("127.") or addr in platform \
                    or _own_address(addr, platform):
                ctx.errors.append(f"{what}: {addr} — адрес самой платформы (узел или консоль), а не станции")
            key = (low, port)
            if key in seen:
                ctx.errors.append(f"{what}: {addr}:{port} уже станция {seen[key]}")
            seen[key] = f"«{h['name']}» группы «{g['name']}»"
            owner = h.get("owner")
            if owner:
                owner = owner[5:] if owner.startswith("user:") else owner
                if not dedicated:
                    ctx.errors.append(f"{what}: owner — только у группы с постоянным назначением (assignment: "
                                      "dedicated); плавающую станцию получает любой свободный пользователь")
                lo = owner.lower()
                if lo in owners:
                    ctx.errors.append(f"{what}: у {owner} уже есть станция «{owners[lo]}» в этой группе — при "
                                      "постоянном назначении у пользователя одна станция")
                owners[lo] = h["name"]
            if h.get("mac"):
                macs += 1
            q["hosts"].append({"name": h["name"], "address": addr, "port": port,
                               "mac": (h.get("mac") or "").lower().replace("-", ":") or None, "owner": owner or None,
                               "enabled": bool(h.get("enabled", True))})
        if macs and not q["wake"]:
            ctx.warnings.append(f"{where}: у станций указан mac, но нет wake — выключенные станции не будятся")
        if q["wake"] and not macs:
            ctx.warnings.append(f"{where}: wake задан, но ни у одной станции нет mac — будить некого")
        out["stations"].append(q)


def _resolve_vdi_clients(c: dict, targets: set[str], ctx: _Ctx) -> dict:
    """``vdi.clients`` (docs/STAGE8.md §9): the client API and the policies of managed clients. Without policies
    there is one, «standard»; the default policy must exist; an «autoconnect» target must exist (a typo would leave
    every kiosk on an empty screen)."""
    out: dict[str, Any] = {**VDI_CLIENTS_DEFAULTS, **{k: c[k] for k in VDI_CLIENTS_DEFAULTS if k in c}}
    pols: list[dict] = []
    seen: set[str] = set()
    for p in c.get("policies") or []:
        where = f"vdi.clients.policies «{p['name']}»"
        if p["name"] in seen:
            ctx.errors.append(f"{where}: имя уже занято")
        seen.add(p["name"])
        q = {"name": p["name"], "title": p.get("title") or p["name"],
             **{k: p.get(k, VDI_CLIENT_POLICY_DEFAULTS[k]) for k in VDI_CLIENT_POLICY_DEFAULTS}}
        q["protocols"] = list(q["protocols"])
        if q["autoconnect"] and q["autoconnect"] not in targets:
            ctx.errors.append(f"{where}: autoconnect «{q['autoconnect']}» — нет такого пула, фермы, приложения "
                              "или группы станций")
        pols.append(q)
    if not pols:
        pols = [{"name": "standard", "title": "Стандартная", **VDI_CLIENT_POLICY_DEFAULTS,
                 "protocols": list(VDI_CLIENT_POLICY_DEFAULTS["protocols"])}]
    if out["default_policy"] not in {p["name"] for p in pols}:
        ctx.errors.append(f"vdi.clients.default_policy: политики «{out['default_policy']}» нет в vdi.clients.policies")
    out["policies"] = pols
    return out


def _drs_rule_conflicts(rules: list[dict], nodes: list[str]) -> list[str]:
    """Mandatory («must») DRS rules of one cluster that no placement can satisfy («защита от ошибочных действий»):
    guests kept together and apart at once, more guests kept apart than the cluster has nodes, a guest (or a group kept
    together) with no node left by its node rules."""
    must = [r for r in rules if r.get("enabled", True) and r.get("policy", "must") == "must"]
    errs: list[str] = []
    parent: dict[int, int] = {}

    def find(x: int) -> int:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    by_group: dict[int, str] = {}
    for r in must:
        if r["type"] == "together":
            for g in r["guests"][1:]:
                parent[find(g)] = find(r["guests"][0])
    for r in must:
        if r["type"] == "together":
            for g in r["guests"]:
                by_group.setdefault(find(g), r["name"])
    for r in must:
        if r["type"] != "apart":
            continue
        where = f"drs.rules «{r['name']}»"
        if len(r["guests"]) > len(nodes):
            errs.append(f"{where}: правило разводит по разным узлам ВМ: {len(r['guests'])}, а в кластере узлов "
                        f"{len(nodes)} — такое размещение невозможно")
        seen: dict[int, int] = {}
        for g in r["guests"]:
            root = find(g)
            if root in seen:
                errs.append(f"{where}: противоречит правилу «{by_group.get(root, '?')}»: ВМ {seen[root]} и {g} "
                            f"должны работать и вместе, и раздельно")
                break
            seen[root] = g
    allowed: dict[int, set[str]] = {}
    why: dict[int, list[str]] = {}
    for r in must:
        if r["type"] != "node":
            continue
        for g in r["guests"]:
            cur = allowed.setdefault(g, set(nodes))
            cur &= (set(nodes) - set(r["nodes"])) if r.get("negative") else set(r["nodes"])
            why.setdefault(g, []).append(r["name"])
            if not cur:
                others = [f"«{x}»" for x in why[g][:-1]]
                errs.append(f"drs.rules «{r['name']}»: ВМ {g} не остаётся ни одного узла — правило противоречит "
                            f"правилам {', '.join(others)}" if others else
                            f"drs.rules «{r['name']}»: ВМ {g} не остаётся ни одного узла — правило противоречит "
                            "правилам кластера")
                allowed[g] = set(nodes)     # one message per guest
    groups: dict[int, list[int]] = {}
    for g in parent:
        groups.setdefault(find(g), []).append(g)
    for root, members in groups.items():
        limited = [g for g in members if g in allowed]
        if len(limited) < 2:
            continue
        common = set(nodes)
        for g in limited:
            common &= allowed[g]
        if not common:
            errs.append(f"drs.rules «{by_group.get(root, '?')}»: ВМ {', '.join(map(str, sorted(members)))} должны "
                        f"работать вместе, но правила узлов не оставляют им общего узла")
    return errs


class _Allocator:
    """Allocates fixed-slot IPs/VMIDs/placement for service guests.

    ``nodes`` are the nodes guests may be placed on (the controller's cluster ``cluster``);
    ``all_names`` are all nodes of the seed (for a precise error message)."""

    def __init__(self, mgmt: dict, guests: dict, nodes: list[dict], ctx: _Ctx, *, cluster: str | None = None,
                 all_names: set[str] | None = None):
        self.start = ipaddress.ip_address(mgmt["services_start"])
        self.net: ipaddress.IPv4Network = mgmt["_net"]
        self.guests = guests
        self.nodes = nodes
        self.ctx = ctx
        self.cluster = cluster
        self.all_names = all_names or set()

    def ip(self, slot: str | int, owner: str, explicit: str | None = None) -> str:
        if explicit:
            ip = ipaddress.ip_address(explicit)
            if ip not in self.net:
                self.ctx.errors.append(f"{owner}: IP {ip} вне сети управления {self.net}")
        else:
            off = SLOTS[slot] if isinstance(slot, str) else slot
            ip = self.start + off
        self.ctx.claim_ip(str(ip), owner)
        return str(ip)

    def vmid(self, slot: str | int, owner: str, explicit: int | None = None) -> int:
        off = SLOTS[slot] if isinstance(slot, str) else slot
        vmid = explicit or (self.guests["vmid_base"] + off)
        self.ctx.claim_vmid(vmid, owner)
        return vmid

    def node(self, i: int, explicit: str | None, owner: str, offset: int = 0) -> str:
        names = [n["name"] for n in self.nodes]
        if explicit:
            if explicit in self.all_names and explicit not in names:
                self.ctx.errors.append(f"{owner}: узел {explicit} не входит в кластер контроллера {self.cluster} — "
                                       "служебные ВМ размещаются только в нём")
            elif explicit not in names:
                self.ctx.errors.append(f"{owner}: неизвестный узел {explicit}")
            return explicit
        return names[(i + offset) % len(names)]

    def instances(self, component: str, defaults: list[tuple[str, str]], given: list[dict] | None,
                  count: int, site: dict, size: dict, nameservers: list[str], kind: str = "lxc",
                  privileged: bool = False, offset: int = 0) -> list[dict]:
        given = given or []
        out = []
        for i in range(count):
            spec = given[i] if i < len(given) else {}
            default_name, slot = defaults[i]
            name = spec.get("name", default_name)
            out.append(self.guest_spec(component, name, slot, spec, i, site, size, nameservers,
                                       kind, privileged, offset))
        return out

    def guest_spec(self, component: str, name: str, slot: str | int, spec: dict, i: int,
                   site: dict, size: dict, nameservers: list[str], kind: str,
                   privileged: bool, offset: int = 0) -> dict:
        owner = f"{component}:{name}"
        return {
            "component": component,
            "name": name,
            "fqdn": f"{name}.{site['domain']}",
            "vmid": self.vmid(slot, owner, spec.get("vmid")),
            "node": self.node(i, spec.get("node"), owner, offset),
            "kind": kind,
            "privileged": privileged,
            "features": [] if privileged or kind == "vm" else ["nesting=1"],
            "cores": size["cores"],
            "memory_mb": size["memory_mb"],
            "disk_gb": size["disk_gb"],
            "swap_mb": 512 if kind == "lxc" else 0,
            "ip": self.ip(slot, owner, spec.get("ip")),
            "prefix": self.guests["prefix"],
            "gateway": self.guests["gateway"],
            "bridge": self.guests["bridge"],
            "vlan": self.guests["vlan"],
            "nameservers": list(nameservers),
            "searchdomain": site["domain"],
            "storage": self.guests["storage"],
            "onboot": True,
            "ha": self.guests["ha"] and len(self.nodes) >= 3,
            "extra_mounts": [],
            "tags": ["tulpar", component.replace("_", "-")],
        }


def _resolve_powerdns(c: dict, site: dict, mgmt: dict, alloc: _Allocator, ctx: _Ctx) -> dict:
    enabled = bool(c.get("enabled", False))
    count = 2 if len(alloc.nodes) > 1 else 1
    instances = []
    if enabled:
        instances = alloc.instances("powerdns", [("dns01", "dns01"), ("dns02", "dns02")],
                                    c.get("instances"), count, site,
                                    _size(DEFAULT_SIZES["powerdns"], c.get("size")),
                                    site["dns_servers"])
        for i, inst in enumerate(instances):
            inst["role"] = "primary" if i == 0 else "secondary"
    zones = [site["domain"]] + [z for z in c.get("extra_zones") or [] if z != site["domain"]]
    return {
        "enabled": enabled,
        "instances": instances,
        "zones": zones,
        "forwarders": c.get("forwarders") or site["dns_servers"],
        "allow_recursion_from": c.get("allow_recursion_from") or [mgmt["cidr"]],
        "auth_port": 5300,
        "api_port": 8081,
        "sdn_integration": bool(c.get("sdn_integration", True)),
    }


def _resolve_samba(c: dict, site: dict, alloc: _Allocator, guest_ns: list[str],
                   pdns_ips: list[str], ctx: _Ctx) -> dict:
    enabled = bool(c.get("enabled", False))
    realm = (c.get("realm") or f"ad.{site['domain']}").upper()
    netbios = (c.get("netbios") or site["domain"].split(".")[0][:15]).upper()
    if realm.lower() == site["domain"] and pdns_ips:
        ctx.warnings.append("домен AD совпадает с DNS-доменом площадки: зона будет обслуживаться DC, "
                            "PowerDNS не сможет авторитетно вести этот домен")
    count = 2 if len(alloc.nodes) > 1 else 1
    instances = []
    if enabled:
        instances = alloc.instances("samba_ad", [("dc01", "dc01"), ("dc02", "dc02")],
                                    c.get("instances"), count, site,
                                    _size(DEFAULT_SIZES["samba_ad"], c.get("size")),
                                    guest_ns, privileged=True, offset=1)
        for i, inst in enumerate(instances):
            inst["role"] = "primary" if i == 0 else "replica"
            inst["fqdn"] = f"{inst['name']}.{realm.lower()}"
    return {
        "enabled": enabled,
        "realm": realm,
        "realm_lower": realm.lower(),
        "netbios": netbios,
        "instances": instances,
        "dns_forwarders": pdns_ips or site["dns_servers"],
        "evi_realm": bool(c.get("evi_realm", c.get("pve_realm", True))),   # pve_realm: the old name of evi_realm
        "base_ou": c.get("base_ou", "OU=Tulpar"),
    }


def _resolve_lb(c: dict, site: dict, nodes: list[dict], alloc: _Allocator,
                guest_ns: list[str], ctx: _Ctx) -> dict:
    enabled = bool(c.get("enabled", False))
    instances: list[dict] = []
    vip = None
    services: list[dict] = []
    if enabled:
        vip = alloc.ip("lb_vip", "lb:vip", c.get("vip"))
        count = 2 if len(nodes) > 1 else 1
        instances = alloc.instances("lb", [("lb01", "lb01"), ("lb02", "lb02")], c.get("instances"),
                                    count, site, _size(DEFAULT_SIZES["lb"], c.get("size")), guest_ns)
        for i, inst in enumerate(instances):
            inst["vrrp_priority"] = 150 - i * 50
        # 1.22.0 (docs/STAGE22.md): the nodes have no web interface of the base system (closed since 1.18.0, gone
        # since 1.22.0) — the balancer has nothing of it to publish; the key of an earlier seed (publish_pve_gui: its
        # old name) says nothing now
        for key in ("publish_gui", "publish_pve_gui"):
            if c.get(key):
                ctx.warnings.append(f"lb.{key}: ключ больше ничего не публикует — платформа управляется в консоли "
                                    "Ozek; удалите его из seed")
        for s in c.get("services") or []:
            bes = []
            for j, b in enumerate(s["backends"]):
                host, port = b.rsplit(":", 1)
                bes.append({"name": f"{s['name']}-{j + 1}", "address": host, "port": int(port)})
            services.append({"name": s["name"], "port": s["port"], "mode": s.get("mode", "tcp"),
                             "balance": s.get("balance", "roundrobin"), "check": s.get("check", "tcp"),
                             "check_path": s.get("check_path", "/"), "backends": bes})
        ports = [s["port"] for s in services]
        if len(ports) != len(set(ports)):
            ctx.errors.append("lb.services: порты точек входа (frontend) должны быть уникальны")
        if not services:
            ctx.warnings.append("lb: балансировщику нечего публиковать — добавьте сервисы (lb.services) или "
                                "отключите его (lb.enabled: false)")
    return {
        "enabled": enabled,
        "vip": vip,
        "vrid": c.get("vrid", 51),
        "instances": instances,
        "services": services,
        "stats_port": 8404,
    }


def _resolve_pbs(c: dict, site: dict, alloc: _Allocator, guest_ns: list[str], ceph: dict,
                 ctx: _Ctx) -> dict:
    enabled = bool(c.get("enabled", False))
    mode = c.get("mode", "lxc")
    instance = None
    if enabled and mode == "lxc":
        if site["arch"] != "amd64":
            ctx.errors.append("PBS в LXC доступен только на amd64 (официальных сборок PBS для arm64 нет); "
                              "используйте components.pbs.mode: external с x86-хостом")
        size = _size(DEFAULT_SIZES["pbs"], c.get("size"))
        spec = c.get("instance") or {}
        instance = alloc.guest_spec("pbs", spec.get("name", "pbs01"), "pbs01", spec, 0, site,
                                    size, guest_ns, "lxc", False, offset=2)
        ds_size = c.get("datastore_size_gb", 200)
        instance["extra_mounts"] = [{
            "id": "mp0", "storage": c.get("datastore_storage", "auto"),
            "size_gb": ds_size, "path": f"/mnt/datastore/{c.get('datastore', 'store1')}",
            "backup": False,
        }]
        if ceph.get("enabled"):
            ctx.warnings.append("PBS хранит копии на том же кластере Ceph, что и ВМ: для продуктива "
                                "используйте отдельный хост (pbs.mode: external)")
    if enabled and mode == "external" and not c.get("external_host"):
        ctx.errors.append("pbs.mode: external требует pbs.external_host")
    keep = {"last": 3, "daily": 7, "weekly": 4, "monthly": 6, "yearly": 0}
    keep.update(c.get("keep") or {})
    return {
        "enabled": enabled,
        "mode": mode,
        "instance": instance,
        "external_host": c.get("external_host"),
        "datastore": c.get("datastore", "store1"),
        "datastore_size_gb": c.get("datastore_size_gb", 200),
        "schedule": c.get("schedule", "02:00"),
        "keep": keep,
        "encryption": bool(c.get("encryption", False)),
        "storage_id": "pbs",
    }


def _k8s_order(home: dict | None, names: list[str]) -> list[str]:
    """Hypervisors of the cluster interleaved by site (a1, b1, c1, a2, b2, …): consecutive VMs of one role land on
    different sites while sites last."""
    by_site = [list(v) for v in ((home or {}).get("sites") or {}).values() if v]
    if not by_site:
        return list(names)
    out: list[str] = []
    for i in range(max(len(v) for v in by_site)):
        out += [v[i] for v in by_site if i < len(v) and v[i] in names]
    return out + [n for n in names if n not in out]


def _k8s_counts(c: dict, hypervisors: int, ctx: _Ctx) -> tuple[int, int]:
    n_cp, n_w = c.get("control_planes", 1), c.get("workers", 2)
    if n_cp not in K8S_CP_COUNTS:
        ctx.errors.append(f"devops.control_planes: {n_cp} — допустимо 1, 3, 5 или 7 (нечётное число для кворума etcd)")
    if n_cp > hypervisors:
        ctx.errors.append(f"devops.control_planes: {n_cp} плоскостей управления, а гипервизоров в кластере "
                          f"{hypervisors} — каждая плоскость управления на своём гипервизоре")
    if n_w > hypervisors:
        ctx.errors.append(f"devops.workers: {n_w} рабочих узлов, а гипервизоров в кластере {hypervisors} — каждый "
                          "рабочий узел на своём гипервизоре")
    if n_w > K8S_MAX_WORKERS:
        ctx.errors.append(f"devops.workers: не больше {K8S_MAX_WORKERS}")
    return n_cp, n_w


def _k8s_ingress(c: dict, n_w: int, ctx: _Ctx) -> dict:
    """Traefik: replicas (auto = min(3, workers), one pod per worker), middlewares and routes (docs/STAGE4.md §1)."""
    ing = c.get("ingress") or {}
    rep = ing.get("replicas", "auto")
    replicas = min(3, n_w) if rep == "auto" else int(rep)
    if rep != "auto" and replicas > n_w:
        ctx.errors.append(f"devops.ingress.replicas: {replicas} — больше рабочих узлов ({n_w}): по одной реплике "
                          "Traefik на рабочий узел")
    mws: list[dict] = []
    for m in ing.get("middlewares") or []:
        where = f"devops.ingress.middlewares[{m['name']}]"
        if any(x["name"] == m["name"] for x in mws):
            ctx.errors.append(f"{where}: имя повторяется")
        t = m["type"]
        if t == "ip_allow" and not m.get("sources"):
            ctx.errors.append(f"{where}: для ip_allow укажите sources (подсети)")
        if t == "basic_auth" and not m.get("secret"):
            ctx.errors.append(f"{where}: для basic_auth укажите secret — ключ secrets.json со строками htpasswd")
        if t == "strip_prefix" and not m.get("prefixes"):
            ctx.errors.append(f"{where}: для strip_prefix укажите prefixes")
        if t == "rate_limit" and not m.get("average"):
            ctx.errors.append(f"{where}: для rate_limit укажите average (запросов в секунду)")
        mws.append({"name": m["name"], "type": t, "sources": list(m.get("sources") or []), "secret": m.get("secret"),
                    "sts_seconds": m.get("sts_seconds"), "frame_deny": bool(m.get("frame_deny", False)),
                    "prefixes": list(m.get("prefixes") or []), "average": m.get("average"), "burst": m.get("burst")})
    names = {m["name"] for m in mws}
    routes: list[dict] = []
    for r in ing.get("routes") or []:
        where = f"devops.ingress.routes[{r['name']}]"
        if any(x["name"] == r["name"] for x in routes):
            ctx.errors.append(f"{where}: имя повторяется")
        for x in r.get("middlewares") or []:
            if x not in names:
                ctx.errors.append(f"{where}: неизвестный middleware {x} (devops.ingress.middlewares)")
        svc = r["service"]
        routes.append({"name": r["name"], "host": r["host"].lower(), "path": r.get("path", "/"),
                       "service": {"namespace": svc.get("namespace", "default"), "name": svc["name"],
                                   "port": int(svc["port"])},
                       "tls": bool(r.get("tls", True)), "middlewares": list(dict.fromkeys(r.get("middlewares") or []))})
    seen: dict[tuple[str, str], str] = {}
    for r in routes:
        key = (r["host"], r["path"])
        if key in seen:
            ctx.errors.append(f"devops.ingress.routes[{r['name']}]: {r['host']}{r['path']} уже занят маршрутом "
                              f"{seen[key]}")
        seen.setdefault(key, r["name"])
    return {"class": "traefik", "namespace": K8S_INGRESS_NS, "replicas": replicas, "routes": routes,
            "middlewares": mws}


def _resolve_devops(c: dict, site: dict, mgmt: dict, alloc: _Allocator, guest_ns: list[str],
                    comps: dict, ctx: _Ctx, network: dict | None = None, home: dict | None = None) -> dict:
    enabled = bool(c.get("enabled", False))
    cps: list[dict] = []
    workers: list[dict] = []
    lb_pool = None
    api = None
    hypervisors = len(alloc.nodes)
    ingress = {"class": "traefik", "namespace": K8S_INGRESS_NS, "replicas": 0, "routes": [], "middlewares": []}
    naming = c.get("node_names", "ordinal")
    if naming not in K8S_NODE_NAMES:
        ctx.errors.append(f"devops.node_names: {naming!r} — допустимо ordinal (master1…, worker1…) или legacy "
                          "(k8s-cp01…, k8s-w01…)")
        naming = "ordinal"
    if enabled:
        n_cp, n_w = _k8s_counts(c, hypervisors, ctx)
        cp_size = _size(DEFAULT_SIZES["k8s_cp"], c.get("cp_size"))
        w_size = _size(DEFAULT_SIZES["k8s_worker"], c.get("worker_size"))
        order = _k8s_order(home, [n["name"] for n in alloc.nodes])
        for i in range(n_cp):  # one control plane per hypervisor, spread over the sites
            name = k8s_vm_name("cp", i + 1, naming)
            node = order[i % len(order)] if order else None
            cps.append(alloc.guest_spec("devops", name, f"k8s-cp{i + 1:02d}", {"node": node} if node else {}, i,
                                        site, cp_size, guest_ns, "vm", False))
        for i in range(n_w):  # one worker per hypervisor, starting after the control planes' nodes
            name = k8s_vm_name("worker", i + 1, naming)
            slot = WORKER_SLOT0 + i if i < 10 else WORKER_SLOT_EXTRA + i - 10
            node = order[(n_cp + i) % len(order)] if order else None
            workers.append(alloc.guest_spec("devops", name, slot, {"node": node} if node else {}, i, site, w_size,
                                            guest_ns, "vm", False, offset=1))
        ingress = _k8s_ingress(c, n_w, ctx)
        ceph_pub = comps["ceph"].get("public_network")
        network_ceph = None
        if comps["ceph"]["enabled"] and c.get("storage_class", "auto") in ("auto", "ceph-rbd"):
            network_ceph = (network or {}).get("ceph_public") or {}
        for g in cps + workers:
            g["tags"] = ["tulpar", "k8s", "k8s-cp" if g in cps else "k8s-worker"]
            g["cpu"] = c.get("cpu_type", "host")
            g["extra_nets"] = []
            if network_ceph and network_ceph.get("dedicated"):
                if network_ceph.get("vlan"):
                    ceph_net = ipaddress.ip_network(ceph_pub)
                    g["extra_nets"].append({
                        "bridge": alloc.guests["bridge"], "vlan": network_ceph["vlan"],
                        "ip": _same_offset(g["ip"], alloc.net, ceph_net), "prefix": ceph_net.prefixlen})
                else:
                    ctx.warnings.append("Ceph public вынесена в отдельную сеть без VLAN: ВМ Kubernetes не получат "
                                        "к ней интерфейс — используйте storage_class: local-path или задайте VLAN")
        pool_start = ipaddress.ip_address(mgmt["services_start"]) + LB_POOL_SLOT0
        lb_pool = {"start": str(pool_start), "end": str(pool_start + LB_POOL_SIZE - 1)}
        for k in range(LB_POOL_SIZE):
            ctx.claim_ip(str(pool_start + k), "devops:lb-pool")
        if comps["lb"]["enabled"]:
            api = {"host": comps["lb"]["vip"], "port": 6443, "via": "lb"}
        elif n_cp == 1:
            api = {"host": cps[0]["ip"], "port": 6443, "via": "direct"}
        else:
            vip = alloc.ip("k8s_api_vip", "devops:api-vip")
            api = {"host": vip, "port": 6443, "via": "kube-vip"}
        if c.get("gitlab", {}).get("enabled", True) and w_size["memory_mb"] < 8192:
            ctx.warnings.append("GitLab требует ≥ 8 ГБ ОЗУ на рабочий узел (рекомендуется 12+)")
        if c.get("ldap", True) and not comps["samba_ad"]["enabled"]:
            ctx.warnings.append("devops.ldap включён, но samba_ad выключен — LDAP-интеграция пропущена")
    sc = c.get("storage_class", "auto")
    if sc == "auto":
        sc = "ceph-rbd" if comps["ceph"]["enabled"] else "local-path"
    elif sc == "ceph-rbd" and enabled and not comps["ceph"]["enabled"]:
        ctx.errors.append("devops.storage_class: ceph-rbd — нужен Ceph (components.ceph); без него — local-path или "
                          "auto")
    gl = c.get("gitlab") or {}
    hb = c.get("harbor") or {}
    ingress_ip = lb_pool["start"] if lb_pool else None
    return {
        "enabled": enabled,
        "node_names": naming,
        "k8s_version": c.get("k8s_version", DEFAULT_VERSIONS["k8s"]),
        "control_planes": cps,
        "workers": workers,
        "pod_cidr": c.get("pod_cidr", "10.244.0.0/16"),
        "service_cidr": c.get("service_cidr", "10.96.0.0/12"),
        "api_endpoint": api,
        "lb_pool": lb_pool,
        "ingress_ip": ingress_ip,
        "cilium_version": c.get("cilium_version", DEFAULT_VERSIONS["cilium"]),
        "helm_version": c.get("helm_version", DEFAULT_VERSIONS["helm"]),
        "gitlab": {
            "enabled": bool(gl.get("enabled", True)),
            "hostname": gl.get("hostname", f"gitlab.{site['domain']}"),
            "chart_version": gl.get("chart_version", DEFAULT_VERSIONS["gitlab_chart"]),
            "runner": bool(gl.get("runner", True)),
        },
        "harbor": {
            "enabled": bool(hb.get("enabled", True)),
            "hostname": hb.get("hostname", f"harbor.{site['domain']}"),
            "chart_version": hb.get("chart_version", DEFAULT_VERSIONS["harbor_chart"]),
            "proxy_cache": bool(hb.get("proxy_cache", True)),
        },
        "storage_class": sc,
        "ldap": bool(c.get("ldap", True)) and comps["samba_ad"]["enabled"],
        "cilium_tunnel": c.get("cilium_tunnel", "geneve"),
        "ingress": ingress,
        "hypervisors": hypervisors,
        "cluster": (home or {}).get("name"),
        "placement": [{"name": g["name"], "role": "control-plane" if g in cps else "worker", "node": g["node"],
                       "site": next((s for s, ns in ((home or {}).get("sites") or {}).items() if g["node"] in ns),
                                    None)} for g in cps + workers],
    }


def _ds_pool(nw: dict, net: ipaddress.IPv4Network, mgmt: dict, ctx: _Ctx) -> tuple[ipaddress.IPv4Address,
                                                                                      ipaddress.IPv4Address]:
    """The address range of the data services' VMs and VIPs: ``network.pool`` «a-b», else from services_start + 100
    (management network) or the 10th address (a network of their own) to the last address."""
    last = net.broadcast_address - 1
    if nw.get("pool"):
        try:
            a, b = (ipaddress.ip_address(x.strip()) for x in str(nw["pool"]).split("-", 1))
        except ValueError:
            ctx.errors.append(f"dataservices.network.pool: «{nw['pool']}» — ожидается «первый-последний» адрес")
            return net.network_address + 10, last
        if a not in net or b not in net or a > b:
            ctx.errors.append(f"dataservices.network.pool: {a}–{b} вне сети {net} или пуст")
        return a, b
    if net == mgmt["_net"]:
        return ipaddress.ip_address(mgmt["services_start"]) + DS_POOL_OFFSET, last
    return net.network_address + 10, last


def _resolve_dataservices(c: dict, site: dict, mgmt: dict, guests_cfg: dict, home: dict, home_nodes: list[dict],
                          guest_ns: list[str], ctx: _Ctx) -> dict:
    """``components.dataservices`` (docs/STAGE11.md §5): instances of Keycloak, OpenBao, Redis, Valkey, RabbitMQ,
    PostgreSQL (Patroni) and MariaDB (Galera), each one VM or a cluster of VMs in the controller's cluster. Addresses,
    VMIDs and hypervisors written in the seed are kept; the missing ones are taken in order (the console writes
    them into the seed when it adds an instance, so that later instances never move earlier ones)."""
    dsv = ext.module("tulpar.dataservices")     # the data services: a closed module (docs/STAGE17.md §4)
    enabled = bool(c.get("enabled", False))
    if dsv is None and enabled:
        ctx.warnings.append("components.dataservices: сервисы данных не входят в эту редакцию — раздел не применяется")
        enabled = False
    nw = c.get("network") or {}
    if nw.get("cidr"):
        try:
            net = ipaddress.ip_network(nw["cidr"], strict=False)
        except ValueError as exc:
            ctx.errors.append(f"dataservices.network.cidr: {exc}")
            net = mgmt["_net"]
        gateway = nw.get("gateway")
        if not gateway:
            ctx.errors.append("dataservices.network: со своей сетью (cidr) нужен gateway")
            gateway = str(net.network_address + 1)
        elif ipaddress.ip_address(gateway) not in net:
            ctx.errors.append(f"dataservices.network.gateway {gateway} вне сети {net}")
        bridge, vlan = nw.get("bridge", guests_cfg["bridge"]), nw.get("vlan")
        if net != mgmt["_net"] and bridge == guests_cfg["bridge"] and vlan is None and guests_cfg["vlan"] is None:
            ctx.warnings.append(f"dataservices.network: сеть {net} на мосту {bridge} без VLAN — та же среда, что и "
                                "сеть управления; задайте vlan, если это отдельный сегмент")
        if net != mgmt["_net"]:
            ctx.claim_ip(str(gateway), "dataservices:gateway")
    else:
        net, gateway = mgmt["_net"], mgmt["gateway"]
        bridge, vlan = nw.get("bridge", guests_cfg["bridge"]), nw.get("vlan", guests_cfg["vlan"])
    pool_a, pool_b = _ds_pool(nw, net, mgmt, ctx)
    nameservers = list(nw.get("nameservers") or guest_ns)
    vmid_base = int(c.get("vmid_base", guests_cfg["vmid_base"] + getattr(dsv, "VMID_OFFSET", 0)))
    network = {"cidr": str(net), "prefix": net.prefixlen, "gateway": str(gateway), "bridge": bridge, "vlan": vlan,
               "pool": f"{pool_a}-{pool_b}", "nameservers": nameservers}
    out = {"enabled": enabled, "network": network, "vmid_base": vmid_base, "instances": []}
    given = c.get("instances") or []
    if not enabled:
        return out
    if given and site.get("mode") == "offline":
        ctx.errors.append("components.dataservices: ВМ сервисов данных ставят пакеты Debian из сети, а площадка в "
                          "режиме offline — подключите площадку к репозиторию Debian (site.mode: online)")
    order = _k8s_order(home, [n["name"] for n in home_nodes])
    names = [n["name"] for n in home_nodes]
    seen: set[str] = set()
    explicit_ips = {str(ip) for inst in given for ip in (inst.get("ips") or []) + [inst.get("vip"), inst.get("ro_vip")]
                    if ip}
    explicit_vmids = {int(v) for inst in given for v in inst.get("vmids") or []}

    def take_ip(owner: str, explicit: str | None) -> str:
        if explicit:
            ip = ipaddress.ip_address(explicit)
            if ip not in net or ip in (net.network_address, net.broadcast_address):
                ctx.errors.append(f"{owner}: IP {ip} вне сети {net}")
            ctx.claim_ip(str(ip), owner)
            return str(ip)
        ip = pool_a
        while ip <= pool_b and (str(ip) in ctx.used_ips or str(ip) in explicit_ips):
            ip += 1
        if ip > pool_b:
            ctx.errors.append(f"{owner}: в пуле адресов {pool_a}–{pool_b} не осталось свободных адресов")
            return str(pool_a)
        ctx.claim_ip(str(ip), owner)
        return str(ip)

    def take_vmid(owner: str, explicit: int | None) -> int:
        if explicit:
            ctx.claim_vmid(int(explicit), owner)
            return int(explicit)
        v = vmid_base
        while v in ctx.used_vmids or v in explicit_vmids:
            v += 1
        ctx.claim_vmid(v, owner)
        return v

    resolved: list[dict] = []
    for idx, inst in enumerate(given):
        name, kind = str(inst.get("name") or ""), inst["kind"]
        where = f"dataservices.instances[{name or idx}]"
        if not dsv.NAME_RE.fullmatch(name):
            ctx.errors.append(f"{where}: имя — 2…20 символов: латиница в нижнем регистре, цифры и «-», с буквы")
            continue
        if dsv.RESERVED_NAMES.fullmatch(name):
            ctx.errors.append(f"{where}: имя «{name}» занято служебными ВМ платформы — выберите другое")
            continue
        if name in seen:
            ctx.errors.append(f"{where}: экземпляр с таким именем уже есть")
            continue
        seen.add(name)
        meta = dsv.KINDS[kind]
        mode = inst.get("mode", "single")
        if mode == "single":
            scheme, allowed = "single", (1,)
            if inst.get("scheme") not in (None, "single"):
                ctx.errors.append(f"{where}: схема {inst['scheme']} — только для mode: ha")
        else:
            scheme = inst.get("scheme") or dsv.default_scheme(kind)
            if scheme not in meta["schemes"]:
                ctx.errors.append(f"{where}: у {meta['title']} нет схемы «{scheme}» — допустимо "
                                  f"{', '.join(meta['schemes'])}")
                continue
            allowed = meta["schemes"][scheme]["members"]
        count = int(inst.get("members") or allowed[0])
        if kind == "jenkins" and mode == "single":       # the controller and its build agents
            agents = (inst.get("options") or {}).get("agents") or 0
            count = 1 + (agents if isinstance(agents, int) and 0 <= agents <= 5 else 0)
            allowed = (count,)
        if count not in allowed:
            ctx.errors.append(f"{where}: {count} узл. — для этой схемы допустимо "
                              f"{', '.join(str(a) for a in allowed)}")
            continue
        size = _size(meta["size"], inst.get("size"))
        floor = 2048 if kind == "keycloak" else 1024
        if size["memory_mb"] < floor:
            ctx.errors.append(f"{where}: память {size['memory_mb']} МБ — для {meta['title']} нужно не меньше {floor}")
        opts_in = dict(inst.get("options") or {})
        opts = _ds_options(kind, mode, opts_in, size, net, mgmt, site, where, ctx)
        members = []
        for i in range(1, count + 1):
            mname = dsv.member_name(name, i)
            msize = opts["agent_size"] if kind == "jenkins" and i > 1 else size
            owner = f"dataservices:{mname}"
            ips, vmids, nodes = inst.get("ips") or [], inst.get("vmids") or [], inst.get("nodes") or []
            node = nodes[i - 1] if i <= len(nodes) else (order[(idx + i - 1) % len(order)] if order else None)
            if node is not None and node not in names:
                ctx.errors.append(f"{where}: узел {node} не входит в кластер контроллера {home['name']} — ВМ "
                                  "сервисов размещаются только в нём")
            members.append({
                "component": "dataservices", "name": mname, "fqdn": f"{mname}.{site['domain']}",
                "vmid": take_vmid(owner, vmids[i - 1] if i <= len(vmids) else None),
                "node": node, "kind": "vm", "privileged": False, "features": [],
                "cores": msize["cores"], "memory_mb": msize["memory_mb"], "disk_gb": msize["disk_gb"], "swap_mb": 0,
                "ip": take_ip(owner, ips[i - 1] if i <= len(ips) else None), "prefix": net.prefixlen,
                "gateway": str(gateway), "bridge": bridge, "vlan": vlan, "nameservers": nameservers,
                "searchdomain": site["domain"], "storage": guests_cfg["storage"], "onboot": True,
                "ha": guests_cfg["ha"] and len(home_nodes) >= 3, "extra_mounts": [],
                "tags": ["tulpar", "dataservices", f"ds-{name}", kind], "index": i,
                "vrrp_priority": max(50, 150 - 10 * (i - 1)), "instance": name, "service": kind,
                "role": ("controller" if i == 1 else "agent") if kind == "jenkins" else None,
            })
        on = [m["node"] for m in members]
        shards = _ds_shards(members) if scheme == "cluster" and kind in ("redis", "valkey") else None
        if shards is not None:
            if any(m["node"] == r["node"] for m, r in shards):
                ctx.warnings.append(f"{where}: основной узел и реплика одного шарда на одном гипервизоре — отказ "
                                    "гипервизора потеряет шард (нужно не меньше двух гипервизоров)")
        elif mode == "ha" and len(set(on)) < len(on):
            ctx.warnings.append(f"{where}: {count} узлов на {len(set(on))} гипервизорах — отказ одного гипервизора "
                                "остановит больше одного узла кластера (добавьте гипервизоры или уменьшите число "
                                "узлов)")
        vip = ro_vip = None
        if mode == "ha" and not (kind in ("redis", "valkey") and scheme == "cluster") and kind not in dsv.NO_VIP:
            vip = take_ip(f"dataservices:{name}:vip", inst.get("vip"))
        elif inst.get("vip"):
            why = ("одиночная ВМ доступна по своему адресу" if mode == "single" else
                   "клиенты кластера с шардами знают все его узлы" if kind in ("redis", "valkey") else
                   "консоль сама выбирает исполнителя")
            ctx.errors.append(f"{where}: VIP не нужен — {why}")
        if kind == "postgresql" and mode == "ha" and (inst.get("ro_vip") or opts.pop("readonly_vip", False)):
            ro_vip = take_ip(f"dataservices:{name}:ro-vip", inst.get("ro_vip"))
        opts.pop("readonly_vip", None)
        vrid = int(inst.get("vrid") or (dsv.vrid_for(vip) if vip else 0)) or None
        ro_vrid = dsv.vrid_for(ro_vip) if ro_vip else None
        if ro_vrid is not None and ro_vrid == vrid:
            ro_vrid = ro_vrid % 255 + 1 if ro_vrid % 255 + 1 != dsv.VRID_LB else ro_vrid % 255 + 2
        resolved.append({
            "name": name, "kind": kind, "title": meta["title"], "version": meta["version"], "mode": mode,
            "scheme": scheme,
            "scheme_title": "одиночная ВМ" if mode == "single" else meta["schemes"][scheme]["title"],
            "size": size, "members": members, "vip": vip, "ro_vip": ro_vip, "vrid": vrid, "ro_vrid": ro_vrid,
            "prefix": net.prefixlen,
            "options": opts, "fqdn": f"{name}.{site['domain']}", "ports": dict(meta["ports"]),
            "group": f"ds-{name}" if mode == "ha" else None, "depends": [],
            "apart": mode == "ha" and shards is None and len(set(on)) == len(on),
        })
    by_name = {i["name"]: i for i in resolved}
    for inst in resolved:      # Keycloak keeps its data in a PostgreSQL instance of the same site
        if inst["kind"] != "keycloak":
            continue
        db = inst["options"]["database"]
        where = f"dataservices.instances[{inst['name']}].options.database"
        if db == "local":
            if inst["mode"] == "ha":
                ctx.errors.append(f"{where}: кластеру Keycloak нужна общая база — укажите экземпляр PostgreSQL")
            continue
        ref = by_name.get(db)
        if ref is None or ref["kind"] != "postgresql":
            ctx.errors.append(f"{where}: «{db}» — нет такого экземпляра PostgreSQL (или local для одиночной ВМ)")
            continue
        inst["depends"] = [db]
    for inst in resolved:
        inst["endpoint"] = dsv.endpoint(inst)
        inst["secrets"] = dsv.secret_names(inst)
    out["instances"] = resolved
    return out


def _ds_options(kind: str, mode: str, o: dict, size: dict, net: ipaddress.IPv4Network, mgmt: dict, site: dict,
                where: str, ctx: _Ctx) -> dict:
    """Normalized ``options`` of an instance; unknown keys are refused (a misspelled option must not be ignored)."""
    dsv = ext.module("tulpar.dataservices")     # reached only with the module installed (_resolve_dataservices)
    known = {"postgresql": {"sync", "max_connections", "clients", "readonly_vip"},
             "mariadb": {"max_connections", "clients"},
             "redis": {"maxmemory_mb", "persistence"}, "valkey": {"maxmemory_mb", "persistence"},
             "rabbitmq": set(), "keycloak": {"database", "hostname"}, "openbao": {"unseal"},
             "ansible": set(), "puppet": {"autosign"}, "jenkins": {"agents", "agent_size"}}[kind]
    extra = sorted(set(o) - known)
    if extra:
        ctx.errors.append(f"{where}.options: неизвестные параметры {', '.join(extra)} (допустимо: "
                          f"{', '.join(sorted(known)) or 'нет'})")

    def num(key: str, lo: int, hi: int, default: int) -> int:
        v = o.get(key, default)
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            ctx.errors.append(f"{where}.options.{key}: целое от {lo} до {hi}")
            return default
        return v

    def clients() -> list[str]:
        v = o.get("clients") or [str(net), mgmt["cidr"]]
        out = []
        for x in v:
            try:
                out.append(str(ipaddress.ip_network(str(x), strict=False)))
            except ValueError:
                ctx.errors.append(f"{where}.options.clients: «{x}» — не сеть (ожидается CIDR)")
        return list(dict.fromkeys(out))

    if kind == "postgresql":
        return {"sync": bool(o.get("sync", False)) and mode == "ha",
                "max_connections": num("max_connections", 20, 10000, 200), "clients": clients(),
                "readonly_vip": bool(o.get("readonly_vip", False))}
    if kind == "mariadb":
        return {"max_connections": num("max_connections", 20, 10000, 300), "clients": clients()}
    if kind in ("redis", "valkey"):
        pers = o.get("persistence", "rdb")
        if pers not in dsv.PERSISTENCE:
            ctx.errors.append(f"{where}.options.persistence: допустимо {', '.join(dsv.PERSISTENCE)}")
            pers = "rdb"
        mm = num("maxmemory_mb", 64, max(64, size["memory_mb"] - 256), max(64, int(size["memory_mb"] * 0.6)))
        return {"maxmemory_mb": mm, "persistence": pers}
    if kind == "keycloak":
        host = str(o.get("hostname") or "")
        if host and not re.fullmatch(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$",
                                     host):
            ctx.errors.append(f"{where}.options.hostname: «{host}» — не DNS-имя")
        return {"database": str(o.get("database") or ("local" if mode == "single" else "")),
                "hostname": host or None}
    if kind == "puppet":
        return {"autosign": bool(o.get("autosign", True))}
    if kind == "jenkins":
        agents = num("agents", 0, 5, 0)
        asz = o.get("agent_size") or {}
        if not isinstance(asz, dict) or set(asz) - {"cores", "memory_mb", "disk_gb"}:
            ctx.errors.append(f"{where}.options.agent_size: {{cores, memory_mb, disk_gb}}")
            asz = {}
        return {"agents": agents, "agent_size": _size({"cores": 2, "memory_mb": 4096, "disk_gb": 60}, asz)}
    if kind == "openbao":
        unseal = o.get("unseal", "shamir")
        if unseal not in dsv.UNSEAL:
            ctx.errors.append(f"{where}.options.unseal: допустимо shamir (ключи у людей) или static (автоматически)")
            unseal = "shamir"
        return {"unseal": unseal}
    return {}


def _ds_shards(members: list[dict]) -> list[tuple[dict, dict]]:
    """Redis/Valkey Cluster: the first half of the members are the primaries of the shards, each member of the other
    half the replica of a primary on another hypervisor where possible (a shard survives the loss of a hypervisor).
    Marks the members (``shard``, ``replica_of``) and returns the (primary, replica) pairs."""
    import itertools
    half = len(members) // 2
    primaries, replicas = members[:half], members[half:]
    # the assignment with the fewest shards on one hypervisor (the first such one: stable for a given placement)
    best = min(itertools.permutations(primaries),
               key=lambda perm: sum(p["node"] == r["node"] for p, r in zip(perm, replicas, strict=True)))
    pairs = list(zip(best, replicas, strict=True))
    for k, (p, r) in enumerate(sorted(pairs, key=lambda pr: pr[0]["index"]), 1):
        p["shard"], r["shard"] = k, k
        p["replica_of"], r["replica_of"] = None, p["name"]
        p["tags"].append(f"ds-{p['instance']}-s{k}")
        r["tags"].append(f"ds-{r['instance']}-s{k}")
    return pairs


def _ds_groups(ds: dict, cluster: str, taken: set[str], ctx: _Ctx) -> list[dict]:
    """Availability groups «apart» of the clusters of data services: HA never puts two members of one instance on
    one hypervisor (the reconciler of the monitor turns them into PVE 9 HA rules)."""
    out = []
    reserved = [g for g in taken if g.startswith("ds-")]
    if reserved and ds.get("instances"):
        ctx.errors.append(f"группы доступности {', '.join(sorted(reserved))}: имена «ds-…» зарезервированы для "
                          "сервисов данных — переименуйте свои")
    if not ds.get("enabled"):
        return out
    for inst in ds["instances"]:
        if inst["mode"] != "ha" or len(inst["members"]) < 2:
            continue
        if inst["apart"]:     # every member on a hypervisor of its own: keep it so
            out.append({"name": inst["group"], "cluster": cluster, "members": {"tags": [inst["group"]], "vmids": []},
                        "policy": "apart", "site": None, "nodes": [], "strict": False, "state": "started",
                        "description": f"Tulpar: узлы {inst['title']} «{inst['name']}» на разных гипервизорах",
                        "generated": True})
        for k in sorted({m["shard"] for m in inst["members"] if m.get("shard")}):   # shards: primary ≠ replica
            pair = [m for m in inst["members"] if m.get("shard") == k]
            if pair[0]["node"] == pair[1]["node"]:
                continue
            tag = f"ds-{inst['name']}-s{k}"
            out.append({"name": tag, "cluster": cluster, "members": {"tags": [tag], "vmids": []}, "policy": "apart",
                        "site": None, "nodes": [], "strict": False, "state": "started",
                        "description": f"Tulpar: шард {k} {inst['title']} «{inst['name']}» — основной узел и реплика "
                                       "на разных гипервизорах", "generated": True})
    return out


def _k8s_groups(devops: dict, cluster: str, taken: set[str], ctx: _Ctx) -> list[dict]:
    """Availability groups «apart» for the control planes and the workers (≥ 2 VMs each): the reconciler of the
    monitor turns them into PVE 9 HA rules, so HA never puts two VMs of one role on one hypervisor."""
    if not devops["enabled"]:
        return []
    out = []
    for name, tag, vms, label in (("k8s-control-planes", "k8s-cp", devops["control_planes"], "плоскости управления"),
                                  ("k8s-workers", "k8s-worker", devops["workers"], "рабочие узлы")):
        if len(vms) < 2:
            continue
        if name in taken:
            ctx.errors.append(f"группа доступности {name} зарезервирована для Kubernetes (devops) — переименуйте свою")
            continue
        out.append({"name": name, "cluster": cluster, "members": {"tags": [tag], "vmids": []}, "policy": "apart",
                    "site": None, "nodes": [], "strict": False, "state": "started",
                    "description": f"Tulpar: {label} Kubernetes на разных гипервизорах", "generated": True})
    return out


def _link_lb_k8s(comps: dict, ctx: _Ctx) -> None:
    """Publish the Kubernetes API on the HAProxy VIP when the add-on uses the load balancer."""
    dv, lb = comps["devops"], comps["lb"]
    if not (dv["enabled"] and lb["enabled"] and dv["api_endpoint"] and dv["api_endpoint"]["via"] == "lb"):
        return
    if any(s["port"] == 6443 for s in lb["services"]):
        ctx.errors.append("lb.services: порт 6443 зарезервирован под API Kubernetes (комплект DevOps)")
        return
    # a control plane is up when its API is ready (TLS GET /readyz, open to anyone in a kubeadm cluster), not when
    # its port accepts: one starting or out of etcd answered «forbidden» and EOF through the balancer (the stand,
    # 14.12). When none is ready they all still take traffic (backups without a check, 1.56.4): one plane whose readyz
    # was late under load got refused through the VIP («0 active and 0 backup servers left») — the API's own answer is
    # better
    lb["services"].append({
        "name": "k8s-api", "port": 6443, "mode": "tcp", "balance": "roundrobin", "check": "ssl",
        "check_path": "/readyz", "fallback": True,
        "backends": [{"name": g["name"], "address": g["ip"], "port": 6443} for g in dv["control_planes"]],
    })


def _expand_vlans(items: list, zone: str, ctx: _Ctx) -> tuple[list[dict], list[dict]]:
    vnets: list[dict] = []
    subnets: list[dict] = []
    for item in items:
        if isinstance(item, str):
            lo, _, hi = item.partition("-")
            lo_i, hi_i = int(lo), int(hi or lo)
            if not (1 <= lo_i <= hi_i <= 4094) or hi_i - lo_i > 1000:
                ctx.errors.append(f"sdn.vlans: неверный диапазон '{item}'")
                continue
            for v in range(lo_i, hi_i + 1):
                vnets.append({"id": f"v{v}", "zone": zone, "tag": v, "alias": f"VLAN {v}",
                              "vlanaware": False, "isolate_ports": False})
            continue
        vid = item["id"]
        vnet_id = item.get("name") or f"v{vid}"
        vnets.append({"id": vnet_id, "zone": item.get("zone", zone), "tag": vid,
                      "alias": item.get("alias", item.get("name", f"VLAN {vid}")),
                      "vlanaware": False, "isolate_ports": False})
        if item.get("cidr"):
            subnets.append({"vnet": vnet_id, "cidr": item["cidr"], "gateway": item.get("gateway"),
                            "snat": item.get("snat", False), "dhcp_range": item.get("dhcp_range", []),
                            "dns_zone_prefix": item.get("dns_zone_prefix")})
    return vnets, subnets


def _resolve_sdn(c: dict, site: dict, mgmt: dict, nodes: list[dict], comps: dict, ctx: _Ctx,
                 fabric_env: dict | None = None) -> dict:
    """``components.sdn``. ``fabric_env`` ({seed, network, topology}) enables the stage 3 fabric
    (``components.sdn.fabric``): its controller, zone, VNets and subnets are generated into the lists below and go
    through the same defaults and validation as the explicit ones."""
    enabled = bool(c.get("enabled", False))
    default_zone = c.get("default_zone", "vlan")
    zones = [dict(z) for z in c.get("zones") or []]
    if not any(z["id"] == default_zone for z in zones):
        zones.insert(0, {"id": default_zone, "type": "vlan", "bridge": mgmt["bridge"]})
    vnets = [dict(v) for v in c.get("vnets") or []]
    subnets = [dict(s) for s in c.get("subnets") or []]
    v2, s2 = _expand_vlans(c.get("vlans") or [], default_zone, ctx)
    vnets += v2
    subnets += s2
    controllers = [dict(x) for x in c.get("controllers") or []]
    fabric, fabric_model = None, {}
    if fabric_env and c.get("fabric") is not None and not ext.has("tulpar.ipam"):
        # the EVPN fabric and its IPAM: closed modules (docs/STAGE17.md §4) — the zones of the base stay
        ctx.warnings.append("components.sdn.fabric: сетевая фабрика EVPN не входит в эту редакцию — раздел не "
                            "применяется")
    elif fabric_env and c.get("fabric") is not None:
        fabric, fabric_model, gen = _resolve_fabric(c["fabric"], enabled, nodes, zones, vnets, subnets, controllers,
                                                    fabric_env, ctx)
        zones += gen["zones"]
        vnets += gen["vnets"]
        subnets += gen["subnets"]
        controllers += gen["controllers"]
    elif fabric_env and enabled:
        unused = [n["name"] for n in fabric_env["seed"]["nodes"] if n.get("fabric")]
        if unused:
            ctx.warnings.append(f"nodes[].fabric задан у узлов {', '.join(unused)}, но фабрика (components.sdn.fabric) "
                                "не описана — настройки не используются")
    pdns = comps["powerdns"]
    dns_plugin = None
    if pdns["enabled"] and pdns["sdn_integration"]:
        dns_plugin = {"id": "tulpardns", "type": "powerdns",
                      "url": f"http://{pdns['instances'][0]['ip']}:{pdns['api_port']}/api/v1/servers/localhost",
                      "ttl": 300}
    node_ips = [n["ip"] for n in nodes]
    for z in zones:
        z.setdefault("ipam", "pve")
        if z["type"] in ("vlan", "qinq") and "bridge" not in z:
            z["bridge"] = mgmt["bridge"]
        if z["type"] == "vxlan" and not z.get("peers"):
            z["peers"] = node_ips
        if z["type"] == "vxlan":
            z.setdefault("mtu", 1450)
        if z["type"] == "evpn" and not z.get("controller"):
            ctx.errors.append(f"sdn.zones[{z['id']}]: зона evpn требует controller")
        if dns_plugin and z["type"] in ("simple", "vlan", "evpn", "vxlan", "qinq"):
            z.setdefault("dns", dns_plugin["id"])
            z.setdefault("reversedns", dns_plugin["id"])
            z.setdefault("dnszone", site["domain"])
    zone_ids = {z["id"] for z in zones}
    if len(zone_ids) != len(zones):
        ctx.errors.append("sdn.zones: повторяющиеся id")
    seen_vnets: set[str] = set()
    seen_tags: dict[tuple[str, int], str] = {}
    for v in vnets:
        v.setdefault("vlanaware", False)
        v.setdefault("isolate_ports", False)
        v.setdefault("alias", v["id"])
        if v["id"] in seen_vnets:
            ctx.errors.append(f"sdn: VNet {v['id']} определён дважды")
        seen_vnets.add(v["id"])
        if v["zone"] not in zone_ids:
            ctx.errors.append(f"sdn: VNet {v['id']} ссылается на неизвестную зону {v['zone']}")
        if not re.fullmatch(r"^[a-z][a-z0-9]{0,7}$", v["id"]):
            ctx.errors.append(f"sdn: имя VNet '{v['id']}' — до 8 символов [a-z0-9], с буквы")
        zt = next((z["type"] for z in zones if z["id"] == v["zone"]), None)
        if zt in ("vlan", "qinq", "vxlan", "evpn") and not v.get("tag"):
            ctx.errors.append(f"sdn: VNet {v['id']} в зоне {zt} требует tag")
        if zt in ("vlan", "qinq") and v.get("tag") and not 1 <= v["tag"] <= 4094:
            ctx.errors.append(f"sdn: VNet {v['id']}: VLAN {v['tag']} вне 1–4094")
        if v.get("tag"):
            key = (v["zone"], v["tag"])
            if key in seen_tags:
                ctx.errors.append(f"sdn: tag {v['tag']} в зоне {v['zone']} у {seen_tags[key]} и {v['id']}")
            seen_tags[key] = v["id"]
    for s in subnets:
        s.setdefault("snat", False)
        s.setdefault("dhcp_range", [])
        if s["vnet"] not in seen_vnets:
            ctx.errors.append(f"sdn: подсеть {s['cidr']} ссылается на неизвестный VNet {s['vnet']}")
        try:
            net = ipaddress.ip_network(s["cidr"], strict=False)
        except ValueError as exc:
            ctx.errors.append(f"sdn: подсеть {s['cidr']}: {exc}")
            continue
        s["cidr"] = str(net)
        if not s.get("gateway") and net.version == 4 and net.prefixlen < 31:
            s["gateway"] = str(net.network_address + 1)
        if s.get("gateway") and ipaddress.ip_address(s["gateway"]) not in net:
            ctx.errors.append(f"sdn: шлюз {s['gateway']} вне подсети {net}")
        for rng in s["dhcp_range"]:
            a, b = rng.split("-")
            if ipaddress.ip_address(a) not in net or ipaddress.ip_address(b) not in net:
                ctx.errors.append(f"sdn: DHCP-диапазон {rng} вне подсети {net}")
        zt = next((z for z in zones for v in vnets if v["id"] == s["vnet"] and z["id"] == v["zone"]), None)
        if s["dhcp_range"] and zt and not zt.get("dhcp"):
            if zt["type"] == "simple":
                zt["dhcp"] = "dnsmasq"
            else:
                ctx.warnings.append(f"sdn: DHCP в EVI SDN поддерживается только в зонах simple — "
                                    f"диапазон {s['dhcp_range']} для {s['vnet']} будет только записан в IPAM")
    for x in controllers:
        if x["type"] == "evpn" and not x.get("fabric"):  # the fabric controller takes its peers from the fabric
            x.setdefault("asn", 65000)
            x.setdefault("peers", node_ips)
    if any(z["type"] == "evpn" for z in zones) and enabled:
        ctx.warnings.append("EVPN требует пакет frr-pythontools на узлах — будет установлен")
    for v in vnets:  # the platform takes an ASCII alias only: what the role and the console send (pvenames)
        if v.get("alias") is not None:
            v["alias"] = pvenames.pve_alias(v["alias"]) or None
    return {
        "enabled": enabled,
        "default_zone": default_zone,
        "zones": zones,
        "vnets": vnets,
        "subnets": subnets,
        "controllers": controllers,
        "ipams": [dict(x) for x in c.get("ipams") or []],
        "dns_plugin": dns_plugin,
        "fabric": fabric,
        "fabric_model": fabric_model,
    }


# --- stage 3: SDN fabric — EVPN-VXLAN over a PVE SDN fabric, one per cluster ------------------------------------
#
# docs/STAGE3.md §2. Every PVE cluster gets the fabric "tulpar" in its own /etc/pve/sdn: loopbacks (fabric ip_prefix,
# node ip, dummy_tulpar /32, BGP router-id and VXLAN source) and — WireGuard underlay — tunnel addresses (wg0) come
# from two ranges by the node's seed slot, so a node keeps its addresses when nodes are appended. Node IP ≠ tunnel IP:
# with equal addresses PVE emits every peer route twice. The EVPN controller, zone, VNets and subnets are generated
# into the SDN lists (the role's pve_object steps create them); the fabric, its nodes and the WireGuard peers are
# created by `tulpar fabric apply` (tulpar.fabric) before the controller. Equal VNIs of different clusters are not
# connected (interconnect: docs/STAGE3.md §8).

FABRIC_ID = "tulpar"
FABRIC_PREFIX = "10.250.0.0/23"   # lower half: WireGuard tunnels, upper half: loopbacks
FABRIC_PORT = 51820
FABRIC_KEEPALIVE = 25
FABRIC_ASN = 65000
FABRIC_ZONE = "fabric"
FABRIC_VRF_VXLAN = 4000
FABRIC_OSPF_AREA = "0"
FABRIC_ROUTE_MAP = "tulpar_in"           # local exit: remote clusters' default routes get a lower preference
FABRIC_PREFIX_LIST = "tulpar_default"
FABRIC_REMOTE_EXIT_PREF = 50             # BGP local preference of other clusters' default routes (own: 100)
WG_OVERHEAD = 60        # outer IPv4 20 + UDP 8 + WireGuard data header 16 + authentication tag 16
VXLAN_OVERHEAD = 50     # outer IPv4 20 + UDP 8 + VXLAN 8 + inner Ethernet 14
WG_LINK_MTU = 1420      # MTU of the wg0 link PVE creates: the kernel default (the fabric has no MTU option)
MIN_VNET_MTU = 1280     # IPv6 minimum link MTU


def _net4(text: Any, where: str, ctx: _Ctx) -> ipaddress.IPv4Network | None:
    try:
        net = ipaddress.ip_network(str(text), strict=False)
    except ValueError as exc:
        ctx.errors.append(f"{where}: {exc}")
        return None
    if net.version != 4:
        ctx.errors.append(f"{where}: фабрика поддерживает только IPv4 ({net})")
        return None
    return net


def _slot_ip(net: ipaddress.IPv4Network, index: int) -> str | None:
    """Address of seed slot ``index``: the (index + 1)-th host of ``net``; None when the range is exhausted."""
    if net.num_addresses < 4 or index + 1 >= net.num_addresses - 1:
        return None
    return str(net.network_address + index + 1)


def _fabric_ranges(f: dict, wg: bool, ctx: _Ctx) -> tuple[Any, Any, Any]:
    """(prefix, loopbacks, tunnels): halves of ``prefix`` (lower = tunnels, upper = loopbacks) unless overridden;
    tunnels only for the WireGuard underlay. ``prefix`` is None when both ranges are explicit."""
    prefix = None
    halves: tuple[Any, Any] = (None, None)
    if "loopbacks" not in f or (wg and "tunnels" not in f):
        prefix = _net4(f.get("prefix", FABRIC_PREFIX), "sdn.fabric.prefix", ctx)
        if prefix is not None and prefix.prefixlen > 29:
            ctx.errors.append(f"sdn.fabric.prefix {prefix}: нужна сеть не меньше /29 — нижняя половина для туннелей, "
                              "верхняя для loopback")
        elif prefix is not None:
            lower, upper = prefix.subnets(prefixlen_diff=1)
            halves = (lower, upper)
    loopbacks = _net4(f["loopbacks"], "sdn.fabric.loopbacks", ctx) if "loopbacks" in f else halves[1]
    tunnels = None
    if wg:
        tunnels = _net4(f["tunnels"], "sdn.fabric.tunnels", ctx) if "tunnels" in f else halves[0]
    return prefix, loopbacks, tunnels


def _fabric_others(network: dict, subnets: list[dict]) -> list[tuple[str, Any]]:
    """Networks the fabric ranges and VNets must not overlap: management, Ceph, corosync, migration, SDN subnets."""
    out: list[tuple[str, Any]] = [("сеть управления", ipaddress.ip_network(network["management"]["cidr"]))]
    for key, title in (("ceph_public", "сеть Ceph public"), ("ceph_cluster", "сеть Ceph cluster")):
        v = network.get(key) or {}
        if v.get("dedicated"):
            out.append((title, ipaddress.ip_network(v["cidr"], strict=False)))
    for i, c in enumerate(network.get("corosync") or []):
        out.append((f"кольцо corosync link{i + 1}", ipaddress.ip_network(c["cidr"], strict=False)))
    if network.get("migration"):
        out.append(("сеть миграции", ipaddress.ip_network(network["migration"]["cidr"], strict=False)))
    for s in subnets:
        try:
            out.append((f"подсеть SDN VNet {s.get('vnet')}", ipaddress.ip_network(str(s["cidr"]), strict=False)))
        except (KeyError, ValueError):
            continue  # reported by the SDN subnet validation
    return out


def _fabric_overlaps(own: list[tuple[str, Any]], others: list[tuple[str, Any]], ctx: _Ctx) -> None:
    for i, (name, net) in enumerate(own):
        for oname, onet in others + own[:i]:
            if net.version == onet.version and net.overlaps(onet):
                ctx.errors.append(f"sdn.fabric: {name} {net} пересекается с: {oname} ({onet})")


def _fabric_clashes(reserved: set[str], zones: list[dict], vnets: list[dict], controllers: list[dict],
                    fvnet_ids: set[str], ctx: _Ctx) -> None:
    """Explicit SDN objects must not use the fabric's ids: «tulpar» (controller and fabric) and the fabric zone."""
    names = ", ".join(sorted(reserved))
    for kind, items in (("sdn.zones", zones), ("sdn.controllers", controllers), ("sdn.vnets", vnets)):
        for x in items:
            if x.get("id") in reserved:
                ctx.errors.append(f"{kind}[{x['id']}]: id {x['id']} занят фабрикой Tulpar (зарезервированы: {names}) — "
                                  "выберите другое имя или sdn.fabric.zone")
    for v in vnets:
        if v.get("id") in fvnet_ids:
            ctx.errors.append(f"VNet {v['id']} описан и в sdn.vnets, и в sdn.fabric.vnets")


def _fabric_vnets(f: dict, reserved: set[str], ctx: _Ctx) -> list[dict]:
    out: list[dict] = []
    seen: set[str] = set()
    for v in f.get("vnets") or []:
        vid = v["id"]
        where = f"sdn.fabric.vnets[{vid}]"
        if vid in reserved:
            ctx.errors.append(f"{where}: имя {vid} зарезервировано ({', '.join(sorted(reserved))})")
        if vid in seen:
            ctx.errors.append(f"{where}: VNet указан дважды")
        seen.add(vid)
        cidr, gw = None, v.get("gateway")
        if v.get("cidr"):
            net = _net4(v["cidr"], where, ctx)
            if net is not None:
                cidr = str(net)
                gw = gw or (str(net.network_address + 1) if net.prefixlen < 31 else None)
                if gw and (ipaddress.ip_address(gw) not in net
                           or ipaddress.ip_address(gw) in (net.network_address, net.broadcast_address)):
                    ctx.errors.append(f"{where}: шлюз {gw} вне подсети {net} (или её адрес сети/широковещательный)")
        elif gw:
            ctx.errors.append(f"{where}: gateway задан без cidr")
        if v.get("snat") and not v.get("cidr"):
            ctx.errors.append(f"{where}: snat требует cidr")
        out.append({"id": vid, "vni": int(v["vni"]), "cidr": cidr, "gateway": gw if cidr else None,
                    "snat": bool(v.get("snat", False)), "alias": v.get("alias") or vid})
    return out


def _fabric_vni_errors(fvnets: list[dict], vrf_vxlan: int, zones: list[dict], vnets: list[dict], ctx: _Ctx,
                       tenants: list[dict] | None = None, ipam: dict | None = None) -> None:
    """A VNI is global on a node: the fabric's VNIs must differ from each other and from the explicit VXLAN/EVPN
    zones (their VNets' tags and EVPN zones' vrf_vxlan); the IPAM's tenants (VRFs) take an L3 VNI each. The VNI range
    of an IPAM pool is the pool's own: no VNI but its segments' and tenants' in it."""
    used: dict[int, str] = {}
    ztype = {z["id"]: z.get("type") for z in zones}
    for z in zones:
        if z.get("type") == "evpn" and z.get("vrf_vxlan"):
            used.setdefault(int(z["vrf_vxlan"]), f"зона {z['id']} (vrf_vxlan)")
    for v in vnets:
        if ztype.get(v.get("zone")) in ("vxlan", "evpn") and v.get("tag"):
            used.setdefault(int(v["tag"]), f"VNet {v['id']} зоны {v['zone']}")
    claims = [(vrf_vxlan, "зона фабрики (vrf_vxlan)")] + [(v["vni"], f"VNet фабрики {v['id']}") for v in fvnets]
    claims += [(t["vrf_vxlan"], f"арендатор IPAM {t['id']} (VRF)") for t in tenants or []]
    for vni, owner in claims:
        if vni in used:
            ctx.errors.append(f"sdn.fabric: VNI {vni} используется дважды — {used[vni]} и {owner}")
        else:
            used[vni] = owner
    mine = {int(v["vni"]) for v in fvnets if v.get("segment")} | {int(t["vrf_vxlan"]) for t in tenants or []}
    ipam_mod = ext.module("tulpar.ipam")        # reached only with the fabric's modules installed
    for pl in (ipam or {}).get("pools") or []:
        try:
            lo, hi = ipam_mod.vni_range(pl.get("vni"))
        except (ipam_mod.IpamError, ValueError):
            continue  # reported by the IPAM's check
        for vni in sorted(x for x in used if lo <= x <= hi and x not in mine):
            ctx.errors.append(f"sdn.fabric.ipam.pools[{pl.get('name')}]: диапазон VNI {lo}-{hi} пересекается с: "
                              f"{used[vni]} (VNI {vni})")


def _fabric_mtu(f: dict, wg: bool, mgmt_mtu: int, ctx: _Ctx) -> dict:
    """VNet MTU: underlay − overhead (WireGuard 60 + VXLAN 50; routed: VXLAN 50). Over WireGuard a VXLAN packet must
    also fit into the wg0 link (MTU 1420, PVE sets none): the VNet MTU never exceeds 1420 − 50 = 1370."""
    underlay = int(f.get("underlay_mtu") or mgmt_mtu or 1500)
    overhead = WG_OVERHEAD + VXLAN_OVERHEAD if wg else VXLAN_OVERHEAD
    tunnel = min(underlay - WG_OVERHEAD, WG_LINK_MTU) if wg else None
    vmax = tunnel - VXLAN_OVERHEAD if tunnel is not None else underlay - VXLAN_OVERHEAD
    want = f.get("mtu", "auto")
    vnet = vmax if want == "auto" else int(want)
    what = f"WireGuard {WG_OVERHEAD} + VXLAN {VXLAN_OVERHEAD}" if wg else f"VXLAN {VXLAN_OVERHEAD}"
    if underlay < MIN_VNET_MTU + overhead:
        ctx.errors.append(f"sdn.fabric: MTU подложки {underlay} меньше {MIN_VNET_MTU} + {overhead} ({what}) — VNet "
                          f"не получат MTU {MIN_VNET_MTU}, обязательный для IPv6; увеличьте MTU сети "
                          "(sdn.fabric.underlay_mtu, network.management.mtu)")
    elif want != "auto" and vnet > vmax:
        why = (f"туннель wg0 (MTU {WG_LINK_MTU}) − VXLAN {VXLAN_OVERHEAD}" if wg and tunnel == WG_LINK_MTU
               else f"MTU подложки {underlay} − {what}")
        ctx.errors.append(f"sdn.fabric.mtu {vnet} больше допустимого {vmax}: {why}")
    elif want != "auto" and vnet < MIN_VNET_MTU:
        ctx.errors.append(f"sdn.fabric.mtu {vnet} меньше {MIN_VNET_MTU} (минимум IPv6)")
    return {"underlay": underlay, "overhead": overhead, "vnet": vnet, "max": vmax, "tunnel": tunnel}


def _fabric_addresses(nodes: list[dict], fin: dict[str, dict], loopbacks: Any, tunnels: Any,
                      ctx: _Ctx) -> dict[str, tuple[str | None, str | None]]:
    """{node: (loopback, tunnel)} by seed slot; ``nodes[].fabric.loopback`` overrides the loopback."""
    out: dict[str, tuple[str | None, str | None]] = {}
    owner: dict[str, str] = {}
    for n in sorted(nodes, key=lambda x: x["index"]):
        name, idx = n["name"], n["index"]
        explicit = (fin.get(name) or {}).get("loopback")
        if explicit:
            ip = ipaddress.ip_address(explicit)
            if ip not in loopbacks or ip in (loopbacks.network_address, loopbacks.broadcast_address):
                ctx.errors.append(f"узел {name}: nodes[].fabric.loopback {ip} вне диапазона loopback {loopbacks} — "
                                  "адрес узла должен лежать в ip_prefix фабрики")
            lo: str | None = str(ip)
        else:
            lo = _slot_ip(loopbacks, idx)
            if lo is None:
                ctx.errors.append(f"узел {name}: в диапазоне loopback {loopbacks} нет адреса для позиции {idx + 1} "
                                  "в seed — расширьте диапазон (sdn.fabric.prefix или sdn.fabric.loopbacks)")
        tun = _slot_ip(tunnels, idx) if tunnels is not None else None
        if tunnels is not None and tun is None:
            ctx.errors.append(f"узел {name}: в диапазоне туннелей {tunnels} нет адреса для позиции {idx + 1} в seed — "
                              "расширьте диапазон (sdn.fabric.prefix или sdn.fabric.tunnels)")
        for ip_text, what in ((lo, "loopback"), (tun, "адрес туннеля")):
            if ip_text is None:
                continue
            if owner.get(ip_text, name) != name:
                ctx.errors.append(f"sdn.fabric: {what} {ip_text} получили два узла — {owner[ip_text]} и {name}")
            owner.setdefault(ip_text, name)
        out[name] = (lo, tun)
    return out


def _fabric_endpoints(nodes: list[dict], fin: dict[str, dict], ranges: list[Any], ctx: _Ctx) -> dict[str, str]:
    """WireGuard endpoint of every node: ``nodes[].fabric.endpoint`` or the management address."""
    out: dict[str, str] = {}
    seen: dict[str, str] = {}
    for n in nodes:
        ep = str((fin.get(n["name"]) or {}).get("endpoint") or n["ip"])
        for net in ranges:
            if net is not None and ipaddress.ip_address(ep) in net:
                ctx.errors.append(f"узел {n['name']}: endpoint {ep} внутри диапазона фабрики {net} — WireGuard "
                                  "соединяет узлы по сети подложки")
        if ep in seen:
            ctx.errors.append(f"узлы {seen[ep]} и {n['name']}: одинаковый endpoint WireGuard {ep}")
        seen.setdefault(ep, n["name"])
        out[n["name"]] = ep
    return out


def _fabric_exits(f: dict, clusters: list[dict], known: set[str], ctx: _Ctx) -> dict[str, list[str]]:
    """{cluster: exit nodes}. auto: the first node of every site of the cluster; a single-site cluster gets its first
    two nodes (one exit node would be a single point of egress failure). A list: its nodes of each cluster."""
    want = f.get("exit_nodes", "auto")
    out: dict[str, list[str]] = {}
    if want == "auto":
        for cl in clusters:
            per_site = list(cl["sites"].values())
            out[cl["name"]] = list(per_site[0][:2]) if len(per_site) == 1 else [v[0] for v in per_site]
        return out
    for x in want:
        if x not in known:
            ctx.errors.append(f"sdn.fabric.exit_nodes: неизвестный узел {x}")
    for cl in clusters:
        out[cl["name"]] = [x for x in want if x in cl["nodes"]]
        if want and not out[cl["name"]] and len(clusters) > 1:
            ctx.errors.append(f"sdn.fabric.exit_nodes: в кластере {cl['name']} нет ни одного выходного узла из "
                              "списка — добавьте узлы этого кластера (exit_nodes: [] — фабрика без выхода наружу)")
    return out


def _fabric_primary(f: dict, clusters: list[dict], exits: dict[str, list[str]], known: set[str],
                    ctx: _Ctx) -> dict[str, str | None]:
    out: dict[str, str | None] = {cl["name"]: None for cl in clusters}
    p = f.get("exit_primary")
    if p is None:
        return out
    if p not in known:
        ctx.errors.append(f"sdn.fabric.exit_primary: неизвестный узел {p}")
        return out
    cname = next(cl["name"] for cl in clusters if p in cl["nodes"])
    if p not in exits[cname]:
        ctx.errors.append(f"sdn.fabric.exit_primary: {p} не входит в выходные узлы кластера {cname} "
                          f"({', '.join(exits[cname]) or 'нет'})")
    else:
        out[cname] = p
    return out


def _fabric_interconnect(f: dict, clusters: list[dict], proto: str, enabled: bool, ctx: _Ctx) -> bool:
    """Several clusters joined by EVPN (docs/STAGE3.md §8): ``auto`` (default) — on with several clusters over the
    WireGuard underlay; a routed underlay needs the customer's network between the clusters and is not joined."""
    want = f.get("interconnect", "auto")
    multi = len(clusters) > 1
    if want == "auto":
        if multi and proto != "wireguard" and enabled:
            ctx.warnings.append(f"фабрика SDN: подложка {proto} — кластеры не соединяются (соединение кластеров EVPN "
                                "работает поверх подложки wireguard)")
        return multi and proto == "wireguard"
    if want and proto != "wireguard":
        ctx.errors.append(f"sdn.fabric.interconnect: соединение кластеров — только с подложкой wireguard (задана "
                          f"{proto})")
        return False
    if want and not multi and enabled:
        ctx.warnings.append("sdn.fabric.interconnect: кластер один — соединять нечего")
    return bool(want) and multi


def _anycast_mac(site: str, zone: str) -> str:
    """The anycast gateway MAC of the fabric zone, the same in every cluster (a VM moved to another cluster keeps
    its gateway's ARP entry): locally administered unicast (02:…), derived from the site and the zone."""
    h = hashlib.sha256(f"tulpar-anycast:{site}:{zone}".encode()).digest()
    return "02:" + ":".join(f"{b:02X}" for b in h[:5])


def _fabric_endpoint(host: str, port: int | None) -> str:
    return f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"


def _fabric_interconnect_model(models: dict[str, dict], clusters: list[dict], addr: dict, endpoints: dict,
                               exits: dict[str, list[str]], tunnels: Any, port: int | None, local_exit: bool) -> None:
    """Every node of the other clusters is an external node of a cluster's fabric (loopback, endpoint, allowed IPs —
    its public key comes from its own cluster at deployment) and a peer of every node here; the route map of the
    local exit lowers the default routes of the other clusters' exit nodes."""
    cluster_of = {x: cl["name"] for cl in clusters for x in cl["nodes"]}
    for cl in clusters:
        m = models[cl["name"]]
        ext = []
        for c2 in clusters:
            if c2 is cl:
                continue
            for x in c2["nodes"]:
                lo, tun = addr.get(x, (None, None))
                if lo is None or tun is None:
                    continue
                ext.append({"node": x, "cluster": cluster_of[x], "ip": lo,
                            "endpoint": _fabric_endpoint(endpoints[x], port),
                            "allowed_ips": [f"{lo}/32", f"{tun}/32"], "tunnel": f"{tun}/{tunnels.prefixlen}"})
        m["externals"] = ext
        for n in m["nodes"]:
            n["external_peers"] = [e["node"] for e in ext]
        remote = [addr[x][0] for c2 in clusters if c2 is not cl for x in exits[c2["name"]] if addr.get(x)]
        m["local_exit"] = {"route_map": FABRIC_ROUTE_MAP, "prefix_list": FABRIC_PREFIX_LIST, "remote_exits": remote,
                           "local_pref": FABRIC_REMOTE_EXIT_PREF} if local_exit else None


def _fabric_node_checks(nodes: list[dict], fin: dict[str, dict], proto: str, enabled: bool, ctx: _Ctx) -> None:
    for n in nodes:
        mine = fin.get(n["name"]) or {}
        if proto == "wireguard":
            if mine.get("interfaces") and enabled:
                ctx.warnings.append(f"узел {n['name']}: nodes[].fabric.interfaces не используются подложкой wireguard "
                                    "(туннель wg0 создаётся сам)")
            continue
        if not mine.get("interfaces"):
            ctx.errors.append(f"узел {n['name']}: подложка {proto} требует nodes[].fabric.interfaces — "
                              "маршрутизируемые интерфейсы фабрики (без адресов, unnumbered)")
        if mine.get("endpoint") and enabled:
            ctx.warnings.append(f"узел {n['name']}: nodes[].fabric.endpoint используется только подложкой wireguard")


def _fabric_node_model(name: str, members: list[str], addr: dict, endpoints: dict, fin: dict, port: int | None,
                       tunnels: Any) -> dict:
    lo, tun = addr.get(name, (None, None))
    if tunnels is not None:
        ifaces: list[dict] = [{"name": "wg0", "listen_port": port, "ip": f"{tun}/{tunnels.prefixlen}"}]
        peers = [x for x in members if x != name]
    else:
        ifaces = [{"name": i} for i in (fin.get(name) or {}).get("interfaces") or []]
        peers = []
    return {"node": name, "ip": lo, "endpoint": endpoints.get(name), "interfaces": ifaces, "peers": peers}


def _resolve_fabric(f: dict, enabled: bool, nodes: list[dict], zones: list[dict], vnets: list[dict],
                    subnets: list[dict], controllers: list[dict], env: dict,
                    ctx: _Ctx) -> tuple[dict | None, dict, dict]:
    """(``components.sdn.fabric`` — the seed section resolved, ``fabric_model`` — {cluster: model}, generated SDN
    objects {zones, vnets, subnets, controllers}). docs/STAGE3.md §2."""
    gen: dict[str, list[dict]] = {"zones": [], "vnets": [], "subnets": [], "controllers": []}
    proto = f.get("underlay", "wireguard")
    wg = proto == "wireguard"
    zone_id = f.get("zone", FABRIC_ZONE)
    vrf_vxlan = int(f.get("vrf_vxlan", FABRIC_VRF_VXLAN))
    reserved = {FABRIC_ID, zone_id}
    fvnets = _fabric_vnets(f, reserved, ctx)
    ipam_sec = f.get("ipam") or None
    ipam_mod = ext.module("tulpar.ipam")        # the caller resolves the fabric only with it installed
    ctx.errors.extend(ipam_mod.check(ipam_sec))
    tenants = ipam_mod.as_zones(ipam_sec)
    for t in tenants:
        if t["id"] in reserved:
            ctx.errors.append(f"sdn.fabric.ipam.tenants[{t['id']}]: имя {t['id']} занято фабрикой")
    known_ids = {v["id"] for v in fvnets}
    for v in ipam_mod.as_vnets(ipam_sec):
        if v["id"] in known_ids or v["id"] in reserved:
            ctx.errors.append(f"sdn.fabric.ipam.segments[{v['id']}]: имя занято VNet фабрики")
        known_ids.add(v["id"])
        fvnets.append(v)
    _fabric_clashes(reserved | {t["id"] for t in tenants}, zones, vnets, controllers, known_ids, ctx)
    _fabric_vni_errors(fvnets, vrf_vxlan, zones, vnets, ctx, tenants, ipam_sec)
    prefix, loopbacks, tunnels = _fabric_ranges(f, wg, ctx)
    if loopbacks is None or (wg and tunnels is None):
        return None, {}, gen  # errors recorded: the caller raises SeedError
    own = [("диапазон loopback", loopbacks)] + ([("диапазон туннелей", tunnels)] if wg else [])
    own += [(f"подсеть VNet {v['id']}", ipaddress.ip_network(v["cidr"])) for v in fvnets if v["cidr"]]
    others = _fabric_others(env["network"], subnets)
    _fabric_overlaps(own, others, ctx)
    # a pool of the IPAM is its own: nothing but its segments in it
    for pl in (ipam_sec or {}).get("pools") or []:
        try:
            pnet = ipaddress.ip_network(str(pl.get("cidr")))
        except ValueError:
            continue  # reported by the IPAM's check
        for oname, onet in others + [x for x in own if not x[0].startswith("подсеть VNet ")] + [
                (f"подсеть VNet {v['id']}", ipaddress.ip_network(v["cidr"])) for v in fvnets
                if v["cidr"] and not v.get("segment")]:
            if onet.version == pnet.version and pnet.overlaps(onet):
                ctx.errors.append(f"sdn.fabric.ipam.pools[{pl.get('name')}]: {pnet} пересекается с: {oname} ({onet})")
    mtu = _fabric_mtu(f, wg, env["network"]["management"].get("mtu"), ctx)
    fin = {n["name"]: n.get("fabric") or {} for n in env["seed"]["nodes"]}
    _fabric_node_checks(nodes, fin, proto, enabled, ctx)
    addr = _fabric_addresses(nodes, fin, loopbacks, tunnels, ctx)
    endpoints = _fabric_endpoints(nodes, fin, [loopbacks, tunnels], ctx) if wg else {}
    clusters = env["topology"]["clusters"]
    known = {n["name"] for n in nodes}
    exits = _fabric_exits(f, clusters, known, ctx)
    primary = _fabric_primary(f, clusters, exits, known, ctx)
    interconnect = _fabric_interconnect(f, clusters, proto, enabled, ctx)
    local_exit = interconnect and bool(f.get("local_exit", True))
    anycast_mac = _anycast_mac(env["seed"]["site"]["name"], zone_id) if interconnect else None
    port = int(f.get("port", FABRIC_PORT)) if wg else None
    keepalive = int(f.get("keepalive", FABRIC_KEEPALIVE)) if wg else None
    asn = int(f.get("asn", FABRIC_ASN))
    local_routing = bool(f.get("exit_local_routing", False))
    advertise = bool(f.get("advertise_subnets", False))
    site_of = {n["name"]: n["site"] for n in nodes}
    models: dict[str, dict] = {}
    for cl in clusters:
        members = list(cl["nodes"])
        models[cl["name"]] = {
            "id": FABRIC_ID, "cluster": cl["name"], "protocol": proto, "ip_prefix": str(loopbacks),
            "tunnels": str(tunnels) if wg else None, "port": port, "keepalive": keepalive,
            "area": FABRIC_OSPF_AREA if proto == "ospf" else None, "asn": asn, "zone": zone_id,
            "vrf": f"vrf_{zone_id}", "vrf_vxlan": vrf_vxlan,
            "nodes": [_fabric_node_model(x, members, addr, endpoints, fin, port, tunnels if wg else None)
                      for x in members],
            "mtu": dict(mtu), "exit_nodes": exits[cl["name"]], "exit_primary": primary[cl["name"]],
            "site_of": {x: site_of[x] for x in members}, "vnets": copy.deepcopy(fvnets),
            "tenants": copy.deepcopy(tenants)}
    if interconnect:
        _fabric_interconnect_model(models, clusters, addr, endpoints, exits, tunnels, port, local_exit)
    for n in nodes:
        lo, tun = addr.get(n["name"], (None, None))
        n["fabric"] = {"loopback": lo, "tunnel": f"{tun}/{tunnels.prefixlen}" if wg and tun else None,
                       "endpoint": endpoints.get(n["name"]), "interfaces": list(fin[n["name"]].get("interfaces") or [])}
    all_exits = [x for cl in clusters for x in exits[cl["name"]]]
    p = next((x for x in primary.values() if x), None)
    if enabled:
        _fabric_warnings(clusters, models, fvnets, zone_id, ctx, interconnect)
    gen["controllers"] = [{"id": FABRIC_ID, "type": "evpn", "asn": asn, "fabric": FABRIC_ID,
                           "route_map_in": FABRIC_ROUTE_MAP if local_exit else None}]
    gen["zones"] = [{"id": zone_id, "type": "evpn", "controller": FABRIC_ID, "vrf_vxlan": vrf_vxlan,
                     "exitnodes": all_exits, "exitnodes_primary": p, "exitnodes_local_routing": local_routing,
                     "advertise_subnets": advertise, "mtu": mtu["vnet"], "fabric": FABRIC_ID, "mac": anycast_mac}]
    # the IPAM's tenants: a VRF of their own each — the same controller, exit nodes and MTU as the fabric's zone
    gen["zones"] += [{"id": t["id"], "type": "evpn", "controller": FABRIC_ID, "vrf_vxlan": t["vrf_vxlan"],
                      "exitnodes": all_exits, "exitnodes_primary": p, "exitnodes_local_routing": local_routing,
                      "advertise_subnets": advertise, "mtu": mtu["vnet"], "fabric": FABRIC_ID, "tenant": True,
                      "mac": _anycast_mac(env["seed"]["site"]["name"], t["id"]) if interconnect else None}
                     for t in tenants]
    gen["vnets"] = [{"id": v["id"], "zone": v.get("tenant") or zone_id, "tag": v["vni"], "alias": v["alias"]}
                    for v in fvnets]
    gen["subnets"] = [{"vnet": v["id"], "cidr": v["cidr"], "gateway": v["gateway"], "snat": v["snat"]}
                      for v in fvnets if v["cidr"]]
    section = {"id": FABRIC_ID, "underlay": proto, "prefix": str(prefix) if prefix is not None else None,
               "loopbacks": str(loopbacks), "tunnels": str(tunnels) if wg else None, "port": port,
               "keepalive": keepalive, "asn": asn, "zone": zone_id, "vrf": f"vrf_{zone_id}", "vrf_vxlan": vrf_vxlan,
               "exit_nodes": all_exits, "exit_primary": p, "exit_local_routing": local_routing,
               "advertise_subnets": advertise, "mtu": mtu["vnet"], "underlay_mtu": mtu["underlay"], "vnets": fvnets,
               "interconnect": interconnect, "local_exit": local_exit, "anycast_mac": anycast_mac,
               "tenants": tenants, "ipam": copy.deepcopy(ipam_sec) if ipam_sec else None}
    return section, models, gen


def _fabric_warnings(clusters: list[dict], models: dict[str, dict], fvnets: list[dict], zone_id: str,
                     ctx: _Ctx, interconnect: bool = False) -> None:
    for cl in clusters:
        if len(cl["nodes"]) == 1 and not models[cl["name"]].get("externals"):
            ctx.warnings.append(f"фабрика в кластере {cl['name']} из одного узла: пиров нет (ни туннелей, ни сеансов "
                                "BGP) — VNet работают только на этом узле")
        if not models[cl["name"]]["exit_nodes"] and any(v["snat"] for v in fvnets):
            ctx.warnings.append(f"фабрика в кластере {cl['name']}: нет выходных узлов — SNAT VNet "
                                f"({', '.join(v['id'] for v in fvnets if v['snat'])}) не работает")
    if len(clusters) > 1 and not interconnect:
        ctx.warnings.append(f"фабрика SDN: кластеров {len(clusters)} ({', '.join(c['name'] for c in clusters)}) — у "
                            f"каждого своя фабрика {FABRIC_ID} и своя зона {zone_id}; одинаковые VNI в разных "
                            "кластерах НЕ связаны между собой (соединение кластеров выключено: interconnect)")


# --- derived data ----------------------------------------------------------

def all_guests(config: dict) -> list[dict]:
    """Every guest (LXC/VM) the deployment will create, in deployment order."""
    comps = config["components"]
    out: list[dict] = []
    for key in ("powerdns", "samba_ad", "lb"):
        if comps[key]["enabled"]:
            out += comps[key]["instances"]
    if comps["pbs"]["enabled"] and comps["pbs"]["instance"]:
        out.append(comps["pbs"]["instance"])
    if comps["devops"]["enabled"]:
        out += comps["devops"]["control_planes"] + comps["devops"]["workers"]
    ds = comps.get("dataservices") or {}
    if ds.get("enabled"):
        out += [m for inst in ds["instances"] for m in inst["members"]]
    return out


def _derive(config: dict) -> dict:
    site = config["site"]
    domain = site["domain"]
    comps = config["components"]
    hosts: list[dict] = []
    for n in config["nodes"]:
        hosts.append({"name": n["name"], "fqdn": n["fqdn"], "ip": n["ip"], "kind": "node"})
    for g in all_guests(config):
        if g["component"] == "samba_ad":
            continue  # DCs live in the AD realm, delegated below
        hosts.append({"name": g["name"], "fqdn": g["fqdn"], "ip": g["ip"], "kind": g["component"]})
    records: list[dict] = []
    for h in hosts:
        records.append({"name": f"{h['fqdn']}.", "type": "A", "content": h["ip"]})
    ctrl = next(n for n in config["nodes"] if n["controller"])
    lb = comps["lb"]
    # evi.<domain> led to the web interface of the base system (through the balancer's VIP); that is closed (1.18.0):
    # the name is the platform's console now, as tulpar.<domain>
    # the multi-controller: the console's floating address (docs/STAGE20.md §4)
    hac = config.get("controller_ha") or {}
    console = hac["address"] if hac.get("enabled") and hac.get("address") else ctrl["ip"]
    records.append({"name": f"evi.{domain}.", "type": "A", "content": console})
    records.append({"name": f"tulpar.{domain}.", "type": "A", "content": console})
    if lb["enabled"]:
        records.append({"name": f"lb.{domain}.", "type": "A", "content": lb["vip"]})
    ds = comps.get("dataservices") or {}
    for inst in ds.get("instances") or [] if ds.get("enabled") else []:
        # the instance's own name → its VIP or its single VM (a sharded cluster: every node under one name)
        targets = [inst["endpoint"]] if inst.get("endpoint") else [m["ip"] for m in inst["members"]]
        for t in targets:
            records.append({"name": f"{inst['fqdn']}.", "type": "A", "content": t})
        host = (inst.get("options") or {}).get("hostname")
        if host and host.endswith("." + domain) and inst.get("endpoint"):
            records.append({"name": f"{host}.", "type": "A", "content": inst["endpoint"]})
    sad = comps["samba_ad"]
    if sad["enabled"] and sad["realm_lower"].endswith("." + domain):
        for dc in sad["instances"]:
            records.append({"name": f"{sad['realm_lower']}.", "type": "NS", "content": f"{dc['fqdn']}."})
            records.append({"name": f"{dc['fqdn']}.", "type": "A", "content": dc["ip"]})
    dv = comps["devops"]
    if dv["enabled"]:
        records.append({"name": f"k8s-api.{domain}.", "type": "A", "content": dv["api_endpoint"]["host"]})
        if dv["gitlab"]["enabled"]:
            for sub in ("gitlab", "registry", "kas"):
                host = dv["gitlab"]["hostname"] if sub == "gitlab" else f"{sub}.{domain}"
                records.append({"name": f"{host}.", "type": "A", "content": dv["ingress_ip"]})
        if dv["harbor"]["enabled"]:
            records.append({"name": f"{dv['harbor']['hostname']}.", "type": "A", "content": dv["ingress_ip"]})
    mgmt_net = ipaddress.ip_network(config["network"]["management"]["cidr"])
    rev_zone = _reverse_zone_for(mgmt_net)
    ptrs = []
    seen = set()
    for r in records:
        if r["type"] == "A" and r["content"] not in seen and ipaddress.ip_address(r["content"]) in mgmt_net:
            seen.add(r["content"])
            ptrs.append({"name": _ptr_name(r["content"]), "type": "PTR", "content": r["name"]})
    return {
        "hosts": hosts,
        "dns_records": records,
        "reverse_zones": [{"zone": rev_zone, "records": ptrs}],
        "guests": [g["name"] for g in all_guests(config)],
        "template_vmid_base": config["guests"]["vmid_base"] + TEMPLATE_VMID_OFFSET,
    }


PROFILE_RU = {"single": "один узел", "two-node": "два узла", "cluster": "один кластер",
              "multi-cluster": "несколько кластеров"}


def _quorum_verdict(c: dict) -> str:
    q, n = c["quorum"], len(c["nodes"])
    if n == 1:
        return "одиночный узел"
    if n == 2 and not c["qdevice"]:
        return "отказ узла останавливает кластер"
    if len(c["sites"]) < 2:
        return "одна площадка"
    if q["survives_any_site_loss"]:
        return "переживает отказ любой площадки"
    lost = ", ".join(s for s, ok in q["survives_site_loss"].items() if not ok)
    return f"отказ {lost} останавливает кластер"


def topology_table(config: dict) -> list[str]:
    """Clusters × sites matrix with node counts and the quorum verdict (part of ``summarize``)."""
    topo = config.get("topology")
    if not topo:
        return []
    sites = [s["name"] for s in config.get("sites") or []]
    clusters = topo["clusters"]
    head = f"  Топология: {PROFILE_RU.get(topo['profile'], topo['profile'])}, кластеров: {len(clusters)}"
    if topo["auto_split"] and len(clusters) > 1:
        head += f" (разбиение автоматическое, до {topo['max_cluster_nodes']} узлов)"
    head += f", площадок: {len(sites)}, RTT corosync ≤ {topo['latency_max_ms']:g} мс"
    if topo.get("qdevice"):
        head += f", QDevice {topo['qdevice']['host']}"
    rows = [["кластер", "головной", *sites, "узлов", "кворум", "отказ площадки"]]
    for c in clusters:
        q = c["quorum"]
        rows.append([c["name"], c["head"], *(str(len(c["sites"].get(s, []))) for s in sites), str(len(c["nodes"])),
                     f"{q['needed']} из {q['votes']}" + (" с QDevice" if c["qdevice"] else ""), _quorum_verdict(c)])
    numeric = range(2, 3 + len(sites))  # per-site counts and the total are right-aligned
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = [head]
    for r in rows:
        cells = [v.rjust(widths[i]) if i in numeric else v.ljust(widths[i]) for i, v in enumerate(r)]
        lines.append("    " + "  ".join(cells).rstrip())
    groups = config.get("availability_groups") or []
    if groups:
        lines.append(f"  Группы доступности: {len(groups)}")
    for g in groups:
        where = {"pin_site": f" {g['site']}", "pin_nodes": f" {','.join(g['nodes'])}"}.get(g["policy"], "")
        members = [f"тег {t}" for t in g["members"]["tags"]] + [f"VMID {v}" for v in g["members"]["vmids"]]
        lines.append(f"    {g['name']} [{g['cluster']}]: {g['policy']}{where}{' (strict)' if g['strict'] else ''}"
                     f" — {', '.join(members)}")
    return lines


def summarize(config: dict) -> list[str]:
    """Short human readable plan (used by CLI `tulpar plan` and the web UI)."""
    lines = []
    c = config["components"]
    lines.append(f"Площадка {config['site']['name']} ({config['site']['domain']}), arch={config['site']['arch']}, "
                 f"узлов: {len(config['nodes'])}, контроллер: {config['controller']}")
    lines += topology_table(config)
    for name in ("cluster", "tuning", "san", "metrics", "ceph", "sdn", "powerdns", "samba_ad", "lb", "pbs", "devops",
                 "hoststore", "migrator"):
        if name in c:
            lines.append(f"  [{'x' if c[name]['enabled'] else ' '}] {name}")
    hs = c.get("hoststore") or {}
    if hs.get("enabled"):
        lines.append(f"  HostStore: хранилище {hs['storage_id']}, " + "; ".join(
            f"{n['name']} ({'стенд' if n['lab'] else str(len(n['hdd'])) + ' HDD'}, EC "
            f"{'+'.join(map(str, n['ec']))}{' или по советнику' if n['ec_auto'] else ''})" for n in hs["nodes"]))
    if "metrics" in c:
        m = c["metrics"]
        lines.append(f"  Метрики: TSDB на {', '.join(m['tsdb_nodes'])}, интервал {m['interval_s']} с, хранение "
                     f"{m['retention_days']} дн.")
    drs = config.get("drs") or {}
    if drs:
        modes = {"manual": "рекомендации", "partial": "частичная", "full": "полная"}
        lines.append("  DRS: " + "; ".join(
            f"{n} — {'выкл.' if not e['enabled'] else modes.get(e['automation'], e['automation'])}, порог "
            f"{e['threshold']}" for n, e in (drs.get("clusters") or {}).items())
            + (f"; правил: {len(drs['rules'])}" if drs.get("rules") else ""))
    for g in all_guests(config):
        lines.append(f"      {g['kind']:3} {g['vmid']:>6} {g['name']:<10} {g['ip']:<15} на {g['node']}")
    if c["sdn"]["enabled"]:
        lines.append(f"  SDN: зон {len(c['sdn']['zones'])}, VNet {len(c['sdn']['vnets'])}, "
                     f"подсетей {len(c['sdn']['subnets'])}")
        lines += fabric_lines(config)
    lines += storage_lines(config)
    return lines


def fabric_lines(config: dict) -> list[str]:
    """SDN fabric part of ``summarize``: ranges, MTU, exit nodes per cluster, VNets."""
    sdn = (config.get("components") or {}).get("sdn") or {}
    f = sdn.get("fabric")
    if not f:
        return []
    models = sdn.get("fabric_model") or {}
    mtu = next(iter(models.values()), {}).get("mtu") or {}
    head = f"  Сетевая фабрика SDN {f['id']}: подложка {f['underlay']}, loopback {f['loopbacks']}"
    if f["underlay"] == "wireguard":
        head += f", туннели {f['tunnels']} (UDP {f['port']}, keepalive {f['keepalive'] or 'выкл.'})"
    head += (f"; зона {f['zone']} (L3 VNI {f['vrf_vxlan']}, BGP AS {f['asn']}); MTU VNet {f['mtu']} (подложка "
             f"{f['underlay_mtu']}, накладные {mtu.get('overhead')}"
             + (f", туннель wg0 {mtu['tunnel']}" if mtu.get("tunnel") else "") + ")")
    lines = [head]
    for name, m in models.items():
        note = f" (основной {m['exit_primary']})" if m.get("exit_primary") else ""
        detail = ", ".join(m["exit_nodes"]) or "нет"
        lines.append(f"      {name}: узлов {len(m['nodes'])}, выходные узлы: {detail}{note}")
    for v in f["vnets"]:
        net = f"{v['cidr']}, шлюз {v['gateway']}" if v["cidr"] else "только L2"
        lines.append(f"      VNet {v['id']}: VNI {v['vni']}, {net}" + (", SNAT" if v["snat"] else ""))
    return lines


def storage_lines(config: dict) -> list[str]:
    """SAN and tuning part of ``summarize``."""
    lines: list[str] = []
    c = config["components"]
    tun = config.get("tuning")
    if tun and c.get("tuning", {}).get("enabled"):
        extra = "".join([f"; дополнительно: {', '.join(tun['enable'])}" if tun["enable"] else "",
                         f"; исключены: {', '.join(tun['disable'])}" if tun["disable"] else ""])
        lines.append(f"  Оптимизация узлов: профиль {tun['profile']}{extra}")
    st = config.get("storage")
    if not st:
        return lines
    san, iscsi, nvme = st["san"], st["iscsi"], st["nvmeof"]
    if not (c.get("san", {}).get("enabled") or san["luns"] or iscsi["targets"] or nvme["targets"]):
        return lines
    lines.append(f"  СХД (SAN): LUN {len(san['luns'])}, целей iSCSI {len(iscsi['targets'])}, подсистем NVMe-oF "
                 f"{len(nvme['targets'])}; загрузка с SAN: {san['boot_multipath']}, минимум путей {san['min_paths']}")
    for lun in san["luns"]:
        flags = [x for x, on in (("создать PV/VG на пустом LUN", lun["create"]),
                                 ("снимки цепочками томов (предварительная функция)",
                                  lun["snapshot_as_volume_chain"])) if on]
        lines.append(f"      LUN {lun['alias']} ({lun['wwid']}) → VG {lun['vg']}, хранилище {lun['storage_id']} "
                     f"[{lun['cluster']}: {', '.join(lun['nodes'])}]" + (f" ({'; '.join(flags)})" if flags else ""))
    if iscsi["initiator_prefix"]:
        lines.append(f"      IQN узлов: {iscsi['initiator_prefix']}:<узел>")
    for t in iscsi["targets"]:
        lines.append(f"      iSCSI {t['target'] or '(все цели порталов)'} через {', '.join(t['portals'])}"
                     f"{' (CHAP)' if t['chap'] else ''} [{', '.join(t['nodes'])}]")
    for t in nvme["targets"]:
        port = f" порт {t['port']}" if t["port"] else ""
        lines.append(f"      NVMe-oF {t['transport']} {t['subnqn']}: {', '.join(t['addresses'])}{port} "
                     f"[{', '.join(t['nodes'])}]")
    return lines
