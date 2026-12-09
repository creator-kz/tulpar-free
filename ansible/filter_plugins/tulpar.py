# SPDX-License-Identifier: BUSL-1.1
"""Jinja2 filters used by Tulpar roles."""
from __future__ import annotations

import math
import re
import statistics

SHARED_TYPES = {"rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "pbs", "esxi"}


def _content(s: dict) -> set[str]:
    return {c.strip() for c in str(s.get("content", "")).split(",") if c.strip()}


def tulpar_pick_storage(storages: list[dict], tulpar: dict) -> dict:
    """Choose default storages for LXC rootfs and VM disks.

    Preference: the VM storage of the site — a Ceph RBD pool storage (shared) or, for VM disks, HostStore (the
    nodes' own disks; docs/STAGE10.md §4) — then local-zfs > local-lvm > local.
    Returns {"lxc": id, "vm": id, "shared": [ids]}.
    """
    by_id = {s["storage"]: s for s in storages if not s.get("disable")}
    shared = sorted(i for i, s in by_id.items()
                    if s.get("type") in SHARED_TYPES or str(s.get("shared", "0")) == "1")
    prefs: list[str] = []
    comps = (tulpar or {}).get("components", {})
    ceph = comps.get("ceph", {})
    if ceph.get("enabled"):
        prefs += [p["storage_id"] for p in ceph.get("pools", []) if p.get("application", "rbd") == "rbd"]
    hs = comps.get("hoststore", {})
    vm_only = [hs.get("storage_id", "hoststore")] if hs.get("enabled") else []   # block volumes for QEMU only
    prefs += ["local-zfs", "local-lvm", "local"]
    out: dict = {"shared": shared}
    for kind, need in (("lxc", "rootdir"), ("vm", "images")):
        order = (vm_only if kind == "vm" else []) + prefs
        choice = next((i for i in order if i in by_id and need in _content(by_id[i])), None)
        if choice is None:
            choice = next((i for i, s in by_id.items() if need in _content(s)), None)
        if choice is None:
            raise ValueError(f"нет хранилища с content={need}")
        out[kind] = choice
    return out


def tulpar_lxc_mounts(mounts: list[dict], default_storage: str) -> list[str]:
    """Convert guest.extra_mounts into pct --mpN arguments."""
    args: list[str] = []
    for m in mounts or []:
        storage = default_storage if m.get("storage", "auto") == "auto" else m["storage"]
        spec = f"{storage}:{int(m['size_gb'])},mp={m['path']},backup={1 if m.get('backup') else 0}"
        args += [f"--{m['id']}", spec]
    return args


def tulpar_vm_extra_nets(nets: list[dict]) -> list[str]:
    """Additional NICs for cloud-init VMs: net1.. + ipconfig1.."""
    args: list[str] = []
    for i, n in enumerate(nets or [], start=1):
        tag = f",tag={n['vlan']}" if n.get("vlan") else ""
        args += [f"--net{i}", f"virtio,bridge={n['bridge']}{tag}", f"--ipconfig{i}", f"ip={n['ip']}/{n['prefix']}"]
    return args


def tulpar_vnet_mismatch(want: list[dict], have: list[dict]) -> list[str]:
    """Compare model VNets with `pvesh get /cluster/sdn/vnets`."""
    by = {v.get("vnet"): v for v in have or []}
    out = []
    for v in want or []:
        h = by.get(v["id"])
        if h is None:
            out.append(f"{v['id']}: отсутствует")
        elif v.get("tag") and int(h.get("tag") or 0) != int(v["tag"]):
            out.append(f"{v['id']}: tag {h.get('tag')} вместо {v['tag']}")
        elif h.get("zone") != v["zone"]:
            out.append(f"{v['id']}: зона {h.get('zone')} вместо {v['zone']}")
    return out


def tulpar_subnet_mismatch(want: list[dict], results: list[dict]) -> list[str]:
    """Compare model subnets with looped `pvesh get …/subnets` results (register.results)."""
    have: dict[str, dict] = {}
    for r in results or []:
        try:
            import json as _json
            for s in _json.loads(r.get("stdout") or "[]"):
                have[s.get("cidr")] = s
        except ValueError:
            continue
    out = []
    for s in want or []:
        h = have.get(s["cidr"])
        if h is None:
            out.append(f"{s['vnet']} {s['cidr']}: отсутствует")
        elif s.get("gateway") and h.get("gateway") != s["gateway"]:
            out.append(f"{s['cidr']}: шлюз {h.get('gateway')} вместо {s['gateway']}")
    return out


def tulpar_pool_mismatch(want: list[dict], have: list[dict]) -> list[str]:
    by = {p.get("pool_name"): p for p in have or []}
    out = []
    for p in want or []:
        h = by.get(p["name"])
        if h is None:
            out.append(f"{p['name']}: отсутствует")
        elif int(h.get("size", 0)) != int(p["size"]) or int(h.get("min_size", 0)) != int(p["min_size"]):
            out.append(f"{p['name']}: size {h.get('size')}/{h.get('min_size')} вместо {p['size']}/{p['min_size']}")
    return out


def tulpar_component_guests(config: dict, component: str) -> list[dict]:
    """Guests (LXC/VM) that belong to one component of the resolved model."""
    comps = config.get("components") or {}
    c = comps.get(component) or {}
    if not c.get("enabled"):
        return []
    if component == "pbs":
        return [c["instance"]] if c.get("instance") else []
    if component == "devops":
        return list(c.get("control_planes") or []) + list(c.get("workers") or [])
    return list(c.get("instances") or [])


def tulpar_guests_running(guests: list[dict], resources: list[dict]) -> list[str]:
    by = {int(r.get("vmid")): r for r in resources or [] if r.get("vmid") is not None}
    return [f"{g['name']} ({g['vmid']})" for g in guests or []
            if by.get(int(g["vmid"]), {}).get("status") == "running"]


def tulpar_guests_missing(guests: list[dict], resources: list[dict]) -> list[str]:
    have = {int(r.get("vmid")) for r in resources or [] if r.get("vmid") is not None}
    return [f"{g['name']} ({g['vmid']})" for g in guests or [] if int(g["vmid"]) not in have]


def tulpar_pvesh_bool(value) -> str:
    return "1" if value in (True, 1, "1", "true", "yes") else "0"


def tulpar_rules(classes: list[str], failure_domain: str) -> list[dict]:
    """Crush rules needed for device classes (+ an 'osd' failure-domain rule for single-node labs)."""
    rules = [{"rule": f"replicated_{c}", "cls": c} for c in classes]
    if failure_domain == "osd":
        rules.append({"rule": "replicated_osd", "cls": ""})
    return rules


def _compact(d: dict) -> dict:
    return {k: v for k, v in d.items() if v not in (None, "", [])}


def tulpar_sdn_zone_params(z: dict, dns_ids: list[str] | None = None) -> dict:
    t = z["type"]
    p = {"type": t, "ipam": z.get("ipam", "pve"), "mtu": z.get("mtu"), "nodes": z.get("nodes")}
    if t in ("vlan", "qinq"):
        p["bridge"] = z.get("bridge")
    if t == "qinq":
        p["tag"] = z.get("tag")
        p["vlan-protocol"] = z.get("vlan_protocol")
    if t == "vxlan":
        p["peers"] = z.get("peers")
    if t == "evpn":
        p["controller"] = z.get("controller")
        p["vrf-vxlan"] = z.get("vrf_vxlan")
        p["exitnodes"] = z.get("exitnodes")
        p["exitnodes-primary"] = z.get("exitnodes_primary")
        p["exitnodes-local-routing"] = True if z.get("exitnodes_local_routing") else None
        p["advertise-subnets"] = True if z.get("advertise_subnets") else None
        p["mac"] = z.get("mac")  # the fabric zone of joined clusters: one anycast gateway MAC everywhere
    if t == "simple" and z.get("dhcp"):
        p["dhcp"] = z["dhcp"]
    if z.get("dns") and z["dns"] in (dns_ids or []):
        p["dns"] = z["dns"]
        p["reversedns"] = z.get("reversedns", z["dns"])
        p["dnszone"] = z.get("dnszone")
    out = _compact(p)
    if t == "evpn" and z.get("fabric"):
        # the zone of the Tulpar fabric is generated: switched-off options are deleted in PVE (None → --delete)
        for key in ("exitnodes", "exitnodes-primary", "exitnodes-local-routing", "advertise-subnets"):
            out.setdefault(key, None)
    return out


def tulpar_sdn_vnet_params(v: dict) -> dict:
    p = {"zone": v["zone"], "tag": v.get("tag"), "alias": v.get("alias")}
    if v.get("vlanaware"):
        p["vlanaware"] = True
    if v.get("isolate_ports"):
        p["isolate-ports"] = True
    return _compact(p)


def tulpar_sdn_subnet_params(s: dict) -> dict:
    ranges = []
    for r in s.get("dhcp_range") or []:
        a, b = r.split("-")
        ranges.append(f"start-address={a},end-address={b}")
    p = {"type": "subnet", "gateway": s.get("gateway"), "snat": True if s.get("snat") else None,
         "dhcp-range": ranges, "dnszoneprefix": s.get("dns_zone_prefix")}
    return _compact(p)


def tulpar_sdn_controller_params(c: dict) -> dict:
    """An EVPN controller on an SDN fabric (``fabric``, PVE 9) has no peers: they come from the fabric. The fabric's
    controller calls the local-exit route map of joined clusters (``route-map-in``; deleted when switched off)."""
    p = {"type": c["type"], "asn": c.get("asn"), "peers": None if c.get("fabric") else c.get("peers"),
         "fabric": c.get("fabric"), "node": c.get("node"), "ebgp": True if c.get("ebgp") else None,
         "isis-domain": c.get("isis_domain"), "isis-ifaces": c.get("isis_ifaces"),
         "route-map-in": c.get("route_map_in")}
    out = _compact(p)
    if c.get("fabric"):
        out.setdefault("route-map-in", None)
    return out


def tulpar_sdn_ipam_params(i: dict, secrets: dict) -> dict:
    p = {"type": i["type"], "url": i.get("url"), "section": i.get("section")}
    if i.get("token_secret"):
        p["token"] = secrets.get(i["token_secret"])
    return _compact(p)


# --- topology: clusters, sites, corosync latency and quorum, CRUSH, availability groups ---------------------
# docs/STAGE1.md §2–4. Models resolved before stage 1 (no `topology`) describe one cluster of all nodes
# whose head is the controller, so every play below keeps the single-cluster behaviour.

DEFAULT_SITE = "main"
PVE_API_PORT = 8006
AG_PREFIX = "tulpar-ag-"


def _unique(items) -> list:
    return list(dict.fromkeys(items))


def _as_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _qdevice(value) -> dict | None:
    if isinstance(value, str) and value:
        return {"host": value}
    if isinstance(value, dict) and value.get("host"):
        return dict(value, host=str(value["host"]))
    return None


def _crush_rule(fd: str, cls: str | None) -> str | None:
    """CRUSH rule of a pool: replicated_site[_<class>] when copies go to different sites, otherwise the
    rules of tulpar_rules (replicated_<class>, replicated_osd) or None (Ceph's default rule)."""
    if fd == "datacenter":
        return f"replicated_site_{cls}" if cls else "replicated_site"
    if cls:
        return f"replicated_{cls}"
    return "replicated_osd" if fd == "osd" else None


def _crush_rules(fd: str, classes: list[str]) -> list[dict]:
    """Rules to create: {rule, root, type (failure domain), cls} for `ceph osd crush rule create-replicated`."""
    if fd == "datacenter":
        return [{"rule": "replicated_site", "root": "default", "type": "datacenter", "cls": ""}] + [
            {"rule": f"replicated_site_{c}", "root": "default", "type": "datacenter", "cls": c} for c in classes]
    return [dict(r, root="default", type=fd) for r in tulpar_rules(classes, fd)]


def _cluster_ceph(t: dict, c: dict, members: list[str]) -> dict:
    """components.ceph (common settings) merged with the cluster's placement (`clusters[].ceph`)."""
    legacy = dict((t.get("components") or {}).get("ceph") or {})
    cc = c.get("ceph") or {}

    def own(key: str) -> list[str]:  # legacy (first cluster) placement restricted to this cluster
        return [m for m in legacy.get(key) or [] if m in members]

    n = len(members)
    mons = list(cc.get("mons") or own("mons") or members[: (1 if n == 2 else min(3, n))])
    mgrs = list(cc.get("mgrs") or own("mgrs") or mons)
    fs_on = bool((legacy.get("cephfs") or {}).get("enabled"))
    mds = list(cc["mds"]) if cc.get("mds") is not None else (own("mds") or (mons[:2] if fs_on else []))
    fd = cc.get("failure_domain") or legacy.get("failure_domain") or "host"
    pools = [dict(p) for p in (cc["pools"] if cc.get("pools") is not None else legacy.get("pools") or [])]
    for p in pools:
        p["crush_rule"] = _crush_rule(fd, p.get("device_class"))
    p0 = pools[0] if pools else {}
    classes = sorted({p["device_class"] for p in pools if p.get("device_class")})
    return {**legacy, "mons": mons, "mgrs": mgrs, "mds": mds, "failure_domain": fd,
            "pool_size": _as_int(cc.get("pool_size") or p0.get("size"), 3),
            "pool_min_size": _as_int(cc.get("pool_min_size") or p0.get("min_size"), 2),
            "pools": pools, "rules": _crush_rules(fd, classes)}


def tulpar_clusters(tulpar: dict) -> list[dict]:
    """PVE clusters of the resolved model (`topology.clusters`), normalized for the roles.

    Every entry: name, nodes (head first), head, sites {site: [nodes]}, qdevice ({host} or None),
    quorum (as resolved or None), ceph (components.ceph merged with the cluster's placement, plus
    pools[].crush_rule and `rules` to create), api {host, port}, index (0 = the controller's cluster).
    `qdevice` is the cluster's own (the resolver attaches topology.qdevice to even-sized clusters only).
    """
    t = tulpar or {}
    nodes = {n["name"]: n for n in t.get("nodes") or [] if isinstance(n, dict) and n.get("name")}
    topo = t.get("topology") or {}
    raw = [c for c in topo.get("clusters") or [] if isinstance(c, dict) and c.get("nodes")]
    if not raw and nodes:
        ctrl = t.get("controller")
        order = sorted(nodes.values(), key=lambda n: (n["name"] != ctrl, _as_int(n.get("index"))))
        name = ((t.get("components") or {}).get("cluster") or {}).get("name") or (t.get("site") or {}).get("name")
        raw = [{"name": name or "pve", "nodes": [n["name"] for n in order]}]
    out = []
    for i, c in enumerate(raw):
        members = [str(m) for m in c["nodes"]]
        head = str(c["head"]) if c.get("head") in members else members[0]
        members = [head] + [m for m in members if m != head]
        sites = c.get("sites")
        if not sites:
            sites = {}
            for m in members:
                sites.setdefault((nodes.get(m) or {}).get("site") or DEFAULT_SITE, []).append(m)
        api = c.get("api") or {"host": (nodes.get(head) or {}).get("ip"), "port": PVE_API_PORT}
        out.append({**c, "name": str(c.get("name")), "nodes": members, "head": head,
                    "sites": {str(s): list(v) for s, v in sites.items()},
                    "qdevice": _qdevice(c.get("qdevice")),
                    "quorum": c.get("quorum"), "ceph": _cluster_ceph(t, c, members), "api": dict(api), "index": i})
    return out


def tulpar_cluster_of(tulpar: dict, host: str) -> dict | None:
    """The normalized cluster (see tulpar_clusters) that `host` belongs to, or None."""
    return next((c for c in tulpar_clusters(tulpar) if host in c["nodes"]), None)


def _members(c: dict, kind: str) -> list[str]:
    if kind == "nodes":
        return c["nodes"]
    if kind == "head":
        return [c["head"]]
    if kind == "ceph_mon":  # monitors, then managers on other nodes
        return _unique(c["ceph"]["mons"] + c["ceph"]["mgrs"])
    if kind == "ceph_mds":
        return _unique(c["ceph"]["mds"])
    raise ValueError(f"unknown member kind: {kind}")


def tulpar_cluster_hosts(tulpar: dict, kind: str = "head") -> list[str]:
    """Hosts over all clusters: the heads (`head`), all nodes (`nodes`), Ceph MON/MGR hosts (`ceph_mon`)
    or Ceph MDS hosts (`ceph_mds`); clusters in model order."""
    return _unique(h for c in tulpar_clusters(tulpar) for h in _members(c, kind))


def tulpar_cluster_position(tulpar: dict, host: str, kind: str = "nodes") -> int:
    """Index of `host` in its cluster's member list of that kind (0 = head for `nodes`), -1 if it is not
    a member. Plays work in rounds: in round N the member at position N of *every* cluster acts, so
    clusters proceed in parallel while one cluster never has two members in the same step."""
    c = tulpar_cluster_of(tulpar, host)
    seq = _members(c, kind) if c else []
    return seq.index(host) if host in seq else -1


def tulpar_cluster_rounds(tulpar: dict, kind: str = "nodes") -> int:
    """Number of rounds for tulpar_cluster_position: the longest member list of that kind."""
    return max((len(_members(c, kind)) for c in tulpar_clusters(tulpar)), default=0)


def tulpar_qdevice_hosts(tulpar: dict) -> list[str]:
    """corosync-qnetd hosts (witnesses) used by the clusters."""
    return _unique(c["qdevice"]["host"] for c in tulpar_clusters(tulpar) if c["qdevice"])


def tulpar_cluster_groups(tulpar: dict, cluster) -> list[dict]:
    """Availability groups of one cluster (a group without `cluster` belongs to the first cluster)."""
    clusters = tulpar_clusters(tulpar)
    first = clusters[0]["name"] if clusters else None
    name = cluster.get("name") if isinstance(cluster, dict) else cluster
    return [g for g in (tulpar or {}).get("availability_groups") or [] if (g.get("cluster") or first) == name]


def tulpar_sdn_for(tulpar: dict, host: str) -> dict:
    """components.sdn for the PVE cluster of `host` (every cluster has its own /etc/pve/sdn).

    VLAN/QinQ/simple zones, VNets, subnets and IPAMs are the same on every cluster. Node-bound settings
    keep only what belongs to this cluster: zones[].nodes, exitnodes and exitnodes_primary drop nodes of other
    clusters (the zone of the SDN fabric lists the exit nodes of every cluster),
    VXLAN/EVPN peers drop their addresses (the default "all nodes" becomes "this cluster's nodes"),
    controllers bound to a node of another cluster are left out, and so are zones that end up without
    nodes or peers, EVPN zones whose controller is left out, and their VNets and subnets. With one cluster
    the result equals components.sdn."""
    t = tulpar or {}
    sdn = dict((t.get("components") or {}).get("sdn") or {})
    c = tulpar_cluster_of(t, host)
    members = set(c["nodes"]) if c else set()
    others = {n["name"] for n in t.get("nodes") or [] if n.get("name") not in members}
    foreign_ips = {n.get("ip") for n in t.get("nodes") or [] if n.get("name") in others}

    controllers = []
    for x in sdn.get("controllers") or []:
        if x.get("node") in others:
            continue
        x = dict(x)
        if x.get("peers"):
            x["peers"] = [p for p in x["peers"] if p not in foreign_ips]
        controllers.append(x)
    ctrl_ids = {x.get("id") for x in controllers}
    zones = []
    for z in sdn.get("zones") or []:
        z = dict(z)
        if z.get("nodes"):
            z["nodes"] = [n for n in z["nodes"] if n not in others]
            if not z["nodes"]:
                continue
        if z.get("exitnodes"):
            z["exitnodes"] = [n for n in z["exitnodes"] if n not in others]
        if z.get("exitnodes_primary") in others:
            z["exitnodes_primary"] = None
        if z.get("peers"):
            z["peers"] = [p for p in z["peers"] if p not in foreign_ips]
            if not z["peers"]:
                continue
        if z.get("type") == "evpn" and z.get("controller") and z["controller"] not in ctrl_ids:
            continue
        zones.append(z)
    zone_ids = {z["id"] for z in zones}
    vnets = [dict(v) for v in sdn.get("vnets") or [] if v.get("zone") in zone_ids]
    vnet_ids = {v["id"] for v in vnets}
    subnets = [dict(s) for s in sdn.get("subnets") or [] if s.get("vnet") in vnet_ids]
    return {**sdn, "zones": zones, "vnets": vnets, "subnets": subnets, "controllers": controllers}


def tulpar_sdn_node_vnets(sdn: dict, host: str) -> list[dict]:
    """VNets whose zone spans `host` (zones without `nodes` span every node of the cluster)."""
    on = {z["id"] for z in (sdn or {}).get("zones") or [] if not z.get("nodes") or host in z["nodes"]}
    return [v for v in (sdn or {}).get("vnets") or [] if v.get("zone") in on]


# --- corosync -------------------------------------------------------------------------------------------

def _corosync_tree(text: str) -> dict:
    root: dict = {}
    stack = [root]
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.endswith("{"):
            section: dict = {}
            stack[-1].setdefault(line[:-1].strip(), []).append(section)
            stack.append(section)
        elif line.startswith("}"):
            if len(stack) > 1:
                stack.pop()
        elif ":" in line:
            key, value = line.split(":", 1)
            stack[-1][key.strip()] = value.strip()
    return root


def tulpar_corosync(text: str) -> dict:
    """corosync.conf → {cluster_name, config_version, nodes: [{name, nodeid, votes, links}], qdevice}.

    qdevice is None or {model, host, algorithm, votes}; without an explicit `votes` corosync gives the
    device 1 vote (ffsplit) or N-1 votes (lms)."""
    root = _corosync_tree(text)
    totem = (root.get("totem") or [{}])[0]
    nodes = []
    for nodelist in root.get("nodelist") or []:
        for n in nodelist.get("node") or []:
            rings = sorted((int(k[4:-5]), v) for k, v in n.items() if re.fullmatch(r"ring\d+_addr", k))
            nodes.append({"name": n.get("name") or (rings[0][1] if rings else None),
                          "nodeid": _as_int(n.get("nodeid")), "votes": _as_int(n.get("quorum_votes"), 1),
                          "links": [v for _, v in rings]})
    qdevice = None
    device = ((root.get("quorum") or [{}])[0].get("device") or [None])[0]
    if device is not None:
        net = (device.get("net") or [{}])[0]
        algorithm = net.get("algorithm") or "ffsplit"
        votes = _as_int(device.get("votes"), 1 if algorithm == "ffsplit" else max(len(nodes) - 1, 1))
        qdevice = {"model": device.get("model"), "host": net.get("host"), "algorithm": algorithm, "votes": votes}
    return {"cluster_name": totem.get("cluster_name"), "config_version": _as_int(totem.get("config_version")),
            "nodes": nodes, "qdevice": qdevice}


def tulpar_site_loss(corosync: dict, sites: dict) -> dict:
    """Quorum after the loss of each site (CLU-13) from the configured corosync votes.

    `sites` = {site: [nodes]} of the cluster. The QDevice is the witness outside the sites: its votes
    stay. Configured nodes that are not in `sites` are listed in `unassigned` and never lost."""
    site_of = {n: s for s, names in (sites or {}).items() for n in names}
    votes = {n["name"]: _as_int(n.get("votes"), 1) for n in (corosync or {}).get("nodes") or []}
    qd = (corosync or {}).get("qdevice")
    q_votes = _as_int(qd.get("votes"), 1) if qd else 0
    expected = sum(votes.values()) + q_votes
    needed = expected // 2 + 1
    per: dict[str, dict] = {}
    for s in sites or {}:
        lost = sum(v for n, v in votes.items() if site_of.get(n) == s)
        per[s] = {"votes": lost, "remaining": expected - lost, "survives": expected - lost >= needed}
    text = (f"голосов {expected} (QDevice: {q_votes}), кворум {needed}; "
            + "; ".join(f"без {s}: {v['remaining']} — {'кворум сохраняется' if v['survives'] else 'КВОРУМ ПОТЕРЯН'}"
                        for s, v in per.items()))
    return {"expected": expected, "needed": needed, "qdevice_votes": q_votes, "sites": per,
            "survives_any_site_loss": bool(per) and all(v["survives"] for v in per.values()),
            "unassigned": sorted(n for n in votes if n not in site_of), "text": text}


def tulpar_cluster_mismatch(status: list, cluster: dict) -> list[str]:
    """`pvesh get /cluster/status` of a cluster head vs the cluster of the model (CLU-11)."""
    entry = next((s for s in status or [] if s.get("type") == "cluster"), None)
    have = [s.get("name") for s in status or [] if s.get("type") == "node"]
    want = list(cluster.get("nodes") or [])
    out = []
    if entry is None:
        out.append("узел не состоит в кластере PVE")
    elif entry.get("name") != cluster.get("name"):
        out.append(f"кластер называется «{entry.get('name')}», в seed — «{cluster.get('name')}»")
    missing = [n for n in want if n not in have]
    extra = sorted(n for n in have if n not in want)
    if missing:
        out.append("нет в кластере: " + ", ".join(missing))
    if extra:
        out.append("лишние узлы: " + ", ".join(extra))
    return out


# --- corosync latency (ping matrix inside a cluster) ----------------------------------------------------

_PING_HEAD = re.compile(r"^### (\S+) (\S+) (\S+)$")
_PING_RC = re.compile(r"^### rc=(\d+)$")
_PING_TIME = re.compile(r"\btime[=<]\s*([\d.]+)\s*ms")
_PING_TX = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")
_PING_RTT = re.compile(r"(?:rtt|round-trip) min/avg/max(?:/m?dev)? = ([\d.]+)/([\d.]+)/([\d.]+)")


def tulpar_rtt_targets(tulpar: dict, host: str, active=None, ready=None) -> list[dict]:
    """Peers `host` pings: the other nodes of its cluster on their link0 address.

    `active` — hosts still in the play (others are not measured); `ready` — {host: bool} link0 is
    already configured there (preflight runs before evi_base creates VLAN interfaces): if link0 is not
    up on either side the management address is measured instead (`via: mgmt`)."""
    c = tulpar_cluster_of(tulpar, host)
    if c is None:
        return []
    nodes = {n["name"]: n for n in (tulpar or {}).get("nodes") or []}

    def up(name: str) -> bool:
        return True if ready is None else bool(ready.get(name, False))

    out = []
    for peer in c["nodes"]:
        if peer == host or (active is not None and peer not in active):
            continue
        n = nodes.get(peer) or {}
        link0 = (n.get("links") or [n.get("ip")])[0]
        use_link0 = (up(host) and up(peer)) or link0 == n.get("ip")
        out.append({"name": peer, "addr": link0 if use_link0 else n.get("ip"), "via": "link0" if use_link0 else "mgmt"})
    return out


def tulpar_rtt_argv(targets: list[dict]) -> list[str]:
    """[name, addr, via, …] — positional arguments of the ping script (evi_cluster_rtt_script)."""
    return [str(x) for t in targets or [] for x in (t["name"], t["addr"], t["via"])]


def tulpar_ping_parse(stdout: str) -> list[dict]:
    """Output of the ping script (`### <name> <addr> <via>` + `ping -c 5 -i 0.2` + `### rc=N` per peer) →
    [{name, addr, via, sent, received, loss, min, avg, max, median, samples, rc}]; median is that of the
    per-packet RTTs (None: no reply)."""
    out: list[dict] = []
    cur: dict | None = None
    for line in (stdout or "").splitlines():
        m = _PING_HEAD.match(line)
        if m:
            cur = {"name": m.group(1), "addr": m.group(2), "via": m.group(3), "sent": 0, "received": 0,
                   "min": None, "avg": None, "max": None, "samples": [], "rc": None}
            out.append(cur)
            continue
        if cur is None:
            continue
        if m := _PING_RC.match(line):
            cur["rc"] = int(m.group(1))
        elif m := _PING_TIME.search(line):
            cur["samples"].append(float(m.group(1)))
        elif m := _PING_TX.search(line):
            cur["sent"], cur["received"] = int(m.group(1)), int(m.group(2))
        elif m := _PING_RTT.search(line):
            cur["min"], cur["avg"], cur["max"] = (float(x) for x in m.groups())
    for r in out:
        s = r["samples"]
        if s and r["min"] is None:
            r["min"], r["avg"], r["max"] = min(s), round(sum(s) / len(s), 3), max(s)
        r["sent"] = r["sent"] or len(s)
        r["received"] = r["received"] or len(s)
        r["median"] = round(statistics.median(s), 3) if s else None
        r["loss"] = round(100.0 * (r["sent"] - r["received"]) / r["sent"], 1) if r["sent"] else 100.0
    return sorted(out, key=lambda r: r["name"])


def tulpar_rtt_verdict(results: list[dict], limit) -> dict:
    """Per-node verdict: fail when the median RTT to a peer exceeds `limit` ms (or no reply), warn above
    half of it. Returns {fail: [..], warn: [..], worst: result|None, peers: n, text}."""
    lim = float(limit)
    fail, warn = [], []
    worst = None
    for r in results or []:
        med = r.get("median")
        where = f"{r['name']} ({r['addr']}{', сеть управления' if r.get('via') == 'mgmt' else ''})"
        if med is None:
            fail.append(f"{where}: нет ответа")
            continue
        if worst is None or med > worst["median"]:
            worst = r
        if med > lim:
            fail.append(f"{where}: медиана {med:.2f} мс > {lim:g} мс")
        elif med > lim / 2:
            warn.append(f"{where}: медиана {med:.2f} мс > {lim / 2:g} мс (половина порога)")
    n = len(results or [])
    if not n:
        text = "других узлов кластера нет"
    elif fail:
        text = f"превышение порога {lim:g} мс: " + "; ".join(fail)
    else:
        text = (f"узлов: {n}, максимальная медиана RTT {worst['median']:.2f} мс ({worst['name']}), порог {lim:g} мс"
                + (f"; выше половины порога: {'; '.join(warn)}" if warn else ""))
    return {"fail": fail, "warn": warn, "worst": worst, "peers": n, "text": text}


def _rtt_cell(r: dict | None, limit: float) -> str:
    if r is None:
        return "·"
    med = r.get("median")
    if med is None:
        return "x"
    mark = "!" if med > limit else ("*" if med > limit / 2 else "")
    return f"{med:.2f}{mark}" + ("m" if r.get("via") == "mgmt" else "")


def tulpar_rtt_report(tulpar: dict, measured: dict, limit) -> str:
    """Readable RTT table per cluster from {host: tulpar_ping_parse results}: a full matrix (rows = from,
    columns = to) for clusters up to 12 nodes, one summary row per node for larger ones."""
    lim = float(limit)
    lines = [f"Задержка corosync (link0): медиана RTT по 5 пакетам, мс. Порог {lim:g} мс, "
             f"предупреждение > {lim / 2:g} мс. "
             "Отметки: ! — выше порога, * — выше половины порога, x — нет ответа, · — не измерялось, "
             "m — измерено по сети управления (link0 ещё не настроен)"]
    for c in tulpar_clusters(tulpar):
        nodes = c["nodes"]
        if len(nodes) < 2:
            continue
        res = {h: {r["name"]: r for r in (measured or {}).get(h) or []} for h in nodes}
        lines += ["", f"Кластер {c['name']} ({len(nodes)} узлов):"]
        w = max(8, max(len(n) for n in nodes) + 2)
        if len(nodes) <= 12:
            lines.append(" " * w + "".join(f"{n:>{w}}" for n in nodes))
            for src in nodes:
                cells = ["—" if dst == src else _rtt_cell(res[src].get(dst), lim) for dst in nodes]
                lines.append(f"{src:<{w}}" + "".join(f"{x:>{w}}" for x in cells))
            continue
        lines.append(f"{'узел':<{w}}{'пиров':>7}{'макс.':>10}  {'худший пир':<{w}}{'нет ответа':>11}")
        for src in nodes:
            rs = list(res[src].values())
            if not rs:
                lines.append(f"{src:<{w}}{'·':>7}")
                continue
            ok = [r for r in rs if r.get("median") is not None]
            worst = max(ok, key=lambda r: r["median"]) if ok else None
            lines.append(f"{src:<{w}}{len(rs):>7}{_rtt_cell(worst, lim) if worst else 'x':>10}  "
                         f"{worst['name'] if worst else '—':<{w}}{len(rs) - len(ok):>11}")
    return "\n".join(lines)


# --- Ceph CRUSH: one datacenter bucket per site ---------------------------------------------------------

def tulpar_crush_plan(tree: dict, sites: dict) -> dict:
    """`ceph osd tree -f json` + {site: [hosts]} → changes for a site-aware CRUSH map:
    add (datacenter buckets to create), move_buckets (datacenter buckets to put under root default),
    move_hosts ([{host, site}]), conflicts (Russian messages), sites_with_osds (sites whose hosts carry
    OSDs with weight > 0 — wherever the hosts are now, i.e. the layout after the moves). Hosts without
    OSDs have no CRUSH bucket yet and are skipped."""
    nodes = (tree or {}).get("nodes") or []
    by_id = {n.get("id"): n for n in nodes}
    by_name = {n.get("name"): n for n in nodes}
    parent = {ch: n.get("id") for n in nodes for ch in n.get("children") or []}
    root = by_name.get("default")
    out: dict = {"add": [], "move_buckets": [], "move_hosts": [], "conflicts": [], "sites_with_osds": []}
    if root is None or root.get("type") != "root":
        out["conflicts"].append("в CRUSH нет корня default (type root)")
    host_names = {h for hs in (sites or {}).values() for h in hs}
    for s in sites or {}:
        b = by_name.get(s)
        if b is None:
            out["add"].append(s)
            out["move_buckets"].append(s)
        elif b.get("type") != "datacenter" or s in host_names:
            out["conflicts"].append(f"имя площадки {s} уже занято в CRUSH элементом типа {b.get('type')}")
        elif root is not None and parent.get(b.get("id")) != root.get("id"):
            out["move_buckets"].append(s)
    for s, hosts in (sites or {}).items():
        for h in hosts:
            b = by_name.get(h)
            if b is None or b.get("type") != "host":
                continue
            p = by_id.get(parent.get(b.get("id"))) or {}
            if p.get("name") != s or p.get("type") != "datacenter":
                out["move_hosts"].append({"host": h, "site": s})

    def osd_weight(node_id) -> float:
        n = by_id.get(node_id) or {}
        if _as_int(node_id, -1) >= 0:
            return float(n.get("crush_weight") or 0)
        return sum(osd_weight(ch) for ch in n.get("children") or [])

    out["sites_with_osds"] = [s for s, hosts in (sites or {}).items()
                              if sum(osd_weight(by_name[h].get("id")) for h in hosts
                                     if (by_name.get(h) or {}).get("type") == "host") > 0]
    return out


def tulpar_ceph_pool_rules(ceph: dict) -> dict:
    """{pool: CRUSH rule} Tulpar expects in a site-aware cluster (failure domain datacenter): the model's
    pools, the CephFS data/metadata pools and the manager pool `.mgr`. Empty for other failure domains —
    unless the Ceph profile split the pools by device class (`by_class` of tulpar_ceph_profile): then every Tulpar
    pool sits on a class rule (metadata and .mgr on the fast class, CephFS data on hdd) so that the PG autoscaler
    sees no overlapping CRUSH roots."""
    c = ceph or {}
    by_class = c.get("by_class")
    fd = c.get("failure_domain")
    if fd != "datacenter" and not by_class:
        return {}
    out = {p["name"]: p.get("crush_rule") or _crush_rule(fd, p.get("device_class")) for p in c.get("pools") or []}
    meta = _crush_rule(fd, by_class["fast"]) if by_class else "replicated_site"
    data = _crush_rule(fd, by_class["hdd"]) if by_class else "replicated_site"
    fs = c.get("cephfs") or {}
    if fs.get("enabled"):
        out.setdefault(f"{fs.get('name', 'cephfs')}_data", data)
        out.setdefault(f"{fs.get('name', 'cephfs')}_metadata", meta)
    out.setdefault(".mgr", meta)
    return out


def tulpar_pool_rule_changes(pools_detail: list, rules_dump: list, want: dict) -> list[dict]:
    """Existing pools whose CRUSH rule differs from `want` ({pool: rule}) → [{pool, rule, have}].
    Pools that do not exist (yet) and pools Tulpar does not own are left alone."""
    names = {r.get("rule_id"): r.get("rule_name") for r in rules_dump or []}
    out = []
    for p in pools_detail or []:
        name = p.get("pool_name")
        if name in (want or {}):
            have = names.get(p.get("crush_rule"), str(p.get("crush_rule")))
            if have != want[name]:
                out.append({"pool": name, "rule": want[name], "have": have})
    return out


def tulpar_crush_mismatch(tree: dict, sites: dict, pools_detail: list, rules_dump: list, want: dict) -> list[str]:
    """CEPH-10: hosts under their site's datacenter bucket, buckets under root default, site rules with
    failure domain datacenter and Tulpar pools on them. Returns Russian problem descriptions."""
    plan = tulpar_crush_plan(tree, sites)
    out = list(plan["conflicts"])
    out += [f"нет bucket datacenter «{s}»" for s in plan["add"]]
    out += [f"bucket «{s}» не под корнем default" for s in plan["move_buckets"] if s not in plan["add"]]
    out += [f"хост {m['host']} не под площадкой {m['site']}" for m in plan["move_hosts"]]
    for r in rules_dump or []:
        if str(r.get("rule_name", "")).startswith("replicated_site") and not any(
                st.get("type") == "datacenter" for st in r.get("steps") or []):
            out.append(f"правило {r.get('rule_name')}: домен отказа не datacenter")
    out += [f"пул {c['pool']}: правило {c['have']} вместо {c['rule']}"
            for c in tulpar_pool_rule_changes(pools_detail, rules_dump, want)]
    return out


# --- Ceph profile (docs/STAGE2.md §5, docs/ru/TUNING.md): OSD memory, DB/WAL of HDD OSDs, pools by class ---

GIB = 1024 ** 3
MIB = 1024 ** 2
OSD_MEMORY_MIN = 2 * GIB              # Ceph does not recommend less per OSD
OSD_MEMORY_MAX = 8 * GIB              # more gives BlueStore little; RAM stays for the guests
OSD_MEMORY_HOST_RESERVE = 8 * GIB     # the budget never takes the last 8 GiB of the host (PVE, kernel, page cache)
OSD_MEMORY_WARN = {"hdd": 3 * GIB, "ssd": 4 * GIB, "nvme": 4 * GIB}
DEFAULT_MEMORY_FRACTION = 0.25
FAST_CLASSES = ("nvme", "ssd")
DB_DEFAULT_PERCENT = 2.0              # block.db per HDD OSD for RBD (4 for object storage)
DB_DEVICE_RESERVE_GIB = 1             # LVM metadata and extent rounding on a fresh DB device
DB_MAX_HDD_PER_DEVICE = {"ssd": 6, "nvme": 12}   # Tulpar's warning threshold: OSDs lost with one DB device
BULK_SUFFIX = "-bulk"
_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmgtp]?)(i?b?)\s*$", re.I)


def _fraction(value) -> float:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return DEFAULT_MEMORY_FRACTION
    return f if 0 < f <= 1 else DEFAULT_MEMORY_FRACTION


def _size(value) -> int | None:
    """Ceph size option value ("4294967296", "4G", "4GiB", "4096M") → bytes (binary multipliers, as Ceph)."""
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    m = _SIZE_RE.match(str(value))
    if not m:
        return None
    mult = 1024 ** "kmgtp".index(m.group(2).lower()) * 1024 if m.group(2) else 1
    return int(float(m.group(1)) * mult)


def _gib(n) -> str:
    if n is None:
        return "—"
    v = n / GIB
    return f"{v:.0f} GiB" if abs(v - round(v)) < 0.005 else f"{v:.2f} GiB"


def tulpar_osd_memory_target(ram_bytes, osds, fraction=DEFAULT_MEMORY_FRACTION) -> int:
    """osd_memory_target of every OSD on a host, bytes: min(RAM × fraction, RAM − 8 GiB) shared by the host's
    OSDs, rounded down to a MiB, clamped to 2…8 GiB."""
    ram = max(0, _as_int(ram_bytes))
    n = max(1, _as_int(osds, 1))
    budget = max(0, min(int(ram * _fraction(fraction)), ram - OSD_MEMORY_HOST_RESERVE))
    return max(OSD_MEMORY_MIN, min(OSD_MEMORY_MAX, budget // n // MIB * MIB))


def _osd_classes_by_id(tree) -> dict[int, str]:
    return {_as_int(n.get("id")): n["device_class"] for n in (tree or {}).get("nodes") or []
            if n.get("type") == "osd" and n.get("device_class")}


def _meta_class(m: dict, by_id: dict) -> str:
    oid = _as_int(m.get("id"), -1)
    if oid in by_id:
        return by_id[oid]
    for key in ("default_device_class", "bluestore_bdev_type"):
        if m.get(key) in ("hdd", "ssd", "nvme"):
            return m[key]
    return "hdd" if str(m.get("bluestore_bdev_rotational", m.get("rotational", "0"))) == "1" else "ssd"


def tulpar_osd_memory_plan(metadata: list, fraction=DEFAULT_MEMORY_FRACTION, tree: dict | None = None,
                           hosts: list | None = None) -> dict:
    """`ceph osd metadata -f json` (RAM = mem_total_kb, OSDs per hostname) + `ceph osd tree -f json` (device
    classes) → {"hosts": [{host, ram_bytes, osds, ids, classes {class: n}, budget_bytes, per_osd_bytes (before
    clamping), target_bytes (None: RAM unknown), warnings}], "warnings": [...], "text"}."""
    f = _fraction(fraction)
    by_id = _osd_classes_by_id(tree)
    by: dict[str, dict] = {}
    for m in metadata or []:
        h = m.get("hostname")
        if not h or (hosts is not None and h not in hosts):
            continue
        e = by.setdefault(h, {"host": h, "ram_bytes": 0, "osds": 0, "ids": [], "classes": {}})
        e["osds"] += 1
        e["ids"].append(_as_int(m.get("id")))
        e["ram_bytes"] = max(e["ram_bytes"], _as_int(m.get("mem_total_kb")) * 1024)
        c = _meta_class(m, by_id)
        e["classes"][c] = e["classes"].get(c, 0) + 1
    out, warnings, text = [], [], []
    for h in sorted(by):
        e = by[h]
        ram, n = e["ram_bytes"], e["osds"]
        e["ids"].sort()
        w: list[str] = []
        if ram <= 0:
            e.update(budget_bytes=None, per_osd_bytes=None, target_bytes=None)
            w.append(f"{h}: объём памяти неизвестен (mem_total_kb) — osd_memory_target не задаётся")
        else:
            budget = max(0, min(int(ram * f), ram - OSD_MEMORY_HOST_RESERVE))
            target = tulpar_osd_memory_target(ram, n, f)
            e.update(budget_bytes=budget, per_osd_bytes=budget // n, target_bytes=target)
            if budget // n < OSD_MEMORY_MIN:
                w.append(f"{h}: бюджет памяти OSD {_gib(budget)} ({f:g} RAM, но не больше RAM − 8 GiB) на {n} OSD — "
                         f"{_gib(budget // n)} на OSD меньше минимума 2 GiB; задано 2 GiB, всего "
                         f"{_gib(n * OSD_MEMORY_MIN)} из {_gib(ram)} RAM узла — добавьте память или уменьшите "
                         "число OSD")
            for cls in sorted(e["classes"]):
                thr = OSD_MEMORY_WARN.get(cls)
                if thr and target < thr:
                    w.append(f"{h}: osd_memory_target {_gib(target)} меньше {_gib(thr)} для {cls.upper()} OSD — кэш "
                             "BlueStore мал, производительность снизится")
            text.append(f"{h}: {n} OSD ({', '.join(f'{k} {v}' for k, v in sorted(e['classes'].items()))}), RAM "
                        f"{_gib(ram)} → бюджет {_gib(budget)}, osd_memory_target {_gib(target)}")
        e["warnings"] = w
        warnings += w
        out.append(e)
    return {"hosts": out, "warnings": warnings, "fraction": f, "text": "; ".join(text) or "OSD нет"}


def _config_osd_targets(config_dump: list) -> tuple[dict, dict]:
    """`ceph config dump -f json` → ({host: bytes} of section osd with mask host:<h>, {osd.N: bytes})."""
    host, daemon = {}, {}
    for e in config_dump or []:
        if e.get("name") != "osd_memory_target":
            continue
        sec = str(e.get("section") or "")
        mask = str(e.get("mask") or "")
        if not mask and e.get("location_type"):
            mask = f"{e['location_type']}:{e.get('location_value')}"
        if sec == "osd" and mask.startswith("host:"):
            host[mask[5:]] = _size(e.get("value"))
        elif re.fullmatch(r"osd\.\d+", sec) and not mask:
            daemon[sec] = _size(e.get("value"))
    return host, daemon


def tulpar_osd_memory_changes(plan: dict, config_dump: list) -> list[dict]:
    """[{host, value, have}] — `ceph config set osd/host:<host> osd_memory_target <value>` to run."""
    host, _ = _config_osd_targets(config_dump)
    return [{"host": h["host"], "value": h["target_bytes"], "have": host.get(h["host"])}
            for h in (plan or {}).get("hosts") or []
            if h.get("target_bytes") and host.get(h["host"]) != h["target_bytes"]]


def tulpar_osd_memory_mismatch(plan: dict, config_dump: list) -> list[str]:
    """CEPH-11: hosts whose osd_memory_target differs from the profile; OSD-level overrides count too."""
    host, daemon = _config_osd_targets(config_dump)
    out = []
    for h in (plan or {}).get("hosts") or []:
        want = h.get("target_bytes")
        if not want:
            out.append(f"{h['host']}: объём памяти неизвестен — профиль не вычислен")
            continue
        have = host.get(h["host"])
        if have != want:
            out.append(f"{h['host']}: osd_memory_target {_gib(have) if have else 'не задан'} вместо {_gib(want)}")
        for oid in h.get("ids") or []:
            v = daemon.get(f"osd.{oid}")
            if v is not None and v != want:
                out.append(f"osd.{oid} ({h['host']}): для демона задано {_gib(v)} вместо {_gib(want)}")
    return out


def tulpar_ceph_db_size(size_bytes, percent=DB_DEFAULT_PERCENT) -> int:
    """block.db of one HDD OSD, GiB: ceil(HDD size × percent / 100), at least 1."""
    try:
        pct = float(percent) if percent not in (None, "") else DB_DEFAULT_PERCENT
    except (TypeError, ValueError):
        pct = DB_DEFAULT_PERCENT
    return max(1, math.ceil(_as_int(size_bytes) * pct / 100 / GIB))


def _assign_db(hdds: list[dict], devices: list[dict], need: dict) -> dict | None:
    """Spread the DBs over the fast devices: biggest DB first onto the device with the most room left (then the
    fewest DBs, then device order). None when one does not fit."""
    room = {d["dev"]: d["free_gib"] for d in devices}
    count = dict.fromkeys(room, 0)
    order = list(room)
    out = {}
    for x in sorted(hdds, key=lambda x: (-need[x["path"]], x["path"])):
        dev = max(order, key=lambda d: (room[d], -count[d], -order.index(d)))
        if room[dev] < need[x["path"]]:
            return None
        room[dev] -= need[x["path"]]
        count[dev] += 1
        out[x["path"]] = dev
    return out


def tulpar_ceph_osd_plan(found: dict, osd: dict | None = None) -> dict:
    """OSDs to create on one node (result of the ceph_disks module) with their `pveceph osd create` arguments.

    DB/WAL (docs/STAGE2.md §5): with `db_wal: auto` HDD OSDs get `--db_dev <fast disk> --db_dev_size <GiB>` on the
    node's SSD/NVMe that are not OSDs themselves (free disks not selected as OSDs, or DB volume groups Tulpar created
    before), size = db_size_percent of the HDD; all HDDs of the node or none (plain OSDs + warning when it does not
    fit). `osd.db_device` (explicit, stage 1) puts every OSD's DB there as before; `db_wal: off` creates plain OSDs.
    Returns {"osds": [{path, class, size_gb, db_dev, db_size_gib, argv, label}], "db_devices": [{dev, class,
    free_gib, used_gib, osds}], "mode": "explicit|auto|off", "warnings": [...], "text"}."""
    o = osd or {}
    f = found or {}
    explicit = o.get("db_device") or None
    mode = "explicit" if explicit else ("auto" if str(o.get("db_wal") or "auto") == "auto" else "off")
    pct = o.get("db_size_percent")
    osds = []
    for c in f.get("candidates") or []:
        size = _as_int(c.get("size_bytes")) or int(float(c.get("size_gb") or 0) * GIB)
        osds.append({"path": c["path"], "class": c.get("class"), "size_gb": c.get("size_gb"), "size_bytes": size,
                     "db_dev": explicit, "db_size_gib": None})
    hdds = [x for x in osds if x["class"] == "hdd"]
    warnings: list[str] = []
    db_devices: list[dict] = []
    text = {"explicit": f"DB/WAL всех OSD на {explicit} (components.ceph.osd.db_device)",
            "off": "DB/WAL не выносится (db_wal: off)", "auto": "HDD OSD нет — DB/WAL не нужен"}[mode]
    if mode == "auto" and hdds:
        devices = [{"dev": d["path"], "class": d.get("class"), "free_gib": max(0, _as_int(d.get("size_bytes")) // GIB
                                                                             - DB_DEVICE_RESERVE_GIB)}
                   for d in f.get("free_fast") or []]
        devices += [{"dev": v["path"], "class": v.get("class"), "free_gib": _as_int(v.get("free_bytes")) // GIB}
                    for v in f.get("db_vgs") or []]
        fast_osds = [x["path"] for x in osds if x["class"] in FAST_CLASSES]
        need = {x["path"]: tulpar_ceph_db_size(x["size_bytes"], pct) for x in hdds}
        pct_txt = f"{float(pct) if pct not in (None, '') else DB_DEFAULT_PERCENT:g}%"
        assign = _assign_db(hdds, devices, need) if devices else None
        if not devices:
            text = f"{len(hdds)} HDD OSD без выноса DB/WAL"
            warnings.append(
                f"быстрые диски узла ({', '.join(fast_osds)}) создаются как OSD — DB/WAL {len(hdds)} HDD OSD не "
                "выносится; чтобы вынести, исключите их из OSD (nodes[].ceph_osd_devices или "
                "components.ceph.osd.device_class: hdd)" if fast_osds else
                f"на узле нет свободных SSD/NVMe — {len(hdds)} HDD OSD создаются без выноса DB/WAL (запись мелкими "
                "блоками и метаданные BlueStore — на HDD)")
        elif assign is None:
            text = f"{len(hdds)} HDD OSD без выноса DB/WAL (не помещается)"
            sizes: dict[int, int] = {}
            for g in need.values():
                sizes[g] = sizes.get(g, 0) + 1
            wanted = ", ".join(f"{n} × {g} GiB" for g, n in sorted(sizes.items(), reverse=True))
            room = ", ".join("{} {} GiB".format(d["dev"], d["free_gib"]) for d in devices)
            warnings.append(
                f"DB/WAL ({pct_txt} от HDD) не помещается на быстрые диски: нужно {sum(need.values())} GiB ({wanted}), "
                f"доступно {sum(d['free_gib'] for d in devices)} GiB ({room}) — HDD OSD создаются без выноса DB/WAL")
        else:
            for x in hdds:
                x["db_dev"], x["db_size_gib"] = assign[x["path"]], need[x["path"]]
            for d in devices:
                mine = sorted(p for p, dev in assign.items() if dev == d["dev"])
                if not mine:
                    continue
                db_devices.append({"dev": d["dev"], "class": d["class"], "free_gib": d["free_gib"],
                                   "used_gib": sum(need[p] for p in mine), "osds": mine})
                limit = DB_MAX_HDD_PER_DEVICE.get(d["class"] or "ssd")
                if limit and len(mine) > limit:
                    warnings.append(f"на {d['dev']} ({d['class']}) приходится {len(mine)} HDD OSD (порог Tulpar "
                                    f"{limit}) — при отказе этого диска остановятся все {len(mine)} OSD")
            text = f"DB/WAL {len(hdds)} HDD OSD ({pct_txt}): " + "; ".join(
                f"{d['dev']} — {len(d['osds'])} × {', '.join(sorted({str(need[p]) for p in d['osds']}))} GiB"
                for d in db_devices)
    auto_class = (o.get("device_class") or "auto") == "auto"
    for x in osds:
        argv = ["pveceph", "osd", "create", x["path"]]
        if auto_class and x["class"] == "nvme":
            argv += ["--crush-device-class", x["class"]]
        if x["db_dev"]:
            argv += ["--db_dev", x["db_dev"]] + (["--db_dev_size", str(x["db_size_gib"])] if x["db_size_gib"] else [])
        if o.get("encrypted"):
            argv += ["--encrypted", "1"]
        x["argv"] = argv
        x["label"] = f"{x['path']} ({x['size_gb']} GB {x['class']})" + (
            f", DB/WAL {x['db_size_gib']} GiB на {x['db_dev']}" if x["db_size_gib"] else "")
    return {"osds": osds, "db_devices": db_devices, "mode": mode, "warnings": warnings, "text": text}


def _osd_class_counts(tree) -> dict[str, int]:
    out: dict[str, int] = {}
    for c in _osd_classes_by_id(tree).values():
        out[c] = out.get(c, 0) + 1
    return out


def _pool_rule_names(pools_detail, rules_dump) -> dict[str, str]:
    names = {r.get("rule_id"): r.get("rule_name") for r in rules_dump or []}
    return {p.get("pool_name"): names.get(p.get("crush_rule"), str(p.get("crush_rule"))) for p in pools_detail or []}


def _default_pools(ceph: dict, pools: list[dict]) -> bool:
    """The seed lists no pools: the resolver's default, a single `vm` RBD pool without device class (a resolver
    may also say so explicitly with `pools_explicit`)."""
    if ceph.get("pools_explicit") is True:
        return False
    return len(pools) == 1 and pools[0].get("name") == "vm" and not pools[0].get("device_class") \
        and (pools[0].get("application") or "rbd") == "rbd"


def tulpar_ceph_profile(ceph: dict, tree: dict | None = None, pools_detail: list | None = None,
                        rules_dump: list | None = None) -> dict:
    """The cluster's Ceph settings (tulpar_clusters(...).ceph) with the pool part of the Ceph profile applied.

    pools_by_class: auto (default) — OSDs of class hdd and of exactly one fast class (ssd or nvme), the default pool
    list, and pool `vm` not yet created on another rule → `vm` on the fast class and `vm-bulk` (storage
    ceph-vm-bulk, same size/content) on hdd. An existing `vm` pool is never moved (that would migrate all data).
    Adds: pools (with crush_rule), rules (CRUSH rules to create), by_class ({fast, hdd} or None), bulk_pools (the
    main RBD pool, plus vm-bulk when split: they get the `bulk` flag), profile_text, profile_warnings."""
    c = dict(ceph or {})
    pools = [dict(p) for p in c.get("pools") or []]
    fd = c.get("failure_domain") or "host"
    warnings: list[str] = []
    by_class = None
    classes = _osd_class_counts(tree)
    if str(c.get("pools_by_class") or "auto") != "auto":
        text = "пулы по классам устройств: выключено (pools_by_class: off)"
    elif not _default_pools(c, pools):
        text = "пулы описаны в seed явно — разделение по классам устройств не применяется"
    else:
        fast = [x for x in FAST_CLASSES if x in classes]
        if "hdd" not in classes or not fast:
            text = f"OSD одного класса ({', '.join(sorted(classes)) or 'OSD нет'}) — один пул vm"
        elif len(fast) > 1:
            text = "OSD классов hdd, ssd и nvme — один пул vm"
            warnings.append("OSD трёх классов (hdd, ssd, nvme): какой класс «быстрый», неоднозначно — пулы по классам "
                            "не созданы; опишите пулы явно (components.ceph.pools с device_class)")
        else:
            vm_rule = _crush_rule(fd, fast[0])
            have = _pool_rule_names(pools_detail, rules_dump).get("vm")
            if have is not None and have != vm_rule:
                text = f"пул vm уже создан на правиле {have} — разделение по классам не применяется"
                warnings.append(f"пул vm уже существует на правиле {have}: перевод на {vm_rule} переместил бы все "
                                "данные — разделение по классам автоматически не выполняется; при необходимости "
                                "опишите пулы явно")
            else:
                by_class = {"fast": fast[0], "hdd": "hdd"}
                base = pools[0]
                bulk = dict(base, name=f"vm{BULK_SUFFIX}", device_class="hdd", storage_id=f"ceph-vm{BULK_SUFFIX}",
                            target_size_ratio=None, crush_rule=_crush_rule(fd, "hdd"))
                pools = [dict(base, device_class=fast[0], crush_rule=vm_rule), bulk]
                text = f"пулы по классам устройств: vm → {fast[0]} ({vm_rule}), vm-bulk → hdd ({bulk['crush_rule']})"
    for p in pools:
        if "crush_rule" not in p:
            p["crush_rule"] = _crush_rule(fd, p.get("device_class"))
    rbd = [p["name"] for p in pools if (p.get("application") or "rbd") == "rbd"]
    return {**c, "pools": pools, "rules": _crush_rules(fd, sorted({p["device_class"] for p in pools
                                                                    if p.get("device_class")})),
            "by_class": by_class, "bulk_pools": rbd[:1] + ([pools[1]["name"]] if by_class else []),
            "profile_text": text, "profile_warnings": warnings}


def tulpar_ceph_profile_extra(ceph: dict) -> list[dict]:
    """Pools the profile may add to the model's pools ([{name, storage_id}]): vm-bulk when pools_by_class is auto
    and the pool list is the default — the removal playbook detaches/purges them too (missing ones are no-ops)."""
    c = ceph or {}
    pools = list(c.get("pools") or [])
    if str(c.get("pools_by_class") or "auto") != "auto" or not _default_pools(c, pools):
        return []
    return [{"name": f"vm{BULK_SUFFIX}", "storage_id": f"ceph-vm{BULK_SUFFIX}"}]


def tulpar_ceph_bulk_changes(pools_detail: list, names: list) -> list[str]:
    """Pools of `names` that exist and lack the `bulk` flag (`ceph osd pool ls detail -f json` → flags_names)."""
    have = {p.get("pool_name"): str(p.get("flags_names") or "") for p in pools_detail or []}
    return [n for n in names or [] if n in have and "bulk" not in have[n].split(",")]


_LSBLK_SKIP = ("loop", "ram", "zram", "sr", "rbd", "nbd", "md", "dm-", "drbd", "fd", "zd")


def _truthy(v) -> bool:
    return v in (True, 1, "1", "true", "True")


def _system_disks(tree: list) -> set[str]:
    """Disks holding the system (/, /boot, /boot/efi mounted below, or a ZFS/LVM member partition) — the same rule
    as the ceph_disks module."""
    out = set()
    for d in tree or []:
        stack = list(d.get("children") or [])
        while stack:
            x = stack.pop()
            if x.get("mountpoint") in ("/", "/boot", "/boot/efi") or x.get("fstype") in ("zfs_member", "LVM2_member"):
                out.add(d.get("name"))
            stack += x.get("children") or []
    return out


def tulpar_ceph_db_check(metadata: list, host: str, lsblk: dict | list, osd: dict | None = None) -> dict:
    """CEPH-12 on one node: HDD OSDs have DB/WAL on SSD/NVMe when the profile asks for it.

    The profile asks for it with `db_wal: auto` when the node has HDD OSDs and SSD/NVMe disks that are not OSD data
    disks and not system disks (free, or already DB devices); with `osd.db_device` set always. metadata: `ceph osd
    metadata -f json`; lsblk: `lsblk -J -b -o NAME,TYPE,ROTA,TRAN,RM,MOUNTPOINT,FSTYPE`. Returns {applicable, ok,
    text}."""
    o = osd or {}
    mode = "explicit" if o.get("db_device") else ("auto" if str(o.get("db_wal") or "auto") == "auto" else "off")
    mine = [m for m in metadata or [] if m.get("hostname") == host]
    hdd = [m for m in mine if m.get("bluestore_bdev_type") == "hdd"
           or str(m.get("bluestore_bdev_rotational", m.get("rotational", "0"))) == "1"]
    if mode == "off":
        return {"applicable": False, "ok": True, "text": "профиль не выносит DB/WAL (db_wal: off)"}
    if not hdd:
        return {"applicable": False, "ok": True, "text": f"на узле {host} нет HDD OSD"}
    data_devs: set[str] = set()
    for m in mine:
        devs = _csv(m.get("bluestore_bdev_devices"))
        if not devs:
            devs = [x for x in _csv(m.get("devices")) if x not in _csv(m.get("bluefs_db_devices"))]
        data_devs.update(devs)
    tree = (lsblk or {}).get("blockdevices") if isinstance(lsblk, dict) else lsblk
    system = _system_disks(tree or [])
    fast = sorted(str(d.get("name")) for d in tree or [] if d.get("type") == "disk"
                  and not str(d.get("name")).startswith(_LSBLK_SKIP) and not _truthy(d.get("rm"))
                  and (not _truthy(d.get("rota")) or str(d.get("name")).startswith("nvme"))
                  and d.get("name") not in system and d.get("name") not in data_devs)
    if mode == "auto" and not fast:
        return {"applicable": False, "ok": True,
                "text": f"на узле {host} нет SSD/NVMe вне OSD — DB/WAL выносить некуда"}

    def on_flash(m: dict) -> bool:
        return str(m.get("bluefs_dedicated_db")) == "1" and (
            str(m.get("bluefs_db_rotational")) == "0" or m.get("bluefs_db_type") in ("ssd", "nvme"))

    bad = sorted((f"osd.{m.get('id')} ({m.get('bluestore_bdev_devices') or m.get('devices') or '?'})" for m in hdd
                  if not on_flash(m)), key=lambda s: (len(s), s))
    if bad:
        return {"applicable": True, "ok": False,
                "text": f"HDD OSD без DB/WAL на SSD/NVMe: {', '.join(bad)}; быстрые диски узла вне OSD: "
                        f"{', '.join(fast) or '—'} (db_wal: {mode}; если не помещается — уменьшите db_size_percent, "
                        "добавьте SSD/NVMe или задайте db_wal: off)"}
    dbs = sorted({x for m in hdd for x in _csv(m.get("bluefs_db_devices"))})
    return {"applicable": True, "ok": True,
            "text": f"{len(hdd)} HDD OSD: DB/WAL на {', '.join(dbs) or 'SSD/NVMe'}"}


# --- node tuning checks (TUN-01) ---------------------------------------------------------------------------

def tulpar_tuning_problems(doc: dict) -> list[str]:
    """Enabled tuning rules that are not applied («<id>: <status> — <reason>») from `tulpar tuning plan|status
    --json`."""
    return [f"{x.get('id')}: {x.get('status')} — {x.get('reason')}" for x in (doc or {}).get("rules") or []
            if x.get("enabled") and x.get("status") in ("pending", "failed")]


def tulpar_tuning_summary(doc: dict) -> str:
    d = doc or {}
    rules = d.get("rules") or []
    on = [x for x in rules if x.get("enabled")]
    applied = [x["id"] for x in on if x.get("status") == "applied"]
    na = [x["id"] for x in on if x.get("status") == "not-applicable"]
    return (f"профиль {d.get('profile')}: применено {', '.join(applied) or '—'}"
            + (f"; неприменимо к оборудованию: {', '.join(na)}" if na else ""))


# --- availability groups (PVE 9 HA rules owned by Tulpar: tulpar-ag-<group>[-<n>]) ----------------------

def _csv(value) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else str(value).split(",")
    return [str(x).strip() for x in items if str(x).strip()]


def _rule_nodes(value) -> dict[str, int | None]:
    """"evi01:2,evi02" → {"evi01": 2, "evi02": None} (order kept)."""
    out: dict[str, int | None] = {}
    for item in _csv(value):
        name, _, prio = item.partition(":")
        out[name.strip()] = _as_int(prio) if prio.strip() else None
    return out


def _ag_owner(rule_id: str, names: list[str]) -> str | None:
    """Group owning rule `tulpar-ag-<group>` / `tulpar-ag-<group>-<n>` (an exact name wins, then the
    longest group name)."""
    if not rule_id.startswith(AG_PREFIX):
        return None
    rest = rule_id[len(AG_PREFIX):]
    if rest in names:
        return rest
    cands = [g for g in names if rest.startswith(g + "-") and rest[len(g) + 1:].isdigit()]
    return max(cands, key=len) if cands else None


def _ag_members(group: dict, resources: list) -> list[dict]:
    """Guests whose tags contain a group tag or whose vmid is listed — the same membership as the
    Ozek reconciler: tags compare case-insensitively, templates and guests tagged
    ``tulpar-disabled`` are never members."""
    m = group.get("members") or {}
    tags = {str(t).lower() for t in m.get("tags") or []}
    vmids = {_as_int(v) for v in m.get("vmids") or []}
    out = []
    for r in resources or []:
        if r.get("type") not in ("qemu", "lxc") or _as_int(r.get("template")):
            continue
        vmid = _as_int(r.get("vmid"), -1)
        gtags = {x.lower() for x in re.split(r"[;,\s]+", str(r.get("tags") or "")) if x}
        if "tulpar-disabled" in gtags:
            continue
        if vmid in vmids or tags & gtags:
            out.append({"sid": ("vm:" if r["type"] == "qemu" else "ct:") + str(vmid), "vmid": vmid,
                        "name": r.get("name"), "node": r.get("node"), "status": r.get("status")})
    return sorted(out, key=lambda x: x["vmid"])


def _balanced(buckets: list, placed: list) -> str | None:
    """None when every bucket holds the same number of members ±1, else a description."""
    counts = {b: 0 for b in buckets}
    for b in placed:
        counts[b] = counts.get(b, 0) + 1
    if not counts or max(counts.values()) - min(counts.values()) <= 1:
        return None
    return ", ".join(f"{'/'.join(b) if isinstance(b, tuple) else b}={n}" for b, n in counts.items())


def _ag_rule_problems(g: dict, sids: set, rules: list, cluster: dict, zones: dict) -> list[str]:
    if not sids:
        return []
    if not rules:
        return [f"нет правил {AG_PREFIX}{g['name']}"]
    out = []
    off = [r.get("rule") for r in rules if _as_int(r.get("disable"))]
    if off:
        out.append("отключены правила: " + ", ".join(off))
    pol, n_nodes = g.get("policy"), len(cluster["nodes"])
    affinity: dict[str, set] = {}
    for r in rules:
        if r.get("type") == "resource-affinity":
            affinity.setdefault(str(r.get("affinity")), set()).update(_csv(r.get("resources")))
    want = {"together": "positive", "apart": "negative", "spread_sites": "negative",
            "spread_zones": "negative"}.get(pol)
    if want and len(sids) >= 2 and (want == "positive" or len(sids) <= n_nodes):
        have = affinity.get(want, set())
        if not have:
            out.append(f"нет правила resource-affinity {want}")
        elif have != sids:
            out.append(f"resource-affinity {want}: нет {', '.join(sorted(sids - have)) or '—'}, "
                       f"лишние {', '.join(sorted(have - sids)) or '—'}")
    if pol not in ("pin_site", "pin_nodes", "spread_sites", "spread_zones"):
        return out
    covered: dict[str, int] = {}
    for r in rules:
        if r.get("type") != "node-affinity":
            continue
        for sid in _csv(r.get("resources")):
            covered[sid] = covered.get(sid, 0) + 1
        rid, nodes = r.get("rule"), _rule_nodes(r.get("nodes"))
        if bool(_as_int(r.get("strict"))) != bool(g.get("strict")):
            out.append(f"{rid}: strict={_as_int(r.get('strict'))}, в seed {int(bool(g.get('strict')))}")
        if pol == "pin_site" and set(nodes) != set(cluster["sites"].get(g.get("site")) or []):
            out.append(f"{rid}: узлы {', '.join(nodes)} вместо узлов площадки {g.get('site')}")
        elif pol == "pin_nodes":
            prio = [nodes[n] if nodes.get(n) is not None else 0 for n in g.get("nodes") or [] if n in nodes]
            if set(nodes) != set(g.get("nodes") or []):
                out.append(f"{rid}: узлы {', '.join(nodes)} вместо {', '.join(g.get('nodes') or [])}")
            elif any(a <= b for a, b in zip(prio, prio[1:], strict=False)):
                out.append(f"{rid}: приоритеты не убывают в порядке nodes ({r.get('nodes')})")
        elif pol == "spread_sites" and not any(set(nodes) <= set(v) for v in cluster["sites"].values()):
            out.append(f"{rid}: узлы {', '.join(nodes)} не принадлежат одной площадке")
        elif pol == "spread_zones" and not any(set(nodes) <= set(v) for v in zones.values()):
            out.append(f"{rid}: узлы {', '.join(nodes)} не принадлежат одной зоне")
    missing = sorted(s for s in sids if s not in covered)
    if missing:
        out.append("без правила node-affinity: " + ", ".join(missing))
    extra = sorted(s for s in covered if s not in sids)
    if extra:
        out.append("лишние ресурсы в node-affinity: " + ", ".join(extra))
    return out


def _ag_placement(g: dict, members: list[dict], cluster: dict, zone_of: dict, online: set) -> list[str]:
    running = [m for m in members if m.get("status") == "running"]
    if not running:
        return []
    pol = g.get("policy")
    site_of = {n: s for s, v in cluster["sites"].items() for n in v}
    where = ", ".join(f"{m['sid']}@{m['node']}" for m in running)
    if pol == "together":
        return [] if len({m["node"] for m in running}) <= 1 else [f"участники на разных узлах: {where}"]
    if pol == "apart":
        bad = _balanced(cluster["nodes"], [m["node"] for m in running])
        return [f"несколько участников на одном узле: {where}"] if bad else []
    if pol == "spread_sites":
        bad = _balanced(list(cluster["sites"]), [site_of.get(m["node"], "?") for m in running])
        return [f"неравномерно по площадкам ({bad}): {where}"] if bad else []
    if pol == "spread_zones":
        zones = sorted({zone_of[n] for n in cluster["nodes"] if n in zone_of})
        no_zone = [m["sid"] for m in running if m["node"] not in zone_of]
        bad = _balanced(zones, [zone_of[m["node"]] for m in running if m["node"] in zone_of])
        return ([f"на узлах без зоны: {', '.join(no_zone)}"] if no_zone else []) + \
            ([f"неравномерно по зонам ({bad}): {where}"] if bad else [])
    if pol in ("pin_site", "pin_nodes"):
        allowed = set(cluster["sites"].get(g.get("site")) or []) if pol == "pin_site" else set(g.get("nodes") or [])
        outside = [f"{m['sid']}@{m['node']}" for m in running if m["node"] not in allowed]
        if outside and (g.get("strict") or allowed & online):
            target = f"площадки {g.get('site')}" if pol == "pin_site" else ", ".join(g.get("nodes") or [])
            return [f"вне {target}: {', '.join(outside)}"]
    return []


def _ag_text(groups: list[dict], key: str) -> str:
    bad = [f"{g['name']}: {'; '.join(g[key])}" for g in groups if g[key]]
    good = [f"{g['name']}: ok ({len(g['members'])} уч.)" for g in groups if not g[key]]
    return "; ".join(bad + good)[:580] or "групп нет"


def tulpar_ag_check(groups: list, rules: list, ha_resources: list, resources: list, cluster: dict,
                    nodes: list) -> dict:
    """Compliance of a cluster's availability groups with its PVE HA state (HA-01…HA-03).

    rules: `pvesh get /cluster/ha/rules` ({rule, type, resources "vm:1,vm:2", nodes "evi01:2,evi02",
    strict, affinity, disable}); ha_resources: /cluster/ha/resources ({sid}); resources:
    /cluster/resources (guests and nodes); cluster: tulpar_clusters entry; nodes: tulpar.nodes.
    Returns {groups: [{name, policy, members, rules, resources, placement}], orphans, rules_ok,
    resources_ok, placement_ok, rules_text, resources_text, placement_text}."""
    names = [g["name"] for g in groups or []]
    by_owner: dict[str, list] = {}
    orphans = []
    for r in rules or []:
        rid = str(r.get("rule") or "")
        owner = _ag_owner(rid, names)
        if owner:
            by_owner.setdefault(owner, []).append(r)
        elif rid.startswith(AG_PREFIX):
            orphans.append(rid)
    members_of = set(cluster["nodes"])
    zone_of = {n["name"]: (n.get("site"), n.get("zone")) for n in nodes or []
               if n.get("zone") and n.get("name") in members_of}
    zones: dict = {}
    for n, z in zone_of.items():
        zones.setdefault(z, []).append(n)
    ha = {str(r.get("sid")) for r in ha_resources or []}
    online = {r.get("node") for r in resources or [] if r.get("type") == "node" and r.get("status") == "online"}
    out = []
    for g in groups or []:
        members = _ag_members(g, resources)
        sids = {m["sid"] for m in members}
        out.append({"name": g["name"], "policy": g.get("policy"), "members": sorted(sids),
                    "rules": _ag_rule_problems(g, sids, by_owner.get(g["name"], []), cluster, zones),
                    "resources": [f"не HA-ресурсы: {', '.join(sorted(sids - ha))}"] if sids - ha else [],
                    "placement": _ag_placement(g, members, cluster, zone_of, online)})
    rules_text = _ag_text(out, "rules")
    if orphans:
        rules_text = f"правила без группы в seed: {', '.join(sorted(orphans))}; {rules_text}"[:580]
    return {"groups": out, "orphans": sorted(orphans),
            "rules_ok": not orphans and not any(g["rules"] for g in out),
            "resources_ok": not any(g["resources"] for g in out),
            "placement_ok": not any(g["placement"] for g in out),
            "rules_text": rules_text, "resources_text": _ag_text(out, "resources"),
            "placement_text": _ag_text(out, "placement")}


class FilterModule:
    def filters(self):
        return {
            "tulpar_pick_storage": tulpar_pick_storage,
            "tulpar_lxc_mounts": tulpar_lxc_mounts,
            "tulpar_pvesh_bool": tulpar_pvesh_bool,
            "tulpar_vm_extra_nets": tulpar_vm_extra_nets,
            "tulpar_vnet_mismatch": tulpar_vnet_mismatch,
            "tulpar_subnet_mismatch": tulpar_subnet_mismatch,
            "tulpar_pool_mismatch": tulpar_pool_mismatch,
            "tulpar_component_guests": tulpar_component_guests,
            "tulpar_guests_running": tulpar_guests_running,
            "tulpar_guests_missing": tulpar_guests_missing,
            "tulpar_corosync_links": tulpar_corosync_links,
            "tulpar_rules": tulpar_rules,
            "tulpar_sdn_zone_params": tulpar_sdn_zone_params,
            "tulpar_sdn_vnet_params": tulpar_sdn_vnet_params,
            "tulpar_sdn_subnet_params": tulpar_sdn_subnet_params,
            "tulpar_sdn_controller_params": tulpar_sdn_controller_params,
            "tulpar_sdn_ipam_params": tulpar_sdn_ipam_params,
            # topology (docs/STAGE1.md)
            "tulpar_clusters": tulpar_clusters,
            "tulpar_cluster_of": tulpar_cluster_of,
            "tulpar_cluster_hosts": tulpar_cluster_hosts,
            "tulpar_cluster_position": tulpar_cluster_position,
            "tulpar_cluster_rounds": tulpar_cluster_rounds,
            "tulpar_cluster_groups": tulpar_cluster_groups,
            "tulpar_qdevice_hosts": tulpar_qdevice_hosts,
            "tulpar_sdn_for": tulpar_sdn_for,
            "tulpar_sdn_node_vnets": tulpar_sdn_node_vnets,
            "tulpar_corosync": tulpar_corosync,
            "tulpar_site_loss": tulpar_site_loss,
            "tulpar_cluster_mismatch": tulpar_cluster_mismatch,
            "tulpar_rtt_targets": tulpar_rtt_targets,
            "tulpar_rtt_argv": tulpar_rtt_argv,
            "tulpar_ping_parse": tulpar_ping_parse,
            "tulpar_rtt_verdict": tulpar_rtt_verdict,
            "tulpar_rtt_report": tulpar_rtt_report,
            "tulpar_crush_plan": tulpar_crush_plan,
            "tulpar_crush_mismatch": tulpar_crush_mismatch,
            "tulpar_ceph_pool_rules": tulpar_ceph_pool_rules,
            "tulpar_pool_rule_changes": tulpar_pool_rule_changes,
            "tulpar_ag_check": tulpar_ag_check,
            # Ceph profile and node tuning (docs/STAGE2.md §5)
            "tulpar_osd_memory_target": tulpar_osd_memory_target,
            "tulpar_osd_memory_plan": tulpar_osd_memory_plan,
            "tulpar_osd_memory_changes": tulpar_osd_memory_changes,
            "tulpar_osd_memory_mismatch": tulpar_osd_memory_mismatch,
            "tulpar_ceph_db_size": tulpar_ceph_db_size,
            "tulpar_ceph_osd_plan": tulpar_ceph_osd_plan,
            "tulpar_ceph_profile": tulpar_ceph_profile,
            "tulpar_ceph_profile_extra": tulpar_ceph_profile_extra,
            "tulpar_ceph_bulk_changes": tulpar_ceph_bulk_changes,
            "tulpar_ceph_db_check": tulpar_ceph_db_check,
            "tulpar_tuning_problems": tulpar_tuning_problems,
            "tulpar_tuning_summary": tulpar_tuning_summary,
        }


def tulpar_corosync_links(links: list[str]) -> list[str]:
    """['10.0.0.1','10.1.0.1'] -> ['--link0','10.0.0.1','--link1','10.1.0.1']"""
    out: list[str] = []
    for i, ip in enumerate(links or []):
        out += [f"--link{i}", str(ip)]
    return out

