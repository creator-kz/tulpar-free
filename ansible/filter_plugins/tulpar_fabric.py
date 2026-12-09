# SPDX-License-Identifier: BUSL-1.1
"""Jinja2 filters of the SDN fabric (role sdn, remove/40-sdn.yml, check/sdn.yml FAB-01…07, check/disabled.yml GEN-08).

Inputs: the resolved model (``tulpar.components.sdn.fabric_model[<cluster>]``, docs/STAGE3.md §2), the node's own
report ``tulpar fabric status --json`` (fabric.json, §4) and plain ``pvesh``/``ip -j`` JSON. Messages are Russian (they
end up in the acceptance protocol).
"""
from __future__ import annotations

import json

FABRIC_ID = "tulpar"
VXLAN_OVERHEAD = 50


def _doc(value):
    if isinstance(value, str):
        return json.loads(value or "null")
    return value


def _list(value) -> list:
    v = _doc(value)
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def tulpar_fabric_for(tulpar: dict, host: str) -> dict:
    """The fabric model of the cluster of ``host`` (``components.sdn.fabric_model[<cluster>]``), {} without a fabric."""
    models = (((tulpar or {}).get("components") or {}).get("sdn") or {}).get("fabric_model") or {}
    return next((dict(m) for m in models.values()
                 if any(n.get("node") == host for n in (m or {}).get("nodes") or [])), {})


def tulpar_fabric_node(model: dict, host: str) -> dict:
    return next((n for n in (model or {}).get("nodes") or [] if n.get("node") == host), {})


def tulpar_fabric_peer_loopbacks(model: dict, host: str) -> list[dict]:
    """[{node, ip}] of the other nodes of the fabric and, with joined clusters, of the other clusters' nodes (BGP
    neighbours, loopback ping targets)."""
    m = model or {}
    own = [{"node": n["node"], "ip": n["ip"]} for n in m.get("nodes") or [] if n.get("node") != host and n.get("ip")]
    return own + [{"node": e["node"], "ip": e["ip"]} for e in m.get("externals") or [] if e.get("ip")]


def tulpar_fabric_spec(model: dict, keys) -> dict:
    """The cluster's fabric model for ``tulpar fabric apply`` with the public keys of the other clusters' nodes
    (``{node: key}`` gathered from every head by ``tulpar fabric keys``); an unknown key stays None."""
    m = json.loads(json.dumps(model or {}))
    k = keys or {}
    for e in m.get("externals") or []:
        e["public_key"] = k.get(e.get("node")) or None
    return m


def tulpar_fabric_results(results) -> dict:
    """The registered ``tulpar fabric apply`` runs of the role (the apply and the optional second pass of joined
    clusters) as one result: items created/updated/removed in either, errors of both, warnings of the last run
    (a key missing in the first pass is there in the second)."""
    out: dict = {"changed": False, "created": [], "updated": [], "removed": [], "warnings": [], "errors": []}
    for r in results or []:
        if not isinstance(r, dict) or r.get("skipped") or "stdout" not in r:
            continue
        text = str(r.get("stdout") or "")
        try:
            d = json.loads(text) if text.startswith("{") else None
        except ValueError:
            d = None
        if not isinstance(d, dict):
            out["errors"].append(f"tulpar fabric apply: код {r.get('rc', '?')} {str(r.get('stderr') or '')[:300]}"
                                 .strip())
            continue
        for k in ("created", "updated", "removed"):
            out[k] += [x for x in d.get(k) or [] if x not in out[k]]
        out["errors"] += [str(x) for x in d.get("errors") or []]
        out["warnings"] = [str(x) for x in d.get("warnings") or []]
        out["changed"] = out["changed"] or bool(d.get("changed"))
    return out


def tulpar_fabric_keys_merge(hosts, hostvars, var: str) -> dict:
    """``{node: public key}`` of all clusters: the JSON output of ``tulpar fabric keys --json`` registered as ``var``
    on every head of the play (a head without output contributes nothing)."""
    out: dict = {}
    for h in hosts or []:
        r = (hostvars.get(h) or {}).get(var) or {}
        text = str(r.get("stdout") or "") if isinstance(r, dict) else ""
        if not text.startswith("{"):
            continue
        try:
            doc = json.loads(text)
        except ValueError:
            continue
        out.update({str(n): str(v) for n, v in (doc.get("keys") or {}).items() if v})
    return out


def tulpar_fabric_underlay_probe(model: dict, host: str) -> str:
    """Endpoint of another node (of this cluster, else of a joined cluster): ``ip -j route get <it>`` names the
    interface WireGuard uses ("" — no peer)."""
    m = model or {}
    own = next((str(n["endpoint"]) for n in m.get("nodes") or [] if n.get("node") != host and n.get("endpoint")), "")
    if own:
        return own
    ext = next((str(e["endpoint"]) for e in m.get("externals") or [] if e.get("endpoint")), "")
    host_part = ext.rsplit(":", 1)[0] if ":" in ext else ext
    return host_part.strip("[]")


# --- FAB-01: configuration applied ------------------------------------------------------------------------------------

def _ident(x: dict, key: str):
    return x.get(key) if x.get(key) is not None else (x.get("pending") or {}).get(key)


def tulpar_fabric_config_problems(model: dict, current, pending, zones_pending, controllers_pending,
                                  vnets_pending) -> list[str]:
    """``pvesh get /cluster/sdn/fabrics/all`` (current configuration) has the fabric with the model's protocol and
    loopback prefix and a node with the model's loopback for every node of the cluster; nothing of the fabric (the
    fabric, its nodes, controller ``tulpar``, its zone and VNets) is waiting in ``--pending 1``."""
    m = model or {}
    cur = _doc(current) or {}
    out = []
    fab = next((f for f in cur.get("fabrics") or [] if f.get("id") == FABRIC_ID), None)
    if fab is None:
        out.append(f"фабрики {FABRIC_ID} нет в конфигурации SDN")
    else:
        if fab.get("protocol") != m.get("protocol"):
            out.append(f"подложка {fab.get('protocol')} вместо {m.get('protocol')}")
        if str(fab.get("ip_prefix")) != str(m.get("ip_prefix")):
            out.append(f"диапазон loopback {fab.get('ip_prefix')} вместо {m.get('ip_prefix')}")
    have = {n.get("node_id"): n for n in cur.get("nodes") or [] if n.get("fabric_id") == FABRIC_ID}
    for n in m.get("nodes") or []:
        h = have.get(n["node"])
        if h is None:
            out.append(f"нет узла фабрики {n['node']}")
        elif str(h.get("ip")) != str(n["ip"]):
            out.append(f"узел {n['node']}: адрес {h.get('ip')} вместо {n['ip']}")
    for e in m.get("externals") or []:  # the other clusters' nodes (joined clusters)
        h = have.get(e["node"])
        if h is None:
            out.append(f"нет внешнего узла {e['node']} (кластер {e.get('cluster')}): соединение с ним не настроено")
        elif str(h.get("ip")) != str(e["ip"]) or str(h.get("role") or "") != "external":
            out.append(f"внешний узел {e['node']}: адрес {h.get('ip')} (роль {h.get('role')}) вместо {e['ip']}")
    known = {n["node"] for n in m.get("nodes") or []} | {e["node"] for e in m.get("externals") or []}
    out += [f"лишний узел фабрики {x}" for x in sorted(set(have) - known)]
    return out + _pending(m, pending, zones_pending, controllers_pending, vnets_pending)


def _pending(m: dict, pending, zones, controllers, vnets) -> list[str]:
    p = _doc(pending) or {}
    items = [f"фабрика {FABRIC_ID} ({f['state']})" for f in p.get("fabrics") or []
             if f.get("state") and _ident(f, "id") == FABRIC_ID]
    items += [f"узел фабрики {_ident(n, 'node_id')} ({n['state']})" for n in p.get("nodes") or []
              if n.get("state") and _ident(n, "fabric_id") == FABRIC_ID]
    items += [f"контроллер {c['controller']} ({c['state']})" for c in _list(controllers)
              if c.get("state") and c.get("controller") == FABRIC_ID]
    items += [f"зона {z['zone']} ({z['state']})" for z in _list(zones)
              if z.get("state") and z.get("zone") == m.get("zone")]
    ids = {v["id"] for v in m.get("vnets") or []}
    items += [f"VNet {v['vnet']} ({v['state']})" for v in _list(vnets) if v.get("state") and v.get("vnet") in ids]
    return [f"ожидают применения (pvesh set /cluster/sdn): {', '.join(items)}"] if items else []


# --- FAB-02…05: the node's fabric.json --------------------------------------------------------------------------

def _managed(doc: dict, host: str) -> list[str]:
    if not doc.get("managed"):
        return [f"на узле {host} фабрика {FABRIC_ID} не настроена (нет её в /etc/pve/sdn/fabrics.cfg)"]
    return []


def tulpar_fabric_wg_problems(model: dict, host: str, status, handshake_s=300) -> list[str]:
    """FAB-02: every WireGuard interface of the node up, a handshake with every peer of the model (the other
    clusters' nodes included) within ``handshake_s`` seconds of the report time."""
    d = _doc(status) or {}
    me = tulpar_fabric_node(model, host)
    out = _managed(d, host)
    if out:
        return out
    now = _int(d.get("collected"))
    have = {w.get("iface"): w for w in d.get("wireguard") or []}
    for name in [i["name"] for i in me.get("interfaces") or [] if i.get("name")]:
        w = have.get(name)
        if w is None:
            out.append(f"{name}: интерфейса WireGuard нет")
            continue
        if not w.get("up"):
            out.append(f"{name}: не активен")
        peers = {p.get("node"): p for p in w.get("peers") or [] if p.get("node")}
        for peer in list(me.get("peers") or []) + list(me.get("external_peers") or []):
            hs = _int((peers.get(peer) or {}).get("latest_handshake"))
            if peer not in peers:
                out.append(f"{name}: нет пира {peer}")
            elif not hs:
                out.append(f"{name}: нет рукопожатия с {peer}")
            elif now - hs > _int(handshake_s):
                out.append(f"{name}: последнее рукопожатие с {peer} {now - hs} с назад (порог {handshake_s} с)")
    return out


def tulpar_fabric_wg_summary(status) -> str:
    d = _doc(status) or {}
    now = _int(d.get("collected"))
    parts = []
    for w in d.get("wireguard") or []:
        hs = ", ".join(f"{p.get('node') or '?'} {now - _int(p.get('latest_handshake'))} с"
                       for p in w.get("peers") or [] if _int(p.get("latest_handshake")))
        parts.append(f"{w.get('iface')}: пиров {len(w.get('peers') or [])}" + (f", рукопожатия: {hs}" if hs else ""))
    return "; ".join(parts) or "туннелей нет"


def tulpar_fabric_bgp_problems(model: dict, host: str, status) -> list[str]:
    """FAB-03: a BGP EVPN session Established with the loopback of every other node (and of the other clusters'
    nodes when the clusters are joined)."""
    d = _doc(status) or {}
    out = _managed(d, host)
    if out:
        return out
    b = d.get("bgp") or {}
    if not b.get("available"):
        return ["BGP: нет данных — FRR (vtysh) недоступен на узле"]
    by = {p.get("peer"): p for p in b.get("peers") or []}
    for n in tulpar_fabric_peer_loopbacks(model, host):
        p = by.get(n["ip"])
        if p is None:
            out.append(f"нет сеанса BGP с {n['node']} ({n['ip']})")
        elif p.get("state") != "Established":
            out.append(f"{n['node']} ({n['ip']}): {p.get('state')}")
    return out


def tulpar_fabric_bgp_summary(status) -> str:
    b = (_doc(status) or {}).get("bgp") or {}
    return ", ".join(f"{p.get('node') or p.get('peer')} {p.get('state')} ({_int(p.get('uptime_s'))} с, "
                     f"BFD {p.get('bfd') or '—'})" for p in b.get("peers") or []) or "сеансов нет"


def tulpar_fabric_vni_problems(model: dict, host: str, status) -> list[str]:
    """FAB-04: the VNI of every fabric VNet (L2) and the L3 VNIs of the zone and of the IPAM's tenants (a VRF each)
    known to EVPN on the node."""
    d = _doc(status) or {}
    out = _managed(d, host)
    if out:
        return out
    e = d.get("evpn") or {}
    if not e.get("available"):
        return ["EVPN: нет данных — FRR (vtysh) недоступен на узле"]
    have = {(_int(x.get("vni")), str(x.get("type") or "").upper()) for x in e.get("vnis") or []}
    m = model or {}
    out += [f"нет L2 VNI {v['vni']} (VNet {v['id']})" for v in m.get("vnets") or []
            if (_int(v["vni"]), "L2") not in have]
    if m.get("vrf_vxlan") and (_int(m["vrf_vxlan"]), "L3") not in have:
        out.append(f"нет L3 VNI {m['vrf_vxlan']} (зона {m.get('zone')})")
    out += [f"нет L3 VNI {t['vrf_vxlan']} (арендатор IPAM {t['id']})" for t in m.get("tenants") or []
            if (_int(t.get("vrf_vxlan")), "L3") not in have]
    return out


def return_path_problems(rp) -> list[str]:
    """An exit node among several drops the replies that come back through another exit node while the reverse-path
    filter of its L3 VNI bridge is on (``return_path`` of fabric.json; the same rule as tulpar.fabric)."""
    if not isinstance(rp, dict) or not rp.get("needed") or rp.get("effective") in (None, 0):
        return []
    return [f"обратный трафик ВМ через другие выходные узлы будет отброшен: фильтр обратного пути (rp_filter) "
            f"{rp['effective']} на {rp.get('iface')} (all {rp.get('all')}, интерфейс {rp.get('value')}), нужно 0 — "
            "примените SDN повторно (/etc/sysctl.d/tulpar-fabric.conf)"]


def _live_vrfs(m: dict) -> tuple[bool, list[dict]]:
    """(the fabric's own zone has VNets, the tenants with segments): the platform makes the VRF, its L3 VNI bridge and
    vxlan device of an EVPN zone only for a zone with VNets — a fabric whose segments all belong to tenants (stage 12)
    has no vrf_<zone> on the nodes, and nothing is missing."""
    vnets = m.get("vnets") or []
    own = any(not v.get("tenant") for v in vnets)
    return own, [t for t in m.get("tenants") or [] if any(v.get("tenant") == t.get("id") for v in vnets)]


def tulpar_fabric_route_problems(model: dict, host: str, status, main_routes) -> list[str]:
    """FAB-05: an exit node has a default route in the main table (and, one of several, no reverse-path filter on the
    L3 VNI bridges of the zone and of the IPAM's tenants); any other node has the default route of every VRF of the
    fabric (the zone's and each tenant's), via exit nodes only (their loopbacks are the next hops of the EVPN Type-5
    route)."""
    m = model or {}
    exits = list(m.get("exit_nodes") or [])
    d = _doc(status) or {}
    if host in exits:
        ok = [r for r in _list(main_routes) if r.get("dst") == "default" and r.get("type", "unicast") == "unicast"]
        out = [] if ok else ["выходной узел: нет маршрута по умолчанию в основной таблице маршрутизации"]
        for rp in [d.get("return_path"), *(d.get("tenant_return_paths") or [])]:
            out += return_path_problems(rp)
        return out
    out = _managed(d, host)
    if out:
        return out
    own, live = _live_vrfs(m)
    tenants = [f"vrf_{t['id']}" for t in live]
    routes = [(d.get("default_route") or {}, m.get("vrf"))] if own else []
    have = {r.get("vrf"): r for r in d.get("tenant_routes") or [] if isinstance(r, dict)}
    routes += [(have.get(v) or {"vrf": v, "present": False}, v) for v in tenants]
    for dr, vrf in routes:
        out += _default_route_problems(m, dr, dr.get("vrf") or vrf, exits)
    return out


def _default_route_problems(m: dict, dr: dict, vrf: str | None, exits: list[str]) -> list[str]:
    if dr.get("present") is not True:
        return [f"нет маршрута по умолчанию в {vrf} (выходные узлы: {', '.join(exits)})"]
    ips = {n["ip"]: n["node"] for n in m.get("nodes") or [] if n.get("node") in exits}
    remote = set((m.get("local_exit") or {}).get("remote_exits") or [])
    hops = list(dr.get("nexthops") or [])
    bad = [h for h in hops if h not in ips and h not in remote]
    out = []
    if not hops:
        out.append(f"маршрут по умолчанию в {vrf} без следующего узла")
    if bad:
        out.append(f"маршрут по умолчанию в {vrf} через {', '.join(bad)} — не выходные узлы ({', '.join(exits)})")
    elif hops and all(h in remote for h in hops):
        out.append(f"маршрут по умолчанию в {vrf} только через выходные узлы другого кластера "
                   f"({', '.join(hops)}): свои ({', '.join(exits)}) недоступны")
    return out


# --- FAB-06: MTU ------------------------------------------------------------------------------------------------------

def tulpar_fabric_mtu_problems(model: dict, host: str, links, route=None) -> list[str]:
    """FAB-06 from ``ip -j link``: every fabric bridge (the VNets and vrfbr_<zone>) has MTU + overhead ≤ the MTU of the
    underlay interface (WireGuard: the one ``ip -j route get <peer endpoint>`` returns; routed: the smallest of the
    fabric interfaces), and over WireGuard MTU + VXLAN 50 ≤ the MTU of wg0."""
    m = model or {}
    mtu = m.get("mtu") or {}
    by = {x.get("ifname"): x for x in _list(links)}
    me = tulpar_fabric_node(m, host)
    ifaces = [i["name"] for i in me.get("interfaces") or [] if i.get("name")]
    out = [f"нет интерфейса {i}" for i in ifaces if i not in by]
    wg = m.get("protocol") == "wireguard"
    if wg:
        dev = next((r.get("dev") for r in _list(route)), None)
        under = (dev, _int((by.get(dev) or {}).get("mtu"))) if dev else (None, 0)
    else:
        known = [(i, _int(by[i].get("mtu"))) for i in ifaces if i in by]
        under = min(known, key=lambda x: x[1]) if known else (None, 0)
    own, live = _live_vrfs(m)
    bridges = [v["id"] for v in m.get("vnets") or []] + ([f"vrfbr_{m['zone']}"] if m.get("zone") and own else [])
    bridges += [f"vrfbr_{t['id']}" for t in live]
    for b in bridges:
        if b not in by:
            out.append(f"нет моста {b}")
            continue
        bm = _int(by[b].get("mtu"))
        if under[1] and bm + _int(mtu.get("overhead")) > under[1]:
            out.append(f"{b}: MTU {bm} + {mtu.get('overhead')} больше MTU подложки {under[1]} ({under[0]})")
        for i in ifaces if wg else []:
            if i in by and bm + VXLAN_OVERHEAD > _int(by[i].get("mtu")):
                out.append(f"{b}: MTU {bm} + VXLAN {VXLAN_OVERHEAD} больше MTU {i} {by[i].get('mtu')}")
    return out


def tulpar_fabric_mtu_summary(model: dict, links) -> str:
    m = model or {}
    by = {x.get("ifname"): x for x in _list(links)}
    own, live = _live_vrfs(m)
    names = [v["id"] for v in m.get("vnets") or []] + ([f"vrfbr_{m.get('zone')}"] if own else [])
    names += [f"vrfbr_{t['id']}" for t in live] + ["wg0"]
    return ", ".join(f"{n} {by[n].get('mtu')}" for n in names if n in by) + \
        f" (модель: VNet {(m.get('mtu') or {}).get('vnet')}, подложка {(m.get('mtu') or {}).get('underlay')})"


# --- FAB-07 and GEN-08 ------------------------------------------------------------------------------------------------

def tulpar_fabric_ping_problems(results: list) -> list[str]:
    """FAB-07: looped ``ping -c 3 -W 2 -I <own loopback> <peer loopback>`` results (register.results)."""
    return [f"{(r.get('item') or {}).get('node')} ({(r.get('item') or {}).get('ip')}): нет ответа"
            for r in results or [] if isinstance(r, dict) and not r.get("skipped") and r.get("rc") != 0]


def tulpar_fabric_leftovers(model: dict, host: str, fabrics, links) -> list[str]:
    """GEN-08: after disabling SDN the fabric ``tulpar`` is gone from the configuration and its interfaces
    (WireGuard links of the model, dummy_tulpar) from the node."""
    out = [f"фабрика {FABRIC_ID} осталась в /etc/pve/sdn/fabrics.cfg" for f in _list(fabrics)
           if f.get("id") == FABRIC_ID]
    names = {x.get("ifname") for x in _list(links)}
    wg = [i["name"] for i in tulpar_fabric_node(model, host).get("interfaces") or []
          if i.get("name") and (model or {}).get("protocol") == "wireguard"]
    return out + [f"интерфейс {n} остался на узле" for n in [*wg, f"dummy_{FABRIC_ID}"] if n in names]


class FilterModule:
    def filters(self):
        return {
            "tulpar_fabric_for": tulpar_fabric_for,
            "tulpar_fabric_node": tulpar_fabric_node,
            "tulpar_fabric_peer_loopbacks": tulpar_fabric_peer_loopbacks,
            "tulpar_fabric_underlay_probe": tulpar_fabric_underlay_probe,
            "tulpar_fabric_config_problems": tulpar_fabric_config_problems,
            "tulpar_fabric_wg_problems": tulpar_fabric_wg_problems,
            "tulpar_fabric_wg_summary": tulpar_fabric_wg_summary,
            "tulpar_fabric_bgp_problems": tulpar_fabric_bgp_problems,
            "tulpar_fabric_bgp_summary": tulpar_fabric_bgp_summary,
            "tulpar_fabric_vni_problems": tulpar_fabric_vni_problems,
            "tulpar_fabric_route_problems": tulpar_fabric_route_problems,
            "tulpar_fabric_mtu_problems": tulpar_fabric_mtu_problems,
            "tulpar_fabric_mtu_summary": tulpar_fabric_mtu_summary,
            "tulpar_fabric_ping_problems": tulpar_fabric_ping_problems,
            "tulpar_fabric_leftovers": tulpar_fabric_leftovers,
            "tulpar_fabric_spec": tulpar_fabric_spec,
            "tulpar_fabric_keys_merge": tulpar_fabric_keys_merge,
            "tulpar_fabric_results": tulpar_fabric_results,
        }
