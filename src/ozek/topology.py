# SPDX-License-Identifier: BUSL-1.1
"""Topology of the resolved model (stage 1): sites, EVI clusters, nodes, availability groups.

``tulpar.config.resolve`` adds ``config["sites"]``, ``config["topology"]`` and ``config["availability_groups"]``
and gives every node ``site``/``zone``/``cluster`` (docs/STAGE1.md §2). A model without these keys (older resolver,
old ``resolved.json``) is read as one cluster named ``components.cluster.name`` in one site «по умолчанию». Every
function is pure and tolerant to partial data; the console and the monitor only read the model through here.
"""
from __future__ import annotations

import math
from typing import Any

DEFAULT_SITE = "main"
DEFAULT_SITE_TITLE = "по умолчанию"
API_PORT = 8006

# policy -> (title, description) — shown in the console, the CLI and the guide (docs/ru/guide/33-topology.md)
POLICIES: dict[str, tuple[str, str]] = {
    "spread_sites": (
        "Разнести по площадкам",
        "Члены группы распределяются по площадкам кластера по кругу: каждый закрепляется за своей площадкой "
        "(правило node-affinity), и все работают на разных узлах (resource-affinity negative). Потеря площадки "
        "затрагивает только её членов. Нужен кластер, растянутый на несколько площадок.",
    ),
    "spread_zones": (
        "Разнести по зонам",
        "То же, что «по площадкам», но по зонам (залам, рядам, стойкам) внутри площадок. Нужны зоны у узлов.",
    ),
    "apart": (
        "Порознь",
        "Члены группы работают на разных узлах (resource-affinity negative): отказ одного узла затрагивает не "
        "более одного члена. Площадки не учитываются.",
    ),
    "together": (
        "Вместе",
        "Все члены группы работают на одном узле (resource-affinity positive) и переносятся вместе. Для тесно "
        "связанных ВМ, которым важна минимальная задержка между собой.",
    ),
    "pin_site": (
        "Закрепить за площадкой",
        "Члены группы работают только на узлах выбранной площадки (node-affinity). Перенос на другую площадку "
        "выполняется сменой площадки группы.",
    ),
    "pin_nodes": (
        "Закрепить за узлами",
        "Члены группы работают на перечисленных узлах; порядок задаёт приоритет (первый — самый "
        "предпочтительный).",
    ),
}
STATES: dict[str, tuple[str, str]] = {
    "started": ("запущены", "HA держит членов группы запущенными и перезапускает их при отказе узла."),
    "stopped": ("остановлены", "HA держит членов группы остановленными (правила размещения действуют)."),
    "ignored": ("не управляются", "HA не запускает и не останавливает членов группы; правила размещения "
                                  "используются только при ручном запуске."),
}
NODE_POLICIES = ("pin_site", "pin_nodes", "spread_sites", "spread_zones")


def has_topology(cfg: dict | None) -> bool:
    """True when the model carries the stage 1 topology (otherwise the fallbacks below are used)."""
    topo = (cfg or {}).get("topology")
    return isinstance(topo, dict) and bool(topo.get("clusters"))


def _cluster_name(cfg: dict) -> str:
    comps = cfg.get("components") or {}
    name = (comps.get("cluster") or {}).get("name")
    return str(name or (cfg.get("site") or {}).get("name") or "cluster")


def nodes(cfg: dict | None) -> list[dict]:
    """Nodes of the model; ``site``, ``zone`` and ``cluster`` are always present."""
    if not cfg:
        return []
    out = []
    default_cluster = _cluster_name(cfg)
    first_site = next((s.get("name") for s in cfg.get("sites") or [] if s.get("name")), DEFAULT_SITE)
    for n in cfg.get("nodes") or []:
        m = dict(n)
        m["site"] = n.get("site") or first_site
        m["zone"] = n.get("zone") or None
        m["cluster"] = n.get("cluster") or default_cluster
        out.append(m)
    return out


def node_map(cfg: dict | None) -> dict[str, dict]:
    return {n["name"]: n for n in nodes(cfg)}


def sites(cfg: dict | None) -> list[dict]:
    """``[{"name", "title", "zones", "nodes"}]`` in seed order."""
    if not cfg:
        return []
    raw = cfg.get("sites")
    ns = nodes(cfg)
    if isinstance(raw, list) and raw:
        out = []
        for s in raw:
            name = s.get("name")
            if not name:
                continue
            members = s.get("nodes")
            if members is None:
                members = [n["name"] for n in ns if n["site"] == name]
            out.append({"name": name, "title": s.get("title") or name, "zones": list(s.get("zones") or []),
                        "nodes": list(members)})
        return out
    return [{"name": DEFAULT_SITE, "title": DEFAULT_SITE_TITLE, "zones": [], "nodes": [n["name"] for n in ns]}]


def site_titles(cfg: dict | None) -> dict[str, str]:
    return {s["name"]: s["title"] for s in sites(cfg)}


def _quorum(names: list[str], by_site: dict[str, list[str]], qdevice: Any) -> dict:
    votes = len(names) + (1 if qdevice else 0)
    needed = votes // 2 + 1
    site_votes = {s: len(v) for s, v in by_site.items()}
    survives = {s: votes - v >= needed for s, v in site_votes.items()}
    return {"votes": votes, "needed": needed, "site_votes": site_votes, "survives_site_loss": survives,
            "survives_any_site_loss": len(by_site) > 1 and all(survives.values())}


def _fallback_cluster(cfg: dict) -> dict:
    ns = nodes(cfg)
    names = [n["name"] for n in ns]
    by_site: dict[str, list[str]] = {}
    for n in ns:
        by_site.setdefault(n["site"], []).append(n["name"])
    ceph = (cfg.get("components") or {}).get("ceph") or {}
    pools = ceph.get("pools") or [{}]
    ctrl = cfg.get("controller") or (names[0] if names else None)
    head = next((n for n in ns if n["name"] == ctrl), ns[0] if ns else {})
    return {
        "name": _cluster_name(cfg),
        "nodes": names,
        "head": head.get("name"),
        "sites": by_site,
        "qdevice": None,
        "quorum": _quorum(names, by_site, None),
        "ceph": {"mons": list(ceph.get("mons") or []), "mgrs": list(ceph.get("mgrs") or []),
                 "mds": list(ceph.get("mds") or []), "failure_domain": ceph.get("failure_domain") or "host",
                 "pool_size": pools[0].get("size", 3), "pool_min_size": pools[0].get("min_size", 2)},
        "api": {"host": head.get("ip") or "127.0.0.1", "port": API_PORT},
        "fallback": True,
    }


def clusters(cfg: dict | None) -> list[dict]:
    """PVE clusters of the model (controller's cluster first) with every contract key present."""
    if not cfg:
        return []
    if not has_topology(cfg):
        return [_fallback_cluster(cfg)] if cfg.get("nodes") else []
    nm = node_map(cfg)
    out = []
    for c in cfg["topology"]["clusters"]:
        names = list(c.get("nodes") or [])
        by_site = c.get("sites")
        if not isinstance(by_site, dict) or not by_site:
            by_site = {}
            for n in names:
                by_site.setdefault((nm.get(n) or {}).get("site") or DEFAULT_SITE, []).append(n)
        head = c.get("head") or (names[0] if names else None)
        api = dict(c.get("api") or {})
        api.setdefault("host", (nm.get(head) or {}).get("ip") or "127.0.0.1")
        api.setdefault("port", API_PORT)
        out.append(dict(c, nodes=names, head=head, sites=by_site, qdevice=c.get("qdevice"),
                        quorum=c.get("quorum") or _quorum(names, by_site, c.get("qdevice")),
                        ceph=c.get("ceph") or {}, api=api, fallback=False))
    return out


def cluster(cfg: dict | None, name: str) -> dict | None:
    return next((c for c in clusters(cfg) if c["name"] == name), None)


def cluster_names(cfg: dict | None) -> list[str]:
    return [c["name"] for c in clusters(cfg)]


def local_cluster(cfg: dict | None) -> str | None:
    """The cluster the controller (where Ozek runs) belongs to."""
    ctrl = (cfg or {}).get("controller")
    for c in clusters(cfg):
        if ctrl in c["nodes"]:
            return c["name"]
    return None


def topology(cfg: dict | None) -> dict:
    """``config["topology"]`` with fallbacks; ``clusters`` as returned by :func:`clusters`."""
    topo = dict((cfg or {}).get("topology") or {}) if has_topology(cfg) else {}
    cl = clusters(cfg)
    n = len(nodes(cfg))
    profile = "multi-cluster" if len(cl) > 1 else ("single" if n <= 1 else ("two-node" if n == 2 else "cluster"))
    topo.setdefault("max_cluster_nodes", 24)
    topo.setdefault("latency_max_ms", 5.0)
    topo.setdefault("auto_split", True)
    topo.setdefault("profile", profile)
    topo["clusters"] = cl
    topo["fallback"] = not has_topology(cfg)
    return topo


def nodes_by_site(cl: dict | None) -> dict[str, list[str]]:
    """``{site: [nodes]}`` of one cluster (only sites with nodes, seed order)."""
    return {s: list(v) for s, v in ((cl or {}).get("sites") or {}).items() if v}


def nodes_by_zone(cfg: dict | None, cluster_name: str) -> dict[str, list[str]]:
    """``{"<site>/<zone>": [nodes]}`` of one cluster; nodes without a zone are not listed."""
    out: dict[str, list[str]] = {}
    cl = cluster(cfg, cluster_name)
    if cl is None:
        return out
    nm = node_map(cfg)
    for name in cl["nodes"]:
        n = nm.get(name) or {}
        if n.get("zone"):
            out.setdefault(f"{n['site']}/{n['zone']}", []).append(name)
    return out


def groups(cfg: dict | None, cluster_name: str | None = None) -> list[dict]:
    """Availability groups (contract keys with defaults), optionally of one cluster, sorted by name."""
    if not cfg:
        return []
    names = cluster_names(cfg)
    first = names[0] if names else None
    out = []
    for g in cfg.get("availability_groups") or []:
        if not isinstance(g, dict) or not g.get("name"):
            continue
        mem = g.get("members") or {}
        item = {
            "name": str(g["name"]),
            "cluster": g.get("cluster") or first,
            "members": {"tags": [str(t) for t in mem.get("tags") or []],
                        "vmids": [int(v) for v in mem.get("vmids") or []]},
            "policy": g.get("policy") or "apart",
            "site": g.get("site") or None,
            "nodes": [str(x) for x in g.get("nodes") or []],
            "strict": bool(g.get("strict", False)),
            "state": g.get("state") or "started",
            "description": g.get("description") or "",
        }
        if cluster_name is None or item["cluster"] == cluster_name:
            out.append(item)
    return sorted(out, key=lambda x: (str(x["cluster"]), x["name"]))


def group(cfg: dict | None, cluster_name: str, name: str) -> dict | None:
    return next((g for g in groups(cfg, cluster_name) if g["name"] == name), None)


def policy_title(policy: str) -> str:
    return POLICIES.get(policy, (policy, ""))[0]


def quorum_verdict(cl: dict) -> tuple[str, str]:
    """(badge state, Russian text) of the model's quorum analysis for one cluster."""
    q = cl.get("quorum") or {}
    if not q:
        return "nodata", "нет данных"
    by_site = nodes_by_site(cl)
    votes, needed = int(q.get("votes") or 0), int(q.get("needed") or 0)
    if votes <= 1:
        return "muted", "одиночный узел — кворум не требуется"
    if len(by_site) <= 1:
        if votes == 2:
            return "warn", "2 голоса без QDevice: отказ одного узла останавливает кластер"
        return "ok", f"одна площадка: кворум сохраняется при отказе до {votes - needed} узлов (нужно {needed} " \
                     f"из {votes} голосов)"
    lost = [s for s, ok in (q.get("survives_site_loss") or {}).items() if not ok]
    if q.get("survives_any_site_loss") and not lost:
        return "ok", f"кворум сохраняется при потере любой площадки (нужно {needed} из {votes} голосов)"
    sites = ", ".join(lost)
    return "warn", f"при потере площадки {sites} кластер теряет кворум (нужно {needed} из {votes} голосов)"


def spread_cap(n_members: int, units: dict[str, list[str]]) -> dict[str, int]:
    """How many members of a spread group each site/zone may hold: an even share, at most one member per node
    while the nodes suffice (then up to the node count); with more members than nodes an even share."""
    names = [u for u, ns in units.items() if ns]
    if not names or n_members <= 0:
        return {u: 0 for u in names}
    base = math.ceil(n_members / len(names))
    cap = {u: min(base, len(units[u])) for u in names}
    if sum(cap.values()) < n_members:
        cap = {u: len(units[u]) for u in names}
    if sum(cap.values()) < n_members:
        cap = {u: max(base, len(units[u])) for u in names}
    return cap
