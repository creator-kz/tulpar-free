# SPDX-License-Identifier: BUSL-1.1
"""Обзор: overall status, key indicators, components health, alerts, nodes, storages, recent events."""

from __future__ import annotations

import logging

from aiohttp import web

from ... import i18n, topology
from ...monitor.collect import known
from .. import access, apiclient, data, render
from .common import is_fragment, last_acceptance, thresholds

log = logging.getLogger(__name__)
MINI_RACKS = 24             # 1.52.0: the card «Стойки» shows at most this many racks (the hall has the rest)

STATUS_TEXT = {
    "ok": "Платформа работает штатно",
    "warn": "Есть замечания — требуется внимание",
    "crit": "Авария — требуется вмешательство",
    "nodata": "Нет данных мониторинга",
}


def _fabric_tile(summary, th: dict) -> list[dict]:
    """«Сетевая фабрика»: working WireGuard tunnels and established BGP sessions of every cluster (only when some node
    reports a managed fabric)."""
    from ... import nodereports

    try:
        hs = int(th.get("fabric_handshake_s", nodereports.HANDSHAKE_S))
    except (TypeError, ValueError):
        hs = nodereports.HANDSHAKE_S
    f = nodereports.fabric_counts(summary, hs)
    if not f:
        return []
    parts = ([f"{f['tunnels_up']}/{f['tunnels']}"] if f["wireguard"] else []) + [f"{f['bgp_up']}/{f['bgp']}"]
    return [{"k": "Сетевая фабрика: " + ("туннели · сессии BGP" if f["wireguard"] else "сессии BGP"),
             "v": " · ".join(parts),
             "s": "crit" if f["critical_nodes"] else ("warn" if f["problem_nodes"] else "ok"), "href": "/fabric"}]


def _node_report_tiles(summary, th: dict | None = None) -> list[dict]:
    """Tiles from the node reports in the monitor snapshot: SAN paths, boot from SAN, hardware, tuning, fabric —
    each only when some node reports that kind."""
    from ... import nodereports

    fabric = _fabric_tile(summary, th or {})
    c = nodereports.dashboard_counts(summary)
    if not c:
        return fabric
    tiles = []
    if c["luns"]:
        tiles.append({"k": "LUN СХД с деградацией путей", "v": f"{c['degraded']} из {c['luns']}",
                      "s": "crit" if c["critical"] else ("warn" if c["degraded"] else "ok"),
                      "href": "/san?problems=1"})
    if c["boot_problems"]:
        tiles.append({"k": "Узлы: загрузка с СХД без multipath", "v": str(c["boot_problems"]),
                      "s": "crit" if c["boot_critical"] else "warn", "href": "/san"})
    if c["hw_nodes"]:
        tiles.append({"k": "Узлы с замечаниями по оборудованию", "v": f"{c['hw_problem_nodes']} из {c['hw_nodes']}",
                      "s": "warn" if c["hw_problem_nodes"] else "ok", "href": "/hardware?problems=1"})
    if c["tuning_nodes"]:
        tiles.append({"k": "Узлы с неприменённой оптимизацией",
                      "v": f"{c['tuning_pending_nodes']} из {c['tuning_nodes']}",
                      "s": "warn" if c["tuning_pending_nodes"] else "ok", "href": "/tuning"})
    return tiles + fabric


def _size(b: float) -> str:
    """A size, its number and its unit not parted at the end of a line."""
    return render.fmt_bytes(b).replace(" ", "\u00a0")


def _share(label: str, parts: list[tuple]) -> tuple[str, float | None, str]:
    """A gauge of a resource from (percent used, size) of its parts: weighted by size where sizes are known."""
    parts = [(float(p), float(t or 0)) for p, t in parts if p is not None]
    if not parts:
        return label, None, "нет данных"
    total = sum(t for _p, t in parts)
    if total > 0:
        used = sum(p * t / 100 for p, t in parts)
        return label, 100 * used / total, f"{_size(used)} из {_size(total)}"
    return label, sum(p for p, _t in parts) / len(parts), "среднее заполнение"


def _ctx(request: web.Request) -> dict:
    # the components, the jobs, the deployment journal and the ПСИ are of the whole site: a user of some clusters
    # sees his nodes, guests, storages and alerts (1.13.2; before, the last jobs and events of every cluster)
    wide = access.scope_of(request) is None
    comps = data.components(request) if wide else []
    snap = data.latest(request)
    alerts = data.active_alerts(request)
    status = data.overall(request, comps)
    th = thresholds(request)
    nodes = (snap or {}).get("nodes") or []
    storages = sorted((snap or {}).get("storages") or [], key=lambda s: -(s.get("used_pct") or 0))
    guests = (snap or {}).get("guests") or []
    cluster = (snap or {}).get("cluster") or {}
    ceph = (snap or {}).get("ceph")
    enabled = [c for c in comps if c["state"] == "enabled" and not c["core"]]
    problems = [c for c in comps if c["health"] in ("warn", "crit")]
    acc = last_acceptance(request) if wide else None
    # a failed API call leaves zero counts in the snapshot: show «—», not «0 из 0» in green
    nodes_known = known(snap, "nodes") and bool(cluster.get("nodes_total"))
    res_known = known(snap, "resources")
    tiles = [
        {
            "k": "Узлы в сети",
            "v": f"{cluster.get('nodes_online', 0)} из {cluster.get('nodes_total', 0)}" if nodes_known else "—",
            "s": "nodata"
            if not nodes_known
            else ("ok" if cluster.get("nodes_online") == cluster.get("nodes_total") else "crit"),
            "href": "/monitoring/nodes",
        },
        {
            "k": "Кворум кластера",
            "v": "—" if cluster.get("quorate") is None else ("есть" if cluster.get("quorate") else "НЕТ"),
            "s": "nodata" if cluster.get("quorate") is None else ("ok" if cluster.get("quorate") else "crit"),
            "href": "/monitoring/nodes",
        },
        {
            "k": "Ceph",
            "v": (ceph or {}).get("health", "не используется") if known(snap, "ceph") else "—",
            "s": {"HEALTH_OK": "ok", "HEALTH_WARN": "warn", "HEALTH_ERR": "crit"}.get(
                (ceph or {}).get("health"), "muted" if known(snap, "ceph") else "nodata"
            ),
            "href": "/monitoring/ceph",
        },
        {
            "k": "Макс. заполнение хранилища",
            "v": render.fmt_pct(storages[0].get("used_pct")) if storages else "—",
            "s": "nodata"
            if not storages
            else (
                "crit"
                if storages[0].get("used_pct", 0) >= th["storage_crit_pct"]
                else "warn"
                if storages[0].get("used_pct", 0) >= th["storage_warn_pct"]
                else "ok"
            ),
            "href": "/monitoring/storage",
        },
        {
            "k": "Виртуальные машины работают",
            "v": (f"{sum(1 for g in guests if g.get('status') == 'running')} из "
                  f"{sum(1 for g in guests if not g.get('template'))}") if res_known else "—",
            "s": "ok" if res_known else "nodata",
            "href": "/monitoring/guests",
        },
        {
            "k": "Компоненты с замечаниями",
            "v": f"{len(problems)} из {len(enabled) + 1}",
            "s": "crit" if any(c["health"] == "crit" for c in problems) else ("warn" if problems else "ok"),
            "href": "/components",
        },
        {
            "k": "Активные оповещения",
            "v": str(len(alerts)),
            "s": "crit" if any(a.get("severity") == "critical" for a in alerts) else ("warn" if alerts else "ok"),
            "href": "/alerts",
        },
        {
            "k": "Последние ПСИ",
            "v": (acc or {}).get("verdict_text") or "не проводилась",
            "s": {"accepted": "ok", "rejected": "crit"}.get((acc or {}).get("verdict"), "muted"),
            "href": f"/acceptance/{acc['id']}" if acc else "/acceptance",
        },
    ] + _node_report_tiles((snap or {}).get("node_reports"), th)
    if not wide:
        tiles = [x for x in tiles if x["href"] not in ("/components", "/acceptance") and
                 not x["href"].startswith("/acceptance/")]
        sc = data.scope(request)
        if sc is not None and not sc.cluster(topology.local_cluster(sc.cfg)):
            # the platform's cluster is not his (data.scoped_snapshot): its quorum and Ceph are not his to see —
            # «—» and «не используется» said something else
            tiles = [x for x in tiles if x["k"] not in ("Кворум кластера", "Ceph")]
    # 1.21.0 (docs/STAGE21.md §4): the scene of the clusters and the gauges of the resources
    scene = [{"name": cluster.get("name") or i18n.t("кластер площадки"), "quorate": cluster.get("quorate"),
              "nodes": nodes}]
    for name, other in sorted(((snap or {}).get("clusters") or {}).items()):
        if isinstance(other, dict):
            scene.append({"name": name, "quorate": (other.get("cluster") or {}).get("quorate"),
                          "nodes": other.get("nodes") or []})
    every = [n for c in scene for n in c["nodes"]]
    live = [n for n in every if n.get("stats")]
    gauges = [
        ("Процессоры", (sum(float(n.get("cpu_pct") or 0) for n in live) / len(live)) if live else None,
         f"среднее по {len(live)} узлам" if live else "нет данных"),
        _share("Память", [(n.get("mem_pct"), n.get("mem_total")) for n in live]),
        _share("Хранилища", [(x.get("used_pct"), x.get("total")) for c in [(snap or {})]
                             + list(((snap or {}).get("clusters") or {}).values()) if isinstance(c, dict)
                             for x in (c.get("storages") or [])]),
    ]
    return {
        "scene": scene if every else [],
        "scene_controller": ((snap or {}).get("controller") or {}).get("active"),
        "gauges": gauges,
        "overall": status,
        "status_text": STATUS_TEXT[status],
        "tiles": tiles,
        "comps": comps,
        "alerts": alerts[:8],
        "nodes": nodes,
        "storages": storages[:8],
        "th": th,
        "snap_age": (snap or {}).get("age_s"),
        "snap_errors": (snap or {}).get("errors") or [],
        "monitor_missing": snap is None,
    }


async def _racks(request: web.Request) -> dict:
    """1.52.0: the racks for the card «Стойки» (the caller's, through the API); none or no answer — no card."""
    try:
        body, _n = await apiclient.read(request, "/racks")
        if not body.get("items"):
            return {"racks": [], "racks_state": None}
        state, _n = await apiclient.read(request, "/racks/state")
    except apiclient.ApiProblem:
        return {"racks": [], "racks_state": None}
    except Exception:  # noqa: BLE001 - the card is an addition: a failure of the racks never takes the overview down
        log.exception("the dashboard's card «Стойки»")
        return {"racks": [], "racks_state": None}
    return {"racks": body["items"][:MINI_RACKS], "racks_state": state, "racks_more": len(body["items"]) > MINI_RACKS}


async def index(request: web.Request) -> web.Response:
    ctx = _ctx(request) | await _racks(request)
    if is_fragment(request):
        return render.fragment(request, "parts/dashboard_live.html", **ctx)
    wide = access.scope_of(request) is None
    jobs = data.jobs(request).list(limit=8) if wide else []
    # the deployment journal needs «Журнал аудита» (its page, /journal): before 1.13.2 the overview showed its
    # last records to everybody with «Просмотр» at «/»
    grants = request.get("grants")
    journal = wide and (grants is None or grants.allowed("audit.read", ()))
    audit = data.audit(request, 8) if journal else []
    cfg, warnings, errors = data.model(request)
    return render.page(
        request,
        "dashboard.html",
        title="Обзор",
        active="dashboard",
        wide=wide,
        journal=journal,
        jobs=jobs,
        audit=audit,
        seed_errors=errors,
        has_seed=cfg is not None or bool(errors),
        **ctx,
    )


def routes() -> list:
    return [web.get("/", index)]
