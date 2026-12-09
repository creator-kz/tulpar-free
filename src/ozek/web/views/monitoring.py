# SPDX-License-Identifier: BUSL-1.1
"""Мониторинг: nodes, storages, Ceph, guests, component checks — current values and history charts."""

from __future__ import annotations

from aiohttp import web
from markupsafe import Markup

from tulpar import ext
from tulpar.lifecycle import COMPONENTS

from ... import i18n, topology
from ...monitor.collect import known
from .. import data, render
from .common import range_of, thresholds


def _chart(
    request: web.Request,
    series: dict[str, tuple[str, str, str]],
    since: int,
    until: int,
    *,
    unit: str = "%",
    y_max: float | None = 100,
    th: list[tuple[float, str]] = (),
    title: str = "",
    width: int = 640,
    height: int = 180,
) -> Markup:
    """series: {legend: (kind, key, metric)} → inline SVG (server-rendered). A note instead of a chart — in the
    person's language (markup is said as it is: the text goes in through ``_``, the sweep of 1.18.0)."""
    st = data.store(request)
    if st is None:
        return Markup('<p class="empty">{}</p>').format(i18n._("Нет данных мониторинга."))
    try:
        from ... import charts
    except ImportError:
        return Markup('<p class="empty">{}</p>').format(i18n._("Графики недоступны."))
    pts = {}
    for legend, (kind, key, metric) in series.items():
        try:
            pts[legend] = st.series(kind, key, metric, since, until, max_points=300)
        except Exception:  # noqa: BLE001
            pts[legend] = []
    if not any(pts.values()):
        return Markup('<p class="empty">{}</p>').format(i18n._("За выбранный период данных нет."))
    # charts.figure() builds the SVG itself and escapes every text node and the data of the chart (an attribute)
    svg = charts.figure(pts, unit=unit, y_max=y_max, thresholds=list(th), title=title, width=width, height=height)
    return Markup(svg)  # noqa: S704  # nosec B704


def _snap(request: web.Request) -> dict:
    return data.latest(request) or {}


def _gap(snap: dict, what: str) -> str | None:
    """«Нет данных» with the reason when the last poll did not get `what` (see collect.known): an empty table or
    «Ceph не используется» would misstate it. None when the data is there (or there is no snapshot at all)."""
    if not snap or known(snap, what):
        return None
    why = "; ".join(snap.get("errors") or []) or "источник не ответил"
    return f"Нет данных: последний опрос их не получил ({why[:400]})."


async def overview(request: web.Request) -> web.Response:
    snap = _snap(request)
    return render.page(
        request,
        "monitoring.html",
        title="Мониторинг",
        active="monitoring",
        snap=snap,
        nodes_known=known(snap, "nodes") and bool((snap.get("cluster") or {}).get("nodes_total")),
        res_known=known(snap, "resources"),
        ceph_known=known(snap, "ceph"),
        th=thresholds(request),
        # the periodic checks are of the components of the whole site (1.13.2: shown to a user of one cluster)
        checks=data.last_checks(request) if data.scope(request) is None else {},
        components=COMPONENTS,
    )


async def nodes(request: web.Request) -> web.Response:
    rng, since, until = range_of(request)
    snap = _snap(request)
    th = thresholds(request)
    charts = {}
    for n in snap.get("nodes") or []:
        charts[n["name"]] = _chart(
            request,
            {
                "CPU": ("node", n["name"], "cpu_pct"),
                "Память": ("node", n["name"], "mem_pct"),
                "Корневая ФС": ("node", n["name"], "rootfs_pct"),
            },
            since,
            until,
            th=[(th["mem_warn_pct"], "warn")],
            title=f"Узел {n['name']}",
        )
    return render.page(
        request, "mon_nodes.html", title="Узлы", active="monitoring", snap=snap, th=th, rng=rng, charts=charts,
        gap=_gap(snap, "nodes"),
    )


async def node(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    sc = data.scope(request)
    if sc is not None and not sc.node(name):       # a node of another cluster: as if it were not there (1.13)
        raise web.HTTPNotFound(text="нет такого узла")
    rng, since, until = range_of(request)
    snap = _snap(request)
    n = next((x for x in snap.get("nodes") or [] if x["name"] == name), None)
    if n is None and known(snap, "nodes"):
        raise web.HTTPNotFound(text="нет такого узла")
    th = thresholds(request)
    cpu = _chart(
        request,
        {"CPU": ("node", name, "cpu_pct")},
        since,
        until,
        th=[(th["cpu_warn_pct"], "warn")],
        title="Загрузка CPU, %",
    )
    mem = _chart(
        request,
        {"Память": ("node", name, "mem_pct")},
        since,
        until,
        th=[(th["mem_warn_pct"], "warn")],
        title="Использование памяти, %",
    )
    fs = _chart(
        request,
        {"Корневая ФС": ("node", name, "rootfs_pct")},
        since,
        until,
        th=[(th["rootfs_warn_pct"], "warn"), (th["rootfs_crit_pct"], "crit")],
        title="Заполнение корневой ФС, %",
    )
    online = _chart(
        request, {"В сети": ("node", name, "online")}, since, until, unit="", y_max=1, title="Доступность (1 — в сети)"
    )
    guests = [g for g in snap.get("guests") or [] if g.get("node") == name]
    storages = [s for s in snap.get("storages") or [] if s.get("node") == name]
    return render.page(
        request,
        "mon_node.html",
        title=f"Узел {name}",
        active="monitoring",
        n=n or {"name": name},
        rng=rng,
        cpu=cpu,
        mem=mem,
        fs=fs,
        online=online,
        guests=guests,
        storages=storages,
        th=th,
    )


async def storage(request: web.Request) -> web.Response:
    rng, since, until = range_of(request, "7d")
    snap = _snap(request)
    th = thresholds(request)
    items = sorted(snap.get("storages") or [], key=lambda s: -(s.get("used_pct") or 0))
    top = items[:6]
    chart = (
        _chart(
            request,
            {s["id"]: ("storage", s["id"], "used_pct") for s in top},
            since,
            until,
            th=[(th["storage_warn_pct"], "warn"), (th["storage_crit_pct"], "crit")],
            title="Заполнение хранилищ, %",
            width=1100,
            height=280,
        )
        if top
        else Markup("")
    )
    return render.page(
        request, "mon_storage.html", title="Хранилища", active="monitoring", items=items, th=th, rng=rng, chart=chart,
        gap=_gap(snap, "resources"),
    )


async def storage_one(request: web.Request) -> web.Response:
    sid = request.match_info["id"]
    sc = data.scope(request)
    if sc is not None and not sc.node(sid.rpartition("@")[2]):     # «storage@node»
        raise web.HTTPNotFound(text="нет такого хранилища")
    rng, since, until = range_of(request, "7d")
    snap = _snap(request)
    s = next((x for x in snap.get("storages") or [] if x["id"] == sid), None)
    # a storage the monitor has not seen yet (added since its last pass) — of a node of the model: its page, with no
    # data; else nothing (the review of 1.18.0: the tab «Мониторинг» of a storage led to a 404)
    if s is None and known(snap, "resources") and _storage_place(request, sid) is None:
        raise web.HTTPNotFound(text="нет такого хранилища")
    th = thresholds(request)
    used = _chart(
        request,
        {"Заполнение": ("storage", sid, "used_pct")},
        since,
        until,
        width=1100,
        height=280,
        th=[(th["storage_warn_pct"], "warn"), (th["storage_crit_pct"], "crit")],
        title="Заполнение, %",
    )
    forecast = None
    st = data.store(request)
    if st is not None:
        reports = ext.module("ozek.reports")       # the forecast of reports: a closed module
        try:
            forecast = None if reports is None else reports.forecast(
                st, sid, since=until - 14 * 86400, until=until, thresholds=(th["storage_crit_pct"], 100)
            )
        except Exception:  # noqa: BLE001 - optional helper
            forecast = None
    return render.page(
        request,
        "mon_storage_one.html",
        title=f"Хранилище {sid}",
        active="monitoring",
        s=s or {"id": sid},
        used=used,
        rng=rng,
        th=th,
        forecast=forecast,
        now_ts=until,
        place=_storage_place(request, sid),
    )


def _storage_place(request: web.Request, sid: str) -> dict | None:
    """``{cluster, node, storage}`` of «storage@node» — the object tabs of the storage (its other pages are EVI's);
    None when the node is not of the model or the EVI pages are not installed."""
    storage, _, node = sid.rpartition("@")
    if not storage or not ext.has("ozek.web.views.pve"):
        return None
    cfg, _w, _e = data.model(request)
    n = topology.node_map(cfg).get(node)
    return {"cluster": n["cluster"], "node": node, "storage": storage} if n else None


async def ceph(request: web.Request) -> web.Response:
    sc = data.scope(request)
    if sc is not None and not sc.cluster(topology.local_cluster(sc.cfg)):
        # the platform's Ceph is of its own cluster: its charts come from the store, not from the snapshot that is
        # filtered (1.13.2: a user of another cluster saw them)
        raise web.HTTPNotFound(text="Ceph кластера платформы — вне области ваших прав")
    rng, since, until = range_of(request)
    snap = _snap(request)
    health = _chart(
        request,
        {"Состояние (0 — OK, 1 — WARN, 2 — ERR)": ("ceph", "ceph", "health")},
        since,
        until,
        unit="",
        y_max=2,
        title="Состояние Ceph",
    )
    used = _chart(request, {"Заполнение": ("ceph", "ceph", "used_pct")}, since, until, title="Заполнение кластера, %")
    pgs = _chart(
        request, {"PG active+clean": ("ceph", "ceph", "pgs_clean_pct")}, since, until, title="PG active+clean, %"
    )
    return render.page(
        request,
        "mon_ceph.html",
        title="Ceph",
        active="monitoring",
        ceph=snap.get("ceph"),
        rng=rng,
        health=health,
        used=used,
        pgs=pgs,
        has_snap=bool(snap),
        gap=_gap(snap, "ceph"),
    )


async def guests(request: web.Request) -> web.Response:
    snap = _snap(request)
    q = request.query.get("q", "").strip().lower()
    status = request.query.get("status", "")
    comp = request.query.get("component", "")
    items = [g for g in snap.get("guests") or [] if not g.get("template")]
    if q:
        items = [g for g in items if q in str(g.get("name", "")).lower() or q == str(g.get("vmid"))]
    if status:
        items = [g for g in items if g.get("status") == status]
    if comp:
        items = [g for g in items if (g.get("component") or "") == comp]
    items.sort(key=lambda g: (g.get("node") or "", int(g.get("vmid") or 0)))
    return render.page(
        request,
        "mon_guests.html",
        title="Виртуальные машины",
        active="monitoring",
        items=items,
        q=q,
        fstatus=status,
        component=comp,
        components=COMPONENTS,
        total=len(snap.get("guests") or []),
        gap=_gap(snap, "resources"),
    )


async def checks(request: web.Request) -> web.Response:
    rng, since, until = range_of(request, "7d")
    st = data.store(request)
    rows = []
    for c in data.components(request):
        if c["state"] != "enabled" and not c["core"]:
            continue
        hist = []
        avail = None
        if st is not None:
            try:
                hist = st.check_history(c["name"], since, until)
                avail = st.availability(c["name"], since, until)
            except Exception:  # noqa: BLE001
                hist, avail = [], None
        rows.append({"comp": c, "hist": list(reversed(hist[:60])), "avail": avail})
    return render.page(
        request, "mon_checks.html", title="Проверки компонентов", active="monitoring", rows=rows, rng=rng
    )


def routes() -> list:
    return [
        web.get("/monitoring", overview),
        web.get("/monitoring/nodes", nodes),
        web.get("/monitoring/nodes/{name}", node),
        web.get("/monitoring/storage", storage),
        web.get("/monitoring/storage/{id}", storage_one),
        web.get("/monitoring/ceph", ceph),
        web.get("/monitoring/guests", guests),
        web.get("/monitoring/checks", checks),
    ]
