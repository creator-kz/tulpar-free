# SPDX-License-Identifier: BUSL-1.1
"""Метрики (docs/STAGE6.md §2): the TSDB of the site (VictoriaMetrics, replicas behind vmauth) in the console.

* ``/metrics`` — heat map of every host, top guests, the state of the metrics pipeline, anomalies and incidents;
* ``/metrics/nodes/{cluster}/{node}`` — every metric of a host (CPU, memory, disks, file systems, NICs, hardware,
  cluster links, guests);
* ``/metrics/guests/{cluster}/{vmid}`` — CPU and PSI, memory, disks per drive (with latency), network;
* ``/metrics/storage``, ``/metrics/network`` — storages, Ceph, SAN; fabric, corosync, interfaces;
* ``/metrics/explore`` (+ ``.csv``) — every metric of the TSDB: names with series counts, labels, free MetricsQL.

Every query carries the scope of the session (``extra_filters[]``: the clusters and sites the user may see); free
queries need ``metrics.explore``. Charts are SVG rendered here (no JavaScript, CSP without exceptions).
"""
from __future__ import annotations

import asyncio
import csv
import io
import logging
import re
import time
from typing import Any

from aiohttp import web
from markupsafe import Markup

from tulpar import ext

from ... import charts, i18n, topology
from ...metrics import catalog
from ...metrics.client import MetricsError, public_query
from .. import access, data, nodedata, render

log = logging.getLogger("ozek.web.metrics")

MAX_SERIES = 12            # lines per chart (the largest ones)
MAX_TABLE_ROWS = 500
MAX_EXPLORE_SERIES = 200   # series of a free query in the table
MAX_CSV_POINTS = 200_000
NAME_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
LABEL_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
STEPS = ("", "15s", "30s", "1m", "5m", "15m", "1h")
KEY_TITLES = {"vmid": "ВМ", "disk": "Диск", "device": "Устройство", "name": "Служба", "peer": "Сосед",
              "wwid": "LUN (WWID)", "storage": "Хранилище"}

HELP = (
    "Метрики собирает агент на каждом узле (vmagent): экспортёр узла (процессор, память, диски, сеть, датчики, "
    "SMART и NVMe, службы systemd), сборщик Tulpar (corosync, HA, WireGuard, пути SAN), экспортёр FRR (BGP EVPN), "
    "модуль prometheus Ceph и статистика EVI по каждой ВМ и контейнеру (раз в 10 секунд). Агент "
    "отправляет данные в обе реплики базы временных рядов (TSDB) по HTTPS; если реплика недоступна, данные "
    "копятся в очереди на диске узла и досылаются после восстановления.\n"
    "Новый узел начинает передавать метрики сам: настройки агента реплицируются по кластеру.\n"
    "Пользователь, которому выданы права на отдельные кластеры или площадки, видит только их ряды."
)
HELP_EXPLORE = (
    "Все метрики базы: поиск по имени (в скобках — число рядов), метки выбранной метрики и их значения, "
    "произвольный запрос MetricsQL (совместим с PromQL). Результат — график (до 12 рядов с наибольшими значениями), "
    "таблица последних значений и выгрузка CSV. Шаг по умолчанию подбирается по периоду.\n"
    "Примеры: rate(node_network_receive_bytes_total[5m]) — приём по интерфейсам; "
    "topk(5, evi_system_cpu{object=\"qemu\"}) — пять самых загруженных ВМ; "
    "histogram_quantile не нужен — задержки дисков уже посчитаны на страницах узлов.\n"
    "Запросы выполняются в области ваших прав (кластеры и площадки) и ограничены по размеру ответа."
)


# -- helpers -------------------------------------------------------------------------------------------------------

def _range(request: web.Request, *, strict: bool = False) -> tuple[str, int, int, int]:
    """The period of the page; an unknown one is the default — or, for exports (``strict``), a 400: a file must
    never silently cover another period than the one asked for."""
    r = request.query.get("range", catalog.DEFAULT_RANGE)
    if r not in catalog.RANGES:
        if strict:
            raise web.HTTPBadRequest(text="период: " + ", ".join(catalog.RANGES))
        r = catalog.DEFAULT_RANGE
    span, step = catalog.RANGES[r]
    now = int(time.time())
    return r, now - span, now, step


def _client(request: web.Request):
    try:
        return data.metrics(request)
    except Exception:  # noqa: BLE001 - a broken secret store must not break the page
        log.exception("metrics client unavailable")
        return None


def _absent(request: web.Request, title: str, active: str = "metrics") -> web.Response:
    return render.page(request, "metrics_absent.html", title=title, active=active)


def _legend(metric: dict, legend: str, fallback: str) -> str:
    """A series' name in the person's language — said before a number is added to tell two series of one name apart
    («Ceph: операции в секунду (2)» would be said by no msgid)."""
    if not legend:
        return i18n.t(fallback)
    # a value a query gave the series (label_set: «процессор», «чтение») is a msgid: said in the person's language
    parts = [i18n.t(str(metric[k])) for k in legend.split(",") if metric.get(k) not in (None, "")]
    return " / ".join(parts) or i18n.t(fallback)


def _chart_series(res: list[dict], legend: str, fallback: str, limit: int = MAX_SERIES) -> tuple[dict, int]:
    """{name: points} of the largest ``limit`` series and the number of series in the answer."""
    def peak(r: dict) -> float:
        return max((v for _t, v in r["points"]), default=float("-inf"))

    rows = sorted((r for r in res if r["points"]), key=peak, reverse=True)
    out: dict[str, list] = {}
    for r in rows[:limit]:
        name = _legend(r["metric"], legend, fallback)
        base, i = name, 2
        while name in out:
            name, i = f"{base} ({i})", i + 1
        out[name] = r["points"]
    return out, len(rows)


def _svg(series: dict, *, unit: str, title: str, y_max: float | None = None,
         thresholds: tuple = (), width: int = 640, height: int = 190) -> Markup | None:
    if not any(series.values()):
        return None
    # charts.figure() builds the SVG itself and escapes every text node and the data of the chart (an attribute)
    return Markup(charts.figure(series, unit=unit, y_max=y_max, thresholds=list(thresholds),  # noqa: S704 # nosec B704
                                title=title, width=width, height=height))


async def _panel(cli, panel: catalog.Panel, values: dict | None, start: int, end: int, step: int,
                 scope: list[str] | None) -> dict:
    out: dict[str, Any] = {"id": panel.id, "title": panel.title, "unit": panel.unit, "group": panel.group,
                           "help": panel.help, "svg": None, "error": None, "shown": 0, "total": 0}
    try:
        q = catalog.render(panel.query, **values) if values else panel.query
        res = await cli.query_range(q, start, end, step, extra_filters=scope)
    except (MetricsError, catalog.CatalogError) as exc:
        out["error"] = str(exc)
        return out
    series, total = _chart_series(res, panel.legend, panel.title)
    out.update(svg=_svg(series, unit=panel.unit, title=panel.title, y_max=panel.y_max, thresholds=panel.thresholds),
               shown=len(series), total=total)
    return out


async def _panels(cli, panels, values, start, end, step, scope) -> list[dict]:
    return list(await asyncio.gather(*(_panel(cli, p, values, start, end, step, scope) for p in panels)))


def _and(scope: list[str] | None, matcher: str) -> list[str]:
    """Scope filters (or-ed by the TSDB) each narrowed by one more matcher (``cluster="x"``)."""
    return [f"{{{matcher}}}"] if scope is None else [f[:-1] + "," + matcher + "}" for f in scope]


def _groups(items: list[dict]) -> list[tuple[str, list[dict]]]:
    out: dict[str, list[dict]] = {}
    for it in items:
        out.setdefault(it.get("group") or "", []).append(it)
    return list(out.items())


def _fmt(v: float | None, unit: str) -> str:
    if v is None:
        return "—"
    if unit == "bool":
        return "да" if v >= 1 else "нет"
    if unit in ("", "ops") and float(v).is_integer():
        return f"{int(v)}"
    return charts.fmt_value(v, unit or "")


async def _instant(cli, q: str, scope, values: dict | None = None) -> tuple[list[dict], str | None]:
    try:
        return await cli.query(catalog.render(q, **values) if values else q, extra_filters=scope), None
    except (MetricsError, catalog.CatalogError) as exc:
        return [], str(exc)


async def _table(cli, table: catalog.Table, values: dict | None, scope) -> dict:
    """Rows keyed by the table's label: [{key, labels, cells: [(text, state)]}]."""
    results = await asyncio.gather(*(_instant(cli, q, scope, values) for _t, q, _u in table.columns))
    rows: dict[str, dict] = {}
    errors = [e for _r, e in results if e]
    for ci, (res, _err) in enumerate(results):
        unit = table.columns[ci][2]
        for item in res:
            m = item["metric"]
            key = str(m.get(table.key) or "")
            if not key:
                continue
            row = rows.setdefault(key, {"key": key, "labels": dict(m), "cells": [None] * len(table.columns)})
            if unit == "name":
                row["cells"][ci] = (m.get("guest") or "", "")
                row["labels"].update(m)
            else:
                v = item["value"]
                state = ""
                if unit == "bool" and v is not None:
                    state = "ok" if v >= 1 else "crit"
                row["cells"][ci] = (_fmt(v, unit), state)
    out = sorted(rows.values(), key=lambda r: (len(r["key"]), r["key"]))[:MAX_TABLE_ROWS]
    for r in out:
        r["cells"] = [c or ("—", "muted") for c in r["cells"]]
    return {"id": table.id, "title": table.title, "group": table.group, "key": table.key,
            "key_title": KEY_TITLES.get(table.key, table.key), "columns": [c[0] for c in table.columns],
            "rows": out, "error": "; ".join(errors[:1]) or None}


def _visible_nodes(request: web.Request, cfg: dict) -> list[dict]:
    """Nodes of the model the session may see (``view`` at the node's cluster or site)."""
    sc = access.scope_of(request, cfg)
    return sorted((n for n in topology.node_map(cfg).values() if sc is None or sc.node(n["name"])),
                  key=lambda n: (n.get("cluster") or "", n["name"]))


def _cell_state(v: float | None, warn: float, crit: float) -> str:
    if v is None:
        return "nodata"
    return "crit" if v >= crit else ("warn" if v >= warn else "ok")


def _ai(request: web.Request) -> dict | None:
    """Anomalies, incidents and health scores of the AI analytics (None: the service has not run yet)."""
    ai, aiv = ext.module("ozek.ai"), ext.module("ozek.web.views.ai")    # the AI: closed modules
    if ai is None or aiv is None:
        return None
    _filter, _visible = aiv._filter, aiv._visible
    try:
        s = ai.summary(data.ctx(request).state_dir)
        cfg, _w, _e = data.model(request)
        return _filter(s, _visible(request, cfg or {})) if s is not None else None   # the user's scope (1.13)
    except Exception:  # noqa: BLE001 - the analytics are optional for this page
        return None


# -- pages ---------------------------------------------------------------------------------------------------------

async def overview(request: web.Request) -> web.Response:
    cfg, page = nodedata.model_or_page(request, "metrics", "Метрики")
    if page is not None:
        return page
    cli = _client(request)
    if cli is None:
        return _absent(request, "Метрики")
    scope = data.metrics_scope(request)
    nodes = _visible_nodes(request, cfg)
    cols = catalog.OVERVIEW_COLUMNS
    col_res, top_res, pipe_res, health = await asyncio.gather(
        asyncio.gather(*(_instant(cli, q, scope) for _id, q, _u, _t in cols)),
        asyncio.gather(*(_instant(cli, q, scope) for _t, q, _u in catalog.TOP_GUESTS)),
        asyncio.gather(*(_instant(cli, q, scope) for _t, q, _u in catalog.PIPELINE)),
        cli.health(),
    )
    errors = sorted({e for _r, e in list(col_res) + list(top_res) + list(pipe_res) if e})
    by_node: dict[str, dict[str, float | None]] = {}
    for (cid, _q, _u, _t), (res, _e) in zip(cols, col_res, strict=True):
        for item in res:
            nd = item["metric"].get("node")
            if nd:
                by_node.setdefault(nd, {})[cid] = item["value"]
    ai = _ai(request)
    scores = (ai or {}).get("health", {}).get("nodes", {}) if ai else {}
    clusters: dict[str, list[dict]] = {}
    known = set()
    for n in nodes:
        known.add(n["name"])
        vals = by_node.get(n["name"], {})
        cells = []
        for cid, _q, unit, (warn, crit) in cols:
            v = vals.get(cid)
            state = _cell_state(v, warn, crit)
            if cid == "guests":
                state = "ok" if v is not None else "nodata"
            cells.append({"text": _fmt(v, unit) if cid != "guests" else (str(int(v)) if v is not None else "0"),
                          "state": state})
        score = scores.get(n["name"])
        clusters.setdefault(n.get("cluster") or "—", []).append({
            "name": n["name"], "site": n.get("site"), "cluster": n.get("cluster"), "cells": cells,
            "reporting": "age" in vals and (vals["age"] or 0) < 300, "score": score,
            "score_state": None if score is None else ("ok" if score >= 80 else ("warn" if score >= 50 else "crit"))})
    extra = sorted(k for k in by_node if k not in known) if scope is None else []
    tops = []
    for (title, _q, unit), (res, _e) in zip(catalog.TOP_GUESTS, top_res, strict=True):
        rows = sorted(res, key=lambda r: -(r["value"] or 0))[:10]
        tops.append({"title": title, "rows": [{"vmid": r["metric"].get("vmid"), "guest": r["metric"].get("guest"),
                                               "node": r["metric"].get("node"),
                                               "cluster": r["metric"].get("cluster"),
                                               "value": _fmt(r["value"], unit)} for r in rows if r["value"]]})
    pipeline = [{"title": t, "value": _fmt((res[0]["value"] if res else None), u)}
                for (t, _q, u), (res, _e) in zip(catalog.PIPELINE, pipe_res, strict=True)]
    reporting = sum(1 for rows in clusters.values() for r in rows if r["reporting"])
    replicas = sorted(health.items())
    if scope is not None:  # the replicas run on nodes the user may not see: their state without names
        up = sum(1 for _n, e in replicas if e is None)
        replicas = [(f"(работают {up} из {len(replicas)})", None if up else "ни одна реплика не отвечает")]
    return render.page(
        request, "metrics.html", title="Метрики", active="metrics", help=HELP, clusters=sorted(clusters.items()),
        columns=[catalog.OVERVIEW_TITLES[c[0]] for c in cols], tops=tops, pipeline=pipeline,
        replicas=replicas, reporting=reporting, total=len(nodes), extra=extra, errors=errors, ai=ai,
        scoped=scope is not None)


async def node(request: web.Request) -> web.Response:
    cfg, page = nodedata.model_or_page(request, "metrics", "Метрики узла")
    if page is not None:
        return page
    cluster, name = request.match_info["cluster"], request.match_info["node"]
    nm = topology.node_map(cfg)
    if not catalog.VALUE_RE["node"].match(name) or (nm.get(name) or {}).get("cluster") != cluster:
        raise web.HTTPNotFound(text="нет такого узла")
    cli = _client(request)
    if cli is None:
        return _absent(request, f"Метрики узла {name}")
    rng, start, end, step = _range(request)
    scope = data.metrics_scope(request)
    values = {"node": name}
    info_q = {
        "uptime": ('time() - node_boot_time_seconds{{node="{node}"}}', "s"),
        "cores": ('count(node_cpu_seconds_total{{node="{node}",mode="idle"}})', ""),
        "mem": ('node_memory_MemTotal_bytes{{node="{node}"}}', "B"),
        "age": ('time() - timestamp(node_load1{{node="{node}"}})', "s"),
        "kernel": ('node_uname_info{{node="{node}"}}', "label:release"),
    }
    panels, tables, info_res = await asyncio.gather(
        _panels(cli, catalog.NODE_PANELS, values, start, end, step, scope),
        asyncio.gather(*(_table(cli, t, values, scope) for t in catalog.NODE_TABLES)),
        asyncio.gather(*(_instant(cli, q, scope, values) for q, _u in info_q.values())),
    )
    info = {}
    for (key, (_q, unit)), (res, _e) in zip(info_q.items(), info_res, strict=True):
        if unit.startswith("label:"):
            info[key] = (res[0]["metric"].get(unit[6:]) if res else None) or "—"
        else:
            info[key] = _fmt(res[0]["value"] if res else None, unit)
    for t in tables:
        if t["id"] == "guests":
            for r in t["rows"]:
                r["href"] = f"/metrics/guests/{cluster}/{r['key']}"
    shown = [t for t in tables if t["rows"] or t["error"]]
    empty = [t["title"] for t in tables if not t["rows"] and not t["error"]]
    no_data = all(p["svg"] is None for p in panels)
    return render.page(
        request, "metrics_node.html", title=f"Метрики узла {name}", active="metrics", node=nm[name], info=info,
        groups=_groups(panels + [dict(t, kind="table") for t in shown]), empty_tables=empty, rng=rng,
        base=f"/metrics/nodes/{cluster}/{name}", no_data=no_data, ai=_node_ai(request, name))


def _node_ai(request: web.Request, name: str) -> dict | None:
    ai = _ai(request)
    if not ai:
        return None
    return {"score": (ai.get("health") or {}).get("nodes", {}).get(name),
            "anomalies": [a for a in ai.get("anomalies") or [] if a.get("node") == name][:20],
            "risk": (ai.get("risk") or {}).get(name)}


async def guest(request: web.Request) -> web.Response:
    cfg, page = nodedata.model_or_page(request, "metrics", "Метрики ВМ")
    if page is not None:
        return page
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    if (not catalog.VALUE_RE["vmid"].match(vmid) or not catalog.VALUE_RE["cluster"].match(cluster)
            or not topology.cluster(cfg, cluster)):
        raise web.HTTPNotFound(text="нет такой ВМ")
    cli = _client(request)
    if cli is None:
        return _absent(request, f"Метрики ВМ {vmid}")
    rng, start, end, step = _range(request)
    scope = data.metrics_scope(request)
    # the guest's node and name from its latest sample (a guest moves between nodes: the latest one counts)
    res, err = await _instant(cli, 'last_over_time(pve_system_uptime{{cluster="{cluster}",vmid="{vmid}"}}[1d])',
                              scope, {"cluster": cluster, "vmid": vmid})
    latest = max(res, key=lambda r: r["value"] or 0, default=None) if res else None
    if latest is None and err is None:
        raise web.HTTPNotFound(text="у этой ВМ нет метрик за последние сутки")
    labels = (latest or {}).get("metric") or {}
    node_name = labels.get("node")
    # the precise check of the guest (the middleware let through a right at its cluster, at a site of its nodes, at a
    # pool, at a node or at the guest of the cluster): at its own site — 1.28.0: or at its node or the guest itself
    grants = request.get("grants")
    site = access.node_site(request, node_name) if node_name else None
    if grants is not None and not access.may(grants, "view", cluster, site, node=node_name or None, vmid=vmid):
        access.require(request, "view", cluster, site)
    # a guest's series of this cluster only: the same VMID may exist in another cluster
    gscope = _and(scope, f'cluster="{cluster}"')
    values = {"vmid": vmid}
    panels = await _panels(cli, catalog.GUEST_PANELS, values, start, end, step, gscope)
    return render.page(
        request, "metrics_guest.html", title=f"Метрики ВМ {labels.get('guest') or vmid}", active="metrics",
        cluster=cluster, vmid=vmid,
        name=labels.get("guest") or "", node_name=node_name, kind=labels.get("object"), error=err,
        groups=_groups(panels), rng=rng, base=f"/metrics/guests/{cluster}/{vmid}",
        no_data=all(p["svg"] is None for p in panels))


STORAGE_TABLES = (
    catalog.Table("pve", "Хранилища EVI по узлам", "storage", (
        ("Узел", 'max by (storage, node) (pve_system_total{object="storages"})', "label:node"),
        ("Занято", 'max by (storage, node) (pve_system_used{object="storages"})', "B"),
        ("Всего", 'max by (storage, node) (pve_system_total{object="storages"})', "B"),
        ("Заполнение", '100 * max by (storage, node) (pve_system_used{object="storages"}) / '
                       'max by (storage, node) (pve_system_total{object="storages"})', "%"),
    ), group="Хранилища EVI"),
)
CEPH_SUMMARY = (
    ("Состояние", "ceph_health_status", "health"),
    ("OSD работают", "sum(ceph_osd_up)", ""),
    ("OSD всего", "count(ceph_osd_up)", ""),
    ("OSD в кластере (in)", "sum(ceph_osd_in)", ""),
    ("PG всего", "sum(ceph_pg_total)", ""),
    ("PG active+clean", "sum(ceph_pg_clean)", ""),
    ("Занято", "sum(ceph_cluster_total_used_bytes)", "B"),
    ("Ёмкость", "sum(ceph_cluster_total_bytes)", "B"),
)
NETWORK_TABLES = (
    catalog.Table("bgp", "Сеансы BGP EVPN", "peer", (
        ("Узел", 'frr_bgp_peer_state', "label:node"),
        ("Установлен", 'frr_bgp_peer_state', "bool"),
        ("Время работы", 'frr_bgp_peer_uptime_seconds', "s"),
    ), group="Сетевая фабрика"),
    catalog.Table("wg", "Туннели WireGuard", "peer", (
        ("Узел", 'tulpar_wireguard_peer_handshake_age_seconds', "label:node"),
        ("Рукопожатие, назад", 'tulpar_wireguard_peer_handshake_age_seconds >= 0', "s"),
        ("Принято", 'tulpar_wireguard_peer_receive_bytes_total', "B"),
        ("Передано", 'tulpar_wireguard_peer_transmit_bytes_total', "B"),
    ), group="Сетевая фабрика"),
    catalog.Table("corosync", "Каналы corosync (knet)", "peer", (
        ("Узел", 'tulpar_corosync_link_connected', "label:node"),
        ("Канал", 'tulpar_corosync_link_connected', "label:link"),
        ("Установлен", 'tulpar_corosync_link_connected', "bool"),
        ("Задержка", 'tulpar_corosync_link_latency_seconds', "s"),
    ), group="Кластер"),
)


async def _pair_table(cli, table: catalog.Table, scope) -> dict:
    """A table whose rows are (row label, node) pairs — the same peer is seen from every node."""
    results = await asyncio.gather(*(_instant(cli, q, scope) for _t, q, _u in table.columns))
    rows: dict[tuple, dict] = {}
    for ci, (res, _e) in enumerate(results):
        unit = table.columns[ci][2]
        for item in res:
            m = item["metric"]
            key = (str(m.get(table.key) or ""), str(m.get("node") or ""), str(m.get("link") or ""))
            if not key[0]:
                continue
            row = rows.setdefault(key, {"key": key[0], "labels": dict(m), "cells": [None] * len(table.columns)})
            if unit.startswith("label:"):
                row["cells"][ci] = (m.get(unit[6:]) or "", "")
            else:
                v = item["value"]
                state = ("ok" if v >= 1 else "crit") if unit == "bool" and v is not None else ""
                row["cells"][ci] = (_fmt(v, unit), state)
    out = sorted(rows.values(), key=lambda r: (r["labels"].get("node") or "", r["key"]))[:MAX_TABLE_ROWS]
    for r in out:
        r["cells"] = [c or ("—", "muted") for c in r["cells"]]
    errors = [e for _r, e in results if e]
    return {"id": table.id, "title": table.title, "group": table.group, "key": table.key,
            "key_title": KEY_TITLES.get(table.key, table.key), "columns": [c[0] for c in table.columns],
            "rows": out, "error": errors[0] if errors else None, "kind": "table"}


async def storage(request: web.Request) -> web.Response:
    cfg, page = nodedata.model_or_page(request, "metrics", "Метрики хранилищ")
    if page is not None:
        return page
    cli = _client(request)
    if cli is None:
        return _absent(request, "Метрики хранилищ")
    rng, start, end, step = _range(request)
    scope = data.metrics_scope(request)
    panels, tables, ceph = await asyncio.gather(
        _panels(cli, catalog.STORAGE_PANELS, None, start, end, step, scope),
        asyncio.gather(*(_pair_table(cli, t, scope) for t in STORAGE_TABLES)),
        asyncio.gather(*(_instant(cli, q, scope) for _t, q, _u in CEPH_SUMMARY)),
    )
    ceph_rows = []
    for (title, _q, unit), (res, _e) in zip(CEPH_SUMMARY, ceph, strict=True):
        v = max((r["value"] for r in res if r["value"] is not None), default=None)
        if unit == "health":
            text, state = ({0: ("HEALTH_OK", "ok"), 1: ("HEALTH_WARN", "warn"), 2: ("HEALTH_ERR", "crit")}
                           .get(int(v), ("—", "muted")) if v is not None else ("—", "muted"))
        else:
            text, state = _fmt(v, unit), ""
        ceph_rows.append({"title": title, "text": text, "state": state})
    has_ceph = any(r["text"] != "—" for r in ceph_rows)
    return render.page(
        request, "metrics_section.html", title="Метрики хранилищ", active="metrics", section="storage",
        heading="Хранилища", lead="Хранилища EVI на всех узлах, Ceph (операции, пропускная способность, задержка "
        "OSD, заполнение пулов) и пути SAN.", groups=_groups(panels + list(tables)), rng=rng, base="/metrics/storage",
        ceph=ceph_rows if has_ceph else None)


async def network(request: web.Request) -> web.Response:
    cfg, page = nodedata.model_or_page(request, "metrics", "Метрики сети")
    if page is not None:
        return page
    cli = _client(request)
    if cli is None:
        return _absent(request, "Метрики сети")
    rng, start, end, step = _range(request)
    scope = data.metrics_scope(request)
    panels, tables = await asyncio.gather(
        _panels(cli, catalog.NETWORK_PANELS, None, start, end, step, scope),
        asyncio.gather(*(_pair_table(cli, t, scope) for t in NETWORK_TABLES)),
    )
    return render.page(
        request, "metrics_section.html", title="Метрики сети", active="metrics", section="network", heading="Сеть",
        lead="Сетевая фабрика (сеансы BGP EVPN, туннели WireGuard), каналы corosync между узлами, ошибки и потери на "
        "интерфейсах узлов.", groups=_groups(panels + [t for t in tables if t["rows"] or t["error"]]), rng=rng,
        base="/metrics/network", ceph=None)


# -- explorer ------------------------------------------------------------------------------------------------------

def _explore_params(request: web.Request) -> dict:
    q = (request.query.get("q") or "").strip()
    metric = (request.query.get("metric") or "").strip()
    if metric and not NAME_RE.fullmatch(metric):
        metric = ""
    search = re.sub(r"[^A-Za-z0-9_:]", "", request.query.get("search") or "")[:100]
    step = request.query.get("step", "")
    if step not in STEPS:
        step = ""
    return {"q": q, "metric": metric, "search": search, "step": step}


def _step_s(step: str, default: int) -> int:
    if not step:
        return default
    n, u = int(step[:-1]), step[-1]
    return n * {"s": 1, "m": 60, "h": 3600}[u]


async def _names(cli, search: str, scope) -> tuple[list[tuple[str, int | None]], str | None]:
    """Metric names (with series counts) matching the search: the top by series count without a search."""
    if not search:
        try:
            st = await cli.tsdb_status(50, extra_filters=scope)  # active series of today, per metric name
        except MetricsError as exc:
            return [], str(exc)
        return [(r["name"], int(r["value"])) for r in st.get("seriesCountByMetricName") or []], None
    # the search holds [A-Za-z0-9_:] only (_explore_params): nothing in it is regex or query syntax; the platform's
    # metrics are stored as pve_* and read as evi_* (ozek.metrics.client)
    stored = re.sub(r"(?i)^evi(?=_|$)", "pve", search)
    res, err = await _instant(cli, f'sort_desc(count by (__name__) ({{__name__=~"(?i).*{stored}.*"}}))', scope)
    names = [(r["metric"].get("__name__"), int(r["value"] or 0)) for r in res if r["metric"].get("__name__")]
    return names[:300], err


async def _labels_of(cli, metric: str, start: int, end: int, scope) -> tuple[list[dict], int]:
    try:
        series = await cli.series([metric], start, end, limit=2000, extra_filters=scope)
    except MetricsError:
        return [], 0
    labels: dict[str, dict[str, int]] = {}
    for s in series:
        for k, v in s.items():
            if k == "__name__":
                continue
            labels.setdefault(k, {})
            labels[k][v] = labels[k].get(v, 0) + 1
    def lit(v: str) -> str:
        return v.replace("\\", "\\\\").replace('"', '\\"')

    out = [{"name": k, "count": len(v), "vals": [(x, f'{metric}{{{k}="{lit(x)}"}}') for x in sorted(v)[:30]],
            "more": max(0, len(v) - 30)} for k, v in sorted(labels.items())]
    return out, len(series)


async def explore(request: web.Request) -> web.Response:
    cfg, page = nodedata.model_or_page(request, "metrics_explore", "Все метрики")
    if page is not None:
        return page
    cli = _client(request)
    if cli is None:
        return _absent(request, "Все метрики", "metrics_explore")
    p = _explore_params(request)
    rng, start, end, step = _range(request)
    step = _step_s(p["step"], step)
    scope = data.metrics_scope(request, "metrics.explore")
    q = public_query(p["q"] or (p["metric"] if p["metric"] else ""))   # people read evi_*; both names work
    names_task = _names(cli, p["search"], scope)
    labels_task = _labels_of(cli, p["metric"], start, end, scope) if p["metric"] else asyncio.sleep(0, ([], 0))
    (names, names_err), (labels, nseries) = await asyncio.gather(names_task, labels_task)
    result: dict[str, Any] = {"svg": None, "rows": [], "error": None, "total": 0, "shown": 0}
    if q:
        try:
            res = await cli.query_range(q, start, end, step, extra_filters=scope)
            # name the lines by all their labels (a free query has no legend template)
            named: dict[str, list] = {}
            with_points = [r for r in res if r["points"]]
            total = len(with_points)
            top = sorted(with_points, key=lambda r: -max(v for _t, v in r["points"]))[:MAX_SERIES]
            for r in top:
                nm = _series_name(r["metric"])
                base, i = nm, 2
                while nm in named:
                    nm, i = f"{base} ({i})", i + 1
                named[nm] = r["points"]
            result.update(svg=_svg(named, unit="", title="Результат запроса", width=900, height=260), total=total,
                          shown=len(named))
            rows = sorted(res, key=lambda r: _series_name(r["metric"]))[:MAX_EXPLORE_SERIES]
            result["rows"] = [{"name": _series_name(r["metric"]),
                               "last": _fmt(r["points"][-1][1], "") if r["points"] else "—",
                               "min": _fmt(min((v for _t, v in r["points"]), default=None), ""),
                               "max": _fmt(max((v for _t, v in r["points"]), default=None), "")} for r in rows]
        except MetricsError as exc:
            result["error"] = str(exc)
    return render.page(
        request, "metrics_explore.html", title="Все метрики", active="metrics_explore", help=HELP_EXPLORE, p=p,
        q=q, names=names, names_err=names_err, labels=labels, nseries=nseries, result=result, rng=rng,
        steps=STEPS, step_s=step, scoped=scope is not None)


def _series_name(metric: dict) -> str:
    name = metric.get("__name__", "")
    rest = ",".join(f'{k}="{v}"' for k, v in sorted(metric.items()) if k != "__name__")
    return f"{name}{{{rest}}}" if rest else (name or "{}")


def _csv_cell(v: Any) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


async def explore_csv(request: web.Request) -> web.Response:
    cli = _client(request)
    if cli is None:
        raise web.HTTPServiceUnavailable(text="платформа метрик не развернута")
    p = _explore_params(request)
    q = p["q"] or p["metric"]
    if not q:
        raise web.HTTPBadRequest(text="нет запроса")
    if request.query.get("step") and request.query["step"] not in STEPS:   # an export never silently changes it
        raise web.HTTPBadRequest(text="шаг: " + ", ".join(STEPS))
    _rng, start, end, step = _range(request, strict=True)
    step = _step_s(p["step"], step)
    try:
        res = await cli.query_range(q, start, end, step, extra_filters=data.metrics_scope(request, "metrics.explore"))
    except MetricsError as exc:
        raise web.HTTPBadRequest(text=str(exc)) from exc
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow([i18n._(h) for h in ("время", "ряд", "значение")])
    n = 0
    for r in res:
        name = _csv_cell(_series_name(r["metric"]))
        for t, v in r["points"]:
            w.writerow([time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t)), name, repr(float(v))])
            n += 1
            if n >= MAX_CSV_POINTS:
                break
        if n >= MAX_CSV_POINTS:
            break
    return web.Response(body=("﻿" + buf.getvalue()).encode("utf-8"), content_type="text/csv", charset="utf-8",
                        headers={"Content-Disposition": 'attachment; filename="tulpar-metrics.csv"'})


access.register("R", "view", "/metrics", "/metrics/nodes/{cluster}/{node}", "/metrics/guests/{cluster}/{vmid}",
                "/metrics/storage", "/metrics/network")
access.register("R", "metrics.explore", "/metrics/explore", "/metrics/explore.csv")
access.SITE_CHECKED.add("/metrics/guests/{cluster}/{vmid}")


def routes() -> list:
    return [web.get("/metrics", overview), web.get("/metrics/nodes/{cluster}/{node}", node),
            web.get("/metrics/guests/{cluster}/{vmid}", guest), web.get("/metrics/storage", storage),
            web.get("/metrics/network", network), web.get("/metrics/explore", explore),
            web.get("/metrics/explore.csv", explore_csv)]
