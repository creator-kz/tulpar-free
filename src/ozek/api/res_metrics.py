# SPDX-License-Identifier: BUSL-1.1
"""Metrics of the integration API (spec §6.4, the owner's decision of 01.12.2026: Prometheus/OpenMetrics; Zabbix
reads the same text with its HTTP agent).

``GET /metrics`` gives the inventory as numbers — nodes, guests (templates left out), storages, clusters, the alerts
firing and the inventory's age — in the Prometheus text format 0.0.4, or in OpenMetrics 1.0 when ``Accept`` asks
for it; each object only where ``metrics.read`` holds at its scopes. The help lines are English, as the families of
every exporter.

``GET /metrics/query`` and ``/metrics/query_range`` ask the site's TSDB (MetricsQL), in the clusters and sites where
the caller holds ``metrics.explore`` — as the console's explorer — and answer as the Prometheus HTTP API does."""
from __future__ import annotations

import asyncio
import math
import re
from datetime import datetime

from aiohttp import web

from ..web import data
from . import res_inventory
from .ops import operation
from .problems import Problem
from .res_reads import alert_place

PROMETHEUS = "text/plain; version=0.0.4; charset=utf-8"
OPENMETRICS = "application/openmetrics-text; version=1.0.0; charset=utf-8"
STEP_MIN = 15.0
POINTS_MAX = 11_000
SEVERITIES = ("critical", "warning", "info")

# family → (type, help); a counter's samples end in _total
FAMILIES: dict[str, tuple[str, str]] = {
    "tulpar_node_up": ("gauge", "Whether the node is online (1) or not (0)."),
    "tulpar_node_cpus": ("gauge", "Logical CPUs of the node."),
    "tulpar_node_cpu_ratio": ("gauge", "CPU load of the node, 0 to 1."),
    "tulpar_node_memory_used_bytes": ("gauge", "Memory used on the node."),
    "tulpar_node_memory_total_bytes": ("gauge", "Memory of the node."),
    "tulpar_node_uptime_seconds": ("gauge", "Time since the node started."),
    "tulpar_guest_up": ("gauge", "Whether the guest runs (1) or not (0)."),
    "tulpar_guest_cpus": ("gauge", "Virtual CPUs of the guest."),
    "tulpar_guest_cpu_ratio": ("gauge", "CPU load of the guest, 0 to 1 of its CPUs."),
    "tulpar_guest_memory_used_bytes": ("gauge", "Memory the guest uses."),
    "tulpar_guest_memory_max_bytes": ("gauge", "Memory given to the guest."),
    "tulpar_guest_disk_max_bytes": ("gauge", "Size of the guest's disks."),
    "tulpar_guest_network_receive_bytes": ("counter", "Bytes the guest received."),
    "tulpar_guest_network_transmit_bytes": ("counter", "Bytes the guest sent."),
    "tulpar_guest_disk_read_bytes": ("counter", "Bytes the guest read from its disks."),
    "tulpar_guest_disk_written_bytes": ("counter", "Bytes the guest wrote to its disks."),
    "tulpar_guest_uptime_seconds": ("gauge", "Time since the guest started."),
    "tulpar_storage_up": ("gauge", "Whether the storage is available on the node (1) or not (0)."),
    "tulpar_storage_used_bytes": ("gauge", "Bytes used on the storage."),
    "tulpar_storage_size_bytes": ("gauge", "Size of the storage."),
    "tulpar_cluster_quorate": ("gauge", "Whether the cluster has quorum (1) or not (0)."),
    "tulpar_cluster_nodes": ("gauge", "Nodes of the cluster by state."),
    "tulpar_alerts_firing": ("gauge", "Alerts firing by severity."),
    "tulpar_inventory_age_seconds": ("gauge", "Age of the inventory the numbers come from."),
}
NODE = (("tulpar_node_up", None), ("tulpar_node_cpus", "cpus"), ("tulpar_node_cpu_ratio", "cpu"),
        ("tulpar_node_memory_used_bytes", "mem_used"), ("tulpar_node_memory_total_bytes", "mem_total"),
        ("tulpar_node_uptime_seconds", "uptime"))
GUEST = (("tulpar_guest_up", None), ("tulpar_guest_cpus", "cpus"), ("tulpar_guest_cpu_ratio", "cpu"),
         ("tulpar_guest_memory_used_bytes", "mem_used"), ("tulpar_guest_memory_max_bytes", "mem_max"),
         ("tulpar_guest_disk_max_bytes", "disk_max"), ("tulpar_guest_network_receive_bytes", "netin"),
         ("tulpar_guest_network_transmit_bytes", "netout"), ("tulpar_guest_disk_read_bytes", "diskread"),
         ("tulpar_guest_disk_written_bytes", "diskwrite"), ("tulpar_guest_uptime_seconds", "uptime"))
STORAGE = (("tulpar_storage_up", None), ("tulpar_storage_used_bytes", "used"), ("tulpar_storage_size_bytes", "total"))


def esc(v) -> str:
    return str("" if v is None else v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def labels(pairs: tuple) -> str:
    return "{" + ",".join(f'{k}="{esc(v)}"' for k, v in pairs) + "}"


def num(v) -> str | None:
    if v is None:
        return None
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, int):
        return str(v)
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if math.isnan(f):
        return "NaN"
    if f.is_integer() and abs(f) < 1e15:
        return str(int(f))
    return repr(f)


class Exposition:
    """Samples gathered per family, written in family order."""

    def __init__(self):
        self.samples: dict[str, list[str]] = {f: [] for f in FAMILIES}

    def add(self, family: str, lab: str, value) -> None:
        v = num(value)
        if v is None:
            return
        name = family + "_total" if FAMILIES[family][0] == "counter" else family
        self.samples[family].append(f"{name}{lab} {v}")

    def text(self, openmetrics: bool) -> str:
        out: list[str] = []
        for fam, (kind, help_) in FAMILIES.items():
            head = fam if openmetrics or kind != "counter" else fam + "_total"
            out.append(f"# HELP {head} {help_}")
            out.append(f"# TYPE {head} {kind}")
            out += self.samples[fam]
        if openmetrics:
            out.append("# EOF")
        return "\n".join(out) + "\n"


def _allowed(call, kind: str, row: dict, inv) -> bool:
    return call.grants.allowed("metrics.read", res_inventory.scopes(kind, row, inv))


def build(call, inv, alerts: list[dict], cfg: dict | None) -> Exposition:
    x = Exposition()
    everything = call.grants.allowed("metrics.read", ("/",))
    for r in inv.rows("node"):
        if r.get("stale") or not (everything or _allowed(call, "node", r, inv)):
            continue
        lab = labels((("cluster", r["cluster"]), ("site", r.get("site")), ("node", r["id"])))
        for fam, key in NODE:
            x.add(fam, lab, (r.get("status") == "online") if key is None else r.get(key))
    for kind, typ in (("vm", "vm"), ("container", "container")):
        for r in inv.rows(kind):
            if r.get("template") or r.get("stale") or not (everything or _allowed(call, kind, r, inv)):
                continue
            lab = labels((("cluster", r["cluster"]), ("site", r.get("site")), ("node", r.get("node")),
                          ("vmid", r.get("vmid")), ("name", r.get("name")), ("type", typ), ("pool", r.get("pool"))))
            for fam, key in GUEST:
                x.add(fam, lab, (r.get("status") == "running") if key is None else r.get(key))
    for r in inv.rows("storage"):
        if r.get("stale") or not (everything or _allowed(call, "storage", r, inv)):
            continue
        lab = labels((("cluster", r["cluster"]), ("node", r.get("node")), ("storage", r.get("storage")),
                      ("shared", "true" if r.get("shared") else "false")))
        for fam, key in STORAGE:
            x.add(fam, lab, (r.get("status") in ("available", "active")) if key is None else r.get(key))
    for r in inv.rows("cluster"):
        if not (everything or _allowed(call, "cluster", r, inv)):
            continue
        if r.get("quorate") is not None:
            x.add("tulpar_cluster_quorate", labels((("cluster", r["id"]),)), bool(r["quorate"]))
        states: dict[str, int] = {"online": 0, "offline": 0, "unknown": 0}
        for n in inv.rows("node"):
            if n["cluster"] == r["id"]:
                st = n.get("status") if not n.get("stale") else "unknown"
                states[st if st in states else "unknown"] += 1
        for st, n in states.items():
            x.add("tulpar_cluster_nodes", labels((("cluster", r["id"]), ("state", st))), n)
    counts = dict.fromkeys(SEVERITIES, 0)
    for a in alerts:
        _node, _cluster, scopes = alert_place(a, cfg)
        if everything or call.grants.allowed("metrics.read", scopes):
            sev = a.get("severity") if a.get("severity") in counts else "warning"
            counts[sev] += 1
    for sev, n in counts.items():
        x.add("tulpar_alerts_firing", labels((("severity", sev),)), n)
    x.add("tulpar_inventory_age_seconds", "", round(inv.age(), 3))
    return x


@operation("GET", "/metrics", id="metrics.scrape", privilege="metrics.read", kind="list",
           summary="Метрики узлов, ВМ, хранилищ и кластеров (Prometheus 0.0.4; OpenMetrics 1.0 по Accept)",
           response={"type": "string"}, media="text/plain")
async def metrics_scrape(request: web.Request, call) -> web.Response:
    st = request.app["api"]
    inv = await st.inventory.fresh()
    store = request.app["tk"].store
    alerts: list[dict] = []
    if store is not None:
        try:
            alerts = await asyncio.get_running_loop().run_in_executor(None, store.alerts_active)
        except Exception:  # noqa: BLE001 - the numbers of the inventory without the alerts' count
            alerts = []
    om = "application/openmetrics-text" in request.headers.get("Accept", "")
    text = build(call, inv, alerts, st.model()).text(om)
    return web.Response(body=text.encode(), headers={"Content-Type": OPENMETRICS if om else PROMETHEUS})


# -- the history ------------------------------------------------------------------------------------------------------

def explore_filters(call) -> list[str] | None:
    """The caller's clusters and sites holding ``metrics.explore`` as series selectors (None: «/», everything); a
    narrower scope (a node, a VM, a folder, a tag) gives no series of the TSDB."""
    from ..metrics.client import scope_filters
    if call.grants.allowed("metrics.explore", ("/",)):
        return None
    by = call.grants.by_scope
    clusters = [s.split("/")[2] for s, privs in by.items() if re.fullmatch(r"/cluster/[^/]+", s)
                and "metrics.explore" in privs]
    sites = [s.split("/")[2] for s, privs in by.items() if re.fullmatch(r"/site/[^/]+", s)
             and "metrics.explore" in privs]
    return scope_filters(clusters, sites)


def _moment(raw: str | None, name: str, default: float) -> float:
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        raise Problem(400, "bad-request", f"{name} — время Unix или RFC 3339") from None


def _duration(raw: str | None) -> float:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd]?)", str(raw or "").strip())
    if not m:
        raise Problem(400, "bad-request", "step — число секунд или 30s, 5m, 1h")
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _value(v) -> str:
    return num(v) if v is not None else "NaN"


async def _ask(request: web.Request, method: str, *args, **kw):
    from ..metrics.client import MetricsError
    try:
        cli = data.metrics(request)
    except Exception:  # noqa: BLE001 - a broken secret store: the TSDB is unreachable for the API
        cli = None
    if cli is None:
        raise Problem(503, "metrics-unavailable", "хранилище метрик площадки не развёрнуто")
    try:
        return await getattr(cli, method)(*args, **kw)
    except MetricsError as exc:
        if exc.status == 400:
            raise Problem(400, "bad-request", str(exc)) from None
        raise Problem(503, "metrics-unavailable", str(exc)) from None


def _query(request: web.Request) -> str:
    q = request.query.get("query", "")
    if not q.strip():
        raise Problem(400, "bad-request", "нужен запрос query (MetricsQL)")
    return q


@operation("GET", "/metrics/query", id="metrics.query", privilege="metrics.explore", kind="list",
           summary="Запрос MetricsQL на момент (ответ — как у Prometheus HTTP API)",
           params={"query": {"type": "string"}, "time": {"type": "string"}},
           response={"type": "object", "properties": {"status": {"type": "string"}, "data": {"type": "object"}}})
async def metrics_query(request: web.Request, call) -> dict:
    q = _query(request)
    at = _moment(request.query.get("time"), "time", request.app["api"].clock())
    res = await _ask(request, "query", q, at=at, extra_filters=explore_filters(call))
    return {"status": "success", "data": {"resultType": "vector", "result": [
        {"metric": r["metric"], "value": [int(at), _value(r["value"])]} for r in res]}}


@operation("GET", "/metrics/query_range", id="metrics.query_range", privilege="metrics.explore", kind="list",
           summary="Запрос MetricsQL за период (шаг от 15 с, не больше 11 000 точек)",
           params={"query": {"type": "string"}, "start": {"type": "string"}, "end": {"type": "string"},
                   "step": {"type": "string"}},
           response={"type": "object", "properties": {"status": {"type": "string"}, "data": {"type": "object"}}})
async def metrics_query_range(request: web.Request, call) -> dict:
    q = _query(request)
    now = request.app["api"].clock()
    end = _moment(request.query.get("end"), "end", now)
    start = _moment(request.query.get("start"), "start", end - 3600)
    step = _duration(request.query.get("step") or "60s")
    if step < STEP_MIN:
        raise Problem(400, "bad-request", f"step — не меньше {int(STEP_MIN)} с")
    if end <= start:
        raise Problem(400, "bad-request", "end — позже start")
    if (end - start) / step > POINTS_MAX:
        raise Problem(400, "bad-request", f"не больше {POINTS_MAX} точек: увеличьте step или сократите период")
    res = await _ask(request, "query_range", q, start, end, step, extra_filters=explore_filters(call))
    return {"status": "success", "data": {"resultType": "matrix", "result": [
        {"metric": r["metric"], "values": [[int(t), _value(v)] for t, v in r["points"]]} for r in res]}}
