# SPDX-License-Identifier: BUSL-1.1
"""The other reads of the integration API (spec §6.4): tasks and their logs, alerts, the hardware of the nodes, the
components of the platform, the licence, the updates and the audit journal.

Each object is shown where its privilege holds: a task — at its cluster (a task of no cluster is of the whole
platform), an alert — at its node or cluster (as the console's ``alert_visible``), a node's hardware — at the node's
scopes; the components, the licence, the updates and the journal are of the whole platform («/»). The log of an
automation run is for those who may run automation (as the console's job page). Updates are a closed module: where it is
not installed (the free edition) ``/updates`` answers «не найдено»."""
from __future__ import annotations

import asyncio
import logging
import urllib.parse
from datetime import date
from pathlib import Path
from typing import Any

from aiohttp import web

from tulpar import ext
from tulpar import realms as accounts
from tulpar.jobs import JobManager

from .. import licensing, nodereports, topology
from ..security import rbac
from . import changes, query
from .ops import iso, operation
from .problems import Problem
from .query import Field, Spec

log = logging.getLogger("ozek.api.reads")
LOG_MAX = 1024 * 1024                    # bytes of a task's log per call
ALERTS_MAX = 10_000                      # the newest alerts a list looks through
REPORTS_TTL = 30.0                       # the node reports of a cluster are read again at most this often (s)
AUDIT_LIMIT = 1000
LIST_PARAMS = {"filter": {"type": "string", "maxLength": 1024}, "fields": {"type": "string"},
               "sort": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
               "cursor": {"type": "string"}}
_S, _I, _F, _B, _L = "str", "int", "float", "bool", "list"
JSON = {_S: {"type": ["string", "null"]}, _I: {"type": ["integer", "null"]}, _F: {"type": ["number", "null"]},
        _B: {"type": ["boolean", "null"]}, _L: {"type": "array"}}


def _spec(fields: dict[str, str]) -> Spec:
    return Spec({n: Field(n, t, sortable=t != _L) for n, t in fields.items()})


def _schema(fields: dict[str, str]) -> dict:
    return {"type": "object", "required": ["id"], "properties": {n: JSON[t] for n, t in fields.items()}}


def _list_schema(fields: dict[str, str]) -> dict:
    return {"type": "object", "required": ["items", "count", "next"], "properties": {
        "items": {"type": "array", "items": _schema(fields)}, "count": {"type": "integer"},
        "next": {"type": ["string", "null"]}, "warnings": {"type": "array"}}}


def _state(request: web.Request):
    return request.app["api"]


def _ctx(request: web.Request):
    return request.app["tk"]


async def _in_thread(fn, *args):
    return await asyncio.get_running_loop().run_in_executor(None, fn, *args)


# -- tasks --------------------------------------------------------------------------------------------------------

TASK = {"id": _S, "kind": _S, "title": _S, "state": _S, "progress": _F, "created": _S, "started": _S,
        "finished": _S, "user": _S, "cluster": _S, "error": _S,
        "node": _S, "upid": _S, "object": _S, "operation": _S}     # 1.25.0: an EVI task started through the API
LOG_PRIV = {"cm": "cm.run"}          # as the console's job page: an automation run's log shows what its playbook prints


def task_row(st: dict) -> dict:
    user, cluster = st.get("user"), st.get("cluster")
    return {"id": st["id"], "kind": st.get("kind"), "title": st.get("title"), "state": st.get("status"),
            "progress": st.get("progress"), "created": iso(st.get("created")), "started": iso(st.get("started")),
            "finished": iso(st.get("finished")), "user": user if isinstance(user, str) else None,
            "cluster": cluster if isinstance(cluster, str) else None, "error": st.get("error")}


def task_scopes(row: dict) -> tuple[str, ...]:
    return (f"/cluster/{row['cluster']}",) if row.get("cluster") else ()


def _jobs(request: web.Request) -> JobManager:
    return _state(request).job_manager()


def api_task_visible(call, t: dict) -> bool:
    """An API task: to whom started it, and where ``task.read`` holds at its object's scopes."""
    return t["pkey"] == changes.principal_key(call.principal) or call.grants.allowed("task.read", tuple(t["scopes"]))


async def _api_task(request: web.Request, call, tid: str) -> dict:
    st = _state(request)
    t = await _in_thread(st.tasks.get, tid)
    if t is None or not api_task_visible(call, t):
        raise Problem(404, "not-found", f"задание {tid} не найдено или вне ваших областей")
    ended = await changes.refresh(st, t)
    if ended is not None:
        await st._said([changes.finished_event(ended, st.clock())])
        t = ended
    return t


async def _task(request: web.Request, call) -> dict:
    jid = request.match_info["id"]
    if jid.startswith("t"):
        return changes.task_row(await _api_task(request, call, jid))
    st = await _in_thread(_jobs(request).get, jid)
    row = task_row(st) if st else None
    if row is None or not call.grants.allowed("task.read", task_scopes(row)):
        raise Problem(404, "not-found", f"задание {jid} не найдено или вне ваших областей")
    return row


@operation("GET", "/tasks", id="tasks.list", privilege="task.read", kind="list", summary="Список заданий",
           params=LIST_PARAMS, response=_list_schema(TASK))
async def tasks_list(request: web.Request, call) -> web.Response:
    q = query.parse(_spec(TASK), request.query)
    rows = [task_row(s) for s in await _in_thread(_jobs(request).list, 100_000)]
    rows = [r for r in rows if call.grants.allowed("task.read", task_scopes(r))]
    # the API's own (1.25.0): their state as last seen — the service looks at the running ones every 10 s
    rows += [changes.task_row(t) for t in await _in_thread(_state(request).tasks.recent) if api_task_visible(call, t)]
    return query.respond(request, query.run(q, rows))


@operation("GET", "/tasks/{id}", id="tasks.get", privilege="task.read", kind="object", summary="Одно задание",
           response=_schema(TASK))
async def tasks_get(request: web.Request, call) -> dict:
    return await _task(request, call)


def _int_param(request: web.Request, name: str, default: int) -> int:
    raw = request.query.get(name)
    if raw is None or raw == "":
        return default
    if not raw.isdigit():
        raise Problem(400, "bad-request", f"{name} — целое число не меньше нуля")
    return int(raw)


@operation("GET", "/tasks/{id}/log", id="tasks.log", privilege="task.read", kind="object",
           summary="Журнал задания (текст; до 1 МиБ за вызов, следующий отступ — в X-Tulpar-Next-Offset)",
           params={"offset": {"type": "integer", "minimum": 0},
                   "max_bytes": {"type": "integer", "minimum": 1, "maximum": LOG_MAX}},
           response={"type": "string"}, media="text/plain")
async def tasks_log(request: web.Request, call) -> web.Response:
    if request.match_info["id"].startswith("t"):
        return await _evi_log(request, call)
    row = await _task(request, call)
    priv = LOG_PRIV.get(str(row.get("kind") or ""))
    if priv is not None and not call.grants.allowed(priv, ()):
        raise Problem(403, "forbidden", f"журнал этого задания — для тех, у кого есть право «{rbac.title(priv)}» "
                                        f"({priv})")
    offset = _int_param(request, "offset", 0)
    size = max(1, min(_int_param(request, "max_bytes", LOG_MAX), LOG_MAX))
    path = _jobs(request).root / row["id"] / "log.txt"

    def read() -> bytes:
        try:
            with path.open("rb") as fh:
                fh.seek(offset)
                return fh.read(size)
        except FileNotFoundError:
            return b""

    data = await _in_thread(read)
    return web.Response(body=data, content_type="text/plain", charset="utf-8",
                        headers={"X-Tulpar-Next-Offset": str(offset + len(data)), "Cache-Control": "no-store"})


EVI_LOG_LINES = 5000                     # lines of an EVI task's log per call


async def _evi_log(request: web.Request, call) -> web.Response:
    """The log of an API task, from EVI: ``offset`` counts lines here (the next one in ``X-Tulpar-Next-Offset``)."""
    t = await _api_task(request, call, request.match_info["id"])
    offset = _int_param(request, "offset", 0)
    want = max(1, min(_int_param(request, "max_bytes", LOG_MAX), LOG_MAX))
    from ..guests.core import Refused
    from ..pve import PveApiError
    try:
        api = _state(request).guest_env().client(t["cluster"])
        lines = await api.get(f"/nodes/{t['node']}/tasks/{urllib.parse.quote(t['upid'], safe='')}/log",
                              start=offset, limit=EVI_LOG_LINES) or []
    except (PveApiError, Refused) as exc:
        raise Problem(503, "evi-unavailable", f"журнал задачи EVI не прочитан: {exc}") from None
    out, size, n = [], 0, offset
    for ln in lines:
        text = str(ln.get("t", "")) if isinstance(ln, dict) else str(ln)
        cost = len(text.encode()) + 1
        if out and size + cost > want:
            break
        out.append(text)
        size += cost
        n += 1
    body = "".join(x + "\n" for x in out)
    return web.Response(text=body, content_type="text/plain", charset="utf-8",
                        headers={"X-Tulpar-Next-Offset": str(n), "Cache-Control": "no-store"})


@operation("POST", "/tasks/{id}/cancel", id="tasks.cancel", privilege="task.read", kind="object", change=True,
           summary="Отменить задание EVI, начатое через API (тот, кто начал, или у кого есть право его операции)",
           response={"type": "object"})
async def tasks_cancel(request: web.Request, call) -> dict:
    tid = request.match_info["id"]
    request["audit_object"] = f"task/{tid}"
    if not tid.startswith("t"):
        # 1.26.0: a platform job (a component's run, a check, a deployment) — of any process: its own stops it
        row = await _task(request, call)                   # 404 for what the caller may not see
        if not call.grants.allowed("jobs.cancel", ("/",)):
            raise Problem(403, "forbidden", f"Недостаточно прав: «{rbac.title('jobs.cancel')}» (jobs.cancel) на «/» — "
                                            "задания платформы отменяет администратор всей площадки")
        if not await _in_thread(_jobs(request).cancel, tid):
            raise Problem(409, "conflict", f"задание {tid} уже завершено")
        return {"message": "Отмена запрошена — задание остановится после текущего шага.", "task": row}
    st = _state(request)
    t = await _api_task(request, call, tid)
    if t.get("finished") is not None:
        raise Problem(409, "conflict", f"задание {tid} уже завершено ({t.get('state')})")
    own = t["pkey"] == changes.principal_key(call.principal)
    if not own and not call.grants.allowed(t["privilege"], tuple(t["scopes"])):
        raise Problem(403, "forbidden", f"отменить задание может тот, кто его начал, или у кого есть право "
                                        f"«{rbac.title(t['privilege'])}» ({t['privilege']}) на его объект")
    from ..guests.core import Refused, Run
    run = Run(st.guest_env(), changes.caller_of(call))
    await _in_thread(st.tasks.mark_cancel, tid)
    try:
        await run.call(t["cluster"], "task.stop", t["obj"], "DELETE",
                       f"/nodes/{t['node']}/tasks/{urllib.parse.quote(t['upid'], safe='')}")
    except Refused as exc:
        raise Problem(exc.status, exc.code, exc.detail) from None
    return {"message": "отмена задания отправлена в EVI", "task": changes.task_row(t)}


# -- alerts -------------------------------------------------------------------------------------------------------

ALERT = {"id": _I, "rule": _S, "key": _S, "severity": _S, "state": _S, "title": _S, "message": _S, "first": _S,
         "last": _S, "resolved": _S, "acked_by": _S, "acked": _S, "ack_comment": _S, "node": _S, "cluster": _S}
ALERT_STATES = ("firing", "resolved")


def alert_place(a: dict, cfg: dict | None) -> tuple[str | None, str | None, tuple[str, ...]]:
    """(node, cluster, scopes) of an alert, as the console's ``alert_visible``: a pool's (``pool:<cluster>:<pool>:…``)
    is of the cluster and of the pool; the quorum, Ceph and collector of a cluster (``cluster@<name>``…) and its shared
    storages (``storage:<cluster>/<storage>``) are of that cluster; one that names nodes is of those nodes; the others
    (Ceph, the quorum, the platform) are of the whole site."""
    cfg = cfg or {}
    key = str(a.get("key") or "")
    names = set(topology.cluster_names(cfg)) if cfg else set()
    if key.startswith("pool:"):
        parts = key.split(":")
        if len(parts) == 4 and parts[1] in names:
            return None, parts[1], rbac.scopes_of(parts[1], None, parts[2])
        return None, None, ()
    head, at, other = key.partition("@")
    if at and head in ("cluster", "ceph", "collector") and other in names:
        return None, other, (f"/cluster/{other}",)
    if key.startswith("storage:") and "/" in key:
        other = key.removeprefix("storage:").split("/", 1)[0]
        if other in names:
            return None, other, (f"/cluster/{other}",)
    nm = topology.node_map(cfg) if cfg else {}
    nodes = [x for x in key.replace("@", ":").split(":") if x in nm]
    if not nodes:
        return None, None, ()
    scopes: list[str] = []
    for n in nodes:
        scopes += [s for s in rbac.scopes_of(nm[n].get("cluster"), nm[n].get("site"), node=n) if s not in scopes]
    return nodes[0], nm[nodes[0]].get("cluster"), tuple(scopes)


def alert_row(a: dict, cfg: dict | None) -> tuple[dict, tuple[str, ...]]:
    node, cluster, scopes = alert_place(a, cfg)
    return {"id": a["id"], "rule": a.get("rule"), "key": a.get("key"), "severity": a.get("severity"),
            "state": a.get("state"), "title": a.get("title"), "message": a.get("message"),
            "first": iso(a.get("first_ts")), "last": iso(a.get("last_ts")), "resolved": iso(a.get("resolved_ts")),
            "acked_by": a.get("acked_by"), "acked": iso(a.get("acked_ts")), "ack_comment": a.get("ack_comment"),
            "node": node, "cluster": cluster}, scopes


def _store(request: web.Request):
    store = _ctx(request).store
    if store is None:
        raise Problem(503, "monitor-unavailable", "хранилище мониторинга недоступно")
    return store


async def _from_store(fn, *args):
    try:
        return await _in_thread(fn, *args)
    except Exception:  # noqa: BLE001 - the store's own words stay in the service's log
        log.exception("API: the monitoring store")
        raise Problem(503, "monitor-unavailable", "хранилище мониторинга не прочитано") from None


@operation("GET", "/alerts", id="alerts.list", privilege="alert.read", kind="list", summary="Список оповещений",
           params={**LIST_PARAMS, "state": {"type": "string", "enum": list(ALERT_STATES)}},
           response=_list_schema(ALERT))
async def alerts_list(request: web.Request, call) -> web.Response:
    params = dict(request.query)
    state = params.pop("state", None)
    if state is not None:
        if state not in ALERT_STATES:
            raise Problem(400, "bad-filter", "state — firing или resolved")
        params["filter"] = f"state=={state}" + (f",{params['filter']}" if params.get("filter") else "")
    q = query.parse(_spec(ALERT), params)
    store = _store(request)
    raw = await _from_store(lambda: store.alerts_history(0, None, limit=ALERTS_MAX))
    cfg = _state(request).model()
    rows = []
    for a in raw:
        row, scopes = alert_row(a, cfg)
        if call.grants.allowed("alert.read", scopes):
            rows.append(row)
    return query.respond(request, query.run(q, rows))


@operation("GET", "/alerts/{id}", id="alerts.get", privilege="alert.read", kind="object", summary="Одно оповещение",
           response=_schema(ALERT))
async def alerts_get(request: web.Request, call) -> dict:
    aid = request.match_info["id"]
    store = _store(request)
    a = await _from_store(store.alert, aid) if aid.isdigit() else None
    if a is not None:
        row, scopes = alert_row(a, _state(request).model())
        if call.grants.allowed("alert.read", scopes):
            return row
    raise Problem(404, "not-found", f"оповещение {aid} не найдено или вне ваших областей")


# -- hardware -----------------------------------------------------------------------------------------------------

HARDWARE = {"id": _S, "cluster": _S, "site": _S, "ip": _S, "controller": _B, "fresh": _S, "collected": _S,
            "age_s": _I, "reported": _B, "reports_ok": _B, "reports_error": _S, "cpu_model": _S, "sockets": _I,
            "cores": _I, "threads": _I, "memory_bytes": _I, "numa_nodes": _I, "kernel": _S, "iqn": _S, "hostnqn": _S,
            "missing": _L, "firmware": _L, "fc": _L, "nics": _L,
            # 1.52.0: the server's maker and model (DMI of the node's report)
            "system_vendor": _S, "system_product": _S, "system_version": _S, "system_family": _S, "system_sku": _S,
            "board_vendor": _S, "board": _S, "chassis_type": _I}
SYSTEM_FIELDS = {"system_vendor": "vendor", "system_product": "product", "system_version": "version",
                 "system_family": "family", "system_sku": "sku", "board_vendor": "board_vendor", "board": "board",
                 "chassis_type": "chassis_type"}


class NodeReports:
    """The node reports of the clusters (``ozek.nodereports.Source.cluster``: local files or SSH to the cluster's
    head), each cluster read at most every ``ttl`` seconds whoever asks: the nodes write them every two minutes."""

    def __init__(self, ctx, *, clock, ttl: float = REPORTS_TTL):
        self.ctx, self.clock, self.ttl = ctx, clock, ttl
        self._held: dict[str, tuple[float, dict]] = {}
        self._lock = asyncio.Lock()

    async def clusters(self, cfg: dict, names: list[str], *, fresh: bool = False) -> dict[str, dict]:
        """``fresh`` (1.39.0: the console's pages, which read them anew at each view as before) — read now."""
        async with self._lock:
            now = self.clock()
            todo = [n for n in names if fresh or n not in self._held or now - self._held[n][0] >= self.ttl]
            if todo:
                src = self.ctx.nodereports
                got = await asyncio.gather(*(_in_thread(src.cluster, cfg, n) for n in todo))
                for n, res in zip(todo, got, strict=True):
                    self._held[n] = (now, res)
            return {n: self._held[n][1] for n in names}


def _reports(request: web.Request) -> NodeReports:
    st = _state(request)
    rep = getattr(st, "reports", None)
    if rep is None:
        rep = st.reports = NodeReports(_ctx(request), clock=st.clock)
    return rep


NIC_FIELDS = ("name", "driver", "firmware", "mac", "speed_mbps", "link", "rings_low")


def hardware_row(cfg: dict, node: str, entry: dict, now: float, res: dict | None = None) -> dict:
    """One node's hardware: what the console's «Оборудование» lists and a CMDB keeps (``res``: the cluster's read)."""
    n = topology.node_map(cfg).get(node) or {}
    view = nodereports.hardware_view(entry.get("hardware"), entry.get("san"))
    hw = view or {}
    fr = nodereports.freshness(entry, "hardware", now)
    cpu, mem = hw.get("cpu") or {}, hw.get("memory") or {}
    res = res or {}
    return {"id": node, "cluster": n.get("cluster"), "site": n.get("site"), "ip": n.get("ip"),
            "controller": node == cfg.get("controller"), "fresh": fr["state"], "collected": iso(fr["collected"]),
            "age_s": fr["age_s"], "reported": view is not None, "reports_ok": bool(res.get("ok", True)),
            "reports_error": res.get("error"), "cpu_model": cpu.get("model"), "sockets": cpu.get("sockets"),
            "cores": cpu.get("cores"), "threads": cpu.get("threads"), "memory_bytes": mem.get("total_bytes"),
            "numa_nodes": len(hw["numa"]) if hw.get("numa") else None, "kernel": hw.get("kernel"),
            "iqn": hw.get("iqn"), "hostnqn": hw.get("hostnqn"),
            "missing": hw.get("missing") or [], "firmware": hw.get("firmware") or [],
            "fc": [{k: p.get(k) for k in ("host", "wwpn", "wwnn", "online", "state", "speed")}
                   for p in hw.get("fc") or []],
            "nics": [{k: x.get(k) for k in NIC_FIELDS} for x in hw.get("nics") or []],
            **{k: (hw.get("system") or {}).get(v) for k, v in SYSTEM_FIELDS.items()}}


def _node_scopes(cfg: dict, node: str) -> tuple[str, ...]:
    n = topology.node_map(cfg).get(node) or {}
    return rbac.scopes_of(n.get("cluster"), n.get("site"), node=node)


async def _hardware(request: web.Request, call, only: str | None = None) -> tuple[list[dict], list[str]]:
    st = _state(request)
    cfg = st.model()
    if not cfg:
        return [], ["нет модели площадки (seed)"]
    nm = topology.node_map(cfg)
    nodes = [n for n in sorted(nm) if (only is None or n == only)
             and call.grants.allowed("hardware.read", _node_scopes(cfg, n))]
    names = sorted({nm[n].get("cluster") for n in nodes if nm[n].get("cluster")})
    reps = await _reports(request).clusters(cfg, names)
    now = st.clock()
    rows = [hardware_row(cfg, n, ((reps.get(nm[n].get("cluster")) or {}).get("nodes") or {}).get(n) or {}, now,
                         reps.get(nm[n].get("cluster")))
            for n in nodes]
    warnings = [f"кластер «{c}»: {r.get('error')}" for c, r in sorted(reps.items()) if r.get("error")]
    return rows, warnings


NODE_REPORTS = {"type": "object", "required": ["cluster", "ok", "nodes"], "properties": {
    "cluster": {"type": "string"}, "source": {"type": ["string", "null"]}, "ok": {"type": "boolean"},
    "error": {"type": ["string", "null"]}, "host": {"type": ["string", "null"]},
    "fetched": {"type": ["number", "null"]}, "fallback": {"type": "boolean"}, "nodes": {"type": "object"}}}


@operation("GET", "/clusters/{cluster}/node-reports", id="clusters.node_reports", privilege="view", kind="object",
           summary="Отчёты узлов кластера: оборудование, СХД, оптимизация, фабрика, HostStore — по узлам, которые вам "
                   "видны", response=NODE_REPORTS, params={"fresh": {"type": "boolean"}})
async def node_reports(request: web.Request, call) -> dict:
    """1.39.0: what the console's pages of nodes read — the cluster's node reports as the nodes wrote them, only the
    nodes where the caller holds «view» (as the pages showed them); none of them — 404, as a cluster that is not.
    Read at most every :data:`REPORTS_TTL` seconds whoever asks; ``fresh=true`` — now (the console's pages)."""
    st = _state(request)
    cfg = st.model() or {}
    cluster = request.match_info["cluster"]
    nodes = (topology.cluster(cfg, cluster) or {}).get("nodes") or [] if cfg else []
    seen = [n for n in nodes if call.grants.allowed("view", _node_scopes(cfg, n))]
    if not seen:
        raise Problem(404, "not-found", f"кластер «{cluster}» не найден или вне ваших областей")
    fresh = str(request.query.get("fresh", "")).lower() in ("1", "true", "yes")
    res = (await _reports(request).clusters(cfg, [cluster], fresh=fresh))[cluster]
    return dict(res, cluster=cluster, nodes={n: e for n, e in (res.get("nodes") or {}).items() if n in seen})


@operation("GET", "/hardware", id="hardware.list", privilege="hardware.read", kind="list",
           summary="Оборудование узлов: процессоры, память, замечания, порты FC, IQN и hostnqn", params=LIST_PARAMS,
           response=_list_schema(HARDWARE))
async def hardware_list(request: web.Request, call) -> web.Response:
    q = query.parse(_spec(HARDWARE), request.query)
    rows, warnings = await _hardware(request, call)
    body = query.run(q, rows)
    body["warnings"] = warnings
    return query.respond(request, body)


@operation("GET", "/hardware/{node}", id="hardware.get", privilege="hardware.read", kind="object",
           summary="Оборудование одного узла", response=_schema(HARDWARE))
async def hardware_get(request: web.Request, call) -> dict:
    node = request.match_info["node"]
    rows, _w = await _hardware(request, call, only=node)
    if not rows:
        raise Problem(404, "not-found", f"узел {node} не найден или вне ваших областей")
    return rows[0]


# -- components ---------------------------------------------------------------------------------------------------

COMPONENT = {"id": _S, "name": _S, "title": _S, "state": _S, "health": _S}


def _components(ctx, cfg: dict | None, store) -> list[dict]:
    from tulpar.lifecycle import COMPONENTS, ORDER, Lifecycle

    from ..web import data
    states = Lifecycle(ctx.seed_path, state_dir=ctx.state_dir).states()
    checks, alerts = ({}, []) if store is None else (store.last_checks() or {}, store.alerts_active() or [])
    out = []
    for name in ORDER:
        if name not in COMPONENTS or name not in states:
            continue
        state = (states[name] or {}).get("state") or "disabled"
        if name == "cluster" and cfg is not None:
            state = "enabled" if cfg["components"]["cluster"]["enabled"] else "single-node"
        out.append({"id": name, "name": name, "title": COMPONENTS[name]["title"], "state": state,
                    "health": data.component_health(name, state, checks, alerts)})
    return out


@operation("GET", "/components", id="components.list", privilege="component.read", kind="global",
           summary="Компоненты платформы, их состояние и здоровье", params=LIST_PARAMS,
           response=_list_schema(COMPONENT))
async def components_list(request: web.Request, call) -> web.Response:
    q = query.parse(_spec(COMPONENT), request.query)
    ctx = _ctx(request)
    rows = await _in_thread(_components, ctx, _state(request).model(), ctx.store)
    return query.respond(request, query.run(q, rows))


# -- licence ------------------------------------------------------------------------------------------------------

LICENCE_STATES = {"действует": "active", "отозвана": "revoked", "ещё не начался": "pending", "истёк": "expired"}
LICENCE_FIELDS = ("id", "customer", "type", "sockets", "not_before", "not_after")


def _licensing(request: web.Request) -> licensing.Licensing:
    st = _state(request)
    lic = getattr(st, "licensing", None)
    if lic is None:
        lic = st.licensing = licensing.Licensing(_ctx(request).state_dir)
    return lic


@operation("GET", "/licence", id="licence.get", privilege="licence.read", kind="global",
           summary="Лицензия: режим, сроки, сокеты и лицензии площадки — без текстов ключей",
           response={"type": "object", "properties": {
               "mode": {"type": "string"}, "days_left": {"type": ["integer", "null"]},
               "ends": {"type": ["string", "null"]}, "sockets_used": {"type": "integer"},
               "sockets_licensed": {"type": "integer"}, "mark": {"type": ["string", "null"]},
               "reason": {"type": "string"}, "licences": {"type": "array"}}})
async def licence_get(request: web.Request, call) -> dict:
    lic = _licensing(request)
    try:
        st = await _in_thread(lic.status)
    except licensing.LicenceError as exc:
        st = licensing.Status("unknown", date.today(), 0, 0, reason=str(exc))
    return {"mode": st.mode, "days_left": st.days_left, "ends": st.ends and st.ends.isoformat(),
            "sockets_used": st.sockets_used, "sockets_licensed": st.sockets_licensed, "mark": st.mark,
            "reason": st.reason,
            "licences": [{**{k: x.get(k) for k in LICENCE_FIELDS},
                          "state": LICENCE_STATES.get(str(x.get("state")), "unknown")} for x in st.licences]}


# -- updates ------------------------------------------------------------------------------------------------------

def _updates_modules() -> tuple[Any, Any]:
    store, rolling = ext.module("ozek.updates.store"), ext.module("ozek.updates.rolling")
    if store is None or rolling is None:
        raise Problem(404, "not-found", "обновления — функция коммерческой редакции: в этой установке её нет")
    return store, rolling


def _updates(sd: Path, store_mod, rolling) -> tuple[list[dict], dict | None]:
    releases = [{k: r.get(k) for k in ("release", "channel", "date", "error")}
                for r in store_mod.Mirror(sd).releases()]
    brief = rolling.brief(sd)
    if brief is not None:
        run = {**brief, "since": iso(brief.get("since"))}
    else:
        last = rolling.load(sd)
        run = {"release": last.get("release"), "state": last.get("state")} if last else None
    return releases, run


@operation("GET", "/updates", id="updates.get", privilege="updates.read", kind="global",
           summary="Обновления: выпуски узлов, выпуски в зеркале площадки, ход обновления",
           response={"type": "object", "properties": {"nodes": {"type": "array"}, "releases": {"type": "array"},
                                                      "run": {"type": ["object", "null"]},
                                                      "warnings": {"type": "array"}}})
async def updates_get(request: web.Request, call) -> dict:
    store_mod, rolling = _updates_modules()
    st = _state(request)
    cfg = st.model() or {}
    nm = topology.node_map(cfg) if cfg else {}
    names = topology.cluster_names(cfg) if cfg else []
    reps = await _reports(request).clusters(cfg, names) if names else {}
    nodes = []
    for n in sorted(nm):
        e = ((reps.get(nm[n].get("cluster")) or {}).get("nodes") or {}).get(n) or {}
        integ = e.get("integrity") if isinstance(e.get("integrity"), dict) else {}
        nodes.append({"node": n, "cluster": nm[n].get("cluster"), "release": integ.get("release"),
                      "build": integ.get("build")})
    releases, run = await _in_thread(_updates, _ctx(request).state_dir, store_mod, rolling)
    return {"nodes": nodes, "releases": releases, "run": run,
            "warnings": [f"кластер «{c}»: {r.get('error')}" for c, r in sorted(reps.items()) if r.get("error")]}


# -- audit --------------------------------------------------------------------------------------------------------

@operation("GET", "/audit", id="audit.list", privilege="audit.read", kind="global",
           summary="Журнал аудита: записи как записаны, новые первыми",
           params={"since": {"type": "string"}, "until": {"type": "string"}, "user": {"type": "string"},
                   "type": {"type": "string"}, "action": {"type": "string"}, "result": {"type": "string"},
                   "cat": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": AUDIT_LIMIT}},
           response={"type": "object", "properties": {"items": {"type": "array"}, "count": {"type": "integer"}}})
async def audit_list(request: web.Request, call) -> dict:
    p = request.query
    raw = p.get("limit") or "100"
    if not raw.isdigit() or not 1 <= int(raw) <= AUDIT_LIMIT:
        raise Problem(400, "bad-limit", f"limit — от 1 до {AUDIT_LIMIT}")
    until = p.get("until") or None
    if until and len(until) == 10:
        until += "T23:59:59.999Z"                  # a day: the whole day
    alog = _state(request).security.audit_log()
    try:
        recs = await _in_thread(lambda: alog.query(
            since=p.get("since") or None, until=until, user=accounts.canonical(p["user"]) if p.get("user") else None,
            action=p.get("action") or None, result=p.get("result") or None, cat=p.get("cat") or None,
            type_=p.get("type") or None, limit=int(raw)))
    except OSError as exc:
        raise Problem(503, "audit-unavailable", f"журнал аудита не прочитан: {exc}") from exc
    return {"items": recs, "count": len(recs), "next": None}
