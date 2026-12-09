# SPDX-License-Identifier: BUSL-1.1
"""EVI's tasks through the integration API (1.38.0, docs/STAGE38.md §2; ``ozek.manage.evitasks``): a cluster's tasks as
the console's «Задачи» lists them, one task with its object and log. A task started through the API stays readable to
whoever may read the API's record of it (its starter, ``task.read`` at its object's scopes then) — its guest may be
gone since."""
from __future__ import annotations

import asyncio
import urllib.parse

from aiohttp import web

from ..manage import evitasks
from . import changes, problems
from .ops import operation
from .problems import Problem
from .res_guest_reads import limit_of
from .res_guests import flag
from .res_reads import api_task_visible

SUMMARY = {"list": "Задачи EVI кластера, новые первыми (по узлам, которые вам видны)",
           "get": "Задача EVI: её состояние, объект и причина отказа",
           "log": "Журнал задачи EVI: строки с start, не больше limit"}
TASKS = {"type": "object", "properties": {"items": {"type": "array", "items": {"type": "object"}},
                                          "count": {"type": "integer"}}}
ONE = {"type": "object", "required": ["status", "object"], "properties": {
    "status": {"type": "object"}, "object": {"type": "string"}, "explain": {"type": ["string", "null"]}}}
LOG = {"type": "object", "required": ["lines", "start", "next"], "properties": {
    "lines": {"type": "array", "items": {"type": "string"}}, "start": {"type": "integer"}, "next": {"type": "integer"}}}


def _env(request: web.Request):
    return request.app["api"].guest_env()


async def _read(coro):
    try:
        return await coro
    except evitasks.Refused as exc:
        raise problems.of_refused(exc) from None


async def own(request: web.Request, call, upid: str) -> bool:
    """The caller may read the API's record of a task of this UPID (started it, or ``task.read`` at its scopes)."""
    rows = await asyncio.to_thread(request.app["api"].tasks.of_upid, urllib.parse.unquote(upid))
    return any(api_task_visible(call, t) for t in rows)


def _start(request: web.Request) -> int:
    raw = request.query.get("start")
    if raw in (None, ""):
        return 0
    if not raw.isdigit():
        raise Problem(400, "bad-request", "start — целое число не меньше нуля")
    return int(raw)


@operation("GET", "/clusters/{cluster}/tasks", id="clusters.tasks.list", privilege="task.read", kind="object",
           summary=SUMMARY["list"], response=TASKS,
           params={"node": {"type": "string"}, "vmid": {"type": "integer", "minimum": 100},
                   "errors": {"type": "boolean"},
                   "limit": {"type": "integer", "minimum": 1, "maximum": evitasks.LIMIT_MAX}})
async def tasks_list(request: web.Request, call) -> dict:
    errors, limit = flag(request, "errors"), limit_of(request, evitasks.LIMIT, evitasks.LIMIT_MAX)
    items = await _read(evitasks.listing(_env(request), changes.caller_of(call), request.match_info["cluster"],
                                         node=request.query.get("node"), vmid=request.query.get("vmid"),
                                         errors=errors, limit=limit))
    return {"items": items, "count": len(items)}


@operation("GET", "/clusters/{cluster}/tasks/{upid}", id="clusters.tasks.get", privilege="task.read", kind="object",
           summary=SUMMARY["get"], response=ONE)
async def tasks_get(request: web.Request, call) -> dict:
    m = request.match_info
    return await _read(evitasks.one(_env(request), changes.caller_of(call), m["cluster"], m["upid"],
                                    own=await own(request, call, m["upid"])))


@operation("GET", "/clusters/{cluster}/tasks/{upid}/log", id="clusters.tasks.log", privilege="task.read",
           kind="object", summary=SUMMARY["log"], response=LOG,
           params={"start": {"type": "integer", "minimum": 0},
                   "limit": {"type": "integer", "minimum": 1, "maximum": evitasks.LOG_LINES}})
async def tasks_log(request: web.Request, call) -> dict:
    m = request.match_info
    start, limit = _start(request), limit_of(request, evitasks.LOG_LINES, evitasks.LOG_LINES)
    return await _read(evitasks.log(_env(request), changes.caller_of(call), m["cluster"], m["upid"], start=start,
                                    limit=limit, own=await own(request, call, m["upid"])))
