# SPDX-License-Identifier: BUSL-1.1
"""The events' operations (spec §6.4): ``GET /events?since=`` for polling and ``GET /events/stream`` (SSE).

An event is given to those whose privilege holds at its scopes (a notice of a subscription — to its owner only).
``next`` of a poll is the last id looked through, given or not, so a poller never reads the same events again. A
stream starts after ``Last-Event-ID`` (the browser's reconnect), else after ``since``, else after the newest event;
it sends ``: ping`` every 15 s, lasts until its token's expiry and an hour at most (the client connects again with
``Last-Event-ID``); a principal holds four streams at most."""
from __future__ import annotations

import asyncio
import json
import time

from aiohttp import web

from .. import i18n
from . import problems
from .events import Event
from .ops import operation
from .problems import Problem

LIMIT_MAX, LIMIT_DEFAULT = 1000, 100
SCAN_MAX = 10_000              # the events one poll looks through at most
MAX_STREAMS = 4
PING_S = 15.0
SLICE_S = 0.5                  # a stream looks at its connection this often while it waits
STREAM_MAX_S = 3600.0
EVENT = {"type": "object", "required": ["id", "ts", "type", "severity", "object", "summary", "data"], "properties": {
    "id": {"type": "integer"}, "ts": {"type": "string"}, "type": {"type": "string"},
    "severity": {"type": "string", "enum": ["info", "warning", "critical"]}, "object": {"type": "string"},
    "summary": {"type": "string"}, "data": {"type": "object"}}}


def owner_of(call) -> str:
    return f"{call.principal.kind}:{call.principal.name}"


def visible(e: Event, call) -> bool:
    if e.owner is not None:
        return e.owner == owner_of(call)
    if e.privilege is None:
        return False
    return call.grants.allowed(e.privilege, e.scopes)


def _types(raw: str | None) -> list[str]:
    out = [t.strip() for t in str(raw or "").split(",") if t.strip()]
    if len(out) > 32 or any(len(t) > 64 for t in out):
        raise Problem(400, "bad-filter", "types — до 32 типов через запятую")
    return out


def wanted(e: Event, types: list[str]) -> bool:
    return not types or any(e.type == t or (t.endswith("*") and e.type.startswith(t[:-1])) for t in types)


def _uint(request: web.Request, name: str) -> int | None:
    raw = request.query.get(name)
    if raw is None or raw == "":
        return None
    if not raw.isdigit():
        raise Problem(400, "bad-request", f"{name} — целое число не меньше нуля")
    return int(raw)


async def _look(store, call, after: int, limit: int, types: list[str]) -> tuple[list[Event], int]:
    """The visible events after ``after`` (at most ``limit``) and the last id looked through."""
    loop = asyncio.get_running_loop()
    got: list[Event] = []
    cursor, scanned = after, 0
    while len(got) < limit and scanned < SCAN_MAX:
        batch = await loop.run_in_executor(None, store.since, cursor, min(1000, SCAN_MAX - scanned))
        if not batch:
            break
        for e in batch:
            cursor, scanned = e.id, scanned + 1
            if wanted(e, types) and visible(e, call):
                got.append(e)
                if len(got) >= limit:
                    break
    return got, cursor


def _from_memory(fan, call, after: int, limit: int, types: list[str]) -> tuple[list[Event], int]:
    """:func:`_look` over the events the service's reader keeps (1.26.0: no read of the store per stream)."""
    got: list[Event] = []
    cursor = after
    for e in fan.after(after):
        cursor = e.id
        if wanted(e, types) and visible(e, call):
            got.append(e)
            if len(got) >= limit:
                break
    return got, cursor


def _public(e: Event) -> dict:
    return {**e.public(), "summary": i18n.t(e.summary)}


@operation("GET", "/events", id="events.list", privilege="event.read", kind="list",
           summary="События после since (next — последний просмотренный номер)",
           params={"since": {"type": "integer", "minimum": 0}, "types": {"type": "string"},
                   "limit": {"type": "integer", "minimum": 1, "maximum": LIMIT_MAX}},
           response={"type": "object", "required": ["items", "count", "next"], "properties": {
               "items": {"type": "array", "items": EVENT}, "count": {"type": "integer"},
               "next": {"type": "integer"}}})
async def events_list(request: web.Request, call) -> dict:
    since = _uint(request, "since") or 0
    limit = _uint(request, "limit") or LIMIT_DEFAULT
    if not 1 <= limit <= LIMIT_MAX:
        raise Problem(400, "bad-limit", f"limit — от 1 до {LIMIT_MAX}")
    types = _types(request.query.get("types"))
    got, cursor = await _look(request.app["api"].events, call, since, limit, types)
    with i18n.use(problems.language(request)):
        items = [_public(e) for e in got]
    return {"items": items, "count": len(items), "next": cursor}


def _gone(request: web.Request) -> bool:
    tr = request.transport
    return tr is None or tr.is_closing()


@operation("GET", "/events/stream", id="events.stream", privilege="event.read", kind="list",
           summary="Поток событий (SSE): после Last-Event-ID или since; «: ping» каждые 15 с",
           params={"since": {"type": "integer", "minimum": 0}, "types": {"type": "string"}},
           response={"type": "string"}, media="text/event-stream")
async def events_stream(request: web.Request, call) -> web.StreamResponse:
    st = request.app["api"]
    who = owner_of(call)
    if st.streams.get(who, 0) >= MAX_STREAMS:
        raise Problem(429, "too-many-streams", f"не больше {MAX_STREAMS} потоков событий на одного вызывающего")
    types = _types(request.query.get("types"))
    head = request.headers.get("Last-Event-ID", "").strip()
    if head and not head.isdigit():
        raise Problem(400, "bad-request", "Last-Event-ID — номер события")
    since = int(head) if head else _uint(request, "since")
    if since is None:
        since = await asyncio.get_running_loop().run_in_executor(None, st.events.last_id)
    lang = problems.language(request)
    st.streams[who] = st.streams.get(who, 0) + 1
    try:
        resp = web.StreamResponse(headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})
        resp.content_type = "text/event-stream"
        resp.charset = "utf-8"
        await resp.prepare(request)
        start = time.monotonic()
        end = start + STREAM_MAX_S
        if call.exp is not None:
            end = min(end, start + max(0.0, call.exp - st.clock()))
        cursor, quiet = since, time.monotonic()
        fan = st.fanout
        fan.start()
        while time.monotonic() < end and not _gone(request) and not st.closing.is_set():
            if fan.covers(cursor):              # 1.26.0: the newest events from the service's one reader
                got, cursor = _from_memory(fan, call, cursor, 100, types)
            else:                               # behind them: the store itself
                got, cursor = await _look(st.events, call, cursor, 100, types)
            if got:
                with i18n.use(lang):
                    chunk = "".join(f"id: {e.id}\nevent: {e.type}\ndata: {json.dumps(_public(e), ensure_ascii=False)}"
                                    f"\n\n" for e in got)
                await resp.write(chunk.encode())
                quiet = time.monotonic()
                continue
            if not await fan.wait(cursor, SLICE_S) and time.monotonic() - quiet >= PING_S:
                await resp.write(b": ping\n\n")
                quiet = time.monotonic()
        return resp
    except ConnectionError:
        return resp
    finally:
        st.streams[who] -= 1
        if st.streams[who] <= 0:
            st.streams.pop(who, None)
