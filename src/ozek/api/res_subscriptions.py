# SPDX-License-Identifier: BUSL-1.1
"""The subscriptions' operations (spec §6.4): make one (``events.subscribe`` in some scope; the secret is in this one
answer), list, read, delete, resume, test, the attempts of its deliveries.

A subscription is its owner's: another one's answers «не найдено», except to those who may manage security at «/» (they
see and delete every subscription). At most 64 per owner, 512 in all. Every change is in the audit journal, with the
subscription and its address — never its secret."""
from __future__ import annotations

import asyncio
import re
from functools import partial

from aiohttp import web

from . import etag, problems, webhooks
from .events import Event
from .ops import json_body, operation
from .problems import Problem

PER_OWNER, TOTAL = 64, 512
TYPES_MAX = 32
TYPE_RE = re.compile(r"\*|[a-z][a-z0-9_-]{0,31}(\.[a-z0-9_-]{1,31})*(\.\*)?")
SUB = {"type": "object", "properties": {
    "id": {"type": "string"}, "owner": {"type": "string"}, "url": {"type": "string"},
    "types": {"type": "array", "items": {"type": "string"}}, "created": {"type": "string"},
    "state": {"type": "string", "enum": ["active", "suspended"]}, "last_id": {"type": "integer"},
    "failures": {"type": "integer"}}}


def owner_of(call) -> str:
    return f"{call.principal.kind}:{call.principal.name}"


def _manager(call) -> bool:
    return call.grants.allowed("security.manage", ("/",))


async def _in_thread(fn, *args):
    return await asyncio.get_running_loop().run_in_executor(None, fn, *args)


async def _sub(request: web.Request, call) -> dict:
    sid = request.match_info["id"]
    s = await _in_thread(request.app["api"].subscriptions.get, sid)
    if s is None or (s["owner"] != owner_of(call) and not _manager(call)):
        raise Problem(404, "not-found", f"подписки {sid} нет или она не ваша")
    request["audit_object"] = sid
    return s


def _principal(call) -> dict:
    p = call.principal
    return {"kind": p.kind, "name": p.name, "provider": p.provider, "groups": list(p.groups),
            "legacy_admin": bool(p.legacy_admin)}


@operation("POST", "/subscriptions", id="subscriptions.create", privilege="events.subscribe", kind="list",
           change=True, gate=None, status=201,
           summary="Подписка на события: адрес https и типы событий; секрет подписи — только в ответе",
           params={"url": {"type": "string", "maxLength": webhooks.URL_MAX},
                   "types": {"type": "array", "items": {"type": "string"}, "maxItems": TYPES_MAX}},
           response={**SUB, "properties": {**SUB["properties"], "secret": {"type": "string"}}})
async def subscriptions_create(request: web.Request, call) -> web.Response:
    st = request.app["api"]
    body = await json_body(request)
    types = body.get("types") or []
    if not isinstance(types, list) or len(types) > TYPES_MAX or \
            not all(isinstance(t, str) and TYPE_RE.fullmatch(t) for t in types):
        raise Problem(400, "bad-request", f"types — список до {TYPES_MAX} типов событий (vm.state, vm.*, *)")
    url = body.get("url")
    if not isinstance(url, str):
        raise Problem(422, "bad-url", "нужен адрес url (https)")
    url = await _in_thread(partial(webhooks.check_url, url, resolve=st.resolve))
    owner = owner_of(call)
    subs = st.subscriptions
    if await _in_thread(subs.count, owner) >= PER_OWNER or await _in_thread(subs.count) >= TOTAL:
        raise Problem(409, "too-many-subscriptions", f"подписок не больше {PER_OWNER} у одного владельца и "
                                                     f"{TOTAL} всего")
    last = await _in_thread(st.events.last_id)
    rec, secret = await _in_thread(partial(subs.create, owner, url, list(dict.fromkeys(types)), now=st.clock(),
                                           principal=_principal(call), lang=problems.language(request),
                                           last_id=last))
    request["audit_object"] = rec["id"]
    request["audit_details"] = {"url": webhooks.journal_url(url), "types": rec["types"]}
    return web.json_response({**rec, "secret": secret}, status=201)


@operation("GET", "/subscriptions", id="subscriptions.list", privilege="events.subscribe", kind="list",
           summary="Подписки: свои (все — с правом управления безопасностью на «/»)",
           response={"type": "object", "properties": {"items": {"type": "array", "items": SUB},
                                                      "count": {"type": "integer"}}})
async def subscriptions_list(request: web.Request, call) -> dict:
    items = await _in_thread(request.app["api"].subscriptions.list, None if _manager(call) else owner_of(call))
    return {"items": items, "count": len(items)}


@operation("GET", "/subscriptions/{id}", id="subscriptions.get", etag=True, privilege="events.subscribe", kind="object",
           summary="Одна подписка", response=SUB)
async def subscriptions_get(request: web.Request, call) -> web.Response:
    s = await _sub(request, call)
    return etag.respond(s, _settings(s))


def _settings(s: dict) -> dict:
    """1.31.0 (IaC): what a subscription's ETag covers — its address and types (it is not changed, only deleted)."""
    return {"url": s.get("url"), "types": sorted(s.get("types") or [])}


@operation("DELETE", "/subscriptions/{id}", id="subscriptions.delete", privilege="events.subscribe", kind="object",
           change=True, if_match=True, gate=None, status=204, summary="Удалить подписку")
async def subscriptions_delete(request: web.Request, call) -> web.Response:
    s = await _sub(request, call)

    async def now():
        return _settings(s)
    await etag.guard(request, now)
    st = request.app["api"]
    await _in_thread(st.subscriptions.delete, s["id"])
    await _in_thread(st.events.drop_deliveries, s["id"])
    return web.Response(status=204)


@operation("POST", "/subscriptions/{id}/resume", id="subscriptions.resume", privilege="events.subscribe",
           kind="object", change=True, gate=None, summary="Возобновить подписку с места остановки", response=SUB)
async def subscriptions_resume(request: web.Request, call) -> dict:
    s = await _sub(request, call)
    fields = {"state": "active", "failures": 0, "attempt": 0, "retry_at": None}
    if s["owner"] == owner_of(call):
        fields["principal"] = _principal(call)       # the owner's groups as they are now
    return await _in_thread(partial(request.app["api"].subscriptions.update, s["id"], **fields))


@operation("POST", "/subscriptions/{id}/test", id="subscriptions.test", privilege="events.subscribe", kind="object",
           change=True, gate=None, status=202, summary="Проверка: событие subscription.test только этой подписке",
           response={"type": "object", "properties": {"event": {"type": "integer"}}})
async def subscriptions_test(request: web.Request, call) -> web.Response:
    s = await _sub(request, call)
    st = request.app["api"]
    e = Event(0, st.clock(), "subscription.test", "info", f"subscription/{s['id']}", (), None,
              f"Проверка подписки {s['id']}", {"subscription": s["id"]}, owner=s["owner"])
    ids = await _in_thread(st.events.append, st.events_epoch(), [e])
    st.bus.notify(ids[-1])
    return web.json_response({"event": ids[-1]}, status=202)


@operation("GET", "/subscriptions/{id}/deliveries", id="subscriptions.deliveries", privilege="events.subscribe",
           kind="object", summary="Попытки доставки подписки (последние 100, новые первыми)",
           response={"type": "object", "properties": {"items": {"type": "array"}}})
async def subscriptions_deliveries(request: web.Request, call) -> dict:
    s = await _sub(request, call)
    return {"items": await _in_thread(request.app["api"].events.deliveries, s["id"])}
