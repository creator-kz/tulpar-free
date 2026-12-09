# SPDX-License-Identifier: BUSL-1.1
"""«Уведомления» through the integration API (1.37.0, IaC stage 7; docs/STAGE37.md; ``ozek.manage.notify``): what
goes where (``GET /notify`` — the webhook by its host only, never a secret), the journal of deliveries and the outbox,
a test message of a channel (``POST /notify/test/{channel}``: email, webhook, telegram), the status digest sent now
(``POST /notify/digest``), the Telegram links of the console's people (a person's own; every link with
«Безопасность») and their removal. The link code stays the page's own: it is shown once and never stored."""
from __future__ import annotations

from typing import Any

from aiohttp import web

from ..guests.core import Refused, Run
from ..manage import notify as nt
from . import changes
from .ops import operation
from .problems import Problem

STR = {"type": "string"}
CHANGE = {"type": "object", "properties": {"message": STR, "object": STR, "notes": {"type": "array", "items": STR}}}
ITEMS = {"type": "object", "required": ["items", "count"], "properties": {
    "items": {"type": "array", "items": {"type": "object"}}, "count": {"type": "integer"}}}
OVERVIEW = {"type": "object", "required": ["channels", "recipients"], "properties": {
    "channels": {"type": "object", "properties": {k: {"type": "boolean"} for k in ("email", "webhook", "telegram",
                                                                                  "sms")}},
    "recipients": {"type": "array", "items": STR}, "webhook": STR, "min_severity": {"type": ["string", "null"]},
    "charts_error": {"type": ["string", "null"]}, "digest_to": {"type": "array", "items": STR}}}
SUMMARY = {
    "get": "Уведомления: каналы (почта, веб-хук — только узел, Telegram, SMS), получатели, каналы сводки",
    "deliveries": "Уведомления: журнал доставки (последние записи)",
    "outbox": "Уведомления: очередь повторов (канал, который не принял сообщение)",
    "test": "Уведомления: тестовое сообщение в канал (email, webhook, telegram)",
    "digest": "Уведомления: отправить сводку состояния сейчас (channels: email, telegram)",
    "links": "Уведомления: привязки Telegram — свои, все — с правом «Безопасность»",
    "unlink": "Уведомления: удалить привязку Telegram (чужую — с правом «Безопасность»)",
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _refused(exc: Refused) -> Problem:
    return Problem(exc.status, exc.code, exc.detail, **exc.extra)


def _read(work):
    async def handler(request: web.Request, call) -> Any:
        try:
            got = work(_env(request), changes.caller_of(call), request)
        except Refused as exc:
            raise _refused(exc) from None
        return {"items": got, "count": len(got)} if isinstance(got, list) else got
    return handler


operation("GET", "/notify", id="notify.get", privilege=nt.READ, kind="global", summary=SUMMARY["get"],
          response=OVERVIEW)(_read(lambda env, caller, rq: nt.overview(env, caller)))
operation("GET", "/notify/deliveries", id="notify.deliveries", privilege=nt.READ, kind="global",
          summary=SUMMARY["deliveries"], params={"limit": {"type": "integer", "minimum": 1, "maximum": 1000}},
          response=ITEMS)(_read(lambda env, caller, rq: nt.deliveries(env, caller, int(rq.query.get("limit") or 100))))
operation("GET", "/notify/outbox", id="notify.outbox", privilege=nt.READ, kind="global", summary=SUMMARY["outbox"],
          response=ITEMS)(_read(lambda env, caller, rq: nt.outbox(env, caller)))
operation("GET", "/notify/telegram/links", id="notify.telegram.links", privilege=nt.READ, kind="list",
          summary=SUMMARY["links"], response=ITEMS)(_read(lambda env, caller, rq: nt.links(env, caller)))


@operation("POST", "/notify/test/{channel}", id="notify.test", privilege=nt.MANAGE, kind="global", change=True,
           dry_run=True, summary=SUMMARY["test"], body={"type": "object", "additionalProperties": False},
           response=CHANGE)
async def notify_test(request: web.Request, call) -> web.Response:
    channel = request.match_info["channel"]

    async def fn(run: Run) -> Any:
        return await nt.test(run.env, run.caller, run, channel)
    return await changes.run(request, call, "notify.test", fn, obj="notify", privilege=nt.MANAGE)


@operation("POST", "/notify/digest", id="notify.digest", privilege=nt.MANAGE, kind="global", change=True,
           dry_run=True, summary=SUMMARY["digest"], response=CHANGE,
           body={"type": "object", "additionalProperties": False, "required": ["channels"], "properties": {
               "channels": {"type": "array", "maxItems": 2, "items": {"type": "string", "enum": list(nt.DIGEST)}}}})
async def notify_digest(request: web.Request, call) -> web.Response:
    async def fn(run: Run) -> Any:
        return await nt.digest(run.env, run.caller, run, (request.get("body") or {}).get("channels"))
    return await changes.run(request, call, "notify.digest", fn, obj="notify:digest", privilege=nt.MANAGE)


@operation("DELETE", "/notify/telegram/links/{chat}", id="notify.telegram.unlink", privilege=nt.READ, kind="object",
           change=True, dry_run=True, summary=SUMMARY["unlink"], response=CHANGE)
async def notify_unlink(request: web.Request, call) -> web.Response:
    chat = request.match_info["chat"]

    async def fn(run: Run) -> Any:
        return await nt.unlink(run.env, run.caller, run, chat)
    return await changes.run(request, call, "notify.telegram.unlink", fn, obj="telegram", privilege=nt.READ)
