# SPDX-License-Identifier: BUSL-1.1
"""«Лицензирование» through the integration API (1.37.0, IaC stage 7; docs/STAGE37.md; ``ozek.manage.licence``): the
keys the site holds (what each says and its state — never its text), a key loaded (201, its address) and removed, the
sockets of the nodes, the functions the present mode lets work, the vendor's list of revocations held and a newer one
loaded. ``GET /licence`` (the mode, the terms) stays in ``res_reads``."""
from __future__ import annotations

from typing import Any

from aiohttp import web

from ..guests.core import Refused, Run
from ..manage import licence as lc
from . import changes
from .ops import operation
from .problems import of_refused

STR, INT, BOOL = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}
NULLSTR = {"type": ["string", "null"]}
CHANGE = {"type": "object", "properties": {"message": STR, "object": STR, "notes": {"type": "array", "items": STR}}}
KEY = {"type": "object", "required": ["id", "state"], "properties": {
    "id": STR, "type": {"type": ["string", "null"], "enum": ["production", "test", "demo", None]},
    "customer": NULLSTR, "sockets": {"type": ["integer", "null"]}, "not_before": NULLSTR, "not_after": NULLSTR,
    "end": NULLSTR, "issued": NULLSTR, "revoked": NULLSTR, "revoked_reason": NULLSTR,
    "state": {"type": "string", "enum": ["active", "revoked", "pending", "expired", "refused", "unknown"]},
    "reason": STR, "added": {"type": ["integer", "null"]}}}
KEYS = {"type": "object", "required": ["items", "count"], "properties": {
    "items": {"type": "array", "items": KEY}, "count": INT}}
ITEMS = {"type": "object", "required": ["items", "count"], "properties": {
    "items": {"type": "array", "items": {"type": "object"}}, "count": INT}}
HELD = {"type": "object", "required": ["held", "error"], "properties": {
    "held": {"type": ["object", "null"], "properties": {"number": INT, "issued": STR, "count": INT, "key": STR}},
    "error": STR, "revoked": {"type": "array", "items": KEY}}}
TEXT = {"type": "object", "additionalProperties": False, "required": ["key_text"], "properties": {
    "key_text": {"type": "string", "minLength": 1, "writeOnly": True,
                 "description": "только запись: текст ключа или списка — в ответах и журнале его нет"}}}
SUMMARY = {
    "keys": "Лицензия: ключи площадки — что в каждом и его состояние (без текста ключа)",
    "key": "Лицензия: один ключ — что в нём и его состояние (без текста)",
    "add": "Лицензия: загрузить ключ (key_text — только запись; отказ — только причина)",
    "remove": "Лицензия: удалить ключ (или непринятый текст — refused-…)",
    "assets": "Лицензия: сокеты узлов по кластерам, как их считает площадка",
    "features": "Лицензия: функции и что из них работает в текущем режиме",
    "revocations": "Лицензия: список отзыва поставщика, который держит площадка",
    "revocations_add": "Лицензия: загрузить список отзыва поставщика (принимается только с номером больше)",
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _read(fn):
    async def handler(request: web.Request, call) -> Any:
        try:
            got = fn(_env(request), changes.caller_of(call), request)
        except Refused as exc:
            raise of_refused(exc) from None
        return {"items": got, "count": len(got)} if isinstance(got, list) else got
    return handler


operation("GET", "/licence/keys", id="licence.keys.list", privilege=lc.READ, kind="global", summary=SUMMARY["keys"],
          response=KEYS)(_read(lambda env, caller, rq: lc.keys(env, caller)))
operation("GET", "/licence/keys/{id}", id="licence.keys.get", privilege=lc.READ, kind="global",
          summary=SUMMARY["key"], response=KEY)(_read(lambda env, caller, rq: lc.key(env, caller, rq.match_info["id"])))
operation("GET", "/licence/assets", id="licence.assets", privilege=lc.READ, kind="global", summary=SUMMARY["assets"],
          response=ITEMS)(_read(lambda env, caller, rq: lc.assets(env, caller)))
operation("GET", "/licence/features", id="licence.features", privilege=lc.READ, kind="global",
          summary=SUMMARY["features"], response=ITEMS)(_read(lambda env, caller, rq: lc.features(env, caller)))
operation("GET", "/licence/revocations", id="licence.revocations.get", privilege=lc.READ, kind="global",
          summary=SUMMARY["revocations"], response=HELD)(_read(lambda env, caller, rq: lc.held(env, caller)))


@operation("POST", "/licence/keys", id="licence.keys.add", privilege=lc.MANAGE, kind="global", change=True,
           dry_run=True, status=201, summary=SUMMARY["add"], body=TEXT, response=CHANGE)
async def licence_key_add(request: web.Request, call) -> web.Response:
    text = (request.get("body") or {}).get("key_text")

    async def fn(run: Run) -> Any:
        return await lc.add(run.env, run.caller, run, text)
    return await changes.run(request, call, "licence.keys.add", fn, obj="licence", privilege=lc.MANAGE)


@operation("DELETE", "/licence/keys/{id}", id="licence.keys.delete", privilege=lc.MANAGE, kind="global", change=True,
           dry_run=True, summary=SUMMARY["remove"], response=CHANGE)
async def licence_key_delete(request: web.Request, call) -> web.Response:
    lid = request.match_info["id"]

    async def fn(run: Run) -> Any:
        return await lc.remove(run.env, run.caller, run, lid)
    return await changes.run(request, call, "licence.keys.delete", fn, obj=f"licence/{lid}", privilege=lc.MANAGE)


@operation("POST", "/licence/revocations", id="licence.revocations.add", privilege=lc.MANAGE, kind="global",
           change=True, dry_run=True, summary=SUMMARY["revocations_add"], body=TEXT, response=CHANGE)
async def licence_revocations_add(request: web.Request, call) -> web.Response:
    text = (request.get("body") or {}).get("key_text")

    async def fn(run: Run) -> Any:
        return await lc.add_revocations(run.env, run.caller, run, text)
    return await changes.run(request, call, "licence.revocations.add", fn, obj="licence", privilege=lc.MANAGE)

