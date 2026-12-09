# SPDX-License-Identifier: BUSL-1.1
"""«Настройки» through the integration API (1.37.0, IaC stage 7; docs/STAGE37.md; ``ozek.manage.console_settings``):
the console's settings read whole (``GET /settings``) and by section (``GET /settings/{section}``) with the ETag of
what was read, their schema; patched whole or by section (``PATCH``, ``If-Match``) — the keys named change (``null`` —
the default), a write-only one only through ``secrets``; the test notification. Rights as the page: «Настройки
консоли» (settings.manage) at «/»."""
from __future__ import annotations

from typing import Any

from aiohttp import web

from ..guests.core import Refused, Run
from ..manage import console_settings as cs
from . import changes, etag
from .ops import operation
from .problems import Problem

STR = {"type": "string"}
CHANGE = {"type": "object", "properties": {"message": STR, "object": STR, "notes": {"type": "array", "items": STR}}}
WHOLE = {"type": "object", "required": ["values", "secrets_set"], "properties": {
    "values": {"type": "object", "description": "раздел → параметр → значение; секретные — null"},
    "secrets_set": {"type": "array", "items": STR, "description": "секретные параметры, которые площадка хранит"}}}
SECTION = {"type": "object", "required": ["section", "values", "secrets_set"], "properties": {
    "section": STR, "title": STR, "values": {"type": "object"}, "secrets_set": {"type": "array", "items": STR},
    "defaults": {"type": "object"}}}
SECRETS = {"type": "object", "description": "только запись: значение задаёт, null удаляет; в ответах — secrets_set",
           "additionalProperties": {"type": ["string", "null"], "maxLength": 4096}}
PATCH_WHOLE = {"type": "object", "additionalProperties": False, "properties": {
    "values": {"type": "object", "description": "раздел → параметр → значение или null (по умолчанию)",
               "additionalProperties": {"type": "object"}},
    "secrets": {**SECRETS, "description": "«раздел.параметр» → значение или null — только запись"}}}
PATCH_SECTION = {"type": "object", "additionalProperties": False, "properties": {
    "values": {"type": "object", "description": "параметр → значение или null (по умолчанию)"},
    "secrets": {**SECRETS, "description": "параметр → значение или null — только запись"}}}
SUMMARY = {
    "get": "Настройки консоли целиком: значения разделов (секретные — null) и какие секреты заданы",
    "schema": "Настройки консоли: схема (разделы, параметры, типы, пределы, значения по умолчанию)",
    "section": "Настройки консоли: раздел — значения, заданные секреты, значения по умолчанию",
    "patch": "Изменить настройки консоли: названные параметры (null — по умолчанию), секреты — в secrets "
             "(If-Match — ETag того, что прочитано)",
    "patch_section": "Изменить раздел настроек консоли: названные параметры (null — по умолчанию), секреты — в "
                     "secrets (If-Match — ETag раздела)",
    "test": "Отправить тестовое уведомление во все настроенные каналы",
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _refused(exc: Refused) -> Problem:
    return Problem(exc.status, exc.code, exc.detail, **exc.extra)


def _section_view(got: dict) -> dict:
    return {"values": got["values"], "secrets_set": got["secrets_set"]}


@operation("GET", "/settings", id="settings.get", privilege=cs.READ, kind="global", etag=True,
           summary=SUMMARY["get"], response=WHOLE)
async def settings_get(request: web.Request, call) -> web.Response:
    try:
        got = cs.whole(_env(request), changes.caller_of(call))
    except Refused as exc:
        raise _refused(exc) from None
    return etag.respond(got, got)


@operation("GET", "/settings/schema", id="settings.schema", privilege=cs.READ, kind="global",
           summary=SUMMARY["schema"], response={"type": "object"})
async def settings_schema(request: web.Request, call) -> dict:
    return cs.schema()


@operation("GET", "/settings/{section}", id="settings.section", privilege=cs.READ, kind="global", etag=True,
           summary=SUMMARY["section"], response=SECTION)
async def settings_section(request: web.Request, call) -> web.Response:
    try:
        got = cs.section(_env(request), changes.caller_of(call), request.match_info["section"])
    except Refused as exc:
        raise _refused(exc) from None
    return etag.respond(got, _section_view(got))


def _body(request: web.Request) -> dict:
    return request.get("body") or {}


@operation("PATCH", "/settings", id="settings.patch", privilege=cs.MANAGE, kind="global", change=True, dry_run=True,
           if_match=True, summary=SUMMARY["patch"], body=PATCH_WHOLE, response=CHANGE)
async def settings_patch(request: web.Request, call) -> web.Response:
    async def fn(run: Run) -> Any:
        async def now() -> Any:
            return cs.whole(run.env, run.caller)
        await etag.guard(request, now)
        b = _body(request)
        return await cs.patch(run.env, run.caller, run, b.get("values"), b.get("secrets"))
    return await changes.run(request, call, "settings.patch", fn, obj="settings", privilege=cs.MANAGE)


@operation("PATCH", "/settings/{section}", id="settings.section.patch", privilege=cs.MANAGE, kind="global",
           change=True, dry_run=True, if_match=True, summary=SUMMARY["patch_section"], body=PATCH_SECTION,
           response=CHANGE)
async def settings_section_patch(request: web.Request, call) -> web.Response:
    name = request.match_info["section"]

    async def fn(run: Run) -> Any:
        async def now() -> Any:
            return _section_view(cs.section(run.env, run.caller, name))
        await etag.guard(request, now)
        cs.section(run.env, run.caller, name)                  # 404 for a section the schema does not have
        b = _body(request)
        values, secrets = b.get("values"), b.get("secrets")      # objects: the body's schema checked them
        return await cs.patch(run.env, run.caller, run, {name: values} if values else {},
                              {f"{name}.{k}": v for k, v in (secrets or {}).items()})
    return await changes.run(request, call, "settings.section.patch", fn, obj=f"settings:{name}",
                             privilege=cs.MANAGE)


@operation("POST", "/settings/test-notify", id="settings.test_notify", privilege=cs.MANAGE, kind="global",
           change=True, dry_run=True, summary=SUMMARY["test"],
           body={"type": "object", "additionalProperties": False}, response=CHANGE)
async def settings_test_notify(request: web.Request, call) -> web.Response:
    async def fn(run: Run) -> Any:
        return await cs.test_notify(run.env, run.caller, run)
    return await changes.run(request, call, "settings.test_notify", fn, obj="settings", privilege=cs.MANAGE)
