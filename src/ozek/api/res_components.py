# SPDX-License-Identifier: BUSL-1.1
"""Components through the integration API (1.26.0, spec §6.5; ``ozek.manage.components``): the plan of an action
(its warnings and blockers — a read), the action and the checks as platform jobs (202, the job's ``/tasks/<id>``),
one at a time across the console and the service."""
from __future__ import annotations

from aiohttp import web

from ..guests import core
from ..manage import components
from ..security import rbac
from . import changes
from .ops import operation
from .problems import Problem

CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}}}
PLAN = {"type": "object", "required": ["component", "action", "warnings", "blockers"], "properties": {
    "component": {"type": "string"}, "action": {"type": "string"}, "mode": {"type": "string"},
    "warnings": {"type": "array", "items": {"type": "string"}},
    "blockers": {"type": "array", "items": {"type": "string"}},
    "error": {"type": ["string", "null"]}}}
ACTION_BODY = {"type": "object", "additionalProperties": False, "required": ["action"], "properties": {
    "action": {"type": "string", "enum": list(components.ACTIONS)},
    "mode": {"type": "string", "enum": list(components.MODES)},
    "params": {"type": "object", "maxProperties": 200},
    "confirm": {"type": "string", "maxLength": 64}}}
PLAN_BODY = {"type": "object", "additionalProperties": False, "required": ["action"],
             "properties": {k: v for k, v in ACTION_BODY["properties"].items() if k != "confirm"}}
RUN = rbac.PLATFORM_OPS["components.run"]


def _env(request: web.Request):
    return request.app["api"].guest_env()


@operation("POST", "/components/{name}/plan", id="components.plan", privilege=RUN, kind="global", gate=None,
           summary="Компонент: план действия — предупреждения и препятствия (ничего не меняет)", response=PLAN,
           body=PLAN_BODY)
async def plan(request: web.Request, call) -> dict:
    b = request.get("body") or {}
    try:
        return components.plan(_env(request), changes.caller_of(call), request.match_info["name"],
                               action=b.get("action"), params=b.get("params"), mode=b.get("mode") or "disable")
    except core.Refused as exc:
        raise Problem(exc.status, exc.code, exc.detail) from None


@operation("POST", "/components/{name}/run", id="components.run", privilege=RUN, kind="global", change=True,
           dry_run=True, status=202, summary="Компонент: включить, применить повторно, отключить или удалить "
                                             "полностью (confirm — имя компонента) — задание платформы",
           body=ACTION_BODY, response=CHANGE)
async def run(request: web.Request, call) -> web.Response:
    name, b = request.match_info["name"], request.get("body") or {}

    async def fn(r):
        return await components.run(_env(request), r.caller, r, name, action=b.get("action"), params=b.get("params"),
                                    mode=b.get("mode") or "disable", confirm=b.get("confirm"))
    return await changes.run(request, call, "components.run", fn, obj=f"component/{name}", privilege=RUN)


@operation("POST", "/components/{name}/check", id="components.check", privilege="acceptance.run", kind="global",
           change=True, dry_run=True, status=202,
           summary="Компонент: проверки (functional — с функциональными) — задание платформы",
           body={"type": "object", "additionalProperties": False, "properties": {"functional": {"type": "boolean"}}},
           response=CHANGE)
async def check(request: web.Request, call) -> web.Response:
    name, b = request.match_info["name"], request.get("body") or {}

    async def fn(r):
        return await components.check(_env(request), r.caller, r, name, functional=bool(b.get("functional")))
    return await changes.run(request, call, "components.check", fn, obj=f"component/{name}",
                             privilege="acceptance.run")
