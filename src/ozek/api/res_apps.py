# SPDX-License-Identifier: BUSL-1.1
"""Applications through the integration API (1.25.0): the same as «Безопасность → Приложения API» and
``tulpar-ctl api app`` — created (the secret in this one answer), changed, disabled, their secret rotated (the new one
in that answer; the old one and its tokens refused at once), a client certificate of the site's CA bound, deleted
with their bindings. ``security.manage`` at «/». A secret is never stored for a repeat (an ``Idempotency-Key`` is not
taken here: a repeated creation is refused — the application is there), and its digest never leaves the store."""
from __future__ import annotations

import asyncio
from functools import partial

from aiohttp import web

from . import apps, etag
from .audit import who
from .ops import operation
from .problems import Problem

APP = {"type": "object", "required": ["name"], "properties": {
    "name": {"type": "string"}, "title": {"type": "string"}, "created": {"type": "string"},
    "expires": {"type": ["string", "null"]}, "allow": {"type": "array", "items": {"type": "string"}},
    "certificate_sha256": {"type": ["string", "null"]}, "disabled": {"type": "boolean"},
    "bindings": {"type": "array", "items": {"type": "object"}}}}
SELF = "приложение не удаляет и не отключает себя — это делает другое приложение или администратор в консоли"


def _row(app: apps.App, binds: list[dict]) -> dict:
    return {"name": app.name, "title": app.title, "created": app.created,
            "expires": app.expires.isoformat() if app.expires else None, "allow": list(app.allow),
            "certificate_sha256": app.cert_sha256, "disabled": app.disabled,
            "bindings": [{"role": b.get("role"), "scope": b.get("scope")} for b in binds]}


def _sec(request: web.Request):
    return request.app["api"].security


def _one(request: web.Request, name: str) -> dict:
    got = next(((a, b) for a, b in apps.listed(_sec(request)) if a.name == name), None)
    if got is None:
        raise Problem(404, "not-found", f"приложения {name} нет")
    return _row(*got)


def _settings(row: dict) -> dict:
    """1.31.0 (IaC): what an application's ETag covers — what its PATCH and certificate set (not its secret)."""
    return {"title": row.get("title") or "", "expires": row.get("expires"), "allow": sorted(row.get("allow") or []),
            "disabled": bool(row.get("disabled")), "certificate_sha256": row.get("certificate_sha256")}


async def _guard(request: web.Request, name: str) -> None:
    async def now():
        return _settings(_one(request, name))
    await etag.guard(request, now)


def _who(request: web.Request, call) -> dict:
    return {"user": who(call)["user"], "ip": call.ip, "via": "api"}


async def _do(fn, *args, **kw):
    """A change of the security policy (a file and the journal) off the loop; its refusal in its words — 400."""
    try:
        return await asyncio.get_running_loop().run_in_executor(None, partial(fn, *args, **kw))
    except ValueError as exc:
        raise Problem(400, "bad-request", str(exc)) from None


def _not_self(call, name: str) -> None:
    if call.principal.kind == "app" and call.principal.name == name:
        raise Problem(409, "conflict", SELF)


@operation("GET", "/apps", id="apps.list", privilege="security.manage", kind="global",
           summary="Приложения API (без секретов)",
           response={"type": "object", "properties": {"items": {"type": "array", "items": APP},
                                                      "count": {"type": "integer"}}})
async def apps_list(request: web.Request, call) -> dict:
    items = [_row(a, b) for a, b in apps.listed(_sec(request))]
    return {"items": items, "count": len(items)}


@operation("POST", "/apps", id="apps.create", privilege="security.manage", kind="global", change=True, status=201,
           summary="Создать приложение: секрет — только в этом ответе",
           body={"type": "object", "additionalProperties": False, "required": ["name"], "properties": {
               "name": {"type": "string", "maxLength": 32}, "title": {"type": "string", "maxLength": 120},
               "expires": {"type": ["string", "null"], "maxLength": 10},
               "allow": {"type": "array", "maxItems": apps.ALLOW_MAX, "items": {"type": "string", "maxLength": 64}},
               "role": {"type": ["string", "null"], "maxLength": 64},
               "scope": {"type": "string", "maxLength": 255}}},
           response={"type": "object", "properties": {"app": APP, "secret": {"type": "string"}}})
async def apps_create(request: web.Request, call) -> web.Response:
    b = request.get("body") or {}
    name = str(b.get("name") or "")
    request["audit_object"] = f"app:{name}"
    if any(a.name == name for a, _b in apps.listed(_sec(request))):
        raise Problem(409, "conflict", f"приложение {name} уже есть")
    secret = await _do(apps.create, _sec(request), name, title=b.get("title") or "", expires=b.get("expires"),
                       allow=b.get("allow") or (), role=b.get("role") or None, scope=b.get("scope") or "/",
                       **_who(request, call))
    return web.json_response({"app": _one(request, name), "secret": secret}, status=201,
                             headers={"Location": f"/api/v1/apps/{name}", "Cache-Control": "no-store"})


@operation("GET", "/apps/{name}", id="apps.get", etag=True, privilege="security.manage", kind="global",
           summary="Одно приложение (без секрета)", response=APP)
async def apps_get(request: web.Request, call) -> web.Response:
    got = _one(request, request.match_info["name"])
    return etag.respond(got, _settings(got))


@operation("PATCH", "/apps/{name}", id="apps.update", privilege="security.manage", kind="global", change=True,
           if_match=True,
           summary="Изменить приложение: название, срок, адреса, отключено",
           body={"type": "object", "additionalProperties": False, "minProperties": 1, "properties": {
               "title": {"type": "string", "maxLength": 120}, "expires": {"type": ["string", "null"], "maxLength": 10},
               "allow": {"type": "array", "maxItems": apps.ALLOW_MAX, "items": {"type": "string", "maxLength": 64}},
               "disabled": {"type": "boolean"}}},
           response=APP)
async def apps_update(request: web.Request, call) -> dict:
    name = request.match_info["name"]
    request["audit_object"] = f"app:{name}"
    _one(request, name)
    await _guard(request, name)
    b = request.get("body") or {}
    if b.get("disabled"):
        _not_self(call, name)
    fields = {k: b[k] for k in ("title", "expires", "allow") if k in b}
    if fields:
        await _do(apps.update, _sec(request), name, **fields, **_who(request, call))
    if "disabled" in b:
        await _do(apps.set_disabled, _sec(request), name, bool(b["disabled"]), **_who(request, call))
    return _one(request, name)


@operation("POST", "/apps/{name}/secret", id="apps.rotate", privilege="security.manage", kind="global",
           change=True, if_match=True,
           summary="Новый секрет приложения (только в этом ответе); прежний и его токены отклоняются сразу",
           body={"type": "object", "additionalProperties": False},
           response={"type": "object", "properties": {"secret": {"type": "string"}}})
async def apps_rotate(request: web.Request, call) -> web.Response:
    name = request.match_info["name"]
    request["audit_object"] = f"app:{name}"
    _one(request, name)
    await _guard(request, name)
    secret = await _do(apps.rotate, _sec(request), name, **_who(request, call))
    return web.json_response({"secret": secret}, headers={"Cache-Control": "no-store"})


@operation("PUT", "/apps/{name}/certificate", id="apps.certificate", privilege="security.manage", kind="global",
           change=True, if_match=True,
           summary="Клиентский сертификат приложения (PEM от центра сертификации площадки; null — снять)",
           body={"type": "object", "additionalProperties": False, "required": ["pem"],
                 "properties": {"pem": {"type": ["string", "null"], "maxLength": 16384}}},
           response=APP)
async def apps_certificate(request: web.Request, call) -> dict:
    name = request.match_info["name"]
    request["audit_object"] = f"app:{name}"
    _one(request, name)
    await _guard(request, name)
    await _do(apps.bind_cert, _sec(request), name, (request.get("body") or {}).get("pem"), **_who(request, call))
    return _one(request, name)


@operation("DELETE", "/apps/{name}", id="apps.delete", privilege="security.manage", kind="global", change=True,
           if_match=True,
           status=204, summary="Удалить приложение и его назначения")
async def apps_delete(request: web.Request, call) -> web.Response:
    name = request.match_info["name"]
    request["audit_object"] = f"app:{name}"
    _one(request, name)
    await _guard(request, name)
    _not_self(call, name)
    await _do(apps.remove, _sec(request), name, **_who(request, call))
    return web.Response(status=204)
