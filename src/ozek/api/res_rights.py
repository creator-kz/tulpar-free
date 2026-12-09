# SPDX-License-Identifier: BUSL-1.1
"""Rights through the integration API (1.28.0, docs/STAGE28.md; ``ozek.manage.rights``): ``/roles`` — the built-in
roles and the policy's own (a built-in one is read only), ``/bindings`` — who holds which role where: «/», a site, a
cluster, a pool, a node, one guest, a folder, a tag; a binding is deleted by its position with ``If-Match`` — the
list's ``ETag``. ``security.manage`` at «/»."""
from __future__ import annotations

from aiohttp import web

from ..guests import core
from ..manage import rights
from . import changes, etag
from .ops import operation
from .problems import Problem

PRIV = rights.PRIV
CHANGE = {"type": "object", "properties": {"message": {"type": "string"}, "object": {"type": "string"},
                                           "binding": {"type": "object"}}}
ROLE = {"type": "object", "required": ["name", "privileges", "builtin"], "properties": {
    "name": {"type": "string"}, "title": {"type": "string"},
    "privileges": {"type": "array", "items": {"type": "string"}}, "builtin": {"type": "boolean"},
    "bound": {"type": "integer"}}}
ROLE_BODY = {"type": "object", "additionalProperties": False, "required": ["privileges"], "properties": {
    "title": {"type": "string", "maxLength": 200},
    "privileges": {"type": "array", "maxItems": 512, "items": {"type": "string", "maxLength": 64}}}}
BINDING = {"type": "object", "required": ["index", "id", "subject", "role", "scope"], "properties": {
    "index": {"type": "integer"}, "id": {"type": "string"}, "subject": {"type": "string"}, "role": {"type": "string"},
    "scope": {"type": "string"}, "note": {"type": "string"}}}
BINDING_BODY = {"type": "object", "additionalProperties": False, "required": ["subject", "role"], "properties": {
    "subject": {"type": "string", "maxLength": 320}, "role": {"type": "string", "maxLength": 64},
    "scope": {"type": "string", "maxLength": 255}, "note": {"type": "string", "maxLength": 1000}}}


def _sec(request: web.Request):
    return request.app["api"].security


def _env(request: web.Request):
    return request.app["api"].guest_env()


@operation("GET", "/roles", id="roles.list", privilege=PRIV, kind="global",
           summary="Роли: встроенные (только чтение) и роли площадки — права и число назначений",
           response={"type": "object", "properties": {"items": {"type": "array", "items": ROLE},
                                                      "count": {"type": "integer"}}})
async def roles_list(request: web.Request, call) -> dict:
    items = rights.roles(_sec(request))
    return {"items": items, "count": len(items)}


@operation("GET", "/roles/{name}", id="roles.get", etag=True, privilege=PRIV, kind="global", summary="Одна роль",
           response=ROLE)
async def roles_get(request: web.Request, call) -> web.Response:
    try:
        got = rights.role(_sec(request), request.match_info["name"])
    except core.Refused as exc:
        raise Problem(exc.status, exc.code, exc.detail) from None
    return etag.respond(got, _role_settings(got))


def _role_settings(role: dict) -> dict:
    """1.31.0 (IaC): what a role's ETag covers — its title and privileges (as a set)."""
    return {"title": role.get("title") or "", "privileges": sorted(role.get("privileges") or [])}


async def _role_now(request: web.Request) -> dict:
    return _role_settings(rights.role(_sec(request), request.match_info["name"]))


@operation("PUT", "/roles/{name}", id="roles.put", privilege=PRIV, kind="global", change=True, dry_run=True,
           if_match=True,
           summary="Создать или изменить роль площадки: название и права (встроенные роли не меняются)",
           body=ROLE_BODY, response=CHANGE)
async def roles_put(request: web.Request, call) -> web.Response:
    name = request.match_info["name"]

    async def fn(run):
        await etag.guard(request, lambda: _role_now(request))
        return await rights.role_put(_env(request), run.caller, run, name, request.get("body") or {},
                                     principal=call.principal)
    return await changes.run(request, call, "roles.put", fn, obj=f"role:{name}", privilege=PRIV)


@operation("DELETE", "/roles/{name}", id="roles.delete", privilege=PRIV, kind="global", change=True, dry_run=True,
           if_match=True,
           summary="Удалить роль площадки (не назначенную)", response=CHANGE)
async def roles_delete(request: web.Request, call) -> web.Response:
    name = request.match_info["name"]

    async def fn(run):
        await etag.guard(request, lambda: _role_now(request))
        return await rights.role_delete(_env(request), run.caller, run, name, principal=call.principal)
    return await changes.run(request, call, "roles.delete", fn, obj=f"role:{name}", privilege=PRIV)


@operation("GET", "/bindings", id="bindings.list", etag=True, privilege=PRIV, kind="global",
           summary="Назначения: субъект, роль, область, по номерам (ETag — дайджест списка)",
           response={"type": "object", "properties": {"items": {"type": "array", "items": BINDING},
                                                      "count": {"type": "integer"}}})
async def bindings_list(request: web.Request, call) -> web.Response:
    items, dg = rights.bindings(_sec(request))
    return web.json_response({"items": items, "count": len(items)}, headers={"ETag": f'"{dg}"'})


@operation("POST", "/bindings", id="bindings.create", privilege=PRIV, kind="global", change=True, dry_run=True,
           status=201, summary="Назначить роль: пользователю, группе каталога или приложению — в «/», на площадке, "
           "в кластере, пуле, на узле, одной ВМ, в папке или по метке", body=BINDING_BODY, response=CHANGE)
async def bindings_create(request: web.Request, call) -> web.Response:
    async def fn(run):
        return await rights.binding_add(_env(request), run.caller, run, request.get("body") or {},
                                        principal=call.principal)
    return await changes.run(request, call, "bindings.create", fn, obj="bindings", privilege=PRIV)


@operation("GET", "/bindings/{index}", id="bindings.get", etag=True, privilege=PRIV, kind="global",
           summary="Одно назначение по его id (1.31.0: постоянный, b-…) или по номеру", response=BINDING)
async def bindings_get(request: web.Request, call) -> web.Response:
    raw = request.match_info["index"]
    try:
        if rights.ID_RE.fullmatch(raw):
            return web.json_response(rights.binding(_sec(request), raw))
    except core.Refused as exc:
        raise Problem(exc.status, exc.code, exc.detail) from None
    items, dg = rights.bindings(_sec(request))
    if not raw.isdigit() or len(raw) > 6 or int(raw) >= len(items):
        raise Problem(404, "not-found", "нет назначения с таким номером или id")
    return web.json_response(items[int(raw)], headers={"ETag": f'"{dg}"'})


@operation("DELETE", "/bindings/{index}", id="bindings.delete", privilege=PRIV, kind="global", change=True,
           dry_run=True, if_match=True, summary="Удалить назначение: по id (1.31.0: постоянный, b-…) или по номеру "
           "(If-Match — ETag списка назначений)", response=CHANGE)
async def bindings_delete(request: web.Request, call) -> web.Response:
    raw = request.match_info["index"]
    if rights.ID_RE.fullmatch(raw):
        async def by_id(run):
            return await rights.binding_delete_id(_env(request), run.caller, run, raw, principal=call.principal)
        return await changes.run(request, call, "bindings.delete", by_id, obj=f"binding:{raw}", privilege=PRIV)
    if not raw.isdigit() or len(raw) > 6:
        raise Problem(404, "not-found", "нет назначения с таким номером или id")
    index, given = int(raw), changes.if_match(request)

    async def fn(run):
        return await rights.binding_delete(_env(request), run.caller, run, index, given, principal=call.principal)
    return await changes.run(request, call, "bindings.delete", fn, obj=f"binding:{index}", privilege=PRIV)
