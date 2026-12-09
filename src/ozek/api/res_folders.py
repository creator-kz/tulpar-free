# SPDX-License-Identifier: BUSL-1.1
"""Папки и метки через интеграционный API (1.31.0, IaC; ``ozek.manage.folders``): the folder tree (one for everyone),
a folder made, renamed and moved (``PUT``, ``If-Match`` — its ETag), deleted when empty; guests into a folder or out
of the folders («-» in place of the folder); the colours of tags (``PUT``/``DELETE /tags/{name}`` — the colour only);
a tag added to guests, taken off them (or off every guest), renamed on every guest the caller may change. A guest is
named «<кластер>/<номер>»."""
from __future__ import annotations

from aiohttp import web

from ..guests.core import Refused
from ..manage import folders as mf
from . import changes, query
from .ops import operation
from .problems import Problem
from .query import Field, Spec

READ, FOLDER, TAG, GUEST = mf.READ, mf.FOLDER, mf.TAG, mf.GUEST
CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}, "notes": {"type": "array"},
                                           "changed": {"type": "array"}, "refused": {"type": "array"}}}
_S, _I, _B = "str", "int", "bool"
FOLDER_ROW = {"id": _I, "name": _S, "parent": _I, "path": _S}
TAG_ROW = {"id": _S, "name": _S, "color": _S, "guests": _I, "seed": _B}
JSON = {_S: {"type": ["string", "null"]}, _I: {"type": ["integer", "null"]}, _B: {"type": ["boolean", "null"]}}
LIST_PARAMS = {"filter": {"type": "string", "maxLength": 1024}, "fields": {"type": "string"},
               "sort": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
               "cursor": {"type": "string"}}


def _spec(fields: dict) -> Spec:
    return Spec({n: Field(n, t, sortable=True) for n, t in fields.items()})


def _list(fields: dict) -> dict:
    return {"type": "object", "required": ["items", "count", "next"], "properties": {
        "items": {"type": "array", "items": {"type": "object", "required": ["id"],
                                             "properties": {n: JSON[t] for n, t in fields.items()}}},
        "count": {"type": "integer"}, "next": {"type": ["string", "null"]}, "warnings": {"type": "array"}}}


FOLDER_BODY = {"type": "object", "additionalProperties": False, "required": ["name"], "properties": {
    "name": {"type": "string", "maxLength": 200}, "parent": {"type": ["integer", "null"]}}}
FOLDER_ONE = {"type": "object", "required": ["id", "name", "path", "digest"], "properties": {
    "id": {"type": "integer"}, "name": {"type": "string"}, "parent": {"type": ["integer", "null"]},
    "path": {"type": "string"}, "children": {"type": "array", "items": {"type": "integer"}},
    "digest": {"type": "string"}}}
GUESTS = {"type": "array", "minItems": 1, "maxItems": mf.MAX_GUESTS, "items": {"type": "string", "maxLength": 32}}
MEMBERS_BODY = {"type": "object", "additionalProperties": False, "required": ["guests"],
                "properties": {"guests": GUESTS}}
REMOVE_BODY = {"type": "object", "additionalProperties": False, "properties": {"guests": GUESTS}}
COLOR_BODY = {"type": "object", "additionalProperties": False,
              "properties": {"color": {"type": ["string", "null"], "maxLength": 16}}}
RENAME_BODY = {"type": "object", "additionalProperties": False, "required": ["to"],
               "properties": {"to": {"type": "string", "maxLength": 100}}}
SUMMARY = {
    "folders.list": "Дерево папок ВМ и шаблонов (одно на всю платформу; роль на папке действует на её гостей)",
    "folders.get": "Папка: имя, папка выше, вложенные (ETag — дайджест записи seed)",
    "folders.create": "Создать папку (вложенность — не больше 8 уровней)",
    "folders.put": "Переименовать или перенести папку (parent: null — на верхний уровень; If-Match — ETag папки)",
    "folders.delete": "Удалить пустую папку (без вложенных папок и гостей, в том числе невидимых вам)",
    "folders.members": "Перенести гостей («кластер/номер») в папку; «-» вместо папки — вывести из папок",
    "tags.list": "Метки видимых вам гостей (сколько) и метки с цветом из seed",
    "tags.put": "Цвет метки (color: #rrggbb; null — без цвета): seed, затем tag-style кластеров",
    "tags.delete": "Забыть цвет метки (сама метка остаётся у гостей)",
    "tags.add": "Добавить метку гостям («кластер/номер»)",
    "tags.remove": "Снять метку с гостей; без guests — со всех видимых вам гостей, которых вы можете менять",
    "tags.rename": "Переименовать метку у всех видимых вам гостей, которых вы можете менять (цвет — вместе с ней)",
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _b(request: web.Request) -> dict:
    return request.get("body") or {}


def _refused(exc: Refused) -> Problem:
    return Problem(exc.status, exc.code, exc.detail, **exc.extra)


def _fid(request: web.Request, *, none: bool = False) -> int | None:
    raw = request.match_info["id"]
    if none and raw == "-":
        return None
    if not raw.isdigit() or len(raw) > 6:
        raise Problem(404, "not-found", "нет такой папки")
    return int(raw)


def _change(op_id: str, priv: str, work, obj):
    """A change by the core: ``await work(env, run, request)`` → its outcome."""
    async def handler(request: web.Request, call) -> web.Response:
        async def fn(run):
            return await work(_env(request), run, request)
        return await changes.run(request, call, op_id, fn, obj=obj(request.match_info), privilege=priv)
    return handler


@operation("GET", "/folders", id="folders.list", privilege=READ, kind="list", summary=SUMMARY["folders.list"],
           params=LIST_PARAMS, response=_list(FOLDER_ROW))
async def folders_list(request: web.Request, call) -> web.Response:
    q = query.parse(_spec(FOLDER_ROW), request.query)
    try:
        rows = mf.listing(_env(request), changes.caller_of(call))
    except Refused as exc:
        raise _refused(exc) from None
    return query.respond(request, query.run(q, rows))


@operation("GET", "/folders/{id}", id="folders.get",
           etag=True, privilege=READ, kind="object", summary=SUMMARY["folders.get"],
           response=FOLDER_ONE)
async def folders_get(request: web.Request, call) -> web.Response:
    try:
        got = mf.one(_env(request), changes.caller_of(call), _fid(request))
    except Refused as exc:
        raise _refused(exc) from None
    return web.json_response(got, headers={"ETag": f'"{got["digest"]}"'})


@operation("GET", "/tags", id="tags.list", privilege=READ, kind="list", summary=SUMMARY["tags.list"],
           params=LIST_PARAMS, response=_list(TAG_ROW))
async def tags_list(request: web.Request, call) -> web.Response:
    q = query.parse(_spec(TAG_ROW), request.query)
    try:
        rows, warnings = await mf.tags(_env(request), changes.caller_of(call))
    except Refused as exc:
        raise _refused(exc) from None
    body = query.run(q, [{"id": r["name"], **r} for r in rows])
    body["warnings"] = warnings
    return query.respond(request, body)


def _register() -> None:  # noqa: PLR0915 - one operation after another
    folder = lambda m: f"folder:{m.get('id', 'new')}"  # noqa: E731
    tag = lambda m: f"tag:{m['name']}"  # noqa: E731

    async def create(env, run, rq):
        return await mf.create(env, run.caller, run, _b(rq))
    operation("POST", "/folders", id="folders.create", privilege=FOLDER, kind="global", change=True, dry_run=True,
              summary=SUMMARY["folders.create"], body=FOLDER_BODY,
              response=CHANGE)(_change("folders.create", FOLDER, create, folder))

    async def put(env, run, rq):
        return await mf.put(env, run.caller, run, _fid(rq), _b(rq), digest=changes.if_match(rq))
    operation("PUT", "/folders/{id}", id="folders.put", privilege=FOLDER, kind="global", change=True, dry_run=True,
              if_match=True, summary=SUMMARY["folders.put"], body=FOLDER_BODY,
              response=CHANGE)(_change("folders.put", FOLDER, put, folder))

    async def delete(env, run, rq):
        return await mf.delete(env, run.caller, run, _fid(rq), digest=changes.if_match(rq))
    operation("DELETE", "/folders/{id}", id="folders.delete", privilege=FOLDER, kind="global", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["folders.delete"],
              response=CHANGE)(_change("folders.delete", FOLDER, delete, folder))

    async def members(env, run, rq):
        return await mf.members(env, run.caller, run, _fid(rq, none=True), _b(rq).get("guests") or [])
    operation("POST", "/folders/{id}/members", id="folders.members", privilege=GUEST, kind="object", change=True,
              dry_run=True, summary=SUMMARY["folders.members"], body=MEMBERS_BODY,
              response=CHANGE)(_change("folders.members", GUEST, members, folder))

    async def tag_put(env, run, rq):
        return await mf.tag_put(env, run.caller, run, rq.match_info["name"], _b(rq))
    operation("PUT", "/tags/{name}", id="tags.put", privilege=TAG, kind="global", change=True, dry_run=True,
              summary=SUMMARY["tags.put"], body=COLOR_BODY, response=CHANGE)(_change("tags.put", TAG, tag_put, tag))

    async def tag_delete(env, run, rq):
        return await mf.tag_delete(env, run.caller, run, rq.match_info["name"])
    operation("DELETE", "/tags/{name}", id="tags.delete", privilege=TAG, kind="global", change=True, dry_run=True,
              summary=SUMMARY["tags.delete"], response=CHANGE)(_change("tags.delete", TAG, tag_delete, tag))

    async def tag_add(env, run, rq):
        return await mf.tag_add(env, run.caller, run, rq.match_info["name"], _b(rq).get("guests") or [])
    operation("POST", "/tags/{name}/add", id="tags.add", privilege=GUEST, kind="object", change=True, dry_run=True,
              summary=SUMMARY["tags.add"], body=MEMBERS_BODY, response=CHANGE)(_change("tags.add", GUEST, tag_add,
                                                                                       tag))

    async def tag_remove(env, run, rq):
        return await mf.tag_remove(env, run.caller, run, rq.match_info["name"], _b(rq).get("guests"))
    operation("POST", "/tags/{name}/remove", id="tags.remove", privilege=GUEST, kind="object", change=True,
              dry_run=True, summary=SUMMARY["tags.remove"], body=REMOVE_BODY,
              response=CHANGE)(_change("tags.remove", GUEST, tag_remove, tag))

    async def tag_rename(env, run, rq):
        return await mf.tag_rename(env, run.caller, run, rq.match_info["name"], _b(rq).get("to") or "")
    operation("POST", "/tags/{name}/rename", id="tags.rename", privilege=GUEST, kind="object", change=True,
              dry_run=True, summary=SUMMARY["tags.rename"], body=RENAME_BODY,
              response=CHANGE)(_change("tags.rename", GUEST, tag_rename, tag))


_register()
