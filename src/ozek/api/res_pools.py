# SPDX-License-Identifier: BUSL-1.1
"""Пулы ресурсов через интеграционный API (1.31.0, IaC; ``ozek.manage.pools``): the pools of every cluster with their
quota and usage, one pool with its ETag, a pool created or changed by ``PUT`` (``existing`` as SDN's: false — create,
true — change; ``If-Match`` — the ETag read), deleted (``confirm`` — its name), a pool made in EVI taken under
management, guests moved into a pool or out of the pools («-» in place of the pool). A nested pool is named in its URL
form — the console's: «prod~web» for prod/web."""
from __future__ import annotations

from aiohttp import web

from ..guests.core import Refused
from ..inventory import pools as P
from ..manage import pools as mp
from ..security import rbac
from . import changes, query
from .ops import operation
from .problems import Problem
from .query import Field, Spec

READ, WRITE, MEMBERS = mp.READ, mp.WRITE, mp.MEMBERS
CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}, "notes": {"type": "array"}}}
_S, _I, _F, _B = "str", "int", "float", "bool"
ROW = {"id": _S, "cluster": _S, "name": _S, "parent": _S, "title": _S, "priority": _S, "alert_pct": _I,
       "managed": _B, "in_evi": _B, **{f"quota_{k}": _I for k in P.KEYS}, **{f"used_{k}": _F for k in P.KEYS}}
SPEC = Spec({n: Field(n, t, sortable=True) for n, t in ROW.items()})
JSON = {_S: {"type": ["string", "null"]}, _I: {"type": ["integer", "null"]}, _F: {"type": ["number", "null"]},
        _B: {"type": ["boolean", "null"]}}
LIST = {"type": "object", "required": ["items", "count", "next"], "properties": {
    "items": {"type": "array", "items": {"type": "object", "required": ["id"],
                                         "properties": {n: JSON[t] for n, t in ROW.items()}}},
    "count": {"type": "integer"}, "next": {"type": ["string", "null"]}, "warnings": {"type": "array"}}}
LIST_PARAMS = {"filter": {"type": "string", "maxLength": 1024}, "fields": {"type": "string"},
               "sort": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
               "cursor": {"type": "string"}}
QUOTA = {"type": "object", "additionalProperties": False,
         "properties": {k: {"type": ["integer", "null"]} for k in P.KEYS}}     # the core's checks, its words
PRIORITY = {"type": ["string", "integer", "null"], "maxLength": 8}
POOL = {"type": "object", "required": ["id", "cluster", "name", "quota", "managed", "digest"], "properties": {
    "id": {"type": "string"}, "cluster": {"type": "string"}, "name": {"type": "string"},
    "parent": {"type": ["string", "null"]}, "title": {"type": "string"}, "priority": PRIORITY, "quota": QUOTA,
    "alert_pct": {"type": "integer"}, "managed": {"type": "boolean"}, "in_evi": {"type": "boolean"},
    "members": {"type": "array", "items": {"type": "integer"}},
    "pools_below": {"type": "array", "items": {"type": "string"}},
    "used": {"type": "object", "properties": {k: {"type": "number"} for k in P.KEYS}}, "digest": {"type": "string"}}}
BODY = {"type": "object", "additionalProperties": False, "properties": {
    "title": {"type": "string", "maxLength": 1000}, "priority": PRIORITY, "quota": QUOTA,
    "alert_pct": {"type": "integer"}, "existing": {"type": "boolean"}}}
MEMBERS_BODY = {"type": "object", "additionalProperties": False, "required": ["vmids"], "properties": {
    "vmids": {"type": "array", "minItems": 1, "maxItems": 1000,
              "items": {"type": "integer", "minimum": 100, "maximum": 999999999}}}}
MOVED = {"type": "object", "properties": {"message": {"type": "string"}, "object": {"type": "string"},
                                          "moved": {"type": "array"}, "refused": {"type": "array"},
                                          "notes": {"type": "array"}}}
SUMMARY = {
    "list": "Пулы ресурсов всех кластеров: квота, приоритет, занятые ресурсы (managed — в seed; in_evi — в EVI)",
    "get": "Пул ресурсов: параметры, гости, пулы ниже, занятое ими (ETag — дайджест записи seed)",
    "put": "Создать или изменить пул ресурсов (existing: false — только создать, true — только изменить; If-Match — "
           "ETag пула): seed, затем EVI",
    "delete": "Удалить пустой пул ресурсов (confirm — его имя)",
    "adopt": "Взять под управление пул, созданный в EVI вручную (и пулы выше него)",
    "members": "Перенести гостей в пул (квота проверяется до переноса); «-» вместо пула — вывести из пулов",
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _b(request: web.Request) -> dict:
    return request.get("body") or {}


def _pool(request: web.Request, *, none: bool = False) -> tuple[str, str | None]:
    """The cluster and the pool of the path (its URL form); ``none`` — «-» is «no pool»."""
    raw = request.match_info["pool"]
    if none and raw == "-":
        return request.match_info["cluster"], None
    name = P.from_url(raw)
    if name is None:
        raise Problem(404, "not-found", "нет такого пула")
    return request.match_info["cluster"], name


def _change(op_id: str, priv: str, work, *, none: bool = False):
    """A change of a pool by the core: ``await work(env, run, request, cluster, name)`` → its outcome."""
    async def handler(request: web.Request, call) -> web.Response:
        cluster, name = _pool(request, none=none)

        async def fn(run):
            return await work(_env(request), run, request, cluster, name)
        return await changes.run(request, call, op_id, fn, obj=f"{cluster}/{name or '-'}",
                                 scopes=rbac.scopes_of(cluster, None, name), privilege=priv)
    return handler


def _refused(exc: Refused) -> Problem:
    return Problem(exc.status, exc.code, exc.detail, **exc.extra)


@operation("GET", "/pools", id="pools.list", privilege=READ, kind="list", summary=SUMMARY["list"], params=LIST_PARAMS,
           response=LIST)
async def pools_list(request: web.Request, call) -> web.Response:
    q = query.parse(SPEC, request.query)
    try:
        rows, warnings = await mp.listing(_env(request), changes.caller_of(call))
    except Refused as exc:
        raise _refused(exc) from None
    body = query.run(q, rows)
    body["warnings"] = warnings
    return query.respond(request, body)


@operation("GET", "/pools/{cluster}/{pool}", id="pools.get",
           etag=True, privilege=READ, kind="object", summary=SUMMARY["get"],
           response=POOL)
async def pools_get(request: web.Request, call) -> web.Response:
    cluster, name = _pool(request)
    try:
        got = await mp.one(_env(request), changes.caller_of(call), cluster, name)
    except Refused as exc:
        raise _refused(exc) from None
    return web.json_response(got, headers={"ETag": f'"{got["digest"]}"'})


def _register() -> None:
    async def put(env, run, rq, cluster, name):
        body = _b(rq)
        return await mp.put(env, run.caller, run, cluster, name, body, existing=body.get("existing"),
                            digest=changes.if_match(rq))
    operation("PUT", "/pools/{cluster}/{pool}", id="pools.put", privilege=WRITE, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["put"], body=BODY,
              response=CHANGE)(_change("pools.put", WRITE, put))

    async def delete(env, run, rq, cluster, name):
        return await mp.delete(env, run.caller, run, cluster, name, confirm=rq.query.get("confirm"),
                               digest=changes.if_match(rq))
    operation("DELETE", "/pools/{cluster}/{pool}", id="pools.delete", privilege=WRITE, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["delete"],
              params={"confirm": {"type": "string", "maxLength": 100}},
              response=CHANGE)(_change("pools.delete", WRITE, delete))

    async def adopt(env, run, rq, cluster, name):
        return await mp.adopt(env, run.caller, run, cluster, name)
    operation("POST", "/pools/{cluster}/{pool}/adopt", id="pools.adopt", privilege=WRITE, kind="object", change=True,
              dry_run=True, summary=SUMMARY["adopt"], response=CHANGE)(_change("pools.adopt", WRITE, adopt))

    async def members(env, run, rq, cluster, name):
        return await mp.members(env, run.caller, run, cluster, name, _b(rq).get("vmids") or [])
    operation("POST", "/pools/{cluster}/{pool}/members", id="pools.members", privilege=MEMBERS, kind="object",
              change=True, dry_run=True, summary=SUMMARY["members"], body=MEMBERS_BODY,
              response=MOVED)(_change("pools.members", MEMBERS, members, none=True))


_register()
