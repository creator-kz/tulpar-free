# SPDX-License-Identifier: BUSL-1.1
"""The registry of the API's operations: every endpoint is an :class:`Operation` — its method, path, privilege,
summary and schemas, and its handler. Routes, the check of rights, the audit, the catalogue of privileges and the
OpenAPI document are all made from it (spec §6.3: «каждая операция API объявляет свою» привилегию).

``kind`` says how the privilege is checked:

* ``global`` — at «/» (the platform as a whole: the licence, the journal);
* ``list`` — granted somewhere; the handler shows the objects where it holds;
* ``object`` — granted somewhere; the handler checks the object's scopes and answers 404 where it does not hold (an
  object out of one's scopes is not said to exist);
* ``any`` — any signed-in principal (who am I, the catalogue of privileges);
* ``public`` — no sign-in (the index, the sign-in itself, the OpenAPI document)."""
from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from aiohttp import web

PREFIX = "/api/v1"
KINDS = ("global", "list", "object", "any", "public")


@dataclass(frozen=True)
class Operation:
    id: str
    method: str
    path: str
    privilege: str | None
    summary: str
    handler: Callable[..., Awaitable[Any]]
    kind: str = "global"
    params: dict = field(default_factory=dict)       # query parameter → JSON Schema
    response: dict = field(default_factory=dict)     # JSON Schema of the answer (200/201)
    audited: bool = True                             # False: the handler journals what it does (the sign-in)
    change: bool = False                             # a change: journaled before it is made, refused when it cannot be
    status: int = 200                                # the answer's status when all is well (the OpenAPI document)
    media: str = "application/json"                  # its media type
    body: dict | None = None                         # 1.25.0: the JSON Schema of the request's body (checked first)
    dry_run: bool = False                            # 1.25.0: a change of the guests' core: ``dry_run=true`` is taken
    if_match: bool = False                           # 1.25.0: a change of a configuration: ``If-Match`` is taken
    gate: str | None = "change"                      # 1.25.0: the site licence's gate of a change (None: always)
    raw_body: str | None = None                      # 1.26.0: the media type of a body streamed as is (an upload)
    etag: bool = False                               # 1.31.0: a read answers its object's ETag


REGISTRY: list[Operation] = []


def operation(method: str, path: str, *, id: str, privilege: str | None, summary: str, kind: str = "global",
              params: dict | None = None, response: dict | None = None, audited: bool = True,
              change: bool = False, status: int = 200, media: str = "application/json", body: dict | None = None,
              dry_run: bool = False, if_match: bool = False, gate: str | None = "change",
              raw_body: str | None = None, etag: bool = False):
    """Register the decorated ``async def handler(request, call)`` as an operation of ``/api/v1<path>``."""
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}")
    if dry_run and not change:
        raise ValueError(f"{id}: a dry run is of a change")

    def deco(fn):
        if any(op.id == id for op in REGISTRY):
            raise ValueError(f"operation {id} registered twice")
        REGISTRY.append(Operation(id=id, method=method, path=path, privilege=privilege, summary=summary,
                                  handler=fn, kind=kind, params=dict(params or {}), response=dict(response or {}),
                                  audited=audited, change=change, status=status, media=media, body=body,
                                  dry_run=dry_run, if_match=if_match, gate=gate, raw_body=raw_body,
                                  etag=etag))
        return fn
    return deco


def _endpoint(op: Operation):
    async def endpoint(request: web.Request) -> web.StreamResponse:
        got = await op.handler(request, request.get("call"))
        if isinstance(got, web.StreamResponse):
            return got
        return web.json_response(got)
    endpoint.op = op                                 # the pipeline finds the operation of a route by its handler
    return endpoint


def routes(registry: list[Operation] | None = None) -> list[web.RouteDef]:
    out = []
    for op in registry or REGISTRY:
        endpoint = _endpoint(op)
        out.append(web.route(op.method, PREFIX + op.path, endpoint))
        if op.path == "":                        # the index: «/api/v1» and, as the document names it, «/api/v1/»
            out.append(web.route(op.method, PREFIX + "/", endpoint))
    return out


def of(request: web.Request) -> Operation | None:
    """The operation the request was routed to (None: no route, a method not allowed)."""
    route = getattr(request.match_info, "route", None)
    return getattr(getattr(route, "handler", None), "op", None)


async def json_body(request: web.Request) -> dict:
    """The request's body as a JSON object (bounded by the application's ``client_max_size``)."""
    from .problems import Problem
    raw = await request.read()
    try:
        got = json.loads(raw or b"{}")
    except ValueError:
        raise Problem(400, "bad-request", "тело запроса — объект JSON") from None
    if not isinstance(got, dict):
        raise Problem(400, "bad-request", "тело запроса — объект JSON")
    return got


def iso(ts: float | None) -> str | None:
    """A moment for a person and a program: ISO 8601 in UTC (``2026-12-01T12:00:00Z``)."""
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
