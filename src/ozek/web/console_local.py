# SPDX-License-Identifier: BUSL-1.1
"""The console's local socket (1.33.0): the integration API's way into the console's process, for the sections whose
state lives there — VDI's service, its thin clients' registry and its sign-ins (the console's data plane: the portal,
the gateways, the clients). The API authenticates, authorizes, journals and repeats (``Idempotency-Key``) as for any
operation; the work runs here, in the core the console's own forms call (docs/STAGE33.md).

``POST /call/{op}`` on ``/run/ozek/console.sock`` (0600, ``RuntimeDirectory=ozek`` of ``ozek.service``; only root at
the other end — ``SO_PEERCRED``): ``{"caller": {name, grants: {by_scope, roles}, ip, via, idem}, "dry": bool,
"args": {…}}`` → ``{"ok": true, "message", "object", "data", "notes", "plan", "writes"}`` for a change, ``{"ok": true,
"value"}`` for a read, ``{"ok": false, "status", "code", "detail"}`` for a refusal. The operations are registered by
the closed part (:func:`register`); an unknown one — 404."""
from __future__ import annotations

import contextlib
import functools
import json
import logging
import os
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from aiohttp import web

from ..guests.core import Caller, Env, Outcome, Refused, Run
from ..security import rbac

log = logging.getLogger("ozek.console_local")
SOCK = Path(os.environ.get("OZEK_CONSOLE_SOCK", "/run/ozek/console.sock"))
HANDLERS: dict[str, Callable[..., Awaitable[Any]]] = {}
MAX_BODY = 1 << 20
_dumps = functools.partial(json.dumps, default=str, ensure_ascii=False)


def register(op: str, fn: Callable[..., Awaitable[Any]]) -> None:
    """``fn(env, caller, run, **args)`` — an operation the API may call in the console's process."""
    HANDLERS[op] = fn


def caller_json(caller: Caller) -> dict:
    return {"name": caller.name, "ip": caller.ip, "via": caller.via, "idem": caller.idem,
            "grants": {"by_scope": {k: sorted(v) for k, v in caller.grants.by_scope.items()},
                       "roles": list(caller.grants.roles)}}


def caller_of(doc: dict) -> Caller:
    g = doc.get("grants") or {}
    grants = rbac.Grants(by_scope={str(k): frozenset(str(x) for x in v) for k, v in (g.get("by_scope") or {}).items()},
                         roles=tuple(str(x) for x in g.get("roles") or ()))
    return Caller(name=str(doc.get("name") or "?"), grants=grants, ip=str(doc.get("ip") or ""),
                  via=str(doc.get("via") or "api"), idem=doc.get("idem"))


def outcome_json(out: Any, run: Run) -> dict:
    if isinstance(out, Outcome):
        return {"ok": True, "message": out.message, "object": out.obj, "data": out.data, "cluster": out.cluster,
                "notes": run.notes, "plan": run.plan, "writes": run.writes}
    return {"ok": True, "value": out}


async def handle(request: web.Request) -> web.Response:
    from ..api.local import peer_uid
    if peer_uid(request) not in (0, os.getuid()):
        return web.json_response({"ok": False, "status": 403, "code": "forbidden",
                                  "detail": "сокет консоли — только для процессов root этого узла"}, status=403)
    fn = HANDLERS.get(request.match_info["op"])
    if fn is None:
        return web.json_response({"ok": False, "status": 404, "code": "not-found", "detail": "нет такой операции"},
                                 status=404)
    try:
        doc = await request.json()
        caller = caller_of(doc["caller"])
        args = dict(doc.get("args") or {})
    except (ValueError, KeyError, TypeError, AttributeError):
        return web.json_response({"ok": False, "status": 400, "code": "invalid", "detail": "неверный вызов"},
                                 status=400)
    env = Env(request.app["console"])
    run = Run(env, caller, dry=bool(doc.get("dry")))
    try:
        out = await fn(env, caller, run, **args)
    except Refused as exc:
        return web.json_response({"ok": False, "status": exc.status, "code": exc.code, "detail": str(exc.detail),
                                  "extra": exc.extra or {}}, dumps=_dumps)
    except TypeError as exc:          # arguments the operation does not take
        log.warning("console socket: %s: %s", request.match_info["op"], exc)
        return web.json_response({"ok": False, "status": 400, "code": "invalid", "detail": "неверный вызов"},
                                 status=400)
    except Exception:  # noqa: BLE001 - the API is told, the console goes on
        log.exception("console socket: %s failed", request.match_info["op"])
        return web.json_response({"ok": False, "status": 500, "code": "internal",
                                  "detail": "операция в консоли не выполнена — подробности в журнале службы ozek"},
                                 status=500)
    return web.json_response(outcome_json(out, run), dumps=_dumps)


def make_app(console: web.Application) -> web.Application:
    app = web.Application(client_max_size=MAX_BODY)
    app["console"] = console
    app.router.add_post("/call/{op}", handle)
    return app


async def start(console: web.Application, sock: Path) -> web.AppRunner:
    """The socket of this console (its directory 0700, the socket 0600); the runner's ``cleanup()`` closes it and
    removes the file (asyncio does, unless another process has put its own socket there since)."""
    sock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(FileNotFoundError):
        sock.unlink()
    runner = web.AppRunner(make_app(console), access_log=None)
    await runner.setup()
    old = os.umask(0o177)
    try:
        await web.UnixSite(runner, str(sock)).start()
    finally:
        os.umask(old)
    os.chmod(sock, 0o600)
    log.info("the console's local socket: %s", sock)
    return runner
