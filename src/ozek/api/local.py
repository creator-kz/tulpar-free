# SPDX-License-Identifier: BUSL-1.1
"""The console's way into the integration API (the owner's decision: «Консоль будет ходить через этот API»).

``POST /api/v1/local/token`` gives the console a token for a person it signed in — only over the node's own socket
(``/run/ozek-api/local.sock``, 0600) and only to root on the other side of it (``SO_PEERCRED``); over TCP there is no
such address. On that socket the console says whose call it is: ``X-Tulpar-Client-IP`` (the person's address goes to
the journal) and ``X-Tulpar-Via: console``; anywhere else these headers are not read.

:func:`call` is the other way: the operation run inside the console with the person's grants and the API's audit
(``via: console-local``), for when the service does not answer — the console never shows less than it may, nor more."""
from __future__ import annotations

import asyncio
import json
import socket
import struct
import time
import urllib.parse
from collections.abc import AsyncIterator
from typing import Any

from aiohttp import web
from multidict import CIMultiDict, MultiDict, MultiDictProxy

from ..security import rbac
from . import ops, tokens
from .auth import Call, relevant_groups
from .ops import iso, json_body, operation
from .problems import Problem


def peer_uid(request: web.Request) -> int | None:
    """The uid of the process at the other end of the local socket (None: not a unix socket)."""
    tr = request.transport
    sock = tr.get_extra_info("socket") if tr is not None else None
    if sock is None or getattr(sock, "family", None) != socket.AF_UNIX:
        return None
    try:
        _pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                              struct.calcsize("3i")))
    except OSError:
        return None
    return uid


@operation("POST", "/local/token", id="local.token", privilege=None, kind="public", audited=False, status=200,
           summary="Токен человека, вошедшего в консоль (только локальный сокет узла и только root)",
           params={"user": {"type": "string"}, "provider": {"type": ["string", "null"]},
                   "groups": {"type": "array", "items": {"type": "string"}}, "tfa": {"type": "boolean"},
                   "auth_time": {"type": "number"}, "legacy_admin": {"type": "boolean"}},
           response={"type": "object", "required": ["token", "expires"],
                     "properties": {"token": {"type": "string"}, "expires": {"type": "string"}}})
async def local_token(request: web.Request, call) -> dict:
    if not request.get("local"):
        raise Problem(404, "not-found", "такого адреса в API нет")
    if peer_uid(request) != 0:
        raise Problem(403, "forbidden", "токен консоли выдаётся только процессу root этого узла")
    st = request.app["api"]
    body = await json_body(request)
    user = body.get("user")
    if not isinstance(user, str) or not user or len(user) > 256:
        raise Problem(400, "bad-request", "нужно имя пользователя user")
    groups = [str(g) for g in body.get("groups") or [] if isinstance(g, str)][:512]
    principal = tokens.Principal(kind="user", name=user, provider=body.get("provider") or None,
                                 groups=relevant_groups(groups, st.security.config()), tfa=bool(body.get("tfa")),
                                 auth_time=float(body.get("auth_time") or st.clock()),
                                 legacy_admin=bool(body.get("legacy_admin")))
    grants = st.grants.of(principal)
    if grants.empty:
        raise Problem(403, "no-roles", "у субъекта нет ролей — обратитесь к администратору платформы")
    token, _jti, exp = tokens.mint(st.key, principal, now=st.clock())
    st.audit.change(Call(principal=principal, grants=grants, ip=st.client_ip(request), via="console"), "local.token",
                    result="ok")
    return {"token": token, "expires": iso(exp)}


# -- the operation in the console ---------------------------------------------------------------------------------

class Local:
    """The API's state inside the console (made on the first call: its own journal sums, the node reports' cache)."""

    def __init__(self, app: web.Application, state_dir):
        self.app = app
        self.state_dir = state_dir
        self._state = None

    def state(self):
        if self._state is None:
            from .app import ApiState
            self._state = ApiState(self.app, security=self.app["security"], state_dir=self.state_dir, backend=None,
                                   clock=time.time)
        return self._state

    def flush(self) -> None:
        if self._state is not None:
            self._state.audit.flush(force=True)


class _Stream:
    """A body handed over as chunks (1.26.0: an upload of the console) — read as an aiohttp request's ``content``."""

    def __init__(self, chunks: AsyncIterator[bytes]):
        self._chunks = chunks

    def iter_chunked(self, _n: int) -> AsyncIterator[bytes]:
        return self._chunks


class _Request(dict):
    """What an operation reads of its request: the application's state, the method and the path, the query, the path's
    values, the headers and the body (or, for an upload, its stream: ``content`` and ``content_length``)."""

    def __init__(self, app: dict, method: str, path: str, query: dict, match_info: dict, headers: dict,
                 body: bytes = b"", stream: AsyncIterator[bytes] | None = None, length: int | None = None):
        super().__init__()
        self.app = app
        self.method = method
        self.path = path
        self.query = MultiDictProxy(MultiDict({k: str(v) for k, v in (query or {}).items()}))
        self.match_info = match_info
        self.headers = CIMultiDict(headers)
        self.host = self.headers.get("Host")     # 1.38.0: the console's link of a guest names its console's host
        self.transport = None
        self._body = body
        self.content = _Stream(stream) if stream is not None else None
        self.content_length = length

    async def read(self) -> bytes:
        return self._body


def find(method: str, path: str) -> tuple[ops.Operation | None, dict]:
    """The operation of ``method path`` (``path`` below ``/api/v1``) and the values of its placeholders."""
    parts = path.strip("/").split("/") if path.strip("/") else []
    for op in ops.REGISTRY:
        if op.method != method:
            continue
        mine = op.path.strip("/").split("/") if op.path.strip("/") else []
        if len(mine) != len(parts):
            continue
        values = {}
        for a, b in zip(mine, parts, strict=True):
            if a.startswith("{") and a.endswith("}"):
                values[a[1:-1]] = urllib.parse.unquote(b)     # as aiohttp gives the service's handlers
            elif a != b:
                break
        else:
            return op, values
    return None, {}


async def call(app: web.Application, session: Any, method: str, path: str, params: dict | None = None, *,
               body: dict | None = None, headers: dict | None = None, ip: str = "",
               lang: str | None = None, stream: AsyncIterator[bytes] | None = None,
               length: int | None = None) -> tuple[int, dict, dict]:
    """Run the operation in the console for the person of ``session`` — as the service would: the right, the body by
    its schema, a change journaled before it is made (``via: console-local``), the operation's own mechanics (its
    ``Idempotency-Key`` in ``headers``, its dry run in ``params``). → (status, the JSON answer, its headers); a refusal
    is :class:`Problem` as the API would answer."""
    from ..security.service import AuditUnavailable
    from .app import _audit, _rights, run_operation
    holder: Local = app["api_local"]
    st = holder.state()
    op, values = find(method, path)
    if op is None:
        raise Problem(404, "not-found", "такого адреса в API нет")
    principal = tokens.Principal(kind="user", name=session.user, provider=getattr(session, "provider", None),
                                 groups=tuple(getattr(session, "groups", ()) or ()), tfa=False,
                                 auth_time=float(getattr(session, "created", 0) or 0),
                                 legacy_admin=bool(getattr(session, "legacy_admin", False)))
    grants = getattr(session, "grants", None)
    if not isinstance(grants, rbac.Grants):
        grants = st.grants.of(principal)
    who = Call(principal=principal, grants=grants, ip=ip or getattr(session, "ip", "") or "local",
               via="console-local")
    hdrs = dict(headers or {})
    if lang:
        hdrs["Accept-Language"] = lang
    raw = json.dumps(body, ensure_ascii=False).encode() if body is not None else b""
    req = _Request({"api": st, "tk": app["tk"], "security": app["security"]}, method, ops.PREFIX + path, params or {},
                   values, hdrs, raw, stream=stream, length=length)
    status, code = 500, None
    try:
        _rights(op, who)
        resp = await run_operation(st, req, op, who)
        status = resp.status
        got = json.loads(resp.body) if getattr(resp, "body", None) else {}
        return status, got, dict(resp.headers)
    except Problem as p:
        status, code = p.status, p.code
        raise
    except AuditUnavailable:
        status, code = 503, "audit-unavailable"
        raise Problem(503, code, "журнал аудита недоступен — изменения запрещены до его восстановления (чтение "
                                 "доступно)") from None
    finally:
        await asyncio.to_thread(_audit, st, req, op, who, who.ip, status, code, False)
