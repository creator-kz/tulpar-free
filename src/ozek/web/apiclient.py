# SPDX-License-Identifier: BUSL-1.1
"""The console's client of the integration API (1.24.0, docs/STAGE24.md): its pages read through the API over the
node's own socket with the person's token — the API decides what the person sees and journals it with the person's
address. When the service does not answer, the console runs the same operation itself (``ozek.api.local.call``) and
says so on the page."""
from __future__ import annotations

import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

from tulpar.web import app as core

from .. import i18n

SOCK = Path(os.environ.get("OZEK_API_SOCK", "/run/ozek-api/local.sock"))
BASE = "http://ozek-api/api/v1"           # the host is a name only: the connection is the socket
TIMEOUT = 5.0
RENEW_S = 300.0                            # a token with less than this left is made again
NOTE = "Служба API не отвечает — данные прочитаны консолью напрямую"
NOTE_CHANGE = "Служба API не отвечает — изменение выполнено консолью с теми же правами и записью в журнал"
TIMED_OUT = "Служба API не ответила вовремя — изменение могло быть выполнено: проверьте результат, прежде чем повторять"


class ApiUnavailable(Exception):
    """No socket, no answer within the time, or a failure of the service (5xx)."""


class ApiTimedOut(ApiUnavailable):
    """1.33.0: the service took a change and gave no answer within the time — it may have been made, so the console
    never runs it a second time (VDI's long changes wait for EVI and the network)."""


class ApiProblem(Exception):
    """A refusal of the API: its status, code and words; ``extra`` — the problem's other fields (1.37.0: ``errors`` of a
    form the page shows again with them)."""

    def __init__(self, status: int, code: str, detail: str, extra: dict | None = None):
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail
        self.extra = dict(extra or {})


def _session(request: web.Request):
    sess = request.get("session") or core._session(request)
    if sess is None:
        raise ApiProblem(401, "unauthenticated", "нет сеанса консоли")
    return sess


def _headers(request: web.Request) -> dict[str, str]:
    return {"X-Tulpar-Client-IP": core.client_ip(request), "X-Tulpar-Via": "console",
            "Accept-Language": i18n.current()}


async def _send(method: str, path: str, *, headers: dict, params: dict | None = None,
                json_body: dict | None = None, timeout: float = TIMEOUT) -> tuple[int, Any]:
    status, body, _headers = await _send3(method, path, headers=headers, params=params, json_body=json_body,
                                          timeout=timeout)
    return status, body


async def _send3(method: str, path: str, *, headers: dict, params: dict | None = None,
                 json_body: dict | None = None, timeout: float = TIMEOUT) -> tuple[int, Any, dict]:
    if not SOCK.exists():
        raise ApiUnavailable(f"нет сокета {SOCK}")
    try:
        async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=str(SOCK)),
                                         timeout=aiohttp.ClientTimeout(total=timeout)) as s:
            async with s.request(method, BASE + path, params=params, json=json_body, headers=headers) as r:
                body = await r.json(content_type=None) if r.content_length != 0 else {}
                return r.status, body, dict(r.headers)
    except TimeoutError as exc:          # aiohttp's server timeouts too: the request was taken, no answer came
        raise ApiTimedOut(str(exc) or type(exc).__name__) from None
    except (OSError, aiohttp.ClientError, ValueError) as exc:
        raise ApiUnavailable(str(exc) or type(exc).__name__) from None


def _problem(status: int, body: Any) -> ApiProblem:
    body = body if isinstance(body, dict) else {}
    return ApiProblem(status, str(body.get("type", "")).rsplit(":", 1)[-1] or "bad-request",
                      str(body.get("detail") or ""),
                      {k: v for k, v in body.items() if k not in ("type", "title", "status", "detail", "instance")})


async def _token(request: web.Request, sess, *, again: bool = False) -> str:
    token, exp = getattr(sess, "api_token", None), float(getattr(sess, "api_exp", 0) or 0)
    if token and not again and exp - time.time() > RENEW_S:
        return token
    who = {"user": sess.user, "provider": getattr(sess, "provider", None),
           "groups": list(getattr(sess, "groups", ()) or ()), "tfa": False,
           "auth_time": float(getattr(sess, "created", 0) or time.time()),
           "legacy_admin": bool(getattr(sess, "legacy_admin", False))}
    status, body = await _send("POST", "/local/token", headers=_headers(request), json_body=who)
    if status >= 500:
        raise ApiUnavailable(f"HTTP {status}")
    if status != 200:
        raise _problem(status, body)
    sess.api_token = body["token"]
    sess.api_exp = datetime.fromisoformat(body["expires"].replace("Z", "+00:00")).timestamp()
    return sess.api_token


async def get(request: web.Request, path: str, params: dict | None = None) -> dict:
    """``GET /api/v1<path>`` as the person of the request."""
    sess = _session(request)
    for again in (False, True):
        token = await _token(request, sess, again=again)
        status, body = await _send("GET", path, params=params,
                                   headers={**_headers(request), "Authorization": f"Bearer {token}"})
        if status == 401 and not again:
            continue                               # the token was revoked or ended: one new one
        if status >= 500:
            raise ApiUnavailable(f"HTTP {status}")
        if status >= 400:
            raise _problem(status, body)
        return body if isinstance(body, dict) else {}
    raise ApiProblem(401, "unauthenticated", "токен API не принят")


async def read(request: web.Request, path: str, params: dict | None = None) -> tuple[dict, str | None]:
    """Through the API; when it does not answer — the same operation in the console. → (the answer, the page's note:
    None or :data:`NOTE`). A refusal of the API is :class:`ApiProblem`, never a reason to read around it."""
    try:
        return await get(request, path, params), None
    except ApiUnavailable:
        from ..api import local
        from ..api.problems import Problem
        sess = _session(request)
        try:
            _status, body, _headers = await local.call(request.app, sess, "GET", path, params,
                                                       ip=core.client_ip(request), lang=i18n.current())
        except Problem as p:
            raise ApiProblem(p.status, p.code, p.detail, p.extra) from None
        return body, NOTE


CHANGE_TIMEOUT = 60.0                      # a change waits for EVI's answer (a task is started, not waited for)


async def change(request: web.Request, method: str, path: str, body: dict | None = None, *,
                 params: dict | None = None, idem: str | None = None,
                 headers: dict[str, str] | None = None, timeout: float | None = None,
                 here: bool = False) -> tuple[int, dict, str | None]:
    """A change ``method /api/v1<path>`` as the person of the request (1.25.0) → (status, the answer, the page's note:
    None or :data:`NOTE_CHANGE`). ``idem`` — the form's own key (``Idempotency-Key``): a second submit gets the first
    answer. When the service does not answer, the console runs the same operation itself with the API's rights and
    journal; a refusal of the API is :class:`ApiProblem` — never a reason to change around it, and so is a 5xx answer
    (the service may have sent the change before it broke: the console never sends it a second time), and so is a
    refusal the console's own run gives again under the form's key. A change the service took and did not answer
    within ``timeout`` (:data:`CHANGE_TIMEOUT`) is 504 ``api-timeout``: it may have been made, it is not run again.
    ``here`` — the console runs it itself at once (1.37.0: a body larger than the service takes — a vendor's long list
    of revocations), with the same rights and journal, and no note."""
    sess = _session(request)
    extra = {**(headers or {}), **({"Idempotency-Key": idem} if idem else {})}
    if here:
        status, got = await _here(request, sess, method, path, params, body, extra)
        return status, got, None
    try:
        for again in (False, True):
            token = await _token(request, sess, again=again)
            status, got, _h = await _send3(method, path, params=params, json_body=body if body is not None else {},
                                           headers={**_headers(request), **extra,
                                                    "Authorization": f"Bearer {token}"},
                                           timeout=timeout or CHANGE_TIMEOUT)
            if status == 401 and not again:
                continue
            if status >= 400:                       # a 5xx too: an answer — the change may have been sent
                raise _problem(status, got)
            return status, got if isinstance(got, dict) else {}, None
        raise ApiProblem(401, "unauthenticated", "токен API не принят")
    except ApiTimedOut:
        raise ApiProblem(504, "api-timeout", TIMED_OUT) from None
    except ApiUnavailable:
        status, got = await _here(request, sess, method, path, params, body, extra)
        return status, got, NOTE_CHANGE


async def _here(request: web.Request, sess: Any, method: str, path: str, params: dict | None, body: dict | None,
                extra: dict) -> tuple[int, dict]:
    """The change run in the console itself (``ozek.api.local.call``): the API's rights, body and journal."""
    from ..api import local
    from ..api.problems import Problem
    try:
        status, got, _h = await local.call(request.app, sess, method, path, params,
                                           body=body if body is not None else {}, headers=extra,
                                           ip=core.client_ip(request), lang=i18n.current())
    except Problem as p:
        raise ApiProblem(p.status, p.code, p.detail, p.extra) from None
    if status >= 400:                               # a refusal given again under the form's key
        raise _problem(status, got) from None
    return status, got


def epoch(text: str | None) -> float | None:
    """An ISO moment of the API → seconds (the console's pages count in seconds)."""
    if not text:
        return None
    return datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()
