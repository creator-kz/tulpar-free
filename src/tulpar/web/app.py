# SPDX-License-Identifier: BUSL-1.1
"""Tulpar web UI / REST API (aiohttp).

Security model
  * TLS only; the certificate of the PVE node is reused when available.
  * Login is verified against the local Proxmox VE API (same users/realms/TFA as
    the PVE GUI). Only users with Sys.Modify on / (e.g. root@pam) may log in.
  * Server-side sessions (random 256-bit id, HttpOnly+Secure+SameSite=Strict
    cookie, idle timeout) and a per-session CSRF token required on every
    state-changing request (header X-CSRF-Token).
  * Strict CSP (no inline scripts), no external resources, request size limits,
    login rate limiting per client address.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets as pysecrets
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from aiohttp import ClientSession, ClientTimeout, TCPConnector, web

from .. import __version__, durable, evi, ext, realms
from .. import secrets as secrets_mod
from ..config import SeedError, all_guests, load_schema, resolve, summarize
from ..jobs import JobManager

log = logging.getLogger("tulpar.web")
STATIC = Path(__file__).parent / "static"
SESSION_COOKIE = "tulpar_sid"
SESSION_IDLE = 30 * 60
SESSION_MAX = 12 * 3600
LOGIN_WINDOW = 300
LOGIN_MAX_FAILS = 5          # one address with one account in the window
LOGIN_MAX_FAILS_IP = 20      # one address with any accounts
LOGIN_MAX_KEYS = 10_000      # past this many addresses and pairs the forgotten ones are dropped (at most once a second)
LOGIN_MAX_KEYS_HARD = 200_000   # and past this the oldest go too: a scan from many addresses holds no more memory
# the journal's reason of a refusal (LoginGuard.refused)
LIMIT_REASON = {"address": "лимит неудачных входов с адреса",
                "account": "лимит неудачных входов с адреса в эту учётную запись"}


class LoginGuard:
    """Failed sign-ins in the window (the audit of 1.18.0: AUTH-02, VDI-01, VDI-02, DAST-01).

    * an attempt counts from the moment it is made — before the password is checked: twenty attempts at once used to
      pass a limit of five, each checked before any of them had failed;
    * by the pair «address + account» (``LOGIN_MAX_FAILS``) and by the address alone (``LOGIN_MAX_FAILS_IP``);
    * a success forgives its own pair only: one's own account no longer wipes the address's failures with others;
    * the console and VDI keep a guard each: a user's typos at the VDI portal never close the console to an address;
    * an IPv6 address counts by its /64: one host has the whole network to change its address in.
    """

    def __init__(self, *, window: float = LOGIN_WINDOW, per_pair: int = LOGIN_MAX_FAILS,
                 per_ip: int = LOGIN_MAX_FAILS_IP, clock=time.time):
        self.window, self.per_pair, self.per_ip, self.clock = window, per_pair, per_ip, clock
        self.pairs: dict[tuple[str, str], list[float]] = {}
        self.ips: dict[str, list[float]] = {}
        self._said: dict[str, float] = {}         # address → the start of the refusal the journal was told of
        self._pruned = -1e18

    @staticmethod
    def account(name: str | None) -> str:
        return str(name or "").strip().lower()[:256]

    @staticmethod
    def source(ip: str) -> str:
        """What an address counts as: itself (IPv4, an IPv4 mapped into IPv6), the /64 of an IPv6 address."""
        import ipaddress
        try:
            a = ipaddress.ip_address(str(ip).split("%", 1)[0])
        except ValueError:
            return str(ip)[:64]
        if a.version == 6 and a.ipv4_mapped is not None:
            return str(a.ipv4_mapped)
        return str(ipaddress.ip_network(f"{a}/64", strict=False)) if a.version == 6 else str(a)

    def _prune(self, now: float) -> None:
        if len(self.ips) + len(self.pairs) + len(self._said) <= LOGIN_MAX_KEYS or now - self._pruned < 1.0:
            return
        self._pruned = now
        for table in (self.ips, self.pairs):
            for k in [k for k, v in table.items() if not v or now - v[-1] >= self.window]:
                del table[k]
            if len(table) > LOGIN_MAX_KEYS_HARD:
                for k in sorted(table, key=lambda k: table[k][-1])[:len(table) - LOGIN_MAX_KEYS_HARD // 2]:
                    del table[k]
        self._said = {k: v for k, v in self._said.items() if now - v < self.window}

    def _fresh(self, table: dict, key, now: float) -> list[float]:
        got = [t for t in table.get(key, ()) if now - t < self.window]
        if got:
            table[key] = got
        else:
            table.pop(key, None)
        return got

    def refused(self, ip: str, account: str | None = None) -> str | None:
        """Why a sign-in from ``ip`` (as ``account``) waits now: «address», «account» — or None."""
        now, src = self.clock(), self.source(ip)
        if len(self._fresh(self.ips, src, now)) >= self.per_ip:
            return "address"
        if account is not None and len(self._fresh(self.pairs, (src, self.account(account)), now)) >= self.per_pair:
            return "account"
        return None

    def attempt(self, ip: str, account: str | None) -> tuple:
        """Count an attempt now, before the password is checked; → its token for :meth:`ok` / :meth:`release`."""
        t, src, acct = self.clock(), self.source(ip), self.account(account)
        self._prune(t)
        self.ips.setdefault(src, []).append(t)
        self.pairs.setdefault((src, acct), []).append(t)
        return src, acct, t

    def release(self, token: tuple) -> None:
        """The attempt was no attempt at a password (the service was down, the password was right and a second
        factor follows): it does not count."""
        ip, acct, t = token
        for table, key in ((self.ips, ip), (self.pairs, (ip, acct))):
            got = table.get(key)
            if got and t in got:
                got.remove(t)

    def ok(self, token: tuple) -> None:
        """A sign-in succeeded: its attempt and the failures of the same account from the same address are forgiven
        — not the address's failures with other accounts."""
        self.release(token)
        self.pairs.pop((token[0], token[1]), None)

    def fail(self, ip: str, account: str | None) -> None:
        """A failure counted after the fact (a refusal that came with no attempt of its own)."""
        self.attempt(ip, account)

    def first_refusal(self, ip: str) -> bool:
        """Is this the first refusal of ``ip`` in its window — the one the journal is told of (AUTH-04)?"""
        now, src = self.clock(), self.source(ip)
        if now - self._said.get(src, -1e18) < self.window:
            return False
        self._prune(now)
        self._said[src] = now
        return True

    def clear(self) -> None:
        self.pairs.clear()
        self.ips.clear()
        self._said.clear()

    def __len__(self) -> int:
        return len(self.ips)


def client_ip(request) -> str:
    """The address of the person: the peer's, or — when the peer is a proxy the console trusts (the security policy's
    ``trusted_proxies``) — the last address of «X-Forwarded-For» that is no such proxy. Without trusted proxies the
    header is never read: anyone could write it (AUTH-02 — behind a proxy every person shared one counter)."""
    peer = request.remote or "?"
    sec = request.app.get("security") if hasattr(request, "app") else None
    nets = tuple(sec.trusted_proxies()) if sec is not None and hasattr(sec, "trusted_proxies") else ()
    if not nets or not _in_nets(peer, nets):
        return peer
    for part in reversed([x.strip() for x in request.headers.get("X-Forwarded-For", "").split(",") if x.strip()]):
        if not _in_nets(part, nets):
            return part if _is_ip(part) else peer
    return peer


def _is_ip(text: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _in_nets(addr: str, nets) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(a in n for n in nets if n.version == a.version)


class AuthError(Exception):
    pass


class TfaRequired(AuthError):
    """The password is right and the account has two-factor authentication: the sign-in needs its second step.
    ``challenge`` is the cluster's short-lived partial ticket for that step (not the password)."""

    def __init__(self, user: str, challenge: str | None = None):
        super().__init__("требуется код двухфакторной аутентификации")
        self.user = user
        self.challenge = challenge


def tfa_answer(code: str) -> str:
    """The second factor as the cluster takes it: six to eight digits — a code of an authenticator application,
    anything else — a recovery key."""
    code = "".join(str(code).split())
    return f"totp:{code}" if code.isdigit() and 6 <= len(code) <= 8 else f"recovery:{code}"


@dataclass
class Session:
    user: str
    csrf: str
    created: float = field(default_factory=time.time)
    last: float = field(default_factory=time.time)
    # set by the console's login (ozek.security): directory, groups, role grants and the policy they came from
    provider: str | None = None
    groups: tuple = ()
    legacy_admin: bool = True
    grants: Any = None
    policy_version: int | None = None
    display: str | None = None
    ip: str = ""                    # the address the session was opened from (the list of sessions)
    # the account checked again while the session lasts (ozek.security.recheck, AUTH-06)
    checked: float = field(default_factory=time.time)
    failing_since: float | None = None
    uploads: dict = field(default_factory=dict)    # one-time tokens of the upload forms: {token: (path, until)}
    # 1.24.0: the person's token of the integration API (the console reads through it) and its end
    api_token: str | None = None
    api_exp: float = 0.0


# a page's automatic request (a refresh, a poll of a job's log) says so: it is no activity of the person, and a tab
# left open no longer keeps a session from idling out (AUTH-06: one poll every 10 s did)
BACKGROUND = "X-Tulpar-Background"


def touch(request, sess: Session) -> None:
    """The person's request is activity; a page's automatic GET is not."""
    if request.method in ("GET", "HEAD") and request.headers.get(BACKGROUND) == "1":
        return
    sess.last = time.time()


def end_session(request, sess: Session) -> None:
    """Drop ``sess`` (its cookie names it) from the sessions."""
    state: State = request.app["state"]
    for sid in [k for k, v in state.sessions.items() if v is sess]:
        state.sessions.pop(sid, None)


async def recheck(request, sess: Session) -> str | None:
    """Why the session ends now — the account looked up again by ``app["session_recheck"]`` (the console sets it:
    ozek.security.recheck) — or None."""
    hook = request.app.get("session_recheck")
    if hook is None:
        return None
    why = await hook(request, sess)
    if why:
        end_session(request, sess)
    return why


class PveAuth:
    """Validate credentials with the node's own API service (/access/ticket). 1.22.0 (docs/STAGE22.md): the base
    system has no web service; its API service answers on the loopback (``http://127.0.0.1:85``), so no TLS here."""

    def __init__(self, url: str = "http://127.0.0.1:85"):
        self.url = url

    async def login(self, username: str, password: str, otp: str | None = None) -> str:
        """The REST API and the deployment wizard: PVE administrators only (Sys.Modify and VM.Allocate on /)."""
        user, admin = await self.authenticate(username, password, otp)
        if not admin:
            raise AuthError("недостаточно прав: нужна роль администратора платформы")
        return user

    def _session(self) -> ClientSession:
        return ClientSession(timeout=ClientTimeout(total=20), connector=TCPConnector())

    async def authenticate(self, username: str, password: str, otp: str | None = None) -> tuple[str, bool]:
        """(user, platform administrator?) — the console decides with its role bindings (ozek.security).
        An account with two-factor authentication and no ``otp`` raises :class:`TfaRequired` with the challenge
        of the second step (:meth:`finish_tfa`)."""
        async with self._session() as s:
            async with s.post(f"{self.url}/api2/json/access/ticket",
                              data={"username": username, "password": password}) as r:
                if r.status != 200:
                    raise AuthError("неверное имя пользователя или пароль")
                data = (await r.json())["data"]
            if data.get("NeedTFA"):
                if not otp:
                    raise TfaRequired(username, data.get("ticket"))
                data = await self._second(s, username, data["ticket"], otp)
        return self._result(data)

    async def finish_tfa(self, username: str, challenge: str, code: str) -> tuple[str, bool]:
        """The second step of a sign-in: the code for the challenge :class:`TfaRequired` carried."""
        async with self._session() as s:
            return self._result(await self._second(s, username, challenge, code))

    async def _second(self, s: ClientSession, username: str, challenge: str, code: str) -> dict:
        async with s.post(f"{self.url}/api2/json/access/ticket",
                          data={"username": username, "tfa-challenge": challenge,
                                "password": tfa_answer(code)}) as r:
            if r.status != 200:
                raise AuthError("неверный код подтверждения")
            return (await r.json())["data"]

    @staticmethod
    def _result(data: dict) -> tuple[str, bool]:
        caps = data.get("cap") or {}
        admin = bool(caps.get("nodes", {}).get("Sys.Modify") and caps.get("vms", {}).get("VM.Allocate"))
        return data["username"], admin


class State:
    def __init__(self, *, seed_path: Path, jobs: JobManager, auth: Any, cmd=None):
        self.seed_path = seed_path
        self.jobs = jobs
        self.auth = auth
        self.sessions: dict[str, Session] = {}
        self.fails = LoginGuard()          # the console's sign-ins (VDI keeps its own: ozek.web.closed)
        self.cmd = cmd or run_cmd


async def run_cmd(argv: list[str], timeout: int = 60) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        return -9, "", "timeout"
    return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")


async def pvesh_get(state: State, path: str) -> Any:
    """GET of the EVI API on this node; a failure or an answer that is not JSON — 502 with the reason (never 500)."""
    rc, out, err = await state.cmd(["pvesh", "get", path, "--output-format", "json"])
    if rc != 0:
        raise web.HTTPBadGateway(text=json.dumps({"error": err.strip()[:500]}),
                                 content_type="application/json")
    try:
        doc = json.loads(out)
    except ValueError:
        doc = None
    if doc is None:
        raise web.HTTPBadGateway(text=json.dumps({"error": f"EVI {path}: пустой или не JSON ответ"},
                                                 ensure_ascii=False), content_type="application/json")
    return doc


def _json(data: Any, status: int = 200) -> web.Response:
    return web.json_response(data, status=status, dumps=lambda d: json.dumps(d, ensure_ascii=False))


def _err(msg: str, status: int = 400, **extra) -> web.Response:
    return _json({"error": msg, **extra}, status)


async def _json_object(request: web.Request) -> dict:
    """The body of a request as a JSON object. Not JSON, or JSON but not an object — 400 (the audit of 1.18.0, DAST-08:
    «not json» or a list answered 500 and left a traceback in the service's journal each time)."""
    try:
        body = await request.json()
    except (ValueError, UnicodeDecodeError) as exc:      # json.JSONDecodeError is a ValueError
        raise web.HTTPBadRequest(text=json.dumps({"error": "тело запроса — не JSON"}, ensure_ascii=False),
                                 content_type="application/json") from exc
    if not isinstance(body, dict):
        raise web.HTTPBadRequest(text=json.dumps({"error": "тело запроса — не объект JSON"}, ensure_ascii=False),
                                 content_type="application/json")
    return body


def _same_site(request: web.Request) -> bool:
    """A browser's request comes from this console (its Origin), or from no browser at all (no Origin: the CLI,
    scripts). «null» — a sandboxed or local page — is not this console."""
    origin = request.headers.get("Origin")
    return origin is None or urllib.parse.urlsplit(origin).netloc == request.host


# --- middlewares ----------------------------------------------------------

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


@web.middleware
async def security_headers(request: web.Request, handler):
    try:
        resp = await handler(request)
    except web.HTTPException as exc:
        resp = exc
    resp.headers.setdefault("Content-Security-Policy", CSP)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    resp.headers["Server"] = "Tulpar"   # no versions of Python and aiohttp (DAST finding 10036)
    if request.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    if isinstance(resp, web.HTTPException):
        raise resp
    return resp


# /api/ui/path (ozek.web.views.frame): the tree asks it whenever a tab shows a page — also just after a session
# ended, where a 401 would be an error in the browser; its handler answers nothing without a session
PUBLIC = {("POST", "/api/login"), ("GET", "/api/session"), ("GET", "/api/ui/path")}


@web.middleware
async def auth_mw(request: web.Request, handler):
    if not request.path.startswith("/api/"):
        return await handler(request)
    sess = _session(request)
    if (request.method, request.path) in PUBLIC:
        if sess is not None and request.method in ("GET", "HEAD"):
            request["session"] = sess     # a public read of a signed-in person (/api/ui/path): the access rule applies
        return await handler(request)
    if sess is None:
        return _err("требуется вход", 401)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        token = request.headers.get("X-CSRF-Token", "")
        if not pysecrets.compare_digest(token, sess.csrf):
            return _err("CSRF-токен неверен", 403)
    why = await recheck(request, sess)
    if why:
        return _err(f"сеанс завершён: {why}", 401)
    touch(request, sess)
    request["user"] = sess.user
    # the one look-up of the request: the access middleware decides by this object, never by a second look-up
    # (a session that ended in between used to pass without any check — AUTH-01)
    request["session"] = sess
    return await handler(request)


UPLOAD_TTL, UPLOADS_MAX = 3600.0, 32


def upload_token(sess: Session, path: str, now: float | None = None) -> str:
    """A one-time token of a form that uploads a file to ``path``. A large upload is streamed and its form carries the
    token in its address; it was the session's CSRF token, which then stayed in the logs of proxies and in the history
    of the browser (the audit of 1.18.0, AUTH-10, XSS-03). This one is good once, for that address, for an hour."""
    now = time.time() if now is None else now
    ups = sess.uploads
    for k in [k for k, (_p, until) in ups.items() if until < now]:
        ups.pop(k, None)
    while len(ups) >= UPLOADS_MAX:
        ups.pop(next(iter(ups)))
    tok = pysecrets.token_urlsafe(24)
    ups[tok] = (path, now + UPLOAD_TTL)
    return tok


def upload_allowed(sess: Session, path: str, token: str, now: float | None = None) -> bool:
    """The token of :func:`upload_token` for ``path``, spent by this call."""
    entry = sess.uploads.pop(token, None) if token else None
    return entry is not None and entry[0] == path and entry[1] >= (time.time() if now is None else now)


PURGE_EVERY = 300.0
_purged = {"at": 0.0}


def _purge_sessions(state: State, now: float | None = None) -> None:
    """Sessions nobody came back to (the audit of 1.18.0, VA-05: an expired session was dropped only when its own
    cookie came again, and the others stayed in the memory of the process until it restarted) — at most every 5
    minutes, when a session is opened."""
    now = time.time() if now is None else now
    if now - _purged["at"] < PURGE_EVERY:
        return
    _purged["at"] = now
    for sid in [k for k, v in list(state.sessions.items())
                if now - v.last > SESSION_IDLE or now - v.created > SESSION_MAX]:
        state.sessions.pop(sid, None)


def _session(request: web.Request) -> Session | None:
    state: State = request.app["state"]
    # the service console (ozek.svc) names its own: cookies are not kept apart by port
    sid = request.cookies.get(request.app.get("session_cookie", SESSION_COOKIE), "")
    sess = state.sessions.get(sid)
    if sess is None:
        return None
    now = time.time()
    if now - sess.last > SESSION_IDLE or now - sess.created > SESSION_MAX:
        state.sessions.pop(sid, None)
        return None
    return sess


# --- handlers: auth ---------------------------------------------------------

def _auth_event(request, result: str, user: str | None, **kw) -> None:
    """A sign-in or sign-out of the API into the security journal (the audit of 1.18.0, AUTH-04: they were in none)."""
    from .. import events
    events.emit({"cat": "audit", "type": "auth", "action": kw.pop("action", "login"), "user": user,
                 "ip": client_ip(request), "result": result, **kw})


async def h_login(request: web.Request) -> web.Response:
    state: State = request.app["state"]
    ip = client_ip(request)
    # DAST-09 (the audit of 1.18.0): a sign-in from another site's page (login CSRF). A form of any site may post
    # text/plain without asking first; a JSON body makes the browser ask (CORS preflight), which this console never
    # allows; a browser's Origin must be this console
    if request.content_type != "application/json" or not _same_site(request):
        # the address's limit first, the refusal counted against it (T-7 of the pre-production check, 25.11.2026:
        # each refusal went to the journal, without an account and without a bound)
        if state.fails.refused(ip):
            if state.fails.first_refusal(ip):
                _auth_event(request, "denied", None, reason=LIMIT_REASON["address"])
            return _err("слишком много неудачных попыток, повторите позже", 429)
        state.fails.fail(ip, None)
        _auth_event(request, "denied", None, reason="запрос входа не со страницы консоли (CSRF)")
        return _err("вход через API — только JSON (Content-Type: application/json) со страниц этой консоли")
    try:
        body = await request.json()
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))
        realm = str(body.get("realm", "")).strip() or "local"
        otp = str(body.get("otp", "")).strip() or None
    except (ValueError, UnicodeDecodeError, AttributeError):
        return _err("неверный запрос")
    if not username or not password or len(username) > 128 or len(password) > 1024:
        return _err("укажите имя пользователя и пароль")
    realm, username = realms.resolve(username, realm)
    why = state.fails.refused(ip, username)
    if why:
        if state.fails.first_refusal(ip):
            _auth_event(request, "denied", username, reason=LIMIT_REASON[why])
        return _err("слишком много неудачных попыток, повторите позже", 429)
    token = state.fails.attempt(ip, username)    # counted before the password is checked (AUTH-02)
    if realm not in realms.LOCAL:
        _auth_event(request, "failed", username, reason="вход через каталог — только на странице входа консоли")
        return _err("неверное имя пользователя или пароль", 401)
    try:
        user = await state.auth.login(username, password, otp)
    except AuthError as exc:
        _auth_event(request, "failed", username, reason=str(exc))
        await asyncio.sleep(1.0)
        return _err(str(exc), 401)
    except Exception:  # noqa: BLE001
        state.fails.release(token)
        log.exception("login backend error")
        _auth_event(request, "error", username, reason="служба аутентификации недоступна")
        return _err("служба аутентификации EVI недоступна", 503)
    sid = pysecrets.token_urlsafe(32)
    sess = Session(user=user, csrf=pysecrets.token_urlsafe(32), ip=ip)
    refused = request.app.get("api_session_refused")     # a console's: an account without roles gets no session
    why = refused(request, sess) if refused is not None else None
    if why:
        state.fails.ok(token)          # the password was right: not a failure of the limit
        _auth_event(request, "denied", user, via="api", reason=why)
        return _err("у учётной записи нет ролей в консоли — обратитесь к администратору платформы", 403)
    _purge_sessions(state)
    state.sessions[sid] = sess
    state.fails.ok(token)
    _auth_event(request, "ok", user, via="api")
    log.info("login %s from %s", user, ip)
    resp = _json({"user": realms.public(user), "csrf": sess.csrf})
    resp.set_cookie(SESSION_COOKIE, sid, httponly=True, secure=request.app["secure_cookie"], samesite="Strict",
                    path="/")
    return resp


async def h_logout(request: web.Request) -> web.Response:
    sess = request.app["state"].sessions.pop(request.cookies.get(SESSION_COOKIE, ""), None)
    if sess is not None:
        _auth_event(request, "ok", sess.user, action="logout", via="api")
    resp = _json({"ok": True})
    resp.del_cookie(SESSION_COOKIE, path="/")
    return resp


async def h_session(request: web.Request) -> web.Response:
    """Always 200 so the login page does not produce a failed request in the console."""
    sess = _session(request)
    if sess is None:
        return _json({"user": None, "csrf": None})
    return _json({"user": realms.public(sess.user), "csrf": sess.csrf})


# --- handlers: info / seed ---------------------------------------------------

async def h_info(request: web.Request) -> web.Response:
    state: State = request.app["state"]
    rc, pvever, _ = await state.cmd(["pveversion"])
    st = Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))
    return _json({"version": __version__, "hostname": socket.gethostname(),
                  "pveversion": pvever.strip() if rc == 0 else None,
                  "seed_present": state.seed_path.exists(), "deployed": (st / ".deployed").exists(),
                  "unassigned": (st / "unassigned.json").exists()})


async def h_schema(_request: web.Request) -> web.Response:
    return _json(load_schema())


def _parse_seed_body(body: dict) -> dict:
    if isinstance(body.get("seed"), dict):
        return body["seed"]
    text = body.get("yaml")
    if not isinstance(text, str) or len(text) > 512 * 1024:
        raise ValueError("ожидается поле yaml (строка) или seed (объект)")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("seed должен быть YAML-объектом")
    return data


def _validate(seed: dict) -> dict:
    try:
        r = resolve(seed)
    except SeedError as exc:
        return {"ok": False, "errors": exc.errors, "warnings": []}
    guests = [{k: g[k] for k in ("component", "name", "kind", "vmid", "ip", "node")} for g in all_guests(r.config)]
    return {"ok": True, "errors": [], "warnings": r.warnings, "summary": summarize(r.config),
            "guests": guests, "yaml": yaml.safe_dump(seed, sort_keys=False, allow_unicode=True)}


async def h_seed_get(request: web.Request) -> web.Response:
    state: State = request.app["state"]
    if not state.seed_path.exists():
        return _json({"yaml": None, "seed": None})
    text = state.seed_path.read_text("utf-8")
    return _json({"yaml": text, "seed": yaml.safe_load(text)})


async def h_seed_validate(request: web.Request) -> web.Response:
    try:
        seed = _parse_seed_body(await _json_object(request))
    except (ValueError, yaml.YAMLError) as exc:
        return _json({"ok": False, "errors": [str(exc)], "warnings": []})
    return _json(_validate(seed))


async def h_seed_put(request: web.Request) -> web.Response:
    state: State = request.app["state"]
    try:
        seed = _parse_seed_body(await _json_object(request))
    except (ValueError, yaml.YAMLError) as exc:
        return _err(str(exc))
    res = _validate(seed)
    if not res["ok"]:
        return _json(res, 422)
    p = state.seed_path
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    durable.keep_copy(p)                            # BUG-08: a numbered copy, the newest 50 kept
    tmp = p.with_suffix(".tmp")
    tmp.write_text(res["yaml"], "utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    log.info("seed saved by %s", request.get("user"))
    return _json(res)


async def h_wizard_defaults(request: web.Request) -> web.Response:
    """Pre-fill the wizard from what this node already knows."""
    state: State = request.app["state"]
    hostname = socket.gethostname().split(".")[0]
    defaults: dict[str, Any] = {"hostname": hostname, "nodes": []}
    defaults["migrator"] = ext.has("tulpar.migrate.api")      # the migrator: a closed module
    try:
        text = Path("/etc/network/interfaces").read_text()
        cur = None
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("iface "):
                cur = s.split()[1]
            elif cur == "vmbr0" and s.startswith("address "):
                defaults["address"] = s.split()[1]
            elif cur == "vmbr0" and s.startswith("gateway "):
                defaults["gateway"] = s.split()[1]
    except OSError:
        pass
    try:
        fqdn = socket.getfqdn()
        if "." in fqdn:
            defaults["domain"] = fqdn.split(".", 1)[1]
        ns = [ln.split()[1] for ln in Path("/etc/resolv.conf").read_text().splitlines()
              if ln.startswith("nameserver ")]
        defaults["dns_servers"] = ns
    except OSError:
        pass
    try:
        status = await pvesh_get(state, "/cluster/status")
        status = [n for n in status if isinstance(n, dict)] if isinstance(status, list) else []
        defaults["nodes"] = [{"name": n["name"], "ip": n.get("ip")} for n in status if n.get("type") == "node"]
        defaults["cluster"] = next((n["name"] for n in status if n.get("type") == "cluster"), None)
    except web.HTTPException:
        pass
    return _json(defaults)


async def h_node_probe(request: web.Request) -> web.Response:
    body = await _json_object(request)
    ip = str(body.get("ip", "")).strip()
    password = str(body.get("password", ""))
    if not ip or not password:
        return _err("укажите IP и пароль root")
    from ..nodes import FP_RE, bootstrap_node, host_fingerprint
    fp = str(body.get("fingerprint") or "").strip()
    loop = asyncio.get_running_loop()
    if fp and not FP_RE.fullmatch(fp):
        return _err("fingerprint: SHA256: и 43 символа base64, как выводит ssh-keygen -lf")
    if not fp:
        # two steps (the audit of 1.18.0, INF-07): the key read without logging in, the password not sent
        try:
            got = await loop.run_in_executor(None, lambda: host_fingerprint(ip))
        except Exception as exc:  # noqa: BLE001
            return _err(f"узел {ip} не отвечает по SSH: {exc}", 502)
        return _err("сверьте отпечаток ключа узла со строкой «SSH ED25519» на экране узла и повторите запрос с "
                    "ним в поле fingerprint — пароль не отправлен", 409, fingerprint=got)
    try:
        facts = await loop.run_in_executor(None, lambda: bootstrap_node(ip, password, expected_fingerprint=fp))
    except Exception as exc:  # noqa: BLE001
        return _err(f"не удалось подключиться к {ip}: {exc}", 502)
    return _json(facts)


# --- handlers: deploy / jobs ------------------------------------------------

async def h_deploy(request: web.Request) -> web.Response:
    state: State = request.app["state"]
    from .. import runner
    if not state.seed_path.exists():
        return _err("сначала сохраните seed", 409)
    body = await _json_object(request) if request.can_read_body else {}
    running = [j for j in state.jobs.list(limit=20, kind="deploy") if j["status"] in ("queued", "running")]
    if running:
        return _err("развёртывание уже выполняется", 409, job=running[0]["id"])
    try:
        r = resolve(yaml.safe_load(state.seed_path.read_text("utf-8")))
    except SeedError as exc:
        return _err("seed содержит ошибки", 422, errors=exc.errors)
    only = [c for c in body.get("components") or [] if isinstance(c, str)]
    try:
        runner.select(r.config, only)
    except ValueError as exc:
        return _err(str(exc))
    sec = secrets_mod.ensure_site(r.config["site"]["name"], config=r.config)
    title = f"Развёртывание: {', '.join(only)}" if only else "Развёртывание: все компоненты"
    job = state.jobs.start("deploy", title, runner.deploy, r.config, sec, only=only,
                           check=bool(body.get("check")), local_controller=True,
                           mark_state=not body.get("check"), user=request.get("user"))
    log.info("deploy %s started by %s", job, request.get("user"))
    return _json({"job": job})


async def h_jobs(request: web.Request) -> web.Response:
    kind = request.query.get("kind") or None
    return _json(request.app["state"].jobs.list(limit=100, kind=kind))


async def h_job(request: web.Request) -> web.Response:
    st = request.app["state"].jobs.get(request.match_info["id"])
    return _json(st) if st else _err("нет такого задания", 404)


async def h_job_log(request: web.Request) -> web.Response:
    allowed = request.app.get("job_log_allowed")      # a console's: who may read the log of which kind of job
    if allowed is not None:
        job = request.app["state"].jobs.get(request.match_info["id"])
        if job is not None and not allowed(request, job):
            return _err("нет права читать журнал этого задания", 403)
    try:
        offset = int(request.query.get("offset", "0"))
        text, nxt = request.app["state"].jobs.read_log(request.match_info["id"], offset)
    except (KeyError, ValueError):
        return _err("нет такого задания", 404)
    say = request.app.get("said_lines")            # a console's: the log's lines in the reader's language (1.18.0)
    text = say(text) if say is not None else text
    return _json({"text": evi.public_text(text), "offset": nxt})   # the base system's words under EVI's


async def h_job_cancel(request: web.Request) -> web.Response:
    ok = request.app["state"].jobs.cancel(request.match_info["id"])
    return _json({"ok": ok})


async def h_cluster(request: web.Request) -> web.Response:
    state: State = request.app["state"]
    status = await pvesh_get(state, "/cluster/status")
    res = await pvesh_get(state, "/cluster/resources")
    res = [r for r in res if isinstance(r, dict)] if isinstance(res, list) else []
    guests = [{k: r.get(k) for k in ("vmid", "name", "node", "status", "type", "tags")}
              for r in res if r.get("type") in ("qemu", "lxc")]
    storages = [{k: r.get(k) for k in ("storage", "node", "status", "plugintype", "disk", "maxdisk")}
                for r in res if r.get("type") == "storage"]
    return _json({"status": status, "guests": guests, "storages": storages})


def setup_api(app: web.Application, *, seed_path: str | Path = "/etc/tulpar/site.yaml",
              jobs: JobManager | None = None, auth: Any = None, cmd=None, secure_cookie: bool = True,
              playbook_runner=None, lifecycle_state_dir: str | Path | None = None,
              report_dir: str | Path | None = None) -> web.Application:
    """Install the JSON API (/api/*) into an application. Used by the Ozek console."""
    app["secure_cookie"] = secure_cookie
    app["playbook_runner"] = playbook_runner  # tests only
    app["lifecycle_state_dir"] = lifecycle_state_dir
    app["report_dir"] = report_dir
    jobs = jobs or JobManager()
    app["state"] = State(seed_path=Path(seed_path), jobs=jobs, auth=auth or PveAuth(), cmd=cmd)
    app.add_routes([
        web.post("/api/login", h_login),
        web.post("/api/logout", h_logout),
        web.get("/api/session", h_session),
        web.get("/api/info", h_info),
        web.get("/api/schema", h_schema),
        web.get("/api/seed", h_seed_get),
        web.put("/api/seed", h_seed_put),
        web.post("/api/seed/validate", h_seed_validate),
        web.get("/api/wizard/defaults", h_wizard_defaults),
        web.post("/api/nodes/probe", h_node_probe),
        web.post("/api/deploy", h_deploy),
        web.get("/api/jobs", h_jobs),
        web.get("/api/jobs/{id}", h_job),
        web.get("/api/jobs/{id}/log", h_job_log),
        web.post("/api/jobs/{id}/cancel", h_job_cancel),
        web.get("/api/cluster", h_cluster),
    ])
    from . import components as components_api
    app.add_routes(components_api.routes())
    migrate_api = ext.module("tulpar.migrate.api")      # the migrator: a closed module (docs/STAGE17.md §4)
    if migrate_api is not None:
        app.add_routes(migrate_api.routes(jobs))
    return app


def create_app(*, seed_path: str | Path = "/etc/tulpar/site.yaml", jobs: JobManager | None = None,
               auth: Any = None, cmd=None, secure_cookie: bool = True, playbook_runner=None,
               lifecycle_state_dir: str | Path | None = None, report_dir: str | Path | None = None) -> web.Application:
    """API-only application (the web console is Ozek: package ``ozek``)."""
    app = web.Application(middlewares=[security_headers, auth_mw], client_max_size=8 * 1024 * 1024)
    return setup_api(app, seed_path=seed_path, jobs=jobs, auth=auth, cmd=cmd, secure_cookie=secure_cookie,
                     playbook_runner=playbook_runner, lifecycle_state_dir=lifecycle_state_dir,
                     report_dir=report_dir)


def tls_pair() -> tuple[str, str]:
    """(certificate, key) the web servers present. With the multi-controller — the console's own pair, the same on
    every candidate (it moves with the settings: VDI clients that pinned it keep it after a failover): the one an
    administrator put in ``/etc/tulpar/pki/console-custom.{crt,key}``, else one of the platform CA with the console's
    floating address and names. Otherwise PVE's custom or ACME certificate, PVE's node certificate, else a certificate
    of the platform CA made on first use."""
    from .. import controller_role, pki
    ha = controller_role.info()
    if ha.get("address"):
        crt, key = pki.PKI_DIR / "console-custom.crt", pki.PKI_DIR / "console-custom.key"
        if crt.is_file() and key.is_file():
            return str(crt), str(key)
        crt, key = pki.ensure_server_cert("console", list(ha.get("names") or []),
                                          [ha["address"], *(ha.get("ips") or [])], socket.gethostname(),
                                          pki_dir=pki.PKI_DIR, exact=True)
        return str(crt), str(key)
    pairs = [("/etc/pve/local/pveproxy-ssl.pem", "/etc/pve/local/pveproxy-ssl.key"),
             ("/etc/pve/local/pve-ssl.pem", "/etc/pve/local/pve-ssl.key")]
    for crt, key in pairs:
        if os.path.exists(crt) and os.path.exists(key):
            return crt, key
    host = socket.gethostname()
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        ip = "127.0.0.1"
    crt, key = pki.ensure_server_cert("web", [socket.getfqdn(), host], [ip, "127.0.0.1"], host)
    return str(crt), str(key)


# TLS 1.2: ECDHE with AEAD only, as Mozilla's «intermediate» profile (no CBC); TLS 1.3 suites are AEAD anyway
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"
TLS_RELOAD_S = 3600


def _tls_context(pair: tuple[str, str] | None = None) -> ssl.SSLContext:
    """The server side of every web server of the platform: TLS 1.2 and newer, forward secrecy and AEAD only.
    ``pair`` — (certificate, key), else tls_pair()."""
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(TLS12_CIPHERS)
    crt, key = pair or tls_pair()
    ctx.load_cert_chain(crt, key)
    return ctx


def _load_checked(ctx: ssl.SSLContext, pair: tuple[str, str]) -> None:
    """Load one snapshot of the pair into ``ctx`` only if it is whole: a certificate with a key that does not match
    leaves a live OpenSSL context without a usable key (every handshake fails) — so the snapshot is tried on a
    context of its own first."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="tulpar-tls-") as td:      # 0700
        crt, key = Path(td) / "crt.pem", Path(td) / "key.pem"
        crt.write_bytes(Path(pair[0]).read_bytes())
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(Path(pair[1]).read_bytes())
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        probe.load_cert_chain(crt, key)          # raises on a half-written or mismatched pair; ctx untouched
        ctx.load_cert_chain(crt, key)


async def keep_tls_fresh(ctx: ssl.SSLContext, pair_fn=None, every: float = TLS_RELOAD_S, on_reload=None) -> None:
    """Load the certificate anew into a running server when its files change: EVI renews its node certificate, the
    platform CA's own one is issued anew before it expires (``tls_pair``) — new connections get the new one, a
    console that runs for years never serves an expired certificate."""
    pair_fn = pair_fn or tls_pair

    def stamp(pair: tuple[str, str]) -> tuple:
        return tuple((p, os.stat(p).st_mtime_ns, os.stat(p).st_size) for p in pair)

    last = None
    while True:
        try:
            pair = await asyncio.to_thread(pair_fn)
            now = stamp(pair)
            if last is not None and now != last:
                _load_checked(ctx, pair)
                log.info("tls: the certificate %s is loaded anew", pair[0])
                if on_reload is not None:
                    on_reload(pair)
            last = now
        except (OSError, ValueError, ssl.SSLError) as exc:   # a pair being written: the next round
            log.warning("tls: the certificate is not loaded anew: %s", exc)
        await asyncio.sleep(every)


def serve(host: str, port: int) -> None:
    logging.basicConfig(level=logging.INFO)
    secrets_mod.ensure()
    from .guard import Guard, start_site
    ctx = _tls_context()

    async def run() -> None:
        runner, _site = await start_site(create_app(), host, port, ssl_context=ctx, guard=Guard(name="tulpar web"))
        fresh = asyncio.create_task(keep_tls_fresh(ctx))
        try:
            await asyncio.Event().wait()
        finally:
            fresh.cancel()
            await runner.cleanup()
    asyncio.run(run())


__all__ = ["create_app", "serve", "PveAuth", "AuthError"]
