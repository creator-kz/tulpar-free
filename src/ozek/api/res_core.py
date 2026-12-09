# SPDX-License-Identifier: BUSL-1.1
"""The index of the API, the catalogue of privileges and the sign-in: ``POST /api/v1/session`` — a person (as at the
console: local accounts, the directories LDAP/AD, the second factor) or an application (its secret) gets a token."""
from __future__ import annotations

import asyncio
import logging

from aiohttp import web

from tulpar import ext, realms
from tulpar.web import app as core

from .. import __version__
from ..security import rbac
from ..security.service import Identity
from . import apps, auth, tokens
from .ops import iso, json_body, operation
from .problems import Problem

log = logging.getLogger("ozek.api")
TOKEN_SCHEMA = {"type": "object", "required": ["token", "expires", "user", "kind"], "properties": {
    "token": {"type": "string"}, "expires": {"type": "string", "format": "date-time"},
    "user": {"type": "string"}, "kind": {"enum": ["user", "app"]}}}


# 1.31.0 (IaC): what this API can do beyond 1.30 — a client (the provider for Terraform/OpenTofu) checks them and names
# what is missing; a closed function the licence does not allow is not offered
CAPABILITIES = ("bindings.ids", "firewall.rules.replace", "pools", "folders", "tags", "ipam", "vms.cloudinit",
                "objects.etag", "backup", "vdi", "k8s", "services", "san", "tuning", "cm", "provision", "fabric",
                "controllers",
                "settings", "notify", "oncall", "gsm", "licence.keys", "updates", "ai",    # 1.37.0 (IaC, stage 7)
                "guests.reads", "evi.tasks", "evi.backup", "web-apps", "acceptance",       # 1.38.0 (IaC, stage 8)
                "node-reports", "link", "nodes.disks", "sites.move", "drs.what-if")        # 1.39.0 (IaC, stage 9)
# a closed capability → the licence's function it needs (None: the closed part only — no function of its own)
CLOSED: dict[str, str | None] = {
    "ipam": "ipam", "backup": "backup",                  # 1.32.0: the own backup (IaC, stage 2)
    "vdi": "vdi",                                        # 1.33.0: VDI (IaC, stage 3)
    "k8s": "k8s", "services": "services",                # 1.34.0: Kubernetes, the data services, SAN (IaC, stage 4)
    "san": "san", "tuning": "tuning", "cm": "cm",
    "provision": "provision", "fabric": "fabric",        # 1.36.0: servers, the fabric, the controllers (stage 6)
    "controllers": None,
    "oncall": "oncall", "gsm": "gsm",                    # 1.37.0: on-call duty, GSM, the updates, the AI (stage 7);
    "updates": "updates", "ai": "ai",                    # the settings, the notifications, the licence's keys — open
    "evi.backup": "backup", "web-apps": "apps",          # 1.38.0: EVI's backups, the applications, the acceptance tests
    "acceptance": "acceptance",                          # (stage 8); the guests' reads and EVI's tasks — open
    "sites.move": None, "drs.what-if": "drs"}            # 1.39.0: the site move, DRS's «what if» (stage 9); the node
#                                                          reports, ozek-link's channels and a node's disks — open


@operation("GET", "", id="index", privilege=None, kind="public",
           summary="Версия API, адрес его документа и возможности (capabilities)",
           response={"type": "object", "required": ["api", "version", "openapi", "capabilities"], "properties": {
               "api": {"const": "v1"}, "version": {"type": "string"}, "openapi": {"type": "string"},
               "capabilities": {"type": "array", "items": {"type": "string"}}}})
async def index(request: web.Request, call) -> dict:
    lic = ext.module("ozek._lic")         # closed: by name (docs/STAGE17.md §4); the free edition offers none
    caps = [c for c in CAPABILITIES if c not in CLOSED or (lic is not None and (
        CLOSED[c] is None or lic.allowed(CLOSED[c], False, app=request.app)[0]))]
    return {"api": "v1", "version": __version__, "openapi": "/api/v1/openapi.json", "capabilities": caps}


def _entry(priv: str, title: str, text: str, **more) -> dict:
    return {"id": priv, "title": title, "description": text, "global": rbac.is_global(priv), **more}


@operation("GET", "/privileges", id="privileges.list", privilege=None, kind="any",
           summary="Каталог привилегий: группы консоли и привилегии операций",
           response={"type": "object", "required": ["groups", "operations"]})
async def privileges(request: web.Request, call) -> dict:
    return {"groups": [_entry(p, *rbac.PRIVILEGES[p]) for p in rbac.PRIVILEGES],
            "operations": [_entry(op, *rbac.OPERATION_TITLES[op], group=rbac.OPERATIONS[op]) for op in rbac.OPERATIONS]}


def _audit(request: web.Request, result: str, user: str | None, **kw) -> None:
    st = request.app["api"]
    st.security.audit({"type": "auth", "action": kw.pop("action", "login"), "user": user, "ip": st.client_ip(request),
                       "via": auth._via(request), "result": result, **kw})


def _limited(why: str) -> Problem:
    return Problem(429, "too-many-attempts", f"{core.LIMIT_REASON[why]}: повторите через 5 минут",
                   headers={"Retry-After": "300"})


def _issued(request: web.Request, p: tokens.Principal) -> web.Response:
    st = request.app["api"]
    token, _jti, exp = tokens.mint(st.key, p, now=st.clock())
    return web.json_response({"token": token, "expires": iso(exp), "user": p.name, "kind": p.kind}, status=201)


def _open(request: web.Request, ident: Identity, *, tfa: bool, attempt: tuple | None, user_said: str) -> web.Response:
    """The token of a person whose password (and code) was right; a refusal keeps the attempt counted."""
    st = request.app["api"]
    sec = st.security
    grants = sec.grants(ident)
    if grants.empty:
        _audit(request, "denied", ident.user, provider=ident.provider, reason="нет назначенных ролей")
        raise Problem(403, "no-roles", "у учётной записи нет ролей — обратитесь к администратору платформы")
    if attempt is not None:
        st.fails.ok(attempt)
    p = auth.principal_of(ident, tfa=tfa, now=st.clock(), policy=sec.config())
    _audit(request, "ok", ident.user, provider=ident.provider, roles=list(grants.roles),
           **({"tfa": True} if tfa else {}))
    return _issued(request, p)


async def _person(request: web.Request, body: dict) -> web.Response:
    st = request.app["api"]
    sec = st.security
    username, password = str(body.get("username") or "").strip(), body.get("password")
    choice = str(body.get("realm") or "").strip() or "local"
    if not username or not isinstance(password, str) or not password or len(username) > 128 or len(password) > 1024:
        raise Problem(400, "bad-request", "укажите username и password (и realm — каталог, если нужно)")
    ip = st.client_ip(request)
    directories = [p["id"] for p in sec.providers()]
    realm, login = realms.resolve(username, choice, directories)
    account = login if realm in realms.LOCAL else (f"{login}@{realm}" if realm else username)
    why = st.fails.refused(ip, account)
    if why:
        if st.fails.first_refusal(ip):
            _audit(request, "denied", account, reason=core.LIMIT_REASON[why])
        raise _limited(why)
    attempt = st.fails.attempt(ip, account)
    from ..security.ldap import LdapAuthError
    full = login if realm in realms.LOCAL or not realm else f"{login}@{realm}"
    try:
        if not realm:
            raise core.AuthError("неверное имя пользователя или пароль")
        if realm in realms.LOCAL:
            user, admin = await st.backend.authenticate(login, password, None)
            ident = Identity(user=user, provider=user.rsplit("@", 1)[-1], legacy_admin=admin)
        else:
            directory = sec.ldap(realm)
            if directory is None:
                raise LdapAuthError(f"каталог {realm} отключён")
            found = await asyncio.get_running_loop().run_in_executor(None, directory.authenticate, login, password)
            ident = Identity(user=found.user, provider=realm, groups=[f"{g}@{realm}" for g in found.groups],
                             display=found.display)
    except core.TfaRequired as need:
        if need.challenge and hasattr(st.backend, "finish_tfa"):
            st.fails.release(attempt)          # the password was right: the code is the next attempt
            key = st.challenges.put(user=need.user or login, challenge=need.challenge, realm=realm)
            raise Problem(401, "second-factor-required", "нужен код второго фактора: отправьте его вместе с challenge",
                          challenge=key) from None
        _audit(request, "failed", full, provider=realm, reason=str(need))
        raise Problem(401, "bad-credentials", str(need)) from None
    except (core.AuthError, LdapAuthError) as exc:
        _audit(request, "failed", full, provider=realm, reason=str(exc))
        await asyncio.sleep(1.0)
        raise Problem(401, "bad-credentials", str(exc)) from None
    except Problem:
        raise
    except Exception:  # noqa: BLE001 - the service was down: no attempt at a password
        st.fails.release(attempt)
        log.exception("API sign-in: the backend failed")
        _audit(request, "error", full, provider=realm, reason="служба аутентификации недоступна")
        raise Problem(503, "auth-unavailable", "служба аутентификации недоступна") from None
    return _open(request, ident, tfa=False, attempt=attempt, user_said=username)


async def _second(request: web.Request, body: dict) -> web.Response:
    st = request.app["api"]
    key, code = str(body.get("challenge") or ""), "".join(str(body.get("code") or "").split())
    pending = st.challenges.get(key)
    if pending is None:
        raise Problem(401, "challenge-expired", "время ввода кода истекло — войдите снова")
    if not code or len(code) > 64:
        raise Problem(400, "bad-request", "укажите code — код второго фактора")
    ip = st.client_ip(request)
    account = pending["user"] if "@" in pending["user"] else f"{pending['user']}@{pending['realm']}"
    why = st.fails.refused(ip, account)
    if why:
        raise _limited(why)
    attempt = st.fails.attempt(ip, account)
    try:
        user, admin = await st.backend.finish_tfa(pending["user"], pending["challenge"], code)
    except core.AuthError as exc:
        _audit(request, "failed", pending["user"], provider=pending["realm"], reason=f"второй фактор: {exc}")
        st.challenges.failed(key)
        await asyncio.sleep(1.0)
        raise Problem(401, "bad-credentials", str(exc)) from None
    except Exception:  # noqa: BLE001
        st.fails.release(attempt)
        log.exception("API sign-in: the backend failed (second factor)")
        raise Problem(503, "auth-unavailable", "служба аутентификации недоступна") from None
    st.challenges.drop(key)
    ident = Identity(user=user, provider=user.rsplit("@", 1)[-1], legacy_admin=admin)
    return _open(request, ident, tfa=True, attempt=attempt, user_said=pending["user"])


async def _application(request: web.Request, body: dict) -> web.Response:
    st = request.app["api"]
    name, secret = str(body.get("app") or ""), body.get("secret")
    if not name or not isinstance(secret, str) or len(name) > 64 or len(secret) > 256:
        raise Problem(400, "bad-request", "укажите app и secret")
    ip = st.client_ip(request)
    account = f"app:{name}"
    why = st.fails.refused(ip, account)
    if why:
        raise _limited(why)
    try:
        app = apps.check(st.security, name, secret, ip=ip, cert_der=auth.peer_cert(request), now=st.clock())
    except apps.AppRefused as e:
        if e.code in ("unknown", "secret"):
            st.fails.fail(ip, account)
            _audit(request, "failed", account, reason=e.detail)
            await asyncio.sleep(1.0)
        else:
            _audit(request, "denied", account, reason=e.detail)
        raise auth.app_problem(e) from None
    p = tokens.Principal(kind="app", name=app.name, provider=None, groups=(), tfa=False, auth_time=st.clock(),
                         legacy_admin=False)
    if st.grants.of(p).empty:
        _audit(request, "denied", account, reason="нет назначенных ролей")
        raise Problem(403, "no-roles", "у приложения нет ролей — назначьте ему роль в «Безопасности»")
    _audit(request, "ok", account)
    return _issued(request, p)


@operation("POST", "/session", id="session.create", privilege=None, kind="public", audited=False, status=201,
           summary="Вход: человек — имя и пароль (и код второго фактора), приложение — имя и секрет; ответ — токен",
           response=TOKEN_SCHEMA)
async def session_create(request: web.Request, call) -> web.Response:
    body = await json_body(request)
    if "app" in body:
        return await _application(request, body)
    if "challenge" in body:
        return await _second(request, body)
    return await _person(request, body)


@operation("GET", "/session", id="session.get", privilege=None, kind="any", summary="Кто вызывает: субъект, роли, срок",
           response={"type": "object", "required": ["kind", "name", "roles"]})
async def session_get(request: web.Request, call) -> dict:
    p = call.principal
    return {"kind": p.kind, "name": p.name, "provider": p.provider, "roles": list(call.grants.roles),
            "expires": iso(call.exp), "via": call.via}


@operation("POST", "/session/refresh", id="session.refresh", privilege=None, kind="any", audited=False, status=201,
           summary="Новый токен того же входа человека (не дольше 12 часов от входа)", response=TOKEN_SCHEMA)
async def session_refresh(request: web.Request, call) -> web.Response:
    st = request.app["api"]
    p = call.principal
    if p.kind != "user" or call.jti is None:
        raise Problem(400, "bad-request", "обновляется токен человека; приложение получает новый своим секретом")
    try:
        token, _jti, exp = tokens.refresh(st.key, p, now=st.clock())
    except tokens.TokenRefused:
        raise Problem(401, "sign-in-too-old", "вход был больше 12 часов назад — войдите снова") from None
    st.revoked.add(call.jti, call.exp)
    _audit(request, "ok", p.name, action="refresh", provider=p.provider)
    return web.json_response({"token": token, "expires": iso(exp), "user": p.name, "kind": p.kind}, status=201)


@operation("DELETE", "/session", id="session.delete", privilege=None, kind="any", audited=False, status=204,
           summary="Выход: токен отзывается")
async def session_delete(request: web.Request, call) -> web.Response:
    st = request.app["api"]
    if call.jti is not None:
        st.revoked.add(call.jti, call.exp)
    p = call.principal
    _audit(request, "ok", p.name if p.kind == "user" else f"app:{p.name}", action="logout")
    return web.Response(status=204)
