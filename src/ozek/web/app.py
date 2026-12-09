# SPDX-License-Identifier: BUSL-1.1
"""Ozek web console: server-rendered pages (Jinja2) on top of the Tulpar JSON API.

* HTML pages: session cookie, redirect to /login when anonymous, CSRF token in every POST form (`_csrf`).
* /api/*: the Tulpar JSON API (automation, migrator wizard) with its own auth (401) and CSRF header.
* Static files under /ui/ (CSS, JS); no external resources (strict CSP from tulpar.web.app).
"""

from __future__ import annotations

import asyncio
import collections
import logging
import os
import secrets as pysecrets
import urllib.parse
from pathlib import Path
from typing import Any

from aiohttp import web

from tulpar import ext, realms
from tulpar.jobs import JobManager
from tulpar.web import app as core
from tulpar.web.guard import Guard, start_site

from . import data, devices, render, twostep

log = logging.getLogger("ozek.web")
STATIC = Path(__file__).parent / "static"
PUBLIC = {"/login", "/favicon.ico"}
# the console's own pages may be framed by the console itself — the workspace draws each tab as a frame (ui/tabs.js);
# any other site still may not frame them (clickjacking)
CSP = core.CSP.replace("frame-ancestors 'none'", "frame-ancestors 'self'")


@web.middleware
async def same_origin_frames(request: web.Request, handler):
    try:
        resp = await handler(request)
    except web.HTTPException as exc:
        resp = exc
    resp.headers.setdefault("Content-Security-Policy", CSP)
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    if isinstance(resp, web.HTTPException):
        raise resp
    return resp


@web.middleware
async def ui_auth(request: web.Request, handler):
    path = request.path
    if path.startswith("/api/") or path.startswith("/ui/") or path in PUBLIC or path.startswith("/pxe/") \
            or path.startswith("/iac/providers/") \
            or path == "/vdi/portal" or path.startswith("/vdi/portal/") \
            or path.startswith("/vdi/api/") \
            or path in ("/console/open", "/console/claim") or path.startswith("/console/g/"):
        # the VDI portal and the client API, the console of a link of the integration API (1.26.0): their own sessions
        return await handler(request)
    sess = core._session(request)
    if sess is None:
        if request.method in ("GET", "HEAD"):
            nxt = urllib.parse.quote(request.path_qs, safe="")
            raise web.HTTPFound(f"/login?next={nxt}")
        raise web.HTTPForbidden(text="Сессия истекла — войдите снова")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        token = request.headers.get("X-CSRF-Token", "")
        if path.endswith("/upload") and request.content_type == "multipart/form-data":
            # large uploads are streamed: the body is never read (nor buffered) here. A form without a script sends a
            # one-time token of its own in the query, never the session's (AUTH-10: logs of proxies, the history)
            if not token and core.upload_allowed(sess, path, request.query.get("_up", "")):
                token = sess.csrf
        elif not token and request.content_type in ("application/x-www-form-urlencoded", "multipart/form-data"):
            form = await request.post()
            token = str(form.get("_csrf", ""))
            # the client decides how long the body takes: the session may have ended meanwhile (sign-out on
            # another connection, the lifetime limit) — such a request is not carried out (AUTH-01)
            if core._session(request) is not sess:
                from . import access
                request.app["security"].audit(access.record(
                    request, user=sess.user, provider=sess.provider, type="denied", action="session-ended",
                    result="denied", object=access.canonical(request),
                    reason="сессия завершилась, пока запрос передавался"))
                raise web.HTTPForbidden(text="Сессия истекла — войдите снова")
        if not pysecrets.compare_digest(token, sess.csrf):
            raise web.HTTPForbidden(text="Неверный CSRF-токен — обновите страницу и повторите")
    why = await core.recheck(request, sess)
    if why:
        request.app["security"].audit({"type": "auth", "action": "logout", "user": sess.user,
                                       "provider": sess.provider, "ip": core.client_ip(request), "result": "ended",
                                       "reason": why})
        if request.method in ("GET", "HEAD"):
            raise web.HTTPFound("/login?ended=1")      # the reason is the journal's: the page says what to do
        raise web.HTTPForbidden(text="Сеанс завершён — войдите снова")
    core.touch(request, sess)
    request["user"] = sess.user
    request["session"] = sess
    return await handler(request)


@web.middleware
async def errors(request: web.Request, handler):
    try:
        return await handler(request)
    except web.HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - render a friendly page, details go to the journal
        from ..pve.api import PveConfigError
        if request.path.startswith("/api/"):
            if isinstance(exc, PveConfigError):
                return web.json_response({"error": str(exc)}, status=503)
            # the audit of 1.18.0, DAST-05: raised, the error was answered by aiohttp itself — without the headers of
            # the console; the details stay in the service's journal, not in the answer
            log.exception("API %s failed", request.path)
            return web.json_response({"error": "внутренняя ошибка консоли; подробности — в журнале службы"},
                                     status=500)
        # a cluster without the console's service token (not deployed yet): the page says so, not «error 500»
        # (1.13.2: «Сеть» of a site with such a cluster answered 500 to everybody)
        unavailable = isinstance(exc, PveConfigError)
        if not unavailable:
            log.exception("page %s failed", request.path)
        html = render.render(
            request,
            "error.html",
            title="Кластер недоступен" if unavailable else "Ошибка",
            code=503 if unavailable else 500,
            chrome=data.chrome(request),
            message=str(exc) if unavailable else
            "Внутренняя ошибка консоли. Подробности — в журнале службы (journalctl -u ozek).",
            user=request.get("user"),
            active="",
            csrf=getattr(request.get("session"), "csrf", ""),
            flash=[],
            path=request.path,
        )
        return web.Response(text=html, status=503 if unavailable else 500, content_type="text/html",
                            charset="utf-8", headers={"Cache-Control": "no-store"})   # XSS-05: not kept by a proxy


def _safe_next(value: str | None) -> str:
    """Local path only: no scheme/host, no protocol-relative URL, no control characters (header injection)."""
    v = urllib.parse.unquote(value or "")
    if (not v.startswith("/") or v.startswith("//") or "\\" in v or v.startswith("/login")
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in v)):
        return "/"
    return v


safe_local_path = _safe_next


def full_admin(grants: Any) -> bool:
    """A session with every privilege at «/» — the platform's administrator."""
    from ..security import rbac
    return grants is not None and set(rbac.PRIVILEGES) <= set(grants.by_scope.get("/", ()))


async def login_get(request: web.Request) -> web.Response:
    if core._session(request) is not None:
        raise web.HTTPFound(_safe_next(request.query.get("next")))
    if request.query.get("ended") == "1":
        return _login_page(request, "Сеанс завершён: учётная запись изменилась в каталоге или EVI, или его завершил "
                                    "администратор. Войдите снова.")
    return _login_page(request)


def _realms(request: web.Request) -> list[tuple[str, str]]:
    """Where an account may come from: the platform's own accounts, then the directories (LDAP, Active Directory).
    The form shows the choice only when there is a directory."""
    out = [("local", "Локальная учётная запись EVI")]
    sec = request.app.get("security")
    for p in sec.providers() if sec is not None else []:
        kind = "Active Directory" if p.get("kind", "ad") == "ad" else "LDAP"
        out.append((p["id"], f"{p.get('title') or p['id']} ({kind})"))
    return out


LOGIN_CSRF_COOKIE = "tulpar_login"


def _login_page(
    request: web.Request, error: str | None = None, username: str = "root", realm: str = "local", status: int = 200,
    *, tfa: str | None = None, tfa_user: str | None = None, next_url: str | None = None,
) -> web.Response:
    token = pysecrets.token_urlsafe(24)
    html = render.render(
        request,
        "login.html",
        error=error,
        username=username,
        realm=realm,
        realms=_realms(request),
        next=next_url if next_url is not None else _safe_next(request.query.get("next")),
        title="Вход",
        login_csrf=token,
        tfa=tfa,
        tfa_user=tfa_user,
    )
    resp = web.Response(
        text=html, status=status, content_type="text/html", charset="utf-8", headers={"Cache-Control": "no-store"}
    )
    resp.set_cookie(request.app.get("login_cookie", LOGIN_CSRF_COOKIE), token, httponly=True,
                    secure=request.app["secure_cookie"], samesite="Strict", path="/login", max_age=3600)
    return resp


def _login_csrf_ok(request: web.Request, form) -> bool:
    """Login CSRF: a browser always sends Origin with a form POST — it must be this console, or, when it is «null»
    (our Referrer-Policy no-referrer), the token of the login page (hidden field = its SameSite=Strict cookie, which
    a cross-site request does not carry) must match. Clients without Origin (CLI, scripts) are not affected."""
    origin = request.headers.get("Origin")
    if origin is not None and origin != "null":  # a browser: the form must come from this console
        return urllib.parse.urlsplit(origin).netloc == request.host
    token = str(form.get("_csrf", ""))
    cookie = request.cookies.get(request.app.get("login_cookie", LOGIN_CSRF_COOKIE), "")
    if origin == "null" or token:  # Referrer-Policy no-referrer hides the origin: the page's token decides
        return bool(token and cookie) and pysecrets.compare_digest(token, cookie)
    return True  # no Origin at all: not a browser (CLI, scripts)


async def login_post(request: web.Request) -> web.Response:
    state: core.State = request.app["state"]
    form = await request.post()
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    choice = str(form.get("realm", "")).strip() or "local"
    otp = str(form.get("otp", "")).strip() or None
    ip = core.client_ip(request)
    # the address's limit before the page's token, and a refused token counts against the address: the
    # pre-production check of 25.11.2026 (T-7) — each refusal of the token went to the journal, without an account
    # and without a bound (500 requests, 500 records); now the journal takes at most the limit and one refusal
    if state.fails.refused(ip):
        return _limited(request, username or None, "address", username, choice)
    if not _login_csrf_ok(request, form):
        state.fails.fail(ip, None)
        request.app["security"].audit({"type": "auth", "action": "login", "user": username or None, "ip": ip,
                                       "result": "denied", "reason": "запрос входа не со страницы консоли (CSRF)"})
        return _login_page(request, "Страница входа устарела — повторите вход.", username, choice, 400)
    if form.get("tfa"):
        return await _login_second_step(request, form)
    sec = request.app["security"]
    directories = [p["id"] for p in sec.providers()]
    choices = dict(_realms(request))
    known = choice in choices or realms.realm_canonical(choice) in realms.LOCAL
    if not username or not password or len(username) > 128 or len(password) > 1024 or not known:
        return _login_page(request, "Укажите имя пользователя и пароль.", username, choice)
    realm, login = realms.resolve(username, choice, directories)
    account = login if realm in realms.LOCAL else (f"{login}@{realm}" if realm else username)
    why = state.fails.refused(ip, account)
    if why:
        return _limited(request, account, why, username, choice)
    # the attempt counts from now on, before the password is checked (AUTH-02: twenty at once passed a limit of five)
    token = state.fails.attempt(ip, account)

    def audit(result: str, user: str, **kw) -> None:
        sec.audit({"type": "auth", "action": "login", "user": user, "provider": realm, "ip": ip, "result": result,
                   **kw})

    from ..security.ldap import LdapAuthError
    from ..security.service import Identity
    full = login if realm in realms.LOCAL or not realm else f"{login}@{realm}"
    try:
        if not realm:   # a local name with an unknown «@directory»: no such account
            raise core.AuthError("неверное имя пользователя или пароль")
        if realm in realms.LOCAL:
            if hasattr(state.auth, "authenticate"):
                user, admin = await state.auth.authenticate(login, password, otp)
            else:  # a backend without capabilities: its users are administrators (as before release 1.5)
                user, admin = await state.auth.login(login, password, otp), True
            ident = Identity(user=user, provider=user.rsplit("@", 1)[-1], legacy_admin=admin)
        else:
            directory = sec.ldap(realm)
            if directory is None:
                raise LdapAuthError(f"каталог {realm} отключён")
            found = await asyncio.get_running_loop().run_in_executor(None, directory.authenticate, login, password)
            ident = Identity(user=found.user, provider=realm, groups=[f"{g}@{realm}" for g in found.groups],
                             display=found.display)
    except core.TfaRequired as need:
        if otp is None and need.challenge and hasattr(state.auth, "finish_tfa"):
            state.fails.release(token)          # the password was right: the code is the next attempt
            nxt = _safe_next(str(form.get("next", "")) or request.query.get("next"))
            key = request.app["login_tfa"].put(user=need.user or login, challenge=need.challenge, realm=realm,
                                               next=nxt)
            return _login_page(request, None, username, choice, tfa=key, tfa_user=need.user or login, next_url=nxt)
        audit("failed", full, reason=str(need))
        await asyncio.sleep(1.0)
        return _login_page(request, str(need), username, choice)
    except (core.AuthError, LdapAuthError) as exc:
        audit("failed", full, reason=str(exc))
        await asyncio.sleep(1.0)
        return _login_page(request, str(exc), username, choice)  # 200: the form shows the error
    except Exception:  # noqa: BLE001
        state.fails.release(token)              # the service was down: no attempt at a password
        log.exception("login backend error")
        audit("error", full, reason="служба аутентификации недоступна")
        return _login_page(request, "Служба аутентификации недоступна.", username, choice, 503)
    return _open_session(request, ident, str(form.get("next", "")) or request.query.get("next"), username, choice,
                         token=token)


def _limited(request: web.Request, user: str | None, why: str, username: str, choice: str) -> web.Response:
    """429 for an address (or an address with an account) past its failures; the first refusal of the window goes to
    the journal (AUTH-04: the refusals were in none), the rest would only flood it."""
    state: core.State = request.app["state"]
    ip = core.client_ip(request)
    if state.fails.first_refusal(ip):
        request.app["security"].audit({"type": "auth", "action": "login", "user": user, "ip": ip, "result": "denied",
                                       "reason": core.LIMIT_REASON[why]})
    return _login_page(request, "Слишком много неудачных попыток. Повторите через 5 минут.", username, choice, 429)


async def _login_second_step(request: web.Request, form) -> web.Response:
    """The code of an account with two-factor authentication: the challenge of the first step, never the password."""
    state: core.State = request.app["state"]
    store = request.app["login_tfa"]
    key = str(form.get("tfa", ""))
    ip = core.client_ip(request)
    pending = store.get(key)
    if pending is None:
        return _login_page(request, "Время ввода кода истекло — войдите снова.", "", "local")
    nxt = pending.extra.get("next") or "/"
    code = "".join(str(form.get("code", "")).split())
    if not code or len(code) > 64:
        return _login_page(request, "Введите код подтверждения.", tfa=key, tfa_user=pending.user, next_url=nxt)
    account = pending.user if "@" in pending.user else f"{pending.user}@{pending.realm}"
    why = state.fails.refused(ip, account)
    if why:
        return _limited(request, pending.user, why, "", "local")
    token = state.fails.attempt(ip, account)
    sec = request.app["security"]
    from ..security.service import Identity
    try:
        user, admin = await state.auth.finish_tfa(pending.user, pending.challenge, code)
    except core.AuthError as exc:
        sec.audit({"type": "auth", "action": "login", "user": pending.user, "provider": pending.realm, "ip": ip,
                   "result": "failed", "reason": f"второй фактор: {exc}"})
        await asyncio.sleep(1.0)
        if store.failed(key):
            return _login_page(request, "Неверный код подтверждения. Войдите снова.", "", "local", next_url=nxt)
        return _login_page(request, "Неверный код подтверждения.", tfa=key, tfa_user=pending.user, next_url=nxt)
    except Exception:  # noqa: BLE001
        state.fails.release(token)
        log.exception("login backend error (second factor)")
        return _login_page(request, "Служба аутентификации недоступна.", tfa=key, tfa_user=pending.user,
                           next_url=nxt, status=503)
    store.drop(key)
    ident = Identity(user=user, provider=user.rsplit("@", 1)[-1], legacy_admin=admin)
    return _open_session(request, ident, nxt, "", "local", second_factor=True, token=token)


def _open_session(request: web.Request, ident, nxt: str | None, username: str, choice: str,
                  second_factor: bool = False, token: tuple | None = None) -> web.Response:
    """The session of a person whose password (and code) was right; a refusal here keeps the attempt counted."""
    state: core.State = request.app["state"]
    sec = request.app["security"]
    ip = core.client_ip(request)
    extra = {"tfa": True} if second_factor else {}
    grants = sec.grants(ident)
    if token is None:
        token = state.fails.attempt(ip, ident.user)
    if request.app.get("admins_only") and not full_admin(grants):
        # the service console (docs/STAGE18.md §6): the platform's administrators only
        sec.audit({"type": "auth", "action": "login", "user": ident.user, "provider": ident.provider, "ip": ip,
                   "result": "denied", "reason": "не администратор платформы (сервисная консоль)", **extra})
        return _login_page(request, "Сервисная консоль — только для администраторов платформы (роль «Администратор» "
                                    "на всю площадку).", username, choice, 403)
    if grants.empty:
        sec.audit({"type": "auth", "action": "login", "user": ident.user, "provider": ident.provider, "ip": ip,
                   "result": "denied", "reason": "нет назначенных ролей", "groups": ident.groups, **extra})
        return _login_page(request, "У учётной записи нет ролей в консоли — обратитесь к администратору платформы.",
                           username, choice, 403)
    sid = pysecrets.token_urlsafe(32)
    core._purge_sessions(state)
    state.sessions[sid] = core.Session(user=ident.user, csrf=pysecrets.token_urlsafe(32), provider=ident.provider,
                                       groups=tuple(ident.groups), legacy_admin=ident.legacy_admin, grants=grants,
                                       policy_version=sec.policy_version(), display=ident.display, ip=ip)
    state.fails.ok(token)
    sec.audit({"type": "auth", "action": "login", "user": ident.user, "provider": ident.provider, "ip": ip,
               "result": "ok", "roles": list(grants.roles), "groups": ident.groups, **extra})
    log.info("login %s from %s", ident.user, ip)
    resp = web.HTTPFound(_safe_next(nxt))
    resp.set_cookie(request.app.get("session_cookie", core.SESSION_COOKIE), sid, httponly=True,
                    secure=request.app["secure_cookie"], samesite="Strict", path="/")
    resp.del_cookie(request.app.get("login_cookie", LOGIN_CSRF_COOKIE), path="/login")
    from . import lang
    lang.cookies_at_login(resp, request, ident.user)       # 1.18.0: the person's language and theme
    raise resp


async def logout_post(request: web.Request) -> web.Response:
    sess = core._session(request)
    if sess is not None:
        request.app["security"].audit({"type": "auth", "action": "logout", "user": sess.user,
                                       "provider": sess.provider, "ip": request.remote or "?", "result": "ok"})
    name = request.app.get("session_cookie", core.SESSION_COOKIE)
    request.app["state"].sessions.pop(request.cookies.get(name, ""), None)
    resp = web.HTTPFound("/login")
    resp.del_cookie(name, path="/")
    raise resp


async def favicon(_request: web.Request) -> web.Response:
    return web.Response(
        body=(STATIC / "favicon.svg").read_bytes(),
        content_type="image/svg+xml",
        headers={"Cache-Control": "max-age=86400"},
    )


async def not_found(request: web.Request) -> web.Response:
    if request.path.startswith("/api/"):
        return web.json_response({"error": "не найдено"}, status=404)
    if request.get("session") is None:
        if request.method not in ("GET", "HEAD"):
            # a change of a page that has no such method: not found — up to 1.21.9 a redirect to the sign-in, which
            # the journal took for a change done («ok»: T-10 of the pre-production check, 26.11.2026)
            raise web.HTTPNotFound(text="не найдено")
        raise web.HTTPFound("/login")
    return render.page(
        request,
        "error.html",
        title="Страница не найдена",
        active="",
        status=404,
        code=404,
        message="Такой страницы нет. Воспользуйтесь меню слева.",
    )


def create_app(
    *,
    seed_path: str | Path = "/etc/tulpar/site.yaml",
    jobs: JobManager | None = None,
    auth: Any = None,
    cmd=None,
    secure_cookie: bool = True,
    playbook_runner=None,
    state_dir: str | Path | None = None,
    acceptance_dir: str | Path | None = None,
    store=None,
    settings_path: str | None = None,
    reports_dir: str | None = None,
    pve=None,
    nodereports=None,
    security=None,
    metrics=None,
    vdi_loop: bool | None = None,
    vdi_textfile=None,
    backup_loop: bool | None = None,
    backup_textfile=None,
    backup_nodes=None,
    cm_loop: bool | None = None,
    console_sock: Path | None = None,
) -> web.Application:
    from tulpar import events

    from ..security.service import SecurityService
    from . import access, lang, licence_gate

    app = web.Application(
        # the language first: an error page and a redirect speak the person's (docs/STAGE18.md §2.5)
        middlewares=[lang.mw, core.security_headers, same_origin_frames, errors, ui_auth, core.auth_mw,
                     access.rbac_mw, access.audit_mw, licence_gate.mw],
        client_max_size=8 * 1024 * 1024,
    )
    # 1.17.0: the licence of the site — the trial, the keys, the edition (docs/STAGE17.md §3); in the state directory
    # the console's context uses — the service gives none (the programme of 1.17.0: the console of the package had
    # no licence at all, the page of the licence answered 500 and no page was gated)
    from ..licensing import Licensing
    app["licensing"] = Licensing(data.state_root(state_dir))
    app["licence_cache"] = {}            # licence_gate.status: the status of the last few seconds
    app["site_lang"] = {}                # lang.site_language: the site's language of the last 30 s (1.18.0)
    app["consoles"] = {}   # one-time console keys (views.console)
    app["console_users"] = {}   # open console relays per user (views.console, MAX_PER_USER)
    app["vdi_portal"] = {}      # VDI portal sessions (views.vdi_portal)
    app["vdi_keys"] = {}        # one-time keys of HTML5 desktops of the portal
    app["gconsoles"] = {}       # 1.26.0: sessions of the consoles opened by a link of the API (views.console)
    app["vdi_live"] = {}        # open HTML5 desktops per portal user
    app["vdi_clients"] = {}     # sessions of the client application (views.vdi_api)
    app["login_tfa"] = twostep.Store()       # second steps of console sign-ins (two-factor accounts)
    # the JSON sign-in opens no session for an account without roles, as the form (the audit of 1.18.0, VA-04)
    app["api_session_refused"] = lambda request, sess: \
        "нет назначенных ролей" if access.session_grants(request, sess).empty else None
    from ..security.recheck import Rechecker
    app["session_recheck"] = Rechecker()     # AUTH-06: a session's account looked up again while it lasts
    app["vdi_tfa"] = twostep.Store()         # … and of the VDI portal
    app["vdi_signins"] = collections.deque(maxlen=50_000)   # (time, result, action) of VDI sign-ins (dashboard)
    app["vdi_enroll_hits"] = {}  # enrollment handshakes per address (views.vdi_api)
    app["tls_identity"] = {"fingerprint": "", "ca": "", "system": False}   # set by serve(): what clients pin
    closed = ext.module("ozek.web.closed")   # the services of the closed modules (docs/STAGE17.md §4)
    if closed is not None:
        closed.early(app, state_dir)
    app["security"] = security or SecurityService(
        audit_dir=os.environ.get("TULPAR_AUDIT_DIR") or (Path(state_dir) / "audit" if state_dir else None))

    def audit_event(rec: dict) -> None:  # component actions, seed changes and jobs of this process
        app["security"].audit(rec)

    handlers: list = []

    vdi_stop = asyncio.Event()
    vdi_tasks: list = []

    async def on_startup(_app: web.Application) -> None:
        events.register(audit_event)
        if console_sock is not None:      # 1.33.0: the integration API's way into this process (VDI)
            from . import console_local
            app["console_local"] = await console_local.start(app, Path(console_sock))
        from ..security.process import attach_log_handler
        handlers.append(attach_log_handler(app["security"], "ozek"))   # «ошибки служб» → the journal
        from . import integrity as integrity_view
        try:
            # 1.23.0: the full check of the console's packages before it serves (a worker thread: the event loop
            # goes on), then one audit record for its verdict; again every 6 hours
            await asyncio.get_running_loop().run_in_executor(None, integrity_view.full_check)
            integrity_view.maybe_audit(app)
        except Exception as exc:  # noqa: BLE001 - the integrity check never blocks startup
            log.warning("integrity verdict audit: %s", exc)
        if os.environ.get("OZEK_INTEGRITY_LOOP", "1") != "0":
            vdi_tasks.append(asyncio.ensure_future(integrity_view.keep_checking(app, vdi_stop)))
        loop_on = vdi_loop if vdi_loop is not None else os.environ.get("OZEK_VDI_LOOP", "1") != "0"
        if app.get("vdi") is not None and loop_on:
            vdi_tasks.append(asyncio.ensure_future(app["vdi"].run(vdi_stop)))
        bk_on = backup_loop if backup_loop is not None else os.environ.get("OZEK_BACKUP_LOOP", "1") != "0"
        if app.get("backup") is not None and bk_on:
            vdi_tasks.append(asyncio.ensure_future(app["backup"].run(vdi_stop)))
        if os.environ.get("OZEK_BOT_LOOP", "1") != "0" and app.get("bot") is not None:   # stage 13: Telegram
            vdi_tasks.append(asyncio.ensure_future(app["bot"].run(vdi_stop)))
        if os.environ.get("OZEK_INVENTORY_LOOP", "1") != "0" and app.get("inventory") is not None:   # stage 14
            vdi_tasks.append(asyncio.ensure_future(app["inventory"].run(vdi_stop)))

    async def on_cleanup(_app: web.Application) -> None:
        events.unregister(audit_event)
        if app.get("console_local") is not None:
            await app["console_local"].cleanup()
        from ..security.process import detach_log_handler
        for h in handlers:
            detach_log_handler(h)
        vdi_stop.set()
        for t in vdi_tasks:
            t.cancel()
        await asyncio.gather(*vdi_tasks, return_exceptions=True)
        if app.get("bot") is not None:
            app["bot"].close()
        if app.get("vdi_devices") is not None:
            try:
                app["vdi_devices"].flush()   # heartbeats are written at most every minute
            except OSError as exc:
                log.warning("vdi: devices not saved: %s", exc)

    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    core.setup_api(
        app,
        seed_path=seed_path,
        jobs=jobs or (JobManager(state_dir) if state_dir else None),
        auth=auth,
        cmd=cmd,
        secure_cookie=secure_cookie,
        playbook_runner=playbook_runner,
        lifecycle_state_dir=state_dir,
        report_dir=acceptance_dir,
    )
    app["tk"] = data.Ctx(
        seed_path=Path(seed_path),
        state_dir=Path(state_dir) if state_dir else None,
        store=store,
        settings_path=settings_path,
        reports_dir=reports_dir,
        acceptance_dir=str(acceptance_dir) if acceptance_dir else None,
        pve=pve,
        nodereports=nodereports,
        metrics=metrics,
    )
    render.setup(app)
    def registry(cfg):
        if app["tk"].pve is not None:
            return app["tk"].pve(cfg)
        from ..pve import Registry
        return Registry(cfg)
    if closed is not None:
        closed.setup(app, registry=registry, vdi_textfile=vdi_textfile, backup_textfile=backup_textfile,
                     backup_nodes=backup_nodes, cm_loop=cm_loop)
    # 1.24.0: the integration API inside the console — its lists read through ozek-api, else the same operation here
    from ..api import local as api_local
    app["api_local"] = api_local.Local(app, app["tk"].state_dir / "api")

    async def _api_local_flush(_app: web.Application) -> None:
        _app["api_local"].flush()
    app.on_cleanup.append(_api_local_flush)
    # the inventory service (docs/STAGE14.md §7): pools, their usage, priorities, colours of tags
    from ..inventory.service import InventoryService
    app["inventory"] = InventoryService(model=lambda: data.model_of(app)[0], registry=registry,
                                        state_dir=app["tk"].state_dir, audit=lambda rec: app["security"].audit(rec))
    from .views import routes as view_routes

    app.add_routes(
        [
            web.get("/login", login_get),
            web.post("/login", login_post),
            web.post("/logout", logout_post),
            web.get("/favicon.ico", favicon),
            web.get("/ui/devices/{name}", devices.image),     # 1.52.0: the device library's photos (before /ui)
            web.static("/ui", STATIC, show_index=False, follow_symlinks=False),
        ]
    )
    app.add_routes(view_routes())
    app.add_routes(lang.routes())                          # 1.18.0: a person's language and theme (STAGE18 §2.5)
    app.router.add_route("*", "/{tail:.*}", not_found)
    return app


def pxe_app(main: web.Application) -> web.Application:
    """The plain HTTP port of automatic provisioning (a closed module: ``ozek.web.closed.pxe_app``)."""
    closed = ext.module("ozek.web.closed")
    if closed is None:
        raise RuntimeError("автоматическая подготовка серверов не входит в эту редакцию")
    return closed.pxe_app(main)


def serve(host: str, port: int) -> None:
    from tulpar import secrets as secrets_mod

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    secrets_mod.ensure()
    from tulpar.metrics import write_textfile

    from . import console_local
    app = create_app(vdi_textfile=lambda text: write_textfile(text, name="tulpar_vdi.prom"),
                     backup_textfile=lambda text: write_textfile(text, name="tulpar_backup.prom"),
                     console_sock=console_local.SOCK)

    async def run() -> None:
        # guarded sites: a client must send its request header within 30 s, one address holds at most 256
        # connections (idle connections used to stay open for ever and could take every descriptor)
        closed = ext.module("ozek.web.closed")
        crt, _key = core.tls_pair()
        if closed is not None:
            closed.tls_identity(app, crt)            # what VDI clients pin (docs/STAGE8.md §9.1)
        ctx = core._tls_context()
        tasks = await closed.before_console(app, host, port, ctx) if closed is not None else []
        await start_site(app, host, port, ssl_context=ctx, guard=Guard(name="console"))

        def renewed(pair: tuple[str, str]) -> None:     # clients pin the new certificate of the same CA
            if closed is not None:
                closed.tls_identity(app, pair[0], renewed=True)
        tasks.append(asyncio.create_task(core.keep_tls_fresh(ctx, on_reload=renewed)))   # renewed without a restart
        if closed is not None:
            await closed.after_console(app, host)
        try:
            await asyncio.Event().wait()
        finally:
            for t in tasks:
                t.cancel()
    asyncio.run(run())
