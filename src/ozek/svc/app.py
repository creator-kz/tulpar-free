# SPDX-License-Identifier: BUSL-1.1
"""The service console's web application (docs/STAGE18.md §6): a process and a port of its own (``ozek service``,
5480), a sign-in of its own for the platform's administrators only (its cookie, its CSRF), the console's languages,
themes and pages — without the inventory and the panel: its menu is its pages."""
from __future__ import annotations

import asyncio
import logging
import os
import secrets as pysecrets
import time
import urllib.parse
from pathlib import Path
from typing import Any

from aiohttp import web

from tulpar import ext
from tulpar.jobs import JobManager
from tulpar.web import app as core
from tulpar.web.guard import Guard, start_site

from ..web import app as console
from ..web import data, lang, render, twostep

log = logging.getLogger("ozek.svc")
PORT = int(os.environ.get("OZEK_SERVICE_PORT", "5480"))
SESSION_COOKIE = "tulpar_svc"
LOGIN_COOKIE = "tulpar_svc_login"
PUBLIC = {"/login", "/favicon.ico"}
# the pages of the console moved here (their module where it is installed — a closed one may not be)
MOVED = ("acceptance", "updates", "about")
NAV = [("Сервисная консоль", [("svc_summary", "Сводка", "/"), ("svc_backup", "Резервная копия", "/backup"),
                              ("svc_diag", "Диагностика", "/diagnostics"),
                              ("svc_maint", "Обслуживание", "/maintenance"), ("acceptance", "ПСИ", "/acceptance"),
                              ("updates", "Обновления", "/updates"), ("jobs", "Задания", "/jobs"),
                              ("about", "О продукте", "/about")])]


def nav() -> list:
    return [(g, [it for it in items if it[0] not in MOVED or ext.has(f"ozek.web.views.{it[0]}")]) for g, items in NAV]


@web.middleware
async def svc_auth(request: web.Request, handler: Any) -> web.StreamResponse:
    """A session of the service console of an administrator of the platform: the policy changed since the sign-in —
    signed in again (the rights it gave may be gone)."""
    path = request.path
    if path.startswith("/ui/") or path in PUBLIC:
        return await handler(request)
    sess = core._session(request)
    sec = request.app["security"]
    if sess is not None and (sess.policy_version != sec.policy_version() or not console.full_admin(sess.grants)):
        request.app["state"].sessions.pop(request.cookies.get(SESSION_COOKIE, ""), None)
        sess = None
    if sess is None:
        if request.method in ("GET", "HEAD"):
            raise web.HTTPFound("/login?next=" + urllib.parse.quote(request.path_qs, safe=""))
        raise web.HTTPForbidden(text="Сессия истекла — войдите снова")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        token = request.headers.get("X-CSRF-Token", "")
        if path.endswith("/upload") and request.content_type == "multipart/form-data":
            # a large upload is streamed: a one-time token of the form in the query, never the session's (AUTH-10)
            if not token and core.upload_allowed(sess, path, request.query.get("_up", "")):
                token = sess.csrf
        elif not token and request.content_type in ("application/x-www-form-urlencoded", "multipart/form-data"):
            form = await request.post()
            token = str(form.get("_csrf", ""))
            # the session may have ended, or the policy changed, while the body was awaited (AUTH-01)
            if core._session(request) is not sess or sess.policy_version != sec.policy_version() \
                    or not console.full_admin(sess.grants):
                raise web.HTTPForbidden(text="Сессия истекла — войдите снова")
        if not pysecrets.compare_digest(token, sess.csrf):
            raise web.HTTPForbidden(text="Неверный CSRF-токен — обновите страницу и повторите")
    sess.last = time.time()
    request["user"], request["session"], request["grants"] = sess.user, sess, sess.grants
    return await handler(request)


async def not_found(request: web.Request) -> web.Response:
    if request.get("session") is None:
        raise web.HTTPFound("/login")
    return render.page(request, "error.html", title="Страница не найдена", active="", status=404, code=404,
                       message="Такой страницы нет в сервисной консоли. Воспользуйтесь меню слева.")


def create_service_app(*, seed_path: str | Path = "/etc/tulpar/site.yaml", state_dir: str | Path | None = None,
                       auth: Any = None, cmd: Any = None, secure_cookie: bool = True,
                       acceptance_dir: str | Path | None = None, settings_path: str | None = None,
                       reports_dir: str | None = None, pve: Any = None, security: Any = None, store: Any = None,
                       jobs: JobManager | None = None, nodereports: Any = None, metrics: Any = None,
                       etc_dir: str | Path | None = None, ssh: Any = None, run: Any = None,
                       playbook_runner: Any = None) -> web.Application:
    from ..licensing import Licensing
    from ..security.service import SecurityService
    from . import confbackup, views

    app = web.Application(middlewares=[lang.mw, core.security_headers, console.errors, svc_auth],
                          client_max_size=8 * 1024 * 1024)
    root = data.state_root(state_dir)
    app["svc"] = True
    app["session_cookie"], app["login_cookie"], app["admins_only"] = SESSION_COOKIE, LOGIN_COOKIE, True
    app["secure_cookie"] = secure_cookie
    app["playbook_runner"] = playbook_runner
    app["lifecycle_state_dir"] = state_dir
    app["report_dir"] = acceptance_dir
    app["state"] = core.State(seed_path=Path(seed_path), jobs=jobs or (JobManager(state_dir) if state_dir else
                                                                       JobManager()),
                              auth=auth or core.PveAuth(), cmd=cmd)
    app["licensing"] = Licensing(root)
    app["licence_cache"], app["site_lang"] = {}, {}
    app["login_tfa"] = twostep.Store()
    app["security"] = security or SecurityService(
        audit_dir=os.environ.get("TULPAR_AUDIT_DIR") or (Path(state_dir) / "audit" if state_dir else None))
    app["tk"] = data.Ctx(seed_path=Path(seed_path), state_dir=Path(state_dir) if state_dir else None, store=store,
                         settings_path=settings_path, reports_dir=reports_dir,
                         acceptance_dir=str(acceptance_dir) if acceptance_dir else None, pve=pve,
                         nodereports=nodereports, metrics=metrics)
    app["svc_paths"] = {"etc": Path(etc_dir) if etc_dir else confbackup.ETC, "state": root}
    app["svc_ssh"], app["svc_run"] = ssh, run          # tests: the nodes and the controller's commands
    app["restore_plans"] = {}                          # plans of restore waiting for their confirmation (in memory)
    render.setup(app)
    app["jinja"].globals.update(NAV=nav(), SVC=True)
    app.add_routes([web.get("/login", console.login_get), web.post("/login", console.login_post),
                    web.post("/logout", console.logout_post), web.get("/favicon.ico", console.favicon),
                    web.static("/ui", console.STATIC, show_index=False, follow_symlinks=False),
                    web.post("/profile/prefs", lang.profile_post)])
    app.add_routes(views.routes())
    from ..web.views import jobs as jobs_views
    app.add_routes(jobs_views.routes())
    # what a job's page asks while it runs (ui.js): its state and the new lines of its log — without them the page of
    # a running job here never moved on until it was reloaded
    app.add_routes([web.get("/api/jobs/{id}", core.h_job), web.get("/api/jobs/{id}/log", core.h_job_log)])
    for name in MOVED:
        mod = ext.module(f"ozek.web.views.{name}")
        if mod is not None:
            app.add_routes(mod.routes())
    app.router.add_route("*", "/{tail:.*}", not_found)
    from ..web import integrity as integrity_view
    stop, tasks = asyncio.Event(), []

    async def on_startup(_app: web.Application) -> None:
        # 1.23.0: the full check of the packages before it serves, then every 6 hours (the spec, §6.2)
        try:
            await asyncio.get_running_loop().run_in_executor(None, integrity_view.full_check)
        except Exception as exc:  # noqa: BLE001 - the integrity check never blocks startup
            log.warning("integrity check: %s", exc)
        if os.environ.get("OZEK_INTEGRITY_LOOP", "1") != "0":
            tasks.append(asyncio.ensure_future(integrity_view.keep_checking(app, stop)))

    async def on_cleanup(_app: web.Application) -> None:
        stop.set()
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


def serve(host: str, port: int) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    app = create_service_app()

    async def run() -> None:
        ctx = core._tls_context()           # the console's certificate, renewed the same way
        await start_site(app, host, port, ssl_context=ctx, guard=Guard(name="service"))
        fresh = asyncio.create_task(core.keep_tls_fresh(ctx))
        log.info("service console on https://%s:%s", host, port)
        try:
            await asyncio.Event().wait()
        finally:
            fresh.cancel()
    asyncio.run(run())
