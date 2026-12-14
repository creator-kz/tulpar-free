# SPDX-License-Identifier: BUSL-1.1
"""The application of the integration API: its state (keys, revoked tokens, the journal's sums, the sign-in limits)
and the pipeline every call goes through — the source, the principal, the right, the operation, the audit; every
refusal an RFC 9457 problem (``ozek.api.problems``)."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets as pysecrets
import socket
import ssl
import time
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

from aiohttp import web

from tulpar import ext
from tulpar.web import app as core

from .. import licensing
from ..pve.api import PveConfigError
from ..security import rbac
from ..security.recheck import Rechecker
from ..security.service import AuditUnavailable
from ..web import data
from . import (  # noqa: F401 - they register their operations
    apps,
    auth,
    changes,
    events,
    limits,
    local,
    openapi,
    ops,
    problems,
    res_apps,
    res_bulk,
    res_clusterpower,
    res_components,
    res_core,
    res_events,
    res_evitasks,
    res_firewall,
    res_folders,
    res_guest_reads,
    res_guests,
    res_ha,
    res_inventory,
    res_licence,
    res_metrics,
    res_netnodes,
    res_nodes,
    res_notify,
    res_pools,
    res_racks,
    res_reads,
    res_rights,
    res_sdn,
    res_settings,
    res_storages,
    res_subscriptions,
    tasks_store,
    tokens,
    webhooks,
)
from .audit import ApiAudit
from .inventory import Inventory
from .problems import Problem

# 1.27.0: the closed part of the API (the availability groups, DRS) — by name only, absent in the free edition built
# from the published source
_PRO = ext.module("ozek.api.pro")
if _PRO is not None:
    _PRO.load()

log = logging.getLogger("ozek.api")
MAX_BODY = 64 * 1024
VIEWS_MAX = 20000            # the people's tokens seen (their account's last look-up): pruned past this


class Challenges:
    """Second steps of sign-ins waiting for their code: 5 minutes, 3 wrong codes."""
    TTL, TRIES, MAX = 300.0, 3, 10000

    def __init__(self, clock: Callable[[], float]):
        self.clock = clock
        self._held: dict[str, dict] = {}

    def put(self, **data) -> str:
        now = self.clock()
        if len(self._held) >= self.MAX:
            self._held = {k: v for k, v in self._held.items() if v["until"] > now}
            while len(self._held) >= self.MAX:
                self._held.pop(next(iter(self._held)))
        key = pysecrets.token_urlsafe(24)
        self._held[key] = {**data, "until": now + self.TTL, "tries": 0}
        return key

    def get(self, key: str) -> dict | None:
        got = self._held.get(key) if isinstance(key, str) else None
        if got is None or got["until"] <= self.clock():
            self._held.pop(key, None) if isinstance(key, str) else None
            return None
        return got

    def failed(self, key: str) -> None:
        got = self._held.get(key)
        if got is not None:
            got["tries"] += 1
            if got["tries"] >= self.TRIES:
                self._held.pop(key, None)

    def drop(self, key: str) -> None:
        self._held.pop(key, None)


class ApiState:
    """What the calls of one process share."""

    def __init__(self, app: web.Application, *, security, state_dir: Path, backend, clock: Callable[[], float]):
        self.app = app
        self.security = security
        self.state_dir = Path(state_dir)
        self.backend = backend
        self.clock = clock
        self.key = _token_key(security)
        self.revoked = tokens.Revoked(self.state_dir / "revoked.json", clock=clock)
        self.audit = ApiAudit(security, clock=clock)
        self.fails = core.LoginGuard(clock=clock)
        self.challenges = Challenges(clock)
        self.rechecker = Rechecker(clock=clock)
        self.grants = auth.Grants(security)
        self.views: dict[str, Any] = {}
        self.inventory = Inventory(app["tk"], model=self.model, clock=clock)
        self.jobs = None                # the console's jobs, the node reports, the licensing: made when first read
        self.reports = None
        self.licensing = None
        self.events = events.Store(self.state_dir / "events.db")
        self.bus = events.Bus()
        self.fanout = events.Fanout(self.events, self.bus)   # 1.26.0: the streams' one reader of the store
        self.streams: dict[str, int] = {}
        self.closing = asyncio.Event()    # the service stops: its streams end (the runner waits for them)
        self.events_epoch = events.controller_epoch
        self.producers = events.Producers(
            self.events, self.inventory, alerts=lambda: app["tk"].store, jobs=self.job_manager,
            audit_log=security.audit_log, epoch=lambda: self.events_epoch(), state_dir=self.state_dir, clock=clock,
            model=self.model)
        self.tasks = tasks_store.Store(self.state_dir / "tasks.db", clock=clock)   # 1.25.0: tasks, repeats
        self.limits = limits.Limits(clock)
        self._guest_env = None
        self.closed: dict[str, Any] = {}      # 1.32.0: state of the closed parts in this process (by name)
        self.resolve = socket.getaddrinfo        # the names of the webhooks' receivers (the tests give their own)
        self.subscriptions = webhooks.Subscriptions(self.state_dir / "subscriptions.json")
        self.deliverer = webhooks.Deliverer(
            self.subscriptions, self.events, grants_of=self.sub_grants,
            send=webhooks.HttpsSender(ca_pem=lambda: security.ca_pem("site")), clock=clock,
            resolve=lambda *a, **k: self.resolve(*a, **k), epoch=lambda: self.events_epoch(),
            on_event=self.bus.notify)

    def sub_grants(self, sub: dict) -> rbac.Grants | None:
        """What the owner of a subscription may see now (None: not now — its application is switched off or out of
        its term; the events wait)."""
        p = sub.get("principal") or {}
        kind, name = p.get("kind"), p.get("name")
        if kind not in ("app", "user") or not name:
            return rbac.Grants({})
        if kind == "app":
            entry = (self.security.config().get("apps") or {}).get(name)
            if not isinstance(entry, dict):
                return rbac.Grants({})                 # the application is gone: nothing is its any more
            app_ = apps.of(name, entry)
            if app_.disabled or (app_.expires is not None and app_.expires < date.fromtimestamp(self.clock())):
                return None
        return self.grants.of(tokens.Principal(kind, name, p.get("provider"), tuple(p.get("groups") or ()), False,
                                               0.0, bool(p.get("legacy_admin"))))

    def guest_env(self):
        """The platform as the guests' core sees it from this process (1.25.0)."""
        if self._guest_env is None:
            from ..guests.core import Env
            self._guest_env = Env(self.app)
        return self._guest_env

    async def _said(self, events_: list) -> None:
        if not events_:
            return
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self.events.append, self.events_epoch(), events_)
        self.bus.notify(self.events.last_id())

    async def task_started(self, task: dict) -> None:
        """An API task started: its event (``task.started``, as the console's jobs). The event not written (the events'
        database refused it) does not undo the change EVI took: logged; the task's end is said as usual."""
        try:
            await self._said([changes.started_event(task, self.clock())])
        except Exception:  # noqa: BLE001
            log.exception("API: the event of task %s not written", task["id"])

    async def refresh_tasks(self, limit: int = 200) -> int:
        """The API's tasks whose end is not seen yet: their state from EVI; an end seen — ``task.finished``, once."""
        out = []
        for t in self.tasks.unfinished(limit):
            ended = await changes.refresh(self, t)
            if ended is not None:
                out.append(changes.finished_event(ended, self.clock()))
        await self._said(out)
        return len(out)

    async def tasks_quota(self, call) -> None:
        """An application at its limit of running EVI tasks (``api.limits.tasks``) starts no other: 429. The tasks
        it seems to have running are looked at in EVI first — those that ended do not count."""
        if call.principal.kind != "app":
            return
        most = limits.settings(self.model())["tasks"]
        pkey = changes.principal_key(call.principal)
        running = self.tasks.running_of(pkey)
        left = len(running)
        if left < most:
            return
        # 1.26.0: the oldest first, and only until the application is under its limit — it asked EVI about every one
        # of them before each change: twenty calls in turn (job 281's load); the others' ends — the producers' step
        for t in running:
            ended = await changes.refresh(self, t)
            if ended is not None:
                await self._said([changes.finished_event(ended, self.clock())])
                left -= 1
                if left < most:
                    break
        left = len(self.tasks.running_of(pkey))
        if left >= most:
            raise Problem(429, "too-many-tasks", f"у приложения идут {left} заданий EVI — не больше {most} сразу; "
                                                 "повторите, когда одно из них завершится",
                          headers={"Retry-After": "10"})

    def job_manager(self):
        if self.jobs is None:
            from tulpar.jobs import JobManager
            self.jobs = JobManager(self.app["tk"].state_dir)
        return self.jobs

    async def run_events(self, every: float = 10.0) -> None:
        """The producers' steps, every ``every`` seconds after the inventory's refresh (the service's loop)."""
        while True:
            try:
                if await self.producers.step():
                    self.bus.notify(self.events.last_id())
            except Exception:  # noqa: BLE001 - the next step tries again
                log.exception("API events: a step failed")
            try:
                await self.refresh_tasks()
            except Exception:  # noqa: BLE001
                log.exception("API tasks: a step failed")
            try:
                await self.deliverer.step()
            except Exception:  # noqa: BLE001
                log.exception("API webhooks: a step failed")
            try:
                await asyncio.to_thread(self.audit.flush)    # the sums of reads of a quiet minute too
            except Exception:  # noqa: BLE001
                log.exception("API audit: the sums of reads not written")
            await asyncio.sleep(every)

    def model(self) -> dict | None:
        cfg, _w, _e = data.model_of(self.app)
        return cfg

    def client_ip(self, request: web.Request) -> str:
        if request.get("local"):                     # the node's own socket: the console says whose call it is
            return request.headers.get("X-Tulpar-Client-IP", "local")[:64] or "local"
        return core.client_ip(request)

    def remember(self, jti: str, view: Any) -> None:
        if len(self.views) >= VIEWS_MAX:
            now = self.clock()
            self.views = {k: v for k, v in self.views.items() if v.exp > now}
            while len(self.views) >= VIEWS_MAX:
                self.views.pop(next(iter(self.views)))
        self.views[jti] = view


def _token_key(security) -> bytes:
    key = security.secrets().get("api_token_key")
    if not key:
        from tulpar import secrets as secrets_mod
        key = secrets_mod.ensure(security.secrets_path).get("api_token_key")
    if not key:
        raise OSError("нет ключа токенов API (api_token_key в secrets.json)")
    return bytes.fromhex(key)


def _rights(op: ops.Operation, call: auth.Call) -> None:
    if op.kind in ("any", "public") or op.privilege is None:
        return
    title = rbac.title(op.privilege)
    if op.kind == "global":
        if not call.grants.allowed(op.privilege, ("/",)):
            raise Problem(403, "forbidden", f"нет права «{title}» ({op.privilege}) на всю платформу («/»)")
    elif not call.grants.anywhere(op.privilege):
        raise Problem(403, "forbidden", f"нет права «{title}» ({op.privilege}) ни в одной области")


def _limit(st: ApiState, op: ops.Operation, call: auth.Call) -> None:
    """An application over its rate (``api.limits``): 429 with ``Retry-After``. People are not counted here."""
    if call.principal.kind != "app":
        return
    conf = limits.settings(st.model())
    if op.change:
        wait = st.limits.admit_change(call.principal.name, conf)
        if wait is not None:
            n, after = conf["changes_per_minute"], limits.retry_after(wait)
            raise Problem(429, "rate-limited", f"приложению — не больше {n} изменений в минуту: повторите через "
                                               f"{after} с", headers={"Retry-After": after})
    else:
        wait = st.limits.admit_read(call.principal.name, conf)
        if wait is not None:
            n, after = conf["reads_per_second"], limits.retry_after(wait)
            raise Problem(429, "rate-limited", f"приложению — не больше {n} чтений в секунду: повторите через "
                                               f"{after} с", headers={"Retry-After": after})


async def run_operation(st: ApiState, request, op: ops.Operation, call: auth.Call | None) -> web.StreamResponse:
    """The steps of an operation once its caller is known and allowed — in the service's pipeline and in the console's
    own way (``local.call``) alike: a dry run where the operation takes one, the body by its schema, a change
    journaled before it is made (no journal — no change), the handler."""
    dry = op.change and request.query.get("dry_run") in ("true", "1")
    if dry and not op.dry_run:
        raise Problem(400, "bad-request", "пробный прогон (dry_run) этой операции не поддерживается")
    if op.change and op.gate is not None and not dry:      # a dry run changes nothing: the licence lets it
        from ..web import licence_gate
        ok, why = licence_gate.allowed_now(st.app, op.gate)
        if not ok:
            raise Problem(403, "licence", why)
    if "If-Match" in request.headers and not op.if_match:
        raise Problem(400, "bad-request", "If-Match задаётся только при изменении конфигурации")
    if op.body is not None:
        request["body"] = await _body(request, op.body)
    if op.change and op.audited and call is not None and not dry:     # 1.26.0: synced to the disk — off the loop
        await asyncio.to_thread(st.audit.change, call, op.id, result="started", required=True)
    try:
        got = await op.handler(request, call)
    except PveConfigError as exc:
        # 1.39.0: a cluster the console cannot reach yet (no service token — not deployed; not described in the
        # seed) is said as such, not as the service's internal error (the console's pages read the API now)
        raise Problem(503, "cluster-not-ready", str(exc)) from None
    if isinstance(got, web.StreamResponse):
        return got
    return web.json_response(got)


def _pointer(path) -> str:
    """A JSON Pointer (RFC 6901) of a place in the body."""
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in path)


async def _body(request: web.Request, schema: dict) -> dict:
    """The request's body: a JSON object by the operation's schema (Draft 2020-12) — else 400 naming the place."""
    import jsonschema
    raw = await request.read()
    try:
        got = json.loads(raw or b"{}")
    except ValueError:
        raise Problem(400, "bad-request", "тело запроса — объект JSON", pointer="") from None
    if not isinstance(got, dict):
        raise Problem(400, "bad-request", "тело запроса — объект JSON", pointer="")
    err = next(iter(sorted(jsonschema.Draft202012Validator(schema).iter_errors(got), key=lambda e: list(e.path))),
               None)
    if err is not None:
        where = _pointer(err.path)
        raise Problem(400, "bad-request", f"тело запроса: {where or '/'} — {_why(err)}", pointer=where)
    return got


def _why(err) -> str:
    """A schema's refusal in a few words a person reads (the validator's own text is English and may quote values)."""
    words = {"type": "не того типа", "required": "нет обязательного поля", "additionalProperties": "лишнее поле",
             "maxLength": "слишком длинное", "minLength": "слишком короткое", "maximum": "больше допустимого",
             "minimum": "меньше допустимого", "enum": "недопустимое значение", "pattern": "не по образцу",
             "maxItems": "слишком много элементов", "minItems": "слишком мало элементов",
             "oneOf": "не подходит ни под один вариант", "anyOf": "не подходит ни под один вариант"}
    return words.get(err.validator, "не по схеме")


def _over_local_socket(request: web.Request) -> bool:
    """A call through the node's own socket (``/run/ozek-api/local.sock``, 0600: root — the console); never told by
    a header."""
    tr = request.transport
    sock = tr.get_extra_info("socket") if tr is not None else None
    return sock is not None and getattr(sock, "family", None) == socket.AF_UNIX


@web.middleware
async def pipeline(request: web.Request, handler):
    st: ApiState = request.app["api"]
    request["local"] = _over_local_socket(request)
    op = ops.of(request)
    call: auth.Call | None = None
    ip = st.client_ip(request)
    status, code, source_refused = 500, None, False
    try:
        if not request.get("local") and not auth.source_allowed(ip, st.model()):
            source_refused = True
            raise Problem(403, "source-not-allowed", f"адрес {ip} не допущен к API (api.allow модели площадки)")
        if op is None:
            return await handler(request)             # aiohttp's own refusals: no such address, a method
        if op.kind != "public":
            call = await auth.authenticate(request)
            request["call"] = call
            _limit(st, op, call)
            _rights(op, call)
        resp = await run_operation(st, request, op, call)
        status = resp.status
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp
    except Problem as p:
        status, code = p.status, p.code
        return problems.response(request, p)
    except web.HTTPException as exc:
        p = problems.of_http(exc)
        status, code = p.status, p.code
        return problems.response(request, p)
    except AuditUnavailable:
        status, code = 503, "audit-unavailable"
        return problems.response(request, Problem(503, code, "журнал аудита недоступен — изменения запрещены до "
                                                             "его восстановления (чтение доступно)"))
    except Exception:  # noqa: BLE001 - a call never shows a traceback; the service's log keeps it
        log.exception("API %s %s", request.method, op.id if op else request.path)
        status, code = 500, "internal"
        return problems.response(request, Problem(500, code, "внутренняя ошибка — подробности в журнале службы"))
    finally:      # 1.26.0: a record is synced to the disk (the record, the chain's head): never in the event loop
        await asyncio.to_thread(_audit, st, request, op, call, ip, status, code, source_refused)


def _audit(st: ApiState, request: web.Request, op, call, ip: str, status: int, code: str | None,
           source_refused: bool) -> None:
    try:
        if source_refused:
            st.audit.refused(None, op.id if op else None, status, "source-not-allowed", ip, auth._via(request))
            return
        if op is None or not op.audited:
            return
        if status in (401, 403, 429):
            st.audit.refused(call, op.id, status, code or "forbidden", ip, auth._via(request))
        elif call is None:
            return                                        # a public read: the index, the document
        elif op.change:
            result = request.get("audit_result") if status < 400 else None
            st.audit.change(call, op.id, result=result or ("ok" if status < 400 else "failed"), status=status,
                            obj=request.get("audit_object"), details=request.get("audit_details"))
        else:
            st.audit.read(call, op.id, status)
    except Exception:  # noqa: BLE001 - the answer is given; a journal down is said by the journal's own checks
        log.exception("API audit of %s", op.id if op else request.path)


def create_app(*, ctx: data.Ctx, security, state_dir: Path, auth_backend=None,
               clock: Callable[[], float] = time.time, background: bool = False) -> web.Application:
    """The API's application; ``background``: the producers of events run (the service; the tests step them)."""
    app = web.Application(client_max_size=MAX_BODY, middlewares=[pipeline])
    app["tk"] = ctx
    app["security"] = security
    # 1.25.0: the site's licence, as the console reads it (ozek.web.licence_gate): a read-only site takes no change
    app["licensing"] = licensing.Licensing(ctx.state_dir)
    app["licence_cache"] = {}
    app["api"] = ApiState(app, security=security, state_dir=state_dir,
                          backend=auth_backend if auth_backend is not None else core.PveAuth(), clock=clock)
    app.add_routes(ops.routes())

    async def flush(_app: web.Application) -> None:
        _app["api"].audit.flush(force=True)

    async def closing(_app: web.Application) -> None:
        # before the runner waits for the handlers still running (up to a minute): the streams end at once, so a
        # stop of the service — and a handover of the controller's role — does not wait for them
        _app["api"].closing.set()

    async def reader_stops(_app: web.Application) -> None:
        await _app["api"].fanout.stop()

    async def same_origin(_request: web.Request, response: web.StreamResponse) -> None:
        # 1.25.0 (DAST of 1.24.0): the API's answers are not for other sites' pages to embed
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")

    app.on_response_prepare.append(same_origin)
    app.on_shutdown.append(closing)
    app.on_cleanup.append(reader_stops)
    app.on_cleanup.append(flush)
    if background:
        tasks: list[asyncio.Task] = []
        app["api_background"] = tasks              # the producers' loop: one task while the service runs

        async def start(_app: web.Application) -> None:
            tasks.append(asyncio.create_task(_app["api"].run_events()))
            # 1.45.0: the closed part's loops (the migrator's waves) while the service runs
            for loop_of in (_PRO.background(_app) if _PRO is not None and hasattr(_PRO, "background") else []):
                tasks.append(asyncio.create_task(loop_of()))

        async def stop(_app: web.Application) -> None:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        app.on_startup.append(start)
        app.on_cleanup.insert(0, stop)
    return app


# -- the service --------------------------------------------------------------------------------------------------

STATE_DIR = data.state_root(None) / "api"            # /var/lib/tulpar/api: the controller's state, replicated
LOCAL_SOCK = Path("/run/ozek-api/local.sock")        # the console's way in (0600; RuntimeDirectory of the unit)


async def start_sites(app: web.Application, host: str, port: int, *, sock: Path | None,
                      ssl_context) -> list[tuple[web.AppRunner, web.BaseSite]]:
    """The API's sites on one runner: TCP (TLS, the guard of the platform's servers) and the local socket."""
    from tulpar.web.guard import Guard, start_site
    runner, site = await start_site(app, host, port, ssl_context=ssl_context, guard=Guard(name="api"))
    out: list[tuple[web.AppRunner, web.BaseSite]] = [(runner, site)]
    if sock is not None:
        sock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            sock.unlink()
        except FileNotFoundError:
            pass
        old = os.umask(0o177)
        try:
            usite = web.UnixSite(runner, str(sock))
            await usite.start()
        finally:
            os.umask(old)
        os.chmod(sock, 0o600)
        out.append((runner, usite))
    return out


def tls_context(security) -> ssl.SSLContext:
    """The console's certificate; a client certificate asked for, not required (the applications bound to one)."""
    ctx = core._tls_context()
    try:
        ctx.load_verify_locations(cadata=security.ca_pem("site"))
        ctx.verify_mode = ssl.CERT_OPTIONAL
    except (OSError, ssl.SSLError, ValueError) as exc:
        log.warning("API: no client certificates — the site CA is not read: %s", exc)
    return ctx


def serve(host: str = "0.0.0.0", port: int | None = None) -> None:  # noqa: S104  # nosec B104
    """``ozek api``: the integration API on the console's address (``api.port`` of the model, 8444 by default)."""
    from tulpar import secrets as secrets_mod

    from ..security.service import SecurityService
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    secrets_mod.ensure()
    ctx = data.Ctx(seed_path=Path(os.environ.get("TULPAR_SEED", "/etc/tulpar/site.yaml")), state_dir=None)
    security = SecurityService(audit_dir=os.environ.get("TULPAR_AUDIT_DIR") or None)
    app = create_app(ctx=ctx, security=security, state_dir=STATE_DIR, background=True)
    if port is None:
        port = int(((app["api"].model() or {}).get("api") or {}).get("port") or 8444)

    async def run() -> None:
        tls = tls_context(security)
        runners = await start_sites(app, host, port, sock=LOCAL_SOCK, ssl_context=tls)
        fresh = asyncio.create_task(core.keep_tls_fresh(tls))      # the console's certificate renewed: taken up
        log.info("API: https://%s:%s/api/v1 and %s", host, port, LOCAL_SOCK)
        try:
            await asyncio.Event().wait()
        finally:
            fresh.cancel()
            await runners[0][0].cleanup()
    asyncio.run(run())
