# SPDX-License-Identifier: BUSL-1.1
"""Консоль ВМ (docs/STAGE5.md §5): noVNC in the browser, the VNC stream relayed by Ozek.

1.38.0 — one way for everyone (docs/STAGE38.md §6): the console's page of a guest asks the integration API for the
guest's one-time link with the person's token (the API down — the same operation in the console), bound to the
person's console session, and opens it; an application's link opens the same way. ``/console/open`` (no session)
reads the key from the link's fragment and posts it to ``/console/claim`` from this console's page only; the claim
takes the ticket once, checks the principal's right again and opens a session of that guest only — the cookie
``ozek_gconsole`` of its own path ``/console/g/<cluster>/<vmid>/``. Its page starts the guest's VNC proxy and keeps its
ticket server-side under a one-time key of the relay; the relay checks the right every :data:`WATCH_S` (an application
disabled, deleted, out of its term or given a new secret, a person or an application without «vm.console» at the
guest's scopes, the bound console session ended — close it), for 8 h at most. The proxy and the stream to the node are
the guests' core's (``ozek.guests.vnc``); the ticket never reaches the browser. noVNC (core, unmodified, MPL-2.0) is
part of the console's static files (``/ui/novnc/``).
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import secrets
import time
import urllib.parse
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

from tulpar.web import app as core

from ...guests import core as gcore
from ...guests import vnc
from ...manage import consoles
from ...security.service import AuditUnavailable
from .. import access, apiclient, guestdata, render

log = logging.getLogger("ozek.console")
TICKET_TTL = 60.0
CLIENT_MAX_MSG = 4 * 1024 * 1024   # keys, pointer, clipboard: a browser never sends more in one frame
MAX_PER_USER = 16                  # open consoles of one user (a forgotten browser with dozens of tabs)
WATCH_S = 15.0                     # how often a live console re-checks the session and the right to it
WHERE_EVERY = 4                    # every 4th check (a minute): where the guest is now — its pool and node
NOVNC = Path(__file__).resolve().parents[1] / "static" / "novnc"   # noVNC 1.6.0 (MPL-2.0), see its README
GCOOKIE = "ozek_gconsole"         # 1.26.0: the session of a console opened by a link (its guest's path)
SESSION_MAX = consoles.SESSION_MAX
GONE = "Ссылка на консоль неверна, просрочена или уже использована — получите новую"
ENDED = "Сеанс консоли по ссылке завершён или открыт для другой ВМ — получите новую ссылку"
SIGNED_OUT = "сеанс консоли Ozek завершён"


def novnc_dir() -> Path | None:
    return NOVNC if (NOVNC / "core" / "rfb.js").is_file() else None


def _store(request: web.Request) -> dict[str, dict]:
    store: dict[str, dict] = request.app["consoles"]
    now = time.monotonic()
    for k in [k for k, v in store.items() if v["expires"] < now]:
        store.pop(k, None)
    return store


def bind_of(sid: str) -> str:
    """What a link bound to a console session names of it: the SHA-256 of its id (never the id)."""
    return hashlib.sha256(sid.encode()).hexdigest()


async def page(request: web.Request) -> web.Response:
    """The console of a guest: the API's one-time link for the person, bound to this session, opened at once."""
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    back = f"/guests/{cluster}/{vmid}"
    g = await guestdata.guest_of(request, cluster, vmid, attempt="vm.console")
    sid = request.cookies.get(core.SESSION_COOKIE, "")
    try:
        _status, got, _note = await apiclient.change(request, "POST", f"/{g['plural']}/{cluster}/{vmid}/console",
                                                     {"bind": bind_of(sid)})
    except apiclient.ApiProblem as p:
        if p.status == 404:
            raise web.HTTPNotFound(text=p.detail) from None
        if p.status == 403 and p.code == "forbidden":
            raise web.HTTPForbidden(text=p.detail) from None
        render.flash(request, "err", p.detail)
        raise web.HTTPFound(back) from None
    key = str(got.get("url") or "").partition("#")[2]
    if not key:
        render.flash(request, "err", GONE)
        raise web.HTTPFound(back)
    raise web.HTTPSeeOther(f"/console/open#{key}")


async def connect_upstream(request: web.Request, entry: dict) -> tuple[Any, Any]:
    """The console's upstream for one guest (the guests' core's stream); tests replace it. Returns (closer, stream)
    for :func:`_relay`."""
    stream = await vnc.open_stream(request.app["api_local"].state().guest_env(), entry["cluster"], entry["node"],
                                   entry["port"])
    return stream, stream


def _same_origin(request: web.Request) -> bool:
    """A browser always sends Origin with a WebSocket handshake: it must be this console (defence in depth next
    to the one-time key and the cookie of the link's session)."""
    origin = request.headers.get("Origin")
    if origin is None:
        return True        # not a browser (the key and the session cookie still apply)
    u = urllib.parse.urlsplit(origin)
    return u.scheme in ("http", "https") and u.netloc.lower() == (request.host or "").lower()


def _live(request: web.Request) -> dict[str, int]:
    return request.app["console_users"]


async def _relay(request: web.Request, entry: dict, browser: web.WebSocketResponse, user: str, check: Any,
                 journal: Any) -> None:
    """The guest's screen relayed both ways (the browser ⇄ the guest's console port) until either side ends or
    ``await check(n)`` (every :data:`WATCH_S`, n = 1, 2, …) says why it must close; ``journal(result, **details)``:
    ``failed`` (the port not reached) or ``end`` (what the session did) — written even when the server cancels the
    handler."""
    live = _live(request)
    live[user] = live.get(user, 0) + 1
    t0 = time.monotonic()
    try:
        session, upstream = await connect_upstream(request, entry)
    except Exception as exc:  # noqa: BLE001 - tell the browser and the journal, never the ticket
        log.warning("console %s/%s: upstream failed: %s", entry["cluster"], entry["vmid"], exc)
        journal("failed", error=type(exc).__name__)
        live[user] = max(0, live.get(user, 1) - 1)
        await browser.close(code=1011, message=b"upstream unavailable")
        return
    sent = {"in": 0, "out": 0}

    async def pump(src, dst, key):
        async for msg in src:
            if msg.type == aiohttp.WSMsgType.BINARY:
                sent[key] += len(msg.data)
                await dst.send_bytes(msg.data)
            elif msg.type == aiohttp.WSMsgType.TEXT:
                sent[key] += len(msg.data)
                await dst.send_str(msg.data)
            elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSING, aiohttp.WSMsgType.CLOSED,
                              aiohttp.WSMsgType.ERROR):
                break

    ended: dict[str, str] = {}

    async def watch():
        loop = asyncio.get_running_loop()
        n = 0
        while True:
            tick = loop.create_future()      # a timer of the loop itself (not asyncio.sleep, which tests replace)
            handle = loop.call_later(WATCH_S, lambda f=tick: f.done() or f.set_result(None))
            try:
                await tick
            finally:
                handle.cancel()
            n += 1
            why = await check(n)
            if why:
                ended["why"] = why
                return

    tasks = [asyncio.ensure_future(pump(browser, upstream, "in")),
             asyncio.ensure_future(pump(upstream, browser, "out")),
             asyncio.ensure_future(watch())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:  # also when the server cancels the handler (the browser went away)
        live[user] = max(0, live.get(user, 1) - 1)
        with contextlib.suppress(Exception):     # the end is told to the journal; a journal down keeps the relay's end
            journal("end", seconds=int(time.monotonic() - t0), bytes_in=sent["in"], bytes_out=sent["out"],
                    closed=ended.get("why"))
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)  # the readers must be gone before close()
        for closer in (upstream.close, session.close):
            with contextlib.suppress(Exception):
                await closer()
        with contextlib.suppress(Exception):
            if ended.get("why"):
                await browser.close(code=4000, message=ended["why"].encode()[:120])
            else:
                await browser.close()


# -- the console opened by a one-time link (1.26.0; 1.38.0: the person's console too) --------------------------------

def _now() -> float:
    """The time of the links and their sessions (the tests give the API's clock)."""
    return time.time()


def _tickets(request: web.Request) -> consoles.Tickets:
    return consoles.Tickets(request.app["api_local"].state_dir / consoles.DB, clock=_now)


def _origin_ok(request: web.Request) -> bool:
    """A claim comes from this console's own page: the browser's Origin names this console (the page asks for it:
    ``Referrer-Policy: same-origin``). No Origin, «null» or another site — refused (a page elsewhere must not open
    a console in someone's browser, whoever's link it holds)."""
    origin = request.headers.get("Origin")
    if not origin or origin == "null":
        return False
    u = urllib.parse.urlsplit(origin)
    return u.scheme in ("http", "https") and u.netloc.lower() == (request.host or "").lower()


# a refusal of no principal (a key unknown, used or expired; another site's page): once per address in a minute, as
# the console's anonymous changes (T-10 of the pre-production check: a flood of them must not flood the journal)
ANONYMOUS_REFUSALS = access.OncePerWindow(60.0)


def _gaudit(request: web.Request, result: str, obj: str | None, user: str | None, *, required: bool = False,
            **details: Any) -> None:
    if user is None and result == "refused":
        held = ANONYMOUS_REFUSALS.said(access.client(request))
        if held is None:
            return
        details["held_back"] = held or None
    request.app["security"].audit({"type": "pve", "action": "guest.console.session", "user": user, "object": obj,
                                   "ip": access.client(request), "result": result,
                                   "details": {"via": "link", **{k: v for k, v in details.items() if v is not None}}},
                                  required=required)


def _gsession(request: web.Request) -> dict | None:
    """The session of a console opened by a link (its cookie), those past :data:`SESSION_MAX` gone."""
    store: dict[str, dict] = request.app["gconsoles"]
    now = _now()
    for k in [k for k, v in store.items() if now - v["created"] > SESSION_MAX]:
        store.pop(k, None)
    sid = request.cookies.get(GCOOKIE, "")
    return store.get(sid) if sid else None


def _bound_alive(request: web.Request, s: dict) -> str | None:
    """Why a console bound to a console session must close (1.38.0): that session ended — signed out, expired; while
    it lives, working in the guest's console is its activity (it does not idle out)."""
    sid = s.get("console_sid")
    if not sid:
        return None
    sess = request.app["state"].sessions.get(sid)
    if sess is None or time.time() - sess.created > core.SESSION_MAX:
        return SIGNED_OUT
    sess.last = time.time()
    return None


async def _gright(request: web.Request, s: dict, *, where: bool, strict: bool) -> str | None:
    """Why the console of the link's session ``s`` must not open, or must close, now (None: it may): its 8 h, the
    bound console session, the application, the principal's «vm.console» at the guest's scopes (``where`` — the guest
    looked up again: its pool, folder, tags and node). ``strict`` — a policy or a cluster that cannot be read refuses
    (when the session opens); otherwise the console stays as it was until the next check. The grants found are kept
    in ``s`` for the page's proxy."""
    if _now() - s["created"] > SESSION_MAX:
        return "сеанс консоли по ссылке длится не больше 8 ч"
    why = _bound_alive(request, s)
    if why:
        return why
    st = request.app["api_local"].state()
    try:
        grants, why = consoles.standing(request.app["security"], st.grants.of, s["principal"], s["issued"], _now())
    except Exception:  # noqa: BLE001 - the policy cannot be read
        return "политика безопасности не читается" if strict else None
    if why:
        return why
    s["grants"] = grants
    if where:
        caller = gcore.Caller(name=s["user"], grants=grants, ip=access.client(request), via="link")
        try:
            _api, g = await gcore.locate(st.guest_env(), caller, s["cluster"], s["vmid"], kind=s["kind"])
        except gcore.Refused as exc:
            return exc.detail if strict or exc.status != 503 else None
        s.update(scopes=g.scopes, node=g.node, status=g.status, name=g.name)
    if not grants.allowed("vm.console", s["scopes"]):
        return "право «Консоль ВМ» отозвано"
    return None


async def open_page(request: web.Request) -> web.Response:
    """The page a link opens: its script takes the key from the fragment and claims the ticket."""
    html = render.render(request, "gconsole_open.html")
    return web.Response(text=html, content_type="text/html", charset="utf-8",
                        headers={"Cache-Control": "no-store", "Referrer-Policy": "same-origin"})


async def claim(request: web.Request) -> web.Response:
    """The ticket of a link, taken once: the principal's right again, a running guest, the bound console session
    (1.38.0) — then the session's cookie."""
    if not _origin_ok(request):
        _gaudit(request, "refused", None, None, reason=f"чужой Origin {str(request.headers.get('Origin'))[:100]}")
        raise web.HTTPForbidden(text="Ссылка на консоль открывается только со страницы консоли Tulpar")
    try:
        body = await request.json()
    except (ValueError, UnicodeDecodeError):
        body = None
    t = _tickets(request).take(body.get("key") if isinstance(body, dict) else None)
    if t is None:
        _gaudit(request, "refused", None, None, reason="ссылка неверна, просрочена или уже использована")
        raise web.HTTPForbidden(text=GONE)
    principal = dict(t["principal"])
    bind = principal.pop("bind", None)
    s = {"principal": principal, "user": consoles.who(principal), "cluster": t["cluster"], "vmid": t["vmid"],
         "kind": t["kind"], "issued": t["issued"], "created": _now()}
    obj = f"{s['cluster']}/{s['vmid']}"
    if bind:                         # 1.38.0: the person's link of the console's page — of this browser's session
        sid = request.cookies.get(core.SESSION_COOKIE, "")
        if not sid or bind_of(sid) != bind or sid not in request.app["state"].sessions:
            why = SIGNED_OUT
            _gaudit(request, "refused", obj, s["user"], reason=why)
            raise web.HTTPForbidden(text=f"Консоль не открыта: {why}")
        s["console_sid"] = sid
    why = await _gright(request, s, where=True, strict=True)
    if why is None and s.get("status") != "running":
        why = "Консоль доступна только у работающей ВМ."
    if why:
        _gaudit(request, "refused", obj, s["user"], reason=why)
        raise web.HTTPForbidden(text=f"Консоль не открыта: {why}")
    try:
        _gaudit(request, "opened", obj, s["user"], required=True, node=s.get("node"))
    except AuditUnavailable:
        raise web.HTTPServiceUnavailable(text="Журнал аудита недоступен — консоль не открыта") from None
    gsid = s["sid"] = secrets.token_urlsafe(32)
    request.app["gconsoles"][gsid] = s
    path = f"/console/g/{s['cluster']}/{s['vmid']}/"
    resp = web.json_response({"next": path}, headers={"Cache-Control": "no-store"})
    resp.set_cookie(GCOOKIE, gsid, httponly=True, secure=request.app["secure_cookie"], samesite="Strict", path=path,
                    max_age=SESSION_MAX)
    return resp


async def gpage(request: web.Request) -> web.Response:
    """The console of the link's session: the right again, the guest's VNC proxy, a one-time key of the relay."""
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    s = _gsession(request)
    if s is None or s["cluster"] != cluster or s["vmid"] != vmid:
        raise web.HTTPForbidden(text=ENDED)
    obj = f"{cluster}/{vmid}"
    why = await _gright(request, s, where=True, strict=True)
    if why is None and s.get("status") != "running":
        why = "Консоль доступна только у работающей ВМ."
    if why:
        request.app["gconsoles"].pop(s["sid"], None)
        _gaudit(request, "closed", obj, s["user"], closed=why)
        raise web.HTTPForbidden(text=f"Консоль закрыта: {why}")
    caller = gcore.Caller(name=s["user"], grants=s["grants"], ip=access.client(request), via="link")
    try:
        px = await vnc.proxy(request.app["api_local"].state().guest_env(), caller, cluster, vmid, kind=s["kind"])
    except gcore.Refused as exc:
        if exc.status != 502:                    # the guest changed since the check: closed, as by the check
            why = exc.detail
            request.app["gconsoles"].pop(s["sid"], None)
            _gaudit(request, "closed", obj, s["user"], closed=why)
            raise web.HTTPForbidden(text=f"Консоль закрыта: {why}") from None
        _gaudit(request, "failed", obj, s["user"], error=exc.detail)
        raise web.HTTPBadGateway(text=exc.detail) from None
    key = secrets.token_urlsafe(24)
    _store(request)[key] = {"cluster": cluster, "vmid": vmid, "node": px["node"], "kind": px["kind"],
                            "port": px["port"], "ticket": px["ticket"], "user": s["user"], "gsid": s["sid"],
                            "expires": time.monotonic() + TICKET_TTL}
    html = render.render(request, "gconsole.html", key=key, cluster=cluster, vmid=vmid, name=s.get("name") or vmid,
                         password=px["password"], novnc=novnc_dir() is not None)
    return web.Response(text=html, content_type="text/html", charset="utf-8", headers={"Cache-Control": "no-store"})


async def gws(request: web.Request) -> web.StreamResponse:
    """The relay of the link's session: its cookie, the page's one-time key, the right every :data:`WATCH_S`."""
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    obj = f"{cluster}/{vmid}"
    s = _gsession(request)
    if not _same_origin(request):
        _gaudit(request, "refused", obj, s["user"] if s else None,
                reason=f"чужой Origin {request.headers.get('Origin', '')[:100]}")
        raise web.HTTPForbidden(text="Консоль открывается только со страницы консоли Tulpar")
    entry = _store(request).pop(request.query.get("t", ""), None)
    if s is None or entry is None or entry.get("gsid") != s["sid"] or entry["cluster"] != cluster \
            or entry["vmid"] != vmid:
        raise web.HTTPForbidden(text="Сеанс консоли истёк — откройте консоль заново")
    why = await _gright(request, s, where=False, strict=True)
    if why:
        raise web.HTTPForbidden(text=f"Консоль закрыта: {why}")
    user = s["user"]
    live = _live(request)
    if live.get(user, 0) >= MAX_PER_USER:
        raise web.HTTPTooManyRequests(text=f"Открыто консолей: {live[user]} — закройте ненужные вкладки")
    browser = web.WebSocketResponse(protocols=("binary",), max_msg_size=CLIENT_MAX_MSG, heartbeat=30)
    await browser.prepare(request)

    async def check(n: int) -> str | None:
        why = await _gright(request, s, where=n % WHERE_EVERY == 0, strict=False)
        if why:
            request.app["gconsoles"].pop(s["sid"], None)        # the page cannot open it again either
        return why

    def journal(result: str, **details: Any) -> None:
        _gaudit(request, "closed" if result == "end" else result, obj, user, **details)

    await _relay(request, entry, browser, user, check, journal)
    return browser


LINK_PATHS = ("/console/open", "/console/claim", "/console/g/{cluster}/{vmid}/", "/console/g/{cluster}/{vmid}/ws")
access.PUBLIC.update(LINK_PATHS)      # no session of the console: the link's ticket and its own cookie decide


def routes() -> list:
    return [
        web.get("/guests/{cluster}/{vmid}/console", page),
        web.get("/console/open", open_page),
        web.post("/console/claim", claim),
        web.get("/console/g/{cluster}/{vmid}/", gpage),
        web.get("/console/g/{cluster}/{vmid}/ws", gws),
    ]
