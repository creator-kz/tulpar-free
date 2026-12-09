# SPDX-License-Identifier: BUSL-1.1
"""The licence's gate of the console (docs/STAGE17.md §3): what the edition the site runs lets a request do.

Every route of the console belongs to the free edition (virtualization and basic monitoring) unless its path is one of
the commercial functions (``PRO``). The decision is ``licensing.allowed`` for the gate of the route:

* trial, licensed, grace — everything;
* over the licensed sockets — everything but the autopilot of servers and the deploy wizard (new nodes);
* free — the free edition's routes; a commercial page shows what it is and how to license it (403), its actions are
  refused;
* read-only — every page can be read; a change is refused, except the licence itself, signing in and out, and shutting
  down or stopping a VM.

A refused change is journaled by the audit middleware like any other (403). The gate never runs before the access
rules: a request refused by them never learns the licence's state.
"""
from __future__ import annotations

import time
from typing import Any

from aiohttp import web

from .. import licensing

# canonical path prefixes of the commercial functions → their gate (licensing.PRO_GATES)
PRO: list[tuple[str, str]] = [
    ("/availability", "ha"), ("/topology/{cluster}/nodes/{node}/maintenance", "ha"),
    ("/backup", "backup"), ("/backups", "backup"), ("/guests/{cluster}/{vmid}/backup", "backup"),
    ("/guests/{cluster}/{vmid}/restore", "backup"),
    ("/drs", "drs"), ("/api/drs", "drs"), ("/ai", "ai"), ("/automation", "ai"),
    ("/oncall", "oncall"), ("/vdi", "vdi"), ("/hoststore", "hoststore"), ("/san", "san"), ("/fabric", "fabric"),
    ("/k8s", "k8s"), ("/services", "services"), ("/apps", "apps"), ("/network/ipam", "ipam"), ("/cm/", "cm"),
    ("/provision", "provision"), ("/tuning", "tuning"), ("/migrate", "migrate"), ("/api/migrate", "migrate"),
    ("/migration", "migrate"),
    ("/reports", "reports"), ("/acceptance", "acceptance"), ("/api/acceptance", "acceptance"),
    ("/updates", "updates"), ("/gsm", "gsm"),
    # 1.17.0 review: the plain-HTTP and the console's routes of the autopilot (installers, agents, enrolment)
    ("/pxe", "provision"),
]
# changes never refused: the licence itself, signing in and out
ALWAYS = {"/login", "/logout", "/api/login", "/api/logout", "/licence", "/licence/{id}/delete",
          "/profile/prefs",                         # 1.18.0: a person's own language and theme
          "/console/claim"}                         # 1.26.0: a console by a link of the API — a read, as the console's
NODES = {"/wizard/step/{n}", "/wizard/reset", "/api/seed", "/api/nodes/probe",     # «over»: new nodes wait
         "/quickstart/node", "/quickstart/apply", "/api/deploy"}    # 1.17.0 review: «Быстрый старт» and the deploy
# 1.17.0 review: the components of the commercial edition — their runs, plans and checks are its functions
COMPONENT_GATES = {"tuning": "tuning", "san": "san", "provision": "provision", "hoststore": "hoststore",
                   "powerdns": "apps", "samba_ad": "apps", "lb": "apps", "pbs": "backup", "backup": "backup",
                   "devops": "k8s", "dataservices": "services", "migrator": "migrate"}
COMPONENT_ROUTES = {"/components/{name}/run", "/components/{name}/plan", "/components/{name}/check",
                    "/api/components/{name}/plan", "/api/components/{name}/check", "/api/components/{name}/{action}"}
POWER = "/guests/{cluster}/{vmid}/power"
CACHE_S = 5.0


def pro_gate(path: str) -> str | None:
    for prefix, gate in PRO:
        if path == prefix or path.startswith(prefix if prefix.endswith("/") else prefix + "/") or \
                (prefix.endswith("/") and path == prefix[:-1]):
            return gate
    return None


async def gate_of(request: web.Request, path: str) -> str | None:
    """The gate of a request: a commercial function's, «vm.stop» for shutting down or stopping a VM, «node.add» for
    the routes that add nodes, «change» for any other change, None for a read of the free edition."""
    read = request.method in ("GET", "HEAD", "OPTIONS")
    gate = pro_gate(path)
    if gate is not None:
        return gate
    if path in COMPONENT_ROUTES and request.match_info.get("name") in COMPONENT_GATES:
        return COMPONENT_GATES[request.match_info["name"]]
    # 1.17.0 review: the channels of the notifications beyond mail (the free edition's alerts go by mail only)
    if path == "/notify/test/{channel}" and not read and request.match_info.get("channel") != "email":
        return "notify"
    if path == "/notify/digest" and not read:
        form = await request.post()
        if form.get("telegram"):
            return "notify"
    if read or path in ALWAYS:
        return None
    if path == POWER:
        form = await request.post()          # aiohttp keeps the parsed form for the handler
        return "vm.stop" if str(form.get("action", "")) in ("stop", "shutdown") else "vm.start"
    if path in NODES:
        return "node.add"
    return "change"


def status(app: web.Application) -> licensing.Status | None:
    """The status of the licence, computed at most every few seconds per process."""
    reg = app.get("licensing")
    if reg is None:
        return None
    cache = app.get("licence_cache")         # a dict made with the app (its state is not changed once started)
    now = time.monotonic()
    if cache is not None and cache.get("at") is not None and now - cache["at"] < CACHE_S:
        return cache["status"]
    try:
        st = reg.status()
    except Exception:  # noqa: BLE001 - a broken licensing state never stops the site
        st = None                           # 1.17.0 review: a failure is cached too (it read every file twice a page)
    if cache is not None:
        cache.update(at=now, status=st)
    return st


def allowed_now(app: web.Application, gate: str, *, read: bool = False) -> tuple[bool, str]:
    """May the console's own services do ``gate`` now (the autopilot, joins, the proxies of the components) — the
    same decision as a request's. A licensing state that cannot be read never stops the site."""
    st = status(app)
    if st is None or st.mode in ("trial", "licensed", "grace"):
        return True, ""
    return decide(st, gate, read)


def decide(st: licensing.Status, gate: str, read: bool) -> tuple[bool, str]:
    if gate == "change":
        if st.mode == "readonly":
            return False, f"Изменения недоступны: {st.reason}. Загрузите ключ в разделе «Лицензирование»."
        return True, ""
    if read and st.mode == "readonly":
        return True, ""                       # read-only: every page can be read
    return licensing.allowed(st, gate)


@web.middleware
async def mw(request: web.Request, handler):
    from . import access

    path = access.canonical(request)
    if path is None or request.path.startswith("/ui/"):
        return await handler(request)
    st = status(request.app)
    if st is None or st.mode in ("trial", "licensed", "grace"):
        return await handler(request)
    gate = await gate_of(request, path)
    if gate is None:
        return await handler(request)
    read = request.method in ("GET", "HEAD", "OPTIONS")
    ok, why = decide(st, gate, read)
    if ok:
        return await handler(request)
    request["licence_refused"] = why
    anonymous = request.get("session") is None and request.get("user") is None
    if anonymous:
        # 1.17.0 review: a request without a session (the VDI portal, its client API, the installers of the autopilot)
        # learns nothing of the site's licence — its mode, reason, sockets
        why = "Функция недоступна по лицензии площадки — обратитесь к администратору"
    if request.path.startswith("/api/") or request.path.startswith("/vdi/api/"):
        return web.json_response({"error": why} if anonymous else {"error": why, "licence": st.mode}, status=403)
    from . import render

    if anonymous:
        raise web.HTTPForbidden(text=why)
    if read:
        return render.page(request, "licence_blocked.html", title="Функция коммерческой редакции",
                           active="licence", status=403, why=why, gate=licensing.GATED.get(gate, gate), st=st)
    # a form of a page: back where it came from, with the reason
    render.flash(request, "err", why)
    back = request.headers.get("Referer", "")
    try:
        from yarl import URL
        u = URL(back)
        back = u.path_qs if (not u.host or u.host == request.host.split(":")[0]) and u.path.startswith("/") \
            and not u.path.startswith("//") else "/licence"
    except (ValueError, TypeError):
        back = "/licence"
    raise web.HTTPFound(back or "/licence")


def describe(st: licensing.Status | None) -> dict[str, Any]:
    return st.as_dict() if st is not None else {}
