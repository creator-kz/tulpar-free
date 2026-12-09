# SPDX-License-Identifier: BUSL-1.1
"""Admin console API: components (enable / disable / purge / re-apply / check), audit log, acceptance.

All routes sit behind the core auth + CSRF middleware. Long operations run as jobs; only one
deploy / component / acceptance job may run at a time.
"""
from __future__ import annotations

import logging
from typing import Any

import yaml
from aiohttp import web

from .. import acceptance
from ..config import SeedError, resolve
from ..lifecycle import COMPONENTS, ORDER, Lifecycle, LifecycleError, _hard_deps

log = logging.getLogger("tulpar.web.components")
BUSY_KINDS = ("deploy", "component", "acceptance")
MAX_PARAMS = 64 * 1024


def _json(data: Any, status: int = 200) -> web.Response:
    return web.json_response(data, status=status, dumps=lambda o: __import__("json").dumps(o, ensure_ascii=False))


def _err(msg: str, status: int = 400, **extra) -> web.Response:
    return _json({"error": msg, **extra}, status)


def _lc(request: web.Request) -> Lifecycle:
    app = request.app
    return Lifecycle(app["state"].seed_path, state_dir=app.get("lifecycle_state_dir"))


def _busy(request: web.Request) -> dict | None:
    jobs = request.app["state"].jobs
    for kind in BUSY_KINDS:
        for j in jobs.list(limit=20, kind=kind):
            if j["status"] in ("queued", "running"):
                return {"id": j["id"], "title": j["title"], "kind": j["kind"]}
    return None


async def _body(request: web.Request) -> dict:
    if not request.can_read_body:
        return {}
    try:
        data = await request.json()
    except ValueError as exc:
        raise web.HTTPBadRequest(text="неверный JSON") from exc
    return data if isinstance(data, dict) else {}


def _params(body: dict) -> dict | None:
    text = body.get("params_yaml")
    if text is None or str(text).strip() == "":
        return None
    if len(str(text)) > MAX_PARAMS:
        raise LifecycleError("параметры слишком велики", code="invalid")
    try:
        data = yaml.safe_load(str(text))
    except yaml.YAMLError as exc:
        raise LifecycleError(f"параметры: ошибка YAML: {exc}", code="invalid") from exc
    if data is None:
        return None
    if not isinstance(data, dict):
        raise LifecycleError("параметры должны быть словарём YAML", code="invalid")
    return data


def _lc_error(exc: LifecycleError) -> web.Response:
    status = {"unknown": 404, "blocked": 409, "busy": 409, "no_seed": 409, "invalid": 422}.get(exc.code, 400)
    return _err(str(exc), status, code=exc.code, details=exc.details)


def _deps(pairs: list[tuple[str, str]]) -> list[dict]:
    out: dict[str, dict] = {}
    for d, why in pairs:
        e = out.setdefault(d, {"name": d, "title": COMPONENTS[d]["title"], "why": why})
        if why not in e["why"]:
            e["why"] += "; " + why
    return list(out.values())


async def h_components(request: web.Request) -> web.Response:
    lc = _lc(request)
    states = lc.states()
    seed: dict = {}
    cfg = None
    try:
        seed = lc._seed()
        cfg = resolve(seed).config
    except (LifecycleError, SeedError, OSError) as exc:
        log.info("components: seed unavailable: %s", exc)
    deps = _hard_deps(cfg) if cfg else {}
    out = []
    for name in ORDER:
        meta = COMPONENTS[name]
        st = states[name]
        section = meta.get("section")  # san/tuning: parameters live in a top-level section (storage, tuning)
        params = dict((seed.get(section) if section else (seed.get("components") or {}).get(name)) or {})
        params.pop("enabled", None)
        state = st.get("state")
        if name == "cluster" and cfg is not None:
            state = "enabled" if cfg["components"]["cluster"]["enabled"] else "single-node"
        out.append({
            "name": name, "title": meta["title"], "desc": meta["desc"], "core": bool(meta.get("core")),
            "state": state, "since": st.get("since"), "job": st.get("job"), "user": st.get("user"),
            "error": st.get("error"), "mode": st.get("mode"),
            "seed_enabled": bool(cfg and cfg["components"][name]["enabled"]),
            "depends_on": _deps(deps.get(name, [])),
            "can_toggle": not meta.get("core"),
            "can_reapply": bool(meta.get("deploy")) and not meta.get("core"),
            "params_yaml": yaml.safe_dump(params, allow_unicode=True, sort_keys=False) if params else "",
        })
    return _json({"components": out, "busy": _busy(request), "seed_present": bool(seed)})


async def h_plan(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    body = await _body(request)
    try:
        p = _lc(request).plan(name, str(body.get("action") or "enable"), params=_params(body),
                              mode=str(body.get("mode") or "disable"))
    except LifecycleError as exc:
        return _lc_error(exc)
    return _json({"warnings": p["warnings"], "blockers": p["blockers"]})


async def h_action(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    action = request.match_info["action"]
    if name not in COMPONENTS:
        return _err("неизвестный компонент", 404)
    if action not in ("enable", "disable", "reapply"):
        return _err("неизвестное действие", 404)
    body = await _body(request)
    busy = _busy(request)
    if busy:
        return _err(f"выполняется другая операция: {busy['title']}", 409, job=busy["id"])
    mode = str(body.get("mode") or "disable")
    if action == "disable" and mode == "purge" and body.get("confirm") != name:
        return _err(f"для полного удаления введите имя компонента «{name}» в поле подтверждения", 422,
                    code="confirm")
    lc = _lc(request)
    try:
        params = _params(body) if action != "disable" else None
        p = lc.plan(name, action, params=params, mode=mode)
    except LifecycleError as exc:
        return _lc_error(exc)
    if p["blockers"]:
        return _err("; ".join(p["blockers"]), 409, code="blocked", blockers=p["blockers"])
    user = request.get("user")
    verb = {"enable": "Включение", "disable": "Полное удаление" if mode == "purge" else "Отключение",
            "reapply": "Повторное применение"}[action]
    title = f"{verb}: {COMPONENTS[name]['title']}"
    job = request.app["state"].jobs.start("component", title, lc.run, name, action, user=user, params=params,
                                          mode=mode, playbook_runner=request.app.get("playbook_runner"))
    log.info("component %s %s (%s) by %s: job %s", name, action, mode, user, job)
    return _json({"job": job, "warnings": p["warnings"]})


async def h_check(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    if name not in COMPONENTS:
        return _err("неизвестный компонент", 404)
    body = await _body(request)
    return _start_acceptance(request, components=[name], functional=bool(body.get("functional")), cycle=[],
                             title=f"Проверка: {COMPONENTS[name]['title']}")


async def h_audit(request: web.Request) -> web.Response:
    try:
        limit = max(1, min(1000, int(request.query.get("limit", "200"))))
    except ValueError:
        limit = 200
    return _json(_lc(request).audit_tail(limit))


def _start_acceptance(request: web.Request, *, components, functional: bool, cycle: list, title: str):
    busy = _busy(request)
    if busy:
        return _err(f"выполняется другая операция: {busy['title']}", 409, job=busy["id"])
    lc = _lc(request)
    if not lc.seed_path.exists():
        return _err("seed площадки ещё не создан", 409)
    bad = [c for c in cycle if c not in COMPONENTS or COMPONENTS[c].get("core")]
    if bad:
        names = ", ".join(map(str, bad))
        return _err(f"цикл недоступен для: {names}", 422)
    not_enabled = [c for c in cycle if not lc.is_enabled(c)]
    if not_enabled:
        names = ", ".join(not_enabled)
        return _err(f"для цикла компонент должен быть включён: {names}", 409)
    job = request.app["state"].jobs.start(
        "acceptance", title, acceptance.run, seed_path=lc.seed_path, user=request.get("user"),
        components=components, functional=functional, cycle=cycle, lifecycle=lc,
        playbook_runner=request.app.get("playbook_runner"), report_dir=request.app.get("report_dir"))
    return _json({"job": job})


async def h_acceptance_run(request: web.Request) -> web.Response:
    body = await _body(request)
    cycle = [str(c) for c in body.get("cycle") or [] if isinstance(c, str)]
    return _start_acceptance(request, components=None, functional=bool(body.get("functional")), cycle=cycle,
                             title="ПСИ")


async def h_reports(request: web.Request) -> web.Response:
    return _json(acceptance.list_reports(request.app.get("report_dir")))


async def h_report(request: web.Request) -> web.Response:
    try:
        return _json(acceptance.load(request.match_info["id"], request.app.get("report_dir")))
    except KeyError:
        return _err("нет такого протокола", 404)


async def h_protocol(request: web.Request) -> web.StreamResponse:
    rid, fmt = request.match_info["id"], request.match_info["fmt"]
    try:
        path = acceptance.protocol_path(rid, fmt, request.app.get("report_dir"))
    except KeyError:
        return _err("нет такого протокола", 404)
    ctype = {"md": "text/markdown", "html": "text/html", "json": "application/json"}[fmt]
    fname = f"tulpar-protocol-{rid}.{fmt}"
    return web.Response(body=path.read_bytes(), content_type=ctype, charset="utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{fname}"'})


def routes() -> list[web.RouteDef]:
    return [
        web.get("/api/components", h_components),
        web.post("/api/components/{name}/plan", h_plan),
        web.post("/api/components/{name}/check", h_check),
        web.post("/api/components/{name}/{action}", h_action),
        web.get("/api/audit", h_audit),
        web.post("/api/acceptance/run", h_acceptance_run),
        web.get("/api/acceptance/reports", h_reports),
        web.get("/api/acceptance/reports/{id}", h_report),
        web.get(r"/api/acceptance/reports/{id}/protocol.{fmt:(md|html|json)}", h_protocol),
    ]
