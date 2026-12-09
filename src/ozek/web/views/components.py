# SPDX-License-Identifier: BUSL-1.1
"""Компоненты: list, per-component page (state, dependencies, parameters with descriptions, checks, guests,
history) and the actions enable / re-apply / disable / purge / check (plan first, then confirm)."""

from __future__ import annotations

import yaml
from aiohttp import web

from tulpar.config import load_schema
from tulpar.lifecycle import COMPONENTS

from ... import yamlbound
from .. import catalog, data, fields, render
from .pve import _api_change, job_page

ACTIONS = {"enable": "Включение", "reapply": "Повторное применение", "disable": "Отключение"}
GUEST_KEYS = {"powerdns": "instances", "samba_ad": "instances", "lb": "instances"}


def _component(request: web.Request, name: str) -> dict:
    for c in data.components(request):
        if c["name"] == name:
            return c
    raise web.HTTPNotFound(text="нет такого компонента")


def _guests(cfg: dict | None, snap: dict | None, name: str) -> list[dict]:
    if not cfg:
        return []
    comp = cfg["components"].get(name) or {}
    if name == "pbs":
        items = [comp["instance"]] if comp.get("instance") else []
    elif name == "devops":
        items = list(comp.get("control_planes") or []) + list(comp.get("workers") or [])
    else:
        items = list(comp.get(GUEST_KEYS.get(name, "instances")) or []) if name in GUEST_KEYS else []
    live = {int(g["vmid"]): g for g in (snap or {}).get("guests") or [] if g.get("vmid") is not None}
    out = []
    for g in items:
        lv = live.get(int(g.get("vmid", 0))) if g.get("vmid") else None
        out.append(
            {
                "name": g.get("name"),
                "vmid": g.get("vmid"),
                "ip": g.get("ip"),
                "node": (lv or {}).get("node") or g.get("node"),
                "kind": g.get("kind"),
                "status": (lv or {}).get("status") or ("unknown" if snap else "nodata"),
                "cpu_pct": (lv or {}).get("cpu_pct"),
                "mem_pct": (lv or {}).get("mem_pct"),
            }
        )
    return out


def _checks(request: web.Request, name: str) -> tuple[list[dict], dict | None]:
    run = data.last_checks(request).get(name)
    results = {c["id"]: c for c in (run or {}).get("checks") or []}
    out = []
    for c in catalog.for_component(name):
        r = results.get(c["id"])
        out.append(dict(c, status=(r or {}).get("status"), hosts=(r or {}).get("hosts") or []))
    for cid, r in results.items():
        if not any(o["id"] == cid for o in out):
            out.append(
                {
                    "id": cid,
                    "title": r.get("title", ""),
                    "method": "",
                    "expected": "",
                    "type": "",
                    "component": name,
                    "manual": False,
                    "status": r.get("status"),
                    "hosts": r.get("hosts") or [],
                }
            )
    return out, run


def _detail_ctx(request: web.Request, name: str, **extra) -> dict:
    comp = _component(request, name)
    seed = data.seed(request) or {}
    params = dict((seed.get("components") or {}).get(name) or {})
    params.pop("enabled", None)
    flds = fields.fields_for(name, load_schema())
    form_values = extra.pop("form_values", None)
    cfg, _w, _e = data.model(request)
    effective = (cfg or {}).get("components", {}).get(name) or {}
    for f in flds:
        if form_values is not None:
            f["value"] = form_values.get(f["key"], "")
        elif f["widget"] == "bool" and f["key"] not in params and isinstance(effective.get(f["key"]), bool):
            f["value"] = "1" if effective[f["key"]] else ""  # show the effective default, not "off"
        else:
            f["value"] = fields.value_for(f, params)
    checks, run = _checks(request, name)
    audit = [a for a in data.audit(request, 2000) if a.get("component") == name][:30]
    ctx = {
        "comp": comp,
        "fields": flds,
        "checks": checks,
        "run": run,
        "guests": _guests(cfg, data.latest(request), name),
        "audit": audit,
        "busy": data.busy(request),
        "plan": None,
        "plan_action": None,
        "plan_mode": "disable",
        "params_yaml": "",
        "field_errors": {},
    }
    ctx.update(extra)
    return ctx


async def index(request: web.Request) -> web.Response:
    comps = data.components(request)
    cfg, _w, _e = data.model(request)
    return render.page(
        request, "components.html", title="Компоненты", active="components", comps=comps, busy=data.busy(request),
        vm_storage=(cfg or {}).get("vm_storage"),
    )


async def detail(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    if name not in COMPONENTS:
        raise web.HTTPNotFound(text="нет такого компонента")
    ctx = _detail_ctx(request, name)
    return render.page(request, "component.html", title=ctx["comp"]["title"], active="components", **ctx)


async def plan(request: web.Request) -> web.Response:
    """Step 1: validate the action and show warnings/blockers; the confirm form carries the parameters."""
    name = request.match_info["name"]
    if name not in COMPONENTS:
        raise web.HTTPNotFound(text="нет такого компонента")
    form = await request.post()
    action = str(form.get("action", ""))
    mode = str(form.get("mode", "disable"))
    if action not in ACTIONS:
        raise web.HTTPBadRequest(text="неизвестное действие")
    params = None
    raw_values = None
    if action in ("enable", "reapply"):
        flds = fields.fields_for(name, load_schema())
        raw_values = {f["key"]: str(form.get("f_" + f["key"], "")) for f in flds}
        for f in flds:
            if f["widget"] == "bool":
                raw_values[f["key"]] = "1" if form.get("f_" + f["key"]) else ""
        try:
            params = fields.parse_form(flds, form)
        except fields.FormError as exc:
            ctx = _detail_ctx(request, name, form_values=raw_values, field_errors=exc.errors)
            render.flash(request, "err", "Исправьте параметры: " + str(exc))
            return render.page(
                request, "component.html", title=ctx["comp"]["title"], active="components", status=422, **ctx
            )
    from tulpar.web import app as core

    from ... import i18n
    from ...api import local
    from ...api.problems import Problem
    try:
        _status, p, _h = await local.call(request.app, request.get("session"), "POST", f"/components/{name}/plan",
                                          body={"action": action, "mode": mode,
                                                **({"params": params} if params else {})},
                                          ip=core.client_ip(request), lang=i18n.current())
    except Problem as exc:
        if exc.status == 403:
            raise web.HTTPForbidden(text=exc.detail) from None
        p = {"blockers": [exc.detail], "warnings": [], "error": exc.detail}
    ctx = _detail_ctx(
        request,
        name,
        form_values=raw_values,
        plan=p,
        plan_action=action,
        plan_mode=mode,
        params_yaml=yaml.safe_dump(params, allow_unicode=True, sort_keys=False) if params and not p.get("error")
        else "",
    )
    return render.page(request, "component.html", title=ctx["comp"]["title"], active="components",
                       status=422 if p.get("error") else 200, **ctx)


async def run(request: web.Request) -> web.Response:
    """Step 2: start the job (the plan is re-validated by Lifecycle.run)."""
    name = request.match_info["name"]
    if name not in COMPONENTS:
        raise web.HTTPNotFound(text="нет такого компонента")
    form = await request.post()
    action = str(form.get("action", ""))
    mode = str(form.get("mode", "disable"))
    if action not in ACTIONS or mode not in ("disable", "purge"):
        raise web.HTTPBadRequest(text="неизвестное действие")
    back = f"/components/{name}"
    params = None
    text = str(form.get("params_yaml", ""))
    if action != "disable" and text.strip():
        try:
            params = yamlbound.load_one(text)
        except yaml.YAMLError:
            params = None
        if not isinstance(params, dict):
            render.flash(request, "err", "Параметры повреждены — повторите проверку плана.")
            raise web.HTTPFound(back)
    body = {"action": action, "mode": mode, **({"params": params} if params else {}),
            **({"confirm": str(form.get("confirm", ""))[:64]} if form.get("confirm") else {})}
    raise await _api_change(request, "", "POST", f"/components/{name}/run", body, form=form, back=back,
                            done=job_page, refusals="flash")


async def check(request: web.Request) -> web.Response:
    name = request.match_info["name"]
    if name not in COMPONENTS:
        raise web.HTTPNotFound(text="нет такого компонента")
    form = await request.post()
    raise await _api_change(request, "", "POST", f"/components/{name}/check",
                            {"functional": bool(form.get("functional"))}, form=form, back=f"/components/{name}",
                            done=job_page, refusals="flash")


def routes() -> list:
    return [
        web.get("/components", index),
        web.get("/components/{name}", detail),
        web.post("/components/{name}/plan", plan),
        web.post("/components/{name}/run", run),
        web.post("/components/{name}/check", check),
    ]
