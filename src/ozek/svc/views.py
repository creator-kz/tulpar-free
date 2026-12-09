# SPDX-License-Identifier: BUSL-1.1
"""The pages of the service console (docs/STAGE18.md §6): Сводка, Резервная копия, Диагностика, Обслуживание.
Every action is a job (its progress and log on the job's page) and a record of the security journal."""
from __future__ import annotations

import asyncio
import secrets as pysecrets
import time
from typing import Any

from aiohttp import web

from tulpar import evi

from .. import diagnostics
from ..web import data, render
from . import bundle, system
from . import confbackup as cb

RESTORE_TTL = 900                 # a plan of restore waits for its confirmation this long (in memory only)
MAX_UPLOAD = cb.MAX_TOTAL + 1024 * 1024


def _audit(request: web.Request, action: str, obj: str, result: str, **details: Any) -> None:
    request.app["security"].audit({"cat": "audit", "type": "service", "action": action, "user": request.get("user"),
                                   "object": obj, "result": result, "details": details})


def _paths(request: web.Request) -> dict:
    return request.app["svc_paths"]


def _run(request: web.Request) -> system.Run:
    return request.app.get("svc_run") or system.runner()


def _model(request: web.Request) -> dict | None:
    return data.model_of(request.app)[0]


def _health(request: web.Request) -> dict:
    """The diagnostics of the platform as the console reports them (without a language model)."""
    st = data.store(request)
    checks = {}
    if st is not None:
        try:
            checks = st.last_checks() or {}
        except Exception:  # noqa: BLE001 - the report goes on without them
            checks = {}
    try:
        comps = data.components(request)
    except Exception:  # noqa: BLE001 - a broken seed: the report says what it can
        comps = []
    return diagnostics.report(data.latest(request), data.active_alerts(request), checks, comps,
                              thresholds=data.settings(request).get("thresholds") or {})


async def summary(request: web.Request) -> web.Response:
    loop = asyncio.get_running_loop()
    run = _run(request)
    units = await loop.run_in_executor(None, system.units, run)
    info = await loop.run_in_executor(None, system.info, run, _paths(request)["state"])
    backups = cb.listing(_paths(request)["state"])
    return render.page(request, "svc_summary.html", title="Сводка", active="svc_summary", info=info, units=units,
                       cert=system.cert_until(), backup=backups[0] if backups else None)


async def backup_page(request: web.Request) -> web.Response:
    state = _paths(request)["state"]
    return render.page(request, "svc_backup.html", title="Резервная копия", active="svc_backup",
                       backups=cb.listing(state), min_password=cb.MIN_PASSWORD, keep=cb.KEEP,
                       busy=_running(request, "config-backup"))


def _running(request: web.Request, kind: str) -> dict | None:
    return next((j for j in data.jobs(request).list(limit=10, kind=kind) if j["status"] in ("queued", "running")),
                None)


async def backup_create(request: web.Request) -> web.Response:
    form = await request.post()
    password, again = str(form.get("password", "")), str(form.get("password2", ""))
    if _running(request, "config-backup"):
        render.flash(request, "err", "Резервная копия уже создаётся — дождитесь её завершения")
        raise web.HTTPFound("/backup")
    if password or again:
        why = cb.check_password(password, again)
        if why:
            render.flash(request, "err", f"Копия не создана: {why}")
            raise web.HTTPFound("/backup")
    paths, cfg = _paths(request), _model(request)
    title = "Резервная копия конфигурации с секретами" if password else "Резервная копия конфигурации без секретов"
    job = data.jobs(request).start("config-backup", title, cb.create, cfg=cfg, password=password or None,
                                   etc=paths["etc"], state=paths["state"], ssh=request.app.get("svc_ssh"),
                                   user=request.get("user"))
    _audit(request, "config.backup", f"job:{job}", "started", with_secrets=bool(password))
    raise web.HTTPFound(f"/jobs/{job}")


def _download(request: web.Request, path: Any, name: str, kind: str = "application/octet-stream") -> web.Response:
    return web.FileResponse(path, headers={"Content-Disposition": f'attachment; filename="{name}"',
                                           "Content-Type": kind, "Cache-Control": "no-store"})


async def backup_file(request: web.Request) -> web.StreamResponse:
    name = request.match_info["name"]
    p = cb.path_of(name, _paths(request)["state"])
    if p is None:
        raise web.HTTPNotFound(text="нет такой копии")
    _audit(request, "config.backup.download", f"backup:{name}", "ok")
    return _download(request, p, name)


async def backup_delete(request: web.Request) -> web.Response:
    form = await request.post()
    name = str(form.get("name", ""))
    p = cb.path_of(name, _paths(request)["state"])
    if p is None:
        raise web.HTTPNotFound(text="нет такой копии")
    p.unlink(missing_ok=True)
    _audit(request, "config.backup.delete", f"backup:{name}", "ok")
    render.flash(request, "ok", f"Копия {name} удалена")
    raise web.HTTPFound("/backup")


async def restore_upload(request: web.Request) -> web.Response:
    """The archive streamed in (it is never written to a disk: a copy with the secrets is decrypted in memory), its
    plan shown; the plan waits for its confirmation 15 minutes."""
    if not request.content_type.startswith("multipart/"):
        raise web.HTTPBadRequest(text="ожидается multipart/form-data")
    if (request.content_length or 0) > MAX_UPLOAD:
        render.flash(request, "err", f"Файл больше {MAX_UPLOAD // 1024 // 1024} МиБ — это не копия конфигурации")
        raise web.HTTPFound("/backup")
    reader = await request.multipart()
    password, blob = "", bytearray()
    while (part := await reader.next()) is not None:
        if part.name == "password":
            password = (await part.read(decode=False)).decode("utf-8", "replace")[:1024]
        elif part.name == "archive":
            while chunk := await part.read_chunk(1024 * 1024):
                blob += chunk
                if len(blob) > MAX_UPLOAD:
                    render.flash(request, "err", "Файл слишком велик — это не копия конфигурации")
                    raise web.HTTPFound("/backup")
        else:
            await part.read()
    if not blob:
        render.flash(request, "err", "Выберите файл копии")
        raise web.HTTPFound("/backup")
    paths = _paths(request)
    try:
        plan = await asyncio.get_running_loop().run_in_executor(
            None, lambda: cb.plan(bytes(blob), password or None, etc=paths["etc"], state=paths["state"]))
    except cb.BackupError as exc:
        _audit(request, "config.restore.plan", "backup:upload", "refused", reason=str(exc))
        render.flash(request, "err", f"Копия не принята: {exc}")
        raise web.HTTPFound("/backup") from None
    plans = request.app["restore_plans"]
    now = time.time()
    for k in [k for k, v in plans.items() if now - v["time"] > RESTORE_TTL or v["user"] == request.get("user")]:
        plans.pop(k, None)                 # one plan per person, none older than its time
    key = pysecrets.token_urlsafe(18)
    plans[key] = {"plan": plan, "user": request.get("user"), "time": now}
    _audit(request, "config.restore.plan", f"backup:{plan['manifest'].get('site')}", "ok",
           created=plan["manifest"].get("created"), writes=len(plan["writes"]))
    return render.page(request, "svc_restore.html", title="Восстановление конфигурации", active="svc_backup",
                       plan=plan, key=key, ttl_min=RESTORE_TTL // 60, here=cb.site_name(_model(request)),
                       counts={a: sum(1 for e in plan["entries"] if e["action"] == a)
                               for a in ("add", "change", "same", "skip")})


async def restore_apply(request: web.Request) -> web.Response:
    form = await request.post()
    key, typed = str(form.get("key", "")), str(form.get("confirm", "")).strip()
    rec = request.app["restore_plans"].get(key)
    if rec is None or rec["user"] != request.get("user") or time.time() - rec["time"] > RESTORE_TTL:
        request.app["restore_plans"].pop(key, None)
        render.flash(request, "err", "План восстановления устарел — загрузите копию снова")
        raise web.HTTPFound("/backup")
    plan = rec["plan"]
    site = str(plan["manifest"].get("site") or "")
    here = cb.site_name(_model(request))     # never empty; the archive's own name proves nothing (AUTH-03)
    if typed != here:
        render.flash(request, "err", f"Для подтверждения введите имя этой площадки: {here}")
        raise web.HTTPFound("/backup")
    request.app["restore_plans"].pop(key, None)
    restart = request.app.get("svc_restart") or cb.restart_console
    out = await asyncio.get_running_loop().run_in_executor(
        None, lambda: cb.apply(plan, state=_paths(request)["state"], restart=restart))
    _audit(request, "config.restore", f"backup:{site}", "ok" if not out["restart_error"] else "partial",
           written=out["written"], aside=out["aside"], restart_error=out["restart_error"])
    written, aside, error = out["written"], out["aside"], out["restart_error"]
    if error:
        render.flash(request, "err", f"Конфигурация восстановлена (файлов: {written}, прежние сохранены в {aside}), "
                                     f"но консоль управления не перезапустилась: {error}")
    else:
        render.flash(request, "ok", f"Конфигурация восстановлена (файлов: {written}, прежние сохранены в {aside}); "
                                    f"консоль управления перезапущена.")
    raise web.HTTPFound("/backup")


async def diag_page(request: web.Request) -> web.Response:
    rep = await asyncio.get_running_loop().run_in_executor(None, _health, request)
    cfg = _model(request)
    from .. import topology
    return render.page(request, "svc_diag.html", title="Диагностика", active="svc_diag", rep=rep,
                       sev_text=diagnostics.SEVERITY_TEXT, bundles=bundle.listing(_paths(request)["state"]),
                       nodes=[n["name"] for n in topology.nodes(cfg)], parts=bundle.PARTS, keep=bundle.KEEP,
                       busy=_running(request, "support-bundle"))


async def diag_bundle(request: web.Request) -> web.Response:
    form = await request.post()
    if _running(request, "support-bundle"):
        render.flash(request, "err", "Пакет диагностики уже собирается — дождитесь его завершения")
        raise web.HTTPFound("/diagnostics")
    try:
        hours = max(1, min(int(str(form.get("hours", "24"))), 24 * 31))
    except ValueError:
        hours = 24
    cfg = _model(request)
    from .. import topology
    known = {n["name"] for n in topology.nodes(cfg)}
    asked = [str(n) for n in form.getall("node", []) if str(n) in known]
    parts = [str(p) for p in form.getall("part", []) if str(p) in bundle.PARTS] or list(bundle.PARTS)
    anonymize = bool(form.get("anonymize"))
    health = await asyncio.get_running_loop().run_in_executor(None, _health, request)
    paths = _paths(request)
    job = data.jobs(request).start(
        "support-bundle", "Обезличенный пакет диагностики" if anonymize else "Пакет диагностики", bundle.create,
        cfg=cfg, hours=hours, nodes=asked or None, parts=parts, anonymize=anonymize, etc=paths["etc"],
        state=paths["state"], ssh=request.app.get("svc_ssh"), run=request.app.get("svc_run"), store=data.store(request),
        jobs=data.jobs(request), health=health, user=request.get("user"))
    _audit(request, "support.bundle", f"job:{job}", "started", hours=hours, nodes=asked or "all", parts=parts,
           anonymize=anonymize)
    raise web.HTTPFound(f"/jobs/{job}")


async def diag_file(request: web.Request) -> web.StreamResponse:
    name = request.match_info["name"]
    p = bundle.path_of(name, _paths(request)["state"])
    if p is None:
        raise web.HTTPNotFound(text="нет такого пакета")
    _audit(request, "support.bundle.download", f"bundle:{name}", "ok")
    return _download(request, p, name, "text/plain" if name.endswith(".sha256") else "application/gzip")


async def maint_page(request: web.Request) -> web.Response:
    units = await asyncio.get_running_loop().run_in_executor(None, system.units, _run(request))
    return render.page(request, "svc_maint.html", title="Обслуживание", active="svc_maint", units=units,
                       actions=[(k, v[0]) for k, v in system.ACTIONS.items()], cert=system.cert_until())


async def maint_restart(request: web.Request) -> web.Response:
    form = await request.post()
    unit = str(form.get("unit", ""))
    if unit not in system.RESTARTABLE:
        raise web.HTTPBadRequest(text="эту службу нельзя перезапустить со страницы")
    job = data.jobs(request).start("maintenance", f"Перезапуск службы {evi.public_unit(unit)}",
                                   system.restart_job(_run(request), unit), user=request.get("user"))
    _audit(request, "service.restart", f"unit:{unit}", "started")
    raise web.HTTPFound(f"/jobs/{job}")


async def maint_action(request: web.Request) -> web.Response:
    form = await request.post()
    key = str(form.get("action", ""))
    if key not in system.ACTIONS:
        raise web.HTTPBadRequest(text="нет такого действия")
    job = data.jobs(request).start("maintenance", system.ACTIONS[key][0], system.action_job(_run(request), key),
                                   user=request.get("user"))
    _audit(request, f"maintenance.{key}", "controller", "started")
    raise web.HTTPFound(f"/jobs/{job}")


def routes() -> list:
    return [web.get("/", summary), web.get("/backup", backup_page), web.post("/backup/create", backup_create),
            web.get("/backup/file/{name}", backup_file), web.post("/backup/delete", backup_delete),
            web.post("/backup/restore/upload", restore_upload), web.post("/backup/restore/apply", restore_apply),
            web.get("/diagnostics", diag_page), web.post("/diagnostics/bundle", diag_bundle),
            web.get("/diagnostics/file/{name}", diag_file), web.get("/maintenance", maint_page),
            web.post("/maintenance/restart", maint_restart), web.post("/maintenance/action", maint_action)]
