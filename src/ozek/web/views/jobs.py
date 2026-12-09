# SPDX-License-Identifier: BUSL-1.1
"""Задания (jobs) and Журнал аудита (audit journal with filters and CSV export)."""

from __future__ import annotations

import csv
import datetime as dt
import io

from aiohttp import web

from tulpar import realms as accounts

from ... import i18n
from .. import apiclient, data, render

KINDS = {"deploy": "Развёртывание", "component": "Компонент", "acceptance": "ПСИ/проверка", "migrate": "Миграция",
         "dataservices": "Сервисы", "cm": "Ansible, Puppet, Jenkins", "network": "Сеть узлов"}
STATUSES = ["queued", "running", "succeeded", "failed", "cancelled"]
# the audit of 1.18.0, SVC-04: the log of an automation run shows what its playbook prints (variables, files with
# --diff) — for those who may run automation; the others see the job, not its log
LOG_PRIV = {"cm": "cm.run"}


def log_allowed(request: web.Request, job: dict) -> bool:
    priv = LOG_PRIV.get(str(job.get("kind") or ""))
    grants = request.get("grants")
    return priv is None or grants is None or grants.allowed(priv, ())


def from_api(x: dict) -> dict:
    """A task of the integration API as the jobs' page counts it (seconds)."""
    e = apiclient.epoch
    return {"id": x["id"], "kind": x.get("kind"), "title": x.get("title"), "status": x.get("state"),
            "progress": x.get("progress"), "created": e(x.get("created")), "started": e(x.get("started")),
            "finished": e(x.get("finished")), "error": x.get("error"), "user": x.get("user"),
            "cluster": x.get("cluster")}


async def jobs_index(request: web.Request) -> web.Response:
    """1.24.0: read through the integration API, else the same operation in the console."""
    kind = request.query.get("kind") or None
    status = request.query.get("status") or None
    terms = ([f"kind=={kind}"] if kind in KINDS else []) + ([f"state=={status}"] if status in STATUSES else [])
    params = {"limit": "300", "sort": "-id", **({"filter": ",".join(terms)} if terms else {})}
    try:
        body, note = await apiclient.read(request, "/tasks", params)
        items = [from_api(x) for x in body.get("items") or []]
    except apiclient.ApiProblem as p:
        items, note = [], p.detail
    return render.page(
        request,
        "jobs.html",
        title="Задания",
        active="jobs",
        jobs=items,
        kinds=KINDS,
        statuses=STATUSES,
        kind=kind or "",
        fstatus=status or "",
        api_note=note,
    )


async def job_detail(request: web.Request) -> web.Response:
    jid = request.match_info["id"]
    st = data.jobs(request).get(jid)
    if not st:
        raise web.HTTPNotFound(text="нет такого задания")
    hidden = not log_allowed(request, st)
    text, offset = ("", 0) if hidden else data.jobs(request).read_log(jid, 0, max_bytes=2 * 1024 * 1024)
    result = st.get("result") or {}
    return render.page(
        request,
        "job.html",
        title=st["title"],
        active="jobs",
        job=st,
        log=i18n.data(i18n.lines(text)),        # said line by line, then shown as it is
        offset=offset,
        result=result,
        kinds=KINDS,
        log_hidden=hidden,
    )


async def job_cancel(request: web.Request) -> web.Response:
    jid = request.match_info["id"]
    if data.jobs(request).cancel(jid):
        render.flash(request, "warn", "Отмена запрошена — задание остановится после текущего шага.")
    else:
        render.flash(request, "err", "Задание уже завершено.")
    raise web.HTTPFound(f"/jobs/{jid}")


def _cell(v) -> str:
    """CSV cell safe for spreadsheets (no formula injection)."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _audit_filtered(request: web.Request) -> tuple[list[dict], dict]:
    q = {k: request.query.get(k, "").strip() for k in ("user", "component", "action", "since", "until", "result")}
    rows = data.audit(request, 20000)

    def day(s: str) -> str:
        try:
            return dt.date.fromisoformat(s).isoformat()
        except ValueError:
            return ""

    since, until = day(q["since"]), day(q["until"])
    out = []
    for a in rows:
        t = str(a.get("time", ""))[:10]
        if q["user"] and accounts.canonical(q["user"]).lower() not in str(a.get("user", "")).lower():
            continue
        if q["component"] and a.get("component") != q["component"]:
            continue
        if q["action"] and not str(a.get("action", "")).startswith(q["action"]):
            continue
        if q["result"] and a.get("result") != q["result"]:
            continue
        if since and t < since:
            continue
        if until and t > until:
            continue
        out.append(a)
    return out, q


async def journal(request: web.Request) -> web.Response:
    rows, q = _audit_filtered(request)
    from tulpar.lifecycle import COMPONENTS

    return render.page(
        request,
        "journal.html",
        title="Журнал аудита",
        active="journal",
        rows=rows[:500],
        total=len(rows),
        q=q,
        components=COMPONENTS,
    )


async def journal_csv(request: web.Request) -> web.Response:
    rows, _q = _audit_filtered(request)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow([i18n._(h) for h in ("время", "пользователь", "действие", "компонент", "режим", "результат", "ошибка",
                                     "задание", "подробности")])     # the header in the person's language
    for a in rows:
        w.writerow([_cell(accounts.public(a[k]) if isinstance(a.get(k), str) else a.get(k))
                    for k in ("time", "user", "action", "component", "mode", "result", "error", "job", "detail")])
    return web.Response(
        body=("﻿" + buf.getvalue()).encode("utf-8"),
        content_type="text/csv",
        charset="utf-8",
        headers={"Content-Disposition": 'attachment; filename="tulpar-audit.csv"'},
    )


def routes() -> list:
    return [web.get("/jobs", jobs_index), web.get("/jobs/{id}", job_detail), web.post("/jobs/{id}/cancel", job_cancel)]


__all__ = ["routes", "journal", "journal_csv"]
