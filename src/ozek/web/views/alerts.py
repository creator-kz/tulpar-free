# SPDX-License-Identifier: BUSL-1.1
"""Оповещения: active alerts with acknowledgement, history, reference of rules."""

from __future__ import annotations

import time

from aiohttp import web

from .. import apiclient, data, render


def _rules() -> list[dict]:
    try:
        from ...monitor import alerts as alerts_mod

        return list(alerts_mod.RULES)
    except Exception:  # noqa: BLE001
        return []


def from_api(x: dict) -> dict:
    """An alert of the integration API as the console's pages count it (seconds)."""
    e = apiclient.epoch
    return {"id": x["id"], "rule": x.get("rule"), "key": x.get("key"), "severity": x.get("severity"),
            "state": x.get("state"), "title": x.get("title"), "message": x.get("message"),
            "first_ts": e(x.get("first")), "last_ts": e(x.get("last")), "resolved_ts": e(x.get("resolved")),
            "acked_by": x.get("acked_by"), "acked_ts": e(x.get("acked")), "ack_comment": x.get("ack_comment")}


async def index(request: web.Request) -> web.Response:
    """1.24.0: read through the integration API (what the person may see is the API's decision), else the same
    operation in the console."""
    st = data.store(request)
    days = request.query.get("days", "7")
    try:
        ndays = max(1, min(365, int(days)))
    except ValueError:
        ndays = 7
    note = None
    try:
        body, note = await apiclient.read(request, "/alerts", {"limit": "1000", "sort": "-id"})
        rows = [from_api(x) for x in body.get("items") or []]
    except apiclient.ApiProblem as p:
        rows, note = [], p.detail
    now = time.time()
    since = now - ndays * 86400
    active = sorted((a for a in rows if a["state"] == "firing"),
                    key=lambda a: (0 if a["severity"] == "critical" else 1, -(a["first_ts"] or 0), -a["id"]))
    history = sorted((a for a in rows if (a["first_ts"] or 0) <= now and
                      (a["resolved_ts"] is None or a["resolved_ts"] >= since)),
                     key=lambda a: (-(a["first_ts"] or 0), -a["id"]))[:500]
    return render.page(
        request,
        "alerts.html",
        title="Оповещения",
        active="alerts",
        active_alerts=active,
        history=history,
        days=ndays,
        rules=_rules(),
        monitor=st is not None,
        settings=data.settings(request),
        api_note=note,
    )


async def detail(request: web.Request) -> web.Response:
    st = data.store(request)
    try:
        aid = int(request.match_info["id"])
    except ValueError as exc:
        raise web.HTTPNotFound(text="нет такого оповещения") from exc
    a = st.alert(aid) if st is not None else None
    if not a or not data.alert_visible(request, a):
        raise web.HTTPNotFound(text="нет такого оповещения")
    rule = next((r for r in _rules() if r.get("id") == a.get("rule")), None)
    return render.page(request, "alert.html", title=a.get("title", "Оповещение"), active="alerts", a=a, rule=rule)


async def ack(request: web.Request) -> web.Response:
    st = data.store(request)
    try:
        aid = int(request.match_info["id"])
    except ValueError as exc:
        raise web.HTTPNotFound(text="нет такого оповещения") from exc
    form = await request.post()
    comment = str(form.get("comment", "")).strip()[:500]
    if st is None or not st.alert_ack(aid, request.get("user") or "?", comment):
        render.flash(request, "err", "Оповещение не найдено или уже устранено.")
    else:
        data.lifecycle(request).audit(request.get("user"), "alert-ack", "ozek", alert=aid, comment=comment)
        render.flash(request, "ok", "Оповещение подтверждено: повторные уведомления по нему не отправляются.")
    from ..app import safe_local_path
    back = safe_local_path(str(form.get("back") or "/alerts"))
    raise web.HTTPFound(back if back != "/" else "/alerts")


def routes() -> list:
    # an id of more than 18 digits does not fit SQLite's integer (the audit of 1.18.0, DAST-08: it answered 500): 404
    return [web.get("/alerts", index), web.get(r"/alerts/{id:\d{1,18}}", detail),
            web.post(r"/alerts/{id:\d{1,18}}/ack", ack)]
