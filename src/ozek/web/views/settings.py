# SPDX-License-Identifier: BUSL-1.1
"""Настройки консоли: monitoring, thresholds, notifications, report schedule — a form built from the schema."""

from __future__ import annotations

import copy
import math

from aiohttp import web

from .. import data, render


def _schema() -> dict:
    from ... import settings as settings_mod

    return settings_mod.SCHEMA


def _sections(schema: dict, values: dict) -> list[dict]:
    out = []
    for sec, sspec in (schema.get("properties") or {}).items():
        fields = []
        for key, f in (sspec.get("properties") or {}).items():
            v = (values.get(sec) or {}).get(key, f.get("default"))
            secret = bool(f.get("writeOnly"))
            if f.get("type") == "array":
                shown = ", ".join(str(x) for x in (v or []))
            elif f.get("type") == "boolean":
                shown = bool(v)
            else:
                shown = "" if v is None else str(v)
            fields.append(
                {
                    "name": f"{sec}.{key}",
                    "key": key,
                    "title": f.get("title", key),
                    "desc": f.get("description", ""), "note": f.get("x-note", ""),
                    "type": f.get("type", "string"),
                    "enum": f.get("enum"),
                    "secret": secret,
                    "is_set": bool(v) if secret else None,
                    "value": "" if secret else shown,
                    "default": f.get("default"),
                    "min": f.get("minimum"),
                    "max": f.get("maximum"),
                }
            )
        out.append(
            {"id": sec, "title": sspec.get("title", sec), "desc": sspec.get("description", ""), "fields": fields}
        )
    return out


def _parse(schema: dict, current: dict, form) -> dict:
    new = copy.deepcopy(current)
    for sec, sspec in (schema.get("properties") or {}).items():
        dst = new.get(sec)
        if not isinstance(dst, dict):       # a section of a wrong type in the file: the form writes it anew
            dst = new[sec] = {}
        for key, f in (sspec.get("properties") or {}).items():
            name = f"{sec}.{key}"
            t = f.get("type", "string")
            if t == "boolean":
                if form.get(name + "__present"):
                    dst[key] = bool(form.get(name))
                continue
            raw = str(form.get(name, "")).strip()
            if f.get("writeOnly"):
                if form.get(name + "__clear"):
                    dst[key] = ""
                elif raw:
                    dst[key] = raw
                continue
            if t == "array":
                dst[key] = [x for x in raw.replace(";", ",").replace("\n", ",").replace(" ", ",").split(",") if x]
            elif t == "integer":
                try:
                    dst[key] = int(raw)
                except ValueError:
                    dst[key] = raw  # schema validation reports it
            elif t == "number":
                try:
                    v = float(raw)
                    # NaN passes «minimum»/«maximum» (every comparison is false) and inf is not a setting
                    dst[key] = v if math.isfinite(v) else raw
                except ValueError:
                    dst[key] = raw
            else:
                dst[key] = raw
    return new


async def index(request: web.Request) -> web.Response:
    try:
        schema = _schema()
    except Exception as exc:  # noqa: BLE001
        return render.page(
            request,
            "error.html",
            title="Настройки недоступны",
            active="settings",
            code=500,
            message=f"Модуль настроек недоступен: {exc}",
        )
    from ... import settings as settings_mod

    path = data.ctx(request).settings_path
    notices = []
    try:
        values = settings_mod.load(path)
    except ValueError as exc:   # before 1.13.2 the page showed the defaults and said nothing
        values = {}
        notices.append(f"{exc}\nПоказаны значения по умолчанию; «Сохранить» запишет файл заново (прежний останется "
                       "в .bak).")
    try:
        extra = settings_mod.unknown(settings_mod.read_file(path))
    except ValueError:
        extra = []
    if extra:
        notices.append("Не используются — их не знает этот выпуск: " + ", ".join(extra) + ". Их записал более "
                       "поздний выпуск до отката, или это опечатка; при сохранении они остаются в файле.")
    return render.page(
        request,
        "settings.html",
        title="Настройки",
        active="settings",
        sections=_sections(schema, values),
        errors=[],
        notices=notices,
        path_file=path,
    )


def _changes(schema: dict, current: dict, new: dict, form) -> tuple[dict, dict]:
    """What the form changed — the values that differ from the file as written, the secrets typed («удалить» — None):
    the API changes those keys only."""
    values: dict = {}
    secrets: dict = {}
    for sec, sspec in (schema.get("properties") or {}).items():
        for key, f in (sspec.get("properties") or {}).items():
            name = f"{sec}.{key}"
            if f.get("writeOnly"):
                if form.get(name + "__clear"):
                    secrets[name] = None
                elif str(form.get(name, "")).strip():
                    secrets[name] = str(form.get(name, "")).strip()
                continue
            was, now = (current.get(sec) or {}).get(key), (new.get(sec) or {}).get(key)
            if now != was or type(now) is not type(was):
                values.setdefault(sec, {})[key] = now
    return values, secrets


async def save(request: web.Request) -> web.Response:
    """The form → one call of the integration API as the person (1.37.0; the API down — the same core here): the keys
    it changed. A refusal shows the form again with its errors and the values typed, as before."""
    from ... import settings as settings_mod
    from .. import apiclient

    schema = _schema()
    form = await request.post()
    # the file as written, not the checked settings: an empty secret field keeps the token even when another value of
    # the file is wrong, and the parameters of a later release (a rollback) stay in the file
    try:
        current = settings_mod.merge(settings_mod.defaults(),
                                     settings_mod.read_file(data.ctx(request).settings_path))
    except ValueError:
        current = {}
    new = _parse(schema, current, form)
    values, secrets = _changes(schema, current, new, form)
    if values or secrets:
        try:
            _status, got, note = await apiclient.change(request, "PATCH", "/settings",
                                                        {"values": values, "secrets": secrets})
        except apiclient.ApiProblem as p:
            if p.status in (400, 422):
                errs = [str(e) for e in (p.extra.get("errors") or [p.detail])]
                return render.page(request, "settings.html", title="Настройки", active="settings", status=422,
                                   sections=_sections(schema, new), errors=errs,
                                   path_file=data.ctx(request).settings_path)
            if p.status == 403 and p.code != "licence":
                raise web.HTTPForbidden(text=p.detail) from None
            exc = p.detail
            render.flash(request, "err", f"Не сохранено: {exc}")
            raise web.HTTPFound("/settings") from None
        if note:
            render.flash(request, "warn", note)
        message = str(got.get("message") or "")
    else:
        message = "Настройки сохранены. Служба мониторинга применит их в течение минуты."
    request.app.get("site_lang", {}).clear()        # 1.18.0: the site's language from the next page on
    render.flash(request, "ok", message)
    raise web.HTTPFound("/settings")


async def test_notify(request: web.Request) -> web.Response:
    """A test notification to every channel — through the integration API as the person (1.37.0)."""
    from .. import apiforms
    got = await apiforms.call(request, "POST", "/settings/test-notify", {}, back="/settings#notify")
    render.flash(request, "ok", str(got.get("message") or ""))
    raise web.HTTPFound("/settings#notify")


def routes() -> list:
    return [web.get("/settings", index), web.post("/settings", save), web.post("/settings/test-notify", test_notify)]
