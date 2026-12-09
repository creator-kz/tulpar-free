# SPDX-License-Identifier: BUSL-1.1
"""«Лицензирование» (docs/STAGE21.md §5, docs/STAGE17.md §3): the edition the site runs, the keys, the sockets of the
nodes, what the edition lets the site do, CSV reports and the vendor's list of revocations; with «Лицензия»
(licence.manage) — loading and removing the keys and loading a list.

Tabs: «Обзор» /licence, «Ключи» /licence/keys, «Активы» /licence/assets, «Функции» /licence/features, «Отчёты»
/licence/reports, «Списки отзыва» /licence/revocations. Of the whole site («Просмотр» at «/»). A key's text is never
shown back, journaled, logged or exported: the pages list what it says (customer, sockets, term); a key refused names
its reason only.
"""
from __future__ import annotations

import csv
import io
from datetime import date
from typing import Any

from aiohttp import web

from ... import i18n, licensing, revocations, topology
from ...security.audit import csv_cell
from .. import access, data, render

HELP = (
    "Одна редакция со всеми функциями по лицензии: лицензия — это число процессорных сокетов и срок; ядра не "
    "считаются. Сокеты считаются по установленным процессорам каждого узла. Несколько ключей складываются, у каждого "
    "свой срок.\n"
    "Без ключа площадка 60 дней работает в пробном периоде со всеми функциями. Когда пробный период или лицензии "
    "кончаются, 30 дней длится льготный срок: всё работает, консоль и оповещения напоминают. Затем площадка до 6 "
    "сокетов работает как бесплатная редакция — виртуализация и базовый мониторинг (оповещения на странице и по "
    "почте), остальные функции останавливаются. На площадке больше 6 сокетов останавливаются HA, резервное "
    "копирование, мониторинг и дежурство, а консоль работает только на чтение: ВМ продолжают работать, выключить их "
    "можно.\n"
    "Ключ выдаётся для площадки: сообщите поставщику её идентификатор (вкладка «Обзор»). Активация по сети не нужна.\n"
    "Вкладки: «Обзор» — состояние, сокеты и сроки; «Ключи» — загрузка и удаление ключей; «Активы» — сокеты узлов по "
    "кластерам; «Функции» — что работает в текущем режиме; «Отчёты» — выгрузка CSV; «Списки отзыва» — список "
    "поставщика."
)
MAX_UPLOAD = licensing.MAX_TEXT
TABS = (("overview", "Обзор", "/licence"), ("keys", "Ключи", "/licence/keys"), ("assets", "Активы", "/licence/assets"),
        ("features", "Функции", "/licence/features"), ("reports", "Отчёты", "/licence/reports"),
        ("revocations", "Списки отзыва", "/licence/revocations"))


def lic(request: web.Request) -> licensing.Licensing:
    return request.app["licensing"]


MODE_TEXT = {
    "trial": ("warn", "Пробный период"),
    "licensed": ("ok", "Лицензия действует"),
    "over": ("warn", "Сокетов больше, чем по лицензиям"),
    "grace": ("crit", "Льготный срок"),
    "free": ("muted", "Бесплатная редакция"),
    "readonly": ("crit", "Только чтение"),
    "unknown": ("crit", "Состояние лицензирования не прочитано"),
}
EDITION = {"trial": "Коммерческая редакция", "licensed": "Коммерческая редакция", "over": "Коммерческая редакция",
           "grace": "Коммерческая редакция", "free": "Бесплатная редакция", "readonly": "Бесплатная редакция",
           "unknown": "Редакция не определена"}


def _status(request: web.Request) -> licensing.Status:
    try:
        return lic(request).status()
    except licensing.LicenceError as exc:      # SUP-14: the site's id not read — said, never a new one made
        return licensing.Status("unknown", date.today(), 0, 0, reason=str(exc))


def _features(st: licensing.Status) -> list[dict]:
    """Every function the licence decides, with what it may do now (licensing.allowed: the gates of the console)."""
    out = []
    for kind, gates in (("free", licensing.FREE_GATES), ("pro", licensing.PRO_GATES)):
        for gate, name in gates.items():
            ok, why = licensing.allowed(st, gate)
            # a list's item starts with its capital: i18n.t says «Балансировка (DRS)» as «балансировка (DRS)» is said
            out.append({"gate": gate, "name": name[:1].upper() + name[1:], "kind": kind, "ok": ok, "why": why})
    return out


def _assets(request: web.Request, st: licensing.Status) -> list[dict]:
    """The nodes of the sockets' count by cluster: [{"cluster", "nodes": [(node, sockets, read)], "sockets"}] — what
    each node counts for as the site's count takes it (a node not read yet as the most any other has); a node the model
    does not know (gone from the seed, still counted) under «—»."""
    cfg = data.model(request)[0]
    nm = topology.node_map(cfg) if cfg else {}
    groups: dict[str, list] = {}
    for node, (n, read) in sorted(licensing.node_sockets(st.sockets_by_node or {}).items()):
        groups.setdefault((nm.get(node) or {}).get("cluster") or "—", []).append((node, n, read))
    return [{"cluster": c, "nodes": rows, "sockets": sum(n for _node, n, _read in rows)}
            for c, rows in sorted(groups.items(), key=lambda kv: (kv[0] == "—", kv[0]))]


def _site_fp() -> str:
    """The fingerprint of the site's CA for the vendor's licence form (1.23.0): the closed licence module's, reached by
    name — the core alone has none."""
    from tulpar import ext
    lic = ext.module("ozek._lic")
    try:
        return lic.site_fingerprint() if lic is not None else ""
    except Exception:  # noqa: BLE001 - the page says what it can
        return ""


def _page(request: web.Request, tab: str, template: str, st: licensing.Status | None = None,
          **ctx: Any) -> web.Response:
    st = st or _status(request)
    ctx.setdefault("site_fp", _site_fp())
    feats = _features(st)
    # the sockets the present mode covers: the licences' — the trial and the free edition cover what is installed
    covered = st.sockets_used if st.mode in ("trial", "free") else st.sockets_licensed
    return render.page(request, template, title="Лицензирование", active="licence", help=HELP, st=st, tab=tab,
                       tabs=TABS, mode=MODE_TEXT.get(st.mode, ("muted", st.mode)), edition=EDITION.get(st.mode, ""),
                       marks=licensing.MARKS, reasons=revocations.REASONS, free_sockets=licensing.FREE_SOCKETS,
                       features=feats, features_ok=sum(1 for f in feats if f["ok"]), covered=covered, **ctx)


async def index(request: web.Request) -> web.Response:
    return _page(request, "overview", "licence.html")


async def keys(request: web.Request) -> web.Response:
    return _page(request, "keys", "licence_keys.html")


async def assets(request: web.Request) -> web.Response:
    st = _status(request)
    return _page(request, "assets", "licence_assets.html", st, groups=_assets(request, st))


async def features(request: web.Request) -> web.Response:
    return _page(request, "features", "licence_features.html")


async def reports(request: web.Request) -> web.Response:
    return _page(request, "reports", "licence_reports.html")


async def revocations_page(request: web.Request) -> web.Response:
    return _page(request, "revocations", "licence_revocations.html")


def _csv(name: str, head: tuple[str, ...], rows: list[list]) -> web.Response:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow([i18n._(h) for h in head])
    for r in rows:
        w.writerow([csv_cell(v) for v in r])
    return web.Response(body=("﻿" + buf.getvalue()).encode("utf-8"), content_type="text/csv", charset="utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})


async def keys_csv(request: web.Request) -> web.Response:
    """The keys as they are listed: what each says and its state — never its text or signature."""
    st = _status(request)
    rows = [[x.get("id"), i18n._(licensing.TYPE_TEXT.get(x.get("type"), x.get("type") or "")), x.get("customer"),
             x.get("sockets"), x.get("not_before"), x.get("not_after"), x.get("end"), i18n._(x.get("state") or ""),
             x.get("revoked") or "", i18n._(revocations.REASONS.get(x.get("revoked_reason"), x.get("revoked_reason")
                                                                    or "")), x.get("issued")]
            for x in st.licences]
    return _csv(f"tulpar-licences-{st.today:%Y%m%d}.csv",
                ("ключ", "вид", "заказчик", "сокетов", "с", "по", "действует до", "состояние", "отозвана с",
                 "причина отзыва", "выдан"), rows)


async def assets_csv(request: web.Request) -> web.Response:
    st = _status(request)
    rows = [[g["cluster"], node, n, i18n._("да" if read else "нет")] for g in _assets(request, st)
            for node, n, read in g["nodes"]]
    return _csv(f"tulpar-licence-assets-{st.today:%Y%m%d}.csv", ("кластер", "узел", "сокетов", "прочитано из EVI"),
                rows)


LIST_VIA_API = 60 * 1024            # a vendor's list longer than the service takes in a body: the console takes it


async def add(request: web.Request) -> web.Response:
    """A key loaded — through the integration API as the person (1.37.0; the API down — the same core here): a key
    refused names its reason only."""
    from .. import apiforms
    access.require_root(request, "licence.manage")
    form = await request.post()
    text = form.get("text") or ""
    upload = form.get("file")
    if hasattr(upload, "file"):
        raw = upload.file.read(MAX_UPLOAD + 1)
        if raw:
            text = raw.decode("utf-8", "replace")
    if not isinstance(text, str) or not text.strip():
        render.flash(request, "err", "Вставьте текст ключа или выберите файл ключа.")
        raise web.HTTPFound("/licence/keys")
    got = await apiforms.call(request, "POST", "/licence/keys", {"key_text": text}, back="/licence/keys")
    request.app["licence_cache"].clear()
    render.flash(request, "ok", str(got.get("message") or ""))
    raise web.HTTPFound("/licence")


async def add_revocations(request: web.Request) -> web.Response:
    """The vendor's list of revoked licences, as a file (a site without updates from the server gets it so) — through
    the integration API as the person (1.37.0); a long list is taken by the console itself (the service's bodies are
    small)."""
    from .. import apiforms
    access.require_root(request, "licence.manage")
    form = await request.post()
    upload = form.get("file")
    raw = upload.file.read(revocations.MAX_TEXT + 1) if hasattr(upload, "file") else b""
    if not raw:
        render.flash(request, "err", "Выберите файл списка отзыва.")
        raise web.HTTPFound("/licence/revocations")
    if len(raw) > revocations.MAX_TEXT:
        render.flash(request, "err", "Список отзыва не принят: это не список отзыва (или он слишком велик).")
        raise web.HTTPFound("/licence/revocations")
    got = await apiforms.call(request, "POST", "/licence/revocations", {"key_text": raw.decode("utf-8", "replace")},
                              back="/licence/revocations", here=len(raw) > LIST_VIA_API)
    request.app["licence_cache"].clear()
    render.flash(request, "ok", str(got.get("message") or ""))
    raise web.HTTPFound("/licence/revocations")


async def remove(request: web.Request) -> web.Response:
    """A key removed — through the integration API as the person (1.37.0)."""
    from .. import apiforms
    access.require_root(request, "licence.manage")
    lid = request.match_info["id"]
    if not licensing.ID_RE.fullmatch(lid):
        raise web.HTTPBadRequest(text="неверный номер ключа")
    got = await apiforms.call(request, "DELETE", f"/licence/keys/{lid}", None, back="/licence/keys")
    request.app["licence_cache"].clear()
    render.flash(request, "ok", str(got.get("message") or ""))
    raise web.HTTPFound("/licence/keys")


def mark(request: web.Request) -> dict | None:
    """«Демо» or «Тестовая» beside the product's name in the header (None for a production licence, the trial or the
    free edition)."""
    from ..licence_gate import status

    st = status(request.app)
    if st is None or not st.mark:
        return None
    return {"kind": st.mark, "text": licensing.MARKS[st.mark]}


def banner(request: web.Request) -> dict | None:
    """The line under the header: what the site must know about its licence now (None — nothing to say)."""
    from ..licence_gate import status

    st = status(request.app)
    if st is None:
        return None
    left = st.days_left
    if st.mode == "trial":
        return {"kind": "err" if (left or 0) <= 7 else "warn",
                "text": f"Пробный период: осталось {left} дн. (до {st.ends:%d.%m.%Y}). Загрузите ключ лицензии."}
    if st.mode == "grace":
        return {"kind": "err", "text": f"{st.reason[:1].upper()}{st.reason[1:]}. Загрузите ключ лицензии."}
    if st.mode == "readonly":
        return {"kind": "err", "text": f"Только чтение: {st.reason}."}
    if st.mode == "over":
        return {"kind": "warn", "text": f"{st.reason[:1].upper()}{st.reason[1:]}."}
    if st.mode == "free":
        return {"kind": "info", "text": f"Бесплатная редакция (до {licensing.FREE_SOCKETS} сокетов): "
                                         "виртуализация и базовый мониторинг."}
    if st.warn:
        return {"kind": "err" if st.warn <= 7 else "warn",
                "text": f"Лицензия кончается {st.ends:%d.%m.%Y} — осталось {left} дн."}
    if st.clock_back:
        return {"kind": "warn", "text": "Часы контроллера отстают от времени, которое консоль уже видела: "
                                        "проверьте NTP."}
    if st.clock_ahead:
        return {"kind": "warn", "text": f"Часы контроллера впереди времени лицензирования на {st.clock_ahead} дн. "
                                        "и не синхронизированы: сроки считаются по более раннему времени. Настройте "
                                        "NTP; если часы верны — «ozek licence clock-reset»."}
    return None


access.register("R", "view", "/licence", "/licence/keys", "/licence/assets", "/licence/features", "/licence/reports",
                "/licence/reports/licences.csv", "/licence/reports/assets.csv", "/licence/revocations")
access.register("W", "licence.manage", "/licence", "/licence/{id}/delete", "/licence/revocations")


def routes() -> list:
    return [web.get("/licence", index), web.get("/licence/keys", keys), web.get("/licence/assets", assets),
            web.get("/licence/features", features), web.get("/licence/reports", reports),
            web.get("/licence/reports/licences.csv", keys_csv), web.get("/licence/reports/assets.csv", assets_csv),
            web.get("/licence/revocations", revocations_page), web.post("/licence", add),
            web.post("/licence/revocations", add_revocations), web.post("/licence/{id}/delete", remove)]
