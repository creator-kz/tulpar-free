# SPDX-License-Identifier: BUSL-1.1
"""«Уведомления» (docs/STAGE13.md §2–3): the channels (e-mail, webhook, Telegram) and their test messages, the status
digest («Отправить сводку сейчас»), the journal of deliveries and the retry queue, the Telegram bot and the links of
Telegram accounts to console accounts («Привязать Telegram» — a one-time code shown once).
"""
from __future__ import annotations

from typing import Any

from aiohttp import web

from tulpar import ext

from ...channels import charts, deliver
from .. import access, data, render

HELP = (
    "Оповещения уходят во все настроенные каналы: на почту (SMTP-сервер или postfix узла), на веб-хук и в чаты "
    "Telegram. К письму и сообщению прикладывается график показателя, по которому сработало оповещение. Канал, "
    "который не принял сообщение, повторяется отдельно (до суток), другие каналы второй раз сообщение не получают.\n"
    "Сводка состояния уходит по расписанию (Настройки → Уведомления): общее состояние, кластер и узлы, оповещения, "
    "хранилища, Ceph, диагностика и графики за сутки.\n"
    "Бот Telegram отвечает только сотрудникам, привязавшим свой Telegram к учётной записи консоли одноразовым "
    "кодом, и только в пределах их прав. Из бота можно подтвердить оповещение; изменения в системе выполняются "
    "только в консоли."
)
CHANNELS = ("email", "webhook", "telegram")


def _ident(request: web.Request) -> dict:
    sess = request.get("session")
    user = request.get("user") or getattr(sess, "user", None) or "?"
    return {"user": user, "provider": getattr(sess, "provider", None) or str(user).rsplit("@", 1)[-1],
            "groups": list(getattr(sess, "groups", None) or []),
            "legacy_admin": bool(getattr(sess, "legacy_admin", False)), "display": getattr(sess, "display", None)}


def _may(request: web.Request, priv: str) -> bool:
    g = request.get("grants")
    return g is None or g.allowed(priv, ("/",))


async def index(request: web.Request, *, code: str | None = None) -> web.Response:
    cfg = data.settings(request)
    sd = data.ctx(request).state_dir
    sec = request.app["security"]
    site = None
    model, _w, _e = data.model(request)
    if model:
        s = model.get("site") or {}
        site = {"name": s.get("name"), "domain": s.get("domain"), "mailto": s.get("mailto")}
    links_mod = ext.module("ozek.channels.links")     # the links of Telegram: a closed module
    links = links_mod.Links(sd) if links_mod is not None else None
    bot = request.app.get("bot")
    user = request.get("user") or "?"
    admin = _may(request, "security.manage")
    site_view = _may(request, "view")       # the channels, the journal, the outbox are about the whole site
    n, t = cfg.get("notify") or {}, cfg.get("telegram") or {}
    return render.page(
        request, "notify.html", title="Уведомления", active="notify", help=HELP, n=n, t=t, site_view=site_view,
        recipients=deliver.Channels.recipients(cfg, site) if site_view else [], tg_on=deliver.Channels.tg_on(cfg),
        webhook=deliver.webhook_host(n.get("webhook_url")) if n.get("webhook_url") else "",
        charts_error=charts.available(), journal=deliver.journal_rows(sd, 100) if site_view else [],
        outbox=deliver.outbox_rows(sd) if site_view else [],
        bot_status=bot.status() if bot is not None else {}, my_links=links.of_user(user) if links else [],
        all_links=links.all() if admin and links else [], telegram_links=links is not None, admin=admin, code=code,
        may_manage=_may(request, "settings.manage"),
        channel_titles=deliver.CHANNEL_TITLES, kind_titles=deliver.KIND_TITLES,
        ai_on=bool((cfg.get("ai") or {}).get("llm_enabled")),
        digest_to=[x for x, on in (("почта", n.get("digest_email")), ("Telegram", t.get("digest") and t.get("enabled")))
                   if on],
        llm_key=bool(sec.secrets().get("ai_llm_api_key")))


async def page(request: web.Request) -> web.Response:
    return await index(request)


async def test(request: web.Request) -> web.Response:
    """A channel's test message — through the integration API as the person (1.37.0)."""
    from .. import apiforms
    ch = request.match_info["channel"]
    if ch not in CHANNELS:
        raise web.HTTPNotFound(text="нет такого канала")
    got = await apiforms.call(request, "POST", f"/notify/test/{ch}", {}, back="/notify")
    render.flash(request, "ok", str(got.get("message") or ""))
    raise web.HTTPFound("/notify")


async def digest_now(request: web.Request) -> web.Response:
    """The status digest now — through the integration API as the person (1.37.0)."""
    from .. import apiforms
    form = await request.post()
    wanted = [c for c in ("email", "telegram") if form.get(c)]
    got = await apiforms.call(request, "POST", "/notify/digest", {"channels": wanted}, back="/notify")
    render.flash(request, "ok", str(got.get("message") or ""))
    raise web.HTTPFound("/notify")


async def link(request: web.Request) -> web.Response:
    """A one-time code for «/start <код>» — shown in this response only (never stored in clear, never logged)."""
    ident = _ident(request)
    code = ext.module("ozek.channels.links").Links(data.ctx(request).state_dir).new_code(ident)
    request.app["security"].audit({"cat": "audit", "type": "change", "action": "telegram.link-code",
                                   "user": ident["user"], "object": "telegram", "result": "ok"})
    return await index(request, code=code)


async def unlink(request: web.Request) -> web.Response:
    """A Telegram link removed — through the integration API as the person (1.37.0); another's needs «Безопасность»."""
    from .. import apiforms
    tg_id = request.match_info["tg"]
    if not ext.module("ozek.channels.telegram").CHAT_RE.fullmatch(tg_id):
        raise web.HTTPNotFound(text="нет такой привязки")
    got = await apiforms.call(request, "DELETE", f"/notify/telegram/links/{tg_id}", None, back="/notify#telegram")
    render.flash(request, "ok", str(got.get("message") or ""))
    raise web.HTTPFound("/notify#telegram")


access.register("R", "view", "/notify")
access.register("W", "settings.manage", "/notify/test/{channel}", "/notify/digest")
access.register("W", "view", "/notify/telegram/link", "/notify/telegram/unlink/{tg}")


def routes() -> list[Any]:
    out = [web.get("/notify", page), web.post("/notify/test/{channel}", test), web.post("/notify/digest", digest_now)]
    if ext.has("ozek.channels.links") and ext.has("ozek.channels.telegram"):     # closed modules
        out += [web.post("/notify/telegram/link", link), web.post("/notify/telegram/unlink/{tg}", unlink)]
    return out
