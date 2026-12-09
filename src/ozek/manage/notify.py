# SPDX-License-Identifier: BUSL-1.1
"""Уведомления (1.37.0, IaC, stage 7; docs/STAGE37.md; the page — docs/STAGE13.md §2–3): the channels as a core
without HTTP — what goes where (the e-mail recipients, the webhook by its host only, Telegram, SMS by GSM, the
digest's channels), the journal of deliveries and the retry queue, a test message of a channel, the status digest
sent now, the Telegram links of the console's people and their removal.

Rights as the page: the reads — «Просмотр» (view) at «/» (the channels, the journal and the outbox are of the whole
site); a test and the digest — «Настройки консоли» (settings.manage) at «/»; the links — a person's own, every link
with «Безопасность» (security.manage). The free edition notifies by mail only: a test of the webhook or Telegram and
the digest by Telegram need the licence's function «уведомления» (notify). The Telegram link code is the page's own:
it is shown once and never stored in clear, while the API keeps an answer for its ``Idempotency-Key``."""
from __future__ import annotations

import asyncio
import time
from typing import Any

from tulpar import ext

from .. import diagnostics
from ..channels import charts, content, deliver
from ..guests.core import Caller, Env, Outcome, Run, forbidden, invalid, not_found, require, unlicensed, upstream
from ..security import rbac
from . import console_settings

READ, MANAGE, ADMIN = "view", "settings.manage", "security.manage"
SITE = ("/",)
CHANNELS = ("email", "webhook", "telegram")
DIGEST = ("email", "telegram")
GATE = "notify"


def _settings(env: Env) -> dict:
    return console_settings.in_force(env)


def _site(env: Env) -> dict | None:
    try:
        s = (env.model() or {}).get("site") or {}
    except Exception:  # noqa: BLE001 - no model yet: the channels go without the site's name
        return None
    return {"name": s.get("name"), "domain": s.get("domain"), "mailto": s.get("mailto")} if s else None


def _channels(env: Env) -> deliver.Channels:
    return deliver.Channels(env.app["tk"].state_dir, secrets=env.app["security"].secrets, metrics=env.metrics)


def _anywhere(caller: Caller, priv: str) -> None:
    """``priv`` at some scope (the page «Уведомления» opens with «Просмотр» anywhere)."""
    if not caller.grants.anywhere(priv):
        title = rbac.title(priv)
        raise forbidden(f"Недостаточно прав: «{title}» ({priv}).")


def _links() -> Any:
    return ext.module("ozek.channels.links")      # the links of Telegram: a closed module


def overview(env: Env, caller: Caller) -> dict:
    """What goes where: the channels on or off, the recipients, the webhook's host, the digest's channels."""
    require(caller, READ, SITE)
    cfg = _settings(env)
    n, t = cfg.get("notify") or {}, cfg.get("telegram") or {}
    chan = _channels(env)
    return {"channels": {"email": bool(deliver.Channels.recipients(cfg, _site(env))),
                         "webhook": deliver.Channels.webhook_on(cfg), "telegram": deliver.Channels.tg_on(cfg),
                         "sms": chan.sms_on(cfg)},
            "recipients": deliver.Channels.recipients(cfg, _site(env)),
            "webhook": deliver.webhook_host(n.get("webhook_url")) if n.get("webhook_url") else "",
            "min_severity": n.get("min_severity"), "charts_error": charts.available() or None,
            "digest_to": [x for x, on in (("email", n.get("digest_email")),
                                          ("telegram", t.get("digest") and t.get("enabled"))) if on]}


def deliveries(env: Env, caller: Caller, limit: int = 100) -> list[dict]:
    require(caller, READ, SITE)
    return deliver.journal_rows(env.app["tk"].state_dir, max(1, min(int(limit), 1000)))


def outbox(env: Env, caller: Caller) -> list[dict]:
    require(caller, READ, SITE)
    return deliver.outbox_rows(env.app["tk"].state_dir)


def _audit(env: Env, caller: Caller, action: str, obj: str, result: str, **details: Any) -> None:
    rec = {"cat": "audit", "type": "change", "action": action, "user": caller.name, "object": obj, "result": result}
    if details:
        rec["details"] = details
    env.app["security"].audit(rec)


async def test(env: Env, caller: Caller, run: Run, channel: str) -> Outcome:
    """A test message to one channel — its configuration checked first, in the page's words."""
    require(caller, MANAGE, SITE)
    if channel not in CHANNELS:
        raise not_found("нет такого канала")
    if channel != "email":
        ok, why = env.licence(GATE)
        if not ok:
            raise unlicensed(why)
    cfg = _settings(env)
    t = cfg.get("telegram") or {}
    if channel == "telegram" and not (t.get("token") and t.get("chats")):
        raise invalid("Telegram: задайте токен бота и чаты (Настройки → Telegram и бот)")
    if channel == "webhook" and not str((cfg.get("notify") or {}).get("webhook_url") or "").strip():
        raise invalid("Веб-хук не задан (Настройки → Уведомления)")
    what = deliver.CHANNEL_TITLES[channel]
    if run.dry:
        run.plan.append({"method": "POST", "path": f"/notify/test/{channel}", "params": {}})
        return Outcome(message=f"Проверка будет отправлена: {what}.", obj=f"notify:{channel}")
    try:
        via = await asyncio.get_running_loop().run_in_executor(
            None, _channels(env).test, channel, cfg, _site(env), caller.name)
    except Exception as exc:  # noqa: BLE001 - the channel's words, as the page says them
        _audit(env, caller, "notify.test", f"notify:{channel}", "failed")
        raise upstream(f"{what}: {exc}"[:500]) from None
    run.writes += 1
    _audit(env, caller, "notify.test", f"notify:{channel}", "ok")
    return Outcome(message=f"Проверка отправлена: {what} — {via}", obj=f"notify:{channel}")


async def digest(env: Env, caller: Caller, run: Run, channels: Any) -> Outcome:
    """The status digest of the whole site now, to the channels asked (e-mail, Telegram)."""
    require(caller, MANAGE, SITE)
    wanted = [c for c in DIGEST if c in (channels or [])]
    if not wanted:
        raise invalid("Отметьте, куда отправить сводку")
    if "telegram" in wanted:
        ok, why = env.licence(GATE)
        if not ok:
            raise unlicensed(why)
    if run.dry:
        run.plan.append({"method": "POST", "path": "/notify/digest", "params": {"channels": wanted}})
        return Outcome(message="Сводка будет отправлена.", obj="notify:digest")
    cfg, site = _settings(env), _site(env)
    from ..web import data
    from . import seedjob

    def work() -> dict:
        st = env.app["tk"].store
        snap = st.latest() if st is not None else None
        alerts = (st.alerts_active() or []) if st is not None else []
        try:
            checks = (st.last_checks() or {}) if st is not None else {}
        except Exception:  # noqa: BLE001 - the digest goes without them, as the monitor's
            checks = {}
        try:
            model = env.model()
        except Exception:  # noqa: BLE001
            model = None
        comps = data.components_of(seedjob.lifecycle(env), model, checks, alerts)
        diag = diagnostics.report(snap, alerts, checks, comps, thresholds=cfg.get("thresholds") or {})
        d = content.digest(snap, alerts, diag, site, now=time.time())
        return _channels(env).digest(d, cfg, site, channels=wanted, user=caller.name)
    res = await asyncio.get_running_loop().run_in_executor(None, work)
    bad = {k: v for k, v in res.items() if not v.startswith("ok")}
    _audit(env, caller, "notify.digest", "notify:digest", "failed" if bad else "ok", channels=wanted)
    if not res:
        raise invalid("Ни один из отмеченных каналов не настроен")
    why = "; ".join(f"{deliver.CHANNEL_TITLES[k]}: {v[7:]}" for k, v in bad.items())[:480]
    if len(bad) == len(res):
        raise upstream(f"Сводка не отправлена — {why}")
    run.writes += 1
    sent = ", ".join(deliver.CHANNEL_TITLES[k] for k in res if k not in bad)
    if bad:
        run.notes.append(f"Сводка не отправлена — {why}")
    return Outcome(message=f"Сводка отправлена: {sent}", obj="notify:digest")


def links(env: Env, caller: Caller) -> list[dict]:
    """The Telegram links: every one with «Безопасность» at «/», else the caller's own."""
    _anywhere(caller, READ)
    mod = _links()
    if mod is None:
        return []
    store = mod.Links(env.app["tk"].state_dir)
    rows = store.all() if caller.grants.allowed(ADMIN, SITE) else store.of_user(caller.name)
    keys = ("tg_id", "user", "tg_name", "display", "linked", "expires")
    return [{k: r.get(k) for k in keys} for r in rows]


async def unlink(env: Env, caller: Caller, run: Run, chat: str) -> Outcome:
    """A link removed — another's only with «Безопасность»; an unknown one is 404 (its number never said back)."""
    _anywhere(caller, READ)
    mod, tg = _links(), ext.module("ozek.channels.telegram")
    if mod is None or tg is None or not tg.CHAT_RE.fullmatch(str(chat or "")):
        raise not_found("привязка не найдена")
    store = mod.Links(env.app["tk"].state_dir)
    admin = caller.grants.allowed(ADMIN, SITE)
    mine = {r.get("tg_id") for r in store.of_user(caller.name)}
    if not admin and chat not in mine:
        raise not_found("привязка не найдена")
    if run.dry:
        run.plan.append({"method": "DELETE", "path": "/notify/telegram/links", "params": {}})
        return Outcome(message="Привязка будет удалена.", obj="telegram")
    ok = store.unlink(chat, user=None if admin else caller.name)
    _audit(env, caller, "telegram.unlink", f"telegram:{chat}", "ok" if ok else "failed")
    if not ok:
        raise not_found("привязка не найдена")
    run.writes += 1
    return Outcome(message="Привязка удалена", obj=f"telegram:{chat}")
