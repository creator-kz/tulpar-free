# SPDX-License-Identifier: BUSL-1.1
"""Delivery to every configured channel — e-mail, the JSON webhook, Telegram, SMS — with the chart of the metric behind
an alert, the status digest, reports, test messages; a channel that fails goes to the outbox and is retried on its own
(the others are not sent twice); every attempt is in the journal of the «Уведомления» page.

E-mail is the open core's; the webhook, Telegram and SMS are closed modules (``ozek.channels.webhook``,
``ozek.channels.telegram``, ``ozek.gsm.service``) reached by name — without them only e-mail is delivered
(docs/STAGE17.md §4). Settings with ``mail_only`` (the free mode of the licence) deliver e-mail only.

The outbox and the journal live in ``<state>/ozek/notify`` and are changed under ``flock``: the console (test
messages, «Отправить сводку сейчас») and ozek-monitor both write them.
"""
from __future__ import annotations

import contextlib
import fcntl
import functools
import hashlib
import inspect
import logging
import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from tulpar import ext

from .. import __version__, i18n
from . import PartialDelivery, content, mail, notify_dir, read_json, write_json

log = logging.getLogger("ozek.channels")
RETRY_S = (60, 120, 300, 600, 1800, 3600)
OUTBOX_MAX_AGE_S = 24 * 3600
OUTBOX_MAX = 300
JOURNAL_MAX = 500
SEVERITY_LEVEL = {"warning": 1, "critical": 2}
CHANNEL_TITLES = {"email": "почта", "webhook": "веб-хук", "telegram": "Telegram", "sms": "SMS"}
KIND_TITLES = {"alerts": "оповещения", "digest": "сводка", "report": "отчёт", "test": "проверка"}


class Store:
    """outbox.json and journal.json under one lock."""

    def __init__(self, state_dir: str | os.PathLike):
        self.dir = notify_dir(state_dir)

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        with open(self.dir / ".lock", "a+") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX)
            yield

    def journal(self, limit: int = 200) -> list[dict]:
        return list(reversed((read_json(self.dir / "journal.json") or [])[-limit:]))

    def record(self, entries: list[dict]) -> None:
        if not entries:
            return
        with self.locked():
            items = (read_json(self.dir / "journal.json") or []) + entries
            write_json(self.dir / "journal.json", items[-JOURNAL_MAX:])

    def outbox(self) -> list[dict]:
        return read_json(self.dir / "outbox.json") or []

    def put(self, item: dict) -> None:
        """Queue an item; a full outbox drops its oldest items — each recorded in the journal as not delivered."""
        with self.locked():
            items = self.outbox()
            items.append(item)
            gone = items[:-OUTBOX_MAX]
            write_json(self.dir / "outbox.json", items[-OUTBOX_MAX:])
            if gone:
                now = int(time.time())
                journal = (read_json(self.dir / "journal.json") or []) + [
                    {"ts": now, "channel": g.get("channel"), "kind": g.get("kind", "alerts"),
                     "title": str(g.get("title") or content.one_line((g.get("events") or [{}])[0].get("title")) or
                                  "—")[:200], "result": "dropped",
                     "detail": f"очередь повтора переполнена ({OUTBOX_MAX}): удалено самое старое неотправленное; "
                               f"последняя ошибка: {g.get('error')}"[:400], "user": None} for g in gone]
                write_json(self.dir / "journal.json", journal[-JOURNAL_MAX:])

    def take_due(self, now: float) -> list[dict]:
        """The items due now, marked as taken for 10 minutes (another process does not send them in parallel)."""
        with self.locked():
            items = self.outbox()
            due = [i for i in items if float(i.get("next") or 0) <= now and float(i.get("taken") or 0) < now - 600]
            for i in due:
                i["taken"] = now
            write_json(self.dir / "outbox.json", items)
            return [dict(i) for i in due]

    def settle(self, item_id: str, *, done: bool, error: str = "", next_try: float | None = None,
               chats: list[str] | None = None) -> None:
        with self.locked():
            items = self.outbox()
            for i in items:
                if i["id"] != item_id:
                    continue
                if done:
                    items.remove(i)
                else:
                    i.update(attempts=int(i.get("attempts") or 0) + 1, error=error[:400], next=next_try, taken=0)
                    if chats is not None:
                        i["chats"] = list(chats)      # the chats that already got it are not sent to again
                break
            write_json(self.dir / "outbox.json", items)

    def drop(self, item_id: str) -> None:
        self.settle(item_id, done=True)


def _tg() -> Any:
    """The closed module of Telegram, None when not installed."""
    return ext.module("ozek.channels.telegram")


def _webhook_mod() -> Any:
    return ext.module("ozek.channels.webhook")


def _gsm() -> Any:
    return ext.module("ozek.gsm.service")


def _permanent(exc: Exception) -> bool:
    """A channel's error says the request itself is wrong (a bad chat, a blocked bot): a retry will not help."""
    return bool(getattr(exc, "permanent", False))


def _id(*parts: Any) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:16]


def language(cfg: dict | None) -> str:
    """The language the channels speak: the site's (Настройки → Интерфейс); «auto» — Russian, the console's own (a
    channel has no browser to ask; docs/STAGE18.md §2.2)."""
    lang = ((cfg or {}).get("ui") or {}).get("language")
    return i18n.norm(lang) if lang and lang != "auto" else i18n.SOURCE


def _site_language(fn: Callable) -> Callable:
    """A sending method runs in the site's language: what it makes for a channel speaks it; what it returns and
    journals stays Russian (the console says it in its reader's language)."""
    sig = inspect.signature(fn)

    @functools.wraps(fn)
    def run(self: Any, *args: Any, **kwargs: Any) -> Any:
        cfg = sig.bind(self, *args, **kwargs).arguments.get("cfg")
        with i18n.use(language(cfg)):
            return fn(self, *args, **kwargs)
    return run


class Channels:
    """``secrets()`` → secrets.json (the site CA for TLS); ``metrics()`` → the TSDB client or None (charts);
    ``sendmail``/``smtp``/``tg_opener``/``http``: transports (tests)."""

    def __init__(self, state_dir: str | os.PathLike, *, secrets: Callable[[], dict] | None = None,
                 metrics: Callable[[], Any] | None = None, sendmail: Callable | None = None,
                 smtp: Callable | None = None, tg_opener: Callable | None = None, http: Callable | None = None,
                 clock: Callable[[], float] = time.time):
        self.store = Store(state_dir)
        self.state_dir = Path(state_dir)
        self.secrets = secrets or (lambda: {})
        self.metrics = metrics or (lambda: None)
        self.sendmail = sendmail
        self.smtp = smtp
        self.tg_opener = tg_opener
        self.http = http
        self.clock = clock

    # -- configuration -----------------------------------------------------------------------------------------

    @staticmethod
    def recipients(cfg: dict, site: dict | None) -> list[str]:
        addrs = list((cfg.get("notify") or {}).get("email") or [])
        if not addrs and site and site.get("mailto"):
            addrs = [str(site["mailto"])]
        return [a for a in addrs if a]

    @staticmethod
    def tg_on(cfg: dict) -> bool:
        tg = _tg()
        return bool(tg and tg.on(cfg) and not cfg.get("mail_only"))

    @staticmethod
    def webhook_on(cfg: dict) -> bool:
        return bool(_webhook_mod() and str((cfg.get("notify") or {}).get("webhook_url") or "").strip()
                    and not cfg.get("mail_only"))

    def sms_on(self, cfg: dict) -> bool:
        """SMS to the numbers of the page «GSM» (the closed module of GSM; its settings are its own)."""
        g = _gsm()
        return bool(g and not cfg.get("mail_only") and g.notify_on(self.state_dir))

    def channels_for(self, cfg: dict, site: dict | None = None, events: list[dict] | None = None) -> list[str]:
        """The channels alerts go to (with ``events`` — those that take at least one of them)."""
        channels = []
        if self.recipients(cfg, site):
            channels.append("email")
        if self.webhook_on(cfg):
            channels.append("webhook")
        tg = _tg()
        if self.tg_on(cfg) and (events is None or tg.select(events, cfg)):
            channels.append("telegram")
        if self.sms_on(cfg) and (events is None or _gsm().notify_select(self.state_dir, events)):
            channels.append("sms")
        return channels

    def _events_for(self, ch: str, events: list[dict], cfg: dict) -> list[dict]:
        if ch == "telegram":
            return _tg().select(events, cfg)
        if ch == "sms":
            return _gsm().notify_select(self.state_dir, events)
        return events

    def telegram(self, cfg: dict) -> Any:
        """The Bot API client of the settings (the closed module of Telegram)."""
        return _need_tg().client(self, cfg)

    def _ca(self) -> str | None:
        try:
            return (self.secrets() or {}).get("ca_cert_pem")
        except Exception:  # noqa: BLE001 - the system CAs still work
            return None

    def _client(self) -> Any:
        try:
            return self.metrics()
        except Exception:  # noqa: BLE001 - charts are optional
            return None

    # -- the transports ---------------------------------------------------------------------------------------

    def _email(self, cfg: dict, site: dict | None, *, subject: str, text: str, html: str | None = None,
               charts: list[tuple[str, bytes]] | None = None, attachments: list | None = None) -> str:
        to = self.recipients(cfg, site)
        if not to:
            raise mail.MailError("не заданы адреса электронной почты (Настройки → Уведомления или site.mailto)")
        n = cfg.get("notify") or {}
        images = [(f"chart{i}", png) for i, (_t, png) in enumerate(charts or [])]
        msg = mail.build(subject=subject, text=text, to=to, sender=mail.from_address(n),
                         html=mail.html_page(subject, html) if html is not None else None, images=images,
                         attachments=attachments, site=content.site_name(site))
        return mail.send(msg, n, password=str(n.get("smtp_password") or ""), ca_pem=self._ca(),
                         sendmail=self.sendmail, smtp=self.smtp)

    def _telegram(self, cfg: dict, text: str, charts: list[tuple[str, bytes]] | None = None,
                  document: tuple[bytes, str, str] | None = None, chats: list[str] | None = None) -> str:
        return _need_tg().send(self, cfg, text, charts, document, chats)

    # -- alerts ---------------------------------------------------------------------------------------------------

    @_site_language
    def alerts(self, events: list[dict], cfg: dict, site: dict | None) -> list[str]:
        """Deliver selected events (``ozek.monitor.notify.select``) to every channel; a failed channel goes to the
        outbox. → errors the caller must retry itself (nothing configured for a test, the outbox unwritable)."""
        if not events:
            return []
        n = cfg.get("notify") or {}
        channels = self.channels_for(cfg, site, events)
        if not channels:
            if any(e.get("rule") == "test" for e in events):
                return ["не настроены получатели уведомлений: адреса почты, веб-хук, чаты Telegram или номера SMS"]
            return []
        now = self.clock()
        charts = None
        if any(n.get("charts", True) if c == "email" else (cfg.get("telegram") or {}).get("charts", True)
               for c in channels if c in ("email", "telegram")):
            charts = content.alert_charts(events, cfg, self._client(), now=now, site=site)
        errors: list[str] = []
        journal = []
        for ch in channels:
            evs = self._events_for(ch, events, cfg)
            try:
                via = self._send_alerts(ch, evs, cfg, site, charts)
                journal.append(self._entry(ch, "alerts", evs, "ok", via))
            except Exception as exc:  # noqa: BLE001 - the channel is retried from the outbox
                reason = f"{type(exc).__name__}: {exc}" if not isinstance(exc, RuntimeError) else str(exc)
                permanent = _permanent(exc)
                journal.append(self._entry(ch, "alerts", evs, "error" if permanent else "retry", _why(exc, reason)))
                if not permanent:
                    try:
                        delay = getattr(exc, "retry_after", None) or RETRY_S[0]
                        item = {"id": _id(ch, now, len(evs), evs[0].get("id")), "channel": ch, "kind": "alerts",
                                "events": evs, "site": site, "created": now, "attempts": 1, "next": now + delay,
                                "error": reason[:400]}
                        if isinstance(exc, PartialDelivery):
                            item["chats"] = exc.chats
                        self.store.put(item)
                    except OSError as werr:
                        errors.append(f"{CHANNEL_TITLES[ch]}: {reason}; очередь повтора недоступна: {werr}")
        self.store.record(journal)
        return errors

    def _send_alerts(self, ch: str, events: list[dict], cfg: dict, site: dict | None,
                     charts: list[tuple[str, bytes]] | None, chats: list[str] | None = None) -> str:
        if ch == "email":
            use = charts if (cfg.get("notify") or {}).get("charts", True) else []
            return self._email(cfg, site, subject=content.alerts_subject(events, site),
                               text=content.alerts_text(events, site, __version__),
                               html=content.alerts_html(events, site, [(f"chart{i}", t) for i, (t, _p) in
                                                                       enumerate(use or [])], __version__),
                               charts=use)
        if ch == "webhook":
            wh = _webhook_mod()
            if wh is None:
                raise RuntimeError("канал выключен: веб-хук не входит в эту редакцию")
            return wh.send(self, cfg, site, events)
        if ch == "sms":
            g = _gsm()
            if g is None:
                raise RuntimeError("канал выключен: SMS не входят в эту редакцию")
            return g.notify(self.state_dir, events, content.site_name(site) if site else "")
        return _need_tg().send_alerts(self, events, cfg, site, charts, chats=chats)

    def _entry(self, ch: str, kind: str, events: list[dict] | None, result: str, detail: str,
               title: str | None = None, user: str | None = None) -> dict:
        if title is None:
            title = (content.one_line(events[0].get("title")) if events and len(events) == 1 else
                     f"оповещений: {len(events or [])}")
        return {"ts": int(self.clock()), "channel": ch, "kind": kind, "title": title[:200], "result": result,
                "detail": str(detail)[:400], "user": user}

    # -- the outbox ----------------------------------------------------------------------------------------------

    @_site_language
    def retry(self, cfg: dict) -> int:
        """Send the outbox items that are due; → how many were delivered."""
        now = self.clock()
        done = 0
        journal = []
        for item in self.store.take_due(now):
            ch = item.get("channel")
            if now - float(item.get("created") or now) > OUTBOX_MAX_AGE_S:
                self.store.drop(item["id"])
                journal.append(self._entry(ch, item.get("kind", "alerts"), item.get("events"), "dropped",
                                           f"не доставлено за сутки, попыток: {item.get('attempts')}; последняя "
                                           f"ошибка: {item.get('error')}", title=item.get("title")))
                continue
            try:
                if ch not in ("email", "webhook", "telegram", "sms") or (ch == "telegram" and not self.tg_on(cfg)) or (
                        ch == "webhook" and not self.webhook_on(cfg)) or (ch == "sms" and not self.sms_on(cfg)):
                    raise RuntimeError("канал выключен в настройках")
                if item.get("kind") == "digest":
                    via = self._send_digest(ch, item["digest"], cfg, item.get("site"), [], chats=item.get("chats"))
                else:
                    via = self._send_alerts(ch, item["events"], cfg, item.get("site"), None,
                                            chats=item.get("chats"))
            except Exception as exc:  # noqa: BLE001
                reason = str(exc)
                if _permanent(exc) or "выключен" in reason:
                    self.store.drop(item["id"])
                    journal.append(self._entry(ch, item.get("kind", "alerts"), item.get("events"), "error",
                                               reason, title=item.get("title")))
                    continue
                n = int(item.get("attempts") or 1)
                delay = getattr(exc, "retry_after", None) or RETRY_S[min(n, len(RETRY_S) - 1)]
                self.store.settle(item["id"], done=False, error=reason, next_try=now + delay,
                                  chats=exc.chats if isinstance(exc, PartialDelivery) else None)
                if isinstance(exc, PartialDelivery) and exc.sent:
                    journal.append(self._entry(ch, item.get("kind", "alerts"), item.get("events"), "retry",
                                               _why(exc, reason), title=item.get("title")))
                continue
            self.store.settle(item["id"], done=True)
            done += 1
            journal.append(self._entry(ch, item.get("kind", "alerts"), item.get("events"), "ok",
                                       f"{via} (повтор, попытка {int(item.get('attempts') or 1) + 1})",
                                       title=item.get("title")))
        self.store.record(journal)
        return done

    # -- the digest ------------------------------------------------------------------------------------------------

    @_site_language
    def digest(self, d: dict, cfg: dict, site: dict | None, *, channels: list[str] | None = None,
               user: str | None = None, charts: list[tuple[str, bytes]] | None = None) -> dict[str, str]:
        """Send a built digest (``content.digest``) to ``channels`` (default: those enabled for digests).
        → {channel: "ok: …" | "error: …"}."""
        n, t = cfg.get("notify") or {}, cfg.get("telegram") or {}
        if channels is None:
            channels = [c for c, on in (("email", n.get("digest_email")), ("telegram", t.get("digest"))) if on]
        if "telegram" in channels and not self.tg_on(cfg):
            channels = [c for c in channels if c != "telegram"]
        if charts is None and n.get("digest_charts", True):
            charts = content.digest_charts(self._client(), now=self.clock(), site=site, settings=cfg)
        out: dict[str, str] = {}
        journal = []
        for ch in channels:
            try:
                via = self._send_digest(ch, d, cfg, site, charts or [])
                out[ch] = f"ok: {via}"
                journal.append(self._entry(ch, "digest", None, "ok", via, title=d["title"], user=user))
            except Exception as exc:  # noqa: BLE001
                out[ch] = f"error: {exc}"
                permanent = _permanent(exc)
                journal.append(self._entry(ch, "digest", None, "error" if permanent else "retry", str(exc),
                                           title=d["title"], user=user))
                if not permanent:
                    now = self.clock()
                    item = {"id": _id(ch, "digest", now), "channel": ch, "kind": "digest", "digest": d,
                            "title": d["title"], "site": site, "created": now, "attempts": 1,
                            "next": now + (getattr(exc, "retry_after", None) or RETRY_S[1]), "error": str(exc)[:400]}
                    if isinstance(exc, PartialDelivery):
                        item["chats"] = exc.chats
                    with contextlib.suppress(OSError):
                        self.store.put(item)
        self.store.record(journal)
        return out

    def _send_digest(self, ch: str, d: dict, cfg: dict, site: dict | None, charts: list[tuple[str, bytes]],
                     chats: list[str] | None = None) -> str:
        if ch == "email":
            return self._email(cfg, site, subject=f"[Tulpar {content.site_name(site)}] {content.say(d['title'])}",
                               text=content.digest_text(d),
                               html=content.digest_html(d, [(f"chart{i}", t) for i, (t, _p) in enumerate(charts)]),
                               charts=charts)
        return _need_tg().send_digest(self, d, cfg, charts, chats=chats)

    # -- reports and tests ---------------------------------------------------------------------------------------

    @_site_language
    def procedure(self, ch: str, rep: dict, cfg: dict, site: dict | None) -> str:
        """A report of a procedure of the AI on duty (docs/STAGE16.md §3) to Telegram or mail; raises when it did not
        go — the procedure keeps the error with its report (the console always has the report)."""
        title = f"{content.site_name(site)}: {content.say(rep.get('title') or 'регламент')}"
        lines = [content.say(str(x)) for x in rep.get("lines") or []]
        status = "" if rep.get("ok", True) else " — " + i18n._("не выполнен")
        if ch == "telegram":
            return _need_tg().send_procedure(self, cfg, title + status, lines)
        if ch == "mail":
            return self._email(cfg, site, subject=title + status, text="\n".join(lines))
        raise ValueError(f"нет канала {ch}")

    @_site_language
    def report(self, rep: dict, html_text: str, csv_text: str | None, cfg: dict, site: dict | None) -> list[str]:
        """A scheduled report: e-mail (``reports.email``) and Telegram (``telegram.reports``) as an HTML document."""
        errors, journal = [], []
        s = rep.get("summary") or {}
        avail = s.get("availability")
        title = content.one_line(rep.get("title") or "Отчёт")
        period, state = rep.get("period_text", ""), s.get("status_text", "—")
        share = "—" if avail is None else f"{avail:.2f}%"
        n, a = s.get("incidents", 0), s.get("alerts") or {}
        crit, warn = a.get("critical", 0), a.get("warning", 0)
        summary = [title, f"Период: {period}", f"Общее состояние: {state}", f"Доступность сервисов: {share}",
                   f"Инциденты: {n} (критичных: {crit}, предупреждений: {warn})"]
        if (cfg.get("reports") or {}).get("email", True) and self.recipients(cfg, site):
            att = [(f"tulpar-report-{rep.get('id')}.html", "text/html", html_text.encode("utf-8"))]
            if csv_text is not None:
                att.append((f"tulpar-report-{rep.get('id')}.csv", "text/csv", csv_text.encode("utf-8")))
            try:
                number = rep.get("id")
                body = summary + ["", "Полный отчёт — во вложении и в консоли, раздел «Отчёты».",
                                  f"Номер отчёта: {number}"]
                via = self._email(cfg, site, subject=f"[Tulpar {content.site_name(site)}] {content.say(title)}",
                                  text="\n".join(content.say(x) for x in body), attachments=att)
                journal.append(self._entry("email", "report", None, "ok", via, title=title))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"почта: {exc}")
                journal.append(self._entry("email", "report", None, "error", str(exc), title=title))
        if (cfg.get("telegram") or {}).get("reports") and self.tg_on(cfg):
            try:
                via = _need_tg().send_report(self, cfg, summary, (html_text.encode("utf-8"),
                                                                  f"tulpar-report-{rep.get('id')}.html", "text/html"))
                journal.append(self._entry("telegram", "report", None, "ok", via, title=title))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Telegram: {exc}")
                journal.append(self._entry("telegram", "report", None, "error", str(exc), title=title))
        self.store.record(journal)
        return errors

    @_site_language
    def test(self, ch: str, cfg: dict, site: dict | None, user: str) -> str:
        """A test message to one channel; → how it went (raises with the Russian reason). Settings of the free edition
        (``mail_only``) test mail only (1.17.0 review: Telegram and the webhook were tested all the same)."""
        if cfg.get("mail_only") and ch != "email":
            raise RuntimeError(f"канал «{CHANNEL_TITLES.get(ch, ch)}» — функция коммерческой редакции: в бесплатной "
                               "уведомления уходят только на почту")
        what = CHANNEL_TITLES.get(ch, ch)            # said in its turn
        ev = {"rule": "test", "key": "test", "severity": "warning", "state": "firing", "id": None,
              "title": "Проверка уведомлений Tulpar", "first_ts": self.clock(),
              "message": f"Тестовое сообщение от {user}: канал «{what}» работает."}
        charts = None
        if ch in ("email", "telegram"):
            spec = content.ChartSpec("Загрузка процессора узлов, 6 ч",
                                     '100 * (1 - avg by (node) (rate(node_cpu_seconds_total{mode="idle"}[5m])))',
                                     "%", (cfg.get("thresholds") or {}).get("cpu_warn_pct"), by=("node",))
            png = content.draw(spec, self._client(), now=self.clock(), subtitle=content.site_name(site))
            charts = [(spec.title, png)] if png else []
        try:
            via = self._send_alerts(ch, [ev], cfg, site, charts)
        except Exception as exc:
            self.store.record([self._entry(ch, "test", None, "error", str(exc), title=ev["title"], user=user)])
            raise
        self.store.record([self._entry(ch, "test", None, "ok", via, title=ev["title"], user=user)])
        return via


def webhook_host(url: str) -> str:
    """The webhook as the journal and the pages show it: the scheme and the host only — the path of many webhooks
    (Slack, Teams, Mattermost) is their secret."""
    import urllib.parse
    try:
        u = urllib.parse.urlsplit(str(url or ""))
        return f"{u.scheme}://{u.hostname}{f':{u.port}' if u.port else ''}/…" if u.hostname else "—"
    except ValueError:
        return "—"


def _need_tg() -> Any:
    tg = _tg()
    if tg is None:
        raise RuntimeError("канал выключен: Telegram не входит в эту редакцию")
    return tg


def _why(exc: Exception, reason: str) -> str:
    if isinstance(exc, PartialDelivery) and exc.sent:
        return f"доставлено в {exc.sent} чат(ов), остальные — повтор: {reason}"
    return reason


def journal_rows(state_dir: str | os.PathLike, limit: int = 100) -> list[dict]:
    return Store(state_dir).journal(limit)


def outbox_rows(state_dir: str | os.PathLike) -> list[dict]:
    return [{k: i.get(k) for k in ("id", "channel", "kind", "title", "created", "attempts", "next", "error")}
            | {"title": i.get("title") or (content.one_line((i.get("events") or [{}])[0].get("title"))
                                           if len(i.get("events") or []) == 1 else
                                           f"оповещений: {len(i.get('events') or [])}")}
            for i in Store(state_dir).outbox()]


def digest_due(cfg: dict, sent: dict, now: float) -> str | None:
    """The slot («2026-11-11 09:00») of a digest due now, None otherwise. ``sent``: slots already sent."""
    n = cfg.get("notify") or {}
    t = cfg.get("telegram") or {}
    if not (n.get("digest_email") or (t.get("digest") and t.get("enabled"))):
        return None
    days = [int(x) for x in str(n.get("digest_days") or "1,2,3,4,5,6,7").split(",") if x.strip().isdigit()]
    # the window of a slot is 30 minutes from its time; a slot late in the evening is still due after midnight
    # (before 1.13 it was skipped when the monitor came round after 00:00 — the slot is of the day it was set for)
    for back in (0, 1):
        day = time.localtime(now - back * 86400)
        if day.tm_wday + 1 not in days:
            continue
        for hhmm in n.get("digest_times") or []:
            try:
                h, m = map(int, str(hhmm).split(":"))
            except ValueError:
                continue
            if not (0 <= h < 24 and 0 <= m < 60):
                continue
            at = time.mktime((day.tm_year, day.tm_mon, day.tm_mday, h, m, 0, 0, 0, -1))
            slot = f"{time.strftime('%Y-%m-%d', day)} {h:02d}:{m:02d}"
            if 0 <= now - at < 30 * 60 and slot not in sent:
                return slot
    return None


def load_state(path: Path) -> dict:
    return read_json(path) or {}


Json = dict[str, Any]
