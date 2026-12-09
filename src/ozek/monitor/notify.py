# SPDX-License-Identifier: BUSL-1.1
"""Notifications: e-mail through the local MTA (``/usr/sbin/sendmail -t``, postfix on PVE) and a JSON webhook.

``send()`` returns a list of Russian error strings ([] on success) and never raises. Which events are
sent is decided by :func:`select` (``min_severity``, ``repeat_hours``, ``on_resolve``); the synthetic
test event (``rule == "test"``) bypasses those filters.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any

from .. import __version__
from ..tlsctx import client_context

SENDMAIL = "/usr/sbin/sendmail"
WEBHOOK_TIMEOUT = 10.0
SEVERITY_LEVEL = {"warning": 1, "critical": 2}
SEVERITY_RU = {"warning": "предупреждение", "critical": "критично"}

Sendmail = Callable[[EmailMessage], None]
Http = Callable[[str, bytes, dict, float], int]


def _label(ev: dict) -> str:
    if ev.get("rule") == "test":
        return "ТЕСТ"
    if ev.get("state") == "resolved":
        return "УСТРАНЕНО"
    if ev.get("event") == "reminder":
        return "НАПОМИНАНИЕ"
    return "КРИТИЧНО" if ev.get("severity") == "critical" else "ПРЕДУПРЕЖДЕНИЕ"


def select(events: list[dict], settings: dict, now: float | None = None) -> list[dict]:
    """Events to deliver now. ``events``: new/escalated/resolved alerts and active ones (for reminders)."""
    now = time.time() if now is None else now
    n = settings.get("notify") or {}
    min_level = SEVERITY_LEVEL.get(n.get("min_severity", "warning"), 1)
    repeat = float(n.get("repeat_hours", 24) or 0) * 3600
    out: list[dict] = []
    seen: set = set()
    for ev in events or []:
        ident = (ev.get("id"), ev.get("state"), ev.get("event"))
        if ev.get("id") is not None and ident in seen:
            continue
        seen.add(ident)
        if ev.get("rule") == "test":
            out.append(ev)
            continue
        if SEVERITY_LEVEL.get(ev.get("severity", "warning"), 1) < min_level:
            continue
        if ev.get("state") == "resolved":
            if n.get("on_resolve", True) and ev.get("notified_ts"):
                out.append(ev)
            continue
        if ev.get("event") in ("fired", "escalated") or not ev.get("notified_ts"):
            out.append(ev)
        elif repeat > 0 and not ev.get("acked_by") and now - float(ev["notified_ts"]) >= repeat:
            out.append(dict(ev, event="reminder"))
    return out


def recipients(settings: dict, site: dict | None) -> list[str]:
    addrs = list((settings.get("notify") or {}).get("email") or [])
    if not addrs and site and site.get("mailto"):
        addrs = [str(site["mailto"])]
    return [a for a in addrs if a]


def _one_line(s: Any) -> str:
    return " ".join(str(s or "").split())


def _site_name(site: dict | None) -> str:
    return _one_line((site or {}).get("name") or socket.gethostname())


def _ts(v: Any) -> str:
    try:
        return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(float(v)))
    except (TypeError, ValueError):
        return "—"


def build_email(events: list[dict], site: dict | None, to: list[str]) -> EmailMessage:
    name = _site_name(site)
    if len(events) == 1:
        subject = f"[Tulpar {name}] {_label(events[0])}: {_one_line(events[0].get('title'))}"
    else:
        crit = sum(1 for e in events if e.get("severity") == "critical" and e.get("state") != "resolved")
        res = sum(1 for e in events if e.get("state") == "resolved")
        subject = f"[Tulpar {name}] Оповещения: {len(events)} (критичных: {crit}, устранено: {res})"
    lines = [f"Площадка: {name}" + (f" ({_one_line(site.get('domain'))})" if site and site.get("domain") else ""),
             f"Узел мониторинга: {socket.gethostname()}", ""]
    for e in events:
        lines.append(f"{_label(e)} — {_one_line(e.get('title'))}")
        lines.append(f"  {_one_line(e.get('message'))}")
        lines.append(f"  Правило: {e.get('rule')}, объект: {e.get('key')}, важность: "
                     f"{SEVERITY_RU.get(e.get('severity'), e.get('severity'))}")
        lines.append(f"  Начало: {_ts(e.get('first_ts'))}"
                     + (f"; устранено: {_ts(e.get('resolved_ts'))}" if e.get("state") == "resolved" else ""))
        if e.get("acked_by"):
            lines.append(f"  Подтверждено: {_one_line(e.get('acked_by'))} {_one_line(e.get('ack_comment'))}".rstrip())
        lines.append("")
    lines.append(f"— Ozek {__version__} (консоль Tulpar: https://{socket.getfqdn()}:8443/alerts)")
    msg = EmailMessage()
    msg["Subject"] = subject[:250]
    msg["From"] = f"Tulpar Ozek <root@{socket.getfqdn()}>"
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=socket.getfqdn())
    msg["X-Tulpar-Site"] = name
    msg.set_content("\n".join(lines))
    return msg


def default_sendmail(msg: EmailMessage) -> None:
    p = subprocess.run([SENDMAIL, "-t", "-oi"], input=msg.as_bytes(), capture_output=True, timeout=60, check=False)
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError(f"sendmail завершился с кодом {p.returncode}" + (f": {err[-1][:300]}" if err else ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: the bearer token must not be sent to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def check_webhook_url(url: str) -> str | None:
    """Russian error for an unacceptable URL, None when fine."""
    u = urllib.parse.urlsplit(url)
    if u.scheme == "https" and u.hostname:
        return None
    if u.scheme == "http" and u.hostname and _is_loopback(u.hostname):
        return None
    return "адрес веб-хука должен начинаться с https:// (http:// — только для 127.0.0.1/localhost)"


def default_http(url: str, body: bytes, headers: dict, timeout: float) -> int:
    err = check_webhook_url(url)
    if err:
        raise ValueError(err)
    host = urllib.parse.urlsplit(url).hostname or ""
    handlers: list = [_NoRedirect(), urllib.request.HTTPSHandler(context=client_context())]
    if _is_loopback(host):
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310 - scheme checked
    try:
        # only https:// or loopback http:// reach this point (check_webhook_url)
        with opener.open(req, timeout=timeout) as resp:  # nosec B310
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


def webhook_payload(events: list[dict], site: dict | None) -> dict:
    keys = ("id", "rule", "key", "severity", "state", "title", "message", "first_ts", "last_ts", "resolved_ts",
            "acked_by", "acked_ts", "ack_comment", "notified_ts")
    return {"site": {"name": (site or {}).get("name"), "domain": (site or {}).get("domain"),
                     "host": socket.gethostname()},
            "events": [dict({k: e.get(k) for k in keys}, event=e.get("event") or
                            ("resolved" if e.get("state") == "resolved" else "fired")) for e in events]}


def send(events: list[dict], settings: dict, site: dict | None, sendmail: Sendmail | None = None,
         http: Http | None = None, now: float | None = None) -> list[str]:
    """Deliver the events that pass :func:`select`. Returns error messages ([] on success)."""
    errors: list[str] = []
    try:
        todo = select(events, settings, now)
        if not todo:
            return []
        n = settings.get("notify") or {}
        to = recipients(settings, site)
        url = str(n.get("webhook_url") or "").strip()
        if not to and not url:
            if any(e.get("rule") == "test" for e in todo):
                return ["не настроены получатели уведомлений: укажите адреса электронной почты или веб-хук "
                        "(или site.mailto в seed)"]
            return []
        if to:
            try:
                (sendmail or default_sendmail)(build_email(todo, site, to))
            except Exception as exc:  # noqa: BLE001 - reported to the caller
                errors.append(f"почта: {exc}")
        if url:
            body = json.dumps(webhook_payload(todo, site), ensure_ascii=False).encode("utf-8")
            headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": f"ozek/{__version__}"}
            if n.get("webhook_token"):
                headers["Authorization"] = f"Bearer {n['webhook_token']}"
            try:
                code = (http or default_http)(url, body, headers, WEBHOOK_TIMEOUT)
                if not 200 <= int(code) < 300:
                    errors.append(f"веб-хук: сервер ответил кодом {code}")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"веб-хук: {type(exc).__name__}: {exc}"[:400])
    except Exception as exc:  # noqa: BLE001 - never raise into the monitor loop
        errors.append(f"уведомления: {type(exc).__name__}: {exc}")
    return errors


def send_report(rep: dict, html_text: str, settings: dict, site: dict | None, sendmail: Sendmail | None = None,
                csv_text: str | None = None) -> list[str]:
    """E-mail a built report (text summary in the body, HTML/CSV attached)."""
    to = recipients(settings, site)
    if not to:
        return ["отчёт не отправлен: не настроены адреса электронной почты (notify.email или site.mailto)"]
    try:
        s = rep.get("summary") or {}
        msg = EmailMessage()
        msg["Subject"] = f"[Tulpar {_site_name(site)}] {_one_line(rep.get('title'))}"[:250]
        msg["From"] = f"Tulpar Ozek <root@{socket.getfqdn()}>"
        msg["To"] = ", ".join(to)
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=socket.getfqdn())
        avail = s.get("availability")
        body = [str(rep.get("title") or "Отчёт"), f"Период: {rep.get('period_text', '')}",
                f"Общее состояние: {s.get('status_text', '—')}",
                f"Доступность сервисов: {'—' if avail is None else f'{avail:.2f}%'}",
                f"Инциденты: {s.get('incidents', 0)} (критичных: {(s.get('alerts') or {}).get('critical', 0)}, "
                f"предупреждений: {(s.get('alerts') or {}).get('warning', 0)})", "",
                "Полный отчёт — во вложении (report.html) и в консоли Ozek, раздел «Отчёты».",
                f"Номер отчёта: {rep.get('id')}"]
        msg.set_content("\n".join(body))
        msg.add_attachment(html_text.encode("utf-8"), maintype="text", subtype="html",
                           filename=f"tulpar-report-{rep.get('id')}.html")
        if csv_text is not None:
            msg.add_attachment(csv_text.encode("utf-8"), maintype="text", subtype="csv",
                               filename=f"tulpar-report-{rep.get('id')}.csv")
        (sendmail or default_sendmail)(msg)
    except Exception as exc:  # noqa: BLE001
        return [f"почта: {exc}"]
    return []
