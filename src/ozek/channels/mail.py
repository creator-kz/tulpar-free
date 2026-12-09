# SPDX-License-Identifier: BUSL-1.1
"""E-mail: a message with a plain-text part, an HTML part with inline charts (``cid:``) and attachments; delivery
through the SMTP server of the settings (``notify.smtp_host``) or, when none is set, the local postfix of the node
(``sendmail -t``, as before 1.13).

SMTP security: ``starttls`` (default, port 587) or ``ssl`` (port 465) verify the server certificate against the
system CAs and the site CA; ``none`` is accepted only for a relay on the loopback (postfix on the controller itself)
— a password never travels in clear text.
"""
from __future__ import annotations

import html as html_mod
import ipaddress
import smtplib
import socket
import ssl
import subprocess  # nosec B404 - fixed argv, no shell
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any

from ..tlsctx import client_context

SENDMAIL = "/usr/sbin/sendmail"
SMTP_TIMEOUT = 30.0

Sendmail = Callable[[EmailMessage], None]
SmtpFactory = Callable[..., Any]


class MailError(RuntimeError):
    pass


def from_address(n: dict) -> str:
    addr = str(n.get("from_address") or "").strip()
    return f"Tulpar Ozek <{addr}>" if addr else f"Tulpar Ozek <root@{socket.getfqdn()}>"


def build(*, subject: str, text: str, to: list[str], sender: str, html: str | None = None,
          images: list[tuple[str, bytes]] | None = None,
          attachments: list[tuple[str, str, bytes]] | None = None, site: str = "") -> EmailMessage:
    """``images``: [(content id, PNG)] referenced as ``cid:<id>`` in ``html``; ``attachments``: [(file name,
    MIME type, data)]."""
    msg = EmailMessage()
    msg["Subject"] = " ".join(subject.split())[:250]
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=socket.getfqdn())
    if site:
        msg["X-Tulpar-Site"] = " ".join(site.split())[:200]
    msg.set_content(text)
    if html is not None:
        msg.add_alternative(html, subtype="html")
        if images:
            part = msg.get_payload()[-1]
            for cid, png in images:
                part.add_related(png, maintype="image", subtype="png", cid=f"<{cid}>", filename=f"{cid}.png")
    for name, mime, data in attachments or []:
        maintype, _, subtype = mime.partition("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype or "octet-stream", filename=name)
    return msg


def html_page(title: str, body: str) -> str:
    """The frame of an HTML e-mail: inline styles only (mail clients drop <style> and scripts)."""
    return ("<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\"><title>" + html_mod.escape(title) +
            "</title></head><body style=\"font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#111827;"
            "margin:0;padding:16px;background:#ffffff\">" + body + "</body></html>")


def _loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def check(n: dict) -> str | None:
    """Why the SMTP settings cannot be used (None: fine, or no SMTP server set)."""
    host = str(n.get("smtp_host") or "").strip()
    if not host:
        return None
    sec = str(n.get("smtp_security") or "starttls")
    if sec == "none" and not _loopback(host):
        return ("SMTP без шифрования допускается только для сервера на этом узле (127.0.0.1): выберите STARTTLS "
                "или SSL/TLS")
    if sec == "none" and n.get("smtp_user"):
        return "вход на SMTP-сервер без шифрования не допускается"
    return None


def tls_context(ca_pem: str | None) -> ssl.SSLContext:
    return client_context(ca_pem)   # shared (ozek.tlsctx); a broken site CA leaves the system CAs usable


def default_sendmail(msg: EmailMessage) -> None:
    p = subprocess.run([SENDMAIL, "-t", "-oi"], input=msg.as_bytes(), capture_output=True, timeout=60,  # noqa: S603
                       check=False)
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip().splitlines()
        raise MailError(f"sendmail завершился с кодом {p.returncode}" + (f": {err[-1][:300]}" if err else ""))


def send(msg: EmailMessage, n: dict, *, password: str | None = None, ca_pem: str | None = None,
         sendmail: Sendmail | None = None, smtp: SmtpFactory | None = None) -> str:
    """Deliver ``msg`` (``n``: the «notify» settings). → how it went («SMTP mail.corp:587» / «postfix узла»);
    MailError with a Russian reason otherwise. ``password``: the SMTP password (settings, write-only)."""
    host = str(n.get("smtp_host") or "").strip()
    if not host:
        try:
            (sendmail or default_sendmail)(msg)
        except MailError:
            raise
        except Exception as exc:  # noqa: BLE001 - a Russian reason for the journal
            raise MailError(f"postfix узла: {type(exc).__name__}: {exc}"[:400]) from exc
        return "postfix узла"
    why = check(n)
    if why:
        raise MailError(why)
    port = int(n.get("smtp_port") or 587)
    sec = str(n.get("smtp_security") or "starttls")
    ctx = tls_context(ca_pem)
    factory = smtp or (smtplib.SMTP_SSL if sec == "ssl" else smtplib.SMTP)
    try:
        if sec == "ssl":
            conn = factory(host, port, timeout=SMTP_TIMEOUT, context=ctx)
        else:
            conn = factory(host, port, timeout=SMTP_TIMEOUT)
        try:
            conn.ehlo()
            if sec == "starttls":
                conn.starttls(context=ctx)
                conn.ehlo()
            user = str(n.get("smtp_user") or "")
            if user:
                conn.login(user, password or "")
            conn.send_message(msg)
        finally:
            try:
                conn.quit()
            except Exception:  # noqa: BLE001,S110 - the message is already accepted or the error is reported
                pass
    except smtplib.SMTPAuthenticationError as exc:
        raise MailError(f"SMTP {host}:{port}: неверное имя пользователя или пароль (код {exc.smtp_code})") from exc
    except smtplib.SMTPRecipientsRefused as exc:
        raise MailError(f"SMTP {host}:{port}: сервер отклонил получателей: "
                        f"{', '.join(sorted(exc.recipients))[:200]}") from exc
    except smtplib.SMTPNotSupportedError as exc:
        raise MailError(f"SMTP {host}:{port}: сервер не поддерживает STARTTLS — выберите SSL/TLS") from exc
    except ssl.SSLCertVerificationError as exc:
        raise MailError(f"SMTP {host}:{port}: сертификат сервера не прошёл проверку ({exc.verify_message}); "
                        f"добавьте его CA в доверенные узла или выпустите сертификат CA площадки") from exc
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise MailError(f"SMTP {host}:{port}: {type(exc).__name__}: {exc}"[:400]) from exc
    return f"SMTP {host}:{port}"
