# SPDX-License-Identifier: BUSL-1.1
"""Applications of the integration API (spec §6.2): a subject ``app:<name>`` of the policy (``security.yaml`` ``apps``)
with a secret kept as its SHA-256 only, a term, a list of the addresses it may call from and, by choice, a client
certificate of the site's CA bound to it. Its rights are the bindings of ``app:<name>`` (``ozek.security.rbac``).

The secret is 32 random bytes (base64url, 43 characters) — not a password a person chose: one round of SHA-256 is
enough to keep it, and checking it costs a request nothing. Every change is journaled before it is saved; a change the
journal cannot take is not made."""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import hmac
import ipaddress
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any

from ..security import config as cfgmod
from ..security import rbac

NAME_RE = re.compile(rf"^{rbac.APP_NAME}$")
NAME_TEXT = "имя приложения: строчные латинские буквы, цифры и «-», с буквы, от 2 до 32 символов"
TITLE_MAX = 120
ALLOW_MAX = 32
SECRET_BYTES = 32
_NO_SECRET = "0" * 64           # an unknown name is checked against this: the same work as a known one


@dataclass(frozen=True)
class App:
    name: str
    title: str
    created: str
    expires: dt.date | None
    allow: tuple[str, ...]
    cert_sha256: str | None
    disabled: bool


class AppRefused(Exception):
    """An application not let in: ``code`` (unknown, secret, disabled, expired, source, certificate) and a Russian
    detail (the same for an unknown name and a wrong secret)."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "surrogatepass")).hexdigest()


def _name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError(NAME_TEXT)
    return name


def _allow(items) -> list[str]:
    out = []
    for raw in items or ():
        text = str(raw).strip()
        if not text:
            continue
        try:
            ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ValueError(f"адрес или сеть «{text}» не по правилам: 10.20.0.0/16 или 10.20.0.5") from None
        out.append(text)
    if len(out) > ALLOW_MAX:
        raise ValueError(f"адресов и сетей приложения — не больше {ALLOW_MAX}")
    return list(dict.fromkeys(out))


def _expires(value: dt.date | str | None, today: dt.date) -> str | None:
    if value in (None, ""):
        return None
    try:
        day = value if isinstance(value, dt.date) else dt.date.fromisoformat(str(value))
    except ValueError:
        raise ValueError(f"срок приложения «{value}» — дата ГГГГ-ММ-ДД") from None
    if day < today:
        raise ValueError(f"срок уже прошёл: {day.isoformat()}")
    return day.isoformat()


def of(name: str, entry: dict) -> App:
    exp = entry.get("expires")
    return App(name=name, title=str(entry.get("title") or ""), created=str(entry.get("created") or ""),
               expires=dt.date.fromisoformat(exp) if exp else None, allow=tuple(entry.get("allow") or ()),
               cert_sha256=entry.get("cert_sha256") or None, disabled=bool(entry.get("disabled")))


def listed(sec) -> list[tuple[App, list[dict]]]:
    """The applications and their bindings (never their secrets' hashes)."""
    cfg = sec.config()
    binds = cfg.get("bindings") or []
    return [(of(n, e), [b for b in binds if b.get("subject") == f"app:{n}"])
            for n, e in sorted((cfg.get("apps") or {}).items())]


def _change(sec, name: str, verb: str, mutate, *, user: str, ip: str | None, via: str, **details) -> None:
    cur = copy.deepcopy(sec.config())
    mutate(cur)
    errs = cfgmod.problems(cur)
    if errs:
        raise ValueError("; ".join(errs[:6]))
    rec = {"type": "security", "action": f"api-app-{verb}", "user": user, "object": f"app:{name}", "result": "ok",
           "via": via}
    if ip:
        rec["ip"] = ip
    if details:
        rec["details"] = details
    sec.audit(rec, required=True)            # a change the journal cannot take is not made
    sec.save(cur)


def _entry(cfg: dict, name: str) -> dict:
    entry = (cfg.get("apps") or {}).get(name)
    if entry is None:
        raise ValueError(f"приложения {name} нет")
    return entry


def create(sec, name: str, *, title: str, expires: dt.date | str | None = None, allow=(), user: str,
           role: str | None = None, scope: str = "/", ip: str | None = None, via: str = "console",
           now: float | None = None) -> str:
    """A new application → its secret (shown once). ``role``: a binding of it at ``scope`` in the same change."""
    _name(name)
    title = str(title or "").strip()[:TITLE_MAX] or name
    today = dt.date.fromtimestamp(now) if now is not None else dt.date.today()
    nets = _allow(allow)
    until = _expires(expires, today)
    if name in (sec.config().get("apps") or {}):
        raise ValueError(f"приложение {name} уже есть")
    secret = secrets.token_urlsafe(SECRET_BYTES)
    stamp = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")

    def mutate(cfg: dict) -> None:
        cfg.setdefault("apps", {})[name] = {"title": title, "created": stamp, "expires": until, "allow": nets,
                                            "secret_sha256": digest(secret), "cert_sha256": None, "disabled": False}
        if role:
            cfg.setdefault("bindings", []).append({"subject": f"app:{name}", "role": role, "scope": scope or "/"})

    _change(sec, name, "create", mutate, user=user, ip=ip, via=via, title=title, expires=until, allow=nets,
            **({"role": role, "scope": scope or "/"} if role else {}))
    return secret


_UNSET: Any = object()


def update(sec, name: str, *, title: Any = _UNSET, expires: Any = _UNSET, allow: Any = _UNSET, user: str,
           ip: str | None = None, via: str = "console", now: float | None = None) -> None:
    """The title, the term (None or «» — none), the addresses (an empty list — any) of an application: what is given
    changes, the rest stays."""
    _entry(sec.config(), name)
    today = dt.date.fromtimestamp(now) if now is not None else dt.date.today()
    new: dict[str, Any] = {}
    if title is not _UNSET:
        new["title"] = str(title or "").strip()[:TITLE_MAX] or name
    if expires is not _UNSET:
        new["expires"] = _expires(expires, today)
    if allow is not _UNSET:
        new["allow"] = _allow(allow)
    if not new:
        return

    def mutate(cfg: dict) -> None:
        _entry(cfg, name).update(new)

    _change(sec, name, "update", mutate, user=user, ip=ip, via=via, **new)


def rotate(sec, name: str, *, user: str, ip: str | None = None, via: str = "console",
           now: float | None = None) -> str:
    """A new secret; the old one stops working at once — and so do the tokens made with it (``rotated``)."""
    _entry(sec.config(), name)
    secret = secrets.token_urlsafe(SECRET_BYTES)
    at = round(time.time() if now is None else now, 3)

    def mutate(cfg: dict) -> None:
        entry = _entry(cfg, name)
        entry["secret_sha256"] = digest(secret)
        entry["rotated"] = at

    _change(sec, name, "rotate", mutate, user=user, ip=ip, via=via)
    return secret


def set_disabled(sec, name: str, disabled: bool, *, user: str, ip: str | None = None, via: str = "console") -> None:
    _entry(sec.config(), name)

    def mutate(cfg: dict) -> None:
        _entry(cfg, name)["disabled"] = bool(disabled)

    _change(sec, name, "disable" if disabled else "enable", mutate, user=user, ip=ip, via=via)


def remove(sec, name: str, *, user: str, ip: str | None = None, via: str = "console") -> None:
    """The application and its bindings."""
    _entry(sec.config(), name)

    def mutate(cfg: dict) -> None:
        cfg["apps"].pop(name, None)
        cfg["bindings"] = [b for b in cfg.get("bindings") or [] if b.get("subject") != f"app:{name}"]

    _change(sec, name, "remove", mutate, user=user, ip=ip, via=via)


def bind_cert(sec, name: str, pem: str | None, *, user: str, ip: str | None = None, via: str = "console") -> None:
    """Bind a client certificate issued by the site's CA (its SHA-256 of the DER); None unbinds."""
    _entry(sec.config(), name)
    fp = None
    if pem:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        try:
            cert = x509.load_pem_x509_certificate(str(pem).strip().encode())
        except ValueError:
            raise ValueError("не сертификат PEM (-----BEGIN CERTIFICATE-----)") from None
        try:
            ca = x509.load_pem_x509_certificate(sec.ca_pem("site").encode())
            cert.verify_directly_issued_by(ca)
        except Exception:  # noqa: BLE001 - another issuer, a bad signature, no CA of the site: the same answer
            raise ValueError("сертификат выдан не центром сертификации площадки") from None
        fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    def mutate(cfg: dict) -> None:
        _entry(cfg, name)["cert_sha256"] = fp

    _change(sec, name, "cert", mutate, user=user, ip=ip, via=via, bound=bool(fp))


def _in(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for n in nets:
        try:
            if addr in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


def check(sec, name: str, secret: str, *, ip: str, cert_der: bytes | None, now: float) -> App:
    """The application ``name`` presenting ``secret`` from ``ip`` (with the client certificate ``cert_der``) → its
    record, or :class:`AppRefused`."""
    entry = (sec.config().get("apps") or {}).get(name) if isinstance(name, str) else None
    want = str((entry or {}).get("secret_sha256") or _NO_SECRET)
    right = hmac.compare_digest(digest(secret if isinstance(secret, str) else ""), want)
    if entry is None:
        raise AppRefused("unknown", "неверное имя приложения или секрет")
    if not right:
        raise AppRefused("secret", "неверное имя приложения или секрет")
    return _admitted(of(name, entry), ip=ip, cert_der=cert_der, now=now)


def admit(sec, name: str, *, ip: str, cert_der: bytes | None, now: float, issued: float | None = None) -> App:
    """The checks of an application that has shown its secret before (a token of it, made at ``issued``): it is still
    there, its secret not changed since, enabled, within its term, called from its addresses, with its certificate."""
    entry = (sec.config().get("apps") or {}).get(name) if isinstance(name, str) else None
    if entry is None:
        raise AppRefused("unknown", "приложения больше нет")
    rotated = entry.get("rotated")
    if issued is not None and isinstance(rotated, (int, float)) and issued < rotated:
        raise AppRefused("rotated", "секрет приложения сменён — получите новый токен")
    return _admitted(of(name, entry), ip=ip, cert_der=cert_der, now=now)


def _admitted(app: App, *, ip: str, cert_der: bytes | None, now: float) -> App:
    if app.disabled:
        raise AppRefused("disabled", "приложение отключено")
    if app.expires is not None and app.expires < dt.date.fromtimestamp(now):
        raise AppRefused("expired", f"срок приложения кончился {app.expires.isoformat()}")
    if app.allow and not _in(ip, app.allow):
        raise AppRefused("source", f"адрес {ip} не в списке адресов приложения")
    if app.cert_sha256:
        got = hashlib.sha256(cert_der).hexdigest() if cert_der else ""
        if not hmac.compare_digest(got, app.cert_sha256):
            raise AppRefused("certificate", "нужен сертификат клиента, привязанный к приложению")
    return app
