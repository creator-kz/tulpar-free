# SPDX-License-Identifier: BUSL-1.1
"""Who calls the API, and from where (spec §6.1–6.2).

* **Sources:** the caller's address must be in ``api.allow`` of the model (by default the management network); the
  loopback always (the console and the node's own tools); without a model — the loopback only.
* **People** show a token (``Authorization: Bearer``) of their sign-in (``POST /api/v1/session``): its account is
  looked up again at most every 5 minutes, as the console's sessions (``ozek.security.recheck``) — a disabled account, a
  changed password, new groups take effect within that time.
* **Applications** show a token of their secret or the secret itself (``Basic``: Prometheus, the Zabbix HTTP agent
  cannot refresh a token); their state — enabled, in term, from their addresses, with their certificate — is checked
  at every call.
* **Rights** are computed at every call from the policy in force: a binding removed takes effect at the next call, not
  at the token's expiry."""
from __future__ import annotations

import asyncio
import base64
import binascii
import ipaddress
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from aiohttp import web

from tulpar import realms

from ..security import rbac
from ..security.service import Identity
from . import apps, tokens
from .problems import WWW_AUTHENTICATE, Problem

TOKEN_PROBLEMS = {
    "malformed": ("malformed", "токен не по правилам"),
    "signature": ("malformed", "токен не по правилам"),
    "expired": ("token-expired", "срок токена истёк — получите новый (POST /api/v1/session)"),
    "revoked": ("revoked", "токен отозван — войдите снова"),
    "too-old": ("sign-in-too-old", "вход был больше 12 часов назад — войдите снова"),
}
APP_PROBLEMS = {
    "unknown": (401, "bad-credentials"),
    "secret": (401, "bad-credentials"),
    "disabled": (403, "app-disabled"),
    "expired": (403, "app-expired"),
    "source": (403, "source-not-allowed"),
    "certificate": (401, "certificate-required"),
    "rotated": (401, "revoked"),                 # a token made with a secret changed since
}


@dataclass(frozen=True)
class Call:
    """A call of the API: its principal and their grants now, the caller's address, the channel (``api``; ``console``
    and ``local`` — the node's own socket), the token's id and expiry (a token; None for Basic)."""
    principal: tokens.Principal
    grants: rbac.Grants
    ip: str
    via: str
    jti: str | None = None
    exp: float | None = None


def _loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def source_allowed(ip: str, model: dict | None) -> bool:
    """May ``ip`` call the API by the model's ``api.allow`` (by default its management network)?"""
    if _loopback(ip):
        return True
    if not model:
        return False
    nets = ((model.get("api") or {}).get("allow")
            or [((model.get("network") or {}).get("management") or {}).get("cidr")])
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for n in nets:
        try:
            if n and addr in ipaddress.ip_network(str(n), strict=False):
                return True
        except ValueError:
            continue
    return False


def peer_cert(request: web.Request) -> bytes | None:
    """The client certificate the TLS handshake took (DER), if any."""
    transport = request.transport
    ssl_obj = transport.get_extra_info("ssl_object") if transport is not None else None
    try:
        return ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
    except ValueError:
        return None


def relevant_groups(groups, policy: dict | None) -> tuple[str, ...]:
    """The groups of a person that bindings of the policy name — what a token carries (its bound length)."""
    named = {realms.canonical(str(b.get("subject", ""))).casefold() for b in (policy or {}).get("bindings") or []}
    return tuple(g for g in groups if realms.canonical(f"group:{g}").casefold() in named)


class Grants:
    """The grants of principals under the policy in force (computed at every call: a policy has tens of bindings, and
    a cache keyed by anything but the file itself could outlive a hand edit of it)."""

    def __init__(self, security):
        self.security = security

    def of(self, p: tokens.Principal, groups: tuple[str, ...] | None = None) -> rbac.Grants:
        cfg = self.security.config()
        if p.kind == "app":
            return rbac.grants_for_app(p.name, cfg)
        return self.security.grants(Identity(user=p.name, provider=p.provider or "",
                                             groups=list(groups if groups is not None else p.groups),
                                             legacy_admin=p.legacy_admin), cfg)


def _via(request: web.Request) -> str:
    if request.get("local"):
        return "console" if request.headers.get("X-Tulpar-Via") == "console" else "local"
    return "api"


def app_problem(e: apps.AppRefused) -> Problem:
    status, code = APP_PROBLEMS[e.code]
    return Problem(status, code, e.detail)


async def authenticate(request: web.Request) -> Call:
    st = request.app["api"]
    ip, via = st.client_ip(request), _via(request)
    header = request.headers.get("Authorization", "")
    if not header:
        raise Problem(401, "unauthenticated", "нужен токен (Authorization: Bearer …) или имя и секрет приложения "
                                              "(Basic)", headers={"WWW-Authenticate": WWW_AUTHENTICATE})
    if len(header) > tokens.MAX_LEN + 16:
        raise Problem(401, "malformed", "заголовок Authorization длиннее допустимого")
    scheme, _, value = header.partition(" ")
    if scheme.lower() == "bearer":
        return await _bearer(request, value.strip(), ip, via)
    if scheme.lower() == "basic":
        return await _basic(request, value.strip(), ip, via)
    raise Problem(401, "unauthenticated", "поддерживаются Bearer и Basic")


async def _bearer(request: web.Request, value: str, ip: str, via: str) -> Call:
    st = request.app["api"]
    now = st.clock()
    try:
        p, jti, exp = tokens.verify(st.key, value, now=now, revoked=st.revoked)
    except tokens.TokenRefused as e:
        code, text = TOKEN_PROBLEMS[e.code]
        raise Problem(401, code, text) from None
    if p.kind == "app":
        try:
            apps.admit(st.security, p.name, ip=ip, cert_der=peer_cert(request), now=now, issued=p.auth_time)
        except apps.AppRefused as e:
            raise app_problem(e) from None
        grants = st.grants.of(p)
    else:
        view = st.views.get(jti)
        if view is None:
            view = SimpleNamespace(user=p.name, provider=p.provider, groups=p.groups, legacy_admin=p.legacy_admin,
                                   created=p.auth_time, checked=now, failing_since=None, grants=None,
                                   policy_version=None, exp=exp)
            st.remember(jti, view)
        why = await st.rechecker(request, view)
        if why:
            st.revoked.add(jti, exp)
            raise Problem(401, "session-ended", f"сеанс завершён: {why}")
        grants = st.grants.of(p, tuple(view.groups))
    if grants.empty:
        raise Problem(403, "no-roles", "у субъекта нет ролей — обратитесь к администратору платформы")
    return Call(principal=p, grants=grants, ip=ip, via=via, jti=jti, exp=exp)


async def _basic(request: web.Request, value: str, ip: str, via: str) -> Call:
    st = request.app["api"]
    now = st.clock()
    try:
        name, sep, secret = base64.b64decode(value, validate=True).decode("utf-8").partition(":")
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise Problem(401, "malformed", "Basic: base64 от «имя:секрет»") from None
    if not sep:
        raise Problem(401, "malformed", "Basic: base64 от «имя:секрет»")
    account = f"app:{name[:64]}"
    if st.fails.refused(ip, account):
        raise Problem(429, "too-many-attempts", "слишком много неудачных попыток — повторите через 5 минут",
                      headers={"Retry-After": "300"})
    try:
        app = apps.check(st.security, name, secret, ip=ip, cert_der=peer_cert(request), now=now)
    except apps.AppRefused as e:
        if e.code in ("unknown", "secret"):
            st.fails.fail(ip, account)
            st.security.audit({"type": "auth", "action": "login", "user": account, "ip": ip, "via": via,
                               "result": "failed", "reason": e.detail})
            await asyncio.sleep(1.0)
        raise app_problem(e) from None
    p = tokens.Principal(kind="app", name=app.name, provider=None, groups=(), tfa=False, auth_time=now,
                         legacy_admin=False)
    grants = st.grants.of(p)
    if grants.empty:
        raise Problem(403, "no-roles", "у субъекта нет ролей — обратитесь к администратору платформы")
    return Call(principal=p, grants=grants, ip=ip, via=via)


def principal_of(ident: Any, *, tfa: bool, now: float, policy: dict | None) -> tokens.Principal:
    return tokens.Principal(kind="user", name=ident.user, provider=ident.provider,
                            groups=relevant_groups(ident.groups, policy), tfa=tfa, auth_time=now,
                            legacy_admin=bool(ident.legacy_admin))
