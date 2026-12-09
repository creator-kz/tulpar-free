# SPDX-License-Identifier: BUSL-1.1
"""Subscriptions to the events and their delivery by signed webhooks (spec §6.4).

A subscription names an ``https`` address, the types of events it wants (``vm.*``…; none — all) and its owner — the
principal that made it. It gets an event when the owner may see the event now (the owner's privilege at the event's
scopes: rights taken away stop the events at once), in the order of the events, each once when it is received with a
2xx answer.

The request: ``POST`` with the event as JSON, the headers ``X-Tulpar-Event``, ``X-Tulpar-Event-Id``,
``X-Tulpar-Delivery`` and ``X-Tulpar-Signature: t=<unix time>,v1=<hex HMAC-SHA256 of "<t>." + body>`` under the
subscription's secret (shown once, when it is made). A receiver checks the signature and that ``t`` is recent.

A destination may not be the controller itself or what only the controller reaches: an address that is loopback,
link-local (the clouds' metadata), multicast, unspecified or reserved is refused when the subscription is made and at
every attempt — the name is resolved again and the request goes to the address just checked (the name only in SNI and
``Host``: a name made to point elsewhere between the check and the connection reaches nothing). No redirects; TLS with
the system CAs and the site CA; 10 s.

A failed attempt is tried again after 10 s, 30 s, 2 min, 10 min, 30 min, 1 h, 2 h, 4 h and 8 h; then the event is
given up and the next one goes. Three events given up in a row suspend the subscription, and its owner gets the event
``subscription.suspended``; ``resume`` starts it again where it stopped."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets as pysecrets
import socket
import threading
import time
import uuid
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from aiohttp.abc import AbstractResolver

from .. import __version__, i18n
from .events import Event, Store
from .ops import iso
from .problems import Problem

log = logging.getLogger("ozek.api.webhooks")

RETRY = (10, 30, 120, 600, 1800, 3600, 7200, 14400, 28800)
TIMEOUT = 10.0
URL_MAX = 2048
SUSPEND_AFTER = 3                      # events given up in a row
PER_STEP = 50                          # events one subscription is given in one step at most
SCAN = 5000                            # events one subscription looks through in one step at most
PUBLIC = ("id", "owner", "url", "types", "created", "state", "last_id", "failures")


# -- destinations ---------------------------------------------------------------------------------------------------

def address_refused(ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Why a webhook may not go to this address (None: it may)."""
    a = ipaddress.ip_address(str(ip).split("%", 1)[0])
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    if a.is_loopback:
        return f"адрес {a} — петлевой (сам контроллер)"
    if a.is_link_local:
        return f"адрес {a} — локальный для канала (в том числе метаданные облаков)"
    if a.is_multicast:
        return f"адрес {a} — групповой"
    if a.is_unspecified:
        return f"адрес {a} — неопределённый"
    if a.is_reserved:
        return f"адрес {a} — зарезервированный"
    return None


def _addresses(host: str, port: int, resolve) -> list[str]:
    try:
        infos = resolve(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        raise LookupError(f"имя {host} не разрешается: {exc}") from None
    out: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in out:
            out.append(ip)
    if not out:
        raise LookupError(f"имя {host} не разрешается")
    return out


def checked_addresses(host: str, port: int, *, resolve=socket.getaddrinfo,
                      refused: Callable[[str], str | None] = address_refused) -> list[str]:
    """The addresses of ``host``, every one allowed — else LookupError (a name that does not resolve) or
    PermissionError (an address refused)."""
    ips = _addresses(host, port, resolve)
    for ip in ips:
        why = refused(ip)
        if why:
            raise PermissionError(why)
    return ips


def check_url(url: str, *, resolve=socket.getaddrinfo,
              refused: Callable[[str], str | None] = address_refused) -> str:
    """The destination of a subscription, normalised — or a 422 ``bad-url`` problem saying why not."""
    def bad(text: str) -> Problem:
        return Problem(422, "bad-url", text)

    url = str(url or "").strip()
    if not url or len(url) > URL_MAX:
        raise bad(f"адрес — от 1 до {URL_MAX} символов")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise bad("адрес не разбирается") from None
    if parts.scheme.lower() != "https":
        raise bad("только https")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise bad("в адресе не должно быть имени и пароля")
    host = (parts.hostname or "").lower()
    if not host:
        raise bad("в адресе нет узла")
    try:
        checked_addresses(host, port or 443, resolve=resolve, refused=refused)
    except (LookupError, PermissionError) as exc:
        raise bad(str(exc)) from None
    netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    return urlunsplit(("https", netloc, parts.path or "/", parts.query, ""))


def sign(secret: str, t: int, body: bytes) -> str:
    mac = hmac.new(secret.encode(), f"{int(t)}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={int(t)},v1={mac}"


# -- the subscriptions ----------------------------------------------------------------------------------------------

class Subscriptions:
    """``<api state>/subscriptions.json`` (0600: it holds the secrets)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.RLock()

    def _load(self) -> list[dict]:
        try:
            got = json.loads(self.path.read_text("utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            raise OSError(f"{self.path} не читается: {exc}") from None
        subs = got.get("subscriptions") if isinstance(got, dict) else None
        return [s for s in subs or [] if isinstance(s, dict) and s.get("id")]

    def _save(self, subs: list[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "subscriptions": subs}, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)

    @staticmethod
    def public(s: dict) -> dict:
        return {k: s.get(k) for k in PUBLIC}

    def create(self, owner: str, url: str, types: list[str], *, now: float, principal: dict | None = None,
               lang: str | None = None, last_id: int = 0) -> tuple[dict, str]:
        """→ (the subscription, its secret — shown this once)."""
        secret = pysecrets.token_urlsafe(32)
        rec = {"id": uuid.uuid4().hex, "owner": owner, "url": url, "types": list(types), "created": iso(now),
               "state": "active", "last_id": int(last_id), "failures": 0, "attempt": 0, "retry_at": None,
               "secret": secret, "principal": dict(principal or {}), "lang": lang}
        with self._lock:
            subs = self._load()
            subs.append(rec)
            self._save(subs)
        return self.public(rec), secret

    def all(self) -> list[dict]:
        """Every subscription as stored (with its secret): the deliverer's."""
        with self._lock:
            return self._load()

    def list(self, owner: str | None) -> list[dict]:
        return [self.public(s) for s in self.all() if owner is None or s.get("owner") == owner]

    def get(self, sid: str) -> dict | None:
        s = self.raw(sid)
        return self.public(s) if s else None

    def raw(self, sid: str) -> dict | None:
        return next((s for s in self.all() if s["id"] == sid), None)

    def count(self, owner: str | None = None) -> int:
        return sum(1 for s in self.all() if owner is None or s.get("owner") == owner)

    def delete(self, sid: str) -> bool:
        with self._lock:
            subs = self._load()
            keep = [s for s in subs if s["id"] != sid]
            if len(keep) == len(subs):
                return False
            self._save(keep)
            return True

    def update(self, sid: str, **fields: Any) -> dict | None:
        with self._lock:
            subs = self._load()
            for s in subs:
                if s["id"] == sid:
                    s.update(fields)
                    self._save(subs)
                    return self.public(s)
        return None


# -- delivery -------------------------------------------------------------------------------------------------------

def wanted(sub: dict, e: Event) -> bool:
    if e.type == "subscription.test":                # a test: to the subscription it names, whatever its types
        return (e.data or {}).get("subscription") == sub["id"]
    types = sub.get("types") or []
    return not types or any(e.type == t or (t.endswith("*") and e.type.startswith(t[:-1])) for t in types)


def visible(sub: dict, e: Event, grants) -> bool:
    if e.owner is not None:
        return e.owner == sub.get("owner")
    if e.privilege is None:
        return False
    return grants.allowed(e.privilege, e.scopes)


def journal_url(url: str) -> str:
    """A receiver's address as the journal names it: scheme, host and port — its path and query may carry the
    receiver's own secret (a token, a key in the path, as chat services give them); the owner reads them in the API."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    netloc = (f"[{host}]" if ":" in host else host) + (f":{parts.port}" if parts.port else "")
    rest = "…" if parts.path not in ("", "/") or parts.query else ""
    return f"{parts.scheme}://{netloc}/{rest}"


class Deliverer:
    def __init__(self, subs: Subscriptions, store: Store, *, grants_of: Callable[[dict], Any], send: Callable,
                 clock: Callable[[], float] = time.time, resolve=socket.getaddrinfo,
                 refused: Callable[[str], str | None] = address_refused, epoch: Callable[[], int] = lambda: 0,
                 on_event: Callable[[int], None] | None = None):
        self.subs, self.store, self.grants_of, self.send = subs, store, grants_of, send
        self.clock, self.resolve, self.refused, self.epoch = clock, resolve, refused, epoch
        self.on_event = on_event

    async def step(self) -> int:
        """Deliver what is due → how many events were received."""
        done = 0
        for sub in await self._in_thread(self.subs.all):
            if sub.get("state") != "active":
                continue
            if sub.get("retry_at") is not None and self.clock() < float(sub["retry_at"]):
                continue
            try:
                done += await self._one(sub)
            except Exception:  # noqa: BLE001 - one subscription's trouble stops none of the others
                log.exception("webhooks: subscription %s", sub.get("id"))
        return done

    @staticmethod
    async def _in_thread(fn, *args):
        return await asyncio.get_running_loop().run_in_executor(None, fn, *args)

    async def _one(self, sub: dict) -> int:
        grants = self.grants_of(sub)
        if grants is None:                           # the owner cannot be judged now (an application switched off)
            return 0
        cursor, scanned, given = int(sub.get("last_id") or 0), 0, 0
        while given < PER_STEP and scanned < SCAN:
            batch = await self._in_thread(self.store.since, cursor, 200)
            if not batch:
                break
            e = None
            for x in batch:
                scanned += 1
                if wanted(sub, x) and visible(sub, x, grants):
                    e = x
                    break
                cursor = x.id                         # not for this subscription: looked through
            if e is None:
                await self._in_thread(partial(self.subs.update, sub["id"], last_id=cursor))
                continue
            ok, final = await self._attempt(sub, e)
            if ok:
                cursor, given = e.id, given + 1
                sub = await self._in_thread(self._moved, sub, cursor, 0) or sub
                continue
            if final:
                await self._in_thread(self._given_up, sub, e)
            break
        return given

    def _moved(self, sub: dict, last_id: int, failures: int) -> dict | None:
        self.subs.update(sub["id"], last_id=last_id, attempt=0, retry_at=None, failures=failures)
        return self.subs.raw(sub["id"])

    def _given_up(self, sub: dict, e: Event) -> None:
        failures = int(sub.get("failures") or 0) + 1
        fields = {"last_id": e.id, "attempt": 0, "retry_at": None, "failures": failures}
        if failures >= SUSPEND_AFTER:
            fields["state"] = "suspended"
        self.subs.update(sub["id"], **fields)
        if failures >= SUSPEND_AFTER:
            notice = Event(0, self.clock(), "subscription.suspended", "warning", f"subscription/{sub['id']}", (), None,
                           f"Подписка {sub['id']} приостановлена: {SUSPEND_AFTER} события подряд не доставлены",
                           {"subscription": sub["id"], "url": sub.get("url")}, owner=sub.get("owner"))
            ids = self.store.append(self.epoch(), [notice])
            if self.on_event and ids:
                self.on_event(ids[-1])

    async def _attempt(self, sub: dict, e: Event) -> tuple[bool, bool]:
        """One attempt → (received, given up)."""
        attempt = int(sub.get("attempt") or 0) + 1
        now = self.clock()
        status, error, ms = None, None, 0
        parts = urlsplit(sub["url"])
        try:
            ips = await self._in_thread(partial(checked_addresses, parts.hostname or "", parts.port or 443,
                                                resolve=self.resolve, refused=self.refused))
        except (LookupError, PermissionError) as exc:
            error = str(exc)
        else:
            with i18n.use(sub.get("lang") or i18n.SOURCE):
                summary = i18n.t(e.summary)
            body = json.dumps({"id": e.id, "type": e.type, "time": iso(e.ts), "object": e.object,
                               "severity": e.severity, "summary": summary, "data": e.data},
                              ensure_ascii=False).encode()
            headers = {"Content-Type": "application/json", "User-Agent": f"Tulpar/{__version__}",
                       "X-Tulpar-Event": e.type, "X-Tulpar-Event-Id": str(e.id), "X-Tulpar-Delivery": uuid.uuid4().hex,
                       "X-Tulpar-Signature": sign(str(sub.get("secret") or ""), int(now), body)}
            t0 = time.monotonic()
            status, error = await self.send(sub["url"], ips[0], headers, body, TIMEOUT)
            ms = int((time.monotonic() - t0) * 1000)
        ok = status is not None and 200 <= int(status) < 300
        final = not ok and attempt > len(RETRY)
        if not ok and error is None:
            error = f"ответ HTTP {status}"
        if final:
            error = f"не доставлено после {attempt} попыток: {error}"
        await self._in_thread(self.store.delivery_add, sub["id"], e.id, attempt, now, status, ms, error)
        if not ok and not final:
            await self._in_thread(partial(self.subs.update, sub["id"], attempt=attempt,
                                          retry_at=now + RETRY[attempt - 1]))
        return ok, final


class _Pinned(AbstractResolver):
    """aiohttp's resolver of one request: the address just checked, whatever the name says now."""

    def __init__(self, addr: str):
        self.addr = addr

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET) -> list[dict]:
        fam = socket.AF_INET6 if ":" in self.addr else socket.AF_INET
        return [{"hostname": host, "host": self.addr, "port": port, "family": fam, "proto": 0,
                 "flags": socket.AI_NUMERICHOST}]

    async def close(self) -> None:
        return None


class HttpsSender:
    """The real sending of a webhook: to the checked address, the name in SNI and ``Host``, no redirects, TLS with the
    system CAs and the site CA."""

    def __init__(self, ca_pem: Callable[[], str | None] = lambda: None):
        self.ca_pem = ca_pem

    async def __call__(self, url: str, addr: str, headers: dict, body: bytes, timeout: float) -> tuple[int | None,
                                                                                                         str | None]:
        import aiohttp

        from ..tlsctx import client_context
        try:
            ca = self.ca_pem()
        except OSError:
            ca = None                                  # no site CA: the system CAs alone
        connector = aiohttp.TCPConnector(resolver=_Pinned(addr), ssl=client_context(ca), force_close=True,
                                         use_dns_cache=False)
        try:
            async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=timeout)) as s:
                async with s.post(url, data=body, headers=headers, allow_redirects=False) as resp:
                    return resp.status, None
        except TimeoutError:
            return None, f"нет ответа за {int(timeout)} с"
        except aiohttp.ClientSSLError as exc:
            return None, f"TLS: {exc}"[:300]
        except (aiohttp.ClientError, OSError) as exc:
            return None, (str(exc) or type(exc).__name__)[:300]
