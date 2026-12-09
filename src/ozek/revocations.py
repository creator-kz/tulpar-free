# SPDX-License-Identifier: BUSL-1.1
"""The vendor's list of revoked licences (1.19.0, docs/STAGE19.md §3).

A text made like a licence's key — armor, the payload in base64, a blank line, the signature in base64 — signed by one
of the vendor's licence keys (``licence_keys.json``; Ed25519 or ECDSA P-256, ``ozek.vendorsig``). The payload:

    {"v": 1, "kind": "revocations", "number": 12, "issued": "2026-11-18T05:00:00Z", "key": "<key id>",
     "revoked": [{"id": "<licence id>", "date": "2026-11-18", "reason": "nonpayment"}, …]}

``number`` grows with every list the vendor signs: a site keeps the list of the greatest number it has seen and never
takes an older one — a copy of an old list does not bring a licence back. ``date`` is the first day the licence no
longer works: for the site that is the licence's end, the 30 days of grace follow, then the free edition or read-only
(the owner, 18.11.2026: «как при истечении срока»). The list names licences and days only — no customers.

The list comes with the updates (``<channel>/revocations.txt`` of the update server — served to every site, a revoked
one included; ``revocations.txt`` of an offline bundle) or is loaded in «Лицензирование» → «Списки отзыва».
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from datetime import date

from cryptography.exceptions import InvalidSignature

from . import vendorsig

ARMOR_BEGIN = "-----BEGIN TULPAR REVOCATIONS-----"
ARMOR_END = "-----END TULPAR REVOCATIONS-----"
MAX_TEXT = 4 * 1024 * 1024
MAX_ENTRIES = 50000
MAX_NUMBER = 2 ** 53
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")          # a licence's id (licensing.ID_RE)
ISSUED_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
REASONS = {
    "compromise": "ключ лицензии скомпрометирован",
    "nonpayment": "неоплата",
    "superseded": "заменена другой лицензией",
    "error": "выдана по ошибке",
    "request": "по просьбе заказчика",
    "other": "иная причина",
}


class RevocationError(ValueError):
    """A list refused; the message is the reason, in Russian."""


@dataclass(frozen=True)
class Revocations:
    number: int
    issued: str
    key: str
    entries: dict[str, tuple[date, str]]       # licence id → (the first day it no longer works, the reason's code)
    payload: bytes = b""

    def summary(self) -> dict:
        return {"number": self.number, "issued": self.issued, "count": len(self.entries), "key": self.key}


def armor(payload: bytes, signature: bytes) -> str:
    """The text of a list as the vendor's tools write it (also used by the tests)."""
    body = base64.b64encode(payload).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join([ARMOR_BEGIN, *lines, "", base64.b64encode(signature).decode(), ARMOR_END]) + "\n"


def payload_bytes(fields: dict) -> bytes:
    """The canonical payload the signature covers."""
    return json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _b64(s: str) -> bytes:
    s = "".join(s.split())
    if not re.fullmatch(r"[A-Za-z0-9+/=]*", s):
        raise RevocationError("список отзыва повреждён: недопустимые символы")
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise RevocationError("список отзыва повреждён") from None


def split(text: str) -> tuple[bytes, bytes]:
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        raise RevocationError("это не список отзыва (или он слишком велик)")
    t = text.replace("\r\n", "\n").strip()
    if not t.startswith(ARMOR_BEGIN) or not t.endswith(ARMOR_END) or t.count(ARMOR_BEGIN) != 1:
        raise RevocationError("это не список отзыва: нет строк BEGIN/END TULPAR REVOCATIONS")
    inner = t[len(ARMOR_BEGIN):-len(ARMOR_END)].strip("\n")
    parts = [p for p in re.split(r"\n[ \t]*\n", inner) if p.strip()]
    if len(parts) != 2:
        raise RevocationError("список отзыва повреждён: ожидались данные и подпись")
    return _b64(parts[0]), _b64(parts[1])


def _day(v) -> date:
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        raise RevocationError("список отзыва повреждён: дата")
    try:
        return date.fromisoformat(v)
    except ValueError:
        raise RevocationError("список отзыва повреждён: дата") from None


def verify(text: str, keys: dict) -> Revocations:
    """The list of ``text`` if its signature is one of the vendor's licence ``keys`` (a signed list is still read as
    untrusted input: every field checked)."""
    payload, sig = split(text)
    try:
        fields = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RevocationError("список отзыва повреждён") from None
    if not isinstance(fields, dict) or fields.get("kind") != "revocations":
        raise RevocationError("это не список отзыва")
    version = fields.get("v")
    if isinstance(version, bool) or version != 1:
        raise RevocationError("список отзыва другой версии: нужен выпуск Tulpar новее")
    kid = fields.get("key")
    raw = keys.get(kid) if isinstance(kid, str) else None
    if raw is None:
        raise RevocationError("список отзыва подписан неизвестным ключом поставщика")
    try:
        vendorsig.check(raw, sig, payload)
    except (InvalidSignature, ValueError):
        raise RevocationError("подпись списка отзыва неверна: список изменён или повреждён") from None
    number, issued, rows = fields.get("number"), fields.get("issued"), fields.get("revoked")
    if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= MAX_NUMBER:
        raise RevocationError("список отзыва повреждён: поле number")
    if not isinstance(issued, str) or not ISSUED_RE.fullmatch(issued):
        raise RevocationError("список отзыва повреждён: поле issued")
    if not isinstance(rows, list) or len(rows) > MAX_ENTRIES:
        raise RevocationError("список отзыва повреждён: поле revoked")
    entries: dict[str, tuple[date, str]] = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "date", "reason"}:
            raise RevocationError("список отзыва повреждён: запись")
        lid, reason = row["id"], row["reason"]
        if not isinstance(lid, str) or not ID_RE.fullmatch(lid) or lid in entries:
            raise RevocationError("список отзыва повреждён: номер лицензии")
        if reason not in REASONS:
            raise RevocationError("список отзыва повреждён: причина")
        entries[lid] = (_day(row["date"]), reason)
    return Revocations(number, issued, kid, entries, payload)
