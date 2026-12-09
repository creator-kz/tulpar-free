# SPDX-License-Identifier: BUSL-1.1
"""Tokens of the integration API: ``tlp1.<payload>.<signature>`` — the payload is the principal (a person or an
application), its sign-in time and the token's own id and term, as canonical JSON in base64url; the signature is
HMAC-SHA256 with ``api_token_key`` of ``secrets.json``.

Stateless on purpose: the multi-controller replicates ``/etc/tulpar`` within seconds, so a token minted by one active
controller is valid on the next (spec §6.1). What a token cannot know — that its rights changed, that its application
was disabled, that its person signed out — is checked at each call against the policy in force (``ozek.api.auth``) and
against the list of revoked tokens kept until they would have expired (``Revoked``)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

PREFIX = "tlp1"
TOKEN_S = 3600                 # a token lives an hour
MAX_S = 12 * 3600              # a person's sign-in is refreshed for 12 hours at most (as the console's sessions)
MAX_LEN = 4096                 # longer is no token of ours (a header of a client: bounded before any decoding)
KIND = ("user", "app")


@dataclass(frozen=True)
class Principal:
    """Who calls: a person (``user``: name@directory, its groups) or an application (``app``: its name)."""
    kind: str
    name: str
    provider: str | None
    groups: tuple[str, ...]
    tfa: bool
    auth_time: float
    legacy_admin: bool


class TokenRefused(Exception):
    """A token not taken: ``code`` — malformed, signature, expired, revoked, too-old."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    if not text or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(key: bytes, signed: str) -> bytes:
    return hmac.new(key, signed.encode("ascii"), hashlib.sha256).digest()


def mint(key: bytes, p: Principal, *, now: float, ttl: int = TOKEN_S) -> tuple[str, str, float]:
    """A token of ``p`` → (the token, its id, the moment it expires)."""
    if p.kind not in KIND:
        raise ValueError(f"unknown principal kind {p.kind!r}")
    jti = secrets.token_hex(16)
    exp = float(now) + ttl
    body = {"v": 1, "k": p.kind, "sub": p.name, "prov": p.provider, "grp": list(p.groups), "tfa": bool(p.tfa),
            "auth": float(p.auth_time), "iat": float(now), "exp": exp, "jti": jti, "adm": bool(p.legacy_admin)}
    payload = _b64(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    signed = f"{PREFIX}.{payload}"
    token = f"{signed}.{_b64(_sign(key, signed))}"
    if len(token) > MAX_LEN:
        raise ValueError("the principal does not fit a token (too many groups)")
    return token, jti, exp


def verify(key: bytes, token, *, now: float, revoked: Revoked) -> tuple[Principal, str, float]:
    """(the principal, the token's id, its expiry) of a token of ours that holds now, or :class:`TokenRefused`."""
    if not isinstance(token, str) or len(token) > MAX_LEN or token.count(".") != 2:
        raise TokenRefused("malformed")
    head, payload, sig = token.split(".")
    if head != PREFIX:
        raise TokenRefused("malformed")
    try:
        got = _unb64(sig)
    except (ValueError, binascii.Error):
        raise TokenRefused("malformed") from None
    if not hmac.compare_digest(got, _sign(key, f"{head}.{payload}")):
        raise TokenRefused("signature")
    try:
        body = json.loads(_unb64(payload))
        if body.get("v") != 1:                    # a token of another format: never read as this one
            raise ValueError(f"token format {body.get('v')!r}")
        p = Principal(kind=str(body["k"]), name=str(body["sub"]), provider=body.get("prov"),
                      groups=tuple(str(g) for g in body.get("grp") or ()), tfa=bool(body.get("tfa")),
                      auth_time=float(body["auth"]), legacy_admin=bool(body.get("adm")))
        exp, jti = float(body["exp"]), str(body["jti"])
    except (ValueError, KeyError, TypeError, AttributeError, binascii.Error):
        raise TokenRefused("malformed") from None
    if p.kind not in KIND:
        raise TokenRefused("malformed")
    if now >= exp:
        raise TokenRefused("expired")
    if jti in revoked:
        raise TokenRefused("revoked")
    return p, jti, exp


def refresh(key: bytes, p: Principal, *, now: float) -> tuple[str, str, float]:
    """A new token of the same sign-in — refused 12 hours after it (the person signs in again)."""
    if now - p.auth_time > MAX_S:
        raise TokenRefused("too-old")
    return mint(key, p, now=now)


class Revoked:
    """The ids of tokens signed out before their term, each kept until that term (``revoked.json``, 0600)."""

    def __init__(self, path: Path, *, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.clock = clock
        self._held: dict[str, float] = {}
        self._stamp: tuple | None = None
        self._load()

    def _load(self) -> None:
        try:
            st = self.path.stat()
            stamp = (st.st_ino, st.st_size, st.st_mtime_ns)
        except OSError:
            self._held, self._stamp = {}, None
            return
        if stamp == self._stamp:
            return
        try:
            data = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            data = {}
        now = self.clock()
        self._held = {str(k): float(v) for k, v in (data.items() if isinstance(data, dict) else ())
                      if isinstance(v, (int, float)) and v > now}
        self._stamp = stamp

    def __contains__(self, jti: str) -> bool:
        self._load()                     # another process (the console's mint, a takeover) may have written it
        return self._held.get(jti, 0.0) > self.clock()

    def add(self, jti: str, exp: float) -> None:
        self._load()
        now = self.clock()
        self._held = {k: v for k, v in self._held.items() if v > now}
        self._held[str(jti)] = float(exp)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".revoked-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._held, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except OSError:
            Path(tmp).unlink(missing_ok=True)
            raise
        self._stamp = None
