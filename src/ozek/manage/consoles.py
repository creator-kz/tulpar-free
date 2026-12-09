# SPDX-License-Identifier: BUSL-1.1
"""The guest console through the integration API (1.26.0, docs/STAGE26.md): a one-time link.

``POST /vms|containers/{cluster}/{vmid}/console`` — by whoever may open the guest's console (``vm.console`` at its
scopes), for a running guest — writes a ticket into ``consoles.db`` of the API's state: the SHA-256 of a random key
(never the key itself), the guest and who asked, for :data:`TTL` seconds; the answer is the link
``https://<console>/console/open#<key>``. The key travels in the link's fragment: no server's log gets it. The
console's page takes the ticket once (``ozek.web.views.console``), checks the principal's right again and opens a
session of that guest only; while it is open the right is checked every 15 s (:func:`standing`), for
:data:`SESSION_MAX` at most."""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..guests.core import Caller, Env, Outcome, conflict, invalid, locate, require

DB = "consoles.db"                 # in the API's state (/var/lib/tulpar/api): the service and the console share it
TTL = 60.0                         # a ticket is taken within a minute or never
SESSION_MAX = 8 * 3600             # one session opened by a link lives this long at most
BIND_RE = re.compile(r"^[0-9a-f]{64}$")   # 1.38.0: the SHA-256 of a console session's id a link is bound to
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
# the console's port, as its pages name it (ozek.web.render.CONSOLE_PORT: the API does not load the console's pages)
CONSOLE_PORT = int(os.environ.get("OZEK_CONSOLE_PORT", "8443"))


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode("ascii")).hexdigest()


class Tickets:
    """The tickets of the guest console: the SHA-256 of each key, the guest, the principal, when it was issued and
    when it ends — in SQLite, shared by the API's service and the console of the controller (a handover loses at most
    a minute's tickets: the file lies in the replicated state)."""

    def __init__(self, path: Path, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.clock = clock

    def _db(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)     # created private: who asked, for which guest
        os.close(fd)
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("CREATE TABLE IF NOT EXISTS tickets (digest TEXT PRIMARY KEY, principal TEXT NOT NULL, "
                   "cluster TEXT NOT NULL, vmid INTEGER NOT NULL, kind TEXT NOT NULL, issued REAL NOT NULL, "
                   "expires REAL NOT NULL)")
        return db

    def issue(self, principal: dict, cluster: str, vmid: int, kind: str, ttl: float = TTL) -> tuple[str, float]:
        """A new ticket → (its key — said once, to the caller; when it ends)."""
        key = secrets.token_urlsafe(32)
        now = self.clock()
        db = self._db()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM tickets WHERE expires < ?", (now,))
            db.execute("INSERT INTO tickets VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (_digest(key), json.dumps(principal, sort_keys=True), str(cluster), int(vmid), str(kind), now,
                        now + ttl))
            db.execute("COMMIT")
        finally:
            db.close()
        return key, now + ttl

    def take(self, key: Any) -> dict | None:
        """The ticket of ``key``, once: it is gone whether or not it was still valid — None when unknown, used or
        expired."""
        if not isinstance(key, str) or not KEY_RE.fullmatch(key):
            return None
        now = self.clock()
        db = self._db()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT principal, cluster, vmid, kind, issued, expires FROM tickets WHERE digest = ?",
                             (_digest(key),)).fetchone()
            db.execute("DELETE FROM tickets WHERE digest = ? OR expires < ?", (_digest(key), now))
            db.execute("COMMIT")
        finally:
            db.close()
        if row is None or row[5] < now:
            return None
        return {"principal": json.loads(row[0]), "cluster": row[1], "vmid": str(row[2]), "kind": row[3],
                "issued": row[4], "expires": row[5]}


def principal_of(p: Any) -> dict:
    """What a ticket keeps of who asked for it (no secret): what their grants are computed from again."""
    return {"kind": p.kind, "name": p.name, "provider": p.provider, "groups": list(p.groups or ()),
            "legacy_admin": bool(p.legacy_admin)}


def who(principal: dict) -> str:
    """The journal's name of a principal: ``app:<name>`` or the person."""
    return f"app:{principal.get('name')}" if principal.get("kind") == "app" else str(principal.get("name") or "?")


def standing(security: Any, grants_of: Callable[[Any], Any], principal: dict, issued: float,
             now: float) -> tuple[Any, str | None]:
    """(the principal's grants now, None) — or (None, why a console opened by its link must not open or must close):
    an application deleted, disabled, out of its term or given a new secret since the link was issued."""
    from ..api import apps, tokens
    if principal.get("kind") == "app":
        entry = (security.config().get("apps") or {}).get(principal.get("name"))
        if not isinstance(entry, dict):
            return None, "приложение удалено"
        app_ = apps.of(str(principal.get("name")), entry)
        if app_.disabled:
            return None, "приложение отключено"
        if app_.expires is not None and app_.expires < dt.date.fromtimestamp(now):
            return None, "срок приложения кончился"
        rotated = entry.get("rotated")
        if isinstance(rotated, (int, float)) and rotated > issued:
            return None, "секрет приложения сменён"
    p = tokens.Principal(kind="app" if principal.get("kind") == "app" else "user",
                         name=str(principal.get("name") or ""), provider=principal.get("provider"),
                         groups=tuple(principal.get("groups") or ()), tfa=False, auth_time=0.0,
                         legacy_admin=bool(principal.get("legacy_admin")))
    return grants_of(p), None


async def ticket(env: Env, caller: Caller, tickets: Tickets, principal: dict, cluster: str, vmid: Any, *,
                 kind: str, base: str, bind: str | None = None) -> Outcome:
    """A one-time link to the console of a running guest the caller may open (``vm.console`` at its scopes); the
    record ``guest.console`` (``issued``) is written first — no journal, no link. ``bind`` (1.38.0) — the SHA-256 of
    a console session's id: the link opens only in that session's browser and its console closes with it (the
    console's own page asks so for the person; it only narrows what a link opens)."""
    if bind is not None and not BIND_RE.fullmatch(str(bind)):
        raise invalid("bind — SHA-256 сеанса консоли (64 шестнадцатеричных символа)")
    _api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt="vm.console", live=True)
    require(caller, "vm.console", g.scopes)
    if g.status != "running":
        raise conflict("Консоль доступна только у работающей ВМ.")
    # the record and the ticket are synced to the disk — in threads: the service's loop serves the others meanwhile
    # (the final review of 2b, as 1.26.0's journal of changes: the lab's disk stood the loop still for each record)
    await asyncio.to_thread(env.app["security"].audit,
                            {"type": "pve", "action": "guest.console", "user": caller.name, "object": g.obj,
                             "ip": caller.ip or "?", "result": "issued",
                             "details": {"via": caller.via, "node": g.node, "ttl": int(TTL)}}, required=True)
    key, expires = await asyncio.to_thread(tickets.issue, dict(principal, bind=bind) if bind else principal, cluster,
                                           g.vmid, g.kind)
    when = dt.datetime.fromtimestamp(expires, dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    return Outcome(message="Ссылка на консоль выдана", obj=g.obj, node=g.node, scopes=g.scopes,
                   data={"url": f"{base}/console/open#{key}", "expires": when})


def console_base(host: str | None, port: int) -> str:
    """``https://<the name the caller used>:<the console's port>`` — the console the link opens is the one beside the
    API that was asked (both on the controller's address)."""
    host = host or "localhost"
    if host.startswith("["):
        name = host[:host.index("]") + 1] if "]" in host else host
    else:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return f"https://{name}:{port}"
