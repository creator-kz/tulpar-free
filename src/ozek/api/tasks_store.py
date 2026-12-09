# SPDX-License-Identifier: BUSL-1.1
"""The API's tasks and repeats (1.25.0, spec §6.5): ``tasks.db`` in the API's state — replicated with the controller's
databases (every five minutes, and at a handover of the role).

* ``tasks`` — an EVI task started through the API: its id (``t`` and 16 hex digits), cluster, node and UPID, the
  operation and its privilege, the object and its scopes at the start, who started it (``pkey``) and when; its end
  once seen (``state``, ``error``, ``finished``) and whether the API was asked to cancel it.
* ``repeats`` — the answers of a principal's calls under an ``Idempotency-Key``, for a day: the request's hash, the
  state (``running`` while the first call runs) and the answer to give again.

Times are the API's clock (seconds); nothing here holds a secret."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

TTL = 24 * 3600.0              # a key's answer is given again this long (spec §6.5)
RUNNING_TTL = 600.0            # a key left «running» this long ago: its call died with its process — the key is taken
TASKS_KEPT = 30 * 86400.0      # the API's tasks listed this long
PRUNE_EVERY = 3600.0
ID_RE = re.compile(r"^t[0-9a-f]{16}$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY, cluster TEXT NOT NULL, node TEXT NOT NULL, upid TEXT NOT NULL, op TEXT NOT NULL,
    privilege TEXT NOT NULL, obj TEXT NOT NULL, scopes TEXT NOT NULL, pkey TEXT NOT NULL, user TEXT NOT NULL,
    idem TEXT, created REAL NOT NULL, state TEXT, error TEXT, finished REAL, cancel INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS tasks_created ON tasks (created);
CREATE TABLE IF NOT EXISTS repeats (
    pkey TEXT NOT NULL, key TEXT NOT NULL, op TEXT NOT NULL, hash TEXT NOT NULL, state TEXT NOT NULL,
    status INTEGER, body TEXT, headers TEXT, created REAL NOT NULL, PRIMARY KEY (pkey, key));
"""


def _row(r: sqlite3.Row | None) -> dict | None:
    if r is None:
        return None
    out = dict(r)
    out["scopes"] = tuple(json.loads(out["scopes"]))
    out["cancel"] = bool(out["cancel"])
    return out


class Store:
    def __init__(self, path: Path, *, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.clock = clock
        self._pruned = 0.0
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        old = os.umask(0o077)
        try:
            with self._db() as db:
                db.executescript(SCHEMA)
        finally:
            os.umask(old)
        os.chmod(self.path, 0o600)

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    @contextlib.contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        """One transaction that takes the write lock at once (the console's process may write too)."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    # -- tasks -----------------------------------------------------------------------------------------------------
    def add(self, *, cluster: str, node: str, upid: str, op: str, privilege: str, obj: str,
            scopes: tuple[str, ...], pkey: str, user: str, idem: str | None = None) -> dict:
        tid = "t" + secrets.token_hex(8)
        with self._tx() as db:
            db.execute("INSERT INTO tasks (id, cluster, node, upid, op, privilege, obj, scopes, pkey, user, idem, "
                       "created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (tid, cluster, node, upid, op, privilege, obj, json.dumps(list(scopes)), pkey, user, idem,
                        self.clock()))
        return self.get(tid)

    def get(self, tid: str) -> dict | None:
        if not isinstance(tid, str) or not ID_RE.fullmatch(tid):
            return None
        with self._db() as db:
            return _row(db.execute("SELECT * FROM tasks WHERE id = ?", (tid,)).fetchone())

    def of_upid(self, upid: str) -> list[dict]:
        """The API's tasks of an EVI task (1.38.0: who may read the task though its guest is gone)."""
        if not isinstance(upid, str) or not upid.startswith("UPID:"):
            return []
        with self._db() as db:
            return [_row(r) for r in db.execute("SELECT * FROM tasks WHERE upid = ?", (upid,)).fetchall()]

    def recent(self, limit: int = 100_000) -> list[dict]:
        """The API's tasks, newest first."""
        with self._db() as db:
            return [_row(r) for r in db.execute("SELECT * FROM tasks ORDER BY created DESC, id LIMIT ?", (limit,))]

    def unfinished(self, limit: int = 200) -> list[dict]:
        """Tasks whose end the API has not seen, oldest first."""
        with self._db() as db:
            return [_row(r) for r in db.execute("SELECT * FROM tasks WHERE finished IS NULL ORDER BY created LIMIT ?",
                                                (limit,))]

    def running_of(self, pkey: str) -> list[dict]:
        """The tasks of a principal whose end the API has not seen, oldest first."""
        with self._db() as db:
            return [_row(r) for r in db.execute("SELECT * FROM tasks WHERE pkey = ? AND finished IS NULL "
                                                "ORDER BY created", (pkey,))]

    def finish(self, tid: str, state: str, error: str | None = None) -> bool:
        """The end of a task seen: True the first time (an event is said once)."""
        with self._tx() as db:
            cur = db.execute("UPDATE tasks SET state = ?, error = ?, finished = ? WHERE id = ? AND finished IS NULL",
                             (state, error, self.clock(), tid))
            return cur.rowcount == 1

    def mark_cancel(self, tid: str) -> None:
        with self._tx() as db:
            db.execute("UPDATE tasks SET cancel = 1 WHERE id = ?", (tid,))

    # -- repeats ---------------------------------------------------------------------------------------------------
    def claim(self, pkey: str, key: str, op: str, req_hash: str) -> tuple[str, dict | None]:
        """The call of ``pkey`` under ``key``: ``new`` (go on — the key is held as running), ``replay`` (the stored
        answer), ``running`` (the first call still runs) or ``reused`` (the key was given to another request)."""
        now = self.clock()
        self._prune_now(now)
        with self._tx() as db:
            r = db.execute("SELECT * FROM repeats WHERE pkey = ? AND key = ?", (pkey, key)).fetchone()
            stale = r is not None and r["state"] == "running" and r["created"] <= now - RUNNING_TTL
            if r is None or r["created"] <= now - TTL or stale:
                db.execute("INSERT OR REPLACE INTO repeats (pkey, key, op, hash, state, created) "
                           "VALUES (?,?,?,?,'running',?)", (pkey, key, op, req_hash, now))
                return "new", None
            if r["hash"] != req_hash:
                return "reused", None
            if r["state"] == "running":
                return "running", None
            return "replay", {"status": r["status"], "body": json.loads(r["body"] or "null"),
                              "headers": json.loads(r["headers"] or "{}")}

    def settle(self, pkey: str, key: str, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
        with self._tx() as db:
            db.execute("UPDATE repeats SET state = 'done', status = ?, body = ?, headers = ? "
                       "WHERE pkey = ? AND key = ?",
                       (status, json.dumps(body, ensure_ascii=False), json.dumps(headers or {}), pkey, key))

    def release(self, pkey: str, key: str) -> None:
        """Nothing was changed under the key: it is free for the next call."""
        with self._tx() as db:
            db.execute("DELETE FROM repeats WHERE pkey = ? AND key = ? AND state = 'running'", (pkey, key))

    def _prune_now(self, now: float) -> None:
        if now - self._pruned < PRUNE_EVERY:
            return
        self._pruned = now
        self.prune(now)

    def prune(self, now: float | None = None) -> None:
        now = self.clock() if now is None else now
        with self._tx() as db:
            db.execute("DELETE FROM repeats WHERE created <= ?", (now - TTL,))
            db.execute("DELETE FROM tasks WHERE created <= ? AND finished IS NOT NULL", (now - TASKS_KEPT,))
