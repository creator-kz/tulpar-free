# SPDX-License-Identifier: BUSL-1.1
"""The events of the integration API (spec §6.4): what happened on the platform, kept seven days in the API's state
for polling (``GET /events?since=``), the SSE stream and the subscriptions.

An event's id grows for good: ``epoch × 2³² + seq`` — the epoch of the controller's role (``tulpar.controller.ha``; 0
without the multi-controller) and a number within it. The state of the API moves with the role; a new controller may
hold a copy a little behind the last one's, and its events are still after every event a client saw.

The producers turn the sources into events at every step (every 10 s, after the inventory's refresh): the alerts of the
monitor (opened, resolved, acknowledged), the jobs (started, finished), the inventory (a VM or container created,
removed, its state, its node; a node's state — compared with the last inventory, kept on disk, so a restart reports
what changed while the service was down) and the audit journal (a change; the API's own sums of reads are not one).
Their cursors are in the store's ``meta``; at the very first step they start at what exists — the past is not news.
Each event carries the privilege and the scopes it is shown at, as the object it is about."""
from __future__ import annotations

import asyncio
import collections
import json
import logging
import os
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from tulpar import ext

from .ops import iso

log = logging.getLogger("ozek.api.events")

ID_STEP = 1 << 32
SEVERITIES = ("info", "warning", "critical")
KEEP_DAYS = 7
KEEP_ROWS = 200_000
PRUNE_EVERY = 3600.0
BATCH = 1000                          # the records, alerts and jobs one step reads at most per source


@dataclass(frozen=True)
class Event:
    id: int
    ts: float
    type: str
    severity: str
    object: str
    scopes: tuple[str, ...]
    privilege: str | None
    summary: str
    data: dict = field(default_factory=dict)
    owner: str | None = None          # «subscription.suspended»: its owner only («app:<name>», «user:<name>»)

    def public(self) -> dict:
        return {"id": self.id, "ts": iso(self.ts), "type": self.type, "severity": self.severity,
                "object": self.object, "summary": self.summary, "data": self.data}


def controller_epoch() -> int:
    """The epoch of the controller's role (0: no multi-controller — a closed module — or no status yet)."""
    ha = ext.module("tulpar.controller.ha")
    if ha is None:
        return 0
    try:
        return int(ha.StatusFile().read().get("epoch") or 0)
    except Exception:  # noqa: BLE001 - an unreadable status: the ids still grow within the copy held
        return 0


# -- the store ----------------------------------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, type TEXT NOT NULL,
    severity TEXT NOT NULL, object TEXT NOT NULL, scopes TEXT NOT NULL, privilege TEXT, owner TEXT,
    summary TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS inventory (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deliveries (id INTEGER PRIMARY KEY AUTOINCREMENT, sub TEXT NOT NULL, event INTEGER NOT NULL,
    attempt INTEGER NOT NULL, ts REAL NOT NULL, status INTEGER, ms INTEGER, error TEXT);
CREATE INDEX IF NOT EXISTS deliveries_sub ON deliveries (sub, id);
"""
DELIVERIES_KEPT = 100                 # the attempts kept per subscription


class Store:
    """``<api state>/events.db`` (sqlite, WAL)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        with closing(self._connect()) as c, c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(_SCHEMA)
        try:
            os.chmod(self.path, 0o640)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=15.0)
        c.execute("PRAGMA busy_timeout=15000")
        return c

    def append(self, epoch: int, events: list[Event], *, meta: dict[str, Any] | None = None,
               seen: tuple[dict[str, dict], list[str]] | None = None) -> list[int]:
        """Store the events (their ``id`` is given here) → their ids: after the last one, and at least the first of
        ``epoch`` — never back, whatever the epoch. ``meta`` (the sources' cursors) and ``seen`` (the inventory's rows
        changed and gone) go in the same transaction: an event and the mark that it was said are stored together or
        not at all — a step cut short, or a replica copied between, loses nothing and says nothing twice."""
        if not events and not meta and seen is None:
            return []
        ids = []
        with closing(self._connect()) as c, c:
            # the writers one at a time from here (1.25.0: a change's task.started and the producers' step append at
            # once, each in a thread): two appends that read the same last id would give it twice
            c.execute("BEGIN IMMEDIATE")
            if events:
                last = int(c.execute("SELECT MAX(id) FROM events").fetchone()[0] or 0)
                nxt = max(last + 1, int(epoch) * ID_STEP + 1)
                for e in events:
                    c.execute("INSERT INTO events (id, ts, type, severity, object, scopes, privilege, owner, summary, "
                              "data) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (nxt, float(e.ts), e.type, e.severity, e.object, json.dumps(list(e.scopes)),
                               e.privilege, e.owner, e.summary, json.dumps(e.data, ensure_ascii=False, default=str)))
                    ids.append(nxt)
                    nxt += 1
            for k, v in (meta or {}).items():
                c.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                          (k, json.dumps(v, ensure_ascii=False)))
            if seen is not None:
                put, gone = seen
                c.executemany("INSERT INTO inventory (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                              [(k, json.dumps(v, ensure_ascii=False, sort_keys=True)) for k, v in put.items()])
                c.executemany("DELETE FROM inventory WHERE k=?", [(k,) for k in gone])
                c.execute("INSERT INTO meta (k, v) VALUES ('inventory', 'true') ON CONFLICT(k) DO NOTHING")
        return ids

    def inventory_seen(self) -> dict[str, dict] | None:
        """The inventory as the last step saw it (None: no step saw one yet)."""
        with closing(self._connect()) as c:
            if c.execute("SELECT 1 FROM meta WHERE k='inventory'").fetchone() is None:
                return None
            return {k: json.loads(v) for k, v in c.execute("SELECT k, v FROM inventory")}

    def since(self, after: int, limit: int) -> list[Event]:
        with closing(self._connect()) as c:
            rows = c.execute("SELECT id, ts, type, severity, object, scopes, privilege, summary, data, owner "
                             "FROM events WHERE id>? ORDER BY id LIMIT ?", (int(after), int(limit))).fetchall()
        return [Event(id=r[0], ts=r[1], type=r[2], severity=r[3], object=r[4], scopes=tuple(json.loads(r[5])),
                      privilege=r[6], summary=r[7], data=json.loads(r[8]), owner=r[9]) for r in rows]

    def last_id(self) -> int:
        with closing(self._connect()) as c:
            return int(c.execute("SELECT MAX(id) FROM events").fetchone()[0] or 0)

    def prune(self, now: float, *, days: int = KEEP_DAYS, rows: int = KEEP_ROWS) -> int:
        """Drop the events older than ``days`` and the oldest beyond ``rows`` → how many went."""
        with closing(self._connect()) as c, c:
            gone = c.execute("DELETE FROM events WHERE ts<?", (now - days * 86400,)).rowcount
            n = int(c.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            if n > rows:
                gone += c.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id LIMIT ?)",
                                  (n - rows,)).rowcount
        return gone

    def delivery_add(self, sub: str, event: int, attempt: int, ts: float, status: int | None, ms: int,
                     error: str | None) -> None:
        """One attempt of a webhook; the last ``DELIVERIES_KEPT`` of a subscription are kept."""
        with closing(self._connect()) as c, c:
            c.execute("INSERT INTO deliveries (sub, event, attempt, ts, status, ms, error) VALUES (?,?,?,?,?,?,?)",
                      (sub, int(event), int(attempt), float(ts), status, int(ms), error))
            c.execute("DELETE FROM deliveries WHERE sub=? AND id NOT IN (SELECT id FROM deliveries WHERE sub=? "
                      "ORDER BY id DESC LIMIT ?)", (sub, sub, DELIVERIES_KEPT))

    def deliveries(self, sub: str, limit: int = DELIVERIES_KEPT) -> list[dict]:
        """The attempts of a subscription, the newest first."""
        with closing(self._connect()) as c:
            rows = c.execute("SELECT id, event, attempt, ts, status, ms, error FROM deliveries WHERE sub=? "
                             "ORDER BY id DESC LIMIT ?", (sub, int(limit))).fetchall()
        return [{"id": r[0], "event": r[1], "attempt": r[2], "ts": iso(r[3]), "status": r[4], "ms": r[5],
                 "error": r[6]} for r in rows]

    def drop_deliveries(self, sub: str) -> None:
        with closing(self._connect()) as c, c:
            c.execute("DELETE FROM deliveries WHERE sub=?", (sub,))

    def meta_get(self, key: str, default: Any = None) -> Any:
        with closing(self._connect()) as c:
            row = c.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return default if row is None else json.loads(row[0])

    def meta_set(self, key: str, value: Any) -> None:
        with closing(self._connect()) as c, c:
            c.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                      (key, json.dumps(value, ensure_ascii=False)))


class Bus:
    """Wakes the streams when events are stored."""

    def __init__(self):
        self.last = 0
        self._event = asyncio.Event()

    def notify(self, last_id: int) -> None:
        if last_id > self.last:
            self.last = last_id
            ev, self._event = self._event, asyncio.Event()
            ev.set()

    async def wait(self, after: int, timeout: float) -> bool:
        """True when an event after ``after`` is stored before ``timeout`` seconds pass."""
        deadline = time.monotonic() + timeout
        while self.last <= after:
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            try:
                await asyncio.wait_for(self._event.wait(), left)
            except TimeoutError:
                return False
        return True


class Fanout:
    """The store's events read once for every stream of the service (1.26.0). The lab's load with changes (job 281):
    fifty streams each read the store after every event — with a change's events hundreds of reads a second, each a
    thread of the executor and its share of the GIL; the lag of an event p95 4.9 s. One reader keeps the newest events
    in memory and wakes the streams; a stream behind them reads the store itself. The reader looks at the store after
    every notify of this process and every ``slice_s`` (another process — the console — stores events too)."""

    KEEP = 5000                          # the newest events kept: a stream further behind reads the store
    READ = 1000                          # the events one read takes

    def __init__(self, store: Store, bus: Bus, *, slice_s: float = 0.5):
        self.store, self.bus, self.slice_s = store, bus, slice_s
        self.buf: collections.deque[Event] = collections.deque()
        self.base: int | None = None     # every event after ``base`` is in ``buf`` (None: the reader has not begun)
        self.last = 0                    # the newest id read
        self._new = asyncio.Event()
        self._task: asyncio.Task | None = None

    def start(self) -> None:
        """The reader runs (begun by the first stream; begun again if it ended)."""
        if self._task is None or self._task.done():
            self._task = asyncio.get_running_loop().create_task(self._run())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        while self.base is None:
            try:
                self.last = await loop.run_in_executor(None, self.store.last_id)
                self.base = self.last
            except Exception:  # noqa: BLE001 - the store not read now: again after a slice
                log.exception("events: the reader of the streams")
                await asyncio.sleep(self.slice_s)
        self._wake()
        while True:
            await self.bus.wait(self.last, self.slice_s)
            try:
                await self._read(loop)
            except Exception:  # noqa: BLE001 - one read failed: the streams wait, the next slice reads again
                log.exception("events: the reader of the streams")
                await asyncio.sleep(self.slice_s)

    async def _read(self, loop: asyncio.AbstractEventLoop) -> None:
        while True:
            batch = await loop.run_in_executor(None, self.store.since, self.last, self.READ)
            for e in batch:
                if len(self.buf) >= self.KEEP:
                    self.base = self.buf.popleft().id
                self.buf.append(e)
            if batch:
                self.last = batch[-1].id
                self._wake()
            if len(batch) < self.READ:
                return

    def _wake(self) -> None:
        ev, self._new = self._new, asyncio.Event()
        ev.set()

    def covers(self, after: int) -> bool:
        """Whether every event after ``after`` is in memory."""
        return self.base is not None and after >= self.base

    def after(self, after: int) -> list[Event]:
        """The events in memory after ``after``, oldest first."""
        out: list[Event] = []
        for e in reversed(self.buf):
            if e.id <= after:
                break
            out.append(e)
        out.reverse()
        return out

    async def wait(self, after: int, timeout: float) -> bool:
        """True when an event after ``after`` is read before ``timeout`` seconds pass."""
        self.start()
        deadline = time.monotonic() + timeout
        while self.base is None or self.last <= after:
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            try:
                await asyncio.wait_for(self._new.wait(), left)
            except TimeoutError:
                return False
        return True


# -- the producers ------------------------------------------------------------------------------------------------

SAID = {   # what an event of a guest says (its words differ by kind: «ВМ … создана», «Контейнер … создан»)
    "vm": {"created": "ВМ {name} ({id}) создана", "removed": "ВМ {name} ({id}) удалена",
           "state": "ВМ {name}: {a} → {b}", "moved": "ВМ {name} перенесена: {a} → {b}"},
    "container": {"created": "Контейнер {name} ({id}) создан", "removed": "Контейнер {name} ({id}) удалён",
                  "state": "Контейнер {name}: {a} → {b}", "moved": "Контейнер {name} перенесён: {a} → {b}"},
}


class Producers:
    def __init__(self, store: Store, inventory, *, alerts: Callable[[], Any], jobs: Callable[[], Any],
                 audit_log: Callable[[], Any], epoch: Callable[[], int], state_dir: Path,
                 clock: Callable[[], float] = time.time, model: Callable[[], dict | None] = lambda: None):
        self.store, self.inventory = store, inventory
        self.alerts, self.jobs, self.audit_log, self.epoch = alerts, jobs, audit_log, epoch
        self.state_dir, self.clock, self.model = Path(state_dir), clock, model
        self._pruned = 0.0
        self._pending: dict[str, Any] = {}       # the sources' cursors of a step: stored with its events

    async def step(self) -> int:
        """One step: the new events stored → how many. The sources' cursors and the inventory seen are stored with
        the events (:meth:`Store.append`), never before them."""
        loop = asyncio.get_running_loop()
        inv = await self.inventory.fresh()
        out: list[Event] = []
        self._pending = {}
        seen = None
        for part in (self._alerts, self._jobs, self._audit):
            try:
                out += await loop.run_in_executor(None, part)
            except Exception:  # noqa: BLE001 - one source down stops none of the others
                log.exception("events: %s", part.__name__)
        try:
            got, seen = await loop.run_in_executor(None, self._inventory, inv)
            out += got
        except Exception:  # noqa: BLE001
            log.exception("events: inventory")
        ids = await loop.run_in_executor(None, partial(self.store.append, self.epoch(), out, meta=self._pending,
                                                       seen=seen))
        now = self.clock()
        if now - self._pruned >= PRUNE_EVERY:
            self._pruned = now
            await loop.run_in_executor(None, self.store.prune, now)
        return len(ids)

    # -- the alerts of the monitor
    def _alerts(self) -> list[Event]:
        from .res_reads import alert_place
        mon = self.alerts()
        if mon is None:
            return []
        cur = self.store.meta_get("alerts")
        if cur is None:                                   # the first step: from what exists on
            self._pending["alerts"] = {"last_id": mon.alert_last_id(), "changed": int(self.clock()), "edge": []}
            return []
        last, changed, edge = int(cur["last_id"]), int(cur["changed"]), set(cur.get("edge") or [])
        cfg = self.model()
        out: list[tuple[float, Event]] = []
        top, latest, at_latest = last, changed, set(edge)
        for a in mon.alerts_changed(last, changed, BATCH):
            _node, _cluster, scopes = alert_place(a, cfg)
            obj, title = f"alert/{a['id']}", str(a.get("title") or a.get("rule"))
            base = {"rule": a.get("rule"), "key": a.get("key"), "severity": a.get("severity"), "title": title}
            marks = []
            if a["id"] > last:
                top = max(top, a["id"])
                marks.append(("alert.fired", a.get("first_ts"), a.get("severity") if a.get("severity") in SEVERITIES
                              else "warning", f"Оповещение: {title}", {}))
            for kind, ts_key, said in (("alert.resolved", "resolved_ts", f"Оповещение снято: {title}"),
                                       ("alert.acked", "acked_ts", f"Оповещение принято: {title}")):
                ts = a.get(ts_key)
                if ts is None:
                    continue
                tag = f"{kind}:{a['id']}"
                if a["id"] <= last and (ts < changed or (ts == changed and tag in edge)):
                    continue                              # said at an earlier step
                extra = {"acked_by": a.get("acked_by")} if kind == "alert.acked" else {}
                marks.append((kind, ts, "info", said, extra))
                if ts > latest:
                    latest, at_latest = ts, {tag}
                elif ts == latest:
                    at_latest.add(tag)
            for kind, ts, sev, said, extra in marks:
                out.append((float(ts or self.clock()), Event(0, float(ts or self.clock()), kind, sev, obj, scopes,
                                                             "alert.read", said, {**base, **extra})))
        self._pending["alerts"] = {"last_id": top, "changed": latest, "edge": sorted(at_latest)}
        return [e for _t, e in sorted(out, key=lambda x: x[0])]

    # -- the jobs
    def _jobs(self) -> list[Event]:
        from .res_reads import task_row, task_scopes
        jm = self.jobs()
        if jm is None:
            return []
        cur = self.store.meta_get("jobs")
        listed = jm.list(BATCH)
        if cur is None:
            self._pending["jobs"] = {"last": listed[0]["id"] if listed else "",
                                     "open": [s["id"] for s in listed if s.get("status") in ("queued", "running")]}
            return []
        last, open_ = str(cur.get("last") or ""), list(cur.get("open") or [])
        out: list[Event] = []

        def finished(row: dict) -> Event:
            sev = "warning" if row["state"] in ("failed", "cancelled") else "info"
            return Event(0, self._ts(row["finished"]), "task.finished", sev, f"task/{row['id']}", task_scopes(row),
                         "task.read", f"Задание завершено ({row['state']}): {row['title']}",
                         {"kind": row["kind"], "state": row["state"], "title": row["title"], "error": row["error"]})

        for st in sorted((s for s in listed if s["id"] > last), key=lambda s: s["id"]):
            row = task_row(st)
            out.append(Event(0, self._ts(row["started"] or row["created"]), "task.started", "info", f"task/{row['id']}",
                             task_scopes(row), "task.read", f"Задание начато: {row['title']}",
                             {"kind": row["kind"], "title": row["title"], "user": row["user"]}))
            if row["state"] in ("succeeded", "failed", "cancelled"):
                out.append(finished(row))
            else:
                open_.append(row["id"])
            last = max(last, row["id"])
        still = []
        for jid in open_:
            if any(e.object == f"task/{jid}" and e.type == "task.finished" for e in out):
                continue
            st = jm.get(jid)
            if st is None:
                continue
            row = task_row(st)
            if row["state"] in ("succeeded", "failed", "cancelled"):
                out.append(finished(row))
            else:
                still.append(jid)
        self._pending["jobs"] = {"last": last, "open": still}
        return out

    def _ts(self, text: str | None) -> float:
        from datetime import datetime
        if not text:
            return self.clock()
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()

    # -- the audit journal
    def _audit(self) -> list[Event]:
        alog = self.audit_log()
        if alog is None:
            return []
        cur = self.store.meta_get("audit")
        newest = alog.last_seq()
        if cur is None or int(cur.get("seq") or 0) > newest:     # the first step, or a journal begun again
            self._pending["audit"] = {"seq": newest}
            return []
        recs = alog.after(int(cur["seq"]), BATCH)
        out = []
        for r in recs:
            if r.get("type") == "api" and "count" in r:            # the API's sums of reads: no change
                continue
            result = str(r.get("result") or "ok")
            who, what, obj = r.get("user") or "system", r.get("action") or r.get("type") or "?", r.get("object")
            out.append(Event(0, self._ts(r.get("ts")), "audit.change",
                             "warning" if result in ("denied", "failed", "error") else "info",
                             str(obj or what), (), "audit.read", f"Аудит: {who} — {what} ({result})",
                             {k: r.get(k) for k in ("seq", "type", "action", "user", "object", "result")}))
        if recs:
            self._pending["audit"] = {"seq": int(recs[-1]["seq"])}
        return out

    # -- the inventory
    def _inventory(self, inv) -> tuple[list[Event], tuple[dict[str, dict], list[str]] | None]:
        """The inventory's events against the inventory the last step saw → (events, (rows changed, rows gone))."""
        from . import res_inventory
        now_rows: dict[str, dict] = {}
        for kind in ("vm", "container", "node"):
            for r in inv.rows(kind):
                key = f"{kind}:{r['id']}"
                now_rows[key] = {"kind": kind, **{k: r.get(k) for k in (
                    "id", "cluster", "site", "pool", "node", "vmid", "folder", "tags", "status", "name")}}
        if "" in inv.errors:
            return [], None                            # no model of the site: no inventory to compare
        before = self.store.inventory_seen()
        down = set(inv.errors)                         # their objects: kept as they were, nothing said of them
        if before is not None:
            for key, row in before.items():
                if row.get("cluster") in down:
                    now_rows[key] = row
        seen = ({k: v for k, v in now_rows.items() if before is None or before.get(k) != v},
                [k for k in (before or {}) if k not in now_rows])
        if before is None:
            return [], seen                            # the first inventory: the past is not news
        out: list[Event] = []
        ts = self.clock()

        def scopes(row: dict) -> tuple[str, ...]:
            return res_inventory.scopes(row["kind"], row, inv)

        for key, row in now_rows.items():
            old = before.get(key)
            kind = row["kind"]
            if kind == "node":
                if old and old.get("status") != row.get("status"):
                    out.append(Event(0, ts, "node.state", "warning" if row.get("status") != "online" else "info",
                                     row["id"], scopes(row), "node.read",
                                     f"Узел {row['id']}: {old.get('status')} → {row.get('status')}",
                                     {"from": old.get("status"), "to": row.get("status")}))
                continue
            said, priv, name = SAID[kind], f"{kind}.read", row.get("name")
            if old is None:
                out.append(Event(0, ts, f"{kind}.created", "info", row["id"], scopes(row), priv,
                                 said["created"].format(name=name, id=row["id"]),
                                 {"name": name, "node": row.get("node"), "status": row.get("status")}))
                continue
            if old.get("status") != row.get("status"):
                out.append(Event(0, ts, f"{kind}.state", "info", row["id"], scopes(row), priv,
                                 said["state"].format(name=name, a=old.get("status"), b=row.get("status")),
                                 {"from": old.get("status"), "to": row.get("status"), "name": name}))
            if old.get("node") != row.get("node"):
                out.append(Event(0, ts, f"{kind}.moved", "info", row["id"], scopes(row), priv,
                                 said["moved"].format(name=name, a=old.get("node"), b=row.get("node")),
                                 {"from": old.get("node"), "to": row.get("node"), "name": name}))
        for key, old in before.items():
            kind = old.get("kind")
            if key in now_rows or kind not in SAID or old.get("cluster") in down:
                continue
            out.append(Event(0, ts, f"{kind}.removed", "info", old["id"], scopes(old), f"{kind}.read",
                             SAID[kind]["removed"].format(name=old.get("name"), id=old["id"]),
                             {"name": old.get("name")}))
        return out, seen
