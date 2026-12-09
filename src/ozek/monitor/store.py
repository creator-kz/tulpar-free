# SPDX-License-Identifier: BUSL-1.1
"""SQLite store shared by ozek.service (reads) and ozek-monitor.service (writes).

WAL journal, ``busy_timeout`` and a new connection per call, so both processes and any number of threads
can use one :class:`Store`. Tables:

* ``series``     — (kind, key, metric) → integer id;
* ``samples``    — raw samples (sid, ts, value), kept ``retention_raw_days``;
* ``rollup``     — hourly avg/min/max per series, kept ``retention_rollup_days``;
* ``snapshot``   — the latest collector snapshot (JSON);
* ``check_runs`` — results of periodic checks per component;
* ``alerts``     — one row per (rule, key) incident: ``firing`` until ``resolved``.
"""
from __future__ import annotations

import contextlib
import json
import math
import os
import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .collect import known

DEFAULT_DB = os.environ.get("OZEK_DB", "/var/lib/tulpar/ozek/monitor.db")
HOUR = 3600
NO_END = 2 ** 62  # "until=None" of history queries: no upper bound
SEVERITY_ORDER = {"critical": 2, "warning": 1}
ALERT_FIELDS = ("id", "rule", "key", "severity", "state", "title", "message", "first_ts", "last_ts",
                "resolved_ts", "acked_by", "acked_ts", "ack_comment", "notified_ts")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS series (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL,
    metric TEXT NOT NULL, UNIQUE (kind, key, metric));
CREATE TABLE IF NOT EXISTS samples (sid INTEGER NOT NULL, ts INTEGER NOT NULL, value REAL NOT NULL,
    PRIMARY KEY (sid, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rollup (sid INTEGER NOT NULL, ts INTEGER NOT NULL, avg REAL NOT NULL,
    min REAL NOT NULL, max REAL NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (sid, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY CHECK (id = 1), ts INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS check_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
    component TEXT NOT NULL, run_id TEXT, total INTEGER NOT NULL, passed INTEGER NOT NULL, failed INTEGER NOT NULL,
    skipped INTEGER NOT NULL, failed_ids TEXT NOT NULL, checks TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS check_runs_comp_ts ON check_runs (component, ts);
CREATE INDEX IF NOT EXISTS check_runs_ts ON check_runs (ts);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT NOT NULL, key TEXT NOT NULL,
    severity TEXT NOT NULL, state TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL,
    first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, resolved_ts INTEGER, acked_by TEXT, acked_ts INTEGER,
    ack_comment TEXT, notified_ts INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS alerts_firing_uq ON alerts (rule, key) WHERE state = 'firing';
CREATE INDEX IF NOT EXISTS alerts_state ON alerts (state);
CREATE INDEX IF NOT EXISTS alerts_first ON alerts (first_ts);
"""


def snapshot_samples(snap: dict) -> list[tuple[str, str, str, float]]:
    """(kind, key, metric, value) rows for one snapshot (see docs/OZEK.md "Samples"). The other clusters of the site
    (``snap["clusters"]``, OPS-04) add theirs: nodes and storages under their own names (unique on the site), the
    cluster and its Ceph under ``cluster@<name>`` and ``ceph@<name>``; their guests are not kept (VMIDs repeat
    between clusters)."""
    rows = _platform_samples(snap)
    for name, part in sorted((snap.get("clusters") or {}).items()):
        if isinstance(part, dict) and not part.get("pending"):
            rows += _platform_samples(part, name)
    nr = snap.get("node_reports")
    if isinstance(nr, dict):
        rows += _node_report_samples(nr)
    return rows


def _platform_samples(snap: dict, cluster: str | None = None) -> list[tuple[str, str, str, float]]:
    rows: list[tuple[str, str, str, float]] = []
    ckey, cephkey = ("cluster", "ceph") if cluster is None else (f"cluster@{cluster}", f"ceph@{cluster}")
    cl = snap.get("cluster") or {}
    if cl.get("quorate") is not None:
        rows.append(("cluster", ckey, "quorate", 1.0 if cl["quorate"] else 0.0))
    if known(snap, "nodes"):  # a failed API call is a gap in the history, not «0 узлов в сети»
        rows.append(("cluster", ckey, "nodes_online", float(cl.get("nodes_online") or 0)))
    for n in snap.get("nodes") or []:
        st = n.get("status")
        if st not in ("online", "offline"):
            continue
        rows.append(("node", n["name"], "online", 1.0 if st == "online" else 0.0))
        if st == "online" and n.get("stats", n.get("mem_total", 0) > 0):
            for m in ("cpu_pct", "mem_pct", "rootfs_pct"):
                rows.append(("node", n["name"], m, float(n.get(m) or 0)))
    for s in snap.get("storages") or []:
        st = s.get("status")
        if st == "unknown":
            continue
        rows.append(("storage", s["id"], "available", 1.0 if st == "available" else 0.0))
        if st == "available" and (s.get("total") or 0) > 0:
            rows += [("storage", s["id"], "used_pct", float(s.get("used_pct") or 0)),
                     ("storage", s["id"], "used", float(s.get("used") or 0)),
                     ("storage", s["id"], "total", float(s.get("total") or 0))]
    per_node: dict[str, list[int]] = {}
    for g in snap.get("guests") or []:
        if g.get("template"):
            continue
        running = g.get("status") == "running"
        cnt = per_node.setdefault(g.get("node") or "", [0, 0])
        cnt[0] += 1 if running else 0
        cnt[1] += 1
        if g.get("component") and cluster is None:
            key = str(g["vmid"])
            rows.append(("guest", key, "running", 1.0 if running else 0.0))
            if running:
                rows += [("guest", key, "cpu_pct", float(g.get("cpu_pct") or 0)),
                         ("guest", key, "mem_pct", float(g.get("mem_pct") or 0))]
    for node, (running, total) in sorted(per_node.items()):
        if node:
            rows += [("guests", node, "running", float(running)), ("guests", node, "total", float(total))]
    ceph = snap.get("ceph")
    if ceph:
        level = {"HEALTH_OK": 0.0, "HEALTH_WARN": 1.0}.get(ceph.get("health"), 2.0)
        pgs = ceph.get("pgs_total") or 0
        rows += [("ceph", cephkey, "health", level), ("ceph", cephkey, "used_pct", float(ceph.get("used_pct") or 0)),
                 ("ceph", cephkey, "osd_up", float(ceph.get("osd_up") or 0)),
                 ("ceph", cephkey, "osd_in", float(ceph.get("osd_in") or 0)),
                 ("ceph", cephkey, "pgs_clean_pct", round(100.0 * (ceph.get("pgs_clean") or 0) / pgs, 2) if pgs
                  else 100.0)]
    return rows


def _node_report_samples(nr: dict) -> list[tuple[str, str, str, float]]:
    """Samples of the node reports (fresh reports of readable clusters only): ``san``/``<node>``: ``degraded`` (LUNs
    with degraded paths), ``fc``/``<node>:<host>``: ``online`` (1/0), ``tuning``/``<node>``: ``pending`` (rules),
    ``fabric``/``<node>`` (managed fabric): ``wg_never`` (WireGuard peers without any handshake), ``bgp_down`` (BGP
    sessions not Established or missing; only with BGP data), ``vni_missing`` (VNIs other nodes have; only with EVPN
    data)."""
    rows: list[tuple[str, str, str, float]] = []
    for c in (nr.get("clusters") or {}).values():
        if not isinstance(c, dict) or not c.get("ok"):
            continue
        for node, n in (c.get("nodes") or {}).items():
            s = (n or {}).get("san")
            if isinstance(s, dict) and not s.get("stale"):
                rows.append(("san", node, "degraded", float(len(s.get("degraded") or []))))
                for p in s.get("fc") or []:
                    rows.append(("fc", f"{node}:{p.get('host')}", "online", 1.0 if p.get("online") else 0.0))
            t = (n or {}).get("tuning")
            if isinstance(t, dict) and not t.get("stale"):
                rows.append(("tuning", node, "pending", float(len(t.get("pending") or []))))
            rows += _fabric_samples(node, (n or {}).get("fabric"))
    return rows


def _fabric_samples(node: str, f) -> list[tuple[str, str, str, float]]:
    if not isinstance(f, dict) or f.get("stale") or not f.get("managed"):
        return []
    rows: list[tuple[str, str, str, float]] = []
    wg = f.get("wg")
    if isinstance(wg, dict):
        never = sum(1 for p in wg.get("peers") or [] if p.get("age_s") is None)
        rows.append(("fabric", node, "wg_never", float(never)))
    b = f.get("bgp")
    if isinstance(b, dict) and b.get("available") is True:
        down = sum(1 for p in b.get("peers") or [] if not p.get("established")) + len(b.get("missing") or [])
        rows.append(("fabric", node, "bgp_down", float(down)))
    e = f.get("evpn")
    if isinstance(e, dict) and e.get("available") is True:
        rows.append(("fabric", node, "vni_missing", float(len(e.get("missing") or []))))
    return rows


def _alert(row: sqlite3.Row | None) -> dict | None:
    return {k: row[k] for k in ALERT_FIELDS} if row is not None else None


def downsample(points: list[tuple[int, float]], since: int, until: int, max_points: int) -> list[tuple[int, float]]:
    """Average into at most ``max_points`` equal time buckets."""
    if max_points <= 0 or len(points) <= max_points:
        return points
    width = max(1, math.ceil((until - since + 1) / max_points))
    buckets: dict[int, list[float]] = {}
    for ts, v in points:
        b = buckets.setdefault((ts - since) // width, [0.0, 0.0, 0])  # type: ignore[list-item]
        b[0] += ts
        b[1] += v
        b[2] += 1
    return [(int(b[0] / b[2]), b[1] / b[2]) for _k, b in sorted(buckets.items())]


class Store:
    def __init__(self, path: str | os.PathLike = DEFAULT_DB, *, timeout: float = 15.0):
        self.path = str(path)
        self.timeout = timeout
        Path(self.path).parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        conn = sqlite3.connect(self.path, timeout=timeout)
        try:
            conn.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA)
            conn.commit()
        finally:
            conn.close()
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o640)

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=self.timeout)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={int(self.timeout * 1000)}")
            conn.execute("PRAGMA synchronous=NORMAL")
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _sid(conn: sqlite3.Connection, kind: str, key: str, metric: str, create: bool = False) -> int | None:
        row = conn.execute("SELECT id FROM series WHERE kind=? AND key=? AND metric=?", (kind, key, metric)).fetchone()
        if row is not None:
            return int(row[0])
        if not create:
            return None
        cur = conn.execute("INSERT INTO series (kind, key, metric) VALUES (?, ?, ?)", (kind, key, metric))
        return int(cur.lastrowid or 0)

    # -- snapshot + samples ---------------------------------------------------------------------
    def write_snapshot(self, snap: dict) -> None:
        ts = int(snap.get("ts") or time.time())
        rows = snapshot_samples(snap)
        with self._db() as c:
            c.execute("INSERT OR REPLACE INTO snapshot (id, ts, data) VALUES (1, ?, ?)",
                      (ts, json.dumps(snap, ensure_ascii=False)))
            for kind, key, metric, value in rows:
                sid = self._sid(c, kind, key, metric, create=True)
                c.execute("INSERT OR REPLACE INTO samples (sid, ts, value) VALUES (?, ?, ?)", (sid, ts, float(value)))

    def add_samples(self, rows: list[tuple[int, str, str, str, float]]) -> None:
        """Bulk insert (ts, kind, key, metric, value) — imports and tests."""
        with self._db() as c:
            for ts, kind, key, metric, value in rows:
                sid = self._sid(c, kind, key, metric, create=True)
                c.execute("INSERT OR REPLACE INTO samples (sid, ts, value) VALUES (?, ?, ?)",
                          (sid, int(ts), float(value)))

    def latest(self, now: float | None = None) -> dict | None:
        with self._db() as c:
            row = c.execute("SELECT ts, data FROM snapshot WHERE id = 1").fetchone()
        if row is None:
            return None
        try:
            snap = json.loads(row["data"])
        except json.JSONDecodeError:
            return None
        snap["age_s"] = max(0, int((now if now is not None else time.time()) - int(row["ts"])))
        return snap

    def samples(self, kind: str, key: str, metric: str, since: int,
                until: int | None = None) -> list[tuple[int, float]]:
        """Raw samples, ascending, no downsampling."""
        until = int(until if until is not None else time.time())
        with self._db() as c:
            sid = self._sid(c, kind, key, metric)
            if sid is None:
                return []
            return [(int(r[0]), float(r[1])) for r in c.execute(
                "SELECT ts, value FROM samples WHERE sid=? AND ts>=? AND ts<=? ORDER BY ts", (sid, int(since), until))]

    def series(self, kind: str, key: str, metric: str, since: int, until: int | None = None,
               max_points: int = 300) -> list[tuple[int, float]]:
        """Points in [since, until]: raw samples merged with hourly rollups for ranges older than the raw data,
        averaged into at most ``max_points`` buckets."""
        since = int(since)
        until = int(until if until is not None else time.time())
        if until < since:
            return []
        with self._db() as c:
            sid = self._sid(c, kind, key, metric)
            if sid is None:
                return []
            raw = [(int(r[0]), float(r[1])) for r in c.execute(
                "SELECT ts, value FROM samples WHERE sid=? AND ts>=? AND ts<=? ORDER BY ts", (sid, since, until))]
            first_raw = c.execute("SELECT MIN(ts) FROM samples WHERE sid=?", (sid,)).fetchone()[0]
            limit = int(first_raw) if first_raw is not None else until + 1
            # an hourly bucket is used only when it ends before the raw data starts
            old = [(int(r[0]) + HOUR // 2, float(r[1])) for r in c.execute(
                "SELECT ts, avg FROM rollup WHERE sid=? AND ts>=? AND ts<=? AND ts+? <= ? ORDER BY ts",
                (sid, since - since % HOUR, until, HOUR, limit))]
        pts = [p for p in old if since <= p[0] <= until] + raw
        return downsample(pts, since, until, max_points)

    def keys(self, kind: str) -> list[str]:
        with self._db() as c:
            return [r[0] for r in c.execute("SELECT DISTINCT key FROM series WHERE kind=? ORDER BY key", (kind,))]

    def all_series(self) -> list[tuple[str, str, str]]:
        """Every (kind, key, metric) the store keeps — what the diagnostics bundle writes out (docs/STAGE18.md §6.2)."""
        with self._db() as c:
            return [(r[0], r[1], r[2])
                    for r in c.execute("SELECT kind, key, metric FROM series ORDER BY kind, key, metric")]

    # -- rollup + retention -----------------------------------------------------------------------
    def rollup(self, now: float) -> int:
        """Aggregate complete hours of raw samples into ``rollup``; returns the number of buckets written."""
        end = int(now) // HOUR * HOUR
        with self._db() as c:
            row = c.execute("SELECT v FROM meta WHERE k='rollup_until'").fetchone()
            start = int(row[0]) if row else None
            if start is None:
                first = c.execute("SELECT MIN(ts) FROM samples").fetchone()[0]
                if first is None:
                    return 0
                start = int(first) // HOUR * HOUR
            if start >= end:
                return 0
            cur = c.execute(
                "INSERT OR REPLACE INTO rollup (sid, ts, avg, min, max, n) "
                "SELECT sid, (ts / 3600) * 3600 AS h, AVG(value), MIN(value), MAX(value), COUNT(*) FROM samples "
                "WHERE sid IN (SELECT id FROM series) AND ts >= ? AND ts < ? GROUP BY sid, h", (start, end))
            c.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('rollup_until', ?)", (str(end),))
            return max(0, cur.rowcount)

    def prune(self, now: float, raw_days: int, rollup_days: int) -> dict:
        """Roll up, then delete raw samples older than ``raw_days`` and everything else older than
        ``rollup_days`` (firing alerts are kept)."""
        rolled = self.rollup(now)
        raw_cut = int(now - raw_days * 86400)
        old_cut = int(now - rollup_days * 86400)
        out = {"rolled_up": rolled, "samples": 0, "rollup": 0, "check_runs": 0, "alerts": 0, "series": 0}
        with self._db() as c:
            sids = [r[0] for r in c.execute("SELECT id FROM series")]
            for sid in sids:
                out["samples"] += c.execute("DELETE FROM samples WHERE sid=? AND ts<?", (sid, raw_cut)).rowcount
                out["rollup"] += c.execute("DELETE FROM rollup WHERE sid=? AND ts<?", (sid, old_cut)).rowcount
            out["check_runs"] = c.execute("DELETE FROM check_runs WHERE ts<?", (old_cut,)).rowcount
            out["alerts"] = c.execute("DELETE FROM alerts WHERE state='resolved' AND resolved_ts<?",
                                      (old_cut,)).rowcount
            out["series"] = c.execute(
                "DELETE FROM series WHERE NOT EXISTS (SELECT 1 FROM samples s WHERE s.sid=series.id) "
                "AND NOT EXISTS (SELECT 1 FROM rollup r WHERE r.sid=series.id)").rowcount
        with contextlib.suppress(sqlite3.Error):
            conn = sqlite3.connect(self.path, timeout=self.timeout)
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()
        return out

    # -- periodic checks ---------------------------------------------------------------------------
    def record_checks(self, ts: float, component: str, checks: list[dict], run_id: str | None = None) -> None:
        t = {"passed": 0, "failed": 0, "skipped": 0}
        for ch in checks:
            st = ch.get("status", "failed")
            t[st if st in t else "failed"] += 1
        failed_ids = [str(ch.get("id")) for ch in checks if ch.get("status", "failed") not in ("passed", "skipped")]
        with self._db() as c:
            c.execute("INSERT INTO check_runs (ts, component, run_id, total, passed, failed, skipped, failed_ids, "
                      "checks) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                      (int(ts), component, run_id, len(checks), t["passed"], t["failed"], t["skipped"],
                       json.dumps(failed_ids), json.dumps(checks, ensure_ascii=False)))

    def last_checks(self) -> dict[str, dict]:
        with self._db() as c:
            rows = c.execute(
                "SELECT r.* FROM check_runs r JOIN (SELECT component, MAX(ts) AS mts FROM check_runs "
                "GROUP BY component) m ON r.component = m.component AND r.ts = m.mts ORDER BY r.id").fetchall()
        out: dict[str, dict] = {}
        for r in rows:  # ties on ts: the row inserted last wins
            out[r["component"]] = {"ts": r["ts"], "checks": json.loads(r["checks"]), "total": r["total"],
                                   "passed": r["passed"], "failed": r["failed"], "skipped": r["skipped"],
                                   "failed_ids": json.loads(r["failed_ids"]), "run_id": r["run_id"]}
        return out

    def check_history(self, component: str | None = None, since: int = 0, until: int | None = None) -> list[dict]:
        until = int(until if until is not None else NO_END)
        q = ("SELECT ts, component, run_id, total, passed, failed, skipped, failed_ids FROM check_runs "
             "WHERE ts>=? AND ts<=?")
        args: list[Any] = [int(since), until]
        if component:
            q += " AND component=?"
            args.append(component)
        with self._db() as c:
            rows = c.execute(q + " ORDER BY ts DESC, id DESC", args).fetchall()
        return [{"ts": r["ts"], "component": r["component"], "total": r["total"], "failed": r["failed"],
                 "passed": r["passed"], "skipped": r["skipped"], "failed_ids": json.loads(r["failed_ids"]),
                 "run_id": r["run_id"]} for r in rows]

    def availability(self, component: str, since: int, until: int | None = None) -> float | None:
        """Share (%) of periodic check runs without failures; None when there were no runs."""
        until = int(until if until is not None else NO_END)
        with self._db() as c:
            row = c.execute("SELECT COUNT(*), SUM(CASE WHEN failed = 0 THEN 1 ELSE 0 END) FROM check_runs "
                            "WHERE component=? AND ts>=? AND ts<=?", (component, int(since), until)).fetchone()
        total, ok = int(row[0] or 0), int(row[1] or 0)
        return round(100.0 * ok / total, 2) if total else None

    # -- alerts --------------------------------------------------------------------------------------
    def alerts_active(self) -> list[dict]:
        with self._db() as c:
            rows = c.execute("SELECT * FROM alerts WHERE state='firing' ORDER BY "
                             "CASE severity WHEN 'critical' THEN 0 ELSE 1 END, first_ts DESC, id DESC").fetchall()
        return [_alert(r) for r in rows]  # type: ignore[misc]

    def alerts_history(self, since: int = 0, until: int | None = None, limit: int = 500) -> list[dict]:
        """Alerts that were active at any moment of [since, until] (None — no upper bound), newest first."""
        until = int(until if until is not None else NO_END)
        with self._db() as c:
            rows = c.execute("SELECT * FROM alerts WHERE first_ts<=? AND (resolved_ts IS NULL OR resolved_ts>=?) "
                             "ORDER BY first_ts DESC, id DESC LIMIT ?", (until, int(since), int(limit))).fetchall()
        return [_alert(r) for r in rows]  # type: ignore[misc]

    def alerts_changed(self, after_id: int, since_ts: int, limit: int = 1000) -> list[dict]:
        """1.24.0, the events of the integration API: the alerts opened after ``after_id`` and those resolved or
        acknowledged at ``since_ts`` or later, by id."""
        with self._db() as c:
            rows = c.execute("SELECT * FROM alerts WHERE id>? OR resolved_ts>=? OR acked_ts>=? ORDER BY id LIMIT ?",
                             (int(after_id), int(since_ts), int(since_ts), int(limit))).fetchall()
        return [_alert(r) for r in rows]  # type: ignore[misc]

    def alert_last_id(self) -> int:
        with self._db() as c:
            row = c.execute("SELECT MAX(id) FROM alerts").fetchone()
        return int(row[0] or 0)

    def alert(self, alert_id: int | str) -> dict | None:
        try:
            aid = int(alert_id)
        except (TypeError, ValueError):
            return None
        with self._db() as c:
            return _alert(c.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone())

    def alert_ack(self, alert_id: int | str, user: str, comment: str = "", now: float | None = None) -> bool:
        """Acknowledge a firing alert (stops reminders until it escalates). False if absent or resolved."""
        try:
            aid = int(alert_id)
        except (TypeError, ValueError):
            return False
        with self._db() as c:
            cur = c.execute("UPDATE alerts SET acked_by=?, acked_ts=?, ack_comment=? WHERE id=? AND state='firing'",
                            (str(user)[:200], int(now if now is not None else time.time()), str(comment or "")[:1000],
                             aid))
            return cur.rowcount == 1

    # used by alerts.evaluate / the monitor service
    def alerts_firing(self) -> dict[tuple[str, str], dict]:
        return {(a["rule"], a["key"]): a for a in self.alerts_active()}

    def alert_open(self, rule: str, key: str, severity: str, title: str, message: str, ts: float) -> dict:
        with self._db() as c:
            cur = c.execute("INSERT INTO alerts (rule, key, severity, state, title, message, first_ts, last_ts) "
                            "VALUES (?, ?, ?, 'firing', ?, ?, ?, ?)", (rule, key, severity, title, message, int(ts),
                                                                      int(ts)))
            return _alert(c.execute("SELECT * FROM alerts WHERE id=?", (cur.lastrowid,)).fetchone())  # type: ignore

    def alert_update(self, alert_id: int, **fields: Any) -> dict | None:
        cols = [k for k in ALERT_FIELDS if k != "id"]
        with self._db() as c:
            row = _alert(c.execute("SELECT * FROM alerts WHERE id=?", (int(alert_id),)).fetchone())
            if row is None:
                return None
            row.update({k: v for k, v in fields.items() if k in cols})
            c.execute("UPDATE alerts SET rule=?, key=?, severity=?, state=?, title=?, message=?, first_ts=?, "
                      "last_ts=?, resolved_ts=?, acked_by=?, acked_ts=?, ack_comment=?, notified_ts=? WHERE id=?",
                      (*[row[k] for k in cols], int(alert_id)))
            return row

    def alert_resolve(self, alert_id: int, ts: float) -> dict | None:
        return self.alert_update(alert_id, state="resolved", resolved_ts=int(ts), last_ts=int(ts))

    def alerts_mark_notified(self, ids: list[int], ts: float) -> None:
        with self._db() as c:
            c.executemany("UPDATE alerts SET notified_ts=? WHERE id=?", [(int(ts), int(i)) for i in ids])

    # -- misc ----------------------------------------------------------------------------------------
    def info(self) -> dict:
        with self._db() as c:
            out = {
                "path": self.path,
                "series": c.execute("SELECT COUNT(*) FROM series").fetchone()[0],
                "samples": c.execute("SELECT COUNT(*) FROM samples").fetchone()[0],
                "rollup": c.execute("SELECT COUNT(*) FROM rollup").fetchone()[0],
                "check_runs": c.execute("SELECT COUNT(*) FROM check_runs").fetchone()[0],
                "alerts_firing": c.execute("SELECT COUNT(*) FROM alerts WHERE state='firing'").fetchone()[0],
                "alerts_total": c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
            }
        try:
            out["size_bytes"] = sum(os.path.getsize(p) for p in (self.path, self.path + "-wal") if os.path.exists(p))
        except OSError:
            out["size_bytes"] = None
        return out
