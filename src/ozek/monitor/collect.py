# SPDX-License-Identifier: BUSL-1.1
"""Snapshot of the platform from stable interfaces only: the API of EVI (``/cluster/resources``,
``/cluster/status``), ``pvesh … --output-format json`` when the API cannot be used, and ``ceph -f json``.

``collect()`` never raises: a failing source adds a (Russian) message to ``errors`` and the rest of the
snapshot is still filled. Commands are argv lists (no shell) with timeouts.

The two calls of the cluster (1.13.3):

* **Through the API** of the controller's cluster (``api``: the service token of the console, the cluster CA) — the
  web service of EVI is running anyway; ``pvesh`` starts a Perl interpreter and loads the whole API for every call:
  0.9 s of a processor each time on hardware (twice a minute, on every controller), tens of seconds on a slow node.
  Without a token or CA, with the service refused, a rejected token, a TLS or HTTP error, the call is made with
  ``pvesh`` and the API is tried again after ``API_RETRY``. A call the API did not answer in ``API_TIMEOUT`` is made
  with ``pvesh`` too, and ``pvesh`` tells why: answered sooner than the API was waited for — the web service is
  stuck (its workers held by other requests), not the node: ``pvesh`` until ``API_RETRY``; slower than that — the
  node is overloaded, and the next call tries the API again (it costs the node 45 times less).
* **A passing failure** of the service behind the proxy (1.13.4; 502/503/504/595/596 — the system test of 1.13.3:
  pvedaemon restarted by a step of the deployment, the API put aside for 10 min, ``pvesh`` at a load of 12 took
  longer than 3 min): the API is asked again after ``API_AGAIN``; failing again — ``pvesh`` for this call only, the
  next call asks the API first. 1.14.0: the connection refused or broken off (the web service itself restarting —
  the system test of 1.13.4 found it put the API aside) is a passing failure too; a passing failure repeated
  ``PASSING_MAX`` times in a row is not passing: the API is put aside (a stopped service would cost every call
  ``API_AGAIN``).
* **A call outlives the cycle.** The cycle waits for it as long as the node takes (learnt per call, below); a call
  still running after that goes on in a thread of its own, and its answer serves the next snapshot (if the call
  began less than ``LATE_MAX`` ago). Before 1.13.3 such a call was killed: on the emulated node of the system test,
  loaded by the deployment, ``pvesh`` took longer than 150 s, and the monitor stayed without data for cycle after
  cycle — an alert came a quarter of an hour late.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import threading
import time
from collections.abc import Callable
from typing import Any

from ..pve.api import RETRY_STATUS, PveConfigError

log = logging.getLogger("ozek.monitor")

Run = Callable[[list[str], float], tuple[int, str, str]]
Api = Callable[[str], Any]           # GET a path of the API of the controller's cluster → its data; raises on failure

PVESH_TIMEOUT = 30.0
PVESH_TIMEOUT_MAX = 150.0
# The time a cycle waits for a call, per call, learnt from the node: the first try waits PVESH_TIMEOUT, a call that
# ran out of it gets twice as long on the next pass (up to PVESH_TIMEOUT_MAX), a call that answered gets three times
# what it took (not below PVESH_TIMEOUT). Before 1.13 an overloaded node (pvesh answering in 25–46 s — the system test
# on an emulated node) left the monitor without data: no thresholds checked, no alert — just when they mattered.
_TIMEOUTS: dict[str, float] = {}
CALL_MAX = 600.0      # the longest a call may run at all: pvesh is killed after it
LATE_MAX = 600.0      # the answer of a call that began longer ago than this is not used
# How long the API client waits for an answer (the monitor's client does not retry). The API is on the loopback of
# the node: 0.02 s of a processor per call, a few seconds where pvesh took 150 (the system test of 1.13.2).
API_TIMEOUT = 60.0
API_RETRY = 600.0     # after the API could not be used, pvesh for this long
API_AGAIN = 10.0      # a passing failure (RETRY_STATUS: a restart of the service behind the proxy): the API again after
PASSING_MAX = 6       # passing failures in a row (three cycles of both calls) — not passing: the API put aside
_CALLS: dict[str, _Call] = {}                      # per call: the one in flight, or answered and not yet used
_API: dict[str, Any] = {"retry_at": 0.0, "reason": "", "passing": 0}
_API_LOCK = threading.Lock()                       # both calls may find the API unusable at once
_LOGGED: set[str] = set()   # the reasons logged since the API last answered (the two calls name their own paths)


def restore_timeouts(saved: dict) -> None:
    """The times learnt before a restart (the state file of the monitor), within PVESH_TIMEOUT…PVESH_TIMEOUT_MAX."""
    for label, v in saved.items():
        try:
            _TIMEOUTS[str(label)] = min(PVESH_TIMEOUT_MAX, max(PVESH_TIMEOUT, float(v)))
        except (TypeError, ValueError):
            continue


CEPH_TIMEOUT = 20.0
CEPH_CONF = "/etc/pve/ceph.conf"
# PVE guest tag → Tulpar component (the resolver writes component.replace("_", "-"); DevOps guests use "k8s")
TAG_COMPONENT = {"powerdns": "powerdns", "samba-ad": "samba_ad", "samba_ad": "samba_ad", "lb": "lb", "pbs": "pbs",
                 "k8s": "devops", "devops": "devops"}
HEALTH_LEVEL = {"HEALTH_OK": 0, "HEALTH_WARN": 1, "HEALTH_ERR": 2}


def default_run(argv: list[str], timeout: float) -> tuple[int, str, str]:
    """subprocess without a shell; never raises."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False,
                           env=dict(os.environ, LC_ALL="C.UTF-8"))
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"превышено время ожидания ({timeout:.0f} с)"
    except FileNotFoundError:
        return 127, "", f"команда не найдена: {argv[0]}"
    except OSError as exc:
        return 126, "", str(exc)


def _stderr_hint(stderr: str) -> str:
    lines = [ln.strip() for ln in (stderr or "").splitlines()
             if ln.strip() and not ln.startswith("Unable to open syslog")]
    return (lines[-1] if lines else "")[:300]


def _json(run: Run, argv: list[str], timeout: float, label: str, errors: list[str]) -> Any:
    try:
        rc, out, err = run(argv, timeout)
    except Exception as exc:  # noqa: BLE001 - an injected runner must not break the snapshot
        errors.append(f"{label}: {exc}")
        return None
    if rc != 0:
        hint = _stderr_hint(err)
        errors.append(f"{label}: код {rc}" + (f": {hint}" if hint else ""))
        return None
    try:
        return json.loads(out or "null")
    except json.JSONDecodeError:
        errors.append(f"{label}: ответ не в формате JSON")
        return None


class _Call:
    """One call of the cluster in a thread of its own (it outlives the cycle that started it)."""

    def __init__(self, fn: Callable[[], tuple[str, Any, str | None]]):
        self.started = time.monotonic()
        self.finished = 0.0
        self.done = threading.Event()
        self.result: tuple[str, Any, str | None] = ("", None, "нет ответа")
        threading.Thread(target=self._run, args=(fn,), name="ozek-collect", daemon=True).start()

    def _run(self, fn: Callable[[], tuple[str, Any, str | None]]) -> None:
        try:
            self.result = fn()
        except Exception as exc:  # noqa: BLE001 - a call never takes the monitor down
            self.result = ("", None, f"{type(exc).__name__}: {exc}")
        self.finished = time.monotonic()
        self.done.set()


def _api_unusable(reason: str) -> None:
    with _API_LOCK:
        _put_aside(reason)


def _put_aside(reason: str) -> None:
    """The API not asked for API_RETRY (under _API_LOCK)."""
    _API["retry_at"] = time.monotonic() + API_RETRY
    _API["passing"] = 0
    if reason not in _LOGGED:
        _LOGGED.add(reason)
        log.warning("API EVI для мониторинга недоступен (%s): данные через командную строку EVI, следующая "
                    "попытка через %.0f с", reason, API_RETRY)
    _API["reason"] = reason


def _api_passing(reason: str) -> None:
    """pvesh for this call only (a passing failure): the reason shown and logged once, the API not put aside —
    unless it failed so PASSING_MAX times in a row (a service stopped, not restarting)."""
    with _API_LOCK:
        _API["passing"] = _API.get("passing", 0) + 1
        if _API["passing"] >= PASSING_MAX:
            _put_aside(f"{reason} (сбой повторился {_API['passing']} раз подряд)")
            return
        if reason not in _LOGGED:
            _LOGGED.add(reason)
            log.warning("API EVI для мониторинга: временный сбой (%s): данные этого запроса через командную "
                        "строку EVI", reason)
        _API["reason"] = reason


def _api_unbuilt(reason: str) -> None:
    """pvesh for this call: the client could not be built — no service token or no CA of the cluster on the
    controller (1.21.4). The API is not put aside: the deployment writes them in a moment (the monitor's service runs
    before the first one), and reading them again next call costs a file. The reason shown and logged once."""
    with _API_LOCK:
        if reason not in _LOGGED:
            _LOGGED.add(reason)
            log.warning("API EVI для мониторинга не подключён (%s): данные через командную строку EVI, следующий "
                        "цикл проверит снова", reason)
        _API["reason"] = reason


def _api_answered() -> None:
    with _API_LOCK:
        _API["reason"] = ""
        _API["passing"] = 0
        _LOGGED.clear()


def _fetch(path: str, argv: list[str], run: Run, api: Api | None) -> tuple[str, Any, str | None]:
    """The answer of one call: (transport, data, None) or (transport, None, Russian error). Never raises."""
    t0 = time.monotonic()
    slow = ""                 # the API did not answer in API_TIMEOUT: pvesh tells whether the node or the service
    if api is not None and t0 >= _API["retry_at"]:
        for again in (False, True):
            try:
                data = api(path)
                _api_answered()
                return "api", data, None
            except Exception as exc:  # noqa: BLE001 - any failure of the API: pvesh
                reason = str(exc) or type(exc).__name__
                if getattr(exc, "timed_out", False):
                    slow = reason
                elif getattr(exc, "status", None) in RETRY_STATUS or getattr(exc, "dropped", False):
                    if not again:
                        time.sleep(API_AGAIN)      # the service (or the one behind the proxy) is restarting: seconds
                        continue
                    _api_passing(reason)
                elif isinstance(exc, PveConfigError):
                    _api_unbuilt(reason)
                else:
                    _api_unusable(reason)
            break
    both = f"{slow}; pvesh: " if slow else ""
    t1 = time.monotonic()
    try:
        rc, out, err = run(argv, max(1.0, CALL_MAX - (t1 - t0)))
    except Exception as exc:  # noqa: BLE001 - an injected runner must not break the snapshot
        return "pvesh", None, both + str(exc)
    if rc != 0:
        hint = _stderr_hint(err)
        return "pvesh", None, both + f"код {rc}" + (f": {hint}" if hint else "")
    try:
        data = json.loads(out or "null")
    except json.JSONDecodeError:
        return "pvesh", None, both + "ответ не в формате JSON"
    took = time.monotonic() - t1
    if slow and took < API_TIMEOUT:
        _api_unusable(slow)   # pvesh answered sooner than the API was waited for: the service is stuck, not the node
    elif slow:                # the node is overloaded: the API again next call; the snapshot says why it came so
        _API["reason"] = f"{slow}; командная строка EVI ответила за {took:.0f} с — узел перегружен"
    return "pvesh", data, None


def _start(label: str, path: str, argv: list[str], run: Run, api: Api | None, t0: float) -> _Call:
    """The call in flight for ``label`` (started by an earlier cycle, its answer not yet used), or a new one."""
    call = _CALLS.get(label)
    if call is not None and t0 - call.started > LATE_MAX:
        call = None       # began too long ago: its answer would be too old (the thread finishes on its own)
    if call is None:
        call = _CALLS[label] = _Call(lambda: _fetch(path, argv, run, api))
    return call


def _await(label: str, call: _Call, t0: float, errors: list[str], sources: dict, key: str) -> Any:
    """The data of a call, waiting for it up to the time learnt for ``label`` (counted from the call's start)."""
    wait = _TIMEOUTS.get(label, PVESH_TIMEOUT)
    left = wait - (time.monotonic() - call.started)   # a call of an earlier cycle has had part of its time already
    if not call.done.is_set() and left > 0:
        call.done.wait(left)
    if not call.done.is_set():
        _TIMEOUTS[label] = min(PVESH_TIMEOUT_MAX, wait * 2)
        errors.append(f"{label}: нет ответа за {time.monotonic() - call.started:.0f} с — запрос продолжается, его "
                      f"ответ войдёт в следующий снимок")
        return None
    if _CALLS.get(label) is call:
        del _CALLS[label]  # used: the next cycle asks again
    _TIMEOUTS[label] = min(PVESH_TIMEOUT_MAX, max(PVESH_TIMEOUT, (call.finished - call.started) * 3))
    via, data, err = call.result
    if via:
        sources.setdefault("via", {})[key] = via
    if call.finished < t0:                    # answered after the cycle that started it gave up on it
        sources.setdefault("late", {})[key] = round(time.monotonic() - call.finished)
    if err is not None:
        errors.append(f"{label}: {err}")
        return None
    return data


def _f(v: Any) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _i(v: Any) -> int:
    try:
        return int(float(v or 0))
    except (TypeError, ValueError):
        return 0


def _pct(used: float, total: float) -> float:
    return round(100.0 * used / total, 2) if total > 0 else 0.0


def parse_tags(raw: Any) -> list[str]:
    if isinstance(raw, list):
        items = raw
    else:
        items = str(raw or "").replace(",", ";").replace(" ", ";").split(";")
    return sorted({t.strip() for t in items if t and t.strip()})


def component_of(tags: list[str]) -> str | None:
    if "tulpar" not in tags:
        return None
    for t in tags:
        if t in TAG_COMPONENT:
            return TAG_COMPONENT[t]
    return None


def _clean_pgs(pgmap: dict) -> int:
    n = 0
    for st in pgmap.get("pgs_by_state") or []:
        parts = set(str(st.get("state_name", "")).split("+"))
        if {"active", "clean"} <= parts:
            n += _i(st.get("count"))
    return n


def parse_ceph(status: dict, df: dict | None, mon_dump: dict | None = None) -> dict:
    health = status.get("health") or {}
    hstatus = health.get("status") or health.get("overall_status") or "HEALTH_ERR"
    if hstatus not in HEALTH_LEVEL:
        hstatus = "HEALTH_ERR"
    checks = []
    for code, c in sorted((health.get("checks") or {}).items()):
        summary = c.get("summary")
        msg = summary.get("message") if isinstance(summary, dict) else str(summary or "")
        checks.append({"code": code, "severity": c.get("severity", "HEALTH_WARN"), "summary": msg or code,
                       "muted": bool(c.get("muted"))})
    osd = status.get("osdmap") or {}
    osd = osd.get("osdmap", osd)  # pre-Pacific nesting
    pg = status.get("pgmap") or {}
    quorum = [str(x) for x in status.get("quorum_names") or []]
    monmap = status.get("monmap") or {}
    if monmap.get("mons"):
        mons = [str(m.get("name")) for m in monmap["mons"]]
    elif mon_dump and mon_dump.get("mons"):
        mons = [str(m.get("name")) for m in mon_dump["mons"]]
    else:
        mons = list(quorum)
    stats = (df or {}).get("stats") or {}
    total = _i(stats.get("total_bytes")) or _i(pg.get("bytes_total"))
    used = _i(stats.get("total_used_raw_bytes")) or _i(stats.get("total_used_bytes")) or _i(pg.get("bytes_used"))
    return {"health": hstatus, "checks": checks,
            "osd_total": _i(osd.get("num_osds")), "osd_up": _i(osd.get("num_up_osds")),
            "osd_in": _i(osd.get("num_in_osds")),
            "pgs_total": _i(pg.get("num_pgs")), "pgs_clean": _clean_pgs(pg),
            "used": used, "total": total, "used_pct": _pct(used, total),
            "mons": sorted(mons), "quorum": sorted(quorum)}


def collect(run: Run | None = None, now: float | None = None, ceph_enabled: bool | None = None,
            api: Api | None = None) -> dict:
    """One snapshot of the cluster (see docs/OZEK.md for the shape). Never raises. ``api`` — GET on the API
    of the controller's cluster (None: pvesh only)."""
    run = run or default_run
    errors: list[str] = []
    snap: dict[str, Any] = {
        "ts": int(now if now is not None else time.time()),
        "cluster": {"name": None, "quorate": None, "nodes_total": 0, "nodes_online": 0},
        "nodes": [], "storages": [], "guests": [], "ceph": None, "errors": errors,
        "sources": {"resources": "ok", "status": "ok", "ceph": "off"},
    }
    try:
        _fill(snap, run, ceph_enabled, errors, api)
    except Exception as exc:  # noqa: BLE001 - malformed data must not break the monitor loop
        errors.append(f"разбор данных: {type(exc).__name__}: {exc}")
    if api is not None and _API["reason"]:
        snap["sources"]["api"] = _API["reason"]   # why the snapshot came through pvesh
    return snap


def known(snap: dict | None, what: str) -> bool:
    """Does the snapshot carry real data on `what`: "nodes" (from /cluster/resources or /cluster/status),
    "resources" (storages and guests — /cluster/resources only) or "ceph"? A failed call leaves empty lists and
    zero counts behind, which must read as «нет данных», not as «0 из 0 узлов в сети». Snapshots without
    "sources" (older versions) count as collected."""
    if not snap:
        return False
    src = snap.get("sources") or {}
    resources = src.get("resources", "ok") != "error"
    if what == "nodes":
        return resources or src.get("status", "ok") != "error"
    if what == "ceph":
        return src.get("ceph", "ok") != "error"
    return resources


RESOURCES, STATUS = "API EVI, ресурсы кластера", "API EVI, состояние кластера"


def _fill(snap: dict, run: Run, ceph_enabled: bool | None, errors: list[str], api: Api | None = None) -> None:
    # both calls at once: on a slow node the snapshot takes the longer of them, not their sum
    t0 = time.monotonic()
    cr = _start(RESOURCES, "/cluster/resources", ["pvesh", "get", "/cluster/resources", "--output-format", "json"],
                run, api, t0)
    cs = _start(STATUS, "/cluster/status", ["pvesh", "get", "/cluster/status", "--output-format", "json"], run, api,
                t0)
    err_r: list[str] = []
    err_s: list[str] = []
    resources = _await(RESOURCES, cr, t0, err_r, snap["sources"], "resources")
    status = _await(STATUS, cs, t0, err_s, snap["sources"], "status")
    errors += err_r
    if not isinstance(resources, list):
        snap["sources"]["resources"] = "error"
        if resources is not None:
            errors.append("API EVI, ресурсы кластера: неожиданный формат ответа")
        resources = []
    errors += err_s
    if not isinstance(status, list):
        snap["sources"]["status"] = "error"
        if status is not None:
            errors.append("API EVI, состояние кластера: неожиданный формат ответа")
        status = []
    _parse(snap, resources, status)

    if ceph_enabled is None:
        ceph_enabled = os.path.exists(CEPH_CONF)
    if ceph_enabled:
        snap["sources"]["ceph"] = "ok"
        base = ["ceph", "--connect-timeout", "10"]
        st = _json(run, base + ["status", "-f", "json"], CEPH_TIMEOUT, "ceph status", errors)
        if not isinstance(st, dict):
            snap["sources"]["ceph"] = "error"
            return
        df = _json(run, base + ["df", "-f", "json"], CEPH_TIMEOUT, "ceph df", errors)
        mon_dump = None
        monmap = st.get("monmap") or {}
        if not monmap.get("mons") and _i(monmap.get("num_mons")) > len(st.get("quorum_names") or []):
            mon_dump = _json(run, base + ["mon", "dump", "-f", "json"], CEPH_TIMEOUT, "ceph mon dump", errors)
        snap["ceph"] = parse_ceph(st, df if isinstance(df, dict) else None,
                                  mon_dump if isinstance(mon_dump, dict) else None)


def _parse(snap: dict, resources: list, status: list) -> None:
    """The cluster, nodes, storages and guests of a snapshot from ``/cluster/resources`` and ``/cluster/status``."""
    members: dict[str, bool] = {}
    for item in status:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "cluster":
            snap["cluster"]["name"] = item.get("name")
            snap["cluster"]["quorate"] = bool(_i(item.get("quorate")))
        elif item.get("type") == "node" and item.get("name"):
            members[str(item["name"])] = bool(_i(item.get("online")))

    raw_node_status: dict[str, str] = {}
    nodes: dict[str, dict] = {}
    for r in resources:
        if not isinstance(r, dict) or r.get("type") != "node" or not r.get("node"):
            continue
        name = str(r["node"])
        st = str(r.get("status") or "unknown")
        raw_node_status[name] = st
        if members.get(name) is False:
            st = "offline"
        elif st not in ("online", "offline"):
            st = "online" if members.get(name) else "unknown"
        mem, maxmem = _f(r.get("mem")), _f(r.get("maxmem"))
        disk, maxdisk = _f(r.get("disk")), _f(r.get("maxdisk"))
        nodes[name] = {"name": name, "status": st, "cpu_pct": round(_f(r.get("cpu")) * 100, 2),
                       "mem_used": int(mem), "mem_total": int(maxmem), "mem_pct": _pct(mem, maxmem),
                       "rootfs_used": int(disk), "rootfs_total": int(maxdisk), "rootfs_pct": _pct(disk, maxdisk),
                       "uptime": _i(r.get("uptime")), "maxcpu": _i(r.get("maxcpu")),
                       "stats": raw_node_status[name] == "online" and maxmem > 0}
    for name, online in members.items():  # member without a resources entry (should not happen)
        if name not in nodes:
            nodes[name] = {"name": name, "status": "online" if online else "offline", "cpu_pct": 0.0,
                           "mem_used": 0, "mem_total": 0, "mem_pct": 0.0, "rootfs_used": 0, "rootfs_total": 0,
                           "rootfs_pct": 0.0, "uptime": 0, "maxcpu": 0, "stats": False}
    snap["nodes"] = [nodes[k] for k in sorted(nodes)]
    snap["cluster"]["nodes_total"] = len(nodes)
    snap["cluster"]["nodes_online"] = sum(1 for n in nodes.values() if n["status"] == "online")

    for r in resources:
        if not isinstance(r, dict):
            continue
        t = r.get("type")
        if t == "storage" and r.get("storage") and r.get("node"):
            node = str(r["node"])
            used, total = _f(r.get("disk")), _f(r.get("maxdisk"))
            st = str(r.get("status") or "unknown")
            if st != "available":
                # the node reports statistics but not this storage → it is not active there
                st = "unavailable" if raw_node_status.get(node) == "online" else "unknown"
            snap["storages"].append({
                "id": f"{r['storage']}@{node}", "storage": str(r["storage"]), "node": node,
                "type": str(r.get("plugintype") or ""), "shared": bool(_i(r.get("shared"))), "status": st,
                "used": int(used), "total": int(total), "used_pct": _pct(used, total),
                "content": sorted(c for c in str(r.get("content") or "").split(",") if c)})
        elif t in ("qemu", "lxc") and r.get("vmid") is not None:
            tags = parse_tags(r.get("tags"))
            mem, maxmem = _f(r.get("mem")), _f(r.get("maxmem"))
            snap["guests"].append({
                "vmid": _i(r.get("vmid")), "name": str(r.get("name") or ""), "node": str(r.get("node") or ""),
                "type": t, "status": str(r.get("status") or "unknown"),
                "cpu_pct": round(_f(r.get("cpu")) * 100, 2), "mem_used": int(mem), "mem_total": int(maxmem),
                "mem_pct": _pct(mem, maxmem), "tags": tags, "template": bool(_i(r.get("template"))),
                "component": component_of(tags), "disabled": "tulpar-disabled" in tags})
    snap["storages"].sort(key=lambda s: s["id"])
    snap["guests"].sort(key=lambda g: g["vmid"])


REMOTE_TIMEOUT = 20.0   # a call to the API of another cluster of the site (no retries; over the network, not loopback)


def collect_cluster(get: Api, *, ceph: bool, now: float | None = None) -> dict:
    """OPS-04 (the audit of 1.18.0): one snapshot of another cluster of the site, through its own API only — never
    pvesh (it answers for the controller's cluster) nor the local ``ceph`` (the controller's Ceph): the state of its
    Ceph is ``GET /cluster/ceph/status``. The shape of ``collect()``'s cluster, nodes, storages, guests, ceph,
    sources and errors. Never raises."""
    errors: list[str] = []
    snap: dict[str, Any] = {
        "ts": int(now if now is not None else time.time()),
        "cluster": {"name": None, "quorate": None, "nodes_total": 0, "nodes_online": 0},
        "nodes": [], "storages": [], "guests": [], "ceph": None, "errors": errors,
        "sources": {"resources": "ok", "status": "ok", "ceph": "ok" if ceph else "off"},
    }

    def call(path: str, label: str, source: str) -> Any:
        try:
            data = get(path)
        except Exception as exc:  # noqa: BLE001 - one source missing, the rest of the snapshot still filled
            errors.append(f"{label}: {str(exc)[:300] or type(exc).__name__}")
            snap["sources"][source] = "error"
            return None
        return data

    resources = call("/cluster/resources", RESOURCES, "resources")
    status = call("/cluster/status", STATUS, "status")
    for data, source, label in ((resources, "resources", RESOURCES), (status, "status", STATUS)):
        if data is not None and not isinstance(data, list):
            errors.append(f"{label}: неожиданный формат ответа")
            snap["sources"][source] = "error"
    try:
        _parse(snap, resources if isinstance(resources, list) else [], status if isinstance(status, list) else [])
    except Exception as exc:  # noqa: BLE001 - malformed data must not break the monitor loop
        errors.append(f"разбор данных: {type(exc).__name__}: {exc}")
    if ceph:
        st = call("/cluster/ceph/status", "API EVI, состояние Ceph", "ceph")
        if isinstance(st, dict):
            try:
                snap["ceph"] = parse_ceph(st, None)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"разбор состояния Ceph: {type(exc).__name__}: {exc}")
                snap["sources"]["ceph"] = "error"
        elif st is not None:
            errors.append("API EVI, состояние Ceph: неожиданный формат ответа")
            snap["sources"]["ceph"] = "error"
    return snap
