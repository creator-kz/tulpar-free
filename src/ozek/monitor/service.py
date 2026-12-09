# SPDX-License-Identifier: BUSL-1.1
"""ozek-monitor: one cycle = collect (+ node reports) → store → alerts → notify → periodic checks → availability
groups → reports → prune.

Every dependency is injectable (collector, checker, notifier, reporter, clock, component states, busy-job
lookup) so ``tick()`` is unit-testable; ``tick()`` never raises — errors are logged and returned.
"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import secrets
import signal
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tulpar import ext

from .. import settings as settings_mod
from . import alerts as alerts_mod
from . import collect as collect_mod
from . import notify as notify_mod
from .store import DEFAULT_DB, Store

log = logging.getLogger("ozek.monitor")


def _need(name: str) -> Any:
    """A closed module this step needs (docs/STAGE17.md §4): it is called only when the module is installed."""
    mod = ext.module(name)
    if mod is None:
        raise RuntimeError(f"{name}: не входит в эту редакцию")
    return mod


STATE_PATH = os.environ.get("OZEK_STATE", "/var/lib/tulpar/ozek/monitor.state.json")
SOCKETS_EVERY_S = 3600          # the sockets of the nodes for the licence (1.17.0)
BUSY_KINDS = ("deploy", "component", "acceptance")
PRUNE_EVERY = 86400
NOTIFY_RETRY_S = 600
BROKEN_NOTIFY_S = 3600       # «the alerts could not be evaluated» at most once an hour (OPS-07)
ONCALL_TG_TIMEOUT_S = 8.0          # a message of duty to Telegram (the monitor's cycle waits for it)
FORWARD_BUSY_S = 0.5    # forwarder: pause between batches while records are pending
FORWARD_IDLE_S = 2.0    # … and when every sink is up to date or waiting for a retry
NODE_REPORTS_EVERY = 60  # other clusters' node reports (SSH) are fetched at most once a minute
CLUSTERS_STALE_S = 300   # the last snapshot of another cluster older than this is no snapshot (OPS-04)
HA_BUSY = frozenset({"fence", "recovery", "migrate", "relocate"})   # the HA manager is at work (OPS-12)
CLUSTERS_WORKERS = 4     # the other clusters are read side by side: one not answering does not hold the rest
STOP_GRACE_S = 2.0       # a check playbook died of a signal: wait this long for the stop flag of the service


class CheckContext:
    """Minimal JobContext stand-in for ``tulpar.acceptance.run_checks``."""

    def __init__(self, run_id: str, stop: threading.Event | None = None):
        self.id = run_id
        self._stop = stop or threading.Event()

    def log(self, msg: str) -> None:
        log.debug("checks %s: %s", self.id, msg)

    def progress(self, *args: Any, **kwargs: Any) -> None:
        return None

    def cancelled(self) -> bool:
        return self._stop.is_set()

    def check_cancel(self) -> None:
        if self._stop.is_set():
            from tulpar.jobs import JobCancelled
            raise JobCancelled()


def _registry(model: dict) -> Any:
    from ..pve import Registry
    return Registry(model)


def _refuse(exc: Exception) -> Callable[[str], Any]:
    """A GET that fails as the way to the API failed (no token or CA of that cluster)."""
    def get(path: str) -> Any:
        raise RuntimeError(str(exc) or type(exc).__name__)
    return get


def _run_id(now: float) -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(now)) + "-" + secrets.token_hex(3)


def last_slot(now: float, at: str, weekday: int | None = None) -> float:
    """Most recent scheduled moment <= now: today (or the last ``weekday``, ISO 1=Mon) at local HH:MM."""
    hh, mm = (int(x) for x in at.split(":"))
    lt = time.localtime(now)
    for back in range(0, 8 if weekday else 2):
        day = time.localtime(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - back, 12, 0, 0, 0, 0, -1)))
        if weekday and day.tm_wday + 1 != weekday:
            continue
        slot = time.mktime((day.tm_year, day.tm_mon, day.tm_mday, hh, mm, 0, 0, 0, -1))
        if slot <= now:
            return slot
    # weekday case where this week's slot is later today → one week earlier
    return last_slot(now - 86400, at, weekday)


class Monitor:
    def __init__(self, *, settings_path: str | os.PathLike | None = None, store: Store | None = None,
                 collector: Callable[[], dict] | None = None,
                 checker: Callable[[list[str], bool], dict] | None = None,
                 notifier: Callable[[list[dict], dict, dict | None], list[str]] | None = None,
                 reporter: Callable[[str, int, int, dict], dict] | None = None,
                 clock: Callable[[], float] = time.time, seed_path: str | os.PathLike = "/etc/tulpar/site.yaml",
                 state_dir: str | os.PathLike | None = None, state_path: str | os.PathLike | None = None,
                 reports_dir: str | os.PathLike | None = None,
                 components: Callable[[], dict] | None = None, busy: Callable[[], dict | None] | None = None,
                 sendmail: Callable | None = None, pve: Callable[[dict], Any] | None = None,
                 nodereports: Any | None = None,
                 node_reports: Callable[[dict | None, float], dict | None] | None = None,
                 security: Any | None = None, metrics: Callable[[dict], Any] | None = None):
        self.settings_path = settings_path
        self._security = security           # ozek.security.service.SecurityService (alerts → audit, forwarding)
        self._fwd_thread: threading.Thread | None = None
        self._store = store
        self.collector = collector or (lambda: collect_mod.collect(api=self._snapshot_api()))
        self.checker = checker or self._default_checker
        self._channels: Any = None                # ozek.channels.deliver.Channels (stage 13)
        self.notifier = notifier or (lambda events, cfg, site: self.channels().alerts(events, cfg, site))
        self.reporter = reporter or self._default_reporter
        self.clock = clock
        self.seed_path = Path(seed_path)
        if state_dir is None:
            from tulpar.lifecycle import STATE_DIR
            state_dir = STATE_DIR
        self.state_dir = Path(state_dir)
        self.state_path = Path(state_path or os.environ.get("OZEK_STATE") or STATE_PATH)
        self.reports_dir = reports_dir
        self.components = components or self._default_components
        self.busy = busy or self._default_busy
        self.sendmail = sendmail
        self.checks_async = False          # run_forever() runs checks in a thread
        self._checks_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._settings: dict | None = None
        self._retry_after: dict[int, float] = {}   # alert id → next delivery attempt after a failure
        self._broken_notified = -1e18               # the last message that the alerts could not be evaluated
        # availability groups → HA rules (ozek.availability); pve(model) -> ozek.pve.Registry
        self.pve = pve
        self._avail_lock = threading.Lock()
        self._avail_known: set[str] | None = None   # clusters reconciled before (their stale rules must go)
        self._avail_thread: threading.Thread | None = None
        self._avail_errors: list[str] = []          # errors of the last background run, reported by the next tick
        self._avail_failed: set[tuple] = set()      # failures of the last run: a repeat is not audited again
        self._model_cache: tuple[float, dict | None] | None = None
        self._api_failed = ""                     # why the way to the API failed (logged once per reason)
        self._licensing: Any = None               # ozek.licensing.Licensing (1.17.0)
        # stage 2 node reports → snap["node_reports"]; nodereports: ozek.nodereports.Source (paths, SSH runner)
        self.nodereports = nodereports
        self.node_reports = node_reports or self._default_node_reports
        self._nr_lock = threading.Lock()
        self._nr_remote: dict[str, dict] = {}       # last SSH result per remote cluster (background fetch)
        self._nr_thread: threading.Thread | None = None
        self._nr_ts = 0.0
        # OPS-04: the other clusters of the site through their own APIs → snap["clusters"] (background fetch)
        self._cl_lock = threading.Lock()
        self._cl_remote: dict[str, dict] = {}       # the last snapshot per other cluster
        self._cl_thread: threading.Thread | None = None
        self._cl_first: dict[str, float] = {}       # when this service first asked for each
        # stage 6: alerts from the TSDB; metrics(model) -> ozek.metrics.client.MetricsClient | None (tests)
        self.metrics = metrics
        self._metrics_client: tuple[tuple, Any] | None = None
        self._metric_pending: dict[str, float] = {}
        self._replica_down: dict[str, float] = {}
        # stage 16: on-call duty (ozek.oncall) — the pages of the alerts and the runner of the messages and calls
        self.oncall_active = True                 # False — «ozek monitor tick»: only the service pages people
        self._oncall_duty: Any = None
        self._oncall_runner: Any = None
        self._oncall_cfg: dict = {}               # the console settings of the cycle (the bot's token, masking)
        self._oncall_accounts: dict[str, tuple[float, tuple[bool, bool] | None]] = {}
        self._gsm_worker: Any = None              # 1.17.0: the outbox of GSM and the SMS received (ozek.gsm)

    # -- defaults ---------------------------------------------------------------------------------
    @property
    def store(self) -> Store:
        if self._store is None:
            self._store = Store(os.environ.get("OZEK_DB") or DEFAULT_DB)
        return self._store

    def _default_components(self) -> dict:
        from tulpar.lifecycle import Lifecycle
        return Lifecycle(self.seed_path, self.state_dir).states()

    def _default_busy(self) -> dict | None:
        from tulpar.jobs import JobManager
        for j in JobManager(self.state_dir).list(limit=50):
            if j.get("kind") in BUSY_KINDS and j.get("status") in ("queued", "running"):
                return j
        return None

    def _default_checker(self, names: list[str], functional: bool) -> dict:
        from tulpar.acceptance import run_checks
        from tulpar.config import load_seed_file, resolve
        from tulpar.lifecycle import _site_secrets
        from tulpar.runner import write_workdir
        cfg = resolve(load_seed_file(str(self.seed_path))).config
        sec = _site_secrets(cfg)
        out: dict[str, dict] = {}
        ctx = CheckContext(_run_id(self.clock()), self._stop)
        with tempfile.TemporaryDirectory(prefix="ozek-checks-") as td:
            files = write_workdir(cfg, sec, Path(td), local_controller=True)
            (Path(td) / "tmp").mkdir(exist_ok=True)
            for name in names:
                if self._stop.is_set():
                    break
                log.info("periodic checks: %s", name)
                out[name] = run_checks(ctx, files, name, functional=functional)
        return out

    def _site(self) -> dict | None:
        try:
            from tulpar.config import load_seed_file
            seed = load_seed_file(str(self.seed_path))
        except Exception:  # noqa: BLE001 - no seed yet / unreadable: notifications still work with settings
            return None
        s = seed.get("site") or {}
        return {"name": s.get("name"), "domain": s.get("domain"), "mailto": s.get("mailto")}

    def _default_reporter(self, kind: str, since: int, until: int, cfg: dict) -> dict:
        from tulpar.jobs import JobManager
        from tulpar.lifecycle import Lifecycle
        site = self._site()
        try:
            audit = Lifecycle(self.seed_path, self.state_dir).audit_tail(5000)
        except Exception:  # noqa: BLE001
            audit = []
        try:
            jobs = JobManager(self.state_dir).list(limit=500)
        except Exception:  # noqa: BLE001
            jobs = []
        reports_mod = _need("ozek.reports")
        rep = reports_mod.build(self.store, since=since, until=until, kind=kind, site=site, audit=audit, jobs=jobs,
                                settings=cfg, now=self.clock())
        reports_mod.save(rep, self.reports_dir)
        from .. import i18n
        from ..channels.deliver import language
        with i18n.use(language(cfg)):              # the report sent speaks the site's language
            html_text, csv_text = reports_mod.render_html(rep), reports_mod.render_csv(rep)
        errors = self.channels().report(rep, html_text, csv_text, cfg, site)
        return {"id": rep["id"], "errors": errors}

    # -- state ------------------------------------------------------------------------------------
    def _load_state(self) -> dict:
        try:
            data = json.loads(self.state_path.read_text("utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_state(self, state: dict) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        fd, tmp = tempfile.mkstemp(dir=str(self.state_path.parent), prefix=".monitor-state.")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, self.state_path)

    def load_settings(self, errors: list[str] | None = None) -> dict:
        try:
            self._settings = settings_mod.load(self.settings_path)
        except Exception as exc:  # noqa: BLE001 - keep the last good settings
            if errors is not None:
                errors.append(f"настройки: {exc}")
            if self._settings is None:
                self._settings = settings_mod.defaults()
        return self._settings

    # -- one cycle --------------------------------------------------------------------------------
    def tick(self) -> dict:
        now = float(self.clock())
        res: dict[str, Any] = {"ts": int(now), "ok": True, "errors": [], "collected": False, "alerts": None,
                               "notified": 0, "checks": None, "availability": None, "reports": [], "pruned": None}
        state: dict = {}
        try:
            state = self._load_state()
            # the time each pvesh call was given, learnt on this node: kept with the state of the service, so a
            # restart (or «ozek monitor tick») does not begin with a cycle without data (1.13.2)
            learnt = state.get("pvesh_timeouts")
            if isinstance(learnt, dict) and not collect_mod._TIMEOUTS:
                collect_mod.restore_timeouts(learnt)
            cfg = self.load_settings(res["errors"])
            # 1.17.0: the licence of the site decides what runs (docs/STAGE17.md §3): the free edition keeps the
            # basic monitoring (alerts on the page and by mail); read-only stops monitoring, HA, backups, on-call
            lic = self._step(res, "лицензия", self._licence, state, now)
            mode = (lic or {}).get("mode") or "trial"
            res["licence"] = mode
            pro = mode in ("trial", "licensed", "over", "grace")
            res["gsm"] = self._step(res, "GSM", self._gsm, pro)
            snap = self._step(res, "сбор данных", self._collect, now)
            if snap is not None and isinstance(res["gsm"], dict):
                snap["gsm"] = res["gsm"]                  # the alerts of SMS that do not go and of PINs closed
            comps = self._step(res, "состояние компонентов", self.components)
            if snap is not None and lic is not None:
                snap["licence"] = lic
            if snap is not None and pro:
                snap["oncall"] = self._step(res, "дежурство: кого можно вызвать", self._oncall_holes, cfg, now)
            if snap is not None and mode != "readonly":
                ev = self._step(res, "оповещения", alerts_mod.evaluate, self.store, snap, cfg, now, comps)
                if ev is None:      # OPS-07: no evaluation (the base of the monitor broken) — say so past the base
                    self._step(res, "уведомление о сбое мониторинга", self._notify_broken, cfg, now, res["errors"])
                if ev is not None:
                    self._step(res, "журнал оповещений", self._audit_alerts, ev)
                    res["alerts"] = {"fired": len(ev["fired"]), "resolved": len(ev["resolved"]),
                                     "active": len(ev["active"])}
                    n = self._step(res, "уведомления", self._notify, ev, cfg if pro else self._mail_only(cfg), now)
                    res["notified"] = n or 0
            if mode == "readonly":
                res["pruned"] = self._step(res, "очистка", self._prune, cfg, state, now)
                return res                            # the finally below saves the state
            # stage 16: escalation to the people on duty — every cycle, also when the snapshot failed (an alert
            # already active keeps escalating; docs/STAGE16.md §4)
            if pro:
                res["oncall"] = self._step(res, "дежурство", self._oncall, cfg, now)
            res["checks"] = self._step(res, "периодические проверки", self._checks, cfg, comps, state, now)
            for e in (res["checks"] or {}).get("errors") or []:
                res["errors"].append(f"периодические проверки: {e}")
            if pro:
                res["availability"] = self._step(res, "группы доступности", self._availability, state, now)
                for e in (res["availability"] or {}).get("errors") or []:
                    res["errors"].append(f"группы доступности: {e}")
                res["reports"] = self._step(res, "отчёты", self._reports, cfg, state, now) or []
            res["digest"] = self._step(res, "сводка состояния", self._digest, cfg if pro else self._mail_only(cfg),
                                       state, now)
            res["retried"] = self._step(res, "повтор уведомлений", self.channels().retry,
                                        cfg if pro else self._mail_only(cfg))
            res["pruned"] = self._step(res, "очистка", self._prune, cfg, state, now)
        except Exception as exc:  # noqa: BLE001 - tick never raises
            res["errors"].append(f"цикл мониторинга: {type(exc).__name__}: {exc}")
            log.exception("monitor tick failed")
        finally:
            try:
                state["last_tick"] = int(now)
                state["last_errors"] = res["errors"][-20:]
                if collect_mod._TIMEOUTS:
                    state["pvesh_timeouts"] = dict(collect_mod._TIMEOUTS)
                self._save_state(state)
            except Exception as exc:  # noqa: BLE001
                res["errors"].append(f"состояние службы: {exc}")
        res["ok"] = not res["errors"]
        for e in res["errors"]:
            log.warning("%s", e)
        return res

    # -- the licence (1.17.0, docs/STAGE17.md §3) ------------------------------------------------------------------
    def licensing(self) -> Any:
        if self._licensing is None:
            from ..licensing import Licensing
            self._licensing = Licensing(self.state_dir)
        return self._licensing

    def _licence(self, state: dict, now: float) -> dict:
        """The status of the licence; the sockets of the nodes read from EVI every hour (the node's CPUs as EVI counts
        them: ``cpuinfo.sockets`` of ``/nodes/<node>/status``)."""
        lic = self.licensing()
        model = self._model()
        if model is not None and now - float(state.get("licence_sockets_at") or 0) >= SOCKETS_EVERY_S:
            per = self._read_sockets(model)
            if per:
                lic.set_sockets(per)
                state["licence_sockets_at"] = int(now)
        st = lic.status().as_dict()
        if state.get("licence_mode") != st["mode"]:
            self._licence_audit(state.get("licence_mode"), st)
            state["licence_mode"] = st["mode"]
        if model is not None:
            st["suspension"] = self._suspension(model, st["mode"])
        return st

    def _suspension(self, model: dict, mode: str) -> dict:
        """HA and EVI's backup jobs: suspended outside the commercial modes (the HA resources «ignored», the jobs
        disabled — what each was is kept), restored as they were when the site is licensed again. Every change is
        journaled; a cluster that does not answer is done at a later cycle."""
        from .. import licensing, topology
        saved = licensing.suspended(self.state_dir)
        stop = mode not in licensing.COMMERCIAL_MODES
        if not stop and not saved:
            return {}
        reg = (self.pve or _registry)(model)
        done: dict[str, int] = {"ha": 0, "backup": 0, "errors": 0}
        for cl in topology.clusters(model):
            name = cl["name"]
            try:
                client = reg.client(name)
            except Exception:  # noqa: BLE001 - its token is missing: a later cycle
                done["errors"] += 1
                continue
            ha = saved.setdefault("ha", {}).setdefault(name, {})
            jobs = saved.setdefault("backup", {}).setdefault(name, {})
            # a change meant and saved before it was sent (the audit of 1.18.0, OPS-12): «ha:<sid>» → the state it
            # had, «backup:<id>» → 1; done or not, the next cycle finds it
            pend = saved.setdefault("pending", {}).setdefault(name, {})
            busy: set[str] = set()
            try:
                resources = {str(r.get("sid") or ""): str(r.get("state") or "started")
                             for r in client.get("/cluster/ha/resources") or []}
                backups = {str(j.get("id") or ""): int(j.get("enabled", 1) or 0)
                           for j in client.get("/cluster/backup") or []}
                if stop and resources:
                    # a resource the HA manager is fencing, recovering or moving right now is left to it until the
                    # next cycle (the audit of 1.18.0, OPS-12: it was taken out of HA in the middle of a recovery)
                    busy = {str(x.get("sid") or "") for x in client.get("/cluster/ha/status/current") or []
                            if x.get("type") == "service" and str(x.get("state") or "") in HA_BUSY}
            except Exception:  # noqa: BLE001 - the cluster does not answer: a later cycle
                log.warning("licence: HA and backup jobs of %s not read", name, exc_info=True)
                done["errors"] += 1
                resources = backups = None
            # 1.17.0 review: one item at a time — an item that fails (a resource removed meanwhile) never stops the
            # others; what is gone is forgotten; a state someone set meanwhile is kept, never overwritten
            if resources is not None:
                # meant at an earlier cycle: done before the monitor stopped — kept as suspended; not done (stopped
                # before it was sent, or it failed) — forgotten, and planned again below from the state it has now
                for key in list(pend):
                    kind_, _, item = key.partition(":")
                    if (kind_ == "ha" and resources.get(item) == "ignored") or \
                            (kind_ == "backup" and backups.get(item) == 0):
                        (ha if kind_ == "ha" else jobs).setdefault(item, pend[key])
                    pend.pop(key)
            if resources is not None and stop:
                # what each was is saved before it is changed (the audit of 1.18.0, OPS-12: saved once after the
                # whole cluster, a monitor stopped in the middle left resources «ignored» with nothing to restore)
                for sid, state in resources.items():
                    if not sid or state == "ignored" or sid in ha or sid in busy:
                        continue
                    pend[f"ha:{sid}"] = state
                    licensing.save_suspended(self.state_dir, saved)
                    if self._suspension_put(client, done, f"/cluster/ha/resources/{sid}", {"state": "ignored"},
                                            "licence.ha-ignored", name, sid, state, "ha"):
                        ha[sid] = state
                    del pend[f"ha:{sid}"]
                for jid, enabled in backups.items():
                    if not jid or enabled != 1 or jid in jobs:
                        continue
                    pend[f"backup:{jid}"] = 1
                    licensing.save_suspended(self.state_dir, saved)
                    if self._suspension_put(client, done, f"/cluster/backup/{jid}", {"enabled": 0},
                                            "licence.backup-disabled", name, jid, "enabled", "backup"):
                        jobs[jid] = 1
                    del pend[f"backup:{jid}"]
            elif resources is not None:
                for sid, state in list(ha.items()):
                    if resources.get(sid) != "ignored":       # removed, or set again by someone meanwhile
                        del ha[sid]
                        self._suspension_audit("licence.ha-left", name, sid, resources.get(sid) or "удалён")
                    elif self._suspension_put(client, done, f"/cluster/ha/resources/{sid}", {"state": state},
                                              "licence.ha-restored", name, sid, state, "ha"):
                        del ha[sid]
                for jid in list(jobs):
                    if backups.get(jid) != 0:                  # removed, or enabled by someone meanwhile
                        del jobs[jid]
                        self._suspension_audit("licence.backup-left", name, jid,
                                               "удалено" if jid not in backups else "уже включено")
                    elif self._suspension_put(client, done, f"/cluster/backup/{jid}", {"enabled": 1},
                                              "licence.backup-restored", name, jid, "enabled", "backup"):
                        del jobs[jid]
            if not ha:
                saved["ha"].pop(name, None)
            if not jobs:
                saved["backup"].pop(name, None)
            if not pend:
                saved["pending"].pop(name, None)
            if not saved["pending"]:
                saved.pop("pending")
            licensing.save_suspended(self.state_dir, saved)
        return done

    def _suspension_put(self, client: Any, done: dict, path: str, params: dict, action: str, cluster: str, obj: str,
                        was: str, kind: str) -> bool:
        try:
            client.put(path, **params)
        except Exception:  # noqa: BLE001 - this item at a later cycle; the others go on
            log.warning("licence: %s %s of %s", action, obj, cluster, exc_info=True)
            done["errors"] += 1
            done.setdefault("failed", []).append(f"{cluster}/{obj}")
            return False
        done[kind] += 1
        self._suspension_audit(action, cluster, obj, was)
        return True

    def _suspension_audit(self, action: str, cluster: str, obj: str, was: str) -> None:
        try:
            self.security.audit({"cat": "audit", "type": "licence", "action": action, "user": "ozek-monitor",
                                 "object": f"{cluster}/{obj}", "result": "ok", "details": {"was": was}})
        except Exception:  # noqa: BLE001
            log.debug("licence: not journaled", exc_info=True)

    def _read_sockets(self, model: dict) -> dict[str, int | None]:
        from .. import topology
        reg = (self.pve or _registry)(model)
        out: dict[str, int | None] = {}
        for cl in topology.clusters(model):
            try:
                client = reg.client(cl["name"])
                if hasattr(client, "retries"):
                    client.retries = 0            # one attempt: a node that does not answer keeps its last count
            except Exception:  # noqa: BLE001 - a cluster without its token: its nodes counted as known before
                client = None
            members = list(cl.get("nodes") or [])
            if client is not None:
                # 1.17.0 review: the nodes EVI counts in the cluster, not only those of the seed (a node joined with
                # EVI's own tools is counted too)
                with contextlib.suppress(Exception):
                    members += [str(x.get("name")) for x in client.get("/cluster/status") or []
                                if x.get("type") == "node" and x.get("name") and str(x.get("name")) not in members]
            for node in members:
                n = None
                if client is not None:
                    try:
                        cpu = (client.get(f"/nodes/{node}/status") or {}).get("cpuinfo") or {}
                        v = cpu.get("sockets")
                        n = int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 1 else None
                    except Exception:  # noqa: BLE001 - an offline node keeps its last count (Licensing.set_sockets)
                        n = None
                out[node] = n
        return out

    def _licence_audit(self, before: str | None, st: dict) -> None:
        try:
            self.security.audit({"cat": "audit", "type": "licence", "action": "licence.mode", "user": "ozek-monitor",
                                   "object": "licence", "result": "ok",
                                   "details": {"from": before, "to": st["mode"], "reason": st.get("reason") or ""}})
        except Exception:  # noqa: BLE001 - the journal is the monitor's best effort here
            log.debug("licence mode not journaled", exc_info=True)

    @staticmethod
    def _mail_only(cfg: dict) -> dict:
        """The settings of the free edition's notifications: mail only — Telegram (its own section), the webhook
        (``notify.webhook_url``), SMS and calls are commercial. ``mail_only`` tells the channels so as well: a channel
        added later is not sent by default."""
        import copy
        c = copy.deepcopy(cfg)
        c["mail_only"] = True
        if isinstance(c.get("telegram"), dict):
            c["telegram"]["enabled"] = False
            c["telegram"]["bot"] = False
        if isinstance(c.get("notify"), dict):
            c["notify"]["webhook_url"] = ""
        return c

    @staticmethod
    def _step(res: dict, name: str, fn: Callable, *args: Any) -> Any:
        try:
            return fn(*args)
        except Exception as exc:  # noqa: BLE001 - one failing step must not stop the others
            log.debug("step %s failed", name, exc_info=True)
            res["errors"].append(f"{name}: {type(exc).__name__}: {exc}")
            return None

    def _collect(self, now: float) -> dict:
        snap = self.collector()
        if not isinstance(snap, dict):
            raise TypeError("сборщик вернул не словарь")
        snap.setdefault("ts", int(now))
        try:
            snap.setdefault("audit", self.audit_status())
            snap.setdefault("forward", self.forward_status())
        except Exception:  # noqa: BLE001 - the security rules then keep their alerts
            log.debug("security status failed", exc_info=True)
        try:
            nr = self.node_reports(self._model(), now)
        except Exception as exc:  # noqa: BLE001 - the platform snapshot is stored anyway; node rules keep their alerts
            log.debug("node reports failed", exc_info=True)
            snap.setdefault("errors", []).append(f"отчёты узлов: {type(exc).__name__}: {exc}")
            nr = None
        try:
            mres = self._metrics_eval(now)
        except Exception as exc:  # noqa: BLE001 - the metric alerts then stay as they are
            log.debug("metrics rules failed", exc_info=True)
            snap.setdefault("errors", []).append(f"оповещения по метрикам: {type(exc).__name__}: {exc}")
            mres = None
        if mres is not None:
            snap["metrics"] = mres
            for e in mres.get("errors") or []:
                snap.setdefault("errors", []).append(f"оповещения по метрикам: {e}")
        backup_mod = ext.module("ozek.backup")
        try:
            bst = backup_mod.read_status(self.state_dir) if backup_mod is not None else None
            if bst is not None:
                snap["backup"] = bst
        except Exception:  # noqa: BLE001 - the backup rules then keep their alerts
            log.debug("backup status failed", exc_info=True)
        try:   # stage 14: the usage of resource pools (docs/STAGE14.md §2.4)
            from ..inventory.service import read_status as inventory_status
            ist = inventory_status(self.state_dir)
            if ist is not None:
                snap["inventory"] = ist
        except Exception:  # noqa: BLE001 - the pool rule then keeps its alerts
            log.debug("inventory status failed", exc_info=True)
        autopilot, provision = ext.module("tulpar.autopilot"), ext.module("tulpar.provision")
        try:   # stage 15: the autopilot of provisioning (docs/STAGE15.md §4)
            if autopilot is not None and provision is not None:
                snap["provision"] = autopilot.status(provision.Store(self.state_dir / "provision").all(),
                                                     self._model(), now)
        except Exception:  # noqa: BLE001 - the autopilot rule then keeps its alerts
            log.debug("provisioning status failed", exc_info=True)
        duty = ext.module("ozek.ai.duty")
        try:   # stage 16: the skill runs of the AI on duty a person must take (docs/STAGE16.md §4)
            if duty is not None:
                snap["skills"] = duty.monitor_status(self.state_dir, self.store.alerts_active(), now, self._settings)
        except Exception:  # noqa: BLE001 - the rule then keeps its alerts
            log.debug("the skills' status failed", exc_info=True)
        if isinstance(nr, dict):
            snap["node_reports"] = nr
            for name, c in sorted((nr.get("clusters") or {}).items()):
                if c.get("error"):
                    snap.setdefault("errors", []).append(f"отчёты узлов кластера «{name}»: {c['error']}")
        try:   # the rolling update not finished (OPS-05: a stopped one held Ceph's noout for days, said nowhere)
            rolling = ext.module("ozek.updates.rolling")    # a closed module (docs/STAGE17.md §4)
            if rolling is not None:
                snap["update"] = rolling.brief(self.state_dir)
        except Exception as exc:  # noqa: BLE001 - the rule's alerts are kept, not resolved
            snap.setdefault("sources", {})["update"] = "error"
            snap.setdefault("errors", []).append(f"состояние обновления площадки: {exc}")
        try:   # stage 20: the multi-controller — the role, the replica of its standbys (docs/STAGE20.md §6)
            from tulpar import controller_role
            replica = ext.module("tulpar.controller.replica")    # a closed module (docs/STAGE17.md §4)
            info = controller_role.info()
            if replica is not None and info:
                snap["controller"] = {**replica.monitor_status(), "candidates": list(info.get("nodes") or [])}
        except Exception as exc:  # noqa: BLE001 - the rules' alerts are kept, not resolved
            snap.setdefault("sources", {})["controller"] = "error"
            snap.setdefault("errors", []).append(f"состояние мультиконтроллера: {exc}")
        try:   # the nodes of the model: an alert of a node gone from it resolves (metrics_node_silent, OPS-02)
            from .. import topology
            model = self._model()
            if model:
                snap["model_nodes"] = sorted(topology.node_map(model))
        except Exception:  # noqa: BLE001 - without them the alerts of gone nodes are kept
            log.debug("the nodes of the model", exc_info=True)
        try:   # the other clusters of the site (OPS-04: the rules saw the controller's cluster only)
            others = self._other_clusters(self._model(), now)
            if others:
                snap["clusters"] = others
        except Exception as exc:  # noqa: BLE001 - their alerts are kept as they are (no data ≠ resolved)
            log.debug("the other clusters", exc_info=True)
            snap.setdefault("errors", []).append(f"другие кластеры площадки: {type(exc).__name__}: {exc}")
        try:
            self.store.write_snapshot(snap)
            self.store.rollup(now)
        except Exception as exc:  # noqa: BLE001 - OPS-07: the rules are evaluated all the same
            log.warning("the monitor's base: %s: %s", type(exc).__name__, exc)
            kind = type(exc).__name__
            snap.setdefault("errors", []).append(f"запись в базу монитора: {kind}: {exc}")
        return snap

    # -- metrics (stage 6) ------------------------------------------------------------------------------
    def metrics_client(self, model: dict | None) -> Any:
        """The TSDB client of the site (None: metrics not deployed); one per replica set and account."""
        if not model:
            return None
        if self.metrics is not None:
            return self.metrics(model)
        import hashlib

        from ..metrics.client import from_model, replicas_of
        sec = self.security.secrets()
        key = (tuple(replicas_of(model)),
               hashlib.sha256(f"{sec.get('metrics_reader_password')}|{sec.get('ca_cert_pem')}".encode()).hexdigest())
        if self._metrics_client is None or self._metrics_client[0] != key:
            self._metrics_client = (key, from_model(model, sec))
        return self._metrics_client[1]

    def _metrics_eval(self, now: float) -> dict | None:
        """snap["metrics"]: conditions of the metric rules and of the replicas (None: metrics not deployed)."""
        from ..metrics import rules as metric_rules
        cli = self.metrics_client(self._model())
        if cli is None:
            return None
        res = metric_rules.evaluate(cli, now, self._metric_pending)
        res["conds"] += metric_rules.replica_conds(res["replicas"], self._replica_down, now)
        return res

    # -- node reports (stage 2) ----------------------------------------------------------------------
    def _default_node_reports(self, model: dict | None, now: float) -> dict | None:
        """``ozek.nodereports.summarize`` of every cluster: the controller's cluster from the files each tick,
        the others with ``tulpar node-report --dump`` over SSH — under run_forever() in a background thread at
        most every NODE_REPORTS_EVERY s (an unreachable cluster never delays the cycle; until its first answer
        its nodes have no data)."""
        if model is None:
            return None
        from .. import nodereports, topology
        if self.nodereports is None:
            self.nodereports = nodereports.Source()
        src = self.nodereports
        local = topology.local_cluster(model)
        results: dict[str, dict] = {}
        if local:
            results[local] = src.local(model, local)
        remote = [c for c in topology.cluster_names(model) if c != local]
        if remote and self.checks_async:
            results.update(self._remote_reports(src, model, remote, now))
        else:
            for name in remote:
                results[name] = src.remote(model, name)
        return nodereports.summarize(model, results, now)

    def _remote_reports(self, src: Any, model: dict, names: list[str], now: float) -> dict[str, dict]:
        with self._nr_lock:
            cached = {k: v for k, v in self._nr_remote.items() if k in names}
            start = now - self._nr_ts >= NODE_REPORTS_EVERY and not (self._nr_thread and self._nr_thread.is_alive())
            if start:
                self._nr_ts = now
        if start:
            self._nr_thread = threading.Thread(target=self._fetch_remote, args=(src, model, names),
                                               name="ozek-nodereports", daemon=True)
            self._nr_thread.start()
        return cached

    def _fetch_remote(self, src: Any, model: dict, names: list[str]) -> None:
        for name in names:
            if self._stop.is_set():
                break
            try:
                res = src.remote(model, name)
            except Exception as exc:  # noqa: BLE001 - never break the monitor loop
                log.exception("node reports of %s failed", name)
                res = {"cluster": name, "source": "ssh", "ok": False, "error": str(exc), "nodes": {}}
            with self._nr_lock:
                self._nr_remote[name] = res

    # -- the other clusters of the site (OPS-04) --------------------------------------------------------------------
    def _other_clusters(self, model: dict | None, now: float) -> dict[str, dict]:
        """A snapshot of every other cluster of the model through its own API (``collect.collect_cluster``): quorum,
        nodes, storages, Ceph — for the rules of the controller's cluster (OPS-04, the audit of 1.18.0: those rules
        saw the controller's cluster only). Under run_forever() a background thread reads them side by side, and the
        cycle takes the last answers: a cluster that does not answer never delays it. Until the first answer a
        cluster is ``pending`` (its alerts stay as they are); an answer older than ``CLUSTERS_STALE_S`` — the
        collection itself hangs — counts as a cluster not answering. «ozek monitor tick» and tests read them in the
        cycle."""
        if not model:
            return {}
        from .. import topology
        local = topology.local_cluster(model)
        names = [c for c in topology.cluster_names(model) if c != local]
        if not names:
            return {}
        if not self.checks_async:
            return {name: self._cluster_snapshot(model, name) for name in names}
        with self._cl_lock:
            first = self._cl_first = {n: self._cl_first.get(n, now) for n in names}   # gone ones are forgotten
            cached = self._cl_remote = {k: v for k, v in self._cl_remote.items() if k in names}
            start = not (self._cl_thread and self._cl_thread.is_alive())
        if start:
            self._cl_thread = threading.Thread(target=self._fetch_clusters, args=(model, names),
                                               name="ozek-clusters", daemon=True)
            self._cl_thread.start()
        out: dict[str, dict] = {}
        for name in names:
            members = list((topology.cluster(model, name) or {}).get("nodes") or [])
            part = cached.get(name)
            if part is not None and now - float(part.get("ts") or 0) <= CLUSTERS_STALE_S:
                out[name] = {**part, "members": members}      # the members by the model of this cycle
            elif part is None and now - first[name] <= CLUSTERS_STALE_S:
                out[name] = {"pending": True, "members": members, "errors": [],
                             "sources": {"resources": "pending", "status": "pending", "ceph": "pending"}}
            else:
                minutes = int((now - (float(part["ts"]) if part is not None else first[name])) // 60)
                out[name] = {"ts": int(now), "members": members, "cluster": {"name": name, "quorate": None},
                             "nodes": [], "storages": [], "guests": [], "ceph": None,
                             "sources": {"resources": "error", "status": "error", "ceph": "error"},
                             "errors": [f"API EVI кластера не отвечает {minutes} мин"]}
        return out

    def _fetch_clusters(self, model: dict, names: list[str]) -> None:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=min(CLUSTERS_WORKERS, len(names)),
                                thread_name_prefix="ozek-cluster") as pool:
            futures = {pool.submit(self._cluster_snapshot, model, n): n for n in names}
            for f in as_completed(futures):           # each as it answers: a slow one does not hold the others back
                try:
                    part = f.result()
                except Exception as exc:  # noqa: BLE001 - never break the monitor: said as the cluster's error
                    log.exception("the snapshot of cluster %s failed", futures[f])
                    part = collect_mod.collect_cluster(_refuse(exc), ceph=False, now=self.clock())
                with self._cl_lock:
                    self._cl_remote[futures[f]] = part

    def _cluster_snapshot(self, model: dict, name: str) -> dict:
        """One other cluster through its API: the console's service token, its CA, no retries, ``REMOTE_TIMEOUT``.
        Never raises."""
        from .. import topology
        c = topology.cluster(model, name) or {}
        members = list(c.get("nodes") or [])
        ceph = bool(((model.get("components") or {}).get("ceph") or {}).get("enabled")) and \
            bool((c.get("ceph") or {}).get("mons"))
        try:
            if self.pve is not None:
                reg = self.pve(model)
            else:
                from ..pve import Registry
                reg = Registry(model, timeout=collect_mod.REMOTE_TIMEOUT)
            client = reg.client(name)
            if hasattr(client, "retries"):
                client.retries = 0
            part = collect_mod.collect_cluster(client.get, ceph=ceph, now=self.clock())
        except Exception as exc:  # noqa: BLE001 - no token or CA for that cluster: said as its collector error
            part = collect_mod.collect_cluster(_refuse(exc), ceph=ceph, now=self.clock())
        part["members"] = members
        return part

    # -- security journal (stage 5) -----------------------------------------------------------------
    @property
    def security(self) -> Any:
        if self._security is None:
            from ..security.service import SecurityService
            self._security = SecurityService()
        return self._security

    def _audit_alerts(self, ev: dict) -> int:
        """Fired, escalated and resolved alerts → the journal (category «alert»), and so to the collectors."""
        n = 0
        for a in list(ev.get("fired") or []) + list(ev.get("resolved") or []):
            self.security.audit({"cat": "alert", "type": "alert", "action": a.get("event") or "fired",
                                 "user": "ozek-monitor", "object": f"{a.get('rule')}:{a.get('key')}",
                                 "severity": a.get("severity"), "result": "ok", "alert": a.get("id"),
                                 "details": {"title": a.get("title"), "message": a.get("message")}})
            n += 1
        return n

    def audit_status(self) -> dict:
        """Writability and free space of the journal's volume (rule audit_unavailable)."""
        import shutil
        d = self.security.audit_dir
        out: dict[str, Any] = {"dir": str(d)}
        probe = d if d.exists() else d.parent
        try:
            du = shutil.disk_usage(probe)
            out.update(free_bytes=du.free, free_pct=round(100 * du.free / du.total, 1) if du.total else None)
        except OSError as exc:
            out.update(writable=False, error=str(exc))
            return out
        out["writable"] = os.access(probe, os.W_OK)
        if not out["writable"]:
            out["error"] = "нет прав на запись"
        return out

    def forward_status(self) -> dict:
        """Per sink: failures since the last success (rule forward_failing)."""
        from ..security import forward as fwd
        sec = self.security
        sinks = sec.sinks()
        if not sinks:
            return {}
        f = fwd.Forwarder(sec.audit_log(), sec.audit_dir / ".forward-state", sinks)
        out = {}
        for s in sinks:
            pos = f.position(s)
            fails = int(pos.get("fails") or 0)
            since = None
            if fails:
                since = pos.get("failing_since") or pos.get("last_error_at")
            out[s.name] = {"fails": fails, "last_error": pos.get("last_error") if fails else None,
                           "failing_since": since, "last_ok_at": pos.get("last_ok_at")}
        return out

    def forward_once(self, force: bool = False) -> dict:
        """One batch to every enabled sink of ``security.yaml`` (the console shows the positions)."""
        from ..security import forward as fwd
        sec = self.security
        sinks = sec.sinks()
        if not sinks:
            return {}
        return fwd.Forwarder(sec.audit_log(), sec.audit_dir / ".forward-state", sinks).step(force=force)

    def _forward_loop(self) -> None:
        last_prune = 0.0
        while not self._stop.is_set():
            busy = False
            try:
                st = self.forward_once()
                busy = any(v.get("batch") for v in st.values())
                if time.time() - last_prune > PRUNE_EVERY:
                    last_prune = time.time()
                    gone = self.security.audit_log().prune()
                    if gone:
                        log.info("audit: %d old day file(s) removed", len(gone))
            except Exception:  # noqa: BLE001 - the forwarder never stops; the error is retried
                log.exception("log forwarding failed")
            self._stop.wait(FORWARD_BUSY_S if busy else FORWARD_IDLE_S)

    def _notify_broken(self, cfg: dict, now: float, errors: list[str]) -> int:
        """The alerts could not be evaluated (OPS-07: an error of the monitor's base cancelled the rules and the
        notifications in silence): one message, past the base, at most every BROKEN_NOTIFY_S."""
        if now - self._broken_notified < BROKEN_NOTIFY_S:
            return 0
        self._broken_notified = now
        problems = "; ".join(errors[-3:])[:600]
        ev = {"id": None, "rule": "monitor_failed", "key": "monitor", "severity": "critical", "state": "firing",
              "event": "fired", "first_ts": int(now), "last_ts": int(now),
              "title": "Мониторинг не оценивает оповещения",
              "message": f"Служба мониторинга не смогла оценить оповещения ({problems}). Пока это так, оповещения о "
                         "неполадках не приходят: проверьте место на диске контроллера и журнал службы "
                         "(journalctl -u ozek-monitor)."}
        errs = self.notifier([ev], cfg, self._site()) or []
        if errs:   # not delivered: try again in NOTIFY_RETRY_S, not in an hour
            self._broken_notified = now - BROKEN_NOTIFY_S + NOTIFY_RETRY_S
            raise RuntimeError("; ".join(errs))
        return 1

    def _notify(self, ev: dict, cfg: dict, now: float) -> int:
        fired_ids = {f["id"] for f in ev["fired"]}
        # active alerts whose earlier delivery failed are retried at most every NOTIFY_RETRY_S
        pending = [a for a in ev["active"] if a["id"] not in fired_ids and self._retry_after.get(a["id"], 0) <= now]
        todo = notify_mod.select(list(ev["fired"]) + list(ev["resolved"]) + pending, cfg, now)
        active_ids = {a["id"] for a in ev["active"]}
        self._retry_after = {k: v for k, v in self._retry_after.items() if k in active_ids}
        if not todo:
            return 0
        errors = self.notifier(todo, cfg, self._site()) or []
        ids = [e["id"] for e in todo if e.get("id") is not None]
        if errors:
            for i in ids:
                self._retry_after[i] = now + NOTIFY_RETRY_S
            raise RuntimeError("; ".join(errors))
        self.store.alerts_mark_notified(ids, now)
        return len(todo)

    def _check_targets(self, comps: dict | None) -> list[str]:
        from tulpar.lifecycle import COMPONENTS, ORDER
        states = comps or {}
        out = []
        for name in ORDER:
            st = states.get(name) or {}
            state = st.get("state") if isinstance(st, dict) else st
            if name == "cluster" or (state == "enabled" and COMPONENTS[name].get("check")):
                out.append(name)
        return out

    def _checks(self, cfg: dict, comps: dict | None, state: dict, now: float) -> dict | None:
        interval = int(cfg["monitor"]["checks_interval_min"]) * 60
        if interval <= 0 or now - float(state.get("checks_ts") or 0) < interval:
            return None
        if self._checks_thread is not None and self._checks_thread.is_alive():
            return {"skipped": "предыдущий запуск проверок ещё выполняется"}
        if not self.seed_path.exists():
            return {"skipped": "seed площадки не найден"}
        if not ((self.state_dir / ".deployed").exists() or (self.state_dir / "components.json").exists()):
            return {"skipped": "площадка ещё не развёрнута"}
        busy = self.busy()
        if busy:  # retried on the next tick
            return {"skipped": f"выполняется задание {busy.get('id')} ({busy.get('kind')})"}
        names = self._check_targets(comps)
        functional = bool(cfg["monitor"]["checks_functional"])
        state["checks_ts"] = int(now)
        if self.checks_async:
            self._checks_thread = threading.Thread(target=self._run_checks, args=(names, functional, now),
                                                   name="ozek-checks", daemon=True)
            self._checks_thread.start()
            return {"started": names}
        return self._run_checks(names, functional, now)

    def _run_checks(self, names: list[str], functional: bool, now: float) -> dict:
        out: dict[str, Any] = {"components": names, "results": {}, "errors": []}
        try:
            results = self.checker(names, functional) or {}
        except Exception as exc:  # noqa: BLE001
            log.exception("periodic checks failed")
            out["errors"].append(str(exc))
            return out
        run_id = _run_id(now)
        # systemd stops the service by signalling its whole control group: a running playbook dies of the same
        # SIGTERM and comes back "ansible-playbook завершился с кодом -15" — an interrupted run, not a failed
        # check (an update of the package raised «Периодическая проверка не пройдена» until the next run). The
        # handler sets the stop flag in the main thread: give it a moment when a playbook died of a signal.
        killed = {n for n, r in results.items()
                  if isinstance(r, dict) and isinstance(r.get("rc"), int) and r["rc"] < 0}
        stopping = self._stop.is_set() or bool(killed and self._stop.wait(STOP_GRACE_S))
        for name, r in results.items():
            if stopping and name in killed:
                log.warning("periodic checks of %s interrupted by the service stop: not recorded", name)
                out.setdefault("interrupted", []).append(name)
                continue
            checks = r.get("checks", []) if isinstance(r, dict) else list(r or [])
            try:
                self.store.record_checks(self.clock() if self.checks_async else now, name, checks, run_id)
                out["results"][name] = {"total": len(checks),
                                        "failed": sum(1 for c in checks if c.get("status") == "failed")}
            except Exception as exc:  # noqa: BLE001
                out["errors"].append(f"{name}: {exc}")
        return out

    # -- the way to the API of the controller's cluster, the model ------------------------------------
    def _snapshot_api(self) -> collect_mod.Api | None:
        """GET on the API of the controller's cluster for the snapshot (1.13.3): the console's service token and the
        cluster CA, one attempt per call (the collector waits, not the client). None — no seed or no cluster of the
        controller, or the model failed (the snapshot then comes through pvesh, as before 1.13.3); a missing token or
        CA shows up on the first call, and the collector then uses pvesh."""
        try:
            model = self._model()
            if not model:
                return None
            from .. import topology
            local = topology.local_cluster(model)
            if not local:
                return None
            if self.pve is not None:
                reg = self.pve(model)
            else:
                from ..pve import Registry
                reg = Registry(model, timeout=collect_mod.API_TIMEOUT)
            self._api_failed = ""
        except Exception as exc:  # noqa: BLE001 - the API is a better way to the data, never a reason to have none
            if repr(exc) != self._api_failed:
                log.warning("API EVI для мониторинга: модель не прочитана, данные через командную строку EVI",
                            exc_info=True)
            self._api_failed = repr(exc)
            return None

        def get(path: str) -> Any:
            client = reg.client(local)
            if hasattr(client, "retries"):
                client.retries = 0
            return client.get(path)
        return get

    def _model(self) -> dict | None:
        """Resolved model of the seed (cached by mtime); None without a valid seed."""
        from tulpar import durable
        mtime = durable.stamp(self.seed_path)        # inode, size, time: an edit within one clock tick too
        if mtime is None:
            return None
        if self._model_cache is not None and self._model_cache[0] == mtime:
            return self._model_cache[1]
        from tulpar.config import SeedError, load_seed_file, resolve
        try:
            cfg: dict | None = resolve(load_seed_file(str(self.seed_path))).config
        except (SeedError, OSError):  # an invalid seed is shown by the console; nothing to reconcile
            cfg = None
        self._model_cache = (mtime, cfg)
        return cfg

    # -- availability groups → HA rules ------------------------------------------------------------
    def _availability(self, state: dict, now: float) -> dict | None:
        """Reconcile availability groups → HA rules of every cluster that has groups (or had: stale rules go).

        Runs in a background thread under run_forever() so a slow or unreachable cluster API never delays
        metric collection; errors of that run are reported by the next tick."""
        from .. import topology
        with self._avail_lock:
            errors, self._avail_errors = self._avail_errors, []
        model = self._model()
        if model is None:
            return {"errors": errors} if errors else None
        names_all = topology.cluster_names(model)
        wanted = {g["cluster"] for g in topology.groups(model)}
        with self._avail_lock:
            if self._avail_known is None:
                self._avail_known = set(state.get("availability_clusters") or [])
            self._avail_known &= set(names_all)
            known = set(self._avail_known)
        state["availability_clusters"] = sorted(known | wanted)
        names = [c for c in names_all if c in wanted or c in known]
        if not names:
            return {"errors": errors} if errors else None
        if not ((self.state_dir / ".deployed").exists() or (self.state_dir / "components.json").exists()):
            return {"skipped": "площадка ещё не развёрнута", "errors": errors}
        busy = self.busy()
        if busy:
            return {"skipped": f"выполняется задание {busy.get('id')} ({busy.get('kind')})", "errors": errors}
        if self._avail_thread is not None and self._avail_thread.is_alive():
            return {"skipped": "предыдущее согласование ещё выполняется", "errors": errors}
        if self.checks_async:
            self._avail_thread = threading.Thread(target=self._run_availability, args=(model, names, wanted, True),
                                                  name="ozek-availability", daemon=True)
            self._avail_thread.start()
            return {"started": names, "errors": errors}
        out = self._run_availability(model, names, wanted, False)
        out["errors"] = errors + out["errors"]
        with self._avail_lock:
            state["availability_clusters"] = sorted((self._avail_known or set()) | wanted)
        return out

    def _run_availability(self, model: dict, names: list[str], wanted: set[str], background: bool) -> dict:
        out: dict[str, Any] = {"clusters": {}, "errors": []}
        availability = ext.module("ozek.availability")
        if availability is None:                  # the free edition built from the published source: no HA
            return out
        try:
            from tulpar.lifecycle import Lifecycle

            from ..pve import PveApiError, Registry
            reg = (self.pve or Registry)(model)
            lc = Lifecycle(self.seed_path, self.state_dir)
            status = availability.status_path(self.state_path.parent)
            lock = status.with_name("availability.lock")

            failed_before, failed_now = self._avail_failed, set()

            def audit(action: str, **kw: Any) -> None:
                if kw.get("result") == "failed":  # retried every cycle: audit a failure once, not every minute
                    sig = (kw.get("cluster"), action, kw.get("object"), kw.get("error"))
                    failed_now.add(sig)
                    if sig in failed_before:
                        return
                lc.audit("ozek-monitor", action, "availability", **kw)

            for name in names:
                if self._stop.is_set():
                    break
                try:
                    r = availability.reconcile(reg.client(name), model, name, audit=audit, lock_path=lock)
                except (PveApiError, ValueError) as exc:
                    out["errors"].append(str(exc))
                    availability.record_status(status, {"cluster": name, "error": str(exc)}, source="monitor",
                                               now=self.clock())
                    continue
                availability.record_status(status, r, source="monitor", now=self.clock())
                out["clusters"][name] = {"actions": len(r["actions"]), "applied": len(r["applied"]),
                                         "conflicts": sum(1 for w in r["warnings"] if w.get("kind") == "conflict")}
                out["errors"] += [f"кластер «{name}»: {e}" for e in r["errors"]]
                if r["applied"]:
                    log.info("availability %s: %d change(s) applied", name, len(r["applied"]))
                with self._avail_lock:
                    if self._avail_known is not None:
                        if name in wanted:
                            self._avail_known.add(name)
                        elif not r["errors"]:
                            self._avail_known.discard(name)
            self._avail_failed = failed_now
        except Exception as exc:  # noqa: BLE001 - never break the monitor loop
            log.exception("availability reconcile failed")
            out["errors"].append(f"{type(exc).__name__}: {exc}")
        if background:
            with self._avail_lock:
                self._avail_errors = list(out["errors"])
        return out

    def _reports(self, cfg: dict, state: dict, now: float) -> list[dict]:
        rc = cfg["reports"]
        done: list[dict] = []
        plan = []
        if rc["daily"]:
            plan.append(("daily", "report_daily_slot", last_slot(now, rc["daily_at"]), 86400))
        if rc["weekly"]:
            plan.append(("weekly", "report_weekly_slot", last_slot(now, rc["daily_at"], int(rc["weekly_day"])),
                         7 * 86400))
        for kind, key, slot, span in plan:
            prev = state.get(key)
            if prev is None:  # first start: schedule from now on, no catch-up report for the past
                state[key] = int(slot)
                continue
            if slot <= float(prev):
                continue
            state[key] = int(slot)
            try:
                r = self.reporter(kind, int(slot - span), int(slot), cfg) or {}
                done.append({"kind": kind, "id": r.get("id"), "errors": r.get("errors") or []})
                for e in r.get("errors") or []:
                    log.warning("report %s: %s", kind, e)
            except Exception as exc:  # noqa: BLE001
                log.exception("scheduled report failed")
                done.append({"kind": kind, "id": None, "errors": [str(exc)]})
        return done

    # -- on-call duty (stage 16, docs/STAGE16.md §4) ----------------------------------------------------
    def oncall_duty(self) -> Any:
        if self._oncall_duty is None:
            self._oncall_duty = _need("ozek.oncall").Duty(self.state_dir, clock=self.clock)
        return self._oncall_duty

    def oncall_runner(self) -> Any:
        if self._oncall_runner is None:
            oncall = _need("ozek.oncall")
            self._oncall_runner = oncall.Runner(
                self.oncall_duty(), send=self._oncall_send, chats=self._oncall_chats, open_alert=self._oncall_open,
                ack=lambda aid, user, comment: self.store.alert_ack(aid, user, comment), audit=self._oncall_audit,
                may_ack=self._oncall_may_ack, tg_problem=lambda: oncall.telegram_problem(self._oncall_cfg),
                sms=self._oncall_sms, gsm_call=self._oncall_gsm_call, lang=self.person_language,
                sms_code=lambda user, alert: _need("ozek.gsm.service").ack_code(self.state_dir, user, alert))
        return self._oncall_runner

    def person_language(self, user: str | None) -> str:
        """The language of the messages, SMS and calls made for one person: their profile's (the console's «Мой
        профиль»), else the site's (the settings; docs/STAGE18.md §2.2)."""
        from .. import prefs
        from ..channels.deliver import language
        try:
            mine = prefs.lang_of(self.state_dir, user)
        except Exception:  # noqa: BLE001 - a profile that cannot be read: the site's language
            mine = None
        return mine or language(getattr(self, "_oncall_cfg", None) or {})

    def _oncall(self, cfg: dict, now: float) -> dict | None:
        """The pages of the alerts nobody has taken → the actions of the levels: the bot's messages at once (private
        chats of the people's links, with «Принял»), the calls one after another in the runner's worker."""
        oncall = ext.module("ozek.oncall")
        if oncall is None:
            return None
        if not self.oncall_active:
            return {"skipped": "вызовы дежурных выполняет служба ozek-monitor"}
        oc = oncall.load_config(self.state_dir)
        duty = self.oncall_duty()
        if not oc.get("enabled") and not duty.path.exists():
            return None                           # never set up: no file is written, nothing is read again
        actions = duty.step(self.store.alerts_active(), oc, now, gsm=self._gsm_caps())
        if not actions:
            return None
        if any(a["kind"] == "call" for a in actions) and self.security is not None:
            oc = oncall.with_secret(oc, self.security.secrets())
        self._oncall_cfg = cfg
        runner = self.oncall_runner()
        runner.buttons = bool((cfg.get("telegram") or {}).get("bot"))   # «Принял» needs the bot to read the answer
        return runner.run(actions, oc)

    def _oncall_holes(self, cfg: dict, now: float) -> dict | None:
        """Why an alert now would wake nobody (EXT-08) — for the rule «oncall_nobody»; no on-call module: None."""
        oncall = ext.module("ozek.oncall")
        if oncall is None:
            return None
        oc = oncall.load_config(self.state_dir)
        if not oc.get("enabled"):
            return {"holes": []}
        links = _need("ozek.channels.links").Links(self.state_dir, clock=self.clock)
        tg_off = bool(oncall.telegram_problem(cfg))
        return {"holes": oncall.holes(oc, now, linked=lambda u: not tg_off and bool(links.of_user(u)))}

    def _oncall_send(self, chat: str, html: str, buttons: list | None) -> None:
        from ..channels import content
        oncall, telegram = _need("ozek.oncall"), _need("ozek.channels.telegram")
        cfg = self._oncall_cfg
        t = cfg.get("telegram") or {}
        problem = oncall.telegram_problem(cfg)          # private chats: the bot or the channel on
        if problem:
            raise telegram.TelegramError(problem, permanent=True)
        if t.get("mask_addresses", True):
            html = content.mask_ips(html)
        tg = self.channels().telegram(cfg)
        tg.timeout = ONCALL_TG_TIMEOUT_S             # in the monitor's cycle: not the 20 s of a report
        tg.send_message(chat, html, buttons=buttons)

    def _oncall_chats(self, user: str) -> list[str]:
        links = _need("ozek.channels.links").Links(self.state_dir, clock=self.clock)
        return [str(x["chat"]) for x in links.of_user(user) if x.get("chat")]

    def _oncall_open(self, aid: int) -> bool:
        a = self.store.alert(aid)
        return a is not None and a.get("state") == "firing" and not a.get("acked_by")

    def _oncall_audit(self, action: str, **kw: Any) -> None:
        """The journal: a page and a call by the service; an alert taken by the key 1 — in the person's name."""
        from tulpar.lifecycle import Lifecycle
        user = kw.pop("user", None)
        lc = Lifecycle(self.seed_path, self.state_dir)
        if action == "alert-ack":
            lc.audit(user, "alert-ack", "ozek", **kw)
        else:
            lc.audit("ozek-monitor", action.removeprefix("oncall."), "oncall", person=user, **kw)

    def _oncall_may_ack(self, user: str, aid: int) -> bool:
        """May ``user`` take alert ``aid`` — «Оповещения» (alerts.ack, a right of the whole platform):
        the same rights as a sign-in to the console (a directory account: its groups now; a local one: enabled and
        the platform administrator by EVI, the state of the person's Telegram link while EVI does not answer)."""
        from tulpar import realms

        from ..security.service import Identity
        sec = self.security
        if sec is None:
            return False
        provider = user.rsplit("@", 1)[-1] if "@" in user else ""
        groups: list[str] = []
        legacy = False
        if provider in realms.LOCAL:
            state = self._oncall_account(user)
            if state is None:
                links = _need("ozek.channels.links").Links(self.state_dir, clock=self.clock)
                legacy = any(x.get("legacy_admin") for x in links.of_user(user))
            elif not state[0]:
                return False
            else:
                legacy = state[1]
        else:
            directory = sec.ldap(provider) if provider else None
            if directory is None:
                return False
            try:
                groups = [f"{g}@{provider}" for g in directory.groups_of(user.rsplit("@", 1)[0])]
            except Exception:  # noqa: BLE001 - the directory decides: unknown account, no right
                log.info("дежурство: каталог %s не подтвердил %s", provider, user, exc_info=True)
                return False
        grants = sec.grants(Identity(user=user, provider=provider, groups=groups, legacy_admin=legacy))
        return not grants.empty and grants.allowed("alerts.ack")

    # -- GSM (1.17.0, docs/STAGE17.md §7) ------------------------------------------------------------------------------
    def _gsm(self, pro: bool) -> dict | None:
        """The worker of GSM — the outbox sent, the SMS received read and answered — runs in the service while GSM is
        on and the licence lets the commercial functions run; stopped otherwise."""
        g = ext.module("ozek.gsm.service")
        if g is None or not self.oncall_active:
            return None
        if not (pro and g.config(self.state_dir).get("enabled")):
            if self._gsm_worker is not None:
                self._gsm_worker.stop()
                self._gsm_worker = None
            return None
        if self._gsm_worker is None:
            self._gsm_worker = g.Worker(self.state_dir, handle=self._gsm_command, done=self._gsm_done,
                                        clock=self.clock, people=self._gsm_people, fresh=self._gsm_fresh)
        self._gsm_worker.start()                  # a thread that died is started again
        return self._gsm_worker.status()          # the queue, its oldest SMS, the last error, the PINs closed

    def _gsm_people(self) -> dict:
        """The people on duty: an answer by SMS goes to the person's own phone (1.17.0 review)."""
        oncall = _need("ozek.oncall")
        return oncall.settings(oncall.load_config(self.state_dir))["people"]

    def _gsm_fresh(self, item: dict) -> bool:
        """An SMS of a level is sent while its alert still waits (1.17.0 review: a queue left while GSM was off was
        sent days later); any other SMS is sent."""
        oc = item.get("oncall") or {}
        if not oc.get("alert"):
            return True
        for aid in oc.get("alerts") or [oc["alert"]]:       # one SMS for several (EXT-07): while one of them waits
            a = self.store.alert(int(aid))
            if a and a.get("state") == "firing" and not a.get("acked_by"):
                return True
        return False

    def _gsm_caps(self) -> dict | None:
        g = ext.module("ozek.gsm.service")
        if g is None or self._gsm_worker is None:
            return None
        return g.capabilities(g.config(self.state_dir))

    def _oncall_sms(self, action: dict, text: str) -> None:
        g = _need("ozek.gsm.service")
        oc = {"alert": action["alert"], "level": action.get("level")}
        if action.get("alerts"):
            oc["alerts"] = [int(x) for x in action["alerts"]]
        g.queue(self.state_dir, action["phone"], text, kind="oncall", user=action["user"], oncall=oc,
                now=self.clock())
        if self._gsm_worker is not None:
            self._gsm_worker.wake()

    def _oncall_gsm_call(self, phone: str, ring_s: float, wait_key: float) -> dict:
        return _need("ozek.gsm.service").Gsm(self.state_dir).call(phone, ring_s, wait_key)

    def _gsm_done(self, item: dict, ok: bool, detail: str) -> None:
        """An SMS of the outbox sent or given up: the SMS of a level noted in the page of its alert."""
        oc = item.get("oncall") or {}
        if not oc.get("alert"):
            return
        user = item.get("user")
        for aid in oc.get("alerts") or [oc["alert"]]:
            self.oncall_duty().note(int(aid), f"{user}: SMS — " + (f"отправлено ({detail})" if ok else detail),
                                    user=user, via="sms", status="ok" if ok else "failed")
            if ok:
                self._oncall_audit("oncall.page", alert=int(aid), user=user, via="sms", level=oc.get("level"),
                                   repeat=False)

    def _gsm_command(self, number: str, text: str) -> str | None:
        """An SMS received: a command of a person on duty (``ozek.gsm.service.command``) → the answer or None."""
        g, oncall = _need("ozek.gsm.service"), _need("ozek.oncall")
        oc = oncall.load_config(self.state_dir)
        return g.command(text, number, state_dir=self.state_dir, people=oncall.settings(oc)["people"],
                         alerts=self.store.alerts_active, duty=lambda: oncall.on_duty(oc, self.clock()),
                         ack=self._gsm_ack, snapshot=self.store.latest, now=self.clock(),
                         country=str(g.config(self.state_dir).get("country_code") or "7"), lang=self.person_language)

    def _gsm_ack(self, user: str, aid: int) -> str | None:
        """«принял N КОД PIN» with the right code and PIN: the alert taken in the person's name if they may → None, else
        why."""
        a = self.store.alert(aid)
        if a is None or a.get("state") != "firing":
            return f"Оповещение #{aid} не активно"
        if a.get("acked_by"):
            return f"Оповещение #{aid} уже принял {a['acked_by']}"
        if not self._oncall_may_ack(user, aid):
            self._oncall_audit("alert-ack", alert=aid, user=user, via="sms", result="denied")
            return "Нет права «Оповещения» — оповещение не принято"
        if self.store.alert_ack(aid, user, "принято по SMS (дежурство)"):
            self._oncall_audit("alert-ack", alert=aid, user=user, via="sms")
            return None
        return f"Оповещение #{aid} не принято"

    def _oncall_account(self, user: str) -> tuple[bool, bool] | None:
        """(enabled, platform administrator) of a local account by EVI, kept 5 minutes; None — EVI does not answer."""
        bot = _need("ozek.channels.bot")
        GROUPS_TTL_S, evi_account = bot.GROUPS_TTL_S, bot.evi_account  # noqa: N806 - the bot's names
        now = self.clock()
        cached = self._oncall_accounts.get(user)
        if cached is not None and now - cached[0] <= GROUPS_TTL_S:
            return cached[1]
        got: tuple[bool, bool] | None = None
        try:
            model = self._model()
            from .. import topology
            cluster = topology.local_cluster(model or {}) if model else None
            if cluster:
                if self.pve is not None:
                    reg = self.pve(model)
                else:
                    from ..pve import Registry
                    reg = Registry(model, timeout=collect_mod.API_TIMEOUT)
                got = evi_account(reg.client(cluster), user, now)
        except Exception:  # noqa: BLE001 - EVI is down: the person's link says what it knew
            log.info("дежурство: учётная запись %s не проверена в EVI", user, exc_info=True)
            got = cached[1] if cached is not None else None
        self._oncall_accounts[user] = (now, got)
        return got

    # -- channels (stage 13) ---------------------------------------------------------------------------
    def channels(self) -> Any:
        if self._channels is None:
            from ..channels.deliver import Channels

            def secrets() -> dict:
                return self.security.secrets() if self.security is not None else {}
            self._channels = Channels(self.state_dir, secrets=secrets,
                                      metrics=lambda: self.metrics_client(self._model()),
                                      sendmail=self.sendmail, clock=self.clock)
        return self._channels

    def digest_now(self, cfg: dict, *, channels: list[str] | None = None, user: str | None = None) -> dict:
        """Build the status digest of the site and send it (``channels``: None — those enabled for digests)."""
        from .. import diagnostics
        from ..channels import content
        snap = self.store.latest()
        alerts = self.store.alerts_active()
        try:
            checks = self.store.last_checks() or {}
        except Exception:  # noqa: BLE001 - the digest goes without them
            checks = {}
        diag = diagnostics.report(snap, alerts, checks, [], thresholds=cfg.get("thresholds") or {},
                                  now=self.clock())
        d = content.digest(snap, alerts, diag, self._site(), now=self.clock())
        return self.channels().digest(d, cfg, self._site(), channels=channels, user=user)

    def _digest(self, cfg: dict, state: dict, now: float) -> dict | None:
        from ..channels.deliver import digest_due
        sent = state.get("digest_sent") or {}
        slot = digest_due(cfg, sent, now)
        if slot is None:
            return None
        sent = {k: v for k, v in sent.items() if now - float(v) < 3 * 86400}
        sent[slot] = int(now)
        state["digest_sent"] = sent         # marked before sending: a failure is retried from the outbox, not here
        return {"slot": slot, "result": self.digest_now(cfg)}

    def _prune(self, cfg: dict, state: dict, now: float) -> dict | None:
        if now - float(state.get("prune_ts") or 0) < PRUNE_EVERY:
            return None
        state["prune_ts"] = int(now)
        mon = cfg["monitor"]
        out = self.store.prune(now, mon["retention_raw_days"], mon["retention_rollup_days"])
        reports_mod = ext.module("ozek.reports")
        if reports_mod is not None:
            out["reports"] = reports_mod.cleanup(cfg["reports"]["keep_days"], self.reports_dir, now)
        try:        # the history of the console's jobs (the audit of 1.18.0, BUG-01: it was never cleaned)
            from tulpar.jobs import JobManager
            out["jobs"] = JobManager(self.state_dir).prune()
        except Exception:  # noqa: BLE001 - the history is cleaned next day; metrics and reports are not held up
            log.exception("jobs: the history could not be cleaned")
        return out

    # -- service loop -------------------------------------------------------------------------------
    def stop(self, *_args: Any) -> None:
        self._stop.set()
        if self._oncall_runner is not None:
            self._oncall_runner.stop()
        if self._gsm_worker is not None:
            self._gsm_worker.stop()

    def run_forever(self) -> None:
        """Tick every ``monitor.interval_s`` until SIGTERM/SIGINT."""
        self.checks_async = True
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, self.stop)
            signal.signal(signal.SIGINT, self.stop)
        log.info("ozek-monitor started")
        try:  # lifecycle events of this process (availability reconciles) → the security journal
            from ..security.process import register as register_audit
            _sec, self._audit_hook = register_audit("monitor", service=self.security)
            from ..security.process import attach_log_handler
            self._log_handler = attach_log_handler(self.security, "ozek-monitor")
        except Exception:  # noqa: BLE001
            log.exception("security journal unavailable")
        self._fwd_thread = threading.Thread(target=self._forward_loop, name="forwarder", daemon=True)
        self._fwd_thread.start()
        while not self._stop.is_set():
            started = time.monotonic()
            res = self.tick()
            log.info("tick: alerts=%s notified=%s errors=%d", res.get("alerts"), res.get("notified"),
                     len(res.get("errors") or []))
            interval = float((self._settings or settings_mod.defaults())["monitor"]["interval_s"])
            self._stop.wait(max(1.0, interval - (time.monotonic() - started)))
        if getattr(self, "_audit_hook", None) is not None:
            from tulpar import events
            events.unregister(self._audit_hook)
        if getattr(self, "_log_handler", None) is not None:
            from ..security.process import detach_log_handler
            detach_log_handler(self._log_handler)
        for t in (self._checks_thread, self._avail_thread, self._nr_thread, self._fwd_thread):
            if t is not None and t.is_alive():
                t.join(timeout=30)
        log.info("ozek-monitor stopped")
