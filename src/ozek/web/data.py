# SPDX-License-Identifier: BUSL-1.1
"""Data access shared by the pages: seed/model, lifecycle, monitoring store, settings, jobs, audit."""

from __future__ import annotations

import logging
import os
import re
import socket
import time
from pathlib import Path
from typing import Any

from aiohttp import web

from tulpar import ext
from tulpar.config import SeedError, load_seed_file, resolve
from tulpar.lifecycle import COMPONENTS, ORDER, Lifecycle, _hard_deps

log = logging.getLogger("ozek.web")
_MODEL_CACHE: dict[str, tuple[float, Any]] = {}


def state_root(state_dir: str | os.PathLike | None) -> Path:
    """The state directory of the console: the one given, else TULPAR_STATE_DIR, else /var/lib/tulpar (the service
    gives none: ``serve`` makes the console as it runs on the controller)."""
    return Path(state_dir) if state_dir else Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))


class Ctx:
    """Per-application configuration of the console (paths, injectable backends for tests)."""

    def __init__(
        self,
        *,
        seed_path: Path,
        state_dir: Path | None,
        store=None,
        settings_path: str | None = None,
        reports_dir: str | None = None,
        acceptance_dir: str | None = None,
        pve=None,
        nodereports=None,
        metrics=None,
    ):
        self.seed_path = Path(seed_path)
        self.state_dir = state_root(state_dir)
        self._store = store
        self.settings_path = settings_path
        self.reports_dir = reports_dir
        self.acceptance_dir = acceptance_dir
        self.pve = pve  # factory(model) -> ozek.pve.Registry; None → service token + cluster CA from /etc/tulpar
        self._nodereports = nodereports  # ozek.nodereports.Source; None → /etc/pve/nodes + deploy key over SSH
        self.metrics = metrics  # factory(model) -> ozek.metrics.client.MetricsClient | None (tests)

    @property
    def nodereports(self):
        if self._nodereports is None:
            from ..nodereports import Source

            self._nodereports = Source()
        return self._nodereports

    @property
    def store(self):
        if self._store is None:
            try:
                from ..monitor.store import Store

                self._store = Store() if not os.environ.get("OZEK_DB") else Store(os.environ["OZEK_DB"])
            except Exception as exc:  # noqa: BLE001 - console must render without the monitor
                log.warning("monitoring store unavailable: %s", exc)
                return None
        return self._store


def ctx(request: web.Request) -> Ctx:
    return request.app["tk"]


def lifecycle(request: web.Request) -> Lifecycle:
    c = ctx(request)
    return Lifecycle(c.seed_path, state_dir=c.state_dir)


def seed(request: web.Request) -> dict | None:
    p = ctx(request).seed_path
    if not p.exists():
        return None
    try:
        return load_seed_file(str(p))
    except (OSError, SeedError) as exc:
        log.warning("seed unreadable: %s", exc)
        return None


def model(request: web.Request) -> tuple[dict | None, list[str], list[str]]:
    """(resolved config | None, warnings, errors) — cached by seed mtime."""
    return model_of(request.app)


def model_of(app: web.Application) -> tuple[dict | None, list[str], list[str]]:
    """:func:`model` outside a request (background tasks of the console). With the multi-controller its controller is
    the active node, asked at every call: the cache follows the seed, the role moves without it."""
    from tulpar import controller_role
    cfg, warnings, errors = _model_of(app)
    return (controller_role.runtime(cfg) if cfg is not None else None), warnings, errors


def _model_of(app: web.Application) -> tuple[dict | None, list[str], list[str]]:
    from tulpar import durable
    p = app["tk"].seed_path
    mtime = durable.stamp(p)                       # inode, size, time: an edit within one clock tick too
    if mtime is None:
        return None, [], []
    key = str(p)
    hit = _MODEL_CACHE.get(key)
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        r = resolve(load_seed_file(str(p)))
        out = (r.config, list(r.warnings), [])
    except SeedError as exc:
        out = (None, [], [str(e) for e in (exc.errors or [str(exc)])])
    except OSError as exc:
        out = (None, [], [str(exc)])
    _MODEL_CACHE[key] = (mtime, out)
    return out


def pve_registry(request: web.Request, cfg: dict | None):
    """API clients of the PVE clusters of the model (one per cluster)."""
    c = ctx(request)
    if c.pve is not None:
        return c.pve(cfg)
    from ..pve import Registry

    return Registry(cfg)


_METRICS: dict[tuple, Any] = {}


def metrics(request: web.Request):
    """The client of the TSDB replicas (``AsyncMetricsClient``) or None when metrics are not deployed yet. One client
    per replica set and account: it remembers which replica answers."""
    cfg, _w, _e = model(request)
    return metrics_of(request.app, cfg)


def metrics_of(app: web.Application, cfg: dict | None):
    """:func:`metrics` of an application (the guests' core: DRS placing a new guest)."""
    import hashlib

    from ..metrics.client import AsyncMetricsClient, from_model, replicas_of
    c = app["tk"]
    if c.metrics is not None:
        cli = c.metrics(cfg)
        return AsyncMetricsClient(cli) if cli is not None else None
    sec = app["security"].secrets()
    digest = hashlib.sha256(f"{sec.get('metrics_reader_password')}|{sec.get('ca_cert_pem')}".encode()).hexdigest()
    key = (tuple(replicas_of(cfg)), digest)
    cli = _METRICS.get(key)
    if cli is None:
        cli = from_model(cfg, sec)
        if cli is None:
            return None
        _METRICS.clear()
        _METRICS[key] = cli
    return AsyncMetricsClient(cli)


def metrics_scope(request: web.Request, priv: str = "view") -> list[str] | None:
    """Series selectors limiting the queries of this session to the clusters and sites where it holds ``priv``
    (None: everything — the privilege at «/» or no access control)."""
    from ..metrics.client import scope_filters
    grants = request.get("grants")
    if grants is None or priv in grants.by_scope.get("/", ()):
        return None
    clusters = [s.split("/", 2)[2] for s, privs in grants.by_scope.items()
                if s.startswith("/cluster/") and priv in privs]
    sites = [s.split("/", 2)[2] for s, privs in grants.by_scope.items() if s.startswith("/site/") and priv in privs]
    return scope_filters(clusters, sites)


def availability_status_path(request: web.Request) -> Path:
    """Last reconciliation result per cluster (written by the monitor, the CLI and the console)."""
    availability = ext.module("ozek.availability")      # HA: a closed module (docs/STAGE17.md §4)
    if availability is None:
        return Path(ctx(request).state_dir) / "ozek" / "availability.json"
    return availability.status_path(ctx(request).state_dir / "ozek")


def settings(request: web.Request) -> dict:
    try:
        from .. import settings as settings_mod

        return settings_mod.load(ctx(request).settings_path)
    except Exception as exc:  # noqa: BLE001
        log.warning("settings unavailable: %s", exc)
        return {}


def store(request: web.Request):
    return ctx(request).store


def scope(request: web.Request):
    """None — the session sees the whole site (no access control or «Просмотр» at «/»); otherwise its
    :class:`access.Scope`. The monitor's snapshot and alerts are of every cluster: before 1.13 the overview,
    «Мониторинг» and «Оповещения» showed them all to a user of one cluster."""
    from . import access
    cfg, _w, _e = model(request)
    sc = access.scope_of(request, cfg)
    if sc is not None:
        sc.cfg = cfg
    return sc


def _names_in(text: str, names: set[str]) -> bool:
    return any(re.search(rf"(?<![\w.-]){re.escape(n)}(?![\w-])", text) for n in names)


def guests_in_scope(sc, guests: list[dict]) -> list[dict]:
    """The guests of the snapshot (the platform's cluster) the scope sees: by their node, 1.28.0: or by their own
    scopes — the guest, its folder, its tags."""
    from .. import topology
    from .access import guest_marks
    local = topology.local_cluster(sc.cfg) if getattr(sc, "cfg", None) else None
    return [g for g in guests if sc.node(g.get("node")) or (local and sc.guest(
        g.get("node"), local, vmid=g.get("vmid"), **guest_marks(g.get("tags") or [], sc.cfg)))]


def scoped_snapshot(request: web.Request, snap: dict | None) -> dict | None:
    sc = scope(request)
    if sc is None or not isinstance(snap, dict):
        return snap
    from .. import topology
    s = dict(snap)
    s["nodes"] = [n for n in snap.get("nodes") or [] if sc.node(n.get("name"))]
    s["storages"] = [x for x in snap.get("storages") or [] if sc.node(x.get("node"))]
    s["guests"] = guests_in_scope(sc, snap.get("guests") or [])
    platform = sc.cluster(topology.local_cluster(sc.cfg))
    if not platform:                            # the platform's cluster of the snapshot is not the user's
        s["cluster"] = {"name": None, "quorate": None, "nodes_total": len(s["nodes"]),
                        "nodes_online": sum(1 for n in s["nodes"] if n.get("status") == "online")}
        s["ceph"] = None
    nr = snap.get("node_reports")
    if isinstance(nr, dict):
        s["node_reports"] = {**nr, "clusters": {
            c: {**cl, "nodes": {n: e for n, e in (cl.get("nodes") or {}).items() if sc.node(n)}}
            for c, cl in (nr.get("clusters") or {}).items() if sc.cluster(c)}}
    for key in ("backup", "metrics", "inventory"):          # of the whole site
        s.pop(key, None)
    if isinstance(snap.get("clusters"), dict):              # the other clusters of the site (OPS-04): his own only
        s["clusters"] = {c: v for c, v in snap["clusters"].items() if sc.cluster(c)}
    # the reasons of a collection without data — of the platform's cluster (its API, its Ceph) — stay for a user of
    # that cluster (1.13.1 dropped them all: «no data» without the why), but not those naming a node he may not see;
    # to a user of another cluster they said nothing of his (his nodes are not in that collection)
    others = {n for n in sc.nm if not sc.node(n)}
    s["errors"] = [e for e in snap.get("errors") or [] if not _names_in(str(e), others)] if platform else []
    # how the platform's cluster was read (1.13.4: the API of EVI or pvesh, why, how late) — the same rule
    src = dict(snap.get("sources") or {})
    if not platform:
        for key in ("via", "late", "api"):
            src.pop(key, None)
    elif _names_in(str(src.get("api") or ""), others):
        src.pop("api", None)
    s["sources"] = src
    return s


def alert_visible(request: web.Request, a: dict) -> bool:
    """An alert of a node is the node's; one without a node (Ceph, quorum, the platform) is of the whole site."""
    sc = scope(request)
    if sc is None:
        return True
    key = str(a.get("key") or "")
    if key.startswith("pool:"):        # 1.14.0: pool:<cluster>:<pool>:<resource> — of the cluster and of the pool
        parts = key.split(":")
        if len(parts) == 4:
            from . import access
            return sc.cluster(parts[1]) or access.may(sc.grants, sc.priv, parts[1], None, parts[2])
        return False
    # OPS-04: the quorum, Ceph and collector of another cluster (``cluster@<name>``…) and its shared storages
    # (``storage:<name>/<storage>``) — of that cluster
    from .. import topology
    head, at, other = key.partition("@")
    if at and head in ("cluster", "ceph", "collector") and other in topology.cluster_names(sc.cfg):
        return bool(sc.cluster(other))
    if key.startswith("storage:") and "/" in key:
        other = key.removeprefix("storage:").split("/", 1)[0]
        if other in topology.cluster_names(sc.cfg):
            return bool(sc.cluster(other))
    nodes = [x for x in key.replace("@", ":").split(":") if x in sc.nm]
    return bool(nodes) and any(sc.node(n) for n in nodes)


def latest(request: web.Request) -> dict | None:
    st = store(request)
    if st is None:
        return None
    try:
        return scoped_snapshot(request, st.latest())
    except Exception as exc:  # noqa: BLE001
        log.warning("store.latest failed: %s", exc)
        return None


def last_checks(request: web.Request) -> dict:
    st = store(request)
    if st is None:
        return {}
    try:
        return st.last_checks() or {}
    except Exception as exc:  # noqa: BLE001
        log.warning("store.last_checks failed: %s", exc)
        return {}


def active_alerts(request: web.Request) -> list[dict]:
    st = store(request)
    if st is None:
        return []
    try:
        return [a for a in st.alerts_active() or [] if alert_visible(request, a)]
    except Exception as exc:  # noqa: BLE001
        log.warning("store.alerts_active failed: %s", exc)
        return []


def jobs(request: web.Request):
    st = request.app.get("state") if hasattr(request.app, "get") else None
    if st is not None and getattr(st, "jobs", None) is not None:
        return st.jobs
    from tulpar.jobs import JobManager
    return JobManager(ctx(request).state_dir)     # 1.37.0: the API's service (the assistant's tools there)


def busy(request: web.Request) -> dict | None:
    return busy_of(request.app)


def busy_of(app: web.Application) -> dict | None:
    """The running platform job (deployment, component action, acceptance) — one at a time, of any process."""
    return app["state"].jobs.busy()


def component_health(name: str, state: str, checks: dict, alerts: list[dict]) -> str:
    """ok | warn | crit | nodata | muted (component not enabled)."""
    if state in ("disabled", "single-node") and name != "cluster":
        return "muted"
    if state == "failed":
        return "crit"
    sev = {a.get("severity") for a in alerts if a.get("key") == name or a.get("key", "").startswith(name + ":")}
    if "critical" in sev:
        return "crit"
    run = checks.get(name)
    if run and run.get("failed"):
        return "warn" if "warning" not in sev else "warn"
    if "warning" in sev:
        return "warn"
    if not run:
        return "nodata"
    return "ok"


def _seed_enabled(cfg: dict | None, name: str) -> bool:
    """``components.<name>.enabled`` of the model; stage 2 components without such a key are enabled by their seed
    section (``san`` — ``storage``, ``tuning`` — ``tuning``, on by default; docs/STAGE2.md §5)."""
    if not cfg:
        return False
    comp = (cfg.get("components") or {}).get(name)
    if isinstance(comp, dict) and "enabled" in comp:
        return bool(comp["enabled"])
    if name == "san":
        return bool(cfg.get("storage"))
    return name == "tuning"


def components(request: web.Request) -> list[dict]:
    cfg, _w, _e = model(request)
    return components_of(lifecycle(request), cfg, last_checks(request), active_alerts(request))


def components_of(lc: Any, cfg: dict | None, checks: dict, alerts: list[dict]) -> list[dict]:
    """:func:`components` of a lifecycle, a model, the last checks and the alerts (1.37.0: the cores without a
    request — the digest sent now through the API)."""
    states = lc.states()
    deps = _hard_deps(cfg) if cfg else {}
    rdeps: dict[str, list[str]] = {}
    for other, lst in deps.items():
        for d, _why in lst:
            rdeps.setdefault(d, [])
            if other not in rdeps[d]:
                rdeps[d].append(other)
    out = []
    for name in ORDER:
        meta = COMPONENTS[name]
        st = dict(states[name])
        state = st.get("state") or "disabled"
        if name == "cluster" and cfg is not None:
            state = "enabled" if cfg["components"]["cluster"]["enabled"] else "single-node"
        dep_list: dict[str, dict] = {}
        for d, why in deps.get(name, []):
            e = dep_list.setdefault(
                d,
                {
                    "name": d,
                    "title": COMPONENTS[d]["title"],
                    "why": why,
                    "enabled": states[d].get("state") == "enabled",
                },
            )
            if why not in e["why"]:
                e["why"] += "; " + why
        run = checks.get(name) or {}
        out.append(
            {
                "name": name,
                "title": meta["title"],
                "desc": meta["desc"],
                "core": bool(meta.get("core")),
                "state": state,
                "since": st.get("since"),
                "user": st.get("user"),
                "job": st.get("job"),
                "error": st.get("error"),
                "mode": st.get("mode"),
                "seed_enabled": _seed_enabled(cfg, name),
                "depends_on": list(dep_list.values()),
                "required_by": [
                    {"name": r, "title": COMPONENTS[r]["title"], "enabled": states[r].get("state") == "enabled"}
                    for r in rdeps.get(name, [])
                ],
                "can_toggle": not meta.get("core"),
                "can_reapply": bool(meta.get("deploy")) and not meta.get("core"),
                "health": component_health(name, state, checks, alerts),
                "checks_ts": run.get("ts"),
                "checks_total": run.get("total", 0),
                "checks_failed": run.get("failed", 0),
            }
        )
    return out


def overall(request: web.Request, comps: list[dict] | None = None) -> str:
    comps = comps if comps is not None else components(request)
    alerts = active_alerts(request)
    if any(a.get("severity") == "critical" for a in alerts) or any(c["health"] == "crit" for c in comps):
        return "crit"
    if alerts or any(c["health"] == "warn" for c in comps):
        return "warn"
    if latest(request) is None:
        return "nodata"
    return "ok"


def chrome(request: web.Request) -> dict:
    """Sidebar/header context; must never fail."""
    out = {
        "site": None,
        "hostname": socket.gethostname(),
        "alerts": 0,
        "alerts_crit": 0,
        "migrator": False,
        "seed": False,
        "deployed": False,
        "busy": None,
        "licence": None,
        "mark": None,
        "controller": None,
    }
    try:     # 1.20.0: the multi-controller — the active node and the standbys ready to take the role
        from tulpar import controller_role, ext
        info, replica = controller_role.info(), ext.module("tulpar.controller.replica")
        if info and replica is not None:
            st = replica.monitor_status()
            now = time.time()
            standbys = [n for n in info.get("nodes") or [] if n != st.get("active")]
            ready = sum(1 for n in standbys if now - float(((st.get("standbys") or {}).get(n) or {}).get("ok_at")
                                                          or 0) <= replica.STALE)
            out["controller"] = {"active": st.get("active") or "—", "ready": ready, "total": len(standbys)}
    except Exception as exc:  # noqa: BLE001
        log.warning("the multi-controller in the header: %s", exc)
    try:
        from .views import licence as licence_view
        out["licence"] = licence_view.banner(request)      # 1.17.0: what the site must know of its licence
        out["mark"] = licence_view.mark(request)           # 1.19.0: «Демо» or «Тестовая» beside the product's name
    except Exception as exc:  # noqa: BLE001
        log.warning("licence banner: %s", exc)
    try:
        from . import integrity as integrity_view
        out["integrity"] = integrity_view.banner()          # 1.23.0: this console's own package integrity, if broken
    except Exception as exc:  # noqa: BLE001
        log.warning("integrity banner: %s", exc)
    try:
        from .views import clusterpower
        out["power"] = clusterpower.banner(request)          # 1.56.0: a cluster powered off, or on its way
    except Exception as exc:  # noqa: BLE001
        log.warning("power banner: %s", exc)
    try:
        c = ctx(request)
        out["seed"] = c.seed_path.exists()
        out["deployed"] = (c.state_dir / ".deployed").exists()
        cfg, _w, _e = model(request)
        if cfg:
            out["site"] = f"{cfg['site']['name']} ({cfg['site']['domain']})"
        out["migrator"] = lifecycle(request).is_enabled("migrator")
        al = active_alerts(request)
        out["alerts"] = len(al)
        out["alerts_crit"] = sum(1 for a in al if a.get("severity") == "critical")
        out["busy"] = busy(request)
    except Exception as exc:  # noqa: BLE001
        log.warning("chrome context: %s", exc)
    return out


def audit(request: web.Request, limit: int = 1000) -> list[dict]:
    return lifecycle(request).audit_tail(limit)


def now() -> float:
    return time.time()
