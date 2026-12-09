# SPDX-License-Identifier: BUSL-1.1
"""Who may call which route, and the audit of every request (docs/STAGE5.md §2–3).

``RULES`` maps every route of the console and of the REST API (method class, canonical path) to the privilege it
needs; a route without a rule is refused (fail closed) — a unit test enumerates all routes. Routes with ``{cluster}``
in their path are checked at that cluster's scope. ``rbac_mw`` refuses before the handler runs (403, audited);
``audit_mw`` writes one record per request: reads as ``access`` (when enabled), changes as ``change`` — a change is
refused when its record cannot be written.
"""
from __future__ import annotations

import hashlib
import logging
import re
import time

from aiohttp import web

from tulpar.web import app as core

from ..security import rbac
from ..security.service import AuditUnavailable, Identity

log = logging.getLogger("ozek.access")
READ = ("GET", "HEAD", "OPTIONS")
NO_GRANTS = rbac.Grants()      # nothing is allowed: what a request without a session holds (rbac_mw)

PUBLIC = {"/login", "/logout", "/favicon.ico", "/ui", "/api/login", "/api/logout",
          "/api/session", "/{tail}", "/iac/providers/{tail}",     # 1.31.0: the provider's mirror (tofu init)
          "/ui/devices/{name}"}     # 1.52.0: the CC0 device library's photos, like the rest of /ui (ozek.web.devices)

# (methods, canonical path) → privilege; "R" = GET/HEAD, "W" = any other method
RULES: dict[tuple[str, str], str] = {}


def _r(kind: str, priv: str, *paths: str) -> None:
    for p in paths:
        RULES[(kind, p)] = priv


_r("R", "view", "/", "/components", "/components/{name}", "/jobs", "/jobs/{id}", "/monitoring", "/monitoring/nodes",
   "/monitoring/nodes/{name}", "/monitoring/storage", "/monitoring/storage/{id}", "/monitoring/ceph",
   "/monitoring/guests", "/monitoring/checks", "/alerts", "/alerts/{id}", "/reports", "/reports/{id}",
   "/reports/{id}/report.{fmt}", "/help", "/help/api", "/help/api/openapi.json", "/site", "/site/diff", "/topology",
   "/topology/guest", "/topology/{cluster}/guests/{vmid}", "/availability", "/availability/new",
   "/availability/{cluster}/{name}", "/availability/{cluster}/{name}/edit", "/hardware", "/hardware/{node}", "/san",
   "/hoststore",
   "/san/attach", "/san/iscsi", "/fabric", "/k8s", "/k8s/preview", "/k8s/ingress", "/k8s/ingress/routes/new",
   "/k8s/ingress/routes/{name}", "/k8s/ingress/middlewares/new", "/k8s/ingress/middlewares/{name}", "/tuning",
   "/api/info", "/api/schema", "/api/jobs", "/api/jobs/{id}", "/api/jobs/{id}/log", "/api/cluster",
   "/api/components", "/api/acceptance/reports", "/api/acceptance/reports/{id}",
   "/api/acceptance/reports/{id}/protocol.{fmt}", "/api/wizard/defaults")
_r("R", "audit.read", "/journal", "/journal.csv", "/api/audit", "/audit", "/audit/export.{fmt}")
_r("R", "site.manage", "/site/site.yaml", "/wizard", "/wizard/draft.yaml", "/api/seed")
_r("R", "settings.manage", "/settings")
_r("R", "security.manage", "/security")
_r("R", "migrate.run", "/migrate", "/api/migrate/status", "/api/migrate/sessions/{sid}",
   "/api/migrate/sessions/{sid}/vms", "/api/migrate/targets", "/api/migrate/targets/nodes",
   "/api/migrate/targets/nodes/{node}/storage", "/api/migrate/targets/nodes/{node}/network",
   "/api/migrate/targets/vnets", "/api/migrate/targets/nextid", "/api/migrate/jobs",
   "/migration", "/migration/sources", "/migration/waves/new", "/migration/waves/{wid}",
   "/migration/agents", "/migration/agents/download/{name}",                             # 1.50.0: the agents
   "/migration/reports", "/migration/reports.csv", "/migration/waves/{wid}/report.csv")  # 1.51.0: reports
_r("W", "components.manage", "/components/{name}/plan", "/components/{name}/run", "/api/components/{name}/plan",
   "/api/components/{name}/{action}", "/api/deploy")
_r("W", "acceptance.run", "/components/{name}/check", "/api/acceptance/run",
   "/api/components/{name}/check", "/fabric/check", "/k8s/check")
_r("W", "jobs.manage", "/jobs/{id}/cancel", "/api/jobs/{id}/cancel")
_r("W", "alerts.ack", "/alerts/{id}/ack")
_r("W", "view", "/reports/build")
_r("W", "settings.manage", "/settings", "/settings/test-notify")
_r("W", "vm.allocate", "/topology/{cluster}/guests/{vmid}/move", "/topology/{cluster}/guests/{vmid}/move/run")
_r("W", "ha.manage", "/topology/{cluster}/nodes/{node}/maintenance", "/availability/new", "/availability/reconcile",
   "/availability/{cluster}/{name}/edit", "/availability/{cluster}/{name}/delete")
_r("W", "storage.manage", "/san/rescan", "/san/attach", "/san/iscsi")
_r("W", "network.manage", "/fabric/apply")
# stage 11: services (docs/STAGE11.md §5)
_r("R", "view", "/services", "/services/new", "/services/{name}")
_r("W", "services.manage", "/services/plan", "/services/create", "/services/{name}/reapply",
   "/services/{name}/delete", "/services/{name}/switchover")
_r("W", "acceptance.run", "/services/check")
_r("W", "services.secrets", "/services/{name}/reveal", "/services/{name}/openbao/init",
   "/services/{name}/openbao/unseal")
# stage 11: configuration management (docs/STAGE11.md §6)
# the audit of 1.18.0, SVC-04: what automation is made of — the variables of an inventory, the files of a project, the
# variables of a template — and the logs of its runs are for those who run it; «Просмотр» sees the lists
_r("R", "view", "/cm/ansible", "/cm/ansible/inventories", "/cm/ansible/credentials", "/cm/ansible/projects",
   "/cm/ansible/templates", "/cm/ansible/runs", "/cm/ansible/schedules")
_r("R", "cm.run", "/cm/ansible/inventories/{name}", "/cm/ansible/projects/{name}", "/cm/ansible/templates/{name}",
   "/cm/ansible/adhoc")
_r("W", "cm.manage", "/cm/ansible/inventories", "/cm/ansible/inventories/{name}",
   "/cm/ansible/inventories/{name}/delete",
   "/cm/ansible/credentials", "/cm/ansible/credentials/{name}/delete", "/cm/ansible/projects",
   "/cm/ansible/projects/{name}/file", "/cm/ansible/projects/{name}/delete", "/cm/ansible/templates",
   "/cm/ansible/templates/{name}/delete", "/cm/ansible/schedules", "/cm/ansible/schedules/{name}/delete",
   "/cm/ansible/adhoc")
_r("W", "cm.run", "/cm/ansible/templates/{name}/run", "/cm/ansible/runs/{id}/cancel")
_P = "/cm/puppet/{inst}"
_r("R", "view", "/cm/puppet", _P, f"{_P}/nodes", f"{_P}/nodes/{{certname}}", f"{_P}/groups", f"{_P}/groups/{{name}}",
   f"{_P}/environments", f"{_P}/certificates", f"{_P}/reports", f"{_P}/agents")
_r("R", "cm.run", f"{_P}/environments/{{env}}", f"{_P}/reports/{{hash}}")    # the code and what a run changed (SVC-04)
_r("W", "cm.manage", f"{_P}/nodes/{{certname}}", f"{_P}/groups", f"{_P}/push", f"{_P}/groups/{{name}}/{{action}}",
   f"{_P}/environments", f"{_P}/environments/{{env}}/file", f"{_P}/environments/{{env}}/deploy",
   f"{_P}/environments/{{env}}/rollback", f"{_P}/environments/{{env}}/delete", f"{_P}/autosign",
   f"{_P}/certificates/{{certname}}/{{action}}", f"{_P}/agents/install")
_r("W", "cm.run", f"{_P}/agents/run")
_J = "/cm/jenkins/{inst}"
_r("R", "view", "/cm/jenkins", _J, f"{_J}/pipelines", f"{_J}/credentials", f"{_J}/agents")
_r("R", "cm.run", f"{_J}/pipelines/{{name}}", f"{_J}/pipelines/{{name}}/builds/{{n}}")   # its logs (SVC-04)
_r("W", "cm.manage", f"{_J}/pipelines", f"{_J}/pipelines/{{name}}/{{action}}", f"{_J}/credentials",
   f"{_J}/credentials/{{id}}/delete", f"{_J}/agents/{{node}}/{{action}}")
_r("W", "cm.run", f"{_J}/pipelines/{{name}}/run", f"{_J}/pipelines/{{name}}/builds/{{n}}/{{action}}")
_r("W", "k8s.manage", "/k8s/plan", "/k8s/apply", "/k8s/remove")
_r("W", "k8s.ingress", "/k8s/ingress/replicas", "/k8s/ingress/apply", "/k8s/ingress/routes/new",
   "/k8s/ingress/routes/{name}", "/k8s/ingress/routes/{name}/delete", "/k8s/ingress/middlewares/new",
   "/k8s/ingress/middlewares/{name}", "/k8s/ingress/middlewares/{name}/delete")
_r("W", "site.manage", "/tuning/profile", "/tuning/rule", "/wizard/step/{n}", "/wizard/reset", "/api/seed",
   "/api/seed/validate", "/api/nodes/probe")
_r("W", "security.manage", "/security/samba", "/security/providers", "/security/providers/{id}/delete",
   "/security/providers/{id}/test", "/security/roles", "/security/roles/{name}/delete", "/security/bindings",
   "/security/bindings/delete", "/security/audit", "/security/proxies", "/security/sessions/end",
   "/security/pool-networks", "/security/pool-networks/delete", "/security/sinks",
   "/security/sinks/apply-nodes", "/security/sinks/{name}/delete", "/security/sinks/{name}/test",
   "/security/apps", "/security/apps/{name}/{action}")
_r("W", "audit.read", "/audit/verify")
_r("W", "migrate.run", "/api/migrate/probe", "/api/migrate/sessions", "/api/migrate/sessions/{sid}",
   "/api/migrate/sessions/{sid}/close", "/api/migrate/plan", "/api/migrate/plan/validate", "/api/migrate/plan/yaml",
   "/api/migrate/plan/import", "/api/migrate/run", "/api/migrate/jobs/{job_id}/cancel",
   # 1.45.0: the waves (docs/STAGE45.md); the API decides again by the person's own rights
   "/migration/settings", "/migration/waves", "/migration/waves/{wid}/edit", "/migration/waves/{wid}/start",
   "/migration/waves/new/placement", "/migration/waves/new/create",                        # 1.51.0: the step
   "/migration/waves/{wid}/cancel", "/migration/waves/{wid}/delete", "/migration/transfers/{tid}/sync",
   "/migration/transfers/{tid}/test", "/migration/transfers/{tid}/test-end", "/migration/transfers/{tid}/retry",
   "/migration/transfers/{tid}/cancel")
_r("W", "migrate.cutover", "/migration/transfers/{tid}/cutover")
_r("W", "migrate.sources", "/migration/sources", "/migration/sources/{sid}", "/migration/sources/{sid}/delete",
   "/migration/probe", "/migration/agents/code", "/migration/agents/{aid}/retire")


# routes whose handlers check the object's own scopes (the guest's node and its site): the middleware lets
# through a user with the privilege at the cluster or at any site of the cluster's nodes
SITE_CHECKED: set[str] = set()
_r("R", "view", "/guests", "/guests/new", "/guests/{cluster}/{vmid}", "/storages",
   "/storages/{cluster}/{node}/{storage}", "/backups", "/tasks", "/tasks/{cluster}/{node}/{upid}",
   "/tasks/{cluster}/{node}/{upid}/log", "/nodes", "/nodes/{cluster}/{node}")
_r("R", "vm.console", "/guests/{cluster}/{vmid}/console")
_r("W", "vm.power", "/guests/{cluster}/{vmid}/power", "/tasks/{cluster}/{node}/{upid}/stop")
_r("W", "vm.config", "/guests/{cluster}/{vmid}/config", "/guests/{cluster}/{vmid}/disk",
   "/guests/{cluster}/{vmid}/cdrom", "/guests/{cluster}/{vmid}/net", "/guests/{cluster}/{vmid}/live",
   "/guests/{cluster}/{vmid}/live/prepare")
_r("W", "vm.snapshot", "/guests/{cluster}/{vmid}/snapshot")
_r("W", "vm.backup", "/guests/{cluster}/{vmid}/backup", "/guests/{cluster}/{vmid}/restore", "/backups/{cluster}",
   "/backups/{cluster}/{id}/delete", "/backups/{cluster}/{id}/run")
# stage 9: backup (docs/STAGE9.md §10)
_r("R", "view", "/backup", "/backup/copies", "/backup/runs/{id}", "/backup/catalog", "/backup/catalog/{cluster}/{vmid}",
   "/backup/targets", "/backup/tape", "/backup/tests")
_r("R", "backup.manage", "/backup/key")
_r("W", "vm.backup", "/backup/copies/{name}/run", "/backup/catalog/{cluster}/{vmid}/restore",
   "/backup/copy/{id}/verify", "/backup/tests/{name}/run")
_r("W", "backup.manage", "/backup/copies", "/backup/copies/{name}/delete", "/backup/copies/{name}/toggle",
   "/backup/copy/{id}/delete", "/backup/targets/{name}/check", "/backup/targets/{name}/secret",
   "/backup/targets/{name}/prepare", "/backup/targets/{name}/scan", "/backup/tape/{name}/op", "/backup/tests",
   "/backup/tests/{name}/delete", "/backup/key/export", "/backup/key/rotate", "/backup/key/import")
_r("W", "vm.allocate", "/guests/new/{kind}", "/guests/{cluster}/{vmid}/clone", "/guests/{cluster}/{vmid}/migrate",
   "/guests/{cluster}/{vmid}/template", "/guests/{cluster}/{vmid}/delete")
_r("W", "storage.manage", "/storages/{cluster}/{node}/{storage}/delete",
   "/storages/{cluster}/{node}/{storage}/download", "/storages/{cluster}/{node}/{storage}/upload")
_r("W", "node.power", "/nodes/{cluster}/{node}/power")
SITE_CHECKED.update(p for (_k, p) in RULES if p.startswith("/guests/{cluster}/{vmid}"))
SITE_CHECKED.add("/metrics/guests/{cluster}/{vmid}")     # 1.28.0: its handler checks the guest's node and number
# routes of a cluster whose handlers check what a user bound at a pool may (1.14.0): a pool's page, a task of a guest
# of the pool — the middleware lets through a user with the privilege at a pool of the cluster
POOL_CHECKED: set[str] = {"/tasks/{cluster}/{node}/{upid}", "/tasks/{cluster}/{node}/{upid}/log",
                          "/tasks/{cluster}/{node}/{upid}/stop"}

# A page without a cluster or a site in its path is of the whole site — its privilege is checked at «/» — unless it
# shows a user bound to some clusters or sites only their own objects (its handler filters by the session's scope):
# those pages are listed here. Before 1.13 every such page took «Просмотр» anywhere, and 1.13 found 15 of them
# showing every cluster; since 1.13.2 a page added later and not listed is closed to such a user rather than open.
OPEN_READ = frozenset({
    "/", "/help", "/help/api", "/help/api/openapi.json", "/alerts", "/alerts/{id}", "/notify",
    "/monitoring", "/monitoring/nodes", "/monitoring/nodes/{name}", "/monitoring/storage",
    "/monitoring/storage/{id}", "/monitoring/guests", "/monitoring/ceph",
    "/hardware", "/hardware/{node}", "/san", "/san/attach", "/san/iscsi", "/tuning", "/network", "/network/ipam",
    "/network/ipam/segments/{seg}",
    "/racks", "/racks/state",                   # 1.52.0: the API shows a user of some clusters their own nodes
    "/metrics", "/metrics/network", "/metrics/storage", "/metrics/explore", "/metrics/explore.csv",
    "/guests", "/guests/new", "/nodes", "/storages", "/tasks", "/backups", "/drs", "/availability",
    "/pools", "/pools/new", "/inventory",       # 1.14.0: pools of the user's clusters and pools; folders and tags
    "/availability/new", "/backup", "/backup/catalog",
    "/ai", "/ai/chat", "/ai/incidents/{id}", "/ai/runbooks", "/ai/runbooks/{id}", "/automation",
    # VDI (stage 8: rights by cluster): the pools, farms, applications, desktops, sessions, entitlements and the
    # journal of the user's clusters; the thin clients, sign-ins, policies, physical stations and settings — of no
    # cluster — read-only to the staff of a cluster, changed with the right at «/»
    "/vdi", "/vdi/access", "/vdi/apps/new", "/vdi/apps/{name}/edit", "/vdi/desktops", "/vdi/devices",
    "/vdi/devices/{id}", "/vdi/downloads", "/vdi/downloads/{name}", "/vdi/entitlements", "/vdi/farms/new",
    "/vdi/farms/{name}", "/vdi/farms/{name}/edit", "/vdi/journal", "/vdi/journal.csv", "/vdi/logins",
    "/vdi/policies", "/vdi/policies/new", "/vdi/policies/{name}/edit", "/vdi/pools/new", "/vdi/pools/{name}",
    "/vdi/pools/{name}/edit", "/vdi/sessions", "/vdi/settings", "/vdi/stations", "/vdi/stations/new",
    "/vdi/stations/{name}", "/vdi/stations/{name}/edit",
    "/api/info", "/api/schema",
    # 1.18.0: the frame (docs/STAGE18.md §3) — the tree, the panel, search and «Действия» cut by the session
    "/api/ui/tree/{view}", "/api/ui/recent", "/api/ui/actions", "/api/ui/search", "/search", "/api/ui/path",
    "/sites/{site}",      # 1.18.0: the page of a site (its handler shows the session's own clusters)
    "/profile",           # 1.40.0: the person's own language and theme (the user's menu offers it to everyone)
    # 1.40.0: the administrator's guide — the same for everyone who may open «Справка»
    "/help/guide", "/help/guide/search", "/help/guide/{chapter}", "/help/guide/media/{lang}/{name}",
    "/help/guide/img/{lang}/{name}"})


def open_read(path: str | None) -> bool:
    """A page that shows a user of some clusters or sites their own objects only (``OPEN_READ``)."""
    return bool(path) and path in OPEN_READ


def root_view(path: str | None) -> bool:
    """A read route judged at «/»: no cluster, node or site in its path and not in ``OPEN_READ``."""
    return bool(path) and not open_read(path) and not any(v in path for v in ("{cluster}", "{node}", "{site}"))


class Scope:
    """What a session bound to some clusters or sites may see (``scope_of`` gives None for the whole site): one
    answer for every page — before 1.13.2 the monitor's data, the pages of nodes, the backup section, the assistant,
    «Автоматизация», VDI, «Метрики» and the pages of EVI each had their own, and they differed at the edges."""

    def __init__(self, grants: rbac.Grants, cfg: dict | None, priv: str = "view"):
        from .. import topology
        self.grants, self.priv = grants, priv
        self.nm = topology.node_map(cfg) if cfg else {}
        self._sites: dict[str, tuple[str, ...]] = {}
        for e in self.nm.values():
            if e.get("cluster") and e.get("site") and e["site"] not in self._sites.get(e["cluster"], ()):
                self._sites[e["cluster"]] = (*self._sites.get(e["cluster"], ()), e["site"])

    def node(self, name: object) -> bool:
        """A node of the model in the session's clusters or sites (1.28.0: or bound at the node itself)."""
        e = self.nm.get(str(name or ""))
        return e is not None and may(self.grants, self.priv, e.get("cluster"), e.get("site"), node=str(name))

    def cluster(self, name: object) -> bool:
        """A cluster the session may see: bound to it, or to a site of its nodes."""
        c = str(name or "")
        return bool(c) and (may(self.grants, self.priv, c) or
                            any(self.grants.allowed(self.priv, (f"/site/{s}",)) for s in self._sites.get(c, ())))

    def obj(self, node: object = None, cluster: object = None) -> bool:
        """An object by its node and/or cluster; one of no known place is of the whole site (hidden)."""
        e = self.nm.get(str(node or "")) or {}
        c, s = (str(cluster) if cluster else None) or e.get("cluster"), e.get("site")
        if not (c or s):
            return False
        return may(self.grants, self.priv, c, s) if e else self.cluster(c)

    def guest(self, node: object = None, cluster: object = None, pool: object = None, *, vmid: object = None,
              folders: tuple | list = (), tags: tuple | list = ()) -> bool:
        """A guest by its node, cluster and pool (1.14.0: a user bound at a pool sees its guests; 1.28.0: at its node,
        at the guest itself, at its folder or one above it, at one of its tags)."""
        if self.obj(node, cluster):
            return True
        e = self.nm.get(str(node or "")) or {}
        c = (str(cluster) if cluster else None) or e.get("cluster")
        return bool(c) and may(self.grants, self.priv, c, e.get("site"), str(pool) if pool else None,
                               node=str(node) if node else None, vmid=vmid, folders=folders, tags=tags)


def guest_marks(tags: object, cfg: dict | None) -> dict[str, tuple]:
    """A guest's folders (its folder and those above it) and its tags as people see them, from its EVI tags — its
    scopes besides its cluster, site, pool, node and number (1.28.0, as the API's ``res_inventory.scopes``)."""
    from ..inventory import folders as F
    raw = [str(t) for t in tags] if isinstance(tags, (list, tuple)) else F.split_tags(tags)
    return {"folders": F.chain(F.folder_of(raw), F.by_id((cfg or {}).get("folders") or [])),
            "tags": tuple(F.shown(raw))}


def scope_of(request: web.Request, cfg: dict | None = None, priv: str = "view") -> Scope | None:
    """None — the session sees the whole site (no access control, or ``priv`` at «/»); else its :class:`Scope`."""
    grants = request.get("grants")
    if grants is None or grants.allowed(priv, ()):
        return None
    if cfg is None:
        from . import data
        cfg = data.model(request)[0]
    return Scope(grants, cfg, priv)


def register(kind: str, priv: str, *paths: str) -> None:
    """For page modules that add routes (the rule lives next to the handler)."""
    _r(kind, priv, *paths)
    _PATTERNS.clear()
    _READ_PATTERNS.clear()


_PATTERNS: list[tuple[re.Pattern, str, str]] = []


def _patterns() -> list[tuple[re.Pattern, str, str]]:
    if not _PATTERNS:
        rows = []
        for (kind, path), priv in RULES.items():
            if kind != "W":
                continue
            rx = re.sub(r"\\\{(\w+)\\\}", r"(?P<\1>[^/]+)", re.escape(path))
            rows.append((path.count("{"), re.compile(f"^{rx}$"), path, priv))
        _PATTERNS.extend((rx, path, priv) for _n, rx, path, priv in sorted(rows, key=lambda r: r[0]))
    return _PATTERNS


def change_rule(path: str) -> tuple[str, dict] | None:
    """(privilege, path parameters) of a change (POST) to ``path`` — for hiding forms the user cannot submit."""
    path = path.split("?", 1)[0].split("#", 1)[0]
    for rx, _canon, priv in _patterns():
        m = rx.match(path)
        if m:
            return priv, m.groupdict()
    return None


_READ_PATTERNS: dict[str, list[tuple[re.Pattern, str, str]]] = {}


def _read_patterns(first: str) -> list[tuple[re.Pattern, str, str]]:
    """The read rules of the pages under the first segment ``first`` of a path, literal paths before those with
    parameters (as the router reaches them)."""
    if not _READ_PATTERNS:
        rows = []
        for (kind, path), priv in RULES.items():
            if kind != "R":
                continue
            rx = re.sub(r"\\\{(\w+)\\\}", r"(?P<\1>[^/]+)", re.escape(path))
            rows.append((path.count("{"), path.split("/")[1], re.compile(f"^{rx}$"), path, priv))
        for _n, seg, rx, path, priv in sorted(rows, key=lambda r: r[0]):
            _READ_PATTERNS.setdefault(seg, []).append((rx, path, priv))
    return _READ_PATTERNS.get(first, [])


def may_open(request: web.Request, grants: rbac.Grants, href: str) -> bool | None:
    """Whether the session may open the page a link leads to — the decision of :func:`rbac_mw` by the path; None for
    a path of no read rule (public, static, a page of a path with slashes in a parameter: the middleware decides)."""
    path = href.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        return None
    for rx, canon, priv in _read_patterns(path.split("/")[1]):
        m = rx.match(path)
        if m:
            return decide(grants, True, priv, scopes_for(request, canon, m.groupdict(), grants), canon)
    return None


def may(grants: rbac.Grants | None, priv: str, cluster: str | None = None, site: str | None = None,
        pool: str | None = None, *, node: str | None = None, vmid: int | str | None = None,
        folders: tuple | list = (), tags: tuple | list = ()) -> bool:
    """The check of ``rbac_mw`` for one object (its cluster and site; a guest — its pool too; 1.28.0: a node's or a
    guest's own scopes, as the API checks them — the node, the guest, its folders and its tags)."""
    if grants is None:
        return False
    scopes = rbac.scopes_of(cluster, site, pool, node=node, vmid=vmid, folders=folders, tags=tags)
    return grants.allowed(priv, scopes) if (priv in rbac.GLOBAL or scopes) else grants.anywhere(priv)


def bindings_seen(request: web.Request, rows: list[dict]) -> list[dict]:
    """The rows of a tab «Права» (``{"subject": …}``) the session may see: every one for an administrator of the
    security (``security.manage`` — the section «Безопасность» shows them all anyway), its own (its user and its
    groups) for anyone else: who holds which role on the platform is not for every reader of a VM (the review of
    1.18.0 — a read-only user of one cluster saw every administrator)."""
    grants = request.get("grants")
    if grants is None or may(grants, "security.manage"):
        return rows
    from tulpar import realms
    sess = request.get("session") or core._session(request)
    if sess is None:
        return []
    mine = {realms.canonical(f"user:{sess.user}").casefold()} | \
        {realms.canonical(f"group:{g}").casefold() for g in getattr(sess, "groups", None) or []}
    return [r for r in rows if realms.canonical(str(r.get("subject") or "")).casefold() in mine]


def require(request: web.Request, priv: str, cluster: str | None = None, site: str | None = None,
            pool: str | None = None) -> None:
    """The precise check of an object-level action inside a handler (the middleware checked the route): 403 and an
    audit record when not allowed."""
    grants = request.get("grants")
    if grants is None or may(grants, priv, cluster, site, pool):
        return
    request.app["security"].audit(record(request, type="denied", action=priv, result="denied",
                                         object=safe_path(request),
                                         scope=",".join(rbac.scopes_of(cluster, site, pool))))
    raise web.HTTPForbidden(text=f"Недостаточно прав: «{rbac.title(priv)}» ({priv}) для этого объекта.")


def require_root(request: web.Request, priv: str) -> None:
    """The privilege at «/» (a setting of the platform as a whole, e.g. the VDI portal of every cluster)."""
    grants = request.get("grants")
    if grants is None or grants.allowed(priv, ()):
        return
    request.app["security"].audit(record(request, type="denied", action=priv, result="denied",
                                         object=safe_path(request), scope="/"))
    raise web.HTTPForbidden(text=f"Недостаточно прав: «{rbac.title(priv)}» ({priv}) на всю платформу («/»).")


def canonical(request: web.Request) -> str | None:
    route = request.match_info.route
    res = getattr(route, "resource", None)
    return getattr(res, "canonical", None) if res is not None else None


def rule_of(request: web.Request) -> str | None:
    """The privilege of the route (None — public) — KeyError for a route without a rule."""
    path = canonical(request)
    if path is None or path in PUBLIC:
        return None
    return RULES[("R" if request.method in READ else "W", path)]


def requirement(request: web.Request, grants: rbac.Grants | None = None) -> tuple[str | None, tuple[str, ...]]:
    """(privilege or None for public, scopes of the object) — KeyError for a route without a rule."""
    priv = rule_of(request)
    if priv is None:
        return None, ()
    return priv, scopes_for(request, canonical(request) or "", request.match_info, grants)


# pages of the cluster of the platform (the controller's), no cluster in their path: that cluster is their scope —
# before 1.13.2 their handler answered 404 to a user of another cluster after the middleware had let him in
PLATFORM_CLUSTER = frozenset({"/monitoring/ceph"})


def scopes_for(request: web.Request, path: str, params, grants: rbac.Grants | None = None) -> tuple[str, ...]:
    """The scopes of the object of the route ``path`` with the parameters ``params`` (``grants`` — of the session:
    since 1.14.0 a route checked precisely by its handler is passed by a user bound at a pool of its cluster)."""
    cluster, node = params.get("cluster"), params.get("node")
    grants = grants if grants is not None else request.get("grants")
    if path in PLATFORM_CLUSTER:
        own = platform_cluster(request)
        return rbac.scopes_of(own) + cluster_sites(request, own) if own else ()
    if path in POOL_CHECKED and cluster:    # the handler checks the pool precisely (1.14.0)
        pools = grants.pool_scopes(cluster) if grants is not None else ()
        return rbac.scopes_of(cluster, node_site(request, node) if node else None, node=node) + \
            (cluster_sites(request, cluster) if not node else ()) + pools + _objects(grants, cluster, params)
    if path in SITE_CHECKED and cluster and not node:  # the handler checks the guest's node and site precisely
        pools = grants.pool_scopes(cluster) if grants is not None else ()   # 1.14.0: and its pool
        return rbac.scopes_of(cluster) + cluster_sites(request, cluster) + pools + _objects(grants, cluster, params)
    if node and not cluster:      # a page of a node: its cluster too (before 1.13.2 only its site — a user of the
        cluster = node_cluster(request, node)          # cluster was refused his own node, «Оборудование» of evi05)
    return rbac.scopes_of(cluster, node_site(request, node) if node else None, node=node)


def _objects(grants: rbac.Grants | None, cluster: str, params) -> tuple[str, ...]:
    """The session's object scopes a route of a guest lets through to its handler, which checks the guest's own
    (1.28.0): a node of the cluster, a folder, a tag — and of the guests only the route's own."""
    if grants is None:
        return ()
    vmid = str(params.get("vmid") or "")
    own = f"/cluster/{cluster}/vm/{vmid}" if vmid else None
    head = f"/cluster/{cluster}/vm/"
    return tuple(s for s in grants.object_scopes(cluster) if not s.startswith(head) or s == own)


# 1.25.0: the changes the console makes through the integration API — the API checks each operation's own privilege
# (``vm.power.start``…), so the page lets through whoever holds the route's group or any operation of it
THROUGH_API: set[str] = {"/guests/{cluster}/{vmid}/power", "/guests/{cluster}/{vmid}/snapshot",
                         "/guests/{cluster}/{vmid}/template", "/guests/{cluster}/{vmid}/delete",
                         "/guests/{cluster}/{vmid}/clone", "/guests/{cluster}/{vmid}/migrate",
                         "/guests/{cluster}/{vmid}/config", "/guests/{cluster}/{vmid}/live",
                         "/guests/{cluster}/{vmid}/live/prepare", "/guests/{cluster}/{vmid}/disk",
                         "/guests/{cluster}/{vmid}/cdrom", "/guests/{cluster}/{vmid}/net",
                         "/guests/new/{kind}",
                         # 1.26.0 (stage 2b): the content of storages
                         "/storages/{cluster}/{node}/{storage}/delete", "/storages/{cluster}/{node}/{storage}/download",
                         "/storages/{cluster}/{node}/{storage}/upload",
                         # nodes: power, EVI tasks stopped
                         "/nodes/{cluster}/{node}/power", "/tasks/{cluster}/{node}/{upid}/stop",
                         # SDN: zones, VNets, subnets, apply and rollback
                         "/network/{cluster}/sdn/zones", "/network/{cluster}/sdn/vnets",
                         "/network/{cluster}/sdn/subnets", "/network/{cluster}/sdn/{kind}/{id}/delete",
                         "/network/{cluster}/sdn/{action}",
                         # components: the plan, a run, a check
                         "/components/{name}/plan", "/components/{name}/run", "/components/{name}/check",
                         # 1.27.0 (stage 2c): the firewall of clusters
                         "/network/{cluster}/firewall/options", "/network/{cluster}/firewall/platform",
                         "/network/{cluster}/firewall/rules", "/network/{cluster}/firewall/rules/{op}",
                         "/network/{cluster}/firewall/groups/{group}/rules",
                         "/network/{cluster}/firewall/groups/{group}/rules/{op}",
                         "/network/{cluster}/firewall/{what}", "/network/{cluster}/firewall/{what}/{op}",
                         # … of nodes and guests
                         "/network/{cluster}/nodes/{node}/firewall/options",
                         "/network/{cluster}/nodes/{node}/firewall/rules",
                         "/network/{cluster}/nodes/{node}/firewall/rules/{op}",
                         "/guests/{cluster}/{vmid}/firewall/options", "/guests/{cluster}/{vmid}/firewall/rules",
                         "/guests/{cluster}/{vmid}/firewall/rules/{op}", "/guests/{cluster}/{vmid}/firewall/ipsets",
                         "/guests/{cluster}/{vmid}/firewall/ipsets/{op}",
                         # the network of nodes
                         "/network/{cluster}/nodes/{node}/ifaces", "/network/{cluster}/nodes/{node}/ifaces/{op}",
                         "/network/{cluster}/nodes/{node}/{action}",
                         # a node's HA maintenance
                         "/topology/{cluster}/nodes/{node}/maintenance",
                         # the availability groups
                         "/availability/new", "/availability/reconcile", "/availability/{cluster}/{name}/edit",
                         "/availability/{cluster}/{name}/delete",
                         # DRS
                         "/drs/{cluster}/refresh", "/drs/{cluster}/apply", "/drs/{cluster}/dismiss",
                         "/drs/{cluster}/settings", "/drs/{cluster}/rules", "/drs/{cluster}/rules/{name}/delete",
                         "/drs/{cluster}/nodes/{node}/maintenance",
                         # 1.28.0 (stage 2d): the automation's proposals
                         "/automation/{id}/approve", "/automation/{id}/reject",
                         # … the AI duty
                         "/ai/duty/settings", "/ai/duty/procedures/{id}/run"}


def decide(grants: rbac.Grants, read: bool, priv: str, scopes: tuple[str, ...], path: str | None) -> bool:
    """The decision of :func:`rbac_mw` for a route and the scopes of its object."""
    if not read and path in THROUGH_API:
        return any(decide(grants, False, p, scopes, None) for p in (priv, *rbac.operations_of(priv)))
    if read and not scopes and priv not in rbac.GLOBAL:
        # a page without its object's cluster or site: open anywhere only if it filters by the session (OPEN_READ)
        return grants.anywhere(priv) if open_read(path) else grants.allowed(priv, ())
    return grants.allowed(priv, scopes) if (priv in rbac.GLOBAL or scopes) else grants.anywhere(priv)


def cluster_sites(request: web.Request, cluster: str) -> tuple[str, ...]:
    """Site scopes of the nodes of a cluster (a pre-check; the handler checks the object's own site)."""
    try:
        from .. import topology
        from . import data
        cfg, _w, _e = data.model(request)
        cl = topology.cluster(cfg, cluster) or {}
        nm = topology.node_map(cfg)
        return tuple(sorted({f"/site/{nm[n]['site']}" for n in cl.get("nodes") or [] if n in nm}))
    except Exception:  # noqa: BLE001
        return ()


def node_site(request: web.Request, node: str | None) -> str | None:
    """The site of a node of the model (for site-scoped bindings)."""
    if not node:
        return None
    try:
        from .. import topology
        from . import data
        cfg, _w, _e = data.model(request)
        return (topology.node_map(cfg).get(node) or {}).get("site")
    except Exception:  # noqa: BLE001 - no model: only the cluster scope counts
        return None


def platform_cluster(request: web.Request) -> str | None:
    """The cluster of the controller."""
    try:
        from .. import topology
        from . import data
        return topology.local_cluster(data.model(request)[0])
    except Exception:  # noqa: BLE001 - no model: the handler decides
        return None


def node_cluster(request: web.Request, node: str | None) -> str | None:
    """The cluster of a node of the model."""
    if not node:
        return None
    try:
        from .. import topology
        from . import data
        cfg, _w, _e = data.model(request)
        return (topology.node_map(cfg).get(node) or {}).get("cluster")
    except Exception:  # noqa: BLE001 - no model: the site alone counts
        return None


def session_grants(request: web.Request, sess) -> rbac.Grants:
    """Grants of the session (computed at login; recomputed when the policy changed or for an API session)."""
    sec = request.app["security"]
    version = sec.policy_version()
    grants = getattr(sess, "grants", None)
    if grants is None or getattr(sess, "policy_version", None) != version:
        ident = Identity(user=sess.user, provider=getattr(sess, "provider", None) or sess.user.rsplit("@", 1)[-1],
                         groups=list(getattr(sess, "groups", None) or []),
                         legacy_admin=bool(getattr(sess, "legacy_admin", True)))
        grants = sec.grants(ident)
        sess.grants, sess.policy_version = grants, version
    return grants


def client(request: web.Request) -> str:
    return request.remote or "?"


def sid_hash(request: web.Request) -> str | None:
    sid = request.cookies.get(core.SESSION_COOKIE)
    return hashlib.sha256(sid.encode()).hexdigest()[:16] if sid else None


def safe_path(request: web.Request) -> str:
    """The request path with the values of secret route parameters (``/pxe/enroll/{token}``) masked."""
    from ..security.audit import SECRET_KEY_RE
    path = request.path
    for k, v in request.match_info.items():
        if v and SECRET_KEY_RE.search(str(k)):
            path = path.replace(v, "***")
    return path


def record(request: web.Request, **kw) -> dict:
    sess = request.get("session") or core._session(request)   # the session the request was accepted with
    base = {"user": getattr(sess, "user", None) or request.get("user"), "provider": getattr(sess, "provider", None),
            "ip": client(request), "session": sid_hash(request), "method": request.method, "path": safe_path(request)}
    grants = getattr(sess, "grants", None)
    if grants is not None:
        base["roles"] = list(grants.roles)
    base.update(kw)
    return base


@web.middleware
async def rbac_mw(request: web.Request, handler):
    try:
        priv = rule_of(request)
    except KeyError:
        log.error("route without an access rule: %s %s", request.method, canonical(request))
        request.app["security"].audit(record(request, type="denied", action="route-without-rule", result="denied",
                                             object=canonical(request)))
        raise web.HTTPForbidden(text="Маршрут без правила доступа — запрещено") from None
    # the session the auth middleware accepted (ui_auth, auth_mw) — never a second look-up: a session that ended
    # between the two used to reach the handler with no check at all (AUTH-01)
    sess = request.get("session")
    # deny by default: handlers read request["grants"], and «no grants» must never mean «everything is allowed»
    # in an application with this middleware (None stays the mark of an application without access control)
    request["grants"] = NO_GRANTS
    if priv is None:
        if sess is not None:      # a public page shown to a signed-in person (the «not found» page): their menu
            request["grants"] = session_grants(request, sess)
        return await handler(request)
    if sess is None:
        if (request.method, request.path) in core.PUBLIC:   # GET /api/ui/path: its handler answers «nothing»
            return await handler(request)
        request.app["security"].audit(record(request, type="denied", action=priv, result="denied",
                                             object=canonical(request), reason="нет сессии"))
        if request.path.startswith("/api/"):
            return web.json_response({"error": "требуется вход"}, status=401)
        raise web.HTTPForbidden(text="Сессия истекла — войдите снова")
    grants = session_grants(request, sess)
    scopes = scopes_for(request, canonical(request) or "", request.match_info, grants)
    ok = decide(grants, request.method in READ, priv, scopes, canonical(request))
    if not ok:
        request.app["security"].audit(record(request, type="denied", action=priv, result="denied",
                                             object=canonical(request), scope=",".join(scopes) or "/"))
        title = rbac.title(priv)
        if request.path.startswith("/api/"):
            return web.json_response({"error": f"недостаточно прав: {title} ({priv})"}, status=403)
        raise web.HTTPForbidden(text=f"Недостаточно прав: «{title}» ({priv}). Обратитесь к администратору.")
    request["grants"] = grants
    return await handler(request)


class OncePerWindow:
    """What is journaled of a key (an address) once in a window: :meth:`said` → how many were held back before this one
    (0: none) when this one is to be journaled, None when it is held back too. The memory of keys is bounded."""

    def __init__(self, window: float, clock=time.monotonic):
        self.window, self.clock = window, clock
        self._said: dict[str, tuple[float, int]] = {}      # key → (when one was last journaled, held back since)

    def said(self, key: str) -> int | None:
        now = self.clock()
        at, held = self._said.get(key, (None, 0))
        if at is not None and 0 <= now - at < self.window:
            self._said[key] = (at, held + 1)
            return None
        self._said.pop(key, None)
        self._said[key] = (now, 0)                          # the newest last: the oldest go first below
        if len(self._said) > 10000:
            for k in list(self._said)[:5000]:
                self._said.pop(k, None)
        return held


# a change asked with no session — of a page without such a method (the catch-all), of the VDI portal: once per address
# in a minute, the next one of a later minute says how many were held back. Up to 1.21.9 each was a record (T-10 of
# the pre-production check, 26.11.2026: 500 requests of no account — 500 records, and a journal that cannot take one
# stops every change of the console); what such a request did is journaled by its own handler (a sign-in, the portal)
ANONYMOUS_CHANGES = OncePerWindow(60.0)

@web.middleware
async def audit_mw(request: web.Request, handler):
    sec = request.app.get("security")
    path = canonical(request)
    if sec is None or path in ("/ui", "/favicon.ico") or request.path.startswith("/ui/") \
            or request.path.startswith("/vdi/api/"):   # the client API journals its own events (not heartbeats)
        return await handler(request)
    change = request.method not in READ and path not in ("/login", "/logout", "/api/login", "/api/logout")
    t0 = time.monotonic()
    if change and (request.get("session") is not None or core._session(request) is not None):
        try:  # a change that cannot be audited is not made
            sec.audit(record(request, type="change-attempt", action=f"{request.method} {path}", result="started",
                             object=path, params=dict(request.match_info)), required=True)
        except AuditUnavailable:
            return web.Response(status=503, text="Журнал аудита недоступен — изменения запрещены до его "
                                                 "восстановления (чтение доступно).")
    status = 500
    try:
        resp = await handler(request)
        status = resp.status
        return resp
    except web.HTTPException as exc:
        status = exc.status
        raise
    finally:
        sess = core._session(request)
        if sess is not None or change:
            held = 0
            if change and sess is None and request.get("session") is None:
                held = ANONYMOUS_CHANGES.said(client(request))
            if change:
                if held is not None:
                    result = "ok" if status < 400 else ("denied" if status in (401, 403) else "failed")
                    if request.get("licence_refused"):  # 1.17.0: refused by the licence, sent back with the reason
                        result = "denied"
                    rec = record(request, type="change", action=f"{request.method} {path}", object=path,
                                 params=dict(request.match_info), status=status, result=result,
                                 ms=int((time.monotonic() - t0) * 1000))
                    if held:
                        rec["held_back"] = held
                    sec.audit(rec)
            elif sec.config().get("audit", {}).get("reads", True) and status != 403:
                sec.audit(record(request, type="access", action=f"{request.method} {path}", object=path,
                                 status=status, result="ok" if status < 400 else "failed",
                                 ms=int((time.monotonic() - t0) * 1000)))
