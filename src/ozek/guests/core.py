# SPDX-License-Identifier: BUSL-1.1
"""The core of the guests' operations (1.25.0, docs/STAGE25.md).

An operation runs as one :class:`Run` of a :class:`Caller` in an :class:`Env`: it reads EVI, checks what the console
checked, and changes through :meth:`Run.call` — journaled in the caller's name with the EVI call and its parameters
(redacted), or, in a dry run, written into the plan instead of being sent. A refusal is :class:`Refused`: the API's
status and problem code with the console's own words."""
from __future__ import annotations

import asyncio
import contextlib
import re
import time
import weakref
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .. import topology
from ..inventory import folders as F
from ..pve import PveApiError
from ..security import rbac
from ..security.audit import redact

CLUSTER_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
VMID_RE = re.compile(r"^[1-9][0-9]{2,8}$")
KINDS = ("qemu", "lxc")
READ = {"qemu": "vm.read", "lxc": "container.read"}
# 1.26.0, the lab's load with changes: the changes of one process list a cluster's guests at most this often (EVI's
# own list says their state a few seconds late anyway — its node reports them in turn)
RESOURCES_TTL = 2.0
SETTLE_MAX = 8       # 1.38.0: guests EVI has not named yet, read from their configuration — at most this many a read
# the changes after which the list is read again: a guest made, removed or moved, or what its rights and its title are
# read from changed (its tags, its pool, its name; a template)
REREAD_AFTER = ("guest.create", "guest.clone", "guest.delete", "guest.migrate", "guest.template",
                "guest.pool")          # 1.31.0 (IaC): a guest moved to a pool reads back in it at once
CHANGED_ELSEWHERE = ("конфигурацию только что изменили в другом месте (другой оператор или средства платформы) — "
                     "откройте страницу заново и повторите")


@dataclass(frozen=True)
class Caller:
    """Who changes: the journal's name (``app:<name>`` or the person), their grants now, their address, the way
    (``api``, ``console``, ``console-local``) and the ``Idempotency-Key`` of the call."""
    name: str
    grants: rbac.Grants
    ip: str
    via: str
    idem: str | None = None


class Refused(Exception):
    """An operation refused: ``status`` (as the API answers it), ``code`` (a problem of ``ozek.api.problems``) and the
    reason in the console's words; ``extra`` — fields of the problem besides (1.27.0: ``errors`` by field)."""

    def __init__(self, status: int, code: str, detail: str, **extra: Any):
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.extra = extra


def invalid(detail: str) -> Refused:
    return Refused(400, "invalid", detail)


def forbidden(detail: str) -> Refused:
    return Refused(403, "forbidden", detail)


def not_found(detail: str) -> Refused:
    return Refused(404, "not-found", detail)


def conflict(detail: str) -> Refused:
    return Refused(409, "conflict", detail)


def quota(detail: str) -> Refused:
    return Refused(409, "quota-exceeded", detail)


def changed() -> Refused:
    return Refused(412, "precondition-failed", CHANGED_ELSEWHERE)


def unavailable(detail: str) -> Refused:
    return Refused(503, "evi-unavailable", detail)


def busy(job: dict | None, said: Callable[[str], str] | None = None) -> Refused:
    """Another platform job runs — one at a time across the console and the API's service (1.34.0): 409 ``busy``,
    tried again after ``Retry-After`` (the IaC provider waits it out); nothing was changed. ``said(title)`` — the
    section's own words (pools, folders, groups)."""
    job = job or {}
    title = str(job.get("title") or job.get("id") or "задание")
    detail = said(title) if said else f"Сейчас выполняется «{title}». Дождитесь завершения."
    return Refused(409, "busy", detail, retry_after=BUSY_RETRY_S)


BUSY_RETRY_S = 15


def upstream(detail: str) -> Refused:
    """A service's server (Jenkins, Puppet — 1.35.0) refused or did not answer a change the platform makes there:
    its words; nothing of the change is kept."""
    return Refused(502, "upstream", detail)


def unlicensed(detail: str) -> Refused:
    """The site's licence does not allow it (a function of the commercial edition, a read-only site)."""
    return Refused(403, "licence", detail)


@dataclass
class Outcome:
    """What an operation did: its message (the console's words), its object (``<cluster>/<vmid>``) and, for a long
    one, the EVI task (its UPID and node); ``data`` — what else the caller is told."""
    message: str
    obj: str
    upid: str | None = None
    node: str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    scopes: tuple[str, ...] = ()           # the object's scopes: who may see the task and cancel it
    cluster: str | None = None             # the task's cluster when the object does not start with it («sdn:c1»)


async def settled(api: Any, rows: list) -> list:
    """EVI's guests with the names of those it lists without one — made a moment ago: ``/cluster/resources`` lists a
    new guest at once, its name and template flag only on pvestatd's next report (up to 10 s; the lab's jobs
    iac37-001 and iac38-001) — read from their configuration (a container's ``hostname``), :data:`SETTLE_MAX` at most;
    one whose configuration cannot be read stays as listed (named by its number)."""
    todo = [i for i, r in enumerate(rows) if isinstance(r, dict) and r.get("type") in ("qemu", "lxc")
            and r.get("node") and str(r.get("vmid") or "").isdigit() and not r.get("name")][:SETTLE_MAX]
    if not todo:
        return rows

    async def one(r: dict) -> dict:
        try:
            conf = await api.get(f"/nodes/{r['node']}/{r['type']}/{int(r['vmid'])}/config") or {}
        except Exception:  # noqa: BLE001 - its node away: the guest stays named by its number
            return r
        name = conf.get("hostname" if r["type"] == "lxc" else "name") if isinstance(conf, dict) else None
        out = dict(r, name=name) if name else dict(r)
        if isinstance(conf, dict) and str(conf.get("template") or "0") not in ("0", "", "False", "false"):
            out["template"] = 1
        return out
    out = list(rows)
    for i, r in zip(todo, await asyncio.gather(*(one(rows[i]) for i in todo)), strict=True):
        out[i] = r
    return out


class Env:
    """What an operation needs of the platform, taken from the process's application — the console's or the API's:
    both carry ``tk`` (the paths, the factory of EVI clients) and ``security`` (the journal, the policy)."""

    def __init__(self, app: Any):
        self.app = app
        self._resources: dict[str, tuple[float, list]] = {}       # cluster → (when read, its guests)
        self._reading: dict[str, asyncio.Lock] = {}

    async def resources(self, cluster: str, api: Any, *, fresh: bool = False) -> list:
        """The guests of ``cluster`` as EVI lists them — read at most every :data:`RESOURCES_TTL` seconds by this
        process, once for the calls that ask at once (1.26.0: the lab's load — a list of ten thousand guests read for
        every change); ``fresh`` — read now."""
        lock = self._reading.setdefault(cluster, asyncio.Lock())
        async with lock:
            got = self._resources.get(cluster)
            if not fresh and got is not None and time.monotonic() - got[0] < RESOURCES_TTL:
                return got[1]
            t0 = time.monotonic()
            rows = await api.resources("vm") or []
            self._resources[cluster] = (t0, rows)
            return rows

    async def named(self, cluster: str, api: Any, *, fresh: bool = False) -> list:
        """The guests of ``cluster`` to find by name (1.38.0, the lab's job iac38-001): :meth:`resources` with those EVI
        has not named yet named by their configuration (:func:`settled`). Not for a guest's state: an unnamed row is
        how :func:`locate` knows to ask the node."""
        return await settled(api, await self.resources(cluster, api, fresh=fresh))

    def reread(self, cluster: str) -> None:
        """The next change reads the guests of ``cluster`` again (this process made, removed or moved one)."""
        self._resources.pop(cluster, None)

    def model(self) -> dict:
        from ..web import data
        cfg, _warnings, errors = data.model_of(self.app)
        if cfg is None:
            raise unavailable("seed площадки не создан или содержит ошибки: " + "; ".join(errors))
        return cfg

    def registry(self, cfg: dict) -> Any:
        tk = self.app["tk"]
        if tk.pve is not None:
            return tk.pve(cfg)
        from ..pve import Registry
        return Registry(cfg)

    def client(self, cluster: str) -> Any:
        """The EVI client of ``cluster`` (a cluster the model does not name — :func:`not_found`)."""
        cfg = self.model()
        if not CLUSTER_RE.fullmatch(str(cluster)) or cluster not in topology.cluster_names(cfg):
            raise not_found("нет такого кластера")
        return self.registry(cfg).aio(cluster)

    def audit(self, rec: dict) -> None:
        self.app["security"].audit(rec)

    @property
    def inventory(self) -> Any:
        """The inventory service of this process (the quotas of pools, the guests reserved while being created): the
        console's own, else one made here without its loop (the console's keeps reconciling the pools)."""
        inv = self.app.get("inventory") if hasattr(self.app, "get") else None
        if inv is not None:
            return inv
        if getattr(self, "_inventory", None) is None:
            from ..inventory.service import InventoryService
            from ..web import data
            self._inventory = InventoryService(model=lambda: data.model_of(self.app)[0], registry=self.registry,
                                               state_dir=self.app["tk"].state_dir, audit=self.audit)
        return self._inventory

    def licence(self, gate: str) -> tuple[bool, str]:
        """May this installation do ``gate`` now (the console's ``licence_gate.allowed_now``): (yes, the reason not)."""
        from ..web import licence_gate
        return licence_gate.allowed_now(self.app, gate)

    def metrics(self) -> Any:
        """The metrics client of this process (DRS's placement) — None without metrics."""
        from ..web import data
        try:
            return data.metrics_of(self.app, self.model())
        except Exception:  # noqa: BLE001 - placement without metrics: DRS by the cluster's state alone
            return None

    def ipam_segment(self, cfg: dict, bridge: str) -> bool:
        """Whether ``bridge`` is a segment of the fabric's IPAM (a closed module: absent — never)."""
        from tulpar import ext
        ipam = ext.module("ozek.web.views.ipam")
        return bool(ipam is not None and ipam.segment_of(cfg, bridge))

    async def ipam_address(self, cfg: dict, bridge: str) -> dict | None:
        """The next free address of the segment ``bridge`` for a new guest (None — not a segment); handed out until
        the guest's configuration shows it, or given back (:meth:`ipam_forget`)."""
        from tulpar import ext
        ipam = ext.module("ozek.web.views.ipam")
        if ipam is None:
            return None
        try:
            return await ipam.address_of(self.app, cfg, bridge)
        except ValueError as exc:
            raise conflict(str(exc)) from None

    def ipam_forget(self, addr: dict | None) -> None:
        from tulpar import ext
        ipam = ext.module("ozek.web.views.ipam")
        if ipam is not None and addr:
            ipam.give_back(self.app, addr)

    def quota_lock(self, cluster: str) -> Any:
        """The checks of quotas of a cluster one at a time, each with its change sent (docs/STAGE14.md §3)."""
        return self.inventory.lock(cluster)

    def lock(self, cluster: str, vmid: int | str) -> asyncio.Lock:
        """One change of a guest's configuration at a time in this process (the console's ``_one_at_a_time``)."""
        key = (str(cluster), str(vmid))
        got = _GUEST_LOCKS.get(key)
        if got is None:
            got = _GUEST_LOCKS[key] = asyncio.Lock()
        return got


_GUEST_LOCKS: weakref.WeakValueDictionary[tuple[str, str], asyncio.Lock] = weakref.WeakValueDictionary()


@dataclass(frozen=True)
class Guest:
    """A guest as an operation sees it: where it is, what it is, and the scopes it lies in (the API's reads have the
    same: its cluster, its node's site, its pool and the pools above, its node, itself, its folder and the folders
    above, its tags)."""
    cluster: str
    vmid: int
    node: str
    kind: str
    pool: str | None
    name: str
    status: str
    template: bool
    maxcpu: Any
    site: str | None
    folders: tuple[int, ...]
    tags: tuple[str, ...]

    @property
    def obj(self) -> str:
        return f"{self.cluster}/{self.vmid}"

    @property
    def title(self) -> str:
        """The guest as people know it: its name (a nameless one — «ВМ 101», «контейнер 105»)."""
        return self.name or f"{'контейнер' if self.kind == 'lxc' else 'ВМ'} {self.vmid}"

    @property
    def scopes(self) -> tuple[str, ...]:
        return rbac.scopes_of(self.cluster, self.site, self.pool, node=self.node, vmid=self.vmid,
                              folders=self.folders, tags=self.tags)

    @property
    def base(self) -> str:
        """Its path in EVI: ``/nodes/<node>/<kind>/<vmid>``."""
        return f"/nodes/{self.node}/{self.kind}/{self.vmid}"


def require(caller: Caller, priv: str, scopes: tuple[str, ...]) -> None:
    """``priv`` at ``scopes`` (an object's) — else :func:`forbidden` naming the privilege (the console's words)."""
    if not caller.grants.allowed(priv, scopes):
        raise forbidden(f"Недостаточно прав: «{rbac.title(priv)}» ({priv}) для этого объекта.")


def placement_scopes(env: Env, cluster: str, node: str, pool: str | None) -> tuple[str, ...]:
    """Where a guest is put (clone, migrate, creation): its cluster, the site and the node it goes to, its pool."""
    site = (topology.node_map(env.model()).get(node) or {}).get("site")
    return rbac.scopes_of(cluster, site, pool or None, node=node)


async def locate(env: Env, caller: Caller, cluster: str, vmid: str | int, *, kind: str | None,
                 attempt: str | None = None, live: bool = False) -> tuple[Any, Guest]:
    """(the cluster's EVI client, the guest) for a caller who may read it — 404 when the cluster has no such guest, it
    is of the other ``kind`` ("qemu" — a VM, "lxc" — a container; None — either) or the caller may not read it. A change
    (``attempt`` — its privilege) of a guest the caller may not read is journaled as the console's refusals are
    (``type: denied``), though the caller is told only that there is no such guest.

    ``live`` — the operation decides by the guest's state: it is read on the guest's node. EVI's list follows pvestatd
    and lags the guest by up to its cycle (1.29.0, the lab's job 286: a delete right after a stop was refused as
    «running»); so does its name — a guest made again under its number keeps the old one there for a while (1.30.0, the
    lab's job 288: a restore's confirmation asked for the name of the VM deleted a moment before)."""
    vmid = str(vmid)
    if not VMID_RE.fullmatch(vmid):
        raise not_found("нет такой ВМ")
    cfg = env.model()
    api = env.client(cluster)
    try:
        res = await env.resources(cluster, api)
        g = next((r for r in res if str(r.get("vmid")) == vmid), None)
        if g is None:                     # made elsewhere since the list was read: read it again before «no such»
            res = await env.resources(cluster, api, fresh=True)
            g = next((r for r in res if str(r.get("vmid")) == vmid), None)
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    if g is None:
        raise not_found(f"в кластере {cluster} нет такой ВМ")
    gkind = "lxc" if g.get("type") == "lxc" else "qemu"
    if kind is not None and gkind != kind:
        raise not_found(f"в кластере {cluster} нет такой ВМ" if kind == "qemu" else
                        f"в кластере {cluster} нет такого контейнера")
    status, name = g.get("status"), g.get("name")
    if live or status not in ("running", "stopped", "paused") or not name:
        with contextlib.suppress(PveApiError):     # pvestatd has not reported this guest (or its last change): ask
            cur = await api.get(f"/nodes/{g['node']}/{gkind}/{vmid}/status/current") or {}
            status = cur.get("qmpstatus") if cur.get("qmpstatus") == "paused" else (cur.get("status") or status)
            name = cur.get("name") or name       # the node's: fresher than the list's (1.30.1)
    tags = F.split_tags(g.get("tags"))
    guest = Guest(cluster=cluster, vmid=int(vmid), node=str(g["node"]), kind=gkind, pool=g.get("pool") or None,
                  name=str(name or ""), status=str(status or ""), template=bool(g.get("template")),
                  maxcpu=g.get("maxcpu"), site=(topology.node_map(cfg).get(str(g["node"])) or {}).get("site"),
                  folders=F.chain(F.folder_of(tags), F.by_id(cfg.get("folders") or [])),
                  tags=tuple(F.shown(tags)))
    if not caller.grants.allowed(READ[gkind], guest.scopes):
        if attempt is not None:
            env.audit({"type": "denied", "action": attempt, "user": caller.name, "result": "denied",
                       "object": guest.obj, "ip": caller.ip or "?", "via": caller.via,
                       "scope": ",".join(guest.scopes)})
        raise not_found(f"в кластере {cluster} нет такой ВМ или она вне ваших областей" if gkind == "qemu" else
                        f"в кластере {cluster} нет такого контейнера или он вне ваших областей")
    return api, guest


def refusal(exc: Exception) -> Refused:
    """An error of EVI as a refusal: a configuration changed since it was read (its digest) — 412; EVI not reached —
    503; a parameter EVI does not take — 400; anything else EVI refuses (the guest's state) — 409."""
    text = str(exc)
    if "by other user" in text:
        return changed()
    if isinstance(exc, PveApiError):
        if exc.unreachable or exc.timed_out or exc.dropped:
            return unavailable(text)
        if exc.status == 400:
            return invalid(text)
    return conflict(text)


class Run:
    """One run of an operation: its changes go through :meth:`call`. ``dry`` — nothing is sent: each change is
    written into :attr:`plan` (its secrets as ``***``); :attr:`notes` — what the caller is told besides;
    :attr:`writes` — how many changes EVI took (a refusal after one is the outcome of a change, not of nothing)."""

    def __init__(self, env: Env, caller: Caller, *, dry: bool = False):
        self.env = env
        self.caller = caller
        self.dry = dry
        self.plan: list[dict] = []
        self.notes: list[str] = []
        self.writes = 0

    async def call(self, cluster: str, what: str, obj: str, method: str, path: str, **params: Any) -> Any:
        """One change of EVI in the caller's name (the console's ``_call``): the call, its journal record; an error →
        :func:`refusal`. Parameters given as None are not sent."""
        clean = {k: v for k, v in params.items() if v is not None}
        if self.dry:
            self.plan.append({"method": method, "path": path, "params": redact(clean)})
            return None
        api = self.env.client(cluster)
        try:
            res = await getattr(api, method.lower())(path, **clean)
        except (PveApiError, ValueError) as exc:
            await asyncio.to_thread(self.journal, what, obj, "failed", api=f"{method} {path}", params=clean,
                                    error=str(exc))
            raise refusal(exc) from None
        self.writes += 1
        if what in REREAD_AFTER or what.startswith("guest.config."):
            self.env.reread(cluster)       # 1.26.0: the next change sees what this one made, removed or moved
        upid = res if isinstance(res, str) and res.startswith("UPID:") else None
        # 1.26.0: a record is synced to the disk — in a thread, the event loop goes on meanwhile
        await asyncio.to_thread(self.journal, what, obj, "ok", api=f"{method} {path}", params=clean, upid=upid)
        return res

    async def quota(self, cluster: str, pool: str | None, delta: dict, obj: str, *, source: str | None = None) -> None:
        """The console's ``_quota``: a change that would take ``pool`` (or a pool above it) over its quota is refused
        before it is sent. Call under ``env.quota_lock(cluster)``; under a dry run it is checked all the same."""
        if not pool or not any(float(v or 0) > 0 for v in delta.values()):
            return
        try:
            bad = await self.env.inventory.check(self.env.model(), cluster, pool, delta, source=source)
        except PveApiError as exc:
            raise conflict(f"квоту пула «{pool}» проверить не удалось: {exc}") from None
        if bad:
            self.journal("quota.refused", obj, "refused", pool=pool, delta={k: v for k, v in delta.items() if v},
                         reasons=bad)
            why = "; ".join(bad)
            raise quota(f"Квота не позволяет: {why}. Увеличьте квоту («Пулы ресурсов») или освободите ресурсы пула.")

    def reserve(self, cluster: str, pool: str | None, vmid: Any, need: dict, task: Any = None) -> None:
        """A guest sent to EVI for creation in a pool: counted in its quota until EVI shows it there (OPS-17)."""
        if self.dry or not pool:
            return
        inv = self.env.inventory
        inv.reserve(cluster, pool, vmid, need, task)
        inv.kick()

    def forget(self, cluster: str, vmid: Any) -> None:
        """A guest changed: the inventory service reads what it takes again (and passes soon)."""
        if self.dry:
            return
        inv = self.env.inventory
        inv.forget(cluster, vmid)
        inv.kick()

    def journal(self, action: str, obj: str, result: str, **details: Any) -> None:
        """A record of the console's kind (``type: pve``) in the caller's name."""
        self.env.audit({"type": "pve", "action": action, "user": self.caller.name, "object": obj,
                        "ip": self.caller.ip or "?", "result": result,
                        "details": {k: v for k, v in details.items() if v is not None}})
