# SPDX-License-Identifier: BUSL-1.1
"""The inventory service of the console (docs/STAGE14.md §7): every 5 min and after a change made in the console,
per cluster — the guests and pools of EVI, what the guests of pools take (their configurations: the disks), the
reconciliation of the pools of the seed (a pool missing in EVI is created, parents first; its comment kept as the
title), of the priorities (``cpuunits`` of the guests of a pool) and of the colours of tags (``tag-style``); the
usage of every pool; the status ``inventory/status.json`` for the pages and the monitor (the alert ``pool_quota``).

The checks of quotas go through :meth:`InventoryService.check`: one cluster at a time (a lock), the configurations of
the guests of the pools concerned read again, and what was sent and is not yet seen in EVI (a guest whose creation
has started) counted as reserved until EVI shows it in its pool: while EVI's task of it runs, and ``RESERVE_TTL`` after
it ended well (without a task: ``RESERVE_TTL``).
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..pve import PveApiError
from . import pools as P
from . import tags as T

log = logging.getLogger("ozek.inventory")
INTERVAL = 300.0
SOON = 30.0              # the next pass while a guest of a pool with a priority is locked (being created, cloned,
                         # restored) or a reservation waits (the system test of the package: the weight came 5 min late)
CONFIG_TTL = 900.0       # what a guest takes is read again after this (a change from outside the console)
RESERVE_TTL = 600.0      # a guest being created is counted at most this long before EVI shows it (after its task)
RESERVE_MAX = 86400.0    # … and while EVI does not report its task, at most this long
PARALLEL = 8             # configurations read at once (per cluster)
STATUS_MAX_AGE = 3600    # an older status is not believed (the monitor keeps its alerts)


def inventory_dir(state_dir: str | os.PathLike) -> Path:
    return Path(state_dir) / "inventory"


def read_status(state_dir: str | os.PathLike | None) -> dict[str, Any] | None:
    """What the service published for the pages and the monitor (``status.json``)."""
    if not state_dir:
        return None
    try:
        return json.loads((inventory_dir(state_dir) / "status.json").read_text("utf-8"))
    except (OSError, ValueError):
        return None


def clusters_of(cfg: dict) -> list[str]:
    return [c["name"] for c in (cfg.get("topology") or {}).get("clusters") or []] or \
        sorted({n.get("cluster") for n in cfg.get("nodes") or [] if n.get("cluster")})


def blind(st: dict, target: str, skip: set[str] | frozenset[str] = frozenset()) -> list[int]:
    """The guests never read whose pool counts in a quota of ``target`` or of a pool above it (but ``skip``): the
    quota cannot be checked while they are not (review 1.14.0: they were counted as taking nothing)."""
    quoted = [n for n in P.chain(target) if n not in skip and (st["seed"].get(n) or {}).get("quota")]
    return sorted({v for pool, vids in (st.get("unknown") or {}).items() for v in vids
                   if any(P.below(n, pool) for n in quoted)})


def raise_blind(st: dict, target: str, skip: set[str] | frozenset[str] = frozenset()) -> None:
    """:class:`PveApiError` when a quota of ``target`` cannot be checked (:func:`blind`): a change is refused."""
    vids = blind(st, target, skip)
    if vids:
        raise PveApiError("не прочитана конфигурация гостей пула (" + ", ".join(f"ВМ {v}" for v in vids[:10])
                          + (f" и ещё {len(vids) - 10}" if len(vids) > 10 else "") + ") — их использование неизвестно; "
                          "повторите, когда их узлы ответят")


def kind_of(g: dict) -> str:
    return "lxc" if g.get("type") == "lxc" else "qemu"


class InventoryService:
    def __init__(self, *, model: Callable[[], dict | None], registry: Callable[[dict], Any],
                 state_dir: str | os.PathLike | None, audit: Callable[[dict], None] | None = None,
                 clock: Callable[[], float] = time.time, interval: float = INTERVAL):
        self.model, self.registry, self.audit_cb, self.clock = model, registry, audit, clock
        self.state_dir = Path(state_dir) if state_dir else None
        self.interval = interval
        self._wake: asyncio.Event | None = None
        self._soon = False
        self._needs: dict[tuple[str, int], tuple[float, dict, str, int | None, str]] = {}
        self._reserved: dict[str, list[dict]] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self.last: dict[str, Any] = {}
        self._failed: dict[tuple[str, str, str], float] = {}
        self.removed_colors: dict[str, list[str]] = self._load_state().get("removed_colors") or {}

    # -- state of the service (tags whose colour was deleted and not yet taken out of every cluster) -----------------
    def _state_path(self) -> Path | None:
        return inventory_dir(self.state_dir) / "state.json" if self.state_dir else None

    def _load_state(self) -> dict:
        p = self._state_path()
        if p is None:
            return {}
        try:
            return json.loads(p.read_text("utf-8"))
        except (OSError, ValueError):
            return {}

    def _save_state(self) -> None:
        p = self._state_path()
        if p is None:
            return
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"removed_colors": self.removed_colors}, ensure_ascii=False), "utf-8")
        os.replace(tmp, p)

    def color_removed(self, cfg: dict, tag: str) -> None:
        """The console deleted the colour of ``tag``: taken out of ``tag-style`` of every cluster (now or, for a
        cluster that does not answer, at a later pass)."""
        for c in clusters_of(cfg):
            lst = self.removed_colors.setdefault(c, [])
            if tag not in lst:
                lst.append(tag)
        self._save_state()

    # -- journal -----------------------------------------------------------------------------------------------------
    def audit(self, action: str, obj: str, result: str = "ok", **detail: Any) -> None:
        if result != "ok":     # a failure repeated every pass is journaled once a day, not 288 times
            key = (action, obj, str(detail.get("error") or ""))
            now = self.clock()
            if now - self._failed.get(key, -1e18) < 86400:
                return
            self._failed[key] = now
        if self.audit_cb is not None:
            with contextlib.suppress(Exception):
                self.audit_cb({"cat": "audit", "type": "pve", "action": action, "user": "system", "object": obj,
                               "result": result, "details": {k: v for k, v in detail.items() if v is not None}})

    # -- the loop ----------------------------------------------------------------------------------------------------
    def kick(self) -> None:
        """A change made in the console: a pass soon (reconciliation, usage)."""
        if self._wake is not None:
            self._wake.set()

    def lock(self, cluster: str) -> asyncio.Lock:
        lk = self._locks.get(cluster)
        if lk is None:
            lk = self._locks[cluster] = asyncio.Lock()
        return lk

    async def run(self, stop: asyncio.Event) -> None:
        self._wake = asyncio.Event()
        while not stop.is_set():
            try:
                await self.pass_once()
            except Exception:  # noqa: BLE001 - the loop must survive anything; the reason goes to the log
                log.exception("inventory: pass failed")
            self._wake.clear()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(asyncio.wait([asyncio.ensure_future(stop.wait()),
                                                     asyncio.ensure_future(self._wake.wait())],
                                                    return_when=asyncio.FIRST_COMPLETED),
                                       min(SOON, self.interval) if self._soon else self.interval)

    async def pass_once(self) -> dict[str, Any]:
        cfg = self.model()
        if not cfg:
            return {}
        out: dict[str, Any] = {"time": int(self.clock()), "clusters": {}}
        soon = False
        for c in clusters_of(cfg):
            try:
                async with self.lock(c):
                    st = await self.cluster(cfg, c, reconcile=True)
                out["clusters"][c] = self._summary(cfg, c, st)
                soon = soon or bool(st.get("soon"))
            except PveApiError as exc:
                out["clusters"][c] = {"error": str(exc), "pools": {}}
            except Exception as exc:  # noqa: BLE001 - one cluster does not stop the others
                log.exception("inventory: cluster %s", c)
                out["clusters"][c] = {"error": f"{type(exc).__name__}: {exc}", "pools": {}}
        self._soon = soon
        self.last = out
        self._write_status(out)
        return out

    def _write_status(self, doc: dict) -> None:
        if self.state_dir is None:
            return
        d = inventory_dir(self.state_dir)
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / "status.json.tmp"
        tmp.write_text(json.dumps(doc, ensure_ascii=False), "utf-8")
        os.replace(tmp, d / "status.json")

    @staticmethod
    def _summary(cfg: dict, cluster: str, st: dict) -> dict:
        seed = P.of_cluster(cfg, cluster)
        pools: dict[str, dict] = {}
        for name in sorted(st["total"]):
            p = seed.get(name) or {}
            total = st["total"][name]
            pools[name] = {"managed": name in seed, "title": p.get("title") or st["evi"].get(name, ""),
                           "quota": p.get("quota") or {}, "alert_pct": p.get("alert_pct", 90),
                           "usage": {k: round(v, 3) for k, v in total.items()},
                           "in_evi": name in st["evi"]}
        return {"pools": pools, "error": None, "can_allocate": st.get("can_allocate"),
                "actions": st.get("actions") or []}

    # -- one cluster -------------------------------------------------------------------------------------------------
    def _api(self, cfg: dict, cluster: str) -> Any:
        return self.registry(cfg).aio(cluster)

    def forget(self, cluster: str, vmid: Any) -> None:
        """A guest changed by the console: what it takes is read again."""
        with contextlib.suppress(TypeError, ValueError):
            self._needs.pop((cluster, int(vmid)), None)

    def reserve(self, cluster: str, pool: str | None, vmid: Any, need: dict, task: Any = None) -> None:
        """A guest sent to EVI for creation in ``pool``: counted until EVI shows it there — while its task ``task``
        (the UPID) runs, and ``RESERVE_TTL`` after it ended well. EVI puts a guest in its pool when the task of the
        creation, clone or restore ends: a restore or a full clone longer than ``RESERVE_TTL`` left the pool counted as
        freer than it would be (the audit of 1.18.0, OPS-17)."""
        if not pool:
            return
        now = self.clock()
        with contextlib.suppress(TypeError, ValueError):
            rec = {"pool": pool, "vmid": int(vmid), "need": dict(need), "until": now + RESERVE_TTL, "since": now}
            if isinstance(task, str) and task.startswith("UPID:") and task.count(":") >= 2:
                rec["task"] = task
            self._reserved.setdefault(cluster, []).append(rec)

    async def _reservations(self, api: Any, cluster: str, seen: set[tuple[str, int]]) -> list[dict]:
        """The reservations of ``cluster`` still counted; the others dropped. A task EVI ended with an error brings no
        guest: dropped at once. One reserved meanwhile (this reads EVI) is kept."""
        now = self.clock()
        gone: set[int] = set()
        for r in list(self._reserved.get(cluster, [])):
            if (r["pool"], r["vmid"]) in seen:
                gone.add(id(r))
                continue
            task = r.get("task")
            if task and not r.get("ended"):
                if now - float(r.get("since") or now) > RESERVE_MAX:
                    gone.add(id(r))
                    continue
                try:
                    node = task.split(":")[1]
                    st = await api.get(f"/nodes/{node}/tasks/{urllib.parse.quote(task, safe='')}/status") or {}
                except Exception:  # noqa: BLE001 - not known now: still counted
                    st = {}
                if st.get("status") != "stopped":
                    continue
                exit_ = str(st.get("exitstatus") or "")
                if exit_ != "OK" and not exit_.startswith("WARNINGS"):
                    gone.add(id(r))
                    continue
                r["ended"], r["until"] = True, now + RESERVE_TTL
            if r["until"] <= now:
                gone.add(id(r))
        self._reserved[cluster] = [r for r in self._reserved.get(cluster, []) if id(r) not in gone]
        return [r for r in self._reserved[cluster] if (r["pool"], r["vmid"]) not in seen]

    async def _need(self, api: Any, cluster: str, g: dict, fresh: bool) -> tuple[dict, int | None, str]:
        """(what the guest takes, its cpuunits, the digest of its configuration) — cached for CONFIG_TTL."""
        vmid, kind = int(g["vmid"]), kind_of(g)
        hit = self._needs.get((cluster, vmid))
        now = self.clock()
        if hit and not fresh and now - hit[0] < CONFIG_TTL and hit[2] == kind:
            return hit[1], hit[3], hit[4]
        conf = await api.get(f"/nodes/{g['node']}/{kind}/{vmid}/config") or {}
        need = P.need(conf, kind, maxcpu=g.get("maxcpu"))
        for vol in P.unused(conf):          # a detached disk is still on its storage (review 1.14.0)
            need["disk_gib"] += await self._volume_gib(api, str(g["node"]), vol)
        units = int(conf["cpuunits"]) if str(conf.get("cpuunits") or "").isdigit() else None
        digest = str(conf.get("digest") or "")
        self._needs[(cluster, vmid)] = (now, need, kind, units, digest)
        return need, units, digest

    @staticmethod
    async def _volume_gib(api: Any, node: str, vol: str) -> float:
        """The size of a volume on its storage, GiB; 0 when the storage does not tell (a storage removed: the volume
        is not there either)."""
        store = vol.split(":", 1)[0]
        try:
            info = await api.get(f"/nodes/{node}/storage/{store}/content/{urllib.parse.quote(vol, safe='')}") or {}
            return max(0.0, float(info.get("size") or 0) / 1024 ** 3)
        except (PveApiError, TypeError, ValueError):
            return 0.0

    async def cluster(self, cfg: dict, cluster: str, *, reconcile: bool = False,
                      fresh: set[str] | None = None) -> dict[str, Any]:
        """The guests and pools of a cluster with what each guest of a pool takes and the usage of every pool.
        ``fresh`` — pools (with the pools above and below them) whose guests are read again (a quota check)."""
        api = self._api(cfg, cluster)
        guests = [g for g in await api.resources("vm") or [] if g.get("vmid") is not None]
        evi_rows = await api.get("/pools") or []
        evi = {str(r.get("poolid")): str(r.get("comment") or "") for r in evi_rows if r.get("poolid")}
        seed = P.of_cluster(cfg, cluster)
        members = [g for g in guests if g.get("pool")]
        sem = asyncio.Semaphore(PARALLEL)

        def wanted(pool: str) -> bool:
            return fresh is not None and any(P.below(f, pool) or P.below(pool, f) for f in fresh)

        async def one(g: dict) -> tuple[dict, tuple[dict, int | None, str] | BaseException]:
            async with sem:
                try:
                    return g, await self._need(api, cluster, g, wanted(str(g["pool"])))
                except Exception as exc:  # noqa: BLE001 - the guest is shown with an error; its usage unknown
                    return g, exc
        got = await asyncio.gather(*(one(g) for g in members))
        own: dict[str, dict[str, float]] = {}
        errors: list[str] = []
        unknown: dict[str, list[int]] = {}
        for g, r in got:
            if isinstance(r, BaseException):
                hit = self._needs.get((cluster, int(g["vmid"])))
                if hit is None or hit[2] != kind_of(g):    # never read: the usage of its pools is not known
                    errors.append(f"ВМ {g.get('vmid')}: {r}")
                    unknown.setdefault(str(g["pool"]), []).append(int(g["vmid"]))
                    continue
                # read before (a node not answering now): counted as it was then — review 1.14.0, a guest not
                # read was counted as taking nothing and a quota could be passed while a node was down
                ago = int(self.clock() - hit[0]) // 60
                errors.append(f"ВМ {g.get('vmid')}: {r} — учтена по данным {ago} мин назад")
                r = (hit[1], hit[3], hit[4])
            g["need"], g["cpuunits_now"], g["digest"] = r
            own[str(g["pool"])] = P.add(own.get(str(g["pool"]), P.ZERO), r[0])
        seen = {(str(g.get("pool") or ""), int(g["vmid"])) for g in guests}
        live = await self._reservations(api, cluster, seen)
        for r in live:
            own[r["pool"]] = P.add(own.get(r["pool"], P.ZERO), r["need"])
        names = set(seed) | set(evi) | set(own)
        st: dict[str, Any] = {"guests": guests, "evi": evi, "seed": seed, "own": own,
                              "total": P.totals(names, own), "errors": errors, "reserved": live, "unknown": unknown,
                              "soon": bool(live)}
        if reconcile:
            st["can_allocate"] = await self.can_allocate(api)
            st["actions"] = await self._reconcile(cfg, cluster, api, st)
        return st

    @staticmethod
    async def can_allocate(api: Any) -> bool | None:
        """The service token may create and change pools (``Pool.Allocate``): a site deployed before 1.14.0 lacks it
        until «Кластер EVI» is applied again. None — unknown."""
        try:
            perms = await api.get("/access/permissions") or {}
        except PveApiError:
            return None
        return any("Pool.Allocate" in (privs or {}) for path, privs in perms.items() if path in ("/", "/pool"))

    async def _reconcile(self, cfg: dict, cluster: str, api: Any, st: dict) -> list[str]:
        """What the seed asks of EVI: pools, comments, priorities, colours of tags. Returns what was done (Russian)."""
        done: list[str] = []
        seed, evi = st["seed"], st["evi"]
        if st.get("can_allocate") is not False:
            for name in sorted(seed, key=lambda n: (n.count("/"), n)):
                title = str(seed[name].get("title") or "")
                try:
                    if name not in evi:
                        await api.post("/pools", poolid=name, **({"comment": title} if title else {}))
                        evi[name] = title
                        self.audit("inventory.pool.create", f"{cluster}/{name}", comment=title)
                        done.append(f"создан пул {name}")
                    elif title and evi[name] != title:
                        await api.put("/pools", poolid=name, comment=title)
                        evi[name] = title
                        self.audit("inventory.pool.comment", f"{cluster}/{name}", comment=title)
                        done.append(f"описание пула {name}")
                except PveApiError as exc:
                    self.audit("inventory.pool.create", f"{cluster}/{name}", "failed", error=str(exc))
                    st["errors"].append(f"пул {name}: {exc}")
        for g in st["guests"]:
            pool = str(g.get("pool") or "")
            want = P.cpuunits(seed, pool) if pool else None
            if want is not None and g.get("lock") and not g.get("template"):
                st["soon"] = True       # being created, cloned, restored: its weight at a pass soon, not in 5 min
            if want is None or "need" not in g or g.get("template") or g.get("lock"):
                continue
            if (g.get("cpuunits_now") or 100) == want:
                continue
            kind, vmid = kind_of(g), int(g["vmid"])
            try:
                await api.put(f"/nodes/{g['node']}/{kind}/{vmid}/config", cpuunits=want,
                              **({"digest": g["digest"]} if g.get("digest") else {}))
                self.forget(cluster, vmid)
                self.audit("inventory.priority", f"{cluster}/{vmid}", pool=pool, cpuunits=want,
                           was=g.get("cpuunits_now"))
                done.append(f"вес ЦП ВМ {vmid}: {want} (пул {pool})")
            except PveApiError as exc:
                self.forget(cluster, vmid)
                st["errors"].append(f"вес ЦП ВМ {vmid}: {exc}")
        try:
            opts = await api.get("/cluster/options") or {}
            removed = set(self.removed_colors.get(cluster) or [])
            new = T.desired(opts.get("tag-style"), cfg.get("tag_colors") or {}, removed)
            if new is not None:
                await api.put("/cluster/options", **{"tag-style": new})
                self.audit("inventory.tag_colors", f"{cluster}", value=new)
                done.append("цвета меток")
            if removed:
                self.removed_colors.pop(cluster, None)
                self._save_state()
        except PveApiError as exc:
            st["errors"].append(f"цвета меток: {exc}")
        return done

    # -- quotas ------------------------------------------------------------------------------------------------------
    async def check(self, cfg: dict, cluster: str, target: str | None, delta: dict, *,
                    source: str | None = None) -> list[str]:
        """Refusals of a change adding ``delta`` to ``target`` (a guest moved from the pool ``source``: the pools above
        both keep it). Call under :meth:`lock` of the cluster, with the change sent before the lock is released."""
        if not target:
            return []
        seed = P.of_cluster(cfg, cluster)
        if not any(seed.get(n, {}).get("quota") for n in P.chain(target)):
            return []
        st = await self.cluster(cfg, cluster, fresh={P.chain(target)[0]})
        skip = set(P.chain(source)) & set(P.chain(target)) if source else set()
        raise_blind(st, target, skip)
        return P.violations(seed, st["total"], target, delta, skip=skip)
