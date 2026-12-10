# SPDX-License-Identifier: BUSL-1.1
"""The inventory the API reads (spec §6.4): sites, clusters, nodes, VMs, containers, storages and networks of every
cluster of the model, read from the clusters' own API services through the link, as the console reads them
(``ozek.pve.Registry``), all clusters at once, at most every ``every`` seconds.

A cluster that does not answer keeps its last objects for ``stale_s`` seconds, marked ``stale``, and says why in
``errors``; then they go — a list never shows for long what may be gone. The field names of the rows are the API's
(stable from now on)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections.abc import Callable
from typing import Any

from tulpar import ext

from .. import topology
from ..inventory import folders as F

log = logging.getLogger("ozek.api.inventory")
KINDS = ("site", "cluster", "node", "vm", "container", "storage", "network")
NETS_EVERY = 60.0          # the networks change seldom: their reads (one per VNet) at most a minute apart


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _float(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


folder_chain = F.chain          # a folder and the folders above it (a scope of the folder holds what is below it)


class Inventory:
    def __init__(self, ctx, *, model: Callable[[], dict | None], clock: Callable[[], float] = time.time,
                 every: float = 10.0, stale_s: float = 300.0):
        self.ctx = ctx
        self.model = model
        self.clock = clock
        self.every = every
        self.stale_s = stale_s
        self.version = 0
        self.errors: dict[str, str] = {}
        self.folders: dict[int, dict] = {}
        self._rows: dict[str, list[dict]] = {k: [] for k in KINDS}
        self._orders: dict[str, dict] = {k: {} for k in KINDS}   # the lists' orderings of this snapshot
        self._pages: dict[str, dict] = {k: {} for k in KINDS}    # its pages encoded for whoever sees all of a list
        self._kept: dict[str, dict] = {}            # cluster → {"at": last success, "rows": {kind: [...]}}
        self._nets: dict[str, tuple[float, list[dict]]] = {}
        self._quorate: dict[str, bool | None] = {}
        self._tls: dict[str, str | None] = {}         # 1.39.0: each cluster's transport warning, if any
        self._at: float | None = None
        self._seq = 0                               # 1.38.0: the changes of EVI made through this process
        self._seen = 0                              # those made before the current snapshot's refresh began
        self._changed: dict[str, int] = {}          # who → their latest change not yet in a snapshot
        self._digest = ""
        self._lock = asyncio.Lock()

    # -- reading --------------------------------------------------------------------------------------------------
    def rows(self, kind: str) -> list[dict]:
        return self._rows[kind]

    def orders(self, kind: str) -> dict:
        """Where the orderings of ``rows(kind)`` are kept (``query.run``): replaced with the rows by a refresh."""
        return self._orders[kind]

    def pages(self, kind: str) -> dict:
        """Where the pages of ``rows(kind)`` encoded for whoever sees all of it are kept (``res_inventory``): replaced
        with the rows by a refresh."""
        return self._pages[kind]

    def age(self) -> float:
        return 0.0 if self._at is None else max(0.0, self.clock() - self._at)

    def touch(self, who: str = "") -> None:
        """``who`` changed EVI through this process (1.38.0: the console's pages read the lists here): their next read
        refreshes, not ``every`` seconds later; the others read the snapshot as it is — a stream of changes never
        makes every read a refresh."""
        self._seq += 1
        self._changed[who] = self._seq

    def _stale(self, who: str | None) -> bool:
        if self._at is None or self.age() >= self.every:
            return True
        return who is not None and self._changed.get(who, 0) > self._seen

    async def fresh(self, who: str | None = None) -> Inventory:
        """The inventory refreshed if it is older than ``every`` or ``who`` changed EVI after its refresh began (one
        refresh at a time; the others wait for it)."""
        if not self._stale(who):
            return self
        async with self._lock:
            if self._stale(who):
                await self.refresh()
        return self

    def _registry(self, cfg: dict):
        if getattr(self.ctx, "pve", None) is not None:
            return self.ctx.pve(cfg)
        from ..pve import Registry
        return Registry(cfg)

    def _read(self, reg, name: str, nets: bool) -> dict:
        client = reg.client(name)
        out = {"resources": client.resources(), "status": client.cluster_status()}
        warn = getattr(client, "tls_warning", None)                  # 1.39.0: a transport's word on its security
        out["tls_warning"] = (warn() if callable(warn) else warn) or None
        if ext.module("ozek.availability") is not None:      # HA: a closed module (docs/STAGE17.md §4)
            out["ha"] = client.ha_manager_status()
        if nets:
            vnets = client.get("/cluster/sdn/vnets") or []
            out["vnets"] = [dict(v, subnets=client.get(f"/cluster/sdn/vnets/{v.get('vnet')}/subnets") or [])
                            for v in vnets if isinstance(v, dict) and v.get("vnet")]
        return out

    def _taken(self, seq: int) -> None:
        """The snapshot now holds the changes made before its refresh began (``seq``): their makers read it as is."""
        self._seen = max(self._seen, seq)
        self._changed = {k: v for k, v in self._changed.items() if v > self._seen}

    async def refresh(self) -> None:
        now, seq = self.clock(), self._seq
        cfg = self.model()
        if not cfg:
            self._rows, self._orders = {k: [] for k in KINDS}, {k: {} for k in KINDS}
            self._pages = {k: {} for k in KINDS}
            self.errors = {"": "нет модели площадки (seed)"}
            self._at = now
            self._taken(seq)
            return
        self.folders = F.by_id(cfg.get("folders") or [])
        names = topology.cluster_names(cfg)
        reg = self._registry(cfg)
        loop = asyncio.get_running_loop()

        async def one(name: str) -> tuple[str, dict | None, str | None]:
            nets = now - self._nets.get(name, (-1e18, []))[0] >= NETS_EVERY
            try:
                return name, await loop.run_in_executor(None, self._read, reg, name, nets), None
            except Exception as exc:  # noqa: BLE001 - the cluster's error is the list's warning
                text = str(exc) or type(exc).__name__
                return name, None, text if "кластер" in text else f"кластер «{name}»: {text}"

        got = await asyncio.gather(*(one(n) for n in names))
        errors: dict[str, str] = {}
        per: dict[str, dict] = {}
        for name, res, err in got:
            if res is None:
                errors[name] = err or f"кластер «{name}»: нет данных"
                kept = self._kept.get(name)
                if kept and now - kept["at"] <= self.stale_s:
                    per[name] = {k: [dict(r, stale=True) for r in v] for k, v in kept["rows"].items()}
                continue
            if "vnets" in res:
                self._nets[name] = (now, res["vnets"])
            self._tls[name] = res.get("tls_warning")
            self._quorate[name] = next((bool(_int(s.get("quorate"))) for s in res.get("status") or []
                                        if isinstance(s, dict) and s.get("type") == "cluster"), None)
            rows = self._cluster_rows(cfg, name, res, self._nets.get(name, (now, []))[1])
            self._kept[name] = {"at": now, "rows": rows}
            per[name] = rows
        for name in list(self._kept):
            if name not in names:
                self._kept.pop(name, None)
        out = {k: [] for k in KINDS}
        for rows in per.values():
            for k, v in rows.items():
                out[k] += v
        out["cluster"] = self._clusters(cfg, names, per, errors)
        out["site"] = self._sites(cfg)
        for k in out:
            out[k].sort(key=lambda r: str(r["id"]))
        digest = hashlib.sha256(json.dumps(out, sort_keys=True, default=str).encode()).hexdigest()
        if digest != self._digest:
            self._digest, self.version = digest, self.version + 1
        self._rows, self._orders, self.errors, self._at = out, {k: {} for k in KINDS}, errors, now
        self._pages = {k: {} for k in KINDS}
        self._taken(seq)

    # -- rows -----------------------------------------------------------------------------------------------------
    def _cluster_rows(self, cfg: dict, name: str, res: dict, vnets: list[dict]) -> dict[str, list[dict]]:
        nm = topology.node_map(cfg)
        cl = topology.cluster(cfg, name) or {}
        resources = [r for r in res.get("resources") or [] if isinstance(r, dict)]
        members = {str(n.get("name")): n for n in res.get("status") or [] if isinstance(n, dict)
                   and n.get("type") == "node"}
        api_nodes = {str(r.get("node")): r for r in resources if r.get("type") == "node"}
        availability = ext.module("ozek.availability")
        maint = availability.maintenance_nodes(res["ha"]) if availability is not None and "ha" in res else None
        rows: dict[str, list[dict]] = {k: [] for k in ("node", "vm", "container", "storage", "network")}
        for node in cl.get("nodes") or []:
            a = api_nodes.get(node) or {}
            st = str(a.get("status") or "unknown")
            if node in members and not _int(members[node].get("online")):
                st = "offline"
            rows["node"].append({
                "id": node, "cluster": name, "site": (nm.get(node) or {}).get("site"),
                "ip": (nm.get(node) or {}).get("ip"), "status": st if st in ("online", "offline") else "unknown",
                "cpus": _int(a.get("maxcpu")), "cpu": _float(a.get("cpu")), "mem_used": _int(a.get("mem")),
                "mem_total": _int(a.get("maxmem")), "uptime": _int(a.get("uptime")),
                "maintenance": None if maint is None else maint.get(node) == "maintenance",
                "maintenance_state": None if maint is None else maint.get(node),   # 1.39.0: «requested» too
                "controller": node == cfg.get("controller")})
        for r in resources:
            kind = {"qemu": "vm", "lxc": "container"}.get(str(r.get("type")))
            if kind is None or _int(r.get("vmid")) is None:
                continue
            tags = F.split_tags(r.get("tags"))
            node = str(r.get("node") or "")
            status = str(r.get("status") or "unknown")
            rows[kind].append({
                "id": f"{name}/{_int(r.get('vmid'))}", "cluster": name, "vmid": _int(r.get("vmid")),
                "name": r.get("name"), "node": node, "site": (nm.get(node) or {}).get("site"),
                "pool": r.get("pool") or None, "folder": F.folder_of(tags), "tags": F.shown(tags),
                "status": status if status in ("running", "stopped", "paused") else "unknown",
                "template": bool(_int(r.get("template"))), "cpus": _int(r.get("maxcpu")), "cpu": _float(r.get("cpu")),
                "mem_used": _int(r.get("mem")), "mem_max": _int(r.get("maxmem")), "disk_max": _int(r.get("maxdisk")),
                "netin": _int(r.get("netin")), "netout": _int(r.get("netout")), "diskread": _int(r.get("diskread")),
                "diskwrite": _int(r.get("diskwrite")), "uptime": _int(r.get("uptime")),
                "ha": r.get("hastate") or None, "lock": r.get("lock") or None})     # 1.38.0: a backup, a migration…
        for r in resources:
            if r.get("type") != "storage" or not r.get("storage"):
                continue
            node = str(r.get("node") or "")
            rows["storage"].append({
                "id": f"{name}/{node}/{r['storage']}", "cluster": name, "node": node,
                "site": (nm.get(node) or {}).get("site"), "storage": r["storage"], "type": r.get("plugintype"),
                "shared": bool(_int(r.get("shared"))),
                "status": str(r.get("status") or "unknown"), "used": _int(r.get("disk")),
                "total": _int(r.get("maxdisk")),
                "content": [c for c in str(r.get("content") or "").split(",") if c]})
        for v in vnets:
            rows["network"].append({
                "id": f"{name}/{v['vnet']}", "cluster": name, "zone": v.get("zone"), "vnet": v["vnet"],
                "tag": _int(v.get("tag")),
                "subnets": [str(s.get("cidr")) for s in v.get("subnets") or []
                            if isinstance(s, dict) and s.get("cidr")]})
        return rows

    def _clusters(self, cfg: dict, names: list[str], per: dict, errors: dict) -> list[dict]:
        nm = topology.node_map(cfg)
        out = []
        for name in names:
            cl = topology.cluster(cfg, name) or {}
            nodes = list((per.get(name) or {}).get("node", []))
            quorate = None if name in errors else self._quorate.get(name)
            out.append({"id": name, "sites": sorted({(nm.get(n) or {}).get("site") for n in cl.get("nodes") or []
                                                     if (nm.get(n) or {}).get("site")}),
                        "nodes": len(cl.get("nodes") or []),
                        "nodes_online": sum(1 for r in nodes if r["status"] == "online"),
                        "quorate": quorate, "error": errors.get(name), "tls_warning": self._tls.get(name)})
        return out

    def _sites(self, cfg: dict) -> list[dict]:
        nm = topology.node_map(cfg)
        out = []
        for s in topology.sites(cfg):
            name = s.get("name")
            here = [n for n, v in nm.items() if v.get("site") == name]
            out.append({"id": name, "title": s.get("title") or name,
                        "clusters": sorted({nm[n].get("cluster") for n in here if nm[n].get("cluster")}),
                        "nodes": len(here)})
        return out
