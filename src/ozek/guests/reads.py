# SPDX-License-Identifier: BUSL-1.1
"""Reads of a guest for the API and the console's pages (1.38.0, docs/STAGE38.md §2).

* A guest by its number whatever its kind — where it is, its state read on its node (EVI's list lags pvestatd's cycle),
  its usage as the list has it, its lock and the scopes it lies in (the console's pages decide their buttons by them).
* EVI's own state of a guest on its node (``status/current``) and its tasks there, as EVI names their fields.
* The next free number of a cluster — for whoever may create a guest in it.
* What a guest's page offers (the storages, bridges and ISO images of its node, the nodes it may go to, the pools it
  may go into) and the guest's volumes (its disks and backups) — read with the guest's rights: a user of its pool sees
  them though not the node's lists (the console read them for whoever saw the guest); what the new guest's form offers
  — for whoever may create a guest in the cluster.

The console's rights: a guest the caller may not read is «no such» (``locate``)."""
from __future__ import annotations

import asyncio
from typing import Any

from .. import topology
from ..inventory import folders as F
from ..pve import PveApiError
from ..security import rbac
from .core import CLUSTER_RE, Caller, Env, forbidden, invalid, locate, not_found, unavailable

KIND_OF = {"qemu": "vm", "lxc": "container"}
TASKS_MAX = 500
NO_ALLOCATE = ("номер новой ВМ — для тех, кто может создавать ВМ в этом кластере (право «Создание и удаление ВМ» в "
               "кластере, на его узле или в его пуле)")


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


async def guest(env: Env, caller: Caller, cluster: str, vmid: Any, *, attempt: str | None = None) -> dict:
    """The guest ``vmid`` of ``cluster`` — a VM or a container — with the inventory's field names, its ``kind`` (``vm``
    | ``container``), EVI's ``type`` (``qemu`` | ``lxc``), its ``lock`` and its ``scopes``. ``attempt`` — the
    privilege of a change the caller reads it for: a guest the caller may not read is journaled as a refused attempt
    of it (``locate``), as the change itself would be."""
    api, g = await locate(env, caller, cluster, vmid, kind=None, live=True, attempt=attempt)
    try:
        rows = await env.resources(cluster, api)
    except PveApiError:
        rows = []
    row = next((r for r in rows if str(r.get("vmid")) == str(g.vmid)), None) or {}
    return {"id": g.obj, "cluster": g.cluster, "vmid": g.vmid, "kind": KIND_OF[g.kind], "type": g.kind,
            "name": g.name or None, "node": g.node, "site": g.site, "status": g.status or "unknown",
            "template": g.template, "pool": g.pool, "folder": F.folder_of(F.split_tags(row.get("tags"))),
            "tags": list(g.tags), "lock": row.get("lock") or None, "ha": row.get("hastate") or None,
            "cpus": _int(row.get("maxcpu")), "cpu": _float(row.get("cpu")), "mem_used": _int(row.get("mem")),
            "mem_max": _int(row.get("maxmem")), "disk_max": _int(row.get("maxdisk")),
            "uptime": _int(row.get("uptime")), "scopes": list(g.scopes)}


async def status(env: Env, caller: Caller, cluster: str, vmid: Any, *, kind: str) -> dict:
    """EVI's ``status/current`` of the guest on its node, as EVI names its fields."""
    api, g = await locate(env, caller, cluster, vmid, kind=kind)
    try:
        cur = await api.get(f"/nodes/{g.node}/{g.kind}/{g.vmid}/status/current") or {}
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    return dict(cur) if isinstance(cur, dict) else {}


async def tasks(env: Env, caller: Caller, cluster: str, vmid: Any, *, kind: str, limit: int = 15) -> list[dict]:
    """EVI's tasks of the guest on its node, newest first (``cluster`` added to each)."""
    api, g = await locate(env, caller, cluster, vmid, kind=kind)
    try:
        got = await api.get(f"/nodes/{g.node}/tasks", vmid=g.vmid, limit=limit) or []
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    rows = [dict(t, cluster=cluster) for t in got if isinstance(t, dict)]
    rows.sort(key=lambda t: -(_int(t.get("starttime")) or 0))
    return rows[:limit]


def may_create(caller: Caller, cfg: dict, cluster: str) -> bool:
    """``vm.allocate`` at the cluster, a site of its nodes, one of its nodes or one of its pools (the console's
    «Создать ВМ»: a folder's or a tag's binding is of guests that exist)."""
    nm = topology.node_map(cfg)
    nodes = (topology.cluster(cfg, cluster) or {}).get("nodes") or []
    sites = sorted({(nm.get(n) or {}).get("site") for n in nodes} - {None})
    scopes = (f"/cluster/{cluster}", *(f"/site/{s}" for s in sites), *(f"/cluster/{cluster}/node/{n}" for n in nodes))
    return caller.grants.allowed("vm.allocate", scopes) or bool(caller.grants.pool_scopes(cluster, "vm.allocate"))


async def next_vmid(env: Env, caller: Caller, cluster: str) -> int:
    """The next free number of ``cluster`` (EVI's ``/cluster/nextid``)."""
    cfg = env.model()
    if not CLUSTER_RE.fullmatch(str(cluster)) or cluster not in topology.cluster_names(cfg):
        raise not_found("нет такого кластера")
    if not may_create(caller, cfg, cluster):
        raise forbidden(NO_ALLOCATE)
    try:
        got = await env.client(cluster).get("/cluster/nextid")
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    n = _int(got)
    if n is None:
        raise unavailable("EVI не назвал свободный номер")
    return n


NEW_KINDS = {"vm": ("images", ("iso", "import")), "container": ("rootdir", ("vztmpl",))}
VOLUME_KEYS = ("volid", "content", "size", "format", "ctime", "vmid", "notes")


async def _gather(want: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """EVI's reads at once: (their answers — None for a failed one, the errors' texts)."""
    keys = list(want)
    got = await asyncio.gather(*(want[k] for k in keys), return_exceptions=True)
    out, errors = {}, []
    for k, v in zip(keys, got, strict=True):
        if isinstance(v, BaseException):
            if not isinstance(v, (PveApiError, ValueError)):
                raise v
            out[k] = None
            errors.append(str(v))
        else:
            out[k] = v
    return out, errors


def _pools_for(caller: Caller, cluster: str, pools: Any) -> list[str]:
    """The cluster's pools where the caller may place a guest (``vm.allocate`` at the pool, one above it, the
    cluster)."""
    names = sorted(str(p.get("poolid")) for p in pools or [] if isinstance(p, dict) and p.get("poolid"))
    return [p for p in names if caller.grants.allowed("vm.allocate", rbac.scopes_of(cluster, None, p))]


def _bridges(ifaces: Any, vnets: Any) -> list[str]:
    return sorted({str(b["iface"]) for b in ifaces or [] if isinstance(b, dict) and b.get("iface")}
                  | {str(v["vnet"]) for v in vnets or [] if isinstance(v, dict) and v.get("vnet")})


def _storages(rows: Any) -> list[dict]:
    return [{"storage": str(s["storage"]), "type": s.get("type") or s.get("plugintype"),
             "shared": bool(s.get("shared")), "content": [c for c in str(s.get("content") or "").split(",") if c]}
            for s in rows or [] if isinstance(s, dict) and s.get("storage")]


async def _content(api: Any, node: str, storages: list[dict], kinds: tuple[str, ...], *, by_kind: bool = True,
                   **params: Any) -> tuple[list[dict], list[str]]:
    """The volumes of ``kinds`` on the storages that keep them, each with its storage: EVI filters by kind
    (``by_kind``), or one read of each storage (a guest's own: ``vmid``) is filtered here."""
    if by_kind:
        want = {(s["storage"], k): api.get(f"/nodes/{node}/storage/{s['storage']}/content", content=k, **params)
                for s in storages for k in kinds if k in s["content"]}
    else:
        want = {(s["storage"], ""): api.get(f"/nodes/{node}/storage/{s['storage']}/content", **params)
                for s in storages if any(k in s["content"] for k in kinds)}
    got, errors = await _gather(want)
    out = [dict({k: i.get(k) for k in VOLUME_KEYS}, storage=sid, protected=bool(i.get("protected")))
           for (sid, _k), items in got.items() for i in items or []
           if isinstance(i, dict) and i.get("volid") and i.get("content") in kinds]
    return out, errors


async def choices(env: Env, caller: Caller, cluster: str, vmid: Any, *, kind: str) -> dict:
    """What the guest's page offers: its node's storages, bridges (and the cluster's VNets) and ISO images (a VM),
    the nodes it may go to, the pools it may go into; ``errors`` — EVI's reads that failed."""
    api, g = await locate(env, caller, cluster, vmid, kind=kind)
    got, errors = await _gather({
        "storages": api.get(f"/nodes/{g.node}/storage", enabled=1),
        "ifaces": api.get(f"/nodes/{g.node}/network", type="any_bridge"), "vnets": api.get("/cluster/sdn/vnets"),
        "nodes": api.resources("node"), "pools": api.get("/pools")})
    storages = _storages(got["storages"])
    isos: list[dict] = []
    if g.kind == "qemu":
        isos, more = await _content(api, g.node, storages, ("iso",))
        errors += more
    return {"node": g.node, "storages": storages, "bridges": _bridges(got["ifaces"], got["vnets"]),
            "isos": sorted(i["volid"] for i in isos),
            "targets": sorted(str(n["node"]) for n in got["nodes"] or [] if isinstance(n, dict) and n.get("node")
                              and n.get("status") != "offline"),
            "pools": _pools_for(caller, cluster, got["pools"]), "errors": errors}


async def volumes(env: Env, caller: Caller, cluster: str, vmid: Any, *, kind: str) -> dict:
    """The guest's volumes on its node's storages — its disks (detached ones too) and its backups."""
    api, g = await locate(env, caller, cluster, vmid, kind=kind)
    try:
        rows = await api.get(f"/nodes/{g.node}/storage", enabled=1) or []
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    items, errors = await _content(api, g.node, _storages(rows), ("images", "rootdir", "backup"), by_kind=False,
                                   vmid=g.vmid)
    items = [i for i in items if str(i.get("vmid") or "") in ("", str(g.vmid))]
    return {"items": sorted(items, key=lambda i: (str(i["content"]), str(i["volid"]))), "errors": errors}


async def new_choices(env: Env, caller: Caller, cluster: str, *, kind: Any, node: Any = None) -> dict:
    """What the new guest's form offers in ``cluster``: the nodes the caller may create on, the pools, whether outside
    the pools too, the next free number — and of ``node``: its storages for disks, its bridges and the cluster's VNets,
    the media (ISO images and disk images to import for a VM, templates for a container)."""
    cfg = env.model()
    if not CLUSTER_RE.fullmatch(str(cluster)) or cluster not in topology.cluster_names(cfg):
        raise not_found("нет такого кластера")
    if kind not in NEW_KINDS:
        raise invalid("kind — vm или container")
    if not may_create(caller, cfg, cluster):
        raise forbidden(NO_ALLOCATE)
    api = env.client(cluster)
    in_pool = bool(caller.grants.pool_scopes(cluster, "vm.allocate"))
    got, errors = await _gather({"nodes": api.resources("node"), "nextid": api.get("/cluster/nextid"),
                                 "vnets": api.get("/cluster/sdn/vnets"), "pools": api.get("/pools")})
    nm = topology.node_map(cfg)

    def at_node(n: str) -> bool:
        return caller.grants.allowed("vm.allocate", rbac.scopes_of(cluster, (nm.get(n) or {}).get("site"), node=n))
    nodes = sorted(str(n["node"]) for n in got["nodes"] or [] if isinstance(n, dict) and n.get("node")
                   and n.get("status") != "offline" and (at_node(str(n["node"])) or in_pool))
    out: dict[str, Any] = {"nodes": nodes, "pools": _pools_for(caller, cluster, got["pools"]),
                           "outside": any(at_node(n) for n in nodes), "vmid": _int(got["nextid"]), "errors": errors}
    if node in (None, ""):
        return out
    if str(node) not in nodes:
        raise not_found("нет такого узла или на нём вам не создать ВМ")
    disk, media_kinds = NEW_KINDS[kind]
    more, errs = await _gather({"storages": api.get(f"/nodes/{node}/storage", enabled=1),
                                "ifaces": api.get(f"/nodes/{node}/network", type="any_bridge")})
    storages = _storages(more["storages"])
    media, errs2 = await _content(api, str(node), storages, media_kinds)
    out.update(node=str(node), disk_storages=[s["storage"] for s in storages if disk in s["content"]],
               bridges=_bridges(more["ifaces"], got["vnets"]),
               media=[{"volid": m["volid"], "content": m["content"], "size": m.get("size")}
                      for m in sorted(media, key=lambda m: str(m["volid"]))])
    out["errors"] = errors + errs + errs2
    return out
