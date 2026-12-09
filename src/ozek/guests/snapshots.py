# SPDX-License-Identifier: BUSL-1.1
"""Snapshots of guests (1.25.0): the list, create (of a VM — with its memory if asked), roll back (the name typed to
confirm, the quota of the guest's pool checked first — the snapshot brings back the vCPU and memory it had then:
OPS-15 of the audit of 1.18.0), delete."""
from __future__ import annotations

import re

from ..inventory import pools as P
from ..pve import PveApiError
from ..security import rbac
from .core import Caller, Env, Outcome, Run, conflict, invalid, locate, require, unavailable

SNAP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")
BAD_NAME = "недопустимое значение: имя снимка (латиница, цифры, «_», «-», с буквы)"


def checked_name(name) -> str:
    v = str(name or "").strip()
    if not SNAP_RE.fullmatch(v):
        raise invalid(BAD_NAME)
    return v


async def list_(env: Env, caller: Caller, cluster: str, vmid, *, kind: str) -> list[dict]:
    api, g = await locate(env, caller, cluster, vmid, kind=kind)
    try:
        rows = await api.get(f"{g.base}/snapshot") or []
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    return [{"name": s.get("name"), "description": s.get("description") or "", "time": s.get("snaptime"),
             "vmstate": bool(s.get("vmstate")), "parent": s.get("parent")}
            for s in rows if isinstance(s, dict) and s.get("name") and s.get("name") != "current"]


async def create(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, name, description="",
                 vmstate: bool = False) -> Outcome:
    priv = rbac.GUEST_OPS["snapshot.create"]
    _api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    name = checked_name(name)
    params: dict = {"snapname": name, "description": str(description or "")[:1000]}
    if g.kind == "qemu" and vmstate:
        params["vmstate"] = 1
    upid = await run.call(cluster, "guest.snapshot.create", g.obj, "POST", f"{g.base}/snapshot", **params)
    return Outcome(message=f"Снимок {name}", obj=g.obj, upid=upid, node=g.node, scopes=g.scopes)


async def rollback(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, name, confirm,
                   start: bool = False) -> Outcome:
    priv = rbac.GUEST_OPS["snapshot.rollback"]
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    name = checked_name(name)
    if str(confirm or "") != name:
        raise invalid("откат не выполнен: подтвердите вводом имени снимка")
    params = {"start": 1} if start and g.kind == "qemu" else {}
    async with env.quota_lock(cluster):
        if g.pool:
            try:
                then = await api.get(f"{g.base}/snapshot/{name}/config") or {}
                now = await api.get(f"{g.base}/config") or {}
            except PveApiError as exc:
                raise conflict(f"квоту пула «{g.pool}» проверить не удалось: {exc}") from None
            delta = P.sub(P.need(then, g.kind, maxcpu=g.maxcpu), P.need(now, g.kind, maxcpu=g.maxcpu))
            await run.quota(cluster, g.pool, delta, g.obj)
        upid = await run.call(cluster, "guest.snapshot.rollback", g.obj, "POST", f"{g.base}/snapshot/{name}/rollback",
                              **params)
    return Outcome(message=f"Откат к снимку {name}", obj=g.obj, upid=upid, node=g.node, scopes=g.scopes)


async def delete(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, name) -> Outcome:
    priv = rbac.GUEST_OPS["snapshot.delete"]
    _api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    name = checked_name(name)
    upid = await run.call(cluster, "guest.snapshot.delete", g.obj, "DELETE", f"{g.base}/snapshot/{name}")
    return Outcome(message=f"Удаление снимка {name}", obj=g.obj, upid=upid, node=g.node, scopes=g.scopes)
