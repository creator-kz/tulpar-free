# SPDX-License-Identifier: BUSL-1.1
"""EVI's tasks for the API and the console's «Задачи» (1.38.0, docs/STAGE38.md §2).

* A cluster's tasks — EVI's ``/cluster/tasks``, a node's own list — each shown as the console's list shows it: to
  whoever may read its node (``task.read`` at the node, the site of the node or the cluster; a binding at a pool sees
  no list of the cluster — 1.14.0).
* One task — its state, its object by name, why it failed when a configuration was changed meanwhile — and its log, in
  pages: to whoever may read its node, or its guest (the task's object in its UPID is the guest's number: the guest's
  pool, folder and tags count), or who started it through the API (``own``: the API's record of it)."""
from __future__ import annotations

import urllib.parse
from typing import Any

from .. import guestref, topology
from ..guests.core import CHANGED_ELSEWHERE, CLUSTER_RE, Caller, Env, Refused, invalid, locate, not_found, unavailable
from ..pve import PveApiError
from ..security import rbac
from .nodes import UPID_RE, VMID_RE

LIMIT, LIMIT_MAX = 500, 1000
LOG_LINES = 5000
NO_TASK = "нет такой задачи или она вне ваших областей"


def _model(env: Env, cluster: str) -> dict:
    cfg = env.model()
    if not CLUSTER_RE.fullmatch(str(cluster)) or cluster not in topology.cluster_names(cfg):
        raise not_found("нет такого кластера")
    return cfg


def _nodes(cfg: dict, cluster: str) -> list[str]:
    return list((topology.cluster(cfg, cluster) or {}).get("nodes") or [])


def node_scopes(cfg: dict, cluster: str, node: str) -> tuple[str, ...]:
    """The scopes of a node: its cluster, its site, itself."""
    return rbac.scopes_of(cluster, (topology.node_map(cfg).get(node) or {}).get("site"), node=node)


def ended_badly(t: dict) -> bool:
    """A task that ended and not with «OK» (the page's filter «только с ошибками»)."""
    return bool(t.get("endtime")) and t.get("status") not in (None, "", "OK")


async def listing(env: Env, caller: Caller, cluster: str, *, node: Any = None, vmid: Any = None, errors: bool = False,
                  limit: int = LIMIT) -> list[dict]:
    """The tasks of ``cluster`` (of its ``node``, of the guest ``vmid``, the failed ones), newest first, each with
    ``cluster`` added: those of nodes the caller may read."""
    cfg = _model(env, cluster)
    nodes = _nodes(cfg, cluster)
    node = None if node in (None, "") else str(node)
    if node is not None and node not in nodes:
        raise not_found("нет такого узла в кластере")
    vmid = None if vmid in (None, "") else str(vmid)
    if vmid is not None and not VMID_RE.fullmatch(vmid):
        raise invalid("недопустимое значение: номер ВМ")
    api = env.client(cluster)
    try:
        if node is not None:
            got = await api.get(f"/nodes/{node}/tasks", limit=limit, **({"vmid": int(vmid)} if vmid else {}),
                                **({"errors": 1} if errors else {}))
        else:
            got = await api.get("/cluster/tasks")
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    rows = []
    for t in got or []:
        if not isinstance(t, dict):
            continue
        n = str(t.get("node") or "")
        if n not in nodes or node is not None and n != node:
            continue
        if vmid is not None and str(t.get("id") or "") != vmid or errors and not ended_badly(t):
            continue
        if caller.grants.allowed("task.read", node_scopes(cfg, cluster, n)):
            rows.append(dict(t, cluster=cluster))
    rows.sort(key=lambda t: -int(t.get("starttime") or 0))
    return rows[:limit]


def _place(env: Env, cluster: str, upid: Any) -> tuple[dict, str, str]:
    """(the model, the UPID, its node) — 404 for a UPID not of a node of ``cluster``."""
    cfg = _model(env, cluster)
    upid = urllib.parse.unquote(str(upid or ""))
    if not UPID_RE.fullmatch(upid) or upid.split(":")[1] not in _nodes(cfg, cluster):
        raise not_found(NO_TASK)
    return cfg, upid, upid.split(":")[1]


async def _visible(env: Env, caller: Caller, cfg: dict, cluster: str, upid: str, node: str, own: bool) -> None:
    if own or caller.grants.allowed("task.read", node_scopes(cfg, cluster, node)):
        return
    oid = upid.split(":")[6]
    if VMID_RE.fullmatch(oid):
        try:
            _api, g = await locate(env, caller, cluster, oid, kind=None)
        except Refused:
            g = None
        if g is not None and caller.grants.allowed("task.read", g.scopes):
            return
    raise not_found(NO_TASK)


def _evi_error(exc: PveApiError) -> Refused:
    if "no such task" in str(exc).lower():
        return not_found(NO_TASK)
    return unavailable(str(exc))


async def one(env: Env, caller: Caller, cluster: str, upid: Any, *, own: bool = False) -> dict:
    """``{"status": EVI's, "object": the guest's name or the task's id, "explain": why a configuration's change was
    refused, or None}``."""
    cfg, upid, node = _place(env, cluster, upid)
    await _visible(env, caller, cfg, cluster, upid, node, own)
    api = env.client(cluster)
    try:
        st = await api.get(f"/nodes/{node}/tasks/{urllib.parse.quote(upid, safe='')}/status") or {}
    except PveApiError as exc:
        raise _evi_error(exc) from None
    obj = str(st.get("id") or "")
    if guestref.VMID_RE.fullmatch(obj):
        try:
            obj = guestref.label(obj, await env.resources(cluster, api))
        except PveApiError:
            obj = guestref.label(obj)
    explain = CHANGED_ELSEWHERE if "by other user" in str(st.get("exitstatus") or "") else None
    return {"status": dict(st) if isinstance(st, dict) else {}, "object": obj, "explain": explain}


async def log(env: Env, caller: Caller, cluster: str, upid: Any, *, start: int = 0, limit: int = LOG_LINES,
              own: bool = False) -> dict:
    """``{"lines", "start", "next"}`` — up to ``limit`` lines of the task's log from line ``start`` (0 — the first)."""
    cfg, upid, node = _place(env, cluster, upid)
    await _visible(env, caller, cfg, cluster, upid, node, own)
    try:
        got = await env.client(cluster).get(f"/nodes/{node}/tasks/{urllib.parse.quote(upid, safe='')}/log",
                                            start=start, limit=limit) or []
    except PveApiError as exc:
        raise _evi_error(exc) from None
    lines = [str(x.get("t", "")) if isinstance(x, dict) else str(x) for x in got][:limit]
    return {"lines": lines, "start": start, "next": start + len(lines)}
