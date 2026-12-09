# SPDX-License-Identifier: BUSL-1.1
"""HA of guests and a node's HA maintenance (1.27.0, docs/STAGE27.md): the core of the integration API's and the
console's.

A guest is put under HA (``vm:<id>``, ``ct:<id>``), its state and the limits of its restarts and relocations changed
(what is given), or taken out — not a member of an availability group (the closed module): the group keeps its HA and
would put it back. A node's maintenance is the console's ``ha-manager crm-command node-maintenance enable|disable`` on
the controller — only for the controller's cluster; for another one the command to run there is named."""
from __future__ import annotations

import asyncio
from typing import Any

from tulpar import ext
from tulpar.lifecycle import Lifecycle

from .. import topology
from ..guests.core import Caller, Env, Outcome, Run, conflict, invalid, locate, not_found, refusal, require
from ..pve import PveApiError
from ..security import rbac
from .nodes import _where as node_where  # a node by its name: its cluster, its scopes
from .sdn import line

STATES = ("started", "stopped", "disabled", "ignored")
LIMIT = 10
COMMENT_MAX = 200


def sid_of(g: Any) -> str:
    return f"{'ct' if g.kind == 'lxc' else 'vm'}:{g.vmid}"


async def _get(api: Any, path: str, default: Any) -> Any:
    try:
        got = await api.get(path)
    except (PveApiError, ValueError) as exc:
        raise refusal(exc) from None
    return default if got is None else got


async def groups_holding(env: Env, api: Any, cluster: str, g: Any) -> list[str]:
    """The availability groups of the model that hold the guest (none when the closed module is not installed)."""
    avail = ext.module("ozek.availability")
    if avail is None:
        return []
    row = next((r for r in await env.resources(cluster, api) if str(r.get("vmid")) == str(g.vmid)), None)
    if row is None:
        return []
    return [str(grp.get("name")) for grp in topology.groups(env.model(), cluster) if avail.members(grp, [row])]


async def _place(env: Env, caller: Caller, cluster: str, vmid: str | int, kind: str,
                 priv: str | None) -> tuple[Any, Any]:
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    if priv is not None:
        require(caller, priv, g.scopes)
    return api, g


async def _resource(api: Any, sid: str) -> dict | None:
    return next((r for r in await _get(api, "/cluster/ha/resources", []) if r.get("sid") == sid), None)


async def read(env: Env, caller: Caller, cluster: str, vmid: str | int, *, kind: str) -> dict[str, Any]:
    """A guest's HA: under it or not, its state and limits, how EVI's manager runs it, the groups that hold it."""
    api, g = await _place(env, caller, cluster, vmid, kind, None)
    sid = sid_of(g)
    res = await _resource(api, sid) or {}
    status = next((s for s in await _get(api, "/cluster/ha/status/current", []) if s.get("sid") == sid), None)
    return {"cluster": cluster, "vmid": g.vmid, "sid": sid, "managed": bool(res), "state": res.get("state"),
            "max_restart": res.get("max_restart"), "max_relocate": res.get("max_relocate"),
            "comment": res.get("comment") or "",
            "status": {k: status.get(k) for k in ("state", "node", "crm_state", "request_state") if k in status}
            if status else None,
            "groups": await groups_holding(env, api, cluster, g)}


def _spec(body: dict) -> dict[str, Any]:
    """What a caller gives of a resource, as EVI takes it (``comment`` empty — removed)."""
    p: dict[str, Any] = {}
    if "state" in body:
        if body["state"] not in STATES:
            raise invalid("состояние HA: started, stopped, disabled или ignored")
        p["state"] = body["state"]
    for key in ("max_restart", "max_relocate"):
        if key in body:
            v = body[key]
            if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= LIMIT:
                raise invalid(f"{key}: целое от 0 до {LIMIT}")
            p[key] = v
    if "comment" in body:
        if len(str(body["comment"] or "")) > COMMENT_MAX:
            raise invalid(f"комментарий — не длиннее {COMMENT_MAX} символов")
        p["comment"] = line(body["comment"], COMMENT_MAX)
    return p


async def put(env: Env, caller: Caller, run: Run, cluster: str, vmid: str | int, body: dict, *,
              kind: str) -> Outcome:
    """A guest put under HA (started unless said) or its HA changed — what is given."""
    api, g = await _place(env, caller, cluster, vmid, kind, rbac.PLATFORM_OPS["ha.resource"])
    p = _spec(body)
    sid = sid_of(g)
    cur = await _resource(api, sid)
    if cur is None:
        p.setdefault("state", "started")
        if not p.get("comment"):
            p.pop("comment", None)
        await run.call(cluster, "ha.resource.add", g.obj, "POST", "/cluster/ha/resources", sid=sid, **p)
        return Outcome(message=f"{g.title}: под управлением HA (состояние {p['state']}).", obj=g.obj,
                       scopes=g.scopes, cluster=cluster)
    if not p:
        raise invalid("не задан ни один из параметров: state, max_restart, max_relocate, comment")
    if p.get("comment") == "":
        del p["comment"]
        p["delete"] = "comment"
    await run.call(cluster, "ha.resource.update", g.obj, "PUT", f"/cluster/ha/resources/{sid}", **p)
    return Outcome(message=f"{g.title}: HA изменено.", obj=g.obj, scopes=g.scopes, cluster=cluster)


async def remove(env: Env, caller: Caller, run: Run, cluster: str, vmid: str | int, *, kind: str) -> Outcome:
    """A guest taken out of HA — not a member of an availability group (its group keeps its HA)."""
    api, g = await _place(env, caller, cluster, vmid, kind, rbac.PLATFORM_OPS["ha.resource"])
    sid = sid_of(g)
    if await _resource(api, sid) is None:
        raise not_found(f"{g.title} не под управлением HA")
    groups = await groups_holding(env, api, cluster, g)
    if groups:
        raise conflict(f"{g.title} входит в группу доступности «{groups[0]}» — её HA ведёт группа: сначала "
                       "исключите её из группы")
    await run.call(cluster, "ha.resource.remove", g.obj, "DELETE", f"/cluster/ha/resources/{sid}")
    return Outcome(message=f"{g.title}: исключена из HA.", obj=g.obj, scopes=g.scopes, cluster=cluster)


# --- a node's maintenance --------------------------------------------------------------------------------------------

async def _run(argv: list[str], timeout: int = 60) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        return -9, "", "timeout"
    return proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")


async def maintenance(env: Env, caller: Caller, run: Run, node: str, enable: bool) -> Outcome:
    """A node put into HA maintenance (HA moves its resources off it) or taken out of it — on the controller's
    cluster; another cluster's node: refused with the command to run on one of its nodes."""
    cluster, where = node_where(env, node)
    if not caller.grants.allowed("node.read", where):
        raise not_found(f"узел {node} не найден или вне ваших областей")
    require(caller, rbac.PLATFORM_OPS["ha.maintenance"], where)
    cfg = env.model()
    mode = "enable" if enable else "disable"
    if cluster != topology.local_cluster(cfg):
        raise conflict(f"Режим обслуживания узлов кластера «{cluster}» из консоли не меняется (консоль управляет им "
                       f"только в кластере контроллера). Выполните на любом узле кластера «{cluster}»: ha-manager "
                       f"crm-command node-maintenance {mode} {node}")
    obj = f"node/{node}"
    if run.dry:
        run.plan.append({"method": "RUN", "path": "ha-manager crm-command node-maintenance",
                         "params": {"node": node, "mode": mode}})
        return Outcome(message=f"Узел {node}: режим обслуживания будет включён." if enable else
                       f"Узел {node}: режим обслуживания будет снят.", obj=obj, scopes=where, cluster=cluster)
    runner = env.app.get("ha_cmd") or getattr(env.app.get("state"), "cmd", None) or _run
    rc, _out, err = await runner(["ha-manager", "crm-command", "node-maintenance", mode, node], 60)
    tk = env.app["tk"]
    lc = Lifecycle(tk.seed_path, state_dir=tk.state_dir)
    text = f"узел {node}: режим обслуживания {'включается' if enable else 'снимается'}"
    if rc != 0:
        hint = (err or "").strip().splitlines()[-1:] or [f"код {rc}"]
        await asyncio.to_thread(lc.audit, caller.name, "node-maintenance", "cluster", cluster=cluster, node=node,
                                mode=mode, detail=text, result="failed", error=hint[0][:300])
        raise conflict(f"Не удалось изменить режим обслуживания узла {node}: {hint[0]}")
    await asyncio.to_thread(lc.audit, caller.name, "node-maintenance", "cluster", cluster=cluster, node=node,
                            mode=mode, detail=text, result="ok")
    run.writes += 1
    if enable:
        msg = (f"Узел {node} переводится в режим обслуживания: HA переносит с него HA-ресурсы. Состояние обновится "
               "через несколько секунд.")
    else:
        msg = f"Режим обслуживания узла {node} снимается: HA снова размещает на нём ресурсы."
    return Outcome(message=msg, obj=obj, scopes=where, cluster=cluster)
