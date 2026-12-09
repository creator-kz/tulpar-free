# SPDX-License-Identifier: BUSL-1.1
"""The power of nodes and the EVI tasks (1.26.0, docs/STAGE26.md); 1.38.0 — a node's state and services read.

* A node rebooted or shut down — its name typed to confirm, and «защита от ошибочных действий» first, in the console's
  words: no platform job runs (the reboot would cut it in half), the cluster keeps its quorum, the node's running
  guests are acknowledged (``stop_guests``: EVI stops them, those under HA by its policy).
* An EVI task stopped — by who may power its guest (the task's object is the guest's id in the UPID: its pool, folder
  and tags count, as for the guest), or, for a task of no guest, by who may at its node."""
from __future__ import annotations

import asyncio
import re
import urllib.parse
from typing import Any

from tulpar.jobs import JobManager

from .. import topology
from ..guests.core import (
    Caller,
    Env,
    Outcome,
    Refused,
    Run,
    conflict,
    invalid,
    locate,
    not_found,
    require,
    unavailable,
)
from ..guests.lifecycle import NODE_RE
from ..pve import PveApiError
from ..security import rbac

UPID_RE = re.compile(r"^UPID:[A-Za-z0-9.-]{1,63}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8}:[A-Za-z0-9_-]{1,40}:"
                     r"[^:\s/]{0,64}:[^:\s/]{1,128}:$")
VMID_RE = re.compile(r"^[1-9][0-9]{2,8}$")
COMMANDS = ("reboot", "shutdown")


def _where(env: Env, node: str) -> tuple[str, tuple[str, ...]]:
    """(the node's cluster, the node's scopes) — 404 for a node of no cluster of the site."""
    cfg = env.model()
    cluster = next((c for c in topology.cluster_names(cfg)
                    if node in ((topology.cluster(cfg, c) or {}).get("nodes") or [])), None) \
        if NODE_RE.fullmatch(str(node)) else None
    if cluster is None:
        raise not_found("нет такого узла")
    site = (topology.node_map(cfg).get(node) or {}).get("site")
    return cluster, rbac.scopes_of(cluster, site, node=node)


def place(env: Env, caller: Caller, node: str) -> tuple[str, Any, tuple[str, ...]]:
    """(the node's cluster, its EVI client, the node's scopes) for a caller who may read the node — 404 otherwise."""
    cluster, where = _where(env, node)
    if not caller.grants.allowed("node.read", where):
        raise not_found(f"узел {node} не найден или вне ваших областей")
    return cluster, env.client(cluster), where


def link_status(env: Env, caller: Caller) -> dict:
    """1.39.0: ozek-link's channels from the console's node to the others — ``{"me": its own node, "nodes": {node:
    {"up"}}}`` of the nodes the caller may view (the link's errors stay in its own journal)."""
    from ..pve import link
    cfg = env.model()
    reg = env.registry(cfg)
    st = link.status(getattr(reg, "sock_dir", None))
    nm = topology.node_map(cfg)
    seen = {n for n, e in nm.items() if caller.grants.allowed("view", rbac.scopes_of(e.get("cluster"), e.get("site"),
                                                                                       node=n))}
    me = getattr(reg, "me", None)
    nodes = st.get("nodes") if isinstance(st.get("nodes"), dict) else {}
    return {"me": me if me in seen else None,
            "nodes": {str(n): {"up": isinstance(v, dict) and v.get("up") is True} for n, v in nodes.items()
                      if n in seen}}


async def status(env: Env, caller: Caller, node: str) -> dict:
    """EVI's state of a node (1.38.0: the console's page of a node reads it here) — ``node.read`` at the node."""
    _cluster, api, _where = place(env, caller, str(node))
    try:
        got = await api.get(f"/nodes/{node}/status") or {}
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    return dict(got) if isinstance(got, dict) else {}


async def services(env: Env, caller: Caller, node: str) -> list[dict]:
    """EVI's services of a node and their state (1.38.0)."""
    _cluster, api, _where = place(env, caller, str(node))
    try:
        got = await api.get(f"/nodes/{node}/services") or []
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    return [dict(s) for s in got if isinstance(s, dict)]


async def disks(env: Env, caller: Caller, node: str) -> list[dict]:
    """EVI's disks of a node, as ``/nodes/{node}/disks/list`` names them (1.39.0: «Быстрый старт» reads them here) —
    ``node.read`` at the node."""
    _cluster, api, _where = place(env, caller, str(node))
    try:
        got = await api.get(f"/nodes/{node}/disks/list") or []
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    return [dict(d) for d in got if isinstance(d, dict)]


def running_on(vms: list, node: str) -> list[dict]:
    """The running guests of a node (not templates) in EVI's resources."""
    return [g for g in vms if g.get("node") == node and g.get("status") == "running" and not g.get("template")]


async def guard(env: Env, cluster: str, api: Any, name: str, command: str, stop_guests: bool) -> None:
    """«Защита от ошибочных действий» before a node goes down: the cluster keeps its quorum, running guests are
    acknowledged, no platform job is cut in half. Raises :class:`Refused` (409) with what to do instead."""
    cfg = env.model()
    noun, gen, prep = (("перезагрузка", "перезагрузки", "перезагрузке") if command == "reboot"
                       else ("выключение", "выключения", "выключении"))
    busy = JobManager(env.app["tk"].state_dir).busy()    # of either process: the console's or the API service's
    if busy:
        tail = " Это узел консоли: она будет недоступна, пока узел не загрузится." if name == cfg.get("controller") \
            else ""
        raise conflict(f"выполняется задача платформы «{busy.get('title')}»: {noun} узла {name} прервёт её. "
                       f"Дождитесь завершения (страница «Задачи консоли»).{tail}")
    got = await asyncio.gather(api.get("/cluster/status"), api.get("/cluster/resources", type="vm"),
                               return_exceptions=True)
    for err in got:
        if isinstance(err, BaseException):
            if not isinstance(err, (PveApiError, ValueError)):
                raise err
            raise conflict(f"не удалось проверить состояние кластера {cluster} ({err}) — {noun} "
                           f"узла без проверки кворума не выполняется")
    status, vms = got
    cl = topology.cluster(cfg, cluster) or {}
    members = list(cl.get("nodes") or [])
    online = {i.get("name") for i in status or [] if i.get("type") == "node" and int(i.get("online") or 0)}
    needed = int((cl.get("quorum") or {}).get("needed") or (len(members) + (1 if cl.get("qdevice") else 0)) // 2 + 1)
    if name in online and len(members) > 1:
        left = len(online - {name}) + (1 if cl.get("qdevice") else 0)
        if left < needed:
            down, up, total = sorted(set(members) - online), len(online), len(members)
            if down:
                names = ", ".join(down)
                raise conflict(
                    f"кластер {cluster} потеряет кворум: в сети {up} из {total} узлов (не в сети: {names}), после "
                    f"{gen} {name} останется голосов: {left}, а нужно {needed}. Без кворума узлы кластера перестанут "
                    f"менять конфигурацию, а узлы с HA-ВМ перезагрузятся (fencing). Сначала верните в строй {names}.")
            raise conflict(
                f"кластер {cluster} потеряет кворум: в сети {up} из {total} узлов, после {gen} {name} останется "
                f"голосов: {left}, а нужно {needed}. Без кворума узлы кластера перестанут менять конфигурацию, а узлы "
                f"с HA-ВМ перезагрузятся (fencing). Сначала верните в строй другие узлы.")
    running = running_on(vms or [], name)
    if running and not stop_guests:
        names = ", ".join(f"{g.get('vmid')} ({g.get('name') or '—'})" for g in running[:6])
        more = f" и ещё {len(running) - 6}" if len(running) > 6 else ""
        raise conflict(f"на узле {name} работающих ВМ: {len(running)} — {names}{more}. При {prep} EVI остановит "
                       f"их (ВМ под HA — по политике HA). Перенесите их заранее (DRS → режим обслуживания узла) "
                       f"или отметьте «остановить работающие ВМ».")


async def power(env: Env, caller: Caller, run: Run, node: str, *, command: Any, confirm: Any,
                stop_guests: bool = False) -> Outcome:
    name = str(node)
    cluster, api, where = place(env, caller, name)
    command = str(command or "")
    if command not in COMMANDS:
        raise invalid("неизвестная команда")
    require(caller, rbac.PLATFORM_OPS[f"node.{command}"], where)
    if str(confirm or "") != name:
        raise invalid(f"подтвердите вводом имени узла «{name}»")
    try:
        await guard(env, cluster, api, name, command, bool(stop_guests))
    except Refused as exc:
        run.journal(f"node.{command}", f"{cluster}/{name}", "refused", reason=exc.detail)
        raise conflict(f"{'Перезагрузка отклонена' if command == 'reboot' else 'Выключение отклонено'}: "
                       f"{exc.detail}") from None
    await run.call(cluster, f"node.{command}", f"{cluster}/{name}", "POST", f"/nodes/{name}/status", command=command)
    return Outcome(message=f"Узел {name}: {'перезагрузка начата' if command == 'reboot' else 'выключение начато'}.",
                   obj=f"{cluster}/{name}", node=name, scopes=where)


async def task_stop(env: Env, caller: Caller, run: Run, node: str, upid: str) -> Outcome:
    """Stop an EVI task — ``task.stop`` at its guest's scopes (a task of no guest, or of one gone: at its node)."""
    upid = urllib.parse.unquote(str(upid))
    if not UPID_RE.fullmatch(upid) or upid.split(":")[1] != str(node):
        raise not_found("неверная задача")
    cluster, where = _where(env, str(node))
    oid, guest = upid.split(":")[6], None
    if VMID_RE.fullmatch(oid):
        try:
            _gapi, guest = await locate(env, caller, cluster, oid, kind=None)
        except Refused as exc:
            if exc.status != 404:
                raise
    if guest is not None:
        where = guest.scopes                        # the guest's pool, folder and tags count
    elif not caller.grants.allowed("node.read", where):
        raise not_found(f"узел {node} не найден или вне ваших областей")
    require(caller, rbac.PLATFORM_OPS["task.stop"], where)
    q = urllib.parse.quote(upid, safe="")
    await run.call(cluster, "task.stop", f"{cluster}/{node}", "DELETE", f"/nodes/{node}/tasks/{q}")
    return Outcome(message="Задача остановлена", obj=f"{cluster}/{node}", node=str(node), scopes=where)
