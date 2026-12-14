# SPDX-License-Identifier: BUSL-1.1
"""A guest's life (1.25.0): cloned, moved to another node, turned into a template, deleted.

The clone and the move need the operation at the place the guest goes to too (its node, the node's site, its pool):
a right given at one guest does not choose where a new one lies. The template and the delete are confirmed by the
guest's name typed («защита от ошибочных действий», as in the console: a program that names a wrong id deletes
nothing) and are only of a stopped guest. A clone made under an ``Idempotency-Key`` carries the key as the last line of
its notes: a repeat whose record a failover lost finds it there instead of making a second guest."""
from __future__ import annotations

import re
from typing import Any

from .. import topology
from ..inventory import pools as P
from ..pve import PveApiError
from ..security import rbac
from .core import Caller, Env, Outcome, Run, conflict, invalid, locate, placement_scopes, require

NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$")   # a DNS name (a VM's name, a CT's host)
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,99}$")
KEY_LINE = "Idempotency-Key: "


def checked(rx: re.Pattern, value: Any, what: str) -> str:
    """The console's ``_match``: ``value`` by ``rx`` — else «недопустимое значение: <what>»."""
    v = str(value or "").strip()
    if not rx.fullmatch(v):
        raise invalid(f"недопустимое значение: {what}")
    return v


def marked(description: str | None, key: str | None) -> str | None:
    """The notes of a guest made under ``key``: its notes and, as their last line, the key."""
    if not key:
        return description
    base = str(description or "").rstrip()
    return (base + "\n\n" if base else "") + KEY_LINE + key


def unmarked(description: str | None) -> str:
    """A guest's notes as a person reads them: without the line of the request that made it (:func:`marked`)."""
    text = str(description or "").rstrip()
    head, _sep, last = text.rpartition("\n")
    if last.startswith(KEY_LINE):
        return head.rstrip()
    return text


async def find_repeat(api: Any, name: str, key: str) -> dict | None:
    """A guest of the cluster named ``name`` whose notes end with ``key`` — made by an earlier call under the key."""
    try:
        res = await api.resources("vm")
    except PveApiError:
        return None
    for r in res or []:
        if str(r.get("name") or "").casefold() != name.casefold():
            continue
        kind = "lxc" if r.get("type") == "lxc" else "qemu"
        try:
            conf = await api.get(f"/nodes/{r['node']}/{kind}/{r['vmid']}/config") or {}
        except PveApiError:
            continue
        if str(conf.get("description") or "").rstrip().endswith(KEY_LINE + key):
            return r
    return None


async def next_vmid(api: Any) -> int:
    """The cluster's next free number — taken under the cluster's lock with the creation it is for (``quota_lock``):
    guests made at once get numbers of their own (1.31.0: an apply of Terraform makes several at once)."""
    try:
        return int(await api.get("/cluster/nextid"))
    except (PveApiError, TypeError, ValueError) as exc:
        raise conflict(f"номер новой ВМ не получен: {exc}") from None


async def name_free(api: Any, name: str) -> None:
    """Guests are managed by their names: a second one of the same name in a cluster is refused."""
    try:
        res = await api.resources("vm")
    except PveApiError:
        return   # the call itself reports the cluster's error
    if any(str(r.get("name") or "").casefold() == name.casefold() for r in res or []):
        raise conflict(f"в кластере уже есть ВМ с именем «{name}» — выберите другое имя")


def pool_choice(raw: Any, current: str | None) -> str | None:
    """The pool a new guest goes to: «» — the source's (``current``), «-» — none, else the pool named."""
    raw = str(raw or "").strip()
    if not raw:
        return current or None
    if raw == "-":
        return None
    if not P.POOL_RE.fullmatch(raw):
        raise invalid("недопустимое имя пула")
    return raw


def in_cluster(env: Env, cluster: str, node: str) -> str:
    if node not in ((topology.cluster(env.model(), cluster) or {}).get("nodes") or []):
        raise invalid(f"узла {node} нет в кластере {cluster}")
    return node


async def clone(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, name, newid: int | None = None,
                pool: str | None = "", target: str | None = None, full: bool | None = None, storage: str | None = None,
                description: str | None = None) -> Outcome:
    priv = rbac.GUEST_OPS["clone"]
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    name = checked(NAME_RE, name, "имя клона")
    if caller.idem:
        again = await find_repeat(api, name, caller.idem)
        if again is not None:
            made = f"{cluster}/{again['vmid']}"
            return Outcome(message=f"Клон {name} уже создан этим запросом", obj=made,
                           data={"vmid": int(again["vmid"]), "replayed": True},
                           scopes=placement_scopes(env, cluster, str(again.get("node") or g.node),
                                                   again.get("pool") or None))
    await name_free(api, name)
    into = pool_choice(pool, g.pool)
    target = str(target or "").strip() or None
    if target is not None:
        target = in_cluster(env, cluster, checked(NODE_RE, target, "узел"))
        if target == g.node:
            target = None
    place = placement_scopes(env, cluster, target or g.node, into)
    require(caller, priv, place)
    whole = bool(full) or not g.template
    params: dict[str, Any] = {"newid": newid, ("name" if g.kind == "qemu" else "hostname"): name, "pool": into,
                              "full": 1 if whole else 0, "target": target}
    if storage and whole:
        params["storage"] = checked(STORAGE_RE, storage, "хранилище")
    try:
        conf = await api.get(f"{g.base}/config") or {}
    except PveApiError as exc:
        raise conflict(str(exc)) from None
    notes = marked(description if description is not None else conf.get("description"), caller.idem)
    if notes is not None and (description is not None or caller.idem):
        params["description"] = notes
    need = P.need(conf, g.kind, maxcpu=g.maxcpu, template=False)
    async with env.quota_lock(cluster):
        if newid is None:
            newid = params["newid"] = await next_vmid(api)
        made = f"{cluster}/{newid}"
        await run.quota(cluster, into, need, made)
        upid = await run.call(cluster, "guest.clone", g.obj, "POST", f"{g.base}/clone", **params)
        run.reserve(cluster, into, newid, need, upid)
    return Outcome(message=f"Клонирование {g.title} → {name}", obj=made, upid=upid, node=g.node,
                   data={"vmid": newid}, scopes=(*place, f"/cluster/{cluster}/vm/{newid}"))


async def migrate(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, target,
                  with_local_disks: bool = False) -> Outcome:
    priv = rbac.GUEST_OPS["migrate"]
    _api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv, live=True)
    require(caller, priv, g.scopes)
    target = checked(NODE_RE, target, "целевой узел")
    if target == g.node:
        raise invalid("ВМ уже на этом узле")
    in_cluster(env, cluster, target)
    require(caller, priv, placement_scopes(env, cluster, target, g.pool))
    running = g.status == "running"
    if g.kind == "qemu":
        params: dict[str, Any] = {"target": target, "online": 1 if running else 0}
        if with_local_disks:
            params["with-local-disks"] = 1
    else:
        params = {"target": target, "restart": 1 if running else None}
    upid = await run.call(cluster, "guest.migrate", g.obj, "POST", f"{g.base}/migrate", **params)
    return Outcome(message=f"Перенос {g.title} на {target}", obj=g.obj, upid=upid, node=g.node, scopes=g.scopes)


async def template(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, confirm) -> Outcome:
    priv = rbac.GUEST_OPS["template"]
    _api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv, live=True)
    require(caller, priv, g.scopes)
    if str(confirm or "").strip() not in {g.name or str(g.vmid), str(g.vmid)}:
        raise invalid(f"подтвердите вводом имени ВМ «{g.title}»")
    if g.status == "running":
        raise conflict("шаблоном можно сделать только остановленную ВМ")
    upid = await run.call(cluster, "guest.template", g.obj, "POST", f"{g.base}/template")
    return Outcome(message=f"{g.title} преобразован в шаблон", obj=g.obj, upid=upid, node=g.node, scopes=g.scopes)


async def delete(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, confirm) -> Outcome:
    priv = rbac.GUEST_OPS["delete"]
    _api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv, live=True)
    require(caller, priv, g.scopes)
    expect = g.name or str(g.vmid)
    if str(confirm or "") != expect:
        raise invalid(f"удаление не выполнено: введите имя ВМ «{expect}»")
    if g.status == "running":
        raise conflict("остановите ВМ перед удалением")
    upid = await run.call(cluster, "guest.delete", g.obj, "DELETE", g.base, purge=1,
                          **{"destroy-unreferenced-disks": 1})
    return Outcome(message=f"Удаление ВМ {g.title}", obj=g.obj, upid=upid, node=g.node, scopes=g.scopes)
