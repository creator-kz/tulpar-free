# SPDX-License-Identifier: BUSL-1.1
"""Пулы ресурсов (1.31.0, IaC; docs/STAGE14.md §2, §3, §5): the console's section of pools as a core without HTTP — the
pools of a cluster with their quota and usage, a pool created, changed and deleted (the seed through the lifecycle
with its .bak copy and audit, then EVI at once: the inventory service would do it within 5 minutes), a pool made in
EVI by hand taken under management, guests moved into a pool or out of the pools (the quota checked first). The
console's checks and words, moved from its handlers as they are; rights in the scopes of each pool and guest."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from tulpar.jobs import JobManager
from tulpar.lifecycle import Lifecycle, LifecycleError

from .. import topology
from ..guests.core import (
    Caller,
    Env,
    Outcome,
    Refused,
    Run,
    busy,
    changed,
    conflict,
    forbidden,
    invalid,
    not_found,
    placement_scopes,
    require,
    unavailable,
)
from ..inventory import pools as P
from ..inventory.service import blind
from ..pve import PveApiError
from ..security import rbac

READ, WRITE, MEMBERS = "pool.read", rbac.PLATFORM_OPS["pool.write"], rbac.PLATFORM_OPS["pool.members"]
CLUSTER_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
MAX_TITLE = 200
FIELDS = ("title", "priority", "quota", "alert_pct")


# --- where, who ------------------------------------------------------------------------------------------------------

def sees(caller: Caller, cfg: dict, cluster: str) -> bool:
    """The caller sees the pools of ``cluster``: bound at the cluster, at a site of its nodes or at one of its pools
    (the console's list of pools)."""
    g = caller.grants
    if g.allowed(READ, rbac.scopes_of(cluster)) or g.pool_scopes(cluster, READ):
        return True
    sites = {e.get("site") for e in topology.node_map(cfg).values() if e.get("cluster") == cluster and e.get("site")}
    return any(g.allowed(READ, (f"/site/{s}",)) for s in sites)


def _model(env: Env, caller: Caller, cluster: str) -> dict:
    """The model, for a cluster whose pools the caller sees — else 404: a cluster out of one's scopes is not told from
    one that is not there (the review of 1.14.0)."""
    cfg = env.model()
    if not CLUSTER_RE.fullmatch(str(cluster)) or cluster not in topology.cluster_names(cfg) or \
            not sees(caller, cfg, cluster):
        raise not_found("нет такого кластера")
    return cfg


def _name(name: str) -> str:
    if not P.POOL_RE.fullmatch(str(name or "")):
        raise not_found("нет такого пула")
    return name


def visible(caller: Caller, cluster: str, name: str) -> bool:
    return caller.grants.allowed(READ, rbac.scopes_of(cluster, None, name))


def manages(caller: Caller, cluster: str, name: str) -> bool:
    """``pool.write`` over the pool ``name``: at the cluster (or «/») — any pool; at a pool — only those below it (a
    team does not raise its own quota)."""
    return caller.grants.allowed(WRITE, rbac.scopes_of(cluster, None, P.parent(name)))


def _require_manage(caller: Caller, cluster: str, name: str) -> None:
    if not manages(caller, cluster, name):
        raise forbidden(f"Недостаточно прав: «{rbac.title(WRITE)}» ({WRITE}) на кластер или на пул выше.")


def _not_busy(env: Env) -> None:
    running = JobManager(env.app["tk"].state_dir).busy()    # of either process: the console's or the API service's
    if running:
        raise busy(running, lambda title: f"Сейчас выполняется «{title}». Пулы можно изменить после её завершения.")


async def _state(env: Env, cfg: dict, cluster: str, *, fresh: set[str] | None = None) -> dict:
    try:
        return await env.inventory.cluster(cfg, cluster, fresh=fresh)
    except PveApiError as exc:
        raise unavailable(str(exc)) from None


def _obj(cluster: str, name: str) -> tuple[str, tuple[str, ...]]:
    return f"{cluster}/{name}", rbac.scopes_of(cluster, None, name)


# --- reads -----------------------------------------------------------------------------------------------------------

def etag(st: dict, name: str) -> str:
    """A pool's digest as the API gives it (its ETag): its seed entry; a pool made in EVI by hand — its comment."""
    doc = {"seed": {k: st["seed"][name].get(k) for k in ("name", *FIELDS)}} if name in st["seed"] \
        else {"evi": st["evi"].get(name)}
    raw = json.dumps(doc, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha1(raw, usedforsecurity=False).hexdigest()     # an ETag, not a secret


def settings(p: dict) -> dict[str, Any]:
    """A pool's settings as :func:`parse` gives them (the model's entry has the seed's defaults filled in)."""
    out: dict[str, Any] = {}
    if p.get("title"):
        out["title"] = p["title"]
    if p.get("priority") is not None:
        out["priority"] = p["priority"]
    if p.get("quota"):
        out["quota"] = dict(p["quota"])
    if p.get("alert_pct", 90) != 90:
        out["alert_pct"] = p["alert_pct"]
    return out


def _title(st: dict, name: str) -> str:
    """A pool's title: the seed's (empty too) for a pool of the seed — what ``PUT`` wrote — else EVI's comment."""
    return str(st["seed"][name].get("title") or "") if name in st["seed"] else st["evi"].get(name, "")


def _row(st: dict, cluster: str, name: str) -> dict[str, Any]:
    p = st["seed"].get(name) or {}
    used = st["total"].get(name) or P.ZERO
    pr = p.get("priority")
    return {"id": f"{cluster}/{P.to_url(name)}", "cluster": cluster, "name": name, "parent": P.parent(name),
            "title": _title(st, name), "priority": None if pr is None else str(pr),
            "alert_pct": p.get("alert_pct", 90), "managed": name in st["seed"], "in_evi": name in st["evi"],
            **{f"quota_{k}": (p.get("quota") or {}).get(k) for k in P.KEYS},
            **{f"used_{k}": round(float(used.get(k, 0)), 3) for k in P.KEYS}}


async def listing(env: Env, caller: Caller) -> tuple[list[dict], list[str]]:
    """Every pool the caller sees, of every cluster (a row a list filters and sorts: quota and usage flat), and what
    could not be read."""
    cfg = env.model()
    rows: list[dict] = []
    warnings: list[str] = []
    for cluster in topology.cluster_names(cfg):
        if not sees(caller, cfg, cluster):
            continue
        try:
            st = await _state(env, cfg, cluster)
        except Refused as exc:
            warnings.append(f"кластер {cluster}: {exc}")
            continue
        rows += [_row(st, cluster, n) for n in sorted(st["total"], key=lambda n: [x.casefold() for x in n.split("/")])
                 if visible(caller, cluster, n)]
    return rows, warnings


async def one(env: Env, caller: Caller, cluster: str, name: str) -> dict[str, Any]:
    """A pool: its settings (as ``PUT`` takes them), the guests in it, the pools below it, what it and they use, and its
    digest (the ETag). A pool out of the caller's scopes is not found."""
    cfg = _model(env, caller, cluster)
    if not visible(caller, cluster, _name(name)):
        raise not_found(f"в кластере {cluster} нет пула {name} или он вне ваших областей")
    st = await _state(env, cfg, cluster)
    if name not in st["total"]:
        raise not_found(f"в кластере {cluster} нет пула {name} или он вне ваших областей")
    p = st["seed"].get(name) or {}
    used = st["total"][name]
    return {"id": f"{cluster}/{P.to_url(name)}", "cluster": cluster, "name": name, "parent": P.parent(name),
            "title": _title(st, name), "priority": p.get("priority"),
            "quota": dict(p.get("quota") or {}), "alert_pct": p.get("alert_pct", 90), "managed": name in st["seed"],
            "in_evi": name in st["evi"],
            "members": sorted(int(g["vmid"]) for g in st["guests"] if str(g.get("pool") or "") == name),
            "pools_below": sorted(n for n in st["total"] if P.below(name, n) and n != name),
            "used": {k: round(float(used.get(k, 0)), 3) for k in P.KEYS}, "digest": etag(st, name)}


# --- the seed --------------------------------------------------------------------------------------------------------

def parse(body: dict) -> dict[str, Any]:
    """The pool's settings from the API's body (its name is in the path) → the fields of its seed entry: the console's
    checks and words, the field named; one left out — its default (no title, priority, quota; the alert at 90 %)."""
    entry: dict[str, Any] = {}
    title = str(body.get("title") or "").strip()
    if len(title) > MAX_TITLE or any(ord(ch) < 32 for ch in title):
        raise invalid(f"название: до {MAX_TITLE} символов, без управляющих")
    if title:
        entry["title"] = title
    pr = body.get("priority")
    if isinstance(pr, int) and not isinstance(pr, bool):
        if not 1 <= pr <= 10000:
            raise invalid("приоритет: вес процессора — целое от 1 до 10000")
        entry["priority"] = pr
    elif pr not in (None, ""):
        if pr not in P.PRIORITY:
            raise invalid("приоритет: low, normal, high или вес процессора — целое от 1 до 10000")
        entry["priority"] = pr
    quota: dict[str, int] = {}
    for k, v in (body.get("quota") or {}).items():
        if k not in P.KEYS:
            raise invalid(f"квота: нет ресурса «{k}» (vcpus, memory_gib, disk_gib, guests)")
        if v is None:
            continue
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise invalid(f"квота {k}: целое больше нуля или пусто (без ограничения)")
        quota[k] = v
    if quota:
        entry["quota"] = quota
    a = body.get("alert_pct")
    if a is not None:
        if isinstance(a, bool) or not isinstance(a, int) or not 50 <= a <= 100:
            raise invalid("порог оповещения — от 50 до 100 %")
        if a != 90:
            entry["alert_pct"] = a
    return entry


def _seed_entry(entry: dict, cluster: str, name: str, multi: bool) -> dict:
    return {"name": name, **({"cluster": cluster} if multi else {}), **{k: entry[k] for k in FIELDS if k in entry}}


def _same(e: Any, cluster: str, name: str, default_cluster: str | None) -> bool:
    return isinstance(e, dict) and e.get("name") == name and (e.get("cluster") or default_cluster) == cluster


def _write(env: Env, run: Run, mutate, *, action: str, cluster: str, name: str, detail: str, fail) -> None:
    """The seed's change through the lifecycle (its .bak copy and audit record); the seed's checks refusing it — 400,
    ``fail(their words)``. A dry run checks it on a copy and plans it."""
    if run.dry:
        from .sdn import seed_check
        seed_check(env, mutate)
        run.plan.append({"method": "SEED", "path": "resource_pools", "params": {"action": action, "pool": name}})
        return
    tk = env.app["tk"]
    try:
        Lifecycle(tk.seed_path, state_dir=tk.state_dir).update_seed(mutate, user=run.caller.name, action=action,
                                                                     component="inventory", cluster=cluster,
                                                                     pool=name, detail=detail)
    except LifecycleError as err:
        details = [str(d) for d in err.details] if isinstance(err.details, list) else []
        raise invalid(fail(f"{err}" + (": " + "; ".join(details) if details else ""))) from None


async def _evi(run: Run, cluster: str, name: str, what: str, method: str, **params: Any) -> None:
    """The pool in EVI at once; refused — a note: the seed has it, the inventory service repeats it."""
    try:
        await run.call(cluster, what, f"{cluster}/{name}", method, "/pools", **params)
    except Refused as exc:
        hint = " У служебного токена нет права Pool.Allocate: «Компоненты» → «Кластер EVI» → «Применить повторно»." \
            if "403" in exc.detail else " Служба учёта повторит это в течение 5 минут."
        run.notes.append(f"Пул «{name}» записан в seed, но EVI не принял изменение: {exc}.{hint}")


def _check(st: dict, cluster: str, name: str, digest: str | None) -> None:
    if name not in st["total"]:
        raise not_found(f"в кластере {cluster} нет пула {name}")
    if digest not in (None, "*") and digest != etag(st, name):
        raise changed()


# --- changes ---------------------------------------------------------------------------------------------------------

async def put(env: Env, caller: Caller, run: Run, cluster: str, name: str, body: dict, *,
              existing: bool | None = None, digest: str | None = None) -> Outcome:
    """A pool created (``existing`` False, or None and no pool of the name) or changed (``existing`` True, or None and a
    pool of the seed): its settings replaced by ``body``'s (:func:`parse`). ``digest`` — the ETag read (``*`` — any): a
    pool not there — 404, another digest — 412."""
    cfg = _model(env, caller, cluster)
    _name(name)
    entry = parse(body)
    _require_manage(caller, cluster, name)
    _not_busy(env)
    st = await _state(env, cfg, cluster)
    if existing is True or digest is not None:
        _check(st, cluster, name, digest)
    if existing is False or name not in st["total"]:
        return await _create(env, run, cfg, st, cluster, name, entry)
    return await _change(env, run, cfg, st, cluster, name, entry)


async def _create(env: Env, run: Run, cfg: dict, st: dict, cluster: str, name: str, entry: dict) -> Outcome:
    if any(n.casefold() == name.casefold() for n in st["total"]):
        by_hand = name in st["evi"] and name not in st["seed"]
        raise Refused(409, "exists", f"В кластере {cluster} уже есть пул {name} (создан в EVI вручную — откройте его "
                                     f"и нажмите «Взять под управление»)" if by_hand
                      else f"В кластере {cluster} уже есть пул {name}")
    parent = P.parent(name)
    if parent and parent not in st["seed"]:
        raise conflict(f"Пул {parent} не под управлением консоли: сначала возьмите его под управление.")
    multi = len(topology.cluster_names(cfg)) > 1

    def mutate(seed: dict) -> None:
        seed.setdefault("resource_pools", []).append(_seed_entry(entry, cluster, name, multi))
    _write(env, run, mutate, action="pool.create", cluster=cluster, name=name, detail=f"пул ресурсов «{name}»",
           fail=lambda exc: f"Пул не создан: {exc}")
    await _evi(run, cluster, name, "pool.create", "POST", poolid=name, comment=entry.get("title") or None)
    if not run.dry:
        env.inventory.kick()
    obj, scopes = _obj(cluster, name)
    return Outcome(message=f"Пул «{name}» сохранён (seed — с копией предыдущей версии; EVI — сразу).", obj=obj,
                   scopes=scopes, cluster=cluster, data={"location": f"/api/v1/pools/{cluster}/{P.to_url(name)}"})


async def _change(env: Env, run: Run, cfg: dict, st: dict, cluster: str, name: str, entry: dict) -> Outcome:
    obj, scopes = _obj(cluster, name)
    if name not in st["seed"]:
        raise conflict(f"Пул {name} создан в EVI вручную: сначала возьмите его под управление («Взять под "
                       "управление»).")
    title = entry.get("title", "")
    if settings(st["seed"][name]) == entry:
        if title and name in st["evi"] and st["evi"][name] != title:
            await _evi(run, cluster, name, "pool.comment", "PUT", poolid=name, comment=title)
            return Outcome(message=f"Пул «{name}» сохранён.", obj=obj, scopes=scopes, cluster=cluster)
        return Outcome(message=f"Пул «{name}» не изменился.", obj=obj, scopes=scopes, cluster=cluster)
    names = topology.cluster_names(cfg)
    default = names[0] if names else None

    def mutate(seed: dict) -> None:
        for i, e in enumerate(seed.get("resource_pools") or []):
            if _same(e, cluster, name, default):
                seed["resource_pools"][i] = _seed_entry(entry, cluster, name, "cluster" in e or len(names) > 1)
                return
        raise LifecycleError(f"пул «{name}» не найден в seed", code="invalid")
    _write(env, run, mutate, action="pool.edit", cluster=cluster, name=name, detail=f"пул ресурсов «{name}»",
           fail=lambda exc: f"Пул не сохранён: {exc}")
    used = st["total"].get(name) or P.ZERO
    over = [P.TITLE[k] for k, q in (entry.get("quota") or {}).items() if used.get(k, 0) > q + 1e-9]
    if over:
        what = ", ".join(over)          # said in its turn: «ЦП, память»
        run.notes.append(f"Квота ниже того, что пул уже занимает ({what}): новые гости и увеличение ресурсов будут "
                         f"отклонены, оповещение «больше квоты».")
    if title:
        await _evi(run, cluster, name, "pool.comment", "PUT", poolid=name, comment=title)
    if not run.dry:
        env.inventory.kick()
    return Outcome(message=f"Пул «{name}» сохранён (seed — с копией предыдущей версии; EVI — сразу).", obj=obj,
                   scopes=scopes, cluster=cluster)


async def delete(env: Env, caller: Caller, run: Run, cluster: str, name: str, *, confirm: str | None = None,
                 digest: str | None = None) -> Outcome:
    """An empty pool deleted (no guests in it or below, no pools below it): from the seed, then from EVI; ``confirm`` —
    its name."""
    cfg = _model(env, caller, cluster)
    _name(name)
    _require_manage(caller, cluster, name)
    _not_busy(env)
    if str(confirm or "").strip() != name:
        raise invalid(f"Пул не удалён: введите его имя «{name}».")
    st = await _state(env, cfg, cluster)
    _check(st, cluster, name, digest)
    guests = [g for g in st["guests"] if g.get("pool") and P.below(name, str(g["pool"]))]
    subs = [n for n in st["total"] if P.below(name, n) and n != name]
    if guests or subs:
        g, n = len(guests), len(subs)
        if guests and subs:
            text = f"Пул «{name}» не пуст: гостей {g}, вложенных пулов {n}. Перенесите гостей в другой пул и удалите " \
                   f"вложенные пулы."
        elif guests:
            text = f"Пул «{name}» не пуст: гостей {g}. Перенесите гостей в другой пул."
        else:
            text = f"Пул «{name}» не пуст: вложенных пулов {n}. Удалите вложенные пулы."
        raise conflict(text)
    names = topology.cluster_names(cfg)
    default = names[0] if names else None
    if name in st["seed"]:
        def mutate(seed: dict) -> None:
            seed["resource_pools"] = [e for e in seed.get("resource_pools") or []
                                      if not _same(e, cluster, name, default)]
        _write(env, run, mutate, action="pool.delete", cluster=cluster, name=name, detail=f"пул ресурсов «{name}»",
               fail=lambda exc: f"Пул не удалён: {exc}")
    if name in st["evi"]:
        try:
            await run.call(cluster, "pool.delete", f"{cluster}/{name}", "DELETE", "/pools", poolid=name)
        except Refused as exc:
            if name not in st["seed"]:
                raise
            raise conflict(f"Пул удалён из seed, но EVI его не удалил: {exc}. Он показан как внешний; удалите его "
                           "повторно.") from None
    if not run.dry:
        env.inventory.kick()
    obj, scopes = _obj(cluster, name)
    return Outcome(message=f"Пул «{name}» удалён.", obj=obj, scopes=scopes, cluster=cluster)


async def adopt(env: Env, caller: Caller, run: Run, cluster: str, name: str) -> Outcome:
    """A pool made in EVI by hand → the seed (no quota), and the pools above it not in the seed yet: the console manages
    them from now on."""
    cfg = _model(env, caller, cluster)
    _name(name)
    _require_manage(caller, cluster, name)
    _not_busy(env)
    st = await _state(env, cfg, cluster)
    obj, scopes = _obj(cluster, name)
    if name in st["seed"]:
        return Outcome(message=f"Пул «{name}» уже под управлением консоли.", obj=obj, scopes=scopes, cluster=cluster)
    if name not in st["evi"]:
        raise not_found(f"в кластере {cluster} нет пула {name}")
    missing = [n for n in P.chain(name)[:-1] if n not in st["seed"]]
    denied = [n for n in missing if not manages(caller, cluster, n)]
    if denied:      # «Пулы ресурсов» on a pool is about the pools below it, not about the pools above (review 1.14.0)
        raise forbidden(f"Пул «{name}» не взят под управление: пулы выше ({', '.join(denied)}) тоже не под управлением "
                        "консоли, а права «Пулы ресурсов» на них у вас нет — их берёт под управление администратор "
                        "кластера.")
    multi = len(topology.cluster_names(cfg)) > 1

    def mutate(seed: dict) -> None:
        lst = seed.setdefault("resource_pools", [])
        for n in [*missing, name]:      # the pools above it first: a pool of the seed has its parent there
            title = st["evi"].get(n, "")
            lst.append(_seed_entry({"title": title} if title else {}, cluster, n, multi))
    _write(env, run, mutate, action="pool.adopt", cluster=cluster, name=name,
           detail="взят под управление: " + ", ".join([*missing, name]),
           fail=lambda exc: f"Пул не взят под управление: {exc}")
    if not run.dry:
        env.inventory.kick()
    above = ", ".join(missing)
    return Outcome(message=f"Пул «{name}» под управлением консоли (и пулы выше: {above}). Задайте квоту и приоритет "
                           f"(«Изменить»)." if missing else
                   f"Пул «{name}» под управлением консоли. Задайте квоту и приоритет («Изменить»).", obj=obj,
                   scopes=scopes, cluster=cluster)


# --- guests in and out of the pools ----------------------------------------------------------------------------------

def _gname(g: dict, vmid: Any) -> str:
    """The guest as people know it: its name (a nameless guest — «ВМ 101»)."""
    return str(g.get("name") or "") or f"{'контейнер' if g.get('type') == 'lxc' else 'ВМ'} {vmid}"


async def members(env: Env, caller: Caller, run: Run, cluster: str, name: str | None,
                  vmids: list[int | str]) -> Outcome:
    """Guests moved into the pool ``name`` (None or empty — out of their pools): rights on each guest and at the pool,
    the quota of the pool and the pools above it (the pools above the source that keep the guest — not); one cluster at
    a time. Its ``data``: ``moved`` and ``refused`` (lines); nothing moved and something refused — 409 with them."""
    target = _name(name) if name else None
    cfg = _model(env, caller, cluster)
    if target is not None:
        require(caller, MEMBERS, rbac.scopes_of(cluster, None, target))
    obj, scopes = (f"{cluster}/{target}", rbac.scopes_of(cluster, None, target)) if target else \
        (f"{cluster}/-", rbac.scopes_of(cluster))
    inv = env.inventory
    moved: list[str] = []
    refused: list[str] = []
    async with inv.lock(cluster):
        st = await _state(env, cfg, cluster, fresh={P.chain(target)[0]} if target else None)
        if target is not None and target not in st["evi"]:
            raise conflict(f"в EVI нет пула {target} — служба учёта создаст его в течение 5 минут")
        by_id = {str(g["vmid"]): g for g in st["guests"]}
        total = {k: dict(v) for k, v in st["total"].items()}
        for vmid in dict.fromkeys(str(v) for v in vmids):
            line = await _move_one(env, caller, run, cfg, st, total, cluster, target, by_id.get(vmid), vmid)
            if line is None:
                continue
            (moved if line[0] else refused).append(line[1])
    if not run.dry:
        inv.kick()
    where = f"в пул «{target}»" if target else "из пулов"
    if moved:
        names, more = ", ".join(moved[:20]), len(moved) - 20
        return Outcome(message=f"Перемещено {where}: {names} и ещё {more}" if more > 0 else
                       f"Перемещено {where}: {names}", obj=obj, scopes=scopes, cluster=cluster,
                       data={"moved": moved, "refused": refused})
    if refused:
        why, more = "; ".join(refused[:10]), len(refused) - 10      # messages of ours: said in their turn
        raise conflict(f"Не перемещено: {why}; и ещё {more}" if more > 0 else f"Не перемещено: {why}")
    return Outcome(message="Без изменений: гости уже там.", obj=obj, scopes=scopes, cluster=cluster,
                   data={"moved": [], "refused": []})


async def _move_one(env: Env, caller: Caller, run: Run, cfg: dict, st: dict, total: dict, cluster: str,
                    target: str | None, g: dict | None, vmid: str) -> tuple[bool, str] | None:
    """One guest: (moved, its name) or (refused, why); None — already there."""
    source = str((g or {}).get("pool") or "") or None
    if g is None or not caller.grants.allowed("container.read" if g.get("type") == "lxc" else "vm.read",
                                              placement_scopes(env, cluster, g.get("node"), source)):
        return False, f"ВМ {vmid}: нет в кластере {cluster}"     # a guest the caller does not see: as absent
    label = _gname(g, vmid)
    if source == target:
        return None
    if not caller.grants.allowed(MEMBERS, placement_scopes(env, cluster, g.get("node"), source)):
        return False, f"{label}: нет права «Создание и удаление ВМ» на этого гостя"
    if target is None and not caller.grants.allowed(MEMBERS, placement_scopes(env, cluster, g.get("node"), None)):
        return False, (f"{label}: вывести гостя из пулов может тот, у кого право «Создание и удаление ВМ» вне "
                       "пулов (на кластер или площадку узла): иначе гость ушёл бы из-под квоты пула")
    need = None
    if target is not None:
        need = g.get("need")
        if need is None:
            try:
                need, _u, _d = await env.inventory._need(env.client(cluster), cluster, g, True)
            except PveApiError as exc:
                return False, f"{label}: {exc}"
        skip = set(P.chain(source)) & set(P.chain(target)) if source else set()
        vids = blind(st, target, skip)
        if vids:        # review 1.14.0: a guest never read counted as taking nothing
            return False, (f"{label}: квоту пула «{target}» проверить нельзя — не прочитана конфигурация "
                           + ", ".join(f"ВМ {v}" for v in vids[:5]) + "; повторите, когда их узлы ответят")
        bad = P.violations(st["seed"], total, target, need, skip=skip)
        if bad:
            return False, f"{label}: " + "; ".join(bad)
    try:
        if target is not None:
            await run.call(cluster, "guest.pool", f"{cluster}/{vmid}", "PUT", "/pools", poolid=target, vms=vmid,
                           **{"allow-move": 1})
        else:
            await run.call(cluster, "guest.pool", f"{cluster}/{vmid}", "PUT", "/pools", poolid=source, vms=vmid,
                           delete=1)
    except Refused as exc:
        return False, f"{label}: {exc.detail}"
    if target is not None:
        for n in P.chain(target):
            if n not in (set(P.chain(source)) if source else set()):
                total[n] = P.add(total.get(n, P.ZERO), need)
    if source is not None and g.get("need"):
        for n in P.chain(source):
            if n not in (set(P.chain(target)) if target else set()):
                total[n] = P.sub(total.get(n, P.ZERO), g["need"])
    await _weight_back(env, run, cluster, st["seed"], g, source, target)
    if not run.dry:
        env.inventory.forget(cluster, vmid)
    return True, label


async def _weight_back(env: Env, run: Run, cluster: str, seed: dict, g: dict, source: str | None,
                       target: str | None) -> None:
    """A guest leaving the priority of its pool for none: the CPU weight the pool gave it goes back to EVI's default
    (a weight of its own — different from the pool's — is kept). Into a pool with a priority: the service sets it."""
    old = P.cpuunits(seed, source) if source else None
    if old is None or (P.cpuunits(seed, target) if target else None) is not None:
        return
    kind = "lxc" if g.get("type") == "lxc" else "qemu"
    base = f"/nodes/{g['node']}/{kind}/{g['vmid']}/config"
    try:
        conf = await env.client(cluster).get(base) or {}     # now, not as the service saw it
        if str(conf.get("cpuunits") or "") != str(old):
            return
        await run.call(cluster, "guest.priority", f"{cluster}/{g['vmid']}", "PUT", base, delete="cpuunits",
                       **({"digest": conf["digest"]} if conf.get("digest") else {}))
    except (Refused, PveApiError) as exc:
        run.notes.append(f"{_gname(g, g['vmid'])}: вес процессора пула не снят ({exc}) — снимите его на вкладке "
                         "«Оборудование» («Вес CPU» = 100)")
