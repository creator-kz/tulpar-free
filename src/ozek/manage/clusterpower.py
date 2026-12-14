# SPDX-License-Identifier: BUSL-1.1
"""The power-off and the start of a whole cluster for the console and the API (1.56.0, ``ozek.power``): the plan and
the run's state, the run started as a unit of its own (the console's node goes down with its cluster) or launched again
when its runner died, a stop before the nodes go. The cluster's name typed to confirm a power-off; the privilege
``cluster.power`` (``cluster.power.shutdown``, ``cluster.power.start``) at the cluster; every action in the journal."""
from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from typing import Any

from .. import topology
from ..guests.core import Caller, Env, Outcome, Run, conflict, invalid, not_found, require, unavailable
from ..power import run as R
from ..pve import PveApiError
from ..security import rbac


def _launch() -> str:
    from ..power import service
    return service.launch()


def _runner(env: Env, user: str, audit: Any = None) -> R.Runner:
    from ..power.site import SiteOps, controller_of
    cfg = env.model()
    state_dir = Path(env.app["tk"].state_dir)
    controller = controller_of(cfg)
    ops = SiteOps(cfg, env.registry(cfg), controller=controller, state_dir=state_dir)
    return R.Runner(state_dir, ops, controller=controller, user=user, audit=audit)


def _state_dir(env: Env) -> Path:
    return Path(env.app["tk"].state_dir)


def _where(env: Env, caller: Caller, cluster: str) -> tuple[str, ...]:
    """The cluster's scopes for a caller who may read it — 404 otherwise."""
    if cluster not in topology.cluster_names(env.model()):
        raise not_found("нет такого кластера")
    where = rbac.scopes_of(cluster)
    if not caller.grants.allowed("cluster.read", where):
        raise not_found(f"кластер {cluster} не найден или вне ваших областей")
    return where


def _journal(run: Run):
    def audit(action: str, obj: str, result: str, **details: Any) -> None:
        run.journal(action, obj, result, **details)
    return audit


def _left(cur: dict, r: R.Runner, state_dir: Path) -> bool:
    """A run of this kind whose runner is gone: launched again, not begun anew."""
    if R.runner_alive(state_dir):
        return False
    if cur.get("state") in R.LIVE:
        return True
    return cur.get("state") == "off" and bool(cur.get("controller_in")) and cur.get("own_boot") == r.ops.boot_id()


async def status(env: Env, caller: Caller, cluster: str) -> dict:
    """The cluster's run (its log, whether a runner works on it) and, when none is open, the plan of a power-off."""
    _where(env, caller, cluster)
    state_dir = _state_dir(env)
    cur = R.load(state_dir)
    mine = cur if cur and cur.get("cluster") == cluster else None
    out: dict[str, Any] = {"cluster": cluster, "run": None, "plan": None, "plan_error": None, "other": None}
    if mine:
        out["run"] = dict(mine, runner=R.runner_alive(state_dir))
    elif cur and cur.get("state") in R.OPEN:
        out["other"] = {"cluster": cur.get("cluster"), "state": cur.get("state")}
    if not mine or mine.get("state") == "done":
        try:
            out["plan"] = await asyncio.to_thread(_runner(env, caller.name).plan, cluster)
        except Exception as exc:  # noqa: BLE001 - the cluster not answering: said on the page, no plan
            out["plan_error"] = str(exc) if isinstance(exc, R.PowerError) else f"{type(exc).__name__}: {exc}"
    return out


async def shutdown(env: Env, caller: Caller, run: Run, cluster: str, *, confirm: Any,
                   guest_timeout: Any = None) -> Outcome:
    where = _where(env, caller, cluster)
    require(caller, rbac.PLATFORM_OPS["cluster.shutdown"], where)
    if str(confirm or "") != cluster:
        raise invalid(f"подтвердите вводом имени кластера «{cluster}»")
    t = R.GUEST_TIMEOUT_DEFAULT if guest_timeout in (None, "") else guest_timeout
    try:
        t = int(t)
    except (TypeError, ValueError):
        t = -1
    if not R.GUEST_TIMEOUT_MIN <= t <= R.GUEST_TIMEOUT_MAX:
        lo, hi = R.GUEST_TIMEOUT_MIN, R.GUEST_TIMEOUT_MAX
        raise invalid(f"срок выключения гостя — от {lo} до {hi} с")
    state_dir = _state_dir(env)
    r = _runner(env, caller.name, audit=_journal(run))
    cur = R.load(state_dir)
    try:
        again = bool(cur and cur.get("cluster") == cluster and cur.get("mode") == "shutdown"
                     and await asyncio.to_thread(_left, cur, r, state_dir))
        if again:
            await asyncio.to_thread(run.journal, "power.shutdown", f"cluster:{cluster}", "continued")
        else:
            again = bool(cur and R.Runner.continues(cur, cluster))
            await asyncio.to_thread(r.shutdown, cluster, t)
        await asyncio.to_thread(_launch)
    except (R.PowerError, RuntimeError) as exc:
        raise conflict(str(exc)) from None
    except (PveApiError, OSError, subprocess.SubprocessError) as exc:     # the cluster or a node not answering
        raise unavailable(str(exc)) from None
    msg = (f"Выключение кластера {cluster} продолжено" if again else f"Выключение кластера {cluster} начато")
    return Outcome(message=f"{msg}: ход — на странице кластера.", obj=f"cluster/{cluster}",
                   data={"run": R.load(state_dir)}, scopes=where)


async def start(env: Env, caller: Caller, run: Run, cluster: str) -> Outcome:
    where = _where(env, caller, cluster)
    require(caller, rbac.PLATFORM_OPS["cluster.start"], where)
    state_dir = _state_dir(env)
    r = _runner(env, caller.name, audit=_journal(run))
    cur = R.load(state_dir)
    try:
        again = bool(cur and cur.get("cluster") == cluster and cur.get("state") == "starting"
                     and not R.runner_alive(state_dir))
        if again:
            await asyncio.to_thread(run.journal, "power.start", f"cluster:{cluster}", "continued")
        else:
            await asyncio.to_thread(r.start, cluster)
        await asyncio.to_thread(_launch)
    except (R.PowerError, RuntimeError) as exc:
        raise conflict(str(exc)) from None
    except (PveApiError, OSError, subprocess.SubprocessError) as exc:     # the cluster or a node not answering
        raise unavailable(str(exc)) from None
    msg = f"Запуск кластера {cluster} продолжен" if again else f"Запуск кластера {cluster} начат"
    return Outcome(message=f"{msg}: ход — на странице кластера.", obj=f"cluster/{cluster}",
                   data={"run": R.load(state_dir)}, scopes=where)


async def cancel(env: Env, caller: Caller, run: Run, cluster: str) -> Outcome:
    where = _where(env, caller, cluster)
    require(caller, rbac.PLATFORM_OPS["cluster.shutdown"], where)
    state_dir = _state_dir(env)
    cur = R.load(state_dir)
    if not cur or cur.get("cluster") != cluster:
        raise conflict("нет выключения кластера, которое можно остановить")
    try:
        out = await asyncio.to_thread(_runner(env, caller.name, audit=_journal(run)).cancel)
    except R.PowerError as exc:
        raise conflict(str(exc)) from None
    except (PveApiError, OSError, subprocess.SubprocessError) as exc:
        raise unavailable(str(exc)) from None
    msg = ("Выключение остановлено" if out.get("state") == "cancelled" else
           "Остановка запрошена: прогон остановится после текущего действия")
    return Outcome(message=msg, obj=f"cluster/{cluster}", data={"run": R.load(state_dir)}, scopes=where)
