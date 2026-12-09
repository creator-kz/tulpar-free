# SPDX-License-Identifier: BUSL-1.1
"""Components of the site — plan, run, check (1.26.0, docs/STAGE26.md): the core of the console's «Компоненты» and of
the integration API.

A plan says what an action would do (its warnings and blockers) and changes nothing. A run and a check are platform
jobs (``tulpar.jobs``), started in the process that is asked — one at a time across processes (the jobs' directory
decides, under its lock); a full removal is confirmed by the component's name; a component of the commercial edition
runs and is checked only while the licence lets its function run. The seed is changed by the job itself
(``Lifecycle.run``), which journals it."""
from __future__ import annotations

from typing import Any

from tulpar.jobs import JobBusy, JobManager
from tulpar.lifecycle import COMPONENTS, Lifecycle, LifecycleError

from ..guests.core import Caller, Env, Outcome, Run, busy, conflict, invalid, not_found, require, unlicensed

ACTIONS = {"enable": "Включение", "reapply": "Повторное применение", "disable": "Отключение"}
MODES = ("disable", "purge")


def _lifecycle(env: Env) -> Lifecycle:
    tk = env.app["tk"]
    return Lifecycle(tk.seed_path, state_dir=tk.state_dir)


def _jobs(env: Env) -> JobManager:
    return JobManager(env.app["tk"].state_dir)


def _known(name: Any) -> str:
    name = str(name or "")
    if name not in COMPONENTS:
        raise not_found("нет такого компонента")
    return name


def _gate(env: Env, name: str) -> None:
    """A component of the commercial edition: its run and its check need its function's licence."""
    from ..web import licence_gate
    gate = licence_gate.COMPONENT_GATES.get(name)
    if gate is None:
        return
    ok, why = licence_gate.allowed_now(env.app, gate)
    if not ok:
        raise unlicensed(why)


def _not_busy(env: Env) -> None:
    running = _jobs(env).busy()
    if running:
        raise busy(running)


def plan(env: Env, caller: Caller, name: Any, *, action: Any, params: dict | None = None,
         mode: Any = "disable") -> dict:
    """What the action would do: its warnings and blockers (``error`` — the action as asked cannot be planned: its
    parameters, the seed); nothing changes."""
    require(caller, "components.run", ())
    name = _known(name)
    action, mode = str(action or ""), str(mode or "disable")
    if action not in ACTIONS:
        raise invalid("неизвестное действие")
    if params is not None and not isinstance(params, dict):
        raise invalid("параметры компонента — объект")
    try:
        p = _lifecycle(env).plan(name, action, params=params if action != "disable" else None, mode=mode)
    except LifecycleError as exc:
        details = exc.details if isinstance(exc.details, list) else []
        return {"component": name, "action": action, "mode": mode, "warnings": [],
                "blockers": [str(exc)] + [str(d) for d in details], "error": str(exc)}
    return {"component": name, "action": action, "mode": mode, "warnings": [str(w) for w in p["warnings"]],
            "blockers": [str(b) for b in p["blockers"]], "error": None}


def _title(name: str) -> str:
    return str(COMPONENTS[name]["title"])


async def run(env: Env, caller: Caller, run_: Run, name: Any, *, action: Any, params: dict | None = None,
              mode: Any = "disable", confirm: Any = None) -> Outcome:
    """Start the action as a platform job (the plan checked again first) → ``data={"job": <id>}``."""
    require(caller, "components.run", ())
    name = _known(name)
    action, mode = str(action or ""), str(mode or "disable")
    if action not in ACTIONS or mode not in MODES:
        raise invalid("неизвестное действие")
    if action == "disable" and mode == "purge" and str(confirm or "") != name:
        raise invalid(f"Для полного удаления введите имя компонента «{name}».")
    if action == "disable":
        params = None
    elif params is not None and not isinstance(params, dict):
        raise invalid("Параметры повреждены — повторите проверку плана.")
    if not run_.dry:
        _gate(env, name)             # as the console's licence gate: every action of a commercial component, first
    _not_busy(env)
    lc = _lifecycle(env)
    try:
        p = lc.plan(name, action, params=params, mode=mode)
    except LifecycleError as exc:
        raise invalid(str(exc)) from None
    if p["blockers"]:
        raise conflict("Действие невозможно: " + "; ".join(p["blockers"]))
    verb = "Полное удаление" if action == "disable" and mode == "purge" else ACTIONS[action]
    title = f"{verb}: {_title(name)}"
    obj = f"component/{name}"
    if run_.dry:
        run_.plan.append({"method": "JOB", "path": f"/components/{name}/{action}",
                          "params": {"mode": mode, **({"params": params} if params else {})}})
        run_.notes.extend(str(w) for w in p["warnings"])
        return Outcome(message=f"Задание «{verb}: {_title(name)}» будет запущено.", obj=obj)
    try:
        job = _jobs(env).start_exclusive("component", title, lc.run, name, action, user=caller.name, params=params,
                                         mode=mode, playbook_runner=_runner(env))
    except JobBusy as exc:
        raise busy(exc.job) from None
    run_.writes += 1
    return Outcome(message=f"Задание «{verb}: {_title(name)}» запущено.", obj=obj, data={"job": job})


def _runner(env: Env) -> Any:
    get = getattr(env.app, "get", None)
    return get("playbook_runner") if get is not None else None


async def check(env: Env, caller: Caller, run_: Run, name: Any, *, functional: bool = False) -> Outcome:
    """The checks of a component as a platform job (its protocol in the acceptance directory)."""
    from tulpar import acceptance
    require(caller, "acceptance.run", ())
    name = _known(name)
    verb = "Проверка"
    title = f"{verb}: {_title(name)}"
    obj = f"component/{name}"
    if not run_.dry:
        _gate(env, name)
    _not_busy(env)
    if run_.dry:
        run_.plan.append({"method": "JOB", "path": f"/components/{name}/check",
                          "params": {"functional": bool(functional)}})
        return Outcome(message=f"Задание «{verb}: {_title(name)}» будет запущено.", obj=obj)
    tk = env.app["tk"]
    try:
        job = _jobs(env).start_exclusive("acceptance", title, acceptance.run, seed_path=tk.seed_path,
                                         user=caller.name, components=[name], functional=bool(functional), cycle=[],
                                         lifecycle=_lifecycle(env), playbook_runner=_runner(env),
                                         report_dir=tk.acceptance_dir)
    except JobBusy as exc:
        raise busy(exc.job) from None
    run_.writes += 1
    return Outcome(message=f"Задание «{verb}: {_title(name)}» запущено.", obj=obj, data={"job": job})
