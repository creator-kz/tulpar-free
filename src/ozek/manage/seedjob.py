# SPDX-License-Identifier: BUSL-1.1
"""A seed change applied by its platform job (1.34.0): the core the sections whose settings live in the seed and reach
the nodes by a component's run (Kubernetes' ingress, the data services, SAN, tuning) share between the console and
the integration API.

The order is the console's: another platform job running — refused before anything changes (409 ``busy``, tried
again after ``Retry-After``); the seed written through the lifecycle (the resolver's checks, a ``.bak`` copy, the
audit of who changed what); then the job that applies the component (``reapply``, or a part of it — ``playbook``; the
data services — their own job). A component that is not enabled keeps the change for its enabling, without a job
(a job of its own runs whatever the state: a data service's deployment enables its component). A
dry run plans the seed's change and the job and writes nothing."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from tulpar.jobs import JobBusy, JobManager
from tulpar.lifecycle import COMPONENTS, Lifecycle, LifecycleError

from ..guests.core import Caller, Env, Outcome, Run, busy, invalid

# job(lc) → (title, func, args, kwargs): a job of its own instead of the component's reapply (the data services)
JobOf = Callable[[Lifecycle], tuple[str, Callable[..., Any], tuple, dict]]


def lifecycle(env: Env) -> Lifecycle:
    tk = env.app["tk"]
    return Lifecycle(tk.seed_path, state_dir=tk.state_dir)


def jobs(env: Env) -> JobManager:
    return JobManager(env.app["tk"].state_dir)


def runner(env: Env) -> Any:
    get = getattr(env.app, "get", None)
    return get("playbook_runner") if get is not None else None


def enabled(env: Env, component: str) -> bool:
    return (lifecycle(env).states().get(component) or {}).get("state") == "enabled"


def refused(exc: LifecycleError) -> Exception:
    """The lifecycle's refusal of a seed change (the resolver's reasons) as the core's 400."""
    details = [str(d) for d in exc.details] if isinstance(exc.details, list) else []
    return invalid(f"{exc}: {'; '.join(details)}" if details else str(exc))


def _not_startable(lc: Lifecycle, component: str, action: str) -> str | None:
    """Why the component's job cannot start now (the console's words), or None."""
    if component not in COMPONENTS:
        from ..web.nodedata import component_title
        title, name = component_title(component), component      # {title}: a title of ours, said in its turn
        return (f"компонент «{title}» ({name}) не поддерживается установленной версией Tulpar — обновите пакет "
                f"tulpar и примените его в разделе «Компоненты»")
    try:
        p = lc.plan(component, action)
    except LifecycleError as exc:
        details = [str(d) for d in exc.details] if isinstance(exc.details, list) else []
        return str(exc) + (": " + "; ".join(details) if details else "")
    return "; ".join(str(b) for b in p["blockers"]) or None


async def apply(env: Env, caller: Caller, run: Run, *, component: str, mutate: Callable[[dict], Any], action: str,
                detail: str, audit: dict | None = None, playbook: str | None = None, title: str | None = None,
                job: JobOf | None = None, enable: bool = False) -> Outcome:
    """``mutate`` the seed and start the job that applies ``component`` → the outcome (``data["job"]`` — the job's id
    when one started). ``enable`` — the console's «after save» (SAN, tuning): a component not enabled yet is enabled
    by the job; its plan's blockers, or a component this version does not know, keep the change and say why."""
    jm = jobs(env)
    running = jm.busy()
    if running is not None:
        raise busy(running)
    on = enabled(env, component)
    name = str(COMPONENTS.get(component, {}).get("title") or component)
    label = title or f"Повторное применение: {name}"      # the job's title: a message of ours, said in its turn
    if run.dry:
        run.plan.append({"method": "SEED", "path": component, "params": {"action": action}})
        if job is not None:
            run.plan.append({"method": "JOB", "path": f"/components/{component}",
                             "params": {"title": job(lifecycle(env))[0]}})
        elif on or enable:
            run.plan.append({"method": "JOB", "path": f"/components/{component}/{'reapply' if on else 'enable'}",
                             "params": {"component": component, **({"playbook": playbook} if playbook else {})}})
        return Outcome(message=f"Изменение «{detail}» будет сохранено в seed.", obj=f"component/{component}")
    lc = lifecycle(env)
    try:
        lc.update_seed(mutate, user=caller.name, action=action, component=component, detail=detail, **(audit or {}))
    except LifecycleError as exc:
        raise refused(exc) from None
    run.writes += 1
    if not on and job is None and not enable:  # a job of its own runs whatever the state: it enables the component
        return Outcome(message=f"Изменение «{detail}» сохранено в seed; применится при включении компонента.",
                       obj=f"component/{component}")
    if job is not None:
        label, func, args, kwargs = job(lc)
    else:
        why = _not_startable(lc, component, "reapply" if on else "enable") if enable else None
        if why:
            run.notes.append(f"Изменение сохранено в seed, но не применено: {why}.")
            return Outcome(message=f"Изменение «{detail}» сохранено в seed.", obj=f"component/{component}")
        if not on:
            label = title or f"Включение: {name}"
        func, args, kwargs = (lc.run, (component, "reapply" if on else "enable"),
                              {"params": None, "mode": "disable", "playbook": playbook if on else None})
    try:
        jid = jm.start_exclusive("dataservices" if job is not None else "component", label, func, *args,
                                 user=caller.name, playbook_runner=runner(env), **kwargs)
    except JobBusy as exc:            # another job started between the check and now: the change waits for a run
        run.notes.append(f"Изменение сохранено, но не применено: сейчас выполняется «{exc.job.get('title')}» — "
                         f"примените компонент повторно после него.")
        return Outcome(message=f"Изменение «{detail}» сохранено в seed.", obj=f"component/{component}",
                       data={"applied": False})
    return Outcome(message=f"Изменение «{detail}» сохранено; задание «{label}» запущено.",
                   obj=f"component/{component}", data={"job": jid})
