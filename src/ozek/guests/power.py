# SPDX-License-Identifier: BUSL-1.1
"""Power of guests (1.25.0): start, shut down (ACPI), reboot, stop, and — of VMs — suspend, resume, reset. Each action
is an operation with its own privilege (``vm.power.<action>``); EVI answers with a task."""
from __future__ import annotations

from ..security import rbac
from .core import Caller, Env, Outcome, Run, invalid, locate, require

ACTIONS = {
    "start": "Запустить", "shutdown": "Выключить (ACPI)", "reboot": "Перезагрузить",
    "stop": "Остановить принудительно", "suspend": "Приостановить", "resume": "Продолжить", "reset": "Сбросить (reset)",
}
QEMU_ONLY = ("suspend", "resume", "reset")


def gate(action: str) -> str:
    """The site licence's gate of a power action (the console's ``licence_gate``): stopping and shutting down go on
    while the site is read-only — the others start or wake a guest."""
    return "vm.stop" if action in ("stop", "shutdown") else "vm.start"


def actions(kind: str) -> tuple[str, ...]:
    """The actions of a kind of guest (``qemu`` — a VM, ``lxc`` — a container)."""
    return tuple(a for a in ACTIONS if kind == "qemu" or a not in QEMU_ONLY)


async def power(env: Env, caller: Caller, run: Run, cluster: str, vmid: str | int, action: str, *,
                kind: str) -> Outcome:
    if action not in actions(kind):
        raise invalid("неизвестное действие")
    priv = rbac.GUEST_OPS[f"power.{action}"]
    _api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    upid = await run.call(cluster, f"guest.{action}", g.obj, "POST", f"{g.base}/status/{action}")
    return Outcome(message=f"{ACTIONS[action]}: {g.title}", obj=g.obj, upid=upid, node=g.node, scopes=g.scopes)
