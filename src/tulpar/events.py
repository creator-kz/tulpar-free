# SPDX-License-Identifier: BUSL-1.1
"""Process-wide hooks for audit-worthy events (component actions, seed changes, jobs): the console and the monitor
register their tamper-evident audit log here (ozek.security), so every record of the lifecycle and of the job
manager also lands in it. A failing hook never breaks the action that emitted the event."""
from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

log = logging.getLogger("tulpar.events")
HOOKS: list[Callable[[dict], Any]] = []


def emit(rec: dict) -> None:
    for hook in list(HOOKS):
        try:
            hook(dict(rec))
        except Exception:  # noqa: BLE001 - auditing must not break the audited action
            log.exception("event hook failed")


def register(hook: Callable[[dict], Any]) -> None:
    if hook not in HOOKS:
        HOOKS.append(hook)


def unregister(hook: Callable[[dict], Any]) -> None:
    if hook in HOOKS:
        HOOKS.remove(hook)
