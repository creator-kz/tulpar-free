# SPDX-License-Identifier: BUSL-1.1
"""The security journal in processes other than the console: the monitor (alerts, availability reconciles) and the
command line (``tulpar …``, ``ozek …`` run by an administrator on a node) — every lifecycle event of the process
and the command itself are written to the same tamper-evident journal (docs/STAGE5.md §3)."""
from __future__ import annotations

import getpass
import logging
import os
import threading
import time
from collections.abc import Callable

log = logging.getLogger("ozek.security")


def _login() -> str:
    try:
        name = os.environ.get("SUDO_USER") or getpass.getuser()
    except Exception:  # noqa: BLE001 - no passwd entry
        name = str(os.getuid())
    return f"{name}@cli"


def register(source: str, service=None, user: str | None = None):
    """Send the events of this process (tulpar.events) to the journal; returns (service, hook) — pass the hook to
    ``tulpar.events.unregister`` when done."""
    from tulpar import events

    from .service import SecurityService
    sec = service or SecurityService()

    def hook(rec: dict) -> None:
        rec = dict(rec, via=source)
        if user and rec.get("user") in (None, "system", "cli"):
            rec["user"] = user
        sec.audit(rec)

    events.register(hook)
    return sec, hook


def cli_audit(program: str, command: str) -> Callable[[int], None] | None:
    """Journal a command-line invocation (who, from where, which command) and its exit code; None when the journal
    is not available here (no console on this node, not root)."""
    if os.geteuid() != 0 and not os.environ.get("TULPAR_AUDIT_DIR"):
        return None
    from tulpar import controller_role, events
    if controller_role.standby():
        return None          # a standby controller: its journal is the active's replica (docs/STAGE20.md §3)
    try:
        user = _login()
        sec, hook = register("cli", user=user)
        base = {"type": "cli", "user": user, "action": f"{program} {command}".strip(),
                "ip": (os.environ.get("SSH_CLIENT") or "").split(" ")[0] or "local"}
        sec.audit(dict(base, result="started"))
    except Exception:  # noqa: BLE001 - the command runs even when the journal is unavailable
        log.debug("cli audit unavailable", exc_info=True)
        return None

    def done(rc: int) -> None:
        events.unregister(hook)
        sec.audit(dict(base, result="ok" if rc == 0 else "failed", status=rc))

    return done


class JournalLogHandler(logging.Handler):
    """Warnings and errors of the console and of the monitor → the journal (category «log», forwarded to the
    collectors that take «ошибки служб»). At most ``per_minute`` records a minute (the rest are counted and reported
    with the next record); never recursive: records of the journal itself are skipped."""

    def __init__(self, service, source: str, level: int = logging.WARNING, per_minute: int = 60):
        super().__init__(level)
        self.service = service
        self.source = source
        self.per_minute = per_minute
        self._window = (0.0, 0)
        self._dropped = 0
        self._busy = threading.local()

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(self._busy, "on", False) or record.name.startswith(("ozek.security", "tulpar.events")):
            return
        now = time.monotonic()
        start, n = self._window
        if now - start >= 60:
            start, n = now, 0
        if n >= self.per_minute:
            self._dropped += 1
            self._window = (start, n)
            return
        self._window = (start, n + 1)
        self._busy.on = True
        try:
            msg = record.getMessage()
            if record.exc_info:
                msg += "\n" + logging.Formatter().formatException(record.exc_info)
            rec = {"cat": "log", "type": "log", "action": record.name, "result": record.levelname.lower(),
                   "user": self.source, "severity": "critical" if record.levelno >= logging.ERROR else "warning",
                   "details": {"message": msg[:4000], "where": f"{record.module}:{record.lineno}"}}
            if self._dropped:
                rec["details"]["dropped_before"] = self._dropped
                self._dropped = 0
            self.service.audit(rec)
        except Exception:  # noqa: BLE001 - logging must never fail the caller
            self.handleError(record)
        finally:
            self._busy.on = False


def attach_log_handler(service, source: str) -> JournalLogHandler:
    """Send WARNING+ of the «ozek» and «tulpar» loggers of this process to the journal."""
    h = JournalLogHandler(service, source)
    for name in ("ozek", "tulpar"):
        logging.getLogger(name).addHandler(h)
    return h


def detach_log_handler(h: JournalLogHandler) -> None:
    for name in ("ozek", "tulpar"):
        logging.getLogger(name).removeHandler(h)
