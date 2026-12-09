# SPDX-License-Identifier: BUSL-1.1
"""The audit of the API's calls (spec §2.4: кто, что, над чем, откуда, результат) in the console's journal.

* A read is summed per principal, operation, address, channel and status over a minute: one record with ``count``.
  A site scraped by a few systems every 15 s would otherwise add hundreds of thousands of chained records a day.
* A change is journaled before it is made (``required``: a change the journal cannot take is not made) and again
  with its result.
* A refusal is a record of its own at once — of a principal; of nobody (no or bad credentials) once per address per
  minute, the next one saying how many were held back."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from ..web.access import OncePerWindow

WINDOW = 60.0


def who(call: Any) -> dict:
    p = call.principal
    if p.kind == "app":
        return {"user": f"app:{p.name}"}
    return {"user": p.name, "provider": p.provider}


class ApiAudit:
    def __init__(self, security, *, clock: Callable[[], float] = time.time, window: float = WINDOW):
        self.security = security
        self.clock = clock
        self.window = window
        self._reads: dict[tuple, list] = {}           # key → [since, until, count, base record]
        self._anonymous = OncePerWindow(window)
        self._lock = threading.Lock()                 # 1.26.0: the API writes its records off the event loop

    def read(self, call: Any, op_id: str, status: int) -> None:
        now = self.clock()
        base = {"type": "api", "action": op_id, **who(call), "ip": call.ip, "via": call.via, "status": status,
                "result": "ok" if status < 400 else "failed"}
        key = tuple(sorted((k, str(v)) for k, v in base.items()))
        with self._lock:
            got = self._reads.get(key)
            if got is None:
                self._reads[key] = [now, now, 1, base]
            else:
                got[1], got[2] = now, got[2] + 1
        self.flush(now=now)

    def flush(self, *, now: float | None = None, force: bool = False) -> int:
        """Write the sums whose minute has passed (all of them with ``force``: the service stops) → how many."""
        now = self.clock() if now is None else now
        with self._lock:                              # taken off the table at once: a sum is written once
            due = [(k, v) for k, v in self._reads.items() if force or now - v[0] >= self.window]
            for key, _v in due:
                self._reads.pop(key, None)
        for _key, (since, until, count, base) in due:
            self.security.audit({**base, "count": count, "since": round(since, 3), "until": round(until, 3)})
        return len(due)

    def change(self, call: Any, op_id: str, *, result: str, status: int | None = None, obj: str | None = None,
               details: dict | None = None, required: bool = False) -> None:
        rec = {"type": "api", "action": op_id, **who(call), "ip": call.ip, "via": call.via, "result": result}
        if status is not None:
            rec["status"] = status
        if obj:
            rec["object"] = obj
        if details:
            rec["details"] = details
        self.security.audit(rec, required=required)

    def refused(self, call: Any | None, op_id: str | None, status: int, code: str, ip: str, via: str = "api",
                claimed: str | None = None) -> None:
        if call is None:
            held = self._anonymous.said(ip)
            if held is None:
                return
            rec = {"type": "api", "action": op_id or "-", "user": claimed, "ip": ip, "via": via, "status": status,
                   "result": "denied", "reason": code}
            if held:
                rec["held_back"] = held
        else:
            rec = {"type": "api", "action": op_id or "-", **who(call), "ip": call.ip, "via": call.via,
                   "status": status, "result": "denied", "reason": code}
        self.security.audit(rec)
