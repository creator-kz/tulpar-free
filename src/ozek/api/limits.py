# SPDX-License-Identifier: BUSL-1.1
"""The limits of the integration API's applications (1.25.0, spec §6.5: «ограничение частоты на приложение и квоты
одновременных заданий»): reads per second, changes per minute — token buckets in this process's memory (a handover
of the role starts them afresh) — and the EVI tasks an application may have running at once. People come through the
console, which has its own limits: they are not counted here.

The seed's ``api.limits`` sets them (``reads_per_second``, ``changes_per_minute``, ``tasks``); what it does not name
is :data:`DEFAULTS`."""
from __future__ import annotations

import math
from collections.abc import Callable

DEFAULTS = {"reads_per_second": 50, "changes_per_minute": 60, "tasks": 20}
CHANGES_BURST = 20                  # changes at once, at most (the rest at the minute's rate)


def settings(model: dict | None) -> dict[str, int]:
    """The limits of the model (its ``api.limits``) over :data:`DEFAULTS`."""
    got = ((model or {}).get("api") or {}).get("limits") or {}
    return {**DEFAULTS, **{k: int(v) for k, v in got.items() if k in DEFAULTS}}


def retry_after(wait: float) -> str:
    return str(max(1, math.ceil(wait)))


class Limits:
    def __init__(self, clock: Callable[[], float]):
        self.clock = clock
        self._buckets: dict[tuple[str, str], tuple[float, float]] = {}

    def _take(self, key: tuple[str, str], rate: float, burst: float) -> float | None:
        """One token of the bucket ``key`` → None (go), or the seconds until there is one."""
        now = self.clock()
        tokens, at = self._buckets.get(key, (burst, now))
        tokens = min(burst, tokens + max(0.0, now - at) * rate)
        if tokens >= 1.0:
            self._buckets[key] = (tokens - 1.0, now)
            return None
        self._buckets[key] = (tokens, now)
        return (1.0 - tokens) / rate

    def admit_read(self, app: str, conf: dict[str, int]) -> float | None:
        rate = float(conf["reads_per_second"])
        return self._take(("read", app), rate, 2 * rate)

    def admit_change(self, app: str, conf: dict[str, int]) -> float | None:
        per_minute = conf["changes_per_minute"]
        return self._take(("change", app), per_minute / 60.0, float(min(CHANGES_BURST, per_minute)))
