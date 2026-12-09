# SPDX-License-Identifier: BUSL-1.1
"""Helpers shared by page handlers."""

from __future__ import annotations

import time

from aiohttp import web

from .. import data

RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
DEFAULT_THRESHOLDS = {
    "storage_warn_pct": 80,
    "storage_crit_pct": 90,
    "rootfs_warn_pct": 85,
    "rootfs_crit_pct": 95,
    "mem_warn_pct": 90,
    "cpu_warn_pct": 90,
}


def thresholds(request: web.Request) -> dict:
    t = dict(DEFAULT_THRESHOLDS)
    t.update((data.settings(request) or {}).get("thresholds") or {})
    return t


def range_of(request: web.Request, default: str = "24h") -> tuple[str, int, int]:
    r = request.query.get("range", default)
    if r not in RANGES:
        r = default
    now = int(time.time())
    return r, now - RANGES[r], now


def is_fragment(request: web.Request) -> bool:
    return bool(request.headers.get("X-Fragment") or request.query.get("fragment"))


def last_acceptance(request: web.Request) -> dict | None:
    from tulpar import acceptance

    try:
        reps = acceptance.list_reports(data.ctx(request).acceptance_dir, limit=20)
    except OSError:
        return None
    for r in reps:
        if r.get("kind") == "acceptance":
            return r
    return reps[0] if reps else None
