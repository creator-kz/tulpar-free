# SPDX-License-Identifier: BUSL-1.1
"""The console's own package-integrity verdict for the UI (защита кода 1.23.0).

``tulpar._guard`` accumulates the verdict as the compiled modules load and when a full check is run; ``report()``
is cheap (no hashing). The banner under the header, the «О продукте» line, the audit record and the diagnostic
bundle all read it here, so they agree. A source installation has no signed list: the verdict is ``None`` and the
console says nothing.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from tulpar import ext

log = logging.getLogger("ozek.integrity")
_NONE = {"ok": None, "problems": [], "delivery": None, "build": None, "lab": False, "checked": None}
FULL_EVERY_S = 6 * 3600.0            # the spec of 1.23.0, §6.2: at the start of every service and every 6 hours


def full_check() -> dict:
    """The full check of this process's packages — every listed file, the strangers beside the modules, Python's
    startup hooks (``tulpar._guard.verify_all``). Its verdict joins the guard's report: a file changed or planted
    switches this process's closed functions off, not only ``tulpar verify``'s (found in the lab of 1.23.0: a
    service checked only the modules it imported). Nothing for a source installation."""
    guard = ext.module("tulpar._guard")
    return guard.verify_all() if guard is not None else dict(_NONE)


async def keep_checking(app: Any, stop: asyncio.Event, every: float = FULL_EVERY_S) -> None:
    """The full check again every ``every`` seconds, in a worker thread (the hashing never holds the console's
    requests); one audit record per new verdict."""
    loop = asyncio.get_running_loop()
    while True:
        try:
            await asyncio.wait_for(stop.wait(), timeout=every)
            return
        except TimeoutError:
            pass
        try:
            await loop.run_in_executor(None, full_check)
            maybe_audit(app)
        except Exception as exc:  # noqa: BLE001 - the check never stops the console
            log.warning("integrity check: %s", exc)


def verdict() -> dict:
    """{"ok": True|False|None, "problems", "delivery", "build", "lab", "checked"} of this console's own packages.
    The guard is a closed module reached by name (tulpar.ext); a source installation has none — the verdict is None."""
    guard = ext.module("tulpar._guard")
    return guard.report() if guard is not None else dict(_NONE)


def _first_file(problems: list) -> str:
    return str(problems[0]) if problems else ""


def banner(rep: dict | None = None) -> dict | None:
    """The line under the header when this console's own code is broken (None otherwise). The per-node verdicts of
    the cluster are shown by the ``integrity_broken`` alerts, not here."""
    rep = verdict() if rep is None else rep
    if rep.get("ok") is not False:
        return None
    from tulpar.pkgfiles import remedy
    first = _first_file(rep.get("problems") or [])
    where = f": {first}" if first else ""
    hint = remedy(first, rep.get("release"))
    return {"kind": "err", "text": f"Целостность пакета консоли нарушена{where}. {hint}"}


def about(rep: dict | None = None) -> dict[str, Any]:
    """The «О продукте» facts: the delivery (free|paid), the build id, whether it is a lab build, and the verdict."""
    rep = verdict() if rep is None else rep
    ok = rep.get("ok")
    state = "broken" if ok is False else ("ok" if ok else "source")
    return {"state": state, "delivery": rep.get("delivery"), "build": rep.get("build"),
            "lab": bool(rep.get("lab")), "problems": [str(p) for p in (rep.get("problems") or [])]}


def maybe_audit(app: Any) -> dict | None:
    """One audit record per new verdict: write only when (ok, problems) changed since the last call for this app.
    Nothing for a source installation (ok is None) or without a security service."""
    rep = verdict()
    key = (rep.get("ok"), tuple(sorted(rep.get("problems") or [])))
    if app.get("_integrity_verdict") == key:
        return None
    app["_integrity_verdict"] = key
    sec = app.get("security")
    if sec is None or rep.get("ok") is None:
        return None
    rec = {"type": "integrity", "action": "broken" if rep["ok"] is False else "ok",
           "delivery": rep.get("delivery"), "build": rep.get("build"),
           "problems": [str(p) for p in (rep.get("problems") or [])]}
    sec.audit(rec)
    return rec
