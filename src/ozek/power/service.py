# SPDX-License-Identifier: BUSL-1.1
"""The power run on the controller (1.56.0): its runner over the real site, its journal in the site's audit, its start
as a unit of its own — the console's node goes down with its cluster, the run must outlive the console's process."""
from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
from typing import Any

from . import run as R
from .site import SEED, STATE_DIR, context

UNIT = "tulpar-power"


def journal(seed: str | os.PathLike = SEED, state_dir: str | os.PathLike = STATE_DIR, user: str = "ozek-power"):
    """``audit(action, object, result, **details)`` into the site's audit journal (component «cluster»)."""
    from tulpar.lifecycle import Lifecycle

    def audit(action: str, obj: str, result: str, **details: Any) -> None:
        with contextlib.suppress(Exception):
            Lifecycle(seed, state_dir).audit(user, action, "cluster", object=obj, result=result, **details)
    return audit


def runner(state_dir: str | os.PathLike = STATE_DIR, seed: str | os.PathLike = SEED, *, user: str = "ozek-power",
           audit: Any = None) -> R.Runner:
    _model, _reg, ops, controller = context(state_dir, seed)
    return R.Runner(state_dir, ops, controller=controller, user=user,
                    audit=audit or journal(seed, state_dir, user))


def launch(argv0: str = "/usr/bin/ozek") -> str:
    """``ozek power run`` as a unit of its own."""
    if shutil.which("systemd-run") is None:
        raise RuntimeError("нет systemd-run: запустите «ozek power run» вручную")
    p = subprocess.run(["systemd-run", f"--unit={UNIT}", "--collect", "--property=KillMode=process",  # noqa: S603
                        "--description=Tulpar: power-off and start of a cluster",
                        argv0, "power", "run"],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        why = (p.stderr or p.stdout).strip()[-300:]
        raise RuntimeError(f"прогон не запущен: {why}")
    return UNIT
