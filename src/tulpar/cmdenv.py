# SPDX-License-Identifier: BUSL-1.1
"""The environment of the commands whose output is read as text (the audit of 1.18.0, STO-08).

``ping`` («% packet loss»), ``lscpu -J`` (the names of its fields), ``nvme connect`` («already connected») and
``qm create`` («already exists») translate their messages: on a node or in a session with a Russian locale the burn-in
counted every packet lost and the processor was not recognised. They run with English messages whatever the locale.
"""
from __future__ import annotations

import os


def english(extra: dict[str, str] | None = None) -> dict[str, str]:
    """``os.environ`` with ``LC_ALL=C.UTF-8`` and no ``LANGUAGE`` (gettext may prefer it to ``LC_ALL``)."""
    return {**os.environ, "LC_ALL": "C.UTF-8", "LANGUAGE": "", **(extra or {})}
