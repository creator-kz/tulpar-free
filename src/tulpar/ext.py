# SPDX-License-Identifier: BUSL-1.1
"""The closed modules as the open core sees them (docs/STAGE17.md §4).

The core never imports a closed module (``packaging/editions.py`` checks it): it asks for one by name here and works
without it — a page, a command, a step of the monitor or a section of the seed that belongs to a closed module is
simply not there when the module is not installed (the free edition built from the published source).
"""
from __future__ import annotations

import importlib
from types import ModuleType


def module(name: str) -> ModuleType | None:
    """The closed module ``name`` when this installation has it, else None. An error inside an installed module is
    raised as usual — only its absence is quiet."""
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if missing and (name == missing or name.startswith(missing + ".")):
            return None
        raise


def has(name: str) -> bool:
    """Whether the closed module ``name`` is installed."""
    return module(name) is not None
