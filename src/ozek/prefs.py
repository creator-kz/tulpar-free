# SPDX-License-Identifier: BUSL-1.1
"""Each person's own settings of the console (docs/STAGE18.md §2.5, §4): the language and the theme.

``<state>/ozek/prefs.json`` (0640): ``{user: {"lang": "kk", "theme": "dark"}}`` — the console's page «Мой профиль» and
the user's menu write it; the bot, SMS and calls read a person's language from it. A person never set: nothing (the
site's language, the system's theme).
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import i18n

THEMES = ("auto", "lines", "volume", "steppe")
# 1.21.0 (docs/STAGE21.md §1): the light and the dark themes of 1.18 became «Объёмный реализм» and «Линии логотипа»;
# what a person chose then still reads, and is written in the new names
OLD_THEMES = {"light": "volume", "dark": "lines"}


def norm_theme(value: Any) -> str | None:
    """One of THEMES for a value (an old name taken), None for anything else."""
    value = OLD_THEMES.get(value, value) if isinstance(value, str) else None
    return value if value in THEMES else None
MAX_USERS = 10_000


def path(state_dir: str | os.PathLike) -> Path:
    return Path(state_dir) / "ozek" / "prefs.json"


def _read(p: Path) -> dict[str, dict]:
    try:
        data = json.loads(p.read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return {str(u): v for u, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else {}


@contextlib.contextmanager
def _locked(state_dir: str | os.PathLike) -> Iterator[dict[str, dict]]:
    p = path(state_dir)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with open(p.parent / ".prefs.lock", "a+") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        data = _read(p)
        yield data
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".prefs.")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o640)
        os.replace(tmp, p)


def get(state_dir: str | os.PathLike, user: str | None) -> dict[str, Any]:
    """``{"lang": one of i18n.LANGS or None, "theme": one of THEMES}`` of ``user``."""
    rec = _read(path(state_dir)).get(str(user)) if user else None
    rec = rec or {}
    lang = i18n.norm(rec.get("lang"), default="") or None
    theme = norm_theme(rec.get("theme")) or "auto"
    return {"lang": lang, "theme": theme}


def lang_of(state_dir: str | os.PathLike, user: str | None) -> str | None:
    """The language ``user`` chose (None: none chosen — the site's goes)."""
    return get(state_dir, user)["lang"]


def put(state_dir: str | os.PathLike, user: str, *, lang: str | None = None, theme: str | None = None) -> dict:
    """Set what is given (``lang`` "" — back to the site's); ValueError for a language or theme not known."""
    if not user or len(user) > 256:
        raise ValueError("нет пользователя")
    if lang not in (None, "") and lang not in i18n.LANGS:
        raise ValueError(f"язык — один из {', '.join(i18n.LANGS)}")
    if theme is not None:
        if norm_theme(theme) is None:
            raise ValueError(f"тема — одна из {', '.join(THEMES)}")
        theme = norm_theme(theme)
    with _locked(state_dir) as data:
        rec = dict(data.get(user) or {})
        if lang is not None:
            if lang:
                rec["lang"] = lang
            else:
                rec.pop("lang", None)
        if theme is not None:
            rec["theme"] = theme
        if user not in data and len(data) >= MAX_USERS:
            raise ValueError("слишком много профилей")
        data[user] = rec
    return get(state_dir, user)
