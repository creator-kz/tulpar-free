# SPDX-License-Identifier: BUSL-1.1
"""The screen of a node on its console — the DCUI of Tulpar VE (docs/STAGE15.md §3).

`tulpar dcui` runs it (tulpar-dcui.service on tty1, instead of the login prompt there; tty2…tty6 keep theirs);
`tulpar dcui --print` prints the main screen as text — for a shell, a serial console, the tests.
"""
from __future__ import annotations

import argparse
import contextlib
import os
import re
import sys
import time
from pathlib import Path


def _on_vt() -> bool:
    try:
        return bool(re.fullmatch(r"/dev/tty\d+", os.ttyname(0)))
    except OSError:
        return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tulpar dcui", description="Экран узла (DCUI)")
    ap.add_argument("--print", action="store_true", help="напечатать главный экран текстом и выйти")
    ap.add_argument("--lang", choices=["auto", "ru", "kk", "en"], default=os.environ.get("TULPAR_DCUI_LANG", "auto"))
    a = ap.parse_args(argv)
    from .facts import collect, font_glyphs, keep_font
    from .text import Text, main_lines
    lang = a.lang
    cyrillic = site_language() if lang == "auto" else lang      # what the site speaks: ru, kk or en
    if a.print:
        t = Text(cyrillic)
        f = collect()
        print(f.product + (f" · {f.evi}" if f.evi else ""))     # the bar at the top of the screen
        for _, line in main_lines(f, t):
            print(line)
        return 0
    keeper = None
    if lang == "auto":
        # the text console of a server shows Cyrillic only with a font that has it; a serial console or a terminal
        # over the network shows what the terminal at the other end can
        why: list[str] = []
        lang = cyrillic
        if _on_vt() and cyrillic != "en":
            # the lab (1.17.0, jobs 010–013): «fbcon: Deferring console take-over» — the framebuffer console takes
            # tty1 when the dummy console draws a character other than its blank (dummycon_putcs ignores the erase
            # character: a space did nothing in job 013, an escape sequence draws nothing at all in job 011); until
            # then tty1 is on the dummy console, which keeps no font. A dot, then the screen cleared again.
            with contextlib.suppress(OSError):
                os.write(1, TAKEOVER)
                time.sleep(0.5)
            ok = keep_font(why=why)
            # 1.17.0 (the lab): the screen may start before the graphics driver of the server — the console has no
            # font then (ENOSYS); it is waited for a little, and the screen keeps the font while it runs
            end = time.monotonic() + FONT_WAIT_S
            while not ok and font_glyphs() is None and time.monotonic() < end:
                time.sleep(2)
                why = []
                ok = keep_font(why=why)
            lang = cyrillic if ok else "en"
            keeper = keep_font
        said(lang, why)
    if not (sys.stdin.isatty() and sys.stdout.isatty()) or os.environ.get("TERM", "dumb") in ("", "dumb", "unknown"):
        # the command-line sweep: a traceback of curses without a terminal (a pipe, ssh without -t, cron)
        print("tulpar dcui: экрану узла нужен терминал (на консоли узла он уже открыт; по SSH: ssh -t узел tulpar "
              "dcui). Текстом, без терминала: tulpar dcui --print", file=sys.stderr)
        return 2
    from .ui import run_screen
    run_screen(collect, lang, font=keeper, on_lang=said, cyrillic=cyrillic if cyrillic != "en" else "ru")
    return 0


def site_language(root: Path = Path("/")) -> str:
    """The language of the site (``site.language`` of the seed this node keeps: ru, kk or en); Russian when the seed
    says nothing or cannot be read — the screen of a node is never held back by its seed."""
    seed = root / "etc/tulpar/site.yaml"
    try:
        import yaml
        doc = yaml.safe_load(seed.read_text("utf-8")) if seed.exists() else None
    except Exception:  # noqa: BLE001 — a seed that does not load: the default
        return "ru"
    lang = ((doc or {}).get("site") or {}).get("language") if isinstance(doc, dict) else None
    return lang if lang in ("ru", "kk", "en") else "ru"


TAKEOVER = b"\033[H\033[2J.\033[H\033[2J"   # a character the dummy console draws: fbcon takes tty1 over
FONT_WAIT_S = 30.0


def said(lang: str, why: list[str] | None = None) -> None:
    """The language the screen shows: in the journal when it is English (and why) or turned Russian later; the service
    keeps it in its runtime directory (the checks of the lab and the support read it)."""
    if lang == "en" and why:
        print("tulpar dcui: экран на английском — " + "; ".join(why), file=sys.stderr)   # the journal
    elif lang == "kk" and why is None:              # the journal of the node: Russian
        print("tulpar dcui: шрифт с кириллицей загружен — экран на казахском", file=sys.stderr)  # i18n: data
    elif lang == "ru" and why is None:
        print("tulpar dcui: шрифт с кириллицей загружен — экран на русском", file=sys.stderr)  # i18n: data
    if os.environ.get("TULPAR_DCUI_KIOSK") == "1":    # the service: what the screen chose (its RuntimeDirectory)
        with contextlib.suppress(OSError):
            Path("/run/tulpar-dcui/lang").write_text(lang + "\n")
