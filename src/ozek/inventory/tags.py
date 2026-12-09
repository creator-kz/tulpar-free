# SPDX-License-Identifier: BUSL-1.1
"""Tags of guests and their colours (docs/STAGE14.md §4.2). The colours are in the seed (``tag_colors``) and go to the
option ``tag-style`` of every cluster of EVI (its ``color-map``: ``tag:bg[:fg];…``); the other keys of ``tag-style``
(``shape``, ``ordering``, ``case-sensitive``) and the colours of tags the seed does not name are kept. Pure."""
from __future__ import annotations

import re
from typing import Any

from .folders import TAG_RE as FOLDER_TAG_RE

TAG_RE = re.compile(r"^[a-z0-9_][a-z0-9_.+-]{0,63}$")          # a tag the console writes (lower case)
ANY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,63}$")     # a tag a guest may have (EVI: any case)
COLOR_RE = re.compile(r"^#[0-9a-f]{6}$")
_ENTRY_RE = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_+.-]*):([0-9a-fA-F]{6})(?::([0-9a-fA-F]{6}))?$")
# the palette of the colour picker (readable on light and dark themes)
PALETTE = ("#c0392b", "#d35400", "#f39c12", "#27ae60", "#16a085", "#2980b9", "#8e44ad", "#2c3e50", "#7f8c8d",
           "#e84393")


def reserved(tag: str) -> bool:
    """A tag of the platform: a folder (``tulpar-folder-N``) — not shown as a tag, not set by hand."""
    return bool(FOLDER_TAG_RE.fullmatch(tag))


def parse_style(value: Any) -> dict[str, str]:
    """``tag-style`` as EVI gives it — a property string (``color-map=a:ff0000,shape=full``) or already parsed."""
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items() if v is not None}
    out: dict[str, str] = {}
    for part in str(value or "").split(","):
        k, sep, v = part.partition("=")
        if sep and k.strip():
            out[k.strip()] = v.strip()
    return out


def color_map(style: dict[str, str]) -> dict[str, tuple[str, str | None]]:
    """tag → (background, text or None) of ``color-map``."""
    out: dict[str, tuple[str, str | None]] = {}
    for entry in str(style.get("color-map") or "").split(";"):
        m = _ENTRY_RE.fullmatch(entry.strip())
        if m:
            out[m[1]] = ("#" + m[2].lower(), "#" + m[3].lower() if m[3] else None)
    return out


def luminance(bg: str) -> float:
    """The relative luminance of «#rrggbb» (WCAG 2)."""
    def lin(c: int) -> float:
        s = c / 255
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4
    r, g, b = (int(bg[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def text_color(bg: str) -> str:
    """Black or white text on ``bg``: the one of the higher contrast (the luminance where both are equal, 0.179)."""
    return "#000000" if luminance(bg) > 0.179 else "#ffffff"


def desired(current: Any, colors: dict[str, str], removed: set[str] | frozenset[str] = frozenset()) -> str | None:
    """The new value of ``tag-style`` of a cluster carrying ``colors`` (tag → «#rrggbb»), without the colours of
    ``removed`` (tags whose colour the console deleted); None — nothing to change."""
    style = parse_style(current)
    cmap = color_map(style)
    want = dict(cmap)
    for t in removed:
        want.pop(t, None)
    for t, c in colors.items():
        want[t] = (c.lower(), text_color(c.lower()))
    if want == cmap:
        return None
    entries = [f"{t}:{bg[1:]}" + (f":{fg[1:]}" if fg else "") for t, (bg, fg) in sorted(want.items())]
    if entries:
        style["color-map"] = ";".join(entries)
    else:
        style.pop("color-map", None)
    return ",".join(f"{k}={v}" for k, v in sorted(style.items()))


def palette_class(color: str | None) -> str:
    """The CSS class of the console for a colour: the nearest of ``PALETTE`` (``tagc<N>``), ``tagc-none`` for none —
    the console's CSP allows no inline style, so a colour outside the palette is shown as the nearest one."""
    if not color or not COLOR_RE.fullmatch(color.lower()):
        return "tagc-none"
    rgb = [int(color[i:i + 2], 16) for i in (1, 3, 5)]

    def dist(c: str) -> int:
        return sum((int(c[i:i + 2], 16) - v) ** 2 for i, v in zip((1, 3, 5), rgb, strict=True))
    return f"tagc{min(range(len(PALETTE)), key=lambda i: dist(PALETTE[i]))}"


def colors_of(cfg: dict, cluster_styles: dict[str, Any] | None = None) -> dict[str, str]:
    """The colour of each tag for the console's pages: the seed's, else one set in EVI of some cluster."""
    out: dict[str, str] = {}
    for style in (cluster_styles or {}).values():
        for t, (bg, _fg) in color_map(parse_style(style)).items():
            out.setdefault(t, bg)
    out.update(cfg.get("tag_colors") or {})
    return out
