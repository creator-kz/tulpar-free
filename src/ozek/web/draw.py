# SPDX-License-Identifier: BUSL-1.1
"""Drawings of the console (docs/STAGE21.md §3, §4): SVG made on the server.

No style attributes (the CSP forbids them): colours are presentation attributes or classes, the motion is classes of
themes.css, and the same markup takes each look's colours from its classes. A drawing shows what the console knows;
the scenes of the sign-in page are the only decoration. Every text that comes from data is escaped here, so the
functions return Markup.
"""
from __future__ import annotations

import math
import random
import re
from datetime import date, timedelta
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from markupsafe import Markup, escape

from .. import i18n

STATIC = Path(__file__).parent / "static"
LOOKS = ("lines", "volume", "steppe")


def _n(x: float) -> str:
    """A coordinate, short."""
    return f"{x:.1f}".rstrip("0").rstrip(".") if x != int(x) else str(int(x))


def _pts(pts) -> str:
    return " L".join(f"{_n(x)} {_n(y)}" for x, y in pts)


def _lin(gid: str, stops: tuple[tuple[str, str], ...], x2: str = "0", y2: str = "1", x1: str = "0",
         y1: str = "0") -> str:
    """A linear gradient from (x1, y1) to (x2, y2); ``stops``: (offset, colour)."""
    st = "".join(f'<stop offset="{o}" stop-color="{c}"/>' for o, c in stops)
    return f'<linearGradient id="{gid}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}">{st}</linearGradient>'


def _rad(gid: str, stops: tuple[tuple[str, str], ...]) -> str:
    st = "".join(f'<stop offset="{o}" stop-color="{c}"/>' for o, c in stops)
    return f'<radialGradient id="{gid}" cx=".5" cy=".5" r=".5">{st}</radialGradient>'


def _svg(markup: str) -> Markup:
    """Markup of a drawing made here: every value from data in it went through escape()."""
    return Markup(markup)  # noqa: S704  # nosec B704


# --- the brand -----------------------------------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _logo() -> tuple[str, str]:
    """(path, transform) of the line art of the logo (brand/tulpar-logo.svg)."""
    s = (STATIC / "brand" / "tulpar-logo.svg").read_text("utf-8")
    m = re.search(r'<g transform="([^"]+)"><path d="([^"]+)" fill="url\(#tvLn\)"', s)
    return m.group(2), m.group(1)


@lru_cache(maxsize=1)
def _horse() -> str:
    """The winged horse of the mark (brand/tulpar-mark.svg)."""
    s = (STATIC / "brand" / "tulpar-mark.svg").read_text("utf-8")
    return re.findall(r'<path d="([^"]+)" fill="url\(#tvLn\)"', s)[-1]


HORSE_BOX = (147.0, 37.0, 699.0, 592.0)        # the bounds of the horse's path


def horse(cx: float, cy: float, size: float, cls: str = "", fill: str = "") -> str:
    """The horse centred on (cx, cy) in a square of ``size``."""
    x0, y0, x1, y1 = HORSE_BOX
    k = size / max(x1 - x0, y1 - y0)
    tx, ty = cx - k * (x0 + x1) / 2, cy - k * (y0 + y1) / 2
    attrs = (f' class="{cls}"' if cls else "") + (f' fill="{fill}"' if fill else "")
    return f'<g transform="translate({tx:.2f} {ty:.2f}) scale({k:.5f})"><path{attrs} d="{_horse()}"/></g>'


# --- «Линии логотипа»: the logo draws itself, stroke after stroke from the tail to the head -----------------------

SPARKS = ((180, 820, 3), (300, 900, 2), (420, 860, 2.5), (520, 930, 2), (610, 880, 3), (700, 920, 2), (790, 860, 2.5),
          (860, 940, 2))


def logo_trace() -> Markup:
    d, transform = _logo()
    subs = [m for m in re.split(r"(?=M)", d) if m.strip()]
    xs = [float(re.match(r"M\s*(-?[\d.]+)", m).group(1)) for m in subs]
    lo, hi = min(xs), max(xs)
    strokes = "".join(f'<path class="lt d{int(15 * (x - lo) / (hi - lo))}" d="{m}" pathLength="1"/>'
                      for m, x in sorted(zip(subs, xs, strict=True), key=lambda t: t[1]))
    sparks = "".join(f'<circle class="spark s{i % 6}" cx="{cx}" cy="{cy}" r="{r}"/>'
                     for i, (cx, cy, r) in enumerate(SPARKS))
    return _svg(
        '<svg class="scene scene-lines" viewBox="0 0 1000 1000" aria-hidden="true" focusable="false">'
        '<defs>' + _lin("ltFill", (("0", "#b6f6ff"), ("1", "#3fd0ee"))) + '</defs>'
        f'<g transform="{transform}">{strokes}'
        f'<path class="lt-fill" d="{d}" fill="url(#ltFill)" fill-rule="evenodd"/></g>'
        f'<g>{sparks}</g></svg>')


# --- «Объёмный реализм»: a platform with the mark inlaid, two racks, virtual machines floating over them ----------

def _iso(x0: float, y0: float, ph: float):
    """A point of an isometric platform: u along its width, v into its depth, z up."""
    def p(u: float, v: float, z: float = 0.0) -> tuple[float, float]:
        return x0 + .866 * (u + v), y0 - ph + .5 * (u - v) - z
    return p


def _poly(pts, attrs: str) -> str:
    return f'<path d="M{_pts(pts)} Z" {attrs}/>'


def _line(a: tuple[float, float], b: tuple[float, float]) -> str:
    return f"M{_n(a[0])} {_n(a[1])} L{_n(b[0])} {_n(b[1])}"


def _switch(y: float, w: float, h: int, i: int) -> str:
    leds = "".join(f'<rect class="led g f{(k * 7 + i) % 6}" x="{_n(10 + k * 5.2)}" y="{_n(y + 3)}" width="2" '
                   'height="2"/>' for k in range(int((w - 24) / 5.2)))
    return f'<rect class="u-dark" x="0" y="{_n(y)}" width="{_n(w)}" height="{h - 1}" rx="1"/>' + leds


def _server(y: float, w: float, h: int, i: int, bays: int) -> str:
    bw = (w - 34) / bays
    disks = "".join(f'<rect class="u-bay" x="{_n(16 + c * bw)}" y="{_n(y + 2 + r * 6.4)}" width="{_n(bw - 2)}" '
                    f'height="5.4" rx=".8"/><rect class="led w f{(c + r + i) % 6}" x="{_n(17 + c * bw)}" '
                    f'y="{_n(y + 3.2 + r * 6.4)}" width="1.4" height="3"/>'
                    for c in range(bays) for r in range(3))
    return (f'<rect class="u-metal" x="0" y="{_n(y)}" width="{_n(w)}" height="{h - 1}" rx="1.5"/>' + disks
            + f'<circle class="led g breath" cx="7" cy="{_n(y + 6)}" r="1.6"/>')


def _library(y: float, w: float, h: int) -> str:
    tapes = "".join(f'<rect class="u-tape t{(c + r) % 4}" x="{_n(10 + c * 6.4)}" y="{_n(y + 8 + r * 9)}" '
                    'width="4.6" height="7"/>' for c in range(7) for r in range(3))
    return (f'<rect class="u-dark" x="0" y="{_n(y)}" width="{_n(w)}" height="{h - 1}" rx="2"/>'
            f'<rect class="u-window" x="6" y="{_n(y + 5)}" width="56" height="{h - 11}" rx="2"/>' + tapes
            + f'<rect class="u-lcd" x="74" y="{_n(y + 6)}" width="44" height="12" rx="1.5"/>'
            f'<circle class="led g" cx="78" cy="{_n(y + 28)}" r="1.6"/>')


def _rack_units(kinds: list[str], w: float) -> str:
    """The front of a rack's equipment, flat (the caller skews it onto the rack's face)."""
    out, y = [], 6.0
    for i, kind in enumerate(kinds):
        if kind == "gap":
            y += 10
            continue
        h = {"sw": 12, "srv": 22, "nas": 22, "tape": 40}[kind]
        if kind == "sw":
            out.append(_switch(y, w, h, i))
        elif kind in ("srv", "nas"):
            out.append(_server(y, w, h, i, 4 if kind == "srv" else 5))
        else:
            out.append(_library(y, w, h))
        y += h
    return "".join(out)


def _rack(p, u: float, v: float, w: float, d: float, h: float, kinds: list[str]) -> str:
    a, b, c = p(u, v), p(u + w, v), p(u + w, v + d)
    at, bt, ct, dt = p(u, v, h), p(u + w, v, h), p(u + w, v + d, h), p(u, v + d, h)
    body = (_poly([a, b, bt, at], 'class="rk-front"') + _poly([b, c, ct, bt], 'class="rk-side"')
            + _poly([at, bt, ct, dt], 'class="rk-top"'))
    ox, oy = p(u + 6, v, h - 6)
    inner = w - 12
    face = (f'<g transform="matrix(.866 .5 0 1 {_n(ox)} {_n(oy)})"><rect class="rk-open" x="0" y="0" '
            f'width="{_n(inner)}" height="{_n(h - 12)}" rx="2"/><g class="slide">{_rack_units(kinds, inner)}</g></g>')
    sx, sy = p(u + w / 2, v + d / 2)
    shadow = f'<ellipse class="soft-shadow" cx="{_n(sx)}" cy="{_n(sy + 20)}" rx="{_n(w * .9)}" ry="{_n(w * .35)}"/>'
    return shadow + body + face


def _cube(p, u: float, v: float, z: float, s: float, label: str, k: int) -> str:
    a, b, c = p(u, v, z), p(u + s, v, z), p(u + s, v + s, z)
    at, bt, ct, dt = p(u, v, z + s), p(u + s, v, z + s), p(u + s, v + s, z + s), p(u, v + s, z + s)
    cx, cy = p(u + s / 2, v + s / 2, z + s / 2)
    tx, ty = p(u + s, v + s / 2, z + s)
    return (f'<g class="float f{k}">' + _poly([a, b, bt, at], 'class="cube-a"')
            + _poly([b, c, ct, bt], 'class="cube-b"') + _poly([at, bt, ct, dt], 'class="cube-t"')
            + f'<circle class="cube-core breath" cx="{_n(cx)}" cy="{_n(cy)}" r="{_n(s * .16)}"/>'
            f'<rect class="tag" x="{_n(tx + 8)}" y="{_n(ty - 24)}" width="{_n(len(label) * 7 + 14)}" height="18" '
            f'rx="9"/><text class="tag-t" x="{_n(tx + 15)}" y="{_n(ty - 11)}">{escape(label)}</text></g>')


VOLUME_DEFS = (
    '<defs>'
    + _lin("lvTop", (("0", "#fff"), ("1", "#e4ece8")), x2="1")
    + _lin("lvL", (("0", "#cdd8d3"), ("1", "#b4c2bc")))
    + _lin("lvR", (("0", "#b9c6c0"), ("1", "#9fb0a9")))
    + _lin("lvInlay", (("0", "#b6f6ff"), (".55", "#3fd0ee"), ("1", "#0a7d63")), x2="1")
    + _lin("lvMetal", (("0", "#f2f5f7"), (".5", "#d9dfe3"), ("1", "#bfc8ce")))
    + '<filter id="lvBlur" x="-30%" y="-60%" width="160%" height="220%"><feGaussianBlur stdDeviation="10"/></filter>'
    '</defs>')
VMS = ((70, 300, 30, 44, "db1"), (150, 300, 60, 38, "web2"), (275, 300, 34, 42, "vdi-07"), (350, 300, 66, 34, "k8s-w1"))


def login_volume() -> Markup:
    pw, pd, ph, top = 520.0, 440.0, 28.0, 255.0
    p0 = _iso(60, 0, ph)
    y_top = min(p0(50, 425, top)[1], p0(150, 340, top + 60 + 38)[1] - 30)
    p = _iso(60, 30 - y_top, ph)
    out = [VOLUME_DEFS]
    cx, cy = p(pw / 2, pd / 2)
    out.append(f'<ellipse class="soft-shadow big" cx="{_n(cx)}" cy="{_n(cy + 60)}" '
               f'rx="{_n(.866 * (pw + pd) / 2 + 30)}" ry="{_n(.5 * (pw + pd) / 2)}"/>')
    out.append(_poly([p(0, 0), p(pw, 0), p(pw, 0, -ph), p(0, 0, -ph)], 'fill="url(#lvL)"'))
    out.append(_poly([p(pw, 0), p(pw, pd), p(pw, pd, -ph), p(pw, 0, -ph)], 'fill="url(#lvR)"'))
    out.append(_poly([p(0, 0), p(pw, 0), p(pw, pd), p(0, pd)], 'fill="url(#lvTop)" stroke="#fff" stroke-width="1.5"'))
    grid = ([_line(p(k * pw / 8, 0), p(k * pw / 8, pd)) for k in range(1, 8)]
            + [_line(p(0, k * pd / 7), p(pw, k * pd / 7)) for k in range(1, 7)])
    out.append(f'<path d="{" ".join(grid)}" fill="none" stroke="rgba(18,38,31,.07)"/>')
    s = .21
    ex, ey = p(160, 235)
    out.append(f'<g transform="matrix({.866 * s:.4f} {.5 * s:.4f} {-.866 * s:.4f} {.5 * s:.4f} {_n(ex)} {_n(ey)})">'
               '<circle cx="500" cy="500" r="490" fill="rgba(63,208,238,.06)" stroke="rgba(10,125,99,.35)" '
               'stroke-width="6"/><g class="spin slow"><circle cx="500" cy="500" r="452" fill="none" stroke="#3fd0ee" '
               'stroke-width="5" stroke-dasharray="12 22"/></g>'
               + horse(500, 500, 700, "breath", "url(#lvInlay)") + '</g>')
    for u in (125, 325):
        out.append(f'<path class="flow" d="{_line(p(260, 130), p(u, 258))}" stroke="#3fd0ee" stroke-width="2.4" '
                   'stroke-linecap="round"/>')
    out.append(_rack(p, 50, 260, 150, 165, top, ["sw", "sw", "gap", "srv", "srv", "srv", "srv"]))
    out.append(_rack(p, 250, 260, 150, 165, top, ["sw", "gap", "srv", "nas", "tape"]))
    trunk = _line(p(125, 342, top + 14), p(325, 342, top + 14))
    out.append(f'<path d="{trunk}" stroke="#8c979e" stroke-width="7" stroke-linecap="round"/>'
               f'<path class="flow" d="{trunk}" stroke="#b6f6ff" stroke-width="2.4" stroke-linecap="round"/>')
    for k, (u, v, z, sz, label) in enumerate(VMS):
        beam = _line(p(u + sz / 2, v + sz / 2, top + 4), p(u + sz / 2, v + sz / 2, top + z))
        out.append(f'<path class="flow rev" d="{beam}" stroke="rgba(63,208,238,.7)" stroke-width="1.5"/>')
        out.append(_cube(p, u, v, top + z, sz, label, k))
    width = p(pw, pd)[0] + 80
    height = p(pw, 0, -ph)[1] + 60
    return _svg(f'<svg class="scene scene-volume" viewBox="0 0 {_n(width)} {_n(height)}" aria-hidden="true" '
                'focusable="false">' + "".join(out) + "</svg>")


# --- «Степь и небо»: dawn over the mountains, yurts on the steppe, feather grass, the tulpar in the sky -------------

def _ridge(w: float, base: float, scale: float, seed: int, floor: float) -> tuple[str, str, list[tuple[float, float]]]:
    rnd = random.Random(seed)  # noqa: S311  # nosec B311 -- the same mountains every time, not a secret
    pts, x, peaks = [(0.0, floor), (0.0, base)], 0.0, []
    while x < w:
        x += rnd.randint(60, 130)
        h = rnd.randint(60, 170) * scale
        pts.append((x - rnd.randint(25, 45), base - h * .55))
        pts.append((x, base - h))
        peaks.append((x, base - h, h))
    pts += [(w + 40, base), (w + 40, floor)]
    ridge = "M" + _pts(pts) + " Z"
    snow = "".join(f'<path class="snow" d="M{_n(px - h * .22)} {_n(py + h * .24)} L{_n(px)} {_n(py)} '
                   f'L{_n(px + h * .2)} {_n(py + h * .22)} L{_n(px + h * .08)} {_n(py + h * .17)} '
                   f'L{_n(px - h * .02)} {_n(py + h * .26)} L{_n(px - h * .1)} {_n(py + h * .18)} Z"/>'
                   for px, py, h in peaks if h > 100 * scale)
    return ridge, snow, pts


def _ridge_y(pts: list[tuple[float, float]], x: float) -> float:
    for (x0, y0), (x1, y1) in zip(pts, pts[1:], strict=False):
        if x0 <= x <= x1 and x1 > x0:
            return y0 + (y1 - y0) * (x - x0) / (x1 - x0)
    return pts[-1][1]


CLOUD = ((0, 0, 60, 22), (40, -14, 46, 26), (86, -4, 52, 22), (126, 6, 40, 16), (-36, 8, 36, 14))


def _cloud(x: float, y: float, s: float) -> str:
    return "".join(f'<ellipse cx="{_n(x + dx * s)}" cy="{_n(y + dy * s)}" rx="{_n(rx * s)}" ry="{_n(ry * s)}"/>'
                   for dx, dy, rx, ry in CLOUD)


def _yurt(x: float, y: float, s: float) -> str:
    w, h, d = 70 * s, 26 * s, 30 * s
    smoke = "".join(f'<circle class="smoke m{k}" cx="{_n(x)}" cy="{_n(y - h - d * .95)}" r="{_n(4 * s)}" '
                    'fill="rgba(255,255,255,.75)"/>' for k in range(3))
    return (f'<ellipse cx="{_n(x)}" cy="{_n(y + 2 * s)}" rx="{_n(w * .62)}" ry="{_n(6 * s)}" '
            'fill="rgba(80,60,20,.25)"/>'
            f'<path d="M{_n(x - w / 2)} {_n(y)} V{_n(y - h)} H{_n(x + w / 2)} V{_n(y)} Z" fill="#f6efe2" '
            'stroke="#b99b6b"/>'
            f'<path d="M{_n(x - w / 2 - 3 * s)} {_n(y - h)} Q{_n(x)} {_n(y - h - d * 1.9)} {_n(x + w / 2 + 3 * s)} '
            f'{_n(y - h)} Z" fill="#efe4cf" stroke="#b99b6b"/>'
            f'<rect x="{_n(x - w / 2)}" y="{_n(y - h + 3 * s)}" width="{_n(w)}" height="{_n(5 * s)}" fill="#c2552d"/>'
            f'<rect x="{_n(x - 7 * s)}" y="{_n(y - 18 * s)}" width="{_n(14 * s)}" height="{_n(18 * s)}" '
            f'rx="{_n(2 * s)}" fill="#8a3b1f"/>' + smoke)


def _grass(x0: float, x1: float, y: float, n: int, seed: int) -> str:
    rnd = random.Random(seed)  # noqa: S311  # nosec B311 -- the same grass every time
    out = []
    for i in range(n):
        x = x0 + (x1 - x0) * i / n + rnd.uniform(-6, 6)
        h, bend = rnd.uniform(38, 92), rnd.uniform(-18, 18)
        out.append(f'<g class="sway w{i % 8}"><path d="M{_n(x)} {_n(y)} Q{_n(x + bend * .3)} {_n(y - h * .55)} '
                   f'{_n(x + bend)} {_n(y - h)}" fill="none" stroke="#8a6a32" stroke-width="1.4" '
                   'stroke-linecap="round"/>'
                   f'<path d="M{_n(x + bend)} {_n(y - h)} q{_n(-4 + bend * .1)} -10 {_n(bend * .2 - 1)} -26" '
                   'fill="none" stroke="rgba(255,246,220,.9)" stroke-width="3.2" stroke-linecap="round"/></g>')
    return "".join(out)


STEPPE_DEFS = (
    '<defs>'
    + _lin("lsSky", (("0", "#0c2346"), (".32", "#24508a"), (".48", "#7c86a8"), (".6", "#e9a46b"), (".7", "#fbd59c")))
    + _rad("lsSun", (("0", "#fff3c4"), (".55", "#ffd27a"), ("1", "#f29e4c")))
    + _rad("lsGlow", (("0", "rgba(255,214,140,.75)"), ("1", "rgba(255,214,140,0)")))
    + _lin("lsMtn", (("0", "#6d7fa0"), ("1", "#8e8fa6")))
    + _lin("lsH1", (("0", "#b7a26c"), ("1", "#9c8a58")))
    + _lin("lsH2", (("0", "#d6b56f"), ("1", "#b48f4c")))
    + _lin("lsNear", (("0", "#d9b46a"), ("1", "#7a5a2a")))
    + _lin("lsHorse", (("0", "#fff6dc"), ("1", "#f6d58e")), x2="1")
    + _lin("lsTrail", (("0", "rgba(255,246,220,.75)"), ("1", "rgba(255,246,220,0)")), x1="1", x2="0", y2="0")
    + '</defs>')
BIRDS = ((500, 330, 1.2), (540, 318, .9), (470, 344, .8))
HILLS = (
    '<path d="M0 700 C180 668 330 690 520 676 S860 650 1040 672 S1300 690 1440 670 V900 H0 Z" fill="url(#lsH1)"/>',
    '<path d="M0 748 C220 724 420 760 640 742 S1040 716 1240 738 S1400 746 1440 740 V900 H0 Z" fill="url(#lsH2)"/>',
    '<path d="M0 800 C260 780 520 812 760 796 S1180 776 1440 792 V900 H0 Z" fill="url(#lsNear)"/>')


def login_steppe() -> Markup:
    rnd = random.Random(11)  # noqa: S311  # nosec B311 -- the same stars every time
    stars = "".join(f'<circle class="twinkle t{i % 6}" cx="{rnd.randint(0, 1440)}" cy="{rnd.randint(10, 260)}" '
                    f'r="{rnd.uniform(.6, 1.6):.1f}"/>' for i in range(70))
    far, far_snow, far_pts = _ridge(1480, 640, 1.15, 5, 800)
    mid, _, _ = _ridge(1480, 676, .62, 9, 800)
    sun_x = 700
    sun_y = min(_ridge_y(far_pts, sun_x + dx) for dx in (-40, 0, 40)) + 6
    tx, ty = sun_x - 180, sun_y - 200
    birds = "".join(f'<g class="drift b{k}"><path d="M{x} {y} q{4 * s} {-5 * s} {8 * s} 0 q{4 * s} {-5 * s} {8 * s} 0" '
                    'fill="none" stroke="#3b3f52" stroke-width="1.4" stroke-linecap="round"/></g>'
                    for k, (x, y, s) in enumerate(BIRDS))
    return _svg(
        '<svg class="scene scene-steppe" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMax slice" '
        'aria-hidden="true" focusable="false">' + STEPPE_DEFS
        + '<rect width="1440" height="900" fill="url(#lsSky)"/>'
        f'<g class="stars">{stars}</g>'
        f'<g class="sunrise"><circle cx="{sun_x}" cy="{_n(sun_y)}" r="210" fill="url(#lsGlow)"/>'
        f'<circle cx="{sun_x}" cy="{_n(sun_y)}" r="62" fill="url(#lsSun)"/></g>'
        f'<g class="drift c0 clouds">{_cloud(300, 300, 1.2)}</g><g class="drift c1 clouds">{_cloud(700, 210, .9)}</g>'
        f'<g class="drift c2 clouds">{_cloud(100, 420, .8)}</g>{birds}'
        f'<g class="glide"><g transform="translate({_n(tx)} {_n(ty)})"><path d="M-225 24 Q-135 3 -45 9" fill="none" '
        f'stroke="url(#lsTrail)" stroke-width="9" stroke-linecap="round"/>{horse(0, 0, 150, "", "url(#lsHorse)")}'
        '</g></g>'
        f'<path d="{far}" fill="url(#lsMtn)"/>{far_snow}<path d="{mid}" fill="#8d8a8f" opacity=".65"/>'
        + HILLS[0] + _yurt(330, 694, 1.0) + _yurt(410, 700, .7) + HILLS[1] + HILLS[2]
        + _grass(0, 1440, 900, 120, 4) + '</svg>')


def login_scene(theme: str) -> Markup:
    """The scene of the sign-in page: the person's look, or both of «как в системе» (the stylesheet shows one)."""
    looks = ("lines", "volume") if theme not in LOOKS else (theme,)
    made = {"lines": logo_trace, "volume": login_volume, "steppe": login_steppe}
    return Markup("").join(made[look]() for look in looks)


# --- the overview: the clusters of the site and their nodes -------------------------------------------------------

def node_state(n: dict, warn_cpu: float = 90.0, warn_mem: float = 90.0) -> str:
    """ok, warn, crit or off of a node of the monitoring snapshot."""
    st = n.get("status")
    if st == "offline":
        return "crit"
    if st != "online":
        return "off"
    if float(n.get("cpu_pct") or 0) >= warn_cpu or float(n.get("mem_pct") or 0) >= warn_mem:
        return "warn"
    return "ok"


NOT_ONLINE = {"offline": "не в сети"}


def _sparkle(x: float, y: float, r: float) -> str:
    k, o = r * .28, r * 1.9
    return (f'<path class="nd-star" d="M{_n(x)} {_n(y - o)} Q{_n(x + k)} {_n(y - k)} {_n(x + o)} {_n(y)} '
            f'Q{_n(x + k)} {_n(y + k)} {_n(x)} {_n(y + o)} Q{_n(x - k)} {_n(y + k)} {_n(x - o)} {_n(y)} '
            f'Q{_n(x - k)} {_n(y - k)} {_n(x)} {_n(y - o)} Z"/>')


def _node(x: float, y: float, n: dict, state: str, controller: bool, named: bool = True) -> str:
    name = str(n.get("name") or "?")
    if n.get("status") == "online":
        cpu, mem = f'{float(n.get("cpu_pct") or 0):.0f}', f'{float(n.get("mem_pct") or 0):.0f}'
        tip = i18n.t(f"{name}: процессоры {cpu} %, память {mem} %")
    else:
        tip = f'{name}: {i18n.t(NOT_ONLINE.get(n.get("status"), "неизвестно"))}'
    at = f'cx="{_n(x)}" cy="{_n(y)}"'
    return (f'<a class="nd {state}" href="/monitoring/nodes/{escape(quote(name, safe=""))}">'
            f'<title>{escape(tip)}</title><circle class="nd-halo" {at} r="22"/>'
            # lines: a ring with a light inside; volume: a puck; steppe: a star
            f'<g class="v-lines"><circle class="nd-ring" {at} r="15"/><circle class="nd-core" {at} r="5"/></g>'
            f'<g class="v-volume"><ellipse class="pk-shadow" cx="{_n(x)}" cy="{_n(y + 16)}" rx="26" ry="9"/>'
            f'<path class="pk-side" d="M{_n(x - 20)} {_n(y)} V{_n(y + 9)} A20 10 0 0 0 {_n(x + 20)} {_n(y + 9)} '
            f'V{_n(y)} Z"/><ellipse class="pk-top" {at} rx="20" ry="10"/><ellipse class="pk-ring" {at} rx="14" '
            'ry="7"/></g>'
            f'<g class="v-steppe">{_sparkle(x, y, 7)}<circle class="nd-core" {at} r="3.6"/></g>'
            + (f'<text class="nd-name" x="{_n(x)}" y="{_n(y + 42)}">{escape(name)}{" ★" if controller else ""}</text>'
               if named else "") + '</a>')


SCENE_BACK = (
    '<defs>' + _lin("csSky", (("0", "#0f2748"), (".55", "#28558f"), (".85", "#c9896a"), ("1", "#f3c88f"))) + '</defs>'
    '<g class="v-steppe sky"><rect class="sky-fill" width="1000" height="300" rx="14" fill="url(#csSky)"/>'
    + "".join(f'<circle class="twinkle t{i % 6}" cx="{(i * 137) % 1000}" cy="{12 + (i * 53) % 150}" '
              f'r="{.7 + (i % 3) * .35:.2f}"/>' for i in range(40))
    + '<path class="ridge" d="M0 300 V262 L60 236 L110 252 L170 214 L230 246 L300 222 L360 250 L430 206 L500 244 '
    'L570 226 L640 252 L700 212 L770 240 L840 220 L910 250 L960 232 L1000 246 V300 Z"/>'
    '<path class="steppe-strip" d="M0 300 V272 C200 262 380 278 560 270 S900 262 1000 272 V300 Z"/></g>'
    '<g class="v-volume"><ellipse class="plate" cx="500" cy="168" rx="480" ry="118"/></g>')


def cluster_scene(clusters: list[dict], controller: str | None = None, *, warn_cpu: float = 90.0,
                  warn_mem: float = 90.0) -> Markup:
    """The clusters side by side, each a ring of its nodes; a node links to its monitoring page.

    ``clusters``: [{"name", "quorate", "nodes": [snapshot nodes]}], the names as they are shown. One scene for all
    three looks: each look shows its own shapes and background (themes.css).
    """
    clusters = [c for c in clusters if c.get("nodes")]
    if not clusters:
        return Markup("")
    w, h = 1000.0, 300.0
    weights = [max(2, len(c["nodes"])) for c in clusters]
    total = sum(weights)
    out, x0 = [], 0.0
    for c, wt in zip(clusters, weights, strict=True):
        slot = w * wt / total
        cx, cy = x0 + slot / 2, 132.0
        nodes = c["nodes"]
        rx = min(slot / 2 - 70, 90 + 40 * len(nodes))
        ry = min(96.0, 50 + 12 * len(nodes))
        pts = [(cx + rx * math.cos(2 * math.pi * i / len(nodes) - math.pi / 2),
                cy + ry * math.sin(2 * math.pi * i / len(nodes) - math.pi / 2)) for i in range(len(nodes))]
        if len(nodes) == 1:
            pts = [(cx, cy)]
        if len(pts) > 1:
            out.append(f'<ellipse class="orbit" cx="{_n(cx)}" cy="{_n(cy)}" rx="{_n(rx + 26)}" ry="{_n(ry + 18)}"/>'
                       f'<path class="links flow" d="M{_pts(pts)} Z"/>')
        quorum = c.get("quorate")
        label = i18n.t("кворум есть") if quorum else (i18n.t("нет кворума") if quorum is False else "")
        out.append(f'<text class="cl-name" x="{_n(cx)}" y="{_n(cy - 2)}">{escape(c.get("name") or "")}</text>')
        if label:
            out.append(f'<text class="cl-sub {"ok" if quorum else "crit"}" x="{_n(cx)}" y="{_n(cy + 20)}">'
                       f'{escape(label)}</text>')
        named = len(nodes) <= 16              # more nodes: the names would overlap — each still says it on hover
        for (x, y), n in zip(pts, nodes, strict=True):
            out.append(_node(x, y, n, node_state(n, warn_cpu, warn_mem), n.get("name") == controller, named))
        x0 += slot
    return _svg(f'<svg class="cluster-scene" viewBox="0 0 {int(w)} {int(h)}" role="img" '
                f'aria-label="{escape(i18n.t("Кластеры площадки и их узлы"))}">{SCENE_BACK}{"".join(out)}</svg>')


# --- the gauges of the resources ----------------------------------------------------------------------------------

ORNAMENT = "".join(f'<path class="orn" d="M60 3 l3 4 l-3 4 l-3 -4 z" transform="rotate({k * 15} 60 60)"/>'
                   for k in range(24))
TUBE = ('<path class="tb-edge" d="M36 22 V118 A24 9 0 0 0 84 118 V22"/>'
        '<ellipse class="tb-rim" cx="60" cy="22" rx="24" ry="9"/>'
        '<rect class="tb-shine" x="41" y="30" width="5" height="84" rx="2.5"/>')


def gauges(items: list[tuple[str, float | None, str]]) -> Markup:
    """Gauges of the resources: [(label, percent or None, the value as said)]. A ring in «Линии» and «Степь»
    (with an ornament), a glass tube with liquid in «Объём»."""
    out = []
    for label, pct, said in items:
        label, said = i18n.t(label), i18n.t(said)
        known = pct is not None
        v = max(0.0, min(float(pct or 0), 100.0))
        level = ("crit" if v >= 90 else "warn" if v >= 75 else "ok") if known else "nodata"
        value = f"{v:.0f}%" if known else "—"
        top = f"{118 - 96 * v / 100:.1f}"
        arc = (f'<circle class="g-arc" cx="60" cy="60" r="44" pathLength="100" stroke-dasharray="{v:.1f} 100" '
               'transform="rotate(-90 60 60)"/>') if known else ""
        liquid = (f'<g class="tb-liquid"><path d="M36 {top} V118 A24 9 0 0 0 84 118 V{top} Z"/>'
                  f'<ellipse class="tb-surface" cx="60" cy="{top}" rx="24" ry="9"/></g>') if known and v > 0 else ""
        out.append(
            f'<div class="gauge {level}"><svg viewBox="0 0 120 150" role="img" '
            f'aria-label="{escape(label)}: {escape(said)}">'
            f'<g class="v-ring"><g class="v-steppe orn-ring">{ORNAMENT}</g>'
            f'<circle class="g-track" cx="60" cy="60" r="44"/>{arc}<text class="g-val" x="60" y="67">{value}</text></g>'
            '<g class="v-volume"><ellipse class="tb-shadow" cx="60" cy="128" rx="40" ry="9"/>'
            f'<path class="tb-glass" d="M36 22 V118 A24 9 0 0 0 84 118 V22 Z"/>{liquid}{TUBE}'
            f'<text class="g-val" x="60" y="14">{value}</text></g></svg>'
            f'<div class="g-label">{escape(label)}<br><span class="g-said">{escape(said)}</span></div></div>')
    return _svg('<div class="gauges">' + "".join(out) + "</div>")


# --- «Лицензирование»: the seal of the state, the sockets, the terms of the keys -----------------------------------

SEAL_WORDS = {"licensed": "действует", "trial": "пробный период", "over": "сверх лицензий", "grace": "льготный срок",
              "free": "бесплатная редакция", "readonly": "только чтение", "unknown": "не прочитано"}
SEAL_STATE = {"licensed": "ok", "trial": "warn", "over": "warn", "grace": "crit", "free": "muted", "readonly": "crit",
              "unknown": "crit"}
SEAL_TICKS = "".join(f'<line x1="100" y1="8" x2="100" y2="{16 if i % 5 else 22}" transform="rotate({i * 6} 100 100)"/>'
                     for i in range(60))
SEAL_HORNS = "".join(f'<path d="M100 9 c5 0 7 5 3 8 c-2 1 -4 0 -3 -2 M100 9 c-5 0 -7 5 -3 8 c2 1 4 0 3 -2" '
                     f'transform="rotate({k * 24} 100 100)"/>' for k in range(15))


def licence_seal(mode: str) -> Markup:
    """The seal of the licence's state: a ring turning slowly, the tulpar inside, the state's word along the rim.
    «Линии» — a ring of ticks; «Объём» — a medallion of metal; «Степь» — a ring of ram's horns (қошқар мүйіз)."""
    state = SEAL_STATE.get(mode, "muted")
    word = i18n.t(SEAL_WORDS.get(mode, "не прочитано"))
    return _svg(
        f'<svg class="seal {state}" viewBox="0 0 200 200" role="img" aria-label="{escape(word)}">'
        '<defs><path id="sealArc" d="M28 100 A72 72 0 0 0 172 100"/>'
        + _rad("sealMetal", (("0", "#ffffff"), (".7", "#e3e9ec"), ("1", "#b9c4ca"))) + '</defs>'
        f'<g class="v-lines"><g class="seal-turn seal-ticks">{SEAL_TICKS}</g>'
        '<circle class="seal-dash seal-turn back" cx="100" cy="100" r="60"/></g>'
        '<g class="v-volume"><circle class="seal-shadow" cx="100" cy="108" r="88"/>'
        '<circle class="seal-rim" cx="100" cy="100" r="88" fill="url(#sealMetal)"/>'
        '<circle class="seal-groove" cx="100" cy="100" r="80"/></g>'
        f'<g class="v-steppe"><g class="seal-turn seal-horns">{SEAL_HORNS}</g>'
        '<circle class="seal-band" cx="100" cy="100" r="80"/></g>'
        '<circle class="seal-core" cx="100" cy="100" r="54"/>'
        + horse(100, 98, 70, "seal-horse")
        + f'<text class="seal-word"><textPath href="#sealArc" startOffset="50%">{escape(word.upper())}</textPath>'
        '</text></svg>')


def socket_meter(used: int, licensed: int) -> Markup:
    """The sockets as chips: lit — in use and covered (``licensed``: what the present mode covers); red — in use and
    not covered; outlined — covered and free. More than 48: a bar of the same three parts."""
    used, licensed = max(0, int(used)), max(0, int(licensed))
    n = max(used, licensed)
    if n == 0:
        return Markup("")
    covered = min(used, licensed)
    label = escape(i18n.t(f"сокетов используется {used}, покрыто {covered}"))
    if n > 48:
        w = 480.0
        a, b = w * covered / n, w * max(0, used - licensed) / n
        return _svg(f'<svg class="sockets bar" viewBox="0 0 484 24" role="img" aria-label="{label}">'
                    '<rect class="sk-track" x="2" y="4" width="480" height="16" rx="8"/>'
                    f'<rect class="sk-on" x="2" y="4" width="{_n(a)}" height="16" rx="8"/>'
                    + (f'<rect class="sk-over" x="{_n(2 + a)}" y="4" width="{_n(b)}" height="16" rx="8"/>' if b else "")
                    + '</svg>')
    rows = (n + 15) // 16
    chips = []
    for i in range(n):
        kind = "on" if i < covered else ("over" if i < used else "spare")
        x, y = 4 + (i % 16) * 30, 4 + (i // 16) * 30
        chips.append(f'<g class="sk {kind} k{i % 16}"><rect x="{x}" y="{y}" width="24" height="24" rx="4"/>'
                     f'<rect class="pin" x="{x + 6}" y="{y + 6}" width="12" height="12" rx="2"/></g>')
    return _svg(f'<svg class="sockets" viewBox="0 0 484 {rows * 30 + 4}" role="img" aria-label="{label}">'
                + "".join(chips) + '</svg>')


TERM_STATE = {"действует": "ok", "ещё не начался": "muted", "истёк": "off", "отозвана": "crit"}


def _months(a: date, b: date) -> list[date]:
    out, d = [], date(a.year, a.month, 1)
    while d <= b:
        out.append(d)
        d = date(d.year + d.month // 12, d.month % 12 + 1, 1)
    return out


def key_terms(licences: list[dict], today: date) -> Markup:
    """The terms of the keys on a line of months: a bar for each key from its start to its end (the day before its
    revocation), today a dashed line. Up to 12 keys, the latest ending first."""
    rows = []
    for x in licences:
        try:
            nb, end = date.fromisoformat(x["not_before"]), date.fromisoformat(x.get("end") or x["not_after"])
        except (KeyError, TypeError, ValueError):
            continue
        rows.append((nb, end, x))
    if not rows:
        return Markup("")
    rows = sorted(rows, key=lambda r: (r[1], str(r[2].get("id"))), reverse=True)[:12]
    lo = min(min(r[0] for r in rows), today) - timedelta(days=15)
    hi = max(max(r[1] for r in rows), today) + timedelta(days=15)
    hi = min(hi, lo + timedelta(days=366 * 5))
    x0, x1, top, rh = 200.0, 900.0, 40.0, 40.0
    span = max(1, (hi - lo).days)

    def px(d: date) -> float:
        return x0 + (x1 - x0) * min(max((d - lo).days, 0), span) / span
    months = _months(lo, hi)
    every = 1 if len(months) <= 18 else (3 if len(months) <= 40 else 12)
    grid = "".join(f'<line class="tm-grid" x1="{_n(px(m))}" y1="{top - 8}" x2="{_n(px(m))}" '
                   f'y2="{_n(top + rh * len(rows))}"/>'
                   + (f'<text class="tm-month" x="{_n(px(m) + 4)}" y="{top - 14}">{m:%m.%y}</text>'
                      if (m.month - 1) % every == 0 and px(m) < x1 - 30 else "")
                   for m in months if m >= lo)
    bars = []
    for k, (nb, end, x) in enumerate(rows):
        y = top + k * rh
        a, b = px(nb), px(end + timedelta(days=1))
        state = TERM_STATE.get(x.get("state"), "muted")
        n = x.get("sockets", "")
        sockets = i18n.t(f"{n} сок.")
        who = f'{str(x.get("customer") or "")[:22]} · {sockets}'
        bars.append(f'<text class="tm-id" x="8" y="{_n(y + 17)}">{escape(str(x.get("id", "")))}</text>'
                    f'<text class="tm-who" x="8" y="{_n(y + 31)}">{escape(who)}</text>'
                    f'<rect class="tm-bar {state} r{min(k, 5)}" x="{_n(a)}" y="{_n(y + 8)}" '
                    f'width="{_n(max(b - a, 3))}" height="22" rx="6"/>'
                    # the date after the bar's end, or inside it where the line of months ends
                    + (f'<text class="tm-end" x="{_n(b + 8)}" y="{_n(y + 24)}">{end:%d.%m.%Y}</text>' if b + 86 <= 920
                       else f'<text class="tm-end in" x="{_n(b - 8)}" y="{_n(y + 24)}">{end:%d.%m.%Y}</text>'))
    t = px(today)
    height = top + rh * len(rows) + 26
    aria = escape(i18n.t("Сроки ключей лицензии"))
    return _svg(f'<svg class="terms" viewBox="0 0 920 {_n(height)}" role="img" aria-label="{aria}">{grid}'
                + "".join(bars)
                + f'<line class="tm-today" x1="{_n(t)}" y1="{top - 8}" x2="{_n(t)}" y2="{_n(height - 16)}"/>'
                f'<text class="tm-today-t" x="{_n(t + 6)}" y="{_n(height - 4)}">{escape(i18n.t("сегодня"))}</text>'
                '</svg>')


def node_sockets(n: int, unknown: bool = False) -> Markup:
    """The sockets of one node, as chips (up to 16); a node not yet read is counted as one, drawn faint."""
    n = max(1, min(int(n), 16))
    w = 4 + n * 22
    chips = "".join(f'<g class="sk on k{i}"><rect x="{2 + i * 22}" y="2" width="18" height="18" rx="3"/>'
                    f'<rect class="pin" x="{7 + i * 22}" y="7" width="8" height="8" rx="1.5"/></g>' for i in range(n))
    cls = "node-sockets unknown" if unknown else "node-sockets"
    return _svg(f'<svg class="{cls}" viewBox="0 0 {w} 22" width="{w}" height="22" aria-hidden="true">{chips}</svg>')


# --- «Оборудование → узел»: the server's chassis from its hardware report -----------------------------------------

def _speed(mbps: int | None) -> str:
    if not mbps:
        return ""
    return f"{mbps // 1000}G" if mbps >= 1000 and mbps % 1000 == 0 else (f"{mbps / 1000:.1f}G" if mbps >= 1000
                                                                          else f"{mbps}M")


def _size(b: int) -> str:
    for unit, k in (("T", 1e12), ("G", 1e9)):
        if b >= k:
            v = b / k
            return f"{v:.1f}{unit}".replace(".0", "") if v < 10 else f"{v:.0f}{unit}"
    return ""


def _disk_kind(d: dict) -> str:
    name, tran = str(d.get("name") or ""), str(d.get("transport") or "")
    if name.startswith("nvme") or tran == "nvme":
        return "nvme"
    return "hdd" if d.get("rotational") else ("ssd" if d.get("rotational") is False else "disk")


def chassis(name: str, hw: dict, state: str = "ok") -> Markup:
    """The node's server as its report says it: in front the power and state lights, the name plate and a bay for each
    disk; behind a port for each network card with its link and speed, the FC ports; inside the processor sockets
    and the memory modules. Nothing the report does not say is drawn (no power supplies, no empty bays)."""
    disks = [d for d in hw.get("disks") or [] if not d.get("multipath_member")]
    nics = [n for n in hw.get("nics") or [] if not n.get("vf")]
    fc = hw.get("fc") or []
    cpu, mem = hw.get("cpu") or {}, hw.get("memory") or {}
    t = {"front": i18n.t("Спереди"), "rear": i18n.t("Сзади"), "inside": i18n.t("Внутри")}
    # the front: ears with lights, the plate, the bays (two rows of 12; more — said in a word)
    bays = []
    for k, d in enumerate(disks[:24]):
        x, y = 300 + (k % 12) * 49, 22 + (k // 12) * 50
        kind = _disk_kind(d)
        dn, model = str(d.get("name")), str(d.get("model") or "")
        bays.append(f'<g class="ch-bay {kind}"><title>{escape(dn)} · {escape(model)}</title>'
                    f'<rect x="{x}" y="{y}" width="44" height="44" rx="4"/>'
                    f'<rect class="ch-grip" x="{x + 5}" y="{y + 30}" width="26" height="8" rx="2"/>'
                    f'<circle class="led g f{k % 6}" cx="{x + 37}" cy="{y + 34}" r="2.4"/>'
                    f'<text class="ch-t" x="{x + 5}" y="{y + 14}">{escape(dn[:5])}</text>'
                    f'<text class="ch-t b" x="{x + 5}" y="{y + 26}">{escape(_size(d.get("size_bytes") or 0))}</text>'
                    '</g>')
    more = len(disks) - 24
    if more > 0:
        said = i18n.t(f"ещё дисков: {more}")
        bays.append(f'<text class="ch-t" x="922" y="130" text-anchor="end">{escape(said)}</text>')
    if not disks:
        bays.append(f'<text class="ch-t b" x="300" y="70">{escape(i18n.t("дисков в отчёте нет"))}</text>')
    led = {"ok": "g breath", "warn": "a f2", "crit": "r", "off": "off"}.get(state, "off")
    front = (f'<svg class="chassis-v front" viewBox="0 0 960 140" role="img" aria-label="{escape(t["front"])}">'
             '<rect class="ch-body" x="8" y="8" width="944" height="124" rx="9"/>'
             '<rect class="ch-ear" x="8" y="8" width="52" height="124" rx="9"/>'
             '<rect class="ch-ear" x="900" y="8" width="52" height="124" rx="9"/>'
             f'<circle class="led {led}" cx="34" cy="38" r="6"/><circle class="led g f4" cx="34" cy="62" r="3.5"/>'
             '<circle class="ch-screw" cx="34" cy="112" r="5"/><circle class="ch-screw" cx="926" cy="112" r="5"/>'
             '<circle class="ch-screw" cx="926" cy="30" r="5"/>'
             '<rect class="ch-plate" x="76" y="26" width="206" height="54" rx="6"/>'
             f'<text class="ch-name" x="90" y="52">{escape(name[:16])}</text>'
             f'<text class="ch-t" x="90" y="70">{escape(str(cpu.get("vendor") or "Tulpar VE")[:28])}</text>'
             '<g class="ch-vent">' + "".join(f'<rect x="{84 + k * 13}" y="96" width="7" height="22" rx="3"/>'
                                            for k in range(15)) + '</g>'
             + "".join(bays) + '</svg>')
    # behind: the network ports (SFP from 10G, RJ45 below), the FC ports
    ports = []
    for k, n in enumerate(nics[:24]):
        x, y = 70 + (k % 16) * 52, 30 + (k // 16) * 56
        sfp = (n.get("speed_mbps") or n.get("max_speed_mbps") or 0) >= 10000
        link = "on" if n.get("link") else ("off" if n.get("link") is False else "unknown")
        ports.append(f'<g class="ch-port {"sfp" if sfp else "rj45"} {link}"><title>{escape(str(n.get("name")))}'
                     f'{" · " + escape(str(n.get("driver"))) if n.get("driver") else ""}</title>'
                     f'<rect x="{x}" y="{y}" width="44" height="30" rx="3"/>'
                     f'<rect class="ch-jack" x="{x + 8}" y="{y + 7}" width="28" height="{14 if sfp else 17}" rx="2"/>'
                     f'<circle class="ch-link" cx="{x + 6}" cy="{y + 5}" r="2.4"/>'
                     f'<text class="ch-t" x="{x + 22}" y="{y + 42}" text-anchor="middle">'
                     f'{escape(str(n.get("name"))[:8])}</text>'
                     f'<text class="ch-t b" x="{x + 22}" y="{y - 4}" text-anchor="middle">'
                     f'{escape(_speed(n.get("speed_mbps")))}</text></g>')
    for k, p in enumerate(fc[:8]):
        x = 70 + (min(len(nics), 16) + k) * 52 + 20
        if x > 880:
            break
        on = "on" if p.get("online") else "off"
        ports.append(f'<g class="ch-port fc {on}"><title>FC {escape(str(p.get("host") or ""))}</title>'
                     f'<rect x="{x}" y="30" width="40" height="30" rx="3"/>'
                     f'<rect class="ch-jack" x="{x + 8}" y="38" width="24" height="12" rx="2"/>'
                     f'<circle class="ch-link" cx="{x + 6}" cy="35" r="2.4"/>'
                     f'<text class="ch-t" x="{x + 20}" y="72" text-anchor="middle">FC</text></g>')
    if not nics and not fc:
        ports.append(f'<text class="ch-t b" x="70" y="60">{escape(i18n.t("сетевых карт в отчёте нет"))}</text>')
    rows = 1 + (min(len(nics), 24) - 1) // 16 if nics else 1
    rh = 44 + rows * 56
    rear = (f'<svg class="chassis-v rear" viewBox="0 0 960 {rh}" role="img" aria-label="{escape(t["rear"])}">'
            f'<rect class="ch-body" x="8" y="8" width="944" height="{rh - 16}" rx="9"/>'
            + "".join(ports) + '</svg>')
    # inside: the sockets with their heat sinks, the memory modules beside each
    n_sock = max(1, min(int(cpu.get("sockets") or 1), 8))
    dimms = int(mem.get("dimms") or 0)
    per = -(-dimms // n_sock) if dimms else 0
    socks = []
    span = 900 / n_sock
    for s in range(n_sock):
        cx = 30 + span * s + span / 2
        fins = "".join(f'<rect class="ch-fin" x="{_n(cx - 54 + k * 9)}" y="44" width="5" height="96" rx="1.5"/>'
                       for k in range(12))
        mods = "".join(f'<rect class="ch-dimm" x="{_n(cx + 70 + k * 11)}" y="30" width="6" height="124" rx="1.5"/>'
                       for k in range(min(per, max(0, dimms - s * per), 8)))
        socks.append(f'<g class="ch-cpu"><rect class="ch-socket" x="{_n(cx - 62)}" y="36" width="124" height="112" '
                     f'rx="6"/>{fins}<text class="ch-t b" x="{_n(cx)}" y="168" text-anchor="middle">CPU {s + 1}</text>'
                     f'</g>{mods}')
    model = str(cpu.get("model") or "")
    cores, threads = cpu.get("cores") or "—", cpu.get("threads") or "—"
    said = i18n.t(f"сокетов {n_sock}, ядер {cores}, потоков {threads}")
    memory = (i18n.t(f"модулей памяти {dimms}") if dimms else i18n.t("число модулей памяти не в отчёте"))
    inside = (f'<svg class="chassis-v inside" viewBox="0 0 960 214" role="img" aria-label="{escape(t["inside"])}">'
              '<rect class="ch-board" x="8" y="8" width="944" height="198" rx="9"/>' + "".join(socks)
              + f'<text class="ch-t" x="24" y="196">{escape(model[:70])}</text>'
              f'<text class="ch-t" x="936" y="196" text-anchor="end">{escape(said)} · {escape(memory)}</text></svg>')
    return _svg(f'<div class="chassis"><div class="chassis-k">{escape(t["front"])}</div>{front}'
                f'<div class="chassis-k">{escape(t["rear"])}</div>{rear}'
                f'<div class="chassis-k">{escape(t["inside"])}</div>{inside}</div>')
