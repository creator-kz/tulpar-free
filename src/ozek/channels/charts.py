# SPDX-License-Identifier: BUSL-1.1
"""PNG line charts for e-mail and Telegram (Pillow; text in DejaVu Sans from ``fonts-dejavu-core``).

The chart is drawn at twice its size and scaled down: smooth lines without an anti-aliasing library. Times are local
(the controller's time zone). Up to :data:`MAX_SERIES` series; a gap in the data (more than five usual steps) breaks
the line instead of drawing a straight segment over the missing time.
"""
from __future__ import annotations

import io
import math
import time
from collections.abc import Iterable, Sequence
from typing import Any

from .. import i18n

FONT_DIRS = ("/usr/share/fonts/truetype/dejavu",)
MAX_SERIES = 6
PALETTE = ("#2563eb", "#dc2626", "#16a34a", "#d97706", "#7c3aed", "#0891b2")
THRESHOLD_COLOR = "#b91c1c"
GRID = "#e5e7eb"
AXIS = "#6b7280"
TEXT = "#111827"
SCALE = 2
TICK_STEPS = (60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800)
_BIN = (("ТиБ", 1024 ** 4), ("ГиБ", 1024 ** 3), ("МиБ", 1024 ** 2), ("КиБ", 1024), ("Б", 1))


class ChartError(RuntimeError):
    pass


def _pil() -> Any:
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError as exc:     # python3-pil is a dependency of the package; a stripped system reports it
        raise ChartError("графики недоступны: нет модуля PIL (пакет python3-pil)") from exc
    return Image, ImageDraw, ImageFont


def _font(size: int, bold: bool = False) -> Any:
    _image, _draw, image_font = _pil()
    name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
    for d in FONT_DIRS:
        try:
            return image_font.truetype(f"{d}/{name}", size)
        except OSError:
            continue
    raise ChartError("графики недоступны: нет шрифта DejaVu Sans (пакет fonts-dejavu-core)")


def available() -> str | None:
    """None when charts can be drawn, else why not (shown on the «Уведомления» page)."""
    try:
        _pil()
        _font(12)
    except ChartError as exc:
        return str(exc)
    return None


def _mark(num: str) -> str:
    """A number written in the current language: the decimal comma in Russian and Kazakh («1,5»), a point in English."""
    return num if i18n.current() == "en" else num.replace(".", ",")


def fmt_value(v: float, unit: str = "") -> str:
    """A value with its unit, short: 93,4 %, 1,5 ГиБ, 12 мс, 3,2 тыс. (93.4 %, 1.5 GiB in English)."""
    if v is None or (isinstance(v, float) and not math.isfinite(v)):
        return "—"
    if unit == "%":
        return f"{v:.0f} %" if abs(v) >= 10 else f"{_mark(f'{v:.1f}')} %"
    if unit in ("bytes", "B"):
        for name, k in _BIN:
            if abs(v) >= k:
                num = f"{v / k:.1f}"
                return f"{_mark(num.removesuffix('.0'))} {i18n.unit(name)}"
        return f"{v:.0f} {i18n.unit('Б')}"
    if unit in ("B/s", "bytes/s"):
        return fmt_value(v, "bytes") + i18n.unit("/с")
    if unit == "s":
        if abs(v) < 1:
            return f"{v * 1000:.0f} {i18n.unit('мс')}"
        if abs(v) < 120:
            return f"{_mark(f'{v:.1f}')} {i18n.unit('с')}"
        if abs(v) < 7200:
            return f"{v / 60:.0f} {i18n.unit('мин')}"
        return f"{_mark(f'{v / 3600:.1f}')} {i18n.unit('ч')}"
    a = abs(v)
    for suffix, k in (("млрд", 1e9), ("млн", 1e6), ("тыс.", 1e3)):
        if a >= k:
            return f"{_mark(f'{v / k:.1f}')} {i18n.unit(suffix)}" + (f" {unit}" if unit else "")
    text = f"{v:.0f}" if a >= 100 else (f"{v:.1f}" if a >= 1 else f"{v:.3g}")
    return _mark(text) + (f" {unit}" if unit else "")


MAX_ABS = 1e18          # a value beyond (an exabyte) is a broken point, not a measurement: dropped
GRID_MAX = 60           # grid lines of an axis at most


def _nice(span: float) -> float:
    """A round step for about five grid lines over ``span``."""
    if span <= 0 or not math.isfinite(span):
        return 1.0
    raw = span / 5
    mag = 10 ** math.floor(math.log10(raw))
    for m in (1, 2, 2.5, 5, 10):
        if raw <= m * mag:
            return m * mag
    return 10 * mag


def _step(span: float, unit: str) -> float:
    """The grid step: round in the binary unit the values are shown in (256 ГиБ, not 274.9 ГБ)."""
    if unit in ("bytes", "B", "B/s", "bytes/s") and span > 0:
        k = next((k for _name, k in _BIN if span / 2 >= k), 1)
        return _nice(span / k) * k
    return _nice(span)


def _clean(points: Iterable[Sequence[float]]) -> list[tuple[float, float]]:
    out = []
    for p in points or []:
        try:
            t, v = float(p[0]), float(p[1])
        except (TypeError, ValueError, IndexError):
            continue
        if math.isfinite(t) and math.isfinite(v) and abs(v) <= MAX_ABS:
            out.append((t, v))
    out.sort()
    return out


def _segments(points: list[tuple[float, float]]) -> list[list[tuple[float, float]]]:
    if len(points) < 2:
        return [points] if points else []
    steps = sorted(b[0] - a[0] for a, b in zip(points, points[1:], strict=False) if b[0] > a[0])
    usual = steps[len(steps) // 2] if steps else 60.0
    segs, cur = [], [points[0]]
    for a, b in zip(points, points[1:], strict=False):
        if b[0] - a[0] > 5 * usual:
            segs.append(cur)
            cur = []
        cur.append(b)
    segs.append(cur)
    return segs


def line_chart(series: list[dict], *, title: str, start: float, end: float, unit: str = "",
               threshold: float | None = None, subtitle: str = "", width: int = 900, height: int = 380,
               marks: list[tuple[float, str]] | None = None) -> bytes:
    """``series``: [{"label": str, "points": [(ts, value), …]}] → PNG bytes; ``marks``: vertical lines
    [(ts, label)] (the start of an alert)."""
    image, image_draw, _ = _pil()
    s = SCALE
    w, h = width * s, height * s
    img = image.new("RGB", (w, h), "white")
    d = image_draw.Draw(img)
    f_title, f_text, f_small = _font(17 * s, bold=True), _font(13 * s), _font(12 * s)
    data = [{"label": str(x.get("label") or "")[:60], "points": _clean(x.get("points") or [])}
            for x in (series or [])[:MAX_SERIES]]
    data = [x for x in data if x["points"]]
    d.text((16 * s, 10 * s), str(title)[:110], fill=TEXT, font=f_title)
    if subtitle:
        d.text((16 * s, 34 * s), str(subtitle)[:140], fill=AXIS, font=f_small)
    legend_rows = (len(data) + 1) // 2 if len(data) > 1 else (1 if data and data[0]["label"] else 0)
    top, bottom = 58 * s, h - (34 + 20 * legend_rows) * s
    left, right = 86 * s, w - 20 * s
    if end <= start:
        end = start + 3600
    if not data:
        d.rectangle((left, top, right, bottom), outline=GRID, width=s)
        msg = "Нет данных за период"
        tw = d.textlength(msg, font=f_text)
        d.text(((left + right - tw) / 2, (top + bottom) / 2 - 8 * s), msg, fill=AXIS, font=f_text)
        return _png(img, width, height)
    values = [v for x in data for _, v in x["points"]]
    lo, hi = min(values), max(values)
    if threshold is not None and math.isfinite(threshold) and abs(threshold) <= MAX_ABS:
        lo, hi = min(lo, threshold), max(hi, threshold)
    lo = min(0.0, lo)
    if unit == "%" and hi <= 100:
        hi = 100.0
    if hi - lo < 1e-9:
        hi = lo + (abs(lo) or 1.0)
    step = _step(hi - lo, unit)
    lo, hi = math.floor(lo / step) * step, math.ceil(hi * 1.02 / step) * step

    def y_of(v: float) -> float:
        return bottom - (v - lo) / (hi - lo) * (bottom - top)

    def x_of(t: float) -> float:
        return left + (t - start) / (end - start) * (right - left)

    # horizontal grid and the value axis (a bounded loop: a step lost in the float precision never hangs it)
    for i in range(GRID_MAX):
        v = lo + i * step
        if v > hi + step / 2:
            break
        y = y_of(v)
        d.line((left, y, right, y), fill=GRID, width=s)
        label = fmt_value(v, unit)
        d.text((left - 8 * s - d.textlength(label, font=f_small), y - 7 * s), label, fill=AXIS, font=f_small)
    # time axis
    span = end - start
    tick = next((t for t in TICK_STEPS if span / t <= 7), TICK_STEPS[-1])
    t0 = math.ceil((start + _tz_offset(start)) / tick) * tick - _tz_offset(start)
    fmt = "%H:%M" if span <= 36 * 3600 else "%d.%m"
    for i in range(GRID_MAX):
        t = t0 + i * tick
        if t > end:
            break
        x = x_of(t)
        d.line((x, top, x, bottom), fill=GRID, width=s)
        label = time.strftime(fmt, time.localtime(t))
        d.text((x - d.textlength(label, font=f_small) / 2, bottom + 6 * s), label, fill=AXIS, font=f_small)
    d.rectangle((left, top, right, bottom), outline=AXIS, width=s)
    if threshold is not None and math.isfinite(threshold) and abs(threshold) <= MAX_ABS:
        y = y_of(threshold)
        x = left
        while x < right:
            d.line((x, y, min(x + 10 * s, right), y), fill=THRESHOLD_COLOR, width=2 * s)
            x += 16 * s
        label = f"порог {fmt_value(threshold, unit)}"
        d.text((right - d.textlength(label, font=f_small) - 4 * s, y - 17 * s), label, fill=THRESHOLD_COLOR,
               font=f_small)
    for ts, text in marks or []:
        if start < ts < end:
            x = x_of(ts)
            y = top
            while y < bottom:
                d.line((x, y, x, min(y + 8 * s, bottom)), fill=AXIS, width=s)
                y += 14 * s
            d.text((x + 4 * s, top + 2 * s), str(text)[:30], fill=AXIS, font=f_small)
    for i, x in enumerate(data):
        color = PALETTE[i % len(PALETTE)]
        for seg in _segments(x["points"]):
            pts = [(x_of(t), y_of(v)) for t, v in seg if start <= t <= end]
            if len(pts) == 1:
                px, py = pts[0]
                d.ellipse((px - 2 * s, py - 2 * s, px + 2 * s, py + 2 * s), fill=color)
            elif pts:
                d.line(pts, fill=color, width=2 * s, joint="curve")
    if len(data) > 1:
        y0 = h - (14 + 20 * legend_rows) * s
        for i, x in enumerate(data):
            col, row = i % 2, i // 2
            lx, ly = left + col * (right - left) // 2, y0 + row * 20 * s
            d.rectangle((lx, ly + 3 * s, lx + 12 * s, ly + 15 * s), fill=PALETTE[i % len(PALETTE)])
            last = x["points"][-1][1]
            d.text((lx + 18 * s, ly), f"{x['label'][:44]} — {fmt_value(last, unit)}", fill=TEXT, font=f_small)
    elif legend_rows:
        last = data[0]["points"][-1][1]
        label = f"{data[0]['label'][:60]} — сейчас {fmt_value(last, unit)}"
        d.text((left, h - 30 * s), label, fill=TEXT, font=f_small)
    return _png(img, width, height)


def _tz_offset(ts: float) -> float:
    return float(time.localtime(ts).tm_gmtoff or 0)


def _png(img: Any, width: int, height: int) -> bytes:
    image, _draw, _font_mod = _pil()
    out = img.resize((width, height), image.LANCZOS)
    buf = io.BytesIO()
    out.save(buf, format="PNG", optimize=True)
    return buf.getvalue()
