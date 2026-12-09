# SPDX-License-Identifier: BUSL-1.1
"""Server-side SVG charts (no JavaScript needed).

Pure functions returning SVG strings: every text is escaped, there are no scripts and no external
references, colours come only from CSS classes (``tk-s0``…``tk-s5`` series, ``tk-warn``/``tk-crit``
thresholds, ``tk-grid``, ``tk-axis``); :data:`CSS` holds a default stylesheet for standalone documents
(reports). Each chart has a ``<title>`` element and ``role="img"`` for accessibility.
"""
from __future__ import annotations

import html
import json
import math
import statistics
import time
from collections.abc import Iterable

from . import i18n

N_SERIES_CLASSES = 6

# the colours of the theme (ui.css, docs/STAGE18.md §4); today's light ones where no theme is (a report's own HTML)
CSS = """svg.tk-chart,svg.tk-spark,svg.tk-bars{font:11px system-ui,sans-serif;overflow:visible}
.tk-grid{stroke:var(--c-grid,#d0d7de);stroke-width:1}.tk-axis{fill:var(--c-axis,#57606a)}
.tk-empty{fill:var(--c-empty,#8c959f)}
.tk-line{fill:none;stroke-width:2;stroke-linejoin:round;stroke-linecap:round}
.tk-s0{stroke:var(--c0,#0969da)}.tk-s1{stroke:var(--c1,#8250df)}.tk-s2{stroke:var(--c2,#1a7f37)}
.tk-s3{stroke:var(--c3,#bc4c00)}.tk-s4{stroke:var(--c4,#bf3989)}.tk-s5{stroke:var(--c5,#0a7c86)}
.tk-dot.tk-s0,.tk-swatch.tk-s0,.tk-bar.tk-s0{fill:var(--c0,#0969da)}.tk-dot.tk-s1,.tk-swatch.tk-s1{fill:var(--c1,#8250df)}
.tk-dot.tk-s2,.tk-swatch.tk-s2{fill:var(--c2,#1a7f37)}.tk-dot.tk-s3,.tk-swatch.tk-s3{fill:var(--c3,#bc4c00)}
.tk-dot.tk-s4,.tk-swatch.tk-s4{fill:var(--c4,#bf3989)}.tk-dot.tk-s5,.tk-swatch.tk-s5{fill:var(--c5,#0a7c86)}
.tk-thr{stroke-width:1;stroke-dasharray:4 3}.tk-thr.tk-warn{stroke:var(--c-warn,#bf8700)}
.tk-thr.tk-crit{stroke:var(--c-crit,#cf222e)}
text.tk-warn{fill:var(--c-warn-text,#9a6700)}text.tk-crit{fill:var(--c-crit,#cf222e)}
.tk-track{fill:var(--c-track,#eaeef2)}.tk-bar{stroke:none}"""


def _e(s: object) -> str:
    """A text of a chart, escaped — a label made in Russian said in the reader's language (``i18n.t``)."""
    return html.escape(str(i18n.t(s)), quote=True)


def _n(v: float) -> str:
    """Compact coordinate."""
    return f"{v:.1f}".rstrip("0").rstrip(".") if not float(v).is_integer() else str(int(v))


def fmt_value(v: float | None, unit: str = "%") -> str:
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return "—"
    if unit == "%":  # never round 99.5 up to 100 (availability)
        return f"{v:.2f}".rstrip("0").rstrip(".") + "%"
    if unit in ("B", "B/s"):
        units = [i18n.unit(u) for u in ("Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ")]
        x = float(v)
        i = 0
        while abs(x) >= 1024 and i < len(units) - 1:
            x /= 1024
            i += 1
        out = f"{x:.0f} {units[i]}" if i == 0 or abs(x) >= 100 else f"{x:.1f} {units[i]}"
        return out + (i18n.unit("/с") if unit == "B/s" else "")
    if unit == "bit/s":
        units = [i18n.unit(u) for u in ("бит/с", "Кбит/с", "Мбит/с", "Гбит/с", "Тбит/с")]
        x, i = float(v), 0
        while abs(x) >= 1000 and i < len(units) - 1:
            x /= 1000
            i += 1
        return f"{x:.0f} {units[i]}" if i == 0 or abs(x) >= 100 else f"{x:.1f} {units[i]}"
    if unit == "s":
        x = float(v)
        if x != 0 and abs(x) < 1e-3:
            return f"{x * 1e6:.0f} {i18n.unit('мкс')}"
        if abs(x) < 1:
            return f"{x * 1e3:.1f}".rstrip("0").rstrip(".") + " " + i18n.unit("мс")
        if abs(x) < 120:
            return f"{x:.1f}".rstrip("0").rstrip(".") + " " + i18n.unit("с")
        if abs(x) < 7200:
            return f"{x / 60:.0f} {i18n.unit('мин')}"
        if abs(x) < 172800:
            return f"{x / 3600:.1f}".rstrip("0").rstrip(".") + " " + i18n.unit("ч")
        return f"{x / 86400:.0f} {i18n.unit('дн.')}"
    if unit == "ops":
        x = float(v)
        for div, suffix in ((1e6, "M/с"), (1e3, "K/с")):
            if abs(x) >= div:
                return f"{x / div:.1f}".rstrip("0").rstrip(".") + f" {i18n.unit(suffix)}"
        return (f"{x:.1f}".rstrip("0").rstrip(".") if not x.is_integer() else str(int(x))) + i18n.unit("/с")
    s = f"{v:.2f}".rstrip("0").rstrip(".") if not float(v).is_integer() else str(int(v))
    return f"{s} {unit}".strip()


def _nice_max(v: float) -> float:
    if v <= 0:
        return 1.0
    exp = 10 ** math.floor(math.log10(v))
    for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if v <= m * exp:
            return m * exp
    return 10 * exp


def time_label(ts: float, span: float) -> str:
    """HH:MM for ranges up to 2 days, DD.MM otherwise (local time)."""
    lt = time.localtime(ts)
    return time.strftime("%H:%M", lt) if span <= 2 * 86400 else time.strftime("%d.%m", lt)


def _thr_class(kind: str) -> str:
    return "tk-crit" if str(kind).lower() in ("crit", "critical", "tk-crit") else "tk-warn"


def _empty(cls: str, width: int, height: int, title: str) -> str:
    return (f'<svg class="{cls}" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" role="img" aria-label="{_e(title)}"><title>{_e(title)}</title>'
            f'<text class="tk-axis tk-empty" x="{_n(width / 2)}" y="{_n(height / 2 + 4)}" text-anchor="middle">'
            f'Нет данных</text></svg>')


def _segments(points: list[tuple[float, float]]) -> list[list[tuple[float, float]]]:
    """Split a series where the gap between samples is much larger than usual (missing data)."""
    if len(points) < 3:
        return [points] if points else []
    gaps = [b[0] - a[0] for a, b in zip(points, points[1:], strict=False)]
    limit = max(statistics.median(gaps) * 3, 1e-9)
    segs: list[list[tuple[float, float]]] = [[points[0]]]
    for prev, cur in zip(points, points[1:], strict=False):
        if cur[0] - prev[0] > limit:
            segs.append([])
        segs[-1].append(cur)
    return segs


def line(series: dict[str, list[tuple[int, float]]], *, width: int = 640, height: int = 180,
         y_max: float | None = None, unit: str = "%", thresholds: Iterable[tuple[float, str]] = (),
         title: str = "") -> str:
    """Time-series line chart. ``series``: name → [(ts, value)]; ``thresholds``: [(value, "warn"|"crit")]."""
    title = title or "График"
    clean = {str(k): sorted((int(t), float(v)) for t, v in (pts or []) if v is not None and not math.isnan(float(v)))
             for k, pts in (series or {}).items()}
    clean = {k: v for k, v in clean.items() if v}
    if not clean:
        return _empty("tk-chart", width, height, title)
    names = list(clean)
    legend_rows = 0
    if len(names) > 1:
        per_row = max(1, (width - 50) // 150)
        legend_rows = math.ceil(len(names) / per_row)
    total_h = height + legend_rows * 18
    left, right, top, bottom = 46, 12, 8, 22
    pw, ph = max(10, width - left - right), max(10, height - top - bottom)
    all_pts = [p for pts in clean.values() for p in pts]
    t0, t1 = min(p[0] for p in all_pts), max(p[0] for p in all_pts)
    vmax = max(p[1] for p in all_pts)
    vmin = min(0.0, min(p[1] for p in all_pts))
    thr = [(float(v), _thr_class(k)) for v, k in thresholds or ()]
    if y_max is None:
        y_top = 100.0 if unit == "%" and vmax <= 100 else _nice_max(vmax * 1.05 if vmax > 0 else 1.0)
    else:
        y_top = float(y_max) if float(y_max) > vmin else vmin + 1.0
    span = t1 - t0
    if span <= 0:  # one timestamp: centre it in a one-hour window
        t0, t1, span = t0 - 1800, t1 + 1800, 3600

    def x(t: float) -> float:
        return left + (t - t0) / span * pw

    def y(v: float) -> float:
        v = max(vmin, min(v, y_top))
        return top + ph - (v - vmin) / (y_top - vmin) * ph

    out = [f'<svg class="tk-chart" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {total_h}" '
           f'width="{width}" height="{total_h}" role="img" aria-label="{_e(title)}"><title>{_e(title)}</title>']
    # grid + y labels
    for i in range(5):
        v = vmin + (y_top - vmin) * i / 4
        yy = y(v)
        out.append(f'<line class="tk-grid" x1="{left}" y1="{_n(yy)}" x2="{left + pw}" y2="{_n(yy)}"/>')
        out.append(f'<text class="tk-axis" x="{left - 4}" y="{_n(yy + 3.5)}" text-anchor="end">'
                   f'{_e(fmt_value(v, unit))}</text>')
    # x labels
    n_lbl = max(2, min(6, pw // 110))
    for i in range(n_lbl):
        t = t0 + span * i / (n_lbl - 1)
        anchor = "start" if i == 0 else ("end" if i == n_lbl - 1 else "middle")
        out.append(f'<text class="tk-axis" x="{_n(x(t))}" y="{top + ph + 15}" text-anchor="{anchor}">'
                   f'{_e(time_label(t, t1 - t0 if t1 > t0 else 0))}</text>')
    # thresholds
    for v, cls in thr:
        if vmin <= v <= y_top:
            yy = y(v)
            out.append(f'<line class="tk-thr {cls}" x1="{left}" y1="{_n(yy)}" x2="{left + pw}" y2="{_n(yy)}"/>')
            out.append(f'<text class="tk-axis {cls}" x="{left + pw - 2}" y="{_n(yy - 3)}" text-anchor="end">'
                       f'{_e(fmt_value(v, unit))}</text>')
    # series
    for i, name in enumerate(names):
        cls = f"tk-s{i % N_SERIES_CLASSES}"
        last = clean[name][-1]
        out.append(f'<g><title>{_e(name)}: {_e(fmt_value(last[1], unit))}</title>')
        for seg in _segments(clean[name]):
            if len(seg) == 1:
                out.append(f'<circle class="tk-dot {cls}" cx="{_n(x(seg[0][0]))}" cy="{_n(y(seg[0][1]))}" r="2.5"/>')
                continue
            d = " ".join(f"{'M' if j == 0 else 'L'}{_n(x(t))},{_n(y(v))}" for j, (t, v) in enumerate(seg))
            out.append(f'<path class="tk-line {cls}" d="{d}"/>')
        out.append("</g>")
    # legend
    if legend_rows:
        per_row = max(1, (width - 50) // 150)
        out.append('<g class="tk-legend">')
        for i, name in enumerate(names):
            r, c = divmod(i, per_row)
            lx, ly = left + c * 150, height + r * 18 + 2
            said = str(i18n.t(name))           # said first, shortened after: a shortened text is no msgid
            label = said if len(said) <= 22 else said[:21] + "…"
            out.append(f'<rect class="tk-swatch tk-s{i % N_SERIES_CLASSES}" x="{lx}" y="{ly}" width="10" '
                       f'height="10"/><text class="tk-axis" x="{lx + 14}" y="{ly + 9}">'
                       f'{html.escape(label, quote=True)}<title>{html.escape(said, quote=True)}</title></text>')
        out.append("</g>")
    out.append("</svg>")
    return "".join(out)


def spark(values: list[float], *, width: int = 120, height: int = 28, y_max: float | None = None) -> str:
    """Compact trend line without axes; the last point is marked."""
    vals = [float(v) for v in (values or []) if v is not None and not math.isnan(float(v))]
    if not vals:
        none = _e("Нет данных")
        return (f'<svg class="tk-spark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
                f'width="{width}" height="{height}" role="img" aria-label="{none}"><title>{none}</title></svg>')
    top = float(y_max) if y_max else (max(vals) if max(vals) > 0 else 1.0)
    low = min(0.0, min(vals))
    pad = 2.5

    def y(v: float) -> float:
        v = max(low, min(v, top))
        return pad + (height - 2 * pad) * (1 - (v - low) / ((top - low) or 1.0))

    def x(i: int) -> float:
        return pad + (width - 2 * pad) * (i / (len(vals) - 1) if len(vals) > 1 else 0.5)

    t = f"мин. {fmt_value(min(vals), '')}, макс. {fmt_value(max(vals), '')}, последнее {fmt_value(vals[-1], '')}"
    out = [f'<svg class="tk-spark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
           f'width="{width}" height="{height}" role="img" aria-label="{_e(t)}"><title>{_e(t)}</title>']
    if len(vals) > 1:
        d = " ".join(f"{'M' if i == 0 else 'L'}{_n(x(i))},{_n(y(v))}" for i, v in enumerate(vals))
        out.append(f'<path class="tk-line tk-s0" d="{d}"/>')
    out.append(f'<circle class="tk-dot tk-s0" cx="{_n(x(len(vals) - 1))}" cy="{_n(y(vals[-1]))}" r="2"/>')
    out.append("</svg>")
    return "".join(out)


def _unit_texts(unit: str) -> dict:
    """The names of the units of ``unit`` in the person's language, for the charts of the browser (charts.js)."""
    if unit in ("B", "B/s"):
        out: dict = {"bytes": [i18n.unit(u) for u in ("Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ")]}
        if unit == "B/s":
            out["per_s"] = i18n.unit("/с")
        return out
    if unit == "bit/s":
        return {"bits": [i18n.unit(u) for u in ("бит/с", "Кбит/с", "Мбит/с", "Гбит/с", "Тбит/с")]}
    if unit == "s":
        return {"time": {k: i18n.unit(v) for k, v in (("us", "мкс"), ("ms", "мс"), ("s", "с"), ("min", "мин"),
                                                       ("h", "ч"), ("d", "дн."))}}
    if unit == "ops":
        return {"mops": i18n.unit("M/с"), "kops": i18n.unit("K/с"), "per_s": i18n.unit("/с")}
    return {}


def _num(v) -> float | None:
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return None if math.isnan(x) or math.isinf(x) else x


def _figure(svg: str, spec: dict) -> str:
    data = html.escape(json.dumps(spec, ensure_ascii=False, separators=(",", ":"), allow_nan=False), quote=True)
    return f'<figure class="echart" data-chart="{data}">{svg}</figure>'


def figure(series: dict[str, list[tuple[int, float]]], *, width: int = 640, height: int = 180,
           y_max: float | None = None, unit: str = "%", thresholds: Iterable[tuple[float, str]] = (),
           title: str = "") -> str:
    """:func:`line` inside a <figure> that the console's charts.js draws again with Apache ECharts from the same data
    (docs/STAGE20.md §8); the SVG stays for printing, a browser without scripts and a chart that fails. A gap in a
    series (as :func:`line` sees it) is a null between its segments."""
    thr = list(thresholds or ())
    svg = line(series, width=width, height=height, y_max=y_max, unit=unit, thresholds=thr, title=title)
    out, low = [], 0.0
    for name, points in series.items():
        pts = [(float(t), _num(v)) for t, v in points or () if _num(t) is not None]
        pts = [(t, v) for t, v in pts if v is not None]
        if not pts:
            continue
        data: list[list] = []
        for k, seg in enumerate(_segments(pts)):
            if k and seg:
                data.append([seg[0][0], None])
            data += [[t, v] for t, v in seg]
        low = min(low, min(v for _t, v in pts))
        out.append({"name": str(name), "data": data})
    spec = {"kind": "line", "title": title, "unit": unit, "u": _unit_texts(unit), "height": height,
            "y_max": _num(y_max), "y_min": 0 if low >= 0 else None, "series": out,
            "thresholds": [{"value": float(v), "kind": "crit" if _thr_class(k) == "tk-crit" else "warn"}
                           for v, k in thr if _num(v) is not None]}
    return _figure(svg, spec)


def spark_figure(values: list[float], *, width: int = 120, height: int = 28, y_max: float | None = None) -> str:
    """:func:`spark` in a figure for charts.js (see :func:`figure`)."""
    vals = [x for x in (_num(v) for v in values or ()) if x is not None]
    spec = {"kind": "spark", "unit": "", "u": {}, "height": height, "y_max": _num(y_max),
            "y_min": 0 if not vals or min(vals) >= 0 else None,
            "series": [{"name": "", "data": [[i, v] for i, v in enumerate(vals)]}], "thresholds": []}
    return _figure(spark(values, width=width, height=height, y_max=y_max), spec)


def bars(items: list[tuple[str, float]], *, width: int = 640, unit: str = "%", max_value: float = 100) -> str:
    """Horizontal bars: one row per (label, value)."""
    rows = [(str(lbl), None if v is None else float(v)) for lbl, v in (items or [])]
    if not rows:
        return _empty("tk-bars", width, 40, "Нет данных")
    row_h = 24
    height = row_h * len(rows) + 4
    label_w = min(220, max(80, width // 3))
    value_w = 70
    bar_w = max(20, width - label_w - value_w - 8)
    top_v = float(max_value) if max_value else max((v or 0) for _l, v in rows) or 1.0
    title = "; ".join(f"{lbl}: {fmt_value(v, unit)}" for lbl, v in rows)
    out = [f'<svg class="tk-bars" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
           f'width="{width}" height="{height}" role="img" aria-label="{_e(title[:300])}"><title>{_e(title)}</title>']
    for i, (lbl, v) in enumerate(rows):
        yy = 2 + i * row_h
        said = str(i18n.t(lbl))
        label = said if len(said) <= 34 else said[:33] + "…"
        out.append(f'<text class="tk-axis" x="{label_w - 6}" y="{yy + 15}" text-anchor="end">'
                   f'{html.escape(label, quote=True)}</text>')
        out.append(f'<rect class="tk-track" x="{label_w}" y="{yy + 4}" width="{bar_w}" height="14"/>')
        if v is not None:
            w = max(0.0, min(v, top_v)) / top_v * bar_w
            if w > 0:
                out.append(f'<rect class="tk-bar tk-s0" x="{label_w}" y="{yy + 4}" width="{_n(w)}" height="14"/>')
        out.append(f'<text class="tk-axis tk-val" x="{label_w + bar_w + 6}" y="{yy + 15}">'
                   f'{_e(fmt_value(v, unit))}</text>')
    out.append("</svg>")
    return "".join(out)
