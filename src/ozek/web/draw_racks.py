# SPDX-License-Identifier: BUSL-1.1
"""The racks of the site, drawn (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.4–§6.5):
SVG made on the server from the API's racks (``ozek.racks.view``) — a rack's face with its posts, U and devices,
one device alone (the node's page) and a mini-rack (the dashboard).

A device is the photo of its face from the device library (``/ui/devices/…``, nothing else is drawn as a photo) or a
drawing by its kind — a server with its bays, a switch with its ports, a storage shelf, a UPS, a plate. Every device
has a status strip at its left ear with the power light: its classes (``p-on``, ``s-crit``…) carry the state for the
page without scripts; ``racks.js`` lays the living light over them on a canvas, by the ``data-*`` of each device
(its box in the drawing's units). A device the caller may not see is a plate «занято».

1.53.0: a drawing names the places of the live lights — a node's bays (``data-bay``), its ports (``data-port``, as
many as the node has, FC ports as cages) and its fans (``data-fan``); the device's words add the live values (load,
heat, ports with a link, a storage's working paths).

No style attributes (the CSP forbids them): colours are gradients of the drawing (a rack is black steel in either
theme) and classes of ``ui.css``. Every text from data is escaped here."""
from __future__ import annotations

import hashlib
import math
import re

from markupsafe import Markup, escape

from .. import i18n
from .draw import _n, _svg

U = 41.4                    # px of 1U: a 19" panel (482.6 mm) is W wide, 1U is 44.45 mm
W = 450.0
RAIL = 24.0                 # a post of the rack, with its holes and the U numbers
TOP = 16.0
BOTTOM = 16.0
FACE_W = W + 2 * RAIL
PHOTO_RE = re.compile(r"/ui/devices/[a-z0-9][a-z0-9_-]{0,99}\.(front|rear)\.webp")
POWER = {"on": "включено", "off": "выключено", "unknown": "питание неизвестно"}
STATE = {"ok": "норма", "warn": "внимание", "crit": "авария", "unknown": "нет данных"}
KIND = {"node": "узел", "switch": "коммутатор", "storage": "СХД", "power": "ИБП / питание", "other": "устройство"}
SFP_WORDS = ("sfp", "qsfp", "cfp", "xfp", "osfp")
MAX_PORTS = 16              # a node's ports drawn (``ozek.racks.MAX_PORTS``)


def _prefix(*parts: str) -> str:
    """Ids of one drawing's gradients: unique on a page of many racks."""
    return "r" + hashlib.sha1(":".join(parts).encode("utf-8"), usedforsecurity=False).hexdigest()[:10]


def _defs(p: str) -> str:
    return (
        "<defs>"
        f'<linearGradient id="{p}post" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#15181c"/>'
        '<stop offset=".42" stop-color="#3b4149"/><stop offset=".58" stop-color="#2a2f35"/>'
        '<stop offset="1" stop-color="#121418"/></linearGradient>'
        f'<linearGradient id="{p}cave" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#07080a"/>'
        '<stop offset=".5" stop-color="#121519"/><stop offset="1" stop-color="#07080a"/></linearGradient>'
        f'<linearGradient id="{p}gloss" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff" '
        'stop-opacity=".16"/><stop offset=".18" stop-color="#fff" stop-opacity=".03"/><stop offset=".8" '
        'stop-color="#000" stop-opacity="0"/><stop offset="1" stop-color="#000" stop-opacity=".35"/></linearGradient>'
        f'<linearGradient id="{p}metal" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#707a85"/>'
        '<stop offset=".5" stop-color="#4b535c"/><stop offset="1" stop-color="#2f353c"/></linearGradient>'
        f'<linearGradient id="{p}dark" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#363c43"/>'
        '<stop offset="1" stop-color="#16191d"/></linearGradient>'
        f'<linearGradient id="{p}glass" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fff" '
        'stop-opacity=".07"/><stop offset=".35" stop-color="#fff" stop-opacity="0"/><stop offset=".62" '
        'stop-color="#fff" stop-opacity=".05"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>'
        f'<pattern id="{p}mesh" width="5" height="5" patternUnits="userSpaceOnUse"><rect width="5" height="5" '
        'fill="#2a2f35"/><circle cx="2.5" cy="2.5" r="1.25" fill="#0a0c0e"/></pattern>'
        "</defs>")


def _lasting(d: dict, f: dict) -> list[str]:
    """The device's words that do not change while the page is open: its name, model and U first, then the similar
    model, the rear view, the remarks."""
    t = d.get("type")
    model = f"{t['manufacturer']} {t['model']}" if t else i18n.t(KIND.get(d.get("kind"), "устройство"))
    span = f"U {d['u']}" if d["units"] == 1 else f"U {d['u']}–{d['top']}"
    lines = [f"{d.get('name')} — {model} · {span}"]
    if f.get("similar"):
        similar = f["similar"]
        lines.append(i18n.t(f"похожая модель: {similar}"))
    if f.get("back"):
        lines.append(i18n.t("вид сзади"))
    return lines + [i18n.t(r) for r in d.get("remarks") or []]


def _words(d: dict, f: dict, st: dict) -> str:
    """All the device's words for its title (a page without scripts): the lasting ones with the live values put
    after the first line."""
    lasting = _lasting(d, f)
    lines = [lasting[0], f"{i18n.t(POWER[st['power']])}, {i18n.t(STATE[st['state']])}", *_live_words(st),
             *lasting[1:]]
    return "\n".join(lines)


def _live_words(st: dict) -> list[str]:
    """The live values of a device, those present: load, heat, ports with a link, a storage's working paths."""
    out = []
    if st.get("load") is not None:
        n = round(st["load"])
        out.append(i18n.t(f"нагрузка {n} %"))
    if st.get("temp") is not None:
        out.append(f"{round(st['temp'])} °C")
    ports = st.get("ports") or []
    if ports:
        up, total = sum(1 for q in ports if q.get("link")), len(ports)
        out.append(i18n.t(f"порты со связью: {up} из {total}"))
    paths = st.get("paths") or []
    if paths:
        up, total = sum(int(q.get("usable") or 0) for q in paths), sum(int(q.get("total") or 0) for q in paths)
        out.append(i18n.t(f"пути: {up} из {total} рабочих"))
    return out


# --- drawn devices --------------------------------------------------------------------------------------------------

def _ears(p: str, x: float, y: float, w: float, h: float) -> str:
    out = []
    for ex in (x, x + w - 16):
        out.append(f'<rect class="rk-ear" x="{_n(ex)}" y="{_n(y)}" width="16" height="{_n(h)}" fill="url(#{p}dark)"/>'
                   f'<circle class="rk-screw" cx="{_n(ex + 8)}" cy="{_n(y + h / 2)}" r="2.6"/>')
    return "".join(out)


def _label(x: float, y: float, text: str) -> str:
    return f'<text class="rk-label" x="{_n(x)}" y="{_n(y)}">{escape(str(text)[:24])}</text>'


def _node_front(p: str, d: dict, x: float, y: float, w: float, h: float) -> str:
    units = d["units"]
    out = [f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
           f'fill="url(#{p}metal)"/>', _ears(p, x, y, w, h)]
    bx, bw = x + 24, (w * .58) / 4
    rh = (h - 6) / units
    for r in range(units):
        for c in range(4):
            cx, cy = bx + c * bw, y + 3 + r * rh
            out.append(f'<rect class="rk-bay" data-bay="{r * 4 + c}" x="{_n(cx)}" y="{_n(cy)}" width="{_n(bw - 3)}" '
                       f'height="{_n(rh - 3)}" rx="1.5"/>')
            out.append(f'<rect class="rk-grip" x="{_n(cx + 4)}" y="{_n(cy + rh - 10)}" width="{_n(bw * .5)}" '
                       'height="3" rx="1"/>')
    vx = bx + 4 * bw + 6
    out.append(f'<rect class="rk-vent" x="{_n(vx)}" y="{_n(y + 4)}" width="{_n(x + w - 22 - vx - 34)}" '
               f'height="{_n(h - 8)}" fill="url(#{p}mesh)"/>')
    out.append(f'<circle class="rk-btn" cx="{_n(x + w - 36)}" cy="{_n(y + h / 2)}" r="5"/>')
    out.append(_label(vx + 4, y + min(h - 6, 15), d.get("name") or ""))
    return "".join(out)


def _node_rear(p: str, d: dict, x: float, y: float, w: float, h: float, ports: list[str] | None = None) -> str:
    """A server's rear: a vent, its ports (the kinds the node reports — ``eth`` or ``fc``, at most 16, two rows past
    8; unknown — as many as its model has, 4 to 8) and two power supplies with their fans."""
    kinds = list(ports or [])[:MAX_PORTS] or ["eth"] * min(sum(d.get("interfaces", {}).values()) or 4, 8)
    out = [f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
           f'fill="url(#{p}dark)"/>',
           f'<rect class="rk-vent" x="{_n(x + 8)}" y="{_n(y + 4)}" width="{_n(w * .28)}" height="{_n(h - 8)}" '
           f'fill="url(#{p}mesh)"/>']
    px = x + w * .32
    rows = 2 if len(kinds) > 8 else 1
    cols = math.ceil(len(kinds) / rows)
    ph = 11.0 if rows == 1 else 10.0
    y0 = y + h / 2 - (rows * ph + (rows - 1) * 3) / 2
    for k, kind in enumerate(kinds):
        col, row = (k % cols, k // cols)
        cls = "rk-port sfp" if kind == "fc" else "rk-port"
        out.append(f'<rect class="{cls}" data-port="{k}" x="{_n(px + col * 17)}" y="{_n(y0 + row * (ph + 3))}" '
                   f'width="13" height="{_n(ph)}" rx="1"/>')
    for k in range(2):
        sx = x + w - 8 - (k + 1) * 62
        out.append(f'<rect class="rk-psu" x="{_n(sx)}" y="{_n(y + 3)}" width="58" height="{_n(min(h - 6, 34))}" '
                   'rx="2"/>'
                   f'<circle class="rk-fan" data-fan="{k}" cx="{_n(sx + 14)}" cy="{_n(y + 3 + min(h - 6, 34) / 2)}" '
                   f'r="{_n(min(h - 6, 34) / 2 - 3)}"/>')
    return "".join(out)


def _port_counts(d: dict) -> tuple[int, int]:
    ifs = d.get("interfaces") or {}
    if not ifs:
        return 24, 4
    sfp = sum(n for k, n in ifs.items() if any(s in k for s in SFP_WORDS))
    copper = sum(n for k, n in ifs.items() if "base-t" in k)
    return min(copper, 96), min(sfp, 64)


def _switch_front(p: str, d: dict, x: float, y: float, w: float, h: float) -> str:
    copper, sfp = _port_counts(d)
    out = [f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
           f'fill="url(#{p}dark)"/>', _ears(p, x, y, w, h),
           f'<rect class="rk-port con" x="{_n(x + 22)}" y="{_n(y + h / 2 - 5)}" width="11" height="10" rx="1"/>']
    area0, area1 = x + 42, x + w - 22
    sfp_w = 15.0
    sfp_cols = math.ceil(sfp / 2) if sfp else 0
    sfp_x = area1 - sfp_cols * (sfp_w + 2)
    cols = max(1, math.ceil(copper / 2))
    pitch = min(14.0, (sfp_x - 8 - area0) / max(cols + cols // 12, 1))
    ph = min(11.0, (h - 8) / 2 - 1)
    for k in range(copper):
        col, row = k // 2, k % 2
        px = area0 + col * pitch + (col // 12) * pitch * .6
        out.append(f'<rect class="rk-port" x="{_n(px)}" y="{_n(y + 3 + row * (ph + 2))}" '
                   f'width="{_n(pitch - 2.2)}" height="{_n(ph)}" rx="1"/>')
    for k in range(sfp):
        col, row = k // 2, k % 2
        out.append(f'<rect class="rk-port sfp" x="{_n(sfp_x + col * (sfp_w + 2))}" y="{_n(y + 3 + row * (ph + 2))}" '
                   f'width="{_n(sfp_w)}" height="{_n(ph)}" rx="1"/>')
    return "".join(out)


def _switch_rear(p: str, d: dict, x: float, y: float, w: float, h: float) -> str:
    out = [f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
           f'fill="url(#{p}dark)"/>']
    for k in range(4):
        out.append(f'<circle class="rk-fan" cx="{_n(x + 40 + k * 34)}" cy="{_n(y + h / 2)}" r="{_n(h / 2 - 3)}"/>')
    for k in range(2):
        out.append(f'<rect class="rk-psu" x="{_n(x + w - 8 - (k + 1) * 70)}" y="{_n(y + 3)}" width="66" '
                   f'height="{_n(h - 6)}" rx="2"/>')
    return "".join(out)


def _storage_front(p: str, d: dict, x: float, y: float, w: float, h: float) -> str:
    units = d["units"]
    out = [f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
           f'fill="url(#{p}metal)"/>', _ears(p, x, y, w, h)]
    bw = (w - 44) / 12
    rh = (h - 6) / units
    for r in range(units):
        for c in range(12):
            out.append(f'<rect class="rk-bay v" x="{_n(x + 22 + c * bw)}" y="{_n(y + 3 + r * rh)}" '
                       f'width="{_n(bw - 2.5)}" height="{_n(rh - 3)}" rx="1.5"/>')
    return "".join(out)


def _storage_rear(p: str, d: dict, x: float, y: float, w: float, h: float) -> str:
    out = [f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
           f'fill="url(#{p}dark)"/>']
    half = (w - 24) / 2
    for k in range(2):
        cx = x + 8 + k * (half + 8)
        out.append(f'<rect class="rk-canister" x="{_n(cx)}" y="{_n(y + 4)}" width="{_n(half)}" height="{_n(h - 8)}" '
                   'rx="2"/>')
        for j in range(4):
            out.append(f'<rect class="rk-port sfp" x="{_n(cx + 10 + j * 20)}" y="{_n(y + 10)}" width="15" height="10" '
                       'rx="1"/>')
    return "".join(out)


def _power_front(p: str, d: dict, x: float, y: float, w: float, h: float) -> str:
    return (f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
            f'fill="url(#{p}dark)"/>' + _ears(p, x, y, w, h)
            + f'<rect class="rk-vent" x="{_n(x + 22)}" y="{_n(y + 4)}" width="{_n(w * .55)}" height="{_n(h - 8)}" '
            f'fill="url(#{p}mesh)"/>'
            f'<rect class="rk-lcd" x="{_n(x + w * .62)}" y="{_n(y + h / 2 - 9)}" width="64" height="18" rx="2"/>'
            + "".join(f'<circle class="rk-btn" cx="{_n(x + w * .62 + 80 + k * 14)}" cy="{_n(y + h / 2)}" r="4"/>'
                      for k in range(3))
            + _label(x + 26, y + min(h - 6, 15), d.get("name") or ""))


def _power_rear(p: str, d: dict, x: float, y: float, w: float, h: float) -> str:
    sockets = "".join(f'<rect class="rk-socket" x="{_n(x + 20 + k * 30)}" y="{_n(y + h / 2 - 8)}" width="22" '
                      'height="16" rx="3"/>' for k in range(8))
    return (f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
            f'fill="url(#{p}dark)"/>' + sockets)


def _plate(p: str, d: dict, x: float, y: float, w: float, h: float) -> str:
    return (f'<rect class="rk-body" x="{_n(x)}" y="{_n(y)}" width="{_n(w)}" height="{_n(h)}" rx="2" '
            f'fill="url(#{p}metal)"/>' + _ears(p, x, y, w, h) + _label(x + 26, y + min(h - 6, 15), d.get("name") or ""))


DRAWN = {("node", False): _node_front, ("node", True): _node_rear, ("switch", False): _switch_front,
         ("switch", True): _switch_rear, ("storage", False): _storage_front, ("storage", True): _storage_rear,
         ("power", False): _power_front, ("power", True): _power_rear}


# --- a device on a face ---------------------------------------------------------------------------------------------

def _device(p: str, d: dict, f: dict, st: dict | None, x: float, y: float, link: bool = False) -> str:
    h = d["units"] * U
    if d.get("hidden"):
        return (f'<g class="dev hidden" data-id="{escape(d["id"])}" data-x="{_n(x)}" data-y="{_n(y)}" '
                f'data-w="{_n(W)}" data-h="{_n(h)}"><title>{escape(i18n.t("занято"))}</title>'
                f'<rect class="rk-hidden" x="{_n(x)}" y="{_n(y)}" width="{_n(W)}" height="{_n(h)}" rx="2"/>'
                f'<text class="rk-label dim" x="{_n(x + 26)}" y="{_n(y + min(h - 6, 15))}">'
                f'{escape(i18n.t("занято"))}</text></g>')
    state = {"power": "unknown", "state": "unknown"} | (st or {})
    kind = d.get("kind") if d.get("kind") in KIND else "other"
    back = bool(f.get("back"))
    cls = [f"dev k-{kind} p-{state['power']} s-{state['state']}"]
    if back:
        cls.append("back")
    if f.get("similar"):
        cls.append("similar")
    photo = f.get("photo")
    if photo and PHOTO_RE.fullmatch(photo):
        body = (f'<image href="{escape(photo)}" x="{_n(x)}" y="{_n(y)}" width="{_n(W)}" height="{_n(h)}" '
                'preserveAspectRatio="none"/>')
    elif kind == "node" and back:
        body = _node_rear(p, d, x, y, W, h, [str(q.get("kind")) for q in state.get("ports") or []])
    else:
        body = DRAWN.get((kind, back), _plate)(p, d, x, y, W, h)
    sim = (f'<text class="rk-sim" x="{_n(x + W - 22)}" y="{_n(y + 12)}" text-anchor="end">≈</text>'
           if f.get("similar") else "")
    g = (f'<g class="{" ".join(cls)}" data-id="{escape(d["id"])}" data-x="{_n(x)}" data-y="{_n(y)}" '
         f'data-w="{_n(W)}" data-h="{_n(h)}" data-power="{state["power"]}" data-state="{state["state"]}" '
         f'data-words="{escape(chr(10).join(_lasting(d, f)))}">'
         f'<title>{escape(_words(d, f, state))}</title>{body}'
         f'<rect class="rk-gloss" x="{_n(x)}" y="{_n(y)}" width="{_n(W)}" height="{_n(h)}" fill="url(#{p}gloss)"/>'
         f'<rect class="led-strip" x="{_n(x + 3)}" y="{_n(y + 3)}" width="3.4" height="{_n(h - 6)}" rx="1.7"/>'
         f'<circle class="led pwr" cx="{_n(x + 4.7)}" cy="{_n(y + 7.5)}" r="2.3"/>{sim}</g>')
    if link and kind == "node" and d.get("ref"):
        # a node in the hall opens its hardware page (its name is a node of the seed: letters, digits, «-»)
        return f'<a class="dev-link" href="/hardware/{escape(d["ref"])}">{g}</a>'
    return g


def rack_face(rack: dict, face: str, state: dict | None = None) -> Markup:
    """One face (``front`` or ``rear``) of a rack: its posts with holes and U numbers, the dark inside, the devices
    seen from that face, the sheen of the door's glass."""
    height = int(rack["height"])
    total = TOP + height * U + BOTTOM
    p = _prefix(rack.get("site") or "", rack["name"], face)
    st = (state or {}).get("devices") or {}
    name = rack["name"]
    aria = i18n.t(f"Стойка {name}, спереди") if face == "front" else i18n.t(f"Стойка {name}, сзади")
    out = [f'<svg class="rack-face" viewBox="0 0 {_n(FACE_W)} {_n(total)}" data-rack="{escape(name)}" '
           f'data-site="{escape(rack.get("site") or "")}" data-face="{escape(face)}" role="img" '
           f'aria-label="{escape(aria)}">',
           _defs(p),
           f'<rect class="rk-shell" x="0" y="0" width="{_n(FACE_W)}" height="{_n(total)}" rx="5" '
           f'fill="url(#{p}post)"/>',
           f'<rect class="rk-cave" x="{_n(RAIL)}" y="{_n(TOP)}" width="{_n(W)}" height="{_n(height * U)}" '
           f'fill="url(#{p}cave)"/>']
    for k in range(height):
        y = TOP + k * U
        num = height - k
        out.append(f'<text class="rk-unum" x="{_n(RAIL / 2)}" y="{_n(y + U / 2 + 3)}" text-anchor="middle">'
                   f'{num}</text>')
        for hx in (RAIL - 6, RAIL + W + 2.8):
            for j in (.22, .5, .78):
                out.append(f'<rect class="rk-hole" x="{_n(hx)}" y="{_n(y + U * j - 1.6)}" width="3.2" '
                           'height="3.2"/>')
    for d in rack.get("devices") or []:
        f = (d.get("faces") or {}).get(face)
        if f is None:
            continue
        y = TOP + (height - d["top"]) * U
        out.append(_device(p, d, f, st.get(d["id"]), RAIL, y, link=True))
    out.append(f'<rect class="rk-glass" x="{_n(RAIL)}" y="{_n(TOP)}" width="{_n(W)}" height="{_n(height * U)}" '
               f'fill="url(#{p}glass)"/>')
    out.append("</svg>")
    return _svg("".join(out))


def device_face(device: dict, face: str, state: dict | None) -> Markup:
    """One device alone, one face (the node's page): the same drawing as in its rack."""
    f = (device.get("faces") or {}).get(face) or {"photo": None, "similar": None, "back": face == "rear"}
    h = device["units"] * U
    p = _prefix("device", device["id"], face)
    return _svg(f'<svg class="device-face" viewBox="0 0 {_n(W)} {_n(h)}" data-face="{escape(face)}" role="img" '
                f'aria-label="{escape(device.get("name") or "")}">{_defs(p)}{_device(p, device, f, state, 0, 0)}</svg>')


def mini_rack(rack: dict, state: dict | None = None) -> Markup:
    """A rack in a few pixels for the dashboard: a bar per device, coloured by its state."""
    height = int(rack["height"])
    st = (state or {}).get("devices") or {}
    step = 3.0
    total = 8 + height * step
    out = [f'<svg class="mini-rack" viewBox="0 0 64 {_n(total)}" role="img" '
           f'aria-label="{escape(rack.get("title") or rack["name"])}"><title>{escape(rack["name"])}</title>'
           f'<rect class="mini-shell" x="0" y="0" width="64" height="{_n(total)}" rx="3"/>']
    for d in rack.get("devices") or []:
        y = 4 + (height - d["top"]) * step
        rear = d.get("side") == "rear"
        x, w = (44, 14) if rear else (6, 52)
        if d.get("hidden"):
            out.append(f'<rect class="mini-dev hidden" x="{x}" y="{_n(y)}" width="{w}" '
                       f'height="{_n(d["units"] * step - .6)}"/>')
            continue
        s = {"power": "unknown", "state": "unknown"} | (st.get(d["id"]) or {})
        tip = f"{d.get('name')}: {i18n.t(POWER[s['power']])}, {i18n.t(STATE[s['state']])}"
        out.append(f'<rect class="mini-dev s-{s["state"]} p-{s["power"]}{" rear" if rear else ""}" x="{x}" '
                   f'y="{_n(y)}" width="{w}" height="{_n(d["units"] * step - .6)}"><title>{escape(tip)}</title></rect>')
    out.append("</svg>")
    return _svg("".join(out))
