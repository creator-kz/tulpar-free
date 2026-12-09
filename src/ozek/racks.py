# SPDX-License-Identifier: BUSL-1.1
"""The site's racks as the console pictures them (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-
design.md §6.2–§6.4): :func:`view` — each device of the seed's racks with its type of the device library, the photo
of each face (or none: it is drawn), the remarks the library's heights and depths give; :func:`state` — the live
layer of the devices the console knows (a node: power from the monitor, state from its alerts; the rest —
unknown, a calm grey). 1.53.0: the whole live layer — a node's physical ports (link, speed, traffic) and local disks
(busy share) from its hardware report and one query of the site's TSDB (:data:`LIVE_QUERY`, :func:`parse_live`), its
load from the monitor's snapshot, its hottest sensor; a storage system lit by the nodes' paths to the LUNs it serves
(the seed's ``luns``, the nodes' SAN reports: :func:`storage_paths`).

The type of a device: the seed's model (``Производитель/Модель`` or a slug) → a node's DMI (its report's
``system``) → none (drawn). A type without a photo of a side gets the photo of the nearest model of its family
(«похожая модель»). A face shows a device mounted on it from its front and a full-depth device mounted on the other
face from its rear (unknown depth: a node and a storage system are full depth).

Rights are the caller's (``visible``): a device the caller may not see keeps its place in the rack — U, height,
face — and nothing else; a rack none of whose devices is seen is left out unless the rack itself is (its site).

Pure: the API (``ozek.api.res_racks``) passes the model, the library, the nodes' systems and the predicates."""
from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from . import nodereports
from .devicetypes import DeviceType, Library, photo_url
from .metrics.catalog import NODE_DISKS, NODE_NICS

NO_LIBRARY = "библиотека устройств не установлена — устройства нарисованы"
FULL_DEPTH_KINDS = ("node", "storage")
RACK = {"kind": "rack"}          # what ``visible`` is asked about a rack itself
MAX_PORTS = 16                   # the lights of a node's ports: its physical NICs, then its FC ports
MAX_DISKS = 24
REMOTE_DISKS = ("usb", "fc", "iscsi", "nvmeof")
VIRTUAL_DISK_RE = re.compile(r"^(dm-|loop|zd|rbd|nbd|sr|md|ram)\d")
FC_SPEED_RE = re.compile(r"(\d+(?:\.\d+)?)\s*G", re.IGNORECASE)
TEMP_RANGE = (0.0, 125.0)        # °C: a sensor outside reads nothing (−128 and 255 are what broken ones say)
LIVE_KINDS = ("bps", "link", "busy", "fc", "temp")
_NICS, _DISKS = "{" + NODE_NICS + "}", "{" + NODE_DISKS + "}"
# One question to the site's TSDB for every rack of the page: the API keeps the nodes the caller sees.
LIVE_QUERY = (
    f'label_set(8 * sum by (node, device) (rate(node_network_receive_bytes_total{_NICS}[2m]) + '
    f'rate(node_network_transmit_bytes_total{_NICS}[2m])), "live", "bps") or '
    f'label_set(max by (node, device) (node_network_carrier{_NICS}), "live", "link") or '
    f'label_set(max by (node, device) (rate(node_disk_io_time_seconds_total{_DISKS}[2m])), "live", "busy") or '
    'label_set(32 * sum by (node, fc_host) (rate(node_fibrechannel_rx_words_total[2m]) + '
    'rate(node_fibrechannel_tx_words_total[2m])), "live", "fc") or '
    'label_set(max by (node) ((node_hwmon_temp_celsius or node_ipmi_temperature_celsius) < 125 > 0), "live", "temp")')
SEVERITY_STATE = {None: "ok", "warning": "warn", "critical": "crit"}
STATE_ORDER = {"ok": 0, "warn": 1, "crit": 2}
NO_NODE_LIVE = {"temp": None, "ports": [], "disks": []}


def device_id(rack: dict, d: dict) -> str:
    """A device's id: its site, rack, lowest U and face — unique, since two devices of a face never share a U."""
    return f"{rack['site']}:{rack['name']}:{d['u']}:{d['side']}"


def _type(d: dict, lib: Library | None, systems: dict) -> tuple[DeviceType | None, str, list[str]]:
    if lib is None:
        return None, "drawn", []
    remarks: list[str] = []
    if d.get("model"):
        t = lib.find(d["model"])
        if t is not None:
            return t, "seed", remarks
    node = d.get("ref") if d["kind"] == "node" else None
    t = lib.match_system(systems.get(node)) if node else None
    if node and t is None:              # a model the library lacks: its family's pictures, «похожая модель»
        t = lib.guess_system(systems.get(node))
    if d.get("model"):
        remarks.append(f"модель «{d['model']}» не найдена в библиотеке — устройство нарисовано" if t is None else
                       f"модель «{d['model']}» не найдена в библиотеке — показана модель узла по DMI")
    return (t, "dmi", remarks) if t is not None else (None, "drawn", remarks)


def _face(t: DeviceType | None, lib: Library | None, side: str, back: bool) -> dict:
    photo = similar = None
    if t is not None and lib is not None:
        if t.has(side):
            photo = photo_url(t.slug, side)
        elif (s := lib.similar(t, side)) is not None:
            photo, similar = photo_url(s.slug, side), s.title
    return {"photo": photo, "similar": similar, "back": back}


def _units(d: dict, t: DeviceType | None, remarks: list[str]) -> int:
    model_units = max(1, math.ceil(t.units)) if t is not None else None
    if d.get("units") is not None:
        if model_units is not None and model_units != d["units"]:
            remarks.append(f"в seed {d['units']}U, у модели {model_units}U")
        return int(d["units"])
    return model_units or 1


def _device(rack: dict, d: dict, lib: Library | None, systems: dict) -> dict:
    t, how, remarks = _type(d, lib, systems)
    units = _units(d, t, remarks)
    full = t.full_depth if t is not None and t.full_depth is not None else d["kind"] in FULL_DEPTH_KINDS
    own = d["side"]
    other = "rear" if own == "front" else "front"
    faces = {own: _face(t, lib, "front", False), other: _face(t, lib, "rear", True) if full else None}
    return {"id": device_id(rack, d), "u": d["u"], "units": units, "top": d["u"] + units - 1, "side": own,
            "kind": d["kind"], "name": d["name"], "ref": d.get("ref"), "hidden": False,
            "type": ({"manufacturer": t.manufacturer, "model": t.model, "slug": t.slug or None}
                     if t is not None else None),
            "how": how, "faces": faces, "full_depth": full, "interfaces": dict(t.interfaces) if t else {},
            "remarks": remarks} | ({"luns": list(d.get("luns") or [])} if d["kind"] == "storage" else {})


def _meets(a: dict, b: dict) -> bool:
    return a["u"] <= b["top"] and b["u"] <= a["top"]


def _check(rack: dict, devices: list[dict], seen: list[bool]) -> None:
    """The remarks only the models' heights and depths can give (the seed checked what it knows); a device the caller
    may not see is not named in another's remark."""
    for i, a in enumerate(devices):
        if a["top"] > rack["height"]:
            a["remarks"].append(f"модель высотой {a['units']}U выходит за верх стойки")
        for j in range(i + 1, len(devices)):
            b = devices[j]
            if not _meets(a, b):
                continue
            for x, y, y_seen in ((a, b, seen[j]), (b, a, seen[i])):
                name = y["name"]
                if a["side"] == b["side"]:
                    x["remarks"].append(f"занимает те же U, что и «{name}»: высота модели {x['units']}U" if y_seen
                                        else f"занимает те же U, что и другое устройство: высота модели {x['units']}U")
                elif a["full_depth"] or b["full_depth"]:
                    x["remarks"].append(f"перекрывается с «{name}» на другой стороне: модель полной глубины" if y_seen
                                        else "перекрывается с устройством на другой стороне: модель полной глубины")


def _hidden(d: dict) -> dict:
    faces = {k: (None if f is None else {"photo": None, "similar": None, "back": f["back"]})
             for k, f in d["faces"].items()}
    return {"id": d["id"], "u": d["u"], "units": d["units"], "top": d["top"], "side": d["side"], "hidden": True,
            "faces": faces}


def view(cfg: dict, lib: Library | None, systems: dict[str, dict | None],
         visible: Callable[[dict, dict], bool]) -> dict:
    """The racks of the model as the caller may see them (see the module's docstring)."""
    items = []
    for rack in cfg.get("racks") or []:
        raws = rack.get("devices") or []
        devices = [_device(rack, d, lib, systems) for d in raws]
        seen = [visible(rack, raw) for raw in raws]
        _check(rack, devices, seen)
        shown = [d if ok else _hidden(d) for d, ok in zip(devices, seen, strict=True)]
        if not any(seen) and not visible(rack, RACK):
            continue
        items.append({"name": rack["name"], "site": rack["site"], "row": rack.get("row") or "",
                      "title": rack.get("title") or rack["name"], "height": rack["height"], "devices": shown})
    return {"items": items, "library": {"present": lib is not None, "commit": lib.commit if lib else None},
            "warnings": [] if lib is not None else [NO_LIBRARY]}


def node_rows(snap: dict | None) -> dict[str, dict]:
    """The nodes of the monitor's snapshot by name: this cluster's and the site's other clusters'; a part whose nodes
    were not read says nothing."""
    from .monitor.collect import known

    if not snap:
        return {}
    parts = [snap] + [p for p in (snap.get("clusters") or {}).values() if isinstance(p, dict) and not p.get("pending")]
    out: dict[str, dict] = {}
    for part in parts:
        if not known(part, "nodes"):
            continue
        for n in part.get("nodes") or []:
            if isinstance(n, dict) and n.get("name"):
                out[str(n["name"])] = n
    return out


def node_power(snap: dict | None) -> dict[str, str]:
    """``{node: "on" | "off"}`` from the monitor's snapshot."""
    return {name: "on" if n["status"] == "online" else "off" for name, n in node_rows(snap).items()
            if n.get("status") in ("online", "offline")}


def node_load(snap: dict | None) -> dict[str, float]:
    """The CPU load (%) of the snapshot's online nodes that report statistics."""
    out: dict[str, float] = {}
    for name, n in node_rows(snap).items():
        v = _num(n.get("cpu_pct"))
        if n.get("status") == "online" and n.get("stats") and v is not None:
            out[name] = max(0.0, min(100.0, v))
    return out


def node_alerts(alerts: list[dict], place: Callable[[dict], str | None]) -> dict[str, str]:
    """The worst firing alert of each node: ``crit`` (critical) or ``warn`` (the rest)."""
    out: dict[str, str] = {}
    for a in alerts:
        node = place(a)
        if not node:
            continue
        level = "crit" if a.get("severity") == "critical" else "warn"
        if out.get(node) != "crit":
            out[node] = level
    return out


def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def parse_live(rows: list[dict]) -> dict[str, dict]:
    """The TSDB's answer to :data:`LIVE_QUERY` by node: ``{"bps": {nic: bit/s}, "link": {nic: bool}, "busy": {disk:
    share of time}, "fc": {fc_host: bit/s}, "temp": °C | None}``. A value that is not a finite number, a negative
    one, a sensor outside 0–125 °C and a series without its node or device read as nothing."""
    out: dict[str, dict] = {}
    for r in rows or []:
        m = r.get("metric") or {}
        kind, node = m.get("live"), m.get("node")
        if kind not in LIVE_KINDS or not node:
            continue
        entry = out.setdefault(str(node), {"bps": {}, "link": {}, "busy": {}, "fc": {}, "temp": None})
        v = _num(r.get("value"))
        if kind == "temp":
            if v is not None and TEMP_RANGE[0] < v < TEMP_RANGE[1]:
                entry["temp"] = v if entry["temp"] is None else max(entry["temp"], v)
            continue
        key = m.get("fc_host") if kind == "fc" else m.get("device")
        if not key or v is None or v < 0:
            continue
        if kind == "link":
            entry["link"][str(key)] = v >= 0.5
        elif kind == "busy":
            entry["busy"][str(key)] = min(v, 1.0)
        else:
            entry[kind][str(key)] = v
    return out


def _fc_speed(text: Any) -> int | None:
    m = FC_SPEED_RE.search(str(text or ""))
    return int(float(m.group(1)) * 1000) if m else None


def node_ports(hw: dict | None, fresh: bool, m: dict | None) -> list[dict]:
    """A node's ports as its pictures light them: its physical NICs (a PCI address, not a virtual function — no bond,
    bridge or VLAN) by address, then its FC ports by name. Link: the TSDB's carrier, else the report's while it is
    fresh, else unknown; traffic: the TSDB's or none (a steady light, no made-up flicker)."""
    if not hw:
        return []
    m = m or {}
    links, bps, fc = m.get("link") or {}, m.get("bps") or {}, m.get("fc") or {}
    out: list[dict] = []
    nics = sorted((n for n in hw.get("nics") or [] if n.get("bus") and not n.get("vf")),
                  key=lambda n: (str(n["bus"]), str(n.get("name"))))
    for n in nics:
        name = str(n.get("name"))
        link = links.get(name)
        if link is None and fresh and n.get("link") is not None:
            link = bool(n["link"])
        speed = n.get("speed_mbps")
        out.append({"name": name, "kind": "eth", "link": link, "speed": int(speed) if speed else None,
                    "bps": bps.get(name)})
    for h in sorted(hw.get("fc") or [], key=lambda h: str(h.get("host"))):
        name = str(h.get("host"))
        out.append({"name": name, "kind": "fc", "link": bool(h.get("online")) if fresh else None,
                    "speed": _fc_speed(h.get("speed")), "bps": fc.get(name)})
    return out[:MAX_PORTS]


def node_disks(hw: dict | None, m: dict | None) -> list[dict]:
    """A node's local disks in its report's order (no SAN path, USB stick or virtual device) with their busy share."""
    if not hw:
        return []
    busy = (m or {}).get("busy") or {}
    out: list[dict] = []
    for d in hw.get("disks") or []:
        name = str(d.get("name") or "")
        if (not name or d.get("multipath_member") or d.get("transport") in REMOTE_DISKS
                or VIRTUAL_DISK_RE.match(name)):
            continue
        out.append({"name": name, "busy": busy.get(name)})
    return out[:MAX_DISKS]


def report_views(entries: dict[str, dict], now: float, min_paths: int, nodes: set[str] | None = None,
                 ) -> tuple[dict[str, tuple[dict | None, bool]], dict[str, list[dict]]]:
    """From the nodes' report entries: node → (its hardware view, is its hardware report fresh) for ``nodes`` (None:
    all — a view is parsed on the event loop: only the pictured nodes'), and node → the LUN rows of its SAN report —
    fresh ones only: a stale report says nothing of paths now."""
    hw: dict[str, tuple[dict | None, bool]] = {}
    sans: dict[str, list[dict]] = {}
    for node, entry in entries.items():
        entry = entry or {}
        if nodes is None or node in nodes:
            view = nodereports.hardware_view(entry.get("hardware"), entry.get("san"))
            hw[node] = (view, view is not None and nodereports.freshness(entry, "hardware", now)["state"] == "ok")
        if nodereports.freshness(entry, "san", now)["state"] == "ok":
            sv = nodereports.san_view(entry.get("san"), min_paths)
            if sv is not None:
                sans[node] = sv["luns"]
    return hw, sans


def storage_paths(luns: list[str], sans: dict[str, list[dict]], visible: Callable[[str], bool]) -> dict | None:
    """A storage system by the nodes' paths to the LUNs it serves: its state — the worst of the paths (every path
    works — ``ok``, some lost — ``warn``, a node with none — ``crit``), on while a path answers; the paths of the
    nodes the caller sees. ``None`` — no node reports one of its LUNs: unknown."""
    want = {str(x).lower() for x in luns or []}
    if not want:
        return None
    matched: set[str] = set()
    by_node: dict[str, dict] = {}
    for node, rows in sans.items():
        for r in rows or []:
            wwid, alias = str(r.get("wwid") or "").lower(), str(r.get("alias") or "").lower()
            if wwid not in want and not (alias and alias in want):
                continue
            matched.add(wwid)
            p = by_node.setdefault(node, {"node": node, "usable": 0, "total": 0, "state": "ok"})
            p["usable"] += int(r.get("usable") or 0)
            p["total"] += int(r.get("total") or 0)
            st = SEVERITY_STATE.get(r.get("severity"), "warn")
            if STATE_ORDER[st] > STATE_ORDER[p["state"]]:
                p["state"] = st
    if not matched:
        return None
    worst = max((p["state"] for p in by_node.values()), key=STATE_ORDER.__getitem__)
    return {"power": "on" if any(p["usable"] for p in by_node.values()) else "unknown", "state": worst,
            "luns": len(matched), "paths": [by_node[n] for n in sorted(by_node) if visible(n)]}


def _no_paths(_luns: list[str]) -> dict | None:
    return None


@dataclass
class Live:
    """What the console knows of the devices beyond power and alerts (1.53.0): a node's load (the monitor), its
    hottest sensor, ports and disks (its reports and the TSDB) and a storage's paths by its LUNs."""
    load: dict[str, float] = field(default_factory=dict)
    nodes: dict[str, dict] = field(default_factory=dict)
    paths: Callable[[list[str]], dict | None] = _no_paths


def state(racks_view: dict, power: dict[str, str], alerts: dict[str, str], known: bool,
          live: Live | None = None) -> dict[str, Any]:
    """The live layer of the devices of ``racks_view`` the caller sees: a node — its power, its worst alert and its
    load (unknown without fresh data of the monitor: ``known`` false), its sensor, ports and disks (the TSDB and the
    reports stand without the monitor); a storage — its paths; anything else — unknown."""
    live = live or Live()
    out: dict[str, dict] = {}
    for rack in racks_view.get("items") or []:
        for d in rack["devices"]:
            if d.get("hidden"):
                continue
            kind, ref = d.get("kind"), d.get("ref")
            if kind == "node" and ref:
                base = ({"power": power.get(ref, "unknown"), "state": alerts.get(ref, "ok"),
                         "load": live.load.get(ref)} if known else
                        {"power": "unknown", "state": "unknown", "load": None})
                mine = live.nodes.get(ref) or NO_NODE_LIVE
                out[d["id"]] = base | {k: mine.get(k, NO_NODE_LIVE[k]) for k in NO_NODE_LIVE}
            elif kind == "storage":
                paths = live.paths(d["luns"]) if d.get("luns") else None
                out[d["id"]] = paths if paths is not None else {"power": "unknown", "state": "unknown", "luns": 0,
                                                                "paths": []}
            else:
                out[d["id"]] = {"power": "unknown", "state": "unknown"}
    return {"devices": out}


def node_device(name: str, lib: Library | None, system: dict | None) -> dict | None:
    """A node outside the racks as its page pictures it: its type by its DMI, one unit high or the model's height, on
    no face of any rack (``id`` ``node:<name>``); no library or no type — ``None`` (the page draws its report)."""
    if lib is None or (lib.match_system(system) is None and lib.guess_system(system) is None):
        return None
    d = {"u": 1, "units": None, "name": name, "kind": "node", "ref": name, "model": None, "side": "front"}
    dev = _device({"site": "", "name": ""}, d, lib, {name: system})
    dev["id"] = f"node:{name}"
    return dev
