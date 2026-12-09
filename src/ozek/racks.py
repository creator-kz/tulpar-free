# SPDX-License-Identifier: BUSL-1.1
"""The site's racks as the console pictures them (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-
design.md §6.2–§6.4): :func:`view` — each device of the seed's racks with its type of the device library, the photo
of each face (or none: it is drawn), the remarks the library's heights and depths give; :func:`state` — the live
layer of the devices the console knows (a node: power from the monitor, state from its alerts; the rest —
unknown, a calm grey).

The type of a device: the seed's model (``Производитель/Модель`` or a slug) → a node's DMI (its report's
``system``) → none (drawn). A type without a photo of a side gets the photo of the nearest model of its family
(«похожая модель»). A face shows a device mounted on it from its front and a full-depth device mounted on the other
face from its rear (unknown depth: a node and a storage system are full depth).

Rights are the caller's (``visible``): a device the caller may not see keeps its place in the rack — U, height,
face — and nothing else; a rack none of whose devices is seen is left out unless the rack itself is (its site).

Pure: the API (``ozek.api.res_racks``) passes the model, the library, the nodes' systems and the predicates."""
from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any

from .devicetypes import DeviceType, Library, photo_url

NO_LIBRARY = "библиотека устройств не установлена — устройства нарисованы"
FULL_DEPTH_KINDS = ("node", "storage")
RACK = {"kind": "rack"}          # what ``visible`` is asked about a rack itself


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
            "remarks": remarks}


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


def node_power(snap: dict | None) -> dict[str, str]:
    """``{node: "on" | "off"}`` from the monitor's snapshot (this cluster and the site's other clusters); a part
    whose nodes were not read says nothing."""
    from .monitor.collect import known

    if not snap:
        return {}
    parts = [snap] + [p for p in (snap.get("clusters") or {}).values() if isinstance(p, dict) and not p.get("pending")]
    out: dict[str, str] = {}
    for part in parts:
        if not known(part, "nodes"):
            continue
        for n in part.get("nodes") or []:
            st = n.get("status") if isinstance(n, dict) else None
            if st in ("online", "offline") and n.get("name"):
                out[str(n["name"])] = "on" if st == "online" else "off"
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


def state(racks_view: dict, power: dict[str, str], alerts: dict[str, str], known: bool) -> dict[str, Any]:
    """The live layer of the devices of ``racks_view`` the caller sees: a node — its power and its worst alert;
    anything else, or no fresh data of the monitor (``known`` false) — unknown."""
    out: dict[str, dict] = {}
    for rack in racks_view.get("items") or []:
        for d in rack["devices"]:
            if d.get("hidden"):
                continue
            if known and d.get("kind") == "node" and d.get("ref"):
                out[d["id"]] = {"power": power.get(d["ref"], "unknown"), "state": alerts.get(d["ref"], "ok")}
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
