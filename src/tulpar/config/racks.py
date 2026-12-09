# SPDX-License-Identifier: BUSL-1.1
"""The site's racks in the seed (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.3).

A rack has a name (unique on its site), a site (default: the first), a row of the hall, a title and a height in U;
its devices — the lowest U, the height in U (``units``; unknown here — the console takes the model's), a name, a
kind (``node``, ``switch``, ``storage``, ``power``, ``other``), the console's object (``ref``; a node of the seed —
by default the node of the device's name), a model («Производитель/Модель» or the library's slug) and the face it is
mounted on. What is checked here needs only the seed: U inside the rack, no two devices on one U of one face (the
height not given counts as 1U — the console checks the models' heights again), a node that exists and stands on the
rack's site, a node in one place only, the model's form. The console knows the library; the seed does not.

Pure: no I/O, no imports from the console."""
from __future__ import annotations

import re

KINDS = ("node", "switch", "storage", "power", "other")
MODEL_RE = re.compile(r"[^/]{1,64}/[^/]{1,128}")
SLUG_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,99}")


def _span(u: int, units: int) -> str:
    return f"U {u}" if units == 1 else f"U {u}–{u + units - 1}"


def resolve_racks(seed: dict, sites: list[dict], nodes: list[dict]) -> tuple[list[dict], list[str]]:
    """The racks of ``seed`` as the configuration keeps them, and the errors found (Russian, with the rack and the
    device named)."""
    errors: list[str] = []
    site_names = [s["name"] for s in sites]
    node_site = {n["name"]: n.get("site") for n in nodes}
    seen: dict[tuple[str, str], bool] = {}
    placed: dict[str, str] = {}
    out: list[dict] = []
    for r in seed.get("racks") or []:
        name = r["name"]
        site = r.get("site") or (site_names[0] if site_names else "")
        if site not in site_names:
            errors.append(f"стойка «{name}»: нет площадки «{site}»")
        if (site, name) in seen:
            errors.append(f"стойка «{name}» площадки {site} указана дважды")
            continue
        seen[(site, name)] = True
        height = int(r["height"])
        devices: list[dict] = []
        for d in r.get("devices") or []:
            dev = _device(d, name, site, height, node_site, errors)
            key = dev["ref"] if dev["kind"] == "node" else None
            if key and key in placed:
                errors.append(f"устройство «{key}» указано в стойке «{name}» дважды" if placed[key] == name else
                              f"устройство «{key}» указано дважды: стойки «{placed[key]}» и «{name}»")
            elif key:
                placed[key] = name
            devices.append(dev)
        _overlaps(name, devices, errors)
        devices.sort(key=lambda x: (-x["u"], x["side"], x["name"]))
        out.append({"name": name, "site": site, "row": r.get("row") or "", "title": r.get("title") or name,
                    "height": height, "devices": devices})
    out.sort(key=lambda x: (x["site"], x["row"], x["name"]))
    return out, errors


def _device(d: dict, rack: str, site: str, height: int, node_site: dict, errors: list[str]) -> dict:
    name, kind = d["name"], d["kind"]
    units = d.get("units")
    span = int(units or 1)
    where = f"стойка «{rack}», устройство «{name}»"
    if d["u"] + span - 1 > height:
        errors.append(f"{where}: {_span(d['u'], span)} выходит за высоту стойки {height}U")
    ref = d.get("ref")
    if kind == "node":
        if ref is None and name in node_site:
            ref = name
        if ref is not None and ref not in node_site:
            errors.append(f"{where}: нет узла «{ref}»")
        elif ref is not None and node_site[ref] != site:
            errors.append(f"стойка «{rack}»: узел {ref} — на площадке {node_site[ref]}")
    model = d.get("model")
    if model is not None and not (MODEL_RE.fullmatch(model) or SLUG_RE.fullmatch(model)):
        errors.append(f"{where}: модель «{model}» — нужно «Производитель/Модель» или slug библиотеки")
    return {"u": int(d["u"]), "units": int(units) if units is not None else None, "name": name, "kind": kind,
            "ref": ref, "model": model, "side": d.get("side") or "front"}


def _overlaps(rack: str, devices: list[dict], errors: list[str]) -> None:
    for side in ("front", "rear"):
        mine = sorted((d for d in devices if d["side"] == side), key=lambda d: d["u"])
        for i, a in enumerate(mine):
            a_top = a["u"] + (a["units"] or 1) - 1
            for b in mine[i + 1:]:
                if b["u"] > a_top:
                    break
                errors.append(f"стойка «{rack}»: «{a['name']}» ({_span(a['u'], a['units'] or 1)}) и «{b['name']}» "
                              f"({_span(b['u'], b['units'] or 1)}) занимают одни и те же U")
