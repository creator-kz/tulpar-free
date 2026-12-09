# SPDX-License-Identifier: BUSL-1.1
"""The API's reads of the site's racks (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.6):

* ``GET /racks`` — the racks of the seed with their devices, types, photos and remarks (``ozek.racks.view``);
* ``GET /racks/state`` — their live layer: power and state of the nodes in them (``ozek.racks.state``);
* ``GET /devicetypes?q=`` — the device library's types for a seed's ``model``.

Privilege ``hardware.read``, as the nodes' hardware: a node is seen where it holds for the node, the rest of a rack
(switches, storage, power) where it holds for the rack's site; an unseen device keeps only its place. The racks
change through the seed («Площадка»), not here."""
from __future__ import annotations

import time

from aiohttp import web

from .. import devicetypes, racks, topology
from ..security import rbac
from .ops import iso, operation
from .problems import Problem
from .res_reads import _ctx, _node_scopes, _reports, _state, alert_place

STALE_S = 180          # a snapshot older than this says nothing of power: three missed collections of the monitor
SEARCH_MAX = 50

FACE = {"type": ["object", "null"]}
DEVICE = {"type": "object", "required": ["id", "u", "units", "top", "side", "hidden", "faces"], "properties": {
    "id": {"type": "string"}, "u": {"type": "integer"}, "units": {"type": "integer"}, "top": {"type": "integer"},
    "side": {"enum": ["front", "rear"]}, "hidden": {"type": "boolean"},
    "faces": {"type": "object", "properties": {"front": FACE, "rear": FACE}},
    "kind": {"type": "string"}, "name": {"type": "string"}, "ref": {"type": ["string", "null"]},
    "type": {"type": ["object", "null"]}, "how": {"enum": ["seed", "dmi", "drawn"]},
    "full_depth": {"type": "boolean"}, "interfaces": {"type": "object"},
    "remarks": {"type": "array", "items": {"type": "string"}}}}
RACKS = {"type": "object", "required": ["items", "library", "warnings"], "properties": {
    "items": {"type": "array", "items": {"type": "object", "properties": {
        "name": {"type": "string"}, "site": {"type": "string"}, "row": {"type": "string"},
        "title": {"type": "string"}, "height": {"type": "integer"},
        "devices": {"type": "array", "items": DEVICE}}}},
    "library": {"type": "object", "properties": {"present": {"type": "boolean"},
                                                 "commit": {"type": ["string", "null"]}}},
    "warnings": {"type": "array", "items": {"type": "string"}}}}
STATE = {"type": "object", "required": ["at", "devices"], "properties": {
    "at": {"type": "string"}, "devices": {"type": "object", "additionalProperties": {
        "type": "object", "properties": {"power": {"enum": ["on", "off", "unknown"]},
                                         "state": {"enum": ["ok", "warn", "crit", "unknown"]}}}}}}
TYPES = {"type": "object", "required": ["items", "library"], "properties": {
    "items": {"type": "array", "items": {"type": "object", "properties": {
        "manufacturer": {"type": "string"}, "model": {"type": "string"}, "slug": {"type": "string"},
        "units": {"type": "number"}, "front": {"type": "boolean"}, "rear": {"type": "boolean"},
        "full_depth": {"type": ["boolean", "null"]}}}},
    "library": {"type": "object"}}}


def _visible(cfg: dict, call):
    def visible(rack: dict, d: dict) -> bool:
        if d.get("kind") == "node" and d.get("ref"):
            return call.grants.allowed("hardware.read", _node_scopes(cfg, d["ref"]))
        return call.grants.allowed("hardware.read", rbac.scopes_of(None, rack["site"]))
    return visible


async def _view(request: web.Request, call) -> tuple[dict, dict]:
    cfg = _state(request).model() or {}
    nodes = sorted({d["ref"] for r in cfg.get("racks") or [] for d in r.get("devices") or []
                    if d.get("kind") == "node" and d.get("ref")})
    nm = topology.node_map(cfg)
    names = sorted({nm[n]["cluster"] for n in nodes if n in nm and nm[n].get("cluster")})
    reps = await _reports(request).clusters(cfg, names) if names else {}
    from .. import nodereports

    systems = {}
    for n in nodes:
        entry = ((reps.get((nm.get(n) or {}).get("cluster")) or {}).get("nodes") or {}).get(n) or {}
        view = nodereports.hardware_view(entry.get("hardware"), entry.get("san"))
        systems[n] = (view or {}).get("system")
    return cfg, racks.view(cfg, devicetypes.load(), systems, _visible(cfg, call))


@operation("GET", "/racks", id="racks.list", privilege="hardware.read", kind="list",
           summary="Стойки площадки: устройства в них, модели и фото из библиотеки устройств", response=RACKS)
async def racks_list(request: web.Request, call) -> dict:
    _cfg, body = await _view(request, call)
    return body


@operation("GET", "/racks/state", id="racks.state", privilege="hardware.read", kind="list",
           summary="Живой слой стоек: питание и состояние узлов в них", response=STATE)
async def racks_state(request: web.Request, call) -> dict:
    cfg, body = await _view(request, call)
    store = _ctx(request).store
    snap = store.latest() if store is not None else None
    fresh = snap is not None and int(snap.get("age_s") or 0) <= STALE_S
    alerts = (store.alerts_active() or []) if store is not None else []
    by_node = racks.node_alerts(alerts, lambda a: alert_place(a, cfg)[0])
    out = racks.state(body, racks.node_power(snap), by_node, known=fresh)
    return {"at": iso(time.time()), **out}


@operation("GET", "/devicetypes", id="devicetypes.search", privilege="hardware.read", kind="list",
           summary="Библиотека устройств: модели по производителю и названию — для model в стойках seed",
           response=TYPES, params={"q": {"type": "string", "maxLength": 128},
                                   "limit": {"type": "integer", "minimum": 1, "maximum": SEARCH_MAX}})
async def devicetypes_search(request: web.Request, call) -> dict:
    lib = devicetypes.load()
    try:
        limit = int(request.query.get("limit", "20"))
    except ValueError:
        raise Problem(400, "bad-request", "limit — число от 1 до 50") from None
    if not 1 <= limit <= SEARCH_MAX:
        raise Problem(400, "bad-request", "limit — число от 1 до 50")
    found = lib.search(request.query.get("q", ""), limit) if lib is not None else []
    return {"items": [{"manufacturer": t.manufacturer, "model": t.model, "slug": t.slug, "units": t.units,
                       "front": t.front, "rear": t.rear, "full_depth": t.full_depth} for t in found],
            "library": {"present": lib is not None, "commit": lib.commit if lib else None}}
