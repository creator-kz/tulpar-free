# SPDX-License-Identifier: BUSL-1.1
"""The API's reads of the site's racks (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.6):

* ``GET /racks`` — the racks of the seed with their devices, types, photos and remarks (``ozek.racks.view``);
* ``GET /racks/state`` — their live layer (``ozek.racks.state``): power, state and load of the nodes (the monitor),
  their ports, disks and hottest sensor (their reports and one query of the site's TSDB, kept ``LIVE_TTL`` seconds and
  never waited on longer than ``LIVE_TIMEOUT``), a storage's paths from the nodes' SAN reports (1.53.0); ``?node=``
  — one node, as its page shows it (``node:<name>``), in a rack or not;
* ``GET /devicetypes?q=`` — the device library's types for a seed's ``model``.

Privilege ``hardware.read``, as the nodes' hardware: a node is seen where it holds for the node, the rest of a rack
(switches, storage, power) where it holds for the rack's site; an unseen device keeps only its place. The racks
change through the seed («Площадка»), not here."""
from __future__ import annotations

import asyncio
import logging
import time

from aiohttp import web

from .. import devicetypes, nodereports, racks, topology
from ..security import rbac
from ..web import data as web_data
from .ops import iso, operation
from .problems import Problem
from .res_reads import _ctx, _node_scopes, _reports, _state, alert_place

log = logging.getLogger(__name__)

STALE_S = 180          # a snapshot older than this says nothing of power: three missed collections of the monitor
SEARCH_MAX = 50
LIVE_TTL = 4.0         # s: the pages ask every 5 s — each poll a fresh answer, several pages one question
LIVE_TIMEOUT = 4.0     # s: a slow TSDB costs a poll its live values, never the poll

FACE = {"type": ["object", "null"]}
DEVICE = {"type": "object", "required": ["id", "u", "units", "top", "side", "hidden", "faces"], "properties": {
    "id": {"type": "string"}, "u": {"type": "integer"}, "units": {"type": "integer"}, "top": {"type": "integer"},
    "side": {"enum": ["front", "rear"]}, "hidden": {"type": "boolean"},
    "faces": {"type": "object", "properties": {"front": FACE, "rear": FACE}},
    "kind": {"type": "string"}, "name": {"type": "string"}, "ref": {"type": ["string", "null"]},
    "type": {"type": ["object", "null"]}, "how": {"enum": ["seed", "dmi", "drawn"]},
    "full_depth": {"type": "boolean"}, "interfaces": {"type": "object"},
    "remarks": {"type": "array", "items": {"type": "string"}},
    "luns": {"type": "array", "items": {"type": "string"}}}}
RACKS = {"type": "object", "required": ["items", "library", "warnings"], "properties": {
    "items": {"type": "array", "items": {"type": "object", "properties": {
        "name": {"type": "string"}, "site": {"type": "string"}, "row": {"type": "string"},
        "title": {"type": "string"}, "height": {"type": "integer"},
        "devices": {"type": "array", "items": DEVICE}}}},
    "library": {"type": "object", "properties": {"present": {"type": "boolean"},
                                                 "commit": {"type": ["string", "null"]}}},
    "warnings": {"type": "array", "items": {"type": "string"}}}}
PORT = {"type": "object", "properties": {
    "name": {"type": "string"}, "kind": {"enum": ["eth", "fc"]}, "link": {"type": ["boolean", "null"]},
    "speed": {"type": ["integer", "null"]}, "bps": {"type": ["number", "null"]}}}
STATE = {"type": "object", "required": ["at", "devices"], "properties": {
    "at": {"type": "string"}, "devices": {"type": "object", "additionalProperties": {
        "type": "object", "properties": {
            "power": {"enum": ["on", "off", "unknown"]}, "state": {"enum": ["ok", "warn", "crit", "unknown"]},
            "load": {"type": ["number", "null"]}, "temp": {"type": ["number", "null"]},
            "ports": {"type": "array", "items": PORT},
            "disks": {"type": "array", "items": {"type": "object", "properties": {
                "name": {"type": "string"}, "busy": {"type": ["number", "null"]}}}},
            "paths": {"type": "array", "items": {"type": "object", "properties": {
                "node": {"type": "string"}, "usable": {"type": "integer"}, "total": {"type": "integer"},
                "state": {"enum": ["ok", "warn", "crit"]}}}},
            "luns": {"type": "integer"}}}}}}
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


async def _entries(request: web.Request, cfg: dict, names: list[str]) -> dict[str, dict]:
    """The report entries of the nodes of the clusters ``names`` (the same cached reads as ``/hardware``)."""
    reps = await _reports(request).clusters(cfg, sorted(set(names))) if names else {}
    out: dict[str, dict] = {}
    for rep in reps.values():
        out.update((rep or {}).get("nodes") or {})
    return out


async def _view(request: web.Request, call) -> tuple[dict, dict, dict[str, dict]]:
    """The model, the racks' view and the report entries it read: of the clusters of the racks' nodes, of every
    cluster when a storage names its LUNs (any node may have paths to it)."""
    cfg = _state(request).model() or {}
    devs = [d for r in cfg.get("racks") or [] for d in r.get("devices") or []]
    nodes = sorted({d["ref"] for d in devs if d.get("kind") == "node" and d.get("ref")})
    nm = topology.node_map(cfg)
    if any(d.get("luns") for d in devs):
        names = topology.cluster_names(cfg)
    else:
        names = [nm[n]["cluster"] for n in nodes if n in nm and nm[n].get("cluster")]
    entries = await _entries(request, cfg, names)
    systems = {}
    for n in nodes:
        entry = entries.get(n) or {}
        view = nodereports.hardware_view(entry.get("hardware"), entry.get("san"))
        systems[n] = (view or {}).get("system")
    return cfg, racks.view(cfg, devicetypes.load(), systems, _visible(cfg, call)), entries


class _LiveCache:
    """The TSDB's last answer to the racks' live query (one per API process) and the question still out, if any: a
    question holds a thread of the console's pool until the TSDB answers or the client gives up (20 s) — a hung TSDB
    is asked once, not once a poll."""

    def __init__(self) -> None:
        self.at = float("-inf")
        self.data: dict[str, dict] = {}
        self.lock = asyncio.Lock()
        self.out: asyncio.Future | None = None


def _forget(fut: asyncio.Future) -> None:
    """A question answered after its poll gave up on it: its failure, if any, read here (not logged as unread)."""
    if not fut.cancelled():
        fut.exception()


async def _tsdb_live(request: web.Request) -> dict[str, dict]:
    """``racks.parse_live`` of the site's TSDB, asked at most every ``LIVE_TTL`` s and waited on at most
    ``LIVE_TIMEOUT`` s; ``{}`` — no TSDB, or it did not answer (the live values read as unknown)."""
    from ..metrics.client import MetricsError

    st = _state(request)
    cache = getattr(st, "racks_live", None)
    if cache is None:
        cache = st.racks_live = _LiveCache()
    async with cache.lock:
        now = st.clock()
        if now - cache.at < LIVE_TTL:
            return cache.data
        got: dict[str, dict] = {}
        if cache.out is not None and not cache.out.done():
            cache.at, cache.data = now, got      # the last question is still out: no new one, nothing known now
            return got
        try:
            cli = web_data.metrics(request)
        except Exception:  # noqa: BLE001 - a broken secret store: no TSDB for the racks
            cli = None
        if cli is not None:
            cache.out = asyncio.ensure_future(cli.query(racks.LIVE_QUERY))
            cache.out.add_done_callback(_forget)
            try:
                got = racks.parse_live(await asyncio.wait_for(asyncio.shield(cache.out), LIVE_TIMEOUT))
            except (MetricsError, OSError, TimeoutError) as exc:
                log.debug("the racks' live query: %s", exc)
        cache.at, cache.data = now, got
        return got


async def _live(request: web.Request, cfg: dict, call, view: dict, entries: dict[str, dict], snap: dict | None,
                fresh: bool) -> racks.Live:
    """What the console knows of the racks' devices beyond power and alerts, for this caller: the hardware of the
    nodes it sees in the view, the SAN paths of every node read."""
    min_paths = int(((cfg.get("storage") or {}).get("san") or {}).get("min_paths") or 2)
    shown = {d["ref"] for r in view.get("items") or [] for d in r["devices"]
             if not d.get("hidden") and d.get("kind") == "node" and d.get("ref")}
    hw, sans = racks.report_views(entries, _state(request).clock(), min_paths, shown)
    tsdb = await _tsdb_live(request)
    nodes = {n: {"temp": (tsdb.get(n) or {}).get("temp"), "ports": racks.node_ports(view, ok, tsdb.get(n)),
                 "disks": racks.node_disks(view, tsdb.get(n))} for n, (view, ok) in hw.items()}

    def seen(node: str) -> bool:
        return call.grants.allowed("hardware.read", _node_scopes(cfg, node))

    return racks.Live(load=racks.node_load(snap) if fresh else {}, nodes=nodes,
                      paths=lambda luns: racks.storage_paths(luns, sans, seen))


@operation("GET", "/racks", id="racks.list", privilege="hardware.read", kind="list",
           summary="Стойки площадки: устройства в них, модели и фото из библиотеки устройств", response=RACKS)
async def racks_list(request: web.Request, call) -> dict:
    _cfg, body, _entries_read = await _view(request, call)
    return body


@operation("GET", "/racks/state", id="racks.state", privilege="hardware.read", kind="list",
           summary="Живой слой стоек: питание, состояние, нагрузка, нагрев, порты и диски узлов, пути к СХД",
           response=STATE, params={"node": {"type": "string", "pattern": nodereports.NODE_RE.pattern}})
async def racks_state(request: web.Request, call) -> dict:
    node = request.query.get("node")
    if node is not None:
        cfg, body, entries = await _one_node(request, call, node)
    else:
        cfg, body, entries = await _view(request, call)
    store = _ctx(request).store
    snap = store.latest() if store is not None else None
    fresh = snap is not None and int(snap.get("age_s") or 0) <= STALE_S
    alerts = (store.alerts_active() or []) if store is not None else []
    by_node = racks.node_alerts(alerts, lambda a: alert_place(a, cfg)[0])
    live = await _live(request, cfg, call, body, entries, snap, fresh)
    out = racks.state(body, racks.node_power(snap), by_node, known=fresh, live=live)
    return {"at": iso(time.time()), **out}


async def _one_node(request: web.Request, call, node: str) -> tuple[dict, dict, dict[str, dict]]:
    """``?node=``: the node as its page shows it — ``node:<name>``; an unknown node and one the caller may not read
    are alike: «нет такого узла»."""
    if not nodereports.NODE_RE.fullmatch(node):
        raise Problem(400, "bad-request", "node — имя узла: латиница, цифры, «.» и «-»")
    cfg = _state(request).model() or {}
    nm = topology.node_map(cfg)
    if node not in nm or not call.grants.allowed("hardware.read", _node_scopes(cfg, node)):
        raise Problem(404, "not-found", "нет такого узла")
    entries = await _entries(request, cfg, [nm[node]["cluster"]] if nm[node].get("cluster") else [])
    view = {"items": [{"devices": [{"id": f"node:{node}", "kind": "node", "ref": node, "hidden": False}]}]}
    return cfg, view, {node: entries[node]} if node in entries else {}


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
