# SPDX-License-Identifier: BUSL-1.1
"""Оборудование: per node CPU/RAM/NUMA, PCI devices with drivers, missing drivers and firmware load errors with
hints, NICs (driver, firmware, rings, speed), FC ports (WWPN/WWNN/state), iSCSI IQN and NVMe hostnqn with copy
buttons for the storage team — from the node reports (hardware.json + san.json, ozek.nodereports)."""

from __future__ import annotations

import logging
import time

from aiohttp import web

from ... import devicetypes, nodereports, racks, topology
from .. import apiclient, nodedata, render

log = logging.getLogger(__name__)
HELP = (
    "Данные — из отчётов узлов (hardware.json и san.json). Служба tulpar-node-report.timer обновляет их на каждом "
    "узле раз в 2 минуты и хранит в кластерной файловой системе. Узлы кластера контроллера консоль читает из этих "
    "файлов, узлы других кластеров — командой «tulpar node-report --dump» по SSH на головном узле кластера (ключ "
    "контроллера, строгая проверка ключа узла по /var/lib/tulpar/known_hosts). Неизменившийся отчёт узел "
    "переписывает раз в 10 минут, поэтому «данные 8 мин назад» — норма; отчёт старше 15 минут помечается как "
    "устаревший; «узел ещё не прислал отчёт» — на узле нет файла отчёта (служба не установлена или не запускалась).\n"
    "«Идентификаторы для СХД» — WWPN и WWNN портов FC, IQN инициатора iSCSI и hostnqn NVMe всех узлов: передайте "
    "их команде СХД для зонирования и маскирования LUN. Кнопка «Копировать» копирует значение в буфер обмена; без "
    "JavaScript выделите значение или весь список в поле внизу.\n"
    "Устройство без драйвера и ошибка загрузки микропрограммы (firmware) вызывают оповещения «Устройство без "
    "драйвера» и «Ошибка загрузки микропрограммы»; под каждым замечанием — что проверить. Кольцевые буферы сетевой "
    "карты меньше максимума отмечены: их увеличивает правило оптимизации (раздел «Оптимизация узлов»)."
)


def _row(cfg: dict, name: str, res: dict, now: float) -> dict:
    n = topology.node_map(cfg).get(name) or {}
    e = (res.get("nodes") or {}).get(name) or {}
    hw = nodereports.hardware_view(e.get("hardware"), e.get("san"))
    fr = nodereports.freshness(e, "hardware", now)
    return {"name": name, "cluster": n.get("cluster"), "site": n.get("site"), "ip": n.get("ip"),
            "controller": name == cfg.get("controller"), "fresh": fr, "fresh_san": nodereports.freshness(e, "san", now),
            "hw": hw, "cluster_ok": bool(res.get("ok")), "cluster_error": res.get("error"),
            "problems": bool(hw and (hw["missing"] or hw["firmware"]))}


def from_api(x: dict) -> dict:
    """A node of the integration API's «/hardware» as the page shows it."""
    hw = None
    if x.get("reported"):
        hw = {"cpu": {"model": x.get("cpu_model"), "sockets": x.get("sockets"), "cores": x.get("cores"),
                      "threads": x.get("threads")},
              "memory": {"total_bytes": x.get("memory_bytes")}, "numa": [None] * int(x.get("numa_nodes") or 0),
              "nics": x.get("nics") or [], "fc": x.get("fc") or [], "iqn": x.get("iqn"), "hostnqn": x.get("hostnqn"),
              "missing": x.get("missing") or [], "firmware": x.get("firmware") or []}
    fresh = {"state": x.get("fresh"), "collected": apiclient.epoch(x.get("collected")), "age_s": x.get("age_s"),
             "error": None, "doc_errors": [], "truncated": False}
    return {"name": x["id"], "cluster": x.get("cluster"), "site": x.get("site"), "ip": x.get("ip"),
            "controller": bool(x.get("controller")), "fresh": fresh, "hw": hw, "cluster_ok": bool(x.get("reports_ok")),
            "cluster_error": x.get("reports_error"), "problems": bool(hw and (hw["missing"] or hw["firmware"]))}


async def index(request: web.Request) -> web.Response:
    """1.24.0: the nodes read through the integration API, else the same operation in the console."""
    cfg, page = nodedata.model_or_page(request, "hardware", "Оборудование")
    if page is not None:
        return page
    f = nodedata.filters(request, cfg)
    nodes = nodedata.selected_nodes(cfg, f)
    try:
        body, note = await apiclient.read(request, "/hardware", {"limit": "1000"})
        got = {x["id"]: x for x in body.get("items") or []}
    except apiclient.ApiProblem as p:
        got, note = {}, p.detail
    rows = [from_api(got[n]) for n in nodes if n in got]
    reps = {r["cluster"]: {"error": r["cluster_error"]} for r in rows if r["cluster_error"]}
    shown = [r for r in rows if r["problems"]] if f["problems"] else rows
    fc = [p for r in rows if r["hw"] for p in r["hw"]["fc"]]
    tiles = {
        "reported": sum(1 for r in rows if r["fresh"]["state"] != "missing"), "total": len(rows),
        "stale": sum(1 for r in rows if r["fresh"]["state"] == "stale"),
        "missing": sum(len(r["hw"]["missing"]) for r in rows if r["hw"]),
        "firmware": sum(len(r["hw"]["firmware"]) for r in rows if r["hw"]),
        "fc_online": sum(1 for p in fc if p["online"]), "fc_total": len(fc),
    }
    wwpns = "\n".join(f"{r['name']} {p['host']} {p['wwpn']}" for r in rows if r["hw"] for p in r["hw"]["fc"]
                      if p["wwpn"])
    iqns = "\n".join(f"{r['name']} {r['hw']['iqn']}" for r in rows if r["hw"] and r["hw"]["iqn"])
    nqns = "\n".join(f"{r['name']} {r['hw']['hostnqn']}" for r in rows if r["hw"] and r["hw"]["hostnqn"])
    initiators = "\n".join(x for x in (iqns, nqns) if x)
    return render.page(
        request, "hardware.html", title="Оборудование", active="hardware", rows=shown, all_rows=rows, tiles=tiles,
        errors={c: r["error"] for c, r in reps.items() if r.get("error")}, multi=len(topology.cluster_names(cfg)) > 1,
        wwpns=wwpns, initiators=initiators, help=HELP, api_note=note, **nodedata.filter_ctx(cfg, f))


async def node(request: web.Request) -> web.Response:
    cfg, page = nodedata.model_or_page(request, "hardware", "Оборудование")
    if page is not None:
        return page
    name = request.match_info["node"]
    nm = topology.node_map(cfg)
    if not nodereports.NODE_RE.fullmatch(name) or name not in nm:
        raise web.HTTPNotFound(text="нет такого узла")
    cluster = nm[name]["cluster"]
    res = (await nodedata.reports(request, cfg, [cluster]))[cluster]
    r = _row(cfg, name, res, time.time())
    hw = r["hw"]
    fc_all = "\n".join(p["wwpn"] for p in (hw or {}).get("fc") or [] if p["wwpn"])
    # the lights of the chassis (1.21.0): a report not fresh — dark; remarks — amber; else green
    state = "off" if r["fresh"]["state"] != "ok" else ("warn" if r["problems"] else "ok")
    return render.page(request, "hardware_node.html", title=f"Оборудование узла {name}", active="hardware", r=r,
                       hw=hw, res=res, fc_all=fc_all, multi=len(topology.cluster_names(cfg)) > 1, chassis_state=state,
                       facade=await _facade(request, name, hw, state))


async def _facade(request: web.Request, name: str, hw: dict | None, chassis_state: str) -> dict | None:
    """1.52.0: the node's photo facade — its device in a rack (the hall's picture, live) or, outside the racks, its
    type by DMI; ``None`` — no photo of its front (own or a similar model's): the page draws its report instead."""
    try:
        return await _facade_of(request, name, hw, chassis_state)
    except apiclient.ApiProblem:
        return None
    except Exception:  # noqa: BLE001 - the facade is an addition: a failure of the racks keeps the page and its chassis
        log.exception("the facade of node %s", name)
        return None


async def _facade_of(request: web.Request, name: str, hw: dict | None, chassis_state: str) -> dict | None:
    body, _n = await apiclient.read(request, "/racks")
    device = next((d for r in body.get("items") or [] for d in r.get("devices") or []
                   if not d.get("hidden") and d.get("kind") == "node" and d.get("ref") == name), None)
    in_rack = device is not None
    if device is None:
        device = racks.node_device(name, devicetypes.load(), (hw or {}).get("system"))
    if device is None or not (device["faces"].get("front") or {}).get("photo"):
        return None
    # 1.53.0: the page asks for this node alone (``/racks/state?node=``) — in a rack or not, its id is node:<name>
    device = dict(device, id=f"node:{name}")
    # a node whose report is fresh is on; its remarks are its state — until the live layer answers
    st = {"power": "on" if chassis_state != "off" else "unknown",
          "state": {"ok": "ok", "warn": "warn"}.get(chassis_state, "unknown")}
    try:
        got, _n = await apiclient.read(request, "/racks/state", {"node": name})
        st = (got.get("devices") or {}).get(device["id"]) or st
    except apiclient.ApiProblem:
        pass
    return {"device": device, "state": st, "live": True, "in_rack": in_rack}


def routes() -> list:
    return [web.get("/hardware", index), web.get("/hardware/{node}", node)]
