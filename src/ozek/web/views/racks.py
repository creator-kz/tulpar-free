# SPDX-License-Identifier: BUSL-1.1
"""«Состояние» → «Стойки» (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.5): the
site's racks by site and row, spread out as a hall; a face — the front or the rear — of each rack drawn on the
server (``draw_racks``) with the devices' photos or drawings, and over them the live layer of ``racks.js``, which
asks ``/racks/state`` every 5 seconds. Both read the integration API (``/racks``, ``/racks/state``) with the
person's rights: a user of some clusters sees the places of the other nodes, not the nodes."""
from __future__ import annotations

from aiohttp import web

from ... import i18n, nodereports, topology
from .. import access, apiclient, nodedata, render

HELP = (
    "Стойки описываются в seed площадки (раздел racks): стойка — имя, площадка, ряд и высота в U, устройство — нижняя "
    "U, высота, вид (узел, коммутатор, СХД, ИБП/питание, прочее), узел консоли и модель. Модель узла консоль узнаёт "
    "сама по DMI сервера из отчёта об оборудовании.\n"
    "Изображение устройства — фото его стороны из библиотеки устройств (NetBox devicetype-library, CC0), которая "
    "едет в пакете консоли. Нет фото у модели — фото похожей модели того же семейства (≈, «похожая модель» в "
    "подсказке); нет и такой — рисунок по виду устройства.\n"
    "Живой слой: светодиод питания — зелёный (узел в сети), тёмный (не в сети), серый (неизвестно); ореол — янтарный "
    "(внимание) или красный (авария) по оповещениям узла. Порты узла (сзади) — зелёные со связью, мерцают с трафиком "
    "тем чаще, чем больше загружен канал; тёмные без связи, серые — неизвестно. Диски (спереди) — голубые, мерцают "
    "при работе. Нагрузка узла — шкала из шести делений и скорость вентиляторов рисунка; нагрев от 70 °C — марево над "
    "корпусом. СХД, у которой в seed названы LUN (luns), — по огоньку на узел: зелёный — все пути рабочие, янтарный — "
    "часть потеряна, красный — у узла путей нет. Коммутаторы и прочее консоль не ведёт: у них серый светодиод.\n"
    "Данные обновляются раз в 5 секунд; наведите на устройство — значения сейчас. «Плоский вид» убирает перспективу "
    "зала (выбор запоминается в этом браузере). При «уменьшении движения» в системе ничего не мерцает и не движется — "
    "значения видны ровным светом."
)
EXAMPLE = """racks:
  - name: A01
    row: A
    height: 42
    devices:
      - {u: 40, name: evi01, kind: node}
      - {u: 42, name: leaf-1, kind: switch, model: Juniper/EX4300-48T}
      - {u: 2, units: 2, name: ups-1, kind: power}"""
EMPTY = {"items": [], "library": {"present": False, "commit": None}, "warnings": []}


def _sites(cfg: dict, items: list[dict]) -> list[dict]:
    """Racks by site (in the seed's order of sites), then by row."""
    out = []
    for s in topology.sites(cfg):
        mine = [r for r in items if r["site"] == s["name"]]
        if not mine:
            continue
        rows: dict[str, list[dict]] = {}
        for r in mine:
            rows.setdefault(r.get("row") or "", []).append(r)
        out.append({"name": s["name"], "title": s.get("title") or s["name"],
                    "rows": [{"name": k, "racks": sorted(v, key=lambda r: r["name"])}
                             for k, v in sorted(rows.items())]})
    return out


async def index(request: web.Request) -> web.Response:
    cfg, page = nodedata.model_or_page(request, "racks", "Стойки")
    if page is not None:
        return page
    face = "rear" if request.query.get("face") == "rear" else "front"
    note = None
    try:
        body, note = await apiclient.read(request, "/racks")
        state, _n = await apiclient.read(request, "/racks/state")
    except apiclient.ApiProblem as p:
        body, state, note = EMPTY, {"devices": {}}, p.detail
    sites = _sites(cfg, body.get("items") or [])
    return render.page(request, "racks.html", title="Стойки", active="racks", sites=sites, face=face, state=state,
                       library=body.get("library") or EMPTY["library"], warnings=body.get("warnings") or [],
                       multi_site=len(sites) > 1, help=HELP, api_note=note, example=EXAMPLE)


async def state(request: web.Request) -> web.Response:
    """The live layer for ``racks.js``: the API's answer as it is — of the racks, or of one node (``?node=``, its
    page; a name that is no node's is «нет такого узла» here already)."""
    no_store = {"Cache-Control": "no-store"}
    node = request.query.get("node")
    params = None
    if node is not None:
        if not nodereports.NODE_RE.fullmatch(node):
            return web.json_response({"error": i18n.t("нет такого узла")}, status=404, headers=no_store)
        params = {"node": node}
    try:
        body, _n = await apiclient.read(request, "/racks/state", params)
    except apiclient.ApiProblem as p:
        return web.json_response({"error": p.detail}, status=p.status if p.status in (403, 404) else 502,
                                 headers=no_store)
    return web.json_response(body, headers=no_store)


def routes() -> list:
    access.register("R", "view", "/racks", "/racks/state")
    return [web.get("/racks", index), web.get("/racks/state", state)]
