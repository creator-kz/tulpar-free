# SPDX-License-Identifier: BUSL-1.1
"""Площадки и кластеры: clusters × sites, nodes with live state, quorum verdict, corosync latency (CLU-12), Ceph
failure domain; HA maintenance mode of a node; guest page with «Перенести на площадку»."""

from __future__ import annotations

import re

from aiohttp import web

from tulpar import ext

from ... import guestref, topology
from .. import apiclient, data, guestdata, pvedata, render
from .pve import _api_change

CLUSTER_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
VMID_RE = re.compile(r"^[1-9][0-9]{2,8}$")
HELP = (
    "Площадка — отдельный ЦОД (серверная); зоны — залы, ряды или стойки внутри неё. Узлы объединяются в кластеры "
    "EVI: кластер может охватывать до трёх площадок при задержке corosync не более 5 мс; при большом числе "
    "узлов площадка делится на несколько кластеров (по умолчанию до 24 узлов в кластере).\n"
    "Кворум: кластер работает, пока у него больше половины голосов. Вердикт показывает, переживёт ли кластер "
    "потерю любой площадки (для двух площадок нужен QDevice на третьей).\n"
    "Ceph: при трёх и более площадках копии данных размещаются по одной на площадку (домен отказа datacenter).\n"
    "Режим обслуживания: HA переносит с узла все HA-ресурсы и не размещает на нём новые до снятия режима. "
    "Из консоли он включается для узлов кластера контроллера; для других кластеров выполните на любом их узле "
    "ha-manager crm-command node-maintenance enable|disable <узел>.\n"
    "ВМ обычно работают в своей площадке; перенос между площадками выполняет оператор — откройте ВМ (поиск "
    "ниже или страница группы доступности) и выберите «Перенести на площадку»."
)


def _clu12(request: web.Request) -> dict | None:
    """Last CLU-12 result (corosync RTT inside each cluster) of the periodic cluster checks."""
    run = data.last_checks(request).get("cluster") or {}
    for c in run.get("checks") or []:
        if c.get("id") == "CLU-12":
            return {"status": c.get("status"), "hosts": c.get("hosts") or [], "ts": run.get("ts")}
    return None


def _model_or_page(request: web.Request, active: str, title: str):
    cfg, warnings, errors = data.model(request)
    if cfg is None:
        msg = ("Seed площадки ещё не создан — откройте мастер развёртывания." if not errors
               else "Seed содержит ошибки: " + "; ".join(errors))
        return None, warnings, render.page(request, "error.html", title=title, active=active, code=200,
                                           message=msg)
    return cfg, warnings, None


def _reach(cl: dict, me: str | None, status: dict) -> dict:
    """How the console reaches the nodes of a cluster (docs/STAGE22.md §2.1): its own node directly, every other one
    over its SSH channel of ozek-link — which of those are up, by the link's own status."""
    nodes = [str(n) for n in cl.get("nodes") or []]
    seen = status.get("nodes") if isinstance(status.get("nodes"), dict) else {}
    others = [n for n in nodes if n != me]
    up = [n for n in others if isinstance(seen.get(n), dict) and seen[n].get("up") is True]
    return {"direct": me if me in nodes else None, "total": len(others), "up": len(up),
            "down": [n for n in others if n not in up]}


def _live(crow: dict | None, nrows: list[dict]) -> dict:
    """The API's cluster and its nodes → what ``pvedata.node_rows`` and the page take (1.39.0, EVI's names): none of
    them — not the person's (no banner); the cluster not answering and its nodes gone — its words."""
    if crow is None and not nrows:
        return {"ok": False, "error": None}
    if crow is not None and crow.get("error") and not any(not n.get("stale") for n in nrows):
        return {"ok": False, "error": crow["error"], "reason": pvedata.reason(crow["id"], crow["error"])}
    quorate = (crow or {}).get("quorate")
    return {"ok": True, "error": None, "tls_warning": (crow or {}).get("tls_warning"),
            "nodes": [{"node": n.get("id"), "status": n.get("status"), "cpu": n.get("cpu"), "mem": n.get("mem_used"),
                       "maxmem": n.get("mem_total"), "uptime": n.get("uptime")} for n in nrows],
            "status": [] if quorate is None else [{"type": "cluster", "quorate": 1 if quorate else 0}],
            "maintenance": {n.get("id"): n["maintenance_state"] for n in nrows if n.get("maintenance_state")}}


async def _api_rows(request: web.Request, path: str) -> list[dict]:
    try:
        got, _w = await guestdata.rows(request, path)
    except web.HTTPException:
        return []
    return got


async def index(request: web.Request) -> web.Response:
    """1.39.0: the live state is the API's — its clusters and nodes with the person's rights, ozek-link's channels."""
    cfg, warnings, page = _model_or_page(request, "topology", "Площадки и кластеры")
    if page is not None:
        return page
    topo = topology.topology(cfg)
    sites = topology.sites(cfg)
    crows = {c.get("id"): c for c in await _api_rows(request, "/clusters")}
    nrows = await _api_rows(request, "/nodes")
    local = topology.local_cluster(cfg)
    clu12 = _clu12(request)
    ceph_on = bool(((cfg.get("components") or {}).get("ceph") or {}).get("enabled"))
    links, _why = await guestdata.soft(request, "/link")
    links = links or {}
    me = links.get("me")
    clusters = []
    for cl in topo["clusters"]:
        lv = _live(crows.get(cl["name"]), [n for n in nrows if n.get("cluster") == cl["name"]])
        snap = pvedata.snapshot_for(request, cfg, cl["name"]) if not lv.get("ok") else None
        rows = pvedata.node_rows(cfg, cl, lv, snap)
        for r in rows:
            if lv.get("ok"):
                r["maintenance"] = (lv.get("maintenance") or {}).get(r["name"])
        cells = {}
        for s in sites:
            in_site = [r for r in rows if r["site"] == s["name"]]
            known = [r for r in in_site if r["status"] != "nodata"]
            cells[s["name"]] = {"total": len(in_site), "online": sum(1 for r in in_site if r["status"] == "online"),
                                "known": bool(known)}
        verdict = topology.quorum_verdict(cl)
        c12 = None
        if clu12:  # the check runs on every node: show the evidence of this cluster's nodes
            mine = [h for h in clu12["hosts"] if h.get("host") in cl["nodes"]]
            c12 = dict(clu12, hosts=mine or clu12["hosts"])
        clusters.append({"c": cl, "live": lv, "rows": rows, "cells": cells, "verdict": verdict, "clu12": c12,
                         "quorate": pvedata.quorate(lv, snap), "local": cl["name"] == local,
                         "reach": _reach(cl, me, links),
                         "snapshot_ts": (snap or {}).get("ts") if snap and not lv.get("ok") else None})
    return render.page(
        request,
        "topology.html",
        title="Площадки и кластеры",
        active="topology",
        topo=topo,
        sites=sites,
        clusters=clusters,
        warnings=warnings,
        clu12=clu12,
        ceph_on=ceph_on,
        nodes_total=len(topology.nodes(cfg)),
        help=HELP,
    )


async def guest_lookup(request: web.Request) -> web.Response:
    cfg, _w, page = _model_or_page(request, "topology", "Площадки и кластеры")
    if page is not None:
        return page
    names = topology.cluster_names(cfg)
    cluster = request.query.get("cluster") or (names[0] if names else "")
    raw = request.query.get("vmid", "").strip()[:128]
    if cluster not in names or not raw:
        render.flash(request, "err", "Укажите кластер и имя ВМ.")
        raise web.HTTPFound("/topology#guest")
    try:                                        # 1.39.0: the API's lists with the person's rights
        guests, _w = await guestdata.evi_rows(request, "vm", cluster)
    except web.HTTPException:                   # the cluster does not answer: a number still opens the page
        guests = None
    try:
        if guests is not None:
            vmid = int(guestref.resolve(raw, guests)["vmid"])
        elif VMID_RE.fullmatch(raw):
            vmid = int(raw)
        else:
            raise guestref.GuestRefError(f"кластер {cluster} не отвечает — ВМ по имени не найти")
    except guestref.GuestRefError as exc:
        render.flash(request, "err", str(exc)[:1].upper() + str(exc)[1:])
        raise web.HTTPFound("/topology#guest") from None
    raise web.HTTPFound(f"/topology/{cluster}/guests/{vmid}")


def _cluster_vmid(request: web.Request, cfg: dict) -> tuple[str, int]:
    cluster = request.match_info["cluster"]
    if not CLUSTER_RE.fullmatch(cluster) or topology.cluster(cfg, cluster) is None:
        raise web.HTTPNotFound(text="нет такого кластера")
    raw = request.match_info["vmid"]
    if not VMID_RE.fullmatch(raw):
        raise web.HTTPNotFound(text="нет такой ВМ")
    return cluster, int(raw)


def _snapshot_ctx(request: web.Request, cfg: dict, ctx: dict) -> dict:
    """The cluster did not answer: the guest's place by the monitor's snapshot (the controller's own cluster)."""
    cluster, vmid = ctx["cluster"], ctx["vmid"]
    snap = pvedata.snapshot_for(request, cfg, cluster)
    guests = (snap or {}).get("guests") or []
    ctx["source"] = "snapshot" if snap else None
    g = next((_ha().normalize_guest(x) for x in guests if str(x.get("vmid")) == str(vmid)
              and x.get("type") in ("qemu", "lxc")), None)
    ctx["guest"] = g
    if g is not None:
        n = topology.node_map(cfg).get(g["node"]) or {}
        ctx["site"], ctx["zone"] = n.get("site"), n.get("zone")
        for grp in topology.groups(cfg, cluster):
            if any(m["vmid"] == vmid for m in _ha().members(grp, guests)):
                ctx["groups"].append(dict(grp, title=topology.policy_title(grp["policy"])))
    return ctx


def _base_ctx(cfg: dict, cluster: str, vmid: int) -> dict:
    titles = topology.site_titles(cfg)
    cl = topology.cluster(cfg, cluster)
    return {"cluster": cluster, "vmid": vmid, "guest": None, "error": None, "reason": None, "groups": [], "ha": None,
            "sites": [{"name": s, "title": titles.get(s, s)} for s in topology.nodes_by_site(cl)], "site": None,
            "zone": None, "source": None}


async def _guest_ctx(request: web.Request, cfg: dict, cluster: str, vmid: int) -> dict:
    """1.39.0: the guest's place from the API (``/guests/{c}/{vmid}/placement``, the person's rights); the cluster not
    answering — the monitor's snapshot, as before."""
    ctx = _base_ctx(cfg, cluster, vmid)
    try:
        got, note = await apiclient.read(request, f"/guests/{cluster}/{vmid}/placement")
    except apiclient.ApiProblem as p:
        if p.status == 404:
            return ctx
        if p.status == 403:
            raise web.HTTPForbidden(text=p.detail) from None
        ctx["error"], ctx["reason"] = p.detail, pvedata.reason(cluster, p.detail)
        return _snapshot_ctx(request, cfg, ctx)
    guestdata.noted(request, note)
    ctx.update({k: got.get(k) for k in ("guest", "groups", "ha", "sites", "site", "zone")}, source="api")
    return ctx



def _render_guest(request: web.Request, cfg: dict, ctx: dict, *, plan=None, back: str = "", status: int = 200):
    g = ctx.get("guest")
    title = f"ВМ {g['name']}" if g and g.get("name") else f"ВМ {ctx['vmid']}"
    return render.page(request, "guest.html", title=title, active="topology", status=status, plan=plan, back=back,
                       site_titles=topology.site_titles(cfg), **ctx)


async def guest(request: web.Request) -> web.Response:
    cfg, _w, page = _model_or_page(request, "topology", "ВМ")
    if page is not None:
        return page
    cluster, vmid = _cluster_vmid(request, cfg)
    ctx = await _guest_ctx(request, cfg, cluster, vmid)
    if ctx["guest"] is None and not ctx["error"]:
        raise web.HTTPNotFound(text="нет такой ВМ")
    from ..app import safe_local_path

    back = safe_local_path(request.query.get("back") or "")
    return _render_guest(request, cfg, ctx, back="" if back == "/" else back)


async def move(request: web.Request) -> web.Response:
    """Step 1: the plan of the move (target node, storage, group changes) from the API; the confirm form carries the
    site and the node."""
    cfg, _w, page = _model_or_page(request, "topology", "Перенос ВМ")
    if page is not None:
        return page
    cluster, vmid = _cluster_vmid(request, cfg)
    form = await request.post()
    from ..app import safe_local_path

    back = safe_local_path(str(form.get("back") or ""))
    back = "" if back == "/" else back
    site = str(form.get("site", ""))
    try:
        got, note = await apiclient.read(request, f"/guests/{cluster}/{vmid}/site-move", {"site": site})
    except apiclient.ApiProblem as p:
        if p.status == 404:
            raise web.HTTPNotFound(text="нет такой ВМ") from None
        if p.status == 403:
            raise web.HTTPForbidden(text=p.detail) from None
        ctx = await _guest_ctx(request, cfg, cluster, vmid)
        render.flash(request, "err", "Перенос невозможен: " + p.detail)
        return _render_guest(request, cfg, ctx, back=back, status=503)
    guestdata.noted(request, note)
    ctx = _base_ctx(cfg, cluster, vmid)
    ctx.update({k: got["placement"].get(k) for k in ("guest", "groups", "ha", "sites", "site", "zone")}, source="api")
    plan = got["plan"]
    return _render_guest(request, cfg, ctx, plan=plan, back=back, status=422 if plan["blockers"] else 200)


async def move_run(request: web.Request) -> web.Response:
    """Step 2: the move through the API — planned again on fresh data, the seed's pin_site groups, the HA rules, the
    migration; a plan that changed since it was confirmed is shown again."""
    cfg, _w, page = _model_or_page(request, "topology", "Перенос ВМ")
    if page is not None:
        return page
    cluster, vmid = _cluster_vmid(request, cfg)
    form = await request.post()
    from ..app import safe_local_path

    back = safe_local_path(str(form.get("back") or ""))
    back = "" if back == "/" else back
    site = str(form.get("site", ""))
    target = str(form.get("target", "")) or None
    here = back or f"/topology/{cluster}/guests/{vmid}"
    try:
        _st, got, _note = await apiclient.change(request, "POST", f"/guests/{cluster}/{vmid}/site-move",
                                                 {"site": site, **({"target": target} if target else {})})
    except apiclient.ApiProblem as p:
        plan = (p.extra or {}).get("plan")
        if plan is not None and p.status in (409, 422):
            ctx = await _guest_ctx(request, cfg, cluster, vmid)
            return _render_guest(request, cfg, ctx, plan=plan, back=back, status=p.status)
        exc = p.detail
        if (p.extra or {}).get("stage") in ("seed", "rules"):          # the core's own words: what is done already
            render.flash(request, "err", exc)
        elif p.status in (404, 503):
            render.flash(request, "err", "Перенос не выполнен: " + (exc if p.status == 503 else "ВМ не найдена"))
        else:
            render.flash(request, "err", f"Перенос не запущен: {exc}")
        raise web.HTTPFound(here) from None
    render.flash(request, "ok", str(got.get("message") or ""))
    raise web.HTTPFound(here)



async def maintenance(request: web.Request) -> web.Response:
    """HA maintenance mode of a node: ``ha-manager crm-command node-maintenance enable|disable <node>``."""
    cfg, _w, page = _model_or_page(request, "topology", "Режим обслуживания")
    if page is not None:
        return page
    cluster = request.match_info["cluster"]
    node = request.match_info["node"]
    cl = topology.cluster(cfg, cluster) if CLUSTER_RE.fullmatch(cluster) else None
    if cl is None or not NODE_RE.fullmatch(node) or node not in cl["nodes"]:
        raise web.HTTPNotFound(text="нет такого узла")
    form = await request.post()
    mode = str(form.get("mode", ""))
    if mode not in ("enable", "disable"):
        raise web.HTTPBadRequest(text="неизвестное действие")
    back = f"/topology#cl-{cluster}"
    # 1.27.0: through the integration API (ozek.manage.ha.maintenance: the controller's cluster only, the record of
    # the lifecycle's audit, the licence's «ha»)
    raise await _api_change(request, cluster, "POST", f"/nodes/{node}/maintenance", {"enable": mode == "enable"},
                            form=form, back=back, refusals="flash")


def _ha():
    """HA (availability groups, sites of a stretched cluster): a closed module (docs/STAGE17.md §4) — the pages that
    use it are routed only where it is installed."""
    return ext.module("ozek.availability")


def routes() -> list:
    out = [web.get("/topology", index)]
    if ext.has("ozek.availability") and ext.has("ozek.web.views.availability"):
        out += [
            web.get("/topology/guest", guest_lookup),
            web.get("/topology/{cluster}/guests/{vmid}", guest),
            web.post("/topology/{cluster}/guests/{vmid}/move", move),
            web.post("/topology/{cluster}/guests/{vmid}/move/run", move_run),
            web.post("/topology/{cluster}/nodes/{node}/maintenance", maintenance),
        ]
    return out

