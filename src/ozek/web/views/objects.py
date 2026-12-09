# SPDX-License-Identifier: BUSL-1.1
"""The objects of the inventory that had no page of their own (docs/STAGE18.md §3): a cluster and a site — their
summary and their tabs, the way a vSphere administrator reaches a cluster or a datacenter: Сводка, Мониторинг,
Настройка (HA, DRS, хранилища, сеть, межсетевой экран), Права, Узлы, ВМ, Хранилища, Сети. The tabs are the pages
the console has, filtered by the object; the summary and «Права» are new."""
from __future__ import annotations

from typing import Any

from aiohttp import web

from ... import topology
from ...security import rbac
from .. import access, data, guestdata, render
from . import pve as pvev

STATES = {"online": "ok", "offline": "crit", "unknown": "muted"}


def _cluster_or_404(cfg: dict | None, name: str) -> dict:
    cl = topology.cluster(cfg, name) if cfg else None
    if cl is None:
        raise web.HTTPNotFound(text="нет такого кластера")
    return cl


def _site_names(cfg: dict | None, cl: dict) -> list[str]:
    nm = topology.node_map(cfg)
    return sorted({(nm.get(n) or {}).get("site") for n in cl.get("nodes") or []} - {None})


def _sees_cluster(request: web.Request, cfg: dict | None, cl: dict) -> bool:
    """The session sees the cluster, or a site of its nodes (then only those nodes and their guests)."""
    grants = request.get("grants")
    return grants is None or access.may(grants, "view", cl["name"]) or any(
        access.may(grants, "view", site=s) for s in _site_names(cfg, cl))


async def _resources(request: web.Request, cfg: dict, cluster: str) -> tuple[list[dict], str | None]:
    """The cluster's nodes, guests and storages from the API's lists with the person's rights, named as EVI names
    them (1.39.0); the cluster not answering — none and the API's words."""
    out: list[dict] = []
    for kind in ("node", "vm", "storage"):
        try:
            got, warnings = await guestdata.evi_rows(request, kind, cluster)
        except web.HTTPException as exc:
            return [], exc.text or exc.reason
        said = [w for w in warnings if f"«{cluster}»" in w]
        if not got and said:
            return [], said[0]
        out += got
    return out, None


def _summary(request: web.Request, cfg: dict, cluster: str, res: list[dict]) -> dict:
    """What the cluster has of what the session may see: nodes (online), guests (running), storages."""
    nodes = [r for r in res if r.get("type") == "node" and pvev._may(request, "view", cfg, cluster, r.get("node"))]
    guests = [r for r in res if r.get("type") in ("qemu", "lxc") and not r.get("template")
              and pvev._may(request, "view", cfg, cluster, r.get("node"), r.get("pool"))]
    storages = {r.get("storage") for r in res if r.get("type") == "storage"
                and pvev._may(request, "view", cfg, cluster, r.get("node"))}
    return {"nodes": sorted(nodes, key=lambda r: r.get("node", "")),
            "online": sum(1 for r in nodes if r.get("status") == "online"),
            "guests": len(guests), "running": sum(1 for g in guests if g.get("status") == "running"),
            "storages": len(storages - {None})}


def _perms(request: web.Request, scopes: tuple[str, ...], where: dict[str, str]) -> tuple[list[dict], bool]:
    sec = request.app.get("security")
    policy = sec.config() if sec is not None else {}
    roles = rbac.role_table(policy)
    out = [{"subject": str(b.get("subject") or ""),
            "role_title": (roles.get(b.get("role")) or {}).get("title") or str(b.get("role") or ""),
            "scope": b.get("scope") or "/", "where": where.get(b.get("scope") or "/", b.get("scope") or "/")}
           for b in (policy.get("bindings") or []) if (b.get("scope") or "/") in scopes]
    out.sort(key=lambda p: (scopes.index(p["scope"]), p["subject"]))
    return access.bindings_seen(request, out), bool(policy.get("legacy_pve_admins", True))


async def cluster_page(request: web.Request) -> web.Response:
    cfg = data.model(request)[0]
    name = request.match_info["cluster"]
    cl = _cluster_or_404(cfg, name)
    if not _sees_cluster(request, cfg, cl):
        raise web.HTTPForbidden(text="Недостаточно прав: «Просмотр» для этого кластера.")
    tab = "perms" if request.query.get("tab") == "perms" else "summary"
    ctx: dict[str, Any] = {"cl": cl, "sites": _site_names(cfg, cl), "tab": tab,
                           "titles": topology.site_titles(cfg), "states": STATES}
    if tab == "summary":
        res, error = await _resources(request, cfg, name)
        ctx.update(sm=_summary(request, cfg, name, res), error=error)
    else:
        from ... import i18n
        where = {"/": i18n._("вся платформа"), f"/cluster/{name}": i18n._("кластер {cluster}", cluster=name)}
        where.update({f"/site/{s}": i18n._("площадка {site}", site=s) for s in ctx["sites"]})
        ctx["perms"], ctx["legacy_admins"] = _perms(request, ("/", f"/cluster/{name}") +
                                                    tuple(f"/site/{s}" for s in ctx["sites"]), where)
    return render.page(request, "cluster.html", title=f"Кластер {name}", active="topology", **ctx)


async def site_page(request: web.Request) -> web.Response:
    cfg = data.model(request)[0]
    name = request.match_info["site"]
    site = next((s for s in topology.sites(cfg) if s.get("name") == name), None)
    if site is None:
        raise web.HTTPNotFound(text="нет такой площадки")
    clusters = [c for c in topology.clusters(cfg) if name in _site_names(cfg, c)]
    grants = request.get("grants")
    seen = [c for c in clusters if _sees_cluster(request, cfg, c)]
    if grants is not None and not access.may(grants, "view", site=name) and not seen:
        raise web.HTTPForbidden(text="Недостаточно прав: «Просмотр» для этой площадки.")
    tab = "perms" if request.query.get("tab") == "perms" else "summary"
    nm = topology.node_map(cfg)
    ctx: dict[str, Any] = {"site": site, "tab": tab,
                           "clusters": [{"name": c["name"], "nodes": [n for n in c.get("nodes") or []
                                                                     if (nm.get(n) or {}).get("site") == name]}
                                        for c in seen]}
    if tab == "perms":
        from ... import i18n
        scopes = ("/", f"/site/{name}") + tuple(f"/cluster/{c['name']}" for c in seen)
        where = {"/": i18n._("вся платформа"), f"/site/{name}": i18n._("площадка {site}", site=name)}
        where.update({f"/cluster/{c['name']}": i18n._("кластер {cluster}", cluster=c["name"]) for c in seen})
        ctx["perms"], ctx["legacy_admins"] = _perms(request, scopes, where)
    return render.page(request, "site_object.html", title=site.get("title") or f"Площадка {name}", active="topology",
                       **ctx)


def routes() -> list:
    access.register("R", "view", "/clusters/{cluster}", "/sites/{site}")
    access.SITE_CHECKED.add("/clusters/{cluster}")      # a user of a site of the cluster: the handler decides
    return [web.get("/clusters/{cluster}", cluster_page), web.get("/sites/{site}", site_page)]
