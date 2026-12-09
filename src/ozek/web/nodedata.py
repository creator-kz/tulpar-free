# SPDX-License-Identifier: BUSL-1.1
"""Node reports for the pages «Оборудование», «СХД (SAN)», «Оптимизация узлов» (docs/STAGE2.md §6) and «Сетевая фабрика»
(docs/STAGE3.md §6).

Each cluster is read once per request (``reports`` caches the results in the request), all clusters concurrently,
through the integration API with the person's rights (1.39.0: ``/clusters/{cluster}/node-reports``; the service down —
the same operation in the console, the page says so once). The API reads the controller's cluster from
``/etc/pve/nodes/*/tulpar/*.json``, the others with ``tulpar node-report --dump`` over SSH (``ozek.nodereports.Source``,
injectable as ``create_app(nodereports=…)``).
Also the helpers the three pages share: the model check, the filters, and the lifecycle job that applies a component
again after its seed section changed.
"""
from __future__ import annotations

import asyncio

from aiohttp import web

from .. import topology
from . import apiclient, data, guestdata, render

CACHE_KEY = "tk_nodereports"


def model_or_page(request: web.Request, active: str, title: str):
    """(resolved model, None) or (None, the error page) when there is no valid seed."""
    cfg, _w, errors = data.model(request)
    if cfg is None:
        msg = ("Seed площадки ещё не создан — откройте мастер развёртывания." if not errors
               else "Seed содержит ошибки: " + "; ".join(errors))
        return None, render.page(request, "error.html", title=title, active=active, message=msg)
    return cfg, None


def visible_nodes(request: web.Request, cfg: dict) -> set[str] | None:
    """Nodes of the session's bindings (None — every node). The pages of nodes («Оборудование», «СХД»,
    «Оптимизация узлов») showed every cluster to a user of one before 1.13."""
    sc = data.scope(request)
    if sc is None:
        return None
    return {n["name"] for n in topology.nodes(cfg) if sc.node(n["name"])}


def cluster_names(request: web.Request, cfg: dict) -> list[str]:
    """Clusters of the model with a node of the session's bindings."""
    vis = visible_nodes(request, cfg)
    names = topology.cluster_names(cfg)
    if vis is None:
        return names
    nm = topology.node_map(cfg)
    have = {nm[n]["cluster"] for n in vis if n in nm}
    return [c for c in names if c in have]


OUT_OF_SCOPE = {"ok": False, "nodes": {}, "error": "кластер вне области ваших прав"}


async def _through_api(request: web.Request, cluster: str) -> dict:
    """One cluster's node reports through the API: refused (403, 404) — out of the person's scope; failing — as a
    cluster that did not answer, with the API's words."""
    try:
        body, note = await apiclient.read(request, f"/clusters/{cluster}/node-reports", {"fresh": "1"})
    except apiclient.ApiProblem as p:
        if p.status in (403, 404):
            return dict(OUT_OF_SCOPE)
        return {"cluster": cluster, "ok": False, "nodes": {}, "error": p.detail}
    guestdata.noted(request, note)
    return body


async def reports(request: web.Request, cfg: dict, names: list[str] | None = None) -> dict[str, dict]:
    """``{cluster: ozek.nodereports.Source.cluster() result}`` — every cluster read at most once per request;
    a cluster outside the session's bindings is not read."""
    allowed = set(cluster_names(request, cfg))
    names = list(names if names is not None else [c for c in topology.cluster_names(cfg) if c in allowed])
    out_of_scope = [n for n in names if n not in allowed]
    names = [n for n in names if n in allowed]
    cache = request.get(CACHE_KEY)
    if cache is None:
        cache = {}
        request[CACHE_KEY] = cache
    todo = [n for n in names if n not in cache]
    if todo:
        results = await asyncio.gather(*(_through_api(request, n) for n in todo))
        cache.update(zip(todo, results, strict=True))
    vis = visible_nodes(request, cfg)
    out = {n: cache[n] for n in names}
    if vis is not None:     # a cluster across sites: only the nodes of the user's sites
        out = {c: {**r, "nodes": {n: e for n, e in (r.get("nodes") or {}).items() if n in vis}} for c, r in out.items()}
    out.update({n: dict(OUT_OF_SCOPE) for n in out_of_scope})
    return out


def filters(request: web.Request, cfg: dict) -> dict:
    """Query filters ``cluster``, ``site``, ``node`` (values not in the model are ignored) and ``problems``."""
    q = request.query
    names = cluster_names(request, cfg)
    sites = [s["name"] for s in topology.sites(cfg)]
    vis = visible_nodes(request, cfg)
    nm = {k: v for k, v in topology.node_map(cfg).items() if vis is None or k in vis}
    return {"cluster": q.get("cluster", "") if q.get("cluster") in names else "",
            "site": q.get("site", "") if q.get("site") in sites else "",
            "node": q.get("node", "") if q.get("node") in nm else "",
            "problems": q.get("problems") in ("1", "on", "true"), "visible": vis}


def selected_nodes(cfg: dict, f: dict) -> list[str]:
    """Nodes of the model matching the filters, in seed order."""
    vis = f.get("visible")
    return [n["name"] for n in topology.nodes(cfg)
            if (not f.get("cluster") or n["cluster"] == f["cluster"]) and (not f.get("site") or n["site"] == f["site"])
            and (not f.get("node") or n["name"] == f["node"]) and (vis is None or n["name"] in vis)]


def clusters_of(cfg: dict, nodes: list[str]) -> list[str]:
    """Clusters (model order) that have at least one of ``nodes``."""
    nm = topology.node_map(cfg)
    wanted = {nm[n]["cluster"] for n in nodes if n in nm}
    return [c for c in topology.cluster_names(cfg) if c in wanted]


def filter_ctx(cfg: dict, f: dict) -> dict:
    """What the filter form needs: clusters, sites (title), nodes, current values."""
    vis = f.get("visible")
    nodes = [n for n in topology.nodes(cfg) if vis is None or n["name"] in vis]
    have = {n["cluster"] for n in nodes}
    return {"f": f, "cluster_names": [c for c in topology.cluster_names(cfg) if vis is None or c in have],
            "site_list": [s for s in topology.sites(cfg) if vis is None or s["name"] in {n["site"] for n in nodes}],
            "node_names": [n["name"] for n in nodes]}


def busy_redirect(request: web.Request, back: str, what: str) -> None:
    busy = data.busy(request)
    if busy:
        render.flash(request, "err", f"Сейчас выполняется «{busy['title']}». {what} — после её завершения.")
        raise web.HTTPFound(back)


def component_title(name: str) -> str:
    from tulpar.lifecycle import COMPONENTS

    return (COMPONENTS.get(name) or {}).get("title") or {"san": "СХД (SAN) и multipath",
                                                          "tuning": "Оптимизация узлов"}.get(name, name)


def start_reapply(request: web.Request, name: str) -> tuple[str | None, str | None]:
    """Apply a lifecycle component again (``reapply``; ``enable`` when it is not enabled yet) as a job after its seed
    section changed: ``(job id, None)`` or ``(None, Russian reason)``. The plan is checked first (blockers)."""
    from tulpar.lifecycle import COMPONENTS, LifecycleError

    meta = COMPONENTS.get(name)
    if meta is None:
        title = component_title(name)           # {title}: a title of ours, said in the reader's language
        return None, (f"компонент «{title}» ({name}) не поддерживается установленной версией Tulpar — обновите пакет "
                      f"tulpar и примените его в разделе «Компоненты»")
    lc = data.lifecycle(request)
    state = (lc.states().get(name) or {}).get("state")
    action = "reapply" if state == "enabled" else "enable"
    try:
        plan = lc.plan(name, action)
    except LifecycleError as exc:
        details = [str(d) for d in exc.details] if isinstance(exc.details, list) else []
        return None, str(exc) + (": " + "; ".join(details) if details else "")
    if plan["blockers"]:
        return None, "; ".join(plan["blockers"])
    verb = "Повторное применение" if action == "reapply" else "Включение"
    job = data.jobs(request).start("component", f"{verb}: {meta['title']}", lc.run, name, action,
                                   user=request.get("user"), params=None, mode="disable",
                                   playbook_runner=request.app.get("playbook_runner"))
    return job, None


def section(d: dict, key: str) -> dict:
    """``d[key]`` as a dict (created or replaced when absent / not a mapping) — for seed mutations."""
    v = d.get(key)
    if not isinstance(v, dict):
        v = {}
        d[key] = v
    return v


def after_api(request: web.Request, got: dict, component: str, saved: str, back: str) -> web.HTTPFound:
    """Flash + redirect after a seed change the integration API made (1.34.0): to the job that applies ``component``
    (the console's words), or back — the API's reason why it is not applied came as its note."""
    job = str((got.get("task") or {}).get("id") or "")
    if job:
        title = component_title(component)
        render.flash(request, "ok", f"{saved} Изменение применяется заданием «{title}»: после его завершения "
                                    f"обновлённые отчёты узлов появятся в течение 2 минут.")
        return web.HTTPFound(f"/jobs/{job}")
    render.flash(request, "ok", saved)
    return web.HTTPFound(back)


def after_save(request: web.Request, component: str, saved: str, back: str) -> web.HTTPFound:
    """Flash + redirect after a seed change: to the job that applies ``component`` or back with the reason."""
    job, why = start_reapply(request, component)
    if job:
        title = component_title(component)
        render.flash(request, "ok", f"{saved} Изменение применяется заданием «{title}»: после его завершения "
                                    f"обновлённые отчёты узлов появятся в течение 2 минут.")
        return web.HTTPFound(f"/jobs/{job}")
    render.flash(request, "ok", saved)
    render.flash(request, "warn", f"Изменение сохранено в seed, но не применено: {why}.")
    return web.HTTPFound(back)
