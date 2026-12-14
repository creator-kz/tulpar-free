# SPDX-License-Identifier: BUSL-1.1
"""1.18.0 (docs/STAGE18.md §3): the frame of the console like the vSphere Client — the inventory tree in four views,
the panel of recent tasks and alarms, global search and the menu of an object's actions.

The pages stay rendered by the server (the access rules, the licence's gate and CSP as before); these are the JSON
endpoints of ``inv.js`` and the page of a search. Every list is cut by the person's rights the way the pages it leads
to are: a node by the scope of the session, a guest by its cluster, site or pool, a link only where its page opens.
A tree's branch is read when it is opened (one call of the cluster's API), never the whole site at once."""
from __future__ import annotations

import logging
import re
import time
from typing import Any

from aiohttp import web

from tulpar import ext

from ... import i18n, topology
from ...inventory import folders as F
from ...pve import PveApiError
from .. import access, data, guestdata, render
from . import pve as pvev

log = logging.getLogger("ozek.web")
# the views of the tree: the id, the title, the page that lists the same objects (the link without JavaScript)
VIEWS = (("hosts", "Узлы и кластеры", "/nodes"), ("vms", "ВМ и шаблоны", "/guests"),
         ("storage", "Хранилища", "/storages"), ("network", "Сети", "/network"))
RECENT_S = 3600                 # «Недавние задачи»: the console's jobs of the last hour
RECENT_MAX = 20
SEARCH_MAX = 50
ID_RE = re.compile(r"[A-Za-z0-9_.:@/-]{0,200}")
_GUEST_STATE = {"running": "ok", "paused": "warn", "suspended": "warn", "stopped": "muted"}


def _item(id_: str, label: str, kind: str, url: str | None, *, state: str = "", children: bool = False,
          hint: str = "") -> dict:
    return {"id": id_, "label": label, "kind": kind, "url": url, "state": state, "children": children, "hint": hint}


def _opens(request: web.Request, href: str | None) -> bool:
    """A link the session may follow (the decision of the access middleware by the path)."""
    if not href:
        return False
    grants = request.get("grants")
    if grants is None:
        return True
    ok = access.may_open(request, grants, href)
    return True if ok is None else ok


def _link(request: web.Request, href: str) -> str | None:
    return href if _opens(request, href) else None


def _sees_node(sc: Any, node: str) -> bool:
    return sc is None or sc.node(node)


async def _resources(request: web.Request, cfg: dict, cluster: str, kind: str) -> list[dict]:
    """The cluster's objects of ``kind`` (``node`` | ``vm`` | ``storage``) from the API's lists with the person's
    rights, named as EVI names them (1.39.0); the cluster not answering — 502 with the API's words."""
    try:
        got, warnings = await guestdata.evi_rows(request, kind, cluster)
    except web.HTTPException as exc:
        raise web.HTTPBadGateway(text=i18n._("кластер «{cluster}»: {why}", cluster=cluster,
                                             why=exc.text or exc.reason)) from None
    said = [w for w in warnings if f"«{cluster}»" in w]
    if not got and said:
        raise web.HTTPBadGateway(text=said[0])
    return got


def _guest_item(request: web.Request, cluster: str, g: dict) -> dict:
    vmid = g.get("vmid")
    kind = "template" if g.get("template") else ("lxc" if g.get("type") == "lxc" else "qemu")
    name = str(g.get("name") or vmid)
    return _item(f"guest:{cluster}/{vmid}", f"{name} ({vmid})", kind, _link(request, f"/guests/{cluster}/{vmid}"),
                 state=_GUEST_STATE.get(str(g.get("status")), "muted") if kind != "template" else "",
                 hint=str(g.get("node") or ""))


def _guests_seen(request: web.Request, cfg: dict, cluster: str, rows: list[dict]) -> list[dict]:
    return sorted((g for g in rows if g.get("vmid") is not None
                   and pvev.may_guest(request, "view", cfg, cluster, g)),
                  key=lambda g: (str(g.get("name") or ""), int(g.get("vmid") or 0)))


# --- the views ------------------------------------------------------------------------------------------------

async def _hosts(request: web.Request, cfg: dict, id_: str) -> list[dict]:
    """Sites → clusters (on the site) → nodes → VMs and containers."""
    sc = access.scope_of(request, cfg)
    clusters = [c for c in topology.clusters(cfg) if sc is None or sc.cluster(c["name"])
                or any(_sees_node(sc, n) for n in c["nodes"])]
    if not id_:
        out = []
        for s in topology.sites(cfg):
            if any(any(_sees_node(sc, n) for n in c["sites"].get(s["name"]) or []) for c in clusters):
                out.append(_item(f"site:{s['name']}", s["title"], "site", _link(request, f"/sites/{s['name']}"),
                                 children=True))
        return out
    if id_.startswith("site:"):
        site = id_[5:]
        return [_item(f"cluster:{c['name']}@{site}", c["name"], "cluster", _link(request, f"/clusters/{c['name']}"),
                      children=True)
                for c in clusters if any(_sees_node(sc, n) for n in c["sites"].get(site) or [])]
    if id_.startswith("cluster:"):
        name, _, site = id_[8:].partition("@")
        cl = next((c for c in clusters if c["name"] == name), None)
        if cl is None:
            return []
        names = [n for n in (cl["sites"].get(site) if site else cl["nodes"]) or [] if _sees_node(sc, n)]
        state = {}
        try:
            state = {str(r.get("node")): str(r.get("status")) for r in await _resources(request, cfg, name, "node")}
        except web.HTTPBadGateway:
            pass                       # the nodes are still the seed's: their state is unknown
        return [_item(f"node:{name}/{n}", n, "node", _link(request, f"/nodes/{name}/{n}"),
                      state={"online": "ok", "offline": "crit"}.get(state.get(n, ""), "muted"), children=True)
                for n in names]
    if id_.startswith("node:"):
        cluster, _, node = id_[5:].partition("/")
        if cluster not in topology.cluster_names(cfg):
            return []
        rows = await _resources(request, cfg, cluster, "vm")
        return [_guest_item(request, cluster, g) for g in _guests_seen(request, cfg, cluster, rows)
                if g.get("node") == node]
    return []


async def _vms(request: web.Request, cfg: dict, id_: str) -> list[dict]:
    """Clusters → folders → VMs and templates (the folders of «Папки и метки»)."""
    names = pvev._guest_clusters(request, cfg)
    if not id_:
        return [_item(f"vc:{c}", c, "cluster", _link(request, f"/guests?cluster={c}"), children=True) for c in names]
    cluster, _, fid = id_.partition(":")[2].partition("/")
    if cluster not in names:
        return []
    folders = cfg.get("folders") or []
    known = {int(f["id"]) for f in folders}
    guests = _guests_seen(request, cfg, cluster, await _resources(request, cfg, cluster, "vm"))
    by_folder: dict[int | None, list[dict]] = {}
    for g in guests:
        f = F.folder_of(F.split_tags(g.get("tags")))
        by_folder.setdefault(f if f in known else None, []).append(g)

    def total(f: dict) -> int:
        return sum(len(by_folder.get(i, [])) for i in F.subtree(folders, int(f["id"])))

    parent = int(fid) if fid.isdigit() else None
    if id_.startswith("folder:") and parent is None:
        return []
    out = [_item(f"folder:{cluster}/{f['id']}", str(f["name"]), "folder", _link(request, "/inventory"),
                 children=True, hint=str(total(f)))
           for f in F.children(folders).get(parent, []) if total(f)]
    out += [_guest_item(request, cluster, g) for g in by_folder.get(parent, [])]
    return out


async def _storage(request: web.Request, cfg: dict, id_: str) -> list[dict]:
    """Clusters → storages (a shared one once, a local one with its node)."""
    names = pvev._node_clusters(request, cfg)
    if not id_:
        return [_item(f"sc:{c}", c, "cluster", _link(request, f"/storages?cluster={c}"), children=True) for c in names]
    cluster = id_[3:] if id_.startswith("sc:") else ""
    if cluster not in names:
        return []
    sc = access.scope_of(request, cfg)
    out, shared = [], set()
    for s in sorted(await _resources(request, cfg, cluster, "storage"),
                    key=lambda x: (str(x.get("storage")), str(x.get("node")))):
        st, node = str(s.get("storage") or ""), str(s.get("node") or "")
        if not st or not _sees_node(sc, node):
            continue
        if s.get("shared"):
            if st in shared:
                continue
            shared.add(st)
            label = st
        else:
            label = f"{st} ({node})"
        out.append(_item(f"storage:{cluster}/{node}/{st}", label, "storage",
                         _link(request, f"/storages/{cluster}/{node}/{st}"),
                         state="ok" if s.get("status") == "available" else "crit"))
    return out


async def _network(request: web.Request, cfg: dict, id_: str) -> list[dict]:
    """Clusters → the SDN zones → their VNets (EVI's SDN, as «Сеть» shows it)."""
    names = pvev._visible_clusters(request, cfg)
    if not id_:
        return [_item(f"nc:{c}", c, "cluster", _link(request, f"/network/{c}/sdn"), children=True) for c in names]
    kind, _, rest = id_.partition(":")
    cluster, _, zone = rest.partition("/")
    if cluster not in names:
        return []
    if kind not in ("nc", "zone"):
        return []
    try:                                      # 1.39.0: the SDN of the cluster as the API reads it
        sdn = await guestdata.must(request, f"/sdn/{cluster}")
    except web.HTTPException as exc:
        raise web.HTTPBadGateway(text=i18n._("кластер «{cluster}»: {why}", cluster=cluster,
                                             why=exc.text or exc.reason)) from None
    if kind == "nc":
        return [_item(f"zone:{cluster}/{z.get('zone')}", str(z.get("zone")), "zone",
                      _link(request, f"/network/{cluster}/sdn?zone={z.get('zone')}"), children=True,
                      hint=str(z.get("type") or "")) for z in sdn.get("zones") or [] if z.get("zone")]
    return [_item(f"vnet:{cluster}/{v.get('vnet')}", str(v.get("vnet")), "vnet",
                  _link(request, f"/network/{cluster}/sdn?vnet={v.get('vnet')}"),
                  hint=str(v.get("alias") or v.get("tag") or ""))
            for v in sdn.get("vnets") or [] if v.get("zone") == zone and v.get("vnet")]


TREES = {"hosts": _hosts, "vms": _vms, "storage": _storage, "network": _network}


async def tree(request: web.Request) -> web.Response:
    """``GET /api/ui/tree/{view}?id=`` — the children of a branch (the roots without ``id``)."""
    view = request.match_info["view"]
    id_ = request.query.get("id", "")
    if view not in TREES or not ID_RE.fullmatch(id_):
        raise web.HTTPNotFound(text=i18n._("нет такого вида"))
    cfg, _w, _e = data.model(request)
    if cfg is None:
        return web.json_response({"items": [], "note": i18n._("seed площадки ещё не создан")})
    try:
        items = await TREES[view](request, cfg, id_)
    except web.HTTPBadGateway as exc:
        return web.json_response({"items": [], "error": exc.text})
    return web.json_response({"items": items})


_PAGE_RE = re.compile(r"/(sites|clusters|nodes|guests)/([A-Za-z0-9._-]{1,64})(?:/([A-Za-z0-9._-]{1,64}))?/?")


async def _path(request: web.Request, cfg: dict, view: str, url: str) -> dict:
    """Where the object of a page is in a view of the tree: the branches to open, then the item (``target``) —
    the inventory shows the object a person works with, as the vSphere Client selects it (1.18.0)."""
    m = _PAGE_RE.fullmatch(url)
    if not m:
        return {"ids": [], "target": None}
    kind, a, b = m.groups()
    clusters = {c["name"]: c for c in topology.clusters(cfg)}

    def site_of(cluster: str, node: str | None = None) -> str | None:
        sites = clusters[cluster]["sites"]
        return next((s for s, nodes in sites.items() if node is None or node in (nodes or [])), None)

    node = None
    if kind == "guests" and a in clusters and b and b.isdigit():
        rows = await _resources(request, cfg, a, "vm")
        g = next((x for x in _guests_seen(request, cfg, a, rows) if str(x.get("vmid")) == b), None)
        if g is None:
            return {"ids": [], "target": None}
        if view == "vms":
            folders = cfg.get("folders") or []
            parent = {int(f["id"]): (int(f["parent"]) if f.get("parent") is not None else None) for f in folders}
            chain, f = [], F.folder_of(F.split_tags(g.get("tags")))
            while f is not None and f in parent and len(chain) < 32:
                chain.insert(0, f"folder:{a}/{f}")
                f = parent[f]
            return {"ids": [f"vc:{a}", *chain], "target": f"guest:{a}/{b}"}
        node = str(g.get("node") or "")
    if view != "hosts":
        return {"ids": [], "target": None}
    if kind == "sites":
        return {"ids": [], "target": f"site:{a}"}
    if a not in clusters:
        return {"ids": [], "target": None}
    if kind == "clusters":
        site = site_of(a)
        return {"ids": [f"site:{site}"], "target": f"cluster:{a}@{site}"} if site else {"ids": [], "target": None}
    node = node if kind == "guests" else b
    site = site_of(a, node) if node else None
    if not site:
        return {"ids": [], "target": None}
    ids = [f"site:{site}", f"cluster:{a}@{site}"]
    if kind == "nodes":
        return {"ids": ids, "target": f"node:{a}/{node}"}
    return {"ids": [*ids, f"node:{a}/{node}"], "target": f"guest:{a}/{b}"}


async def path_json(request: web.Request) -> web.Response:
    """``GET /api/ui/path?view=&url=`` — the branches of a view to open for the object of a page (its own page)."""
    view, url = request.query.get("view", ""), request.query.get("url", "")
    from tulpar.web import app as core
    if core._session(request) is None:        # a public path (an ended session asks too): nothing without a session
        return web.json_response({"ids": [], "target": None})
    cfg, _w, _e = data.model(request)
    if view not in TREES or cfg is None or len(url) > 300:
        return web.json_response({"ids": [], "target": None})
    try:
        return web.json_response(await _path(request, cfg, view, url))
    except (web.HTTPBadGateway, PveApiError):
        return web.json_response({"ids": [], "target": None})


# --- recent tasks and alarms ----------------------------------------------------------------------------------

def recent(request: web.Request) -> dict:
    """The panel at the bottom: the console's jobs of the last hour and the active alerts the session may see —
    titles in the person's language. Never fails: a page is drawn without it rather than not at all."""
    out: dict[str, Any] = {"tasks": [], "alarms": [], "ts": int(time.time()),
                           "alarms_total": 0, "alarms_crit": 0, "alarms_pill": i18n._("Оповещений нет")}
    try:
        if _opens(request, "/jobs"):
            since = time.time() - RECENT_S
            for j in data.jobs(request).list(limit=RECENT_MAX):
                if float(j.get("created") or 0) < since and j.get("status") not in ("queued", "running"):
                    continue
                out["tasks"].append({"id": j["id"], "title": i18n.t(str(j.get("title") or j.get("kind"))),
                                     "status": j.get("status"), "state_title": i18n.t(render.STATE_LABELS.get(
                                         str(j.get("status")), ("muted", str(j.get("status"))))[1]),
                                     "state": render.STATE_LABELS.get(str(j.get("status")), ("muted", ""))[0],
                                     "progress": round(float(j.get("progress") or 0) * 100),
                                     "user": j.get("user") or "", "started": j.get("started") or j.get("created"),
                                     "url": f"/jobs/{j['id']}"})
        active = data.active_alerts(request)
        # the number of all of them, the header's too (the list stops at RECENT_MAX; the stand, 11.12.2026)
        out["alarms_total"] = len(active)
        out["alarms_crit"] = sum(1 for a in active if a.get("severity") == "critical")
        if active:
            out["alarms_pill"] = i18n._("Оповещения: {n}", n=len(active))
        for a in sorted(active, key=lambda a: (a.get("severity") != "critical",
                                               -float(a.get("since") or 0)))[:RECENT_MAX]:
            out["alarms"].append({"title": i18n.t(str(a.get("title") or a.get("key") or "")),
                                  "severity": a.get("severity") or "warning",
                                  "state": "crit" if a.get("severity") == "critical" else "warn",
                                  "since": a.get("since"), "object": a.get("node") or a.get("object") or "",
                                  "url": _link(request, "/alerts")})
    except Exception as exc:  # noqa: BLE001 - the frame never breaks a page
        log.warning("recent tasks and alarms: %s", exc)
    return out


async def recent_json(request: web.Request) -> web.Response:
    """``GET /api/ui/recent`` — refreshed by the panel every 10 s."""
    return web.json_response(recent(request), headers={"Cache-Control": "no-store"})


# --- an object's actions --------------------------------------------------------------------------------------

def _post(label: str, url: str, fields: dict[str, str], confirm: str = "") -> dict:
    return {"label": label, "post": url, "fields": fields, "confirm": confirm}


async def actions(request: web.Request) -> web.Response:
    """``GET /api/ui/actions?id=`` — the menu «Действия» of an object of the tree (and of its page): the pages of the
    object and the operations the session may run; an operation is a form the menu posts (with the session's CSRF
    token) to the very handler the page's button posts to — the same checks, the same journal."""
    id_ = request.query.get("id", "")
    if not ID_RE.fullmatch(id_):
        raise web.HTTPNotFound(text=i18n._("нет такого объекта"))
    cfg, _w, _e = data.model(request)
    items: list[dict] = []
    kind, _, rest = id_.partition(":")

    def link(label: str, href: str) -> None:
        if _opens(request, href):
            items.append({"label": i18n._(label), "href": href})

    if cfg and kind == "guest":
        cluster, _, vmid = rest.partition("/")
        if cluster in topology.cluster_names(cfg) and vmid.isdigit():
            g = next((x for x in await _resources(request, cfg, cluster, "vm") if str(x.get("vmid")) == vmid), None)
            if g is not None and pvev.may_guest(request, "view", cfg, cluster, g):
                base = f"/guests/{cluster}/{vmid}"
                link("Сводка", base)
                link("Мониторинг", f"/metrics/guests/{cluster}/{vmid}")
                if not g.get("template"):
                    link("Консоль", f"{base}/console")
                if pvev.may_guest(request, "vm.power", cfg, cluster, g) and not g.get("template"):
                    running = g.get("status") == "running"
                    acts = [("shutdown", "Выключить (ACPI)"), ("reboot", "Перезагрузить"),
                            ("stop", "Остановить принудительно")] if running else [("start", "Запустить")]
                    for act, label in acts:
                        confirm = "" if act == "start" else i18n._("{action}: {name}?", action=i18n._(label),
                                                                     name=str(g.get("name") or vmid))
                        items.append(_post(i18n._(label), f"{base}/power", {"action": act, "back": base}, confirm))
                link("Снимки", f"{base}?tab=snapshots")
                link("Резервные копии", f"{base}?tab=backup")
                link("Клонировать", f"{base}?tab=clone")
                link("Перенести", f"{base}?tab=migrate")
                link("Шаблон и удаление", f"{base}?tab=danger")
    elif cfg and kind == "node":
        cluster, _, node = rest.partition("/")
        if cluster in topology.cluster_names(cfg):
            link("Сводка", f"/nodes/{cluster}/{node}")
            link("Мониторинг", f"/metrics/nodes/{cluster}/{node}")
            link("Оборудование", f"/hardware/{node}")
            link("Задачи", f"/tasks?cluster={cluster}")
    elif cfg and kind == "storage":
        cluster, _, place = rest.partition("/")
        node, _, sid = place.partition("/")
        link("Сводка", f"/storages/{rest}")
        link("Содержимое", f"/storages/{rest}?tab=content")
        link("ВМ", f"/storages/{rest}?tab=vms")
        if ext.has("ozek.web.views.monitoring"):
            link("Мониторинг", f"/monitoring/storage/{sid}@{node}")
        link("Права", f"/storages/{rest}?tab=perms")
    elif kind == "site":
        link("Сводка", f"/sites/{rest}")
        link("Права", f"/sites/{rest}?tab=perms")
        link("Площадки и кластеры", "/topology")
    elif kind in ("cluster", "vc", "sc", "nc"):
        name = rest.partition("@")[0]
        link("Сводка", f"/clusters/{name}")
        link("Мониторинг", f"/monitoring?cluster={name}")
        link("Узлы", f"/nodes?cluster={name}")
        link("ВМ", f"/guests?cluster={name}")
        link("Права", f"/clusters/{name}?tab=perms")
    elif kind in ("zone", "vnet"):
        cluster, _, oid = rest.partition("/")
        if cfg and cluster in topology.cluster_names(cfg):
            link("Свойства", f"/network/{cluster}/sdn?{kind}={oid}")
            link("SDN кластера", f"/network/{cluster}/sdn")
            link("Межсетевой экран", f"/network/{cluster}/firewall")
            link("Сеть узлов", f"/network/{cluster}/nodes")
        link("IPAM фабрики", "/network/ipam")
    elif kind == "folder":
        link("Папки и метки", "/inventory")
    return web.json_response({"items": items})


# --- global search --------------------------------------------------------------------------------------------

def _reservations(v: Any) -> list[dict]:
    """The addresses the seed pins (IPAM segments' reservations: name, IP, MAC), wherever the seed keeps them."""
    out: list[dict] = []
    if isinstance(v, dict):
        for k, x in v.items():
            if k == "reservations" and isinstance(x, list):
                out += [r for r in x if isinstance(r, dict)]
            else:
                out += _reservations(x)
    elif isinstance(v, list):
        for x in v:
            out += _reservations(x)
    return out


async def find(request: web.Request, q: str) -> list[dict]:
    """Objects whose name, VMID, IP, MAC or tag holds ``q`` (case aside): nodes, VMs and containers, storages,
    pinned addresses — the session's own."""
    q = q.strip().lower()
    if len(q) < 2:
        return []
    cfg, _w, _e = data.model(request)
    if cfg is None:
        return []
    sc = access.scope_of(request, cfg)
    out: list[dict] = []
    for n in topology.nodes(cfg):
        if _sees_node(sc, n["name"]) and (q in n["name"].lower() or q in str(n.get("ip") or "")):
            out.append(_item(f"node:{n['cluster']}/{n['name']}", n["name"], "node",
                             _link(request, f"/nodes/{n['cluster']}/{n['name']}"), hint=str(n.get("ip") or "")))
    names = pvev._guest_clusters(request, cfg)
    try:                                      # 1.39.0: the API's lists, every cluster at once
        guests, _w = await guestdata.evi_rows(request, "vm")
        storages, _w = await guestdata.evi_rows(request, "storage")
    except web.HTTPException:
        guests, storages = [], []
    for c in names:
        for g in _guests_seen(request, cfg, c, [r for r in guests if r.get("cluster") == c]):
            tags = F.shown(F.split_tags(g.get("tags")))
            if q in str(g.get("name") or "").lower() or q == str(g.get("vmid")) or any(q in t.lower() for t in tags):
                out.append(_guest_item(request, c, g))
        if c in pvev._node_clusters(request, cfg):
            for s in storages:
                if s.get("cluster") == c and q in str(s.get("storage") or "").lower() \
                        and _sees_node(sc, str(s.get("node"))):
                    st, node = str(s["storage"]), str(s.get("node"))
                    out.append(_item(f"storage:{c}/{node}/{st}", f"{st} ({node})", "storage",
                                     _link(request, f"/storages/{c}/{node}/{st}")))
    for r in _reservations(cfg.get("components") or {}):
        hay = " ".join(str(r.get(k) or "") for k in ("name", "ip", "mac")).lower()
        if q in hay:
            out.append(_item(f"address:{r.get('ip')}", f"{r.get('name') or ''} {r.get('ip') or ''}".strip(),
                             "address", _link(request, "/network/ipam"), hint=str(r.get("mac") or "")))
    return out[:SEARCH_MAX]


async def search_json(request: web.Request) -> web.Response:
    """``GET /api/ui/search?q=`` — the suggestions of the header's search."""
    return web.json_response({"items": await find(request, request.query.get("q", "")[:100])})


async def search_page(request: web.Request) -> web.Response:
    """``GET /search?q=`` — the same search without JavaScript."""
    q = request.query.get("q", "")[:100]
    return render.page(request, "search.html", title="Поиск", active="search", q=q, results=await find(request, q))


def view_titles() -> list[dict]:
    """The views of the tree for the template (titles said by the template)."""
    return [{"id": v, "title": t, "href": h} for v, t, h in VIEWS]


def routes() -> list:
    access.register("R", "view", "/api/ui/tree/{view}", "/api/ui/recent", "/api/ui/actions", "/api/ui/search",
                    "/search", "/api/ui/path")
    return [
        web.get("/api/ui/tree/{view}", tree),
        web.get("/api/ui/path", path_json),
        web.get("/api/ui/recent", recent_json),
        web.get("/api/ui/actions", actions),
        web.get("/api/ui/search", search_json),
        web.get("/search", search_page),
    ]
