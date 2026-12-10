# SPDX-License-Identifier: BUSL-1.1
"""The inventory's operations (spec §6.4): ``/sites``, ``/clusters``, ``/nodes``, ``/vms``, ``/containers``,
``/storages``, ``/networks`` and one object of each. A list holds the objects where the kind's read privilege holds at
their scopes (``rbac.scopes_of``: down to one VM, a folder, a tag); an object out of one's scopes is «не найдено»."""
from __future__ import annotations

from aiohttp import web

from ..security import rbac
from . import query
from .audit import who
from .inventory import folder_chain
from .ops import operation
from .problems import Problem
from .query import Field, Spec

PAGES_KEPT = 32                 # the pages of one list kept with a snapshot of the inventory (whoever sees all of it)
PAGES_BYTES = 32 << 20          # and their bytes at most: the oldest go first; a page over a quarter of it is not kept
PRIVILEGE = {"site": "site.read", "cluster": "cluster.read", "node": "node.read", "vm": "vm.read",
             "container": "container.read", "storage": "storage.read", "network": "network.read"}
_S, _I, _F, _B, _L = "str", "int", "float", "bool", "list"
FIELDS: dict[str, dict[str, str]] = {
    "site": {"id": _S, "title": _S, "clusters": _L, "nodes": _I},
    "cluster": {"id": _S, "sites": _L, "nodes": _I, "nodes_online": _I, "quorate": _B, "error": _S, "tls_warning": _S},
    "node": {"id": _S, "cluster": _S, "site": _S, "ip": _S, "status": _S, "cpus": _I, "cpu": _F, "mem_used": _I,
             "mem_total": _I, "uptime": _I, "maintenance": _B, "maintenance_state": _S, "controller": _B,
             "stale": _B},
    "vm": {"id": _S, "cluster": _S, "vmid": _I, "name": _S, "node": _S, "site": _S, "pool": _S, "folder": _I,
           "tags": _L, "status": _S, "template": _B, "cpus": _I, "cpu": _F, "mem_used": _I, "mem_max": _I,
           "disk_max": _I, "netin": _I, "netout": _I, "diskread": _I, "diskwrite": _I, "uptime": _I, "ha": _S,
           "lock": _S, "stale": _B},
    "storage": {"id": _S, "cluster": _S, "node": _S, "site": _S, "storage": _S, "type": _S, "shared": _B, "status": _S,
                "used": _I, "total": _I, "content": _L, "stale": _B},
    "network": {"id": _S, "cluster": _S, "zone": _S, "vnet": _S, "tag": _I, "subnets": _L, "stale": _B},
}
FIELDS["container"] = FIELDS["vm"]
SPECS = {k: Spec({n: Field(n, t, sortable=t != _L) for n, t in v.items()}) for k, v in FIELDS.items()}
JSON = {_S: {"type": ["string", "null"]}, _I: {"type": ["integer", "null"]}, _F: {"type": ["number", "null"]},
        _B: {"type": ["boolean", "null"]}, _L: {"type": "array"}}
SCHEMAS = {k: {"type": "object", "required": ["id"], "properties": {n: JSON[t] for n, t in v.items()}}
           for k, v in FIELDS.items()}
LIST_PARAMS = {"filter": {"type": "string", "maxLength": 1024}, "fields": {"type": "string"},
               "sort": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
               "cursor": {"type": "string"}}
TITLES = {"site": "площадки", "cluster": "кластеры", "node": "узлы", "vm": "виртуальные машины",
          "container": "контейнеры", "storage": "хранилища", "network": "сети SDN (VNet и подсети)"}
ONE = {"site": "площадка", "cluster": "кластер", "node": "узел", "vm": "виртуальная машина",
       "container": "контейнер", "storage": "хранилище", "network": "сеть SDN"}


def scopes(kind: str, row: dict, inv) -> tuple[str, ...]:
    """The scopes an object of the inventory lies in (besides «/»): a network lies in its cluster and in every site the
    cluster spans, as the cluster itself does."""
    if kind == "site":
        return (f"/site/{row['id']}",)
    if kind == "cluster":
        return (f"/cluster/{row['id']}", *(f"/site/{s}" for s in row.get("sites") or ()))
    if kind in ("vm", "container"):
        return rbac.scopes_of(row["cluster"], row.get("site"), row.get("pool"), node=row.get("node"),
                              vmid=row.get("vmid"), folders=folder_chain(row.get("folder"), inv.folders),
                              tags=row.get("tags") or ())
    if kind in ("node", "storage"):
        return rbac.scopes_of(row["cluster"], row.get("site"), node=row["id"] if kind == "node" else row.get("node"))
    sites = next((c.get("sites") or () for c in inv.rows("cluster") if c["id"] == row["cluster"]), ())
    return (f"/cluster/{row['cluster']}", *(f"/site/{s}" for s in sites))


def visible(kind: str, call, inv) -> list[dict]:
    priv = PRIVILEGE[kind]
    if call.grants.allowed(priv, ("/",)):
        return inv.rows(kind)
    return [r for r in inv.rows(kind) if call.grants.allowed(priv, scopes(kind, r, inv))]


async def _inventory(request: web.Request, call):
    """The inventory — refreshed for a caller who changed EVI since its snapshot (1.38.0)."""
    return await request.app["api"].inventory.fresh(who(call)["user"])


def warnings(kind: str, call, inv, rows: list[dict]) -> list[str]:
    """The clusters not answering, named only to a caller who may see something in them: the list's privilege at
    «/», at the cluster or below it, at a site it spans — or an object of it in the list (a folder's, a tag's). The
    model missing — to everyone. No cluster with an error — no walk over the rows (each page asked it of them all)."""
    if not inv.errors:
        return []
    priv = PRIVILEGE[kind]
    shown = {r.get("cluster") for r in rows} if kind != "cluster" else {r["id"] for r in rows}
    out = []
    for c in sorted(inv.errors):
        if c and c not in shown:
            head = f"/cluster/{c}"
            sites = {f"/site/{s}" for r in inv.rows("cluster") if r["id"] == c for s in r.get("sites") or ()}
            if not any(priv in privs and (s == "/" or s == head or s.startswith(head + "/") or s in sites)
                       for s, privs in call.grants.by_scope.items()):
                continue
        out.append(inv.errors[c])
    return out


def _page_key(q: query.Query) -> tuple:
    return (q.qhash, q.limit, q.fields, repr(q.after))


def _list(kind: str):
    async def handler(request: web.Request, call) -> web.Response:
        q = query.parse(SPECS[kind], request.query)
        inv = await _inventory(request, call)
        rows = visible(kind, call, inv)
        # the orderings and the pages kept with the snapshot serve only who sees all of it (the same rows, the same
        # warnings): a narrower right orders and encodes its own part. A page kept is the same bytes for the next
        # walker — under load the event loop encoded the same pages for every walker (the lab's API load, 1.53.0)
        whole = rows is inv.rows(kind)
        kept = inv.pages(kind) if whole else None
        key = _page_key(q)
        hit = kept.get(key) if kept is not None else None
        if hit is None:
            body = query.run(q, rows, orders=inv.orders(kind) if whole else None)
            body["warnings"] = warnings(kind, call, inv, rows)
            hit = query.encode(body)
            if kept is not None and len(hit[0]) <= PAGES_BYTES // 4:
                while kept and (len(kept) >= PAGES_KEPT or
                                sum(len(raw) for raw, _tag in kept.values()) + len(hit[0]) > PAGES_BYTES):
                    kept.pop(next(iter(kept)))                    # the oldest
                kept[key] = hit
        resp = query.respond_raw(request, *hit)
        resp.headers["X-Tulpar-Inventory-Age"] = str(int(inv.age()))
        return resp
    return handler


def _one(kind: str, key):
    async def handler(request: web.Request, call) -> dict:
        inv = await _inventory(request, call)
        want = key(request.match_info)
        row = next((r for r in visible(kind, call, inv) if r["id"] == want), None)
        if row is None:
            raise Problem(404, "not-found", f"объект «{want}» ({ONE[kind]}) не найден или вне ваших областей")
        return row
    return handler


def _register() -> None:
    paths = {
        "site": ("/sites", "/sites/{id}", lambda m: m["id"]),
        "cluster": ("/clusters", "/clusters/{id}", lambda m: m["id"]),
        "node": ("/nodes", "/nodes/{id}", lambda m: m["id"]),
        "vm": ("/vms", "/vms/{cluster}/{vmid}", lambda m: f"{m['cluster']}/{m['vmid']}"),
        "container": ("/containers", "/containers/{cluster}/{vmid}", lambda m: f"{m['cluster']}/{m['vmid']}"),
        "storage": ("/storages", "/storages/{cluster}/{node}/{storage}",
                    lambda m: f"{m['cluster']}/{m['node']}/{m['storage']}"),
        "network": ("/networks", "/networks/{cluster}/{vnet}", lambda m: f"{m['cluster']}/{m['vnet']}"),
    }
    plural = {"site": "sites", "cluster": "clusters", "node": "nodes", "vm": "vms", "container": "containers",
              "storage": "storages", "network": "networks"}
    for kind, (many, one, key) in paths.items():
        operation("GET", many, id=f"{plural[kind]}.list", privilege=PRIVILEGE[kind], kind="list",
                  summary=f"Список: {TITLES[kind]}", params=LIST_PARAMS,
                  response={"type": "object", "required": ["items", "count", "next"], "properties": {
                      "items": {"type": "array", "items": SCHEMAS[kind]}, "count": {"type": "integer"},
                      "next": {"type": ["string", "null"]}, "warnings": {"type": "array"}}})(_list(kind))
        operation("GET", one, id=f"{plural[kind]}.get", privilege=PRIVILEGE[kind], kind="object",
                  summary=f"Один объект: {ONE[kind]}", response=SCHEMAS[kind])(_one(kind, key))


_register()
