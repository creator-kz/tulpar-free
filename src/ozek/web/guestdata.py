# SPDX-License-Identifier: BUSL-1.1
"""The VM pages read through the integration API (1.38.0, docs/STAGE38.md §3).

Each read goes through the API with the person's token (``apiclient.read``); the service down — the same operation
in the console, and the page says so once (a warning). A refusal of the API is the page's: the guest itself refused or
absent — 403/404; a secondary read refused or failing — a line of the page's errors. Nothing here reads EVI.

The answers are mapped for the templates, which name EVI's fields (``maxmem``, ``hastate``, ``qemu``/``lxc``…)."""
from __future__ import annotations

import asyncio
import re
from typing import Any

from aiohttp import web

from ..inventory import folders as F
from . import apiclient, render

CLUSTER_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
VMID_RE = re.compile(r"^[1-9][0-9]{2,8}$")
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
PLURAL = {"qemu": "vms", "lxc": "containers"}
PAGE = 1000                                     # the inventory's page: the API's most


def noted(request: web.Request, note: str | None) -> None:
    """The service did not answer: the page says so once (the reads were the console's own)."""
    if note and not request.get("api_note_said"):
        request["api_note_said"] = True
        render.flash(request, "warn", note)


async def must(request: web.Request, path: str, params: dict | None = None) -> dict:
    """A read the page cannot do without: the API's refusal is the page's (404, 403, 503)."""
    try:
        body, note = await apiclient.read(request, path, params)
    except apiclient.ApiProblem as p:
        if p.status == 404:
            raise web.HTTPNotFound(text=p.detail) from None
        if p.status == 403:
            raise web.HTTPForbidden(text=p.detail) from None
        if p.status == 400:
            raise web.HTTPBadRequest(text=p.detail) from None
        raise web.HTTPServiceUnavailable(text=p.detail) from None
    noted(request, note)
    return body


async def soft(request: web.Request, path: str, params: dict | None = None) -> tuple[dict | None, str | None]:
    """A read the page shows without: (the answer, None) or (None, why not)."""
    try:
        body, note = await apiclient.read(request, path, params)
    except apiclient.ApiProblem as p:
        return None, p.detail
    noted(request, note)
    return body, None


async def each(request: web.Request, want: dict[str, tuple[str, dict | None]]
               ) -> dict[str, tuple[dict | None, str | None]]:
    """``{key: (path, params)}`` read at once → ``{key: (answer or None, why not or None)}``."""
    keys = list(want)
    got = await asyncio.gather(*(soft(request, *want[k]) for k in keys))
    return dict(zip(keys, got, strict=True))


async def gather(request: web.Request, want: dict[str, tuple[str, dict | None]]) -> tuple[dict[str, Any], list[str]]:
    """``{key: (path, params)}`` read at once → (``{key: answer or None}``, the errors' texts)."""
    out, errors = {}, []
    for k, (body, err) in (await each(request, want)).items():
        out[k] = body
        if err:
            errors.append(err)
    return out, errors


async def rows(request: web.Request, path: str, params: dict | None = None) -> tuple[list[dict], list[str]]:
    """Every row of an inventory's list (its pages) → (the rows, its warnings: the clusters not answering)."""
    out: list[dict] = []
    warnings: list[str] = []
    q = dict(params or {}, limit=str(PAGE))
    while True:
        body = await must(request, path, q)
        out += [r for r in body.get("items") or [] if isinstance(r, dict)]
        warnings += [w for w in body.get("warnings") or [] if w not in warnings]
        if not body.get("next"):
            return out, warnings
        q["cursor"] = body["next"]


LISTS = {"node": ("/nodes",), "vm": ("/vms", "/containers"), "storage": ("/storages",)}


def _evi_row(kind: str, path: str, r: dict) -> dict:
    if kind == "node":
        return {"type": "node", "id": f"node/{r.get('id')}", "node": r.get("id"), "cluster": r.get("cluster"),
                "status": r.get("status"), "maxcpu": r.get("cpus"), "cpu": r.get("cpu"), "mem": r.get("mem_used"),
                "maxmem": r.get("mem_total"), "uptime": r.get("uptime")}
    if kind == "storage":
        return dict(storage_row(r), id=f"storage/{r.get('node')}/{r.get('storage')}")
    g = as_evi(dict(r, kind="container" if path == "/containers" else "vm"))
    g["tags"] = ";".join(F.with_folder(r.get("tags") or [], r.get("folder")))
    g["id"] = f"{g['type']}/{g['vmid']}"
    return g


async def evi_rows(request: web.Request, kind: str, cluster: str | None = None) -> tuple[list[dict], list[str]]:
    """The API's rows of ``kind`` — ``node``, ``vm`` (VMs and containers) or ``storage`` — of ``cluster`` (every one the
    person sees when None) with the names of EVI's ``/cluster/resources`` rows the pages were written for (1.39.0);
    the person's rights decide the rows. → (the rows, the clusters not answering). A list the person may read nowhere
    gives none; the API failing — its refusal, as :func:`must`."""
    flt = {"filter": f"cluster=={cluster}"} if cluster else None
    out: list[dict] = []
    warnings: list[str] = []
    for path in LISTS[kind]:
        try:
            got, said = await rows(request, path, flt)
        except web.HTTPForbidden:
            continue
        warnings += [w for w in said if w not in warnings]
        out += [_evi_row(kind, path, r) for r in got]
    return out, warnings


def where(cluster: str, vmid: str) -> None:
    if not (CLUSTER_RE.fullmatch(str(cluster)) and VMID_RE.fullmatch(str(vmid))):
        raise web.HTTPNotFound(text="нет такой ВМ")


def as_evi(g: dict) -> dict:
    """The API's guest (``/guests/…`` or a row of ``/vms``, ``/containers``) with the names of EVI's row."""
    gtype = g.get("type") or ("lxc" if g.get("kind") == "container" else "qemu")
    return {"vmid": g.get("vmid"), "name": g.get("name"), "node": g.get("node"), "status": g.get("status"),
            "type": gtype, "kind": gtype, "plural": PLURAL[gtype], "pool": g.get("pool"),
            "template": 1 if g.get("template") else 0, "lock": g.get("lock"), "hastate": g.get("ha"),
            "maxcpu": g.get("cpus"), "cpu": g.get("cpu"), "mem": g.get("mem_used"), "maxmem": g.get("mem_max"),
            "maxdisk": g.get("disk_max"), "uptime": g.get("uptime"), "site": g.get("site"), "folder": g.get("folder"),
            "tag_list": list(g.get("tags") or []), "scopes": tuple(g.get("scopes") or ()), "cluster": g.get("cluster")}


async def guest_of(request: web.Request, cluster: str, vmid: str, *, attempt: str | None = None) -> dict:
    """The guest ``vmid`` of ``cluster`` (a VM or a container), read on its node, as :func:`as_evi` names it;
    ``attempt`` — the privilege of the change it is read for (a guest not the person's is journaled as a refused
    attempt of it, as the change would be)."""
    where(cluster, vmid)
    return as_evi(await must(request, f"/guests/{cluster}/{vmid}", {"attempt": attempt} if attempt else None))


def storage_row(s: dict) -> dict:
    """A storage of the API's (``/storages`` or a guest's choices) with EVI's names: ``content`` as EVI writes it."""
    content = s.get("content")
    return {"storage": s.get("storage"), "node": s.get("node"), "plugintype": s.get("type"), "type": "storage",
            "shared": 1 if s.get("shared") else 0, "status": s.get("status"), "disk": s.get("used"),
            "maxdisk": s.get("total"), "cluster": s.get("cluster"), "site": s.get("site"),
            "content": ",".join(content) if isinstance(content, list) else str(content or "")}


def snapshot_row(s: dict) -> dict:
    """A snapshot of the API's with EVI's names (``snaptime``)."""
    return {"name": s.get("name"), "description": s.get("description"), "snaptime": s.get("time"),
            "vmstate": 1 if s.get("vmstate") else 0, "parent": s.get("parent")}
