# SPDX-License-Identifier: BUSL-1.1
"""HA of guests and a node's HA maintenance through the integration API (1.27.0, docs/STAGE27.md;
``ozek.manage.ha``): ``/vms|containers/{cluster}/{vmid}/ha`` — under HA or not, the state and the limits (the licence's
«change»); ``/nodes/{node}/maintenance`` — the node's HA maintenance (the licence's «ha»)."""
from __future__ import annotations

from aiohttp import web

from ..guests import core
from ..manage import ha
from ..security import rbac
from . import changes, etag
from .ops import operation
from .problems import Problem

CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}, "notes": {"type": "array"}}}
HA_BODY = {"type": "object", "additionalProperties": False, "properties": {
    "state": {"type": "string", "maxLength": 16}, "max_restart": {"type": "integer"},
    "max_relocate": {"type": "integer"}, "comment": {"type": "string", "maxLength": 1000}}}
STATE = {"type": "object", "required": ["cluster", "vmid", "sid", "managed"], "properties": {
    "cluster": {"type": "string"}, "vmid": {"type": "integer"}, "sid": {"type": "string"},
    "managed": {"type": "boolean"}, "state": {"type": ["string", "null"]},
    "max_restart": {"type": ["integer", "null"]}, "max_relocate": {"type": ["integer", "null"]},
    "comment": {"type": "string"}, "status": {"type": ["object", "null"]},
    "groups": {"type": "array", "items": {"type": "string"}}}}
SUMMARY = {
    "vms": {"get": "ВМ: HA — под управлением или нет, состояние, ограничения, группы доступности",
            "put": "ВМ: включить в HA или изменить состояние и ограничения перезапусков и переносов",
            "delete": "ВМ: исключить из HA (не члена группы доступности)"},
    "containers": {"get": "Контейнер: HA — под управлением или нет, состояние, ограничения, группы доступности",
                   "put": "Контейнер: включить в HA или изменить состояние и ограничения перезапусков и переносов",
                   "delete": "Контейнер: исключить из HA (не члена группы доступности)"},
    "maintenance": "Узел: режим обслуживания HA — включить или снять (кластер контроллера)",
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _settings(got: dict) -> dict | None:
    """1.31.0 (IaC): what the ETag of a guest's HA covers — what its PUT takes; not under HA — none."""
    return etag.pick(got, ("state", "max_restart", "max_relocate", "comment")) if got.get("managed") else None


def _register(plural: str, kind: str) -> None:
    base = f"/{plural}/{{cluster}}/{{vmid}}/ha"
    read = "vm.read" if kind == "qemu" else "container.read"
    priv = rbac.PLATFORM_OPS["ha.resource"]

    async def get(request: web.Request, call) -> web.Response:
        try:
            got = await ha.read(_env(request), changes.caller_of(call), request.match_info["cluster"],
                                request.match_info["vmid"], kind=kind)
        except core.Refused as exc:
            raise Problem(exc.status, exc.code, exc.detail) from None
        return etag.respond(got, _settings(got))

    async def now(env, caller, cluster, vmid):
        return _settings(await ha.read(env, caller, cluster, vmid, kind=kind))
    operation("GET", base, id=f"{plural}.ha.get",
              etag=True, privilege=read, kind="object", summary=SUMMARY[plural]["get"],
              response=STATE)(get)

    def change(op: str, work):
        async def handler(request: web.Request, call) -> web.Response:
            cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]

            async def fn(run):
                env = _env(request)
                await etag.guard(request, lambda: now(env, run.caller, cluster, vmid))
                return await work(env, run, cluster, vmid, request.get("body") or {})
            return await changes.run(request, call, f"{plural}.ha.{op}", fn, obj=f"{cluster}/{vmid}",
                                     scopes=rbac.scopes_of(cluster), privilege=priv)
        return handler

    operation("PUT", base, id=f"{plural}.ha.put", privilege=priv, kind="object", change=True, dry_run=True,
              if_match=True, summary=SUMMARY[plural]["put"], body=HA_BODY, response=CHANGE)(change(
                  "put", lambda env, run, c, v, b: ha.put(env, run.caller, run, c, v, b, kind=kind)))
    operation("DELETE", base, id=f"{plural}.ha.delete", privilege=priv, kind="object", change=True, dry_run=True,
              if_match=True, summary=SUMMARY[plural]["delete"], response=CHANGE)(change(
                  "delete", lambda env, run, c, v, b: ha.remove(env, run.caller, run, c, v, kind=kind)))


_register("vms", "qemu")
_register("containers", "lxc")


@operation("POST", "/nodes/{node}/maintenance", id="nodes.maintenance", privilege=rbac.PLATFORM_OPS["ha.maintenance"],
           kind="object", change=True, dry_run=True, gate="ha", summary=SUMMARY["maintenance"], response=CHANGE,
           body={"type": "object", "additionalProperties": False, "required": ["enable"],
                 "properties": {"enable": {"type": "boolean"}}})
async def maintenance(request: web.Request, call) -> web.Response:
    node = request.match_info["node"]

    async def fn(run):
        return await ha.maintenance(run.env, run.caller, run, node, bool((request.get("body") or {}).get("enable")))
    return await changes.run(request, call, "nodes.maintenance", fn, obj=f"node/{node}",
                             privilege=rbac.PLATFORM_OPS["ha.maintenance"])
