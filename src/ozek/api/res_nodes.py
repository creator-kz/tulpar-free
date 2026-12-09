# SPDX-License-Identifier: BUSL-1.1
"""The power of nodes and the EVI tasks through the integration API (1.26.0, spec §6.5; ``ozek.manage.nodes``): a node
rebooted or shut down (its name typed, the quorum, the running guests and the platform's jobs checked first), an EVI
task stopped — with the API's mechanics (``ozek.api.changes``)."""
from __future__ import annotations

from aiohttp import web

from ..manage import nodes
from ..security import rbac
from . import changes, problems
from .ops import operation

CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}}}
SUMMARY = {"reboot": "Узел: перезагрузить (confirm — имя узла; кворум, работающие ВМ и задания платформы проверяются)",
           "shutdown": "Узел: выключить (confirm — имя узла; кворум, работающие ВМ и задания платформы проверяются)"}


def _power(command: str):
    op_id = f"nodes.power.{command}"

    async def handler(request: web.Request, call) -> web.Response:
        node = request.match_info["node"]
        b = request.get("body") or {}

        async def fn(run):
            return await nodes.power(run.env, run.caller, run, node, command=command, confirm=b.get("confirm"),
                                     stop_guests=bool(b.get("stop_guests")))
        return await changes.run(request, call, op_id, fn, obj=f"node/{node}",
                                 privilege=rbac.PLATFORM_OPS[f"node.{command}"])
    return handler


def _register() -> None:
    for command in nodes.COMMANDS:
        operation("POST", f"/nodes/{{node}}/power/{command}", id=f"nodes.power.{command}",
                  privilege=rbac.PLATFORM_OPS[f"node.{command}"], kind="object", change=True, dry_run=True,
                  summary=SUMMARY[command], response=CHANGE,
                  body={"type": "object", "additionalProperties": False, "required": ["confirm"], "properties": {
                      "confirm": {"type": "string", "maxLength": 63}, "stop_guests": {"type": "boolean"}}})(
            _power(command))


_register()


@operation("POST", "/nodes/{node}/tasks/{upid}/stop", id="nodes.tasks.stop", privilege="task.stop", kind="object",
           change=True, dry_run=True, summary="Остановить задачу EVI (её ВМ — по правам на ВМ, иначе — на узле)",
           response=CHANGE, body={"type": "object", "additionalProperties": False})
async def task_stop(request: web.Request, call) -> web.Response:
    node, upid = request.match_info["node"], request.match_info["upid"]

    async def fn(run):
        return await nodes.task_stop(run.env, run.caller, run, node, upid)
    return await changes.run(request, call, "nodes.tasks.stop", fn, obj=f"node/{node}",
                             privilege=rbac.PLATFORM_OPS["task.stop"])


@operation("GET", "/link", id="link.get", privilege="view", kind="list",
           summary="Каналы консоли к узлам (ozek-link): какие узлы на связи — из тех, что вам видны",
           response={"type": "object", "required": ["me", "nodes"],
                     "properties": {"me": {"type": ["string", "null"]}, "nodes": {"type": "object"}}})
async def link_get(request: web.Request, call) -> dict:
    """1.39.0: «Площадки и кластеры» shows how the console reaches the nodes of a cluster."""
    try:
        return nodes.link_status(request.app["api"].guest_env(), changes.caller_of(call))
    except nodes.Refused as exc:
        raise problems.of_refused(exc) from None


# 1.38.0: a node's state and its services, as EVI names their fields (the console's page of a node reads them here)
@operation("GET", "/nodes/{node}/status", id="nodes.status", privilege="node.read", kind="object",
           summary="Узел: состояние (процессоры, память, корневая ФС, ядро, время работы — поля EVI)",
           response={"type": "object"})
async def node_status(request: web.Request, call) -> dict:
    try:
        return await nodes.status(request.app["api"].guest_env(), changes.caller_of(call), request.match_info["node"])
    except nodes.Refused as exc:
        raise problems.of_refused(exc) from None


@operation("GET", "/nodes/{node}/services", id="nodes.services", privilege="node.read", kind="object",
           summary="Узел: службы EVI и их состояние",
           response={"type": "object", "properties": {"items": {"type": "array", "items": {"type": "object"}},
                                                      "count": {"type": "integer"}}})
async def node_services(request: web.Request, call) -> dict:
    try:
        items = await nodes.services(request.app["api"].guest_env(), changes.caller_of(call),
                                     request.match_info["node"])
    except nodes.Refused as exc:
        raise problems.of_refused(exc) from None
    return {"items": items, "count": len(items)}


@operation("GET", "/nodes/{node}/disks", id="nodes.disks", privilege="node.read", kind="object",
           summary="Узел: диски EVI (устройство, размер, тип, модель, использование, состояние SMART — поля EVI)",
           response={"type": "object", "properties": {"items": {"type": "array", "items": {"type": "object"}},
                                                      "count": {"type": "integer"}}})
async def node_disks(request: web.Request, call) -> dict:
    try:
        items = await nodes.disks(request.app["api"].guest_env(), changes.caller_of(call), request.match_info["node"])
    except nodes.Refused as exc:
        raise problems.of_refused(exc) from None
    return {"items": items, "count": len(items)}
