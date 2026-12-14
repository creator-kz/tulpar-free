# SPDX-License-Identifier: BUSL-1.1
"""The power-off and the start of a whole cluster through the integration API (1.56.0; ``ozek.manage.clusterpower``):
the plan and the run's state; a power-off (the cluster's name typed), a start, a stop before the nodes go — each with
the API's mechanics (``ozek.api.changes``), the run itself a unit of its own on the controller."""
from __future__ import annotations

from aiohttp import web

from ..guests.core import Refused
from ..manage import clusterpower
from ..security import rbac
from . import changes, problems
from .ops import operation

CHANGE = {"type": "object", "properties": {"message": {"type": "string"}, "object": {"type": "string"},
                                           "run": {"type": ["object", "null"]}}}
PRIVILEGE = {"shutdown": rbac.PLATFORM_OPS["cluster.shutdown"], "start": rbac.PLATFORM_OPS["cluster.start"],
             "cancel": rbac.PLATFORM_OPS["cluster.shutdown"]}
SUMMARY = {"shutdown": "Кластер: выключить целиком по порядку — HA, гости, Ceph, узлы, узел консоли последним "
                       "(confirm — имя кластера)",
           "start": "Кластер: запустить после выключения консолью — узлы, Ceph, HA, гости",
           "cancel": "Кластер: остановить выключение до выключения узлов"}
BODY = {"shutdown": {"type": "object", "additionalProperties": False, "required": ["confirm"], "properties": {
            "confirm": {"type": "string", "maxLength": 63}, "guest_timeout": {"type": "integer"}}},
        "start": {"type": "object", "additionalProperties": False},
        "cancel": {"type": "object", "additionalProperties": False}}


@operation("GET", "/clusters/{cluster}/power", id="clusters.power.get", privilege="cluster.read", kind="object",
           summary="Кластер: план выключения целиком и ход выключения или запуска",
           response={"type": "object", "required": ["cluster", "run", "plan"]})
async def power_get(request: web.Request, call) -> dict:
    try:
        return await clusterpower.status(request.app["api"].guest_env(), changes.caller_of(call),
                                         request.match_info["cluster"])
    except Refused as exc:
        raise problems.of_refused(exc) from None


def _change(action: str):
    op_id = f"clusters.power.{action}"

    async def handler(request: web.Request, call) -> web.Response:
        cluster = request.match_info["cluster"]
        b = request.get("body") or {}

        async def fn(run):
            if action == "shutdown":
                return await clusterpower.shutdown(run.env, run.caller, run, cluster, confirm=b.get("confirm"),
                                                   guest_timeout=b.get("guest_timeout"))
            return await getattr(clusterpower, action)(run.env, run.caller, run, cluster)
        return await changes.run(request, call, op_id, fn, obj=f"cluster/{cluster}", privilege=PRIVILEGE[action])
    return handler


def _register() -> None:
    for action in ("shutdown", "start", "cancel"):
        operation("POST", f"/clusters/{{cluster}}/power/{action}", id=f"clusters.power.{action}",
                  privilege=PRIVILEGE[action], kind="object", change=True, summary=SUMMARY[action], response=CHANGE,
                  body=BODY[action])(_change(action))


_register()
