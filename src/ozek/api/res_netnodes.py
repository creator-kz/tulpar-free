# SPDX-License-Identifier: BUSL-1.1
"""The network of nodes through the integration API (1.27.0, docs/STAGE27.md; ``ozek.manage.netnodes``): a node's
interfaces as pending changes, the apply with the dead man's switch (a platform job: 202 and its task), the revert of
the pending, the rollback to a saved configuration — with the API's mechanics (``ozek.api.changes``:
``Idempotency-Key``, ``dry_run`` — the plan of the EVI calls, the node's pending diff for the apply). A node by its
name: its cluster is the model's."""
from __future__ import annotations

from aiohttp import web

from ..guests import core
from ..manage import netnodes
from ..security import rbac
from . import changes, etag
from .ops import operation
from .problems import Problem

CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}, "notes": {"type": "array"}}}
TEXT = {"type": "string", "maxLength": 300}
NUM = {"type": ["integer", "string"], "maxLength": 12}
IFACE_BODY = {"type": "object", "additionalProperties": False, "properties": {
    "type": {"type": "string", "maxLength": 8}, "cidr": {"type": "string", "maxLength": 64},
    "gateway": {"type": "string", "maxLength": 64}, "mtu": NUM, "bridge_ports": TEXT,
    "bridge_vlan_aware": {"type": "boolean"}, "bridge_vids": TEXT, "slaves": TEXT,
    "bond_mode": {"type": "string", "maxLength": 16}, "bond_xmit_hash_policy": {"type": "string", "maxLength": 16},
    "bond_primary": {"type": "string", "maxLength": 15}, "vlan_raw_device": {"type": "string", "maxLength": 15},
    "vlan_id": NUM, "comments": {"type": "string", "maxLength": 1000}, "autostart": {"type": "boolean"},
    "existing": {"type": "boolean"}}}
STATE = {"type": "object", "required": ["node", "cluster", "ifaces", "pending"], "properties": {
    "node": {"type": "string"}, "cluster": {"type": "string"}, "ifaces": {"type": "array", "items": {"type": "object"}},
    "mgmt": {"type": ["string", "null"]}, "pending": {"type": "boolean"}, "net": {"type": "object"},
    "error": {"type": ["string", "null"]}}}
EMPTY = {"type": "object", "additionalProperties": False}
SUMMARY = {
    "get": "Сеть узла: интерфейсы (и отложенные), интерфейс управления, состояние применения на узле",
    "put": "Сеть узла: создать мост, агрегат или VLAN либо изменить интерфейс — отложенно (поля, которых нет, "
           "удаляются)",
    "delete": "Сеть узла: удалить интерфейс — отложенно (не интерфейс управления, не порт, не используемый)",
    "apply": "Сеть узла: применить отложенное с автоматическим откатом — задание платформы (одно на узел)",
    "revert": "Сеть узла: отменить отложенные изменения",
    "rollback": "Сеть узла: вернуть конфигурацию, сохранённую до изменения stamp",
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _b(request: web.Request) -> dict:
    return request.get("body") or {}


def _change(op_id: str, priv: str, work):
    """A change of a node's network by the core: ``await work(env, run, request, node)`` → its outcome."""
    async def handler(request: web.Request, call) -> web.Response:
        node = request.match_info["node"]

        async def fn(run):
            return await work(_env(request), run, request, node)
        return await changes.run(request, call, op_id, fn, obj=f"node/{node}", privilege=priv)
    return handler


@operation("GET", "/nodes/{node}/network", id="nodes.network.get", privilege="network.read", kind="object",
           summary=SUMMARY["get"], params={"net": {"type": "boolean"}}, response=STATE)
async def get_network(request: web.Request, call) -> dict:
    net = str(request.query.get("net", "1")).lower() not in ("0", "false")     # 1.38.0: «0» — EVI's interfaces only
    try:
        got = await netnodes.read(_env(request), changes.caller_of(call), request.match_info["node"], net=net)
    except core.Refused as exc:
        raise Problem(exc.status, exc.code, exc.detail) from None
    etag.mark(got["ifaces"], _iface_settings)          # 1.31.0 (IaC): each interface's ETag of its settings
    return got


# 1.31.0 (IaC): an interface's settings — what its PUT takes, as EVI names them (dashes or underscores)
IFACE_KEYS = ("type", "cidr", "gateway", "mtu", "bridge_ports", "bridge_vlan_aware", "bridge_vids", "slaves",
              "bond_mode", "bond_xmit_hash_policy", "bond-primary", "bond_primary", "vlan-raw-device",
              "vlan_raw_device", "vlan-id", "vlan_id", "comments", "autostart")


def _iface_settings(row: dict) -> dict:
    return etag.pick(row, IFACE_KEYS)


async def _iface_now(env, caller, request):
    got = await netnodes.read(env, caller, request.match_info["node"])
    row = next((i for i in got["ifaces"] if i.get("iface") == request.match_info["iface"]), None)
    return _iface_settings(row) if row is not None else None


def _guarded(work):
    async def guarded(env, run, rq, node):
        await etag.guard(rq, lambda: _iface_now(env, run.caller, rq))
        return await work(env, run, rq, node)
    return guarded


def _register() -> None:
    base = "/nodes/{node}/network"
    iface_p, apply_p = rbac.PLATFORM_OPS["node.iface"], rbac.PLATFORM_OPS["node.apply"]

    async def put(env, run, rq, node):
        b = _b(rq)
        return await netnodes.iface(env, run.caller, run, node, rq.match_info["iface"], b, existing=b.get("existing"))
    operation("PUT", f"{base}/{{iface}}", id="nodes.network.put", privilege=iface_p, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["put"], body=IFACE_BODY,
              response=CHANGE)(_change("nodes.network.put", iface_p, _guarded(put)))

    async def delete(env, run, rq, node):
        return await netnodes.iface_delete(env, run.caller, run, node, rq.match_info["iface"])
    operation("DELETE", f"{base}/{{iface}}", id="nodes.network.delete", privilege=iface_p, kind="object",
              change=True, dry_run=True, if_match=True, summary=SUMMARY["delete"],
              response=CHANGE)(_change("nodes.network.delete", iface_p, _guarded(delete)))

    async def apply(env, run, rq, node):
        return await netnodes.apply(env, run.caller, run, node)
    operation("POST", f"{base}/apply", id="nodes.network.apply", privilege=apply_p, kind="object", change=True,
              dry_run=True, status=202, summary=SUMMARY["apply"], body=EMPTY,
              response=CHANGE)(_change("nodes.network.apply", apply_p, apply))

    async def revert(env, run, rq, node):
        return await netnodes.revert(env, run.caller, run, node)
    operation("POST", f"{base}/revert", id="nodes.network.revert", privilege=apply_p, kind="object", change=True,
              dry_run=True, summary=SUMMARY["revert"], body=EMPTY,
              response=CHANGE)(_change("nodes.network.revert", apply_p, revert))

    async def rollback(env, run, rq, node):
        return await netnodes.rollback(env, run.caller, run, node, str(_b(rq).get("stamp") or ""))
    operation("POST", f"{base}/rollback", id="nodes.network.rollback", privilege=apply_p, kind="object",
              change=True, dry_run=True, summary=SUMMARY["rollback"],
              body={"type": "object", "additionalProperties": False, "required": ["stamp"],
                    "properties": {"stamp": {"type": "string", "maxLength": 32}}},
              response=CHANGE)(_change("nodes.network.rollback", apply_p, rollback))


_register()
