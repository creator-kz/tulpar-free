# SPDX-License-Identifier: BUSL-1.1
"""SDN of a cluster through the integration API (1.26.0, spec §6.5; ``ozek.manage.sdn``): zones, VNets and subnets
written into EVI (pending) and the seed, the pending SDN applied (an EVI task) or dropped — with the API's mechanics
(``ozek.api.changes``: ``Idempotency-Key``, ``dry_run`` — the seed's trial and the plan of the EVI call). Under
``/sdn/{cluster}``: ``/networks/{cluster}/{vnet}`` is stage 1's read of a VNet (a VNet may be named «sdn»)."""
from __future__ import annotations

from aiohttp import web

from ..guests import core
from ..manage import sdn
from ..security import rbac
from . import changes, etag
from .ops import operation
from .problems import Problem

CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}, "notes": {"type": "array"}}}
TEXT = {"type": "string", "maxLength": 300}
NUM = {"type": ["integer", "string"], "maxLength": 12}
LIST = {"type": ["array", "string"], "maxItems": 64, "maxLength": 2000, "items": {"type": "string", "maxLength": 100}}
EXISTING = {"type": "boolean"}       # true — change what EVI has, false — create; absent — as EVI has it
ZONE_BODY = {"type": "object", "additionalProperties": False, "required": ["type"], "properties": {
    "type": {"type": "string", "maxLength": 16}, "bridge": TEXT, "tag": NUM, "peers": LIST, "mtu": NUM,
    "nodes": {"type": "array", "maxItems": 64, "items": {"type": "string", "maxLength": 63}},
    "this_cluster": {"type": "boolean"}, "existing": EXISTING}}
VNET_BODY = {"type": "object", "additionalProperties": False, "required": ["zone"], "properties": {
    "zone": {"type": "string", "maxLength": 16}, "tag": NUM, "alias": {"type": "string", "maxLength": 1000},
    "vlanaware": {"type": "boolean"}, "isolate_ports": {"type": "boolean"}, "existing": EXISTING}}
SUBNET_BODY = {"type": "object", "additionalProperties": False, "properties": {
    "gateway": {"type": "string", "maxLength": 45}, "snat": {"type": "boolean"}, "dhcp_range": LIST,
    "existing": EXISTING}}
STATE = {"type": "object", "required": ["cluster", "zones", "vnets", "subnets"], "properties": {
    "cluster": {"type": "string"}, "default_zone": {"type": "string"},
    "zones": {"type": "array", "items": {"type": "object"}}, "vnets": {"type": "array", "items": {"type": "object"}},
    "subnets": {"type": "array", "items": {"type": "object"}}}}
SUMMARY = {
    "get": "SDN кластера: зоны, VNet, подсети (pending — ждёт применения; generated — задано seed)",
    "zones.put": "SDN: создать или изменить зону (простая, VLAN, QinQ, VXLAN) — в EVI (ждёт применения) и в seed",
    "zones.delete": "SDN: удалить зону (не зону по умолчанию и не заданную seed)",
    "vnets.put": "SDN: создать или изменить VNet — в EVI (ждёт применения) и в seed",
    "vnets.delete": "SDN: удалить VNet вместе с его подсетями",
    "subnets.put": "SDN: создать или изменить подсеть VNet (её имя — адрес и маска через дефис: 10.20.0.0-24)",
    "subnets.delete": "SDN: удалить подсеть VNet",
    "apply": "SDN: применить отложенные изменения на всех узлах кластера (не при отложенной сети узла)",
    "rollback": "SDN: отменить отложенные изменения кластера (seed остаётся как есть)",
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _change(op_id: str, priv: str, work):
    """A change of a cluster's SDN by the core: ``await work(env, run, request, cluster)`` → its outcome."""
    async def handler(request: web.Request, call) -> web.Response:
        cluster = request.match_info["cluster"]

        async def fn(run):
            return await work(_env(request), run, request, cluster)
        return await changes.run(request, call, op_id, fn, obj=f"sdn:{cluster}", scopes=rbac.scopes_of(cluster),
                                 privilege=priv)
    return handler


def _b(request: web.Request) -> dict:
    return request.get("body") or {}


@operation("GET", "/sdn/{cluster}", id="sdn.get", privilege="network.read", kind="object", summary=SUMMARY["get"],
           response=STATE)
async def get_sdn(request: web.Request, call) -> dict:
    try:
        got = await sdn.state(_env(request), changes.caller_of(call), request.match_info["cluster"])
    except core.Refused as exc:
        raise Problem(exc.status, exc.code, exc.detail) from None
    for kind, settings in SETTINGS.items():              # 1.31.0 (IaC): each object's ETag of its settings
        etag.mark(got[kind], settings)
    return got


# 1.31.0 (IaC): the settings an object's ETag covers — what its PUT takes, the change waiting to be applied included
ZONE_KEYS = ("type", "bridge", "tag", "peers", "mtu", "nodes")
VNET_KEYS = ("zone", "tag", "alias", "vlanaware", "isolate-ports")
SUBNET_KEYS = ("gateway", "snat", "dhcp-range")
SETTINGS = {"zones": lambda row: etag.pick(sdn.merged(row), ZONE_KEYS),
            "vnets": lambda row: etag.pick(sdn.merged(row), VNET_KEYS),
            "subnets": lambda row: etag.pick(sdn.merged(row), SUBNET_KEYS)}


def _now(kind: str, match):
    """The settings now of the object a change names (None — none): ``match(row, request)``."""
    async def current(env, caller, request):
        st = await sdn.state(env, caller, request.match_info["cluster"])
        row = next((r for r in st[kind] if match(r, request)), None)
        return SETTINGS[kind](row) if row is not None else None
    return current


def _guarded(work, current):
    async def guarded(env, run, request, cluster):
        await etag.guard(request, lambda: current(env, run.caller, request))
        return await work(env, run, request, cluster)
    return guarded


ZONE_NOW = _now("zones", lambda r, rq: r.get("zone") == rq.match_info["zone"])
VNET_NOW = _now("vnets", lambda r, rq: r.get("vnet") == rq.match_info["vnet"])
SUBNET_NOW = _now("subnets", lambda r, rq: r.get("vnet") == rq.match_info["vnet"] and
                  sdn.subnet_cidr(str(r.get("subnet"))) == sdn.cidr_of(rq.match_info["subnet"]))


def _register() -> None:
    base = "/sdn/{cluster}"
    zone_p, vnet_p, subnet_p, apply_p = (rbac.PLATFORM_OPS[k] for k in ("sdn.zone", "sdn.vnet", "sdn.subnet",
                                                                          "sdn.apply"))

    async def zone_put(env, run, request, cluster):
        b = _b(request)
        return await sdn.zone(env, run.caller, run, cluster, request.match_info["zone"], b,
                              existing=b.get("existing"))
    operation("PUT", f"{base}/zones/{{zone}}", id="sdn.zones.put", privilege=zone_p, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["zones.put"], body=ZONE_BODY,
              response=CHANGE)(_change("sdn.zones.put", zone_p, _guarded(zone_put, ZONE_NOW)))

    async def zone_delete(env, run, request, cluster):
        return await sdn.delete(env, run.caller, run, cluster, "zone", request.match_info["zone"])
    operation("DELETE", f"{base}/zones/{{zone}}", id="sdn.zones.delete", privilege=zone_p, kind="object",
              change=True, dry_run=True, if_match=True, summary=SUMMARY["zones.delete"],
              response=CHANGE)(_change("sdn.zones.delete", zone_p, _guarded(zone_delete, ZONE_NOW)))

    async def vnet_put(env, run, request, cluster):
        b = _b(request)
        return await sdn.vnet(env, run.caller, run, cluster, request.match_info["vnet"], b,
                              existing=b.get("existing"))
    operation("PUT", f"{base}/vnets/{{vnet}}", id="sdn.vnets.put", privilege=vnet_p, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["vnets.put"], body=VNET_BODY,
              response=CHANGE)(_change("sdn.vnets.put", vnet_p, _guarded(vnet_put, VNET_NOW)))

    async def vnet_delete(env, run, request, cluster):
        return await sdn.delete(env, run.caller, run, cluster, "vnet", request.match_info["vnet"])
    operation("DELETE", f"{base}/vnets/{{vnet}}", id="sdn.vnets.delete", privilege=vnet_p, kind="object",
              change=True, dry_run=True, if_match=True, summary=SUMMARY["vnets.delete"],
              response=CHANGE)(_change("sdn.vnets.delete", vnet_p, _guarded(vnet_delete, VNET_NOW)))

    async def subnet_put(env, run, request, cluster):
        b = _b(request)
        return await sdn.subnet(env, run.caller, run, cluster, request.match_info["vnet"],
                                sdn.cidr_of(request.match_info["subnet"]), b, existing=b.get("existing"))
    operation("PUT", f"{base}/vnets/{{vnet}}/subnets/{{subnet}}", id="sdn.subnets.put", privilege=subnet_p,
              kind="object", change=True, dry_run=True, if_match=True, summary=SUMMARY["subnets.put"], body=SUBNET_BODY,
              response=CHANGE)(_change("sdn.subnets.put", subnet_p, _guarded(subnet_put, SUBNET_NOW)))

    async def subnet_delete(env, run, request, cluster):
        vnet = request.match_info["vnet"]
        sid = await sdn.subnet_sid(env, run.caller, cluster, vnet, sdn.cidr_of(request.match_info["subnet"]))
        return await sdn.delete(env, run.caller, run, cluster, "subnet", sid, vnet=vnet)
    operation("DELETE", f"{base}/vnets/{{vnet}}/subnets/{{subnet}}", id="sdn.subnets.delete", privilege=subnet_p,
              kind="object", change=True, dry_run=True, if_match=True, summary=SUMMARY["subnets.delete"],
              response=CHANGE)(_change("sdn.subnets.delete", subnet_p, _guarded(subnet_delete, SUBNET_NOW)))

    async def apply(env, run, request, cluster):
        return await sdn.apply(env, run.caller, run, cluster)
    operation("POST", f"{base}/apply", id="sdn.apply", privilege=apply_p, kind="object", change=True, dry_run=True,
              status=202, summary=SUMMARY["apply"], body={"type": "object", "additionalProperties": False},
              response=CHANGE)(_change("sdn.apply", apply_p, apply))

    async def rollback(env, run, request, cluster):
        return await sdn.rollback(env, run.caller, run, cluster)
    operation("POST", f"{base}/rollback", id="sdn.rollback", privilege=apply_p, kind="object", change=True,
              dry_run=True, summary=SUMMARY["rollback"], body={"type": "object", "additionalProperties": False},
              response=CHANGE)(_change("sdn.rollback", apply_p, rollback))


_register()
