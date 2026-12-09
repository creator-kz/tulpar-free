# SPDX-License-Identifier: BUSL-1.1
"""Reads of guests for the console's pages and for integrations (1.38.0, docs/STAGE38.md §2): a guest by its number
whatever its kind (``/guests/{cluster}/{vmid}``), its state on its node, its tasks, its pending configuration, and
the next free number of a cluster. The rights are the guests' core's (``ozek.guests.reads``): a guest the caller may not
read is «no such»."""
from __future__ import annotations

from aiohttp import web

from ..guests import config, core, reads
from ..security import rbac
from . import changes, problems
from .ops import operation
from .problems import Problem

SUMMARY = {
    "guests.get": "ВМ или контейнер по номеру: вид, где он, состояние на узле, области прав",
    "clusters.next_vmid": "Свободный номер для новой ВМ кластера (тем, кто может создавать ВМ в нём)",
    "clusters.guest_choices": ("Что предлагает форма новой ВМ или контейнера: узлы, пулы, свободный номер, а с node — "
                               "хранилища дисков, мосты и VNet, образы"),
    "vms": {"status": "ВМ: состояние на узле (поля EVI)", "tasks": "ВМ: задачи EVI на её узле, новые первыми",
            "config.pending": "ВМ: изменения конфигурации, ждущие перезапуска",
            "choices": "ВМ: что предлагает её страница — хранилища, мосты и образы ISO её узла, узлы, пулы",
            "volumes": "ВМ: её тома на хранилищах её узла — диски (и отключённые) и резервные копии"},
    "containers": {"status": "Контейнер: состояние на узле (поля EVI)",
                   "tasks": "Контейнер: задачи EVI на его узле, новые первыми",
                   "config.pending": "Контейнер: изменения конфигурации, ждущие перезапуска",
                   "choices": "Контейнер: что предлагает его страница — хранилища и мосты его узла, узлы, пулы",
                   "volumes": "Контейнер: его тома на хранилищах его узла — диски и резервные копии"},
}
GUEST = {"type": "object", "required": ["id", "cluster", "vmid", "kind", "node", "status", "scopes"], "properties": {
    "id": {"type": "string"}, "cluster": {"type": "string"}, "vmid": {"type": "integer"},
    "kind": {"type": "string", "enum": ["vm", "container"]}, "type": {"type": "string", "enum": ["qemu", "lxc"]},
    "name": {"type": ["string", "null"]}, "node": {"type": "string"}, "site": {"type": ["string", "null"]},
    "status": {"type": "string"}, "template": {"type": "boolean"}, "pool": {"type": ["string", "null"]},
    "folder": {"type": ["integer", "null"]}, "tags": {"type": "array"}, "lock": {"type": ["string", "null"]},
    "ha": {"type": ["string", "null"]}, "cpus": {"type": ["integer", "null"]}, "cpu": {"type": ["number", "null"]},
    "mem_used": {"type": ["integer", "null"]}, "mem_max": {"type": ["integer", "null"]},
    "disk_max": {"type": ["integer", "null"]}, "uptime": {"type": ["integer", "null"]},
    "scopes": {"type": "array", "items": {"type": "string"}}}}
ITEMS = {"type": "object", "properties": {"items": {"type": "array", "items": {"type": "object"}},
                                          "count": {"type": "integer"}}}


def _env(request: web.Request):
    return request.app["api"].guest_env()


async def _read(coro):
    try:
        return await coro
    except core.Refused as exc:
        raise problems.of_refused(exc) from None


def limit_of(request: web.Request, default: int, top: int) -> int:
    raw = request.query.get("limit")
    if raw in (None, ""):
        return default
    if not raw.isdigit() or not 1 <= int(raw) <= top:
        raise Problem(400, "bad-request", f"limit — от 1 до {top}")
    return int(raw)


@operation("GET", "/guests/{cluster}/{vmid}", id="guests.get", privilege="vm.read", kind="object",
           summary=SUMMARY["guests.get"], params={"attempt": {"type": "string", "maxLength": 64}}, response=GUEST)
async def guest_get(request: web.Request, call) -> dict:
    m = request.match_info
    attempt = request.query.get("attempt") or None
    if attempt is not None and not (attempt.startswith("vm.") and rbac.known(attempt)):
        raise Problem(400, "bad-request", "attempt — право операции над ВМ (vm.…)")
    return await _read(reads.guest(_env(request), changes.caller_of(call), m["cluster"], m["vmid"], attempt=attempt))


@operation("GET", "/clusters/{cluster}/next-vmid", id="clusters.next_vmid", privilege="vm.allocate", kind="object",
           summary=SUMMARY["clusters.next_vmid"],
           response={"type": "object", "required": ["vmid"], "properties": {"vmid": {"type": "integer"}}})
async def next_vmid(request: web.Request, call) -> dict:
    return {"vmid": await _read(reads.next_vmid(_env(request), changes.caller_of(call),
                                                request.match_info["cluster"]))}


@operation("GET", "/clusters/{cluster}/guest-choices", id="clusters.guest_choices", privilege="vm.allocate",
           kind="object", summary=SUMMARY["clusters.guest_choices"],
           params={"kind": {"type": "string", "enum": list(reads.NEW_KINDS)}, "node": {"type": "string"}},
           response={"type": "object", "required": ["nodes", "pools", "outside"], "properties": {
               "nodes": {"type": "array"}, "pools": {"type": "array"}, "outside": {"type": "boolean"},
               "vmid": {"type": ["integer", "null"]}, "node": {"type": "string"}, "disk_storages": {"type": "array"},
               "bridges": {"type": "array"}, "media": {"type": "array"}, "errors": {"type": "array"}}})
async def guest_choices(request: web.Request, call) -> dict:
    return await _read(reads.new_choices(_env(request), changes.caller_of(call), request.match_info["cluster"],
                                         kind=request.query.get("kind", "vm"), node=request.query.get("node")))


def _register(plural: str, kind: str) -> None:
    base = f"/{plural}/{{cluster}}/{{vmid}}"
    read = core.READ[kind]

    async def status(request: web.Request, call) -> dict:
        m = request.match_info
        return await _read(reads.status(_env(request), changes.caller_of(call), m["cluster"], m["vmid"], kind=kind))

    async def tasks(request: web.Request, call) -> dict:
        m = request.match_info
        items = await _read(reads.tasks(_env(request), changes.caller_of(call), m["cluster"], m["vmid"], kind=kind,
                                        limit=limit_of(request, 15, reads.TASKS_MAX)))
        return {"items": items, "count": len(items)}

    async def pending(request: web.Request, call) -> dict:
        m = request.match_info
        items = await _read(config.pending(_env(request), changes.caller_of(call), m["cluster"], m["vmid"], kind=kind))
        return {"items": items, "count": len(items)}

    async def choices(request: web.Request, call) -> dict:
        m = request.match_info
        return await _read(reads.choices(_env(request), changes.caller_of(call), m["cluster"], m["vmid"], kind=kind))

    async def volumes(request: web.Request, call) -> dict:
        m = request.match_info
        return await _read(reads.volumes(_env(request), changes.caller_of(call), m["cluster"], m["vmid"], kind=kind))

    operation("GET", f"{base}/choices", id=f"{plural}.choices", privilege=read, kind="object",
              summary=SUMMARY[plural]["choices"], response={"type": "object", "properties": {
                  "node": {"type": "string"}, "storages": {"type": "array"}, "bridges": {"type": "array"},
                  "isos": {"type": "array"}, "targets": {"type": "array"}, "pools": {"type": "array"},
                  "errors": {"type": "array"}}})(choices)
    operation("GET", f"{base}/volumes", id=f"{plural}.volumes", privilege=read, kind="object",
              summary=SUMMARY[plural]["volumes"], response={"type": "object", "properties": {
                  "items": {"type": "array", "items": {"type": "object"}}, "errors": {"type": "array"}}})(volumes)
    operation("GET", f"{base}/status", id=f"{plural}.status", privilege=read, kind="object",
              summary=SUMMARY[plural]["status"], response={"type": "object"})(status)
    operation("GET", f"{base}/tasks", id=f"{plural}.tasks", privilege=read, kind="object",
              summary=SUMMARY[plural]["tasks"], params={"limit": {"type": "integer", "minimum": 1,
                                                                  "maximum": reads.TASKS_MAX}},
              response=ITEMS)(tasks)
    operation("GET", f"{base}/config/pending", id=f"{plural}.config.pending", privilege=read, kind="object",
              summary=SUMMARY[plural]["config.pending"], response=ITEMS)(pending)


for _plural, (_kind, _title) in {"vms": ("qemu", "ВМ"), "containers": ("lxc", "Контейнер")}.items():
    _register(_plural, _kind)
