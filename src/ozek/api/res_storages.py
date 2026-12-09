# SPDX-License-Identifier: BUSL-1.1
"""The content of storages through the integration API (1.26.0, spec §6.5): the volumes of a storage, delete one,
download a file by its address on the node, upload a file through the controller (``ozek.manage.storages``) — with the
API's mechanics (``ozek.api.changes``: the EVI task answered with 202, ``Idempotency-Key``, ``dry_run``). An upload's
body is the file itself: it is streamed, never read whole, and takes neither a key nor a dry run."""
from __future__ import annotations

from aiohttp import web

from ..guests import core
from ..manage import storages
from ..security import rbac
from . import changes
from .ops import operation
from .problems import Problem

BASE = "/storages/{cluster}/{node}/{storage}"
VOLUME = {"type": "object", "properties": {"volid": {"type": "string"}, "content": {"type": "string"},
                                           "size": {"type": ["integer", "null"]},
                                           "format": {"type": ["string", "null"]},
                                           "ctime": {"type": ["integer", "null"]},
                                           "vmid": {"type": ["integer", "string", "null"]},
                                           "notes": {"type": ["string", "null"]}}}
CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}}}
NO_KEY = "загрузка файла не повторяется по ключу Idempotency-Key: тело запроса — сам файл"


def _where(request: web.Request) -> tuple[str, str, str]:
    m = request.match_info
    return m["cluster"], m["node"], m["storage"]


@operation("GET", f"{BASE}/content", id="storages.content", privilege="storage.read", kind="object",
           summary="Содержимое хранилища: образы ISO, шаблоны, образы дисков, резервные копии, диски",
           params={"content": {"type": "string", "enum": list(storages.LISTED)},
                   "vmid": {"type": "integer", "minimum": 100}},
           response={"type": "object", "properties": {"items": {"type": "array", "items": VOLUME},
                                                      "count": {"type": "integer"}}})
async def content(request: web.Request, call) -> dict:
    try:
        items = await storages.content(request.app["api"].guest_env(), changes.caller_of(call), *_where(request),
                                       content=request.query.get("content"), vmid=request.query.get("vmid"))
    except core.Refused as exc:
        raise Problem(exc.status, exc.code, exc.detail) from None
    return {"items": items, "count": len(items)}


@operation("POST", f"{BASE}/content/delete", id="storages.content.delete", privilege="storage.content.delete",
           kind="object", change=True, dry_run=True, status=202,
           summary="Удалить том хранилища (confirm — имя файла; диск ВМ удаляют на странице ВМ)", response=CHANGE,
           body={"type": "object", "additionalProperties": False, "required": ["volid", "confirm"],
                 "properties": {"volid": {"type": "string", "maxLength": 352},
                                "confirm": {"type": "string", "maxLength": 255}}})
async def delete(request: web.Request, call) -> web.Response:
    cluster, node, storage = _where(request)
    b = request.get("body") or {}

    async def fn(run):
        return await storages.delete(run.env, run.caller, run, cluster, node, storage, volid=b.get("volid"),
                                     confirm=b.get("confirm"))
    return await changes.run(request, call, "storages.content.delete", fn, obj=f"{cluster}/{node}/{storage}",
                             privilege=rbac.PLATFORM_OPS["storage.delete"])


@operation("POST", f"{BASE}/content/download", id="storages.content.download", privilege="storage.content.download",
           kind="object", change=True, dry_run=True, status=202,
           summary="Скачать файл по адресу на узел (образ ISO, шаблон, образ диска; адреса узлов — нет)",
           response=CHANGE,
           body={"type": "object", "additionalProperties": False, "required": ["url"], "properties": {
               "url": {"type": "string", "maxLength": 2008},
               "content": {"type": "string", "enum": list(storages.CONTENTS)},
               "filename": {"type": "string", "maxLength": 200},
               "checksum": {"type": "string", "maxLength": 64}}})
async def download(request: web.Request, call) -> web.Response:
    cluster, node, storage = _where(request)
    b = request.get("body") or {}

    async def fn(run):
        return await storages.download(run.env, run.caller, run, cluster, node, storage, url=b.get("url"),
                                       content=b.get("content") or "iso", filename=b.get("filename"),
                                       checksum=b.get("checksum"))
    return await changes.run(request, call, "storages.content.download", fn, obj=f"{cluster}/{node}/{storage}",
                             privilege=rbac.PLATFORM_OPS["storage.download"])


@operation("PUT", f"{BASE}/content/upload/{{filename}}", id="storages.content.upload",
           privilege="storage.content.upload", kind="object", change=True, status=202,
           summary="Загрузить файл в хранилище через контроллер (тело — сам файл; sha256 — для проверки)",
           raw_body="application/octet-stream", response=CHANGE,
           params={"content": {"type": "string", "enum": list(storages.CONTENTS)},
                   "sha256": {"type": "string", "pattern": "^[0-9a-fA-F]{64}$"}})
async def upload(request: web.Request, call) -> web.Response:
    if "Idempotency-Key" in request.headers:
        raise Problem(400, "bad-request", NO_KEY)
    cluster, node, storage = _where(request)

    async def fn(run):
        return await storages.upload(run.env, run.caller, run, cluster, node, storage,
                                     content=request.query.get("content"), filename=request.match_info["filename"],
                                     chunks=request.content.iter_chunked(storages.CHUNK),
                                     size=request.content_length, sha256=request.query.get("sha256"))
    return await changes.run(request, call, "storages.content.upload", fn, obj=f"{cluster}/{node}/{storage}",
                             privilege=rbac.PLATFORM_OPS["storage.upload"])
