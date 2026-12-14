# SPDX-License-Identifier: BUSL-1.1
"""The content of storages (1.26.0, docs/STAGE26.md): listed, deleted, downloaded by the node from an address,
uploaded through the controller.

What the console's «Хранилища» did, in its words: a volume of another storage, a disk of a VM (deleted or detached on
the VM's page, where EVI checks its snapshots and references) and a confirmation that is not the file's name are
refused; a node does not download from itself, link-local addresses or another node of the platform (the audit of
1.18.0, INF-10); an upload is streamed into the controller's spool directory with its SHA-256, refused past
:data:`UPLOAD_MAX` or when the controller would keep less than :data:`UPLOAD_RESERVE` free, sent to EVI with its
checksum, and its spool file removed in every case."""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
import shutil
import socket
import tempfile
import urllib.parse
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from .. import topology
from ..guests.core import (
    VMID_RE,
    Caller,
    Env,
    Outcome,
    Run,
    conflict,
    invalid,
    not_found,
    refusal,
    require,
)
from ..guests.devices import disk_owner
from ..guests.lifecycle import NODE_RE, STORAGE_RE, checked
from ..pve import PveApiError
from ..security import rbac

CLUSTER_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
# a volume: its storage, a colon, its name — a copy on EVI Backup Server names its time with colons
# (pbs:backup/vm/101/2026-12-11T03:49:07Z); the volume is then looked up in its storage's list
VOLID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,99}:[A-Za-z0-9_./:+-]{1,250}$")
URL_RE = re.compile(r"^https?://[^\s\"'<>]{3,2000}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$")
CONTENTS = ("iso", "vztmpl", "import")
LISTED = ("iso", "vztmpl", "import", "images", "rootdir", "backup", "snippets")   # 1.38.0: a list of one kind
UPLOAD_DIR = os.environ.get("OZEK_UPLOAD_DIR", "/var/lib/tulpar/ozek/uploads")
UPLOAD_MAX = 128 * 2**30          # one file through the controller (larger ones: «скачать по адресу» on the node)
UPLOAD_RESERVE = 5 * 2**30        # free space the controller keeps while a file passes through it
CHUNK = 1 << 20
ROOM_EVERY = 256 << 20            # the controller's free space is looked at again after each such part of an upload
_BACKUP_RE = re.compile(r"(?:^|[/:])vzdump-(qemu|lxc|openvz)-(\d+)-(\d{4})_(\d{2})_(\d{2})-(\d{2})_(\d{2})_(\d{2})"
                        r"\.([\w.]+)$")
_PBS_BACKUP_RE = re.compile(r":backup/(?:vm|ct|host)/[^/]+/(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$")


def fmt_bytes(v: Any) -> str:
    from ..web.render import fmt_bytes as fmt
    return fmt(v)


def confirm_word(volid: Any) -> str:
    """What to type to delete a volume: the file name, for a backup — its date and time (``2026-11-01 02:00``)."""
    s = str(volid or "")
    m = _BACKUP_RE.search(s)
    if m:
        return f"{m.group(3)}-{m.group(4)}-{m.group(5)} {m.group(6)}:{m.group(7)}"
    m = _PBS_BACKUP_RE.search(s)
    if m:                                       # a copy on EVI Backup Server: its time as the volume names it
        return m.group(1)
    return s.split("/")[-1].split(":")[-1]


def scopes(env: Env, cluster: str, node: str) -> tuple[str, ...]:
    """Where a storage of a node lies: its cluster, the node's site, the node (stage 1's reads have the same)."""
    site = (topology.node_map(env.model()).get(node) or {}).get("site")
    return rbac.scopes_of(cluster, site, node=node)


def _place(env: Env, caller: Caller, cluster: str, node: str, storage: str,
           priv: str | None) -> tuple[Any, tuple[str, ...]]:
    """(the cluster's EVI client, the storage's scopes) for a caller who may read the storage (404 otherwise) and holds
    ``priv`` there (403 naming it)."""
    if not (CLUSTER_RE.fullmatch(str(cluster)) and NODE_RE.fullmatch(str(node))
            and STORAGE_RE.fullmatch(str(storage))):
        raise not_found("нет такого хранилища")
    if node not in ((topology.cluster(env.model(), cluster) or {}).get("nodes") or []):
        raise not_found(f"узла {node} нет в кластере {cluster}")
    where = scopes(env, cluster, node)
    if not caller.grants.allowed("storage.read", where):
        raise not_found(f"хранилище {storage} узла {node} не найдено или вне ваших областей")
    if priv is not None:
        require(caller, priv, where)
    return env.client(cluster), where


def _upid(res: Any) -> str | None:
    return res if isinstance(res, str) and res.startswith("UPID:") else None


async def content(env: Env, caller: Caller, cluster: str, node: str, storage: str, *, content: Any = None,
                  vmid: Any = None) -> list[dict]:
    """The volumes of a storage: ISO images, templates, disk images to import, backups, disks of guests; 1.38.0 — of
    one kind (``content``: :data:`LISTED`) or of one guest (``vmid``), as EVI filters them."""
    api, _where = _place(env, caller, cluster, node, storage, None)
    want: dict[str, Any] = {}
    if content not in (None, ""):
        if content not in LISTED:
            raise invalid("content — один из: " + ", ".join(LISTED))
        want["content"] = content
    if vmid not in (None, ""):
        want["vmid"] = int(checked(VMID_RE, str(vmid), "номер ВМ"))
    try:
        rows = await api.get(f"/nodes/{node}/storage/{storage}/content", **want) or []
    except PveApiError as exc:
        raise refusal(exc) from None
    keys = ("volid", "content", "size", "format", "ctime", "vmid", "notes", "protected")
    return [{k: r.get(k) for k in keys} for r in rows if isinstance(r, dict) and r.get("volid")]


async def delete(env: Env, caller: Caller, run: Run, cluster: str, node: str, storage: str, *, volid: Any,
                 confirm: Any) -> Outcome:
    api, where = _place(env, caller, cluster, node, storage, rbac.PLATFORM_OPS["storage.delete"])
    volid = checked(VOLID_RE, volid, "том")
    if not volid.startswith(f"{storage}:"):
        raise invalid("том другого хранилища")
    if str(confirm or "").strip() != confirm_word(volid):
        raise invalid("удаление не выполнено: подтвердите вводом имени файла "
                      "(для резервной копии — её даты и времени)")
    obj = f"{cluster}/{node}/{volid}"
    owner = disk_owner(volid)
    if owner is not None:
        try:
            vms = await api.get("/cluster/resources", type="vm")
        except (PveApiError, ValueError) as exc:
            raise conflict(f"удаление не выполнено: не удалось проверить, чей это диск ({exc})") from None
        g = next((x for x in vms or [] if int(x.get("vmid") or 0) == owner), None)
        if g is not None:
            why = (f"том {volid} — диск ВМ {owner} ({g.get('name') or '—'}, узел {g.get('node')}). Удалите "
                   f"или отключите диск на странице ВМ (раздел «Оборудование»): там EVI проверит снимки и "
                   f"ссылки на диск")
            run.journal("storage.content.delete", obj, "refused", reason=why)
            raise conflict(f"Удаление отклонено: {why}.")
    res = await run.call(cluster, "storage.content.delete", obj, "DELETE",
                         f"/nodes/{node}/storage/{storage}/content/{urllib.parse.quote(volid, safe='')}")
    return Outcome(message=f"Удаление {volid}", obj=obj, upid=_upid(res), node=node, scopes=where)


def _address_refused(ip: str, nodes: set[str]) -> str | None:
    try:
        a = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    for bad, why in ((a.is_loopback, "адрес самого узла (loopback)"), (a.is_link_local, "link-local"),
                     (a.is_unspecified, "неуказанный адрес"), (a.is_multicast, "групповой адрес"),
                     (a.is_reserved, "зарезервированный адрес"), (str(a) in nodes, "адрес узла платформы")):
        if bad:
            return why
    return None


_resolve = socket.getaddrinfo


async def url_refused(cfg: dict, url: str) -> str | None:
    """Why a node is not to download ``url`` (the audit of 1.18.0, INF-10): the node fetches it itself, and the file
    can be read back by attaching it to a VM — a service of the node (loopback), the metadata of a cloud
    (link-local) or another node of the platform is no source. A name is looked up here, as the controller resolves
    it; one that does not resolve here is left to the node (its own resolver says)."""
    host = urllib.parse.urlsplit(url).hostname or ""
    nodes = {str(n.get("ip")) for n in (cfg or {}).get("nodes") or [] if n.get("ip")}
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        addrs = [host]
    except ValueError:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(loop.run_in_executor(None, _resolve, host, None, 0, socket.SOCK_STREAM),
                                           10)
        except (OSError, TimeoutError, UnicodeError):
            return None
        addrs = sorted({str(i[4][0]) for i in infos})
    for ip in addrs:
        why = _address_refused(ip, nodes)
        if why:
            return f"{host} → {ip}: {why} — узел не скачивает с такого адреса"
    return None


async def download(env: Env, caller: Caller, run: Run, cluster: str, node: str, storage: str, *, url: Any,
                   content: Any, filename: Any = None, checksum: Any = None) -> Outcome:
    """EVI downloads the file by its address itself (the recommended way for large ISO images)."""
    _api, where = _place(env, caller, cluster, node, storage, rbac.PLATFORM_OPS["storage.download"])
    url = checked(URL_RE, url, "адрес (http:// или https://)")
    why = await url_refused(env.model(), url)
    if why:
        raise invalid(why)
    content = str(content or "iso")
    if content not in CONTENTS:
        raise invalid("недопустимый тип содержимого")
    filename = str(filename or "").strip() or urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1]
    checked(FILENAME_RE, filename, "имя файла")
    params: dict[str, Any] = {"url": url, "content": content, "filename": filename, "verify-certificates": 1}
    checksum = str(checksum or "").strip()
    if checksum:
        params["checksum"] = checked(SHA256_RE, checksum, "SHA-256").lower()
        params["checksum-algorithm"] = "sha256"
    obj = f"{cluster}/{node}/{storage}"
    res = await run.call(cluster, "storage.download", obj, "POST", f"/nodes/{node}/storage/{storage}/download-url",
                         **params)
    return Outcome(message=f"Загрузка {filename}", obj=obj, upid=_upid(res), node=node, scopes=where)


def _spool(fh: Any, digest: Any, chunk: bytes) -> None:
    """One chunk of an upload into its spool file and its SHA-256 — in a thread: a disk that throttles a big file's
    writes (its dirty pages) holds this thread, not the loop of the service (the final review of 2b)."""
    fh.write(chunk)
    digest.update(chunk)


def _upload_room(need: int) -> str | None:
    """Why the controller cannot take ``need`` more bytes (None: it can): its root file system holds pmxcfs, the
    journal and the TSDB — a full disk stops the cluster, so a reserve stays free."""
    Path(UPLOAD_DIR).mkdir(parents=True, exist_ok=True, mode=0o700)
    free = shutil.disk_usage(UPLOAD_DIR).free
    if free - need < UPLOAD_RESERVE:
        return (f"на контроллере свободно {fmt_bytes(free)}, а файл с запасом {fmt_bytes(UPLOAD_RESERVE)} требует "
                f"{fmt_bytes(need + UPLOAD_RESERVE)}. Загрузите файл на узел по адресу (вкладка «Содержимое», "
                f"«Загрузить по адресу») или освободите место")
    return None


async def upload(env: Env, caller: Caller, run: Run, cluster: str, node: str, storage: str, *, content: Any,
                 filename: Any, chunks: AsyncIterator[bytes], size: int | None = None,
                 sha256: Any = None) -> Outcome:
    """The file of ``chunks`` into the storage: spooled on the controller (its SHA-256 on the way — the declared one,
    when given, must match), then to EVI with the checksum; the spool file is removed in every case."""
    api, where = _place(env, caller, cluster, node, storage, rbac.PLATFORM_OPS["storage.upload"])
    obj = f"{cluster}/{node}/{storage}"
    content = str(content or "")
    if content not in CONTENTS:
        raise invalid("недопустимый тип содержимого")
    filename = str(filename or "")
    checked(FILENAME_RE, filename, "имя файла")          # a plain name: one with a path in it is refused, not cut
    want = checked(SHA256_RE, sha256, "SHA-256").lower() if sha256 not in (None, "") else None
    declared = int(size or 0)
    if declared > UPLOAD_MAX or _upload_room(declared):
        why = (f"файл больше {fmt_bytes(UPLOAD_MAX)}" if declared > UPLOAD_MAX else _upload_room(declared))
        await asyncio.to_thread(run.journal, "storage.upload", obj, "refused", size=declared, reason=why)
        raise (invalid if declared > UPLOAD_MAX else conflict)(f"Загрузка отклонена: {why}.")
    Path(UPLOAD_DIR).mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=UPLOAD_DIR, prefix="upload-")
    digest, size = hashlib.sha256(), 0
    try:
        with os.fdopen(fd, "wb") as fh:
            async for chunk in chunks:
                await asyncio.to_thread(_spool, fh, digest, chunk)
                size += len(chunk)
                if size > UPLOAD_MAX:
                    raise invalid(f"Загрузка прервана: файл больше {fmt_bytes(UPLOAD_MAX)}.")
                if size % ROOM_EVERY < len(chunk) and _upload_room(0):
                    raise conflict(f"Загрузка прервана: {_upload_room(0)}.")
        if not size:
            raise invalid("файл не выбран")
        got = digest.hexdigest()
        if want is not None and got != want:
            raise invalid(f"SHA-256 файла {got} не совпадает с заявленным {want} — файл не загружен")
        try:
            res = await api.upload(node, storage, content, filename, tmp, got)
        except (PveApiError, ValueError) as exc:
            await asyncio.to_thread(run.journal, "storage.upload", obj, "failed", filename=filename, size=size,
                                    error=str(exc))
            raise (refusal(exc) if isinstance(exc, PveApiError) else invalid(str(exc))) from None
        run.writes += 1
        await asyncio.to_thread(run.journal, "storage.upload", obj, "ok", filename=filename, size=size, sha256=got,
                                upid=_upid(res))
    finally:
        Path(tmp).unlink(missing_ok=True)
    return Outcome(message=f"Файл {filename} загружен ({fmt_bytes(size)})", obj=obj, upid=_upid(res), node=node,
                   scopes=where)
