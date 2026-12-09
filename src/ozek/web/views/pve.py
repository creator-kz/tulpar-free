# SPDX-License-Identifier: BUSL-1.1
"""Виртуализация (docs/STAGE5.md §5): the EVI management of every cluster of the platform from the console —
guests (list, summary, power, hardware and options, snapshots, backup and restore, clone, migrate, template,
delete, creation of VMs and containers), storages (content, upload, download by URL, delete), backup jobs, EVI
tasks with their logs, nodes (summary, services, network, reboot and shutdown).

Every action goes through the EVI API of the cluster with the platform's service token, after the RBAC check of
the console user at the object's scopes (its cluster and the site of its node); the journal names the user and the
EVI call (never the token). Long operations return an EVI task: the console opens the task page with its live log.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import urllib.parse
from typing import Any

from aiohttp import web

from tulpar import ext
from tulpar.web import app as core

from ... import guestref, hotplug, i18n, topology
from ...guests.devices import disk_owner, parse_kv
from ...manage import nodes as nodes_mod
from ...manage.nodes import running_on as _running_on
from ...manage.storages import CONTENTS as UPLOAD_CONTENTS
from ...manage.storages import (  # noqa: F401 - the console's names of 1.25.0 (its tests and its admin read them)
    UPLOAD_DIR,
    UPLOAD_MAX,
    UPLOAD_RESERVE,
    _address_refused,
)
from ...pve import PveApiError
from ...security import rbac
from .. import access, data, guestdata, pvedata, render

CLUSTER_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
VMID_RE = re.compile(r"^[1-9][0-9]{2,8}$")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,99}$")
SNAP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")
UPID_RE = re.compile(r"^UPID:[A-Za-z0-9.-]{1,63}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8}:[A-Za-z0-9_-]{1,40}:"
                     r"[^:\s/]{0,64}:[^:\s/]{1,128}:$")
VOLID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,99}:[A-Za-z0-9_./+-]{1,250}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{40}$")       # the platform's digest of a guest configuration (SHA-1)
CHANGED_ELSEWHERE = ("конфигурацию только что изменили в другом месте (другой оператор или средства платформы) — "
                     "откройте страницу заново и повторите")
QEMU_DISK_RE = re.compile(r"^(scsi|virtio|sata|ide)(\d{1,2})$")
LXC_DISK_RE = re.compile(r"^(rootfs|mp\d{1,3})$")
NET_RE = re.compile(r"^net(\d{1,2})$")
URL_RE = re.compile(r"^https?://[^\s\"'<>]{3,2000}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
POWER = {
    "start": ("Запустить", "vm.power"), "shutdown": ("Выключить (ACPI)", "vm.power"),
    "reboot": ("Перезагрузить", "vm.power"), "stop": ("Остановить принудительно", "vm.power"),
    "suspend": ("Приостановить", "vm.power"), "resume": ("Продолжить", "vm.power"),
    "reset": ("Сбросить (reset)", "vm.power"),
}
QEMU_ONLY = {"suspend", "resume", "reset"}
OSTYPES = [("l26", "Linux 6.x/5.x"), ("win11", "Windows 11/2022/2025"), ("win10", "Windows 10/2016/2019"),
           ("other", "другая")]
CPU_TYPES = ["x86-64-v2-AES", "x86-64-v3", "host", "kvm64", "max"]
HELP = (
    "Раздел «Виртуализация» — вся повседневная работа с виртуализацией: ВМ всех кластеров площадки, их консоль, "
    "оборудование, снимки, резервные копии, клонирование и перенос, создание ВМ и контейнеров, хранилища и их "
    "содержимое, задания резервного копирования, задачи EVI и узлы.\n"
    "Каждое действие выполняется через API кластера служебным токеном платформы после проверки прав "
    "пользователя консоли (роль и область: вся платформа, кластер или площадка узла ВМ) и записывается в "
    "журнал безопасности от имени пользователя. Длительные операции — задачи EVI: консоль открывает страницу "
    "задачи с её журналом.\n"
    "Удаление ВМ, откат снимка, восстановление поверх существующей ВМ, перезагрузка и выключение узла "
    "требуют подтверждения вводом имени."
)


# --- helpers ---------------------------------------------------------------------------------------------------------

class _Fail(Exception):
    pass


class _Refused(Exception):
    """A safety refusal («защита от ошибочных действий»): journaled as «refused», shown with what to do instead."""


def _model(request: web.Request) -> dict:
    cfg, _w, errors = data.model(request)
    if cfg is None:
        why = "; ".join(errors)
        raise web.HTTPServiceUnavailable(text=f"Seed площадки не создан или содержит ошибки: {why}")
    return cfg


def _site(cfg: dict, node: str | None) -> str | None:
    return (topology.node_map(cfg).get(node or "") or {}).get("site")


def _grants(request: web.Request):
    return request.get("grants")


def _may(request: web.Request, priv: str, cfg: dict, cluster: str, node: str | None = None,
         pool: str | None = None, *, vmid: Any = None, folders: tuple | list = (), tags: tuple | list = ()) -> bool:
    """``priv`` on an object of the cluster: at the cluster, at the site of the node, or (a guest) at its pool or a
    pool above it (1.14.0) — a pool spans its cluster: a user of the pool may place its guests on any node; 1.28.0: at
    the node, at the guest itself (``vmid``), at its folder or one above it, at one of its tags."""
    g = _grants(request)
    if g is None:
        return True
    site = _site(cfg, node) if node is not None else None
    return access.may(g, priv, cluster) or (site is not None and priv not in rbac.GLOBAL
                                            and access.may(g, priv, None, site)) or \
        (bool(pool) and priv not in rbac.GLOBAL and access.may(g, priv, cluster, None, pool)) or \
        (priv not in rbac.GLOBAL and access.may(g, priv, cluster, None, None, node=node, vmid=vmid, folders=folders,
                                                tags=tags))


def _require(request: web.Request, priv: str, cfg: dict, cluster: str, node: str | None = None,
             pool: str | None = None, **marks: Any) -> None:
    if not _may(request, priv, cfg, cluster, node, pool, **marks):
        access.require(request, priv, cluster, _site(cfg, node), pool or None)


def marks_of(cfg: dict, g: dict) -> dict[str, Any]:
    """A guest's own scopes besides its cluster, site and pool (1.28.0): its node, number, folders and tags."""
    return {"vmid": g.get("vmid"), **access.guest_marks(g.get("tags"), cfg)}


def may_guest(request: web.Request, priv: str, cfg: dict, cluster: str, g: dict) -> bool:
    """``priv`` on the guest ``g`` at every scope it lies in: the API's guest names them (``scopes``, 1.38.0); EVI's
    row of it — its node, pool, folders and tags."""
    if g.get("scopes"):
        grants = _grants(request)
        return grants is None or grants.allowed(priv, tuple(g["scopes"]))
    return _may(request, priv, cfg, cluster, g.get("node"), g.get("pool"), **marks_of(cfg, g))


def require_guest(request: web.Request, priv: str, cfg: dict, cluster: str, g: dict) -> None:
    if g.get("scopes"):
        if not may_guest(request, priv, cfg, cluster, g):
            access.require(request, priv, cluster, _site(cfg, g.get("node")), g.get("pool") or None)
        return
    _require(request, priv, cfg, cluster, g.get("node"), g.get("pool"), **marks_of(cfg, g))


def _root_may(request: web.Request, priv: str) -> bool:
    """The privilege at «/» — of the whole site (no access control: everything)."""
    grants = request.get("grants")
    return grants is None or grants.allowed(priv, ())


def _int(form, key: str, lo: int, hi: int, default: int | None = None) -> int:
    raw = str(form.get(key, "")).strip()
    if not raw and default is not None:
        return default
    try:
        v = int(raw)
    except ValueError:
        raise _Fail(f"{key}: ожидается целое число") from None
    if not lo <= v <= hi:
        raise _Fail(f"{key}: допустимо от {lo} до {hi}")
    return v


def _match(rx: re.Pattern, value: Any, what: str) -> str:
    v = str(value or "").strip()
    if not rx.match(v):
        raise _Fail(f"недопустимое значение: {what}")
    return v


def _audit(request: web.Request, action: str, obj: str, result: str, **details: Any) -> None:
    request.app["security"].audit({"type": "pve", "action": action, "user": request.get("user"), "object": obj,
                                   "ip": request.remote or "?", "result": result,
                                   "details": {k: v for k, v in details.items() if v is not None}})


def _gname(g: dict, vmid: Any) -> str:
    """The guest as people know it: its name (a nameless guest — «ВМ 101»)."""
    return str(g.get("name") or "") or f"{'контейнер' if g.get('type') == 'lxc' else 'ВМ'} {vmid}"


def _inv_forget(request: web.Request, cluster: str, vmid: Any) -> None:
    """A guest changed: the inventory service reads what it takes again (and passes soon)."""
    inv = request.app.get("inventory")
    if inv is not None:
        inv.forget(cluster, vmid)
        inv.kick()


def _inv_reserve(request: web.Request, cluster: str, pool: str | None, vmid: Any, need: dict, task: Any = None) -> None:
    """A guest sent to EVI for creation in a pool: counted in its quota until EVI shows it there (while ``task``, the
    UPID of the creation, runs — OPS-17)."""
    inv = request.app.get("inventory")
    if inv is not None and pool:
        inv.reserve(cluster, pool, vmid, need, task)
        inv.kick()


def _quota_lock(request: web.Request, cluster: str) -> Any:
    """The checks of quotas of a cluster one at a time, each with its change sent (docs/STAGE14.md §3)."""
    inv = request.app.get("inventory")
    return inv.lock(cluster) if inv is not None else contextlib.nullcontext()


async def _quota(request: web.Request, cfg: dict, cluster: str, pool: str | None, delta: dict, obj: str, *,
                 source: str | None = None) -> None:
    """Refuses (``_Fail``) a change that would take the pool ``pool`` or a pool above it over its quota — before it is
    sent to EVI (1.14.0). Call under :func:`_quota_lock`."""
    inv = request.app.get("inventory")
    if inv is None or not pool or not any(float(v or 0) > 0 for v in delta.values()):
        return
    try:
        bad = await inv.check(cfg, cluster, pool, delta, source=source)
    except PveApiError as exc:
        raise _Fail(f"квоту пула «{pool}» проверить не удалось: {exc}") from None
    if bad:
        _audit(request, "quota.refused", obj, "refused", pool=pool, delta={k: v for k, v in delta.items() if v},
               reasons=bad)
        why = "; ".join(bad)
        raise _Fail(f"Квота не позволяет: {why}. Увеличьте квоту («Пулы ресурсов») или освободите ресурсы пула.")


def _pool_choice(form: Any, current: str | None) -> str | None:
    """The pool a new guest goes to: «» — the pool of the source (``current``), «-» — none, else the pool."""
    from ...inventory import pools as P
    raw = str(form.get("pool", "") or "").strip()
    if not raw:
        return current or None
    if raw == "-":
        return None
    name = P.from_url(raw)
    if name is None:
        raise _Fail("недопустимое имя пула")
    return name


def _parse_conf(text: str) -> dict[str, str]:
    """A configuration as text (``vzdump/extractconfig``): the keys before the first section (snapshots)."""
    out: dict[str, str] = {}
    for line in str(text or "").splitlines():
        if line.startswith("["):
            break
        k, sep, v = line.partition(":")
        if sep and k.strip() and not k.startswith("#"):
            out[k.strip()] = v.strip()
    return out


OWN_TASKS = 200      # the tasks a session started that it may always open (1.14.0: a guest of a pool deleted)


def _own_task(request: web.Request, upid: str) -> None:
    """A task this session started: its page stays open to it even when its guest is gone or left the user's pool."""
    sess = request.get("session")
    if sess is None:
        return
    own = list(getattr(sess, "own_tasks", None) or [])[-(OWN_TASKS - 1):]
    with contextlib.suppress(AttributeError, TypeError):   # a session class without free attributes: no record
        sess.own_tasks = [*own, upid]


def _after(request: web.Request, cluster: str, res: Any, back: str, ok: str) -> web.HTTPFound:
    if isinstance(res, str) and UPID_RE.fullmatch(res):
        _own_task(request, res)
        node = res.split(":")[1]
        what = ok       # a message of ours: said in its turn (i18n.MESSAGE_KEYS)
        render.flash(request, "ok", f"{what} — задача запущена.")
        return web.HTTPFound(f"/tasks/{cluster}/{node}/{urllib.parse.quote(res, safe='')}?back="
                             f"{urllib.parse.quote(back, safe='')}")
    render.flash(request, "ok", ok if ok.endswith(".") else ok + ".")
    return web.HTTPFound(back)


def _fail(request: web.Request, back: str, exc: Exception) -> web.HTTPFound:
    render.flash(request, "err", str(exc))
    return web.HTTPFound(back)


# -- changes through the integration API (1.25.0) ------------------------------------------------------------------

REUSED_FORM = "Форма уже отправлялась с другими значениями — откройте страницу заново и повторите"


async def _api_kind(request: web.Request, cfg: dict, cluster: str, vmid: str, attempt: str | None = None) -> str:
    """The API's resource of a guest — ``vms`` or ``containers`` (1.38.0: the API's guest by its number; ``attempt``
    — the change's privilege: a guest not the person's is journaled as a refused attempt of it)."""
    return (await guestdata.guest_of(request, cluster, vmid, attempt=attempt))["plural"]


async def _api_call(request: web.Request, method: str, path: str, body: dict | None, *, form: Any, back: str,
                    params: dict | None = None, headers: dict | None = None,
                    refusals: str = "pages") -> tuple[int, dict] | web.HTTPException:
    """A change of a guest through the integration API with the person's token (the form's ``idem`` — its key) →
    (status, the API's answer), or the way back with its flash. 403 and 404 are the console's error pages, as before
    1.25.0; a refusal of the API is never worked around."""
    from .. import apiclient
    idem = str(form.get("idem") or "")[:255] or None
    try:
        status, got, note = await apiclient.change(request, method, path, body, params=params, idem=idem,
                                                   headers=headers)
    except apiclient.ApiProblem as p:
        if p.status == 403 and refusals == "pages":
            raise web.HTTPForbidden(text=p.detail) from None
        if p.status == 404 and refusals == "pages":
            raise web.HTTPNotFound(text=p.detail) from None
        if p.code == "idempotency-key-reused":
            return _fail(request, back, ValueError(REUSED_FORM))
        return _fail(request, back, ValueError(p.detail))
    if note:
        render.flash(request, "warn", note)
    return status, got


async def _api_change(request: web.Request, cluster: str, method: str, path: str, body: dict | None, *,
                      form: Any, back: str, done: Any = None, params: dict | None = None,
                      headers: dict | None = None, refusals: str = "pages") -> web.HTTPException:
    """:func:`_api_call` → the task's page (``done`` — where it leads back: a path, or a function of the API's answer;
    ``back`` by default), or the flash and the way ``back``. The answer's notes (1.26.0: a seed not written…) are
    flashed as warnings; ``refusals="flash"`` — a refusal 403/404 too is a flash on the way back (the forms of a page
    that said so before the API: SDN)."""
    got = await _api_call(request, method, path, body, form=form, back=back, params=params, headers=headers,
                          refusals=refusals)
    if isinstance(got, web.HTTPException):
        return got
    status, got = got
    task = got.get("task") or {}
    if callable(done):
        done = done(got)
    out = _after(request, cluster, task.get("upid") if status == 202 else None, done or back,
                 str(got.get("message") or ""))
    for note in got.get("notes") or []:
        render.flash(request, "warn", str(note))
    return out


async def _gather(coros: dict[str, Any]) -> dict[str, Any]:
    keys = list(coros)
    vals = await asyncio.gather(*coros.values(), return_exceptions=True)
    return dict(zip(keys, vals, strict=True))


def _err(v: Any) -> str | None:
    if isinstance(v, (PveApiError, ValueError)):
        return str(v)
    if isinstance(v, BaseException):
        return f"{type(v).__name__}: {v}"
    return None


def _visible_clusters(request: web.Request, cfg: dict) -> list[str]:
    """Clusters the session may see: bound to the cluster or to a site of its nodes (``access.Scope``)."""
    sc = access.scope_of(request, cfg)
    return [c for c in topology.cluster_names(cfg) if sc is None or sc.cluster(c)]


def _node_clusters(request: web.Request, cfg: dict) -> list[str]:
    """For the lists that show each row by its node (nodes, storages, tasks): the visible clusters and, 1.28.0, those
    where the session is bound at one of the nodes — a page of the whole cluster (its backup jobs, its SDN) stays
    closed to such a binding."""
    grants = _grants(request)
    seen = set(_visible_clusters(request, cfg))
    return [c for c in topology.cluster_names(cfg) if c in seen or (
        grants is not None and any(s.startswith(f"/cluster/{c}/node/") for s in grants.object_scopes(c, "view")))]


def _guest_clusters(request: web.Request, cfg: dict, priv: str = "view") -> list[str]:
    """Clusters with guests the session may see: as ``_visible_clusters`` and those where it is bound at a pool
    (1.14.0) — for the pages of guests only (a user of a pool sees no node, storage or task list of the cluster)."""
    grants = _grants(request)
    sc = access.scope_of(request, cfg, priv)
    return [c for c in topology.cluster_names(cfg)
            if sc is None or sc.cluster(c) or (grants is not None and (grants.pool_scopes(c, priv) or
                                                                       grants.object_scopes(c, priv)))]


def fmt_bytes(n: Any) -> str:
    try:
        v = float(n)
    except (TypeError, ValueError):
        return "—"
    for unit in ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ"):
        if abs(v) < 1024 or unit == "ПиБ":
            return f"{v:.0f} {i18n.unit(unit)}" if unit == "Б" else f"{v:.1f} {i18n.unit(unit)}"
        v /= 1024
    return "—"


def disks_of(conf: dict, kind: str) -> list[dict]:
    out = []
    for k, v in sorted(conf.items()):
        if kind == "qemu" and QEMU_DISK_RE.fullmatch(k) or kind == "lxc" and LXC_DISK_RE.fullmatch(k) or \
                re.fullmatch(r"^(efidisk|tpmstate)\d$", k):
            kv = parse_kv(str(v))
            vol = kv.get("_") or kv.get("volume") or ""
            out.append({"key": k, "volume": vol, "size": kv.get("size"), "cdrom": kv.get("media") == "cdrom",
                        "storage": vol.split(":", 1)[0] if ":" in vol else None, "mp": kv.get("mp"), "raw": v})
    return out


def nets_of(conf: dict, kind: str) -> list[dict]:
    out = []
    for k, v in sorted(conf.items(), key=lambda kv: int(NET_RE.fullmatch(kv[0])[1]) if NET_RE.fullmatch(kv[0]) else 99):
        if not NET_RE.fullmatch(k):
            continue
        kv = parse_kv(str(v))
        model = next((m for m in ("virtio", "e1000", "e1000e", "vmxnet3", "rtl8139") if m in kv), None)
        out.append({"key": k, "model": model or kv.get("type"), "mac": kv.get(model) if model else kv.get("hwaddr"),
                    "bridge": kv.get("bridge"), "tag": kv.get("tag"), "firewall": kv.get("firewall") == "1",
                    "ip": kv.get("ip"), "gw": kv.get("gw"), "name": kv.get("name"), "mtu": kv.get("mtu"),
                    "rate": kv.get("rate"), "queues": kv.get("queues"), "trunks": kv.get("trunks"),
                    "link_down": kv.get("link_down") == "1", "raw": v})
    return out


# --- guests ----------------------------------------------------------------------------------------------------------

def _cluster_errors(names: list[str], warnings: list[str]) -> dict[str, str]:
    """The inventory's warnings (``кластер «c1»: …``) by the cluster they name — the page names the cluster itself."""
    out: dict[str, str] = {}
    for w in warnings:
        c = next((c for c in names if f"«{c}»" in w), None)
        if c is not None:
            out.setdefault(c, pvedata.reason(c, w) or w)
    return out


async def guests(request: web.Request) -> web.Response:
    """1.38.0: the inventory's lists of the API (the person's rights decide the rows), else the console's own run."""
    from ...inventory import folders as F
    from ...inventory import tags as T
    cfg = _model(request)
    q = {k: request.query.get(k, "").strip() for k in ("cluster", "node", "status", "type", "q", "tag", "folder",
                                                       "pool")}
    names = [c for c in _guest_clusters(request, cfg) if not q["cluster"] or c == q["cluster"]]
    folders = cfg.get("folders") or []
    want_folders: set[int] | None = None
    if q["folder"].isdigit() and int(q["folder"]) in F.by_id(folders):
        want_folders = F.subtree(folders, int(q["folder"]))
    pool_c, _sep, pool_n = q["pool"].partition("/")
    pool_want = pool_n.replace("~", "/") if pool_n else None
    flt = {"filter": f"cluster=={q['cluster']}"} if q["cluster"] and guestdata.CLUSTER_RE.fullmatch(q["cluster"]) \
        else {}
    vms, w1 = await guestdata.rows(request, "/vms", flt)
    cts, w2 = await guestdata.rows(request, "/containers", flt)
    vms = [dict(r, kind="vm") for r in vms] + [dict(r, kind="container") for r in cts]     # the lists name no kind
    cts = []
    try:
        pls, _w = await guestdata.rows(request, "/pools", flt)
    except web.HTTPException:          # the pools are not the person's to read: no choice of a pool
        pls = []
    errors = _cluster_errors(names, w1 + w2)
    rows = []
    per_folder: dict[int | None, int] = {}
    seen = 0
    for r in vms + cts:
        c = r.get("cluster")
        if c not in names:
            continue
        g = guestdata.as_evi(r)
        node, tags, fid = g["node"], g["tag_list"], g["folder"]
        seen += 1
        per_folder[fid] = per_folder.get(fid, 0) + 1
        if q["node"] and node != q["node"] or q["status"] and g.get("status") != q["status"]:
            continue
        if q["type"] and g.get("type") != q["type"] or q["tag"] and q["tag"] not in tags:
            continue
        if q["q"] and q["q"].casefold() not in f"{g.get('vmid')} {g.get('name') or ''}".casefold():
            continue
        if q["folder"] == "none" and fid is not None or want_folders is not None and fid not in want_folders:
            continue
        if q["pool"] == "none" and g.get("pool") or pool_want is not None and (
                c != pool_c or not str(g.get("pool") or "") or
                not (g["pool"] == pool_want or str(g["pool"]).startswith(pool_want + "/"))):
            continue
        rows.append(dict(g, cluster=c, site=r.get("site"), folder_path=F.path_of(folders, fid) if fid is not None
                         else "", cpu_pct=round(100 * float(g.get("cpu") or 0), 1),
                         mem_pct=round(100 * float(g.get("mem") or 0) / float(g.get("maxmem") or 1), 1)))
    rows.sort(key=lambda r: (r["cluster"], int(r.get("vmid") or 0)))
    tree = []
    for f in F.tree(folders):
        n = sum(per_folder.get(i, 0) for i in F.subtree(folders, f["id"]))
        if n or (_grants(request) is None or _grants(request).allowed("inventory.manage", ())):
            tree.append(dict(f, count=n))
    pool_opts = []
    for c in names:
        for p in sorted(str(x.get("name")) for x in pls if x.get("cluster") == c and x.get("name")):
            if _may(request, "vm.allocate", cfg, c, None, p):
                pool_opts.append({"cluster": c, "name": p, "value": f"{c}/{p.replace('/', '~')}"})
    return render.page(request, "pve_guests.html", title="Виртуальные машины", active="guests", rows=rows,
                       errors=errors, q=q, clusters=_guest_clusters(request, cfg), help=HELP, fmt_bytes=fmt_bytes,
                       can_create=any(_may(request, "vm.allocate", cfg, c) or
                                      (_grants(request) is not None and _grants(request).pools(c, "vm.allocate"))
                                      for c in names),
                       tree=tree, total=seen, no_folder=per_folder.get(None, 0), pool_opts=pool_opts,
                       unpool=[c for c in names if _may(request, "vm.allocate", cfg, c) or any(
                           _may(request, "vm.allocate", cfg, c, n)
                           for n in (topology.cluster(cfg, c) or {}).get("nodes") or [])],
                       colors=T.colors_of(cfg), can_bulk=_grants(request) is None or
                       _grants(request).anywhere("vm.config") or _grants(request).anywhere("vm.allocate"),
                       back=str(request.rel_url),
                       base="/guests?" + urllib.parse.urlencode({k: v for k, v in q.items() if v and k != "folder"}))


async def guest(request: web.Request) -> web.Response:
    """1.38.0: the guest and what each tab shows — the API's reads with the person's rights (its choices and volumes
    with the guest's: a user of its pool sees them though not the node's lists), else the console's own run."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    g = await guestdata.guest_of(request, cluster, vmid)
    node, kind = g["node"], g["kind"]
    require_guest(request, "view", cfg, cluster, g)
    tab = request.query.get("tab", "summary")
    if tab not in GUEST_TABS:
        tab = "summary"
    base = f"/{g['plural']}/{cluster}/{vmid}"
    want: dict[str, tuple[str, dict | None]] = {"status": (f"{base}/status", None), "config": (f"{base}/config", None)}
    if tab == "snapshots":
        want["snapshots"] = (f"{base}/snapshots", None)
    if tab in ("hardware", "backup", "clone", "summary", "migrate"):
        want["choices"] = (f"{base}/choices", None)
    if tab == "hardware":
        want["current"] = (f"{base}/config", {"current": "1"})
        want["pending"] = (f"{base}/config/pending", None)
    if tab in ("hardware", "backup"):
        want["volumes"] = (f"{base}/volumes", None)
    if tab in ("tasks", "summary"):
        want["tasks"] = (f"{base}/tasks", {"limit": "15"})
    got, errors = await guestdata.gather(request, want)
    status = got["status"] or {}
    read = got["config"] or {}
    conf = dict(read.get("config") or {})
    if read.get("digest"):
        conf["digest"] = read["digest"]          # the forms' If-Match (the configuration's digest)
    ch = got.get("choices") or {}
    errors += [e for e in ch.get("errors") or [] if e not in errors]
    vols = got.get("volumes") or {}
    errors += [e for e in vols.get("errors") or [] if e not in errors]
    ctx: dict[str, Any] = {"g": g, "cluster": cluster, "vmid": vmid, "node": node, "kind": kind, "tab": tab,
                           "cur": status, "conf": conf, "errors": errors, "site": _site(cfg, node),
                           "disks": disks_of(conf, kind), "nets": nets_of(conf, kind), "fmt_bytes": fmt_bytes,
                           "power": POWER, "qemu_only": QEMU_ONLY,
                           "tasks": (got.get("tasks") or {}).get("items") or [], "help": HELP, "cpu_types": CPU_TYPES}
    from ...inventory import folders as F
    from ...inventory import tags as T
    tags = F.split_tags(conf.get("tags"))
    ctx.update(tag_list=F.shown(tags), folder=F.folder_of(tags), folders=F.tree(cfg.get("folders") or []),
               colors=T.colors_of(cfg), pool=str(g.get("pool") or ""),
               may_pool=may_guest(request, "vm.allocate", cfg, cluster, g),
               may_outside=_may(request, "vm.allocate", cfg, cluster, node),
               may_folder=may_guest(request, "vm.config", cfg, cluster, g),
               may_console=may_guest(request, "vm.console", cfg, cluster, g))
    ctx["folder_path"] = F.path_of(cfg.get("folders") or [], ctx["folder"]) if ctx["folder"] is not None else ""
    ctx["pool_opts"] = list(ch.get("pools") or [])
    storages = ch.get("storages") or []
    ctx["disk_storages"] = [s["storage"] for s in storages if ("images" if kind == "qemu" else "rootdir")
                            in (s.get("content") or [])]
    ctx["backup_storages"] = [s["storage"] for s in storages if "backup" in (s.get("content") or [])]
    ctx["targets"] = list(ch.get("targets") or [])
    if tab == "perms":
        ctx["perms"], ctx["legacy_admins"] = _perms(request, cfg, cluster, node, g.get("pool"), guest=g)
    sizes = {str(v.get("volid")): v.get("size") for v in vols.get("items") or []}
    if tab == "hardware":
        current = (got.get("current") or {}).get("config") or conf
        pend = (got.get("pending") or {}).get("items") or []
        ctx["live"] = hotplug.readiness(kind, current, pend, status)
        ctx["bridges"] = list(ch.get("bridges") or [])
        ctx["isos"] = list(ch.get("isos") or [])
        from ...inventory import pools as P
        unused = []          # detached disks (review 1.14.0: counted in the pool's disk — attach back or delete)
        for key in sorted((k for k in conf if P.UNUSED_RE.fullmatch(k)), key=lambda k: int(k[6:])):
            vol = str(conf[key]).split(",")[0].strip()
            size = sizes.get(vol)
            unused.append({"key": key, "volume": vol, "size": fmt_bytes(size) if size else None})
        ctx["unused"] = unused
    if tab == "snapshots":
        snaps = [guestdata.snapshot_row(s) for s in (got.get("snapshots") or {}).get("items") or []]
        ctx["snapshots"] = sorted((s for s in snaps if s.get("name") != "current"),
                                  key=lambda s: int(s.get("snaptime") or 0))
    if tab == "backup":
        backups = [dict(v) for v in vols.get("items") or [] if v.get("content") == "backup"]
        ctx["backups"] = sorted(backups, key=lambda b: -int(b.get("ctime") or 0))
    return render.page(request, "pve_guest.html", title=_gname(g, vmid), active="guests",
                       **ctx)


# the tabs of a VM (docs/STAGE18.md §3; «Мониторинг» is the page of its metrics, «Межсетевой экран» its own page)
GUEST_TABS = ("summary", "hardware", "options", "perms", "snapshots", "backup", "tasks", "clone", "migrate", "danger")


def _perms(request: web.Request, cfg: dict, cluster: str, node: str, pool: str | None, *,
           guest: dict | None = None) -> tuple[list[dict], bool]:
    """The bindings of the policy that act on a VM (``guest``), a node or a storage of a node — at «/» and at every
    scope the object lies in, as its checks count them (1.41.0: the node's too, and a guest's own, its folders' and its
    tags' — the API's ``scopes`` of the guest when it names them, :func:`may_guest`) — and whether the administrators of
    EVI are administrators of the console too (``legacy_pve_admins``)."""
    sec = request.app.get("security")
    policy = sec.config() if sec is not None else {}
    if guest is not None and guest.get("scopes"):
        own = tuple(str(s) for s in guest["scopes"])
    else:
        own = rbac.scopes_of(cluster, _site(cfg, node), pool, node=node,
                             **(marks_of(cfg, guest) if guest is not None else {}))
    scopes = tuple(dict.fromkeys(("/",) + own))
    roles = rbac.role_table(policy)
    out = [{"subject": str(b.get("subject") or ""), "role": str(b.get("role") or ""),
            "role_title": (roles.get(b.get("role")) or {}).get("title") or str(b.get("role") or ""),
            "scope": b.get("scope") or "/", "where": _where(cfg, b.get("scope") or "/")}
           for b in (policy.get("bindings") or []) if (b.get("scope") or "/") in scopes]
    out.sort(key=lambda p: (scopes.index(p["scope"]), p["subject"]))
    return access.bindings_seen(request, out), bool(policy.get("legacy_pve_admins", True))


def _where(cfg: dict, scope: str) -> str:
    """How the tab «Права» names a scope of :func:`rbac.scopes_of` (a VM's scope — the VM of the page)."""
    from ...inventory import folders as F
    parts = scope.strip("/").split("/")
    if scope == "/":
        return i18n._("вся платформа")
    if len(parts) == 2 and parts[0] == "site":
        return i18n._("площадка {site}", site=parts[1])
    if len(parts) == 2 and parts[0] == "folder" and parts[1].isdigit():
        folders, fid = cfg.get("folders") or [], int(parts[1])
        # a folder the seed does not know is its number («папка 7»): path_of's own «папка N» would say it twice
        return i18n._("папка {folder}", folder=F.path_of(folders, fid) if fid in F.by_id(folders) else parts[1])
    if len(parts) == 2 and parts[0] == "tag":
        return i18n._("метка {tag}", tag=parts[1])
    if parts[0] == "cluster" and len(parts) == 2:
        return i18n._("кластер {cluster}", cluster=parts[1])
    if parts[0] == "cluster" and len(parts) > 3 and parts[2] == "pool":
        return i18n._("пул {pool}", pool="/".join(parts[3:]))
    if parts[0] == "cluster" and len(parts) == 4 and parts[2] == "node":
        return i18n._("узел {node}", node=parts[3])
    if parts[0] == "cluster" and len(parts) == 4 and parts[2] == "vm":
        return i18n._("эта ВМ")
    return scope


def _back(cluster: str, vmid: str, tab: str = "summary") -> str:
    return f"/guests/{cluster}/{vmid}?tab={tab}"


async def power(request: web.Request) -> web.Response:
    """Power of a guest — through the integration API (1.25.0): the operation ``vm.power.<action>``."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, rbac.GUEST_OPS.get(f"power.{form.get('action')}"))
    action = str(form.get("action", ""))
    back = str(form.get("back") or _back(cluster, vmid))
    back = back if back.startswith("/guests") else _back(cluster, vmid)
    if action not in POWER or (action in QEMU_ONLY and plural != "vms"):
        raise web.HTTPBadRequest(text="неизвестное действие")
    raise await _api_change(request, cluster, "POST", f"/{plural}/{cluster}/{vmid}/power/{action}", {}, form=form,
                            back=back)


async def config_save(request: web.Request) -> web.Response:
    """Options, CPU and memory — through the integration API (1.25.0): ``vm.config.resources|options`` under the
    digest the page was drawn from (``If-Match``)."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid,
                             "vm.config.resources" if form.get("section") == "resources" else "vm.config.options")
    back = _back(cluster, vmid, str(form.get("tab") or "hardware"))
    section = str(form.get("section", ""))
    body: dict[str, Any] = {}
    try:
        if section == "resources":
            body["cores"] = _int(form, "cores", 1, 512)
            if "memory" in form:
                body["memory"] = _int(form, "memory", 16, 4 * 1024 * 1024)
            if plural == "vms":
                body["sockets"] = _int(form, "sockets", 1, 16)
                cpu = str(form.get("cpu", "")).strip()
                if cpu:
                    body["cpu"] = _match(re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,39}$"), cpu, "тип процессора")
                if str(form.get("balloon", "")).strip():
                    body["balloon"] = _int(form, "balloon", 0, body.get("memory") or 4 * 1024 * 1024)
            elif "swap" in form:
                body["swap"] = _int(form, "swap", 0, 4 * 1024 * 1024, 512)
        elif section == "options":
            name = str(form.get("name", "")).strip()
            if name:
                body["name"] = name[:63]
            body["onboot"] = bool(form.get("onboot"))
            body["protection"] = bool(form.get("protection"))
            body["tags"] = [x.strip().lower()[:64] for x in re.split(r"[\s,;]+", str(form.get("tags", "")))
                            if x.strip()][:64]
            body["description"] = str(form.get("description", ""))[:8000]
            if plural == "vms":
                body["agent"] = bool(form.get("agent"))
                ost = str(form.get("ostype", "")).strip()
                if ost:
                    body["ostype"] = ost[:16]
        else:
            raise _Fail("неизвестный раздел")
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    raise await _api_change(request, cluster, "PATCH", f"/{plural}/{cluster}/{vmid}/config/{section}", body,
                            form=form, back=back, headers=_if_match(form))


LIVE_FIELDS = {"qemu": {"vcpus": (1, 512), "memory": (16, hotplug.MAX_MEM), "balloon": (0, hotplug.MAX_MEM),
                         "cpuunits": (1, hotplug.CPUUNITS_MAX)},
               "lxc": {"cores": (1, 8192), "memory": (16, hotplug.MAX_MEM), "swap": (0, hotplug.MAX_MEM),
                       "cpuunits": (1, hotplug.CPUUNITS_MAX)}}


async def live_save(request: web.Request) -> web.Response:
    """«Изменить на лету» — through the integration API (1.25.0): ``vm.config.live``; applied now or refused with
    the reason, nothing left for the next start, the guest never restarted."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.config.live")
    back = _back(cluster, vmid, "hardware")
    body: dict[str, Any] = {}
    try:
        for key, (lo, hi) in LIVE_FIELDS["qemu" if plural == "vms" else "lxc"].items():
            if str(form.get(key, "")).strip():
                body[key] = _int(form, key, lo, hi)
        raw = str(form.get("cpulimit", "")).strip().replace(",", ".")
        if raw:
            if not re.fullmatch(r"\d{1,3}(\.\d{1,2})?", raw):
                raise _Fail("лимит CPU: число, например 2 или 1.5 (0 — без ограничения)")
            body["cpulimit"] = float(raw)
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    if not body:                                       # nothing asked: nothing to send
        render.flash(request, "ok", "Без изменений: значения те же — ничего не отправлено")
        raise web.HTTPFound(back)
    got = await _api_call(request, "POST", f"/{plural}/{cluster}/{vmid}/live", body, form=form, back=back)
    if isinstance(got, web.HTTPException):
        raise got
    _status, got = got
    if not got.get("kept_running", True) or got.get("failed"):
        render.flash(request, "err", str(got.get("message") or ""))
    else:
        render.flash(request, "ok", str(got.get("message") or ""))
        for note in (got.get("notes") or [])[:3]:      # each a sentence of its own: said whole
            render.flash(request, "ok", str(note))
    raise web.HTTPFound(back)


async def live_prepare(request: web.Request) -> web.Response:
    """«Подготовить к горячему изменению» — through the integration API (1.25.0): on a running VM this applies at its
    next power-on (the console says so and never restarts it)."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.config.live")
    back = _back(cluster, vmid, "hardware")
    if plural != "vms":
        raise web.HTTPBadRequest(text="только для ВМ: у контейнеров ресурсы меняются на лету всегда")
    body: dict[str, Any] = {"memory": form.get("memory") == "1"}
    try:
        if str(form.get("max_vcpus", "")).strip():
            body["max_vcpus"] = _int(form, "max_vcpus", 1, 512)
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    got = await _api_call(request, "POST", f"/vms/{cluster}/{vmid}/live/prepare", body, form=form, back=back)
    if isinstance(got, web.HTTPException):
        raise got
    _status, got = got
    render.flash(request, "ok", str(got.get("message") or ""))
    for note in got.get("notes") or []:
        render.flash(request, "ok", str(note))
    raise web.HTTPFound(back)


def job_page(got: dict) -> str | None:
    """The page of the platform job the API started (its task's id), or the way back."""
    job = str((got.get("task") or {}).get("id") or "")
    return f"/jobs/{job}" if job else None


def _if_match(form: Any) -> dict[str, str] | None:
    """The digest the page was drawn from — ``If-Match`` of the change (a value not of the platform: none)."""
    page = str(form.get("digest", "") or "").strip().lower()
    return {"If-Match": f'"{page}"'} if DIGEST_RE.fullmatch(page) else None


async def disk_op(request: web.Request) -> web.Response:
    """Disks — through the integration API (1.25.0): ``vm.config.disk``. A disk named by the form goes into the API's
    address only as one of the platform's keys."""
    from ...inventory import pools as P
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.config.disk")
    back = _back(cluster, vmid, "hardware")
    op = str(form.get("op", ""))
    base = f"/{plural}/{cluster}/{vmid}/disks"
    try:
        if op == "add":
            path = base
            body: dict[str, Any] = {"storage": str(form.get("storage") or "").strip(),
                                    "size_gib": _int(form, "size", 1, 65536)}
            if plural == "vms":
                body["bus"] = str(form.get("bus", "scsi"))
            else:
                body["mountpoint"] = str(form.get("mp") or "").strip()
        elif op in ("attach", "drop"):        # a detached disk (``unusedN``): back, or off the storage (review 1.14.0)
            key = str(form.get("disk", ""))
            if not P.UNUSED_RE.fullmatch(key):
                raise _Fail("нет такого отключённого диска")
            if op == "drop":
                path, body = f"{base}/{key}/destroy", {"confirm": str(form.get("confirm", "")).strip()}
            elif plural != "vms":
                raise _Fail("подключить отключённый диск можно у ВМ (у контейнера — точкой монтирования в EVI)")
            else:
                path, body = f"{base}/{key}/attach", {"bus": str(form.get("bus", "scsi"))}
        else:
            disk = str(form.get("disk", ""))
            if not (QEMU_DISK_RE if plural == "vms" else LXC_DISK_RE).fullmatch(disk):
                raise _Fail("нет такого диска")
            if op == "resize":
                body = {"grow_gib": _int(form, "grow", 1, 65536)}
            elif op == "move":
                body = {"storage": str(form.get("storage") or "").strip()}
            elif op == "detach":
                if plural != "vms":
                    raise _Fail("отключить можно только диск ВМ")
                body = {}
            else:
                raise _Fail("неизвестная операция")
            path = f"{base}/{disk}/{op}"
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    raise await _api_change(request, cluster, "POST", path, body, form=form, back=back, headers=_if_match(form))


async def cdrom(request: web.Request) -> web.Response:
    """CD/DVD — through the integration API (1.25.0): ``vm.config.cdrom``."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    if await _api_kind(request, cfg, cluster, vmid, "vm.config.cdrom") != "vms":
        raise web.HTTPBadRequest(text="только для ВМ")
    back = _back(cluster, vmid, "hardware")
    drive = str(form.get("drive", "ide2"))
    if not re.fullmatch(r"^(ide|sata)\d$", drive):
        raise _fail(request, back, _Fail("недопустимый привод"))
    iso = str(form.get("iso", "")).strip()
    raise await _api_change(request, cluster, "PUT", f"/vms/{cluster}/{vmid}/cdrom/{drive}", {"iso": iso or None},
                            form=form, back=back, headers=_if_match(form))


async def net_op(request: web.Request) -> web.Response:
    """Network adapters — through the integration API (1.25.0): ``vm.config.network``; the form's values are the
    adapter's (an empty field — the parameter removed; an empty MAC address — the one it has)."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.config.network")
    back = _back(cluster, vmid, "hardware")
    op, key = str(form.get("op", "")), str(form.get("key", ""))
    base = f"/{plural}/{cluster}/{vmid}/nics"
    if op not in ("add", "update", "delete"):
        raise _fail(request, back, _Fail("неизвестная операция"))
    if op != "add" and not NET_RE.fullmatch(key):
        raise _fail(request, back, _Fail("нет такого адаптера"))
    if op == "delete":
        raise await _api_change(request, cluster, "DELETE", f"{base}/{key}", None, form=form, back=back,
                                headers=_if_match(form))
    try:
        spec: dict[str, Any] = {"bridge": str(form.get("bridge") or "").strip(),
                                "mac": str(form.get("mac") or "").strip() or None,
                                "firewall": bool(form.get("firewall")), "link_down": bool(form.get("link_down")),
                                "trunks": str(form.get("trunks") or "").strip() or None}
        for field, name, lo, hi in (("vlan", "tag", 1, 4094), ("mtu", "mtu", 1, 65520)):
            spec[field] = _int(form, name, lo, hi) if str(form.get(name, "") or "").strip() else None
        rate = str(form.get("rate", "") or "").strip().replace(",", ".")
        try:
            spec["rate"] = float(rate) if rate else None
        except ValueError:
            raise _Fail("ограничение скорости — число, МБ/с") from None
        if plural == "vms":
            spec["model"] = str(form.get("model", "virtio"))
            spec["queues"] = _int(form, "queues", 1, 64) if str(form.get("queues", "") or "").strip() else None
        else:
            spec["ip"] = str(form.get("ip", "dhcp")).strip() or "dhcp"
            spec["gw"] = str(form.get("gw", "")).strip() or None
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    if op == "add":
        raise await _api_change(request, cluster, "POST", base, {k: v for k, v in spec.items() if v is not None},
                                form=form, back=back, headers=_if_match(form))
    raise await _api_change(request, cluster, "PATCH", f"{base}/{key}", spec, form=form, back=back,
                            headers=_if_match(form))


async def snapshot_op(request: web.Request) -> web.Response:
    """Snapshots — through the integration API (1.25.0): ``vm.snapshot.create|rollback|delete``."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, rbac.GUEST_OPS.get(f"snapshot.{form.get('op')}"))
    back = _back(cluster, vmid, "snapshots")
    try:
        op = str(form.get("op", ""))
        name = _match(SNAP_RE, form.get("name"), "имя снимка (латиница, цифры, «_», «-», с буквы)")
        if op not in ("create", "rollback", "delete"):
            raise _Fail("неизвестная операция")
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    base = f"/{plural}/{cluster}/{vmid}/snapshots"
    if op == "create":
        body: dict[str, Any] = {"name": name, "description": str(form.get("description", ""))[:1000]}
        if plural == "vms" and form.get("vmstate"):
            body["vmstate"] = True
        raise await _api_change(request, cluster, "POST", base, body, form=form, back=back)
    if op == "rollback":
        body = {"confirm": str(form.get("confirm", ""))[:64]}
        if plural == "vms" and form.get("start"):
            body["start"] = True
        raise await _api_change(request, cluster, "POST", f"{base}/{name}/rollback", body, form=form, back=back)
    raise await _api_change(request, cluster, "DELETE", f"{base}/{name}", None, form=form, back=back)


async def clone(request: web.Request) -> web.Response:
    """A clone of a guest — through the integration API (1.25.0): ``vm.clone`` at the source and where it goes."""
    from ...inventory import pools as P
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.clone")
    back = _back(cluster, vmid, "clone")
    body: dict[str, Any] = {"name": str(form.get("name") or "").strip()[:63]}
    try:
        newid = _int(form, "newid", 100, 999_999_999, 0)
        raw_pool = str(form.get("pool", "") or "").strip()
        if raw_pool == "-":
            body["pool"] = "-"
        elif raw_pool:
            name = P.from_url(raw_pool)
            if name is None:
                raise _Fail("недопустимое имя пула")
            body["pool"] = name
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    if newid:
        body["newid"] = newid
    for key in ("target", "storage"):
        value = str(form.get(key, "") or "").strip()[:100]
        if value:
            body[key] = value
    if form.get("full"):
        body["full"] = True
    raise await _api_change(request, cluster, "POST", f"/{plural}/{cluster}/{vmid}/clone", body, form=form, back=back,
                            done=lambda got: f"/guests/{cluster}/{got.get('vmid')}")


async def migrate(request: web.Request) -> web.Response:
    """A guest moved to another node — through the integration API (1.25.0): ``vm.migrate`` there too."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.migrate")
    body: dict[str, Any] = {"target": str(form.get("target", "") or "").strip()[:63]}
    if plural == "vms" and form.get("local_disks"):
        body["with_local_disks"] = True
    raise await _api_change(request, cluster, "POST", f"/{plural}/{cluster}/{vmid}/migrate", body, form=form,
                            back=_back(cluster, vmid, "migrate"), done=_back(cluster, vmid))


async def template(request: web.Request) -> web.Response:
    """A guest into a template — through the integration API (1.25.0): ``vm.template``, the name typed to confirm."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.template")
    raise await _api_change(request, cluster, "POST", f"/{plural}/{cluster}/{vmid}/template",
                            {"confirm": str(form.get("confirm", ""))[:128]}, form=form,
                            back=_back(cluster, vmid, "danger"), done=_back(cluster, vmid))


async def delete(request: web.Request) -> web.Response:
    """A guest deleted with its disks — through the integration API (1.25.0): ``vm.delete``, the name typed."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    plural = await _api_kind(request, cfg, cluster, vmid, "vm.delete")
    raise await _api_change(request, cluster, "DELETE", f"/{plural}/{cluster}/{vmid}", None, form=form,
                            back=_back(cluster, vmid, "danger"), done="/guests",
                            params={"confirm": str(form.get("confirm", ""))[:128]})


# --- creation ----------------------------------------------------------------------------------------------------

async def new_form(request: web.Request) -> web.Response:
    """1.38.0: what the form offers is the API's (``/clusters/{cluster}/guest-choices``: the nodes, pools, storages,
    bridges and media for whoever may create a guest in the cluster), else the console's own run."""
    cfg = _model(request)
    kind = "ct" if request.query.get("kind") == "ct" else "vm"
    grants = _grants(request)

    def in_pool(c: str) -> bool:        # 1.14.0: a user bound at a pool creates guests of the pool on any node
        return grants is not None and bool(grants.pools(c, "vm.allocate"))
    clusters = [c for c in _guest_clusters(request, cfg, "vm.allocate") if _may(request, "vm.allocate", cfg, c)
                or any(_may(request, "vm.allocate", cfg, c, n) for n in (topology.cluster(cfg, c) or {}).get(
                    "nodes", [])) or in_pool(c)]
    cluster = request.query.get("cluster") or (clusters[0] if clusters else "")
    ctx: dict[str, Any] = {"kind": kind, "clusters": clusters, "cluster": cluster, "node": "", "errors": [],
                           "nodes": [], "help": HELP, "ostypes": OSTYPES, "cpu_types": CPU_TYPES, "pool_opts": [],
                           "outside": False}
    drs = ext.module("ozek.drs")          # DRS: a closed module (docs/STAGE17.md §4)
    if cluster in clusters and drs is not None:  # stage 6: «partial» and «full» DRS place new VMs automatically
        eff = drs.cluster_settings(cfg, cluster)
        ctx["drs_on"] = bool(eff.get("enabled"))
        ctx["drs_auto"] = ctx["drs_on"] and eff.get("automation") in ("partial", "full")
    if cluster in clusters:
        akind = "container" if kind == "ct" else "vm"
        want = request.query.get("node") or ""
        params = {"kind": akind, **({"node": want} if want and guestdata.NODE_RE.fullmatch(want) else {})}
        got, err = await guestdata.soft(request, f"/clusters/{cluster}/guest-choices", params)
        if got is None and "node" in params:           # a node not offered: the form as without it
            params.pop("node")
            got, err = await guestdata.soft(request, f"/clusters/{cluster}/guest-choices", params)
        if got is None:
            ctx["errors"].append(err)
        else:
            ctx["errors"] += got.get("errors") or []
            ctx["nodes"], ctx["pool_opts"], ctx["outside"] = got["nodes"], got["pools"], got["outside"]
            ctx["pool"] = request.query.get("pool") or ("" if ctx["outside"] else next(iter(ctx["pool_opts"]), ""))
            ctx["nextid"] = got.get("vmid") or ""
            if "node" not in got and ctx["nodes"]:
                more, err = await guestdata.soft(request, f"/clusters/{cluster}/guest-choices",
                                                 {"kind": akind, "node": ctx["nodes"][0]})
                if more is None:
                    ctx["errors"].append(err)
                else:
                    got = more
                    ctx["errors"] += [e for e in more.get("errors") or [] if e not in ctx["errors"]]
            if got.get("node"):
                ctx["node"] = got["node"]
                ctx["disk_storages"] = list(got.get("disk_storages") or [])
                ctx["bridges"] = list(got.get("bridges") or [])
                ctx["media"] = list(got.get("media") or [])
    return render.page(request, "pve_new.html", title="Создать ВМ" if kind == "vm" else "Создать контейнер",
                       active="guests", fmt_bytes=fmt_bytes, **ctx)


async def new_create(request: web.Request) -> web.Response:
    """«Создать ВМ/контейнер» — through the integration API (1.25.0): ``vm.create``. What the form cannot offer the
    person (DRS without its licence, a privileged container without the right at «/») is said here, as before."""
    from ...guests.create import PRIVILEGED
    from ...inventory import pools as P
    from .. import licence_gate
    _model(request)
    kind = request.match_info["kind"]
    form = await request.post()
    cluster = str(form.get("cluster", ""))
    node = str(form.get("node", ""))
    back = f"/guests/new?kind={kind}&cluster={urllib.parse.quote(cluster)}&node={urllib.parse.quote(node)}"
    if kind not in ("vm", "ct"):
        raise web.HTTPNotFound()
    try:
        raw = str(form.get("pool", "") or "").strip()
        pool = None if raw in ("", "-") else P.from_url(raw)
        if raw not in ("", "-") and pool is None:
            raise _Fail("недопустимое имя пула")
        body: dict[str, Any] = {
            "cluster": cluster, "node": node, "name": str(form.get("name") or "").strip(), "pool": pool,
            "vmid": _int(form, "vmid", 100, 999_999_999, 0) or None, "storage": str(form.get("storage") or "").strip(),
            "disk_gib": _int(form, "disk", 1, 65536, 32 if kind == "vm" else 8),
            "cores": _int(form, "cores", 1, 512, 2),
            "memory": _int(form, "memory", 64, 4 * 1024 * 1024, 2048 if kind == "vm" else 1024),
            "bridge": str(form.get("bridge") or "").strip(),
            "vlan": _int(form, "tag", 1, 4094) if str(form.get("tag", "")).strip() else None,
            "start": bool(form.get("start"))}
        if form.get("drs_auto") == "1":  # stage 6: initial placement by DRS
            ok, why = licence_gate.allowed_now(request.app, "drs")
            if not ok:                 # 1.17.0 review: DRS placed the VMs of the free edition all the same
                raise _Fail(why)
            body["placement"] = "drs"
        if kind == "vm":
            body.update(cpu=str(form.get("cpu") or "x86-64-v2-AES"), ostype=str(form.get("ostype") or "l26"),
                        source="import" if form.get("source") == "import" else "iso",
                        media=str(form.get("media", "")).strip() or None,
                        ciuser=str(form.get("ciuser", "")).strip() or None,
                        ssh_keys=str(form.get("sshkeys", "")).strip() or None)
        else:
            if form.get("privileged") and not _root_may(request, "vm.allocate"):
                raise _Fail(PRIVILEGED)
            body.update(ostemplate=str(form.get("media") or "").strip(), password=str(form.get("password", "")) or None,
                        ssh_keys=str(form.get("sshkeys", "")).strip() or None,
                        ip=str(form.get("ip", "dhcp")).strip() or "dhcp", gw=str(form.get("gw", "")).strip() or None,
                        privileged=bool(form.get("privileged")), swap=_int(form, "swap", 0, 1024 * 1024, 512),
                        onboot=bool(form.get("onboot")))
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    got = await _api_call(request, "POST", "/vms" if kind == "vm" else "/containers",
                          {k: v for k, v in body.items() if v is not None}, form=form, back=back)
    if isinstance(got, web.HTTPException):
        raise got
    status, got = got
    if got.get("placed_by") == "drs":
        chosen = got.get("node")
        render.flash(request, "info", f"DRS разместил ВМ на узле {chosen}")
    task = got.get("task") or {}
    raise _after(request, cluster, task.get("upid") if status == 202 else None, f"/guests/{cluster}/{got.get('vmid')}",
                 str(got.get("message") or ""))


# --- storages ----------------------------------------------------------------------------------------------------

async def storages(request: web.Request) -> web.Response:
    """1.38.0: the inventory's storages of the API (the person's rights decide the rows), else the console's own run."""
    cfg = _model(request)
    names = _node_clusters(request, cfg)
    got, warnings = await guestdata.rows(request, "/storages")
    errors = _cluster_errors(names, warnings)
    rows = []
    for s in got:
        if s.get("cluster") not in names:
            continue
        r = guestdata.storage_row(s)
        total, used = float(r.get("maxdisk") or 0), float(r.get("disk") or 0)
        rows.append(dict(r, pct=round(100 * used / total, 1) if total else None))
    rows.sort(key=lambda r: (r["cluster"], r.get("storage", ""), r.get("node", "")))
    return render.page(request, "pve_storages.html", title="Хранилища", active="pvestorage", rows=rows,
                       errors=errors, fmt_bytes=fmt_bytes, help=HELP)


def _storage_args(request: web.Request) -> tuple[str, str, str]:
    c, n, s = request.match_info["cluster"], request.match_info["node"], request.match_info["storage"]
    if not (CLUSTER_RE.fullmatch(c) and NODE_RE.fullmatch(n) and STORAGE_RE.fullmatch(s)):
        raise web.HTTPNotFound()
    return c, n, s


# the tabs of a storage (docs/STAGE18.md §3); «?content=…» of the content list opens its tab
STORAGE_TABS = ("summary", "content", "vms", "perms")


async def storage(request: web.Request) -> web.Response:
    """1.38.0: the storage, its content and the guests on it — the API's reads, else the console's own run."""
    cfg = _model(request)
    cluster, node, sid = _storage_args(request)
    _require(request, "view", cfg, cluster, node)
    content = request.query.get("content", "")
    tab = request.query.get("tab") or ("content" if "content" in request.query else "summary")
    tab = tab if tab in STORAGE_TABS else "summary"
    row = await guestdata.must(request, f"/storages/{cluster}/{node}/{sid}")
    flt = {"filter": f"cluster=={cluster}"}
    want: dict[str, tuple[str, dict | None]] = {"vms": ("/vms", dict(flt, limit="1000")),
                                                "cts": ("/containers", dict(flt, limit="1000"))}
    if tab in ("content", "vms"):
        kind = content if tab == "content" and content else None
        want["content"] = (f"/storages/{cluster}/{node}/{sid}/content", {"content": kind} if kind else None)
    if tab == "summary":
        want["storages"] = ("/storages", {"filter": f"cluster=={cluster},storage=={sid}", "limit": "1000"})
    got, errors = await guestdata.gather(request, want)
    guests = [guestdata.as_evi(dict(r, kind="vm")) for r in (got["vms"] or {}).get("items") or []] + \
        [guestdata.as_evi(dict(r, kind="container")) for r in (got["cts"] or {}).get("items") or []]
    names = guestref.labels(guests)
    total, used = row.get("total"), row.get("used")
    st = {"type": row.get("type"), "content": ",".join(row.get("content") or []), "used": used, "total": total,
          "avail": total - used if isinstance(total, int) and isinstance(used, int) else None,
          "active": 1 if row.get("status") == "available" else 0, "shared": 1 if row.get("shared") else 0}
    items = list((got.get("content") or {}).get("items") or [])
    items.sort(key=lambda i: (i.get("content") or "", i.get("volid") or ""))
    kinds = list(row.get("content") or [])
    where = sorted((guestdata.storage_row(r) for r in (got.get("storages") or {}).get("items") or []),
                   key=lambda r: str(r.get("node") or ""))
    on_it = _storage_guests(items, guests) if tab == "vms" else []
    perms, legacy = _perms(request, cfg, cluster, node, None) if tab == "perms" else ([], False)
    return render.page(request, "pve_storage.html", title=f"Хранилище {sid} ({node})", active="pvestorage",
                       cluster=cluster, node=node, sid=sid, st=st, items=items, errors=errors, content=content,
                       kinds=kinds, fmt_bytes=fmt_bytes, help=HELP, names=names, tab=tab, where=where,
                       guests=on_it, perms=perms, legacy_admins=legacy, site=_site(cfg, node),
                       upload_kinds=[k for k in ("iso", "vztmpl", "import") if k in kinds])


def _storage_guests(items: list[dict], vms: list[dict]) -> list[dict]:
    """The guests whose disks lie on a storage — from its content (disk volumes of VMs and containers): VMID, name,
    node, state, the number of volumes and their size."""
    by: dict[int, dict] = {}
    for i in items:
        if i.get("content") not in ("images", "rootdir"):
            continue
        vmid = i.get("vmid")
        try:
            vmid = int(vmid) if vmid is not None else disk_owner(str(i.get("volid") or ""))
        except (TypeError, ValueError):
            vmid = None
        if vmid is None:
            continue
        g = by.setdefault(vmid, {"vmid": vmid, "volumes": 0, "size": 0})
        g["volumes"] += 1
        g["size"] += int(i.get("size") or 0)
    info = {int(v["vmid"]): v for v in vms if str(v.get("vmid", "")).isdigit()}
    for vmid, g in by.items():
        v = info.get(vmid) or {}
        g.update(name=v.get("name"), node=v.get("node"), status=v.get("status"), kind=v.get("type"),
                 template=bool(v.get("template")))
    return sorted(by.values(), key=lambda g: g["vmid"])


async def storage_delete(request: web.Request) -> web.Response:
    """1.26.0: through the integration API (``storages.content.delete``) — its checks are the console's."""
    cluster, node, sid = _storage_args(request)
    form = await request.post()
    back = f"/storages/{cluster}/{node}/{sid}"
    return await _api_change(request, cluster, "POST", f"/storages/{cluster}/{node}/{sid}/content/delete",
                             {"volid": str(form.get("volid") or ""), "confirm": str(form.get("confirm") or "")},
                             form=form, back=back)


async def storage_download(request: web.Request) -> web.Response:
    """1.26.0: through the integration API (``storages.content.download``): EVI downloads the file by its address
    itself (the recommended way for large ISO images)."""
    cluster, node, sid = _storage_args(request)
    form = await request.post()
    back = f"/storages/{cluster}/{node}/{sid}"
    body = {"url": str(form.get("url") or ""), "content": str(form.get("content") or "iso")}
    for key in ("filename", "checksum"):
        if str(form.get(key) or "").strip():
            body[key] = str(form.get(key)).strip()
    return await _api_change(request, cluster, "POST", f"/storages/{cluster}/{node}/{sid}/content/download", body,
                             form=form, back=back)


async def storage_upload(request: web.Request) -> web.Response:
    """Upload from the browser (1.26.0: the integration API's operation ``storages.content.upload`` run in the console
    — a file of up to 128 GiB is not relayed through a second process): streamed to the controller with its SHA-256,
    then to EVI with the checksum; the spool file is removed in every case. CSRF: the token comes in the query (the
    body is not buffered)."""
    from ...api import local
    from ...api.problems import Problem
    cluster, node, sid = _storage_args(request)
    back = f"/storages/{cluster}/{node}/{sid}"
    if not request.content_type.startswith("multipart/"):
        raise web.HTTPBadRequest(text="ожидается multipart/form-data")
    reader = await request.multipart()
    content, part = None, None
    try:
        while True:
            got = await reader.next()
            if got is None:
                break
            if got.name == "content":
                content = (await got.text()).strip()
            elif got.name == "file":
                if content not in UPLOAD_CONTENTS:
                    raise _Fail("сначала укажите тип содержимого (поле перед файлом)")
                part = got
                break
        if part is None:
            raise _Fail("файл не выбран")
        filename = os.path.basename(part.filename or "")

        async def chunks():
            while chunk := await part.read_chunk(1 << 20):
                yield chunk
        try:
            status, got, _h = await local.call(request.app, request.get("session"), "PUT",
                                               f"/storages/{cluster}/{node}/{sid}/content/upload/{filename}",
                                               {"content": content}, ip=core.client_ip(request), lang=i18n.current(),
                                               stream=chunks(), length=request.content_length)
        except Problem as p:
            if p.status == 403:
                raise web.HTTPForbidden(text=p.detail) from None
            if p.status == 404:
                raise web.HTTPNotFound(text=p.detail) from None
            raise _Fail(p.detail) from None
    except _Fail as exc:
        raise _fail(request, back, exc) from None
    task = got.get("task") or {}
    raise _after(request, cluster, task.get("upid") if status == 202 else None, back, str(got.get("message") or ""))


# --- backup jobs ---------------------------------------------------------------------------------------------------

def _flat(v: Any) -> Any:
    """PVE returns property strings of a job (prune-backups) as objects: back to «k=v,k=v»."""
    if isinstance(v, dict):
        return ",".join(f"{k}={x}" for k, x in v.items())
    return v


# --- tasks ---------------------------------------------------------------------------------------------------------

async def tasks(request: web.Request) -> web.Response:
    """1.38.0: each cluster's tasks of the API (by the nodes the person may read), else the console's own run."""
    cfg = _model(request)
    want = request.query.get("cluster", "")
    names = [c for c in _node_clusters(request, cfg) if not want or c == want]
    only_err = request.query.get("errors") == "1"
    reads: dict[str, tuple[str, dict | None]] = {c: (f"/clusters/{c}/tasks", {"errors": "1"} if only_err else None)
                                                 for c in names}
    reads["vms"] = ("/vms", {"limit": "1000"})
    reads["cts"] = ("/containers", {"limit": "1000"})
    got = await guestdata.each(request, reads)
    guests = [guestdata.as_evi(dict(r, kind="vm")) for r in (got.pop("vms")[0] or {}).get("items") or []] + \
        [guestdata.as_evi(dict(r, kind="container")) for r in (got.pop("cts")[0] or {}).get("items") or []]
    guest_names = {c: guestref.labels([g for g in guests if g.get("cluster") == c]) for c in names}
    rows, errors = [], {}
    for c in names:
        body, err = got[c]
        if body is None:
            errors[c] = pvedata.reason(c, err) or "нет данных"
            continue
        rows += [dict(t, cluster=c) for t in body.get("items") or []]
    rows.sort(key=lambda t: -int(t.get("starttime") or 0))
    return render.page(request, "pve_tasks.html", title="Задачи", active="pvetasks", rows=rows[:500],
                       errors=errors, clusters=_node_clusters(request, cfg), want=want, only_err=only_err,
                       help=HELP, names=guest_names)


def _task_args(request: web.Request) -> tuple[str, str, str]:
    c, n = request.match_info["cluster"], request.match_info["node"]
    upid = urllib.parse.unquote(request.match_info["upid"])
    if not (CLUSTER_RE.fullmatch(c) and NODE_RE.fullmatch(n) and UPID_RE.fullmatch(upid)) or upid.split(":")[1] != n:
        raise web.HTTPNotFound(text="неверная задача")
    return c, n, upid


async def _task_state(request: web.Request, cfg: dict, cluster: str, node: str, upid: str) -> dict:
    """1.38.0: the task and its log — the API's reads (it decides who may: its node's, its guest's, its starter's);
    a task not the person's is not said to exist (404)."""
    q = urllib.parse.quote(upid, safe="")
    one = await guestdata.must(request, f"/clusters/{cluster}/tasks/{q}")
    log, err = await guestdata.soft(request, f"/clusters/{cluster}/tasks/{q}/log", {"limit": "5000"})
    st = one.get("status") or {}
    return {"st": st, "lines": (log or {}).get("lines") or [], "errors": [err] if err else [],
            "running": st.get("status") == "running", "explain": one.get("explain"), "object": one.get("object")}


async def task(request: web.Request) -> web.Response:
    cfg = _model(request)
    cluster, node, upid = _task_args(request)
    ctx = await _task_state(request, cfg, cluster, node, upid)
    from ..app import safe_local_path
    back = safe_local_path(request.query.get("back") or "")   # local only: no «/\\host», no control characters
    back = "" if back == "/" else back
    return render.page(request, "pve_task.html", title="Задача", active="pvetasks", cluster=cluster, node=node,
                       upid=upid, upid_q=urllib.parse.quote(upid, safe=""), back=back, **ctx)


async def task_log(request: web.Request) -> web.Response:
    cfg = _model(request)
    cluster, node, upid = _task_args(request)
    ctx = await _task_state(request, cfg, cluster, node, upid)
    return render.fragment(request, "pve_task_log.html", cluster=cluster, node=node,
                           upid_q=urllib.parse.quote(upid, safe=""), **ctx)


async def task_stop(request: web.Request) -> web.Response:
    """An EVI task stopped — through the API's operation (1.26.0: who may power its guest, or at its node)."""
    cluster, node, upid = _task_args(request)
    form = await request.post()
    q = urllib.parse.quote(upid, safe="")
    raise await _api_change(request, cluster, "POST", f"/nodes/{node}/tasks/{q}/stop", {}, form=form,
                            back=f"/tasks/{cluster}/{node}/{q}")


# --- nodes ---------------------------------------------------------------------------------------------------------

async def nodes(request: web.Request) -> web.Response:
    """1.38.0: the inventory's nodes of the API (the person's rights decide the rows), else the console's own run."""
    cfg = _model(request)
    names = _node_clusters(request, cfg)
    got, warnings = await guestdata.rows(request, "/nodes")
    errors = _cluster_errors(names, warnings)
    rows = []
    for n in got:
        if n.get("cluster") not in names:
            continue
        mem, maxmem = n.get("mem_used"), n.get("mem_total")
        rows.append({"node": n["id"], "status": n.get("status"), "cpu": n.get("cpu"), "maxcpu": n.get("cpus"),
                     "mem": mem, "maxmem": maxmem, "uptime": n.get("uptime"), "cluster": n["cluster"],
                     "site": n.get("site"), "cpu_pct": round(100 * float(n.get("cpu") or 0), 1),
                     "mem_pct": round(100 * float(mem or 0) / float(maxmem or 1), 1)})
    rows.sort(key=lambda r: (r["cluster"], r.get("node", "")))
    return render.page(request, "pve_nodes.html", title="Узлы EVI", active="pvenodes", rows=rows, errors=errors,
                       fmt_bytes=fmt_bytes, help=HELP)


async def node(request: web.Request) -> web.Response:
    """1.38.0: the node's state, services, interfaces, tasks and running guests — the API's reads."""
    cfg = _model(request)
    cluster, name = request.match_info["cluster"], request.match_info["node"]
    if not NODE_RE.fullmatch(name) or name not in ((topology.cluster(cfg, cluster) or {}).get("nodes") or []):
        raise web.HTTPNotFound(text="нет такого узла")
    _require(request, "view", cfg, cluster, name)
    on = {"filter": f"cluster=={cluster},node=={name}", "limit": "1000"}
    got, errors = await guestdata.gather(request, {
        "status": (f"/nodes/{name}/status", None), "services": (f"/nodes/{name}/services", None),
        "network": (f"/nodes/{name}/network", {"net": "0"}),
        "tasks": (f"/clusters/{cluster}/tasks", {"node": name, "limit": "15"}),
        "vms": ("/vms", on), "cts": ("/containers", on)})
    guests = None
    if got["vms"] is not None and got["cts"] is not None:
        guests = [guestdata.as_evi(dict(r, kind="vm")) for r in got["vms"].get("items") or []] + \
            [guestdata.as_evi(dict(r, kind="container")) for r in got["cts"].get("items") or []]
    running = _running_on(guests, name) if guests is not None else None
    tab = "perms" if request.query.get("tab") == "perms" else "summary"
    perms, legacy = _perms(request, cfg, cluster, name, None) if tab == "perms" else ([], True)
    return render.page(request, "pve_node.html", title=f"Узел {name}", active="pvenodes", cluster=cluster,
                       tab=tab, perms=perms, legacy_admins=legacy,
                       name=name, site=_site(cfg, name), errors=errors, fmt_bytes=fmt_bytes, running=running,
                       console_node=name == cfg.get("controller"), st=got["status"] or {},
                       services=(got["services"] or {}).get("items") or [],
                       network=sorted((got["network"] or {}).get("ifaces") or [], key=lambda i: i.get("iface", "")),
                       tasks=(got["tasks"] or {}).get("items") or [], help=HELP)


async def node_power(request: web.Request) -> web.Response:
    """A node rebooted or shut down — through the API's operation (1.26.0: its guard is ``ozek.manage.nodes``)."""
    cfg = _model(request)
    cluster, name = request.match_info["cluster"], request.match_info["node"]
    form = await request.post()
    back = f"/nodes/{cluster}/{name}"
    if not NODE_RE.fullmatch(name) or name not in ((topology.cluster(cfg, cluster) or {}).get("nodes") or []):
        raise web.HTTPNotFound(text="нет такого узла")
    command = str(form.get("command", ""))
    if command not in nodes_mod.COMMANDS:
        raise _fail(request, back, _Fail("неизвестная команда"))
    body = {"confirm": str(form.get("confirm", "")), "stop_guests": form.get("stop_guests") == "1"}
    raise await _api_change(request, cluster, "POST", f"/nodes/{name}/power/{command}", body, form=form, back=back)


def routes() -> list:
    return [
        web.get("/guests", guests),
        web.get("/guests/new", new_form),
        web.post("/guests/new/{kind}", new_create),
        web.get("/guests/{cluster}/{vmid}", guest),
        web.post("/guests/{cluster}/{vmid}/power", power),
        web.post("/guests/{cluster}/{vmid}/config", config_save),
        web.post("/guests/{cluster}/{vmid}/live", live_save),
        web.post("/guests/{cluster}/{vmid}/live/prepare", live_prepare),
        web.post("/guests/{cluster}/{vmid}/disk", disk_op),
        web.post("/guests/{cluster}/{vmid}/cdrom", cdrom),
        web.post("/guests/{cluster}/{vmid}/net", net_op),
        web.post("/guests/{cluster}/{vmid}/snapshot", snapshot_op),
        web.post("/guests/{cluster}/{vmid}/clone", clone),
        web.post("/guests/{cluster}/{vmid}/migrate", migrate),
        web.post("/guests/{cluster}/{vmid}/template", template),
        web.post("/guests/{cluster}/{vmid}/delete", delete),
        web.get("/storages", storages),
        web.get("/storages/{cluster}/{node}/{storage}", storage),
        web.post("/storages/{cluster}/{node}/{storage}/delete", storage_delete),
        web.post("/storages/{cluster}/{node}/{storage}/download", storage_download),
        web.post("/storages/{cluster}/{node}/{storage}/upload", storage_upload),
        web.get("/tasks", tasks),
        web.get("/tasks/{cluster}/{node}/{upid}", task),
        web.get("/tasks/{cluster}/{node}/{upid}/log", task_log),
        web.post("/tasks/{cluster}/{node}/{upid}/stop", task_stop),
        web.get("/nodes", nodes),
        web.get("/nodes/{cluster}/{node}", node),
        web.post("/nodes/{cluster}/{node}/power", node_power),
    ]

