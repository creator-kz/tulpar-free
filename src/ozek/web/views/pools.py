# SPDX-License-Identifier: BUSL-1.1
"""Пулы ресурсов (docs/STAGE14.md §2, §3, §5): the pools of every cluster as a tree with quota and usage, a pool's
page, create / change / delete a pool (the seed through the lifecycle with a .bak copy and audit, then EVI), take a
pool made in EVI by hand under management, move guests into a pool (the quota checked first)."""
from __future__ import annotations

import re
import urllib.parse
from typing import Any

from aiohttp import web

from ... import topology
from ...inventory import pools as P
from ...pve import PveApiError
from .. import access, data, guestdata, render
from . import pve as pvev

CLUSTER_RE = re.compile(r"^[a-z][a-z0-9-]{0,14}$")
VMID_RE = re.compile(r"^[1-9][0-9]{2,8}$")
LEAF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
MAX_TITLE = 200
HELP = (
    "Пул ресурсов — пул EVI с квотой, приоритетом процессора и порогом оповещения. Пулы вкладываются до трёх "
    "уровней (prod, prod/web, prod/web/front); гость входит не больше чем в один пул.\n"
    "Квота ограничивает, сколько пул может выделить своим гостям и гостям вложенных пулов: vCPU, память, диск и число "
    "гостей. Консоль проверяет квоту пула и всех пулов выше него до того, как отправить изменение в EVI: при "
    "создании, клонировании и восстановлении гостя, изменении процессоров, памяти и дисков, переносе гостя в пул. "
    "Считается выделенное (как квоты OpenStack): выключенный гость тоже занимает квоту; шаблон занимает только диски.\n"
    "Приоритет задаёт вес процессора (cpuunits) гостей пула: низкий 50, обычный 100, высокий 200 или число. Вес "
    "задаётся каждому гостю, а не пулу целиком: пул с большим числом занятых гостей получит больше процессора.\n"
    "Права на пул: назначение роли на область /cluster/<кластер>/pool/<пул> даёт права на гостей пула и пулов ниже. "
    "«Пулы ресурсов» (pool.manage) на пуле позволяют создавать и менять пулы ниже него, но не сам пул. Вывести гостя "
    "из пулов может тот, у кого право «Создание и удаление ВМ» вне пулов (на кластер или площадку узла).\n"
    "Отключённый диск гостя остаётся на хранилище и считается в квоте диска, пока его не удалят («Оборудование»).\n"
    "Пул, созданный в EVI вручную, показан как «внешний»: без квоты, «Взять под управление» записывает его в seed."
)


class _Fail(Exception):
    code = ""                   # the API's problem («exists» — the name taken)


def _model(request: web.Request) -> dict:
    return pvev._model(request)


def _inv(request: web.Request):
    return request.app["inventory"]


def _grants(request: web.Request):
    return request.get("grants")


def _may_view(request: web.Request, cluster: str, name: str) -> bool:
    g = _grants(request)
    return g is None or access.may(g, "view", cluster, None, name)


def _may_manage(request: web.Request, cluster: str, name: str) -> bool:
    """``pool.manage`` over the pool ``name``: at the cluster (or «/») — any pool; at a pool — only those below it."""
    g = _grants(request)
    if g is None or access.may(g, "pool.manage", cluster):
        return True
    par = P.parent(name)
    return par is not None and access.may(g, "pool.manage", cluster, None, par)


def _require_manage(request: web.Request, cluster: str, name: str) -> None:
    if not _may_manage(request, cluster, name):
        par = P.parent(name)
        access.require(request, "pool.manage", cluster, None, par)
        raise web.HTTPForbidden(text="Недостаточно прав: «Пулы ресурсов» (pool.manage) на кластер или на пул выше.")


def _parents(request: web.Request, cluster: str, names: list[str]) -> list[str | None]:
    """Where the session may create a pool: None — the top of the cluster; a pool — below it (≤ 3 levels)."""
    out: list[str | None] = []
    g = _grants(request)
    if g is None or access.may(g, "pool.manage", cluster):
        out.append(None)
    for n in sorted(names):
        if n.count("/") < 2 and _may_manage(request, cluster, n + "/x"):
            out.append(n)
    return out


def _clusters(request: web.Request, cfg: dict) -> list[str]:
    return pvev._guest_clusters(request, cfg)


def _pool_arg(request: web.Request) -> tuple[str, str]:
    cluster = request.match_info["cluster"]
    name = P.from_url(request.match_info["pool"])
    if not CLUSTER_RE.fullmatch(cluster) or name is None:
        raise web.HTTPNotFound(text="нет такого пула")
    return cluster, name


def _url(cluster: str, name: str, tail: str = "") -> str:
    return f"/pools/{cluster}/{urllib.parse.quote(P.to_url(name), safe='~')}{tail}"


def _rows(cfg: dict, cluster: str, st: dict, visible) -> list[dict]:
    seed = st["seed"]
    count: dict[str, int] = {}
    for g in st["guests"]:
        if g.get("pool"):
            count[str(g["pool"])] = count.get(str(g["pool"]), 0) + 1
    rows = []
    for name in sorted(st["total"], key=lambda n: [x.casefold() for x in n.split("/")]):
        if not visible(name):
            continue
        p = seed.get(name) or {}
        quota, used = p.get("quota") or {}, st["total"][name]
        res = []
        for k in P.KEYS:
            q = quota.get(k)
            pc = P.pct(used.get(k, 0), q)
            res.append({"key": k, "title": P.TITLE[k], "head": P.HEAD[k], "used": P.fmt(used.get(k, 0), k),
                        "quota": P.fmt(q, k) if q else None, "pct": pc,
                        "state": "crit" if pc is not None and pc > 100 else (
                            "warn" if pc is not None and pc >= p.get("alert_pct", 90) else "ok")})
        rows.append({"name": name, "leaf": name.rsplit("/", 1)[-1], "depth": name.count("/"), "cluster": cluster,
                     "url": _url(cluster, name), "managed": name in seed, "in_evi": name in st["evi"],
                     "title": p.get("title") or st["evi"].get(name, ""), "priority": P.priority_title(p),
                     "res": res, "own": count.get(name, 0),
                     "guests": sum(v for n, v in count.items() if P.below(name, n))})
    return rows


async def index(request: web.Request) -> web.Response:
    cfg = _model(request)
    inv = _inv(request)
    clusters = []
    for c in _clusters(request, cfg):
        entry: dict[str, Any] = {"name": c, "rows": [], "error": None, "can_allocate": None, "parents": []}
        try:
            st = await inv.cluster(cfg, c)
            entry["rows"] = _rows(cfg, c, st, lambda n, c=c: _may_view(request, c, n))
            entry["parents"] = _parents(request, c, list(st["seed"]))
            entry["errors"] = st["errors"]
        except PveApiError as exc:
            entry["error"] = str(exc)
        last = ((inv.last.get("clusters") or {}).get(c) or {})
        entry["can_allocate"] = last.get("can_allocate")
        if entry["rows"] or entry["parents"] or entry["error"]:
            clusters.append(entry)
    return render.page(request, "pools.html", title="Пулы ресурсов", active="pools", clusters=clusters,
                       multi=len(topology.cluster_names(cfg)) > 1, help=HELP, busy=data.busy(request))


async def pool_page(request: web.Request) -> web.Response:
    cfg = _model(request)
    cluster, name = _pool_arg(request)
    if cluster not in topology.cluster_names(cfg):
        raise web.HTTPNotFound(text="нет такого кластера")
    if not _may_view(request, cluster, name):
        access.require(request, "view", cluster, None, name)
    inv = _inv(request)
    try:
        st = await inv.cluster(cfg, cluster)
    except PveApiError as exc:
        raise web.HTTPServiceUnavailable(text=str(exc)) from None
    if name not in st["total"]:
        raise web.HTTPNotFound(text=f"в кластере {cluster} нет пула {name}")
    row = next(r for r in _rows(cfg, cluster, st, lambda n: n == name or P.below(name, n)) if r["name"] == name)
    subs = [r for r in _rows(cfg, cluster, st, lambda n: P.below(name, n) and n != name)]
    guests = []
    movable = []
    for g in st["guests"]:
        pool = str(g.get("pool") or "")
        if pool and P.below(name, pool):
            need = g.get("need") or {}
            guests.append({"vmid": g["vmid"], "name": g.get("name") or "", "type": g.get("type"),
                           "status": g.get("status"), "node": g.get("node"), "pool": pool,
                           "template": g.get("template"),
                           "need": {k: P.fmt(need.get(k, 0), k) for k in P.KEYS} if need else None})
        elif pvev._may(request, "vm.allocate", cfg, cluster, g.get("node"), pool or None):
            movable.append({"vmid": g["vmid"], "name": g.get("name") or "", "pool": pool})
    guests.sort(key=lambda x: (x["pool"], str(x["name"]).casefold(), int(x["vmid"])))
    movable.sort(key=lambda x: (str(x["name"]).casefold(), int(x["vmid"])))
    p = st["seed"].get(name) or {}
    may_move = pvev._may(request, "vm.allocate", cfg, cluster, None, name)
    return render.page(request, "pool.html", title=f"Пул {name}", active="pools", cluster=cluster, row=row,
                       pool=p, subs=subs, guests=guests, movable=movable if may_move else [], may_move=may_move,
                       may_manage=_may_manage(request, cluster, name), url=_url(cluster, name),
                       errors=st["errors"], reserved=[r for r in st["reserved"] if P.below(name, r["pool"])],
                       help=HELP, busy=data.busy(request), parent_url=_url(cluster, P.parent(name))
                       if P.parent(name) else None, multi=len(topology.cluster_names(cfg)) > 1)


# --- the form ---------------------------------------------------------------------------------------------------

def _values(p: dict | None) -> dict[str, Any]:
    p = p or {}
    pr = p.get("priority")
    return {"title": p.get("title") or "", "priority": pr if pr in P.PRIORITY or pr is None else "custom",
            "weight": pr if isinstance(pr, int) else "", "alert_pct": p.get("alert_pct", 90),
            **{f"q_{k}": (p.get("quota") or {}).get(k, "") for k in P.KEYS}}


def _parse(form: Any) -> tuple[dict, dict[str, str]]:
    """The pool's fields from the form (no name): (entry, errors by field)."""
    errors: dict[str, str] = {}
    entry: dict[str, Any] = {}
    title = str(form.get("title", "")).strip()
    if len(title) > MAX_TITLE or any(ord(ch) < 32 for ch in title):
        errors["title"] = f"до {MAX_TITLE} символов, без управляющих"
    if title:
        entry["title"] = title
    pr = str(form.get("priority", ""))
    if pr in P.PRIORITY:
        entry["priority"] = pr
    elif pr == "custom":
        w = str(form.get("weight", "")).strip()
        if not w.isdigit() or not 1 <= int(w) <= 10000:
            errors["weight"] = "вес процессора — целое от 1 до 10000"
        else:
            entry["priority"] = int(w)
    elif pr:
        errors["priority"] = "неизвестный приоритет"
    quota: dict[str, int] = {}
    for k in P.KEYS:
        raw = str(form.get(f"q_{k}", "")).strip()
        if not raw:
            continue
        if not raw.isdigit() or int(raw) < 1:
            errors[f"q_{k}"] = "целое больше нуля или пусто (без ограничения)"
        else:
            quota[k] = int(raw)
    if quota:
        entry["quota"] = quota
    a = str(form.get("alert_pct", "90")).strip() or "90"
    if not a.isdigit() or not 50 <= int(a) <= 100:
        errors["alert_pct"] = "порог оповещения — от 50 до 100 %"
    elif int(a) != 90:
        entry["alert_pct"] = int(a)
    return entry, errors


def _form(request: web.Request, cfg: dict, *, creating: bool, cluster: str, name: str | None,
          values: dict, errors: dict | None = None, parents: list | None = None, status: int = 200) -> web.Response:
    return render.page(request, "pool_form.html", title="Новый пул ресурсов" if creating else f"Пул {name}",
                       active="pools", creating=creating, cluster=cluster, name=name, values=values,
                       errors=errors or {}, parents=parents or [], clusters=_clusters(request, cfg),
                       titles=P.TITLE, keys=P.KEYS, help=HELP, status=status,
                       url=_url(cluster, name) if name else "/pools")


async def new_form(request: web.Request) -> web.Response:
    cfg = _model(request)
    names = _clusters(request, cfg)
    cluster = request.query.get("cluster") or ""
    options: list[tuple[str, str | None]] = []
    for c in names:
        if cluster and c != cluster:
            continue
        try:
            st = await _inv(request).cluster(cfg, c)
        except PveApiError:
            continue
        options += [(c, p) for p in _parents(request, c, list(st["seed"]))]
    if not options:
        raise web.HTTPForbidden(text="Недостаточно прав: «Пулы ресурсов» (pool.manage) ни на один кластер или пул.")
    values = dict(_values(None), parent=request.query.get("parent") or "", leaf="")
    return _form(request, cfg, creating=True, cluster=cluster or options[0][0], name=None, values=values,
                 parents=options)


def _busy(request: web.Request, back: str) -> None:
    b = data.busy(request)
    if b:
        render.flash(request, "err", f"Сейчас выполняется «{b['title']}». Пулы можно изменить после её завершения.")
        raise web.HTTPFound(back)


# --- changes through the integration API (1.31.0): the checks, the seed and EVI are ozek.manage.pools' ---------------

def _api_path(cluster: str, name: str) -> str:
    return f"/pools/{cluster}/{urllib.parse.quote(P.to_url(name), safe='~')}"


async def _api(request: web.Request, method: str, path: str, body: dict | None = None, *, form: Any = None,
               params: dict | None = None, pages: bool = True) -> tuple[int, dict]:
    """A change through the API with the person's token → (status, its answer). A refusal is :class:`_Fail` with the
    API's words (the form is drawn again or the way back flashes it); 403 and 404 — the console's pages (``pages``),
    as before the API."""
    from .. import apiclient
    idem = str((form or {}).get("idem") or "")[:255] or None
    try:
        status, got, note = await apiclient.change(request, method, path, body, params=params, idem=idem)
    except apiclient.ApiProblem as p:
        if pages and p.status == 403:
            raise web.HTTPForbidden(text=p.detail) from None
        if pages and p.status == 404:
            raise web.HTTPNotFound(text=p.detail) from None
        fail = _Fail(pvev.REUSED_FORM if p.code == "idempotency-key-reused" else p.detail)
        fail.code = p.code
        raise fail from None
    if note:
        render.flash(request, "warn", note)
    return status, got


def _done(request: web.Request, got: dict) -> None:
    """The API's answer on the next page: its message, and its notes as warnings (EVI not taking the pool yet…)."""
    if got.get("message"):
        render.flash(request, "ok", str(got["message"]))
    for note in got.get("notes") or []:
        render.flash(request, "warn", str(note))


async def create(request: web.Request) -> web.Response:
    cfg = _model(request)
    _busy(request, "/pools")
    form = await request.post()
    cluster = str(form.get("cluster", ""))
    parent = str(form.get("parent", "")).strip() or None
    choice = str(form.get("parent_choice", ""))
    if "|" in choice:                       # the form's «Где создать»: «<кластер>|<пул выше>»
        cluster, _sep, par = choice.partition("|")
        parent = par.strip() or None
    leaf = str(form.get("leaf", "")).strip()
    entry, errors = _parse(form)
    if cluster not in _clusters(request, cfg):      # a cluster the session does not see: as unknown (review 1.14.0)
        errors["cluster"] = "неизвестный кластер"
    if not LEAF_RE.fullmatch(leaf):
        errors["leaf"] = "латиница, цифры, «.», «_», «-», с буквы или цифры, до 32 символов"
    name = f"{parent}/{leaf}" if parent else leaf
    if parent and (P.from_url(parent) is None or parent.count("/") >= 2):
        errors["parent"] = "пул выше — до двух уровней"
    if not errors:
        _require_manage(request, cluster, name)
    values = dict(_values(entry), parent=parent or "", leaf=leaf, **{k: form.get(k, "") for k in (
        "weight", "alert_pct", *(f"q_{k}" for k in P.KEYS))})
    if errors:
        render.flash(request, "err", "Исправьте поля формы.")
        return _form(request, cfg, creating=True, cluster=cluster, name=None, values=values, errors=errors,
                     parents=[(cluster, parent)], status=422)
    try:
        _status, got = await _api(request, "PUT", _api_path(cluster, name), {**entry, "existing": False}, form=form)
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        return _form(request, cfg, creating=True, cluster=cluster, name=None, values=values,
                     errors={"leaf": "имя занято"} if exc.code == "exists" else None, parents=[(cluster, parent)],
                     status=422)
    _done(request, got)
    raise web.HTTPFound(_url(cluster, name))


async def edit_form(request: web.Request) -> web.Response:
    cfg = _model(request)
    cluster, name = _pool_arg(request)
    _require_manage(request, cluster, name)
    p = P.of_cluster(cfg, cluster).get(name)
    if p is None:
        raise web.HTTPNotFound(text="пул не под управлением консоли")
    return _form(request, cfg, creating=False, cluster=cluster, name=name, values=_values(p))


async def edit(request: web.Request) -> web.Response:
    cfg = _model(request)
    cluster, name = _pool_arg(request)
    _require_manage(request, cluster, name)
    _busy(request, _url(cluster, name))
    form = await request.post()
    if name not in P.of_cluster(cfg, cluster):
        raise web.HTTPNotFound(text="пул не под управлением консоли")
    entry, errors = _parse(form)
    values = dict(_values(entry), **{k: form.get(k, "") for k in ("weight", "alert_pct",
                                                                  *(f"q_{k}" for k in P.KEYS))})
    if errors:
        render.flash(request, "err", "Исправьте поля формы.")
        return _form(request, cfg, creating=False, cluster=cluster, name=name, values=values, errors=errors,
                     status=422)
    try:
        _status, got = await _api(request, "PUT", _api_path(cluster, name), {**entry, "existing": True}, form=form)
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        return _form(request, cfg, creating=False, cluster=cluster, name=name, values=values, status=422)
    _done(request, got)
    raise web.HTTPFound(_url(cluster, name))


async def delete(request: web.Request) -> web.Response:
    cluster, name = _pool_arg(request)
    _require_manage(request, cluster, name)
    back = _url(cluster, name)
    _busy(request, back)
    form = await request.post()
    try:
        _status, got = await _api(request, "DELETE", _api_path(cluster, name), form=form,
                                  params={"confirm": str(form.get("confirm", "")).strip()})
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound(back) from None
    _done(request, got)
    raise web.HTTPFound("/pools")


async def adopt(request: web.Request) -> web.Response:
    """A pool made in EVI by hand → the seed (no quota): the console manages it from now on."""
    cluster, name = _pool_arg(request)
    _require_manage(request, cluster, name)
    back = _url(cluster, name)
    _busy(request, back)
    form = await request.post()
    try:            # a refusal of rights here is about the pools above it: said on the page, not as a page of its own
        _status, got = await _api(request, "POST", _api_path(cluster, name) + "/adopt", {}, form=form, pages=False)
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound(back) from None
    _done(request, got)
    raise web.HTTPFound(back)


# --- moving guests ----------------------------------------------------------------------------------------------

async def move_guests(request: web.Request, cfg: dict, cluster: str, target: str | None, vmids: list[str],
                      back: str, form: Any = None) -> tuple[list[str], list[str]]:
    """Move guests into ``target`` (None — out of their pools) through the API with the person's token: the rights on
    each guest and at the target, the quota of the target and the pools above it — the core's. Returns (moved,
    refused) — Russian lines; nothing moved and something refused — :class:`_Fail` with them."""
    seg = urllib.parse.quote(P.to_url(target), safe="~") if target is not None else "-"
    _status, got = await _api(request, "POST", f"/pools/{cluster}/{seg}/members",
                              {"vmids": [int(v) for v in vmids if str(v).isdigit()]}, form=form)
    for note in got.get("notes") or []:
        render.flash(request, "warn", str(note))
    return [str(x) for x in got.get("moved") or []], [str(x) for x in got.get("refused") or []]


async def move(request: web.Request) -> web.Response:
    """«Переместить сюда» on a pool's page."""
    cfg = _model(request)
    cluster, name = _pool_arg(request)
    back = _url(cluster, name)
    form = await request.post()
    vmids = [v for v in form.getall("vmid", []) if VMID_RE.fullmatch(str(v))]
    if not vmids:
        render.flash(request, "err", "Выберите гостей.")
        raise web.HTTPFound(back)
    try:
        moved, refused = await move_guests(request, cfg, cluster, name, list(dict.fromkeys(vmids)), back, form)
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound(back) from None
    _report(request, moved, refused, f"в пул «{name}»")
    raise web.HTTPFound(back)


def _report(request: web.Request, moved: list[str], refused: list[str], where: str) -> None:
    if moved:
        names, more = ", ".join(moved[:20]), len(moved) - 20
        render.flash(request, "ok", f"Перемещено {where}: {names} и ещё {more}" if more > 0
                     else f"Перемещено {where}: {names}")
    if refused:
        why, more = "; ".join(refused[:10]), len(refused) - 10      # messages of ours: said in their turn
        render.flash(request, "err", f"Не перемещено: {why}; и ещё {more}" if more > 0 else f"Не перемещено: {why}")
    if not moved and not refused:
        render.flash(request, "ok", "Без изменений: гости уже там.")


async def guest_pool(request: web.Request) -> web.Response:
    """A guest's page: «Пул» → «Переместить» (or out of its pool)."""
    cfg = _model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    g = await guestdata.guest_of(request, cluster, vmid)        # 1.38.0: the API's guest
    back = pvev._back(cluster, vmid)
    pvev._require(request, "vm.allocate", cfg, cluster, g["node"], g.get("pool"))
    raw = str(form.get("pool", "")).strip()
    target = P.from_url(raw) if raw else None
    if raw and target is None:
        render.flash(request, "err", "Недопустимое имя пула.")
        raise web.HTTPFound(back)
    try:
        moved, refused = await move_guests(request, cfg, cluster, target, [vmid], back, form)
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound(back) from None
    _report(request, moved, refused, f"в пул «{target}»" if target else "из пула")
    raise web.HTTPFound(back)


def routes() -> list:
    access.register("R", "view", "/pools", "/pools/new", "/pools/{cluster}/{pool}")
    access.register("R", "pool.manage", "/pools/{cluster}/{pool}/edit")
    access.register("W", "pool.manage", "/pools/new", "/pools/{cluster}/{pool}/edit", "/pools/{cluster}/{pool}/delete",
                    "/pools/{cluster}/{pool}/adopt")
    access.register("W", "vm.allocate", "/pools/{cluster}/{pool}/move", "/guests/{cluster}/{vmid}/pool")
    access.SITE_CHECKED.add("/guests/{cluster}/{vmid}/pool")
    access.POOL_CHECKED.update({"/pools/{cluster}/{pool}", "/pools/{cluster}/{pool}/edit",
                                "/pools/{cluster}/{pool}/delete", "/pools/{cluster}/{pool}/adopt",
                                "/pools/{cluster}/{pool}/move"})
    return [
        web.get("/pools", index),
        web.get("/pools/new", new_form),
        web.post("/pools/new", create),
        web.get(r"/pools/{cluster}/{pool:[A-Za-z0-9._~-]{1,100}}", pool_page),
        web.get(r"/pools/{cluster}/{pool:[A-Za-z0-9._~-]{1,100}}/edit", edit_form),
        web.post(r"/pools/{cluster}/{pool:[A-Za-z0-9._~-]{1,100}}/edit", edit),
        web.post(r"/pools/{cluster}/{pool:[A-Za-z0-9._~-]{1,100}}/delete", delete),
        web.post(r"/pools/{cluster}/{pool:[A-Za-z0-9._~-]{1,100}}/adopt", adopt),
        web.post(r"/pools/{cluster}/{pool:[A-Za-z0-9._~-]{1,100}}/move", move),
        web.post("/guests/{cluster}/{vmid}/pool", guest_pool),
    ]
