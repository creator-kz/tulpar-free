# SPDX-License-Identifier: BUSL-1.1
"""Папки и метки (docs/STAGE14.md §4): the folder tree of guests and templates (the seed; a guest's folder is its tag
``tulpar-folder-<id>``), the tags in use with their colours (the seed → ``tag-style`` of every cluster), renaming and
deleting a tag on every guest; changes of many guests at once from the list of guests (tags, folder, pool)."""
from __future__ import annotations

import re
import urllib.parse
from typing import Any

from aiohttp import web

from ... import topology
from ...inventory import folders as F
from ...inventory import pools as P
from ...inventory import tags as T
from .. import access, data, guestdata, render
from . import pools as poolv
from . import pve as pvev

SEL_RE = re.compile(r"^([a-z][a-z0-9-]{0,14})/([1-9][0-9]{2,8})$")
FID_RE = re.compile(r"^[1-9][0-9]{0,5}$")
MAX_BULK = 500
HELP = (
    "Папки упорядочивают ВМ и шаблоны всех кластеров в одно дерево: «Виртуальные машины» показывают его слева. "
    "Папка гостя — его служебная метка tulpar-folder-<номер> в EVI: клон и восстановленная копия остаются в папке, "
    "удалённый гость из неё уходит. Роль, назначенная на папку (область /folder/<номер>), действует на её гостей и "
    "гостей вложенных папок, роль на метку (/tag/<метка>) — на гостей с этой меткой; дерево общее, каждый видит папки "
    "со своими гостями. Создают, переименовывают и удаляют папки владельцы права «Папки и цвета меток» на всю "
    "платформу; положить гостя в папку может тот, у кого есть право «Конфигурация ВМ» на этого гостя.\n"
    "Метки — метки EVI. Цвет метки задаётся здесь и уходит в настройку tag-style каждого кластера, поэтому EVI "
    "показывает те же цвета. «Переименовать» и «Удалить» меняют метку у всех гостей, которых вы можете менять; "
    "остальные названы в результате. Отметить многих гостей сразу — галочками в «Виртуальные машины»."
)


class _Fail(Exception):
    pass


def _grants(request: web.Request):
    return request.get("grants")


def _root(request: web.Request, priv: str) -> bool:
    g = _grants(request)
    return g is None or g.allowed(priv, ())


async def _all_guests(request: web.Request, cfg: dict, priv: str = "view") -> tuple[list[dict], dict[str, str]]:
    """The guests of every cluster the session sees (with their cluster), errors by cluster — the API's lists with the
    person's rights (1.39.0)."""
    names = pvev._guest_clusters(request, cfg, priv)
    try:
        got, warnings = await guestdata.evi_rows(request, "vm")
    except web.HTTPException as exc:
        return [], {c: exc.text or exc.reason for c in names}
    out: list[dict] = []
    errors = {c: next(w for w in warnings if f"«{c}»" in w) for c in names if any(f"«{c}»" in w for w in warnings)}
    for g in got:
        c = g.get("cluster")
        if c not in names or g.get("vmid") is None:
            continue
        if pvev._may(request, priv, cfg, c, g.get("node"), g.get("pool")):
            tags = F.split_tags(g.get("tags"))
            out.append(dict(g, cluster=c, tag_list=tags, folder=F.folder_of(tags)))
    return out, errors


async def page(request: web.Request) -> web.Response:
    cfg = pvev._model(request)
    tab = "tags" if request.query.get("tab") == "tags" else "folders"
    guests, errors = await _all_guests(request, cfg)
    folders = cfg.get("folders") or []
    manage = _root(request, "inventory.manage")
    count: dict[int, int] = {}
    for g in guests:
        if g["folder"] is not None:
            count[g["folder"]] = count.get(g["folder"], 0) + 1
    rows = []
    for f in F.tree(folders):
        sub = F.subtree(folders, f["id"])
        n = sum(count.get(i, 0) for i in sub)
        if manage or n:
            rows.append(dict(f, own=count.get(f["id"], 0), total=n, empty=n == 0 and len(sub) == 1,
                             leaf_ok=f["depth"] + 1 < F.MAX_DEPTH))
    unknown = sorted({g["folder"] for g in guests if g["folder"] is not None} - {int(f["id"]) for f in folders})
    tags: dict[str, dict[str, int]] = {}
    for g in guests:
        for t in F.shown(g["tag_list"]):
            tags.setdefault(t, {})
            tags[t][g["cluster"]] = tags[t].get(g["cluster"], 0) + 1
    colors = T.colors_of(cfg)
    tag_rows = [{"tag": t, "color": colors.get(t), "fg": T.text_color(colors[t]) if colors.get(t) else None,
                 "clusters": by, "total": sum(by.values()), "seed": t in (cfg.get("tag_colors") or {})}
                for t, by in sorted(tags.items())]
    for t, c in sorted((cfg.get("tag_colors") or {}).items()):
        if t not in tags and manage:
            tag_rows.append({"tag": t, "color": c, "fg": T.text_color(c), "clusters": {}, "total": 0, "seed": True})
    return render.page(request, "inventory.html", title="Папки и метки", active="inventory", tab=tab, rows=rows,
                       folders=F.tree(folders), unknown=unknown, tag_rows=tag_rows, errors=errors, manage=manage,
                       can_tag=pvev._grants(request) is None or pvev._grants(request).anywhere("vm.config"),
                       palette=T.PALETTE, help=HELP, busy=data.busy(request), max_depth=F.MAX_DEPTH,
                       multi=len(topology.cluster_names(cfg)) > 1)


# --- folders (the seed) -----------------------------------------------------------------------------------------

async def _api(request: web.Request, method: str, path: str, body: dict | None = None, *, form: Any = None) -> dict:
    """A change through the integration API with the person's token (1.31.0: the checks, the seed and EVI are
    ``ozek.manage.folders``') → its answer; a refusal — :class:`_Fail` with the API's words."""
    try:
        _status, got = await poolv._api(request, method, path, body, form=form, pages=False)
    except poolv._Fail as exc:
        raise _Fail(str(exc)) from None
    return got


def _done(request: web.Request, got: dict) -> None:
    if got.get("message"):
        render.flash(request, "ok", str(got["message"]))
    for note in got.get("notes") or []:
        render.flash(request, "warn", str(note))


def _changed(got: dict) -> tuple[int, list[str]]:
    """(how many guests a change of tags changed, its refusals) — the console's report of them."""
    return len(got.get("changed") or []), [str(x) for x in got.get("refused") or []]


def _tag_path(tag: str, tail: str = "") -> str:
    return f"/tags/{urllib.parse.quote(tag, safe='')}{tail}"


async def folder_op(request: web.Request) -> web.Response:
    """Create, rename, move, delete a folder (``inventory.manage`` at «/»)."""
    cfg = pvev._model(request)
    access.require_root(request, "inventory.manage")
    form = await request.post()
    op = str(form.get("op", ""))
    folders = F.by_id(cfg.get("folders") or [])
    parent = str(form.get("parent", "")).strip()
    try:
        if op == "create":
            got = await _api(request, "POST", "/folders", {"name": str(form.get("name", "")),
                                                           "parent": int(parent) if parent.isdigit() else None},
                             form=form)
        else:
            raw = str(form.get("id", ""))
            if not FID_RE.fullmatch(raw) or int(raw) not in folders:
                raise _Fail("нет такой папки")
            f = folders[int(raw)]
            if op == "rename":
                body = {"name": str(form.get("name", "")), "parent": f.get("parent")}
            elif op == "move":
                if parent and not FID_RE.fullmatch(parent):
                    raise _Fail("нет такой папки")
                body = {"name": f["name"], "parent": int(parent) if parent else None}
            elif op != "delete":
                raise _Fail("неизвестное действие")
            got = await _api(request, "DELETE", f"/folders/{raw}", form=form) if op == "delete" else \
                await _api(request, "PUT", f"/folders/{raw}", body, form=form)
        _done(request, got)
    except _Fail as exc:
        render.flash(request, "err", str(exc)[:1].upper() + str(exc)[1:])
    raise web.HTTPFound("/inventory")


# --- tags -------------------------------------------------------------------------------------------------------

async def tag_color(request: web.Request) -> web.Response:
    pvev._model(request)
    access.require_root(request, "inventory.manage")
    form = await request.post()
    tag = str(form.get("tag", "")).strip()
    try:
        if not T.TAG_RE.fullmatch(tag) or T.reserved(tag):
            raise _Fail("недопустимая метка")
        _done(request, await _api(request, "PUT", _tag_path(tag), {"color": str(form.get("color", "")).strip()},
                                  form=form))
    except _Fail as exc:
        render.flash(request, "err", str(exc)[:1].upper() + str(exc)[1:])
    raise web.HTTPFound("/inventory?tab=tags")


def _report(request: web.Request, done: int, refused: list[str], what: str) -> None:
    if done or not refused:
        render.flash(request, "ok", f"{what}: изменено гостей — {done}.")
    if refused:
        why = "; ".join(refused[:10])          # messages of ours: said in their turn
        more = len(refused) - 10
        render.flash(request, "err", f"Не изменено: {why}; и ещё {more}" if more > 0 else f"Не изменено: {why}")


async def tag_op(request: web.Request) -> web.Response:
    """Rename or delete a tag on every guest the session may change."""
    pvev._model(request)
    form = await request.post()
    op, tag = str(form.get("op", "")), str(form.get("tag", "")).strip()
    try:
        if not T.ANY_RE.fullmatch(tag) or T.reserved(tag):     # a tag set elsewhere may have capitals
            raise _Fail("недопустимая метка")
        if op == "rename":
            new = str(form.get("new", "")).strip().lower()
            got = await _api(request, "POST", _tag_path(tag, "/rename"), {"to": new}, form=form)
            _report(request, *_changed(got), f"Метка «{tag}» → «{new}»")
        elif op == "delete":
            got = await _api(request, "POST", _tag_path(tag, "/remove"), {}, form=form)
            _report(request, *_changed(got), f"Метка «{tag}» снята")
        else:
            raise _Fail("неизвестное действие")
    except _Fail as exc:
        render.flash(request, "err", str(exc)[:1].upper() + str(exc)[1:])
    raise web.HTTPFound("/inventory?tab=tags")


# --- many guests at once (the list of guests) and the folder of one guest ----------------------------------------

async def bulk(request: web.Request) -> web.Response:
    cfg = pvev._model(request)
    form = await request.post()
    from ..app import safe_local_path
    back = safe_local_path(str(form.get("back") or "/guests"))
    back = back if back.startswith("/guests") else "/guests"
    sel: dict[str, list[str]] = {}
    for raw in form.getall("sel", [])[:MAX_BULK]:
        m = SEL_RE.fullmatch(str(raw))
        if m and m[1] in topology.cluster_names(cfg):
            sel.setdefault(m[1], []).append(m[2])
    action = str(form.get("action", ""))
    if not sel:
        render.flash(request, "err", "Отметьте гостей в списке.")
        raise web.HTTPFound(back)
    try:
        if action in ("tag_add", "tag_remove"):
            tag = str(form.get("tag", "")).strip().lower()
            if not T.TAG_RE.fullmatch(tag) or T.reserved(tag):
                raise _Fail("метка: строчные латинские буквы, цифры, «_», «.», «+», «-», до 64 символов")
            guests = [f"{c}/{v}" for c, vs in sel.items() for v in dict.fromkeys(vs)]
            if action == "tag_add":
                got = await _api(request, "POST", _tag_path(tag, "/add"), {"guests": guests}, form=form)
                _report(request, *_changed(got), f"Метка «{tag}» добавлена")
            else:
                got = await _api(request, "POST", _tag_path(tag, "/remove"), {"guests": guests}, form=form)
                _report(request, *_changed(got), f"Метка «{tag}» снята")
        elif action == "folder":
            fid = _folder_arg(cfg, form)
            guests = [f"{c}/{v}" for c, vs in sel.items() for v in dict.fromkeys(vs)]
            got = await _api(request, "POST", f"/folders/{fid or '-'}/members", {"guests": guests}, form=form)
            _report(request, *_changed(got), f"В папку «{F.path_of(cfg.get('folders') or [], fid)}»" if fid
                    else "Из папок")
        elif action == "pool":
            raw = str(form.get("pool", "")).strip()       # «<кластер>/<пул>» or «<кластер>/» — out of pools
            cluster, _sep, name = raw.partition("/")
            if cluster not in sel:
                raise _Fail("пул другого кластера: гости переносятся только в пул своего кластера")
            target = P.from_url(name) if name else None
            if name and target is None:
                raise _Fail("недопустимое имя пула")
            moved, refused = await poolv.move_guests(request, cfg, cluster, target, sel[cluster], back, form)
            others = sum(len(v) for c, v in sel.items() if c != cluster)
            if others:
                refused.append(f"гостей других кластеров ({others}) — пул только своего кластера")
            poolv._report(request, moved, refused, f"в пул «{target}»" if target else "из пулов")
        else:
            raise _Fail("выберите действие")
    except (_Fail, poolv._Fail) as exc:
        render.flash(request, "err", str(exc)[:1].upper() + str(exc)[1:])
    raise web.HTTPFound(back)


def _folder_arg(cfg: dict, form: Any) -> int | None:
    raw = str(form.get("folder", "")).strip()
    if not raw:
        return None
    if not FID_RE.fullmatch(raw) or int(raw) not in F.by_id(cfg.get("folders") or []):
        raise _Fail("нет такой папки")
    return int(raw)


async def guest_folder(request: web.Request) -> web.Response:
    cfg = pvev._model(request)
    cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]
    form = await request.post()
    g = await guestdata.guest_of(request, cluster, vmid)        # 1.38.0: the API's guest
    back = pvev._back(cluster, vmid)
    pvev._require(request, "vm.config", cfg, cluster, g["node"], g.get("pool"))
    try:
        fid = _folder_arg(cfg, form)
        got = await _api(request, "POST", f"/folders/{fid or '-'}/members", {"guests": [f"{cluster}/{vmid}"]},
                         form=form)
        done, refused = _changed(got)
        if refused:
            raise _Fail("; ".join(refused))
        render.flash(request, "ok", (f"В папке «{F.path_of(cfg.get('folders') or [], fid)}»" if fid else "Вне папок")
                     + ("" if done else " (уже там)") + ".")
    except _Fail as exc:
        render.flash(request, "err", str(exc))
    raise web.HTTPFound(back)


def routes() -> list:
    access.register("R", "view", "/inventory")
    access.register("W", "inventory.manage", "/inventory/folders", "/inventory/tags/color")
    access.register("W", "vm.config", "/inventory/tags", "/guests/bulk", "/guests/{cluster}/{vmid}/folder")
    access.SITE_CHECKED.add("/guests/{cluster}/{vmid}/folder")
    return [
        web.get("/inventory", page),
        web.post("/inventory/folders", folder_op),
        web.post("/inventory/tags/color", tag_color),
        web.post("/inventory/tags", tag_op),
        web.post("/guests/bulk", bulk),
        web.post("/guests/{cluster}/{vmid}/folder", guest_folder),
    ]
