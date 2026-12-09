# SPDX-License-Identifier: BUSL-1.1
"""Папки и метки (1.31.0, IaC; docs/STAGE14.md §4): the console's section of folders and tags as a core without HTTP.
The folder tree is in the seed (through the lifecycle, with its .bak copy and audit); a guest's folder is its tag
``tulpar-folder-<id>`` in EVI. The colours of tags are in the seed (the inventory service writes them into each
cluster's ``tag-style``); a tag is added to guests, taken off them, renamed on every guest the caller may change —
each guest under its configuration's digest, with ``vm.config.options`` on it. The console's checks and words."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from tulpar.jobs import JobManager
from tulpar.lifecycle import Lifecycle, LifecycleError

from .. import topology
from ..guests.core import Caller, Env, Outcome, Refused, Run, busy, changed, conflict, invalid, not_found, unavailable
from ..inventory import folders as F
from ..inventory import tags as T
from ..pve import PveApiError
from ..security import rbac

READ = "inventory.read"
FOLDER, TAG = rbac.PLATFORM_OPS["inventory.folder"], rbac.PLATFORM_OPS["inventory.tag"]
GUEST = rbac.GUEST_OPS["config.options"]
MAX_GUESTS = 500


# --- the seed --------------------------------------------------------------------------------------------------------

def _not_busy(env: Env) -> None:
    running = JobManager(env.app["tk"].state_dir).busy()    # of either process: the console's or the API service's
    if running:
        raise busy(running, lambda title: f"сейчас выполняется «{title}» — изменить можно после её завершения")


def _write(env: Env, run: Run, mutate, *, action: str, detail: str) -> None:
    """The seed's change through the lifecycle; a dry run checks it on a copy and plans it."""
    if run.dry:
        from .sdn import seed_check
        seed_check(env, mutate)
        run.plan.append({"method": "SEED", "path": action.split(".")[0] + "s", "params": {"action": action}})
        return
    tk = env.app["tk"]
    try:
        Lifecycle(tk.seed_path, state_dir=tk.state_dir).update_seed(mutate, user=run.caller.name, action=action,
                                                                     component="inventory", detail=detail)
    except LifecycleError as exc:
        details = [str(d) for d in exc.details] if isinstance(exc.details, list) else []
        raise invalid(str(exc) + (": " + "; ".join(details) if details else "")) from None


def _folders(env: Env) -> list[dict]:
    return list(env.model().get("folders") or [])


# --- folders ---------------------------------------------------------------------------------------------------------

def _row(folders: list[dict], f: dict) -> dict[str, Any]:
    fid = int(f["id"])
    return {"id": fid, "name": str(f["name"]), "parent": f.get("parent"), "path": F.path_of(folders, fid)}


def etag(f: dict) -> str:
    """A folder's digest as the API gives it (its ETag): its entry of the seed."""
    doc = {"id": int(f["id"]), "name": str(f["name"]), "parent": f.get("parent")}
    raw = json.dumps(doc, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha1(raw, usedforsecurity=False).hexdigest()     # an ETag, not a secret


def listing(env: Env, caller: Caller) -> list[dict]:
    """The folder tree, depth first and siblings by name — one tree for everyone (a folder grants nothing)."""
    folders = _folders(env)
    return [_row(folders, f) for f in F.tree(folders)]


def _folder(folders: list[dict], fid: Any) -> dict:
    f = F.by_id(folders).get(int(fid)) if str(fid).isdigit() else None
    if f is None:
        raise not_found("нет такой папки")
    return f


def one(env: Env, caller: Caller, fid: int) -> dict[str, Any]:
    folders = _folders(env)
    f = _folder(folders, fid)
    kids = sorted(int(x["id"]) for x in folders if x.get("parent") == int(fid))
    return {**_row(folders, f), "children": kids, "digest": etag(f)}


def _name(body: dict) -> str:
    name = str(body.get("name") or "").strip()
    if not name or len(name) > F.NAME_MAX or any(ord(ch) < 32 for ch in name) or "/" in name:
        raise invalid(f"имя папки: от 1 до {F.NAME_MAX} символов, без «/» и управляющих")
    return name


def _parent(body: dict, folders: list[dict]) -> int | None:
    raw = body.get("parent")
    if raw in (None, ""):
        return None
    if isinstance(raw, bool) or not str(raw).isdigit() or int(raw) not in F.by_id(folders):
        raise invalid("нет такой папки")
    return int(raw)


async def create(env: Env, caller: Caller, run: Run, body: dict) -> Outcome:
    """A new folder (at the top, or below ``parent``; at most :data:`F.MAX_DEPTH` levels)."""
    folders = _folders(env)
    name, parent = _name(body), _parent(body, folders)
    if F.depth_of(folders, parent) + 1 > F.MAX_DEPTH:
        raise invalid(f"вложенность папок — не больше {F.MAX_DEPTH} уровней")
    _not_busy(env)
    fid = F.next_id(folders)

    def mutate(seed: dict) -> None:
        seed.setdefault("folders", []).append({"id": fid, "name": name, **({"parent": parent} if parent else {})})
    _write(env, run, mutate, action="folder.create", detail=f"папка «{name}»")
    path = F.path_of([*folders, {"id": fid, "name": name, "parent": parent}], fid)
    return Outcome(message=f"Папка «{path}» создана.", obj=f"folder:{fid}",
                   data={"id": fid, "location": f"/api/v1/folders/{fid}"})


async def put(env: Env, caller: Caller, run: Run, fid: int, body: dict, *, digest: str | None = None) -> Outcome:
    """A folder renamed and/or moved (``parent`` — None: to the top) — not into itself or a folder below it, at most
    :data:`F.MAX_DEPTH` levels with what is below it. ``digest`` — the ETag read: another — 412."""
    folders = _folders(env)
    f = _folder(folders, fid)
    fid = int(f["id"])
    if digest not in (None, "*") and digest != etag(f):
        raise changed()
    name, parent = _name(body), _parent(body, folders)
    old = F.path_of(folders, fid)
    obj = f"folder:{fid}"
    if name == f["name"] and parent == f.get("parent"):
        return Outcome(message=f"Папка «{old}» не изменилась.", obj=obj)
    if parent != f.get("parent"):
        if parent is not None and parent in F.subtree(folders, fid):
            raise invalid("папку нельзя перенести в неё саму или в её вложенную папку")
        height = max(F.depth_of(folders, i) for i in F.subtree(folders, fid)) - F.depth_of(folders, fid) + 1
        if F.depth_of(folders, parent) + height > F.MAX_DEPTH:
            raise invalid(f"вложенность папок — не больше {F.MAX_DEPTH} уровней")
    _not_busy(env)

    def mutate(seed: dict) -> None:
        for e in seed.get("folders") or []:
            if int(e.get("id", 0)) == fid:
                e["name"] = name
                if parent is None:
                    e.pop("parent", None)
                else:
                    e["parent"] = parent
    if parent != f.get("parent"):
        _write(env, run, mutate, action="folder.move",
               detail=f"папка «{old}» → в «{F.path_of(folders, parent) or 'верхний уровень'}»")
        if name == f["name"]:
            return Outcome(message=f"Папка «{old}» перенесена.", obj=obj)
        return Outcome(message=f"Папка «{old}» перенесена и переименована в «{name}».", obj=obj)
    _write(env, run, mutate, action="folder.rename", detail=f"папка «{old}» → «{name}»")
    return Outcome(message=f"Папка «{old}» переименована в «{name}».", obj=obj)


async def _clusters_guests(env: Env, cfg: dict) -> tuple[dict[str, list[dict]], dict[str, str]]:
    """The guests of every cluster as EVI lists them now, and the clusters that did not answer."""
    out: dict[str, list[dict]] = {}
    errors: dict[str, str] = {}
    for c in topology.cluster_names(cfg):
        try:
            out[c] = [g for g in await env.resources(c, env.client(c), fresh=True) or [] if g.get("vmid") is not None]
        except PveApiError as exc:
            errors[c] = str(exc)
    return out, errors


async def delete(env: Env, caller: Caller, run: Run, fid: int, *, digest: str | None = None) -> Outcome:
    """An empty folder deleted: no folders below it, no guests in it — those the caller does not see too (every cluster
    answers, or it cannot be told empty)."""
    folders = _folders(env)
    f = _folder(folders, fid)
    fid = int(f["id"])
    if digest not in (None, "*") and digest != etag(f):
        raise changed()
    old = F.path_of(folders, fid)
    if any(int(x.get("parent") or 0) == fid for x in folders):
        raise conflict(f"в папке «{old}» есть вложенные папки — сначала удалите или перенесите их")
    guests, errors = await _clusters_guests(env, env.model())
    if errors:
        raise unavailable("не все кластеры ответили (" + "; ".join(f"{c}: {e}" for c, e in errors.items())
                          + ") — нельзя убедиться, что папка пуста")
    inside = sum(1 for gs in guests.values() for g in gs if F.folder_of(F.split_tags(g.get("tags"))) == fid)
    if inside:
        raise conflict(f"в папке «{old}» есть гости ({inside}) — сначала перенесите их")
    _not_busy(env)

    def mutate(seed: dict) -> None:
        seed["folders"] = [e for e in seed.get("folders") or [] if int(e.get("id", 0)) != fid]
    _write(env, run, mutate, action="folder.delete", detail=f"папка «{old}»")
    return Outcome(message=f"Папка «{old}» удалена.", obj=f"folder:{fid}")


# --- the tags of guests ----------------------------------------------------------------------------------------------

def _scopes(cfg: dict, cluster: str, g: dict) -> tuple[str, ...]:
    """A guest's scopes as the API's reads have them: its cluster, its node's site, its pool, its node, itself, its
    folder and those above it, its tags."""
    site = (topology.node_map(cfg).get(str(g.get("node") or "")) or {}).get("site")
    tags = F.split_tags(g.get("tags"))
    return rbac.scopes_of(cluster, site, g.get("pool") or None, node=g.get("node"), vmid=g.get("vmid"),
                          folders=F.chain(F.folder_of(tags), F.by_id(cfg.get("folders") or [])), tags=F.shown(tags))


def _sees(caller: Caller, cfg: dict, cluster: str, g: dict) -> bool:
    return caller.grants.allowed("container.read" if g.get("type") == "lxc" else "vm.read", _scopes(cfg, cluster, g))


def _gname(g: dict, vmid: Any) -> str:
    """The guest as people know it: its name (a nameless guest — «ВМ 101»)."""
    return str(g.get("name") or "") or f"{'контейнер' if g.get('type') == 'lxc' else 'ВМ'} {vmid}"


async def _selected(env: Env, caller: Caller, cfg: dict, guests: list[str]) -> tuple[list[tuple[str, dict]],
                                                                                        list[str]]:
    """(the guests named «<кластер>/<номер>», refusals of those not there): a guest the caller does not see is «not
    there» like one that does not exist — its name is not told (review 1.14.0)."""
    sel: dict[str, list[str]] = {}
    absent: list[str] = []
    for raw in list(dict.fromkeys(str(x) for x in guests))[:MAX_GUESTS]:
        c, _sep, v = raw.partition("/")
        if c in topology.cluster_names(cfg) and v.isdigit():
            sel.setdefault(c, []).append(v)
        else:
            absent.append(f"ВМ {v or raw}: нет в кластере {c}")
    out: list[tuple[str, dict]] = []
    for c, vmids in sel.items():
        try:
            res = await env.resources(c, env.client(c), fresh=True)
        except PveApiError as exc:
            raise unavailable(f"кластер {c}: {exc}") from None
        by = {str(g.get("vmid")): g for g in res or []}
        for v in vmids:
            g = by.get(v)
            if g is None or not _sees(caller, cfg, c, g):
                absent.append(f"ВМ {v}: нет в кластере {c}")
            else:
                out.append((c, g))
    return out, absent


async def _retag(env: Env, caller: Caller, run: Run, cfg: dict, items: list[tuple[str, dict]],
                 change) -> tuple[list[str], list[str]]:
    """``change(tags) → tags`` on each (cluster, guest): ``vm.config.options`` on the guest, its configuration read (its
    digest sent with the change). Returns (the guests changed, refusals)."""
    done: list[str] = []
    refused: list[str] = []
    for c, g in items:
        vmid = str(g["vmid"])
        label = _gname(g, vmid)
        if not caller.grants.allowed(GUEST, _scopes(cfg, c, g)):
            refused.append(f"{label}: нет права «Конфигурация ВМ»")
            continue
        kind = "lxc" if g.get("type") == "lxc" else "qemu"
        base = f"/nodes/{g['node']}/{kind}/{vmid}/config"
        try:
            conf = await env.client(c).get(base) or {}
            old = F.split_tags(conf.get("tags"))
            new = change(old)
            if new == old:
                continue
            params: dict[str, Any] = {"tags": ";".join(new)} if new else {"delete": "tags"}
            if conf.get("digest"):
                params["digest"] = conf["digest"]
            await run.call(c, "guest.tags", f"{c}/{vmid}", "PUT", base, **params)
            if not run.dry:
                env.reread(c)
            done.append(label)
        except PveApiError as exc:
            refused.append(f"{label}: {exc}")
        except Refused as exc:
            refused.append(f"{label}: {exc}")
    return done, refused


def _outcome(what: str, done: list[str], refused: list[str], obj: str) -> Outcome:
    """The console's report: what changed; nothing changed and something refused — 409 with the refusals."""
    if refused and not done:
        why = "; ".join(refused[:10])          # messages of ours: said in their turn
        more = len(refused) - 10
        raise conflict(f"Не изменено: {why}; и ещё {more}" if more > 0 else f"Не изменено: {why}")
    return Outcome(message=f"{what}: изменено гостей — {len(done)}.", obj=obj,
                   data={"changed": done, "refused": refused})


def _same(a: str, b: str) -> bool:
    """Tags compared as EVI does by default (``tag-style`` without ``case-sensitive``): without regard to case."""
    return a.casefold() == b.casefold()


def _has(tags: list[str], tag: str) -> bool:
    return any(_same(t, tag) for t in tags)


def _new_tag(tag: str) -> str:
    tag = str(tag or "").strip().lower()
    if not T.TAG_RE.fullmatch(tag) or T.reserved(tag):
        raise invalid("метка: строчные латинские буквы, цифры, «_», «.», «+», «-», до 64 символов")
    return tag


def _any_tag(tag: str) -> str:
    if not T.ANY_RE.fullmatch(str(tag or "")) or T.reserved(tag):     # a tag set elsewhere may have capitals
        raise invalid("недопустимая метка")
    return tag


async def members(env: Env, caller: Caller, run: Run, fid: int | None, guests: list[str]) -> Outcome:
    """Guests moved into the folder ``fid`` (None — out of the folders)."""
    cfg = env.model()
    folders = list(cfg.get("folders") or [])
    if fid is not None:
        fid = int(_folder(folders, fid)["id"])
    items, absent = await _selected(env, caller, cfg, guests)
    done, refused = await _retag(env, caller, run, cfg, items, lambda ts: F.with_folder(ts, fid))
    what = f"В папку «{F.path_of(folders, fid)}»" if fid else "Из папок"
    return _outcome(what, done, absent + refused, f"folder:{fid or '-'}")


# --- tags ------------------------------------------------------------------------------------------------------------

async def tags(env: Env, caller: Caller) -> tuple[list[dict], list[str]]:
    """The tags of the guests the caller sees (how many) and the tags with a colour of the seed; the clusters that did
    not answer."""
    cfg = env.model()
    guests, errors = await _clusters_guests(env, cfg)
    count: dict[str, int] = {}
    for c, gs in guests.items():
        for g in gs:
            if _sees(caller, cfg, c, g):
                for t in F.shown(F.split_tags(g.get("tags"))):
                    count[t] = count.get(t, 0) + 1
    colors = T.colors_of(cfg)
    seed = cfg.get("tag_colors") or {}
    rows = [{"name": t, "color": colors.get(t), "guests": count.get(t, 0), "seed": t in seed}
            for t in sorted(set(count) | set(seed))]
    return rows, [f"кластер {c}: {e}" for c, e in errors.items()]


async def tag_put(env: Env, caller: Caller, run: Run, name: str, body: dict) -> Outcome:
    """A tag's colour (``color`` — «#rrggbb»; None or empty — none): the seed, then every cluster's ``tag-style`` within
    a minute (the inventory service)."""
    tag = str(name or "")
    if not T.TAG_RE.fullmatch(tag) or T.reserved(tag):
        raise invalid("недопустимая метка")
    color = str(body.get("color") or "").strip().lower()
    if color and not T.COLOR_RE.fullmatch(color):
        raise invalid("цвет — #rrggbb")
    cfg = env.model()
    if (cfg.get("tag_colors") or {}).get(tag) == (color or None):
        return Outcome(message=f"Цвет метки «{tag}» не изменился.", obj=f"tag:{tag}")
    _not_busy(env)

    def mutate(seed: dict) -> None:
        colors = seed.setdefault("tag_colors", {})
        if color:
            colors[tag] = color
        else:
            colors.pop(tag, None)
            if not colors:
                seed.pop("tag_colors", None)
    _write(env, run, mutate, action="tag.color", detail=f"метка «{tag}»: {color or 'без цвета'}")
    if not run.dry:
        if not color:
            env.inventory.color_removed(cfg, tag)
        env.inventory.kick()
    return Outcome(message=f"Цвет метки «{tag}» {'сохранён' if color else 'снят'}; в EVI — в течение минуты.",
                   obj=f"tag:{tag}")


async def tag_delete(env: Env, caller: Caller, run: Run, name: str) -> Outcome:
    """A tag's colour forgotten (the tag stays on the guests: :func:`tag_remove` takes it off them)."""
    return await tag_put(env, caller, run, name, {"color": None})


async def tag_add(env: Env, caller: Caller, run: Run, name: str, guests: list[str]) -> Outcome:
    tag = _new_tag(name)
    cfg = env.model()
    items, absent = await _selected(env, caller, cfg, guests)
    done, refused = await _retag(env, caller, run, cfg, items, lambda ts: ts if _has(ts, tag) else [*ts, tag])
    return _outcome(f"Метка «{tag}» добавлена", done, absent + refused, f"tag:{tag}")


async def _carrying(env: Env, caller: Caller, cfg: dict, tag: str) -> tuple[list[tuple[str, dict]], list[str]]:
    """Every guest the caller sees that carries ``tag``; the clusters that did not answer."""
    guests, errors = await _clusters_guests(env, cfg)
    items = [(c, g) for c, gs in guests.items() for g in gs
             if _sees(caller, cfg, c, g) and _has(F.split_tags(g.get("tags")), tag)]
    return items, [f"кластер {c}: {e}" for c, e in errors.items()]


async def tag_remove(env: Env, caller: Caller, run: Run, name: str, guests: list[str] | None = None) -> Outcome:
    """A tag taken off the guests named (None — off every guest the caller sees that carries it)."""
    tag = _any_tag(name)
    cfg = env.model()
    if guests is None:
        items, errors = await _carrying(env, caller, cfg, tag)
        done, refused = await _retag(env, caller, run, cfg, items, lambda ts: [t for t in ts if not _same(t, tag)])
        return _outcome(f"Метка «{tag}» снята", done, refused + errors, f"tag:{tag}")
    items, absent = await _selected(env, caller, cfg, guests)
    done, refused = await _retag(env, caller, run, cfg, items, lambda ts: [t for t in ts if not _same(t, tag)])
    return _outcome(f"Метка «{tag}» снята", done, absent + refused, f"tag:{tag}")


async def tag_rename(env: Env, caller: Caller, run: Run, name: str, to: str) -> Outcome:
    """A tag renamed on every guest the caller sees and may change; its colour goes with the name when the caller may
    change the colours."""
    tag = _any_tag(name)
    try:
        new = _new_tag(to)
    except Refused:
        raise invalid("новое имя метки: строчные латинские буквы, цифры, «_», «.», «+», «-», до 64 символов") from None
    cfg = env.model()
    items, errors = await _carrying(env, caller, cfg, tag)
    done, refused = await _retag(env, caller, run, cfg, items,
                                 lambda ts: list(dict.fromkeys(new if _same(t, tag) else t for t in ts)))
    colors = cfg.get("tag_colors") or {}
    if tag in colors and caller.grants.allowed(TAG, ("/",)):
        def mutate(seed: dict) -> None:
            cs = seed.setdefault("tag_colors", {})
            cs.setdefault(new, cs.pop(tag, colors[tag]))
        try:
            _not_busy(env)
            _write(env, run, mutate, action="tag.color", detail=f"цвет метки «{tag}» → «{new}»")
            if not run.dry:
                env.inventory.color_removed(cfg, tag)
                env.inventory.kick()
        except Refused:
            refused.append("цвет метки не перенесён")
    return _outcome(f"Метка «{tag}» → «{new}»", done, refused + errors, f"tag:{tag}")
