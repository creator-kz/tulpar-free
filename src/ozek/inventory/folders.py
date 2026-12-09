# SPDX-License-Identifier: BUSL-1.1
"""Folders of guests and templates (docs/STAGE14.md §4.1). The tree is in the seed (``folders``); a guest's folder
is its tag ``tulpar-folder-<id>`` in EVI — it goes with the guest (a clone, a restored copy), and moving a guest
writes no seed. Pure functions."""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

TAG_PREFIX = "tulpar-folder-"
TAG_RE = re.compile(r"^tulpar-folder-([1-9][0-9]{0,5})$")
MAX_DEPTH = 8
NAME_MAX = 64


def split_tags(raw: Any) -> list[str]:
    """The tags of a guest as EVI gives them (``a;b``; older ``a,b``), in their order, without repeats."""
    return list(dict.fromkeys(t.strip() for t in str(raw or "").replace(",", ";").split(";") if t.strip()))


def folder_of(tags: Iterable[str]) -> int | None:
    """The folder of a guest: its folder tag (several — set by hand in EVI — the lowest id)."""
    ids = [int(m[1]) for t in tags if (m := TAG_RE.fullmatch(t))]
    return min(ids) if ids else None


def shown(tags: Iterable[str]) -> list[str]:
    """The tags people see: without the folder tag."""
    return [t for t in tags if not TAG_RE.fullmatch(t)]


def with_folder(tags: Iterable[str], fid: int | None) -> list[str]:
    """The tags of a guest moved to the folder ``fid`` (None — out of folders)."""
    out = shown(tags)
    return out + [f"{TAG_PREFIX}{fid}"] if fid else out


def keep_folder(old: Iterable[str], new: Iterable[str]) -> list[str]:
    """The tags a guest's own form saves: what the form gives plus the folder tag the guest had (the form does not
    show it, saving it must not take the guest out of its folder)."""
    fid = folder_of(old)
    return with_folder(list(dict.fromkeys(new)), fid)


def by_id(folders: Iterable[dict]) -> dict[int, dict]:
    return {int(f["id"]): f for f in folders}


def children(folders: Iterable[dict]) -> dict[int | None, list[dict]]:
    out: dict[int | None, list[dict]] = {}
    for f in folders:
        out.setdefault(f.get("parent"), []).append(f)
    for v in out.values():
        v.sort(key=lambda f: (str(f["name"]).casefold(), int(f["id"])))
    return out


def tree(folders: Iterable[dict]) -> list[dict]:
    """Depth first, siblings by name: ``{id, name, parent, depth, path}`` (path — the names from the top)."""
    folders = list(folders)
    kids = children(folders)
    out: list[dict] = []

    def walk(pid: int | None, depth: int, path: list[str], seen: set[int]) -> None:
        for f in kids.get(pid, []):
            fid = int(f["id"])
            if fid in seen:      # a cycle the resolver refuses: never loop here
                continue
            p = [*path, str(f["name"])]
            out.append({"id": fid, "name": f["name"], "parent": f.get("parent"), "depth": depth,
                        "path": " / ".join(p)})
            walk(fid, depth + 1, p, seen | {fid})
    walk(None, 0, [], set())
    return out


def subtree(folders: Iterable[dict], fid: int) -> set[int]:
    """The folder and every folder below it."""
    kids = children(folders)
    out: set[int] = set()
    todo = [fid]
    while todo:
        cur = todo.pop()
        if cur in out:
            continue
        out.add(cur)
        todo += [int(f["id"]) for f in kids.get(cur, [])]
    return out


def path_of(folders: Iterable[dict], fid: int | None) -> str:
    """«Бухгалтерия / 1С» (an unknown folder — «папка N»)."""
    if fid is None:
        return ""
    known = by_id(folders)
    names: list[str] = []
    cur: int | None = fid
    while cur is not None and cur in known and len(names) <= MAX_DEPTH:
        names.append(str(known[cur]["name"]))
        cur = known[cur].get("parent")
    return " / ".join(reversed(names)) if names else f"папка {fid}"


def depth_of(folders: Iterable[dict], fid: int | None) -> int:
    """The number of folders from the top to ``fid`` itself (0 — the root)."""
    known = by_id(folders)
    n, cur = 0, fid
    while cur is not None and cur in known and n <= MAX_DEPTH + 1:
        n += 1
        cur = known[cur].get("parent")
    return n


def chain(fid: int | None, by_id_: dict[int, dict]) -> tuple[int, ...]:
    """A folder and the folders above it (a right at a folder holds below it; 1.24.0)."""
    out: list[int] = []
    while fid is not None and fid in by_id_ and fid not in out and len(out) < 16:
        out.append(fid)
        fid = by_id_[fid].get("parent")
    return tuple(out)


def next_id(folders: Iterable[dict]) -> int:
    return max((int(f["id"]) for f in folders), default=0) + 1
