# SPDX-License-Identifier: BUSL-1.1
"""Resource pools: what a guest takes, the usage of a pool, the check of a quota, the priority (docs/STAGE14.md §2,
§3). Pure functions: the inventory service and the pages give them what they read from EVI.

A pool is named by its path in EVI (``prod``, ``prod/web``, ``prod/web/front``); in a URL «/» is written «~».
"""
from __future__ import annotations

import math
import re
from collections.abc import Iterable
from typing import Any

from .. import hotplug

# a level of the path: EVI's characters, from a letter or a digit (no «.»/«..» segment a URL would resolve away)
POOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,31}){0,2}$")
KEYS = ("vcpus", "memory_gib", "disk_gib", "guests")
TITLE = {"vcpus": "vCPU", "memory_gib": "память", "disk_gib": "диск", "guests": "гостей"}
HEAD = {"vcpus": "vCPU", "memory_gib": "Память", "disk_gib": "Диск", "guests": "Гостей"}   # a heading of its own
UNIT = {"vcpus": "", "memory_gib": " ГиБ", "disk_gib": " ГиБ", "guests": ""}
PRIORITY = {"low": 50, "normal": 100, "high": 200}
PRIORITY_TITLE = {"low": "низкий", "normal": "обычный", "high": "высокий"}
ZERO: dict[str, float] = {k: 0 for k in KEYS}
QEMU_DISK_RE = re.compile(r"^(?:(?:scsi|virtio|sata|ide)\d{1,2}|efidisk\d|tpmstate\d)$")
LXC_DISK_RE = re.compile(r"^(?:rootfs|mp\d{1,3})$")
UNUSED_RE = re.compile(r"^unused\d{1,3}$")
_SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?)([KMGT]?)$", re.IGNORECASE)
_MULT = {"": 1 / 1024 ** 3, "K": 1 / 1024 ** 2, "M": 1 / 1024, "G": 1.0, "T": 1024.0}


def chain(name: str) -> list[str]:
    """The pool and the pools above it, from the top: ``a/b/c`` → ``a``, ``a/b``, ``a/b/c``."""
    parts = name.split("/")
    return ["/".join(parts[:i + 1]) for i in range(len(parts))]


def parent(name: str) -> str | None:
    return name.rsplit("/", 1)[0] if "/" in name else None


def below(name: str, other: str) -> bool:
    """``other`` is ``name`` or a pool below it."""
    return other == name or other.startswith(name + "/")


def to_url(name: str) -> str:
    return name.replace("/", "~")


def from_url(seg: str) -> str | None:
    name = str(seg or "").replace("~", "/")
    return name if POOL_RE.fullmatch(name) else None


def size_gib(raw: Any) -> float:
    """A size as EVI writes it (``32G``, ``4M``, ``528K``, ``1T``; a bare number — bytes) in GiB; 0 if unknown."""
    m = _SIZE_RE.fullmatch(str(raw or "").strip())
    if not m:
        return 0.0
    return float(m[1]) * _MULT[m[2].upper()]


def _kv(value: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for i, part in enumerate(str(value or "").split(",")):
        k, sep, v = part.partition("=")
        if sep:
            out[k.strip()] = v.strip()
        elif i == 0:
            out["_"] = part.strip()
    return out


def disks(conf: dict, kind: str) -> dict[str, float]:
    """The disks a guest is given (key → GiB): not a CD/DVD, not the cloud-init drive, not an empty drive."""
    rx = QEMU_DISK_RE if kind == "qemu" else LXC_DISK_RE
    out: dict[str, float] = {}
    for key, value in conf.items():
        if not rx.fullmatch(str(key)):
            continue
        kv = _kv(value)
        vol = kv.get("_") or kv.get("volume") or ""
        if kv.get("media") == "cdrom" or vol == "none" or "cloudinit" in vol:
            continue
        out[key] = size_gib(kv.get("size"))
    return out


def unused(conf: dict) -> list[str]:
    """The volumes of the disks a guest had detached (``unusedN``): still on their storage. Their size is not in the
    configuration — the inventory service asks the storage and counts them in the disk of the pool (review 1.14.0:
    «Отключить» took a disk out of the quota while it stayed on the storage; detach and add again — any number)."""
    return [str(v).split(",")[0].strip() for k, v in sorted(conf.items())
            if UNUSED_RE.fullmatch(str(k)) and str(v or "").strip()]


def need(conf: dict, kind: str, *, maxcpu: Any = None, template: bool | None = None) -> dict[str, float]:
    """What a guest takes from its pool (docs/STAGE14.md §2.2): vCPU, memory and disk given, one guest; a template —
    only its disks. ``maxcpu`` — of the resources of EVI, for a container without a limit of cores."""
    disk = sum(disks(conf, kind).values())
    if template if template is not None else str(conf.get("template") or "0") in ("1", "true"):
        return {"vcpus": 0, "memory_gib": 0, "disk_gib": disk, "guests": 0}
    if kind == "qemu":
        vcpus = hotplug.cpu_of(conf)["maxcpus"]
        mem = hotplug.parse_memory(conf.get("memory"))["current"] or 512
    else:
        vcpus = int(conf.get("cores") or 0) or int(float(maxcpu or 0)) or 1
        mem = int(conf.get("memory") or 512)
    return {"vcpus": vcpus, "memory_gib": mem / 1024, "disk_gib": disk, "guests": 1}


def add(a: dict, b: dict) -> dict[str, float]:
    return {k: a.get(k, 0) + b.get(k, 0) for k in KEYS}


def sub(a: dict, b: dict) -> dict[str, float]:
    return {k: a.get(k, 0) - b.get(k, 0) for k in KEYS}


def totals(names: Iterable[str], own: dict[str, dict]) -> dict[str, dict[str, float]]:
    """The usage of each pool: what its own guests take plus what the guests of the pools below it take."""
    names = set(names) | set(own)
    out: dict[str, dict[str, float]] = {}
    for n in names:
        t = dict(ZERO)
        for m, v in own.items():
            if below(n, m):
                t = add(t, v)
        out[n] = t
    return out


def fmt(value: float, key: str) -> str:
    if key in ("vcpus", "guests"):
        return f"{math.ceil(value - 1e-9):d}"
    v = round(value, 1)
    return (f"{v:.0f}" if v == int(v) else f"{v:.1f}").replace(".", ",") + UNIT[key]


def pct(used: float, quota: float | None) -> float | None:
    return round(100.0 * used / quota, 1) if quota else None


def violations(pools: dict[str, dict], total: dict[str, dict], target: str | None, delta: dict, *,
               skip: Iterable[str] = ()) -> list[str]:
    """Russian refusals of a change adding ``delta`` to the pool ``target`` (and the pools above it, but those in
    ``skip`` — the pools above the source of a guest moved, which keep it): for each quota it would exceed."""
    if not target:
        return []
    skip = set(skip)
    out: list[str] = []
    for name in chain(target):
        p = pools.get(name)
        if name in skip or not p:
            continue
        quota = p.get("quota") or {}
        used = total.get(name) or ZERO
        for k in KEYS:
            d = float(delta.get(k) or 0)
            if k not in quota or d <= 0:
                continue
            after = used.get(k, 0) + d
            if after > quota[k] + 1e-9:
                what = TITLE[k]                    # a msgid: said in its turn under this name
                out.append(f"пул «{name}»: {what} — {fmt(after, k)} из {fmt(quota[k], k)} по квоте "
                           f"(занято {fmt(used.get(k, 0), k)}, изменение добавляет {fmt(d, k)})")
    return out


def cpuunits(pools: dict[str, dict], pool: str | None) -> int | None:
    """The CPU weight the priority of the pool (or of the nearest pool above it with a priority) gives its guests."""
    if not pool:
        return None
    for name in reversed(chain(pool)):
        p = pools.get(name) or {}
        if p.get("cpuunits"):
            return int(p["cpuunits"])
    return None


def priority_title(p: dict) -> str:
    pr = p.get("priority")
    if pr is None:
        return "—"
    return PRIORITY_TITLE.get(str(pr), f"вес {pr}")


def of_cluster(cfg: dict, cluster: str) -> dict[str, dict]:
    """The pools of the seed of a cluster by name."""
    return {p["name"]: p for p in (cfg.get("resource_pools") or []) if p.get("cluster") == cluster}
