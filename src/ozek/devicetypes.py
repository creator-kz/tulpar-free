# SPDX-License-Identifier: BUSL-1.1
"""The device library of the console (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.1,
§6.2): the index of the CC0 NetBox devicetype-library and its photos, built by ``tools/devicetypes/build.py`` and
carried in ``/usr/share/ozek/devicetypes`` (``$OZEK_DEVICETYPES`` — another directory, the demo and the tests).

* :func:`load` reads the index once per its file (a new package — a new file) and gives a :class:`Library`;
* :meth:`Library.find` — the type the seed names (``Производитель/Модель`` or the library's slug);
* :meth:`Library.match_system` — the type of a server by its DMI (the node's report, ``system``): the maker by its
  aliases (:func:`vendor`), the model normalized (:func:`norm`), else the SKU against the part number;
* :meth:`Library.similar` — the nearest model of the same family with a photo of that side («похожая модель»): the
  same maker and height, the same series word, the longest common start of the model's name.

The library is not there (a package built without it) — :func:`load` gives ``None`` and the console draws every
device. Nothing here reaches the network."""
from __future__ import annotations

import gzip
import json
import logging
import math
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)

DIR = Path("/usr/share/ozek/devicetypes")
INDEX = "devicetypes.json.gz"
SIDES = ("front", "rear")
SLUG_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,99}")

# a maker's names in DMI and in people's words → the library's manufacturer (keys normalized by _vendor_key)
_ALIASES = {
    "dell": "Dell", "dell emc": "Dell",
    "hpe": "HPE", "hp": "HPE", "hewlett packard enterprise": "HPE", "hewlett packard": "HPE",
    "supermicro": "Supermicro", "super micro": "Supermicro",
    "lenovo": "Lenovo", "ibm": "IBM",
    "huawei": "Huawei", "xfusion": "Xfusion", "inspur": "Inspur", "fujitsu": "Fujitsu",
    "cisco": "Cisco", "cisco systems": "Cisco",
    "gigabyte": "Gigabyte", "giga byte": "Gigabyte",
    "asrockrack": "ASRockRack", "asrock rack": "ASRockRack",
    "netapp": "NetApp", "juniper": "Juniper", "juniper networks": "Juniper", "arista": "Arista",
    "arista networks": "Arista", "nvidia": "Nvidia", "mellanox": "Mellanox", "apc": "APC", "eaton": "Eaton",
    "quanta": "Quanta", "quanta cloud": "Quanta", "h3c": "H3C",
}
# the tails of a company's name that say nothing of the maker
_TAILS = ("incorporated", "corporation", "technologies", "technology", "computer", "systems", "co ltd", "company",
          "corp", "inc", "ltd", "llc", "gmbh", "co")


def norm(text: object) -> str:
    """A model's name for comparing: lower case, without ``-[…]-`` and ``(…)`` parts, ``-``, ``_`` and ``/`` as
    spaces, single spaces."""
    s = str(text or "").lower()
    s = re.sub(r"-?\[[^\]]*\]-?", " ", s)
    s = re.sub(r"\([^)]*\)", " ", s)
    s = re.sub(r"[-_/]+", " ", s)
    return " ".join(s.split())


def _vendor_key(text: str) -> str:
    s = re.sub(r"[.,]", " ", str(text).lower())
    s = " ".join(re.sub(r"[-_]+", " ", s).split())
    changed = True
    while changed and s:
        changed = False
        for tail in _TAILS:
            if s.endswith(" " + tail):
                s, changed = s[: -len(tail) - 1].strip(), True
    return s


def vendor(text: object) -> str | None:
    """The library's name of a maker («Dell Inc.» → «Dell»), ``None`` — a maker it does not know."""
    if not text:
        return None
    key = _vendor_key(str(text))
    if key in _ALIASES:
        return _ALIASES[key]
    first = key.split(" ", 1)[0] if key else ""
    return _ALIASES.get(first)


def photo_url(slug: str, side: str) -> str:
    """The console's address of a photo of the library (``ozek.web.devices``)."""
    return f"/ui/devices/{slug}.{side}.webp"


@dataclass(frozen=True)
class DeviceType:
    manufacturer: str
    model: str
    slug: str
    part: str = ""
    units: float = 1.0
    full_depth: bool | None = None
    airflow: str | None = None
    front: bool = False
    rear: bool = False
    interfaces: dict[str, int] = field(default_factory=dict, hash=False, compare=False)
    power: int = 0
    console: int = 0

    @property
    def title(self) -> str:
        return f"{self.manufacturer} {self.model}"

    def has(self, side: str) -> bool:
        return self.front if side == "front" else self.rear if side == "rear" else False


def _number(model_key: str) -> int:
    m = re.search(r"\d+", model_key)
    return int(m.group()) if m else 0


def _common(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b, strict=False):
        if x != y:
            break
        n += 1
    return n


class Library:
    """The index of one built library (see the module's docstring)."""

    def __init__(self, types: list[DeviceType], commit: str | None = None):
        self.commit = commit
        self.types = {t.slug: t for t in types}
        self._by_name: dict[tuple[str, str], DeviceType] = {}
        self._by_part: dict[tuple[str, str], DeviceType] = {}
        self._keys: dict[str, str] = {}
        self._makers: dict[str, list[DeviceType]] = {}
        self._similar: dict[tuple[str, str], DeviceType | None] = {}
        for t in types:
            self._makers.setdefault(t.manufacturer, []).append(t)
            self._by_name.setdefault((t.manufacturer.lower(), norm(t.model)), t)
            if t.part:
                self._by_part.setdefault((t.manufacturer.lower(), norm(t.part)), t)
            self._keys[t.slug] = norm(f"{t.manufacturer} {t.model}")

    def __len__(self) -> int:
        return len(self.types)

    def get(self, slug: str) -> DeviceType | None:
        return self.types.get(slug)

    def find(self, text: str | None) -> DeviceType | None:
        """The type the seed names: the library's slug or «Производитель/Модель» (any case, spaces or hyphens)."""
        text = (text or "").strip()
        if not text:
            return None
        if "/" in text:
            maker, _sl, model = text.partition("/")
            if not maker.strip() or not model.strip():
                return None
            name = (vendor(maker) or maker.strip()).lower()
            return self._by_name.get((name, norm(model)))
        return self.types.get(text.lower())

    def match_system(self, system: dict | None) -> DeviceType | None:
        """The type of a server by its DMI (``hardware.json`` ``system``); ``None`` — no maker or no such model."""
        if not isinstance(system, dict):
            return None
        maker = vendor(system.get("vendor")) or vendor(system.get("board_vendor"))
        if maker is None:
            return None
        m = maker.lower()
        product, version, family = (str(system.get(k) or "") for k in ("product", "version", "family"))
        for name in (product, version, f"{family} {product}" if family else ""):
            if name and (t := self._by_name.get((m, norm(name)))) is not None:
                return t
        sku = system.get("sku")
        for code in (sku, product):         # a SKU, or a product named by its part number (Cisco's PIDs)
            if code and (t := self._by_part.get((m, norm(code)))) is not None:
                return t
        if sku and (t := self._by_name.get((m, norm(sku)))) is not None:
            return t
        return None

    def guess_system(self, system: dict | None) -> DeviceType | None:
        """A server whose maker the library knows and whose model it does not: a type of that model (no slug, no
        photos of its own) with the height, depth and ports of the nearest model of its family — its pictures are
        then the family's («похожая модель»); no such family — ``None``."""
        if not isinstance(system, dict):
            return None
        maker = vendor(system.get("vendor")) or vendor(system.get("board_vendor"))
        if maker is None:
            return None
        for name in (system.get("product"), system.get("version")):
            text = " ".join(re.sub(r"-?\[[^\]]*\]-?|\([^)]*\)", " ", str(name or "")).split())
            near = self._family(maker, norm(text), None, None, close=True) if text else None
            if near is not None:
                return DeviceType(manufacturer=maker, model=text, slug="", part="", units=near.units,
                                  full_depth=near.full_depth, airflow=near.airflow,
                                  interfaces=dict(near.interfaces), power=near.power, console=near.console)
        return None

    def similar(self, t: DeviceType, side: str) -> DeviceType | None:
        """The nearest model of ``t``'s family with a photo of ``side``: the same maker and height in U, the same
        series word and at least two more letters in common; the longest common start wins, then the nearest number,
        then the slug."""
        if t.slug and (t.slug, side) in self._similar:
            return self._similar[(t.slug, side)]
        found = self._family(t.manufacturer, norm(t.model), math.ceil(t.units or 1), side, skip=t.slug)
        if t.slug:                          # a guessed type (no slug) is not remembered: two guesses would share it
            self._similar[(t.slug, side)] = found
        return found

    def _family(self, maker: str, key: str, units: int | None, side: str | None, skip: str = "",
                close: bool = False) -> DeviceType | None:
        """The type of ``maker`` nearest to the model ``key`` (normalized) by its model's name or its part number: the
        same series word and two letters more in common (``close`` — a guess of a model the library lacks: all but
        its last three letters in common); ``units`` and ``side`` — only of that height and with a photo of that
        side."""
        word = key.split(" ", 1)[0]
        if not word:
            return None
        need = max(len(word) + 2, len(key) - 3) if close else len(word) + 2
        best: tuple | None = None
        for c in self._makers.get(maker, ()):
            if (skip and c.slug == skip) or (side is not None and not c.has(side)):
                continue
            if units is not None and math.ceil(c.units or 1) != units:
                continue
            for ck in {norm(c.model), norm(c.part)} - {""}:
                if ck.split(" ", 1)[0] != word:
                    continue
                common = _common(key, ck)
                if common < need:
                    continue
                rank = (-common, abs(_number(key) - _number(ck)), c.slug)
                if best is None or rank < best[0]:
                    best = (rank, c)
        return best[1] if best else None

    def search(self, q: str | None, limit: int = 20) -> list[DeviceType]:
        """Types whose maker and model hold every word of ``q`` (2 letters at least): words that start a word of
        the name first, then shorter names."""
        words = norm(q).split()
        if not words or len("".join(words)) < 2:
            return []
        found = []
        for slug, key in self._keys.items():
            if all(w in key for w in words):
                parts = key.split()
                starts = all(any(p.startswith(w) for p in parts) for w in words)
                found.append((not starts, len(key), slug))
        found.sort()
        return [self.types[s] for _a, _b, s in found[: max(0, int(limit))]]


def _type(e: dict) -> DeviceType:
    return DeviceType(manufacturer=str(e["m"]), model=str(e["n"]), slug=str(e["s"]), part=str(e.get("p") or ""),
                      units=float(e.get("u") or 0), full_depth=e.get("d") if isinstance(e.get("d"), bool) else None,
                      airflow=e.get("a") or None, front=bool(e.get("f")), rear=bool(e.get("r")),
                      interfaces={str(k): int(v) for k, v in (e.get("i") or {}).items()}, power=int(e.get("w") or 0),
                      console=int(e.get("c") or 0))


def library_dir() -> Path | None:
    """``$OZEK_DEVICETYPES`` or the package's directory — the one that has the index."""
    for d in ([Path(os.environ["OZEK_DEVICETYPES"])] if os.environ.get("OZEK_DEVICETYPES") else []) + [DIR]:
        if (d / INDEX).is_file():
            return d
    return None


_lock = threading.Lock()
_cache: dict[str, tuple[float, Library]] = {}


def load(path: Path | None = None) -> Library | None:
    """The library in ``path`` (default :func:`library_dir`), read again only when its index changes."""
    d = Path(path) if path is not None else library_dir()
    if d is None:
        return None
    index = d / INDEX
    try:
        mtime = index.stat().st_mtime
    except OSError:
        return None
    with _lock:
        hit = _cache.get(str(index))
        if hit is not None and hit[0] == mtime:
            return hit[1]
    try:
        doc = json.loads(gzip.decompress(index.read_bytes()))
        types = [_type(e) for e in doc.get("types") or [] if isinstance(e, dict) and SLUG_RE.fullmatch(str(e.get("s")))]
        commit = (doc.get("source") or {}).get("commit")
    except (OSError, EOFError, ValueError, KeyError, TypeError, gzip.BadGzipFile):
        log.warning("the device library %s cannot be read", index, exc_info=True)
        return None
    lib = Library(types, str(commit) if commit else None)
    with _lock:
        _cache[str(index)] = (mtime, lib)
    return lib
