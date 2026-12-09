# SPDX-License-Identifier: BUSL-1.1
"""ВМ по именам: что человек вводит и видит вместо числовых идентификаторов (VMID).

Консоль управляет ВМ и контейнерами по именам. Идентификатор остаётся внутренним ключом кластера: он в адресах
страниц и в seed (переименование ВМ не ломает пулы, правила и группы), но людям показывается имя, а в формы
вводится имя. Число в поле тоже принимается — для совместимости и сценариев.

* :func:`resolve` — одно имя (без учёта регистра) или число → запись ВМ кластера; неизвестное имя или несколько
  ВМ с одним именем — :class:`GuestRefError` с подсказкой;
* :func:`resolve_many` — список через запятую, точку с запятой, пробел или перевод строки → VMID по порядку;
* :func:`label` / :func:`labels` — имя для показа (``ВМ 101``, если имени нет или ВМ не найдена);
* :func:`free_block` — свободный блок идентификаторов для клонов (пулы VDI), :func:`next_free` — один.
"""
from __future__ import annotations

import difflib
import re
from collections.abc import Iterable
from typing import Any

SPLIT_RE = re.compile(r"[\s,;]+")
VMID_RE = re.compile(r"^\d{3,9}$")
MIN_VMID = 100
MAX_VMID = 999_999_999


class GuestRefError(ValueError):
    pass


def _name(g: dict) -> str:
    return str(g.get("name") or "").strip()


def _kind(g: dict) -> str:
    return "контейнер" if g.get("type") == "lxc" else "ВМ"


def label(vmid: Any, guests: Iterable[dict] | dict[int, str] | None = None) -> str:
    """Имя ВМ для людей; ``ВМ 101`` — ВМ без имени или не найдена."""
    try:
        v = int(vmid)
    except (TypeError, ValueError):
        return str(vmid or "—")
    if isinstance(guests, dict):
        return guests.get(v) or f"ВМ {v}"
    for g in guests or ():
        if int(g.get("vmid") or 0) == v:
            return _name(g) or f"{_kind(g)} {v}"
    return f"ВМ {v}"


def labels(guests: Iterable[dict]) -> dict[int, str]:
    """``{vmid: имя}`` ВМ кластера (для таблиц и подписей)."""
    out: dict[int, str] = {}
    for g in guests:
        try:
            v = int(g.get("vmid"))
        except (TypeError, ValueError):
            continue
        out[v] = _name(g) or f"{_kind(g)} {v}"
    return out


def resolve(ref: Any, guests: Iterable[dict], *, what: str = "ВМ", templates: bool | None = None,
            kinds: tuple[str, ...] = ("qemu", "lxc")) -> dict:
    """Запись ВМ по имени (или по числу). ``templates``: True — только шаблоны, False — только не шаблоны."""
    text = str(ref or "").strip()
    if not text:
        raise GuestRefError(f"{what}: укажите имя")
    pool = [g for g in guests if (g.get("type") or "qemu") in kinds
            and (templates is None or bool(int(g.get("template") or 0)) == templates)]
    if VMID_RE.fullmatch(text):
        hit = [g for g in pool if str(g.get("vmid")) == text]
        if hit:
            return hit[0]
    hit = [g for g in pool if _name(g).casefold() == text.casefold()]
    if len(hit) == 1:
        return hit[0]
    if len(hit) > 1:
        where = ", ".join(f"узел {g.get('node') or '?'}" for g in hit[:4])
        raise GuestRefError(f"{what} «{text}»: в кластере {len(hit)} ВМ с этим именем ({where}) — переименуйте "
                            "одного из них")
    kind = "шаблона" if templates else "ВМ"
    all_names = sorted({_name(g) for g in pool if _name(g)})
    folded = {n.casefold(): n for n in all_names}
    near = [n for n in all_names if text.casefold() in n.casefold() or n.casefold() in text.casefold()]
    near += [folded[x] for x in difflib.get_close_matches(text.casefold(), list(folded), n=5, cutoff=0.6)]
    near = list(dict.fromkeys(near))[:5]
    hint = f"; похожие: {', '.join(near)}" if near else ""
    raise GuestRefError(f"{what}: в кластере нет {kind} «{text}»{hint}")


def resolve_many(text: str, guests: Iterable[dict], *, what: str = "ВМ", templates: bool | None = None,
                 kinds: tuple[str, ...] = ("qemu", "lxc")) -> list[int]:
    pool = list(guests)
    out: list[int] = []
    for ref in (x for x in SPLIT_RE.split(str(text or "")) if x):
        v = int(resolve(ref, pool, what=what, templates=templates, kinds=kinds)["vmid"])
        if v not in out:
            out.append(v)
    return out


def names_of(vmids: Iterable[Any], guests: Iterable[dict] | dict[int, str]) -> str:
    """Список идентификаторов как его увидит и поправит человек: ``web1, web2``."""
    m = guests if isinstance(guests, dict) else labels(guests)
    out = []
    for v in vmids or ():
        try:
            n = m.get(int(v))
        except (TypeError, ValueError):
            n = None
        out.append(n if n and " " not in n else str(v))   # a guest without a name stays a number: still valid input
    return ", ".join(out)


_MENTION_RE = re.compile(r"\b(ВМ|ВМ-шаблон|шаблон|гость|гостя|контейнер) (\d{3,9})\b")


def humanize(text: str, names: dict[int, str]) -> str:
    """Сообщение с идентификаторами (``ВМ 401 уже в ферме``) — с именами: ``ВМ «rds1» уже в ферме``."""
    def one(m: re.Match) -> str:
        n = names.get(int(m.group(2)))
        return f"{m.group(1)} «{n}»" if n and " " not in n else m.group(0)
    return _MENTION_RE.sub(one, str(text))


def used(guests: Iterable[dict]) -> set[int]:
    out = set()
    for g in guests:
        try:
            out.add(int(g.get("vmid")))
        except (TypeError, ValueError):
            pass
    return out


def next_free(guests: Iterable[dict], *, start: int = MIN_VMID, taken: Iterable[int] = ()) -> int:
    busy = used(guests) | set(taken)
    v = max(MIN_VMID, start)
    while v in busy:
        v += 1
    return v


def free_block(guests: Iterable[dict], size: int, *, reserved: Iterable[tuple[int, int]] = (),
               start: int = 10_000, align: int = 1000) -> int:
    """Начало свободного блока из ``size`` идентификаторов (кратно ``align``, от ``start``): ни ВМ кластера, ни
    занятых другими пулами диапазонов ``reserved`` (начало, размер)."""
    busy = used(guests)
    blocks = [(int(a), int(n)) for a, n in reserved]
    base = start
    while base + size <= MAX_VMID:
        end = base + size
        clash = any(base <= v < end for v in busy) or any(a < end and base < a + n for a, n in blocks)
        if not clash:
            return base
        base += align
    raise GuestRefError("нет свободного блока идентификаторов")
