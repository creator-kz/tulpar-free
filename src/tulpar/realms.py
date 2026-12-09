# SPDX-License-Identifier: BUSL-1.1
"""Встроенные каталоги учётных записей платформы и их имена для людей.

Локальные учётные записи живут в двух встроенных каталогах: ``pam`` — системные учётные записи узлов (``root@pam``,
аварийный администратор) и ``pve`` — учётные записи платформы. Имя второго каталога внутреннее: его использует
API кластера, и переименовать его нельзя. Людям он показывается как ``evi``: ``ivanov@evi``.

Правило одно на всю консоль, портал VDI, клиент и командную строку:

* всё, что показывается, проходит через :func:`public` (``ivanov@pve`` → ``ivanov@evi``);
* всё, что вводит человек, — через :func:`canonical` (``ivanov@evi`` → ``ivanov@pve``); внутреннее имя тоже
  принимается, так что старые назначения и файлы конфигурации продолжают работать.

Имя без каталога (:func:`local_realm`): ``root`` — системная учётная запись узла, остальные — учётные записи
платформы. Каталог, указанный явно (``admin@pam``, ``ivanov@corp``), имеет приоритет.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

INTERNAL = "pve"
PUBLIC = "evi"
SYSTEM = "pam"
LOCAL = (SYSTEM, INTERNAL)
RESERVED = {SYSTEM, INTERNAL, PUBLIC, "local"}  # не могут быть именами каталогов LDAP/AD
TITLES = {SYSTEM: "системная учётная запись узла", INTERNAL: "учётная запись EVI"}

# «имя@pve» как отдельное слово: перед «@» — часть имени, после «pve» — не продолжение имени каталога или домена
# («ivanov@pve.example.org» — адрес, его не трогаем)
_OUT = re.compile(r"(?<=[^\s:/@,;'\"<>=(\[{])@pve(?![A-Za-z0-9._-])")
_IN = re.compile(r"(?<=[^\s:/@,;'\"<>=(\[{])@evi(?![A-Za-z0-9._-])", re.I)


def public(text: str) -> str:
    """Текст для людей: ``ivanov@pve`` → ``ivanov@evi`` (в том числе внутри ``user:…``, списков и фраз)."""
    return _OUT.sub("@" + PUBLIC, text) if "@pve" in text else text


def canonical(text: str) -> str:
    """Внутреннее имя: ``ivanov@evi`` (в любом регистре каталога) → ``ivanov@pve``; остальное без изменений."""
    return _IN.sub("@" + INTERNAL, text) if "@" in text else text


def realm_public(realm: str | None) -> str:
    """Имя каталога для людей: ``pve`` → ``evi``."""
    return PUBLIC if realm == INTERNAL else str(realm or "")


def realm_canonical(realm: str | None) -> str:
    """Внутреннее имя каталога: ``evi`` → ``pve``."""
    r = str(realm or "").strip()
    return INTERNAL if r.lower() == PUBLIC else r


def local_realm(login: str) -> str:
    """Каталог локальной учётной записи без явного «@каталог»: ``root`` — системная, остальные — EVI."""
    return SYSTEM if login.strip().casefold() == "root" else INTERNAL


def resolve(username: str, realm: str | None, directories: Iterable[str] = ()) -> tuple[str, str]:
    """``(каталог, имя)`` для входа.

    ``realm`` — выбор на форме: ``local`` (или пусто) — локальная учётная запись, иначе имя каталога (``pam``,
    ``pve``/``evi`` или идентификатор LDAP/AD). Явный «@каталог» в имени, если это известный каталог, имеет приоритет:
    ``admin@pam``, ``ivanov@evi``, ``ivanov@corp``. Иначе имя остаётся как есть (``ivanov@corp.local`` — вход в
    каталог по UPN). Для локального каталога возвращается полное имя ``login@realm``, для LDAP/AD — имя, как его
    ввёл человек. Локальное имя с неизвестным «@каталог» — ``("", имя)``: такой учётной записи нет."""
    name = str(username or "").strip()
    dirs = {str(d) for d in directories}
    chosen = realm_canonical(realm) or "local"
    if "@" in name:
        login, _, suffix = name.rpartition("@")
        explicit = realm_canonical(suffix)
        if login and (explicit in LOCAL or explicit in dirs):
            return explicit, (f"{login}@{explicit}" if explicit in LOCAL else login)
    if chosen == "local" or chosen in LOCAL:
        if "@" in name:
            return "", name
        r = local_realm(name) if chosen == "local" else chosen
        return r, f"{name}@{r}"
    return chosen, name
