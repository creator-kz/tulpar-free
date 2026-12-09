# SPDX-License-Identifier: BUSL-1.1
"""Второй шаг входа в браузере: код двухфакторной аутентификации.

Поле кода показывается только учётной записи, у которой включена двухфакторная аутентификация: первый шаг (имя и
пароль) проверяет кластер; если он отвечает, что нужен второй фактор, консоль запоминает его короткоживущий билет
второго шага (не пароль) под случайным ключом и показывает форму с одним полем — кодом. Ключ живёт две минуты и
допускает три попытки, после этого вход начинается заново. Пароль между шагами нигде не хранится.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Any

TTL_S = 120
MAX_TRIES = 3
MAX_PENDING = 2000


@dataclass
class Pending:
    user: str             # учётная запись, прошедшая первый шаг (внутреннее имя, ivanov@pve)
    challenge: str        # билет второго шага от кластера
    realm: str
    expires: float
    tries: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


class Store:
    def __init__(self, *, ttl: float = TTL_S, clock=time.monotonic):
        self._items: dict[str, Pending] = {}
        self._ttl = ttl
        self._clock = clock

    def _sweep(self) -> None:
        now = self._clock()
        for k in [k for k, p in self._items.items() if p.expires <= now]:
            self._items.pop(k, None)
        while len(self._items) >= MAX_PENDING:  # поток первых шагов без вторых не растит память
            self._items.pop(next(iter(self._items)))

    def put(self, *, user: str, challenge: str, realm: str, **extra: Any) -> str:
        self._sweep()
        key = secrets.token_urlsafe(24)
        self._items[key] = Pending(user=user, challenge=challenge, realm=realm, expires=self._clock() + self._ttl,
                                   extra=extra)
        return key

    def get(self, key: str) -> Pending | None:
        p = self._items.get(str(key or ""))
        if p is None or p.expires <= self._clock():
            self._items.pop(str(key or ""), None)
            return None
        return p

    def failed(self, key: str) -> bool:
        """Одна неверная попытка; ``True`` — попытки кончились, ключ удалён."""
        p = self._items.get(key)
        if p is None:
            return True
        p.tries += 1
        if p.tries >= MAX_TRIES:
            self._items.pop(key, None)
            return True
        return False

    def drop(self, key: str) -> None:
        self._items.pop(str(key or ""), None)

    def __len__(self) -> int:
        return len(self._items)
