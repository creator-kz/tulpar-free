# SPDX-License-Identifier: BUSL-1.1
"""The words of the console's scripts (``static/*.js``): msgids like any other. A page puts their translations into a
JSON block (``<script type="application/json" id="ozek-i18n">``) and ``ozekT`` (``i18n.js``) reads it; in Russian
there is no block — the scripts carry their Russian. A script says a text with ``ozekT("…")`` and a text with a value
with ``ozekT("… {name} …", {name: …})``; every such text of a script is listed here (a test checks it).

1.51.0: the migration wizard (1.42.0: ``MIGRATE_TEXTS`` of ``migrate.js``) is gone — the step «Размещение» of
the section «Миграция» is a page of the console."""
from __future__ import annotations

from .. import i18n

TEXTS = (
    # ui.js: the copy button, the state of a job
    "Скопировано", "Не скопировано — выделите текст",
    "успешно", "ошибка", "выполняется", "в очереди", "отменено",
    # tabs.js: the workspace tabs
    "Без вкладок", "Вкладки", "Открывать страницы по одной, без вкладок (на этом компьютере)",
    "Открывать разделы и объекты во вкладках внутри этого окна", "Открытые вкладки", "Вкладка",
    "Закрыть вкладку «{name}»", "Обзор",
    # console.js: a VM's console (the console and the VDI portal)
    "подключено", "соединение закрыто", "соединение потеряно — откройте консоль заново", "отказ в доступе к консоли",
    "{name} — консоль",
    # k8s.js: the placement preview of the DevOps kit
    "Traefik: {n} реплика, по одной на рабочем узле.", "Traefik: {n} реплики, по одной на рабочем узле.",
    "Размещение не рассчитано: исправьте параметры.",
    # inv.js: the frame — the tree, «Действия», the panel of recent tasks and alarms
    "требуется вход", "Нет доступных действий", "Показать панель", "Свернуть", "критично", "внимание",
    # racks.js (1.52.0): the live layer of the racks gave up asking
    "нет данных — {n} с",
    # racks.js (1.53.0): the tooltip of a device — its power, state and live values now
    "включено", "выключено", "питание неизвестно", "норма", "авария", "нет данных", "нагрузка {n} %",
    "порты со связью: {up} из {total}", "трафик: {what}", "{n} кбит/с", "{n} Мбит/с", "{n} Гбит/с",
    "диски заняты до {n} %", "пути: {up} из {total} рабочих", "{name}: {up} из {total}",
)


def translations(page: str | None = None) -> dict[str, str]:
    """The scripts' texts in the language of the request (an empty dict in Russian); ``page`` — the page's own
    scripts (none has words of its own since 1.51.0)."""
    if i18n.current() == i18n.SOURCE:
        return {}
    return {s: i18n.t(s) for s in TEXTS}
