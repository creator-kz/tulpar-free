# Tulpar VE — бесплатная редакция (открытое ядро)

Исходный код открытого ядра Tulpar VE 1.55.0: виртуализация и базовый мониторинг — бесплатная редакция для
площадок до 6 процессорных сокетов. Дерево выгружено из основного репозитория (коммит `c556522`, 2026-12-10):
только файлы ядра и файлы других авторов, которые оно несёт; закрытых модулей коммерческой редакции здесь нет —
ядро обращается к ним по имени и работает без них.

* **Лицензия** — Business Source License 1.1 (`LICENSE`): производственное использование — на площадках до 6
  установленных физических сокетов; через четыре года после публикации версии (для 1.55.0 — 2030-12-10) её код
  переходит под GNU GPL v3 или новее.
* **Чужие файлы** — со своими лицензиями (`NOTICE`).
* **Что внутри** — `src/tulpar` (платформа: seed площадки, развёртывание, отчёты узлов), `src/ozek` (веб-консоль,
  API, мониторинг), `ansible` (роли и плейбуки ядра), `packaging/systemd` (службы).
* **Выгрузка** — `EXPORT.json`: коммит, версия, дата, число файлов и сумма дерева.

Пакеты и образ собирает поставщик; коммерческая редакция (все функции, лицензия по сокетам) — по договору.

---

# Tulpar VE — the free edition (the open core)

The source of the open core of Tulpar VE 1.55.0: virtualization and basic monitoring — the free edition for sites
of up to 6 CPU sockets. Exported from the main repository (commit `c556522`, 2026-12-10): the files of the core
and the files of others it carries; the closed modules of the commercial edition are not here — the core asks for
them by name and works without them. Licence: the Business Source License 1.1 (`LICENSE`) — production use on sites
of up to 6 installed physical sockets; four years after a version is published (2030-12-10 for 1.55.0) its code
is under the GNU GPL v3 or later. Files of others keep their licences (`NOTICE`).
