# SPDX-License-Identifier: BUSL-1.1
"""Jinja2 environment, formatting filters, navigation and the page() helper."""

from __future__ import annotations

import datetime as dt
import functools
import math
import os
import re
import secrets
from pathlib import Path
from typing import Any

import jinja2
import markupsafe
from aiohttp import web

from tulpar import evi, ext, realms
from tulpar.web import app as core

from .. import __version__, i18n
from . import access, draw, draw_racks, js_texts

TEMPLATES = Path(__file__).parent / "templates"

# sidebar: (group, [(id, title, url)])
NAV = [
    (
        "Состояние",
        [("dashboard", "Обзор", "/"), ("monitoring", "Мониторинг", "/monitoring"), ("alerts", "Оповещения", "/alerts"),
         ("notify", "Уведомления", "/notify"), ("oncall", "Дежурство", "/oncall"), ("gsm", "GSM", "/gsm"),
         ("hardware", "Оборудование", "/hardware"), ("racks", "Стойки", "/racks")],
    ),
    (
        "Виртуализация",
        [("guests", "Виртуальные машины", "/guests"), ("pools", "Пулы ресурсов", "/pools"),
         ("inventory", "Папки и метки", "/inventory"), ("pvestorage", "Хранилища", "/storages"),
         ("network", "Сеть", "/network"),
         ("pvebackup", "Резервное копирование", "/backup"), ("pvetasks", "Задачи", "/tasks"),
         ("pvenodes", "Узлы", "/nodes"), ("vdi", "VDI", "/vdi")],
    ),
    (
        "Управление",
        [
            ("quickstart", "Быстрый старт", "/quickstart"),     # 1.15.0 (docs/STAGE15.md §5)
            ("components", "Компоненты", "/components"),
            ("site", "Площадка", "/site"),
            ("controllers", "Контроллеры", "/controllers"),     # 1.20.0 (docs/STAGE20.md §6)
            ("topology", "Площадки и кластеры", "/topology"),
            ("provision", "Серверы", "/provision"),
            ("availability", "Группы доступности", "/availability"),
            ("san", "СХД (SAN)", "/san"),
            ("hoststore", "HostStore SDS", "/hoststore"),
            ("services", "Сервисы", "/services"),
            ("apps", "Веб-управление прикладным ПО", "/apps"),
            ("fabric", "Сетевая фабрика", "/fabric"),
            ("k8s", "Kubernetes", "/k8s"),
            ("tuning", "Оптимизация узлов", "/tuning"),
            ("wizard", "Мастер развёртывания", "/wizard"),
            ("migration", "Миграция", "/migration"),       # 1.45.0: the waves; the VMware wizard inside it
        ],
    ),
    (
        "Аналитика",
        [("metrics", "Метрики", "/metrics"), ("metrics_explore", "Все метрики", "/metrics/explore"),
         ("ai", "ИИ-аналитика", "/ai"), ("ai_duty", "ИИ-дежурный", "/ai/duty"), ("drs", "DRS", "/drs"),
         ("automation", "Автоматизация", "/automation")],
    ),
    ("Конфигурации и CI/CD", [("cm_ansible", "Ansible", "/cm/ansible"), ("cm_puppet", "Puppet", "/cm/puppet"),
                              ("cm_jenkins", "Jenkins", "/cm/jenkins")]),
    ("Операции", [("jobs", "Задания", "/jobs"), ("journal", "Журнал аудита", "/journal")]),
    ("Отчётность", [("reports", "Отчёты", "/reports")]),
    # ПСИ, «Обновления» and «О продукте» are in the service console (docs/STAGE18.md §6), its link last
    ("Система", [("security", "Безопасность", "/security"), ("settings", "Настройки", "/settings"),
                 ("licence", "Лицензирование", "/licence"), ("help", "Справка", "/help"),
                 ("service", "Сервисная консоль", "svc:")]),
]
# the page module of an entry of a closed module: the entry is shown only where the module is installed
NAV_MODULE = {"oncall": "oncall", "pvebackup": "backup", "vdi": "vdi", "provision": "provision",
              "availability": "availability", "san": "san", "hoststore": "hoststore", "services": "services",
              "apps": "apps", "fabric": "fabric", "k8s": "k8s", "tuning": "tuning", "migration": "migration",
              "ai": "ai",
              "ai_duty": "ai_duty", "drs": "drs", "automation": "automation", "cm_ansible": "cm_ansible",
              "cm_puppet": "cm_puppet", "cm_jenkins": "cm_jenkins", "reports": "reports", "acceptance": "acceptance",
              "updates": "updates", "gsm": "gsm", "controllers": "controllers"}


def _installed(nav: list) -> list:
    """The menu of this installation: the entries of closed modules that are not installed are left out, then the
    groups left empty (docs/STAGE17.md §4)."""
    out = []
    for group, items in nav:
        kept = [it for it in items if it[0] not in NAV_MODULE or ext.has(f"ozek.web.views.{NAV_MODULE[it[0]]}")]
        if kept:
            out.append((group, kept))
    return out


NAV = _installed(NAV)
# 1.18.0: a page's place in the menu — its section and its entry — for the breadcrumbs (docs/STAGE18.md §3)
NAV_ITEM = {i: (g, label, url) for g, items in NAV for (i, label, url) in items}
# the privilege a sidebar entry needs (the rest: «view»)
NAV_PRIV = {"wizard": "site.manage", "quickstart": "site.manage", "migration": "migrate.run", "journal": "audit.read",
            "settings": "settings.manage", "security": "security.manage", "metrics_explore": "metrics.explore",
            "updates": "updates.manage"}
# the entries a user of some clusters does not get: pages of the whole site (not in access.OPEN_READ, 1.13.2)
NAV_ROOT = {i for _g, items in NAV for (i, _t, href) in items if href.startswith("/") and not access.open_read(href)}
# the two consoles of the controller (docs/STAGE18.md §6): each links to the other on the same address
CONSOLE_PORT = int(os.environ.get("OZEK_CONSOLE_PORT", "8443"))
SERVICE_PORT = int(os.environ.get("OZEK_SERVICE_PORT", "5480"))


def base_url(request: web.Request, port: int) -> str:
    """``https://<the address the browser used>:<port>`` — the other console of the same controller."""
    host = request.host or "localhost"
    if host.startswith("["):
        name = host[:host.index("]") + 1] if "]" in host else host
    else:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return f"https://{name}:{port}"

STATE_LABELS = {
    "enabled": ("ok", "включён"),
    "disabled": ("muted", "отключён"),
    "failed": ("crit", "ошибка"),
    "enabling": ("run", "включается…"),
    "disabling": ("run", "отключается…"),
    "single-node": ("muted", "одиночный узел"),
    "succeeded": ("ok", "успешно"),
    "running": ("run", "выполняется"),
    "queued": ("muted", "в очереди"),
    "cancelled": ("warn", "отменено"),
    "passed": ("ok", "пройдена"),
    "skipped": ("muted", "не применима"),
    "online": ("ok", "в сети"),
    "offline": ("crit", "не в сети"),
    "unknown": ("muted", "неизвестно"),
    "available": ("ok", "доступно"),
    "unavailable": ("crit", "недоступно"),
    "firing": ("crit", "активно"),
    "resolved": ("ok", "устранено"),
    "warning": ("warn", "предупреждение"),
    "critical": ("crit", "критично"),
    "ok": ("ok", "норма"),
    "warn": ("warn", "внимание"),
    "crit": ("crit", "авария"),
    "nodata": ("muted", "нет данных"),
    "accepted": ("ok", "принято"),
    "rejected": ("crit", "не принято"),
    "HEALTH_OK": ("ok", "HEALTH_OK"),
    "HEALTH_WARN": ("warn", "HEALTH_WARN"),
    "HEALTH_ERR": ("crit", "HEALTH_ERR"),
    "stopped": ("muted", "остановлена"),
    "maintenance": ("warn", "обслуживание"),
    "requested": ("run", "переводится в обслуживание"),
    "violations": ("warn", "нарушения"),
    "conflict": ("crit", "конфликт"),
    "empty": ("muted", "нет членов"),
}


UNITS = {"ru": ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ"), "kk": ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ"),
         "en": ("B", "KiB", "MiB", "GiB", "TiB", "PiB")}


def fmt_bytes(v: Any) -> str:
    """A size in the units of the language (ГиБ, GiB)."""
    try:
        n = float(v)
    except (TypeError, ValueError):
        return "—"
    units = UNITS.get(i18n.current(), UNITS["ru"])
    for i, unit in enumerate(units):
        if abs(n) < 1024 or i == len(units) - 1:
            # the language's decimal mark: «64,0 ГиБ», «64.0 GiB»
            return f"{n:.0f} {unit}" if i == 0 else f"{i18n.number(round(n, 1), 1)} {unit}"
        n /= 1024
    return "—"


def fmt_pct(v: Any, digits: int = 0) -> str:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return "—"
    if math.isnan(f):
        return "—"
    return f"{i18n.number(round(f, digits), digits)}%"      # «12,5%» in Russian and Kazakh, «12.5%» in English


def fmt_ts(v: Any, fmt: str | None = None) -> str:
    """A moment in the site's zone: «17.11.2026 08:30» in Russian and Kazakh, ISO in English."""
    fmt = fmt or ("%Y-%m-%d %H:%M" if i18n.current() == "en" else "%d.%m.%Y %H:%M")
    if v in (None, "", 0):
        return "—"
    try:
        if isinstance(v, str):
            d = dt.datetime.fromisoformat(v)
        else:
            d = dt.datetime.fromtimestamp(float(v))
        return d.astimezone().strftime(fmt)
    except (TypeError, ValueError, OSError):
        return str(v)


def fmt_duration(seconds: Any) -> str:
    try:
        s = int(float(seconds))
    except (TypeError, ValueError):
        return "—"
    if s < 0:
        return "—"
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    if d:
        return i18n._("{d} д {h} ч", d=d, h=h)
    if h:
        return i18n._("{h} ч {m} мин", h=h, m=m)
    if m:
        return i18n._("{m} мин", m=m)
    return i18n._("{s} с", s=s)


def fmt_ago(ts: Any, now: float | None = None) -> str:
    try:
        t = float(ts)
    except (TypeError, ValueError):
        return "—"
    import time as _t

    delta = (now or _t.time()) - t
    if delta < 60:
        return i18n._("только что")
    return i18n._("{duration} назад", duration=fmt_duration(delta))


# --- what the cluster reports, in the words of the console -----------------------------------------------------------

TASK_TYPES = {
    "qmcreate": "Создание ВМ", "qmstart": "Запуск ВМ", "qmstop": "Остановка ВМ", "qmshutdown": "Выключение ВМ",
    "qmreboot": "Перезагрузка ВМ", "qmreset": "Сброс ВМ", "qmsuspend": "Приостановка ВМ", "qmpause": "Пауза ВМ",
    "qmresume": "Возобновление ВМ", "qmdestroy": "Удаление ВМ", "qmclone": "Клонирование ВМ",
    "qmigrate": "Миграция ВМ", "qmmigrate": "Миграция ВМ", "qmconfig": "Изменение ВМ", "qmtemplate": "ВМ → шаблон",
    "qmsnapshot": "Снимок ВМ", "qmrollback": "Откат ВМ к снимку", "qmdelsnapshot": "Удаление снимка ВМ",
    "qmmove": "Перенос диска ВМ", "qmrestore": "Восстановление ВМ", "qmremotemigrate": "Миграция ВМ в другой кластер",
    "qmresize": "Изменение размера диска", "resize": "Изменение размера диска", "move_volume": "Перенос тома",
    "vzcreate": "Создание контейнера", "vzstart": "Запуск контейнера", "vzstop": "Остановка контейнера",
    "vzshutdown": "Выключение контейнера", "vzreboot": "Перезагрузка контейнера",
    "vzsuspend": "Приостановка контейнера", "vzresume": "Возобновление контейнера",
    "vzdestroy": "Удаление контейнера", "vzmigrate": "Миграция контейнера", "vzclone": "Клонирование контейнера",
    "vztemplate": "Контейнер → шаблон", "vzsnapshot": "Снимок контейнера", "vzrollback": "Откат контейнера к снимку",
    "vzdelsnapshot": "Удаление снимка контейнера", "vzrestore": "Восстановление контейнера",
    "vzmount": "Подключение тома контейнера", "vzumount": "Отключение тома контейнера",
    "vzdump": "Резервное копирование", "imgdel": "Удаление образа", "imgcopy": "Копирование образа",
    "download": "Загрузка файла", "aptupdate": "Обновление списка пакетов", "startall": "Запуск всех ВМ",
    "stopall": "Остановка всех ВМ", "suspendall": "Приостановка всех ВМ",
    "migrateall": "Миграция всех ВМ", "srvstart": "Запуск службы", "srvstop": "Остановка службы",
    "srvrestart": "Перезапуск службы", "srvreload": "Перечитывание настроек службы", "hamigrate": "Миграция (HA)",
    "harelocate": "Перемещение (HA)", "hastart": "Запуск (HA)", "hastop": "Остановка (HA)",
    "reboot": "Перезагрузка узла", "shutdown": "Выключение узла", "auth-realm-sync": "Синхронизация каталога",
    "acmenewcert": "Выпуск сертификата", "acmerenew": "Продление сертификата",
    "acmerefresh": "Обновление сертификата", "vncproxy": "Консоль", "vncshell": "Консоль узла",
    "spiceproxy": "Консоль SPICE", "spiceshell": "Консоль узла", "termproxy": "Терминал", "zfscreate": "Создание ZFS",
    "lvmcreate": "Создание LVM", "lvmthincreate": "Создание LVM-thin", "dircreate": "Создание каталога хранилища",
    "cephcreateosd": "Ceph: создание OSD", "cephdestroyosd": "Ceph: удаление OSD",
    "cephcreatemon": "Ceph: создание монитора", "cephdestroymon": "Ceph: удаление монитора",
    "cephcreatemgr": "Ceph: создание менеджера", "cephcreatepool": "Ceph: создание пула",
    "cephdestroypool": "Ceph: удаление пула", "cephcreatefs": "Ceph: создание CephFS",
    "cephcreatemds": "Ceph: создание MDS", "cephinstall": "Ceph: установка", "diskinit": "Инициализация диска",
    "wipedisk": "Очистка диска", "reloadnetworkall": "Применение настроек сети", "pull_file": "Загрузка файла",
    "pbs-download": "Загрузка из резервной копии", "fstrim": "Освобождение места (fstrim)"
}
CONTENT_TYPES = {
    "images": "диски ВМ", "rootdir": "диски контейнеров", "iso": "образы ISO", "vztmpl": "шаблоны контейнеров",
    "backup": "резервные копии", "snippets": "фрагменты конфигурации", "import": "образы для импорта"
}
STORAGE_TYPES = {
    "dir": "каталог", "lvm": "LVM", "lvmthin": "LVM-thin", "rbd": "Ceph RBD", "cephfs": "CephFS", "zfspool": "ZFS",
    "zfs": "ZFS over iSCSI", "nfs": "NFS", "cifs": "SMB/CIFS", "pbs": "EVI Backup Server", "iscsi": "iSCSI",
    "iscsidirect": "iSCSI (напрямую)", "esxi": "импорт ESXi", "btrfs": "BTRFS", "glusterfs": "GlusterFS",
    "hoststore": "HostStore SDS"
}
SERVICES = {
    "pve-cluster": "Файловая система кластера", "pvedaemon": "Служба API", "pveproxy": "Веб-служба API",
    "pvestatd": "Сбор состояния", "pvescheduler": "Планировщик заданий", "pve-firewall": "Межсетевой экран",
    "pve-ha-crm": "HA: менеджер кластера", "pve-ha-lrm": "HA: менеджер узла", "spiceproxy": "Прокси SPICE",
    "pvefw-logger": "Журнал межсетевого экрана", "pvebanner": "Приветствие консоли узла",
    "pvenetcommit": "Применение настроек сети", "pve-guests": "Автозапуск ВМ",
    "pve-lxc-syscalld": "Системные вызовы контейнеров", "pve-daily-update": "Ежедневное обновление",
    "pve-storage": "Хранилища", "proxmox-firewall": "Межсетевой экран (nftables)",
    "proxmox-backup": "Служба резервного копирования", "proxmox-backup-proxy": "Веб-служба резервного копирования"
}
_KERNEL_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?(?:-\d+)?)(?:-pve|-pmx)?\b")
_VERSION_RE = re.compile(r"(?:pve-manager|proxmox-ve)/(\d+(?:\.\d+)*)")


_BACKUP_RE = re.compile(r"(?:^|[/:])vzdump-(qemu|lxc|openvz)-(\d+)-(\d{4})_(\d{2})_(\d{2})-(\d{2})_(\d{2})_(\d{2})"
                        r"\.([\w.]+)$")


def _guest_notes(v: Any) -> str:
    """A guest's notes without the mark of the request that made it («Idempotency-Key: …», ozek.guests.lifecycle)."""
    from ..guests.lifecycle import unmarked
    return unmarked(None if isinstance(v, jinja2.Undefined) else v)


def volume_label(v: Any) -> str:
    """A backup file of the cluster (``pbs:backup/vzdump-qemu-101-2026_11_01-02_00_00.vma.zst``) as people read it:
    ``pbs: резервная копия ВМ 101 от 2026-11-01 02:00:00 (vma.zst)``; other volumes as they are."""
    s = str(v or "")
    m = _BACKUP_RE.search(s)
    if not m:
        return s
    store = s.split(":", 1)[0] + ": " if ":" in s else ""
    when = f"{m.group(3)}-{m.group(4)}-{m.group(5)} {m.group(6)}:{m.group(7)}:{m.group(8)}"
    said = i18n._("резервная копия ВМ {vmid} от {when} ({fmt})", vmid=m.group(2), when=when, fmt=m.group(9)) \
        if m.group(1) == "qemu" else \
        i18n._("резервная копия контейнера {vmid} от {when} ({fmt})", vmid=m.group(2), when=when, fmt=m.group(9))
    return store + said


def _archives(v: Any) -> str:
    """Archive names of backups inside a message (errors of copy runs) as people read them."""
    backup = ext.module("ozek.backup")
    return backup.humanize(v) if backup is not None else str(v or "")


def volume_confirm(v: Any) -> str:
    """What to type to delete a volume: the file name, for a backup — its date and time (``2026-11-01 02:00``)."""
    s = str(v or "")
    m = _BACKUP_RE.search(s)
    if m:
        return f"{m.group(3)}-{m.group(4)}-{m.group(5)} {m.group(6)}:{m.group(7)}"
    return s.split("/")[-1].split(":")[-1]


def task_label(t: Any) -> str:
    """The task type of the cluster (``qmstart``) as the console says it (``Запуск ВМ``)."""
    t = str(t or "")
    if t in TASK_TYPES:
        return i18n._(TASK_TYPES[t])
    if t.startswith("qm"):
        return i18n._("ВМ: {task}", task=t[2:])
    if t.startswith("vz"):
        return i18n._("контейнер: {task}", task=t[2:])
    return t.replace("pve", "") or i18n._("Задача")


def content_label(v: Any) -> str:
    return ", ".join(i18n._(CONTENT_TYPES[x.strip()]) if x.strip() in CONTENT_TYPES else x.strip()
                     for x in str(v or "").split(",") if x.strip())


def storage_type_label(v: Any) -> str:
    k = str(v or "")
    return i18n._(STORAGE_TYPES[k]) if k in STORAGE_TYPES else k


def service_label(name: Any) -> str:
    """A unit of the platform by what it does; other units (corosync, chrony, sshd …) by their names."""
    n = str(name or "")
    return i18n._(SERVICES[n]) if n in SERVICES else n


def kernel_label(v: Any) -> str:
    """``Linux 6.17.2-1-pve #1 SMP … PMX …`` → ``6.17.2-1``."""
    m = _KERNEL_RE.search(str(v or ""))
    return m.group(1) if m else str(v or "—")


def version_label(v: Any) -> str:
    """``pve-manager/9.2.1/…`` → ``EVI 9.2.1``; anything else as it is."""
    s = str(v or "")
    m = _VERSION_RE.search(s)
    return f"EVI {m.group(1)}" if m else (s or "—")


def badge_class(state: Any) -> str:
    return STATE_LABELS.get(str(state), ("muted", str(state)))[0]


def badge_text(state: Any) -> str:
    """A state's word in the person's language; a state the console does not know — as it is."""
    if str(state) in STATE_LABELS:
        return i18n._(STATE_LABELS[str(state)][1])
    return str(state) if state not in (None, "") else "—"


def public_text(v: Any) -> Any:
    """Every value a page shows: a text the console made in Russian elsewhere — a label, a state, a message of an
    operation — in the person's language (``i18n.t``: a msgid, or a pattern of one; docs/STAGE18.md §2.2); a person's
    own text marked ``|data`` (a name, a description, a value of a form) and markup as they are; the platform's own
    directory reads «@evi» to people (``tulpar.realms``); forms take both names back (``realms.canonical``)."""
    if type(v) is str:
        v = i18n.t(v)
    if isinstance(v, str):
        out = evi.public_text(str(v))    # the base system's words under the platform's (tulpar.evi.public_text)
        if out != v:
            # already escaped markup stays markup: the replacement only swaps words, it adds no markup of its own
            return markupsafe.Markup(out) if isinstance(v, markupsafe.Markup) else out  # noqa: S704  # nosec B704
    return v


_TAG = re.compile(r"(</?[a-zA-Z][^<>]*>)")


@functools.lru_cache(maxsize=8192)
def _quoted(text: str) -> str:
    """A msgid or a translation with its quotes outside tags as entities: it may stand in an attribute
    (``title="{{ _('…') }}"``) — a translation's «"» never ends the attribute."""
    parts = _TAG.split(text)
    return "".join(p if i % 2 else p.replace('"', "&#34;").replace("'", "&#39;") for i, p in enumerate(parts))


def _markup(text: str, fallback: str, values: dict[str, Any]) -> markupsafe.Markup:
    try:  # our catalogues are markup; the values are escaped by Markup.format
        return markupsafe.Markup(_quoted(text)).format(**values)  # noqa: S704  # nosec B704
    except (KeyError, IndexError, ValueError, AttributeError):  # a broken translation: the template's own text
        return markupsafe.Markup(_quoted(fallback)).format(**values)  # noqa: S704  # nosec B704


def say(msgid: str, **values: Any) -> markupsafe.Markup:
    """A template's own text in the person's language (docs/STAGE18.md §2.1), like Jinja's ``{% trans %}``: the msgid
    and its translation are markup of ours (``<b>``, a link), the values put in are shown as any value of a page
    (:func:`public_text`) and escaped — a name stays a name, a macro's markup stays markup."""
    context = values.pop("_ctx", None)
    return _markup(i18n._(msgid, _ctx=context), msgid, {k: public_text(v) for k, v in values.items()})


def nsay(one: str, few: str, many: str, n: int, **values: Any) -> markupsafe.Markup:
    """:func:`say` of a text with the number ``n`` (``{n}``): ``ngettext("{n} узел", "{n} узла", "{n} узлов", k)``."""
    values.setdefault("n", n)
    return _markup(i18n.nform(one, few, many, n), (one, few, many)[i18n.plural_index(i18n.SOURCE, n)],
                   {k: public_text(v) for k, v in values.items()})


def setup(app: web.Application) -> jinja2.Environment:
    app["said_lines"] = i18n.lines          # a running job's new log lines in the reader's language (tulpar.web.app)
    from .views.jobs import log_allowed
    app["job_log_allowed"] = log_allowed    # … and who may read them (SVC-04)
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)),
        autoescape=jinja2.select_autoescape(["html", "svg"], default_for_string=True),
        undefined=jinja2.ChainableUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        finalize=public_text,
    )
    def defined(fn):  # a missing attribute (PVE omits keys) formats as «—», never as an error page
        def wrapper(v, *a, **kw):
            return fn(None if isinstance(v, jinja2.Undefined) else v, *a, **kw)
        return wrapper

    env.filters.update(
        bytes=defined(fmt_bytes),
        pct=defined(fmt_pct),
        ts=defined(fmt_ts),
        dur=defined(fmt_duration),
        ago=defined(fmt_ago),
        badge_class=badge_class,
        badge_text=badge_text,
        realm=realms.realm_public,
        task=task_label,
        content=content_label,
        storage_type=storage_type_label,
        service=service_label,
        kernel=kernel_label,
        evi_version=version_label,
        volume=volume_label,
        volume_confirm=volume_confirm,
        archives=_archives,
        tagclass=_tagclass,
        notes=_guest_notes,
    )
    # pages rendered without a session context (error pages) show the full menu; page() passes the real «can»
    # a page of a closed module is offered only where the module is installed (docs/STAGE17.md §4)
    env.globals["has_page"] = lambda name: ext.has(f"ozek.web.views.{name}")
    env.globals.update(version=__version__, NAV=NAV, nav_priv=NAV_PRIV, nav_root=NAV_ROOT, SVC=False,
                       can=lambda *_a, **_k: True, can_root=lambda *_a, **_k: True, roles=[])
    # 1.18.0: the languages (docs/STAGE18.md §2.1) — the texts of the templates in _(), a number by the language
    env.globals.update(_=say, ngettext=nsay, t=i18n.t, LANGS=i18n.LANGS, LANG_NAMES=i18n.NAMES, num=i18n.number,
                       js_texts=js_texts.translations)     # the words of the scripts (i18n.js: ozekT)
    env.filters["t"] = i18n.t
    env.filters["data"] = i18n.data         # a person's own text: as it is in every language
    env.globals["draw"] = draw              # 1.21.0: the drawings (docs/STAGE21.md §4)
    env.globals["racks_draw"] = draw_racks  # 1.52.0: racks and devices (docs/superpowers/specs/…-device-visualization)
    # 1.25.0: every form's own key — sent as the API's Idempotency-Key, a second submit of it is the first answer
    env.globals["new_idem"] = lambda: secrets.token_urlsafe(12)
    app["jinja"] = env
    return env


def _tagclass(color: Any) -> str:
    """The palette class of a tag colour (docs/STAGE14.md §4.2)."""
    from ..inventory.tags import palette_class
    return palette_class(str(color) if color else None)


def flash(request: web.Request, kind: str, text: str) -> None:
    sess = request.get("session")
    if sess is not None:
        msgs = getattr(sess, "flash", None)
        if msgs is None:
            msgs = []
            sess.flash = msgs
        msgs.append((kind, text))


def _pop_flash(request: web.Request) -> list[tuple[str, str]]:
    sess = request.get("session")
    if sess is None:
        return []
    msgs = list(getattr(sess, "flash", None) or [])
    if msgs:
        sess.flash = []
    return msgs


def render(request: web.Request, template: str, **ctx: Any) -> str:
    env: jinja2.Environment = request.app["jinja"]
    ctx.setdefault("lang", i18n.current())
    ctx.setdefault("theme", request.get("theme", "auto") if hasattr(request, "get") else "auto")
    return env.get_template(template).render(**ctx)


def svc_crumbs(active: str, title: str) -> list[dict]:
    """The breadcrumbs of a page of the service console: the console, the page."""
    head = {"label": i18n._("Сервисная консоль"), "href": "/"}
    return [head] if active == "svc_summary" else [head, {"label": i18n.t(title)}]


def crumbs(active: str, title: str | None) -> list[dict]:
    """The breadcrumbs of a page (docs/STAGE18.md §3): its section, its entry of the menu and the page itself, said in
    the person's language — a page of an object passes its own (``crumbs=``)."""
    if active not in NAV_ITEM:
        return []
    group, label, url = NAV_ITEM[active]
    out = [{"label": i18n._(group)}]
    if title and title != label:
        out.append({"label": i18n._(label), "href": url})
    out.append({"label": i18n.t(title or label)})
    return out


def page(
    request: web.Request, template: str, *, title: str, active: str, status: int = 200, **ctx: Any
) -> web.Response:
    from . import data

    sess = request.get("session")
    grants = request.get("grants") or getattr(sess, "grants", None)

    def can(priv: str, cluster: str | None = None) -> bool:
        """For templates: show an action only to whoever may do it (the server checks again)."""
        if grants is None:
            return True
        from ..security import rbac
        return grants.allowed(priv, rbac.scopes_of(cluster)) if (priv in rbac.GLOBAL or cluster) else \
            grants.anywhere(priv)

    in_tab = request.headers.get("Sec-Fetch-Dest") == "iframe"      # a page of a workspace tab: no frame of its own
    svc = bool(request.app.get("svc"))
    from ..security import rbac
    base = {
        "user": request.get("user"),
        "crumbs": svc_crumbs(active, title) if svc else crumbs(active, title),
        "rec": None,
        "is_admin": grants is None or set(rbac.PRIVILEGES) <= set(grants.by_scope.get("/", ())),
        "console_base": base_url(request, CONSOLE_PORT),
        "svc_base": base_url(request, SERVICE_PORT),
        "csrf": getattr(sess, "csrf", ""),
        # the address of an upload form: a one-time token, not the session's (AUTH-10, XSS-03)
        "upload_token": lambda path: core.upload_token(sess, path) if sess is not None else "",
        "can": can,
        "can_root": lambda priv: grants is None or grants.allowed(priv, ()),
        "nav_priv": NAV_PRIV,
        "roles": list(getattr(grants, "roles", ()) or ()),
        "title": title,
        "active": active,
        "flash": _pop_flash(request),
        "path": request.path,
        "chrome": data.chrome(request),
        "guide_href": _guide_href(request),     # 1.40.0: the «?» — the page's section of the administrator's guide
    }
    if base["user"] and not in_tab and not svc:
        from .views import frame
        base["rec"] = frame.recent(request)
    base.update(ctx)
    html = render(request, template, **base)
    if grants is not None:
        html = hide_unreachable(request, hide_forbidden(html, grants), grants)
    return web.Response(
        text=html, content_type="text/html", charset="utf-8", status=status, headers={"Cache-Control": "no-store"}
    )


def _guide_href(request: web.Request) -> str:
    from .views import guide
    return guide.href_for(request)


FORM_RE = re.compile(r'<form\b[^>]*\bmethod="post"[^>]*>.*?</form>', re.S | re.I)
ACTION_RE = re.compile(r'\baction="([^"]*)"')


LINK_RE = re.compile(r'<a\b([^>]*?)\shref="(/[^"]*)"([^>]*)>', re.I)


def hide_unreachable(request: web.Request, html: str, grants: Any) -> str:
    """A link to a page the session may not open (by the access rule of its path and the object in it) loses its
    address: its text stays, «Недостаточно прав» on hover, nothing to click. Before 1.13.2 a user of one cluster met
    tabs, tiles, links of the help and of the recovery procedures that ended in «Недостаточно прав». The server
    checks again; a session with every privilege at «/» is left as it is."""
    from ..security import rbac
    from . import access

    if set(rbac.PRIVILEGES) <= set(grants.by_scope.get("/", ())):
        return html
    memo: dict[str, bool | None] = {}

    def repl(m: re.Match) -> str:
        href = m.group(2).replace("&amp;", "&")
        if href not in memo:
            memo[href] = access.may_open(request, grants, href)
        if memo[href] is not False:
            return m.group(0)
        rest = m.group(1) + m.group(3)
        title = "" if re.search(r"\stitle=", rest) else f' title="{markupsafe.escape(i18n._("Недостаточно прав"))}"'
        return f'<a{rest}{title} aria-disabled="true">'

    return LINK_RE.sub(repl, html)


def hide_forbidden(html: str, grants: Any) -> str:
    """Remove every POST form the session may not submit (by the access rule of its action and the cluster in the
    path): read-only users see no buttons that would end in «недостаточно прав». The server checks again."""
    from . import access

    def repl(m: re.Match) -> str:
        a = ACTION_RE.search(m.group(0)[:m.group(0).find(">") + 1])
        if not a:
            return m.group(0)
        rule = access.change_rule(a.group(1).replace("&amp;", "&"))
        if rule is None:  # public (logout) or an unknown target: the middleware decides
            return m.group(0)
        priv, params = rule
        return m.group(0) if access.may(grants, priv, params.get("cluster")) else ""

    return FORM_RE.sub(repl, html)


def fragment(request: web.Request, template: str, **ctx: Any) -> web.Response:
    """A partial block for live refresh (ui.js data-refresh)."""
    html = render(request, template, **ctx)
    sess = request.get("session")
    grants = request.get("grants") or getattr(sess, "grants", None)
    if grants is not None:
        html = hide_unreachable(request, html, grants)
    return web.Response(text=html, content_type="text/html", charset="utf-8", headers={"Cache-Control": "no-store"})


def redirect(location: str) -> web.HTTPFound:
    return web.HTTPFound(location)
