# SPDX-License-Identifier: BUSL-1.1
"""Мастер развёртывания: describe the site step by step (server-side draft) and start the first deployment.

Steps: 1 Площадка → 2 Сеть → 3 Узлы → 4 Компоненты → 5 Параметры → 6 Проверка → 7 Запуск.

The draft lives next to the seed (``site.draft.yaml``, mode 0600, atomic writes) as
``{"wizard": meta, "seed": seed}``. ``seed`` only receives step data that passed validation («Далее →»);
values of a step left with errors («← Назад») and an edited node table (add/delete row, connect by root
password) are kept as raw form values in ``meta.pending`` until the step is saved. Keys the wizard does not
edit (install, guests, node interfaces, extra corosync rings, …) are preserved as they are.
The last step writes the seed (the previous file is kept as ``site.yaml.<time>.bak``) and starts the deploy
job exactly like ``POST /api/deploy``.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import datetime as dt
import functools
import ipaddress
import logging
import os
import platform
import re
import socket
import tempfile
import zoneinfo
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from aiohttp import web

from tulpar.config import (
    API_VERSION,
    SeedError,
    all_guests,
    load_schema,
    load_seed_file,
    resolve,
    strict_validator,
    summarize,
)
from tulpar.config.resolve import ARCH_MAP, SLOT_SPAN
from tulpar.lifecycle import COMPONENTS, ORDER
from tulpar.web import app as core

from ... import yamlbound
from .. import data, fields, render

log = logging.getLogger("ozek.web")

INTERFACES = Path("/etc/network/interfaces")
RESOLV = Path("/etc/resolv.conf")
# the local repository of an offline installation image (the package tulpar-repo): what an offline site installs from
OFFLINE_REPO = Path("/usr/share/tulpar/repo")
DRAFT_NAME = "site.draft.yaml"
DEFAULT_TZ = "Asia/Almaty"
MAX_NODES = 120  # = nodes.maxItems of the seed schema (1…120 nodes over 1…3 sites, docs/STAGE1.md)
MAX_VALUE = 32 * 1024  # YAML parameters (step 5)
MAX_FIELD = 4096  # any other single input
LAST = 7

HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
DOMAIN_RE = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
NTP_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}"
    r"[A-Za-z0-9])?)*\.?$"
)
MAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
TZ_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
SERIAL_PLACEHOLDERS = {
    "",
    "0",
    "none",
    "default string",
    "to be filled by o.e.m.",
    "system serial number",
    "not specified",
    "not applicable",
    "n/a",
    "0123456789",
}

STEPS: list[dict[str, Any]] = [
    {
        "n": 1,
        "id": "site",
        "title": "Площадка",
        "desc": "Имя и DNS-домен площадки, часовой пояс, NTP и DNS, адрес для уведомлений и режим установки пакетов.",
        "help": "Имя и домен задают имена всех систем: узлы получают имена <узел>.<домен>, служебные ВМ "
        "— dns01.<домен>, dc01.<домен> и т. д. Имя кластера по умолчанию — имя площадки.\n"
        "Режим online: пакеты ставятся из репозиториев EVI и Debian в интернете. Режим offline: "
        "удалённые репозитории отключаются, используется репозиторий с установочного ISO.\n"
        "NTP и DNS нужны узлам до развёртывания PowerDNS. Пустые поля — значения по умолчанию.\n"
        "До шага «Запуск» на узлах ничего не меняется: данные хранятся в черновике на этом узле.",
    },
    {
        "n": 2,
        "id": "network",
        "title": "Сеть",
        "desc": "Сеть управления (адреса узлов), служебный блок адресов, выделенные сети Ceph "
        "и второе кольцо corosync.",
        "help": "Сеть управления — подсеть моста vmbr0, в которой находятся адреса узлов. От начала служебного блока "
        "(по умолчанию адрес сети + 20) закрепляются 40 адресов: VIP и балансировщики, DNS, контроллеры "
        "домена, PBS, Kubernetes. Адреса и идентификаторы ВМ не сдвигаются, если компоненты включаются позже.\n"
        "Сети Ceph (public — клиентский трафик, cluster — репликация) и второе кольцо corosync необязательны. "
        "Адрес узла в них получается с тем же смещением, что и в сети управления (узел .11 → .11).\n"
        "С VLAN на узлах создаются интерфейсы vmbr0.<VLAN>. Изменение сети узла применяется с автоматическим "
        "откатом через 120 с, если контроллер потерял связь с узлом.",
    },
    {
        "n": 3,
        "id": "nodes",
        "title": "Узлы",
        "desc": "Узлы кластера: имя, адрес в сети управления, MAC-адреса или серийный номер для автоустановки, "
        "контроллер.",
        "help": "Перечислите все узлы кластера. Адрес узла должен быть в сети управления и вне служебного блока.\n"
        "MAC-адреса или серийный номер нужны, если узлы ставятся с ISO автоматически: при первой загрузке "
        "сервер узнаёт себя по ним и получает имя и адрес из этой таблицы.\n"
        "Контроллер — узел, с которого выполняется развёртывание; это узел, на котором открыта консоль.\n"
        "«Подключить по паролю root» один раз входит на другой узел по SSH, добавляет ему ключ контроллера и "
        "считывает имя, MAC-адреса и серийный номер. Пароль нигде не сохраняется. Отпечаток ключа SSH узла "
        "нужно сверить с его консолью: for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done",
    },
    {
        "n": 4,
        "id": "components",
        "title": "Компоненты",
        "desc": "Что развернуть поверх кластера EVI.",
        "help": "Базовая настройка узлов и кластер EVI (при двух узлах и более) выполняются всегда; "
        "компоненты разворачиваются в порядке зависимостей.\n"
        "Компонент можно включить или отключить позже в разделе «Компоненты»: адреса и идентификаторы ВМ "
        "закреплены за слотами служебного блока и не сдвигаются.",
    },
    {
        "n": 5,
        "id": "params",
        "title": "Параметры",
        "desc": "Основные параметры выбранных компонентов. Пустое поле — значение по умолчанию.",
        "help": "Для каждого выбранного компонента показаны основные параметры, остальные — в блоке «Дополнительные "
        "параметры». Сложные значения задаются в YAML (пример — в пустом поле).\n"
        "При переходе дальше значения проверяются по схеме seed; полная проверка модели (адреса, идентификаторы "
        "ВМ, зависимости) — на шаге «Проверка».\n"
        "Те же параметры потом можно менять на странице компонента в разделе «Компоненты».",
    },
    {
        "n": 6,
        "id": "review",
        "title": "Проверка",
        "desc": "Проверка черновика и план: ошибки, предупреждения, ВМ с адресами, итоговый seed.",
        "help": "Черновик проверяется так же, как командой tulpar plan: схема seed, адреса и пересечения адресов и "
                "идентификаторов, "
        "размещение ВМ, зависимости компонентов.\n"
        "Ошибки нужно исправить на соответствующем шаге; предупреждения развёртывание не блокируют.\n"
        "Адреса ВМ берутся из закреплённых слотов служебного блока.",
    },
    {
        "n": 7,
        "id": "launch",
        "title": "Запуск",
        "desc": "Сохранение seed и запуск развёртывания.",
        "help": "Черновик сохраняется как seed площадки (site.yaml); предыдущая версия остаётся в копии "
        "site.yaml.<время>.bak — её можно сравнить с текущей в разделе «Площадка».\n"
        "Затем запускается задание развёртывания: проверка узлов, базовая настройка, кластер и выбранные "
        "компоненты по порядку. Ход выполнения и журнал — на странице задания.\n"
        "Повторный запуск безопасен: шаги идемпотентны. Пока выполняется другая операция, запуск недоступен.",
    },
]
STEP_BY_N = {s["n"]: s for s in STEPS}

MODES = [
    (
        "online",
        "online — есть доступ в интернет",
        "Пакеты EVI, Ceph и Debian ставятся и обновляются из интернет-репозиториев.",
    ),
    (
        "offline",
        "offline — закрытый контур",
        "Удалённые репозитории отключаются; используется репозиторий с установочного ISO Tulpar. "
        "Комплекту DevOps нужен интернет.",
    ),
]
REPOS = [
    ("no-subscription", "no-subscription — без подписки"),
    ("enterprise", "enterprise — есть подписка EVI"),
    ("test", "test — тестовый репозиторий"),
]

SITE_FIELDS: list[dict[str, Any]] = [
    {
        "name": "name",
        "label": "Имя площадки",
        "placeholder": "dc1",
        "hint": "Короткое имя латиницей: строчные буквы, цифры, дефис. Используется в именах ресурсов и как имя "
        "кластера EVI (первые 15 символов).",
    },
    {
        "name": "domain",
        "label": "DNS-домен",
        "placeholder": "corp.example.kz",
        "hint": "Домен площадки. Узлы и служебные ВМ получают имена <имя>.<домен>; с PowerDNS эта зона "
        "обслуживается на площадке.",
    },
    {
        "name": "timezone",
        "label": "Часовой пояс",
        "placeholder": DEFAULT_TZ,
        "hint": "Имя из базы IANA, например Asia/Almaty, Asia/Aqtobe, Europe/Moscow, UTC. Применяется к узлам и "
        "ВМ.",
    },
    {
        "name": "ntp",
        "label": "NTP-серверы",
        "placeholder": "по умолчанию pool.ntp.org",
        "hint": "Имена или адреса через запятую. Пусто — пул pool.ntp.org; в режиме offline укажите внутренний "
        "сервер времени.",
    },
    {
        "name": "dns",
        "label": "DNS-серверы",
        "placeholder": "по умолчанию шлюз сети управления",
        "hint": "Вышестоящие DNS-серверы (IPv4) через запятую. Нужны узлам до развёртывания PowerDNS; PowerDNS "
        "пересылает им запросы. Пусто — шлюз сети управления.",
    },
    {
        "name": "mailto",
        "label": "Адрес для уведомлений",
        "placeholder": "по умолчанию root@<домен>",
        "hint": "Электронная почта для уведомлений EVI, Ceph и PBS. Пусто — root@<домен площадки>.",
    },
    {
        "name": "repository",
        "label": "Репозиторий EVI",
        "widget": "select",
        "choices": REPOS,
        "hint": "enterprise — только при наличии подписки EVI; без подписки — no-subscription.",
    },
    {
        "name": "mode",
        "label": "Режим установки пакетов",
        "widget": "radio",
        "choices": MODES,
        "hint": "Определяет, откуда узлы и ВМ получают пакеты.",
    },
]

NET_GROUPS: list[dict[str, Any]] = [
    {
        "title": "Сеть управления",
        "fields": [
            {
                "name": "cidr",
                "label": "Подсеть управления (CIDR)",
                "placeholder": "10.10.0.0/24",
                "hint": "Подсеть моста vmbr0 с адресами узлов. Нужна не меньше /26: в ней размещается служебный блок "
                "из 40 адресов.",
            },
            {
                "name": "gateway",
                "label": "Шлюз",
                "placeholder": "10.10.0.1",
                "hint": "Шлюз по умолчанию узлов и ВМ; должен быть в подсети управления.",
            },
            {
                "name": "vlan",
                "label": "VLAN сети управления",
                "placeholder": "без тега",
                "type": "number",
                "hint": "Укажите, только если сеть управления приходит на узлы тегированной (1–4094). "
                "Пусто — без тега.",
            },
            {
                "name": "services_start",
                "label": "Начало служебного блока",
                "placeholder": "по умолчанию адрес сети + 20",
                "hint": "Первый из 40 адресов, закреплённых за VIP, DNS, контроллерами домена, PBS и Kubernetes. "
                "Блок не должен пересекаться с адресами узлов и шлюзом.",
            },
            {
                "name": "manage",
                "label": "Сетью узлов управляет Tulpar",
                "widget": "checkbox",
                "text": "настраивать VLAN-aware vmbr0, bond и VLAN-интерфейсы Ceph на узлах",
                "hint": "Снимите флажок, если сетью узлов управляет заказчик (нестандартная схема) — "
                "Tulpar её не меняет.",
            },
        ],
    },
    {
        "title": "Сети Ceph (необязательно)",
        "fields": [
            {
                "name": "ceph_public",
                "label": "Ceph public (CIDR)",
                "placeholder": "по умолчанию сеть управления",
                "hint": "Сеть клиентского трафика Ceph (MON, OSD ↔ клиенты). Пусто — сеть управления.",
            },
            {
                "name": "ceph_public_vlan",
                "label": "VLAN Ceph public",
                "placeholder": "без тега",
                "type": "number",
                "hint": "С VLAN на узлах создаётся интерфейс vmbr0.<VLAN> с адресом узла в сети Ceph public.",
            },
            {
                "name": "ceph_cluster",
                "label": "Ceph cluster (CIDR)",
                "placeholder": "по умолчанию Ceph public",
                "hint": "Сеть репликации между OSD. Пусто — та же, что Ceph public.",
            },
            {
                "name": "ceph_cluster_vlan",
                "label": "VLAN Ceph cluster",
                "placeholder": "без тега",
                "type": "number",
                "hint": "VLAN сети репликации (интерфейс vmbr0.<VLAN> на узлах).",
            },
        ],
    },
    {
        "title": "Corosync (необязательно)",
        "fields": [
            {
                "name": "corosync",
                "label": "Второе кольцо corosync (CIDR)",
                "placeholder": "например 10.11.0.0/24",
                "hint": "Отдельная сеть для резервного кольца кластера (link1). Адрес узла — с тем же смещением "
                "хоста, что и в сети управления.",
            },
        ],
    },
]
NET_FIELDS = [f["name"] for g in NET_GROUPS for f in g["fields"]]

NODE_HINTS = [
    ("Имя", "имя узла (строчные латинские буквы, цифры, дефис), например node01; полное имя — <имя>.<домен>."),
    ("Адрес", "IPv4-адрес узла в сети управления, вне служебного блока."),
    (
        "MAC-адреса",
        "MAC-адреса сетевых карт через запятую — по ним сервер узнаёт себя при автоустановке с ISO. Необязательно.",
    ),
    ("Серийный номер", "серийный номер сервера (dmidecode -s system-serial-number) — альтернатива MAC. Необязательно."),
    ("Контроллер", "узел, с которого выполняется развёртывание (этот узел)."),
]

COMPONENT_NOTES = {
    "ceph": "Нужно 3 узла и более (на 1–2 узлах — только стенд). OSD создаются только на пустых дисках.",
    "sdn": "VNet для VLAN на мосту vmbr0; с PowerDNS DNS-записи ВМ регистрируются автоматически.",
    "powerdns": "Два контейнера LXC в служебном блоке; зона площадки и обратные зоны.",
    "samba_ad": "Два контейнера LXC; каталог по умолчанию AD.<домен>, вход в EVI через AD.",
    "lb": "Два контейнера LXC и общий VIP; имеет смысл при двух узлах и более.",
    "pbs": "Контейнер LXC (только amd64) или существующий внешний хост PBS.",
    "devops": "Виртуальные машины Kubernetes, GitLab и Harbor; нужен доступ в интернет и запас ресурсов.",
    "migrator": "ВМ не создаёт; включает раздел «Миграция VMware». Обычно включают на время миграции.",
    "backup": "Хранилища копий для заданий EVI, копии на S3, сменные диски и ленты, проверки восстановлением. "
              "Задания и копирования настраиваются потом в разделе «Резервное копирование».",
    "hoststore": "Диски ВМ на дисках самих узлов (только amd64): укажите узлы и их пустые диски — журнал NVMe и не "
                 "меньше трёх HDD (/dev/disk/by-id/…) — или lab: true для стенда. Tulpar ничего не стирает. Том живёт "
                 "на своём узле: без живой миграции и HA между узлами, без снимков и клонов (шаблоны VDI — на другом "
                 "хранилище).",
}

KEY_FIELDS = {
    "cluster": ["name"],
    "ceph": ["osd", "pools", "cephfs"],
    "sdn": ["vlans", "zones"],
    "powerdns": ["forwarders", "extra_zones", "sdn_integration"],
    "samba_ad": ["realm", "netbios", "evi_realm"],
    "lb": ["services", "vip", "vrid"],      # publish_gui: gone in 1.18.0 (the web interface of EVI is closed)
    "pbs": ["mode", "external_host", "datastore_size_gb", "schedule", "keep"],
    "devops": ["control_planes", "workers", "gitlab", "harbor"],
    "migrator": ["file_roots"],
    "hoststore": ["nodes", "ec", "storage_id"],
    "backup": ["node", "repositories", "rpo_hours"],
}
# effective defaults of boolean parameters (tulpar.config.resolve), shown when the seed does not set them
BOOL_DEFAULTS = {
    ("powerdns", "sdn_integration"): True,
    ("samba_ad", "evi_realm"): True,
    ("pbs", "encryption"): False,
    ("devops", "ldap"): True,
}
SELECTABLE = [c for c in ORDER if not COMPONENTS[c].get("core")]

TYPE_RU = {
    "integer": "целое число",
    "number": "число",
    "string": "строка",
    "boolean": "да/нет (true/false)",
    "array": "список",
    "object": "YAML-объект (ключ: значение)",
    "null": "пустое значение",
}
DRAFT_HEADER = (
    "# Черновик мастера развёртывания Ozek (не seed!). Сохраняется в site.yaml на шаге «Запуск».\n"
    "# wizard — состояние мастера, seed — будущий site.yaml (формат: docs/ru/SEED.md).\n"
)


# --- small helpers ------------------------------------------------------------------------------------------


def _now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _s(v: Any) -> str:
    return "" if v is None else str(v)


def _join(v: Any) -> str:
    if isinstance(v, list):
        return ", ".join(_s(x) for x in v)
    return _s(v)


def _split(raw: str) -> list[str]:
    out: list[str] = []
    for tok in re.split(r"[\s,;]+", raw or ""):
        if tok and tok not in out:
            out.append(tok)
    return out


def _ipv4(s: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(s.strip())
    except ValueError:
        return None


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _net(s: Any) -> ipaddress.IPv4Network | None:
    try:
        return ipaddress.IPv4Network(str(s), strict=False) if s and "/" in str(s) else None
    except ValueError:
        return None


def _block(net: ipaddress.IPv4Network | None, start: Any) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address] | None:
    """The 40-address service block (start, end) or None when it cannot be computed."""
    if net is None:
        return None
    if start:
        first = _ipv4(_s(start))
    elif int(net.network_address) + 20 <= 0xFFFFFFFF:
        first = net.network_address + 20
    else:
        first = None
    if first is None or int(first) + SLOT_SPAN - 1 > 0xFFFFFFFF:
        return None
    return first, first + (SLOT_SPAN - 1)


@functools.lru_cache(maxsize=1)
def _timezones() -> frozenset[str]:
    try:
        return frozenset(zoneinfo.available_timezones())
    except Exception:  # noqa: BLE001 - no tz database: fall back to the format check
        return frozenset()


def _valid_tz(tz: str) -> bool:
    known = _timezones()
    if known:
        return tz in known
    return bool(TZ_RE.fullmatch(tz))


def _hostname() -> str:
    return socket.gethostname().split(".")[0].lower()


def _fqdn() -> str:
    return socket.getfqdn()


def _sanitize_name(v: Any) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", _s(v).lower()).strip("-")[:63].strip("-")
    return s if s and HOSTNAME_RE.fullmatch(s) else "dc1"


# --- this node ------------------------------------------------------------------------------------------------


def _local_facts() -> dict[str, Any]:
    """What this node knows about itself (the same sources as GET /api/wizard/defaults)."""
    out: dict[str, Any] = {"hostname": _hostname()}
    try:
        cur = None
        address = netmask = None
        for line in INTERFACES.read_text("utf-8").splitlines():
            parts = line.split()
            if not parts:
                continue
            if parts[0] == "iface" and len(parts) > 1:
                cur = parts[1]
            elif cur == "vmbr0" and len(parts) > 1 and parts[0] in ("address", "gateway", "netmask"):
                if parts[0] == "address":
                    address = parts[1]
                elif parts[0] == "netmask":
                    netmask = parts[1]
                else:
                    out["gateway"] = parts[1]
        if address:
            if "/" not in address and netmask:
                address = f"{address}/{netmask}"
            out["address"] = address
    except (OSError, UnicodeDecodeError):
        pass
    try:
        fqdn = _fqdn()
        if "." in fqdn:
            out["domain"] = fqdn.split(".", 1)[1].lower()
    except OSError:
        pass
    try:
        out["dns_servers"] = [
            ln.split()[1]
            for ln in RESOLV.read_text("utf-8").splitlines()
            if ln.startswith("nameserver ") and len(ln.split()) > 1
        ]
    except (OSError, UnicodeDecodeError):
        pass
    return out


def _this_node() -> dict[str, Any]:
    f = _local_facts()
    ip = None
    with contextlib.suppress(ValueError):
        ip = str(ipaddress.IPv4Interface(f["address"]).ip) if f.get("address") else None
    return {"name": f["hostname"], "ip": ip}


def _is_this(row: dict, this: dict) -> bool:
    if this.get("ip"):
        return row.get("ip", "").strip() == this["ip"]
    return bool(this.get("name")) and row.get("name", "").strip().lower() == this["name"]


async def _node_defaults(request: web.Request) -> dict[str, Any]:
    d = _local_facts()
    d["nodes"] = []
    try:
        status = await core.pvesh_get(request.app["state"], "/cluster/status")
        if isinstance(status, list):
            d["nodes"] = [
                {"name": _s(n.get("name")), "ip": _s(n.get("ip"))}
                for n in status
                if isinstance(n, dict) and n.get("type") == "node"
            ]
            d["cluster"] = next(
                (n.get("name") for n in status if isinstance(n, dict) and n.get("type") == "cluster"), None
            )
    except Exception as exc:  # noqa: BLE001 - not a PVE node or pvesh unavailable: this node only
        log.info("wizard defaults: cluster status unavailable: %s", exc)
    return d


def _seed_from_defaults(d: dict[str, Any]) -> dict[str, Any]:
    ip = net = None
    with contextlib.suppress(ValueError):
        iface = ipaddress.IPv4Interface(d.get("address") or "")
        ip = str(iface.ip)
        net = iface.network if iface.network.prefixlen < 31 else None
    site: dict[str, Any] = {
        "name": _sanitize_name(d.get("cluster") or "dc1"),
        "domain": d.get("domain") or "",
        "timezone": DEFAULT_TZ,
        "mode": "online",
        "repository": "no-subscription",
    }
    dns = [s for s in d.get("dns_servers") or [] if _ipv4(s) and not ipaddress.IPv4Address(s).is_loopback]
    if dns:
        site["dns_servers"] = dns
    mgmt: dict[str, Any] = {}
    if net:
        mgmt["cidr"] = str(net)
    gw = _ipv4(d.get("gateway") or "")
    if gw:
        mgmt["gateway"] = str(gw)
    rows = [n for n in d.get("nodes") or [] if n.get("name")] or [{"name": d.get("hostname") or "", "ip": ip or ""}]
    nodes = []
    for n in rows:
        node: dict[str, Any] = {"name": _s(n.get("name")).lower(), "ip": _s(n.get("ip"))}
        nodes.append(node)
    this = {"name": d.get("hostname"), "ip": ip}
    ctrl = next((i for i, n in enumerate(nodes) if _is_this(n, this)), 0)
    nodes[ctrl]["controller"] = True
    return {"apiVersion": API_VERSION, "site": site, "network": {"management": mgmt}, "nodes": nodes}


# --- draft storage --------------------------------------------------------------------------------------------


def _draft_path(request: web.Request) -> Path:
    return data.ctx(request).seed_path.with_name(DRAFT_NAME)


def _atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _clean_meta(meta: Any) -> dict[str, Any]:
    meta = meta if isinstance(meta, dict) else {}
    done = sorted({x for x in meta.get("done") or [] if isinstance(x, int) and 1 <= x < LAST})
    pending = {
        int(k): v
        for k, v in (meta.get("pending") or {}).items()
        if str(k).isdigit() and 1 <= int(k) <= 5 and isinstance(v, dict)
    }
    hostkeys = (
        {str(k): str(v) for k, v in (meta.get("hostkeys") or {}).items()}
        if isinstance(meta.get("hostkeys"), dict)
        else {}
    )
    step = meta.get("step") if isinstance(meta.get("step"), int) and 1 <= meta.get("step") <= LAST else 1
    return {
        "version": 1,
        "source": _s(meta.get("source")) or "defaults",
        "created": _s(meta.get("created")),
        "updated": _s(meta.get("updated")),
        "user": _s(meta.get("user")),
        "step": step,
        "done": done,
        "pending": pending,
        "probe": meta.get("probe") if isinstance(meta.get("probe"), dict) else None,
        "hostkeys": hostkeys,
    }


def _read_draft(path: Path) -> dict[str, Any] | None:
    try:
        text = path.read_text("utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as exc:
        log.warning("wizard draft %s unreadable: %s", path, exc)
        return None
    try:
        doc = yamlbound.load_one(text)
    except yaml.YAMLError as exc:
        log.warning("wizard draft %s is not valid YAML: %s", path, exc)
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("seed"), dict):
        return None
    return {"wizard": _clean_meta(doc.get("wizard")), "seed": doc["seed"], "saved": True}


def _write_draft(request: web.Request, draft: dict[str, Any]) -> None:
    meta = draft["wizard"]
    meta["updated"] = _now_iso()
    meta["user"] = _s(request.get("user"))
    doc = {"wizard": meta, "seed": draft["seed"]}
    _atomic_write(_draft_path(request), DRAFT_HEADER + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False))
    draft["saved"] = True


async def _load(request: web.Request) -> dict[str, Any]:
    """The saved draft, or a new one (not yet saved) from the existing seed or from this node."""
    d = _read_draft(_draft_path(request))
    if d is not None:
        return d
    p = data.ctx(request).seed_path
    seed = data.seed(request)
    if seed is not None:
        source, seed = "seed", copy.deepcopy(seed)
    else:
        source = "broken-seed" if p.exists() else "defaults"
        seed = _seed_from_defaults(await _node_defaults(request))
    meta = _clean_meta({"source": source, "created": _now_iso()})
    return {"wizard": meta, "seed": seed, "saved": False}


def _first_open(meta: dict[str, Any]) -> int:
    return next((n for n in range(1, LAST) if n not in meta["done"]), LAST)


def _ordered(value: Any, node: dict, root: dict) -> Any:
    """Keys in the order of the seed schema (site first, components last, ``enabled`` first), unknown keys last."""
    ref = node.get("$ref", "")
    if ref.startswith("#/$defs/"):
        node = root.get("$defs", {}).get(ref.rsplit("/", 1)[1], {})
    if isinstance(value, dict) and isinstance(node.get("properties"), dict):
        props = node["properties"]
        keys = [k for k in props if k in value] + [k for k in value if k not in props]
        return {k: _ordered(value[k], props.get(k, {}), root) for k in keys}
    if isinstance(value, list) and isinstance(node.get("items"), dict):
        return [_ordered(v, node["items"], root) for v in value]
    return value


def _seed_text(seed: dict[str, Any], user: str | None) -> str:
    head = (
        f"# Seed площадки Tulpar (site.yaml). Создан мастером развёртывания Ozek {_now_iso()}"
        f"{', ' + user if user else ''}.\n# Формат: docs/ru/SEED.md; проверка: tulpar plan\n"
    )
    schema = load_schema()
    return head + yaml.safe_dump(_ordered(seed, schema, schema), allow_unicode=True, sort_keys=False)


# --- step 1: site ---------------------------------------------------------------------------------------------


def _raw1_seed(seed: dict) -> dict[str, str]:
    s = seed.get("site") if isinstance(seed.get("site"), dict) else {}
    return {
        "name": _s(s.get("name")),
        "domain": _s(s.get("domain")),
        "timezone": _s(s.get("timezone")) or DEFAULT_TZ,
        "ntp": _join(s.get("ntp_servers")),
        "dns": _join(s.get("dns_servers")),
        "mailto": _s(s.get("mailto")),
        "mode": _s(s.get("mode")) or "online",
        "repository": _s(s.get("repository")) or "no-subscription",
    }


def _raw1_form(form) -> dict[str, str]:
    return {f["name"]: _s(form.get(f["name"], ""))[:MAX_FIELD] for f in SITE_FIELDS}


def _apply1(seed: dict, raw: dict, _info: dict) -> dict[str, str]:
    e: dict[str, str] = {}
    name = raw.get("name", "").strip().lower()
    if not name:
        e["name"] = "Укажите имя площадки."
    elif not HOSTNAME_RE.fullmatch(name):
        e["name"] = "Только строчные латинские буквы, цифры и дефис (не в начале и не в конце), до 63 символов."
    domain = raw.get("domain", "").strip().lower().rstrip(".")
    if not domain:
        e["domain"] = "Укажите DNS-домен площадки."
    elif len(domain) > 253 or not DOMAIN_RE.fullmatch(domain):
        e["domain"] = "Неверный домен: нужно не меньше двух частей через точку, например corp.example.kz."
    tz = raw.get("timezone", "").strip() or DEFAULT_TZ
    if not _valid_tz(tz):
        e["timezone"] = f"Неизвестный часовой пояс «{tz}». Примеры: Asia/Almaty, Europe/Moscow, UTC."
    ntp = _split(raw.get("ntp", ""))
    bad = [x for x in ntp if not (_is_ip(x) or NTP_RE.fullmatch(x))]
    if bad:
        names = ", ".join(bad)
        e["ntp"] = f"Неверные имена или адреса NTP: {names}."
    dns = _split(raw.get("dns", ""))
    bad = [x for x in dns if _ipv4(x) is None]
    if bad:
        names = ", ".join(bad)
        e["dns"] = f"Нужны IPv4-адреса через запятую; неверно: {names}."
    mailto = raw.get("mailto", "").strip()
    if mailto and (len(mailto) > 254 or not MAIL_RE.fullmatch(mailto)):
        e["mailto"] = "Неверный адрес электронной почты (пример: admin@corp.example.kz)."
    mode = raw.get("mode", "")
    if mode not in {m[0] for m in MODES}:
        e["mode"] = "Выберите режим установки пакетов."
    elif mode == "offline":
        # «auto» (the schema's default) and no value are this node's own architecture, as the resolver takes them
        arch = _s((seed.get("site") or {}).get("arch") if isinstance(seed.get("site"), dict) else "")
        arch = ARCH_MAP.get(platform.machine(), "amd64") if arch in ("", "auto") else arch
        if not (OFFLINE_REPO / arch / "InRelease").is_file():
            e["mode"] = ("На этом узле нет локального репозитория пакетов (пакет tulpar-repo офлайн-образа установки): "
                         "в режиме offline развёртывание не поставит пакеты. Установите узлы с офлайн-образа или "
                         "выберите режим online.")
    repo = raw.get("repository", "")
    if repo not in {r[0] for r in REPOS}:
        e["repository"] = "Выберите репозиторий."
    if e:
        return e
    seed.setdefault("apiVersion", API_VERSION)
    if not isinstance(seed.get("site"), dict):
        seed["site"] = {}
    site = seed["site"]
    site.update(name=name, domain=domain, timezone=tz, mode=mode, repository=repo)
    for key, val in (("ntp_servers", ntp), ("dns_servers", dns), ("mailto", mailto)):
        if val:
            site[key] = val
        else:
            site.pop(key, None)
    return {}


# --- step 2: network ------------------------------------------------------------------------------------------


def _raw2_seed(seed: dict) -> dict[str, str]:
    n = seed.get("network") if isinstance(seed.get("network"), dict) else {}
    m = n.get("management") if isinstance(n.get("management"), dict) else {}
    pub = n.get("ceph_public") if isinstance(n.get("ceph_public"), dict) else {}
    clu = n.get("ceph_cluster") if isinstance(n.get("ceph_cluster"), dict) else {}
    coro = n.get("corosync") if isinstance(n.get("corosync"), list) else []
    first = coro[0] if coro and isinstance(coro[0], dict) else {}
    return {
        "cidr": _s(m.get("cidr")),
        "gateway": _s(m.get("gateway")),
        "vlan": _s(m.get("vlan")),
        "services_start": _s(m.get("services_start")),
        "manage": "" if n.get("manage") is False else "1",
        "ceph_public": _s(pub.get("cidr")),
        "ceph_public_vlan": _s(pub.get("vlan")),
        "ceph_cluster": _s(clu.get("cidr")),
        "ceph_cluster_vlan": _s(clu.get("vlan")),
        "corosync": _s(first.get("cidr")),
    }


def _raw2_form(form) -> dict[str, str]:
    raw = {k: _s(form.get(k, ""))[:MAX_FIELD] for k in NET_FIELDS}
    raw["manage"] = "1" if form.get("manage") else ""
    return raw


def _parse_net(
    raw: str, key: str, e: dict[str, str], *, required: bool = False, min_prefix: int = 8, max_prefix: int = 30
) -> ipaddress.IPv4Network | None:
    s = raw.strip()
    if not s:
        if required:
            e[key] = "Укажите подсеть в формате адрес/префикс, например 10.10.0.0/24."
        return None
    if "/" not in s:
        e[key] = "Нужна подсеть с префиксом, например 10.10.0.0/24."
        return None
    try:
        net = ipaddress.IPv4Network(s, strict=False)
    except ValueError:
        e[key] = f"Неверная подсеть «{s}»: нужен IPv4-адрес и префикс, например 10.10.0.0/24."
        return None
    if not min_prefix <= net.prefixlen <= max_prefix:
        e[key] = f"Префикс /{net.prefixlen} не подходит: допустимо от /{min_prefix} до /{max_prefix}."
        return None
    return net


def _parse_vlan(raw: str, key: str, e: dict[str, str]) -> int | None:
    s = raw.strip()
    if not s:
        return None
    if not s.isdigit() or not 1 <= int(s) <= 4094:
        e[key] = "VLAN — целое число от 1 до 4094."
        return None
    return int(s)


def _apply2(seed: dict, raw: dict, _info: dict) -> dict[str, str]:
    e: dict[str, str] = {}
    net = _parse_net(raw.get("cidr", ""), "cidr", e, required=True, max_prefix=29)
    gw = None
    g = raw.get("gateway", "").strip()
    if not g:
        e["gateway"] = "Укажите шлюз сети управления."
    elif _ipv4(g) is None:
        e["gateway"] = f"Неверный IPv4-адрес «{g}»."
    else:
        gw = _ipv4(g)
        if net and gw not in net:
            e["gateway"] = f"Шлюз {gw} вне сети управления {net}."
        elif net and gw in (net.network_address, net.broadcast_address):
            e["gateway"] = "Шлюз не может быть адресом сети или широковещательным адресом."
    vlan = _parse_vlan(raw.get("vlan", ""), "vlan", e)
    ss = raw.get("services_start", "").strip()
    start = None
    if ss:
        start = _ipv4(ss)
        if start is None:
            e["services_start"] = f"Неверный IPv4-адрес «{ss}»."
    if net and "services_start" not in e:
        blk = _block(net, start)
        if blk is None or blk[0] <= net.network_address or blk[1] not in net or blk[1] >= net.broadcast_address:
            where = f"{blk[0]}–{blk[1]} " if blk else ""
            if start:
                e["services_start"] = (f"Блок служебных адресов {where}(40 шт.) не помещается в {net}. Выберите "
                                       f"другое начало блока.")
            else:
                e["cidr"] = (f"Блок служебных адресов {where}(40 шт.) не помещается в {net}. Задайте начало служебного "
                             f"блока или увеличьте подсеть (нужно не меньше /26).")
        elif gw and blk[0] <= gw <= blk[1] and "gateway" not in e:
            e["services_start" if start else "gateway"] = (
                f"Шлюз {gw} попадает в служебный блок {blk[0]}–{blk[1]}; выберите другое начало блока."
            )
    pub = _parse_net(raw.get("ceph_public", ""), "ceph_public", e)
    pub_vlan = _parse_vlan(raw.get("ceph_public_vlan", ""), "ceph_public_vlan", e)
    clu = _parse_net(raw.get("ceph_cluster", ""), "ceph_cluster", e)
    clu_vlan = _parse_vlan(raw.get("ceph_cluster_vlan", ""), "ceph_cluster_vlan", e)
    coro = _parse_net(raw.get("corosync", ""), "corosync", e)
    for key, v in (("ceph_public_vlan", pub_vlan), ("ceph_cluster_vlan", clu_vlan)):
        base = key.removesuffix("_vlan")
        if v and not raw.get(base, "").strip() and key not in e:
            e[key] = "VLAN задаётся вместе с подсетью."
    nets = [
        ("cidr", net, "сетью управления"),
        ("ceph_public", pub, "сетью Ceph public"),
        ("ceph_cluster", clu, "сетью Ceph cluster"),
        ("corosync", coro, "сетью corosync"),
    ]
    for i, (k2, n2, _l2) in enumerate(nets):
        for k1, n1, what in nets[:i]:          # «what»: a piece of a message, said in its turn (i18n.t)
            if n1 is not None and n2 is not None and n1.overlaps(n2) and k2 not in e:
                e[k2] = (
                    f"Пересекается с {what} ({n1}). Оставьте поле пустым, если отдельная сеть не нужна."
                    if k1 != "cidr" or k2 != "corosync"
                    else f"Пересекается с {what} ({n1})."
                )
    vlans = [
        ("vlan", vlan, "сети управления"),
        ("ceph_public_vlan", pub_vlan, "Ceph public"),
        ("ceph_cluster_vlan", clu_vlan, "Ceph cluster"),
    ]
    for i, (k2, v2, _l2) in enumerate(vlans):
        for _k1, v1, what in vlans[:i]:
            if v1 is not None and v1 == v2 and k2 not in e:
                e[k2] = f"VLAN {v2} уже используется для {what}."
    if e:
        return e
    if not isinstance(seed.get("network"), dict):
        seed["network"] = {}
    network = seed["network"]
    if not isinstance(network.get("management"), dict):
        network["management"] = {}
    mg = network["management"]
    mg["cidr"], mg["gateway"] = str(net), str(gw)
    for key, val in (("vlan", vlan), ("services_start", str(start) if start else None)):
        if val is not None:
            mg[key] = val
        else:
            mg.pop(key, None)
    for key, n, v in (("ceph_public", pub, pub_vlan), ("ceph_cluster", clu, clu_vlan)):
        if n is not None:
            network[key] = {"cidr": str(n), **({"vlan": v} if v else {})}
        else:
            network.pop(key, None)
    rings = network.get("corosync") if isinstance(network.get("corosync"), list) else []
    rings = ([{"cidr": str(coro)}] if coro else []) + rings[1:]
    if rings:
        network["corosync"] = rings
    else:
        network.pop("corosync", None)
    if raw.get("manage"):
        network.pop("manage", None)
    else:
        network["manage"] = False
    return {}


# --- step 3: nodes --------------------------------------------------------------------------------------------


def _row_empty(r: dict) -> bool:
    return not any(_s(r.get(k)).strip() for k in ("name", "ip", "mac", "serial"))


def _raw3_seed(seed: dict) -> dict[str, Any]:
    rows = []
    ctrl = ""
    for i, n in enumerate(seed.get("nodes") if isinstance(seed.get("nodes"), list) else []):
        if not isinstance(n, dict):
            continue
        m = n.get("match") if isinstance(n.get("match"), dict) else {}
        if n.get("controller") and not ctrl:
            ctrl = str(len(rows))
        rows.append(
            {
                "name": _s(n.get("name")),
                "ip": _s(n.get("ip")),
                "mac": _join(m.get("mac")),
                "serial": _s(m.get("serial")),
                "orig": str(i),
            }
        )
    if not rows:
        rows.append({"name": "", "ip": "", "mac": "", "serial": "", "orig": ""})
    return {"rows": rows, "controller": ctrl}


def _raw3_form(form) -> dict[str, Any]:
    rows = []
    seen = set()
    for pos in form.getall("row", []):
        p = _s(pos)
        if not p.isdigit() or p in seen or len(rows) >= MAX_NODES + 1:
            continue
        seen.add(p)
        rows.append(
            {k: _s(form.get(f"n{p}_{k}", ""))[:MAX_FIELD] for k in ("name", "ip", "mac", "serial", "orig")} | {"pos": p}
        )
    # the controller radio refers to the rendered position: translate to the index in the new list
    ctrl = _s(form.get("controller", ""))
    new_ctrl = next((str(i) for i, r in enumerate(rows) if r["pos"] == ctrl), "")
    for r in rows:
        r.pop("pos")
    return {"rows": rows, "controller": new_ctrl}


def _apply3(seed: dict, raw: dict, info: dict) -> dict[str, str]:
    e: dict[str, str] = {}
    rows = raw.get("rows") or []
    used = [i for i, r in enumerate(rows) if not _row_empty(r)]
    if not used:
        e["nodes"] = "Добавьте хотя бы один узел."
    if len(used) > MAX_NODES:
        e["nodes"] = f"Не больше {MAX_NODES} узлов."
    mg = ((seed.get("network") or {}).get("management") or {}) if isinstance(seed.get("network"), dict) else {}
    net = _net(mg.get("cidr")) if isinstance(mg, dict) else None
    gw = _ipv4(_s(mg.get("gateway"))) if isinstance(mg, dict) else None
    blk = _block(net, mg.get("services_start") if isinstance(mg, dict) else None)
    names: dict[str, int] = {}
    ips: dict[str, int] = {}
    macs_seen: dict[str, int] = {}
    parsed: dict[int, dict[str, Any]] = {}
    for i in used:
        r = rows[i]
        name = r.get("name", "").strip().lower()
        if not name:
            e[f"n{i}_name"] = "Укажите имя узла."
        elif not HOSTNAME_RE.fullmatch(name):
            e[f"n{i}_name"] = "Только строчные латинские буквы, цифры и дефис (не в начале и не в конце)."
        elif name in names:
            e[f"n{i}_name"] = f"Имя {name} уже есть в строке {names[name] + 1}."
        else:
            names[name] = i
        ip_s = r.get("ip", "").strip()
        ip = _ipv4(ip_s) if ip_s else None
        if not ip_s:
            e[f"n{i}_ip"] = "Укажите IPv4-адрес узла."
        elif ip is None:
            e[f"n{i}_ip"] = f"Неверный IPv4-адрес «{ip_s}»."
        elif net and ip not in net:
            e[f"n{i}_ip"] = f"Адрес вне сети управления {net}."
        elif net and ip in (net.network_address, net.broadcast_address):
            e[f"n{i}_ip"] = "Это адрес сети или широковещательный адрес."
        elif gw and ip == gw:
            e[f"n{i}_ip"] = "Совпадает со шлюзом."
        elif blk and blk[0] <= ip <= blk[1]:
            e[f"n{i}_ip"] = f"Попадает в служебный блок {blk[0]}–{blk[1]}."
        elif str(ip) in ips:
            e[f"n{i}_ip"] = f"Адрес {ip} уже есть в строке {ips[str(ip)] + 1}."
        else:
            ips[str(ip)] = i
        macs = [m.lower().replace("-", ":") for m in _split(r.get("mac", ""))]
        bad = [m for m in macs if not MAC_RE.fullmatch(m)]
        dup = [m for m in macs if m in macs_seen and macs_seen[m] != i]
        if bad:
            listed = ", ".join(bad)                  # not «names»: the rows' names are counted across the loop
            e[f"n{i}_mac"] = f"Неверный MAC-адрес: {listed} (формат aa:bb:cc:dd:ee:ff)."
        elif dup:
            e[f"n{i}_mac"] = f"MAC {dup[0]} уже указан в строке {macs_seen[dup[0]] + 1}."
        for m in macs:
            macs_seen.setdefault(m, i)
        serial = r.get("serial", "").strip()
        if serial and (len(serial) > 128 or not serial.isprintable()):
            e[f"n{i}_serial"] = "Серийный номер — до 128 печатных символов."
        parsed[i] = {"name": name, "ip": str(ip) if ip else ip_s, "macs": macs, "serial": serial}
    ctrl_s = _s(raw.get("controller"))
    ctrl = int(ctrl_s) if ctrl_s.isdigit() and int(ctrl_s) in parsed else None
    this = info.get("this") or {}
    this_rows = [i for i in used if _is_this(rows[i], this)]
    if ctrl is None:
        ctrl = this_rows[0] if this_rows else (used[0] if used else None)
    if this_rows and ctrl not in this_rows and "nodes" not in e:
        where = f"{this.get('name')}, {this.get('ip') or 'адрес не определён'}"
        e["controller"] = f"Контроллером должен быть этот узел ({where}): развёртывание выполняется с него."
    if e:
        return e
    old = seed.get("nodes") if isinstance(seed.get("nodes"), list) else []
    nodes = []
    for i in used:
        r, p = rows[i], parsed[i]
        orig = _s(r.get("orig"))
        base = (
            copy.deepcopy(old[int(orig)])
            if orig.isdigit() and int(orig) < len(old) and isinstance(old[int(orig)], dict)
            else {}
        )
        node: dict[str, Any] = {"name": p["name"], "ip": p["ip"]}
        node.update({k: v for k, v in base.items() if k not in ("name", "ip", "controller", "match")})
        if i == ctrl:
            node["controller"] = True
        match = dict(base.get("match")) if isinstance(base.get("match"), dict) else {}
        match.pop("mac", None)
        match.pop("serial", None)
        if p["macs"]:
            match["mac"] = p["macs"]
        if p["serial"]:
            match["serial"] = p["serial"]
        if match:
            node["match"] = match
        nodes.append(node)
    seed["nodes"] = nodes
    return {}


# --- step 4: components ---------------------------------------------------------------------------------------


def _nodes_count(seed: dict) -> int:
    return (
        len([n for n in seed.get("nodes") or [] if isinstance(n, dict)]) if isinstance(seed.get("nodes"), list) else 0
    )


def _selected(seed: dict) -> list[str]:
    comps = seed.get("components") if isinstance(seed.get("components"), dict) else {}
    if not any(isinstance(comps.get(c), dict) and "enabled" in comps[c] for c in SELECTABLE):
        n = _nodes_count(seed)
        default = {"ceph": n >= 3, "sdn": True, "powerdns": True, "lb": n > 1}
        return [c for c in SELECTABLE if default.get(c)]
    return [c for c in SELECTABLE if isinstance(comps.get(c), dict) and comps[c].get("enabled")]


# the storage of VM disks is one choice (docs/STAGE10.md §4): Ceph (shared), HostStore (the nodes' own disks) or
# neither (local EVI storages) — never both
VM_STORAGES = ("ceph", "hoststore")


def _raw4_seed(seed: dict) -> dict[str, Any]:
    sel = _selected(seed)
    sds = [c for c in VM_STORAGES if c in sel]
    return {"components": [c for c in sel if c not in VM_STORAGES], "vm_storage": sds[0] if len(sds) == 1 else
            ("both" if sds else "none")}


def _raw4_form(form) -> dict[str, Any]:
    chosen = {_s(c) for c in form.getall("components", [])}
    sds = _s(form.get("vm_storage", "none"))
    both = chosen & set(VM_STORAGES)
    if both:                                    # an older form with check boxes for both
        sds = "both" if len(both) > 1 else next(iter(both))
    return {"components": [c for c in SELECTABLE if c in chosen and c not in VM_STORAGES],
            "vm_storage": sds if sds in (*VM_STORAGES, "none", "both") else "none"}


def _apply4(seed: dict, raw: dict, _info: dict) -> dict[str, str]:
    sds = raw.get("vm_storage") or "none"
    if sds == "both":
        return {"vm_storage": "Хранилище дисков ВМ — одно: Ceph или HostStore (или ни то ни другое), не оба сразу"}
    chosen = set(raw.get("components") or []) | ({sds} if sds in VM_STORAGES else set())
    if not isinstance(seed.get("components"), dict):
        seed["components"] = {}
    comps = seed["components"]
    for c in SELECTABLE:
        sec = comps.get(c) if isinstance(comps.get(c), dict) else {}
        comps[c] = {"enabled": c in chosen, **{k: v for k, v in sec.items() if k != "enabled"}}
    return {}


# --- step 5: parameters ---------------------------------------------------------------------------------------


def _param_components(seed: dict) -> list[str]:
    out = ["cluster"] if _nodes_count(seed) > 1 else []
    return out + [c for c in ORDER if c in set(_selected(seed))]


def _params_of(seed: dict, comp: str) -> dict[str, Any]:
    comps = seed.get("components") if isinstance(seed.get("components"), dict) else {}
    sec = comps.get(comp) if isinstance(comps.get(comp), dict) else {}
    return {k: v for k, v in sec.items() if k != "enabled"}


def _raw5_seed(seed: dict) -> dict[str, str]:
    raw: dict[str, str] = {}
    schema = load_schema()
    for comp in _param_components(seed):
        params = _params_of(seed, comp)
        for f in fields.fields_for(comp, schema):
            name = f"{comp}.f_{f['key']}"
            if f["widget"] == "bool":
                v = params.get(f["key"], BOOL_DEFAULTS.get((comp, f["key"]), False))
                raw[name] = "1" if v else ""
                raw[name + "__present"] = "1"
            else:
                raw[name] = fields.value_for(f, params)
    return raw


def _raw5_form(form, seed: dict) -> dict[str, str]:
    comps = set(_param_components(seed))
    raw: dict[str, str] = {}
    for k in form:
        comp, _, rest = k.partition(".")
        if comp in comps and rest.startswith("f_"):
            raw[k] = _s(form.get(k, ""))[: MAX_VALUE + 1]
    return raw


def _schema_message(err: jsonschema.ValidationError) -> str:
    v, vv = err.validator, err.validator_value
    if v == "type":
        types = vv if isinstance(vv, list) else [vv]
        what = ", ".join(TYPE_RU.get(t, str(t)) for t in types)       # each said in its turn
        return f"ожидается {what}" if len(types) == 1 else f"ожидается одно из: {what}"
    if v == "enum":
        return "допустимые значения: " + ", ".join(_s(x) for x in vv)
    if v == "const":
        return f"допустимое значение: {vv}"
    if v == "pattern":
        return "неверный формат значения"
    if v == "format":
        return "ожидается IPv4-адрес" if vv == "ipv4" else f"неверный формат ({vv})"
    if v in ("minimum", "exclusiveMinimum"):
        return f"значение должно быть не меньше {vv}"
    if v in ("maximum", "exclusiveMaximum"):
        return f"значение должно быть не больше {vv}"
    if v == "minItems":
        return f"нужно элементов: не меньше {vv}"
    if v == "maxItems":
        return f"допускается элементов: не больше {vv}"
    if v == "minLength":
        return f"нужно символов: не меньше {vv}"
    if v == "maxLength":
        return f"допускается символов: не больше {vv}"
    if v == "required":
        m = re.search(r"'([^']+)' is a required property", err.message)
        return f"не задан обязательный ключ «{m.group(1) if m else '?'}»"
    if v == "additionalProperties":
        keys = re.findall(r"'([^']+)'", err.message)
        return "неизвестные ключи: " + ", ".join(keys) if keys else "неизвестные ключи"
    if v in ("oneOf", "anyOf"):
        return "значение не подходит ни под один из допустимых вариантов"
    return f"неверное значение ({err.message})"


def _subpath(parts: list) -> str:
    return "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in parts).lstrip(".")


def _apply5(seed: dict, raw: dict, _info: dict) -> dict[str, str]:
    e: dict[str, str] = {}
    schema = load_schema()
    shown = _param_components(seed)
    sections: dict[str, dict] = {}
    for comp in shown:
        prefix = comp + "."
        sub = {k[len(prefix) :]: v for k, v in raw.items() if k.startswith(prefix)}
        flds = fields.fields_for(comp, schema)
        try:
            sections[comp] = fields.parse_form(flds, sub)
        except fields.FormError as exc:
            for key, msg in exc.errors.items():
                e[f"{comp}.{key}"] = msg[:1].upper() + msg[1:] + "."
    if e:
        return e
    cand = copy.deepcopy(seed)
    if not isinstance(cand.get("components"), dict):
        cand["components"] = {}
    for comp, params in sections.items():
        old = cand["components"].get(comp) if isinstance(cand["components"].get(comp), dict) else {}
        section = ({"enabled": old["enabled"]} if "enabled" in old else {}) | params
        if section:
            cand["components"][comp] = section
        else:  # e.g. cluster without parameters: defaults apply, no empty section in the seed
            cand["components"].pop(comp, None)
    validator = strict_validator(schema, format_checker=jsonschema.FormatChecker())
    for err in validator.iter_errors(cand):
        path = list(err.absolute_path)
        if len(path) < 2 or path[0] != "components" or path[1] not in sections:
            continue  # other steps: reported on the review step
        comp = path[1]
        key = f"{comp}.{path[2]}" if len(path) > 2 else f"{comp}._"
        msg = _schema_message(err)
        sp = _subpath(path[3:])
        text = (f"{sp}: {msg}" if sp else msg[:1].upper() + msg[1:]) + "."
        e[key] = e[key] + " " + text if key in e and text not in e[key] else text
    if e:
        return e
    seed["components"] = cand["components"]
    return {}


# --- review ---------------------------------------------------------------------------------------------------

ERROR_STEPS = [
    (re.compile(r"^(site|apiVersion)\b"), 1),
    (re.compile(r"^network\b"), 2),
    (re.compile(r"^nodes\b"), 3),
    (re.compile(r"^components\b"), 5),
    (re.compile(r"^(" + "|".join(ORDER) + r")\b"), 5),
    (re.compile(r"узел|controller"), 3),
    (re.compile(r"шлюз|служебн|сети управления|corosync"), 2),
    (re.compile(r"\b(ceph|sdn|powerdns|samba|pbs|devops|kubernetes|gitlab|harbor|realm|vip|vnet)\b", re.IGNORECASE), 5),
]


def _error_step(msg: str) -> int | None:
    """The wizard step where an error of the resolver is most likely fixed (for the «исправить» link)."""
    for rx, n in ERROR_STEPS:
        if rx.search(msg):
            return n
    return None


def _review(seed: dict, this: dict | None = None) -> dict[str, Any]:
    try:
        r = resolve(seed)
    except SeedError as exc:
        errs = [str(x) for x in (exc.errors or [str(exc)])]
        return {
            "ok": False,
            "errors": [{"text": x, "step": _error_step(x)} for x in errs],
            "warnings": [],
            "cfg": None,
            "guests": [],
            "summary": [],
        }
    except Exception as exc:  # noqa: BLE001 - a malformed draft must not break the page
        log.warning("wizard review failed: %s", exc)
        return {
            "ok": False,
            "errors": [{"text": f"черновик не удалось проверить: {exc}", "step": None}],
            "warnings": [],
            "cfg": None,
            "guests": [],
            "summary": [],
        }
    cfg = r.config
    guests = [
        {
            "component": g["component"],
            "title": COMPONENTS.get(g["component"], {}).get("title", g["component"]),
            "name": g["name"],
            "kind": g["kind"],
            "vmid": g["vmid"],
            "ip": g["ip"],
            "node": g.get("node"),
        }
        for g in all_guests(cfg)
    ]
    comps = [
        {"name": c, "title": COMPONENTS[c]["title"], "enabled": bool(cfg["components"][c]["enabled"])} for c in ORDER
    ]
    warnings = list(r.warnings)
    if this and (this.get("ip") or this.get("name")) and not any(_is_this(n, this) for n in cfg["nodes"]):
        warnings.append(
            f"консоль работает на узле {this.get('name')} ({this.get('ip') or 'адрес не определён'}), "
            f"которого нет среди узлов площадки; развёртывание выполняется с этого узла как с "
            f"контроллера {cfg['controller']} — проверьте шаг «Узлы»"
        )
    return {
        "ok": True,
        "errors": [],
        "warnings": warnings,
        "cfg": cfg,
        "guests": guests,
        "summary": summarize(cfg),
        "components": comps,
    }


# --- rendering ------------------------------------------------------------------------------------------------


def _raw_for(n: int, draft: dict) -> dict:
    pending = draft["wizard"]["pending"].get(n)
    if pending is not None:
        return pending
    seed = draft["seed"]
    return {1: _raw1_seed, 2: _raw2_seed, 3: _raw3_seed, 4: _raw4_seed, 5: _raw5_seed}[n](seed)


def _info(request: web.Request) -> dict[str, Any]:
    return {"this": _this_node()}


APPLY = {1: _apply1, 2: _apply2, 3: _apply3, 4: _apply4, 5: _apply5}


def _step_ctx(request: web.Request, draft: dict, n: int, raw: dict | None, errors: dict | None) -> dict[str, Any]:
    seed = draft["seed"]
    meta = draft["wizard"]
    raw = raw if raw is not None else (_raw_for(n, draft) if n <= 5 else {})
    errors = dict(errors or {})
    if raw is not None and n in meta["pending"] and not errors and n <= 5:
        # values left with «← Назад»: show what is wrong with them right away
        errors = APPLY[n](copy.deepcopy(seed), raw, _info(request))
    ctx: dict[str, Any] = {"raw": raw, "errors": errors, "has_errors": any(not k.startswith("probe") for k in errors)}
    if n == 1:
        ctx["fields"] = SITE_FIELDS
    elif n == 2:
        ctx["groups"] = NET_GROUPS
        net = _net(raw.get("cidr"))
        blk = _block(net, raw.get("services_start") or None)
        ctx["block"] = blk if blk and net and blk[1] in net else None
    elif n == 3:
        this = _this_node()
        rows = []
        for i, r in enumerate(raw.get("rows") or []):
            rows.append(
                dict(
                    r,
                    i=i,
                    this=_is_this(r, this) and not _row_empty(r),
                    hostkey=meta["hostkeys"].get(r.get("ip", "").strip()),
                )
            )
        ctrl = _s(raw.get("controller"))
        if not ctrl.isdigit():
            ctrl = next((str(r["i"]) for r in rows if r["this"]), "0")
        mg = ((seed.get("network") or {}).get("management") or {}) if isinstance(seed.get("network"), dict) else {}
        net = _net(mg.get("cidr")) if isinstance(mg, dict) else None
        blk = _block(net, mg.get("services_start") if isinstance(mg, dict) else None)
        ctx.update(
            rows=rows,
            controller=ctrl,
            this=this,
            net=net,
            block=blk,
            hints=NODE_HINTS,
            probe=meta.get("probe"),
            this_listed=any(r["this"] for r in rows),
            max_nodes=MAX_NODES,
        )
    elif n == 4:
        chosen = set(raw.get("components") or [])
        ctx["components"] = [
            {
                "name": c,
                "title": COMPONENTS[c]["title"],
                "desc": COMPONENTS[c]["desc"],
                "note": COMPONENT_NOTES.get(c, ""),
                "checked": c in chosen,
            }
            for c in SELECTABLE
        ]
        sds = raw.get("vm_storage") or "none"
        ctx["vm_storages"] = [
            {"name": c, "title": COMPONENTS[c]["title"], "desc": COMPONENTS[c]["desc"],
             "note": COMPONENT_NOTES.get(c, ""), "checked": sds == c} for c in VM_STORAGES
        ] + [{"name": "none", "title": "Без общего хранилища",
              "desc": "диски ВМ на локальных хранилищах EVI каждого узла (local-lvm, local-zfs)",
              "note": "Живая миграция — с переносом дисков, HA не перезапустит ВМ на другом узле. Хранилище можно "
                      "добавить позже в разделе «Компоненты».", "checked": sds not in VM_STORAGES}]
        ctx["nodes_count"] = _nodes_count(seed)
        ctx["cluster"] = COMPONENTS["cluster"]
    elif n == 5:
        schema = load_schema()
        sections = []
        for comp in _param_components(seed):
            flds = []
            for f in fields.fields_for(comp, schema):
                name = f"{comp}.f_{f['key']}"
                flds.append(
                    dict(
                        f,
                        name=name,
                        id="f_" + name.replace(".", "-"),
                        value=raw.get(name, ""),
                        error=errors.get(f"{comp}.{f['key']}"),
                    )
                )
            keys = KEY_FIELDS.get(comp, [])
            main = sorted([f for f in flds if f["key"] in keys], key=lambda f: keys.index(f["key"]))
            other = [f for f in flds if f["key"] not in keys]
            title = COMPONENTS[comp]["title"]
            sections.append(
                {
                    "name": comp,
                    "title": title,
                    "desc": COMPONENTS[comp]["desc"],
                    "main": main,
                    "other": other,
                    "other_open": any(f["error"] for f in other),
                    "error": errors.get(f"{comp}._"),
                }
            )
        ctx["sections"] = sections
    elif n in (6, 7):
        ctx["review"] = _review(seed, _this_node())
        ctx["yaml"] = _seed_text(seed, request.get("user"))
        ctx["seed_exists"] = data.ctx(request).seed_path.exists()
    return ctx


def _page(
    request: web.Request,
    draft: dict,
    n: int,
    *,
    raw: dict | None = None,
    errors: dict | None = None,
    status: int = 200,
    extra: dict | None = None,
) -> web.Response:
    meta = draft["wizard"]
    first_open = _first_open(meta)
    step = STEP_BY_N[n]
    what = step["title"]                 # a msgid: said in its turn in the page's title
    bar = [
        {
            "n": s["n"],
            "title": s["title"],
            "done": s["n"] in meta["done"],
            "current": s["n"] == n,
            "reachable": s["n"] <= first_open,
        }
        for s in STEPS
    ]
    c = data.ctx(request)
    ctx = _step_ctx(request, draft, n, raw, errors)
    ctx.update(extra or {})
    return render.page(
        request,
        "wizard.html",
        title=f"Мастер развёртывания — {what}",
        active="wizard",
        status=status,
        step=step,
        steps=bar,
        last=LAST,
        meta=meta,
        draft_saved=draft.get("saved", False),
        draft_path=str(_draft_path(request)),
        seed_path=str(c.seed_path),
        busy=data.busy(request),
        deployed=(c.state_dir / ".deployed").exists(),
        **ctx,
    )


# --- handlers -------------------------------------------------------------------------------------------------


async def index(request: web.Request) -> web.Response:
    draft = await _load(request)
    meta = draft["wizard"]
    first_open = _first_open(meta)
    q = request.query.get("step", "")
    n = int(q) if q.isdigit() and 1 <= int(q) <= LAST else min(meta["step"], first_open)
    if n > first_open:
        render.flash(request, "info", f"Сначала завершите шаг {first_open} «{STEP_BY_N[first_open]['title']}».")
        raise web.HTTPFound(f"/wizard?step={first_open}")
    return _page(request, draft, n)


def _mark_changed(meta: dict, n: int, changed: bool) -> None:
    if changed:
        meta["done"] = [x for x in meta["done"] if x < LAST - 1 and not (n == 4 and x == 5)]


async def save_step(request: web.Request) -> web.Response:
    try:
        n = int(request.match_info["n"])
    except ValueError as exc:
        raise web.HTTPNotFound(text="нет такого шага") from exc
    if not 1 <= n <= LAST:
        raise web.HTTPNotFound(text="нет такого шага")
    form = await request.post()
    draft = await _load(request)
    meta = draft["wizard"]
    first_open = _first_open(meta)
    if n > first_open:
        render.flash(request, "err", f"Сначала завершите шаг {first_open} «{STEP_BY_N[first_open]['title']}».")
        raise web.HTTPFound(f"/wizard?step={first_open}")
    if n == LAST:
        return await _launch(request, draft)
    back = _s(form.get("nav")) == "back"
    if n == 6:
        if back:
            meta["step"] = 5
            _write_draft(request, draft)
            raise web.HTTPFound("/wizard?step=5")
        rv = _review(draft["seed"])
        if not rv["ok"]:
            meta["done"] = [x for x in meta["done"] if x != 6]
            _write_draft(request, draft)
            return _page(request, draft, 6, status=422)
        meta["done"] = sorted(set(meta["done"]) | {6})
        meta["step"] = 7
        _write_draft(request, draft)
        raise web.HTTPFound("/wizard?step=7")
    if n == 3:
        raw = _raw3_form(form)
        resp = await _nodes_action(request, draft, raw, form)
        if resp is not None:
            return resp
    elif n == 5:
        raw = _raw5_form(form, draft["seed"])
    else:
        raw = {1: _raw1_form, 2: _raw2_form, 4: _raw4_form}[n](form)
    seed = copy.deepcopy(draft["seed"])
    errors = APPLY[n](seed, raw, _info(request))
    if errors:
        if back:  # keep what was typed; the step stays incomplete until saved with «Далее →»
            meta["pending"][n] = raw
            meta["done"] = [x for x in meta["done"] if x != n]
            meta["step"] = max(1, n - 1)
            _write_draft(request, draft)
            raise web.HTTPFound(f"/wizard?step={meta['step']}")
        return _page(request, draft, n, raw=raw, errors=errors, status=422)
    changed = seed != draft["seed"]
    draft["seed"] = seed
    meta["pending"].pop(n, None)
    if n == 3:
        meta["probe"] = None
    _mark_changed(meta, n, changed)
    meta["done"] = sorted(set(meta["done"]) | {n})
    meta["step"] = max(1, n - 1) if back else n + 1
    _write_draft(request, draft)
    raise web.HTTPFound(f"/wizard?step={meta['step']}")


# --- step 3 actions: rows and «connect by root password» ------------------------------------------------------


def _keep_rows(request: web.Request, draft: dict, raw: dict) -> None:
    meta = draft["wizard"]
    meta["pending"][3] = raw
    meta["done"] = [x for x in meta["done"] if x != 3]
    meta["step"] = 3
    _write_draft(request, draft)


async def _nodes_action(request: web.Request, draft: dict, raw: dict, form) -> web.Response | None:
    meta = draft["wizard"]
    rows = raw["rows"]
    if form.get("probe_accept") or form.get("probe_reject"):
        probe = meta.get("probe")
        meta["probe"] = None
        if probe and form.get("probe_accept"):
            _apply_probe(raw, probe)
            meta["hostkeys"][probe["ip"]] = probe["fingerprint"]
            render.flash(request, "ok", f"Узел {probe['ip']} подтверждён: строка заполнена данными узла.")
        elif probe:
            gone = " и удалён из known_hosts" if _forget_host_key(probe["ip"]) else ""
            render.flash(
                request,
                "warn",
                f"Ключ узла {probe['ip']} отклонён{gone}. Если отпечаток не совпал с "
                "консолью узла, пароль root мог попасть на чужой сервер — смените его.",
            )
        _keep_rows(request, draft, raw)
        raise web.HTTPFound("/wizard?step=3")
    if form.get("del_row") is not None:
        pos = _s(form.get("del_row"))
        if pos.isdigit() and int(pos) < len(rows):
            i = int(pos)
            rows.pop(i)
            ctrl = _s(raw.get("controller"))
            if ctrl.isdigit():
                c = int(ctrl)
                raw["controller"] = "" if c == i else str(c - 1 if c > i else c)
        if not rows:
            rows.append({"name": "", "ip": "", "mac": "", "serial": "", "orig": ""})
        _keep_rows(request, draft, raw)
        raise web.HTTPFound("/wizard?step=3")
    if form.get("add_row") is not None:
        if len(rows) >= MAX_NODES:
            render.flash(request, "err", f"Не больше {MAX_NODES} узлов.")
        else:
            rows.append({"name": "", "ip": "", "mac": "", "serial": "", "orig": ""})
        _keep_rows(request, draft, raw)
        raise web.HTTPFound("/wizard?step=3")
    if form.get("probe") is not None:
        return await _probe(request, draft, raw, form)
    return None


async def _probe(request: web.Request, draft: dict, raw: dict, form) -> web.Response:
    rows = raw["rows"]
    pos = _s(form.get("probe"))
    password = _s(form.get("probe_password"))
    fp = _s(form.get("probe_fingerprint")).strip()
    e: dict[str, str] = {}
    row = rows[int(pos)] if pos.isdigit() and int(pos) < len(rows) else None
    ip = _ipv4(row.get("ip", "")) if row else None
    if row is None:
        e["probe"] = "Строка узла не найдена — обновите страницу."
    elif ip is None:
        e[f"n{pos}_ip"] = "Укажите IPv4-адрес узла, чтобы подключиться к нему."
        e["probe"] = "Для подключения нужен IPv4-адрес узла."
    elif _is_this(row, _this_node()):
        e["probe"] = "Это узел, на котором работает консоль: подключение по паролю не нужно."
    if not password:
        e["probe_password"] = "Введите пароль root узла."  # noqa: S105 - a message, not a password
    elif len(password) > 1024:
        e["probe_password"] = "Слишком длинный пароль."  # noqa: S105 - a message, not a password
    if fp and not FP_RE.fullmatch(fp):
        e["probe_fingerprint"] = "Формат: SHA256: и 43 символа base64, как выводит ssh-keygen -lf."
    if e:
        e.setdefault("probe", "Подключение не выполнено — исправьте отмеченные поля.")
        return _page(request, draft, 3, raw=raw, errors=e, status=422)
    from tulpar import nodes as nodes_mod

    loop = asyncio.get_running_loop()
    if not fp:
        # the password goes only to a key the person compared with the node's screen, as in «Быстрый старт» (the audit
        # of 1.18.0, INF-07): first the key, read over the network without logging in; the password is not kept
        try:
            got = await loop.run_in_executor(None, functools.partial(nodes_mod.host_fingerprint, str(ip)))
        except Exception as exc:  # noqa: BLE001 - no route, refused, not SSH: said, nothing sent
            why = str(exc)[:200] or type(exc).__name__
            return _page(request, draft, 3, raw=raw, status=502,
                         errors={"probe": f"Узел {ip} не отвечает по SSH: {why}"})
        return _page(request, draft, 3, raw=raw, extra={"probe_fp": got, "probe_notice": (
            f"Отпечаток ключа узла {ip} по сети: {got}. Сверьте его со строкой «SSH ED25519» на экране узла; если "
            "совпадает — введите пароль root ещё раз и подключите узел. Пароль пока никуда не отправлен.")})
    try:
        facts = await loop.run_in_executor(
            None, functools.partial(nodes_mod.bootstrap_node, str(ip), password, expected_fingerprint=fp)
        )
    except Exception as exc:  # noqa: BLE001 - shown to the operator
        log.warning("wizard: bootstrap of %s failed: %s", ip, exc)
        return _page(request, draft, 3, raw=raw, status=502, errors={"probe": f"Не удалось подключиться к {ip}: {exc}"})
    probe = _probe_facts(facts, str(ip), int(pos))
    draft = await _load(request)  # re-read: the draft may have changed while connecting
    draft["wizard"]["probe"] = probe
    log.info("wizard: node %s bootstrapped by %s (host key %s)", ip, request.get("user"), probe["fingerprint"])
    _keep_rows(request, draft, raw)
    raise web.HTTPFound("/wizard?step=3")


def _probe_facts(facts: Any, ip: str, pos: int) -> dict[str, Any]:
    """Facts reported by the remote node (untrusted): keep only well-formed values."""
    f = facts if isinstance(facts, dict) else {}
    host = _s(f.get("hostname")).strip().lower()
    macs = [
        m
        for m in (_s(x).strip().lower() for x in (f.get("macs") or []) if isinstance(f.get("macs"), list))
        if MAC_RE.fullmatch(m)
    ][:16]
    serial = _s(f.get("serial")).strip()
    if serial.lower() in SERIAL_PLACEHOLDERS or len(serial) > 128 or not serial.isprintable():
        serial = ""
    return {
        "row": pos,
        "ip": ip,
        "hostname": host if HOSTNAME_RE.fullmatch(host) else "",
        "fqdn": _s(f.get("fqdn"))[:255],
        "arch": _s(f.get("arch"))[:32],
        "pveversion": _s(f.get("pveversion"))[:200],
        "macs": macs,
        "serial": serial,
        "fingerprint": _s(f.get("host_key_fingerprint"))[:100],
        "in_cluster": bool(f.get("in_cluster")),
        "time": _now_iso(),
    }


def _apply_probe(raw: dict, probe: dict) -> None:
    rows = raw["rows"]
    row = next((r for r in rows if r.get("ip", "").strip() == probe["ip"]), None)
    if row is None:
        row = {"name": "", "ip": probe["ip"], "mac": "", "serial": "", "orig": ""}
        rows.append(row)
    if not row.get("name", "").strip() and probe.get("hostname"):
        row["name"] = probe["hostname"]
    if not row.get("mac", "").strip() and probe.get("macs"):
        row["mac"] = ", ".join(probe["macs"])
    if not row.get("serial", "").strip() and probe.get("serial"):
        row["serial"] = probe["serial"]


def _forget_host_key(ip: str) -> bool:
    """Drop the host key pinned by bootstrap_node for a rejected node (best effort; plain, ``[ip]:port`` and hashed
    entries — through the one locked writer of known_hosts, tulpar.hostkeys.rewrite_known_hosts)."""
    from tulpar import hostkeys
    from tulpar import nodes as nodes_mod

    try:
        return hostkeys.unpin(nodes_mod.KNOWN_HOSTS, [ip]) > 0
    except OSError as exc:
        log.warning("wizard: cannot update %s: %s", nodes_mod.KNOWN_HOSTS, exc)
        return False


def _unpin_gone(request: web.Request, old: dict | None, new: dict, user: str | None) -> None:
    """The seed written by the wizard no longer gives an address to the node it had: the key pinned for it is
    forgotten — a new server planned on the address must not be taken for the installed node it replaced (as the
    seed's other writers do, tulpar.lifecycle.Lifecycle._unpin_gone; review 1.15.0, verification)."""
    from tulpar import hostkeys
    from tulpar import nodes as nodes_mod

    gone = hostkeys.gone_addresses(old, new)
    if not gone:
        return
    path = request.app.get("provision_known_hosts") or nodes_mod.KNOWN_HOSTS
    try:
        n, result, err = hostkeys.unpin(path, gone), "ok", None
    except OSError as exc:
        n, result, err = 0, "failed", str(exc)[:200]
        log.warning("wizard: cannot update %s: %s", path, exc)
    if not n and result == "ok":
        return
    sec = request.app.get("security")
    if sec is not None:
        details: dict[str, Any] = {"addresses": gone, "entries": n}
        if err:
            details["error"] = err
        sec.audit({"cat": "audit", "type": "change", "action": "known-hosts-unpin", "user": user or "wizard",
                   "object": "site", "result": result, "ip": request.remote or "?", "details": details})


# --- step 7: save the seed and start the deployment -----------------------------------------------------------


def _save_seed(path: Path, text: str) -> Path | None:
    from tulpar import durable
    bak = durable.keep_copy(path)                   # BUG-08: the same numbered copies as every seed change
    _atomic_write(path, text)
    return bak


async def _launch(request: web.Request, draft: dict) -> web.Response:
    meta = draft["wizard"]
    if any(n not in meta["done"] for n in range(1, LAST)):
        first = _first_open(meta)
        render.flash(request, "err", f"Сначала завершите шаг {first} «{STEP_BY_N[first]['title']}».")
        raise web.HTTPFound(f"/wizard?step={first}")
    busy = data.busy(request)
    if busy:
        render.flash(request, "err", f"Сейчас выполняется «{busy['title']}». Запуск возможен после её завершения.")
        raise web.HTTPFound("/wizard?step=7")
    rv = _review(draft["seed"])
    if not rv["ok"]:
        meta["done"] = [x for x in meta["done"] if x != 6]
        _write_draft(request, draft)
        render.flash(request, "err", "Черновик содержит ошибки — исправьте их и повторите проверку.")
        raise web.HTTPFound("/wizard?step=6")
    from tulpar import runner
    from tulpar import secrets as secrets_mod

    c = data.ctx(request)
    user = request.get("user")
    try:
        old = yaml.safe_load(c.seed_path.read_text("utf-8")) if c.seed_path.exists() else None
    except (OSError, yaml.YAMLError):
        old = None
    bak = _save_seed(c.seed_path, _seed_text(draft["seed"], user))
    log.info("wizard: seed %s saved by %s (backup: %s)", c.seed_path, user, bak)
    _unpin_gone(request, old if isinstance(old, dict) else None, draft["seed"], user)
    try:  # exactly what POST /api/deploy does, from the file just written
        r = resolve(load_seed_file(str(c.seed_path)))
        runner.select(r.config, [])
    except (SeedError, ValueError, OSError) as exc:
        render.flash(request, "err", f"Seed сохранён, но развёртывание не запущено: {exc}")
        raise web.HTTPFound("/wizard?step=6") from exc
    try:
        sec = secrets_mod.ensure_site(r.config["site"]["name"], config=r.config)
    except Exception as exc:  # noqa: BLE001 - PKI/secrets store problem: tell the operator, keep the draft
        log.exception("wizard: site secrets unavailable")
        render.flash(
            request, "err", f"Seed сохранён, но секреты площадки не подготовлены: {exc}. Развёртывание не запущено."
        )
        raise web.HTTPFound("/wizard?step=7") from exc
    job = data.jobs(request).start(
        "deploy",
        "Развёртывание: все компоненты",
        runner.deploy,
        r.config,
        sec,
        only=[],
        check=False,
        local_controller=True,
        mark_state=True,
        user=user,
    )
    log.info("deploy %s started by %s from the wizard", job, user)
    with contextlib.suppress(FileNotFoundError):
        _draft_path(request).unlink()
    render.flash(
        request,
        "ok",
        f"Seed сохранён в {c.seed_path} (предыдущая версия — {bak.name}). Развёртывание запущено." if bak else
        f"Seed сохранён в {c.seed_path}. Развёртывание запущено.",
    )
    raise web.HTTPFound(f"/jobs/{job}")


# --- reset / download -----------------------------------------------------------------------------------------


async def reset(request: web.Request) -> web.Response:
    p = _draft_path(request)
    try:
        p.unlink()
        render.flash(request, "ok", "Черновик сброшен. Мастер заполнен заново по текущему seed или данным узла.")
    except FileNotFoundError:
        render.flash(request, "info", "Черновика не было — мастер уже показывает исходные данные.")
    raise web.HTTPFound("/wizard")


async def download(request: web.Request) -> web.Response:
    draft = await _load(request)
    text = _seed_text(draft["seed"], request.get("user"))
    return web.Response(
        text=text,
        content_type="application/x-yaml",
        charset="utf-8",
        headers={"Content-Disposition": 'attachment; filename="site.draft.yaml"', "Cache-Control": "no-store"},
    )


def routes() -> list:
    return [
        web.get("/wizard", index),
        web.post("/wizard/step/{n}", save_step),
        web.post("/wizard/reset", reset),
        web.get("/wizard/draft.yaml", download),
    ]
