# SPDX-License-Identifier: BUSL-1.1
"""Russian titles/descriptions of every component parameter of the seed and the form widgets for them.

Widgets: bool (checkbox), int, str, list (comma/space separated scalars), yaml (complex value edited as YAML),
choice (select). The values written back to the seed are validated by the seed JSON Schema (tulpar.config).
"""

from __future__ import annotations

from typing import Any

import yaml

# component -> field -> (title, description, widget, extra)
FIELDS: dict[str, dict[str, tuple[str, str, str, Any]]] = {
    "cluster": {
        "name": (
            "Имя кластера",
            "Имя кластера corosync. Задаётся один раз при создании кластера; "
            "смена имени у работающего кластера не поддерживается.",
            "str",
            None,
        ),
    },
    "ceph": {
        "version": ("Версия Ceph", "Выпуск Ceph из репозитория EVI (например, squid или tentacle).", "str", None),
        "mons": (
            "Мониторы (MON)",
            "Узлы с мониторами Ceph. Пусто — первые три узла. Нужно нечётное число (1, 3, 5).",
            "list",
            None,
        ),
        "mds": ("Серверы метаданных (MDS)", "Узлы с MDS для CephFS. Пусто — те же, что мониторы.", "list", None),
        "osd": (
            "Диски OSD",
            "devices: auto — только пустые диски без разделов и подписей; или список устройств "
            "по узлам. min_size_gb — минимальный размер диска под OSD.",
            "yaml",
            "devices: auto\nmin_size_gb: 100\n",
        ),
        "pools": (
            "Пулы RBD",
            "Список пулов: name, size (число реплик), min_size, application, storage_id (имя "
            "хранилища в EVI), content.",
            "yaml",
            "- name: vm\n  size: 3\n  min_size: 2\n",
        ),
        "cephfs": (
            "CephFS",
            "enabled — создать CephFS для ISO, шаблонов и резервных копий; name; storage_id.",
            "yaml",
            "enabled: true\n",
        ),
    },
    "sdn": {
        "default_zone": ("Зона по умолчанию", "Зона SDN, в которую попадают VLAN из списка vlans.", "str", None),
        "vlans": (
            "VLAN",
            'Список VLAN: {id, name, cidr, gateway, alias} или диапазон строкой "300-310". '
            "Для каждой записи создаётся VNet с тегом и подсеть.",
            "yaml",
            '- {id: 100, name: prod, cidr: 10.100.0.0/24, gateway: 10.100.0.1}\n- "200-202"\n',
        ),
        "zones": (
            "Зоны",
            "Зоны SDN: id, type (vlan, qinq, vxlan, evpn, simple), bridge, mtu, ipam.",
            "yaml",
            "- {id: vlan, type: vlan, bridge: vmbr0}\n",
        ),
        "vnets": ("VNet", "Виртуальные сети: id, zone, tag, alias, vlanaware, isolate_ports.", "yaml", None),
        "subnets": ("Подсети", "Подсети VNet: vnet, cidr, gateway, snat, dhcp_range, dns_zone_prefix.", "yaml", None),
        "controllers": ("Контроллеры EVPN/BGP", "Контроллеры SDN (для зон EVPN): id, type, asn, peers.", "yaml", None),
        "ipams": ("Внешние IPAM", "Внешние IPAM (NetBox, phpIPAM): id, type, url, token.", "yaml", None),
    },
    "powerdns": {
        "instances": (
            "Экземпляры",
            "До двух контейнеров: первичный и вторичный сервер. Пусто — адреса и идентификаторы из "
            "фиксированных слотов площадки.",
            "yaml",
            None,
        ),
        "size": (
            "Размер контейнера",
            "cores, memory_mb, disk_gb для каждого контейнера PowerDNS.",
            "yaml",
            "cores: 2\nmemory_mb: 1024\ndisk_gb: 8\n",
        ),
        "extra_zones": (
            "Дополнительные зоны",
            "Авторитетные зоны помимо домена площадки и обратных зон.",
            "list",
            None,
        ),
        "forwarders": ("Пересылка запросов", "Вышестоящие DNS-серверы для рекурсора (IPv4).", "list", None),
        "allow_recursion_from": (
            "Рекурсия разрешена из",
            "Сети (CIDR), которым разрешены рекурсивные запросы. Пусто — сети площадки.",
            "list",
            None,
        ),
        "sdn_integration": (
            "Интеграция с SDN",
            "Подключить DNS-плагин EVI: записи ВМ в подсетях SDN регистрируются автоматически.",
            "bool",
            None,
        ),
    },
    "samba_ad": {
        "realm": (
            "Realm AD",
            "DNS-имя домена Active Directory (например, AD.CORP.EXAMPLE). Пусто — ad.<домен площадки>.",
            "str",
            None,
        ),
        "netbios": ("NetBIOS-имя", "Короткое имя домена, до 15 символов.", "str", None),
        "instances": ("Контроллеры домена", "До двух контейнеров; второй реплицирует первый.", "yaml", None),
        "size": ("Размер контейнера", "cores, memory_mb, disk_gb для каждого контроллера.", "yaml", None),
        "evi_realm": (
            "Каталог входа в EVI",
            "Добавить домен как каталог входа в EVI (синхронизация пользователей и групп).",
            "bool",
            None,
        ),
        "base_ou": ("Базовое OU", "Организационная единица для служебных учётных записей Tulpar.", "str", None),
    },
    "lb": {
        "vip": (
            "Виртуальный IP (VIP)",
            "Адрес VRRP, который обслуживают балансировщики. Пусто — слот площадки.",
            "str",
            None,
        ),
        "vrid": ("VRRP ID", "Идентификатор группы VRRP (1–255), уникальный в сети управления.", "int", None),
        "instances": ("Экземпляры", "Два контейнера HAProxy + keepalived.", "yaml", None),
        "size": ("Размер контейнера", "cores, memory_mb, disk_gb.", "yaml", None),
        "services": (
            "Сервисы",
            "Публикуемые сервисы: name, port, mode (tcp/http), backends (адрес:порт).",
            "yaml",
            '- {name: web, port: 443, mode: tcp, backends: ["10.0.0.10:443", "10.0.0.11:443"]}\n',
        ),
    },
    "pbs": {
        "mode": (
            "Режим",
            "lxc — PBS в контейнере на площадке (только amd64); external — существующий хост PBS.",
            "choice",
            ["lxc", "external"],
        ),
        "instance": ("Контейнер PBS", "Параметры контейнера (режим lxc). Пусто — слот площадки.", "yaml", None),
        "size": ("Размер контейнера", "cores, memory_mb, disk_gb.", "yaml", None),
        "external_host": ("Внешний хост", "Адрес существующего PBS (режим external).", "str", None),
        "datastore": ("Datastore", "Имя хранилища резервных копий в PBS.", "str", None),
        "datastore_size_gb": ("Размер datastore, ГБ", "Размер тома под резервные копии (режим lxc).", "int", None),
        "datastore_storage": (
            "Хранилище тома",
            "Хранилище EVI для тома datastore. Пусто — автоматически.",
            "str",
            None,
        ),
        "schedule": (
            "Расписание",
            "Расписание задания резервного копирования в формате EVI (например, 01:00 или mon..fri 02:30).",
            "str",
            None,
        ),
        "keep": (
            "Хранение",
            "Политика хранения: daily, weekly, monthly, yearly (число копий).",
            "yaml",
            "daily: 7\nweekly: 4\nmonthly: 6\n",
        ),
        "encryption": (
            "Шифрование",
            "Шифровать резервные копии на стороне клиента (ключ хранится на площадке).",
            "bool",
            None,
        ),
    },
    "devops": {
        "k8s_version": ("Версия Kubernetes", "Версия kubeadm/kubelet (например, 1.35.10).", "str", None),
        "control_planes": ("Узлы управления", "Число ВМ control plane: 1 или 3 (для отказоустойчивости).", "int", None),
        "workers": ("Рабочие узлы", "Число рабочих ВМ (0–10).", "int", None),
        "cp_size": ("Размер ВМ управления", "cores, memory_mb, disk_gb.", "yaml", None),
        "worker_size": ("Размер рабочей ВМ", "cores, memory_mb, disk_gb.", "yaml", None),
        "pod_cidr": ("Сеть подов", "CIDR адресов подов Cilium.", "str", None),
        "service_cidr": ("Сеть сервисов", "CIDR ClusterIP-сервисов.", "str", None),
        "cilium_version": ("Версия Cilium", "Версия чарта Cilium.", "str", None),
        "helm_version": ("Версия Helm", "Версия Helm на контроллере.", "str", None),
        "gitlab": ("GitLab", "enabled, версия чарта, размер томов, runner.", "yaml", "enabled: true\n"),
        "harbor": ("Harbor", "enabled, версия чарта, размер хранилища (только amd64).", "yaml", "enabled: true\n"),
    },
    "migrator": {
        "file_roots": (
            "Каталоги с образами",
            "Каталоги на узле, из которых команда tulpar migrate и прежний API мастера берут OVA/OVF/VMDK.",
            "list",
            None,
        ),
    },
    "hoststore": {
        "nodes": (
            "Узлы и диски",
            "Узел → журнал (log: NVMe с защитой от потери питания) и не меньше трёх HDD (hdd), по путям "
            "/dev/disk/by-id/…; для стенда без дисков — lab: true. Диски должны быть пустыми: Tulpar размечает их "
            "сам и ничего не стирает.",
            "yaml",
            "evi01:\n  log: /dev/disk/by-id/nvme-…\n  hdd: [/dev/disk/by-id/scsi-…, /dev/disk/by-id/scsi-…, "
            "/dev/disk/by-id/scsi-…]\nevi02: {lab: true}\n",
        ),
        "ec": (
            "Схема EC",
            "auto — по числу дисков, на новом узле — по рекомендации советника HostStore; или 1+2, 3+2, 4+2, 3+3, 2+4.",
            "choice",
            ["auto", "1+2", "3+2", "4+2", "3+3", "2+4"],
        ),
        "storage_id": ("Хранилище EVI", "Имя хранилища дисков ВМ (по умолчанию hoststore).", "str", None),
    },
    "backup": {
        "node": ("Узел копирования", "Узел, который делает копии на S3 и проверки (по умолчанию контроллер); "
                                     "сменные диски и ленты — на узлах, к которым подключены.", "str", None),
        "rpo_hours": ("Допустимый возраст копии, ч", "ВМ задания без свежей копии дольше этого — оповещение "
                                                      "(0 — не следить).", "int", None),
        "rotate_days": ("Смена сменных дисков, дн", "Один и тот же диск набора дольше — напоминание о ротации.",
                        "int", None),
        "repositories": ("Хранилища копий", "Хранилища EVI для заданий резервного копирования: dir (node, path), "
                                            "nfs (server, export), smb (server, share, username; пароль — секрет "
                                            "backup_smb_<имя>), lun (node, device — пустой LUN iSCSI/FC).",
                         "yaml", "- name: bk-nas\n  type: nfs\n  server: 10.10.0.5\n  export: /export/backup\n"),
        "targets": ("Цели копий", "s3 (endpoint, bucket, access_key; секрет — backup_s3_<имя>), usb (node), tape "
                                  "(node, changer: auto, drives: [auto]). Копии шифруются ключом площадки.", "yaml",
                    "- name: s3-dr\n  type: s3\n  endpoint: https://s3.example.kz\n  bucket: tulpar\n"
                    "  access_key: TULPAR\n"),
        "pools": ("Пулы лент", "name, target (ленточная цель), media_set (never/day/week/month), retention_days.",
                  "yaml", None),
        "copies": ("Копирования", "Из хранилищ (from) в цель или пул (to) по расписанию; keep — сколько хранить.",
                   "yaml", None),
        "restore_tests": ("Проверки восстановлением", "from, guests (names или random), schedule, storage.",
                          "yaml", None),
        "staging": ("Хранилище для восстановления", "Куда извлекаются копии с S3, дисков и лент перед "
                                                   "восстановлением (по умолчанию первое файловое хранилище).",
                    "str", None),
    },
}


def fields_for(component: str, schema: dict) -> list[dict]:
    """Form field descriptors for a component: schema properties + help texts (enabled excluded)."""
    props = (
        schema.get("properties", {})
        .get("components", {})
        .get("properties", {})
        .get(component, {})
        .get("properties", {})
    )
    helps = FIELDS.get(component, {})
    out = []
    for key, spec in props.items():
        if key == "enabled" or spec.get("deprecated"):   # an old name of a key: read, never offered
            continue
        title, desc, widget, extra = helps.get(key, (key, spec.get("description", ""), _guess(spec), None))
        if not desc and spec.get("description"):
            desc = spec["description"]
        out.append(
            {
                "key": key,
                "title": title,
                "desc": desc,
                "widget": widget,
                "example": extra if widget == "yaml" else None,
                "choices": extra if widget == "choice" else (spec.get("enum") or None),
            }
        )
    return out


def _guess(spec: dict) -> str:
    t = spec.get("type")
    if t == "boolean":
        return "bool"
    if t == "integer":
        return "int"
    if t == "array" and spec.get("items", {}).get("type") == "string":
        return "list"
    if t in ("array", "object") or "$ref" in spec:
        return "yaml" if t in ("array", "object") else "str"
    return "str"


def value_for(field: dict, params: dict) -> str:
    v = params.get(field["key"])
    if v is None:
        return ""
    w = field["widget"]
    if w == "bool":
        return "1" if v else ""
    if w == "list":
        return ", ".join(str(x) for x in v) if isinstance(v, list) else str(v)
    if w == "yaml":
        return yaml.safe_dump(v, allow_unicode=True, sort_keys=False, default_flow_style=False)
    return str(v)


class FormError(ValueError):
    def __init__(self, errors: dict[str, str]):
        super().__init__("; ".join(f"{k}: {v}" for k, v in errors.items()))
        self.errors = errors


def parse_form(fields: list[dict], form) -> dict:
    """Form → params dict for the seed section (empty inputs are omitted → defaults apply)."""
    params: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for f in fields:
        k, w = f["key"], f["widget"]
        name = "f_" + k
        if w == "bool":
            if form.get(name + "__present"):
                params[k] = bool(form.get(name))
            continue
        raw = str(form.get(name, "")).strip()
        if raw == "":
            continue
        if len(raw) > 32 * 1024:
            errors[k] = "слишком длинное значение"
            continue
        if w == "int":
            try:
                params[k] = int(raw)
            except ValueError:
                errors[k] = "нужно целое число"
        elif w == "list":
            params[k] = [x for x in raw.replace(";", ",").replace("\n", ",").replace(" ", ",").split(",") if x]
        elif w == "yaml":
            try:
                params[k] = yaml.safe_load(raw)
            except yaml.YAMLError as exc:
                errors[k] = f"ошибка YAML: {str(exc).splitlines()[0]}"
        else:
            params[k] = raw
    if errors:
        raise FormError(errors)
    return params
