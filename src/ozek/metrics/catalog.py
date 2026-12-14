# SPDX-License-Identifier: BUSL-1.1
"""What the console shows from the TSDB (docs/STAGE6.md §2, §3): dashboard panels and alert rules.

Queries are MetricsQL templates; ``{node}``, ``{vmid}`` … are replaced by :func:`render` with values checked against
strict patterns (an object name never becomes query syntax). Metric sources (docs/ru/METRICS.md §2):

* ``node_*`` — node exporter (and its textfile collectors: ``smartmon_*``, ``nvme_*``, ``node_ipmi_*``, ``apt_*``);
* ``pve_*`` — the PVE metric push (``object`` = nodes | qemu | lxc | storages; ``vmid``, ``guest``, ``storage``,
  ``instance`` = drive or NIC);
* ``tulpar_*`` — the node collector of Tulpar (corosync, HA, WireGuard, SAN paths, reports);
* ``frr_*`` — the FRR exporter; ``ceph_*`` — the Ceph mgr module; ``vm_*``, ``vmagent_*``, ``vmauth_*`` — the pipeline.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

VALUE_RE = {
    "node": re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$"),
    "cluster": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$"),
    "site": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$"),
    "vmid": re.compile(r"^[1-9][0-9]{2,8}$"),
    "storage": re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"),
}
RANGES = {"1h": (3600, 30), "6h": (6 * 3600, 120), "24h": (86400, 300), "7d": (7 * 86400, 1800),
          "30d": (30 * 86400, 7200)}
DEFAULT_RANGE = "1h"
# virtual and guest-side devices left out of the node charts (they are shown per guest)
NODE_DISKS = 'device!~"(dm|loop|zd|rbd|nbd|sr|fd|ram)[0-9].*"'
NODE_NICS = 'device!~"lo|tap.*|veth.*|fwbr.*|fwpr.*|fwln.*|vmbr[0-9]+v[0-9]+|wg.*|vrf.*|vx.*|vxlan.*|dummy.*"'
FS = 'fstype!~"tmpfs|ramfs|squashfs|overlay|fuse.*|nsfs|devtmpfs",mountpoint!~"/run.*|/dev.*|/proc.*|/sys.*"'


class CatalogError(ValueError):
    pass


def render(template: str, **values: str) -> str:
    """Fill a query template; every value must match its pattern (``VALUE_RE``)."""
    for k, v in values.items():
        pat = VALUE_RE.get(k)
        if pat is None or not pat.match(str(v)):
            raise CatalogError(f"недопустимое значение {k}: {v!r}")
    return template.format(**values)


@dataclass(frozen=True)
class Panel:
    id: str
    title: str
    query: str
    unit: str = ""
    legend: str = ""          # label names joined into the series name, e.g. "device" or "mode"
    y_max: float | None = None
    thresholds: tuple[tuple[float, str], ...] = ()
    group: str = ""
    help: str = ""


@dataclass(frozen=True)
class Table:
    id: str
    title: str
    key: str                  # label that identifies a row
    columns: tuple[tuple[str, str, str], ...] = field(default_factory=tuple)  # (title, query, unit)
    group: str = ""


# a panel's query is data (MetricsQL), not a text of the console; the values its label_set gives the series are said
# by i18n.t where a chart names its lines — msgids of their own (tools/i18n/extract.py)
__i18n_data_args__ = {"Panel": (2, "query")}
LEGEND_WORDS = ("процессор", "память", "ввод-вывод", "занято", "кэш и буферы", "всего", "подкачка занята",
                "KSM: общие страницы", "в ВМ", "на узле", "выделено", "чтение", "запись", "приём", "передача",
                "контейнер")

NODE_PANELS: tuple[Panel, ...] = (
    Panel("cpu", "Загрузка процессора",
          '100 * (1 - avg(rate(node_cpu_seconds_total{{node="{node}",mode="idle"}}[2m])))', "%", y_max=100,
          thresholds=((85, "warn"), (95, "crit")), group="Процессор"),
    Panel("cpu_modes", "Процессор по режимам",
          '100 * sum by (mode) (rate(node_cpu_seconds_total{{node="{node}",mode!="idle"}}[2m])) / '
          'scalar(count(node_cpu_seconds_total{{node="{node}",mode="idle"}}))', "%", "mode", group="Процессор",
          help="user, system, iowait, steal, irq, softirq — доля всего процессора узла"),
    Panel("load", "Средняя нагрузка (load average)", 'node_load1{{node="{node}"}} or node_load5{{node="{node}"}} '
          'or node_load15{{node="{node}"}}', "", "__name__", group="Процессор"),
    Panel("psi", "Ожидание ресурсов (PSI)",
          'label_set(100 * rate(node_pressure_cpu_waiting_seconds_total{{node="{node}"}}[2m]), "resource", "процессор")'
          ' or label_set(100 * rate(node_pressure_memory_waiting_seconds_total{{node="{node}"}}[2m]), "resource", '
          '"память") or label_set(100 * rate(node_pressure_io_waiting_seconds_total{{node="{node}"}}[2m]), '
          '"resource", "ввод-вывод")', "%", "resource", group="Процессор",
          help="доля времени, когда задачи узла ждали процессор, память или ввод-вывод"),
    Panel("mem", "Память", 'label_set(node_memory_MemTotal_bytes{{node="{node}"}} - '
          'node_memory_MemAvailable_bytes{{node="{node}"}}, "kind", "занято") or label_set(node_memory_Cached_bytes'
          '{{node="{node}"}} + node_memory_Buffers_bytes{{node="{node}"}}, "kind", "кэш и буферы") or '
          'label_set(node_memory_MemTotal_bytes{{node="{node}"}}, "kind", "всего")', "B", "kind", group="Память"),
    Panel("swap", "Подкачка и KSM", 'label_set(node_memory_SwapTotal_bytes{{node="{node}"}} - '
          'node_memory_SwapFree_bytes{{node="{node}"}}, "kind", "подкачка занята") or '
          'label_set(node_ksm_pages_sharing{{node="{node}"}} * 4096, "kind", "KSM: общие страницы")', "B", "kind",
          group="Память"),
    Panel("disk_iops", "Диски: операции в секунду",
          f'sum by (device) (rate(node_disk_reads_completed_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m]) + '
          f'rate(node_disk_writes_completed_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m]))', "ops", "device",
          group="Диски"),
    Panel("disk_bytes", "Диски: пропускная способность",
          f'sum by (device) (rate(node_disk_read_bytes_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m]) + '
          f'rate(node_disk_written_bytes_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m]))', "B/s", "device",
          group="Диски"),
    Panel("disk_latency", "Диски: задержка операции",
          f'(rate(node_disk_read_time_seconds_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m]) + '
          f'rate(node_disk_write_time_seconds_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m])) / '
          f'clamp_min(rate(node_disk_reads_completed_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m]) + '
          f'rate(node_disk_writes_completed_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m]), 0.01)', "s", "device",
          thresholds=((0.02, "warn"), (0.1, "crit")), group="Диски"),
    Panel("disk_util", "Диски: занятость",
          f'100 * rate(node_disk_io_time_seconds_total{{{{node="{{node}}",{NODE_DISKS}}}}}[2m])', "%", "device",
          y_max=100, group="Диски"),
    Panel("fs", "Файловые системы: заполнение",
          f'100 * (1 - node_filesystem_avail_bytes{{{{node="{{node}}",{FS}}}}} / '
          f'node_filesystem_size_bytes{{{{node="{{node}}",{FS}}}}})', "%", "mountpoint", y_max=100,
          thresholds=((85, "warn"), (95, "crit")), group="Диски"),
    Panel("net_bits", "Сеть: трафик (приём + передача)",
          f'8 * sum by (device) (rate(node_network_receive_bytes_total{{{{node="{{node}}",{NODE_NICS}}}}}[2m]) + '
          f'rate(node_network_transmit_bytes_total{{{{node="{{node}}",{NODE_NICS}}}}}[2m]))', "bit/s", "device",
          group="Сеть"),
    Panel("net_errors", "Сеть: ошибки и отброшенные пакеты",
          f'sum by (device) (rate(node_network_receive_errs_total{{{{node="{{node}}",{NODE_NICS}}}}}[2m]) + '
          f'rate(node_network_transmit_errs_total{{{{node="{{node}}",{NODE_NICS}}}}}[2m]) + '
          f'rate(node_network_receive_drop_total{{{{node="{{node}}",{NODE_NICS}}}}}[2m]) + '
          f'rate(node_network_transmit_drop_total{{{{node="{{node}}",{NODE_NICS}}}}}[2m]))', "ops", "device",
          group="Сеть"),
    Panel("temp", "Температуры", 'max by (chip, sensor) (node_hwmon_temp_celsius{{node="{node}"}}) or '
          'max by (sensor) (node_ipmi_temperature_celsius{{node="{node}"}})', "°C", "chip,sensor",
          group="Оборудование"),
    Panel("fans", "Вентиляторы и питание (BMC)", 'node_ipmi_speed_rpm{{node="{node}"}} or '
          'node_ipmi_power_watts{{node="{node}"}}', "", "sensor", group="Оборудование"),
    Panel("corosync", "Corosync: задержка каналов knet", 'tulpar_corosync_link_latency_seconds{{node="{node}"}}', "s",
          "peer,link", group="Кластер"),
    Panel("wg", "WireGuard: возраст рукопожатия", 'tulpar_wireguard_peer_handshake_age_seconds{{node="{node}"}} >= 0',
          "s", "peer", thresholds=((300, "warn"),), group="Кластер"),
)

NODE_TABLES: tuple[Table, ...] = (
    Table("guests", "ВМ узла", "vmid", (
        ("Имя", 'max by (vmid, guest, object) (pve_system_uptime{{node="{node}",object=~"qemu|lxc"}})', "name"),
        ("CPU", '100 * max by (vmid) (pve_system_cpu{{node="{node}",object=~"qemu|lxc"}})', "%"),
        ("Память", 'max by (vmid) (pve_system_mem{{node="{node}",object=~"qemu|lxc"}})', "B"),
        ("Диск", 'sum by (vmid) (rate(pve_system_diskread{{node="{node}",object=~"qemu|lxc"}}[5m]) + '
                 'rate(pve_system_diskwrite{{node="{node}",object=~"qemu|lxc"}}[5m]))', "B/s"),
        ("Сеть", 'sum by (vmid) (rate(pve_system_netin{{node="{node}",object=~"qemu|lxc"}}[5m]) + '
                 'rate(pve_system_netout{{node="{node}",object=~"qemu|lxc"}}[5m]))', "B/s"),
    ), group="ВМ"),
    Table("smart", "Диски: SMART и NVMe", "disk", (
        ("Исправен", 'smartmon_device_smart_healthy{{node="{node}"}} and on (node, disk) '   # no SMART: no value
                     'smartmon_device_smart_available{{node="{node}"}} == 1', "bool"),
        ("Переназначено секторов", 'smartmon_reallocated_sector_ct_raw_value{{node="{node}"}}', ""),
        ("Ожидают переназначения", 'smartmon_current_pending_sector_raw_value{{node="{node}"}}', ""),
        ("Температура", 'smartmon_temperature_celsius_raw_value{{node="{node}"}}', "°C"),
    ), group="Оборудование"),
    Table("nvme", "NVMe", "device", (
        ("Предупреждение", 'nvme_critical_warning{{node="{node}"}}', ""),
        ("Износ", '100 * nvme_percentage_used_ratio{{node="{node}"}}', "%"),
        ("Ошибки носителя", 'nvme_media_errors_total{{node="{node}"}}', ""),
        ("Резерв", '100 * nvme_available_spare_ratio{{node="{node}"}}', "%"),
    ), group="Оборудование"),
    Table("units", "Службы systemd в состоянии failed", "name", (
        ("Состояние", 'node_systemd_unit_state{{node="{node}",state="failed"}} == 1', "bool"),
    ), group="Узел"),
    Table("bgp", "BGP (FRR)", "peer", (
        ("Установлен", 'frr_bgp_peer_state{{node="{node}"}}', "bool"),
        ("Время работы", 'frr_bgp_peer_uptime_seconds{{node="{node}"}}', "s"),
    ), group="Кластер"),
    Table("san", "Пути SAN", "wwid", (
        ("Всего", 'tulpar_san_lun_paths{{node="{node}",state="total"}}', ""),
        ("Рабочих", 'tulpar_san_lun_paths{{node="{node}",state="usable"}}', ""),
        ("Отказавших", 'tulpar_san_lun_paths{{node="{node}",state="failed"}}', ""),
    ), group="Хранилища"),
)

GUEST_PANELS: tuple[Panel, ...] = (
    Panel("cpu", "Процессор (доля выделенных ядер)", '100 * pve_system_cpu{{vmid="{vmid}"}}', "%", y_max=100,
          group="Процессор и память"),
    Panel("psi", "Ожидание ресурсов (PSI, some)",
          'label_set(pve_system_pressurecpusome{{vmid="{vmid}"}}, "resource", "процессор") or '
          'label_set(pve_system_pressureiosome{{vmid="{vmid}"}}, "resource", "ввод-вывод") or '
          'label_set(pve_system_pressurememorysome{{vmid="{vmid}"}}, "resource", "память")', "%", "resource",
          group="Процессор и память"),
    Panel("mem", "Память", 'label_set(pve_system_mem{{vmid="{vmid}"}}, "kind", "в ВМ") or '
          'label_set(pve_system_memhost{{vmid="{vmid}"}}, "kind", "на узле") or '
          'label_set(pve_system_maxmem{{vmid="{vmid}"}}, "kind", "выделено")', "B", "kind",
          group="Процессор и память"),
    Panel("disk_iops", "Диски: операции в секунду", 'sum by (instance) (rate(pve_blockstat_rd_operations'
          '{{vmid="{vmid}"}}[2m]) + rate(pve_blockstat_wr_operations{{vmid="{vmid}"}}[2m]))', "ops", "instance",
          group="Диски"),
    Panel("disk_bytes", "Диски: пропускная способность", 'sum by (instance) (rate(pve_blockstat_rd_bytes'
          '{{vmid="{vmid}"}}[2m]) + rate(pve_blockstat_wr_bytes{{vmid="{vmid}"}}[2m])) or label_set('
          'rate(pve_system_diskread{{vmid="{vmid}",object="lxc"}}[2m]) + rate(pve_system_diskwrite{{vmid="{vmid}",'
          'object="lxc"}}[2m]), "instance", "контейнер")', "B/s", "instance", group="Диски"),
    Panel("disk_latency", "Диски: задержка операции",
          '(rate(pve_blockstat_rd_total_time_ns{{vmid="{vmid}"}}[2m]) + '
          'rate(pve_blockstat_wr_total_time_ns{{vmid="{vmid}"}}[2m])) / 1e9 / '
          'clamp_min(rate(pve_blockstat_rd_operations{{vmid="{vmid}"}}[2m]) + '
          'rate(pve_blockstat_wr_operations{{vmid="{vmid}"}}[2m]), 0.01)', "s", "instance",
          thresholds=((0.02, "warn"), (0.1, "crit")), group="Диски"),
    Panel("net", "Сеть", 'label_set(8 * rate(pve_system_netin{{vmid="{vmid}"}}[2m]), "dir", "приём") or '
          'label_set(8 * rate(pve_system_netout{{vmid="{vmid}"}}[2m]), "dir", "передача")', "bit/s", "dir",
          group="Сеть"),
)

STORAGE_PANELS: tuple[Panel, ...] = (
    Panel("pve_used", "Хранилища EVI: заполнение", '100 * max by (storage) (pve_system_used{object="storages"}) / '
          'max by (storage) (pve_system_total{object="storages"})', "%", "storage", y_max=100,
          thresholds=((80, "warn"), (90, "crit")), group="Хранилища EVI"),
    Panel("ceph_ops", "Ceph: операции в секунду", 'label_set(sum(rate(ceph_pool_rd[2m])), "dir", "чтение") or '
          'label_set(sum(rate(ceph_pool_wr[2m])), "dir", "запись")', "ops", "dir", group="Ceph"),
    Panel("ceph_bytes", "Ceph: пропускная способность", 'label_set(sum(rate(ceph_pool_rd_bytes[2m])), "dir", '
          '"чтение") or label_set(sum(rate(ceph_pool_wr_bytes[2m])), "dir", "запись")', "B/s", "dir", group="Ceph"),
    Panel("ceph_latency", "Ceph: задержка OSD (commit)", 'max by (ceph_daemon) (ceph_osd_commit_latency_ms) / 1000',
          "s", "ceph_daemon", thresholds=((0.05, "warn"),), group="Ceph"),
    Panel("ceph_pools", "Ceph: заполнение пулов", '100 * max by (name) (ceph_pool_percent_used * on (pool_id) '
          'group_left (name) ceph_pool_metadata)', "%", "name", y_max=100, group="Ceph"),
    Panel("san_paths", "SAN: рабочие пути по узлам", 'sum by (node) (tulpar_san_lun_paths{state="usable"})', "",
          "node", group="SAN"),
    Panel("hoststore_used", "HostStore: заполнение по узлам", '100 * (1 - max by (node) (hoststore_capacity_bytes'
          '{kind="free"}) / max by (node) (hoststore_capacity_bytes{kind="total"}))', "%", "node", y_max=100,
          thresholds=((80, "warn"), (90, "crit")), group="HostStore SDS",
          help="ёмкость HDD с поправкой на схему EC"),
    Panel("hoststore_log", "HostStore: журнал на NVMe", 'max by (node) (hoststore_log_bytes)', "B", "node",
          group="HostStore SDS", help="записи, ещё не сброшенные на HDD полными сегментами"),
    Panel("hoststore_busy", "HostStore: занятость HDD (HDD Care)", '100 * max by (node) (hoststore_disk_busy_ratio)',
          "%", "node", y_max=100, group="HostStore SDS", help="самый занятый диск узла"),
    Panel("hoststore_degraded", "HostStore: чтения с восстановлением по EC",
          'sum by (node) (rate(hoststore_degraded_reads_total[5m]))', "ops", "node", group="HostStore SDS",
          help="больше нуля — диск отказал или фрагменты повреждены"),
)

NETWORK_PANELS: tuple[Panel, ...] = (
    Panel("corosync", "Corosync: каналы knet (установлено)", 'sum by (node) (tulpar_corosync_link_connected)', "",
          "node", group="Кластер"),
    Panel("corosync_latency", "Corosync: задержка", 'max by (node) (tulpar_corosync_link_latency_seconds)', "s",
          "node", thresholds=((0.005, "warn"),), group="Кластер"),
    Panel("bgp", "BGP EVPN: установленные сеансы", 'sum by (node) (frr_bgp_peer_state == 1)', "", "node",
          group="Сетевая фабрика"),
    Panel("wg", "WireGuard: худшее рукопожатие", 'max by (node) (tulpar_wireguard_peer_handshake_age_seconds)', "s",
          "node", thresholds=((300, "warn"),), group="Сетевая фабрика"),
    Panel("errors", "Ошибки и потери на интерфейсах",
          f'sum by (node) (rate(node_network_receive_errs_total{{{NODE_NICS}}}[5m]) + '
          f'rate(node_network_transmit_errs_total{{{NODE_NICS}}}[5m]) + rate(node_network_receive_drop_total'
          f'{{{NODE_NICS}}}[5m]))', "ops", "node", group="Интерфейсы"),
)

# the site overview: one row per node (instant queries, «by (node)»)
OVERVIEW_COLUMNS: tuple[tuple[str, str, str, tuple[float, float]], ...] = (
    ("cpu", '100 * (1 - avg by (node) (rate(node_cpu_seconds_total{mode="idle"}[5m])))', "%", (85, 95)),
    ("mem", '100 * (1 - max by (node) (node_memory_MemAvailable_bytes) / max by (node) (node_memory_MemTotal_bytes))',
     "%", (90, 95)),
    ("psi_io", '100 * max by (node) (rate(node_pressure_io_stalled_seconds_total[5m]))', "%", (10, 30)),
    ("disk_latency", f'max by (node) ((rate(node_disk_read_time_seconds_total{{{NODE_DISKS}}}[5m]) + '
                     f'rate(node_disk_write_time_seconds_total{{{NODE_DISKS}}}[5m])) / clamp_min(rate('
                     f'node_disk_reads_completed_total{{{NODE_DISKS}}}[5m]) + rate(node_disk_writes_completed_total'
                     f'{{{NODE_DISKS}}}[5m]), 0.01))', "s", (0.02, 0.1)),
    ("net_errors", f'sum by (node) (rate(node_network_receive_errs_total{{{NODE_NICS}}}[5m]) + '
                   f'rate(node_network_transmit_errs_total{{{NODE_NICS}}}[5m]) + '
                   f'rate(node_network_receive_drop_total{{{NODE_NICS}}}[5m]))', "ops", (1, 10)),
    ("guests", 'count by (node) (pve_system_uptime{object=~"qemu|lxc"} > 0)', "", (1e12, 1e12)),
    ("age", 'time() - max by (node) (timestamp(node_load1))', "s", (120, 300)),
)
OVERVIEW_TITLES = {"cpu": "CPU", "mem": "Память", "psi_io": "Ожидание ВВ", "disk_latency": "Задержка дисков",
                   "net_errors": "Ошибки сети", "guests": "ВМ", "age": "Данные"}

TOP_GUESTS: tuple[tuple[str, str, str], ...] = (
    ("По процессору", 'topk(10, 100 * max by (vmid, guest, node) (pve_system_cpu{object=~"qemu|lxc"}))', "%"),
    ("По дискам", 'topk(10, sum by (vmid, guest, node) (rate(pve_system_diskread{object=~"qemu|lxc"}[5m]) + '
                  'rate(pve_system_diskwrite{object=~"qemu|lxc"}[5m])))', "B/s"),
    ("По сети", 'topk(10, sum by (vmid, guest, node) (rate(pve_system_netin{object=~"qemu|lxc"}[5m]) + '
                'rate(pve_system_netout{object=~"qemu|lxc"}[5m])))', "B/s"),
)

PIPELINE: tuple[tuple[str, str, str], ...] = (
    ("Узлов передают метрики", 'count(count by (node) (last_over_time(node_load1[2m])))', ""),
    ("Приём, точек в секунду", 'sum(rate(vm_rows_inserted_total{job="tsdb"}[5m])) / '
                               'count(count by (node) (vm_rows_inserted_total{job="tsdb"}))', "ops"),
    ("Очередь агентов", 'sum(vmagent_remotewrite_pending_data_bytes)', "B"),
    ("Отброшено агентами за час", 'sum(increase(vmagent_remotewrite_packets_dropped_total[1h]))', ""),
    ("Активных рядов", 'max(vm_cache_entries{job="tsdb",type="storage/hour_metric_ids"})', ""),
    ("Данные TSDB", 'max(sum by (node) (vm_data_size_bytes{job="tsdb"}))', "B"),
    ("Свободно на диске TSDB", 'min(vm_free_disk_space_bytes{job="tsdb"})', "B"),
)


@dataclass(frozen=True)
class Rule:
    """An alert from the TSDB: every series of ``query`` (after the comparison) is an alert of its object."""
    id: str
    title: str
    query: str
    severity: str             # warning | critical
    for_s: int                # the condition holds that long before the alert fires
    key: str                  # object key template from labels, e.g. "metrics:{node}"
    message: str              # message template: {value} and labels
    unit: str = ""
    runbook: str = ""
    # the comparison made by the monitor, not by the query: every series comes back, and one at or below the bound is
    # known to be well (``sticky`` needs it to tell a recovered object from one that fell out of the look-back)
    above: float | None = None
    # an object gone from the answer keeps its alert (``gone`` is its message's {value}) until it is well again
    sticky: bool = False
    gone: str = ""


RULES: tuple[Rule, ...] = (
    # OPS-02 (the audit of 1.18.0): «timestamp(node_load1[10m])» has no sample of a node silent for 10 minutes — the
    # alert resolved itself then and said «УСТРАНЕНО» of a dead node. The query looks back a day and returns every
    # node; a node silent longer than that keeps its alert (sticky) until it reports again or leaves the model.
    Rule("metrics_node_silent", "Узел не передаёт метрики",
         "time() - max by (node, cluster) (timestamp(node_load1[1d]))", "critical", 0, "metrics:{node}",
         "нет метрик узла {node} {value}", "s",
         "Проверьте агент на узле: systemctl status tulpar-metrics-agent; tulpar metrics status.",
         above=180, sticky=True, gone="больше суток"),
    Rule("metrics_cpu_pressure", "Узлу не хватает процессора",
         '100 * rate(node_pressure_cpu_waiting_seconds_total[5m]) > 50', "warning", 600, "metrics:{node}",
         "задачи узла {node} ждут процессор {value} времени", "%",
         "Узел перегружен: перенесите часть ВМ (DRS → рекомендации) или ограничьте ресурсоёмкие ВМ."),
    Rule("metrics_mem_pressure", "Узлу не хватает памяти",
         '100 * rate(node_pressure_memory_stalled_seconds_total[5m]) > 5', "critical", 300, "metrics:{node}",
         "узел {node}: все задачи стоят в ожидании памяти {value} времени", "%",
         "Нехватка памяти: перенесите ВМ, проверьте balloon и KSM, подкачку."),
    Rule("metrics_disk_latency", "Высокая задержка диска узла",
         f'(rate(node_disk_read_time_seconds_total{{{NODE_DISKS}}}[5m]) + rate(node_disk_write_time_seconds_total'
         f'{{{NODE_DISKS}}}[5m])) / clamp_min(rate(node_disk_reads_completed_total{{{NODE_DISKS}}}[5m]) + '
         f'rate(node_disk_writes_completed_total{{{NODE_DISKS}}}[5m]), 0.01) > 0.1', "warning", 600,
         "metrics:{node}:{device}", "диск {device} узла {node}: задержка операции {value}", "s",
         "Проверьте SMART, путь к СХД (multipath), нагрузку ВМ на этот диск."),
    Rule("metrics_smart_failed", "SMART: диск неисправен",   # a disk without SMART (VM, RAID volume) is no failed disk
         'smartmon_device_smart_healthy == 0 and on (node, disk) smartmon_device_smart_available == 1', "critical", 0,
         "metrics:{node}:{disk}", "узел {node}: диск {disk} не проходит самодиагностику SMART", "",
         "Замените диск; для Ceph — выведите OSD (ceph osd out) до замены."),
    Rule("metrics_smart_sectors", "SMART: растёт число переназначенных секторов",
         'increase(smartmon_reallocated_sector_ct_raw_value[24h]) > 0 or smartmon_current_pending_sector_raw_value > 0',
         "warning", 0, "metrics:{node}:{disk}", "узел {node}: диск {disk} — переназначенных или ожидающих секторов "
         "прибавилось ({value})", "", "Диск деградирует: запланируйте замену."),
    Rule("metrics_nvme_warning", "NVMe: критическое предупреждение", 'nvme_critical_warning > 0', "critical", 0,
         "metrics:{node}:{device}", "узел {node}: NVMe {device} сообщает о критическом состоянии ({value})", "",
         "Проверьте nvme smart-log; замените накопитель."),
    Rule("metrics_nvme_media", "NVMe: ошибки носителя", 'increase(nvme_media_errors_total[1h]) > 0', "warning", 0,
         "metrics:{node}:{device}", "узел {node}: NVMe {device} — ошибок носителя за час: {value}", "",
         "Накопитель деградирует: запланируйте замену."),
    Rule("metrics_ecc", "Память: исправимые ошибки ECC растут",
         'sum by (node) (increase(node_edac_correctable_errors_total[1h])) > 10', "warning", 0, "metrics:{node}:ecc",
         "узел {node}: исправимых ошибок памяти за час: {value}", "",
         "Модуль памяти деградирует: проверьте журнал BMC, запланируйте замену (DRS → обслуживание узла)."),
    Rule("metrics_ecc_fatal", "Память: неисправимые ошибки ECC",
         'sum by (node) (increase(node_edac_uncorrectable_errors_total[1h])) > 0', "critical", 0,
         "metrics:{node}:ecc", "узел {node}: неисправимых ошибок памяти за час: {value}", "",
         "Переведите узел в обслуживание (DRS эвакуирует ВМ) и замените модуль."),
    Rule("metrics_temperature", "Перегрев компонента узла",
         'max by (node, chip, sensor) (node_hwmon_temp_celsius - on (node, chip, sensor) group_left '
         'node_hwmon_temp_crit_celsius) > -5', "warning", 300, "metrics:{node}:temp:{chip}:{sensor}",
         "узел {node}: {chip}/{sensor} на {value} от критической температуры", "°C",
         "Проверьте охлаждение, вентиляторы (BMC), запылённость."),
    Rule("metrics_nic_errors", "Ошибки и потери на сетевом интерфейсе",
         f'rate(node_network_receive_errs_total{{{NODE_NICS}}}[5m]) + rate(node_network_transmit_errs_total'
         f'{{{NODE_NICS}}}[5m]) > 1', "warning", 600, "metrics:{node}:{device}",
         "узел {node}: интерфейс {device} — {value} ошибок в секунду", "ops",
         "Проверьте кабель, трансивер, порт коммутатора, дуплекс и MTU."),
    Rule("metrics_unit_failed", "Служба узла в состоянии failed", 'node_systemd_unit_state{state="failed"} == 1',
         "warning", 300, "metrics:{node}:unit:{name}", "узел {node}: служба {name} — failed", "",
         "systemctl status <служба>; journalctl -u <служба>."),
    Rule("metrics_time_offset", "Время узла расходится", 'abs(node_timex_offset_seconds) > 0.1', "warning", 600,
         "metrics:{node}:time", "узел {node}: смещение времени {value}", "s",
         "Проверьте chrony и доступность серверов NTP (corosync и Ceph чувствительны ко времени)."),
    Rule("metrics_corosync_link", "Corosync: канал knet к узлу разорван", 'tulpar_corosync_link_connected == 0',
         "critical", 60, "metrics:{node}:corosync:{peer}:{link}", "узел {node}: канал {link} к узлу {peer} разорван",
         "", "Проверьте сеть кластера (кольцо corosync) между узлами."),
    Rule("metrics_bgp_down", "BGP EVPN: сеанс не установлен", 'frr_bgp_peer_state != 1', "critical", 120,
         "metrics:{node}:bgp:{peer}", "узел {node}: сеанс BGP с {peer} не установлен", "",
         "Сетевая фабрика: проверьте туннели WireGuard / подложку, FRR (vtysh -c 'show bgp summary')."),
    Rule("metrics_wg_stale", "WireGuard: нет рукопожатия с узлом",
         'tulpar_wireguard_peer_handshake_age_seconds > 300 or tulpar_wireguard_peer_handshake_age_seconds == -1',
         "warning", 300, "metrics:{node}:wg:{peer}", "узел {node}: рукопожатие с {peer} {value} назад", "s",
         "Проверьте доступность UDP 51820 между узлами."),
    Rule("metrics_iscsi_down", "iSCSI: сеанс не в состоянии LOGGED_IN", 'tulpar_iscsi_session_up == 0', "critical",
         60, "metrics:{node}:iscsi:{session}", "узел {node}: сеанс iSCSI {session} ({target}) не активен", "",
         "Проверьте сеть хранения и цель iSCSI; iscsiadm -m session -P 1."),
    Rule("metrics_hoststore_down", "HostStore: узел хранения не отвечает", 'hoststore_up == 0', "critical", 120,
         "metrics:{node}:hoststore", "узел {node}: hstr-node не отвечает — диски ВМ HostStore этого узла недоступны",
         "", "systemctl status hstr-node; journalctl -u hstr-node; tulpar hoststore status (docs/ru/HOSTSTORE.md)."),
    Rule("metrics_hoststore_degraded", "HostStore: чтения с восстановлением по EC",
         'increase(hoststore_degraded_reads_total[1h]) > 0', "warning", 0, "metrics:{node}:hoststore:degraded",
         "узел {node}: чтений с восстановлением по EC за час: {value}", "",
         "Диск HostStore отказал или фрагменты повреждены: hstrctl disks, hstrctl scrub; замена диска — "
         "docs/ru/HOSTSTORE.md."),
    Rule("metrics_hoststore_capacity", "HostStore: мало места",
         '100 * hoststore_capacity_bytes{kind="free"} / ignoring (kind) hoststore_capacity_bytes{kind="total"} < 15',
         "warning", 600, "metrics:{node}:hoststore:capacity", "узел {node}: свободно {value} ёмкости HostStore", "%",
         "Удалите ненужные диски ВМ или добавьте HDD: когда место кончится, запись в тома будет отклоняться."),
    Rule("metrics_hoststore_unplaced", "HostStore: фрагментам EC не хватает дисков",
         'hoststore_ec_unplaced_strips > 0', "warning", 600, "metrics:{node}:hoststore:unplaced",
         "узел {node}: фрагментов EC без отдельного исправного диска: {value} — сегменты защищены слабее схемы", "",
         "Замените отказавший диск (hstrctl disks) или уменьшите схему EC (hstrctl ec)."),
    Rule("metrics_guest_disk_latency", "Высокая задержка диска ВМ",
         '(rate(pve_blockstat_rd_total_time_ns[5m]) + rate(pve_blockstat_wr_total_time_ns[5m])) / 1e9 / '
         'clamp_min(rate(pve_blockstat_rd_operations[5m]) + rate(pve_blockstat_wr_operations[5m]), 0.01) > 0.1',
         "warning", 900, "metrics:guest:{vmid}:{instance}",
         "ВМ {guest} на {node}: задержка диска {instance} {value}", "s",
         "Проверьте хранилище ВМ и соседей по хранилищу; DRS может перенести ВМ."),
    Rule("metrics_guest_io_pressure", "ВМ ждёт ввод-вывод", 'pve_system_pressureiofull > 30', "warning", 900,
         "metrics:guest:{vmid}", "ВМ {guest} на {node}: все задачи ждут ввод-вывод {value} времени", "%",
         "Узкое место — хранилище ВМ."),
    Rule("metrics_tsdb_disk", "TSDB: мало места на диске",
         'vm_free_disk_space_bytes{job="tsdb"} / (vm_free_disk_space_bytes{job="tsdb"} + '
         'sum by (node, job) (vm_data_size_bytes{job="tsdb"})) < 0.15', "warning", 600, "metrics:tsdb:{node}",
         "реплика TSDB на {node}: свободно {value} места", "%",
         "Уменьшите metrics.retention_days или увеличьте раздел metrics.data_dir."),
    Rule("metrics_agent_queue", "Агент метрик копит очередь",
         'sum by (node) (vmagent_remotewrite_pending_data_bytes) > 100 * 1024 * 1024', "warning", 600,
         "metrics:{node}:queue", "узел {node}: в очереди агента {value} неотправленных данных", "B",
         "Реплика TSDB недоступна для узла: проверьте сеть до реплик и vmauth (порт 8427)."),
    Rule("metrics_agent_dropped", "Агент метрик отбрасывает данные",
         'sum by (node) (increase(vmagent_remotewrite_packets_dropped_total[15m])) > 0', "critical", 0,
         "metrics:{node}:dropped", "узел {node}: отброшено пакетов метрик: {value}", "",
         "Очередь агента переполнена: восстановите связь с репликами или увеличьте metrics.queue_max_mb."),
)
RULE_IDS = {r.id for r in RULES}
