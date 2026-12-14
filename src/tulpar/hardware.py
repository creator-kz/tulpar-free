# SPDX-License-Identifier: BUSL-1.1
"""Hardware inventory of an EVI node → ``hardware.json`` (docs/STAGE2.md §3).

``inventory(sysroot="/", run=default_run)`` reads ``lspci -Dnnk -vmm``, ``lscpu -J``, ``lsblk -J``, ``ethtool``
(``-i``, ``-g`` and the link settings), sysfs/procfs, ``/etc/iscsi``, ``/etc/nvme`` and the kernel log of the current
boot (``journalctl -k -b``, fallback ``dmesg``). Parsers are pure functions; ``sysroot`` prefixes every file that is
read (tests point it at a fixture tree) and ``run(argv) -> (rc, stdout)`` executes the commands. Nothing is changed.

The node reporter writes the result as ``/etc/pve/nodes/<node>/tulpar/hardware.json``; Ozek («Оборудование»),
the monitor rules ``hw_missing_driver`` / ``hw_firmware_error`` and the checks HW-01/HW-02 consume it.

hardware.json (envelope shared with san.json and tuning.json)::

    version          1
    node             node name (short host name)
    collected        UNIX time of the collection (int)
    errors           ["<Russian text>", ...] — sources that could not be read; the other sections stay valid
    complete         {"pci": bool, "kernel_log": bool, "disks": bool, "nics": bool, "cpu": bool} — source read OK
                     (HW-01 needs pci, HW-02 needs kernel_log; a check never passes on missing data)
    kernel           {"release": "6.14.8-2-pve", "cmdline": "<contents of /proc/cmdline>",
                      "arch": "amd64" | "arm64" | "<uname -m>"}
    cpu              {"model", "vendor", "arch", "sockets", "cores" (physical cores, all sockets), "threads"
                      (logical CPUs), "cores_per_socket", "threads_per_core", "numa_nodes",
                      "virtualization": "VT-x" | "AMD-V" | null, "virt_flags": ["vmx" | "svm" | ...],
                      "kvm": bool (/dev/kvm exists), "iommu": {"enabled": bool, "units": int, "groups": int},
                      "cpufreq": null (no frequency scaling driver) | {"driver": "intel_pstate", "policies": int,
                                 "governors": [current governors, distinct, sorted], "available": [...]}}
    memory           {"total_bytes", "swap_bytes", "hugepages_total": int, "numa": [{"node": 0, "total_bytes"}]}
    pci              [{"slot": "0000:3b:00.0", "class": "Ethernet controller", "class_id": "0200",
                       "vendor": "Intel Corporation", "vendor_id": "8086", "device": "...", "device_id": "1593",
                       "svendor", "sdevice", "rev", "driver": "ice" | null, "modules": ["ice"],
                       "numa_node": int | null, "iommu_group": int | null, "vf": bool (SR-IOV virtual function),
                       "needs_driver": bool, "no_driver_reason": str | null (why no driver is required)}]
    nics             [{"name": "nic0", "mac", "mtu", "operstate", "link": bool | null, "speed_mbps": int | null,
                       "max_speed_mbps": int | null (fastest supported link mode), "duplex", "driver",
                       "driver_version", "firmware", "bus": "0000:18:00.0", "pci_slot", "model" (lspci name),
                       "numa_node", "vf": bool, "master": "bond0" | null,
                       "rings": null | {"rx", "tx", "rx_max", "tx_max"}}]
    fc_hosts         [{"host": "host3", "wwpn": "0x...", "wwnn": "0x...", "state": "Online", "speed": "32 Gbit",
                       "supported_speeds", "port_type", "symbolic_name", "fabric_name", "pci_slot", "driver",
                       "model"}]
    iscsi            {"initiator": "iqn...." | null}
    nvme             {"hostnqn": "nqn...." | null, "hostid": str | null}
    disks            [{"name": "sda", "path": "/dev/sda", "model", "vendor", "serial", "wwn", "size_bytes",
                       "rotational": bool, "transport": "sata | sas | nvme | nvme-tcp | nvme-rdma | nvme-fc |
                       nvme-loop | fc | iscsi | usb | virtio | scsi | unknown", "hctl", "removable": bool,
                       "ro": bool, "scheduler": "mq-deadline" | null, "schedulers": ["mq-deadline", "none"],
                       "holders": ["dm-3"], "multipath_member": bool}]
    firmware_errors  [{"file": "intel/ice/ddp/ice.pkg" | null, "error": "-2" | null, "driver": "ice" | null,
                       "device": "0000:3b:00.0" | null, "message": "<kernel log line>", "count": int,
                       "exists_now": bool (the file is present in /lib/firmware now)}]
    system           {"vendor", "product", "version", "family", "sku", "board_vendor", "board": str | null,
                      "chassis_type": int | null} — DMI (1.52.0); placeholders of the firmware are null
    problems         [{"id": "drv:<slot>" | "fw:<file or message>", "kind": "missing_driver" | "firmware_error",
                       "reason": "no_module" | "not_bound" | "missing_file" | "reboot", "slot", "device",
                       "driver", "file", "text": "<Russian>", "hint": "<Russian>"}]

A PCI device *needs a driver* unless its class is listed in ``NO_DRIVER_CLASSES`` (bridges, platform registers,
GPUs left for passthrough, …) or it is an SR-IOV virtual function (VFs are meant for guests).
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import cmdenv

VERSION = 1
Runner = Callable[[list[str]], tuple[int, str]]

# PCI classes whose devices legitimately run without a bound driver on a PVE host. Keys: the 4-digit class id
# of lspci (base class + subclass, e.g. "0604") or a 2-digit base class ("06" = every bridge). The value is the
# reason shown in hardware.json and in docs/ru/TUNING.md; tests/unit/core/test_hardware.py pins this list.
NO_DRIVER_CLASSES: dict[str, str] = {
    "0500": "регистры оперативной памяти (RAM memory) — драйвер не нужен",
    "0580": "служебный контроллер памяти/питания платформы — драйвер не нужен",
    "06": "мост (host/ISA/PCI/CardBus…) — обслуживается ядром без отдельного драйвера",
    "0700": "последовательный порт BMC/SOL — для гипервизора не требуется",
    "0780": "интерфейс контроллера управления (MEI/IE/KT) — для гипервизора не требуется",
    "0800": "контроллер прерываний (IOxAPIC) — обслуживается ядром",
    "0801": "DMA-контроллер платформы — обслуживается ядром",
    "0802": "таймер платформы — обслуживается ядром",
    "0803": "часы реального времени — обслуживаются ядром",
    "0806": "IOMMU — используется ядром напрямую (intel-iommu/amd_iommu)",
    "0880": "служебные регистры процессора/чипсета (uncore) — драйвер не нужен",
    "0c05": "SMBus (датчики платформы) — узел работает и без драйвера",
    "0c07": "интерфейс IPMI — BMC подключается через ACPI/SMBIOS (ipmi_si)",
    "0c80": "SPI-контроллер флеш-памяти BIOS — драйвер не нужен",
    "03": "видеоадаптер — консоль работает через efifb/simplefb, GPU для проброса в ВМ привязывается к vfio-pci "
          "при запуске ВМ",
    "0403": "аудиофункция GPU (HDMI/DP) — для проброса в ВМ вместе с GPU",
    "10": "криптосопроцессор платформы (AMD PSP/CCP) — без драйвера недоступно только аппаратное шифрование/SEV",
    "11": "счётчики производительности и сигнальные регистры платформы — драйвер не нужен",
    "13": "служебная инструментальная функция (Non-Essential Instrumentation) — драйвер не нужен",
    "ff": "служебная функция производителя (Unassigned class) — драйвер не нужен",
}

FIRMWARE_DIRS = ("lib/firmware/updates", "lib/firmware")
FIRMWARE_SUFFIXES = ("", ".xz", ".zst")
SKIP_DISKS = ("loop", "ram", "zram", "sr", "fd", "dm-", "md", "nbd", "rbd", "drbd", "zd")
ICE_DDP = "intel/ice/ddp/ice.pkg"
DEFAULT_SECTIONS = ("kernel", "cpu", "memory", "pci", "nics", "fc", "ids", "disks", "firmware", "system")
# 1.52.0: the server's maker and model (``/sys/class/dmi/id``) — the console finds its picture in the device library
# (ozek.devicetypes). The placeholders firmware leaves are no answer (``tulpar.dcui.facts`` uses the same words);
# serial numbers are never read.
DMI_JUNK = re.compile(r"^(|to be filled.*|default string|system product name|system manufacturer|not specified|"
                      r"o\.e\.m\.|oem|none|n/a)$", re.I)
DMI_FILES = (("vendor", "sys_vendor"), ("product", "product_name"), ("version", "product_version"),
             ("family", "product_family"), ("sku", "product_sku"), ("board_vendor", "board_vendor"),
             ("board", "board_name"))


# --- running commands and reading files -------------------------------------------------------------------

def default_run(argv: list[str], timeout: float = 30) -> tuple[int, str]:
    """Run a command without a shell; (rc, stdout). rc 127: not installed, 124: timed out. The names of the fields of
    ``lscpu -J`` are translated: the command speaks English whatever the locale (STO-08)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, check=False, env=cmdenv.english())
    except FileNotFoundError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return 124, ""
    except OSError:
        return 126, ""
    return p.returncode, p.stdout


def _path(sysroot: str | os.PathLike, path: str) -> Path:
    return Path(sysroot) / path.lstrip("/")


def _read(sysroot: str | os.PathLike, path: str) -> str | None:
    try:
        return _path(sysroot, path).read_text("utf-8", errors="replace").strip()
    except OSError:
        return None


def _int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _listdir(sysroot: str | os.PathLike, path: str) -> list[str]:
    try:
        return sorted(os.listdir(_path(sysroot, path)))
    except OSError:
        return []


# --- parsers (pure) ---------------------------------------------------------------------------------------

_ID = re.compile(r"^(?P<name>.*?)\s*\[(?P<id>[0-9a-fA-F]{2,4})\]$")


def _split_id(value: str) -> tuple[str, str | None]:
    m = _ID.fullmatch(value.strip())
    return (m.group("name"), m.group("id").lower()) if m else (value.strip(), None)


def parse_lspci_vmm(text: str) -> list[dict]:
    """``lspci -Dnnk -vmm`` (or without -D) → [{slot, class, class_id, vendor, vendor_id, device, device_id,
    svendor, sdevice, rev, driver, modules, numa_node, iommu_group}]."""
    out: list[dict] = []
    for block in re.split(r"\n\s*\n", text or ""):
        rec: dict[str, Any] = {"modules": []}
        for line in block.splitlines():
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key, value = key.strip(), value.strip()
            if key == "Slot":
                rec["slot"] = value if re.match(r"^[0-9a-f]{4}:", value) else f"0000:{value}"
            elif key in ("Class", "Vendor", "Device", "SVendor", "SDevice"):
                name, ident = _split_id(value)
                low = key.lower()
                rec[low] = name
                if key in ("Class", "Vendor", "Device"):
                    rec[f"{low}_id"] = ident
            elif key == "Rev":
                rec["rev"] = value
            elif key == "ProgIf":
                rec["prog_if"] = value
            elif key == "Driver":
                rec["driver"] = value
            elif key == "Module":
                rec["modules"].append(value)
            elif key == "NUMANode":
                rec["numa_node"] = _int(value)
            elif key == "IOMMUGroup":
                rec["iommu_group"] = _int(value)
        if rec.get("slot"):
            for k in ("class", "class_id", "vendor", "vendor_id", "device", "device_id", "svendor", "sdevice",
                      "rev", "driver", "numa_node", "iommu_group"):
                rec.setdefault(k, None)
            out.append(rec)
    return out


def no_driver_reason(class_id: str | None) -> str | None:
    """Why a device of this PCI class needs no driver (``NO_DRIVER_CLASSES``), else None."""
    cid = (class_id or "").lower()
    if len(cid) < 2:
        return None
    return NO_DRIVER_CLASSES.get(cid[:4]) or NO_DRIVER_CLASSES.get(cid[:2])


def pci_problems(devices: list[dict], kernel_release: str | None = None) -> list[dict]:
    """Devices that need a driver and have none → problems (kind missing_driver). Sets needs_driver and
    no_driver_reason on every device as a side effect of the classification."""
    out = []
    for d in devices:
        reason = no_driver_reason(d.get("class_id"))
        if reason is None and d.get("vf"):
            reason = "виртуальная функция SR-IOV — предназначена для ВМ, драйвер в узле не обязателен"
        d["needs_driver"] = reason is None
        d["no_driver_reason"] = reason
        if reason is not None or d.get("driver"):
            continue
        ids = f"{d.get('vendor_id') or '?'}:{d.get('device_id') or '?'}"
        name = f"{d.get('vendor') or ''} {d.get('device') or ''}".strip() or ids
        what = f"{d.get('class') or 'устройство'} {name} [{ids}] ({d['slot']})"
        mods = d.get("modules") or []
        if mods:
            m = mods[0]
            hint = (f"Модуль {', '.join(mods)} есть в ядре, но устройство к нему не привязано. Проверьте, не запрещён "
                    f"ли модуль (blacklist в /etc/modprobe.d), и сообщения ядра: journalctl -k -b | grep -i {m}; "
                    "частая причина — отсутствующая прошивка (пакет микропрограмм узла). Затем "
                    f"modprobe {m} или перезагрузка узла.")
            text, why = f"{what}: драйвер не загружен (доступен модуль {', '.join(mods)})", "not_bound"
        else:
            kern = f" ({kernel_release.removesuffix('-pve')})" if kernel_release else ""
            hint = (f"В ядре EVI{kern} нет драйвера для {ids}. Проверьте поддержку устройства "
                    "производителем для EVI 9 / Debian 13, обновите ядро EVI или установите "
                    "драйвер производителя (DKMS). Пока драйвера нет, устройство не используется.")
            text, why = f"{what}: нет драйвера", "no_module"
        out.append({"id": f"drv:{d['slot']}", "kind": "missing_driver", "reason": why, "slot": d["slot"],
                    "device": name, "driver": None, "file": None, "text": text, "hint": hint})
    return out


def _flatten_lscpu(entries: list) -> dict[str, str]:
    out: dict[str, str] = {}
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        key = str(e.get("field") or "").rstrip(":").strip()
        if key and key not in out:
            out[key] = str(e.get("data") or "").strip()
        out.update({k: v for k, v in _flatten_lscpu(e.get("children") or []).items() if k not in out})
    return out


def normalize_arch(machine: str | None) -> str | None:
    m = (machine or "").strip()
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m, m or None)


def parse_lscpu_json(text: str) -> dict:
    """``lscpu -J`` → cpu fields (model, vendor, arch, sockets, cores, threads, …). Works for the flat (old) and
    nested (util-linux ≥ 2.38) JSON layouts."""
    try:
        data = json.loads(text or "{}").get("lscpu") or []
    except (ValueError, AttributeError):
        return {}
    f = _flatten_lscpu(data)
    threads = _int(f.get("CPU(s)"))
    tpc = _int(f.get("Thread(s) per core"))
    cps = _int(f.get("Core(s) per socket")) or _int(f.get("Core(s) per cluster"))
    sockets = _int(f.get("Socket(s)")) or _int(f.get("Cluster(s)"))
    if sockets is None and threads and cps and tpc:
        sockets = max(1, threads // (cps * tpc))
    flags = (f.get("Flags") or "").split()
    return {"model": f.get("Model name") or None, "vendor": f.get("Vendor ID") or None,
            "arch": normalize_arch(f.get("Architecture")), "sockets": sockets,
            "cores": (sockets * cps) if (sockets and cps) else None, "threads": threads, "cores_per_socket": cps,
            "threads_per_core": tpc, "numa_nodes": _int(f.get("NUMA node(s)")),
            "virtualization": f.get("Virtualization") or None,
            "virt_flags": sorted({x for x in flags if x in ("vmx", "svm")})}


def parse_cpuinfo(text: str) -> dict:
    """/proc/cpuinfo fallback when lscpu is unavailable (x86 layout; arm64 gives threads only)."""
    procs, phys, cores, model, vendor, flags = 0, set(), set(), None, None, set()
    cur_phys = None
    for line in (text or "").splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key == "processor":
            procs += 1
        elif key == "physical id":
            cur_phys = value
            phys.add(value)
        elif key == "core id":
            cores.add((cur_phys, value))
        elif key == "model name" and model is None:
            model = value
        elif key == "vendor_id" and vendor is None:
            vendor = value
        elif key in ("flags", "Features"):
            flags.update(value.split())
    sockets = len(phys) or None
    virt = "VT-x" if "vmx" in flags else ("AMD-V" if "svm" in flags else None)
    return {"model": model, "vendor": vendor, "arch": None, "sockets": sockets, "cores": len(cores) or None,
            "threads": procs or None, "cores_per_socket": (len(cores) // sockets) if (sockets and cores) else None,
            "threads_per_core": (procs // len(cores)) if cores else None, "numa_nodes": None,
            "virtualization": virt, "virt_flags": sorted(flags & {"vmx", "svm"})}


def parse_meminfo(text: str) -> dict[str, int]:
    """/proc/meminfo (or nodeN/meminfo) → {key: bytes} (values in kB are converted; HugePages_* are counts)."""
    out: dict[str, int] = {}
    for line in (text or "").splitlines():
        m = re.match(r"^(?:Node \d+ )?([\w()]+):\s+(\d+)(?:\s*(kB))?", line.strip())
        if m:
            out[m.group(1)] = int(m.group(2)) * (1024 if m.group(3) else 1)
    return out


def parse_ethtool_i(text: str) -> dict:
    """``ethtool -i <if>`` → {driver, driver_version, firmware, bus}."""
    kv = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition(":")
        if sep:
            kv[key.strip()] = value.strip()
    return {"driver": kv.get("driver") or None, "driver_version": kv.get("version") or None,
            "firmware": kv.get("firmware-version") or None, "bus": kv.get("bus-info") or None}


def parse_ethtool_g(text: str) -> dict | None:
    """``ethtool -g <if>`` → {rx, tx, rx_max, tx_max} (None: the driver reports no ring parameters)."""
    section, out = None, {}
    for line in (text or "").splitlines():
        low = line.strip().lower()
        if low.startswith("pre-set maximums"):
            section = "max"
        elif low.startswith("current hardware settings"):
            section = "cur"
        m = re.fullmatch(r"^(RX|TX):\s+(\d+)\s*$", line.strip())
        if m and section:
            key = m.group(1).lower() + ("_max" if section == "max" else "")
            out.setdefault(key, int(m.group(2)))
    if not out.get("rx_max") and not out.get("tx_max"):
        return None
    return {k: out.get(k) for k in ("rx", "tx", "rx_max", "tx_max")}


_SPEED = re.compile(r"(\d+)base", re.I)


def parse_ethtool(text: str) -> dict:
    """``ethtool <if>`` → {speed_mbps, max_speed_mbps, duplex, link}."""
    speed = duplex = link = None
    modes: list[int] = []
    in_supported = False
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("Supported link modes:"):
            in_supported = True
            s = s.split(":", 1)[1]
        elif re.match(r"^[A-Za-z][\w -]*:", s):
            in_supported = False
        if in_supported:
            modes += [int(x) for x in _SPEED.findall(s)]
        if (m := re.match(r"^Speed:\s*(\d+)\s*Mb/s", s)) is not None:
            speed = int(m.group(1))
        elif s.startswith("Duplex:"):
            d = s.split(":", 1)[1].strip().lower()
            duplex = d if d in ("full", "half") else None
        elif s.startswith("Link detected:"):
            link = s.split(":", 1)[1].strip().lower() == "yes"
    return {"speed_mbps": speed, "max_speed_mbps": max(modes) if modes else None, "duplex": duplex, "link": link}


_FW_RES = (
    re.compile(r"Direct firmware load for (?P<file>\S+) failed with error (?P<err>-?\d+)"),
    re.compile(r"firmware: failed to load (?P<file>\S+?)(?: \((?P<err>-?\d+)\))?\s*$"),
    re.compile(r"(?i)(?:failed to load|unable to load|can't load|cannot load|could not load|error loading)\s+"
               r"(?:the\s+)?(?:[\w-]+\s+)?firmware(?:\s+(?:file|image))?[\s:'\"(]*(?P<file>[\w./+-]+\.\w+)?"),
    re.compile(r"(?i)\bfirmware (?:file |image )?(?P<file>[\w./+-]+\.\w+)? ?(?:was )?"
               r"(?:not found|is missing|unavailable)"),
)
_FW_ICE = re.compile(r"The DDP package file was not found")
# cfg80211's wireless regulatory database (wireless-regdb): no device's firmware, and a server has no Wi-Fi to tune
# (HW-02 on every node of the investor film's stand, kernel 7.0, 11.12.2026)
_FW_NOT_FIRMWARE = re.compile(r"regulatory\.db(?:\.p7s)?")
_FW_DEV = (re.compile(r"^(?P<driver>[\w.-]+) (?P<dev>[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])[: ]"),
           re.compile(r"^(?P<driver>[\w.-]+) \[(?P<dev>[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])\]"))
_DMESG_TS = re.compile(r"^\[\s*\d+\.\d+\]\s*")


def parse_firmware_failures(text: str) -> list[dict]:
    """Kernel log (``journalctl -k -o cat`` or ``dmesg``) → firmware load failures, one entry per (file, device):
    {file, error, driver, device, message, count}. Lines of the Debian hint ("See https://wiki.debian.org/Firmware")
    and successful loads are ignored."""
    found: dict[tuple, dict] = {}
    for raw in (text or "").splitlines():
        line = _DMESG_TS.sub("", raw.strip())
        if not line or "wiki.debian.org/Firmware" in line:
            continue
        hit = None
        if _FW_ICE.search(line):
            hit = {"file": ICE_DDP, "error": None}
        else:
            for rx in _FW_RES:
                m = rx.search(line)
                if m:
                    hit = {"file": m.groupdict().get("file"), "error": m.groupdict().get("err")}
                    break
        if hit is None or _FW_NOT_FIRMWARE.fullmatch(hit["file"] or ""):
            continue
        drv = dev = None
        for rx in _FW_DEV:
            if (dm := rx.match(line)) is not None:
                drv, dev = dm.group("driver"), dm.group("dev")
                break
        key = (hit["file"] or line, dev)
        cur = found.get(key)
        if cur is None:
            found[key] = {"file": hit["file"], "error": hit["error"], "driver": drv, "device": dev,
                          "message": line[:300], "count": 1}
        else:
            cur["count"] += 1
            cur["error"] = cur["error"] or hit["error"]
            cur["driver"] = cur["driver"] or drv
    return list(found.values())


def firmware_exists(sysroot: str | os.PathLike, name: str | None, kernel_release: str | None = None) -> bool:
    if not name:
        return False
    dirs = list(FIRMWARE_DIRS)
    if kernel_release:
        dirs.insert(1, f"lib/firmware/{kernel_release}")
    return any(_path(sysroot, f"{d}/{name}{sfx}").is_file() for d in dirs for sfx in FIRMWARE_SUFFIXES)


def firmware_problems(failures: list[dict]) -> list[dict]:
    out = []
    for f in failures:
        name = f.get("file")
        who = f" ({f['driver']} {f['device']})" if f.get("driver") and f.get("device") else (
            f" ({f['driver']})" if f.get("driver") else "")
        if f.get("exists_now"):
            reason = "reboot"
            text = f"прошивка {name} не была загружена при старте{who}, файл уже установлен"
            hint = (f"Файл {name} появился после загрузки (обновлены микропрограммы?). Перезагрузите узел "
                    f"или выгрузите и загрузите модуль {f['driver']}, чтобы устройство получило прошивку."
                    if f.get("driver") else
                    f"Файл {name} появился после загрузки (обновлены микропрограммы?). Перезагрузите узел "
                    "или выгрузите и загрузите модуль драйвера, чтобы устройство получило прошивку.")
        else:
            reason = "missing_file"
            text = f"не удалось загрузить прошивку {name or ''}{who}".replace("  ", " ")
            hint = ("Установите или обновите пакет микропрограмм узла из репозитория обновлений EVI и перезагрузите "
                    "узел. Если файла нет и в новом пакете, прошивку поставляет производитель устройства.")
            if name == ICE_DDP:
                hint = ("Драйвер ice работает в безопасном режиме (Safe Mode) без пакета DDP: недоступны RSS по "
                        "нескольким очередям, SR-IOV и часть offload. " + hint)
        out.append({"id": f"fw:{name or f.get('message', '')[:60]}" + (f"@{f['device']}" if f.get("device") else ""),
                    "kind": "firmware_error", "reason": reason, "slot": f.get("device"), "device": f.get("device"),
                    "driver": f.get("driver"), "file": name, "text": text, "hint": hint})
    return out


# --- collectors -------------------------------------------------------------------------------------------

def _scheduler(text: str | None) -> tuple[str | None, list[str]]:
    """"mq-deadline kyber [none]" → ("none", ["mq-deadline", "kyber", "none"])."""
    items = (text or "").split()
    cur = next((x.strip("[]") for x in items if x.startswith("[")), None)
    return cur, [x.strip("[]") for x in items]


def _pci_of(sysroot: str | os.PathLike, path: str) -> str | None:
    """PCI address the sysfs path resolves into (the last 0000:bb:dd.f component of its real path)."""
    try:
        real = os.path.realpath(_path(sysroot, path))
    except OSError:
        return None
    hits = re.findall(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", real)
    return hits[-1] if hits else None


def _kernel(sysroot: str | os.PathLike) -> dict:
    release = _read(sysroot, "/proc/sys/kernel/osrelease")
    if release is None and str(sysroot) in ("/", ""):
        release = os.uname().release
    machine = os.uname().machine if str(sysroot) in ("/", "") else None
    return {"release": release, "cmdline": _read(sysroot, "/proc/cmdline") or "", "arch": normalize_arch(machine)}


def _cpu(sysroot, run: Runner, errors: list[str]) -> tuple[dict, bool]:
    rc, out = run(["lscpu", "-J"])
    cpu = parse_lscpu_json(out) if rc == 0 else {}
    ok = bool(cpu)
    if not ok:
        cpu = parse_cpuinfo(_read(sysroot, "/proc/cpuinfo") or "")
        ok = bool(cpu.get("threads"))
        if not ok:
            errors.append("не удалось определить процессор (lscpu -J и /proc/cpuinfo недоступны)")
    nodes = [n for n in _listdir(sysroot, "/sys/devices/system/node") if re.fullmatch(r"node\d+", n)]
    if nodes:
        cpu["numa_nodes"] = len(nodes)
    cpu.setdefault("numa_nodes", None)
    cpu["kvm"] = _path(sysroot, "/dev/kvm").exists()
    units = _listdir(sysroot, "/sys/class/iommu")
    cpu["iommu"] = {"enabled": bool(units), "units": len(units),
                    "groups": len(_listdir(sysroot, "/sys/kernel/iommu_groups"))}
    pols = [p for p in _listdir(sysroot, "/sys/devices/system/cpu/cpufreq") if re.fullmatch(r"policy\d+", p)]
    if pols:
        base = "/sys/devices/system/cpu/cpufreq"
        govs = {_read(sysroot, f"{base}/{p}/scaling_governor") for p in pols} - {None, ""}
        avail = (_read(sysroot, f"{base}/{pols[0]}/scaling_available_governors") or "").split()
        cpu["cpufreq"] = {"driver": _read(sysroot, f"{base}/{pols[0]}/scaling_driver"), "policies": len(pols),
                          "governors": sorted(govs), "available": avail}
    else:
        cpu["cpufreq"] = None
    return cpu, ok


def _memory(sysroot) -> dict:
    mi = parse_meminfo(_read(sysroot, "/proc/meminfo") or "")
    numa = []
    for n in _listdir(sysroot, "/sys/devices/system/node"):
        if re.fullmatch(r"node\d+", n):
            nm = parse_meminfo(_read(sysroot, f"/sys/devices/system/node/{n}/meminfo") or "")
            numa.append({"node": int(n[4:]), "total_bytes": nm.get("MemTotal")})
    return {"total_bytes": mi.get("MemTotal"), "swap_bytes": mi.get("SwapTotal", 0),
            "hugepages_total": mi.get("HugePages_Total", 0), "numa": numa}


def _pci(sysroot, run: Runner, errors: list[str] | None) -> tuple[list[dict], bool]:
    rc, out = run(["lspci", "-Dnnk", "-vmm"])
    if rc != 0:
        if errors is not None:
            errors.append(f"lspci недоступен (код {rc}) — установите pciutils; PCI-устройства не проверены")
        return [], False
    devs = parse_lspci_vmm(out)
    for d in devs:
        d["vf"] = _path(sysroot, f"/sys/bus/pci/devices/{d['slot']}/physfn").exists()
    return devs, True


def _nics(sysroot, run: Runner, pci_by_slot: dict, errors: list[str]) -> tuple[list[dict], bool]:
    out = []
    base = "/sys/class/net"
    names = _listdir(sysroot, base)
    if not names and not _path(sysroot, base).is_dir():
        errors.append("нет /sys/class/net — сетевые адаптеры не определены")
        return [], False
    for name in names:
        if not _path(sysroot, f"{base}/{name}/device").exists():
            continue  # virtual: bridges, bonds, VLANs, taps
        uevent = _read(sysroot, f"{base}/{name}/device/uevent") or ""
        slot = next((ln.split("=", 1)[1] for ln in uevent.splitlines() if ln.startswith("PCI_SLOT_NAME=")), None)
        slot = slot or _pci_of(sysroot, f"{base}/{name}/device")
        master = None
        try:
            master = os.path.basename(os.readlink(_path(sysroot, f"{base}/{name}/master")))
        except OSError:
            pass
        rc_i, txt_i = run(["ethtool", "-i", name])
        rc_g, txt_g = run(["ethtool", "-g", name])
        rc_l, txt_l = run(["ethtool", name])
        info = parse_ethtool_i(txt_i) if rc_i == 0 else {"driver": None, "driver_version": None, "firmware": None,
                                                         "bus": None}
        link = parse_ethtool(txt_l) if rc_l == 0 else {"speed_mbps": None, "max_speed_mbps": None, "duplex": None,
                                                       "link": None}
        speed = _int(_read(sysroot, f"{base}/{name}/speed"))
        carrier = _read(sysroot, f"{base}/{name}/carrier")
        pd = pci_by_slot.get(slot or "") or {}
        out.append({
            "name": name, "mac": _read(sysroot, f"{base}/{name}/address"),
            "mtu": _int(_read(sysroot, f"{base}/{name}/mtu")),
            "operstate": _read(sysroot, f"{base}/{name}/operstate"),
            "link": link["link"] if link["link"] is not None else (carrier == "1" if carrier in ("0", "1") else None),
            "speed_mbps": link["speed_mbps"] or (speed if speed and speed > 0 else None),
            "max_speed_mbps": link["max_speed_mbps"], "duplex": link["duplex"],
            **info, "pci_slot": slot, "model": pd.get("device"),
            "numa_node": _int(_read(sysroot, f"{base}/{name}/device/numa_node")),
            "vf": _path(sysroot, f"{base}/{name}/device/physfn").exists(), "master": master,
            "rings": parse_ethtool_g(txt_g) if rc_g == 0 else None})
    return out, True


def _fc_hosts(sysroot, pci_by_slot: dict) -> list[dict]:
    out = []
    base = "/sys/class/fc_host"
    for h in _listdir(sysroot, base):
        def rd(attr: str, h: str = h) -> str | None:
            v = _read(sysroot, f"{base}/{h}/{attr}")
            return v if v not in ("", "unknown") else None
        slot = _pci_of(sysroot, f"{base}/{h}/device")
        pd = pci_by_slot.get(slot or "") or {}
        out.append({"host": h, "wwpn": rd("port_name"), "wwnn": rd("node_name"), "state": rd("port_state"),
                    "speed": rd("speed"), "supported_speeds": rd("supported_speeds"), "port_type": rd("port_type"),
                    "symbolic_name": rd("symbolic_name"), "fabric_name": rd("fabric_name"), "pci_slot": slot,
                    "driver": pd.get("driver"), "model": pd.get("device")})
    return out


def _ids(sysroot) -> tuple[dict, dict]:
    iqn = None
    for line in (_read(sysroot, "/etc/iscsi/initiatorname.iscsi") or "").splitlines():
        if line.strip().startswith("InitiatorName="):
            iqn = line.split("=", 1)[1].strip() or None
    return {"initiator": iqn}, {"hostnqn": _read(sysroot, "/etc/nvme/hostnqn") or None,
                                "hostid": _read(sysroot, "/etc/nvme/hostid") or None}


def _transport(sysroot, name: str, tran: str | None) -> str:
    t = (tran or "").lower()
    if name.startswith("nvme"):
        nt = (_read(sysroot, f"/sys/block/{name}/device/transport") or "").lower()
        if nt in ("tcp", "rdma", "fc", "loop"):
            return f"nvme-{nt}"
        return "nvme"
    if name.startswith("vd"):
        return "virtio"
    if t == "ata":
        return "sata"
    if t in ("sata", "sas", "fc", "iscsi", "usb", "nvme"):
        return t
    return t or ("scsi" if name.startswith("sd") else "unknown")


def _disks(sysroot, run: Runner, errors: list[str]) -> tuple[list[dict], bool]:
    rc, out = run(["lsblk", "-J", "-b", "-d", "-o", "NAME,PATH,TYPE,SIZE,ROTA,TRAN,MODEL,VENDOR,SERIAL,WWN,RM,RO,HCTL"])
    rows: list[dict] = []
    ok = rc == 0
    if ok:
        try:
            rows = json.loads(out).get("blockdevices") or []
        except (ValueError, AttributeError):
            ok = False
    if not ok:
        errors.append(f"lsblk недоступен (код {rc}) — диски определены только по /sys/block")
        rows = [{"name": n, "type": "disk"} for n in _listdir(sysroot, "/sys/block")]
    disks = []
    for r in rows:
        name = str(r.get("name") or "")
        if not name or r.get("type") not in (None, "disk") or name.startswith(SKIP_DISKS):
            continue
        sb = f"/sys/block/{name}"
        cur, avail = _scheduler(_read(sysroot, f"{sb}/queue/scheduler"))
        holders = _listdir(sysroot, f"{sb}/holders")
        mpath = any((_read(sysroot, f"/sys/block/{h}/dm/uuid") or "").startswith("mpath-") for h in holders)
        rota = r.get("rota")
        if rota is None:
            rota = _read(sysroot, f"{sb}/queue/rotational") == "1"
        size = _int(r.get("size"))
        if size is None:
            size = (_int(_read(sysroot, f"{sb}/size")) or 0) * 512
        disks.append({
            "name": name, "path": r.get("path") or f"/dev/{name}",
            "model": (str(r.get("model")).strip() or None) if r.get("model") else None,
            "vendor": (str(r.get("vendor")).strip() or None) if r.get("vendor") else None,
            "serial": r.get("serial") or None, "wwn": r.get("wwn") or None, "size_bytes": size,
            "rotational": rota in (True, 1, "1", "true"), "transport": _transport(sysroot, name, r.get("tran")),
            "hctl": r.get("hctl") or None, "removable": r.get("rm") in (True, 1, "1", "true"),
            "ro": r.get("ro") in (True, 1, "1", "true"), "scheduler": cur, "schedulers": avail,
            "holders": holders, "multipath_member": mpath})
    return disks, ok


def _kernel_log(run: Runner, errors: list[str]) -> tuple[str, bool]:
    rc, out = run(["journalctl", "-k", "-b", "--no-pager", "-o", "cat", "-q"])
    if rc == 0 and out.strip():
        return out, True
    rc2, out2 = run(["dmesg"])
    if rc2 == 0:
        return out2, True
    errors.append("журнал ядра недоступен (journalctl -k и dmesg) — ошибки прошивок не проверены")
    return "", False


def _system(sysroot: str | os.PathLike) -> dict:
    out: dict[str, Any] = {}
    for key, name in DMI_FILES:
        value = " ".join((_read(sysroot, f"/sys/class/dmi/id/{name}") or "").split())
        out[key] = value[:128] if value and not DMI_JUNK.fullmatch(value) else None
    ct = _read(sysroot, "/sys/class/dmi/id/chassis_type") or ""
    out["chassis_type"] = int(ct) if ct.isdigit() else None
    return out


def inventory(sysroot: str | os.PathLike = "/", run: Runner = default_run, *, node: str | None = None,
              now: float | None = None, sections: tuple[str, ...] | list[str] | None = None) -> dict:
    """Collect the hardware.json document of this node (see the module docstring). ``sections`` limits the work
    (tuning needs kernel, cpu, memory, nics, disks)."""
    want = set(sections or DEFAULT_SECTIONS)
    errors: list[str] = []
    complete: dict[str, bool] = {}
    doc: dict[str, Any] = {"version": VERSION, "node": node or socket.gethostname().split(".")[0],
                           "collected": int(now if now is not None else time.time())}
    doc["kernel"] = _kernel(sysroot)
    if "cpu" in want:
        doc["cpu"], complete["cpu"] = _cpu(sysroot, run, errors)
        if doc["kernel"].get("arch") is None:
            doc["kernel"]["arch"] = doc["cpu"].get("arch")
    if "memory" in want:
        doc["memory"] = _memory(sysroot)
    pci: list[dict] = []
    if want & {"pci", "nics", "fc"}:
        pci, ok = _pci(sysroot, run, errors if "pci" in want else None)
        if "pci" in want:
            complete["pci"] = ok
    by_slot = {d["slot"]: d for d in pci}
    problems: list[dict] = []
    if "pci" in want:
        problems += pci_problems(pci, doc["kernel"].get("release"))
        doc["pci"] = pci
    if "nics" in want:
        doc["nics"], complete["nics"] = _nics(sysroot, run, by_slot, errors)
    if "fc" in want:
        doc["fc_hosts"] = _fc_hosts(sysroot, by_slot)
    if "ids" in want:
        doc["iscsi"], doc["nvme"] = _ids(sysroot)
    if "disks" in want:
        doc["disks"], complete["disks"] = _disks(sysroot, run, errors)
    if "firmware" in want:
        log, complete["kernel_log"] = _kernel_log(run, errors)
        fw = parse_firmware_failures(log)
        for f in fw:
            f["exists_now"] = firmware_exists(sysroot, f.get("file"), doc["kernel"].get("release"))
        doc["firmware_errors"] = fw
        problems += firmware_problems(fw)
    if want & {"pci", "firmware"}:
        doc["problems"] = problems
    if "system" in want:
        doc["system"] = _system(sysroot)
    doc["complete"] = complete
    doc["errors"] = errors
    return doc


def problems_report(doc: dict) -> dict:
    """The part of hardware.json the checks HW-01/HW-02 and ``tulpar hw problems --json`` use."""
    pci = doc.get("pci") or []
    probs = doc.get("problems") or []
    return {"version": VERSION, "node": doc.get("node"), "collected": doc.get("collected"),
            "complete": doc.get("complete") or {}, "errors": doc.get("errors") or [],
            "pci_total": len(pci), "pci_need_driver": sum(1 for d in pci if d.get("needs_driver")),
            "pci_with_driver": sum(1 for d in pci if d.get("needs_driver") and d.get("driver")),
            "firmware_errors": len(doc.get("firmware_errors") or []),
            "missing_driver": [p for p in probs if p["kind"] == "missing_driver"],
            "firmware": [p for p in probs if p["kind"] == "firmware_error"], "problems": probs}
