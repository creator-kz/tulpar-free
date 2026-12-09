# SPDX-License-Identifier: BUSL-1.1
"""``evi`` — командная строка платформы EVI на узле.

    evi get|set|create|delete|ls|usage ПУТЬ [ПАРАМЕТРЫ…]   API платформы: те же пути и параметры, что у REST API
                                                            (evi get /cluster/status --output-format json)
    evi version [-v]                                        версия платформы и ядра (-v — версии пакетов)
    evi status                                              службы платформы на этом узле
    evi restart СЛУЖБА…                                     перезапуск служб (имена — из evi status: api, web, stats …)
    evi log СЛУЖБА [ПАРАМЕТРЫ journalctl…]                  журнал службы платформы (evi log web -b -n 50)
    evi cluster …                                           кластер: status, nodes, expected N, qdevice …
    evi ha …                                                высокая доступность: status, config, crm-command …
    evi vm …                                                виртуальные машины: list, config N, start N …
    evi ct …                                                контейнеры: list, config N, start N …
    evi storage …                                           хранилища: status, list ХРАНИЛИЩЕ …
    evi ceph …                                              Ceph на узле: status, pool ls …
    evi firewall …                                          межсетевой экран узла: status, compile …
    evi access …                                            учётные записи, роли, каталоги: user list, realm sync …
    evi backup …                                            резервное копирование ВМ: evi backup 101 --storage pbs
    evi node …                                              узел: config get, task list, wakeonlan …
    evi boot …                                              загрузчик узла: status, refresh, kernel list …
    evi firmware                                            микропрограммы устройств: переустановить пакет платформы

Подкоманды, кроме version и status, передают аргументы встроенным инструментам платформы: справка —
``evi <подкоманда> help``. Учётные записи платформы можно писать как ``имя@evi``. В терминале вывод показывает их
так же; в сценариях (вывод не в терминал) — без изменений.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

from . import realms

API_VERBS = ("get", "set", "create", "delete", "ls", "usage", "help")
TOOLS = {"cluster": "pvecm", "ha": "ha-manager", "vm": "qm", "ct": "pct", "storage": "pvesm", "ceph": "pveceph",
         "firewall": "pve-firewall", "api": "pvesh", "access": "pveum", "backup": "vzdump", "node": "pvenode",
         "boot": "proxmox-boot-tool"}
# what needs the terminal itself: started as is, the output is not read
INTERACTIVE = {("vm", "terminal"), ("vm", "monitor"), ("vm", "vncproxy"), ("ct", "enter"), ("ct", "console"),
               ("cluster", "add"), ("cluster", "qdevice"), ("access", "passwd"), ("access", "ticket")}
# (name for evi status/restart, systemd unit, what it does)
SERVICES = (("cluster-fs", "pve-cluster", "файловая система кластера"),
            ("corosync", "corosync", "связь узлов кластера (corosync)"),
            ("api", "pvedaemon", "служба API"),
            ("stats", "pvestatd", "сбор состояния"), ("scheduler", "pvescheduler", "планировщик заданий"),
            ("firewall", "pve-firewall", "межсетевой экран"), ("ha-crm", "pve-ha-crm", "HA: менеджер кластера"),
            ("ha-lrm", "pve-ha-lrm", "HA: менеджер узла"), ("spice", "spiceproxy", "прокси SPICE"),
            ("time", "chrony", "синхронизация времени"))
OPTIONAL = {"spice", "ha-crm", "ha-lrm", "firewall"}   # may be stopped on a healthy node — never failed
# the platform's services under the names people use (evi status, evi restart): the base system's own unit names
# never reach a person (the owner, 17.11.2026: no «pve» anywhere in the product)
_PUBLIC_UNITS = {unit: name for name, unit, _what in SERVICES if unit != name and unit != "chrony"}
# 1.22.0: the base system's web service no longer runs (docs/STAGE22.md) — its name in a line still reads «web»
_PUBLIC_UNITS.update({"pveproxy": "web",
                      "pvestatd": "stats", "pve-firewall": "firewall", "pve-ha-crm": "ha-crm", "pve-ha-lrm": "ha-lrm",
                      "pvescheduler": "scheduler", "pve-guests": "guests", "pve-lxc-syscalld": "ct-syscalld",
                      "pvefw-logger": "firewall-log", "pvebanner": "banner", "pvenetcommit": "net-commit",
                      "pve-daily-update": "daily-update", "pve-storage": "storage",
                      "proxmox-firewall": "firewall-nft", "proxmox-backup": "backup",
                      "proxmox-backup-proxy": "backup-web"})
_UNIT_WORD = re.compile(r"(?<![\w.@/-])(" + "|".join(sorted(map(re.escape, _PUBLIC_UNITS), key=len, reverse=True))
                        + r")(?=\.service\b|\.socket\b|\.timer\b|(?![\w-]))")


# the platform's tools by the subcommands of evi (TOOLS); «qm», «pct», «vzdump» are short words — not rewritten
_PUBLIC_TOOLS = {tool: f"evi {sub}" for sub, tool in TOOLS.items()
                 if tool.startswith(("pve", "proxmox")) and tool != "pve-firewall"}
_TOOL_WORD = re.compile(r"(?<![\w.@/-])(" + "|".join(sorted(map(re.escape, _PUBLIC_TOOLS), key=len, reverse=True))
                        + r")(?![\w-])")
# the product's name in a sentence — not a part of a name («proxmox-data», a storage of a site) nor of an address
_PROXMOX = re.compile(r"(?<![\w./@-])Proxmox(?:\s+(?:VE|Virtual Environment|Backup Server))?(?![\w-]|\.\w)", re.I)
# the base system's other words: identifiers (evi_base, evi_nodes, a metric pve_system_cpu — the console reads it as
# evi_system_cpu, ozek.metrics.client) and the names of its own packages (pve-manager); a file's own name in a path
# stays as it is, and so does a name a person gave — a node «pve-node1», a VM «pve-web»: only the base system's own
# packages are renamed (the review of 1.18.0: every «pve-…» word was, a site's own names too)
_PREFIXED = re.compile(r"(?<![\w/.@-])(?:pve|proxmox)_(?=[A-Za-z])")
_PACKAGE = re.compile(r"(?<![\w/.@-])(pve|proxmox)-([a-z0-9][a-z0-9.+-]*[a-z0-9])(?![\w.+-]*[\w+])")
BASE_PACKAGES = frozenset({
    "pve-cluster", "pve-container", "pve-docs", "pve-edk2-firmware", "pve-edk2-firmware-aarch64",
    "pve-edk2-firmware-legacy", "pve-edk2-firmware-ovmf", "pve-esxi-import-tools", "pve-firewall", "pve-firmware",
    "pve-ha-manager", "pve-i18n", "pve-lxc-syscalld", "pve-manager", "pve-nvidia-vgpu-helper", "pve-qemu-kvm",
    "pve-xtermjs", "pve-yew-mobile-gui", "pve-yew-mobile-i18n", "pve-kernel", "pve-headers",
    "proxmox-archive-keyring", "proxmox-backup", "proxmox-backup-client", "proxmox-backup-file-restore",
    "proxmox-backup-restore-image", "proxmox-default-kernel", "proxmox-enterprise-support-keyring", "proxmox-firewall",
    "proxmox-first-boot", "proxmox-grub", "proxmox-kernel-helper", "proxmox-mail-forward", "proxmox-mini-journalreader",
    "proxmox-offline-mirror-docs", "proxmox-offline-mirror-helper", "proxmox-secure-boot-support", "proxmox-termproxy",
    "proxmox-ve", "proxmox-websocket-tunnel", "proxmox-widget-toolkit", "proxmox-auto-install-assistant",
    "proxmox-auto-installer"})


def _package(m: re.Match) -> str:
    name = m.group(0)
    if name in BASE_PACKAGES or re.fullmatch(r"(?:proxmox|pve)-(?:kernel|headers)-[\d.]+(?:-\d+)?(?:-pve)?(?:-signed)?",
                                             name):
        return "evi-" + m.group(2)
    return name
_KERNEL = re.compile(r"(\d+\.\d+(?:\.\d+)?-\d+)-pve\b")


def public_text(text: str) -> str:
    """A text that reaches a person with the base system's names in it — an error of a tool, a log line — under the
    platform's own: ``pveproxy`` → ``web``, ``pvesh`` → ``evi api``, ``/etc/pve`` → ``/etc/evi`` (the package's link to
    it), ``ivanov@pve`` → ``ivanov@evi``, «Proxmox VE» → «EVI», a kernel ``6.17.2-1-pve`` → ``6.17.2-1``. A text
    without them comes back as it is (fast)."""
    if not isinstance(text, str) or ("pve" not in text and "PVE" not in text and "roxmox" not in text):
        return text
    out = _TOOL_WORD.sub(lambda m: _PUBLIC_TOOLS[m.group(1)], text)
    out = _UNIT_WORD.sub(lambda m: public_unit(m.group(1)), out)
    out = _PREFIXED.sub("evi_", out)
    out = _PACKAGE.sub(_package, out)
    out = out.replace("/etc/pve", "/etc/evi").replace("/mnt/pve", "/mnt/evi")   # the package's links to them
    out = _PROXMOX.sub(lambda m: "EVI Backup Server" if "backup" in m.group(0).lower() else "EVI", out)
    out = _KERNEL.sub(r"\1", out)
    return realms.public(out)


def public_unit(unit: str) -> str:
    """A service of the platform as people know it: ``pveproxy`` → ``web``, ``pve-cluster`` → ``cluster-fs``; a
    ``.service`` suffix kept; any other unit (ozek, corosync, chrony) as it is."""
    base, dot, suffix = unit.partition(".")
    return _PUBLIC_UNITS.get(base, base) + dot + suffix
# a node outside a cluster has no configuration for corosync: systemd leaves the service inactive (its condition)
COROSYNC_CONF = ("/etc/pve/corosync.conf", "/etc/corosync/corosync.conf")


def _exec(argv: list[str], *, interactive: bool = False) -> int:
    if shutil.which(argv[0]) is None:
        print(f"evi: на этом узле нет компонента платформы для «{argv[0]}» — команда выполняется на узле EVI",
              file=sys.stderr)
        return 127
    argv = [argv[0], *(realms.canonical(a) for a in argv[1:])]   # ivanov@evi → ivanov@pve
    if interactive or not sys.stdout.isatty():
        os.execvp(argv[0], argv)   # noqa: S606 - fixed tools of the platform; scripts get their own output
    p = subprocess.run(argv, stdout=subprocess.PIPE, check=False)   # noqa: S603 - fixed tools, no shell
    sys.stdout.write(public_text(p.stdout.decode("utf-8", "replace")))
    sys.stdout.flush()
    return p.returncode


def version(verbose: bool = False) -> int:
    try:
        out = subprocess.run(["pveversion"] + (["-v"] if verbose else []), capture_output=True, text=True,
                             timeout=60, check=False).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"evi: версия недоступна ({exc})", file=sys.stderr)
        return 1
    print(public_text(rebrand(out)), end="")
    return 0


def rebrand(text: str) -> str:
    """Строки версии платформы для людей: ``pve-manager/9.2.1/… (running kernel: 6.17.2-1-pve)`` →
    ``EVI 9.2.1 (ядро 6.17.2-1)``; в списке пакетов (-v) — то же для заголовка."""
    text = re.sub(r"pve-manager/(\d[\w.]*)/\w+", r"EVI \1", text)
    text = re.sub(r"^proxmox-ve: (\S+)", r"EVI: \1", text, flags=re.M)
    text = re.sub(r"^pve-manager: (\S+) \(running version: [^)]*\)", r"EVI (сборка): \1", text, flags=re.M)
    return re.sub(r"\(running kernel: (\d[\w.+-]*?)(?:-pve)?\)", r"(ядро \1)", text)


def status() -> int:
    """The platform's services on this node; 1 if one is failed, or not running though it must.

    A stopped service of OPTIONAL is fine, a failed one never: a firewall or an HA manager whose start failed leaves
    the node unprotected or out of HA while it looks deliberately stopped. corosync must run only on a node of a
    cluster."""
    bad = 0
    clustered = any(os.path.exists(p) for p in COROSYNC_CONF)
    for key, unit, title in SERVICES:
        try:
            st = subprocess.run(["systemctl", "is-active", f"{unit}.service"], capture_output=True, text=True,
                                timeout=15, check=False).stdout.strip() or "unknown"
        except (OSError, subprocess.SubprocessError):
            st = "unknown"
        note = ""
        if st == "inactive" and key == "corosync" and not clustered:
            note = " (узел не в кластере)"
        elif st == "failed":
            bad += 1
            note = f" — запуск не удался: evi log {key} -b; evi restart {key}"
        elif st != "active" and not (st == "inactive" and key in OPTIONAL):
            bad += 1
        print(f"{key:<11} {title:<34} {st}{note}")
    return 1 if bad else 0


def restart(names: list[str]) -> int:
    units = {k: u for k, u, _t in SERVICES}
    unknown = [n for n in names if n not in units]
    if not names or unknown:
        print(f"evi restart: службы {', '.join(units)}" + (f" (неизвестно: {', '.join(unknown)})" if unknown else ""),
              file=sys.stderr)
        return 2
    return subprocess.run(["systemctl", "restart", *(f"{units[n]}.service" for n in names)], check=False).returncode


def log(args: list[str]) -> int:
    """The journal of a platform service by its name (evi status): ``evi log web -b -n 50`` — journalctl of its unit,
    the base system's words in its lines under the platform's."""
    names = {key: unit for key, unit, _what in SERVICES}
    if not args or args[0] not in names:
        print("evi: укажите службу: " + ", ".join(names), file=sys.stderr)
        return 2
    return _exec(["journalctl", "--no-pager", "-u", f"{names[args[0]]}.service", *args[1:]])


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if args else 2
    cmd, rest = args[0], args[1:]
    if cmd in API_VERBS:
        return _exec(["pvesh", cmd, *rest])
    if cmd == "version":
        return version("-v" in rest or "--verbose" in rest)
    if cmd == "status":
        return status()
    if cmd == "restart":
        return restart(rest)
    if cmd == "log":
        return log(rest)
    if cmd == "firmware":     # the firmware package of the platform, installed again (a firmware file failed to load)
        return _exec(["apt-get", "install", "--reinstall", "-y", "pve-firmware"])
    if cmd in TOOLS:
        return _exec([TOOLS[cmd], *rest], interactive=(cmd, rest[0] if rest else "") in INTERACTIVE)
    print(f"evi: неизвестная команда «{cmd}» — evi --help", file=sys.stderr)
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
