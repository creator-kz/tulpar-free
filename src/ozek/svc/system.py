# SPDX-License-Identifier: BUSL-1.1
"""The controller as the service console sees it (docs/STAGE18.md §6): its services, its resources, its time and
its certificate — and the few commands of its maintenance, each fixed (no argument from a form reaches a command
line but a unit of :data:`UNITS` the page lists)."""
from __future__ import annotations

import datetime as dt
import os
import re
import shutil
import socket
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tulpar import evi

Run = Callable[[list[str], float], tuple[int, str, str]]

# the services of the controller: (unit, what it is, may be restarted from the page). The service console itself and
# the cluster's own services (its file system, corosync) are not restarted from a page
UNITS = (
    ("ozek", "Консоль управления", True),
    ("ozek-service", "Сервисная консоль", False),
    ("ozek-monitor", "Мониторинг", True),
    ("ozek-ai", "ИИ-аналитика", True),
    ("ozek-api", "Интеграционный API", True),
    ("tulpar-metrics-agent", "Агент метрик", True),
    ("tulpar-vmauth", "Доступ к хранилищу метрик", True),
    ("pvedaemon", "Служба API EVI", True),
    ("pve-cluster", "Файловая система кластера", False),
    ("corosync", "Связь узлов кластера", False),
    ("chrony", "Время", True),
)
RESTARTABLE = frozenset(u for u, _t, ok in UNITS if ok)
CERTS = ("/etc/pve/local/pveproxy-ssl.pem", "/etc/pve/local/pve-ssl.pem")


def runner() -> Run:
    def run(argv: list[str], timeout: float) -> tuple[int, str, str]:
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
        except subprocess.TimeoutExpired:
            return 124, "", f"не завершилась за {timeout:.0f} с"
        except OSError as exc:
            return 127, "", str(exc)
        return p.returncode, p.stdout, p.stderr
    return run


_STAMP = re.compile(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2})")


def since_shown(stamp: str) -> str:
    """systemd's «Tue 2026-11-17 09:00:00 +05» as the consoles show a moment: «17.11.2026 09:00» (1.21.3: the page
    printed systemd's English day and zone); anything else as it is."""
    m = _STAMP.search(stamp or "")
    return f"{m[3]}.{m[2]}.{m[1]} {m[4]}:{m[5]}" if m else (stamp or "")


def units(run: Run) -> list[dict]:
    """The state of each service: ``active``, ``failed``, … (``unknown`` — systemd did not answer)."""
    names = [u for u, _t, _ok in UNITS]
    rc, out, _err = run(["systemctl", "show", "--no-pager", "--property=Id,LoadState,ActiveState,SubState,"
                         "ActiveEnterTimestamp", "--", *[f"{u}.service" for u in names]], 30)
    blocks: dict[str, dict] = {}
    if rc == 0:
        for block in out.strip().split("\n\n"):
            kv = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            if kv.get("Id"):
                blocks[kv["Id"].removesuffix(".service")] = kv
    res = []
    for unit, title, ok in UNITS:
        kv = blocks.get(unit, {})
        state = kv.get("ActiveState") or "unknown"
        if kv.get("LoadState") == "not-found":
            state = "absent"
        res.append({"unit": unit, "shown": evi.public_unit(unit), "title": title, "state": state,
                    "sub": kv.get("SubState") or "", "since": since_shown(kv.get("ActiveEnterTimestamp") or ""),
                    "restart": ok and state != "absent"})
    return res


def cert_until(paths: tuple[str, ...] = CERTS) -> dict | None:
    """The certificate the consoles present: until when, how many days are left."""
    for path in paths:
        if not os.path.isfile(path):
            continue
        try:
            from cryptography import x509
            cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
        except (OSError, ValueError, ImportError):
            continue
        until = cert.not_valid_after_utc
        return {"path": path, "until": until.strftime("%Y-%m-%d"),
                "days": (until - dt.datetime.now(dt.UTC)).days}
    return None


def info(run: Run, state: Path) -> dict:
    """The controller: its name, uptime, load, memory, disks and time."""
    out: dict[str, Any] = {"hostname": socket.gethostname()}
    try:
        out["uptime_s"] = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        out["uptime_s"] = None
    try:
        out["load"] = os.getloadavg()
    except OSError:
        out["load"] = None
    try:
        mem = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines() if ":" in line)
        total = int(mem["MemTotal"].split()[0]) * 1024
        out["mem"] = {"total": total, "used": total - int(mem["MemAvailable"].split()[0]) * 1024}
    except (OSError, KeyError, ValueError):
        out["mem"] = None
    disks = []
    for title, path in (("Корневой раздел", "/"), ("Данные консоли", str(state))):
        try:
            du = shutil.disk_usage(path)
        except OSError:
            continue
        disks.append({"title": title, "path": path, "total": du.total, "used": du.used,
                      "pct": round(100 * du.used / du.total, 1) if du.total else None})
    out["disks"] = disks
    rc, sync, _err = run(["timedatectl", "show", "--property=NTPSynchronized", "--value"], 10)
    out["time_synced"] = None if rc != 0 else sync.strip() == "yes"
    out["now"] = time.time()
    return out


# the maintenance of the controller: (title, the commands, the time each may take)
ACTIONS: dict[str, tuple[str, tuple[tuple[str, ...], ...], float]] = {
    "time": ("Синхронизация времени контроллера", (("chronyc", "makestep"), ("chronyc", "tracking")), 60),
    "cleanup": ("Очистка журнала systemd и кэша пакетов", (("journalctl", "--vacuum-size=500M"), ("apt-get", "clean")),
                300),
    "cert": ("Продление сертификата консоли (ACME)", (("pvenode", "acme", "cert", "renew"),), 600),
}


def action_job(run: Run, key: str) -> Callable[..., dict]:
    """The job of one maintenance action: its commands in turn, each logged; the first that fails stops it."""
    from tulpar.jobs import JobFailed
    title, commands, timeout = ACTIONS[key]

    def job(ctx: Any, user: str | None = None) -> dict:
        ctx.set_result({"action": key, "user": user})
        for argv in commands:
            rc, out, err = run(list(argv), timeout)
            if rc != 0:
                raise JobFailed(f"{' '.join(argv)}: {(err or out or '').strip()[-300:] or f'код {rc}'}")
            ctx.log(f"{' '.join(argv)}: готово")
            for line in (out or "").strip().splitlines()[-12:]:
                ctx.log(f"  {line}")
        return {"action": key, "user": user}
    job.__doc__ = title
    return job


def restart_job(run: Run, unit: str) -> Callable[..., dict]:
    from tulpar.jobs import JobFailed
    if unit not in RESTARTABLE:
        raise ValueError(unit)

    def job(ctx: Any, user: str | None = None) -> dict:
        ctx.set_result({"unit": unit, "user": user})
        shown = evi.public_unit(unit)
        rc, out, err = run(["systemctl", "restart", f"{unit}.service"], 180)
        if rc != 0:
            why = evi.public_text((err or out or "").strip()[-300:]) or f"код {rc}"
            raise JobFailed(f"перезапуск службы {shown}: {why}")
        rc, out, _err = run(["systemctl", "is-active", f"{unit}.service"], 30)
        state = out.strip()
        if state != "active":
            raise JobFailed(f"служба {shown} после перезапуска не работает (состояние: {state or 'не прочитано'})")
        ctx.log(f"служба {shown} перезапущена и работает")
        return {"unit": unit, "user": user}
    return job
