# SPDX-License-Identifier: BUSL-1.1
"""Live changes of a running guest's resources (docs/STAGE10.md §3): what can change without a restart, the change
itself through the EVI API, and the proof that the guest kept running.

QEMU virtual machines (qemu-server):

* **vCPU** — ``vcpus`` within ``sockets × cores`` when the VM was started with CPU hotplug (``hotplug: …,cpu``).
  Fewer vCPUs is an unplug request the guest has to honour: Linux does, Windows does not (refused here).
* **memory** — ``memory`` with memory hotplug and NUMA (``hotplug: …,memory``, ``numa: 1``): the platform plugs DIMM
  modules (512 MiB each at first, larger ones later) and writes the size it really reached; less memory unplugs
  modules from the top, which only a Linux guest whose hot-plugged memory is *movable* releases
  (``memhp_default_state=online_movable``). Windows never releases memory (refused: lower the balloon minimum).
* **balloon minimum** — ``balloon`` when the VM was started with a balloon device: the guest gives memory back down
  to it at once (Linux and Windows with the VirtIO Balloon driver). It is a soft floor: the host hands memory back
  up to ``memory`` when it has some to spare.
* **CPU limit and weight** — ``cpulimit``, ``cpuunits``: cgroups of the host, always live.

Containers (LXC): cores, memory, swap, CPU limit and weight are cgroup limits — always live; memory is never set below
what the container uses now (the kernel would start killing its processes).

Windows editions: hot-add of processors and memory works on Windows Server 2012 and later (Standard, Datacenter), not
on Essentials or on Windows 10/11; the edition comes from the guest agent (``get-osinfo``).

The rule of the console: a change that cannot be applied live is refused before anything is sent, and one the
platform still left pending (it would apply at the next start) is reverted — no resource change is left waiting for a
restart, and the console never restarts a guest for one. After the change the QEMU process must be the same (pid)
and its uptime larger; the guest agent then tells what the guest itself sees.
"""
from __future__ import annotations

import asyncio
import contextlib
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any

DEFAULT_HOTPLUG = ("network", "disk", "usb")
HOTPLUG_ORDER = ("network", "disk", "usb", "cpu", "memory", "cloudinit")
STATIC_MEM = 1024                 # MiB a VM with memory hotplug always has (qemu-server's static memory)
VIRTIO_STATIC_MEM = 4096          # … with virtio-mem
MAX_MEM = 4 * 1024 * 1024         # MiB
DIMM_SLOTS = 64                   # modules when ``memory: …,max=`` is set
CPUUNITS_MAX = 10000              # cgroup v2 weight
GUEST_WAIT_S = 20.0               # how long the guest agent is asked whether the guest sees the change

KEYS = {"qemu": ("vcpus", "memory", "balloon", "cpulimit", "cpuunits"),
        "lxc": ("cores", "memory", "swap", "cpulimit", "cpuunits")}
LABELS = {"vcpus": "vCPU", "cores": "ядра", "memory": "память", "balloon": "минимум памяти (balloon)", "swap": "swap",
          "cpulimit": "лимит CPU", "cpuunits": "вес CPU"}
PREPARE_HINT = ("один раз подготовьте ВМ («Подготовить к горячему изменению»): это вступит в силу при следующем "
                "включении ВМ — выключите и включите её в окно обслуживания")


class Refused(Exception):
    """Nothing was sent to the platform: the reasons, each saying what to do (Russian)."""

    def __init__(self, reasons: list[str]):
        super().__init__("; ".join(reasons))
        self.reasons = reasons


# --- reading a configuration ------------------------------------------------------------------------------------------

def features(conf: dict) -> set[str]:
    """``hotplug`` of a VM: absent or ``1`` — network, disk, usb; ``0`` — nothing."""
    raw = conf.get("hotplug")
    if raw is None or str(raw).strip() == "1":
        return set(DEFAULT_HOTPLUG)
    text = str(raw).strip()
    if text in ("0", ""):
        return set()
    return {x.strip() for x in text.split(",") if x.strip()}


def print_features(feats: set[str]) -> str:
    return ",".join([x for x in HOTPLUG_ORDER if x in feats] + sorted(feats - set(HOTPLUG_ORDER))) or "0"


def parse_memory(raw: Any) -> dict[str, Any]:
    """``memory`` of a VM: ``2048`` or ``current=2048[,max=65536][,virtio=1]`` (MiB)."""
    out: dict[str, Any] = {"current": None, "max": None, "virtio": False}
    if raw is None or str(raw).strip() == "":
        return out
    for part in str(raw).split(","):
        k, sep, v = part.partition("=")
        k, v = (k.strip(), v.strip()) if sep else ("current", k.strip())
        if k == "current" and v.isdigit():
            out["current"] = int(v)
        elif k == "max" and v.isdigit():
            out["max"] = int(v)
        elif k == "virtio":
            out["virtio"] = v in ("1", "on", "yes", "true")
    return out


def print_memory(conf: dict, current: int) -> str:
    """The new ``memory`` value keeping ``max`` and ``virtio`` of the configuration."""
    m = parse_memory(conf.get("memory"))
    if m["max"] is None and not m["virtio"]:
        return str(current)
    return ",".join([f"current={current}"] + ([f"max={m['max']}"] if m["max"] else [])
                    + (["virtio=1"] if m["virtio"] else []))


def memory_mib(conf: dict, status: dict | None = None) -> int:
    m = parse_memory(conf.get("memory"))
    if m["current"]:
        return int(m["current"])
    if status and status.get("maxmem"):
        return int(status["maxmem"]) // (1024 * 1024)
    return 512


def cpu_of(conf: dict) -> dict[str, int]:
    sockets = int(conf.get("sockets") or 1)
    cores = int(conf.get("cores") or 1)
    maxcpus = sockets * cores
    return {"sockets": sockets, "cores": cores, "maxcpus": maxcpus, "vcpus": int(conf.get("vcpus") or maxcpus)}


def os_family(conf: dict) -> str:
    ost = str(conf.get("ostype") or "other")
    if ost.startswith("w"):
        return "windows"
    return "linux" if ost.startswith("l") else "other"


def static_memory(conf: dict) -> int:
    m = parse_memory(conf.get("memory"))
    if m["virtio"]:
        return VIRTIO_STATIC_MEM
    base = STATIC_MEM
    if str(conf.get("hugepages") or "") == "1024":
        base *= int(conf.get("sockets") or 1)
    return base


def memory_steps(conf: dict) -> list[int]:
    """The sizes a VM with DIMM hotplug can have: the static memory plus whole modules (qemu-server: 32 modules of
    512 MiB, then 32 of 1 GiB, doubling every 32; with ``max``: 64 modules of max/64)."""
    m = parse_memory(conf.get("memory"))
    static = static_memory(conf)
    limit = int(m["max"] or MAX_MEM)
    out = [static]
    if m["max"]:
        dimm = max(1, int(m["max"]) // DIMM_SLOTS)
        out += [static + dimm * i for i in range(1, DIMM_SLOTS + 1) if static + dimm * i <= limit]
        return out
    size = 1024 if str(conf.get("hugepages") or "") == "1024" else 512
    cur = static
    for _ in range(8):
        for _ in range(32):
            cur += size
            if cur > limit:
                return out
            out.append(cur)
        size *= 2
    return out


def memory_result(conf: dict, current: int, target: int) -> int:
    """What the platform reaches for ``target``: up to the next module boundary when growing, down to the previous
    one when shrinking (virtio-mem: the requested size itself)."""
    if parse_memory(conf.get("memory"))["virtio"]:
        return target
    steps = memory_steps(conf)
    if target >= current:
        return next((s for s in steps if s >= target), steps[-1])
    below = [s for s in steps if s <= target]
    return below[-1] if below else steps[0]


def windows_edition(osinfo: dict | None) -> tuple[bool | None, str]:
    """(hot-add of CPUs and memory works, the edition) from the agent's ``get-osinfo``; None — unknown."""
    if not osinfo:
        return None, "выпуск Windows неизвестен (нет ответа гостевого агента)"
    name = str(osinfo.get("pretty-name") or osinfo.get("name") or "Windows")
    variant = str(osinfo.get("variant-id") or osinfo.get("variant") or "").lower()
    if "essentials" in name.lower():
        return False, name
    if variant == "client" or re.search(r"Windows (?:7|8|8\.1|10|11)\b", name):
        return False, name
    m = re.search(r"Server (\d{4})", name)
    if m and int(m.group(1)) < 2012:
        return False, name
    if variant == "server" or "Server" in name:
        return True, name
    return None, name


# --- the plan ---------------------------------------------------------------------------------------------------------

@dataclass
class Plan:
    params: dict[str, Any] = field(default_factory=dict)
    expect: dict[str, Any] = field(default_factory=dict)     # what each key should read after the change
    notes: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)

    @property
    def keys(self) -> list[str]:
        return list(self.params)


def _pending_clash(key: str, pending: set[str], related: tuple[str, ...] = ()) -> str | None:
    hit = sorted({key, *related} & pending)
    if hit:
        return (f"{LABELS.get(key, key)}: у ВМ уже есть отложенное изменение ({', '.join(hit)}), которое применится "
                "только при перезапуске — сначала отмените его на вкладке «Оборудование»")
    return None


def plan_qemu(conf: dict, pending: set[str], change: dict[str, Any], *, status: dict | None = None,
              osinfo: dict | None = None) -> Plan:
    """The live change of a running VM (``conf`` — its current, not pending, configuration)."""
    p = Plan()
    feats = features(conf)
    fam = os_family(conf)
    cpu = cpu_of(conf)
    mem_now = memory_mib(conf, status)
    win_ok, edition = windows_edition(osinfo) if fam == "windows" else (True, "")
    balloon_now = conf.get("balloon")
    balloon_now = int(balloon_now) if balloon_now not in (None, "") else None

    v = change.get("vcpus")
    if v is not None and int(v) != cpu["vcpus"]:
        v = int(v)
        if "cpu" not in feats:
            p.refused.append(f"vCPU: горячее подключение процессоров у ВМ выключено — {PREPARE_HINT}")
        elif (why := _pending_clash("vcpus", pending, ("sockets", "cores", "cpu", "numa"))) is not None:
            p.refused.append(why)
        elif v < 1:
            p.refused.append("vCPU: хотя бы один")
        elif v > cpu["maxcpus"]:
            p.refused.append(f"vCPU: максимум {cpu['maxcpus']} (сокеты {cpu['sockets']} × ядра {cpu['cores']}); "
                             f"увеличить максимум можно только с перезапуском — {PREPARE_HINT}")
        elif v < cpu["vcpus"] and fam == "windows":
            p.refused.append("vCPU: Windows не умеет отключать процессоры на лету — уменьшить можно только с "
                             "перезапуском ВМ")
        elif v > cpu["vcpus"] and fam == "windows" and win_ok is False:
            p.refused.append(f"vCPU: {edition} не подключает процессоры на лету (это умеют Windows Server 2012 и "
                             "новее, кроме Essentials) — добавить можно только с перезапуском ВМ")
        else:
            p.params["vcpus"] = v
            p.expect["vcpus"] = v
            if v < cpu["vcpus"]:
                p.notes.append(f"vCPU {cpu['vcpus']} → {v}: ВМ отключит лишние процессоры сама; если откажется "
                               "(процессор занят), изменение отменится")
            if fam == "windows" and win_ok is None:
                p.notes.append(f"vCPU: {edition} — если это Windows 10/11, новые процессоры появятся в гостевой ОС "
                               "только после её перезапуска")
            if fam == "linux":
                p.notes.append("vCPU: Linux включает новые процессоры по правилу udev (docs/STAGE10.md §3.4)")

    m = change.get("memory")
    mem_after = mem_now
    if m is not None and int(m) != mem_now:
        m = int(m)
        static = static_memory(conf)
        limit = int(parse_memory(conf.get("memory"))["max"] or MAX_MEM)
        if "memory" not in feats or str(conf.get("numa") or "0") != "1":
            p.refused.append("память: горячее подключение памяти у ВМ выключено (нужны Hotplug: Memory и NUMA) — "
                             f"{PREPARE_HINT}")
        elif (why := _pending_clash("memory", pending, ("numa", "hugepages", "sockets"))) is not None:
            p.refused.append(why)
        elif m < static:
            p.refused.append(f"память: меньше {static} МиБ нельзя — столько у ВМ с горячей памятью постоянно")
        elif m > limit:
            p.refused.append(f"память: больше {limit} МиБ нельзя (предел ВМ)")
        elif m < mem_now and fam == "windows":
            p.refused.append("память: Windows не отдаёт память на лету — снизьте «Минимум (balloon)»: ВМ вернёт "
                             "память сразу, или уменьшите память с перезапуском ВМ")
        elif m > mem_now and fam == "windows" and win_ok is False:
            p.refused.append(f"память: {edition} не подключает память на лету (это умеют Windows Server 2012 и "
                             "новее, кроме Essentials) — добавить можно только с перезапуском ВМ")
        else:
            target = memory_result(conf, mem_now, m)
            if target == mem_now:
                p.refused.append(f"память: {m} МиБ — внутри одного модуля; ближайшие размеры: "
                                 f"{_neighbours(conf, mem_now)} МиБ")
            else:
                mem_after = target
                p.params["memory"] = print_memory(conf, m)
                p.expect["memory"] = target
                if target != m:
                    p.notes.append(f"память будет {target} МиБ: она подключается модулями "
                                   f"({_neighbours(conf, mem_now)} МиБ рядом с текущим размером)")
                if m < mem_now:
                    p.notes.append("память: ВМ должна отпустить модули — Linux с горячей памятью в зоне movable "
                                   "(memhp_default_state=online_movable); если не отпустит, останется столько, "
                                   "сколько удалось отключить")
                if fam == "windows" and win_ok is None:
                    p.notes.append(f"память: {edition} — если это Windows 10/11, она увидит память только после "
                                   "перезапуска")

    b = change.get("balloon")
    if b is not None and int(b) != (balloon_now if balloon_now is not None else mem_now):
        b = int(b)
        if balloon_now == 0:
            p.refused.append("минимум памяти: у ВМ отключено устройство balloon — оно включается только с "
                             "перезапуском")
        elif b == 0:
            p.refused.append("минимум памяти: отключить balloon можно только с перезапуском")
        elif (why := _pending_clash("balloon", pending)) is not None:
            p.refused.append(why)
        elif b > mem_after:
            p.refused.append(f"минимум памяти: не больше памяти ВМ ({mem_after} МиБ)")
        elif b < 64:
            p.refused.append("минимум памяти: не меньше 64 МиБ")
        else:
            p.params["balloon"] = b
            p.expect["balloon"] = b
            p.notes.append("минимум памяти: ВМ отдаст память до него сразу (нужен драйвер VirtIO Balloon); "
                           "когда у узла есть свободная память, она возвращается ВМ до полного объёма")
    elif m is not None and balloon_now and balloon_now > mem_after:
        p.refused.append(f"память: минимум balloon ({balloon_now} МиБ) больше новой памяти — сначала уменьшите его")

    _limits(p, conf, change, pending, cpu["maxcpus"])
    if p.refused:
        p.params.clear()
    return p


def plan_lxc(conf: dict, pending: set[str], change: dict[str, Any], *, status: dict | None = None) -> Plan:
    """The live change of a running container: cgroup limits."""
    p = Plan()
    c = change.get("cores")
    if c is not None and int(c) != int(conf.get("cores") or 0):
        if int(c) < 1 or int(c) > 8192:
            p.refused.append("ядра: от 1")
        elif (why := _pending_clash("cores", pending)) is not None:
            p.refused.append(why)
        else:
            p.params["cores"] = p.expect["cores"] = int(c)
    m = change.get("memory")
    if m is not None and int(m) != int(conf.get("memory") or 512):
        used = int((status or {}).get("mem") or 0) // (1024 * 1024)
        need = int(used * 1.1) + 64
        if int(m) < 16:
            p.refused.append("память: от 16 МиБ")
        elif int(m) < need:
            p.refused.append(f"память: контейнер использует {used} МиБ — меньше {need} МиБ нельзя, иначе ядро "
                             "начнёт завершать его процессы")
        elif (why := _pending_clash("memory", pending)) is not None:
            p.refused.append(why)
        else:
            p.params["memory"] = p.expect["memory"] = int(m)
    s = change.get("swap")
    if s is not None and int(s) != int(conf.get("swap") or 0):
        if int(s) < 0:
            p.refused.append("swap: от 0")
        elif (why := _pending_clash("swap", pending)) is not None:
            p.refused.append(why)
        else:
            p.params["swap"] = p.expect["swap"] = int(s)
    _limits(p, conf, change, pending, int(change.get("cores") or conf.get("cores") or 0) or 8192)
    if p.refused:
        p.params.clear()
    return p


def _limits(p: Plan, conf: dict, change: dict[str, Any], pending: set[str], cpus: int) -> None:
    lim = change.get("cpulimit")
    if lim is not None and float(lim) != float(conf.get("cpulimit") or 0):
        lim = float(lim)
        if not 0 <= lim <= 128:
            p.refused.append("лимит CPU: от 0 (без ограничения) до 128")
        elif lim > cpus:
            p.refused.append(f"лимит CPU: больше числа процессоров ВМ ({cpus}) — он ничего не ограничит")
        elif (why := _pending_clash("cpulimit", pending)) is not None:
            p.refused.append(why)
        else:
            p.params["cpulimit"] = p.expect["cpulimit"] = round(lim, 2)
    units = change.get("cpuunits")
    if units is not None and int(units) != int(conf.get("cpuunits") or 100):
        if not 1 <= int(units) <= CPUUNITS_MAX:
            p.refused.append(f"вес CPU: от 1 до {CPUUNITS_MAX} (по умолчанию 100)")
        elif (why := _pending_clash("cpuunits", pending)) is not None:
            p.refused.append(why)
        else:
            p.params["cpuunits"] = p.expect["cpuunits"] = int(units)


def _neighbours(conf: dict, around: int) -> str:
    steps = memory_steps(conf)
    i = min(range(len(steps)), key=lambda k: abs(steps[k] - around))
    return ", ".join(str(s) for s in steps[max(0, i - 2):i + 3])


def readiness(kind: str, conf: dict, pending_rows: Any, status: dict | None) -> dict[str, Any]:
    """For the page: what of a guest can change live now, the limits, and what waits for a restart already."""
    running = (status or {}).get("status") == "running"
    pending = sorted(_pending_keys(pending_rows))
    if kind == "lxc":
        return {"kind": "lxc", "running": running, "pending": pending, "cores": int(conf.get("cores") or 0) or None,
                "memory": int(conf.get("memory") or 512), "swap": int(conf.get("swap") or 0),
                "cpulimit": float(conf.get("cpulimit") or 0), "cpuunits": int(conf.get("cpuunits") or 100),
                "used_mib": int((status or {}).get("mem") or 0) // (1024 * 1024)}
    feats = features(conf)
    cpu = cpu_of(conf)
    mem = memory_mib(conf, status)
    balloon = conf.get("balloon")
    return {"kind": "qemu", "running": running, "pending": pending, "os": os_family(conf),
            "cpu": "cpu" in feats, "memory_hotplug": "memory" in feats and str(conf.get("numa") or "0") == "1",
            "disk": "disk" in feats, "network": "network" in feats, **cpu, "memory": mem,
            "static": static_memory(conf), "steps": _neighbours(conf, mem),
            "balloon": int(balloon) if balloon not in (None, "") else None,
            "cpulimit": float(conf.get("cpulimit") or 0), "cpuunits": int(conf.get("cpuunits") or 100),
            "numa": str(conf.get("numa") or "0") == "1"}


# --- preparing a VM ---------------------------------------------------------------------------------------------------

def prepare(conf: dict, *, max_vcpus: int | None = None, memory: bool = True) -> Plan:
    """What a VM needs once for live vCPU and memory changes: CPU (and memory) hotplug, NUMA, ``vcpus`` fixed at
    today's count and a larger ``sockets × cores``. On a running VM it applies at the next power-on."""
    p = Plan()
    cpu = cpu_of(conf)
    feats = features(conf)
    want = feats | {"cpu"} | ({"memory"} if memory else set())
    if memory and memory_mib(conf) < STATIC_MEM:
        p.refused.append(f"память: для горячей памяти у ВМ должно быть не меньше {STATIC_MEM} МиБ — увеличьте её")
    top = int(max_vcpus or cpu["maxcpus"])
    if top < cpu["vcpus"]:
        p.refused.append(f"максимум vCPU: не меньше нынешних {cpu['vcpus']}")
    if top > 512:
        p.refused.append("максимум vCPU: не больше 512")
    if p.refused:
        return p
    if want != feats:
        p.params["hotplug"] = print_features(want)
    if memory and str(conf.get("numa") or "0") != "1":
        p.params["numa"] = 1
    if top > cpu["maxcpus"]:
        p.params["cores"] = math.ceil(top / cpu["sockets"])
    if conf.get("vcpus") in (None, "") and (top > cpu["maxcpus"] or "cpu" not in feats):
        p.params["vcpus"] = cpu["vcpus"]          # the guest keeps today's processors at the next start
    if os_family(conf) == "linux":
        p.notes.append("до следующего включения подготовьте Linux-ВМ (docs/STAGE10.md §3.4): правило udev для "
                       "процессоров и параметр ядра memhp_default_state=online_movable — без него Debian 12 и другие "
                       "ядра, не включающие память сами, увидят после включения только 1 ГиБ, и память нельзя "
                       "будет отдать обратно")
    if os_family(conf) == "windows":
        p.notes.append("Windows подключает процессоры и память на лету в выпусках Server 2012 и новее (кроме "
                       "Essentials) и никогда не отдаёт их обратно на лету")
    return p


# --- applying a change ------------------------------------------------------------------------------------------------

def _pending_keys(rows: Any) -> set[str]:
    return {str(r.get("key")) for r in rows or [] if isinstance(r, dict) and ("pending" in r or r.get("delete"))}


def explain(key: str, text: str) -> str:
    """A platform error in words of the operator."""
    low = text.lower()
    if key == "vcpus" and "unplug" in low:
        return "ВМ не отключила процессор (занят или ОС этого не умеет)"
    if key == "memory" and "unplug" in low:
        return ("ВМ не отпустила модуль памяти — в ней лежат неперемещаемые данные; держите горячую память в "
                "зоне movable (memhp_default_state=online_movable)")
    if "by other user" in low:      # qemu-server: «checksum mismatch (file change by other user?)», LXC: «… changed …»
        return "конфигурацию ВМ только что изменили в другом месте — откройте страницу заново и повторите"
    if "hotplug problem" in low or "skip" in low:
        return "не применяется на работающей ВМ"
    return text.strip().splitlines()[-1][:300] if text.strip() else "ошибка платформы"


async def apply(api: Any, node: str, kind: str, vmid: int | str, change: dict[str, Any], *,
                clock: Any = time.monotonic, sleep: Any = asyncio.sleep,
                guest_wait: float | None = None, dry: bool = False) -> dict[str, Any]:
    """Apply ``change`` to the running guest: refused (:class:`Refused`) before anything is sent when it cannot be
    live; a key the platform still left pending is reverted. Returns what changed, what failed and why, the notes,
    whether the guest kept running (same QEMU process, larger uptime) and what the guest agent reports. ``dry``
    (1.25.0): everything is read and checked, nothing sent — ``plan`` holds the parameters that would be."""
    base = f"/nodes/{node}/{kind}/{vmid}"
    st = await api.get(f"{base}/status/current")
    if (st or {}).get("status") != "running":
        raise Refused(["ВМ не запущена — горячее изменение не нужно: измените ресурсы в обычной форме"])
    conf = await api.get(f"{base}/config", current=1)
    pending = _pending_keys(await api.get(f"{base}/pending"))
    if kind == "qemu":
        osinfo = None
        if os_family(conf) == "windows" and (change.get("vcpus") is not None or change.get("memory") is not None):
            osinfo = await _agent(api, base, "get-osinfo")
        plan = plan_qemu(conf, pending, change, status=st, osinfo=osinfo)
    else:
        plan = plan_lxc(conf, pending, change, status=st)
    if plan.refused:
        raise Refused(plan.refused)
    if kind == "qemu" and "memory" in plan.expect:
        grow = int(plan.expect["memory"]) - int(_value(kind, "memory", conf, st) or 0)
        if grow > 0:
            await _node_room(api, node, grow)
    out: dict[str, Any] = {"changed": {}, "failed": {}, "notes": plan.notes, "kept_running": True}
    if not plan.params:
        out["notes"] = ["менять нечего: значения те же"]
        return out
    if dry:
        out["plan"] = dict(plan.params)
        return out
    pid0, up0 = st.get("pid"), int(st.get("uptime") or 0)
    error = ""
    params = dict(plan.params)
    if conf.get("digest"):
        # the configuration the plan was made from: a change from elsewhere since (another console, the platform's
        # tools, the API) makes the platform refuse rather than mix the two (code review of 1.10.0)
        params["digest"] = conf["digest"]
    try:
        await api.put(f"{base}/config", **params)
    except Exception as exc:  # noqa: BLE001 - a hotplug error of one key leaves the others applied: read them back
        error = str(exc)
    left = sorted(_pending_keys(await api.get(f"{base}/pending")) & set(plan.keys))
    if left:
        with contextlib.suppress(Exception):
            await api.put(f"{base}/config", revert=",".join(left))
    after = await api.get(f"{base}/config", current=1)
    st2 = await api.get(f"{base}/status/current")
    for key in plan.keys:
        old, new = _value(kind, key, conf, st), _value(kind, key, after, st2)
        if key in left:
            out["failed"][key] = explain(key, _key_error(error, key)) if error else "не применяется на работающей ВМ"
            if old != new:
                out["changed"][key] = (old, new)          # memory: the modules unplugged before the guest refused
        elif old != new:
            out["changed"][key] = (old, new)
        elif error:
            out["failed"][key] = explain(key, _key_error(error, key))
    running = (st2 or {}).get("status") == "running"
    same_pid = pid0 is None or (st2 or {}).get("pid") == pid0
    out["kept_running"] = running and same_pid and int((st2 or {}).get("uptime") or 0) >= up0
    out["pid"], out["uptime"] = (st2 or {}).get("pid"), int((st2 or {}).get("uptime") or 0)
    guest_wait = GUEST_WAIT_S if guest_wait is None else guest_wait
    if kind == "qemu" and out["changed"] and guest_wait > 0:
        out["guest"] = await guest_view(api, base, after, want=out["changed"], clock=clock, sleep=sleep,
                                        wait=guest_wait)
    return out


NODE_RESERVE = 0.1       # of a node's memory kept free, as the update keeps it on a node VMs move to


async def _node_room(api: Any, node: str, grow_mib: int) -> None:
    """Memory hot-plugged into a VM is taken from its node at once: refused when the node has not that much free
    beyond its reserve (the audit of 1.18.0, OPS-18: neither the console nor the platform looked — the shortage came
    later as an out-of-memory of the node, and other VMs were struck)."""
    try:
        mem = ((await api.get(f"/nodes/{node}/status")) or {}).get("memory") or {}
    except Exception as exc:  # noqa: BLE001 - not known: not added
        raise Refused([f"память: свободная память узла {node} не прочитана ({exc}) — память не добавлена"]) from None
    total, free = int(mem.get("total") or 0), int(mem.get("free") or 0)
    room = free - int(total * NODE_RESERVE)
    if total and grow_mib * 2**20 > room:
        grow_gib, room_gib = grow_mib / 1024, max(room, 0) / 2**30
        raise Refused([f"память: на узле {node} свободно {room_gib:.1f} ГиБ с запасом 10 % — ещё {grow_gib:.1f} ГиБ "
                       "для ВМ там нет; перенесите ВМ на другой узел или освободите память узла"])


def _value(kind: str, key: str, conf: dict, status: dict | None) -> Any:
    if key == "memory":
        return memory_mib(conf, status) if kind == "qemu" else int(conf.get("memory") or 512)
    if key == "vcpus":
        return cpu_of(conf)["vcpus"]
    if key == "cpuunits":
        return int(conf.get("cpuunits") or 100)
    if key == "cpulimit":
        return float(conf.get("cpulimit") or 0)
    v = conf.get(key)
    return int(v) if isinstance(v, str) and v.isdigit() else v


def _key_error(error: str, key: str) -> str:
    """The part of «400 Parameter verification failed. vcpus: hotplug problem - …» about ``key``."""
    m = re.search(rf"\b{re.escape(key)}:\s*(.+?)(?=\s+\w+:\s|$)", error)
    return m.group(1) if m else error


async def _agent(api: Any, base: str, command: str) -> dict | None:
    try:
        res = await api.get(f"{base}/agent/{command}")
    except Exception:  # noqa: BLE001 - no agent, or it does not answer: the edition stays unknown
        return None
    return (res or {}).get("result") if isinstance(res, dict) else None


async def guest_view(api: Any, base: str, conf: dict, *, want: dict[str, Any], clock: Any = time.monotonic,
                     sleep: Any = asyncio.sleep, wait: float = GUEST_WAIT_S) -> dict[str, Any]:
    """What the guest itself sees after the change (guest agent: processors online; memory as the guest counts it),
    asked until it matches or ``wait`` passes."""
    target_cpus = cpu_of(conf)["vcpus"] if "vcpus" in want else None
    target_mem = memory_mib(conf) if "memory" in want else None
    t0 = clock()
    view: dict[str, Any] = {}
    while True:
        view = {}
        if target_cpus is not None:
            cpus = await _agent(api, base, "get-vcpus")
            if isinstance(cpus, list):
                view["vcpus_online"] = sum(1 for c in cpus if c.get("online"))
        if target_mem is not None:
            blocks = await _agent(api, base, "get-memory-blocks")
            info = await _agent(api, base, "get-memory-block-info")
            if isinstance(blocks, list) and isinstance(info, dict) and info.get("size"):
                online = sum(1 for b in blocks if b.get("online"))
                view["memory_mib"] = online * int(info["size"]) // (1024 * 1024)
            else:
                with contextlib.suppress(Exception):
                    st = await api.get(f"{base}/status/current")
                    total = ((st or {}).get("ballooninfo") or {}).get("total_mem")
                    if total:
                        view["memory_mib"] = int(total) // (1024 * 1024)
        ok_cpu = target_cpus is None or view.get("vcpus_online") == target_cpus
        ok_mem = target_mem is None or abs(int(view.get("memory_mib") or 0) - target_mem) <= max(64, target_mem // 20)
        if (ok_cpu and ok_mem) or clock() - t0 >= wait or not view:
            break
        await sleep(2)
    view["agent"] = bool(view)
    view["matches"] = bool(view) and ok_cpu and ok_mem
    if target_cpus is not None:
        view["vcpus_expected"] = target_cpus
    if target_mem is not None:
        view["memory_expected"] = target_mem
    return view


def summary(res: dict[str, Any]) -> str:
    """One line for the console and the journal."""
    def show(v: Any) -> Any:
        return int(v) if isinstance(v, float) and v.is_integer() else v
    parts = [f"{LABELS.get(k, k)} {show(a)} → {show(b)}" for k, (a, b) in res.get("changed", {}).items()]
    parts += [f"{LABELS.get(k, k)}: не применено — {why}" for k, why in res.get("failed", {}).items()]
    text = "; ".join(parts) or "без изменений"
    if res.get("changed") or res.get("failed"):
        text += "; без перезапуска" if res.get("kept_running") else "; ВНИМАНИЕ: процесс ВМ сменился"
    g = res.get("guest") or {}
    if g.get("agent"):
        seen = []
        if "vcpus_online" in g:
            seen.append(f"{g['vcpus_online']} vCPU")
        if "memory_mib" in g:
            seen.append(f"{g['memory_mib']} МиБ")
        text += f"; ВМ видит {', '.join(seen)}" + ("" if g.get("matches") else " (ещё не всё)")
    return text
