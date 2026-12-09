# SPDX-License-Identifier: BUSL-1.1
"""A guest's devices (1.25.0): disks — added, grown, moved, detached; a detached disk (``unusedN``) attached back or
destroyed —, the CD/DVD drive of a VM and the network adapters.

What the console's «Оборудование» did: its words, its checks, its journal (``guest.disk.*``, ``guest.cdrom``,
``guest.net.*``).

* Each change is sent under the digest of the configuration it was planned from: the caller's (``If-Match``), else the
  one read here. The CD/DVD reads nothing: only the caller's digest goes with it.
* A disk or an adapter of a running VM changes only when it plugs live; what the platform leaves pending (until a
  restart) is reverted and the change refused — nothing waits for a restart, the guest is never restarted.
* A disk added or grown keeps to the quota of the guest's pool (a detached disk is counted while it is on its storage:
  attaching it back or destroying it changes nothing of the quota).
* An adapter: the bridge or VNet is the node's; a caller who has the privilege by the guest's pool (or the guest, its
  folder, its tag) and not at its node, its site or its cluster keeps to the pool's networks (the security policy;
  without them any but the nodes' management network, and no trunk)."""
from __future__ import annotations

import re
from typing import Any

from .. import hotplug, topology
from ..inventory import pools as P
from ..pve import PveApiError
from ..security import netpolicy, rbac
from .config import _digest, _read, number
from .core import Caller, Env, Guest, Outcome, Run, conflict, invalid, locate, require
from .lifecycle import STORAGE_RE, checked

QEMU_DISK_RE = re.compile(r"^(scsi|virtio|sata|ide)(\d{1,2})$")
LXC_DISK_RE = re.compile(r"^(rootfs|mp\d{1,3})$")
DRIVE_RE = re.compile(r"^(ide|sata)\d$")
NET_RE = re.compile(r"^net(\d{1,2})$")
BRIDGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,15}$")
MP_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")
MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
TRUNK_RE = re.compile(r"^[0-9]{1,4}(-[0-9]{1,4})?(;[0-9]{1,4}(-[0-9]{1,4})?)*$")
CIDR4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$")
IP4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
VOLID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,99}:[A-Za-z0-9_./+-]{1,250}$")
DISK_RE = re.compile(r"(?:^|[:/])(?:vm|base|subvol|basevol)-(\d+)-(?:disk|cloudinit|state|tpmstate)")
QEMU_BUSES = {"scsi": 31, "virtio": 16, "sata": 6, "ide": 4}
MODELS = ("virtio", "e1000", "e1000e", "vmxnet3")         # what an adapter is made or changed to
KNOWN_MODELS = (*MODELS, "rtl8139")                        # what one may already be
SIZE_MAX = 65536                                           # GiB
# an adapter's own fields (the API's names) and the platform's
NIC_FIELDS = {"qemu": ("model", "mac", "bridge", "vlan", "firewall", "mtu", "rate", "queues", "trunks", "link_down"),
              "lxc": ("mac", "bridge", "ip", "gw", "vlan", "firewall", "mtu", "rate", "trunks", "link_down")}


def disk_owner(volid: str) -> int | None:
    """The guest a disk volume belongs to (``ceph-vm:vm-101-disk-0``, ``local:101/vm-101-disk-0.qcow2``, a linked
    clone ``…/base-100-disk-0.raw/101/vm-101-disk-0.qcow2`` → 101); None for ISO images, templates, backups."""
    volname = volid.split(":", 1)[-1]
    if volname.split("/", 1)[0] in ("iso", "vztmpl", "backup", "snippets", "import", "dump"):
        return None
    found = DISK_RE.findall(volname)
    return int(found[-1]) if found else None


def free_key(conf: dict, prefix: str, limit: int) -> str | None:
    for i in range(limit):
        if f"{prefix}{i}" not in conf:
            return f"{prefix}{i}"
    return None


def parse_kv(value: Any) -> dict[str, str]:
    """``virtio=AA:BB,bridge=vmbr0,tag=10`` → dict (the first bare item under ``_``)."""
    out: dict[str, str] = {}
    for i, part in enumerate(str(value or "").split(",")):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
        elif i == 0:
            out["_"] = part.strip()
    return out


async def media(api: Any, node: str, volid: Any, kinds: tuple[str, ...], what: str) -> str:
    """A volume the caller names as a medium (an ISO image, an image to import, a container template): only one its
    storage lists under that content. The format of a volid says nothing about whose volume it is, and the service
    token may read every volume of the cluster: without this a user of one pool mounted or imported the disk of any
    other guest."""
    vol = checked(VOLID_RE, volid, what)
    if disk_owner(vol) is not None:
        raise invalid(f"{what}: {vol} — диск гостя, а не образ")
    sid = vol.split(":", 1)[0]
    for ct in kinds:
        try:
            items = await api.get(f"/nodes/{node}/storage/{sid}/content", content=ct)
        except PveApiError:
            continue
        if any(i.get("volid") == vol and str(i.get("content") or ct) == ct for i in items or []):
            return vol
    raise invalid(f"{what}: на хранилище {sid} нет такого образа (ожидается содержимое: {', '.join(kinds)})")


async def network_policy(env: Env, caller: Caller, api: Any, cluster: str, node: str, pool: str | None, priv: str,
                         bridge: str, vlan: int | None, trunks: str) -> None:
    """INF-06: the bridge or VNet exists on the node; a caller who has ``priv`` by a pool (the guest, its folder, its
    tag) only — not at the node, its site or the cluster — takes a network of the pool's list in the security policy;
    without one, any but the nodes' management network, and no trunk (``ozek.security.netpolicy``)."""
    interfaces = await _read(api, f"/nodes/{node}/network") or []
    try:
        vnets = await api.get("/cluster/sdn/vnets") or []
    except PveApiError:
        vnets = []                     # no SDN on the cluster
    names = {i.get("iface") for i in interfaces if i.get("type") in netpolicy.BRIDGE_TYPES} | \
        {v.get("vnet") for v in vnets}
    if bridge not in names:
        raise invalid(f"моста или VNet «{bridge}» нет на узле {node}")
    cfg = env.model()
    site = (topology.node_map(cfg).get(node) or {}).get("site")
    if caller.grants.allowed(priv, rbac.scopes_of(cluster, site, None, node=node)):
        return                         # a user of the node, its site or the cluster: any network of the node
    ranges = netpolicy.trunk_ranges(trunks)
    net = f"{bridge}, VLAN {vlan}" if vlan else bridge
    entries = netpolicy.pool_entry(env.app["security"].config(), cluster, pool)
    if entries is not None:
        if ranges and not netpolicy.permits(entries, bridge, vlan, ranges):
            raise conflict(f"транк VLAN на {bridge} не входит в сети пула {pool}: их задаёт политика безопасности "
                           "(«Безопасность → Сети пулов»)")
        if not netpolicy.permits(entries, bridge, vlan, ranges):
            raise conflict(f"сеть {net} не входит в сети пула {pool}: их задаёт политика безопасности "
                           "(«Безопасность → Сети пулов»)")
        return
    mgmt = netpolicy.management(interfaces, ((cfg.get("network") or {}).get("management") or {}).get("cidr"))
    if (bridge, vlan) in mgmt:
        raise conflict(f"{net} — сеть управления узлов: гостей пула к ней не подключают (сети пула задаёт политика "
                       "безопасности)")
    if ranges:
        raise conflict("транк VLAN — у администратора узла или кластера; для пула — по его сетям в политике "
                       "безопасности")


# --- what each change shares ------------------------------------------------------------------------------------------

async def _running(api: Any, g: Guest) -> bool:
    st = await _read(api, f"{g.base}/status/current")
    return isinstance(st, dict) and st.get("status") == "running"


def live_ok(current: dict, feature: str, *, bus: str | None = None) -> None:
    """A disk or an adapter of a running VM: only when it plugs live (nothing waits for a restart)."""
    if bus in ("ide", "sata"):
        raise conflict(f"{bus.upper()} не подключается и не отключается на работающей ВМ — выберите SCSI или VirtIO, "
                       "или сделайте это на выключенной ВМ")
    if feature not in hotplug.features(current):
        what = {"disk": "дисков (Hotplug: Disk)", "network": "сетевых адаптеров (Hotplug: Network)"}[feature]
        raise conflict(f"у ВМ выключено горячее подключение {what} — на работающей ВМ изменение не применится сразу; "
                       "включите его или сделайте это на выключенной ВМ")


async def left_pending(run: Run, api: Any, g: Guest, keys: list[str], why: str) -> None:
    """After a change of a running VM: what the platform left pending (until a restart) is reverted and refused."""
    if run.dry:
        return
    rows = await _read(api, f"{g.base}/pending")
    left = sorted(hotplug._pending_keys(rows) & set(keys))
    if left:
        await run.call(g.cluster, "guest.pending.revert", g.obj, "PUT", f"{g.base}/config", revert=",".join(left))
        raise conflict(f"{why}: {', '.join(left)} — изменение отменено, ничего не ждёт перезапуска")


async def _guest(env: Env, caller: Caller, cluster: str, vmid, kind: str, action: str) -> tuple[Any, Guest]:
    priv = rbac.GUEST_OPS[action]
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    return api, g


def _bus(raw: Any) -> str:
    bus = str(raw or "scsi")
    if bus not in QEMU_BUSES:
        raise invalid("недопустимая шина")
    return bus


def _upid(res: Any) -> str | None:
    return res if isinstance(res, str) and res.startswith("UPID:") else None


# --- disks ------------------------------------------------------------------------------------------------------------

async def disk_add(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, storage, size_gib,
                   bus: str | None = "scsi", mountpoint: str | None = None, if_match: str | None = None) -> Outcome:
    """A new disk (a VM: on a free slot of the bus; a container: a mount point) of ``size_gib`` GiB on ``storage``."""
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.disk")
    storage = checked(STORAGE_RE, storage, "хранилище")
    size = number({"size_gib": size_gib}, "size_gib", 1, SIZE_MAX)
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        running = g.kind == "qemu" and await _running(api, g)
        if g.kind == "qemu":
            bus = _bus(bus)
            if running:
                live_ok(await _read(api, f"{g.base}/config", current=1) or {}, "disk", bus=bus)
            key = free_key(conf, bus, QEMU_BUSES[bus])
            if key is None:
                raise conflict(f"на шине {bus} нет свободных разъёмов")
            value = f"{storage}:{size}" + (",discard=on,iothread=1" if bus in ("scsi", "virtio") else "")
        else:
            key = free_key(conf, "mp", 256)
            if key is None:
                raise conflict("нет свободной точки монтирования")
            path = checked(MP_PATH_RE, mountpoint, "точка монтирования")
            value = f"{storage}:{size},mp={path}"
        digest = _digest(conf, if_match)
        async with env.quota_lock(cluster):
            await run.quota(cluster, g.pool, {"disk_gib": size}, g.obj)
            res = await run.call(cluster, "guest.disk.add", g.obj, "PUT", f"{g.base}/config", **{key: value},
                                 **digest)
        run.forget(cluster, g.vmid)
        if running:
            await left_pending(run, api, g, [key], "диск не подключился на лету")
    message = f"Диск {key} добавлен ({size} ГиБ) на лету, без перезапуска" if running else \
        f"Диск {key} добавлен ({size} ГиБ)"
    return Outcome(message=message, obj=g.obj, upid=_upid(res), node=g.node, scopes=g.scopes, data={"disk": key})


def _disk(g: Guest, conf: dict, disk: Any) -> str:
    disk = str(disk or "")
    if not (QEMU_DISK_RE if g.kind == "qemu" else LXC_DISK_RE).fullmatch(disk) or disk not in conf:
        raise invalid("нет такого диска")
    return disk


async def disk_resize(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, disk, grow_gib,
                      if_match: str | None = None) -> Outcome:
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.disk")
    grow = number({"grow_gib": grow_gib}, "grow_gib", 1, SIZE_MAX)
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        disk = _disk(g, conf, disk)
        digest = _digest(conf, if_match)
        async with env.quota_lock(cluster):
            await run.quota(cluster, g.pool, {"disk_gib": grow}, g.obj)
            res = await run.call(cluster, "guest.disk.resize", g.obj, "PUT", f"{g.base}/resize", disk=disk,
                                 size=f"+{grow}G", **digest)
        run.forget(cluster, g.vmid)
    return Outcome(message=f"Диск {disk} увеличен на {grow} ГиБ", obj=g.obj, upid=_upid(res), node=g.node,
                   scopes=g.scopes)


async def disk_move(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, disk, storage,
                    if_match: str | None = None) -> Outcome:
    """A disk moved to another storage (the old copy deleted once the move is done)."""
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.disk")
    storage = checked(STORAGE_RE, storage, "хранилище")
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        disk = _disk(g, conf, disk)
        digest = _digest(conf, if_match)
        if g.kind == "qemu":
            res = await run.call(cluster, "guest.disk.move", g.obj, "POST", f"{g.base}/move_disk", disk=disk,
                                 storage=storage, delete=1, **digest)
        else:
            res = await run.call(cluster, "guest.disk.move", g.obj, "POST", f"{g.base}/move_volume", volume=disk,
                                 storage=storage, delete=1, **digest)
    return Outcome(message=f"Перенос диска {disk} на {storage}", obj=g.obj, upid=_upid(res), node=g.node,
                   scopes=g.scopes)


async def disk_detach(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, disk,
                      if_match: str | None = None) -> Outcome:
    """A VM's disk detached: it stays on its storage as ``unusedN`` (and in the quota of its pool)."""
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.disk")
    if g.kind != "qemu":
        raise invalid("отключить можно только диск ВМ")
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        disk = _disk(g, conf, disk)
        if "media=cdrom" in str(conf.get(disk)):
            raise invalid("отключить можно только диск ВМ")
        running = await _running(api, g)
        if running:
            live_ok(await _read(api, f"{g.base}/config", current=1) or {}, "disk", bus=re.sub(r"\d+$", "", disk))
        res = await run.call(cluster, "guest.disk.detach", g.obj, "PUT", f"{g.base}/config", delete=disk,
                             **_digest(conf, if_match))
        if running:
            await left_pending(run, api, g, [disk],
                               "ВМ не отпустила диск (смонтирован или используется) — диск остался подключённым")
    return Outcome(message=f"Диск {disk} отключён (остаётся как unused)", obj=g.obj, upid=_upid(res), node=g.node,
                   scopes=g.scopes)


def _unused(conf: dict, key: Any) -> tuple[str, str]:
    key = str(key or "")
    if not P.UNUSED_RE.fullmatch(key) or key not in conf:
        raise invalid("нет такого отключённого диска")
    return key, str(conf[key]).split(",")[0].strip()


async def disk_attach(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, unused, bus="scsi",
                      if_match: str | None = None) -> Outcome:
    """A detached disk of a VM attached back on a free slot of the bus (a container: a mount point needs a path —
    in EVI). Its size is in the pool's usage already: the quota does not change."""
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.disk")
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        _key, vol = _unused(conf, unused)
        if g.kind != "qemu":
            raise invalid("подключить отключённый диск можно у ВМ (у контейнера — точкой монтирования в EVI)")
        bus = _bus(bus)
        running = await _running(api, g)
        if running:
            live_ok(await _read(api, f"{g.base}/config", current=1) or {}, "disk", bus=bus)
        slot = free_key(conf, bus, QEMU_BUSES[bus])
        if slot is None:
            raise conflict(f"на шине {bus} нет свободных разъёмов")
        value = vol + (",discard=on,iothread=1" if bus in ("scsi", "virtio") else "")
        res = await run.call(cluster, "guest.disk.attach", g.obj, "PUT", f"{g.base}/config", **{slot: value},
                             **_digest(conf, if_match))
        run.forget(cluster, g.vmid)
        if running:
            await left_pending(run, api, g, [slot], "диск не подключился на лету")
    message = f"Диск {vol} подключён как {slot} на лету, без перезапуска" if running else \
        f"Диск {vol} подключён как {slot}"
    return Outcome(message=message, obj=g.obj, upid=_upid(res), node=g.node, scopes=g.scopes, data={"disk": slot})


async def disk_destroy(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, unused, confirm,
                       if_match: str | None = None) -> Outcome:
    """A detached disk deleted off its storage for good — ``confirm`` is its key (``unusedN``)."""
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.disk")
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        key, vol = _unused(conf, unused)
        if str(confirm or "").strip() != key:
            raise invalid(f"диск удаляется с хранилища навсегда: подтвердите вводом «{key}»")
        res = await run.call(cluster, "guest.disk.drop", g.obj, "PUT", f"{g.base}/config", delete=key,
                             **_digest(conf, if_match))
        run.forget(cluster, g.vmid)
    return Outcome(message=f"Диск {key} ({vol}) удалён с хранилища", obj=g.obj, upid=_upid(res), node=g.node,
                   scopes=g.scopes)


# --- the CD/DVD drive -------------------------------------------------------------------------------------------------

async def cdrom(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, drive, iso: str | None,
                if_match: str | None = None) -> Outcome:
    """An ISO image into a VM's drive (``iso`` None or empty — the drive emptied). Nothing is read: the platform checks
    the caller's digest (``If-Match``) itself."""
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.cdrom")
    if g.kind != "qemu":
        raise invalid("только для ВМ")
    drive = str(drive or "")
    if not DRIVE_RE.fullmatch(drive):
        raise invalid("недопустимый привод")
    iso = str(iso or "").strip()
    value = "none,media=cdrom" if not iso else f"{await media(api, g.node, iso, ('iso',), 'образ ISO')},media=cdrom"
    digest = {"digest": if_match} if if_match and if_match != "*" else {}
    res = await run.call(cluster, "guest.cdrom", g.obj, "PUT", f"{g.base}/config", **{drive: value}, **digest)
    return Outcome(message="Образ привода изменён" if iso else "Образ извлечён", obj=g.obj, upid=_upid(res),
                   node=g.node, scopes=g.scopes)


# --- network adapters -------------------------------------------------------------------------------------------------

def _mac(raw: Any) -> str | None:
    """A unicast MAC address (None — the platform's or the one the adapter has)."""
    mac = str(raw or "").strip()
    if not mac:
        return None
    if not MAC_RE.fullmatch(mac) or int(mac[:2], 16) & 1:
        raise invalid("MAC-адрес: шесть пар шестнадцатеричных цифр через «:», одноадресный (первый байт чётный)")
    return mac.upper()


def _trunks(raw: Any) -> str:
    trunks = ";".join(x for x in re.split(r"[;,\s]+", str(raw or "").strip()) if x)
    if trunks and (not TRUNK_RE.fullmatch(trunks) or any(not 1 <= int(n) <= 4094 for n in re.split(r"[;-]", trunks))):
        raise invalid("транк VLAN: номера 1–4094 и диапазоны через «;», например 10;20;100-110")
    return trunks


def _now(kind: str, raw: Any) -> dict[str, Any]:
    """An adapter as the platform keeps it, in the API's fields (``_ip6``, ``_gw6`` — a container's IPv6, kept)."""
    kv = parse_kv(raw)
    out: dict[str, Any] = {"bridge": kv.get("bridge") or "",
                           "vlan": int(kv["tag"]) if str(kv.get("tag") or "").isdigit() else None,
                           "firewall": kv.get("firewall") == "1", "link_down": kv.get("link_down") == "1",
                           "mtu": int(kv["mtu"]) if str(kv.get("mtu") or "").isdigit() else None,
                           "rate": float(kv["rate"]) if re.fullmatch(r"\d+(\.\d+)?", str(kv.get("rate") or ""))
                           else None, "trunks": kv.get("trunks") or ""}
    if kind == "qemu":
        model = next((m for m in KNOWN_MODELS if m in kv), None) or (kv.get("_") if kv.get("_") in KNOWN_MODELS
                                                                      else None)
        out.update(model=model, mac=kv.get(model) if model else None,
                   queues=int(kv["queues"]) if str(kv.get("queues") or "").isdigit() else None)
    else:
        out.update(name=kv.get("name"), mac=kv.get("hwaddr"), ip=kv.get("ip"), gw=kv.get("gw"),
                   _ip6=kv.get("ip6"), _gw6=kv.get("gw6"))
    return out


def _render(kind: str, key: str, nic: dict[str, Any]) -> tuple[str, int | None, str]:
    """(the adapter's value for the platform, its VLAN, its trunk) — every field checked, in the console's words."""
    bridge = checked(BRIDGE_RE, nic.get("bridge"), "мост или VNet")
    mac = _mac(nic.get("mac"))
    parts: list[str] = []
    if kind == "qemu":
        model = str(nic.get("model") or "virtio")
        if model not in KNOWN_MODELS:
            raise invalid("недопустимая модель")
        parts += [f"{model}={mac}" if mac else model, f"bridge={bridge}"]
    else:
        model = "veth"
        parts += [f"name={nic.get('name') or 'eth' + NET_RE.fullmatch(key)[1]}", f"bridge={bridge}"]
        if mac:
            parts.append(f"hwaddr={mac}")
        ip = str(nic.get("ip") or "dhcp").strip() or "dhcp"
        if ip != "dhcp":
            checked(CIDR4_RE, ip, "IP-адрес/префикс")
        parts.append(f"ip={ip}")
        gw = str(nic.get("gw") or "").strip()
        if gw:
            parts.append(f"gw={checked(IP4_RE, gw, 'шлюз')}")
        for six in ("ip6", "gw6"):                  # a container's IPv6: kept as the platform has it
            if nic.get(f"_{six}"):
                parts.append(f"{six}={nic[f'_{six}']}")
    vlan = None
    if nic.get("vlan") is not None:
        vlan = number(nic, "vlan", 1, 4094)
        parts.append(f"tag={vlan}")
    if nic.get("firewall"):
        parts.append("firewall=1")
    if nic.get("mtu") is not None:
        if kind == "qemu" and model != "virtio":
            raise invalid("MTU задаётся только адаптеру virtio")
        mtu = number(nic, "mtu", 1, 65520)
        if mtu != 1 and mtu < 576:
            raise invalid("MTU: 576–65520 (1 — как у моста)")
        parts.append(f"mtu={mtu}")
    if nic.get("rate") is not None:
        rate = nic["rate"]
        if isinstance(rate, bool) or not isinstance(rate, (int, float)):
            raise invalid("ограничение скорости — число, МБ/с")
        if not 0 < rate <= 100000:
            raise invalid("ограничение скорости: больше 0 и не больше 100000 МБ/с")
        parts.append(f"rate={float(rate):g}")
    if kind == "qemu" and nic.get("queues") is not None:
        if model != "virtio":
            raise invalid("очереди (multiqueue) — только у адаптера virtio")
        parts.append(f"queues={number(nic, 'queues', 1, 64)}")
    trunks = _trunks(nic.get("trunks"))
    if trunks:
        parts.append(f"trunks={trunks}")
    if nic.get("link_down"):
        parts.append("link_down=1")
    return ",".join(parts), vlan, trunks


async def _nic_change(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, key: str | None,
                      spec: dict, if_match: str | None) -> Outcome:
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.network")
    spec = {k: v for k, v in spec.items() if k in NIC_FIELDS[g.kind]}
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        running = g.kind == "qemu" and await _running(api, g)
        if running:
            live_ok(await _read(api, f"{g.base}/config", current=1) or {}, "network")
        if key is None:                                          # a new adapter: the first free key
            key = free_key(conf, "net", 32)
            if key is None:
                raise conflict("нет свободного адаптера")
            old: dict[str, Any] = {}
            nic = {"model": "virtio", **spec} if g.kind == "qemu" else {"ip": "dhcp", **spec}
        else:
            if not NET_RE.fullmatch(str(key)) or key not in conf:
                raise invalid("нет такого адаптера")
            old = _now(g.kind, conf[key])
            nic = {**old, **{k: v for k, v in spec.items() if not (k == "mac" and v is None)}}
            if g.kind == "lxc" and nic.get("ip") is None:
                nic["ip"] = "dhcp"
        value, vlan, trunks = _render(g.kind, key, nic)
        same = bool(old) and old.get("bridge") == nic.get("bridge") and old.get("vlan") == vlan and \
            (old.get("trunks") or "") == trunks
        if not same:      # the network as it was set (by an administrator) stays a pool user's to keep
            await network_policy(env, caller, api, cluster, g.node, g.pool, rbac.GUEST_OPS["config.network"],
                                 str(nic.get("bridge")), vlan, trunks)
        res = await run.call(cluster, f"guest.net.{'update' if old else 'add'}", g.obj, "PUT", f"{g.base}/config",
                             **{key: value}, **_digest(conf, if_match))
        if running:
            await left_pending(run, api, g, [key], "адаптер не применился на лету")
    return Outcome(message=f"Сетевой адаптер {key} сохранён", obj=g.obj, upid=_upid(res), node=g.node,
                   scopes=g.scopes, data={"key": key})


async def nic_add(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, spec: dict,
                  if_match: str | None = None) -> Outcome:
    """A new adapter (the first free ``netN``): ``spec`` — ``bridge`` and, as the caller wants them, ``model`` (a VM;
    virtio), ``mac``, ``vlan``, ``firewall``, ``mtu``, ``rate``, ``queues`` (a VM), ``trunks``, ``link_down``; a
    container's ``ip`` (dhcp) and ``gw``."""
    return await _nic_change(env, caller, run, cluster, vmid, kind=kind, key=None, spec=spec, if_match=if_match)


async def nic_update(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, key: str, spec: dict,
                     if_match: str | None = None) -> Outcome:
    """An adapter changed: the fields of ``spec`` — a field given as None is cleared (a MAC address and a container's
    IP: kept, DHCP); the others stay as they are."""
    return await _nic_change(env, caller, run, cluster, vmid, kind=kind, key=str(key), spec=spec, if_match=if_match)


async def nic_delete(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, key: str,
                     if_match: str | None = None) -> Outcome:
    api, g = await _guest(env, caller, cluster, vmid, kind, "config.network")
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        running = g.kind == "qemu" and await _running(api, g)
        if running:
            live_ok(await _read(api, f"{g.base}/config", current=1) or {}, "network")
        key = str(key or "")
        if not NET_RE.fullmatch(key) or key not in conf:
            raise invalid("нет такого адаптера")
        res = await run.call(cluster, "guest.net.delete", g.obj, "PUT", f"{g.base}/config", delete=key,
                             **_digest(conf, if_match))
        if running:
            await left_pending(run, api, g, [key], "ВМ не отпустила адаптер")
    return Outcome(message=f"Адаптер {key} удалён", obj=g.obj, upid=_upid(res), node=g.node, scopes=g.scopes)
