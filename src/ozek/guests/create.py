# SPDX-License-Identifier: BUSL-1.1
"""A new guest (1.25.0): a VM from an ISO image or an imported disk image (cloud-init), a container from a template.

What the console's «Создать ВМ/контейнер» did: its words, its checks (the node of the cluster, the name free in the
cluster, the media its storage lists, the networks of a pool's team, a privileged container only by an administrator of
the whole site, the quota of the pool), its journal (``guest.create``: the password as ``***``).

* The node is the caller's, or DRS's (``placement="drs"``: the DRS licence; nodes where the caller may create and the
  storage is active; the node it chose is checked as the caller's).
* An adapter in an IPAM segment of the fabric takes the segment's next free address — cloud-init of an imported image,
  a container without its own address; the fabric has no DHCP. A guest not created gives it back at once; a dry run
  hands out none (its plan says so).
* An ``Idempotency-Key`` marks the guest's notes: a repeat whose record the store lost finds the guest by its name and
  the mark — a replay naming it, nothing created twice."""
from __future__ import annotations

import asyncio
import re
import urllib.parse
from typing import Any

from .. import topology
from ..pve import PveApiError
from ..security import rbac
from .config import OSTYPE_RE, number
from .core import Caller, Env, Outcome, Run, forbidden, invalid, placement_scopes, require, unlicensed
from .devices import BRIDGE_RE, CIDR4_RE, IP4_RE, media, network_policy
from .lifecycle import (
    NAME_RE,
    NODE_RE,
    STORAGE_RE,
    checked,
    find_repeat,
    in_cluster,
    marked,
    name_free,
    next_vmid,
    pool_choice,
)

CPU_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
CIUSER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
VMID_RANGE = (100, 999_999_999)
MEM_MAX = 4 * 1024 * 1024                # MiB
PRIVILEGED = ("привилегированный контейнер создаёт только администратор всей площадки (право «vm.allocate» на «/»); "
              "создайте непривилегированный")


async def _image_gib(api: Any, node: str, vol: str) -> float:
    """The virtual size of a disk image to import, GiB (0 — unknown: its storage does not say)."""
    store = vol.split(":", 1)[0]
    try:
        info = await api.get(f"/nodes/{node}/storage/{store}/content/{urllib.parse.quote(vol, safe='')}") or {}
        return float(info.get("size") or 0) / 1024 ** 3
    except (PveApiError, TypeError, ValueError):
        return 0.0


async def drs_place(env: Env, caller: Caller, cluster: str, node: str, storage: str, source: str, cores: int,
                    memory: int, pool: str | None) -> str:
    """The node DRS places a new guest on: nodes where the caller may create and the storage is active; a source on a
    node-local storage (an ISO or a template of «local») keeps the chosen node. DRS not there or not answering — the
    caller's node."""
    from tulpar import ext
    drs_service = ext.module("ozek.drs.service")     # DRS: a closed module (docs/STAGE17.md §4)
    if drs_service is None:
        return node
    cfg = env.model()
    api = env.client(cluster)
    priv = rbac.GUEST_OPS["create"]
    nodes = [n for n in (topology.cluster(cfg, cluster) or {}).get("nodes") or []
             if caller.grants.allowed(priv, placement_scopes(env, cluster, n, pool))]
    src = source.split(":", 1)[0] if ":" in source else ""
    got = await asyncio.gather(*(api.get(f"/nodes/{n}/storage", enabled=1) for n in nodes), return_exceptions=True)
    cands = []
    for n, v in zip(nodes, got, strict=True):
        if isinstance(v, BaseException) or not isinstance(v, list):
            continue
        by = {x.get("storage"): x for x in v}
        st = by.get(storage) or {}
        if not st or not int(st.get("active", 1) or 0):
            continue
        if src and src != storage:
            ms = by.get(src) or {}
            if not ms or (not int(ms.get("shared") or 0) and n != node):
                continue
        elif src and not int(st.get("shared") or 0) and n != node:
            continue
        cands.append(n)
    if not cands:
        return node
    cli = env.metrics()

    def run(client: Any) -> tuple:
        return drs_service.placement(client, cli.sync if cli else None, cfg, cluster, cores=cores,
                                     mem_bytes=memory * 1024 * 1024, nodes=cands)
    try:
        chosen, _why = await asyncio.get_running_loop().run_in_executor(None, run, env.registry(cfg).client(cluster))
    except Exception:  # noqa: BLE001 - placement is a convenience: the chosen node stays
        return node
    return chosen or node


async def _common(env: Env, caller: Caller, *, cluster, node, placement, name, vmid, pool, storage, cores, memory,
                  bridge, vlan, source_media: str, kind: str) -> dict[str, Any]:
    """What a VM and a container share: where, who, the name, the number, the network — in the console's order."""
    checked(re.compile(r"^[a-z][a-z0-9-]{0,14}$"), cluster, "кластер")
    node = in_cluster(env, cluster, checked(NODE_RE, node, "узел"))
    pool = pool_choice(pool, None)
    priv = rbac.GUEST_OPS["create"]
    require(caller, priv, placement_scopes(env, cluster, node, pool))
    api = env.client(cluster)
    name = checked(NAME_RE, name, "имя")
    if caller.idem:
        again = await find_repeat(api, name, caller.idem)
        if again is not None:
            return {"again": again, "api": api, "name": name, "pool": pool}
    await name_free(api, name)
    if vmid is not None:       # none given: the next free one is taken with the creation (_send)
        vmid = number({"vmid": vmid}, "vmid", *VMID_RANGE)
    storage = checked(STORAGE_RE, storage, "хранилище")
    cores = number({"cores": cores}, "cores", 1, 512)
    memory = number({"memory": memory}, "memory", 64, MEM_MAX)
    bridge = checked(BRIDGE_RE, bridge, "мост или VNet")
    drs = None
    if placement == "drs":
        ok, why = env.licence("drs")
        if not ok:                 # 1.17.0 review: DRS placed the VMs of the free edition all the same
            raise unlicensed(why)
        chosen = await drs_place(env, caller, cluster, node, storage, source_media, cores, memory, pool)
        # the node DRS chose: a caller with the right on a site (not on the cluster) may not create a guest on a node
        # of another site of the cluster (1.13.2)
        require(caller, priv, placement_scopes(env, cluster, chosen, pool))
        if chosen != node:
            drs = chosen
        node = chosen
    elif placement not in (None, "node"):
        raise invalid("размещение: node (узел вызова) или drs")
    vlan = number({"vlan": vlan}, "vlan", 1, 4094) if vlan is not None else None
    await network_policy(env, caller, api, cluster, node, pool, priv, bridge, vlan, "")
    return {"again": None, "api": api, "name": name, "pool": pool, "node": node, "vmid": vmid, "storage": storage,
            "cores": cores, "memory": memory, "bridge": bridge, "vlan": vlan, "drs": drs}


def _replay(env: Env, cluster: str, c: dict, kind: str) -> Outcome:
    again, name = c["again"], c["name"]
    made = f"{cluster}/{again['vmid']}"
    return Outcome(message=f"ВМ {name} уже создана этим запросом" if kind == "qemu" else
                   f"Контейнер {name} уже создан этим запросом", obj=made,
                   data={"vmid": int(again["vmid"]), "node": str(again.get("node") or ""), "replayed": True},
                   scopes=(*placement_scopes(env, cluster, str(again.get("node") or ""), again.get("pool") or None),
                           f"/cluster/{cluster}/vm/{again['vmid']}"))


async def _address(env: Env, run: Run, cfg: dict, bridge: str) -> dict | None:
    """The next free address of an IPAM segment for a new guest's adapter (None — not a segment); a dry run hands out
    none: its plan says it is handed out at creation."""
    if run.dry:
        if env.ipam_segment(cfg, bridge):
            run.notes.append(f"адрес сегмента IPAM {bridge} выдаётся при создании: следующий свободный")
        return None
    return await env.ipam_address(cfg, bridge)


async def _send(env: Env, run: Run, cluster: str, c: dict, path: str, params: dict, need: dict,
                addr: dict | None) -> Any:
    try:
        async with env.quota_lock(cluster):
            if c["vmid"] is None:
                c["vmid"] = params["vmid"] = await next_vmid(c["api"])
            made = f"{cluster}/{c['vmid']}"
            await run.quota(cluster, c["pool"], need, made)
            res = await run.call(cluster, "guest.create", made, "POST", path, **params, pool=c["pool"])
            run.reserve(cluster, c["pool"], c["vmid"], need, res)
    except BaseException:
        if addr:        # no guest: the address is free for the next one at once
            env.ipam_forget(addr)
        raise
    return res


def _outcome(env: Env, cluster: str, c: dict, res: Any, addr: dict | None, run: Run) -> Outcome:
    name = c["name"]
    message = (f"Создание {name} (адрес {addr['ip']}, шлюз {addr['gw']} — следующий свободный сегмента IPAM "
               f"{addr['segment']})") if addr else f"Создание {name}"
    if c["drs"]:
        chosen = c["drs"]
        run.notes.append(f"DRS разместил ВМ на узле {chosen}")
    data: dict[str, Any] = {"vmid": c["vmid"], "node": c["node"]}
    if c["drs"]:
        data["placed_by"] = "drs"
    if addr:
        data["address"] = {"ip": addr["ip"], "gateway": addr["gw"], "segment": addr["segment"]}
    upid = res if isinstance(res, str) and res.startswith("UPID:") else None
    return Outcome(message=message, obj=f"{cluster}/{c['vmid']}", upid=upid, node=c["node"], data=data,
                   scopes=(*placement_scopes(env, cluster, c["node"], c["pool"]),
                           f"/cluster/{cluster}/vm/{c['vmid']}"))


async def vm(env: Env, caller: Caller, run: Run, *, cluster, node, placement: str | None = "node", name,
             vmid: int | None = None, pool: str | None = None, storage, disk_gib: int | None = 32, cores=2,
             memory=2048, cpu: str | None = "x86-64-v2-AES", ostype: str | None = "l26", bridge,
             vlan: int | None = None, source: str | None = "iso", media_volid: str | None = None,
             ciuser: str | None = None, ssh_keys: str | None = None, start: bool = False,
             description: str | None = None) -> Outcome:
    source = source or "iso"
    if source not in ("iso", "import"):
        raise invalid("источник: iso (установка с образа) или import (готовый образ диска)")
    c = await _common(env, caller, cluster=cluster, node=node, placement=placement, name=name, vmid=vmid, pool=pool,
                      storage=storage, cores=cores, memory=memory, bridge=bridge, vlan=vlan,
                      source_media=str(media_volid or ""), kind="qemu")
    if c["again"] is not None:
        return _replay(env, cluster, c, "qemu")
    api, node = c["api"], c["node"]
    cfg = env.model()
    disk = number({"disk_gib": 32 if disk_gib is None else disk_gib}, "disk_gib", 1, 65536)
    ostype = checked(OSTYPE_RE, ostype or "l26", "тип ОС")
    params: dict[str, Any] = {
        "vmid": c["vmid"], "name": c["name"], "cores": c["cores"], "sockets": 1, "memory": c["memory"],
        "cpu": checked(CPU_RE, cpu or "x86-64-v2-AES", "процессор"), "ostype": ostype,
        "scsihw": "virtio-scsi-single", "agent": "enabled=1",
        "net0": f"virtio,bridge={c['bridge']}" + (f",tag={c['vlan']}" if c["vlan"] else ""),
        "boot": "order=scsi0;ide2" if source != "import" else "order=scsi0", "start": 1 if start else None}
    notes = marked(description, caller.idem)
    if notes:
        params["description"] = notes
    addr = None
    vol = str(media_volid or "").strip()
    if source == "import":
        vol = await media(api, node, vol, ("import",), "образ диска для импорта")
        params["scsi0"] = f"{c['storage']}:0,import-from={vol},discard=on,iothread=1"
        params["ide2"] = f"{c['storage']}:cloudinit"
        if ciuser:
            params["ciuser"] = checked(CIUSER_RE, str(ciuser).strip(), "пользователь")
        if ssh_keys and str(ssh_keys).strip():
            params["sshkeys"] = urllib.parse.quote(str(ssh_keys).strip(), safe="")
        addr = await _address(env, run, cfg, c["bridge"])
        params["ipconfig0"] = f"ip={addr['ip']},gw={addr['gw']}" if addr else "ip=dhcp"
        gib = await _image_gib(api, node, vol)
    else:
        params["scsi0"] = f"{c['storage']}:{disk},discard=on,iothread=1"
        params["ide2"] = (f"{await media(api, node, vol, ('iso',), 'образ ISO')},media=cdrom" if vol
                          else "none,media=cdrom")
        gib = disk
    need = {"vcpus": c["cores"], "memory_gib": c["memory"] / 1024, "disk_gib": gib, "guests": 1}
    res = await _send(env, run, cluster, c, f"/nodes/{node}/qemu", params, need, addr)
    return _outcome(env, cluster, c, res, addr, run)


async def container(env: Env, caller: Caller, run: Run, *, cluster, node, placement: str | None = "node", name,
                    vmid: int | None = None, pool: str | None = None, storage, disk_gib: int | None = 8, cores=2,
                    memory=1024, bridge, vlan: int | None = None, ostemplate, password: str | None = None,
                    ssh_keys: str | None = None, ip: str | None = "dhcp", gw: str | None = None,
                    privileged: bool = False, swap: int | None = 512, onboot: bool = False, start: bool = False,
                    description: str | None = None) -> Outcome:
    if privileged and not caller.grants.allowed("vm.allocate", ()):     # the whole group at «/», not «vm.create»
        # the audit of 1.18.0, INF-05: the root of a privileged container is uid 0 of the node (confined by AppArmor
        # only) — a container like that is made by an administrator of the whole site, not of a pool or a cluster
        raise forbidden(PRIVILEGED)
    c = await _common(env, caller, cluster=cluster, node=node, placement=placement, name=name, vmid=vmid, pool=pool,
                      storage=storage, cores=cores, memory=memory, bridge=bridge, vlan=vlan,
                      source_media=str(ostemplate or ""), kind="lxc")
    if c["again"] is not None:
        return _replay(env, cluster, c, "lxc")
    api, node = c["api"], c["node"]
    cfg = env.model()
    disk = number({"disk_gib": 8 if disk_gib is None else disk_gib}, "disk_gib", 1, 65536)
    tpl = await media(api, node, ostemplate, ("vztmpl",), "шаблон контейнера")
    password = str(password or "")
    keys = str(ssh_keys or "").strip()
    if not password and not keys:
        raise invalid("укажите пароль root или ключ SSH")
    if password and len(password) < 8:
        raise invalid("пароль root: не короче 8 символов")
    ip = str(ip or "dhcp").strip() or "dhcp"
    if ip != "dhcp":
        checked(CIDR4_RE, ip, "IP/префикс")
    gw = checked(IP4_RE, str(gw).strip(), "шлюз") if gw and str(gw).strip() else None
    swap = number({"swap": 512 if swap is None else swap}, "swap", 0, 1024 * 1024)
    addr = await _address(env, run, cfg, c["bridge"]) if ip == "dhcp" else None    # every check made: handed out
    if addr:
        net = f"name=eth0,bridge={c['bridge']},ip={addr['ip']},gw={addr['gw']}"
    else:
        net = f"name=eth0,bridge={c['bridge']},ip={ip}" + (f",gw={gw}" if gw else "")
    params: dict[str, Any] = {
        "vmid": c["vmid"], "hostname": c["name"], "ostemplate": tpl, "cores": c["cores"], "memory": c["memory"],
        "swap": swap, "rootfs": f"{c['storage']}:{disk}", "net0": net + (f",tag={c['vlan']}" if c["vlan"] else ""),
        "unprivileged": 0 if privileged else 1, "start": 1 if start else None, "onboot": 1 if onboot else None}
    if not privileged:      # as the platform's GUI; it allows feature flags of a privileged CT to root only
        params["features"] = "nesting=1"
    if password:
        params["password"] = password
    if keys:
        params["ssh-public-keys"] = keys
    notes = marked(description, caller.idem)
    if notes:
        params["description"] = notes
    need = {"vcpus": c["cores"], "memory_gib": c["memory"] / 1024, "disk_gib": disk, "guests": 1}
    res = await _send(env, run, cluster, c, f"/nodes/{node}/lxc", params, need, addr)
    return _outcome(env, cluster, c, res, addr, run)
