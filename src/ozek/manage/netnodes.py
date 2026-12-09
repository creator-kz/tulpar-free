# SPDX-License-Identifier: BUSL-1.1
"""The network of nodes (1.27.0, docs/STAGE27.md): the core of the console's «Сеть узлов» and of the integration API.

Bridges, bonds, VLANs and MTU are written into EVI as pending changes (``interfaces.new``); they go live by an apply
with the dead man's switch — a platform job: ``tulpar net apply`` on the node arms its own rollback, the console then
checks that the node answers and the cluster sees it and confirms; a change nobody confirmed the node undoes by itself
(on the controller «answers» is its management gateway answering). One apply per node at a time, in the console's
process and the API service's alike. The pending changes are reverted in EVI; a node returns to a configuration it
saved before a change (``tulpar net rollback --stamp``). The console's checks stay: the interface of the node's
management address is not deleted nor readdressed, a physical port is not deleted, nor an interface others use."""
from __future__ import annotations

import asyncio
import functools
import ipaddress
import json
import logging
import re
import subprocess
import time
from typing import Any

from tulpar import inventory as tinv
from tulpar.jobs import JobBusy, JobFailed, JobManager

from .. import topology
from ..guests.core import Caller, Env, Outcome, Run, conflict, invalid, not_found, refusal, require
from ..nodereports import ssh_argv
from ..pve import PveApiError
from ..security import rbac
from .nodes import _where as node_where  # a node by its name: its cluster, its scopes
from .sdn import IFACE_RE, line

log = logging.getLogger("ozek.netnodes")
IFACE_TYPES = {"bridge": "Мост", "bond": "Агрегат (bond)", "vlan": "VLAN", "eth": "Порт"}
BOND_MODES = ("active-backup", "802.3ad", "balance-xor", "balance-rr", "broadcast", "balance-tlb", "balance-alb")
HASH_POLICIES = ("layer2", "layer2+3", "layer3+4")
CONFIRM_TIMEOUT = 120
NET_CMD = "tulpar"
STAMP_RE = re.compile(r"^[0-9]{8}-[0-9]{6}$")
VIDS_RE = re.compile(r"^[0-9]{1,4}(-[0-9]{1,4})?( [0-9]{1,4}(-[0-9]{1,4})?)*$")
CLEARED = ("cidr", "gateway", "mtu", "comments", "bridge_vids", "bridge_vlan_aware", "bond-primary",
           "bond_xmit_hash_policy")


# --- an interface as the platform takes it ---------------------------------------------------------------------------

def _text(body: dict, key: str) -> str:
    v = body.get(key)
    return "" if v is None or isinstance(v, bool) else str(v).strip()


def iface_spec(body: dict, itype: str) -> dict[str, Any]:
    """The parameters of a node interface from the caller's body — the console's checks and words (the platform
    checks them again). ``bridge_vlan_aware`` off is not sent at all (the platform writes «yes» for any value given)."""
    try:
        return _spec(body, itype)
    except ValueError as exc:
        raise invalid(f"адрес: {exc}") from None


def _spec(body: dict, itype: str) -> dict[str, Any]:  # noqa: C901, PLR0912 - one field after another
    p: dict[str, Any] = {"type": itype}
    cidr = _text(body, "cidr")
    if cidr:
        if ipaddress.ip_interface(cidr).version != 4:
            raise invalid("адрес IPv4 с префиксом, например 10.30.0.11/24")
        p["cidr"] = str(ipaddress.ip_interface(cidr))
    gw = _text(body, "gateway")
    if gw:
        if not cidr or ipaddress.ip_address(gw) not in ipaddress.ip_interface(p["cidr"]).network:
            raise invalid("шлюз — в подсети адреса интерфейса")
        p["gateway"] = gw
    mtu = _text(body, "mtu")
    if mtu:
        if not mtu.isdigit() or not 576 <= int(mtu) <= 9216:
            raise invalid("MTU: 576–9216")
        p["mtu"] = int(mtu)
    if itype == "bridge":
        ports = _text(body, "bridge_ports").split()
        for x in ports:
            if not IFACE_RE.fullmatch(x):
                raise invalid(f"порт моста «{x}»")
        p["bridge_ports"] = " ".join(ports) or None
        if body.get("bridge_vlan_aware"):
            p["bridge_vlan_aware"] = 1
        vids = _text(body, "bridge_vids")
        if vids:
            if not VIDS_RE.fullmatch(vids):
                raise invalid("VLAN моста: номера и диапазоны через пробел, например 2-4094 или 10 20 30-40")
            p["bridge_vids"] = vids
    elif itype == "bond":
        slaves = _text(body, "slaves").split()
        if not slaves or any(not IFACE_RE.fullmatch(x) for x in slaves):
            raise invalid("порты агрегата через пробел, например eno1 eno2")
        mode = _text(body, "bond_mode") or "active-backup"
        if mode not in BOND_MODES:
            raise invalid("режим агрегата")
        p.update(slaves=" ".join(slaves), bond_mode=mode)
        if mode in ("802.3ad", "balance-xor"):
            pol = _text(body, "bond_xmit_hash_policy") or "layer3+4"
            if pol not in HASH_POLICIES:
                raise invalid("политика хеширования агрегата")
            p["bond_xmit_hash_policy"] = pol
        primary = _text(body, "bond_primary")
        if mode == "active-backup" and primary:
            if primary not in slaves:
                raise invalid("основной порт агрегата — один из его портов")
            p["bond-primary"] = primary
    elif itype == "vlan":
        raw, vid = _text(body, "vlan_raw_device"), _text(body, "vlan_id")
        if raw or vid:
            if not IFACE_RE.fullmatch(raw) or not vid.isdigit() or not 1 <= int(vid) <= 4094:
                raise invalid("VLAN: родительский интерфейс и номер 1–4094")
            p.update({"vlan-raw-device": raw, "vlan-id": int(vid)})
    comments = line(body.get("comments"))
    if comments:
        p["comments"] = comments
    p["autostart"] = 1 if body.get("autostart") else 0
    return p


def mgmt_iface(ifaces: list[dict], n: dict) -> str | None:
    """The interface that carries the node's management address."""
    for i in ifaces:
        for key in ("address", "cidr"):
            addr = str(i.get(key) or "").split("/")[0]
            if addr and addr == n.get("ip"):
                return i.get("iface")
    return None


def local(cfg: dict, node: str) -> bool:
    """The node the console runs on: the controller of the site."""
    return node == cfg.get("controller")


# --- «tulpar net» on a node and the apply's job ----------------------------------------------------------------------

def net_runner(app: Any, ip: str, *args: str, timeout: float = 240, local: bool = False) -> tuple[int, dict]:
    """``tulpar net …`` on a node as root: on the controller itself locally (``local``: the console runs there, and
    the deployment reaches it locally, so its own host key is not among the pinned ones), on any other node over SSH
    with the platform key and the pinned host keys (as the node reports' ``exec_on``); (code, its JSON) — code 255:
    the node did not answer."""
    if local:
        argv = [NET_CMD, "net", *args]
    else:
        argv = ssh_argv(ip, [NET_CMD, "net", *args], key=app.get("net_ssh_key") or tinv.SSH_KEY,
                        known_hosts=app.get("net_known_hosts") or tinv.KNOWN_HOSTS)
    run = app.get("net_run")
    if run is not None:
        rc, out = run(argv, timeout)
    else:
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
            rc, out = r.returncode, r.stdout if r.returncode != 255 else r.stderr
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 255, {"error": (f"tulpar net на контроллере не ответила: {exc}" if local
                                   else f"узел не ответил по SSH: {exc}")}
    if rc == 255 and not local:
        return 255, {"error": "узел не ответил по SSH" + (f": {out.strip()[-200:]}" if out.strip() else "")}
    for row in reversed(out.strip().splitlines()):
        try:
            doc = json.loads(row)
        except ValueError:
            continue
        if isinstance(doc, dict):
            return rc, doc
    return rc or 1, {"error": out.strip()[-300:] or f"код {rc}"}


def gateway_answers(app: Any, cfg: dict) -> tuple[bool, str]:
    """The controller's own check after a change of its network: the management gateway answers (SSH to its own
    address would go over the loopback and prove nothing)."""
    gw = str(((cfg.get("network") or {}).get("management") or {}).get("gateway") or "")
    if not gw:
        return False, "в модели нет шлюза сети управления — связь контроллера не проверить"
    ping = app.get("net_ping")
    if ping is not None:
        ok = bool(ping(gw))
    else:
        try:
            ok = subprocess.run(["ping", "-c", "1", "-W", "3", "--", gw], capture_output=True,  # noqa: S603,S607
                                timeout=10, check=False).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
    return ok, "" if ok else f"шлюз сети управления {gw} не отвечает"


def cluster_sees(app: Any, cfg: dict, cluster: str, node: str) -> bool:
    try:
        c = app["tk"]
        if c.pve is not None:
            reg = c.pve(cfg)
        else:
            from ..pve import Registry
            reg = Registry(cfg)
        status = reg.client(cluster).get("/cluster/status") or []
    except Exception as exc:  # noqa: BLE001 - an unreachable API is a failed check, not a crash
        log.info("cluster status of %s: %s", cluster, exc)
        return False
    return any(s.get("type") == "node" and s.get("name") == node and s.get("online") for s in status)


def _why(ctx, reasons: list[str]) -> None:
    if any(reasons):
        ctx.log("проверка не пройдена: " + "; ".join(dict.fromkeys(r for r in reasons if r)))


def apply_job(ctx, *, app: Any, cfg: dict, cluster: str, node: str, ip: str,  # noqa: C901, PLR0912, PLR0915
              confirm_timeout: int = CONFIRM_TIMEOUT, user: str | None = None) -> dict:
    """apply → the node answers again and the cluster sees it → confirm; otherwise the node undoes it by itself.
    The controller itself: locally, and «answers» is its management gateway answering. ``confirm_timeout`` — the
    window of the node's own rollback (the console's settings, «Сеть узлов»).

    An answer that does not come (a session the change cut off, a reload slower than the wait, a confirmation whose
    answer was lost) is no verdict: the node's own record of the change (``last`` of ``tulpar net status``) is —
    «applying» while it switches its network, «applied» once switched (only then is the node checked and the change
    confirmed: never from before the switch), «failed» (its previous network is back), «confirmed», «rolled back».
    Time, by the window: the console waits for the apply's answer a third of it over SSH (a session the change cut off
    hangs) and all of it locally, checks until two thirds of it from the apply on, and gives every call within the
    check an eighth of it, at least 30 s — a loaded node answers slowly (the system test of 1.12.0 on an emulated
    node: ``tulpar net status`` over 30 s while the network reloaded, the reload itself minutes)."""
    here = local(cfg, node)
    timeout = int(app.get("net_confirm_timeout") or confirm_timeout or CONFIRM_TIMEOUT)
    call = max(30, timeout // 8)

    def net(*args: str, wait: float = call) -> tuple[int, dict]:
        return net_runner(app, ip, *args, timeout=wait, local=here)
    rc, st = net("status", wait=240)
    if rc != 0:
        raise JobFailed(f"состояние сети узла не получено: {st.get('error')}")
    if not st.get("pending"):
        raise JobFailed("отложенных изменений сети нет")
    ctx.log("изменения:\n" + (st.get("diff") or "(нет различий)"))
    before = (st.get("last") or {}).get("stamp")
    ctx.progress(10, phase="Применение", detail=node)
    started = time.monotonic()
    rc, res = net("apply", "--timeout", str(timeout), wait=timeout if here else max(call, timeout // 3))
    stamp = res.get("stamp") if rc == 0 else None
    if rc == 255:
        ctx.log(f"ответ на применение не получен ({res.get('error')}) — узнаю у узла, применилось ли изменение")
    elif rc != 0:
        raise JobFailed(f"узел не применил изменения: {res.get('error')}")
    else:
        ctx.log(f"применено ({stamp}); автоматический откат через {timeout} с — проверяю связь с узлом")
    ctx.progress(40, phase="Проверка связи", detail=node)
    deadline = started + float(app.get("net_check_s", timeout * 2 // 3))
    reasons: list[str] = []
    began = stamp is not None                   # the node has the change (applying or applied)
    while True:
        rc2, st2 = net("status")
        last = (st2.get("last") or {}) if rc2 == 0 else {}
        own = bool(last.get("stamp")) and (last["stamp"] == stamp if stamp else last["stamp"] != before)
        state = str(last.get("state") or "") if own else ""
        if own:
            stamp, began = last["stamp"], True
        if state == "confirmed":                # a confirmation whose answer was lost: the node has it
            ctx.log("узел отвечает, кластер его видит — изменение подтверждено, откат снят")
            return {"node": node, "cluster": cluster, "stamp": stamp, "state": "confirmed"}
        if state == "failed":
            raise JobFailed(f"узел не применил изменения: {str(last.get('error') or '').strip()[-300:]} — "
                            "прежняя сеть узла возвращена")
        if state.startswith("rolled back"):
            _why(ctx, reasons)
            raise JobFailed(f"узел {node} уже вернулся к прежней сети ({state}) — изменение не подтверждено")
        if rc2 == 0 and state != "applied":
            rc2, st2 = 1, {"error": "узел ещё переключает сеть" if own else "узел ещё не начал применять изменение"}
        if rc2 == 0 and here:
            reach, why = gateway_answers(app, cfg)
            if not reach:
                rc2, st2 = 255, {"error": why}
        if rc2 == 0 and cluster_sees(app, cfg, cluster, node):
            rc3, ok = net("confirm", "--stamp", stamp)
            if rc3 == 0:
                ctx.log("узел отвечает, кластер его видит — изменение подтверждено, откат снят")
                return {"node": node, "cluster": cluster, "stamp": stamp, "state": "confirmed"}
            reasons.append(f"подтверждение: {ok.get('error')}")
            if rc3 != 255:                      # refused: the change no longer waits (undone meanwhile)
                break
        else:
            reasons.append(st2.get("error") if rc2 != 0 else "кластер не видит узел")
        if time.monotonic() >= deadline:
            break
        ctx.check_cancel()     # cancelled: nothing confirms the change — the node undoes it by itself
        time.sleep(float(app.get("net_check_step", 5)))
    _why(ctx, reasons)
    if not began and reasons and reasons[-1] == "узел ещё не начал применять изменение":
        raise JobFailed(f"узел {node} так и не начал применять изменение — оно осталось отложенным; повторите "
                        "применение (если узел всё же применит его, без подтверждения он вернётся к прежней сети сам)")
    raise JobFailed(f"после применения узел {node} не прошёл проверку связи — он вернётся к прежней сети сам "
                    f"(не позже чем через {timeout} с после применения); изменение не подтверждено")


# --- where and who ---------------------------------------------------------------------------------------------------

def place(env: Env, caller: Caller, node: str, priv: str | None) -> tuple[dict, str, Any, tuple[str, ...], dict]:
    """(the model, the node's cluster, its EVI client, the node's scopes, the node of the model) for a caller who may
    read the network there (404 otherwise) and holds ``priv`` there."""
    cluster, where = node_where(env, node)
    if not caller.grants.allowed("network.read", where):
        raise not_found(f"узел {node} не найден или вне ваших областей")
    if priv is not None:
        require(caller, priv, where)
    cfg = env.model()
    return cfg, cluster, env.client(cluster), where, topology.node_map(cfg).get(node) or {}


async def _ifaces(api: Any, node: str) -> list[dict]:
    try:
        return await api.get(f"/nodes/{node}/network") or []
    except (PveApiError, ValueError) as exc:
        raise refusal(exc) from None


async def _net(env: Env, cfg: dict, n: dict, node: str, *args: str, timeout: float = 240) -> tuple[int, dict]:
    return await asyncio.get_running_loop().run_in_executor(
        None, functools.partial(net_runner, env.app, n.get("ip") or "", *args, timeout=timeout,
                                local=local(cfg, node)))


ORDER = {"bridge": 0, "bond": 1, "vlan": 2, "eth": 3}


async def read(env: Env, caller: Caller, node: str, *, net: bool = True) -> dict[str, Any]:
    """A node's interfaces (the pending too), its management interface and the node's own record of its changes
    (``tulpar net status``: pending, diff, armed, last, backups) — or why it is not there; ``net`` false (1.38.0: the
    node's page lists its interfaces) — EVI's interfaces only, the node is not asked."""
    cfg, cluster, api, _w, n = place(env, caller, node, None)
    ifaces = sorted(await _ifaces(api, node), key=lambda x: (ORDER.get(x.get("type"), 9), x.get("iface", "")))
    rc, st = await _net(env, cfg, n, node, "status", timeout=30) if net else (0, {})
    return {"node": node, "cluster": cluster, "ifaces": ifaces, "mgmt": mgmt_iface(ifaces, n),
            "pending": any(not i.get("active") and i.get("type") != "eth" for i in ifaces),
            "net": st if rc == 0 else {}, "error": None if rc == 0 else st.get("error")}


# --- changes ---------------------------------------------------------------------------------------------------------

PENDING = "{iface}: изменение отложено — примените его кнопкой «Применить с автоматическим откатом»."


async def iface(env: Env, caller: Caller, run: Run, node: str, name: str, body: dict, *,
                existing: bool | None = None) -> Outcome:
    """A bridge, a bond or a VLAN created, or an interface changed (its fields not given are removed) — pending.
    ``existing``: true — only one that is there, false — only a new one, None — as EVI has it."""
    cfg, cluster, api, where, n = place(env, caller, node, rbac.PLATFORM_OPS["node.iface"])
    if not IFACE_RE.fullmatch(str(name)):
        raise invalid("имя интерфейса: vmbr1, bond0, vmbr0.20 …")
    ifaces = await _ifaces(api, node)
    current = next((i for i in ifaces if i.get("iface") == name), None)
    if existing is True and current is None:
        raise not_found("нет такого интерфейса")
    if existing is False and current is not None:
        raise conflict(f"интерфейс {name} уже есть")
    itype = current.get("type") if current else _text(body, "type")
    if itype not in IFACE_TYPES or (current is None and itype == "eth"):
        raise invalid("вид: мост, агрегат или VLAN")
    p = iface_spec(body, itype)
    if name == mgmt_iface(ifaces, n):
        addr = str(ipaddress.ip_interface(p["cidr"]).ip) if p.get("cidr") else None
        if addr != n.get("ip"):
            raise conflict("адрес управления узла меняется только вместе с seed и переустановкой узла — не здесь")
    obj = f"node:{cluster}:{node}:{name}"
    if current is None:
        await run.call(cluster, "network.node.iface.create", obj, "POST", f"/nodes/{node}/network", iface=name, **p)
    else:
        had = lambda k: any(current.get(x) is not None for x in (k, k.replace("-", "_")))  # noqa: E731
        delete = [k for k in CLEARED if k not in p and had(k)]
        delete += [k for k, v in p.items() if v is None and had(k)]   # a bridge's last port gone (1.31.0)
        await run.call(cluster, "network.node.iface.update", obj, "PUT", f"/nodes/{node}/network/{name}",
                       **{k: v for k, v in p.items() if v is not None},
                       **({"delete": ",".join(delete)} if delete else {}))
    return Outcome(message=PENDING.format(iface=name), obj=obj, scopes=where, cluster=cluster)


async def iface_delete(env: Env, caller: Caller, run: Run, node: str, name: str) -> Outcome:
    cfg, cluster, api, where, n = place(env, caller, node, rbac.PLATFORM_OPS["node.iface"])
    if not IFACE_RE.fullmatch(str(name)):
        raise not_found("нет такого интерфейса")
    ifaces = await _ifaces(api, node)
    current = next((i for i in ifaces if i.get("iface") == name), None)
    if current is None:
        raise not_found("нет такого интерфейса")
    if name == mgmt_iface(ifaces, n):
        raise conflict(f"{name} несёт адрес управления узла — его не удаляют из консоли и API")
    if current.get("type") == "eth":
        raise conflict("физический порт не удаляется — его можно убрать из моста или агрегата")
    users = [i["iface"] for i in ifaces if name in str(i.get("bridge_ports") or "").split() or
             name in str(i.get("slaves") or "").split() or i.get("vlan-raw-device") == name]
    if users:
        raise conflict(f"{name} используется: {', '.join(users)} — сначала уберите его оттуда")
    obj = f"node:{cluster}:{node}:{name}"
    await run.call(cluster, "network.node.iface.delete", obj, "DELETE", f"/nodes/{node}/network/{name}")
    return Outcome(message=PENDING.format(iface=name), obj=obj, scopes=where, cluster=cluster)


def _window(env: Env) -> int:
    """The window of the node's own rollback — the console's settings, «Сеть узлов»."""
    try:
        from .. import settings as settings_mod
        conf = settings_mod.load(getattr(env.app["tk"], "settings_path", None))
    except Exception as exc:  # noqa: BLE001 - no settings: the default window
        log.warning("settings unavailable: %s", exc)
        conf = {}
    return int((conf.get("network") or {}).get("confirm_timeout_s") or CONFIRM_TIMEOUT)


async def apply(env: Env, caller: Caller, run: Run, node: str) -> Outcome:
    """The pending changes applied with the dead man's switch — a platform job (one per node in any process). A dry
    run reads the node's pending diff (the plan) and starts nothing."""
    cfg, cluster, _api, where, n = place(env, caller, node, rbac.PLATFORM_OPS["node.apply"])
    obj = f"node:{cluster}:{node}"
    window = _window(env)
    if run.dry:
        rc, st = await _net(env, cfg, n, node, "status", timeout=30)
        if rc != 0:
            raise conflict(f"состояние сети узла не получено: {st.get('error')}")
        if not st.get("pending"):
            raise conflict("отложенных изменений сети нет")
        run.plan.append({"method": "RUN", "path": "tulpar net apply",
                         "params": {"node": node, "timeout": window, "diff": st.get("diff") or ""}})
        return Outcome(message=f"Сеть узла {node}: будет применена с автоматическим откатом.", obj=obj, scopes=where,
                       cluster=cluster)
    jobs = JobManager(env.app["tk"].state_dir)
    try:
        job = await asyncio.to_thread(
            jobs.start_exclusive, "network", f"Сеть узла {node}: применение с автоматическим откатом", apply_job,
            kinds=("network",), match=lambda j: (j.get("result") or {}).get("node") == node,
            job_result={"node": node, "cluster": cluster}, app=env.app, cfg=cfg, cluster=cluster, node=node,
            ip=n.get("ip") or "", confirm_timeout=window, user=caller.name)
    except JobBusy as exc:
        raise conflict(f"сеть узла уже применяется — задание {exc.job.get('id')}") from None
    run.writes += 1
    await asyncio.to_thread(run.journal, "network.node.apply", obj, "ok", job=job)
    return Outcome(message=f"Сеть узла {node}: применение с автоматическим откатом запущено.", obj=obj, scopes=where,
                   cluster=cluster, data={"job": job})


async def revert(env: Env, caller: Caller, run: Run, node: str) -> Outcome:
    """The pending changes of the node's network dropped in EVI."""
    _cfg, cluster, _api, where, _n = place(env, caller, node, rbac.PLATFORM_OPS["node.apply"])
    obj = f"node:{cluster}:{node}"
    await run.call(cluster, "network.node.revert", obj, "DELETE", f"/nodes/{node}/network")
    return Outcome(message="Отложенные изменения сети узла отменены.", obj=obj, scopes=where, cluster=cluster)


async def rollback(env: Env, caller: Caller, run: Run, node: str, stamp: str) -> Outcome:
    """The node returned to the configuration it saved before the change ``stamp``."""
    cfg, cluster, _api, where, n = place(env, caller, node, rbac.PLATFORM_OPS["node.apply"])
    if not STAMP_RE.fullmatch(str(stamp or "")):
        raise invalid("нет такой сохранённой конфигурации")
    obj = f"node:{cluster}:{node}"
    if run.dry:
        run.plan.append({"method": "RUN", "path": "tulpar net rollback", "params": {"node": node, "stamp": stamp}})
        return Outcome(message=f"Сеть узла будет возвращена к конфигурации до изменения {stamp}.", obj=obj,
                       scopes=where, cluster=cluster)
    rc, res = await _net(env, cfg, n, node, "rollback", "--stamp", stamp)
    await asyncio.to_thread(run.journal, "network.node.rollback", obj, "ok" if rc == 0 else "failed", stamp=stamp,
                            error=res.get("error"))
    if rc != 0:
        raise conflict(f"Откат не удался: {res.get('error')}")
    run.writes += 1
    return Outcome(message=f"Сеть узла возвращена к конфигурации до изменения {stamp}.", obj=obj, scopes=where,
                   cluster=cluster)
