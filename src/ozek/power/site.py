# SPDX-License-Identifier: BUSL-1.1
"""The power run's actions on the real site (``ozek.power.run.Ops``, 1.56.0): EVI's API of the cluster — HA, the
guests, the nodes; Ceph and HA's agents by SSH as root on the cluster's nodes with the controller's key and their
pinned host keys (the platform's own way to its nodes, as the site's update goes). A cluster whose API answers no more
(its nodes went down, the console's node is not one of them) is seen node by node: a node whose SSH port answers is
up.
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tulpar import ext
from tulpar.jobs import JobManager

from .. import topology
from ..nodereports import ssh_argv
from ..pve import PveApiError
from .run import FLAGS, HA_RUNNING, PowerError

STATE_DIR = Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))
SEED = Path(os.environ.get("TULPAR_SEED", "/etc/tulpar/site.yaml"))
KEY = "/etc/tulpar/ssh/id_ed25519"
BOOT_ID = "/proc/sys/kernel/random/boot_id"
TASK_POLL_S = 2
TASK_MARGIN_S = 120              # a guest's shutdown task ends in the guest's time and this much more
START_TASK_TIMEOUT_S = 1800      # a node's start of a group of guests (EVI waits the guests' «up» delays in it)
PROBE_PORT, PROBE_TIMEOUT_S = 22, 3
HA_STATES = frozenset({"started", "stopped", "enabled", "disabled", "ignored"})
HA_STOP = ("pve-ha-lrm", "pve-ha-crm")     # the local managers first (they give the watchdog up), the cluster's next
UPDATE_OPEN = ("running", "failed", "rolling-back")
_SID = re.compile(r"(?:vm|ct):\d{1,9}")
_ORDER = re.compile(r"(?:^|,)\s*order=(\d+)")


def sid_of(g: dict) -> str:
    return f"{'ct' if g.get('type') == 'lxc' else 'vm'}:{g.get('vmid')}"


def order_of(startup: Any) -> int | None:
    """The guest's place in the startup order (``startup: order=2,up=30``); None — none set."""
    m = _ORDER.search(str(startup or ""))
    return int(m.group(1)) if m else None


def _kind(g: dict) -> str:
    return "lxc" if g.get("type") == "lxc" else "qemu"


class SiteOps:
    def __init__(self, model: dict, registry: Any, *, controller: str | None, state_dir: str | os.PathLike = STATE_DIR,
                 key: str = KEY, known_hosts: str | None = None, run: Callable[..., Any] = subprocess.run,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 connect: Callable[..., Any] = socket.create_connection, boot_file: str = BOOT_ID):
        self.model, self.registry, self.controller = model, registry, controller
        self.state_dir = Path(state_dir)
        self.key, self.known_hosts = key, known_hosts or str(self.state_dir / "known_hosts")
        self._run, self.clock, self.sleep, self.connect, self.boot_file = run, clock, sleep, connect, boot_file
        self.ips = {n: (v or {}).get("ip") for n, v in topology.node_map(model).items()}

    # -- the way to the nodes ------------------------------------------------------------------------------------------

    def _cmd(self, node: str, argv: list[str]) -> list[str]:
        if node == self.controller:
            return argv
        return ssh_argv(str(self.ips.get(node)), argv, key=self.key, known_hosts=self.known_hosts)

    def _rc(self, node: str, argv: list[str], timeout: float = 120) -> tuple[int, str, str]:
        """(code, out, err) of a command on ``node``; an SSH that does not reach the node (255) raises."""
        p = self._run(self._cmd(node, argv), capture_output=True, timeout=timeout)  # noqa: S603
        out = (p.stdout or b"").decode("utf-8", "replace")
        err = (p.stderr or b"").decode("utf-8", "replace").strip()[-400:]
        if p.returncode == 255 and node != self.controller:
            raise PowerError(f"узел {node} не отвечает по SSH: {err}")
        return p.returncode, out, err

    def _sh(self, node: str, argv: list[str], timeout: float = 120) -> str:
        rc, out, err = self._rc(node, argv, timeout)
        if rc != 0:
            cmd = " ".join(argv[:3])
            raise PowerError(f"узел {node}: «{cmd}…» — код {rc}: {err}")
        return out

    def _api(self, cluster: str) -> Any:
        return self.registry.client(cluster)

    def _nodes(self, cluster: str) -> list[str]:
        """The cluster's nodes, its head first."""
        cl = topology.cluster(self.model, cluster) or {}
        nodes = list(cl.get("nodes") or [])
        head = cl.get("head")
        return ([head] if head in nodes else []) + [n for n in nodes if n != head]

    def _ceph(self, cluster: str, argv: list[str], timeout: float = 120) -> str:
        """A Ceph command on the cluster's head, or on the next node when it does not answer."""
        errors = []
        for n in self._nodes(cluster):
            try:
                return self._sh(n, argv, timeout)
            except (PowerError, OSError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
        why = "; ".join(errors)[-400:]
        raise PowerError(f"Ceph не ответил: {why}")

    def _ceph_json(self, cluster: str, argv: list[str]) -> dict:
        try:
            data = json.loads(self._ceph(cluster, argv))
        except ValueError:
            raise PowerError("Ceph: ответ не в формате JSON") from None
        return data if isinstance(data, dict) else {}

    def _task(self, api: Any, node: str, upid: Any, limit: float) -> None:
        """Wait for EVI's task ``upid`` of ``node`` to end; its error said."""
        if not upid:
            return
        q = urllib.parse.quote(str(upid), safe="")
        deadline = self.clock() + limit
        while True:
            st = api.get(f"/nodes/{node}/tasks/{q}/status") or {}
            if st.get("status") == "stopped":
                why = str(st.get("exitstatus") or "")
                if why == "OK" or why.startswith("WARNINGS"):
                    return
                raise PowerError(f"задача завершилась с ошибкой — {why}")
            if self.clock() >= deadline:
                n = int(limit)
                raise PowerError(f"задача не завершилась за {n} с")
            self.sleep(TASK_POLL_S)

    def _probe(self, node: str) -> bool:
        ip = self.ips.get(node)
        if not ip:
            return False
        try:
            self.connect((str(ip), PROBE_PORT), timeout=PROBE_TIMEOUT_S).close()
        except OSError:
            return False
        return True

    # -- the platform --------------------------------------------------------------------------------------------------

    def busy(self) -> str | None:
        job = JobManager(self.state_dir).busy()
        if job:
            what = str(job.get("title") or job.get("kind") or "")
            return f"выполняется задача платформы «{what}»"
        try:
            upd = json.loads((self.state_dir / "updates" / "run.json").read_text("utf-8"))
        except (OSError, ValueError):
            upd = {}
        if isinstance(upd, dict) and upd.get("state") in UPDATE_OPEN:
            release = upd.get("release")
            return f"обновление площадки {release} не закончено"
        return None

    def boot_id(self) -> str:
        return Path(self.boot_file).read_text("ascii").strip()

    def replica_behind(self, since: float) -> str | None:
        """The standby controllers whose last replica of the state is older than ``since`` (several controllers, a
        module of the commercial edition — by name); None: none, or one controller."""
        hac = self.model.get("controller_ha") or {}
        rep = ext.module("tulpar.controller.replica") if hac.get("enabled") else None
        if rep is None:
            return None
        got = rep.monitor_status().get("standbys") or {}
        late = [n for n in hac.get("nodes") or [] if n != self.controller
                and float((got.get(n) or {}).get("ok_at") or 0) < since]
        return ", ".join(late) if late else None

    # -- the cluster ---------------------------------------------------------------------------------------------------

    def members(self, cluster: str) -> list[str]:
        return list((topology.cluster(self.model, cluster) or {}).get("nodes") or [])

    def online(self, cluster: str) -> set[str]:
        try:
            status = self._api(cluster).cluster_status()
        except (PveApiError, OSError):
            return {n for n in self.members(cluster) if self._probe(n)}
        return {str(i.get("name")) for i in status if i.get("type") == "node" and int(i.get("online") or 0)}

    def quorate(self, cluster: str) -> bool:
        status = self._api(cluster).cluster_status()
        cl = next((i for i in status if i.get("type") == "cluster"), None)
        return True if cl is None else bool(int(cl.get("quorate") or 0))   # a lone node is its own quorum

    def node_shutdown(self, cluster: str, node: str) -> None:
        self._api(cluster).post(f"/nodes/{node}/status", command="shutdown")

    # -- HA ------------------------------------------------------------------------------------------------------------

    def ha_resources(self, cluster: str) -> dict[str, str]:
        return {str(r["sid"]): str(r.get("state") or "started") for r in self._api(cluster).ha_resources()
                if r.get("sid")}

    def ha_set(self, cluster: str, sid: str, state: str) -> None:
        if not _SID.fullmatch(str(sid)) or state not in HA_STATES:
            raise PowerError(f"неверный ресурс HA или состояние: {sid} {state}")
        self._api(cluster).put(f"/cluster/ha/resources/{sid}", state=state)

    def ha_running(self, cluster: str) -> set[str]:
        running = {sid_of(g) for g in self._api(cluster).resources("vm") if g.get("status") == "running"}
        return running & set(self.ha_resources(cluster))

    def ha_agents(self, cluster: str, nodes: list[str], on: bool) -> None:
        """HA's agents of ``nodes`` stopped — the local managers everywhere first: they give up the watchdog, so a node
        left without quorum is not reset — or started, the cluster's managers first."""
        verb, units = ("start", HA_STOP[::-1]) if on else ("stop", HA_STOP)
        for unit in units:
            for n in nodes:
                self._sh(n, ["systemctl", verb, unit], 120)

    # -- the guests ----------------------------------------------------------------------------------------------------

    def running_guests(self, cluster: str, order: bool = False) -> list[dict]:
        """The running guests (no templates); ``ha`` — kept running by HA; ``order`` — read from each one's
        configuration (one call a guest: the run's list only, not the plan's)."""
        api = self._api(cluster)
        ha = {sid for sid, st in self.ha_resources(cluster).items() if st in HA_RUNNING}
        out = []
        for g in api.resources("vm"):
            if g.get("status") != "running" or g.get("template"):
                continue
            item = {"vmid": int(g["vmid"]), "type": _kind(g), "node": str(g.get("node") or ""),
                    "name": str(g.get("name") or ""), "ha": sid_of(g) in ha}
            if order:
                conf = api.get(f"/nodes/{item['node']}/{item['type']}/{item['vmid']}/config") or {}
                item["order"] = order_of(conf.get("startup") if isinstance(conf, dict) else None)
            out.append(item)
        return out

    def guest_states(self, cluster: str) -> dict[int, dict]:
        return {int(g["vmid"]): {"status": str(g.get("status") or ""), "node": str(g.get("node") or "")}
                for g in self._api(cluster).resources("vm") if not g.get("template")}

    def shutdown_guest(self, cluster: str, guest: dict, timeout: int) -> None:
        """ACPI shutdown in ``timeout`` seconds, then a stop (EVI's ``forceStop``); waits for the guest to be off."""
        api = self._api(cluster)
        node = str(guest["node"])
        base = f"/nodes/{node}/{_kind(guest)}/{int(guest['vmid'])}/status"
        if (api.get(f"{base}/current") or {}).get("status") != "running":
            return
        upid = api.post(f"{base}/shutdown", timeout=int(timeout), forceStop=1)
        self._task(api, node, upid, int(timeout) + TASK_MARGIN_S)
        if (api.get(f"{base}/current") or {}).get("status") == "running":
            raise PowerError("гость работает после выключения")

    def start_guests(self, cluster: str, node: str, vmids: list[int]) -> None:
        """EVI's start of the node's guests of the list, in their startup order and with their delays."""
        api = self._api(cluster)
        upid = api.post(f"/nodes/{node}/startall", vms=",".join(str(int(v)) for v in vmids), force=1)
        self._task(api, node, upid, START_TASK_TIMEOUT_S)

    # -- Ceph ----------------------------------------------------------------------------------------------------------

    def has_ceph(self, cluster: str) -> bool:
        """Ceph's configuration in the cluster's file system — an error is not taken for «no Ceph»."""
        errors = []
        for n in self._nodes(cluster):
            try:
                rc, _out, err = self._rc(n, ["test", "-e", "/etc/pve/ceph.conf"], 30)
            except (PowerError, OSError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
                continue
            if rc in (0, 1):
                return rc == 0
            errors.append(f"{n}: код {rc}: {err}")
        why = "; ".join(errors)[-400:]
        raise PowerError(f"не определить, есть ли в кластере Ceph: {why}")

    def ceph_flags(self, cluster: str) -> set[str]:
        d = self._ceph_json(cluster, ["ceph", "osd", "dump", "--format", "json"])
        return {f for f in [*(d.get("flags_set") or []), *str(d.get("flags") or "").split(",")] if f}

    def ceph_flag(self, cluster: str, flag: str, on: bool) -> None:
        if flag not in FLAGS:
            raise PowerError(f"флаг Ceph не из прогона: {flag}")
        self._ceph(cluster, ["ceph", "osd", "set" if on else "unset", flag])

    def _status(self, cluster: str) -> dict:
        return self._ceph_json(cluster, ["ceph", "status", "--format", "json", "--connect-timeout", "30"])

    def ceph_ready(self, cluster: str, strict: bool) -> str | None:
        """Why Ceph may not take the guests yet: a PG not active; ``strict`` — an OSD not up too. None — it may."""
        data = self._status(cluster)
        pg = data.get("pgmap") or {}
        inactive = sum(int(s.get("count") or 0) for s in pg.get("pgs_by_state") or []
                       if "active" not in str(s.get("state_name") or "").split("+"))
        if inactive:
            return f"PG не активны: {inactive}"
        osd = data.get("osdmap") or {}
        osd = osd.get("osdmap", osd)                  # older Ceph nests it once more
        up, total = int(osd.get("num_up_osds") or 0), int(osd.get("num_osds") or 0)
        if strict and up < total:
            return f"OSD в строю {up} из {total}"
        return None

    def ceph_health(self, cluster: str) -> str:
        return str((self._status(cluster).get("health") or {}).get("status") or "")


def controller_of(model: dict) -> str | None:
    """The node the console runs on (the active one with several controllers: the runtime model says it)."""
    return model.get("controller") or next((n["name"] for n in model.get("nodes") or [] if n.get("controller")), None)


def context(state_dir: str | os.PathLike = STATE_DIR, seed: str | os.PathLike = SEED) -> tuple[dict, Any, SiteOps, str]:
    """(model, registry, ops, controller) of this site."""
    from tulpar import controller_role
    from tulpar.config import load_seed_file, resolve

    from ..pve import Registry
    model = controller_role.runtime(resolve(load_seed_file(str(seed))).config)   # the active controller
    controller = controller_of(model)
    reg = Registry(model)
    return model, reg, SiteOps(model, reg, controller=controller, state_dir=state_dir), controller
