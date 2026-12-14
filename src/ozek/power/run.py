# SPDX-License-Identifier: BUSL-1.1
"""The power-off and the start of a whole cluster (1.56.0, docs/superpowers/specs/2026-12-14-cluster-power-design.md).

Powering off every node at once hangs: on the investor film's stand (11.12.2026) two of three nodes did not go down in
14 minutes, their guests still running while the cluster lost its quorum. The run goes in an order that cannot hang:
the guests under HA stopped by HA, the other guests shut down (the reverse of their startup order, across the
cluster), Ceph's flags that keep it from moving data, HA's agents stopped (a node left without quorum is then not reset
by its watchdog), the other nodes, the console's own node last. The start goes back: the nodes and the quorum, HA's
agents, Ceph ready and the run's own flags unset, HA's states back, the guests the run stopped started again — group
of the startup order after group, across the cluster.

The run is a process of its own (``ozek power run`` under ``systemd-run``): the console's node goes down with its
cluster. Its state is ``<state>/power/run.json``. Every action is recorded there after it succeeded and before the
next begins, its intention before it starts (``doing``) — a run stopped anywhere (a failure, the console's node going
down, a runner killed) goes on without doing a thing twice or skipping one, and the start undoes what was begun. At
boot of the console's node the start goes on by itself when the run powered off the console's own cluster
(``ozek power resume``).
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import secrets
import tempfile
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Protocol

FLAGS = ("noout", "norebalance", "norecover", "nobackfill")   # Ceph keeps its data where it is while nodes are off
HA_RUNNING = frozenset({"started", "enabled"})                # the requested states the run turns to «stopped»
GUEST_TIMEOUT_DEFAULT, GUEST_TIMEOUT_MIN, GUEST_TIMEOUT_MAX = 180, 60, 1800
HA_STOP_MARGIN_S = 300           # HA stops its guests in the guest's time and this much more
HA_START_TIMEOUT_S = 600         # HA starts its guests again
NODE_DOWN_TIMEOUT_S = 900        # a node told to power off leaves the cluster
NODES_BACK_TIMEOUT_S = 7200      # the nodes powered on by a person are back, with the quorum
CEPH_OSD_GRACE_S = 600           # every OSD up; after this, every PG active is enough (an OSD may be dead)
CEPH_READY_TIMEOUT_S = 1800
CEPH_SETTLE_S = 180              # the start's last word on Ceph: HEALTH_OK once peering and the guests' writes end
REPLICA_WAIT_S = 300             # several controllers: the standbys hold the run's record before the nodes go
POLL_S = 10
GUEST_PARALLEL = 8               # guests of one group of the startup order shut down at a time

SHUTDOWN_PHASES = ("ha", "guests", "ceph", "agents", "nodes", "controller")
START_PHASES = ("nodes", "agents", "ceph", "ha", "guests", "checks")
CANCELLABLE = ("ha", "guests", "ceph")   # before the nodes begin to go: the start brings everything back
LIVE = ("running", "starting")           # the states a runner works in
OPEN = ("running", "off", "starting", "failed", "cancelled")   # not finished: no new power-off
STATE_WORDS = {"running": "выключается", "off": "выключен", "starting": "запускается", "failed": "остановлен отказом",
               "cancelled": "выключение остановлено", "done": "запущен"}
HINTS = {"running": "дождитесь его завершения", "starting": "дождитесь его завершения",
         "off": "запустите кластер, когда узлы будут включены",
         "failed": "запустите кластер или продолжите выключение",
         "cancelled": "запустите кластер — это вернёт выключенное"}


class PowerError(Exception):
    """A refusal or a failed step, in words for the operator."""


class _Cancelled(Exception):
    """The operator stopped the power-off (the run is saved as «cancelled»)."""


class Ops(Protocol):
    """The site's actions the run needs (``ozek.power.site.SiteOps``; a fake in the tests)."""

    def busy(self) -> str | None: ...
    def members(self, cluster: str) -> list[str]: ...
    def online(self, cluster: str) -> set[str]: ...
    def quorate(self, cluster: str) -> bool: ...
    def ha_resources(self, cluster: str) -> dict[str, str]: ...
    def ha_set(self, cluster: str, sid: str, state: str) -> None: ...
    def ha_running(self, cluster: str) -> set[str]: ...
    def ha_agents(self, cluster: str, nodes: list[str], on: bool) -> None: ...
    def running_guests(self, cluster: str, order: bool = False) -> list[dict]: ...
    def shutdown_guest(self, cluster: str, guest: dict, timeout: int) -> None: ...
    def start_guests(self, cluster: str, node: str, vmids: list[int]) -> None: ...
    def guest_states(self, cluster: str) -> dict[int, dict]: ...
    def has_ceph(self, cluster: str) -> bool: ...
    def ceph_flags(self, cluster: str) -> set[str]: ...
    def ceph_flag(self, cluster: str, flag: str, on: bool) -> None: ...
    def ceph_ready(self, cluster: str, strict: bool) -> str | None: ...
    def ceph_health(self, cluster: str) -> str: ...
    def node_shutdown(self, cluster: str, node: str) -> None: ...
    def boot_id(self) -> str: ...
    def replica_behind(self, since: float) -> str | None: ...


def state_path(state_dir: str | os.PathLike) -> Path:
    return Path(state_dir) / "power" / "run.json"


def cancel_path(state_dir: str | os.PathLike) -> Path:
    return state_path(state_dir).with_name("cancel")


def load(state_dir: str | os.PathLike) -> dict | None:
    try:
        data = json.loads(state_path(state_dir).read_text("utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _save(state_dir: str | os.PathLike, run: dict) -> None:
    p = state_path(state_dir)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".run.")      # 0600
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(run, fh, ensure_ascii=False, indent=1)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)


@contextlib.contextmanager
def _lock(state_dir: str | os.PathLike) -> Iterator[None]:
    """The run's lock: held by the one process that works on the run (and briefly by the console to change its state).
    The kernel lets it go with the process — a runner that died leaves none."""
    p = state_path(state_dir).with_name("run.lock")
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with open(p, "a") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PowerError("прогон выключения или запуска кластера уже выполняется — дождитесь его") from None
        yield


def runner_alive(state_dir: str | os.PathLike, locks: str | os.PathLike = "/proc/locks") -> bool:
    """Whether a runner holds the run's lock — read from the kernel's table of locks, not by taking it (a lock taken
    even for a moment by a page would refuse the runner)."""
    p = state_path(state_dir).with_name("run.lock")
    try:
        st = p.stat()
        table = Path(locks).read_text("ascii", "replace")
    except OSError:
        return False
    for line in table.splitlines():
        f = line.split()
        if "FLOCK" not in f or "->" in f:        # «->»: a process waiting for the lock holds nothing
            continue
        try:
            maj, mnr, ino = f[f.index("FLOCK") + 4].split(":")
            if int(ino) == st.st_ino and os.makedev(int(maj, 16), int(mnr, 16)) == st.st_dev:
                return True
        except (IndexError, ValueError):
            continue
    return False


def not_finished(run: dict) -> str:
    """Why no new power-off may begin while ``run`` is not finished, and what to do."""
    state = str(run.get("state") or "")
    what, why = STATE_WORDS.get(state, state), HINTS.get(state, "")
    return f"прогон кластера {run.get('cluster')} не закончен ({what}) — {why}"


def guest_label(g: dict) -> str:
    """«104 (app01)»: a guest in a message — its number and name, no word to translate (the lists stay sayable)."""
    return f"{g.get('vmid')} ({g['name']})" if g.get("name") else str(g.get("vmid"))


def _rank(g: dict) -> int:
    """The guest's place in the startup order: a guest without one starts after those with one (EVI's rule)."""
    order = g.get("order")
    return int(order) if isinstance(order, int) and not isinstance(order, bool) else 10 ** 9


def _done(run: dict, kind: str) -> list:
    """What the run did of a kind, with the action it had begun (``doing``) — the start undoes that one too."""
    got = list(run.get(kind) or [])
    doing = run.get("doing") or [None, None]
    if doing[0] == kind:
        got += doing[1] if isinstance(doing[1], list) else [doing[1]]
    return got


class Runner:
    def __init__(self, state_dir: str | os.PathLike, ops: Ops, *, controller: str | None,
                 user: str = "ozek-power", clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep, audit: Callable[..., None] | None = None,
                 parallel: int = GUEST_PARALLEL):
        self.state_dir = Path(state_dir)
        self.ops, self.controller, self.user = ops, controller, user
        self.clock, self.sleep = clock, sleep
        self.audit = audit or (lambda *a, **k: None)
        self.parallel = max(1, int(parallel))

    # -- the file ------------------------------------------------------------------------------------------------------

    def _save(self, run: dict) -> None:
        _save(self.state_dir, run)

    def _log(self, run: dict, text: str) -> None:
        run.setdefault("log", []).append({"ts": int(self.clock()), "text": text})
        self._save(run)

    def _act(self, run: dict, kind: str, item: Any, action: Callable[[], None], text: str) -> None:
        """One action: its intention saved before it, its success after it and before the next one."""
        run["doing"] = [kind, item]
        self._save(run)
        action()
        run.setdefault(kind, []).append(item)
        run.pop("doing", None)
        self._log(run, text)

    # -- what the operator asks ----------------------------------------------------------------------------------------

    def plan(self, cluster: str) -> dict:
        """What a power-off of ``cluster`` would do now, and why it may not."""
        ops = self.ops
        members = list(ops.members(cluster))
        online = set(ops.online(cluster)) & set(members)
        offline = [n for n in members if n not in online]
        refused: list[str] = []
        why = ops.busy()
        if why:
            refused.append(f"{why} — дождитесь завершения")
        cur = load(self.state_dir)
        if cur and cur.get("state") in OPEN and not self.continues(cur, cluster):
            refused.append(not_finished(cur))
        quorate = bool(ops.quorate(cluster))
        if not quorate:
            refused.append(f"у кластера {cluster} нет кворума: выключение по порядку невозможно — верните узлы в строй")
        guests = sorted(ops.running_guests(cluster), key=lambda g: (str(g.get("node")), int(g.get("vmid") or 0)))
        ha = {sid: st for sid, st in sorted(ops.ha_resources(cluster).items()) if st in HA_RUNNING}
        ceph = bool(ops.has_ceph(cluster))
        warnings = [f"узел {node} не в сети: прогон его не выключает и при запуске не ждёт" for node in offline]
        flags: list[str] = []
        if ceph:
            try:
                flags = [f for f in FLAGS if f in ops.ceph_flags(cluster)]
            except Exception as exc:  # noqa: BLE001 - said in the plan: the run goes without the flags
                why = str(exc) if isinstance(exc, PowerError) else f"{type(exc).__name__}: {exc}"
                warnings.append(f"Ceph не отвечает — флаги не будут поставлены: {why}")
        return {"cluster": cluster, "members": members, "online": sorted(online), "offline": offline,
                "controller": self.controller, "controller_in": self.controller in members, "quorate": quorate,
                "guests": guests, "ha": ha, "ceph": ceph, "flags_set": flags, "refused": refused,
                "warnings": warnings}

    @staticmethod
    def continues(run: dict, cluster: str) -> bool:
        """A power-off stopped by a failure is continued by «Выключить кластер» again."""
        return run.get("state") == "failed" and run.get("mode") == "shutdown" and run.get("cluster") == cluster

    def shutdown(self, cluster: str, guest_timeout: Any = GUEST_TIMEOUT_DEFAULT) -> dict:
        """A new power-off of ``cluster`` (or the one a failure stopped, continued); the runner works on it."""
        try:
            t = int(guest_timeout)
        except (TypeError, ValueError):
            t = -1
        if not GUEST_TIMEOUT_MIN <= t <= GUEST_TIMEOUT_MAX:
            lo, hi = GUEST_TIMEOUT_MIN, GUEST_TIMEOUT_MAX
            raise PowerError(f"срок выключения гостя — от {lo} до {hi} с")
        with _lock(self.state_dir):
            cur = load(self.state_dir)
            if cur and self.continues(cur, cluster):
                cur.update(state="running", guest_timeout=t)
                for k in ("error", "failed_at"):
                    cur.pop(k, None)
                self._log(cur, "выключение продолжено")
                self.audit("power.shutdown", f"cluster:{cluster}", "continued", guest_timeout=t)
                return cur
            if cur and cur.get("state") in OPEN:
                raise PowerError(not_finished(cur))
            p = self.plan(cluster)
            if p["refused"]:
                why = "; ".join(p["refused"])
                raise PowerError(f"выключение кластера невозможно: {why}")
            cancel_path(self.state_dir).unlink(missing_ok=True)
            run = {"id": secrets.token_hex(6), "cluster": cluster, "mode": "shutdown", "state": "running",
                   "phase": SHUTDOWN_PHASES[0], "user": self.user, "started": int(self.clock()), "guest_timeout": t,
                   "members": p["members"], "nodes": p["online"], "offline": p["offline"],
                   "controller": self.controller, "controller_in": p["controller_in"], "ceph": p["ceph"], "log": []}
            self._log(run, f"выключение начато: срок выключения гостя {t} с")
        self.audit("power.shutdown", f"cluster:{cluster}", "started", guest_timeout=t, nodes=p["online"])
        return run

    def start(self, cluster: str) -> dict:
        """The start of ``cluster`` the run powered off (or began to): the runner works on it."""
        with _lock(self.state_dir):
            run = load(self.state_dir)
            if not run or run.get("state") not in OPEN:
                raise PowerError(f"кластер {cluster} не выключался прогоном консоли — запускать нечего")
            if run.get("cluster") != cluster:
                raise PowerError(not_finished(run))
            if run["state"] in LIVE:
                raise PowerError("прогон уже выполняется — дождитесь его завершения")
            cancel_path(self.state_dir).unlink(missing_ok=True)
            run.update(mode="start", state="starting", phase=START_PHASES[0], start_user=self.user,
                       start_at=int(self.clock()))
            for k in ("error", "failed_at"):
                run.pop(k, None)
            self._log(run, "запуск кластера начат")
        self.audit("power.start", f"cluster:{cluster}", "started")
        return run

    def cancel(self) -> dict:
        """Stop the power-off before the nodes begin to go: at once when no runner works on it, else after the runner's
        current action. The start brings back what was stopped."""
        run = load(self.state_dir)
        if not run or run.get("mode") != "shutdown" or run.get("state") not in ("running", "off", "failed"):
            raise PowerError("нет выключения кластера, которое можно остановить")
        if run["state"] == "off" or run.get("phase") not in CANCELLABLE:
            raise PowerError("остановить выключение можно только до выключения узлов — запустите кластер, когда узлы "
                             "будут включены")
        marker = cancel_path(self.state_dir)
        marker.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        marker.touch(mode=0o600)
        try:
            with _lock(self.state_dir):
                run = load(self.state_dir) or run
                if run.get("phase") in CANCELLABLE and run.get("state") in ("running", "failed"):
                    self._stop(run)
                marker.unlink(missing_ok=True)
        except PowerError:          # a runner works on it: it stops after its current action
            self.audit("power.cancel", f"cluster:{run.get('cluster')}", "requested")
        return run

    def resume(self) -> dict | None:
        """At boot of the console's node: the console's own cluster the run powered off last is started when this
        node is the one that went down last (its node came back), a start a runner left goes on. A power-off a runner
        left is not continued — it is stopped as failed for the operator to decide: with several controllers the node
        that boots may hold an older copy of the run, and powering the cluster off again then would take down what
        people just powered on."""
        run = load(self.state_dir)
        if not run:
            return None
        if run.get("state") == "starting":
            return self.run()
        if run.get("state") == "running":
            with _lock(self.state_dir):
                run = load(self.state_dir) or run
                if run.get("state") == "running":
                    return self._failed(run, PowerError("выключение прервано перезагрузкой узла консоли — продолжите "
                                                        "выключение или запустите кластер"))
            return run
        if run.get("state") == "off" and run.get("controller_in") and run.get("controller") == self.controller \
                and run.get("own_boot") != self.ops.boot_id():
            self.start(run["cluster"])
            return self.run()
        return run          # another controller took the role: its operator starts the cluster

    # -- the runner ----------------------------------------------------------------------------------------------------

    def run(self) -> dict:
        """Work on the run to its end, or to a failure said in the run."""
        with _lock(self.state_dir):
            run = load(self.state_dir)
            if not run or run.get("state") not in (*LIVE, "off"):
                raise PowerError("нет начатого выключения или запуска кластера")
            try:
                if run["mode"] == "shutdown":
                    self._power_off(run)
                else:
                    self._power_on(run)
            except _Cancelled:
                pass
            except Exception as exc:  # noqa: BLE001 - the run stops here, in words
                return self._failed(run, exc)
            return run

    def _failed(self, run: dict, exc: Exception) -> dict:
        why = str(exc) if isinstance(exc, PowerError) else f"{type(exc).__name__}: {exc}"
        run.update(state="failed", error=why, failed_at=int(self.clock()))
        self._log(run, f"остановлено: {why}")
        self.audit(f"power.{run['mode']}", f"cluster:{run['cluster']}", "failed", error=why)
        return run

    def _stop(self, run: dict) -> None:
        run.update(state="cancelled", cancelled_at=int(self.clock()))
        self._log(run, "выключение остановлено оператором — «Запустить кластер» вернёт выключенное")
        self.audit("power.cancel", f"cluster:{run['cluster']}", "ok", phase=run.get("phase"))

    def _cancelled(self, run: dict) -> None:
        marker = cancel_path(self.state_dir)
        if run.get("phase") in CANCELLABLE and marker.exists():
            marker.unlink(missing_ok=True)
            self._stop(run)
            raise _Cancelled

    def _wait(self, check: Callable[[], str | None], timeout: float, tick: Callable[[], None] | None = None) \
            -> str | None:
        """Wait until ``check`` says nothing (None); a site not answering yet is waited for too. The last reason when
        the time ran out."""
        deadline = self.clock() + timeout
        while True:
            try:
                why = check()
            except Exception as exc:  # noqa: BLE001 - e.g. the cluster's API not up yet
                why = str(exc) if isinstance(exc, PowerError) else f"{type(exc).__name__}: {exc}"
            if why is None:
                return None
            if self.clock() >= deadline:
                return why
            if tick:
                tick()
            self.sleep(POLL_S)

    def _parallel(self, items: list, action: Callable[[Any], None]) -> list[tuple[Any, BaseException | None]]:
        """``action`` on every item, ``self.parallel`` at a time; every outcome, the failures included."""
        out: list[tuple[Any, BaseException | None]] = []
        with ThreadPoolExecutor(max_workers=min(self.parallel, len(items)) or 1) as pool:
            futures = [(it, pool.submit(action, it)) for it in items]
            for it, fut in futures:
                try:
                    fut.result()
                    out.append((it, None))
                except BaseException as exc:  # noqa: BLE001 - said by the caller (a kill is raised again)
                    out.append((it, exc))
        return out

    @staticmethod
    def _killed(results: list[tuple[Any, BaseException | None]]) -> None:
        for _it, exc in results:
            if exc is not None and not isinstance(exc, Exception):
                raise exc

    # -- the power-off -------------------------------------------------------------------------------------------------

    def _power_off(self, run: dict) -> None:
        c = run["cluster"]
        if run["state"] == "running":
            for phase in SHUTDOWN_PHASES[SHUTDOWN_PHASES.index(run.get("phase") or "ha"):]:
                if phase == "controller":
                    break
                run["phase"] = phase
                self._save(run)
                getattr(self, f"_off_{phase}")(run)
            # the node the console runs on now goes last (the controller's role may have moved during the run)
            run.update(controller=self.controller, controller_in=self.controller in (run.get("members") or []))
            run.update(state="off", phase="controller" if run.get("controller_in") else "off",
                       off_at=int(self.clock()))
            if run.get("controller_in"):
                run["own_boot"] = self.ops.boot_id()
                node = self.controller
                self._log(run, f"кластер выключен; узел консоли {node} выключается последним")
            else:
                self._log(run, "кластер выключен")
            self.audit("power.shutdown", f"cluster:{c}", "off")
        if run.get("controller_in") and run.get("own_boot") == self.ops.boot_id():
            self.ops.node_shutdown(c, str(self.controller))   # the runner goes down with it

    def _off_ha(self, run: dict) -> None:
        c = run["cluster"]
        if "ha" not in run:          # the resources to stop, with their states: recorded before any is changed
            res = self.ops.ha_resources(c)
            run["ha"] = {sid: st for sid, st in sorted(res.items()) if st in HA_RUNNING}
            run["ha_any"] = bool(res)
            self._save(run)
        for sid in run["ha"]:
            if sid in (run.get("ha_stopped") or []):
                continue
            self._cancelled(run)
            self._act(run, "ha_stopped", sid, lambda sid=sid: self.ops.ha_set(c, sid, "stopped"),
                      f"HA: {sid} — запрошена остановка")
        if not run["ha"]:
            return
        mine = set(run["ha"])
        n = max(int(run["guest_timeout"]), 60) + HA_STOP_MARGIN_S

        def check() -> str | None:
            left = sorted(self.ops.ha_running(c) & mine)
            return ", ".join(left) if left else None
        left = self._wait(check, n, tick=lambda: self._cancelled(run))
        if left:
            raise PowerError(f"HA не остановил ресурсы за {n} с: {left}")
        self._log(run, "HA: ресурсы остановлены")

    def _off_guests(self, run: dict) -> None:
        c = run["cluster"]
        if "guests" not in run:      # the guests to stop: recorded once — the start brings back these
            run["guests"] = [{"vmid": int(g["vmid"]), "type": g.get("type") or "qemu", "node": g.get("node"),
                              "name": g.get("name") or "", "order": g.get("order"), "stopped": False}
                             for g in self.ops.running_guests(c, order=True) if not g.get("ha")]
            self._save(run)
        t = int(run["guest_timeout"])
        for rank in sorted({_rank(g) for g in run["guests"]}, reverse=True):
            group = [g for g in run["guests"] if _rank(g) == rank and not g["stopped"]]
            if not group:
                continue
            self._cancelled(run)
            for g in group:          # begun: the start brings it back whatever its shutdown did
                g["touched"] = True
            self._save(run)
            results = self._parallel(group, lambda g: self.ops.shutdown_guest(c, g, t))
            failed = []
            for g, exc in results:
                guest = guest_label(g)
                if exc is None:
                    g["stopped"] = True
                    run.setdefault("log", []).append({"ts": int(self.clock()), "text": f"выключено: {guest}"})
                elif isinstance(exc, Exception):
                    failed.append(guest)
                    why = str(exc)
                    run.setdefault("log", []).append({"ts": int(self.clock()),
                                                      "text": f"не выключено: {guest} — {why}"})
            self._save(run)
            self._killed(results)
            if failed:
                guests = ", ".join(failed)
                raise PowerError(f"гости не выключены: {guests} — причины в журнале прогона")

    def _off_ceph(self, run: dict) -> None:
        if not run.get("ceph"):
            return
        c = run["cluster"]
        if "flags_own" not in run:   # the flags the run sets: those not set before it (an administrator's stays)
            try:
                had = self.ops.ceph_flags(c)
            except Exception as exc:  # noqa: BLE001 - Ceph not answering keeps no data moving either: go on
                why = str(exc) if isinstance(exc, PowerError) else f"{type(exc).__name__}: {exc}"
                run["flags_had"], run["flags_own"] = [], []
                self._log(run, f"Ceph не ответил — флаги не поставлены: {why}")
                return
            run["flags_had"] = [f for f in FLAGS if f in had]
            run["flags_own"] = [f for f in FLAGS if f not in had]
            self._save(run)
        for flag in run["flags_own"]:
            if flag in (run.get("flags_set") or []):
                continue
            self._cancelled(run)
            self._act(run, "flags_set", flag, lambda flag=flag: self.ops.ceph_flag(c, flag, True),
                      f"Ceph: флаг {flag} поставлен")

    def _off_agents(self, run: dict) -> None:
        self._cancelled(run)         # the last moment a stop is taken: nothing of the nodes is touched yet
        if not run.get("agents_off"):
            # with several controllers the start may run on a standby: it must hold what the run recorded so far
            since = self.clock()
            why = self._wait(lambda: self.ops.replica_behind(since), REPLICA_WAIT_S, tick=lambda: self._cancelled(run))
            if why:
                n = REPLICA_WAIT_S
                raise PowerError(f"реплика состояния не дошла до резервных контроллеров за {n} с: {why} — исправьте "
                                 "реплику и продолжите выключение")
        if not run.get("ha_any") or run.get("agents_off"):
            return
        c = run["cluster"]
        online = self.ops.online(c)
        nodes = [n for n in run["nodes"] if n in online]
        run["agents"] = nodes        # their agents are started again by the start, whatever happens next
        self._save(run)
        self.ops.ha_agents(c, nodes, False)
        run["agents_off"] = True
        names = ", ".join(nodes)
        self._log(run, f"HA: агенты остановлены на узлах {names} — узлы без кворума не перезагрузятся сторожевым "
                       "таймером")

    def _off_nodes(self, run: dict) -> None:
        cancel_path(self.state_dir).unlink(missing_ok=True)
        c = run["cluster"]
        others = [n for n in run["nodes"] if n != self.controller]
        online = self.ops.online(c)
        for node in others:
            if node in (run.get("nodes_sent") or []) or node not in online:
                continue
            self._act(run, "nodes_sent", node, lambda node=node: self.ops.node_shutdown(c, node),
                      f"узел {node}: выключение отправлено")

        def check() -> str | None:
            left = sorted(set(others) & self.ops.online(c))
            return ", ".join(left) if left else None
        left = self._wait(check, NODE_DOWN_TIMEOUT_S)
        if left:
            n = NODE_DOWN_TIMEOUT_S // 60
            raise PowerError(f"узлы не вышли из кластера за {n} мин: {left} — выключите их вручную и продолжите "
                             "выключение")
        if others:
            nodes = ", ".join(others)
            self._log(run, f"узлы вне кластера: {nodes}")

    # -- the start -----------------------------------------------------------------------------------------------------

    def _power_on(self, run: dict) -> None:
        c = run["cluster"]
        for phase in START_PHASES[START_PHASES.index(run.get("phase") or "nodes"):]:
            run["phase"] = phase
            self._save(run)
            getattr(self, f"_on_{phase}")(run)
        run.update(state="done", phase="done", finished=int(self.clock()))
        health = run.get("health")
        self._log(run, f"кластер запущен, Ceph: {health}" if health else "кластер запущен")
        self.audit("power.start", f"cluster:{c}", "done", **({"health": health} if health else {}))

    def _on_nodes(self, run: dict) -> None:
        c = run["cluster"]
        need = list(run.get("nodes") or [])

        def check() -> str | None:
            online = self.ops.online(c)
            missing = [n for n in need if n not in online]
            if missing:
                nodes = ", ".join(missing)
                return f"не в сети: {nodes}"
            return None if self.ops.quorate(c) else "нет кворума"
        why = self._wait(check, NODES_BACK_TIMEOUT_S)
        if why:
            n = NODES_BACK_TIMEOUT_S // 3600
            raise PowerError(f"кластер не собрался за {n} ч: {why} — включите узлы и запустите кластер снова")
        nodes = ", ".join(need)
        self._log(run, f"узлы в сети, кворум есть: {nodes}")

    def _on_agents(self, run: dict) -> None:
        if "agents" not in run or run.get("agents_on"):
            return
        self.ops.ha_agents(run["cluster"], list(run["agents"]), True)
        run["agents_on"] = True
        self._log(run, "HA: агенты запущены")

    def _on_ceph(self, run: dict) -> None:
        if not run.get("ceph"):
            return
        c = run["cluster"]
        strict = self._wait(lambda: self.ops.ceph_ready(c, True), CEPH_OSD_GRACE_S)
        if strict:
            why = self._wait(lambda: self.ops.ceph_ready(c, False), CEPH_READY_TIMEOUT_S - CEPH_OSD_GRACE_S)
            if why:
                n = CEPH_READY_TIMEOUT_S // 60
                raise PowerError(f"Ceph не готов за {n} мин: {why}")
            why = strict
            self._log(run, f"Ceph: {why} — PG активны, запуск продолжается")
        set_by_run = _done(run, "flags_set")
        for flag in run.get("flags_own") or []:
            if flag not in set_by_run or flag in (run.get("flags_unset") or []):
                continue
            self._act(run, "flags_unset", flag, lambda flag=flag: self.ops.ceph_flag(c, flag, False),
                      f"Ceph: флаг {flag} снят")

    def _on_ha(self, run: dict) -> None:
        c = run["cluster"]
        stopped = _done(run, "ha_stopped")
        todo = [s for s in (run.get("ha") or {}) if s in stopped and s not in (run.get("ha_back") or [])]
        if not todo:
            return
        now = self.ops.ha_resources(c)
        for sid in todo:
            if sid not in now:
                run.setdefault("ha_back", []).append(sid)
                self._log(run, f"HA: {sid} больше нет — пропущен")
                continue
            state = run["ha"][sid]
            self._act(run, "ha_back", sid, lambda sid=sid, state=state: self.ops.ha_set(c, sid, state),
                      f"HA: {sid} — возвращено состояние {state}")

    def _on_guests(self, run: dict) -> None:
        c = run["cluster"]
        todo = [g for g in run.get("guests") or [] if (g.get("touched") or g.get("stopped")) and not g.get("started")]
        if not todo:
            return
        states = self.ops.guest_states(c)
        gone = [g for g in todo if g["vmid"] not in states]
        if gone:
            for g in gone:
                g["started"] = "gone"
            guests = ", ".join(guest_label(g) for g in gone)
            self._log(run, f"больше нет, пропущено: {guests}")
        failed: list[str] = []
        for rank in sorted({_rank(g) for g in todo if g not in gone}):
            group = [g for g in todo if _rank(g) == rank and g not in gone]
            node_of = {g["vmid"]: str((states.get(g["vmid"]) or {}).get("node") or g["node"]) for g in group}
            by_node: dict[str, list[int]] = {}
            for g in group:
                by_node.setdefault(node_of[g["vmid"]], []).append(g["vmid"])
            results = self._parallel(sorted(by_node.items()), lambda nv: self.ops.start_guests(c, nv[0], nv[1]))
            for nv, exc in results:
                if isinstance(exc, Exception):
                    node, why = nv[0], str(exc)
                    run.setdefault("log", []).append({"ts": int(self.clock()),
                                                      "text": f"узел {node}: запуск гостей не удался — {why}"})
            if any(exc is not None and not isinstance(exc, Exception) for _nv, exc in results):
                done_nodes = {nv[0] for nv, exc in results if exc is None}
                for g in group:      # asked: the checks say whether it runs
                    if node_of[g["vmid"]] in done_nodes:
                        g["started"] = True
                self._save(run)
                self._killed(results)
            after = self.ops.guest_states(c)
            started = []
            for g in group:
                if (after.get(g["vmid"]) or {}).get("status") == "running":
                    g["started"] = True
                    started.append(guest_label(g))
                else:
                    failed.append(guest_label(g))
            if started:
                guests = ", ".join(started)
                self._log(run, f"запущено: {guests}")
            else:
                self._save(run)
        if failed:
            guests = ", ".join(failed)
            raise PowerError(f"не запустились: {guests}")

    def _on_checks(self, run: dict) -> None:
        c = run["cluster"]
        now = self.ops.ha_resources(c)
        back = [s for s in run.get("ha_back") or [] if s in now]
        if back:
            def check() -> str | None:
                left = sorted(set(back) - self.ops.ha_running(c))
                return ", ".join(left) if left else None
            left = self._wait(check, HA_START_TIMEOUT_S)
            if left:
                n = HA_START_TIMEOUT_S
                raise PowerError(f"HA не запустил ресурсы за {n} с: {left}")
        states = self.ops.guest_states(c)
        down = [g for g in run.get("guests") or [] if g.get("started") is True
                and (states.get(g["vmid"]) or {}).get("status") != "running"]
        if down:
            guests = ", ".join(guest_label(g) for g in down)
            raise PowerError(f"не работают после запуска: {guests}")
        if run.get("ceph"):
            # the stand, 14.12.2026: HEALTH_WARN right after HA started the guests, HEALTH_OK a minute later
            def settled() -> str | None:
                run["health"] = self.ops.ceph_health(c)
                return None if run["health"] == "HEALTH_OK" else run["health"]
            self._wait(settled, CEPH_SETTLE_S)
