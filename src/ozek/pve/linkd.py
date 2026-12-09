# SPDX-License-Identifier: BUSL-1.1
"""``ozek-link`` — the controller service that keeps the channel to every other node (docs/STAGE22.md §2.1).

One SSH master per remote node (the controller's key, the nodes' pinned host keys) forwards that node's API service
(``127.0.0.1:85``) to a Unix socket and offers a control socket for the console's streams (the VM consoles). A master
that exits is restarted with a growing backoff; the service follows the site's model and writes ``status.json`` so a
call to a node with no link fails at once with the reason (:func:`ozek.pve.link.link_reason`).

The service runs only on the active controller (part of ``tulpar-controller.target``); on a handover it stops and
starts again on the new active node, so the channel follows the role.
"""
from __future__ import annotations

import collections
import contextlib
import json
import logging
import os
import signal
import subprocess  # nosec B404 - argv lists only, no shell on this side
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import topology
from . import link
from .link import api_socket, ctl_socket

log = logging.getLogger("ozek.link")

KEY = Path("/etc/tulpar/ssh/id_ed25519")
KNOWN = Path("/var/lib/tulpar/known_hosts")
BACKOFF = (1, 2, 5, 10, 30)        # seconds between restarts of a master that keeps exiting
TICK = 1.0


def ssh_master_argv(ip: str, node: str, *, key: Path | os.PathLike = KEY, known: Path | os.PathLike = KNOWN,
                    sock_dir: Path | os.PathLike | None = None) -> list[str]:
    """The ``ssh`` of one master: no command (``-N``), a master (``-M``) with its control socket, the node's API
    service forwarded to a Unix socket. Pinned like every other SSH of the controller (ssh of the replica)."""
    return ["ssh", "-N", "-M",
            "-S", str(ctl_socket(node, sock_dir)),
            "-L", f"{api_socket(node, sock_dir)}:127.0.0.1:85",
            "-i", str(key),
            "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known}",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "StreamLocalBindUnlink=yes",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=10",
            "-o", "ServerAliveCountMax=3",
            f"root@{ip}"]


class _Popen:
    """The real master: ``ssh`` with its stderr kept to the tail for ``status.json`` (never the host key itself)."""

    def __init__(self, argv: list[str]):
        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,  # nosec B603 - argv list, no shell
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                                     errors="replace")
        # ssh writes a line for every channel it cannot open (the node's API service down while pages and the monitor
        # keep asking): read only at the exit, the pipe filled and blocked the master with every channel in it — the
        # lines are drained as they come, the last ones kept for the reason
        self._lines: collections.deque[str] = collections.deque(maxlen=20)
        self._drain = threading.Thread(target=self._read, name="ozek-link-stderr", daemon=True)
        self._drain.start()

    def _read(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            for line in self.proc.stderr or ():
                if line.strip():
                    self._lines.append(line.strip())

    def poll(self) -> int | None:
        rc = self.proc.poll()
        if rc is not None:
            self._drain.join(2)                  # the last lines of a master that just exited
        return rc

    def stderr_tail(self) -> str:
        return (list(self._lines) or [""])[-1][:300]

    def terminate(self) -> None:
        with contextlib.suppress(Exception):
            self.proc.terminate()

    def wait(self, timeout: float | None = None) -> int:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait()


class _Master:
    def __init__(self, node: str, ip: str, proc: Any, clock: Callable[[], float]):
        self.node = node
        self.ip = ip
        self.proc = proc
        self.started = clock()
        self.retry_at: float | None = None
        self.backoff = 0
        self.error = ""

    def poll(self) -> int | None:
        return self.proc.poll()

    def terminate(self) -> None:
        self.proc.terminate()


class Supervisor:
    """Keeps one master per remote node of the model, restarts the ones that die, writes ``status.json``."""

    def __init__(self, model_fn: Callable[[], dict | None], *, spawn: Callable[[str, list[str]], Any] | None = None,
                 clock: Callable[[], float] = time.monotonic, sock_dir: Path | os.PathLike | None = None,
                 me: str | None = None, key: Path | os.PathLike = KEY, known: Path | os.PathLike = KNOWN):
        self.model_fn = model_fn
        self.spawn = spawn or (lambda _n, argv: _Popen(argv))
        self.clock = clock
        self.dir = link.sock_dir(sock_dir)
        self.me = me
        self.key = key
        self.known = known
        self.masters: dict[str, _Master] = {}
        self.dir.mkdir(parents=True, exist_ok=True)

    def _nodes(self) -> dict[str, str]:
        cfg = self.model_fn()
        me = self.me if self.me is not None else _this_node()
        out = {}
        for n in topology.nodes(cfg):
            name, ip = n.get("name"), n.get("ip")
            if name and ip and name != me:
                out[str(name)] = str(ip)
        return out

    def _start(self, node: str, ip: str) -> None:
        argv = ssh_master_argv(ip, node, key=self.key, known=self.known, sock_dir=self.dir)
        self.masters[node] = _Master(node, ip, self.spawn(node, argv), self.clock)
        log.info("ozek-link: master to %s (%s) started", node, ip)

    def tick(self) -> None:
        nodes = self._nodes()
        for node in list(self.masters):
            if node not in nodes:                      # left the model: stop its master
                self._stop_one(node)
        now = self.clock()
        for node, ip in nodes.items():
            m = self.masters.get(node)
            if m is None:
                self._start(node, ip)
                continue
            if m.ip != ip:                             # its address changed: restart against the new one
                self._stop_one(node)
                self._start(node, ip)
                continue
            if m.poll() is None:
                continue
            if m.retry_at is None:                     # just noticed it exited
                m.error = m.proc.stderr_tail() or f"ssh завершился с кодом {m.poll()}"
                m.retry_at = now + BACKOFF[min(m.backoff, len(BACKOFF) - 1)]
                m.backoff += 1
                log.warning("ozek-link: master to %s exited: %s", node, m.error)
            elif now >= m.retry_at:
                err, backoff = m.error, m.backoff
                self._start(node, ip)
                self.masters[node].error, self.masters[node].backoff = err, backoff
        self._write_status(nodes)

    def _stop_one(self, node: str) -> None:
        m = self.masters.pop(node, None)
        if m is not None:
            m.terminate()
        for p in (api_socket(node, self.dir), ctl_socket(node, self.dir)):
            with contextlib.suppress(Exception):
                p.unlink()

    def _write_status(self, nodes: dict[str, str]) -> None:
        rec = {}
        for node in nodes:
            m = self.masters.get(node)
            up = bool(m and m.poll() is None)
            rec[node] = {"up": up, "since": int(m.started) if m else 0, "error": "" if up else (m.error if m else "")}
        tmp = self.dir / "status.json.tmp"
        tmp.write_text(json.dumps({"nodes": rec, "pid": os.getpid()}))
        tmp.replace(self.dir / "status.json")

    def stop(self) -> None:
        for node in list(self.masters):
            self._stop_one(node)
        with contextlib.suppress(Exception):
            (self.dir / "status.json").unlink()

    def run(self, sleep: Callable[[float], None] = time.sleep) -> int:
        stopping = {"v": False}

        def _sig(*_a):
            stopping["v"] = True

        for s in (signal.SIGTERM, signal.SIGINT):
            with contextlib.suppress(Exception):
                signal.signal(s, _sig)
        log.info("ozek-link: started")
        while not stopping["v"]:
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - one bad tick must not stop the service
                log.exception("ozek-link: tick failed")
            sleep(TICK)
        self.stop()
        log.info("ozek-link: stopped")
        return 0


def _this_node() -> str:
    from . import this_node
    return this_node()


def status_cli(sock_dir: Path | os.PathLike | None = None) -> int:
    """``ozek link status``: a line per node, exit 1 when any is down."""
    st = link.status(sock_dir)
    if not st:
        print("ozek-link: нет данных (служба не запущена?)")
        return 1
    nodes = st.get("nodes") if isinstance(st.get("nodes"), dict) else {}
    if not nodes:          # a site whose only node is this one: nothing to keep, the API of this node directly
        print("ozek-link: других узлов нет — консоль обращается к API своего узла напрямую")
        return 0
    bad = 0
    for node in sorted(nodes):
        rec = nodes[node]
        if rec.get("up"):
            print(f"{node}: связь есть")
        else:
            bad += 1
            print(f"{node}: нет связи — {rec.get('error') or 'канал не поднят'}")
    return 1 if bad else 0


_MODEL: dict[str, tuple[tuple[int, int], dict | None]] = {}     # seed path → ((mtime_ns, size), model)


def load_model(seed: str | os.PathLike | None = None) -> dict | None:
    """The resolved model of the site (the seed), or None without one — the core's own reader: the link serves the
    free edition too, so it reaches no closed module (the multi-controller's among them).

    Asked every second: resolved again only when the file changed. A seed that does not read (broken for a moment by a
    hand) keeps the last good model — said once, the channels never stop for it."""
    from tulpar.config import load_seed_file, resolve
    path = str(seed or os.environ.get("TULPAR_SEED") or "/etc/tulpar/site.yaml")
    try:
        st = os.stat(path)
    except FileNotFoundError:
        _MODEL.pop(path, None)
        return None
    key = (st.st_mtime_ns, st.st_size)
    held = _MODEL.get(path)
    if held is not None and held[0] == key:
        return held[1]
    last = held[1] if held is not None else None
    try:
        cfg = resolve(load_seed_file(path)).config
    except FileNotFoundError:
        return None
    except Exception as exc:  # noqa: BLE001 - whatever breaks the seed, the channels keep the last good model
        log.warning("ozek-link: seed %s not read (%s) — the last good model of the site stays", path, exc)
        _MODEL[path] = (key, last)
        return last
    _MODEL[path] = (key, cfg)
    return cfg


def run_cli(_a: Any = None, sock_dir: Path | os.PathLike | None = None) -> int:
    return Supervisor(load_model, sock_dir=sock_dir).run()
