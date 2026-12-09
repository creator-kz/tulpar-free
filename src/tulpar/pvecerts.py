# SPDX-License-Identifier: BUSL-1.1
"""The keys and certificates of an EVI node that is not in a cluster yet (docs/STAGE15.md §9, 36, 38, 41–43).

A first boot cut short — a power cut, a machine slow enough (every first boot of the PXE and CD labs under TCG) — can
leave the CA's key of the node an empty file, and its certificates none: EVI makes such a file only when it does not
exist, so it stays broken. The web service of EVI then has no certificate (and the console's sign-in through it
fails), ``pvecm create`` stops with «Could not find private key», an empty sign-in key (``authkey``) would become a
cluster's, an empty secret of the web service (``pve-www.key``) gives every such node the same protection of its forms
(EVI derives it from the file's content). The deployment makes them again in its base stage
(``ansible/roles/evi_base/files/heal-node-keys.sh``); a node nothing deploys yet — installed in three questions,
waiting to be added — gets the same here: from the first boot (``tulpar firstboot post``) and from the screen of the
node («Перезапустить службы управления»).

The files are EVI's own (``PVE::Cluster::Setup``): the CA key and the sign-in key in the private folder
``/etc/pve/priv``; the CA certificate, the public half of the sign-in key and the secret of the web service in
``/etc/pve``; the node's key and certificate in its own folder. ``pvecm updatecerts --force`` makes each of them that is
missing and issues the node's certificate anew whatever it finds — so it runs only when something is missing: a new
certificate changes the fingerprint the console serves and the provisioning images pin.

Only on a node without a corosync configuration, and only with the configuration file system of EVI mounted (without
it every file would look missing): its /etc/pve is its own then, nothing of a cluster is made again from here.

Until 1.22.0 EVI made the keys at the first start of its web service (``ExecStartPre=-pvecm updatecerts``; under TCG
the CA key of 4096 bits outlasted the start's timeout — the empty file). Since 1.22.0 the nodes have no web service
(docs/STAGE22.md): the first boot's step makes the missing files itself. ``openssl genrsa`` creates its file empty
and fills it at the end, so an empty key may also be one being made: the healers — this one and the deployment's base
stage — take one lock (``/run/tulpar-pvecerts.lock``: /run is root's own; a lock in a folder anyone may write to
could be held or replaced by any process) and wait while a ``pvecm updatecerts`` or an ``openssl genrsa`` of the node
itself runs (not of its containers). Both waits share one limit; past it the heal answers «busy» and touches nothing.
"""
from __future__ import annotations

import fcntl
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import evi

FILES = ("etc/pve/priv/pve-root-ca.key", "etc/pve/pve-root-ca.pem", "etc/pve/local/pve-ssl.key",
         "etc/pve/local/pve-ssl.pem", "etc/pve/priv/authkey.key", "etc/pve/authkey.pub", "etc/pve/pve-www.key")
COROSYNC = ("etc/pve/corosync.conf", "etc/corosync/corosync.conf")
PMXCFS = "etc/pve/.version"          # a file of the configuration file system of EVI itself (pmxcfs)
AUTHKEY, AUTHPUB = "etc/pve/priv/authkey.key", "etc/pve/authkey.pub"
SERVICES = ("pvedaemon", "pvestatd", "spiceproxy")   # the SPICE proxy reads the certs
LOCK = "run/tulpar-pvecerts.lock"     # the same in ansible/roles/evi_base/files/heal-node-keys.sh
PATTERN = "pvecm updatecerts|openssl genrsa"

Runner = Callable[..., tuple[int, str]]


def default_run(argv: list[str], timeout: float = 120) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return p.returncode, p.stdout + p.stderr


def making_argv() -> list[str]:
    """pgrep of the processes of the node itself (its pid namespace): an ``openssl genrsa`` in a container is not
    EVI making the node's keys."""
    return ["pgrep", "--ns", str(os.getpid()), "--nslist", "pid", "-f", PATTERN]


def gaps(root: Path = Path("/")) -> list[str]:
    """The files of :data:`FILES` that are missing or empty (as absolute paths)."""
    out = []
    for rel in FILES:
        p = root / rel
        try:
            if p.stat().st_size == 0:
                out.append("/" + rel)
        except FileNotFoundError:
            out.append("/" + rel)
    return out


def clustered(root: Path = Path("/")) -> bool:
    return any((root / rel).exists() for rel in COROSYNC)


def making(run: Runner = default_run) -> bool:
    """A ``pvecm updatecerts`` or an ``openssl genrsa`` runs on the node now (EVI's web service, the first boot, the
    deployment): its key file is empty until it ends."""
    return run(making_argv(), timeout=30)[0] == 0


def _take(path: Path, end: float, sleep: Callable[[float], None], clock: Callable[[], float]) -> int | None:
    """The lock, waited for until ``end`` (None: another heal still holds it). Never through a link, owner only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if clock() >= end:
                os.close(fd)
                return None
            sleep(1)
        except OSError:
            os.close(fd)
            raise


def heal(root: Path = Path("/"), run: Runner = default_run, *, restart: bool = True, wait_s: float = 1200,
         force: bool = False, then: Callable[[], Any] | None = None, sleep: Callable[[float], None] = time.sleep,
         clock: Callable[[], float] = time.monotonic) -> dict:
    """Make the node's empty or missing keys and certificates again → {"state": "ok" | "healed" | "renewed" |
    "skipped" | "busy" | "failed", "files": [...], "why": "...", "by": ...}: «skipped» in a cluster or without pmxcfs
    (``by``: "cluster" | "pmxcfs"), «busy» while another heal holds the lock or the keys are still being made after
    ``wait_s`` (``by``: "lock" | "making"; nothing touched), «failed» with the answer of ``pvecm``. ``force`` — the
    node's certificate is issued anew even when nothing is missing (the node renamed itself: «renewed»).
    ``restart`` — the services of EVI that read the certificate restarted to serve the new one. ``then`` — called
    under the lock after the heal unless busy (the screen restarts its services there: no heal makes the keys while
    they start); its answer is ``res["then"]`` (also after a failure). Never raises
    but for ``then``'s own errors: what the file system answers (pmxcfs gone in the middle) is «failed»."""
    res: dict[str, Any] = {}
    if not (root / PMXCFS).exists():
        res = {"state": "skipped", "files": [], "by": "pmxcfs",
               "why": "не работает файловая система конфигурации EVI (cluster-fs)"}
    elif clustered(root):
        res = {"state": "skipped", "files": [], "by": "cluster", "why": "узел в кластере: его ключи — ключи кластера"}
    if res:
        if then is not None:
            res["then"] = then()
        return res
    end = clock() + wait_s
    try:
        fd = _take(root / LOCK, end, sleep, clock)
    except OSError as exc:              # nothing touched: no restart either (``then`` not called)
        return {"state": "failed", "files": [], "why": f"замок /{LOCK}: {exc}"}
    if fd is None:
        return {"state": "busy", "files": [], "by": "lock",
                "why": "ключи узла сейчас проверяет первая загрузка или развёртывание — повторите через несколько "
                       "минут"}
    try:
        while making(run):
            if clock() >= end:
                return {"state": "busy", "files": [], "by": "making",
                        "why": "EVI ещё создаёт ключи узла — повторите через несколько минут"}
            sleep(5)
        try:
            res = _heal_locked(root, run, restart, force)
        except OSError as exc:            # pmxcfs gone in the middle (ENOTCONN), a file that cannot be removed
            res = {"state": "failed", "files": [], "why": f"{exc.strerror or exc}"[:300]}
        if then is not None:
            res["then"] = then()
        return res
    finally:
        os.close(fd)


def _heal_locked(root: Path, run: Runner, restart: bool, force: bool) -> dict:
    missing = gaps(root)
    if not missing and not force:
        return {"state": "ok", "files": []}
    for f in missing:
        (root / f.lstrip("/")).unlink(missing_ok=True)
    if "/" + AUTHPUB in missing:          # EVI makes the sign-in key only together with its public half
        (root / AUTHKEY).unlink(missing_ok=True)
    rc, out = run(["pvecm", "updatecerts", "--force"], timeout=1800)   # a CA key of 4096 bits: minutes under TCG
    if rc != 0:
        why = evi.public_text(out.strip()[-300:]) or f"код {rc}"
        return {"state": "failed", "files": missing, "why": f"evi cluster updatecerts: {why}"}
    bad = []
    for svc in SERVICES if restart else ():
        # a service that failed its starts without a certificate hit the limit of its restarts: reset first
        run(["systemctl", "reset-failed", f"{svc}.service"], timeout=60)
        if run(["systemctl", "restart", f"{svc}.service"], timeout=300)[0] != 0:
            bad.append(svc)
    left = gaps(root)
    if left:
        return {"state": "failed", "files": missing, "why": "после evi cluster updatecerts пусты или отсутствуют: "
                                                           + ", ".join(left)}
    if bad:
        return {"state": "failed", "files": missing, "why": "ключи созданы, но не перезапущены: " + ", ".join(bad)}
    return {"state": "healed" if missing else "renewed", "files": missing}
