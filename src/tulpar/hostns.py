# SPDX-License-Identifier: BUSL-1.1
"""The host's mounts for what the console's services prepare for the host (found on the investor film's stand,
11.12.2026).

The console's units run with ``PrivateTmp=``: their /tmp and /var/tmp are their own, and so is every mount their
processes make. What such a process prepares for the host's services must not stay there:

- an OSD that a deployment from the console creates on the controller's node (ceph-volume mounts its directory, and
  the OSD's daemon is started by PID 1);
- a file put in /var/tmp for the node's API service (an upload);
- a guest's QEMU, whose backup reads the host's /var/tmp (the migrator starts it in a unit of PID 1, see
  ``tulpar.migrate.pve``).

:func:`argv` runs a command in PID 1's mounts with ``nsenter --mount``, which execs it in place: the process keeps its
parent, its process group, its environment and its pipes, so a playbook's run is still stopped as a group.
:func:`path` names a file of the host's filesystem the way this process opens it (through ``/proc/1/root``).
Outside such a unit both give back what they were given. ``TULPAR_HOSTNS=off`` (the tests) does the same everywhere.
"""
from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

SELF_NS = "/proc/self/ns/mnt"
INIT_NS = "/proc/1/ns/mnt"
INIT_ROOT = "/proc/1/root"


def private_mounts(self_ns: str = SELF_NS, init_ns: str = INIT_NS) -> bool:
    """Whether this process has mounts of its own. When the namespaces cannot be read, the answer is False."""
    if os.environ.get("TULPAR_HOSTNS") == "off":
        return False
    try:
        return os.readlink(self_ns) != os.readlink(init_ns)
    except OSError:
        return False


def argv(cmd: Sequence[str], *, private: bool | None = None) -> list[str]:
    """``cmd`` to run in PID 1's mounts when this process has mounts of its own; otherwise ``cmd`` as given."""
    if private is None:
        private = private_mounts()
    return ["nsenter", f"--mount={INIT_NS}", "--", *cmd] if private else list(cmd)


def path(p: str | os.PathLike, *, private: bool | None = None) -> Path:
    """Where this process opens the host's file ``p`` (an absolute path): through PID 1's root when it has mounts of
    its own; otherwise ``p`` itself."""
    target = Path(p)
    if not target.is_absolute():
        raise ValueError(f"путь на узле должен быть абсолютным: {target}")
    if private is None:
        private = private_mounts()
    return Path(INIT_ROOT + str(target)) if private else target
