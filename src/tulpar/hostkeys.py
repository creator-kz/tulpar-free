# SPDX-License-Identifier: BUSL-1.1
"""The host keys the platform pinned for its nodes (``<state>/known_hosts``): every writer of the platform — the
deployment, the ISO's first boot, «Быстрый старт», the wizard, the first contact of ``bootstrap_node`` and the
provisioning of servers — goes through here (docs/SECURITY.md).
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import os
import tempfile
from collections.abc import Callable
from pathlib import Path


def known_hosts_path() -> Path:
    """The host keys the platform pinned for its nodes (the deployment, the ISO's first boot, «Быстрый старт» and
    the provisioning write them; tulpar.inventory.KNOWN_HOSTS)."""
    return Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar")) / "known_hosts"


def _names_of(field: str, want: set[str]) -> bool:
    """Does a host field of known_hosts (comma-separated, plain or hashed) name one of ``want``?"""
    for name in field.split(","):
        if name.startswith("|1|"):              # HashKnownHosts: |1|salt|HMAC-SHA1(salt, host)
            try:
                salt_b64, mac_b64 = name[3:].split("|", 1)
                salt, mac = base64.b64decode(salt_b64), base64.b64decode(mac_b64)
            except ValueError:
                continue
            if any(hmac.compare_digest(hmac.new(salt, h.encode(), hashlib.sha1).digest(), mac) for h in want):
                return True
        elif name.strip("[]").split("]:")[0] in want:
            return True
    return False


def rewrite_known_hosts(path: str | os.PathLike, change: Callable[[list[str]], list[str] | None]) -> int:
    """Read-modify-write of a known_hosts file by every writer of the platform (the provisioning, the seed's writers,
    the wizard, the first contact of bootstrap_node): one at a time (flock on a lock file beside it), each through
    its own temporary file and an atomic rename — two writers at once never lose each other's change (review
    1.15.0, verification). ``change(lines)`` → the new lines, or None: nothing to change. The file keeps its mode
    (a new one: 0644 — public keys, as OpenSSH writes them). OpenSSH (``accept-new``) appends without this lock:
    an entry it adds during a rewrite is pinned again at its next contact. → lines removed (≥ 0)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p.with_name(f".{p.name}.lock"), "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            lines = p.read_text(errors="replace").splitlines()
            mode = p.stat().st_mode & 0o777
        except FileNotFoundError:
            lines, mode = [], 0o644
        new = change(list(lines))
        if new is None:
            return 0
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=f".{p.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n".join(new) + ("\n" if new else ""))
            os.chmod(tmp, mode)
            os.replace(tmp, p)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        return max(0, len(lines) - len(new))


def unpin(path: str | os.PathLike | None, hosts: list[str]) -> int:
    """Forget the pinned keys of ``hosts`` (the seed no longer has the node at that address: its address may be
    given to a new server, which must not be taken for the installed one). → entries removed."""
    want = {h for h in hosts if h}
    p = Path(path or known_hosts_path())
    if not want or not p.is_file():
        return 0

    def drop(lines: list[str]) -> list[str] | None:
        keep = [ln for ln in lines if not (ln.strip() and not ln.lstrip().startswith("#")
                                           and _names_of(ln.strip().split(" ", 1)[0], want))]
        return keep if len(keep) != len(lines) else None
    return rewrite_known_hosts(p, drop)


def gone_addresses(old: dict | None, new: dict | None) -> list[str]:
    """The addresses of the seed ``old``'s nodes that the seed ``new`` no longer gives to the same node (the node is
    gone, or its address now another node's): their pinned keys are to be forgotten (``unpin``)."""
    def nodes(s: dict | None) -> dict[str, str]:
        out = {}
        for n in (s or {}).get("nodes") or []:
            if isinstance(n, dict) and n.get("ip") and n.get("name"):
                out[str(n["ip"])] = str(n["name"])
        return out
    before, after = nodes(old), nodes(new)
    return [ip for ip, name in before.items() if after.get(ip) != name]


def pinned(path: str | os.PathLike | None, *hosts: str) -> bool:
    """Has the platform pinned a host key of one of ``hosts`` (plain or hashed entries of OpenSSH)? A node with a
    pinned key is installed: the platform talked to it as a node."""
    try:
        lines = Path(path or known_hosts_path()).read_text(errors="replace").splitlines()
    except OSError:
        return False
    want = {h for h in hosts if h}
    for line in lines:
        field = line.strip().split(" ", 1)[0]
        if field and not field.startswith("#") and _names_of(field, want):
            return True
    return False


def pinned_of(path: str | os.PathLike | None, hosts: list[str]) -> set[str]:
    """Those of ``hosts`` the platform has a pinned key of (the file is read once)."""
    try:
        lines = Path(path or known_hosts_path()).read_text(errors="replace").splitlines()
    except OSError:
        return set()
    fields = [f for f in (ln.strip().split(" ", 1)[0] for ln in lines) if f and not f.startswith("#")]
    return {h for h in dict.fromkeys(hosts) if h and any(_names_of(f, {h}) for f in fields)}


def pin_host_keys(path: str | os.PathLike, host: str, keys: list[str]) -> None:
    """Replace the entries of ``host`` in a known_hosts file with ``keys`` (the controller and Ansible use it)."""
    def put(lines: list[str]) -> list[str]:
        keep = [ln for ln in lines if host not in ln.split(" ", 1)[0].split(",")]
        return keep + [f"{host} {k}" for k in keys]
    rewrite_known_hosts(path, put)
