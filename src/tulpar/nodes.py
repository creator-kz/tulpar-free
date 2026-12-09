# SPDX-License-Identifier: BUSL-1.1
"""Adding nodes from the wizard: install the controller key with the root password once."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import shlex
from pathlib import Path

from .firstboot import SSH_KEY

KNOWN_HOSTS = Path("/var/lib/tulpar/known_hosts")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")       # as ssh-keygen -lf prints it


def _fingerprint(key) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def host_fingerprint(ip: str, port: int = 22, timeout: int = 10) -> str:
    """The fingerprint of the node's ED25519 host key — the line «SSH ED25519» of its screen — read without logging
    in: «Быстрый старт» shows it before any password is sent (docs/STAGE15.md §5)."""
    import socket

    import paramiko  # Debian python3-paramiko
    ipaddress.ip_address(ip)  # reject host names / injection
    sock = socket.create_connection((ip, port), timeout=timeout)
    t = paramiko.Transport(sock)
    try:
        t.get_security_options().key_types = ["ssh-ed25519"]     # the key the screen of the node shows
        t.start_client(timeout=timeout)
        return _fingerprint(t.get_remote_server_key())
    finally:
        t.close()


def bootstrap_node(ip: str, password: str, *, expected_fingerprint: str | None = None,
                   port: int = 22, timeout: int = 15) -> dict:
    """Connect as root with a password, authorize the controller key, return node facts.

    The host key is pinned on first contact into /var/lib/tulpar/known_hosts (the
    same file Ansible uses). A key not pinned yet must match ``expected_fingerprint`` — the one somebody compared with
    the node's screen (:func:`host_fingerprint` reads it without logging in); without it the connection stops before
    the password is sent (the audit of 1.18.0, INF-07, CORE-06: any key was accepted and pinned, then the password
    went to it).
    """
    import paramiko  # Debian python3-paramiko

    ipaddress.ip_address(ip)  # reject host names / injection
    pub = SSH_KEY.with_suffix(".pub").read_text().strip()
    client = paramiko.SSHClient()
    KNOWN_HOSTS.parent.mkdir(parents=True, exist_ok=True)
    if KNOWN_HOSTS.exists():
        client.load_host_keys(str(KNOWN_HOSTS))

    class _Pin(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, cl, hostname, key):
            fp = _fingerprint(key)
            if not expected_fingerprint:
                raise paramiko.SSHException(
                    f"ключ SSH узла {hostname} ещё не закреплён и не сверен: сравните отпечаток {fp} со строкой "
                    "«SSH ED25519» на экране узла и подключите узел с ним — пароль не отправлен")
            if fp != expected_fingerprint:
                raise paramiko.SSHException(f"отпечаток ключа хоста {fp} не совпадает с ожидаемым")
            cl.get_host_keys().add(hostname, key.get_name(), key)
            # the one locked writer of known_hosts (paramiko's save_host_keys rewrote the whole file in place:
            # a change of another writer at the same moment was lost, entries it cannot parse were dropped)
            from . import hostkeys
            hostkeys.pin_host_keys(KNOWN_HOSTS, hostname, [f"{key.get_name()} {key.get_base64()}"])

    client.set_missing_host_key_policy(_Pin())
    # no SHA-1 signatures (ssh-rsa): EVI nodes speak rsa-sha2-256/512 and ed25519 (docs/SECURITY.md)
    client.connect(ip, port=port, username="root", password=password, timeout=timeout,
                   allow_agent=False, look_for_keys=False, banner_timeout=timeout, auth_timeout=timeout,
                   disabled_algorithms={"pubkeys": ["ssh-rsa"], "keys": ["ssh-rsa"]})
    try:
        def run(cmd: str) -> str:
            # fixed command strings; the only interpolated value is our own public key,
            # passed through shlex.quote
            _i, o, e = client.exec_command(cmd, timeout=60)  # nosec B601
            out = o.read().decode(errors="replace")
            if o.channel.recv_exit_status() != 0:
                raise RuntimeError(f"{cmd}: {e.read().decode(errors='replace').strip()}")
            return out.strip()

        run("umask 077; mkdir -p /root/.ssh; touch /root/.ssh/authorized_keys; "
            f"grep -qxF {shlex.quote(pub)} /root/.ssh/authorized_keys || "
            f"echo {shlex.quote(pub)} >> /root/.ssh/authorized_keys")
        host_key = client.get_transport().get_remote_server_key()
        facts = {
            "ip": ip,
            "hostname": run("hostname -s"),
            "fqdn": run("hostname -f || hostname"),
            "arch": run("dpkg --print-architecture"),
            "pveversion": run("pveversion 2>/dev/null || echo none"),
            "macs": run("cat /sys/class/net/*/address 2>/dev/null | sort -u "
                        "| grep -v 00:00:00:00:00:00 || true").split(),
            "serial": run("cat /sys/class/dmi/id/product_serial 2>/dev/null || true"),
            "host_key_fingerprint": _fingerprint(host_key),
            "in_cluster": run("test -e /etc/pve/corosync.conf && echo yes || echo no") == "yes",
        }
        return facts
    finally:
        client.close()
