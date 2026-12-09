# SPDX-License-Identifier: BUSL-1.1
"""What the screen of a node changes (docs/STAGE15.md §3): the password of root, the management network of a node
outside any cluster, a restart of the management services or of the network, a reboot or a power-off. Every change
follows the password of root and goes to the journal of the node (`logger -t tulpar-dcui`); a change that would break
something — the address of a member of a cluster, the name of a node that has guests — is refused with the reason.

`root` prefixes every file (tests point it at a made-up node); `run(argv, input=None) -> (rc, output)` runs commands.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hmac
import ipaddress
import re
import shutil
import socket
import subprocess
from collections.abc import Callable
from pathlib import Path

from .. import pvecerts
from ..firstboot import _rewrite_hosts
from .facts import Facts

Runner = Callable[..., tuple[int, str]]

SIMPLE = {"password", "password1", "12345678", "123456789", "1234567890", "qwertyui", "qwerty123", "11111111",
          "00000000", "87654321", "abcdefgh", "tulpar123", "proxmox1", "changeme", "administrator"}
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
FQDN_RE = re.compile(rf"^{LABEL}(?:\.{LABEL})*\.[a-z][a-z0-9-]*$")


def default_run(argv: list[str], input: str | None = None, timeout: float = 120) -> tuple[int, str]:  # noqa: A002
    try:
        p = subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)


class Refused(Exception):
    """A change the screen does not make: `key` names the message, `arg` goes into it."""

    def __init__(self, key: str, arg: str = ""):
        super().__init__(key)
        self.key, self.arg = key, arg


# --- the password ----------------------------------------------------------------------------------------------------

_crypt = None


def _crypt_fn():
    global _crypt
    if _crypt is None:
        lib = ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.1")
        lib.crypt.restype = ctypes.c_char_p
        lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        _crypt = lib.crypt
    return _crypt


def root_hash(root: Path) -> str | None:
    try:
        for line in (root / "etc/shadow").read_text().splitlines():
            parts = line.split(":")
            if parts[0] == "root" and len(parts) > 1:
                return parts[1]
    except OSError:
        return None
    return None


def check_password(password: str, root: Path = Path("/")) -> bool:
    """The password of root as /etc/shadow has it (any hash libcrypt knows: yescrypt, SHA-512…); a locked or empty
    password opens nothing."""
    h = root_hash(root)
    if not h or h[0] in "!*" or not password:
        return False
    try:
        got = _crypt_fn()(password.encode(), h.encode())
    except (OSError, AttributeError):
        return False
    return bool(got) and hmac.compare_digest(got, h.encode())


def password_problem(pw: str, again: str) -> str | None:
    if len(pw) < 8:
        return "pw_short"
    if pw.lower() in SIMPLE or len(set(pw)) == 1:
        return "pw_simple"
    if pw != again:
        return "pw_differ"
    if ":" in pw or "\n" in pw:
        return "pw_chars"
    return None


def set_password(pw: str, run: Runner = default_run) -> None:
    rc, out = run(["chpasswd"], input=f"root:{pw}\n")
    if rc != 0:
        raise Refused("failed", out.strip()[-200:])
    journal("пароль root изменён", run)


def journal(text: str, run: Runner = default_run) -> None:
    run(["logger", "-t", "tulpar-dcui", "-p", "auth.notice", text])


# --- the management network ------------------------------------------------------------------------------------------

def guests_here(root: Path, node: str) -> int:
    base = root / "etc/pve/nodes" / node
    return sum(1 for kind in ("qemu-server", "lxc") for _ in (base / kind).glob("*.conf"))


def check_network(f: Facts, form: dict[str, str], root: Path = Path("/")) -> tuple[dict, dict[str, str]]:
    """The answers of the form → (the change, refusals by field). The address and the gateway as in the installer:
    a host address of its subnet, a gateway inside it."""
    errors: dict[str, str] = {}
    cidr = form.get("cidr", "").strip()
    try:
        iface = ipaddress.IPv4Interface(cidr)
        if "/" not in cidr:
            raise ValueError
        ip, net = iface.ip, iface.network
        if ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified or ip.is_reserved \
                or int(ip) >> 24 == 0:
            errors["cidr"] = "addr_special"
        elif net.prefixlen <= 30 and ip in (net.network_address, net.broadcast_address):
            errors["cidr"] = "addr_net"
    except ValueError:
        errors["cidr"] = "addr_bad"
        ip = net = None
    gw = form.get("gateway", "").strip()
    try:
        g = ipaddress.IPv4Address(gw)
        if net is not None and (g not in net or g == ip):
            errors["gateway"] = "gw_bad"
    except ValueError:
        errors["gateway"] = "gw_bad"
    dns = [d for d in re.split(r"[\s,]+", form.get("dns", "").strip()) if d]
    try:
        if not dns or len(dns) > 3:
            raise ValueError
        for d in dns:
            a = ipaddress.IPv4Address(d)
            if a.is_loopback or a.is_unspecified or a.is_multicast:
                raise ValueError
    except ValueError:
        errors["dns"] = "dns_bad"
    fqdn = form.get("fqdn", "").strip().lower()
    if len(fqdn) > 253 or not FQDN_RE.fullmatch(fqdn):
        errors["fqdn"] = "fqdn_bad"
    if not errors.get("cidr") and ip is not None and net is not None:
        cidr = f"{ip}/{net.prefixlen}"      # «10.0.0.5/255.255.255.0» is written as ifupdown2 reads it: /24
    plan = {"cidr": cidr, "gateway": gw, "dns": dns, "fqdn": fqdn, "name": fqdn.split(".")[0]}
    if not errors and plan["name"] != f.hostname and guests_here(root, f.hostname):
        errors["fqdn"] = "rename_guests"
    return plan, errors


def set_vmbr0(text: str, cidr: str, gateway: str) -> str:
    """/etc/network/interfaces with the address and the gateway of vmbr0 (a gateway line added when there is none)."""
    lines = text.splitlines()
    out: list[str] = []
    in_br, seen_addr, seen_gw, static, found = False, False, False, False, False

    def close() -> None:
        if in_br and seen_addr and not seen_gw:
            # the gateway right after the address of the bridge
            for k in range(len(out) - 1, -1, -1):
                if out[k].strip().startswith("address "):
                    indent = re.match(r"\s*", out[k]).group(0)
                    out.insert(k + 1, f"{indent}gateway {gateway}")
                    break

    for line in lines:
        s = line.strip()
        if s.startswith("iface ") or s.startswith(("auto ", "allow-", "source", "mapping ")):
            close()
            in_br = s.startswith("iface ") and s.split()[1] == "vmbr0"
            if in_br:
                found = True
                static = " static" in f" {s} "
                seen_addr = seen_gw = False
        if in_br and s.startswith("address "):
            line = re.sub(r"address\s+\S+", f"address {cidr}", line)
            seen_addr = True
        elif in_br and s.startswith("gateway "):
            line = re.sub(r"gateway\s+\S+", f"gateway {gateway}", line)
            seen_gw = True
        out.append(line)
    close()
    if not found or not static:
        raise Refused("layout")
    return "\n".join(out) + "\n"


def set_resolv(text: str, dns: list[str], domain: str | None) -> str:
    out = [ln for ln in text.splitlines() if not re.match(r"\s*nameserver\s", ln)
           and not (domain and re.match(r"\s*(search|domain)\s", ln))]
    if domain:
        out.insert(0, f"search {domain}")
    out += [f"nameserver {d}" for d in dns]
    return "\n".join(out) + "\n"


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tulpar-dcui")
    mode = path.stat().st_mode & 0o7777 if path.exists() else 0o644
    tmp.write_text(text)
    tmp.chmod(mode)
    tmp.replace(path)


def apply_network(f: Facts, plan: dict, root: Path = Path("/"), run: Runner = default_run) -> list[str]:
    """Write the management network and apply it; returns the steps done (for the screen and the journal)."""
    if f.cluster:
        raise Refused("in_cluster", f.cluster["name"])
    steps = []
    name, fqdn = plan["name"], plan["fqdn"]
    domain = fqdn.split(".", 1)[1] if "." in fqdn else None
    saved: list[tuple[Path, bytes | None]] = []      # what each file was: put back if anything fails (review 1.15.0)

    def write(path: Path, text: str) -> None:
        saved.append((path, path.read_bytes() if path.exists() else None))
        _write(path, text)

    def put_back() -> None:
        for path, old in reversed(saved):
            try:
                if old is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_bytes(old)
            except OSError:
                pass

    renamed = name != f.hostname
    try:
        p = root / "etc/network/interfaces"
        write(p, set_vmbr0(p.read_text(), plan["cidr"], plan["gateway"]))
        steps.append("interfaces")
        hosts = root / "etc/hosts"
        old_text = hosts.read_text() if hosts.exists() else "127.0.0.1 localhost\n"
        write(hosts, _rewrite_hosts(old_text, f.hostname, plan["cidr"].split("/")[0], fqdn, name))
        steps.append("hosts")
        resolv = root / "etc/resolv.conf"
        write(resolv, set_resolv(resolv.read_text() if resolv.exists() else "", plan["dns"], domain))
        steps.append("resolv")
        if renamed:
            write(root / "etc/hostname", name + "\n")
            mailname = root / "etc/mailname"
            if mailname.exists():
                write(mailname, fqdn + "\n")
            main_cf = root / "etc/postfix/main.cf"
            if main_cf.exists():
                write(main_cf, re.sub(r"(?m)^myhostname\s*=.*$", f"myhostname={fqdn}", main_cf.read_text()))
            steps.append("hostname")
    except OSError as exc:
        put_back()
        raise Refused("failed", str(exc)[-200:]) from None
    rc, out = run(["ifreload", "-a"])
    if rc != 0:
        # the files as they were, and the network as it was: the node stays reachable where it was
        put_back()
        run(["ifreload", "-a"])
        raise Refused("failed", out.strip()[-200:])
    steps.append("ifreload")
    if renamed:
        for argv in (["hostnamectl", "set-hostname", name], ["systemctl", "restart", "pve-cluster"],
                     ["pvecm", "updatecerts", "--force"]):
            run(argv)
        old_dir = root / "etc/pve/nodes" / f.hostname
        if old_dir.is_dir() and not guests_here(root, f.hostname):
            shutil.rmtree(old_dir, ignore_errors=True)
        run(["systemctl", "restart", "pvedaemon", "pvestatd", "spiceproxy"])   # the SPICE proxy reads the certs
        steps.append("rename")
    journal(f"сеть управления: {plan['cidr']}, шлюз {plan['gateway']}, DNS {' '.join(plan['dns'])}, имя {fqdn}", run)
    return steps


def restart_network(run: Runner = default_run) -> bool:
    rc, _ = run(["ifreload", "-a"])
    journal("сеть управления перезапущена", run)
    return rc == 0


MANAGEMENT = ("pvedaemon", "pvestatd", "spiceproxy", "ozek")   # 1.22.0: no web service of the base system
EVI_UNITS = MANAGEMENT[:3]


def heal_and_restart(root: Path = Path("/"), run: Runner = default_run, wait_s: float = 20) -> dict:
    """«Перезапустить службы управления»: the keys and certificates of a node not in a cluster, empty or missing after
    a first boot cut short, made again (``tulpar.pvecerts``), then EVI's services restarted — under the lock of the
    healers (no heal of the first boot or of the deployment makes the keys while EVI's web service starts) — and the
    console after the lock is let go, without waiting for it: the console starts after the first boot's step, which
    may itself wait for this lock. While another heal holds the lock or EVI is still making the keys (``wait_s``, the
    screen waits no longer) nothing is restarted: a restart of the web service would kill the making of a key, which
    leaves it empty. → pvecerts.heal's answer, with ``then`` — [(unit, restarted)] — when anything was restarted."""
    res = pvecerts.heal(root, run, restart=False, wait_s=wait_s,
                        then=lambda: restart_services(root, run, units=EVI_UNITS))
    if "then" in res:
        res["then"] += restart_services(root, run, units=("ozek",))
    if res["state"] == "healed":
        journal("ключи и сертификаты узла созданы заново: " + ", ".join(res["files"]), run)
    elif res["state"] == "failed":
        journal("ключи и сертификаты узла не созданы: " + res["why"], run)
    elif res["state"] == "busy":
        journal("службы управления не перезапущены: " + res["why"], run)
    return res


def restart_services(root: Path = Path("/"), run: Runner = default_run,
                     units: tuple[str, ...] = MANAGEMENT) -> list[tuple[str, bool]]:
    """The console is restarted without waiting (``--no-block``): it is ordered after the first boot's step, which
    may be making the node's keys right then."""
    out = []
    for unit in units:
        if unit == "ozek" and not (root / "usr/lib/systemd/system/ozek.service").exists():
            continue
        argv = ["systemctl", "restart", "--no-block", f"{unit}.service"] if unit == "ozek" else \
            ["systemctl", "restart", f"{unit}.service"]
        rc, _ = run(argv)
        out.append((unit, rc == 0))
    if out:
        journal("службы управления перезапущены: " + ", ".join(f"{u} {'ok' if ok else 'ошибка'}" for u, ok in out),
                run)
    return out


def _tcp(host: str, port: int, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def test_network(f: Facts, run: Runner = default_run, tcp: Callable[[str, int], bool] = _tcp) \
        -> list[tuple[str, str, bool]]:
    """(what, address, reachable): the gateway and the DNS servers by ping, the console by its port."""
    out = []
    if f.gateway:
        out.append(("gateway", f.gateway, run(["ping", "-c", "2", "-W", "2", f.gateway])[0] == 0))
    for d in f.dns:
        out.append(("dns", d, run(["ping", "-c", "2", "-W", "2", d])[0] == 0))
    if f.console_url and not f.console_here:
        host = re.sub(r"^https://([^/:]+).*$", r"\1", f.console_url)
        out.append(("console", f"{host}:8443", tcp(host, 8443)))
    return out


def logs(run: Runner = default_run, lines: int = 400) -> list[str]:
    rc, out = run(["journalctl", "-b", "-p", "warning", "--no-pager", "-n", str(lines), "-o", "short-iso"])
    return out.splitlines() if rc == 0 else []


def power(action: str, run: Runner = default_run) -> None:
    if action not in ("reboot", "poweroff"):
        raise ValueError(action)
    journal("перезагрузка узла с экрана" if action == "reboot" else "выключение узла с экрана", run)
    run(["systemctl", action])
