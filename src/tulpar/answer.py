# SPDX-License-Identifier: BUSL-1.1
"""Generation of the Proxmox VE automated-installer answer file (answer.toml).

Reference: https://pve.proxmox.com/wiki/Automated_Installation (PVE 9.x keys).
One ISO serves every node of a site: the installer gets a neutral temporary
identity (DHCP or a placeholder static address) and ``tulpar firstboot``
assigns the final hostname/IP from the seed by matching MAC / DMI serial.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

TEMP_HOSTNAME = "tulpar-new"
# what the installer gets is taken as it is — checked here the way the seed checks the same values
HASH_RE = re.compile(r"^\$(6|y|5)\$[^\s:]+$")    # crypt(3): SHA-512, yescrypt, SHA-256 (install.root_password_hash)
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
KEY_RE = re.compile(r"^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com) "
                    r"[A-Za-z0-9+/]+={0,3}( [^\r\n]*)?$")


def check_input(*, root_password_hash: str, ssh_keys: list[str], hostname: str | None = None,
                static_ip: str | None = None) -> None:
    """The values an operator gives `tulpar answer` (found by the black box of 1.12.0: any text was taken). The
    answer file goes to the installer as it is: an empty hash would leave root without a password, the text of any file
    would go into root's authorized keys, a host name or an address that is not one would stop the installation."""
    if not HASH_RE.fullmatch(root_password_hash or ""):
        raise ValueError("хэш пароля root — в формате crypt: $6$… (SHA-512), $y$… (yescrypt) или $5$… (SHA-256), "
                         "например из `openssl passwd -6`")
    for i, k in enumerate(ssh_keys, 1):
        if not KEY_RE.fullmatch(k):         # the text is not shown: it may be a line of any file (/etc/shadow)
            raise ValueError(f"ключ №{i} — не открытый ключ SSH (ssh-ed25519, ssh-rsa, ecdsa-sha2-…)")
    if hostname is not None and not HOST_RE.fullmatch(hostname):
        raise ValueError("имя узла: строчные латинские буквы, цифры и дефис, до 63 символов, не начинается и не "
                         "кончается дефисом")
    if static_ip is not None:
        try:
            ipaddress.IPv4Address(static_ip)
        except ValueError:
            raise ValueError(f"адрес узла — IPv4: {static_ip[:40]!r}") from None


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{_toml_key(k)} = {_toml_value(x)}" for k, x in v.items()) + " }"
    return json.dumps(str(v), ensure_ascii=False)  # JSON string escaping is valid TOML basic string


def _toml_key(k: str) -> str:
    if all(c.isalnum() or c in "-_" for c in k):
        return k
    return json.dumps(k)


def _section(name: str, items: dict[str, Any]) -> str:
    lines = [f"[{name}]"]
    for k, v in items.items():
        if v is None:
            continue
        if isinstance(v, dict) and k in ("filter", "zfs", "lvm", "btrfs", "interface-name-pinning"):
            for sk, sv in v.items():
                if sv is not None:
                    lines.append(f"{_toml_key(k)}.{_toml_key(sk)} = {_toml_value(sv)}")
            continue
        lines.append(f"{_toml_key(k)} = {_toml_value(v)}")
    return "\n".join(lines) + "\n"


def build_answer(config: dict, *, root_password_hash: str, ssh_keys: list[str],
                 hostname: str | None = None, static_ip: str | None = None) -> str:
    """Render answer.toml for the resolved site model.

    ``hostname``/``static_ip`` override the neutral temporary identity (used for
    per-node answers served over HTTP).
    """
    keys = [k for k in ssh_keys if k.strip()]
    check_input(root_password_hash=root_password_hash, ssh_keys=keys, hostname=hostname, static_ip=static_ip)
    site = config["site"]
    inst = config["install"]
    mgmt = config["network"]["management"]
    glob: dict[str, Any] = {
        "keyboard": site["keyboard"],
        "country": site["country"],
        "fqdn": f"{hostname or TEMP_HOSTNAME}.{site['domain']}",
        "mailto": site["mailto"],
        "timezone": site["timezone"],
        "root-password-hashed": root_password_hash,
        "root-ssh-keys": keys,
        "reboot-on-error": False,
        "reboot-mode": "reboot",
    }
    # The FQDN is always static: `fqdn.source = from-dhcp` aborts the install when the
    # DHCP server sends no host name, and firstboot assigns the final name anyway.
    if inst["network"] == "dhcp" and not static_ip:
        net: dict[str, Any] = {"source": "from-dhcp"}
    else:
        ip = static_ip or inst["install_ip"]
        net = {
            "source": "from-answer",
            "cidr": f"{ip}/{mgmt['prefix']}",
            "dns": site["dns_servers"][0],
            "gateway": mgmt["gateway"],
            "filter": {"ID_NET_NAME_MAC": "*"},
        }
    net["interface-name-pinning"] = {"enabled": True}
    disk: dict[str, Any] = {"filesystem": inst["filesystem"]}
    if inst["disk_filter"]:
        disk["filter"] = dict(inst["disk_filter"])
        disk["filter-match"] = "any"
    else:
        disk["disk-list"] = list(inst["disk_list"])
    if inst["filesystem"] == "zfs":
        disk["zfs"] = {"raid": inst["zfs_raid"], "hdsize": inst["hdsize_gb"]}
    elif inst["filesystem"] == "btrfs":
        disk["btrfs"] = {"raid": inst["btrfs_raid"], "hdsize": inst["hdsize_gb"]}
    else:
        disk["lvm"] = {"hdsize": inst["hdsize_gb"], "swapsize": inst["swap_gb"]}
        if not any(v is not None for v in disk["lvm"].values()):
            disk.pop("lvm")
    out = ["# Generated by Tulpar — EVI automated installation answer file",
           _section("global", glob), _section("network", net), _section("disk-setup", disk)]
    return "\n".join(out)
