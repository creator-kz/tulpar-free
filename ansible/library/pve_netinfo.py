#!/usr/bin/python3
# SPDX-License-Identifier: BUSL-1.1
"""Parse /etc/network/interfaces (ifupdown2) and physical NIC inventory."""
from __future__ import annotations

DOCUMENTATION = r"""
module: pve_netinfo
short_description: Report bridge ports, addresses and physical NICs of a Proxmox VE node
options:
  path: {type: str, default: /etc/network/interfaces}
"""

import os
import re

from ansible.module_utils.basic import AnsibleModule


def parse(text: str) -> dict:
    ifaces: dict[str, dict] = {}
    auto: list[str] = []
    cur = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        m = re.match(r"^(auto|allow-hotplug)\s+(.+)$", line)
        if m:
            auto += m.group(2).split()
            cur = None
            continue
        m = re.match(r"^iface\s+(\S+)\s+(inet6?)\s+(\S+)", line)
        if m:
            cur = ifaces.setdefault(m.group(1), {"options": {}, "families": []})
            cur["families"].append({"family": m.group(2), "method": m.group(3)})
            continue
        if re.match(r"^(source|source-directory)\s", line):
            cur = None
            continue
        if cur is not None and line.startswith((" ", "\t")):
            k, _, v = line.strip().partition(" ")
            cur["options"][k] = v.strip()
    return {"interfaces": ifaces, "auto": auto}


def physical_nics() -> list[dict]:
    out = []
    base = "/sys/class/net"
    for name in sorted(os.listdir(base)):
        p = os.path.join(base, name)
        if not os.path.exists(os.path.join(p, "device")):
            continue  # virtual
        def rd(f, default="", p=p):
            try:
                with open(os.path.join(p, f)) as fh:
                    return fh.read().strip()
            except OSError:
                return default
        out.append({"name": name, "mac": rd("address"), "operstate": rd("operstate"),
                    "speed": rd("speed", "0"), "carrier": rd("carrier", "0")})
    return out


def main():
    module = AnsibleModule(argument_spec={"path": {"type": "str", "default": "/etc/network/interfaces"}},
                           supports_check_mode=True)
    try:
        with open(module.params["path"]) as fh:
            text = fh.read()
    except OSError as exc:
        module.fail_json(msg=str(exc))
    info = parse(text)
    vmbr0 = info["interfaces"].get("vmbr0", {}).get("options", {})
    module.exit_json(changed=False, parsed=info, physical=physical_nics(),
                     vmbr0_ports=vmbr0.get("bridge-ports", "").split(),
                     vmbr0_address=vmbr0.get("address"), vmbr0_gateway=vmbr0.get("gateway"),
                     vmbr0_vlan_aware=vmbr0.get("bridge-vlan-aware", "no") == "yes")


if __name__ == "__main__":
    main()
