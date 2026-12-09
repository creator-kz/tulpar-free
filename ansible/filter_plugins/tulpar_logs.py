# SPDX-License-Identifier: BUSL-1.1
"""Filters of the node log forwarding (ansible/roles/log_forward, docs/STAGE5.md §4)."""
from __future__ import annotations

from typing import Any


def tulpar_node_sinks(doc: Any) -> list[dict]:
    """The syslog sinks of security.yaml that also receive the nodes' journal (``nodes: true``, enabled), with the
    defaults the template needs (protocol tcp, port 514/6514, CA «system», server name = host)."""
    out = []
    for s in (doc or {}).get("forward") or [] if isinstance(doc, dict) else []:
        if not isinstance(s, dict) or s.get("type") != "syslog" or not s.get("nodes") or s.get("enabled") is False:
            continue
        proto = s.get("protocol") or "tcp"
        out.append({"name": str(s["name"]), "host": str(s["host"]), "protocol": proto,
                    "port": int(s.get("port") or (6514 if proto == "tls" else 514)),
                    "ca": str(s.get("ca") or "system"), "server_name": str(s.get("server_name") or s["host"])})
    return out


class FilterModule:
    def filters(self) -> dict:
        return {"tulpar_node_sinks": tulpar_node_sinks}
