# SPDX-License-Identifier: BUSL-1.1
"""IP addresses in free text: one finder for every place that masks them (the AI assistant, Telegram, mail).

IPv4 and IPv6 (with a zone «%eth0», with a port written after the last colon «2001:db8::1:6789» kept as is).
Times «12:30:45», MAC addresses and «::» are not addresses.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable

IP4_RE = re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])")
IP6_RE = re.compile(r"(?<![0-9A-Za-z:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,8}(?:%[0-9A-Za-z_.-]{1,15})?"
                    r"(?![0-9A-Za-z:])")


def _v6(addr: str) -> bool:
    if not any(c != ":" for c in addr) or not ("::" in addr or addr.count(":") == 7):
        return False
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        return False
    return True


def sub_ips(text: str, fn: Callable[[str], str]) -> str:
    """``text`` with every IP address replaced by ``fn(address)`` (the zone of an IPv6 address goes with it)."""
    def repl4(m: re.Match) -> str:
        try:
            ipaddress.IPv4Address(m.group(0))
        except ValueError:
            return m.group(0)
        return fn(m.group(0))

    def repl6(m: re.Match) -> str:
        addr = m.group(0).split("%", 1)[0]
        if _v6(addr):
            return fn(addr)
        head, _, port = addr.rpartition(":")
        if port.isdigit() and _v6(head):
            return fn(head) + ":" + port
        return m.group(0)
    return IP6_RE.sub(repl6, IP4_RE.sub(repl4, text or ""))
