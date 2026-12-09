# SPDX-License-Identifier: BUSL-1.1
"""The networks a team of a resource pool may attach its guests to (the audit of 1.18.0, INF-06).

The console calls EVI with its service token, which may use every network: EVI's own rights of SDN zones do not
reach the users of the console (the compensation docs/STAGE14.md named in 1.14.0 did not work). So the console checks
the adapter of a guest itself, on its creation and on every change:

* the bridge or VNet exists on the node (a name EVI would take and the guest would not start with is refused);
* a user who has the right on the node, its site or the cluster chooses any network of the node, as before;
* a user who has it by a pool only (the team of the pool) chooses among the networks the security policy gives the
  pool (``pool_networks``: the entry of the pool or of the nearest pool above it) — and without such an entry, any
  network but the management network of the nodes, and no VLAN trunk.

An entry of ``networks``: ``vmbr1`` — the bridge without a VLAN tag; ``vmbr1:100`` — with tag 100;
``vmbr1:100-199`` — a tag of the range; ``vmbr1:*`` — any tag, none, or a trunk; a VNet by its name.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

ENTRY_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]{0,15})(?::(\*|[0-9]{1,4}(?:-[0-9]{1,4})?))?$")
BRIDGE_TYPES = ("bridge", "OVSBridge")


def pool_entry(policy: dict, cluster: str, pool: str | None) -> list[str] | None:
    """The networks of ``pool`` (of the nearest pool above it with an entry) — None when no pool above it has one."""
    if not pool:
        return None
    entries = {(str(e.get("cluster")), str(e.get("pool"))): list(e.get("networks") or [])
               for e in policy.get("pool_networks") or [] if isinstance(e, dict)}
    parts = str(pool).split("/")
    while parts:
        got = entries.get((cluster, "/".join(parts)))
        if got is not None:
            return got
        parts.pop()
    return None


def trunk_ranges(trunks: str) -> list[tuple[int, int]]:
    """``10;20;100-110`` → [(10, 10), (20, 20), (100, 110)]."""
    out = []
    for part in [x for x in re.split(r"[;,\s]+", str(trunks or "").strip()) if x]:
        lo, _, hi = part.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


def permits(entries: list[str], bridge: str, tag: int | None, trunks: list[tuple[int, int]]) -> bool:
    """Does an entry of the pool allow ``bridge`` with ``tag`` (None: untagged) and ``trunks``?"""
    for e in entries:
        m = ENTRY_RE.fullmatch(str(e))
        if m is None or m.group(1) != bridge:
            continue
        vlan = m.group(2)
        if vlan == "*":
            return True
        if trunks:
            continue                      # a trunk only by «bridge:*»
        if vlan is None:
            if tag is None:
                return True
            continue
        lo, _, hi = vlan.partition("-")
        if tag is not None and int(lo) <= tag <= int(hi or lo):
            return True
    return False


def management(interfaces: list[dict], cidr: str | None) -> set[tuple[str, int | None]]:
    """(bridge, VLAN tag or None) of the node that carry the management network of the seed: a bridge with an
    address in it (untagged), a VLAN interface on a bridge with one (``vmbr0.10`` or ``vlan-raw-device``)."""
    try:
        net = ipaddress.ip_network(str(cidr), strict=False) if cidr else None
    except ValueError:
        net = None
    if net is None:
        return set()
    bridges = {i.get("iface") for i in interfaces if i.get("type") in BRIDGE_TYPES}
    out: set[tuple[str, int | None]] = set()
    for i in interfaces:
        if not _in(i, net):
            continue
        name = str(i.get("iface") or "")
        if name in bridges:
            out.add((name, None))
            continue
        raw = i.get("vlan-raw-device") or (name.rsplit(".", 1)[0] if "." in name else None)
        vid = i.get("vlan-id") or (name.rsplit(".", 1)[1] if "." in name else None)
        if raw in bridges and str(vid or "").isdigit():
            out.add((str(raw), int(vid)))
    return out


def _in(iface: dict[str, Any], net) -> bool:
    for key in ("cidr", "address"):
        v = iface.get(key)
        if not v:
            continue
        try:
            if ipaddress.ip_interface(str(v)).ip in net:
                return True
        except ValueError:
            continue
    return False
