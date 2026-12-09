# SPDX-License-Identifier: BUSL-1.1
"""Filters of the data services (playbooks 85-dataservices.yml, remove/85-dataservices.yml, check/dataservices.yml,
roles ds_*; docs/STAGE11.md §5).

* ``tulpar_ds_selected(tulpar, ds_only)`` — the instances a run touches: all of them, or the ones named in ``ds_only``
  (comma-separated) and the PostgreSQL instances their Keycloak keeps its data in.
* ``tulpar_ds_pattern(tulpar, ds_only, kind)`` — the host pattern of a play: the VMs of the selected instances of one
  kind («none» when there are none).
* ``tulpar_ds_instance(tulpar, name)`` — one resolved instance.
* ``tulpar_ds_sans(instance, member, domain)`` — the subjectAltName entries of a member's certificate.
* ``tulpar_ds_galera_seqno(text)`` / ``tulpar_ds_galera_pick(reports)`` — after a stop of the whole Galera cluster:
  the position of each node, the node to bootstrap the cluster from (the furthest, never a guess on a tie of unknowns).
"""
from __future__ import annotations

import re
from typing import Any

KINDS = ("postgresql", "mariadb", "redis", "valkey", "rabbitmq", "keycloak", "openbao", "ansible", "puppet",
         "jenkins")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,18}[a-z0-9]$")


def _instances(tulpar: dict[str, Any]) -> list[dict[str, Any]]:
    ds = ((tulpar or {}).get("components") or {}).get("dataservices") or {}
    return list(ds.get("instances") or []) if ds.get("enabled") else []


def tulpar_ds_selected(tulpar: dict[str, Any], ds_only: Any = None, with_depends: bool = True) -> list[dict[str, Any]]:
    insts = _instances(tulpar)
    want = [x.strip() for x in str(ds_only or "").split(",") if x.strip()]
    if not want:
        return insts
    unknown = [w for w in want if not NAME_RE.fullmatch(w) or w not in {i["name"] for i in insts}]
    if unknown:
        raise ValueError(f"ds_only: нет таких экземпляров сервисов данных: {', '.join(unknown)}")
    names = set(want)
    for i in insts:
        if with_depends and i["name"] in names:
            names.update(i.get("depends") or [])
    return [i for i in insts if i["name"] in names]


def tulpar_ds_pattern(tulpar: dict[str, Any], ds_only: Any = None, kind: str | None = None) -> str:
    if kind is not None and kind not in KINDS:
        raise ValueError(f"tulpar_ds_pattern: неизвестный вид {kind}")
    sel = [i for i in tulpar_ds_selected(tulpar, ds_only) if kind is None or i["kind"] == kind]
    if not sel:
        return "none"
    return ",".join(f"tulpar_ds_i_{i['name'].replace('-', '_')}" for i in sel)


def tulpar_ds_instance(tulpar: dict[str, Any], name: str) -> dict[str, Any]:
    for i in _instances(tulpar):
        if i["name"] == name:
            return i
    raise ValueError(f"нет экземпляра сервиса данных {name}")


def tulpar_ds_sans(inst: dict[str, Any], member: dict[str, Any], domain: str) -> list[str]:
    """DNS and IP names a client may use to reach this member: its own names and address, the instance's name, VIPs
    and (Keycloak) the service host name."""
    dns = [member["name"], member["fqdn"], inst["name"], inst.get("fqdn") or f"{inst['name']}.{domain}", "localhost"]
    host = (inst.get("options") or {}).get("hostname")
    if host:
        dns.append(host)
    ips = [member["ip"], "127.0.0.1"] + [x for x in (inst.get("vip"), inst.get("ro_vip")) if x]
    return [f"DNS:{d}" for d in dict.fromkeys(dns)] + [f"IP Address:{a}" for a in dict.fromkeys(ips)]


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def tulpar_ds_galera_seqno(text: str) -> dict[str, Any]:
    """Output of ``tulpar-galera-position`` (``uuid:seqno safe_to_bootstrap``) → {uuid, seqno, safe}; seqno -1 when
    unknown."""
    parts = str(text or "").strip().split()
    out: dict[str, Any] = {"uuid": None, "seqno": -1, "safe": False}
    if parts and ":" in parts[0]:
        uuid, seq = parts[0].rsplit(":", 1)
        out["uuid"] = uuid if _UUID.fullmatch(uuid) else None
        try:
            out["seqno"] = int(seq)
        except ValueError:
            out["seqno"] = -1
    if len(parts) > 1:
        out["safe"] = parts[1] == "1"
    return out


def tulpar_ds_galera_pick(reports: dict[str, dict[str, Any]]) -> str | None:
    """{host: {uuid, seqno, safe}} of every node of a stopped cluster → the host to bootstrap from: the one marked
    safe_to_bootstrap, else the highest known seqno of the common cluster uuid; None when nothing is known (a human
    must decide — bootstrapping a stale node loses committed transactions)."""
    if not reports:
        return None
    safe = [h for h, r in reports.items() if r.get("safe")]
    if len(safe) == 1:
        return safe[0]
    known = {h: r for h, r in reports.items() if r.get("uuid") and int(r.get("seqno", -1)) >= 0}
    if not known:
        return None
    uuids = {r["uuid"] for r in known.values()}
    if len(uuids) > 1:
        return None       # nodes of different histories: never pick one automatically
    best = max(int(r["seqno"]) for r in known.values())
    return sorted(h for h, r in known.items() if int(r["seqno"]) == best)[0]


def tulpar_ds_netmask(cidr: str) -> str:
    """«10.10.0.0/24» → «10.10.0.0/255.255.255.0» (MariaDB's account host pattern for a network)."""
    import ipaddress
    net = ipaddress.ip_network(str(cidr), strict=False)
    return f"{net.network_address}/{net.netmask}"


class FilterModule:
    def filters(self):
        return {
            "tulpar_ds_selected": tulpar_ds_selected,
            "tulpar_ds_pattern": tulpar_ds_pattern,
            "tulpar_ds_instance": tulpar_ds_instance,
            "tulpar_ds_sans": tulpar_ds_sans,
            "tulpar_ds_galera_seqno": tulpar_ds_galera_seqno,
            "tulpar_ds_galera_pick": tulpar_ds_galera_pick,
            "tulpar_ds_netmask": tulpar_ds_netmask,
        }
