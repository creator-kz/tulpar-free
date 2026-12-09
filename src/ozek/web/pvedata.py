# SPDX-License-Identifier: BUSL-1.1
"""The pages' helpers of the clusters' live state: «Площадки и кластеры», «Группы доступности».

Pages always render from the model (sites, clusters, nodes, groups come from the seed); since 1.39.0 their live state
is the integration API's (the console reads no EVI itself: test_stage39_architecture). For the controller's own
cluster the last monitor snapshot (local ``pvesh``, stored by the monitor) fills node and guest state when the
cluster does not answer; :func:`reason` takes the cluster's name off an error the page shows under it.
"""
from __future__ import annotations

from aiohttp import web

from tulpar import ext

from .. import topology
from . import data


def reason(cluster: str, text: str | None) -> str | None:
    """An error text without its «кластер «<name>»: » prefix — for places that already name the cluster."""
    prefix = f"кластер «{cluster}»: "
    return text[len(prefix):] if text and text.startswith(prefix) else text


def snapshot_for(request: web.Request, cfg: dict, cluster: str) -> dict | None:
    """The last monitor snapshot when it describes this cluster (the controller's own one)."""
    if cluster != topology.local_cluster(cfg):
        return None
    return data.latest(request)


def node_rows(cfg: dict, cl: dict, live: dict, snap: dict | None) -> list[dict]:
    """Nodes of a cluster with live state: API first, then the monitor snapshot, else «нет данных»."""
    nm = topology.node_map(cfg)
    api_nodes = {str(n.get("node")): n for n in live.get("nodes") or [] if isinstance(n, dict)}
    members = {str(n.get("name")): n for n in live.get("status") or [] if isinstance(n, dict)
               and n.get("type") == "node"}
    snap_nodes = {str(n.get("name")): n for n in (snap or {}).get("nodes") or []} if not live.get("ok") else {}
    availability = ext.module("ozek.availability")     # HA: a closed module (docs/STAGE17.md §4)
    maint = availability.maintenance_nodes(live.get("manager_status")) if live.get("ok") and availability else {}
    rows = []
    for name in cl["nodes"]:
        n = nm.get(name) or {"name": name}
        row = {"name": name, "ip": n.get("ip"), "site": n.get("site"), "zone": n.get("zone"),
               "head": name == cl.get("head"), "controller": bool(n.get("controller")),
               "status": "nodata", "cpu_pct": None, "mem_pct": None, "uptime": None, "maintenance": None,
               "source": None}
        if live.get("ok"):
            a = api_nodes.get(name)
            st = str((a or {}).get("status") or "unknown")
            if name in members and not int(members[name].get("online") or 0):
                st = "offline"
            row.update(status=st if st in ("online", "offline") else "unknown", source="api",
                       maintenance=maint.get(name))
            if a and a.get("maxmem"):
                row["cpu_pct"] = round(float(a.get("cpu") or 0) * 100, 1)
                row["mem_pct"] = round(100.0 * float(a.get("mem") or 0) / float(a["maxmem"]), 1)
                row["uptime"] = a.get("uptime")
        elif name in snap_nodes:
            s = snap_nodes[name]
            row.update(status=s.get("status") or "unknown", cpu_pct=s.get("cpu_pct"), mem_pct=s.get("mem_pct"),
                       uptime=s.get("uptime"), source="snapshot")
        rows.append(row)
    return rows


def quorate(live: dict, snap: dict | None) -> bool | None:
    for item in live.get("status") or []:
        if isinstance(item, dict) and item.get("type") == "cluster":
            return bool(int(item.get("quorate") or 0))
    if not live.get("ok") and snap:
        return (snap.get("cluster") or {}).get("quorate")
    return None
