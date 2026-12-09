# SPDX-License-Identifier: BUSL-1.1
"""Jinja2 filters of the role hoststore (HostStore SDS on EVI nodes)."""
from __future__ import annotations

import re


def _hs(tulpar: dict) -> dict:
    hs = ((tulpar or {}).get("components") or {}).get("hoststore") or {}
    return hs if hs.get("enabled") else {}


def tulpar_hoststore_node(tulpar: dict, host: str) -> dict | None:
    """The spec of this node for `tulpar hoststore setup` (None — no HostStore here)."""
    for n in _hs(tulpar).get("nodes") or []:
        if n["name"] == host:
            return {"id": n["id"], "lab": n["lab"], "log": n["log"], "hdd": n["hdd"], "ec": n["ec"],
                    "ec_auto": n["ec_auto"]}
    return None


def tulpar_hoststore_owned(tulpar: dict, host: str) -> dict | None:
    """The EVI storage this node defines: the first HostStore node of each cluster, for the HostStore nodes of that
    cluster (storage.cfg is cluster-wide)."""
    hs = _hs(tulpar)
    by_cluster: dict[str, list[str]] = {}
    for n in hs.get("nodes") or []:
        by_cluster.setdefault(n.get("cluster") or "", []).append(n["name"])
    for cluster, names in by_cluster.items():
        if names[0] == host:
            return {"storage_id": hs["storage_id"], "nodes": names, "cluster": cluster}
    return None


def tulpar_hoststore_users_pattern(storage_id: str) -> str:
    """grep -E pattern of guest config lines with a disk on the storage (`scsi0: hoststore:vm-…`)."""
    return rf"(^|[ ,=]){re.escape(storage_id)}:"


class FilterModule:
    def filters(self):
        return {
            "tulpar_hoststore_node": tulpar_hoststore_node,
            "tulpar_hoststore_owned": tulpar_hoststore_owned,
            "tulpar_hoststore_users_pattern": tulpar_hoststore_users_pattern,
        }
