# SPDX-License-Identifier: BUSL-1.1
"""Jinja2 filters of the role backup (docs/STAGE9.md §1): what each node prepares and defines."""
from __future__ import annotations


def _b(tulpar: dict) -> dict:
    comps = (tulpar or {}).get("components") or {}
    return (tulpar or {}).get("backup") or {} if (comps.get("backup") or {}).get("enabled") else {}


def _cluster_of(tulpar: dict) -> dict[str, str]:
    return {n["name"]: n.get("cluster") or "" for n in (tulpar or {}).get("nodes") or []}


def tulpar_backup_luns(tulpar: dict, host: str) -> list[dict]:
    """LUN repositories of this node: ``tulpar backup lun setup``."""
    return [{"name": r["name"], "device": r["device"]} for r in _b(tulpar).get("repositories") or []
            if r["type"] == "lun" and r.get("node") == host]


def tulpar_backup_dirs(tulpar: dict, host: str) -> list[str]:
    return [r["path"] for r in _b(tulpar).get("repositories") or [] if r["type"] == "dir" and r.get("node") == host]


def tulpar_backup_tape(tulpar: dict, host: str) -> bool:
    return any(t["type"] == "tape" and t.get("node") == host for t in _b(tulpar).get("targets") or [])


def tulpar_backup_storages(tulpar: dict, host: str) -> list[dict]:
    """EVI storages (content backup) this node defines: storage.cfg is per cluster, so the first node of each cluster
    defines the repositories of its nodes (NFS/SMB without nodes — in every cluster)."""
    cl = _cluster_of(tulpar)
    by: dict[str, list[str]] = {}
    for n in (tulpar or {}).get("nodes") or []:
        by.setdefault(cl[n["name"]], []).append(n["name"])
    mine = cl.get(host)
    if mine is None or by.get(mine, [None])[0] != host:
        return []
    members = set(by[mine])
    out = []
    for r in _b(tulpar).get("repositories") or []:
        nodes = [n for n in r.get("nodes") or [] if n in members]
        if r.get("nodes") and not nodes:
            continue
        p: dict = {"content": "backup"}
        if r["type"] in ("dir", "lun"):
            p.update(type="dir", path=r["path"], shared=0)
            if r["type"] == "lun":
                p["is_mountpoint"] = "yes"
            else:
                p["mkdir"] = 1
        elif r["type"] == "nfs":
            p.update(type="nfs", server=r["server"], export=r["export"], path=f"/mnt/pve/{r['name']}")
            if r.get("options"):
                p["options"] = r["options"]
        else:
            p.update(type="cifs", server=r["server"], share=r["share"])
            if r.get("username"):
                p["username"] = r["username"]
            if r.get("domain"):
                p["domain"] = r["domain"]
        if nodes:
            p["nodes"] = ",".join(nodes)
        out.append({"storage": r["name"], "type": r["type"], "params": p,
                    "secret": f"backup_smb_{r['name'].replace('-', '_')}" if r["type"] == "smb" and
                    r.get("username") else None})
    return out


def tulpar_backup_here(tulpar: dict, host: str) -> list[str]:
    """Repositories that must be active on this node (their nodes; NFS/SMB without nodes — every node)."""
    return [r["name"] for r in _b(tulpar).get("repositories") or []
            if host in (r.get("nodes") or []) or (r.get("shared") and not r.get("nodes"))]


def tulpar_backup_tapes(tulpar: dict, host: str) -> list[dict]:
    return [t for t in _b(tulpar).get("targets") or [] if t["type"] == "tape" and t.get("node") == host]


def tulpar_backup_s3(tulpar: dict, host: str) -> list[dict]:
    """S3 targets checked from this node (their copy node)."""
    return [t for t in _b(tulpar).get("targets") or [] if t["type"] == "s3" and t.get("node") == host]


def tulpar_backup_secret_name(name: str, kind: str = "s3") -> str:
    return f"backup_{kind}_{str(name).replace('-', '_')}"


class FilterModule:
    def filters(self):
        return {
            "tulpar_backup_luns": tulpar_backup_luns,
            "tulpar_backup_dirs": tulpar_backup_dirs,
            "tulpar_backup_tape": tulpar_backup_tape,
            "tulpar_backup_storages": tulpar_backup_storages,
            "tulpar_backup_s3": tulpar_backup_s3,
            "tulpar_backup_here": tulpar_backup_here,
            "tulpar_backup_tapes": tulpar_backup_tapes,
            "tulpar_backup_secret_name": tulpar_backup_secret_name,
        }
