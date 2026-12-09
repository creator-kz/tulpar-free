#!/usr/bin/python3
# SPDX-License-Identifier: BUSL-1.1
"""Find disks that are safe to turn into Ceph OSDs (never touches anything)."""
from __future__ import annotations

DOCUMENTATION = r"""
module: ceph_disks
short_description: List empty, unused block devices suitable for Ceph OSDs (and fast devices for DB/WAL)
options:
  devices: {type: raw, default: auto, description: "auto" or an explicit list of /dev paths to validate}
  min_size_gb: {type: int, default: 50}
  include_rotational: {type: bool, default: true}
  device_class: {type: str, default: auto, choices: [auto, hdd, ssd, nvme]}
notes:
  - candidates - empty disks that pass every filter (they become OSDs); rejected - disks considered and why not.
  - free_fast - empty SSD/NVMe disks that are not candidates only because of the selection (not listed in devices,
    other device_class, below min_size_gb): usable for DB/WAL of HDD OSDs (Ceph profile, docs/STAGE2.md §5).
  - db_vgs - SSD/NVMe disks that already carry a Ceph DB/WAL volume group created by pveceph (ceph-* VG holding only
    osd-db-*/osd-wal-* volumes) with its free space, so HDDs added later can put their DB there too.
"""

import json
import os

from ansible.module_utils.basic import AnsibleModule

SKIP_PREFIX = ("loop", "ram", "zram", "sr", "rbd", "nbd", "md", "dm-", "drbd", "fd")
# reasons that only come from the selection (not from the disk being in use): such fast disks stay usable for DB/WAL
SOFT = ("smaller than", "rotational excluded", "class ")


def holders(name: str) -> list[str]:
    try:
        return os.listdir(f"/sys/block/{name}/holders")
    except OSError:
        return []


def classify(dev: dict) -> str:
    if dev.get("tran") == "nvme" or dev["name"].startswith("nvme"):
        return "nvme"
    return "hdd" if str(dev.get("rota")) in ("1", "True", "true") else "ssd"


def _report(data: dict, key: str) -> list[dict]:
    out = []
    for rep in (data or {}).get("report") or []:
        out += rep.get(key) or []
    return out


def db_vgs(tree: list[dict], pvs: dict | None, lvs: dict | None) -> list[dict]:
    """Fast whole disks carrying a pveceph DB/WAL volume group: [{path, vg, free_bytes, class, dbs}]."""
    disks = {d["name"]: d for d in tree if d.get("type") == "disk"}
    vgs: dict[str, dict] = {}
    for pv in _report(pvs, "pv"):
        vg = pv.get("vg_name") or ""
        e = vgs.setdefault(vg, {"pvs": [], "free": 0})
        e["pvs"].append(pv.get("pv_name"))
        try:
            e["free"] = int(str(pv.get("vg_free") or "0").rstrip("B"))
        except ValueError:
            e["free"] = 0
    names: dict[str, list[str]] = {}
    for lv in _report(lvs, "lv"):
        names.setdefault(lv.get("vg_name") or "", []).append(lv.get("lv_name") or "")
    out = []
    for vg, e in sorted(vgs.items()):
        lvn = names.get(vg) or []
        if not vg.startswith("ceph-") or len(e["pvs"]) != 1 or not lvn or \
                not all(n.startswith(("osd-db-", "osd-wal-")) for n in lvn):
            continue
        d = disks.get(os.path.basename(str(e["pvs"][0])))
        if d is None or classify(d) == "hdd":
            continue
        out.append({"path": e["pvs"][0], "vg": vg, "free_bytes": e["free"], "class": classify(d), "dbs": len(lvn)})
    return out


def scan(tree: list[dict], params: dict, holders_of=holders, pvs: dict | None = None, lvs: dict | None = None) -> dict:
    """Classify the lsblk tree: {candidates, rejected, free_fast, db_vgs}."""
    root_disks = set()
    for d in tree:
        for c in d.get("children") or []:
            stack = [c]
            while stack:
                x = stack.pop()
                if x.get("mountpoint") in ("/", "/boot", "/boot/efi") or x.get("fstype") in ("zfs_member", "LVM2_member"):
                    root_disks.add(d["name"])
                stack += x.get("children") or []
    wanted = None if params.get("devices") in ("auto", None) else {os.path.realpath(x) for x in params["devices"]}
    candidates, rejected, free_fast = [], [], []
    for d in tree:
        name, path = d["name"], d.get("path") or f"/dev/{d['name']}"
        if d.get("type") != "disk" or name.startswith(SKIP_PREFIX):
            continue
        selected = wanted is None or os.path.realpath(path) in wanted
        reasons = []
        if str(d.get("rm")) in ("1", "True", "true"):
            reasons.append("removable")
        if str(d.get("ro")) in ("1", "True", "true"):
            reasons.append("read-only")
        if d.get("children"):
            reasons.append("has partitions/holders")
        if d.get("fstype"):
            reasons.append(f"signature {d['fstype']}")
        if d.get("mountpoint"):
            reasons.append("mounted")
        if holders_of(name):
            reasons.append("in use (holders)")
        if name in root_disks:
            reasons.append("system disk")
        size = int(d.get("size") or 0)
        size_gb = size / 1024 ** 3
        if size_gb < params["min_size_gb"]:
            reasons.append(f"smaller than {params['min_size_gb']} GB")
        cls = classify(d)
        if cls == "hdd" and not params["include_rotational"]:
            reasons.append("rotational excluded")
        if params["device_class"] != "auto" and cls != params["device_class"]:
            reasons.append(f"class {cls} != {params['device_class']}")
        entry = {"path": path, "name": name, "size_gb": round(size_gb, 1), "size_bytes": size, "class": cls,
                 "model": d.get("model"), "serial": d.get("serial")}
        if selected and not reasons:
            candidates.append(entry)
            continue
        if selected:
            rejected.append(dict(entry, reasons=reasons))
        if cls != "hdd" and all(r.startswith(SOFT) for r in reasons):
            free_fast.append(entry)
    if wanted is not None:
        missing = wanted - {os.path.realpath(c["path"]) for c in candidates + rejected}
        for m in sorted(missing):
            rejected.append({"path": m, "reasons": ["not found"]})
    return {"candidates": candidates, "rejected": rejected, "free_fast": free_fast, "db_vgs": db_vgs(tree, pvs, lvs)}


def main():
    module = AnsibleModule(argument_spec={
        "devices": {"type": "raw", "default": "auto"},
        "min_size_gb": {"type": "int", "default": 50},
        "include_rotational": {"type": "bool", "default": True},
        "device_class": {"type": "str", "default": "auto", "choices": ["auto", "hdd", "ssd", "nvme"]},
    }, supports_check_mode=True)
    rc, out, err = module.run_command(
        ["lsblk", "-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,ROTA,TRAN,MOUNTPOINT,FSTYPE,RM,RO,MODEL,SERIAL,WWN"])
    if rc != 0:
        module.fail_json(msg=f"lsblk failed: {err}")
    tree = json.loads(out)["blockdevices"]
    lvm = []
    for argv in (["pvs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "pv_name,vg_name,vg_free"],
                 ["lvs", "--reportformat", "json", "-o", "lv_name,vg_name"]):
        rc, out, _err = module.run_command(argv)
        try:
            lvm.append(json.loads(out) if rc == 0 else None)
        except ValueError:
            lvm.append(None)
    module.exit_json(changed=False, **scan(tree, module.params, pvs=lvm[0], lvs=lvm[1]))


if __name__ == "__main__":
    main()
