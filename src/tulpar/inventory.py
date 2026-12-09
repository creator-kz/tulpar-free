# SPDX-License-Identifier: BUSL-1.1
"""Ansible inventory generation from the resolved model.

Group layout (stable contract, see docs/CONTRACTS.md):

  evi_nodes            all Proxmox VE nodes (hostvar ``node`` = resolved node dict with
                       ``site``/``zone``/``cluster``, hostvar ``cluster`` = its resolved
                       ``topology.clusters[]`` entry)
  evi_cluster_<name>   nodes of one PVE cluster, head first (dashes in the name → underscores)
  evi_site_<name>      nodes of one site (dashes → underscores)
  evi_controller       the single controller node (runs pvesh/qm/pct for guests)
  ceph_mons / ceph_mds nodes carrying Ceph monitors+managers / metadata servers (all clusters)
  tulpar_powerdns      PowerDNS guests     (hostvar ``guest`` = guest spec)
  tulpar_samba_ad      Samba AD DC guests
  tulpar_lb            HAProxy+keepalived guests
  tulpar_pbs           PBS guest (lxc) or external PBS host
  tulpar_k8s_cp        Kubernetes control-plane VMs
  tulpar_k8s_workers   Kubernetes worker VMs
  tulpar_k8s           children: tulpar_k8s_cp + tulpar_k8s_workers
  tulpar_ds_<kind>     VMs of the data services of one kind (postgresql, mariadb, redis, valkey, rabbitmq,
                       keycloak, openbao); hostvar ``guest`` = member spec (``guest.instance`` — its instance)
  tulpar_ds_i_<name>   VMs of one instance of a data service (dashes in the name → underscores)
  tulpar_ds            children: every tulpar_ds_<kind>
  tulpar_guests        children: every tulpar_* guest group

Variables ``tulpar`` (resolved model) and ``tulpar_secrets`` are passed as
extra-vars files by the runner, not stored in the inventory.
"""
from __future__ import annotations

import copy
import socket
from typing import Any

from . import ext

SSH_KEY = "/etc/tulpar/ssh/id_ed25519"
KNOWN_HOSTS = "/var/lib/tulpar/known_hosts"


def _local_names() -> set[str]:
    names = {"localhost", socket.gethostname(), socket.gethostname().split(".")[0]}
    return names


def group_name(prefix: str, name: str) -> str:
    """Ansible group for a cluster/site: ``evi_cluster_c-1`` → ``evi_cluster_c_1``."""
    return f"{prefix}_{name.replace('-', '_')}"


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def build(config: dict[str, Any], *, ssh_key: str = SSH_KEY, known_hosts: str = KNOWN_HOSTS,
          local_controller: bool | None = None) -> dict[str, Any]:
    comps = config["components"]
    clusters = (config.get("topology") or {}).get("clusters") or []
    cluster_of = {name: c for c in clusters for name in c["nodes"]}
    if local_controller is None:
        local_controller = config["controller"] in _local_names()
    nodes = {}
    # controller first: serial plays (cluster create/join) rely on inventory order; every other
    # cluster's head is its first node in this order as well
    ordered = sorted(config["nodes"], key=lambda n: (n["name"] != config["controller"], n["index"]))
    for n in ordered:
        hv: dict[str, Any] = {"ansible_host": n["ip"], "node": n}
        if n["name"] in cluster_of:
            # a copy per host: the YAML inventory stays free of anchors/aliases
            hv["cluster"] = copy.deepcopy(cluster_of[n["name"]])
        if local_controller and n["name"] == config["controller"]:
            hv["ansible_connection"] = "local"
        nodes[n["name"]] = hv
    inv: dict[str, Any] = {
        "all": {
            "vars": {
                "ansible_user": "root",
                "ansible_ssh_private_key_file": ssh_key,
                "ansible_ssh_common_args": (f"-o StrictHostKeyChecking=accept-new "
                                            f"-o UserKnownHostsFile={known_hosts} -o ConnectTimeout=10"),
                "ansible_python_interpreter": "/usr/bin/python3",
            },
            "children": {},
        }
    }
    ch = inv["all"]["children"]
    ch["evi_nodes"] = {"hosts": nodes}
    for c in clusters:
        ch[group_name("evi_cluster", c["name"])] = {"hosts": {name: {} for name in c["nodes"]}}
    for s in config.get("sites") or []:
        ch[group_name("evi_site", s["name"])] = {"hosts": {name: {} for name in s["nodes"]}}
    ch["evi_controller"] = {"hosts": {config["controller"]: {}}}
    ceph = comps["ceph"]
    # one Ceph cluster per PVE cluster: MONs/MDS of every cluster (legacy keys = the first cluster)
    mons = _unique([m for c in clusters for m in c["ceph"]["mons"]]) if clusters else ceph["mons"]
    mds = _unique([m for c in clusters for m in c["ceph"]["mds"]]) if clusters else ceph["mds"]
    ch["ceph_mons"] = {"hosts": {m: {} for m in (mons if ceph["enabled"] else [])}}
    ch["ceph_mds"] = {"hosts": {m: {} for m in (mds if ceph["enabled"] and ceph["cephfs"]["enabled"] else [])}}

    def guest_hosts(guests: list[dict]) -> dict:
        return {g["name"]: {"ansible_host": g["ip"], "guest": g} for g in guests}

    groups: dict[str, dict] = {}
    groups["tulpar_powerdns"] = guest_hosts(comps["powerdns"]["instances"] if comps["powerdns"]["enabled"] else [])
    groups["tulpar_samba_ad"] = guest_hosts(comps["samba_ad"]["instances"] if comps["samba_ad"]["enabled"] else [])
    groups["tulpar_lb"] = guest_hosts(comps["lb"]["instances"] if comps["lb"]["enabled"] else [])
    pbs = comps["pbs"]
    if pbs["enabled"] and pbs["mode"] == "lxc" and pbs["instance"]:
        groups["tulpar_pbs"] = guest_hosts([pbs["instance"]])
    elif pbs["enabled"] and pbs["mode"] == "external":
        groups["tulpar_pbs"] = {"pbs-external": {"ansible_host": pbs["external_host"], "guest": None}}
    else:
        groups["tulpar_pbs"] = {}
    dv = comps["devops"]
    groups["tulpar_k8s_cp"] = guest_hosts(dv["control_planes"] if dv["enabled"] else [])
    groups["tulpar_k8s_workers"] = guest_hosts(dv["workers"] if dv["enabled"] else [])
    dsv = ext.module("tulpar.dataservices")       # the data services: a closed module (docs/STAGE17.md §4)
    KINDS, safe = (dsv.KINDS, dsv.safe) if dsv is not None else ((), str)  # noqa: N806 - the module's names
    ds = comps.get("dataservices") or {}
    instances = ds.get("instances") or [] if (ds.get("enabled") and dsv is not None) else []
    for kind in KINDS:
        groups[f"tulpar_ds_{kind}"] = guest_hosts([m for i in instances if i["kind"] == kind for m in i["members"]])
    for g, hosts in groups.items():
        ch[g] = {"hosts": hosts}
    for i in instances:
        ch[f"tulpar_ds_i_{safe(i['name'])}"] = {"hosts": {m["name"]: {} for m in i["members"]}}
    ch["tulpar_k8s"] = {"children": {"tulpar_k8s_cp": {}, "tulpar_k8s_workers": {}}}
    ch["tulpar_ds"] = {"children": {f"tulpar_ds_{kind}": {} for kind in KINDS}}
    ch["tulpar_guests"] = {"children": {g: {} for g in groups}}
    return inv
