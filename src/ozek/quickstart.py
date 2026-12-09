# SPDX-License-Identifier: BUSL-1.1
"""«Быстрый старт» (docs/STAGE15.md §5) — the cluster in four cards, as vCenter's Cluster Quickstart: nodes, networks,
storage, HA and DRS. Each card reads what the nodes have (their network ports with links and speeds from the node
reports, their disks free for data from EVI), proposes a configuration, checks what the administrator changed and
writes it into the seed; the deployment applies it. This module plans and checks; it talks to nothing.
"""
from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any

FAST = 10_000          # Mbit/s: a port this fast or faster is good for VMs and storage
CEPH_MIN_NODES = 3
CEPH_MIN_DISK = 100 * 10**9
BOND_MODES = ("active-backup", "802.3ad", "balance-alb")
NIC_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$")


# --- facts ------------------------------------------------------------------------------------------------------------

def ports_of(hw: dict | None) -> list[dict]:
    """Physical network ports of a node from its normalized hardware report (ozek.nodereports.hardware_view)."""
    out = []
    for n in (hw or {}).get("nics") or []:
        name = str(n.get("name") or "")
        if n.get("vf") or not NIC_RE.fullmatch(name) or name.startswith(("vmbr", "bond", "veth", "tap", "fwbr", "fwln",
                                                                     "fwpr", "lo")):
            continue
        out.append({"name": name, "link": n.get("link"), "speed": n.get("speed_mbps") or n.get("max_speed_mbps"),
                    "master": n.get("master"), "mtu": n.get("mtu")})
    return out


def common_ports(nodes: dict[str, list[dict]]) -> list[dict]:
    """The port names every node has (the seed names one layout for all), with what each node says of them:
    [{"name", "up": nodes with link, "down": nodes without, "speed": the lowest speed, "uses": masters seen}]."""
    if not nodes:
        return []
    names = set.intersection(*({p["name"] for p in ps} for ps in nodes.values()))
    out = []
    for name in names:
        rows = [next(p for p in ps if p["name"] == name) for ps in nodes.values()]
        speeds = [r["speed"] for r in rows if r.get("speed")]
        out.append({"name": name,
                    "up": sorted(n for n, ps in nodes.items() if next(p for p in ps if p["name"] == name).get("link")),
                    "down": sorted(n for n, ps in nodes.items()
                                   if next(p for p in ps if p["name"] == name).get("link") is False),
                    "speed": min(speeds) if speeds else None,
                    "uses": sorted({str(r.get("master")) for r in rows if r.get("master")})})
    return sorted(out, key=lambda p: (-(p["speed"] or 0), p["name"]))


def propose_network(nodes: dict[str, list[dict]]) -> dict:
    """Two fast ports with a link on every node become a bond under vmbr0 (VMs, Ceph and migration as VLANs on it);
    one — the uplink; none — the network stays as the installer made it."""
    ports = common_ports(nodes)
    total = len(nodes)
    ok = [p for p in ports if len(p["up"]) == total and (p["speed"] or 0) >= FAST]
    if len(ok) < 2:
        ok_any = [p for p in ports if len(p["up"]) == total]
        if len(ok_any) >= 2 and not ok:
            ok = ok_any
    notes = []
    if len(ok) >= 2:
        same = [p for p in ok if p["speed"] == ok[0]["speed"]][:2]
        pick = same if len(same) == 2 else ok[:2]
        prop = {"bond": [p["name"] for p in pick], "mode": "active-backup", "uplink": None}
        if (pick[0]["speed"] or 0) < FAST:
            notes.append("порты медленнее 10 Гбит/с: для Ceph и миграции ВМ лучше 10 Гбит/с и быстрее")
    elif len(ok) == 1:
        prop = {"bond": [], "mode": None, "uplink": ok[0]["name"]}
        notes.append(f"связь на всех узлах есть только у порта {ok[0]['name']}: без резервирования сети")
    else:
        prop = {"bond": [], "mode": None, "uplink": None}
        notes.append("нет порта со связью на всех узлах — проверьте кабели и порты коммутатора")
    half = [p["name"] for p in ports if p["up"] and len(p["up"]) < total]
    if half:
        names = ", ".join(half)
        notes.append(f"связь есть не на всех узлах: {names}")
    return {"ports": ports, **prop, "mtu": 1500, "notes": notes}


# --- the network form -----------------------------------------------------------------------------------------------

def _net(v: str) -> ipaddress.IPv4Network | None:
    try:
        n = ipaddress.IPv4Network(v.strip(), strict=True)
    except ValueError:
        return None
    return n if 8 <= n.prefixlen <= 30 else None


def check_network(form: dict[str, str], nodes: dict[str, list[dict]], seed: dict) -> tuple[dict, dict[str, str]]:
    """The answers of the network card → (the plan, refusals by field)."""
    e: dict[str, str] = {}
    names = {p["name"] for p in common_ports(nodes)}
    bond = [x for x in re.split(r"[\s,]+", form.get("bond", "").strip()) if x]
    uplink = form.get("uplink", "").strip()
    mode = form.get("mode", "active-backup").strip() or "active-backup"
    if bond:
        bad = [x for x in bond if x not in names]
        if bad:
            e["bond"] = f"порта {', '.join(bad)} нет на всех узлах (есть: {', '.join(sorted(names)) or '—'})"
        elif len(set(bond)) != len(bond) or len(bond) < 2:
            e["bond"] = "в агрегат (bond) входят не меньше двух разных портов"
        if mode not in BOND_MODES:
            e["mode"] = "режим агрегата: active-backup, 802.3ad (LACP) или balance-alb"
    elif uplink and uplink not in names:
        e["uplink"] = f"порта {uplink} нет на всех узлах"
    try:
        mtu = int(form.get("mtu") or 1500)
        if not 1280 <= mtu <= 9216:
            raise ValueError
    except ValueError:
        e["mtu"] = "MTU — от 1280 до 9216"
        mtu = 1500
    mgmt = _net((seed.get("network") or {}).get("management", {}).get("cidr", "") or "0.0.0.0/32")
    nets: dict[str, tuple[ipaddress.IPv4Network, int | None]] = {}
    vlans: dict[int, str] = {}
    mv = (seed.get("network") or {}).get("management", {}).get("vlan")
    if mv:
        vlans[int(mv)] = "management"
    for key, label in (("ceph_public", "Ceph (публичная)"), ("ceph_cluster", "Ceph (репликация)"),
                       ("migration", "миграция ВМ")):
        cidr = form.get(f"{key}_cidr", "").strip()
        vlan_raw = form.get(f"{key}_vlan", "").strip()
        if not cidr and not vlan_raw:
            continue
        n = _net(cidr)
        if n is None:
            e[f"{key}_cidr"] = f"{label}: подсеть вида 10.20.0.0/24 (маска от /8 до /30)"
            continue
        if mgmt and n.overlaps(mgmt):
            e[f"{key}_cidr"] = f"{label}: подсеть пересекается с сетью управления {mgmt}"
            continue
        clash = next((k for k, (m, _v) in nets.items() if m.overlaps(n)), None)
        if clash:
            e[f"{key}_cidr"] = f"{label}: подсеть пересекается с другой сетью этой карточки"
            continue
        vlan = None
        if vlan_raw:
            try:
                vlan = int(vlan_raw)
                if not 2 <= vlan <= 4094:
                    raise ValueError
            except ValueError:
                e[f"{key}_vlan"] = "VLAN — число от 2 до 4094"
                continue
            if vlan in vlans:
                e[f"{key}_vlan"] = f"VLAN {vlan} уже занят ({vlans[vlan]})"
                continue
            vlans[vlan] = key
        nets[key] = (n, vlan)
    vm_vlans = []
    for part in re.split(r"[\s,]+", form.get("vm_vlans", "").strip()):
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,4})(?:-(\d{1,4}))?", part)
        if not m or not all(2 <= int(x) <= 4094 for x in m.groups() if x) or \
                (m.group(2) and int(m.group(2)) < int(m.group(1))):
            e["vm_vlans"] = "VLAN ВМ: номера и диапазоны от 2 до 4094 через запятую (100, 200-210)"
            break
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        taken = [v for v in vlans if lo <= v <= hi]
        if taken:
            e["vm_vlans"] = f"VLAN {taken[0]} уже занят ({vlans[taken[0]]})"
            break
        vm_vlans.append(part)
    plan = {"bond": bond, "mode": mode if bond else None, "uplink": None if bond else (uplink or None), "mtu": mtu,
            "nets": {k: {"cidr": str(n), **({"vlan": v} if v else {})} for k, (n, v) in nets.items()},
            "vm_vlans": vm_vlans}
    return plan, e


def apply_network(seed: dict, plan: dict, nodes: list[str]) -> dict:
    """The seed with the plan: the same uplink layout on every node of the card, the networks, the VLANs of VMs."""
    s = copy.deepcopy(seed)
    for n in s.get("nodes") or []:
        if n.get("name") not in nodes:
            continue
        if plan["bond"]:
            n["interfaces"] = {"bond": {"slaves": list(plan["bond"]), "mode": plan["mode"],
                                        **({"mtu": plan["mtu"]} if plan["mtu"] != 1500 else {})}}
        elif plan["uplink"]:
            n["interfaces"] = {"uplink": plan["uplink"]}
    net = s.setdefault("network", {})
    if plan["mtu"] != 1500:
        net.setdefault("management", {})["mtu"] = plan["mtu"]
    for key, val in plan["nets"].items():
        net[key] = dict(val)
    if plan["vm_vlans"]:
        sdn = s.setdefault("components", {}).setdefault("sdn", {})
        sdn["enabled"] = True
        have = [str(v) if not isinstance(v, dict) else str(v.get("id")) for v in sdn.get("vlans") or []]
        sdn["vlans"] = list(sdn.get("vlans") or []) + [v for v in plan["vm_vlans"] if v not in have]
    return s


# --- storage --------------------------------------------------------------------------------------------------------

def free_disks(pve_disks: list[dict]) -> list[dict]:
    """Disks EVI reports as unused (/nodes/<node>/disks/list without «used»), with their kind."""
    out = []
    for d in pve_disks or []:
        if d.get("used") or str(d.get("devpath", "")).startswith(("/dev/zd", "/dev/rbd", "/dev/nbd")):
            continue
        kind = str(d.get("type") or "").lower()
        if kind == "usb":          # a stick or a removable disk is no disk of Ceph
            continue
        kind = {"nvme": "nvme", "ssd": "ssd", "hdd": "hdd"}.get(kind, "unknown")
        out.append({"dev": d.get("devpath"), "size": int(d.get("size") or 0), "kind": kind,
                    "model": d.get("model") or "", "health": d.get("health")})
    return out


def propose_storage(disks: dict[str, list[dict]], unread: dict[str, str] | None = None) -> dict:
    """Ceph when three nodes or more each have a free disk of 100 GB or more (all-flash: SSD/NVMe; HDD with their
    DB on SSD when both are there); otherwise local storage of each node — and why. ``unread``: nodes whose disks
    EVI did not list — no Ceph is proposed over disks nobody has seen."""
    if unread:
        names = ", ".join(sorted(unread))
        return {"kind": "local", "osds": {}, "raw": 0, "usable": 0, "device_class": None, "db_wal": None,
                "notes": [f"диски узлов {names} не прочитаны — Ceph предлагается, когда видны диски всех узлов"]}
    n = len(disks)
    usable = {node: [d for d in ds if d["size"] >= CEPH_MIN_DISK and d.get("health") not in ("FAILED",)]
              for node, ds in disks.items()}
    with_disks = [node for node, ds in usable.items() if ds]
    raw = sum(d["size"] for ds in usable.values() for d in ds)
    kinds = {d["kind"] for ds in usable.values() for d in ds}
    notes = []
    if n >= CEPH_MIN_NODES and len(with_disks) == n:
        flash = kinds <= {"ssd", "nvme"}
        cls = "nvme" if kinds == {"nvme"} else ("ssd" if flash else ("hdd" if kinds == {"hdd"} else "auto"))
        if not flash and "hdd" in kinds and kinds & {"ssd", "nvme"}:
            notes.append("HDD и SSD/NVMe вместе: база OSD (DB/WAL) HDD — на SSD/NVMe того же узла")
        sizes = [sum(d["size"] for d in ds) for ds in usable.values()]
        if max(sizes) > 2 * min(sizes):
            notes.append("ёмкость дисков узлов различается больше чем вдвое: Ceph заполнит меньший узел первым")
        return {"kind": "ceph", "osds": {k: [d["dev"] for d in v] for k, v in usable.items()}, "raw": raw,
                "usable": raw // 3, "device_class": cls, "db_wal": "auto" if "hdd" in kinds and len(kinds) > 1 else
                "off", "notes": notes}
    if n < CEPH_MIN_NODES:
        notes.append(f"для Ceph нужно не меньше {CEPH_MIN_NODES} узлов (сейчас {n}): диски ВМ — локальные")
    else:
        missing = sorted(set(disks) - set(with_disks))
        names = ", ".join(missing)
        notes.append(f"нет свободного диска от 100 ГБ на узлах {names}: диски ВМ — локальные")
    return {"kind": "local", "osds": {}, "raw": raw, "usable": 0, "device_class": None, "db_wal": None,
            "notes": notes}


def apply_storage(seed: dict, plan: dict, kind: str) -> dict:
    s = copy.deepcopy(seed)
    comps = s.setdefault("components", {})
    if kind == "ceph":
        c = comps.setdefault("ceph", {})
        c["enabled"] = True
        osd = c.setdefault("osd", {})
        osd["devices"] = "auto"
        if plan.get("device_class"):
            osd["device_class"] = plan["device_class"]
        if plan.get("db_wal"):
            osd["db_wal"] = plan["db_wal"]
        s.setdefault("guests", {})["storage"] = "auto"
    elif kind == "local" and comps.get("ceph", {}).get("enabled"):
        # never here: Ceph is switched off in «Компоненты», where its dependents (disks of guests) are checked
        raise ValueError("Ceph включён: отключают его в «Компоненты» → «Ceph» — там проверяется, что на нём нет "
                         "дисков ВМ")
    return s


# --- HA and DRS -----------------------------------------------------------------------------------------------------

def propose_ha(n_nodes: int, shared: bool) -> dict:
    notes = []
    ha = n_nodes >= 3 and shared
    if n_nodes < 3:
        notes.append("HA нужно не меньше трёх узлов (кворум)")
    elif not shared:
        notes.append("HA перезапускает ВМ на другом узле, только если их диски на общем хранилище (Ceph, СХД)")
    return {"ha": ha, "drs": n_nodes >= 2, "automation": "partial" if n_nodes >= 2 else "manual", "notes": notes}


def apply_ha(seed: dict, *, ha: bool, drs: bool, automation: str) -> dict:
    if automation not in ("manual", "partial", "full"):
        raise ValueError("режим DRS: manual, partial или full")
    s = copy.deepcopy(seed)
    s.setdefault("guests", {})["ha"] = bool(ha)
    d = s.setdefault("drs", {})
    d["enabled"] = bool(drs)
    d["automation"] = automation
    return s


# --- the cards ------------------------------------------------------------------------------------------------------

def cards(seed: dict, *, members: dict[str, bool], provisioning: list[dict], shared_storage: bool) -> list[dict]:
    """The state of the four cards: todo (not set up), done, attention (set up, but something needs a look)."""
    nodes = [n.get("name") for n in seed.get("nodes") or []]
    online = [n for n in nodes if members.get(n)]
    failing = [r for r in provisioning if r.get("state") == "failed" or (r.get("ap") or {}).get("status") in
               ("failed", "blocked")]
    busy = [r for r in provisioning if r.get("state") in ("approved", "installing", "installed", "joining", "burnin")]
    out = []
    st = "attention" if failing or len(online) < len(nodes) else ("done" if len(nodes) >= 3 else "todo")
    # pieces joined with «; » — each a message of its own, said in its turn where shown (one glued to the «; » before it
    # matched no msgid: «готовятся 2» stayed Russian in every language — the sweep of 1.18.0)
    parts = [f"узлов в кластере {len(online)} из {len(nodes)}"]
    if busy:
        parts.append(f"готовятся {len(busy)}")
    if failing:
        parts.append(f"требуют внимания {len(failing)}")
    out.append({"id": "nodes", "title": "Узлы", "state": st, "summary": "; ".join(parts)})
    has_layout = any((n.get("interfaces") or {}) for n in seed.get("nodes") or [])
    nets = [k for k in ("ceph_public", "ceph_cluster", "migration") if (seed.get("network") or {}).get(k)]
    out.append({"id": "network", "title": "Сети", "state": "done" if has_layout or nets else "todo",
                "summary": ("агрегат портов и " if has_layout else "") + (", ".join(nets) or "одна сеть управления")})
    comps = seed.get("components") or {}
    store = "Ceph" if comps.get("ceph", {}).get("enabled") else \
        ("HostStore" if comps.get("hoststore", {}).get("enabled") else None)
    out.append({"id": "storage", "title": "Хранилище", "state": "done" if store else "todo",
                "summary": store or "только локальные диски узлов"})
    drs = seed.get("drs") or {}
    ha = (seed.get("guests") or {}).get("ha")
    st = "done" if (ha or drs.get("enabled")) else "todo"
    if ha and not shared_storage and not store:
        st = "attention"
    # what the platform does with the seed as it is (not set: the defaults of the resolver — both on; HA with three
    # nodes and more), so that the summary is never «выключена» for what is on
    ha_eff = (True if ha is None else bool(ha)) and len(nodes) >= 3
    drs_eff = bool(drs.get("enabled", True))
    mode = drs.get("automation", "manual")
    if drs_eff:
        text = f"HA включена, DRS включён ({mode})" if ha_eff else f"HA выключена, DRS включён ({mode})"
    else:
        text = "HA включена, DRS выключен" if ha_eff else "HA выключена, DRS выключен"
    defaults = ha is None and "enabled" not in drs          # what the platform does without a word in the seed
    out.append({"id": "ha", "title": "HA и DRS", "state": st,
                "summary": f"по умолчанию: {text}" if defaults else text})
    return out


def summary_of(card: dict[str, Any]) -> str:
    return f"{card['title']}: {card['summary']}"
