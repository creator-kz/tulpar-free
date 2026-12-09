# SPDX-License-Identifier: BUSL-1.1
"""Jinja2 filters of the IPAM of the SDN fabric (check/sdn.yml IPAM-01, docs/ru/FABRIC.md §12).

Input: the IPAM section of the resolved model (``tulpar.components.sdn.fabric.ipam``) and, per cluster, a dump of its
guests' configurations read on the cluster's head (``### <path>`` then the lines of the current configuration, no
snapshots). The adapters are parsed as the console does (ozek.ipamops.guest_nics: static addressing —
``ipconfigN`` of a VM, ``ip=`` of a container). Self-contained: filter plugins import nothing of the platform.
Messages are Russian (they end up in the acceptance protocol).
"""
from __future__ import annotations

import ipaddress
import re

_HEAD_RE = re.compile(r"^### /etc/pve/nodes/([^/]+)/(qemu-server|lxc)/(\d+)\.conf$")
_NET_RE = re.compile(r"^net(\d{1,2})$")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")


def _confs(dump: str | None) -> list[dict]:
    """[{node, kind, vmid, conf}] of a dump."""
    out: list[dict] = []
    cur: dict | None = None
    for line in str(dump or "").splitlines():
        m = _HEAD_RE.match(line.strip())
        if m:
            cur = {"node": m.group(1), "kind": "lxc" if m.group(2) == "lxc" else "qemu", "vmid": int(m.group(3)),
                   "conf": {}}
            out.append(cur)
            continue
        if cur is None or line.startswith("#") or ":" not in line:
            continue
        k, _s, v = line.partition(":")
        cur["conf"][k.strip()] = v.strip()
    return out


def _nics(conf: dict, kind: str) -> list[dict]:
    out = []
    for key, value in conf.items():
        m = _NET_RE.fullmatch(key)
        if not m:
            continue
        opts: dict[str, str] = {}
        mac = None
        for part in str(value).split(","):
            k, _s, v = part.partition("=")
            opts[k.strip()] = v.strip()
            if kind == "qemu" and mac is None and _MAC_RE.fullmatch(v.strip()):
                mac = v.strip()
        if kind == "lxc":
            mac = opts.get("hwaddr") or None
            ipcfg = opts.get("ip")
        else:
            ip_opts = dict(p.partition("=")[::2] for p in str(conf.get(f"ipconfig{m.group(1)}") or "").split(",") if p)
            ipcfg = ip_opts.get("ip")
        ip = None
        if ipcfg and ipcfg not in ("dhcp", "manual"):
            try:
                ip = str(ipaddress.IPv4Interface(ipcfg).ip)
            except ValueError:
                ip = None
        out.append({"nic": key, "bridge": opts.get("bridge"), "mac": (mac or "").lower() or None, "ip": ip})
    return out


def tulpar_ipam_dumps(heads: list, hostvars) -> list[dict]:
    """[{cluster head, stdout}] of the registered ``chk_ipam_conf`` of every head (missing — not read)."""
    out = []
    for h in heads or []:
        try:
            reg = hostvars[h]["chk_ipam_conf"]
        except Exception:  # noqa: BLE001 - HostVars raise their own errors for an undefined variable
            reg = None
        stdout = reg.get("stdout") if isinstance(reg, dict) and not reg.get("skipped") else None
        out.append({"host": str(h), "stdout": stdout})
    return out


def tulpar_ipam_address_problems(ipam: dict | None, dumps: list) -> list[str]:
    """IPAM-01: the addresses of the guests' adapters in every segment of the IPAM — inside the segment's network, not
    its gateway, not used twice (across all clusters), not an address reserved for another MAC; a cluster whose
    configurations could not be read is a problem of its own."""
    segs = {s["id"]: s for s in (ipam or {}).get("segments") or [] if s.get("id") and s.get("cidr")}
    out: list[str] = []
    seen: dict[tuple[str, str], str] = {}
    for d in dumps or []:
        if not isinstance(d, dict):
            continue
        if d.get("stdout") is None:
            out.append(f"{d.get('host')}: настройки ВМ кластера не прочитаны")
            continue
        for g in _confs(d["stdout"]):
            for n in _nics(g["conf"], g["kind"]):
                seg = segs.get(n["bridge"] or "")
                if seg is None or not n["ip"]:
                    continue
                who = f"{'контейнер' if g['kind'] == 'lxc' else 'ВМ'} {g['vmid']} ({g['node']}, {n['nic']})"
                net = ipaddress.IPv4Network(seg["cidr"])
                addr = ipaddress.IPv4Address(n["ip"])
                where = f"сегмент {seg['id']}"
                if addr not in net or addr in (net.network_address, net.broadcast_address):
                    out.append(f"{where}: {who} — адрес {addr} вне сети {net}")
                    continue
                if str(addr) == seg.get("gateway"):
                    out.append(f"{where}: {who} — адрес шлюза сегмента {addr}")
                    continue
                key = (seg["id"], str(addr))
                if key in seen:
                    out.append(f"{where}: адрес {addr} у двух адаптеров — {seen[key]} и {who}")
                else:
                    seen[key] = who
                r = next((x for x in seg.get("reservations") or [] if x.get("ip") == str(addr)), None)
                if r and r.get("mac") and n["mac"] and str(r["mac"]).lower() != n["mac"]:
                    out.append(f"{where}: {who} — адрес {addr} закреплён за {r.get('name')} (MAC {r['mac']}), "
                               f"а у адаптера MAC {n['mac']}")
    return out


def tulpar_ipam_address_summary(ipam: dict | None, dumps: list) -> str:
    segs = {s["id"] for s in (ipam or {}).get("segments") or []}
    n = sum(1 for d in dumps or [] if isinstance(d, dict) and d.get("stdout") is not None
            for g in _confs(d["stdout"]) for x in _nics(g["conf"], g["kind"]) if x["bridge"] in segs and x["ip"])
    return f"сегментов IPAM: {len(segs)}, статических адресов ВМ в них: {n}, конфликтов нет"


class FilterModule:
    def filters(self):
        return {
            "tulpar_ipam_dumps": tulpar_ipam_dumps,
            "tulpar_ipam_address_problems": tulpar_ipam_address_problems,
            "tulpar_ipam_address_summary": tulpar_ipam_address_summary,
        }
