# SPDX-License-Identifier: BUSL-1.1
"""Jinja2 filters of the SAN component (role san, playbooks 15-san.yml, remove/15-san.yml, check/san.yml).

Inputs are the resolved model (``tulpar.storage``, docs/STAGE2.md §2) and documents the node produces itself:
``tulpar san inventory --json`` (san.json), ``tulpar san sessions --json``, ``pvs --reportformat json`` and
``pvesh get /cluster/resources --type storage``. Messages are Russian (they end up in the protocol).
"""
from __future__ import annotations

import json
import re


def _doc(value):
    if isinstance(value, str):
        return json.loads(value or "{}")
    return value or {}


def tulpar_san_for(tulpar: dict, host: str) -> dict:
    """What the SAN model asks of one node: its LUNs, iSCSI targets, NVMe-oF subsystems, IQN, thresholds."""
    st = (tulpar or {}).get("storage") or {}
    san = st.get("san") or {}
    iscsi = st.get("iscsi") or {}
    prefix = iscsi.get("initiator_prefix")
    return {
        "luns": [x for x in san.get("luns") or [] if host in (x.get("nodes") or [])],
        "iscsi": [x for x in iscsi.get("targets") or [] if host in (x.get("nodes") or [])],
        "nvmeof": [x for x in (st.get("nvmeof") or {}).get("targets") or [] if host in (x.get("nodes") or [])],
        "initiator": f"{prefix}:{host}" if prefix else None,
        "min_paths": int(san.get("min_paths") or 2),
        "boot_multipath": san.get("boot_multipath") or "auto",
    }


def tulpar_san_owned_luns(tulpar: dict, host: str) -> list[dict]:
    """LUNs whose shared VG and PVE storage this host manages: the first node of the LUN (cluster order, so the
    cluster head whenever it sees the LUN)."""
    luns = (((tulpar or {}).get("storage") or {}).get("san") or {}).get("luns") or []
    return [x for x in luns if (x.get("nodes") or [None])[0] == host]


def tulpar_san_missing_secrets(targets: list[dict], secrets: dict) -> list[str]:
    """Names of CHAP secrets the targets refer to that secrets.json does not have."""
    names = [t["chap"]["secret"] for t in targets or [] if t.get("chap")]
    return sorted({n for n in names if not (secrets or {}).get(n)})


CHAP_MIN = 12   # RFC 3720 recommends ≥ 12 characters; the console accepts 12–128
CHAP_MAX = 128
CHAP_WARN = 16  # many arrays accept at most 16


def tulpar_san_chap_problems(targets: list[dict], secrets: dict) -> list[str]:
    """CHAP secrets of the targets that are missing or of an unacceptable length (names and lengths, never values)."""
    out = []
    for name in sorted({t["chap"]["secret"] for t in targets or [] if t.get("chap")}):
        value = (secrets or {}).get(name)
        if not value:
            out.append(f"нет секрета {name}")
        elif not CHAP_MIN <= len(str(value)) <= CHAP_MAX:
            out.append(f"секрет {name}: {len(str(value))} символов — пароль CHAP должен быть от {CHAP_MIN} до "
                       f"{CHAP_MAX} символов")
    return out


def tulpar_san_chap_warnings(targets: list[dict], secrets: dict) -> list[str]:
    """Secrets longer than many arrays accept (a warning: the array decides)."""
    out = []
    for name in sorted({t["chap"]["secret"] for t in targets or [] if t.get("chap")}):
        value = str((secrets or {}).get(name) or "")
        if CHAP_WARN < len(value) <= CHAP_MAX:
            out.append(f"секрет {name}: {len(value)} символов — многие СХД принимают пароль CHAP не длиннее "
                       f"{CHAP_WARN} символов; если вход отклоняется, укоротите его")
    return out


def tulpar_san_iscsi_spec(targets: list[dict], secrets: dict | None) -> list[dict]:
    """Targets for ``tulpar san apply --part iscsi`` with the CHAP password taken from secrets.json (no_log!).
    ``secrets`` None (removal): no CHAP at all."""
    out = []
    for t in targets or []:
        chap = None
        if t.get("chap") and secrets is not None:
            chap = {"user": t["chap"]["user"], "password": str((secrets or {}).get(t["chap"]["secret"]) or "")}
        out.append({"portals": list(t.get("portals") or []), "target": t.get("target"), "chap": chap})
    return out


def _lun_devices(inv_lun: dict) -> set[str]:
    out = {f"/dev/{inv_lun['dm']}"} if inv_lun.get("dm") else set()
    for name in (inv_lun.get("alias"), inv_lun.get("wwid")):
        if name:
            out.add(f"/dev/mapper/{name}")
    return out


def _on_lun(pv: str, devices: set[str]) -> bool:
    return pv in devices or any(re.fullmatch(re.escape(d) + r"-?(part)?\d+", pv) for d in devices)


def tulpar_san_vg_plan(luns: list[dict], inventory, pvs) -> list[dict]:
    """Per LUN: ``ok`` (its VG is there), ``create`` (create: true and the LUN is empty) or ``fail`` with the reason.
    Never proposes anything for a device that is not provably empty."""
    inv = {x.get("wwid"): x for x in _doc(inventory).get("luns") or []}
    rows = [{"pv": p.get("pv_name", ""), "vg": p.get("vg_name", "")}
            for rep in _doc(pvs).get("report") or [] for p in rep.get("pv") or []]
    out = []
    for lun in luns or []:
        item = {"lun": lun, "action": "fail", "device": None, "reason": ""}
        out.append(item)
        il = inv.get(lun["wwid"])
        if il is None or (lun.get("dm_multipath", True) and not il.get("multipath")):
            item["reason"] = (f"LUN {lun['wwid']} ({lun['storage_id']}) не виден на узле как карта multipath — "
                              "проверьте зонирование, маскирование и сеансы (проверка SAN-01)")
            continue
        devs = _lun_devices(il)
        item["device"] = f"/dev/mapper/{il['alias'] or lun['wwid']}" if lun.get("dm_multipath", True) \
            else f"/dev/{il['dm']}"
        mine = [r for r in rows if _on_lun(r["pv"], devs)]
        named = [r for r in rows if r["vg"] == lun["vg"]]
        if named:
            elsewhere = [r["pv"] for r in named if not _on_lun(r["pv"], devs)]
            if elsewhere:
                item["reason"] = (f"группа томов {lun['vg']} есть на другом устройстве ({', '.join(elsewhere)}), "
                                  f"а не на LUN {lun['wwid']} — укажите другое имя vg")
            else:
                item["action"] = "ok"
            continue
        other = sorted({r["vg"] or "-" for r in mine})
        if other:
            what = "PV без группы томов" if other == ["-"] else "группа томов " + ", ".join(other)
            item["reason"] = f"на LUN {lun['wwid']} уже есть {what}, а в seed указана {lun['vg']} — исправьте vg"
            continue
        if not lun.get("create"):
            item["reason"] = (f"на LUN {lun['wwid']} нет группы томов {lun['vg']}: создайте её (vgcreate {lun['vg']} "
                              f"{item['device']}) или укажите create: true для пустого LUN")
            continue
        if il.get("in_use") != "empty":
            item["reason"] = (f"create: true, но LUN {lun['wwid']} не пуст ({il.get('in_use')}) — Tulpar создаёт PV "
                              "только на устройстве без подписей и разделов")
            continue
        item["action"] = "create"
    return out


def tulpar_san_missing_maps(luns: list[dict], inventory) -> list[str]:
    """SAN-01: seed LUNs of the node without a multipath map (NVMe namespaces: without the namespace)."""
    inv = {x.get("wwid"): x for x in _doc(inventory).get("luns") or []}
    out = []
    for lun in luns or []:
        il = inv.get(lun["wwid"])
        if il is None:
            out.append(f"{lun['alias']} ({lun['wwid']}): не виден")
        elif lun.get("dm_multipath", True) and not il.get("multipath"):
            out.append(f"{lun['alias']} ({lun['wwid']}): путей {len(il.get('paths') or [])}, карты multipath нет")
    return out


def _maps(inventory) -> list[dict]:
    return [x for x in _doc(inventory).get("luns") or [] if x.get("multipath")]


def tulpar_san_degraded(inventory, min_paths) -> list[str]:
    """SAN-02: maps with fewer than min_paths active paths."""
    need = int(min_paths or 2)
    return [f"{x.get('alias') or x.get('wwid')}: активных путей {x.get('active_paths', 0)} из {need}"
            for x in _maps(inventory) if int(x.get("active_paths") or 0) < need]


def tulpar_san_failed_paths(inventory) -> list[str]:
    """SAN-06: failed/faulty paths of all maps."""
    out = []
    for x in _maps(inventory):
        for p in x.get("paths") or []:
            if p.get("state") in ("failed", "faulty") or p.get("dm_state") == "failed":
                out.append(f"{x.get('alias') or x.get('wwid')}: {p.get('dev')} {p.get('state')}/{p.get('dm_state')}")
    return out


def tulpar_san_maps_summary(inventory) -> str:
    maps = _maps(inventory)
    if not maps:
        return "карт multipath нет"
    return "; ".join(f"{x.get('alias') or x.get('wwid')}: {x.get('active_paths', 0)}/{len(x.get('paths') or [])} путей"
                     for x in maps)


def tulpar_san_storage_problems(luns: list[dict], resources) -> list[str]:
    """SAN-04: every Tulpar shared LVM storage is ``available`` on each node of its LUN
    (``pvesh get /cluster/resources --type storage``)."""
    have = {(r.get("storage"), r.get("node")): r for r in (_doc(resources) if not isinstance(resources, list)
                                                           else resources) or [] if isinstance(r, dict)}
    out = []
    for lun in luns or []:
        for n in lun.get("nodes") or []:
            r = have.get((lun["storage_id"], n))
            if r is None:
                out.append(f"{lun['storage_id']}@{n}: хранилища нет")
            elif r.get("status") != "available":
                out.append(f"{lun['storage_id']}@{n}: {r.get('status') or 'неизвестно'}")
    return out


def tulpar_san_session_problems(iscsi: list[dict], nvmeof: list[dict], sessions) -> list[str]:
    """SAN-05: sessions of the seed are up and come back after a reboot (node.startup automatic + open-iscsi;
    NVMe-oF in discovery.conf + nvmf-autoconnect)."""
    doc = _doc(sessions)
    recs = doc.get("iscsi") or []
    svc = doc.get("services") or {}
    out = []
    for t in iscsi or []:
        for portal in t.get("portals") or []:
            mine = [r for r in recs
                    if r.get("portal") == portal and (not t.get("target") or r.get("target") == t["target"])]
            label = f"{t.get('target') or '(все цели)'} @ {portal}"
            if not mine:
                out.append(f"iSCSI {label}: записи узла нет")
            for r in mine:
                if r.get("startup") != "automatic":
                    out.append(f"iSCSI {r['target']} @ {portal}: node.startup {r.get('startup')}")
                if not r.get("logged_in"):
                    out.append(f"iSCSI {r['target']} @ {portal}: сеанса нет")
    if iscsi and svc.get("open-iscsi.service") not in ("enabled", "static"):
        out.append(f"open-iscsi.service: {svc.get('open-iscsi.service')} — сеансы не восстановятся после перезагрузки")
    paths = doc.get("nvmeof") or []
    ip_targets = [t for t in nvmeof or [] if t.get("transport") != "fc"]
    for t in nvmeof or []:
        mine = [p for p in paths if p.get("nqn") == t.get("subnqn")]
        if t.get("transport") == "fc":
            if not mine:
                out.append(f"NVMe/FC {t['subnqn']}: не подключена")
            continue
        for a in t.get("addresses") or []:
            port = str(t.get("port") or 4420)
            hit = [p for p in mine if f"traddr={a}" in (p.get("address") or "") and f"trsvcid={port}" in
                   (p.get("address") or "")]
            if not hit:
                out.append(f"NVMe-oF {t['subnqn']} @ {a}:{port}: не подключено")
            elif not all(p.get("persistent") for p in hit):
                out.append(f"NVMe-oF {t['subnqn']} @ {a}:{port}: нет в /etc/nvme/discovery.conf")
            elif any(p.get("state") not in ("live", None) for p in hit):
                out.append(f"NVMe-oF {t['subnqn']} @ {a}:{port}: {', '.join(str(p.get('state')) for p in hit)}")
    if ip_targets and svc.get("nvmf-autoconnect.service") not in ("enabled", "static"):
        out.append(f"nvmf-autoconnect.service: {svc.get('nvmf-autoconnect.service')} — подключения не восстановятся "
                   "после перезагрузки")
    return out


def tulpar_san_open_sessions(iscsi: list[dict], nvmeof: list[dict], sessions) -> list[str]:
    """GEN-07 (component disabled): sessions of the seed targets that are still open."""
    doc = _doc(sessions)
    out = []
    for t in iscsi or []:
        for r in doc.get("iscsi") or []:
            if r.get("portal") in (t.get("portals") or []) and (not t.get("target") or r.get("target") == t["target"]) \
                    and r.get("logged_in"):
                out.append(f"iSCSI {r['target']} @ {r['portal']}")
    nqns = {t.get("subnqn") for t in nvmeof or [] if t.get("transport") != "fc"}
    out += sorted({f"NVMe-oF {p['nqn']}" for p in doc.get("nvmeof") or [] if p.get("nqn") in nqns})
    return out


def tulpar_san_storage_ids_pattern(luns: list[dict]) -> str:
    """Extended regex matching guest disk references to the storages (``san-db:`` …) for grep -E."""
    ids = [x["storage_id"].replace(".", "\\.") for x in luns or []]  # ids: [A-Za-z0-9_.-] (resolver)
    return "^[a-z]+[0-9]*: *(" + "|".join(ids) + "):" if ids else "^$^"


class FilterModule:
    def filters(self):
        return {
            "tulpar_san_for": tulpar_san_for,
            "tulpar_san_owned_luns": tulpar_san_owned_luns,
            "tulpar_san_missing_secrets": tulpar_san_missing_secrets,
            "tulpar_san_chap_problems": tulpar_san_chap_problems,
            "tulpar_san_chap_warnings": tulpar_san_chap_warnings,
            "tulpar_san_iscsi_spec": tulpar_san_iscsi_spec,
            "tulpar_san_vg_plan": tulpar_san_vg_plan,
            "tulpar_san_missing_maps": tulpar_san_missing_maps,
            "tulpar_san_degraded": tulpar_san_degraded,
            "tulpar_san_failed_paths": tulpar_san_failed_paths,
            "tulpar_san_maps_summary": tulpar_san_maps_summary,
            "tulpar_san_storage_problems": tulpar_san_storage_problems,
            "tulpar_san_session_problems": tulpar_san_session_problems,
            "tulpar_san_storage_ids_pattern": tulpar_san_storage_ids_pattern,
            "tulpar_san_open_sessions": tulpar_san_open_sessions,
        }
