# SPDX-License-Identifier: BUSL-1.1
"""The diagnostics report of the platform (docs/STAGE10.md §5): what is wrong now and what to do, from the data the
console already has — the monitor's last snapshot (cluster, quorum, nodes, storages, Ceph, collection errors), the
active alerts, the last checks of the components, the components' health — without a language model.

The same report is a page of the console (``/diagnostics``), a command (``ozek diag``) and a tool of the AI
assistant: the model explains it, the report itself never depends on it.

Every finding: ``severity`` (crit, warn, info), ``area``, ``title``, ``detail``, ``advice`` (Russian) and ``href``
(the page to open).
"""
from __future__ import annotations

import time
from typing import Any

SEVERITY = {"crit": 0, "warn": 1, "info": 2}
SEVERITY_TEXT = {"crit": "критично", "warn": "внимание", "info": "сведения"}
STALE_S = 900                 # a snapshot older than this: the monitor is not collecting
DEFAULTS = {"storage_warn_pct": 80, "storage_crit_pct": 90, "cpu_warn_pct": 85, "cpu_crit_pct": 95,
            "mem_warn_pct": 90, "mem_crit_pct": 97, "rootfs_warn_pct": 85, "rootfs_crit_pct": 95}
STORAGE_OK = {"available", "active", "ok", "online"}


def _f(severity: str, area: str, title: str, detail: str = "", advice: str = "", href: str = "") -> dict[str, str]:
    return {"severity": severity, "area": area, "title": title, "detail": detail, "advice": advice, "href": href}


def _level(value: float | None, warn: float, crit: float) -> str | None:
    if value is None:
        return None
    return "crit" if value >= crit else "warn" if value >= warn else None


def report(snap: dict | None, alerts: list[dict] | None = None, checks: dict | None = None,
           comps: list[dict] | None = None, *, thresholds: dict | None = None, extra: list[dict] | None = None,
           now: float | None = None) -> dict[str, Any]:
    """The findings, worst first, and a summary."""
    th = {**DEFAULTS, **{k: v for k, v in (thresholds or {}).items() if k in DEFAULTS}}
    now = time.time() if now is None else now
    out: list[dict[str, str]] = []
    if snap is None:
        out.append(_f("crit", "мониторинг", "Нет данных мониторинга",
                      "служба ozek-monitor ещё не собрала ни одного снимка",
                      "systemctl status ozek-monitor; journalctl -u ozek-monitor", "/monitoring"))
    else:
        age = snap.get("age_s")
        if age is None and snap.get("ts"):
            age = now - float(snap["ts"])
        if age is not None and age > STALE_S:
            out.append(_f("warn", "мониторинг", "Данные мониторинга устарели",
                          f"последний снимок {int(age // 60)} мин назад",
                          "проверьте службу ozek-monitor", "/monitoring"))
        for e in snap.get("errors") or []:
            out.append(_f("warn", "мониторинг", "Сбор данных с ошибкой", str(e)[:300],
                          "проверьте связь консоли с кластером и служебный токен", "/monitoring"))
        _cluster(snap, out)
        _nodes(snap, th, out)
        _storages(snap, th, out)
        _ceph(snap, out)
        _guests(snap, out)
    for a in alerts or []:
        sev = "crit" if a.get("severity") == "critical" else "warn"
        out.append(_f(sev, "оповещения", str(a.get("title") or a.get("rule") or "оповещение"),
                      str(a.get("message") or a.get("key") or "")[:300], "", "/alerts"))
    for comp, c in (checks or {}).items():
        failed = c.get("failed_ids") or []
        if c.get("failed"):
            out.append(_f("warn", "проверки", f"Компонент {comp}: проверки не пройдены ({c.get('failed')})",
                          ", ".join(map(str, failed[:8])), "откройте компонент и запустите проверку повторно",
                          f"/components/{comp}"))
    for c in comps or []:
        if c.get("health") in ("crit", "warn") and c.get("error"):
            out.append(_f(c["health"], "компоненты", f"{c.get('title') or c.get('name')}: {c['error']}"[:200], "",
                          "", f"/components/{c.get('name')}"))
    out += extra or []
    out.sort(key=lambda f: (SEVERITY.get(f["severity"], 3), f["area"], f["title"]))
    counts = {k: sum(1 for f in out if f["severity"] == k) for k in SEVERITY}
    status = "crit" if counts["crit"] else "warn" if counts["warn"] else "ok"
    return {"ts": int(now), "status": status, "counts": counts, "findings": out}


def _cluster(snap: dict, out: list) -> None:
    cl = snap.get("cluster") or {}
    if cl.get("quorate") is False:
        out.append(_f("crit", "кластер", "Нет кворума кластера",
                      f"в сети {cl.get('nodes_online', 0)} из {cl.get('nodes_total', 0)} узлов",
                      "верните узлы в сеть (corosync); пока кворума нет, ВМ не запускаются и не мигрируют, HA стоит",
                      "/monitoring/nodes"))
    total, online = cl.get("nodes_total"), cl.get("nodes_online")
    if total and online is not None and online < total and cl.get("quorate") is not False:
        down = [n["name"] for n in snap.get("nodes") or [] if n.get("status") not in ("online", None)]
        out.append(_f("crit", "кластер", f"Узлы не в сети: {total - online} из {total}",
                      ", ".join(down) or "", "проверьте питание и сеть узлов; HA перезапустит защищённые ВМ",
                      "/monitoring/nodes"))


def _nodes(snap: dict, th: dict, out: list) -> None:
    for n in snap.get("nodes") or []:
        if n.get("status") not in ("online", None):
            continue
        name = n.get("name")
        for key, label, advice in (
                ("cpu_pct", "загрузка CPU", "посмотрите DRS: рекомендации по переносу ВМ"),
                ("mem_pct", "память", "перенесите ВМ (DRS) или уменьшите память ВМ на лету"),
                ("rootfs_pct", "корневой раздел", "очистите журналы и старые ядра; /var/log, /var/lib/vz")):
            short = key.split("_")[0]
            lvl = _level(n.get(key), th[f"{short}_warn_pct"], th[f"{short}_crit_pct"])
            if lvl:
                out.append(_f(lvl, "узлы", f"Узел {name}: {label} {n[key]:.0f}%", "", advice,
                              f"/nodes/{n.get('cluster') or ''}/{name}" if n.get("cluster") else "/monitoring/nodes"))


def _storages(snap: dict, th: dict, out: list) -> None:
    for s in snap.get("storages") or []:
        sid = s.get("storage") or s.get("id")
        where = f"{sid}" + (f" на {s['node']}" if s.get("node") else "")
        if s.get("status") and str(s["status"]).lower() not in STORAGE_OK:
            out.append(_f("crit", "хранилища", f"Хранилище {where} недоступно", f"состояние: {s['status']}",
                          "проверьте подключение хранилища (evi storage status)", "/monitoring/storage"))
            continue
        lvl = _level(s.get("used_pct"), th["storage_warn_pct"], th["storage_crit_pct"])
        if lvl:
            out.append(_f(lvl, "хранилища", f"Хранилище {where} заполнено на {s['used_pct']:.0f}%", "",
                          "удалите старые снимки и копии, перенесите диски или расширьте хранилище",
                          "/monitoring/storage"))


def _ceph(snap: dict, out: list) -> None:
    c = snap.get("ceph")
    if not c:
        return
    health = c.get("health")
    if health in ("HEALTH_WARN", "HEALTH_ERR"):
        checks = c.get("checks") or c.get("summary") or []
        detail = "; ".join(str(x.get("summary") if isinstance(x, dict) else x) for x in checks[:5]) \
            if isinstance(checks, list) else str(checks)[:300]
        out.append(_f("crit" if health == "HEALTH_ERR" else "warn", "Ceph", f"Ceph: {health}", detail,
                      "ceph health detail на любом узле кластера", "/monitoring/ceph"))
    total, up, inn = c.get("osd_total"), c.get("osd_up"), c.get("osd_in")
    if total and up is not None and up < total:
        out.append(_f("crit" if up < total - 1 else "warn", "Ceph", f"OSD не работают: {total - up} из {total}",
                      f"up {up}, in {inn}", "проверьте диски и службы ceph-osd на узлах", "/monitoring/ceph"))
    lvl = _level(c.get("used_pct"), 75, 85)
    if lvl:
        out.append(_f(lvl, "Ceph", f"Ceph заполнен на {c['used_pct']:.0f}%", "",
                      "при 85% Ceph перестаёт принимать запись (nearfull/full) — освободите место или добавьте OSD",
                      "/monitoring/ceph"))


def _guests(snap: dict, out: list) -> None:
    bad = [g for g in snap.get("guests") or [] if str(g.get("hastate") or "").lower() in ("error", "fence")]
    if bad:
        names = ", ".join(f"{g.get('name') or g.get('vmid')} ({g.get('vmid')})" for g in bad[:10])
        out.append(_f("crit", "HA", f"Ошибки HA у {len(bad)} ВМ", names,
                      "ha-manager status; после устранения причины снимите ошибку (ha-manager set … --state "
                      "started)", "/monitoring/guests"))


def text(rep: dict) -> str:
    """The report for a terminal or a model."""
    state = "всё в порядке" if rep["status"] == "ok" else SEVERITY_TEXT.get(rep["status"], rep["status"])
    lines = [f"Диагностика: {state} (критично {rep['counts']['crit']}, внимание {rep['counts']['warn']})"]
    for f in rep["findings"]:
        lines.append(f"[{SEVERITY_TEXT.get(f['severity'], f['severity'])}] {f['area']}: {f['title']}"
                     + (f" — {f['detail']}" if f["detail"] else ""))
        if f["advice"]:
            lines.append(f"    что сделать: {f['advice']}")
    return "\n".join(lines)
