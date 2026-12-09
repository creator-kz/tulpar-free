# SPDX-License-Identifier: BUSL-1.1
"""What the channels say: alerts (text, HTML e-mail, Telegram HTML) with the chart of the metric behind the alert,
and the status digest of the site (overall state, clusters and nodes, alerts, storages, Ceph, components, charts).

Charts are drawn from the TSDB (``ozek.metrics``) when the metrics platform is deployed; a chart that cannot be
drawn is left out — a notification is never held back by a chart.
"""
from __future__ import annotations

import html as html_mod
import logging
import re
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .. import i18n, ipaddrs
from . import charts as charts_mod

log = logging.getLogger("ozek.channels")

SEVERITY_RU = {"warning": "предупреждение", "critical": "критично"}
STATUS_RU = {"ok": "норма", "warn": "внимание", "crit": "авария"}
STATUS_ICON = {"ok": "🟢", "warn": "🟡", "crit": "🔴"}
SEV_ICON = {"critical": "🔴", "warning": "🟡", "resolved": "✅", "test": "🧪", "reminder": "🔁"}
CMP_RE = re.compile(r"(?P<expr>.*?)\s*(?P<op>>=|<=|==|!=|>|<)\s*(?P<num>-?[0-9]+(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?)\s*",
                    re.S)
SAFE_LABEL = re.compile(r"^[A-Za-z0-9_.:@/+-]{1,128}$")
MAX_CHART_EVENTS = 3


def one_line(s: Any) -> str:
    return " ".join(str(s if s is not None else "").split())


def ts_text(v: Any, fmt: str = "%d.%m.%Y %H:%M") -> str:
    try:
        return time.strftime(fmt, time.localtime(float(v)))
    except (TypeError, ValueError, OverflowError):
        return "—"


def mask_ips(text: str) -> str:
    """IPv4 and IPv6 addresses → «‹IP›» (for channels outside the perimeter)."""
    return ipaddrs.sub_ips(text, lambda _a: "‹IP›")


def say(text: Any) -> str:
    """A text of ours (an alert's title and message, a line of the digest) in the language of the message — the
    site's for a channel, the person's for one person (``with i18n.use(lang)`` around its making; docs/STAGE18.md
    §2.2); Russian as it is."""
    return str(i18n.t(str(text if text is not None else "")))


def label(ev: dict) -> str:
    if ev.get("rule") == "test":
        return i18n._("ТЕСТ")
    if ev.get("state") == "resolved":
        return i18n._("УСТРАНЕНО")
    if ev.get("event") == "reminder":
        return i18n._("НАПОМИНАНИЕ")
    return i18n._("КРИТИЧНО") if ev.get("severity") == "critical" else i18n._("ПРЕДУПРЕЖДЕНИЕ")


def icon(ev: dict) -> str:
    if ev.get("rule") == "test":
        return SEV_ICON["test"]
    if ev.get("state") == "resolved":
        return SEV_ICON["resolved"]
    if ev.get("event") == "reminder":
        return SEV_ICON["reminder"]
    return SEV_ICON.get(ev.get("severity") or "warning", "🟡")


def site_name(site: dict | None) -> str:
    return one_line((site or {}).get("name") or socket.gethostname())


def console_url(path: str = "/") -> str:
    """A link to the console in a message: its floating address with the multi-controller (the node that sends the
    message may not be the active one by the time it is read), else this node's name."""
    from tulpar import controller_role
    return f"https://{controller_role.info().get('address') or socket.getfqdn()}:8443{path}"


# -- charts behind alerts ---------------------------------------------------------------------------------------------

@dataclass
class ChartSpec:
    title: str
    query: str
    unit: str = ""
    threshold: float | None = None
    span_s: int = 6 * 3600
    labels: dict[str, str] = field(default_factory=dict)   # the series of the object (client-side filter)
    by: tuple[str, ...] = ()                                # labels naming a series in the legend
    mark: float | None = None                               # the start of the alert


def _q(v: str) -> str:
    """A label value for a selector (only safe characters reach a query)."""
    if not SAFE_LABEL.fullmatch(v or ""):
        raise ValueError("недопустимое значение метки")
    return v


def _template_labels(template: str, key: str) -> dict[str, str] | None:
    """Labels of a metric alert from its key: «metrics:{node}:{device}» + «metrics:evi01:sda»."""
    parts = re.split(r"(\{[a-z_]+\})", template)
    rx = "".join(f"(?P<{p[1:-1]}>.+?)" if p.startswith("{") else re.escape(p) for p in parts)
    m = re.fullmatch(rx, key or "")
    return m.groupdict() if m else None


def chart_specs(ev: dict, settings: dict) -> list[ChartSpec]:
    """The chart(s) worth attaching to an alert event ([] for alerts without a metric behind them)."""
    rule, key = str(ev.get("rule") or ""), str(ev.get("key") or "")
    th = settings.get("thresholds") or {}
    mark = float(ev["first_ts"]) if ev.get("first_ts") else None
    try:
        if rule in ("node_cpu", "node_memory", "rootfs_usage", "node_offline") and key.startswith("cluster:"):
            n = _q(key.split(":", 1)[1])
            if rule == "node_cpu":
                return [ChartSpec(f"Загрузка процессора узла {n}",
                                  f'100 * (1 - avg by (node) (rate(node_cpu_seconds_total{{mode="idle",'
                                  f'node="{n}"}}[5m])))',
                                  "%", th.get("cpu_warn_pct"), mark=mark)]
            if rule == "node_memory":
                return [ChartSpec(f"Занятая память узла {n}",
                                  f'100 * (1 - node_memory_MemAvailable_bytes{{node="{n}"}} / '
                                  f'node_memory_MemTotal_bytes{{node="{n}"}})', "%", th.get("mem_warn_pct"), mark=mark)]
            if rule == "rootfs_usage":
                return [ChartSpec(f"Заполнение корневого раздела узла {n}",
                                  f'100 * (1 - node_filesystem_avail_bytes{{node="{n}",mountpoint="/"}} / '
                                  f'node_filesystem_size_bytes{{node="{n}",mountpoint="/"}})', "%",
                                  th.get("rootfs_warn_pct"), span_s=7 * 86400, mark=mark)]
            return [ChartSpec(f"Нагрузка узла {n} (до потери связи)", f'node_load1{{node="{n}"}}', "", None,
                              mark=mark)]
        if rule == "storage_usage" and key.startswith("storage:") and "/" not in key:   # «<cluster>/<storage>»: none
            sid = key.split(":", 1)[1]
            storage, _, node = sid.partition("@")
            sel = f'object="storages",storage="{_q(storage)}"' + (f',node="{_q(node)}"' if node else "")
            return [ChartSpec(f"Заполнение хранилища {storage}" + (f" на узле {node}" if node else ""),
                              f"100 * max by (storage, node) (pve_system_used{{{sel}}}) / "
                              f"max by (storage, node) (pve_system_total{{{sel}}})", "%",
                              th.get("storage_warn_pct"), span_s=7 * 86400, by=("node",), mark=mark)]
        if rule == "ceph_health" and key == "ceph":       # the metric is of the controller's Ceph (OPS-04)
            return [ChartSpec("Состояние Ceph (0 — норма, 1 — предупреждение, 2 — ошибка)", "ceph_health_status", "",
                              None, span_s=24 * 3600, mark=mark)]
        if rule == "san_path_degraded" and key.startswith("san:"):
            n = _q(key.split(":", 1)[1])
            return [ChartSpec(f"Пути к СХД узла {n} по состоянию",
                              f'sum by (state) (tulpar_san_lun_paths{{node="{n}"}})',
                              "", None, span_s=24 * 3600, by=("state",), mark=mark)]
        if rule == "fabric_tunnel_down" and key.startswith("sdn:"):
            n = _q(key.split(":")[1])
            return [ChartSpec(f"Возраст рукопожатия WireGuard на узле {n}",
                              f'tulpar_wireguard_peer_handshake_age_seconds{{node="{n}"}}', "s",
                              th.get("fabric_handshake_s"), by=("peer",), mark=mark)]
        if rule.startswith("backup_") and rule in ("backup_stale", "backup_job_failed"):
            return [ChartSpec("ВМ без свежей резервной копии", "max(tulpar_backup_stale_guests)", "", None,
                              span_s=7 * 86400, mark=mark)]
        if rule.startswith("metrics_"):
            from ..metrics import catalog
            r = next((x for x in catalog.RULES if x.id == rule), None)
            if r is None:
                return []
            m = CMP_RE.fullmatch(r.query)
            expr, thr = (m.group("expr"), float(m.group("num"))) if m else (r.query, None)
            labels = _template_labels(r.key, key) or {}
            if any(not SAFE_LABEL.fullmatch(v) for v in labels.values()):
                return []
            obj = ", ".join(v for v in labels.values() if v)
            unit = {"%": "%", "s": "s", "B": "bytes", "bytes": "bytes"}.get(r.unit, "")
            return [ChartSpec(f"{r.title}" + (f": {obj}" if obj else ""), expr, unit, thr, labels=labels,
                              by=tuple(k for k in ("peer", "device", "disk", "link", "chip", "sensor")
                                       if k not in labels),
                              mark=mark)]
    except ValueError:
        return []
    return []


def _legend(metric: dict, by: tuple[str, ...]) -> str:
    vals = [str(metric.get(k)) for k in by if metric.get(k)]
    if vals:
        return " ".join(vals)
    return str(metric.get("node") or metric.get("storage") or metric.get("guest") or metric.get("vmid") or "")


def draw(spec: ChartSpec, client: Any, *, now: float, scope: list[str] | None = None,
         subtitle: str = "") -> bytes | None:
    """The PNG of a chart, None when there is nothing to draw (no metrics, no data, no fonts)."""
    if client is None:
        return None
    client = getattr(client, "sync", client)      # the console's AsyncMetricsClient carries the blocking one
    start = now - spec.span_s
    try:
        res = client.query_range(spec.query, start, now, max(60, spec.span_s // 300), extra_filters=scope)
    except Exception as exc:  # noqa: BLE001 - a chart never stops a notification
        log.info("chart %s: %s", spec.title, exc)
        return None
    rows = [r for r in res or [] if all(str(r["metric"].get(k)) == v for k, v in spec.labels.items())]
    if not rows:
        return None
    rows.sort(key=lambda r: -max((v for _t, v in r["points"]), default=0))
    title = say(spec.title)                     # the chart's words in the language of the message
    series = [{"label": _legend(r["metric"], spec.by) or title, "points": r["points"]}
              for r in rows[:charts_mod.MAX_SERIES]]
    span = say("6 ч" if spec.span_s <= 6 * 3600 else ("сутки" if spec.span_s <= 86400 else "7 дн."))
    try:
        return charts_mod.line_chart(series, title=title, start=start, end=now, unit=spec.unit,
                                     threshold=spec.threshold, subtitle=" · ".join(x for x in (subtitle, span) if x),
                                     marks=[(spec.mark, say("начало"))] if spec.mark else None)
    except charts_mod.ChartError as exc:
        log.info("chart %s: %s", spec.title, exc)
        return None
    except Exception:  # noqa: BLE001 - a broken chart is logged, the message still goes
        log.exception("chart %s failed", spec.title)
        return None


def alert_charts(events: list[dict], settings: dict, client: Any, *, now: float, site: dict | None = None,
                 limit: int = MAX_CHART_EVENTS) -> list[tuple[str, bytes]]:
    """[(title, PNG)] for the first ``limit`` firing events (critical first) that have a metric behind them."""
    if client is None:
        return []
    out: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    firing = [e for e in events if e.get("state") != "resolved" and e.get("rule") != "test"]
    firing.sort(key=lambda e: 0 if e.get("severity") == "critical" else 1)
    for ev in firing:
        for spec in chart_specs(ev, settings):
            if spec.query in seen:
                continue
            seen.add(spec.query)
            png = draw(spec, client, now=now, subtitle=site_name(site))
            if png:
                out.append((spec.title, png))
        if len(out) >= limit:
            break
    return out[:limit]


# -- alert texts ----------------------------------------------------------------------------------------------------

def alerts_subject(events: list[dict], site: dict | None) -> str:
    name = site_name(site)
    if len(events) == 1:
        return f"[Tulpar {name}] {label(events[0])}: {say(one_line(events[0].get('title')))}"
    crit = sum(1 for e in events if e.get("severity") == "critical" and e.get("state") != "resolved")
    res, n = sum(1 for e in events if e.get("state") == "resolved"), len(events)
    return f"[Tulpar {name}] " + say(f"Оповещения: {n} (критичных: {crit}, устранено: {res})")


def alerts_text(events: list[dict], site: dict | None, version: str = "") -> str:
    name, domain = site_name(site), one_line((site or {}).get("domain"))
    lines = [say(f"Площадка: {name} ({domain})") if domain else say(f"Площадка: {name}"),
             say(f"Узел мониторинга: {socket.gethostname()}"), ""]
    for e in events:
        lines.append(f"{label(e)} — {say(one_line(e.get('title')))}")
        lines.append(f"  {say(one_line(e.get('message')))}")
        rule, key = e.get("rule"), e.get("key")
        severity = SEVERITY_RU.get(e.get("severity"), e.get("severity"))      # said in its turn
        lines.append("  " + say(f"Правило: {rule}, объект: {key}, важность: {severity}"))
        start = ts_text(e.get("first_ts"), "%d.%m.%Y %H:%M:%S")
        if e.get("state") == "resolved":
            end = ts_text(e.get("resolved_ts"), "%d.%m.%Y %H:%M:%S")
            lines.append("  " + say(f"Начало: {start}; устранено: {end}"))
        else:
            lines.append("  " + say(f"Начало: {start}"))
        if e.get("acked_by"):
            who, note = one_line(e.get("acked_by")), one_line(e.get("ack_comment"))
            lines.append("  " + (say(f"Подтверждено: {who} {note}") if note else say(f"Подтверждено: {who}")))
        lines.append("")
    url = console_url("/alerts")
    lines.append("— " + say(f"Ozek {version} (консоль Tulpar: {url})".replace("  ", " ")))
    return "\n".join(lines)


def alerts_html(events: list[dict], site: dict | None, chart_cids: list[tuple[str, str]], version: str = "") -> str:
    esc = html_mod.escape
    color = {"critical": "#b91c1c", "warning": "#b45309"}
    rows = []
    for e in events:
        c = "#15803d" if e.get("state") == "resolved" else color.get(e.get("severity") or "", "#b45309")
        start = ts_text(e.get("first_ts"))
        facts = [str(e.get("rule")), str(e.get("key")), say(f"с {start}")]
        if e.get("state") == "resolved":
            end = ts_text(e.get("resolved_ts"))
            facts.append(say(f"устранено {end}"))
        if e.get("acked_by"):
            who = one_line(e.get("acked_by"))
            facts.append(say(f"подтвердил {who}"))
        rows.append(
            f"<tr><td style=\"padding:8px 10px;border-bottom:1px solid #e5e7eb;vertical-align:top\">"
            f"<span style=\"color:{c};font-weight:bold\">{esc(label(e))}</span></td>"
            f"<td style=\"padding:8px 10px;border-bottom:1px solid #e5e7eb\"><b>{esc(say(one_line(e.get('title'))))}"
            f"</b><br>{esc(say(one_line(e.get('message'))))}<br><span style=\"color:#6b7280;font-size:12px\">"
            + " · ".join(esc(x) for x in facts) + "</span></td></tr>")
    imgs = "".join(f"<p style=\"margin:16px 0 4px\"><b>{esc(say(t))}</b></p><img src=\"cid:{esc(cid)}\" "
                   f"alt=\"{esc(say(t))}\" width=\"900\" style=\"max-width:100%;border:1px solid #e5e7eb\">"
                   for cid, t in chart_cids)
    name, host = site_name(site), socket.gethostname()
    body = (f"<h2 style=\"margin:0 0 4px;font-size:18px\">{esc(alerts_subject(events, site))}</h2>"
            f"<p style=\"color:#6b7280;margin:0 0 12px\">{esc(say(f'Площадка {name} · узел мониторинга {host}'))}"
            f"</p><table style=\"border-collapse:collapse;width:100%\">{''.join(rows)}"
            f"</table>{imgs}<p style=\"color:#6b7280;font-size:12px;margin-top:16px\">Ozek {esc(version)} · "
            f"<a href=\"{esc(console_url('/alerts'))}\">{esc(i18n._('оповещения в консоли'))}</a></p>")
    return body


# -- the status digest -------------------------------------------------------------------------------------------------

def digest(snap: dict | None, alerts: list[dict], diag: dict | None, site: dict | None, *, now: float,
           title: str = "Сводка состояния") -> dict:
    """{"title", "status", "sections": [(heading, [lines])]} — plain text lines; the channels format them."""
    status = (diag or {}).get("status") or "ok"
    secs: list[tuple[str, list[str]]] = []
    cl = (snap or {}).get("cluster") or {}
    nodes = (snap or {}).get("nodes") or []
    if snap:
        state = {True: "есть", False: "НЕТ", None: "неизвестно"}[cl.get("quorate")]
        lines = [f"Кластер {cl.get('name') or '—'}: кворум {state}, узлов в сети {cl.get('nodes_online', 0)} из "
                 f"{cl.get('nodes_total', 0)}"]
        down = [n["name"] for n in nodes if n.get("status") not in ("online", None)]
        if down:
            lines.append("Не в сети: " + ", ".join(down))
        busy = sorted((n for n in nodes if n.get("cpu_pct") is not None), key=lambda n: -float(n["cpu_pct"]))[:3]
        if busy:
            lines.append("Загрузка процессора: " + ", ".join(f"{n['name']} {float(n['cpu_pct']):.0f}%" for n in busy))
        mem = sorted((n for n in nodes if n.get("mem_pct") is not None), key=lambda n: -float(n["mem_pct"]))[:3]
        if mem:
            lines.append("Память: " + ", ".join(f"{n['name']} {float(n['mem_pct']):.0f}%" for n in mem))
        guests = (snap or {}).get("guests") or []
        if guests:
            run = sum(1 for g in guests if g.get("status") == "running")
            lines.append(f"ВМ и контейнеров: {len(guests)}, работают {run}")
        secs.append(("Кластер и узлы", lines))
        st = sorted((s for s in (snap.get("storages") or []) if s.get("used_pct") is not None),
                    key=lambda s: -float(s["used_pct"]))[:5]
        if st:
            secs.append(("Хранилища", [f"{s.get('storage')}" + (f" ({s.get('node')})" if not s.get("shared") else "")
                                       + f": {float(s['used_pct']):.0f}%" for s in st]))
        ceph = snap.get("ceph")
        if ceph:
            secs.append(("Ceph", [f"{ceph.get('health') or '—'}" + (
                f", занято {float(ceph['used_pct']):.0f}%" if ceph.get("used_pct") is not None else "")]))
    crit = [a for a in alerts if a.get("severity") == "critical"]
    warn = [a for a in alerts if a.get("severity") != "critical"]
    lines = [f"Активных: {len(alerts)} (критичных {len(crit)}, предупреждений {len(warn)})"]
    for a in (crit + warn)[:10]:
        lines.append(f"{'КРИТ' if a.get('severity') == 'critical' else 'ПРЕД'}: {one_line(a.get('title'))} — "
                     f"{one_line(a.get('key'))} (с {ts_text(a.get('first_ts'), '%d.%m %H:%M')})")
    if len(alerts) > 10:
        lines.append(f"…и ещё {len(alerts) - 10}")
    secs.append(("Оповещения", lines))
    findings = [f for f in (diag or {}).get("findings") or [] if f.get("area") not in ("оповещения",)]
    if findings:
        secs.append(("Диагностика", [f"{'КРИТ' if f['severity'] == 'crit' else 'ВНИМ'}: {f['title']}"
                                     + (f" — {f['detail']}" if f.get("detail") else "") for f in findings[:8]]))
    return {"title": f"{title}: {site_name(site)} на {ts_text(now)}", "status": status, "sections": secs, "ts": now}


def digest_text(d: dict) -> str:
    state = STATUS_RU.get(d["status"], d["status"])          # said in its turn
    out = [say(d["title"]), say(f"Общее состояние: {state}"), ""]
    for head, lines in d["sections"]:
        out.append(say(head))
        out += [f"  {say(x)}" for x in lines]
        out.append("")
    url = console_url("/")
    out.append(say(f"Консоль: {url}"))
    return "\n".join(out)


def digest_html(d: dict, chart_cids: list[tuple[str, str]]) -> str:
    esc = html_mod.escape
    color = {"ok": "#15803d", "warn": "#b45309", "crit": "#b91c1c"}.get(d["status"], "#111827")
    parts = [f"<h2 style=\"margin:0 0 4px;font-size:18px\">{esc(say(d['title']))}</h2>",
             f"<p style=\"margin:0 0 12px\">{esc(i18n._('Общее состояние:'))} <b style=\"color:{color}\">"
             f"{esc(say(STATUS_RU.get(d['status'], d['status'])))}</b></p>"]
    for head, lines in d["sections"]:
        parts.append(f"<h3 style=\"margin:14px 0 4px;font-size:15px\">{esc(say(head))}</h3><ul style=\"margin:0;"
                     f"padding-left:18px\">" + "".join(f"<li>{esc(say(x))}</li>" for x in lines) + "</ul>")
    parts += [f"<p style=\"margin:16px 0 4px\"><b>{esc(say(t))}</b></p><img src=\"cid:{esc(cid)}\" "
              f"alt=\"{esc(say(t))}\" width=\"900\" style=\"max-width:100%;border:1px solid #e5e7eb\">"
              for cid, t in chart_cids]
    parts.append(f"<p style=\"color:#6b7280;font-size:12px;margin-top:16px\"><a href=\"{esc(console_url('/'))}\">"
                 f"{esc(i18n._('консоль Tulpar'))}</a></p>")
    return "".join(parts)


DIGEST_CHARTS = (
    ("Загрузка процессора узлов, сутки",
     '100 * (1 - avg by (node) (rate(node_cpu_seconds_total{mode="idle"}[5m])))', "%", 86400, ("node",)),
    ("Занятая память узлов, сутки",
     "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)", "%", 86400, ("node",)),
    ("Заполнение хранилищ EVI, 7 дн.",
     '100 * max by (storage, node) (pve_system_used{object="storages"}) / '
     'max by (storage, node) (pve_system_total{object="storages"})', "%", 7 * 86400, ("storage", "node")),
)


def digest_charts(client: Any, *, now: float, site: dict | None = None, scope: list[str] | None = None,
                  settings: dict | None = None) -> list[tuple[str, bytes]]:
    th = (settings or {}).get("thresholds") or {}
    thr = {0: th.get("cpu_warn_pct"), 1: th.get("mem_warn_pct"), 2: th.get("storage_warn_pct")}
    out = []
    for i, (title, q, unit, span, by) in enumerate(DIGEST_CHARTS):
        png = draw(ChartSpec(title, q, unit, thr.get(i), span_s=span, by=by), client, now=now, scope=scope,
                   subtitle=site_name(site))
        if png:
            out.append((title, png))
    return out


Clock = Callable[[], float]
