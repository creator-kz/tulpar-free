# SPDX-License-Identifier: BUSL-1.1
"""Alerts from the TSDB (docs/STAGE6.md §3): the monitor evaluates ``catalog.RULES`` every minute.

``evaluate(client, now, pending)`` runs every rule as an instant query; every series of the answer is a condition of
one object (``Rule.key`` filled from the series' labels). ``pending`` remembers since when each condition holds (the
rule's ``for_s``); the monitor keeps it between ticks. The result goes to ``snap["metrics"]``, and
``ozek.monitor.alerts`` turns it into alerts of the existing store (rules of a failed query keep their alerts:
no data is not «resolved»). The replicas' own health becomes the rules ``metrics_replica_down`` / ``metrics_tsdb_down``.
"""
from __future__ import annotations

import logging
import string
from typing import Any

from .. import charts
from . import catalog, client
from .client import MetricsClient, MetricsError

log = logging.getLogger("ozek.metrics.rules")
REPLICA_DOWN_S = 180


class _Labels(dict):
    """format_map() source: a missing label reads as «?», never a KeyError."""

    def __missing__(self, key: str) -> str:
        return "?"


_FMT = string.Formatter()


def fill(template: str, labels: dict[str, Any]) -> str:
    """Fill a key or message template from the labels of a series (one pass: label values stay text)."""
    try:
        return _FMT.vformat(template, (), _Labels({k: str(v) for k, v in labels.items()}))
    except (ValueError, IndexError):
        return template


def unfill(template: str, key: str) -> dict[str, str]:
    """The labels a key was filled from (``metrics:{node}`` and ``metrics:evi02`` → {"node": "evi02"}); {} when the key
    is not of the template."""
    import re
    parts, names = [], []
    for literal, field, _spec, _conv in _FMT.parse(template):
        parts.append(re.escape(literal))
        if field:
            names.append(field)
            parts.append(f"(?P<{field}>.+?)")
    m = re.fullmatch("".join(parts), key)
    return {k: v for k, v in m.groupdict().items()} if m else {}


def fmt(v: float | None, unit: str) -> str:
    if v is None:
        return "—"
    if unit == "" and float(v).is_integer():
        return str(int(v))
    if unit == "":
        return f"{v:.3g}"
    return charts.fmt_value(v, unit)


def evaluate(client: MetricsClient, now: float, pending: dict[str, float],
             rules: tuple[catalog.Rule, ...] = catalog.RULES) -> dict:
    """→ {"conds": [{rule, key, severity, title, message, since, for_s}], "failed": [rule ids], "errors": [...],
    "replicas": {name: error|None}}; ``pending`` (``"rule|key" → first seen``) is updated in place."""
    conds: list[dict] = []
    failed: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()
    unreachable = False
    for r in rules:
        if unreachable:  # no replica answers: do not wait for every rule's timeout
            failed.append(r.id)
            seen.update(k for k in pending if k.startswith(r.id + "|"))
            continue
        try:
            res = client.query(r.query, at=now)
        except MetricsError as exc:
            failed.append(r.id)
            unreachable = exc.unreachable
            if len(errors) < 5:
                errors.append(f"{r.id}: {exc}")
            # its pending conditions stay as they were (unknown, not resolved)
            seen.update(k for k in pending if k.startswith(r.id + "|"))
            continue
        well: set[str] = set()
        for item in res:
            labels = dict(item.get("metric") or {})
            value = item.get("value")
            key = fill(r.key, labels)
            pk = f"{r.id}|{key}"
            if r.above is not None and (value is None or value <= r.above):
                well.add(pk)               # at or below the bound: well (the comparison is the monitor's)
                continue
            if pk in seen:  # two series of one object (e.g. two links): one condition, the worst value counts
                continue
            seen.add(pk)
            since = pending.setdefault(pk, now)
            labels["value"] = fmt(value, r.unit)
            conds.append({"rule": r.id, "key": key, "severity": r.severity, "title": r.title,
                          "message": fill(r.message, labels) + (f". {r.runbook}" if r.runbook else ""),
                          "since": int(since), "for_s": r.for_s, "node": labels.get("node")})
        if r.sticky:     # gone from the answer, not seen well: silent longer than the query looks back (OPS-02)
            for pk in [k for k in pending if k.startswith(r.id + "|") and k not in seen and k not in well]:
                seen.add(pk)
                key = pk.split("|", 1)[1]
                labels = unfill(r.key, key)
                labels["value"] = r.gone
                conds.append({"rule": r.id, "key": key, "severity": r.severity, "title": r.title,
                              "message": fill(r.message, labels) + (f". {r.runbook}" if r.runbook else ""),
                              "since": int(pending[pk]), "for_s": r.for_s, "node": labels.get("node"), "gone": True})
    for k in [k for k in pending if k not in seen]:
        del pending[k]
    replicas = client.health()
    return {"conds": conds, "failed": failed, "errors": errors, "replicas": replicas}


def replica_conds(replicas: dict[str, str | None], down_since: dict[str, float], now: float) -> list[dict]:
    """The TSDB's own state: a replica that does not answer for 3 minutes (the other one serves: warning), none
    answers (critical). ``down_since`` is kept by the monitor."""
    out = []
    for name, err in replicas.items():
        if err is None:
            down_since.pop(name, None)
            continue
        since = down_since.setdefault(name, now)
        if now - since >= REPLICA_DOWN_S:
            out.append({"rule": "metrics_replica_down", "key": f"metrics:tsdb:{name}", "severity": "warning",
                        "title": "Реплика TSDB недоступна", "since": int(since), "for_s": 0,
                        "message": f"реплика базы метрик на узле {name} не отвечает: {err}. Агенты копят данные "
                                   "в очереди и дошлют их после восстановления; консоль читает другую реплику."})
    if replicas and all(e is not None for e in replicas.values()) and \
            all(now - down_since.get(n, now) >= REPLICA_DOWN_S for n in replicas):
        out.append({"rule": "metrics_tsdb_down", "key": "metrics:tsdb", "severity": "critical",
                    "title": "База метрик недоступна", "since": int(min(down_since.values())), "for_s": 0,
                    "message": "ни одна реплика базы метрик не отвечает: графики, оповещения по метрикам, "
                               "ИИ-аналитика и DRS не работают. Проверьте victoria-metrics и tulpar-vmauth на "
                               "узлах TSDB (компонент «Метрики»)."})
    return out


def _description(r: Any) -> str:
    """What a rule of the metrics is, a whole sentence: its runbook (``{hint}``, said in its turn), its condition."""
    hint, query, minutes = r.runbook, client.public_query(r.query), r.for_s // 60   # evi_*, as people query them
    if r.above is not None:
        query = f"{query} > {r.above:g}"
    if r.for_s:
        return f"{hint} Условие (MetricsQL): {query}; держится {minutes} мин."
    return f"{hint} Условие (MetricsQL): {query}."


RULE_META = [
    {"id": r.id, "title": r.title, "severity": r.severity, "severities": [r.severity], "settings": [],
     "description": _description(r)}
    for r in catalog.RULES
] + [
    {"id": "metrics_replica_down", "title": "Реплика TSDB недоступна", "severity": "warning",
     "severities": ["warning"], "settings": [],
     "description": "Реплика базы метрик (VictoriaMetrics за vmauth, порт 8427) не отвечает дольше 3 минут. "
                    "Данные не теряются: агенты копят их в очереди на диске узла и досылают."},
    {"id": "metrics_tsdb_down", "title": "База метрик недоступна", "severity": "critical",
     "severities": ["critical"], "settings": [],
     "description": "Не отвечает ни одна реплика базы метрик: графики, оповещения по метрикам, ИИ-аналитика и "
                    "DRS не работают."},
]
RULE_IDS = {m["id"] for m in RULE_META}
