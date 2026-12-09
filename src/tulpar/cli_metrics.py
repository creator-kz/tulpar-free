# SPDX-License-Identifier: BUSL-1.1
"""`tulpar metrics …` — the metrics agent and collector of this node (docs/STAGE6.md §1, docs/ru/METRICS.md).

Registered by ``tulpar.cli.build_parser``. ``tick`` is what ``tulpar-metrics-tick.timer`` runs every 30 s; it is not
journaled (an automated run is not an action of a person, see ``tulpar.cli._audit_cli``).
"""
from __future__ import annotations

import json
import sys
from typing import Any


def register(sub: Any) -> None:
    sp = sub.add_parser("metrics", help="метрики этого узла: tick | status | collect")
    ss = sp.add_subparsers(dest="metrics_cmd", required=True)
    p = ss.add_parser("tick", help="(таймер) настроить агент по документу кластера и записать tulpar.prom")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_tick)
    p = ss.add_parser("status", help="агент метрик этого узла: служба, последний запуск, ошибки")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)
    p = ss.add_parser("collect", help="показать метрики tulpar.prom этого узла (ничего не записывает)")
    p.set_defaults(func=cmd_collect)
    p = ss.add_parser("install-doc", help="(роль Ansible metrics) записать документ кластера из stdin в кластерную "
                                         "файловую систему")
    p.set_defaults(func=cmd_install_doc)


def cmd_tick(a) -> int:
    from . import metrics
    res = metrics.tick()
    if a.json:
        print(json.dumps(res, ensure_ascii=False))
    return 1 if res.get("state") == "invalid" else 0


def cmd_status(a) -> int:
    from . import metrics
    st = metrics.status()
    if a.json:
        print(json.dumps(st, ensure_ascii=False, indent=1))
        return 0
    last = st.get("last_tick") or {}
    print(f"агент метрик: {'работает' if st['agent_active'] else 'остановлен'}")
    state = {"configured": "настроен",
             "unconfigured": "нет документа кластера (tulpar/metrics.json в кластерной файловой системе)",
             "invalid": "документ кластера с ошибками"}.get(last.get("state"), last.get("state") or "—")
    print(f"конфигурация: {state}")
    for e in (last.get("errors") or []) + (last.get("collect_errors") or []):
        print(f"  ошибка: {e}")
    return 0 if st["agent_active"] or last.get("state") == "unconfigured" else 1


def cmd_collect(a) -> int:
    from . import metrics
    text, errors = metrics.collect()
    print(text, end="")
    for e in errors:
        print(f"# ошибка: {e}")
    return 0


def cmd_install_doc(a) -> int:
    from . import metrics
    try:
        doc = json.loads(sys.stdin.read())
        print(metrics.install_doc(doc))
    except ValueError as exc:
        print(f"документ метрик отклонён: {exc}", file=sys.stderr)
        return 2
    return 0
