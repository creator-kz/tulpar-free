# SPDX-License-Identifier: BUSL-1.1
"""`tulpar hw …` (hardware inventory, docs/STAGE2.md §3) and `tulpar node-report` (the reports of the node into the
cluster file system) — the open core's; `tulpar tuning …` is the closed module ``cli_tuning``.

Registered by ``tulpar.cli.build_parser`` (stage 2 hook). JSON output goes to stdout only (the check playbooks parse
it); messages for people are in Russian.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def register(sub: Any) -> None:
    sp = sub.add_parser("hw", help="оборудование узла: inventory | problems")
    sp.add_argument("action", choices=["inventory", "problems"],
                    help="inventory — CPU, память, PCI, сеть, FC, диски; problems — устройства без драйвера и "
                         "ошибки загрузки прошивок")
    sp.add_argument("--json", action="store_true", help="вывести JSON (hardware.json / список проблем)")
    sp.set_defaults(func=cmd_hw)
    p = sub.add_parser("node-report", help="(таймер) отчёты узла hardware/san/tuning/fabric в "
                       "/etc/evi/nodes/<узел>/tulpar")
    p.add_argument("--dump", action="store_true", help="вывести отчёты всех узлов кластера одним JSON")
    p.add_argument("--print", action="store_true", help="собрать и вывести отчёты этого узла, не записывая")
    p.add_argument("--force", action="store_true", help="записать отчёты и до завершения первой загрузки")
    p.add_argument("--if-changed", action="store_true",
                   help="(таймер) не перезаписывать неизменившиеся отчёты моложе 10 минут")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_node_report)


def _print_json(doc: Any, compact: bool = False) -> None:
    sys.stdout.write((json.dumps(doc, ensure_ascii=False, separators=(",", ":")) if compact
                      else json.dumps(doc, ensure_ascii=False, indent=1)) + "\n")


def _gib(n: int | None) -> str:
    return f"{(n or 0) / 1024 ** 3:.1f} ГиБ"


def cmd_hw(a) -> int:
    from . import hardware
    doc = hardware.inventory(sections=None if a.action == "inventory" else ("kernel", "pci", "firmware"))
    if a.action == "problems":
        rep = hardware.problems_report(doc)
        if a.json:
            _print_json(rep)
            return 0
        for e in rep["errors"]:
            print(f"внимание: {e}")
        print(f"PCI-устройств: {rep['pci_total']}, требуют драйвер: {rep['pci_need_driver']}, "
              f"с драйвером: {rep['pci_with_driver']}; ошибок загрузки прошивок: {rep['firmware_errors']}")
        if not rep["problems"]:
            print("проблем не найдено")
        for p in rep["problems"]:
            print(f"- {p['text']}\n  что делать: {p['hint']}")
        return 0
    if a.json:
        _print_json(doc)
        return 0
    cpu, mem = doc.get("cpu") or {}, doc.get("memory") or {}
    iommu = cpu.get("iommu") or {}
    cf = cpu.get("cpufreq") or {}
    print(f"Узел {doc['node']}, ядро {doc['kernel'].get('release')} ({doc['kernel'].get('arch')})")
    print(f"Процессор: {cpu.get('model')} — сокетов {cpu.get('sockets')}, ядер {cpu.get('cores')}, потоков "
          f"{cpu.get('threads')}, NUMA-узлов {cpu.get('numa_nodes')}, виртуализация {cpu.get('virtualization') or '—'}"
          f", IOMMU {'вкл.' if iommu.get('enabled') else 'выкл.'}, регулятор частоты "
          f"{', '.join(cf.get('governors') or []) or '—'}")
    print(f"Память: {_gib(mem.get('total_bytes'))}, подкачка {_gib(mem.get('swap_bytes'))}")
    print("Сетевые адаптеры:")
    for n in doc.get("nics") or []:
        r = n.get("rings") or {}
        rings = f"кольца {r.get('rx')}/{r.get('tx')} (макс. {r.get('rx_max')}/{r.get('tx_max')})" if r else "кольца —"
        print(f"  {n['name']:<12} {n.get('driver') or '—':<10} прошивка {n.get('firmware') or '—'}; "
              f"{n.get('speed_mbps') or '—'} Мбит/с; {rings}; {n.get('model') or ''}")
    for h in doc.get("fc_hosts") or []:
        print(f"FC {h['host']}: WWPN {h.get('wwpn')} WWNN {h.get('wwnn')} {h.get('state')} {h.get('speed') or ''}")
    print(f"iSCSI IQN: {(doc.get('iscsi') or {}).get('initiator') or '—'}; NVMe hostnqn: "
          f"{(doc.get('nvme') or {}).get('hostnqn') or '—'}")
    print("Диски:")
    for d in doc.get("disks") or []:
        print(f"  {d['name']:<10} {d.get('transport'):<8} {'HDD' if d.get('rotational') else 'SSD'} "
              f"{_gib(d.get('size_bytes')):>12}  планировщик {d.get('scheduler') or '—':<12} {d.get('model') or ''}")
    probs = doc.get("problems") or []
    print(f"Проблемы: {len(probs)}" + (" — подробности: tulpar hw problems" if probs else ""))
    for e in doc.get("errors") or []:
        print(f"внимание: {e}")
    return 0


def cmd_node_report(a) -> int:
    from . import node_report
    if a.dump:
        _print_json(node_report.dump(), compact=True)
        return 0
    if a.print:
        docs = node_report.collect(node_report.node_name(), int(__import__("time").time()),
                                   node_report.default_collectors())
        _print_json(docs)
        return 0
    import os
    state = Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))
    if not (state / ".identity-done").exists() and not a.force:
        # before identity the node still has the installer's hostname: the report would land in the wrong directory
        print("узел ещё не получил своё имя (первая загрузка не завершена) — отчёт не записан")
        return 0
    r = node_report.run_report(refresh=node_report.REFRESH_S if a.if_changed else 0)
    if a.json:
        _print_json(r)
    else:
        print(f"{r['node']}: {r['dir']} — " + ", ".join(f"{k} {v}" for k, v in r["files"].items()))
        for e in r["errors"]:
            print(f"ошибка: {e}", file=sys.stderr)
    return 1 if r["errors"] else 0
