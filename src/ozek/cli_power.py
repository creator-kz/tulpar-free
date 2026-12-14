# SPDX-License-Identifier: BUSL-1.1
"""``ozek power``: the power-off and the start of a whole cluster in order (1.56.0, ``ozek.power``) — the plan, the
power-off and the start (each a unit of its own, ``tulpar-power``), the run's state, a stop before the nodes go, and
``resume`` at boot of the console's node (``ozek-power-resume.service``)."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any


def _svc():
    from .power import service
    return service


def _who() -> str:
    from .cli_backend import _whoami
    return _whoami()


def _fail(msg: str, code: int) -> int:
    print(msg, file=sys.stderr)
    return code


def _launch(what: str, a) -> int:
    if a.foreground:
        return cmd_power_run(a)
    try:
        unit = _svc().launch()
    except RuntimeError as exc:
        return _fail(str(exc), 1)
    print(f"{what} (служба {unit}); ход — «ozek power status» и страница кластера в консоли")
    return 0


def cmd_power_plan(a) -> int:
    plan = _svc().runner().plan(a.cluster)
    if a.json:
        print(json.dumps(plan, ensure_ascii=False, indent=1))
        return 1 if plan["refused"] else 0
    print(f"Кластер {plan['cluster']}: узлы {', '.join(plan['members'])}"
          + (f" (не в сети: {', '.join(plan['offline'])})" if plan["offline"] else ""))
    print(f"Работающих гостей: {len(plan['guests'])}, из них под HA: {sum(1 for g in plan['guests'] if g.get('ha'))}")
    print("Ceph: " + (("есть, флаги уже стоят: " + ", ".join(plan["flags_set"]) if plan["flags_set"] else "есть")
                      if plan["ceph"] else "нет"))
    print("Узел консоли " + (f"{plan['controller']} в этом кластере — выключается последним" if plan["controller_in"]
                             else "не в этом кластере"))
    for w in plan["warnings"]:
        print(f"внимание: {w}")
    for r in plan["refused"]:
        print(f"нельзя: {r}")
    return 1 if plan["refused"] else 0


def cmd_power_shutdown(a) -> int:
    from .power.run import PowerError
    if a.confirm != a.cluster:
        return _fail(f"подтвердите выключение кластера: --confirm {a.cluster}", 2)
    try:
        _svc().runner(user=_who()).shutdown(a.cluster, a.guest_timeout)
    except PowerError as exc:
        return _fail(str(exc), 1)
    return _launch(f"Выключение кластера {a.cluster} начато", a)


def cmd_power_start(a) -> int:
    from .power.run import PowerError
    try:
        _svc().runner(user=_who()).start(a.cluster)
    except PowerError as exc:
        return _fail(str(exc), 1)
    return _launch(f"Запуск кластера {a.cluster} начат", a)


def cmd_power_run(a) -> int:
    from .power.run import PowerError
    try:
        run = _svc().runner().run()
    except PowerError as exc:
        return _fail(str(exc), 1)
    print(f"Кластер {run['cluster']}: {run['state']}" + (f" — {run['error']}" if run.get("error") else ""))
    return 0 if run["state"] in ("off", "done", "cancelled") else 1


def cmd_power_resume(a) -> int:
    """At boot (ozek-power-resume.service): the console's own cluster the run powered off is started."""
    from .power.run import PowerError
    try:
        run = _svc().runner().resume()
    except PowerError as exc:
        return _fail(str(exc), 1)
    if run:
        print(f"Кластер {run['cluster']}: {run['state']}")
    return 0


def cmd_power_status(a) -> int:
    from .power import run as R
    run = R.load(_svc().STATE_DIR)
    if a.json:
        print(json.dumps(run, ensure_ascii=False, indent=1))
        return 0
    if not run:
        print("Выключений кластеров не было")
        return 0
    print(f"Кластер {run['cluster']}: {run['state']}, шаг {run.get('phase')}"
          + (f" — {run['error']}" if run.get("error") else ""))
    for e in (run.get("log") or [])[-15:]:
        print(f"  {e.get('text')}")
    return 0


def cmd_power_cancel(a) -> int:
    from .power.run import PowerError
    try:
        run = _svc().runner(user=_who()).cancel()
    except PowerError as exc:
        return _fail(str(exc), 1)
    print("Выключение остановлено" if run.get("state") == "cancelled" else
          "Остановка запрошена: прогон остановится после текущего действия")
    return 0


def _timeout(v: str) -> int:
    from .power.run import GUEST_TIMEOUT_MAX, GUEST_TIMEOUT_MIN
    try:
        n = int(v)
    except ValueError:
        n = -1
    if not GUEST_TIMEOUT_MIN <= n <= GUEST_TIMEOUT_MAX:
        raise argparse.ArgumentTypeError(f"от {GUEST_TIMEOUT_MIN} до {GUEST_TIMEOUT_MAX} с, а не «{v}»")
    return n


def register(sub: Any) -> None:
    pw = sub.add_parser("power", help="выключение и запуск кластера целиком, по порядку")
    psub = pw.add_subparsers(dest="power_cmd", required=True)
    sp = psub.add_parser("plan", help="что выключится и почему выключение может быть невозможно")
    sp.add_argument("--cluster", required=True)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_power_plan)
    sp = psub.add_parser("shutdown", help="выключить кластер: HA, гости, Ceph, узлы, узел консоли последним")
    sp.add_argument("--cluster", required=True)
    sp.add_argument("--confirm", default="", help="имя кластера ещё раз — подтверждение")
    sp.add_argument("--guest-timeout", type=_timeout, default=180, help="срок выключения гостя, с (60–1800)")
    sp.add_argument("--foreground", action="store_true", help="выполнить в этом процессе (не службой)")
    sp.set_defaults(func=cmd_power_shutdown)
    sp = psub.add_parser("start", help="запустить кластер, выключенный прогоном (узлы включены)")
    sp.add_argument("--cluster", required=True)
    sp.add_argument("--foreground", action="store_true", help="выполнить в этом процессе (не службой)")
    sp.set_defaults(func=cmd_power_start)
    sp = psub.add_parser("run", help="(служба tulpar-power) выполнить начатое выключение или запуск")
    sp.set_defaults(func=cmd_power_run)
    sp = psub.add_parser("resume", help="(при загрузке) запустить кластер консоли, выключенный прогоном")
    sp.set_defaults(func=cmd_power_resume)
    sp = psub.add_parser("status", help="состояние и журнал прогона")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_power_status)
    sp = psub.add_parser("cancel", help="остановить выключение до выключения узлов")
    sp.set_defaults(func=cmd_power_cancel)
