# SPDX-License-Identifier: BUSL-1.1
"""The loops of the services start under systemd only (1.21.2).

Found by the lab's sweep of the command line on the packages of 1.21.1: «tulpar controller run» typed in a shell
started a second manager of the controller's role beside the service's own — on the active node it took the role
over its own lock, and stopped by Ctrl+C it wrote «standby» over the active role. The same holds for every loop a
unit runs: a second ``ozek monitor run`` sends the alerts twice, a second ``ozek ai run`` runs the automation twice.

systemd gives every process of a unit ``INVOCATION_ID`` (ExecStart, ExecStopPost); a shell, ``ssh`` and
``docker exec`` do not. A loop started without it refuses with exit code 2 and says what to do instead. The servers
of the consoles (``ozek web``, ``ozek service``) are not guarded: a second one cannot take their address; nor is
``tulpar dcui``, the console's screen that an operator may open by hand."""
from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from typing import TextIO

# (program, command) → (unit, what a second loop would do, what to run instead)
LOOPS: dict[tuple[str, str], tuple[str, str, str]] = {
    ("tulpar", "controller run"): ("tulpar-controller.service",
                                   "второй экземпляр спорил бы со службой за роль активного контроллера",
                                   "роль и реплика — «tulpar controller status»"),
    ("tulpar", "controller replicate"): ("tulpar-controller-replica.service",
                                         "реплику на резервные узлы отправляли бы два процесса",
                                         "реплика — «tulpar controller status»"),
    ("tulpar", "controller vip"): ("tulpar-controller-vip.service",
                                   "адрес консоли ставили бы и снимали два процесса",
                                   "проверки контроллера — «tulpar controller check»"),
    ("ozek", "monitor run"): ("ozek-monitor.service", "оповещения уходили бы дважды",
                              "один цикл мониторинга — «ozek monitor tick»"),
    ("ozek", "ai run"): ("ozek-ai.service", "автоматизация выполнялась бы дважды",
                         "один цикл ИИ-аналитики — «ozek ai tick»"),
    # 1.22.0 (docs/STAGE22.md §2.1): the console's channel to the nodes
    ("ozek", "link run"): ("ozek-link.service", "к каждому узлу шли бы два канала, и их сокеты подменяли бы друг друга",
                           "состояние каналов — «ozek link status»"),
    # 1.24.0 (docs/STAGE24.md): the integration API
    ("ozek", "api"): ("ozek-api.service", "второй экземпляр рассылал бы события подписчикам дважды",
                      "операции и права — «Справка → API» в консоли"),
}


def by_hand(env: Mapping[str, str] | None = None) -> bool:
    """True when this process is no process of a systemd unit."""
    env = os.environ if env is None else env
    return not env.get("INVOCATION_ID")


def refused(prog: str, command: str, env: Mapping[str, str] | None = None, err: TextIO | None = None) -> bool:
    """True — and the reason on stderr — when the loop ``prog command`` was started by hand rather than by its unit."""
    unit, why, instead = LOOPS[(prog, command)]
    if not by_hand(env):
        return False
    print(f"{prog}: «{prog} {command}» — служба {unit}, её запускает systemd; вручную она не запускается: {why}. "
          f"Вместо этого: {instead}; служба — «systemctl status {unit}», перезапуск — «systemctl restart {unit}»",
          file=err or sys.stderr)
    return True
