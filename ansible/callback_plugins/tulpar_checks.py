# SPDX-License-Identifier: BUSL-1.1
# Tulpar: collect results of "CHECK <ID> | <title>" tasks into a JSON-lines file.
from __future__ import annotations

DOCUMENTATION = r"""
name: tulpar_checks
type: aggregate
short_description: Write acceptance/health check results (tasks named "CHECK <ID> | <title>") as JSON lines
description:
  - Enabled with ANSIBLE_CALLBACKS_ENABLED=tulpar_checks; output file from env TULPAR_CHECK_RESULTS.
requirements: [enable in configuration]
"""

import json
import os
import re
import time

from ansible.plugins.callback import CallbackBase

CHECK_RE = re.compile(r"^CHECK\s+([A-Z][A-Z0-9]*-[0-9A-Z]+)\s*\|\s*(.+?)\s*$")
MAX_EVIDENCE = 600


def _evidence(res: dict) -> str:
    if res.get("censored"):
        return "(скрыто: no_log)"
    for key in ("msg", "stdout", "stderr"):
        val = res.get(key)
        if val:
            text = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
            return text[:MAX_EVIDENCE]
    if "results" in res:  # loops: summarise items
        items = res.get("results") or []
        failed = [str(i.get("item", "?"))[:80] for i in items if i.get("failed")]
        return f"{len(items)} проверок, ошибок: {len(failed)}" + (f" ({', '.join(failed[:5])})" if failed else "")
    return ""


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "tulpar_checks"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self):
        super().__init__()
        self.path = os.environ.get("TULPAR_CHECK_RESULTS")

    def _record(self, result, status: str) -> None:
        if not self.path:
            return
        name = (result.task_name or result._task.get_name() or "").strip()
        m = CHECK_RE.match(name)
        if not m:
            return
        rec = {"id": m.group(1), "title": m.group(2), "status": status, "host": result._host.get_name(),
               "evidence": _evidence(result._result or {}), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def v2_runner_on_ok(self, result):
        self._record(result, "passed")

    def v2_runner_on_failed(self, result, ignore_errors=False):
        self._record(result, "failed")

    def v2_runner_on_skipped(self, result):
        self._record(result, "skipped")

    def v2_runner_on_unreachable(self, result):
        self._record(result, "failed")
