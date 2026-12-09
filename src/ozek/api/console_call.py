# SPDX-License-Identifier: BUSL-1.1
"""The API's calls into the console's process (1.33.0) over the console's local socket (``ozek.web.console_local``):
an operation whose state lives in the console — VDI's — runs there with the caller the API authorized; run inside the
console (its forms' ``console-local`` way), it runs here directly. The console down — 503 ``console-unavailable``;
a call it took and did not answer in time — 504 ``console-timeout``. EVI's own accounts in its answers read «@evi»."""
from __future__ import annotations

import dataclasses
import os
from pathlib import Path
from typing import Any

import aiohttp

from tulpar import realms

from ..guests.core import Env, Outcome, Refused, Run

TIMEOUT_S = 300.0         # a pool's purge or a station's wake-up waits for EVI and the network


def sock() -> Path:
    from ..web import console_local
    return Path(os.environ.get("OZEK_CONSOLE_SOCK", str(console_local.SOCK)))


def console_of(env: Env) -> Any:
    """The console's application when this operation runs inside it (the console's ``console-local`` way)."""
    app = env.app
    getter = getattr(app, "get", None)
    if getter is None:
        return None
    if getter("console") is not None:
        return getter("console")
    return app if getter("vdi") is not None else None


def public(x: Any) -> Any:
    """What the console answers as people read it: EVI's own accounts «@evi» (``ivanov@pve`` → ``ivanov@evi``), as
    the console's pages show them — in strings, lists, objects and an outcome's message and data."""
    if isinstance(x, str):
        return realms.public(x)
    if isinstance(x, list):
        return [public(v) for v in x]
    if isinstance(x, dict):
        return {k: public(v) for k, v in x.items()}
    if isinstance(x, Outcome):
        return dataclasses.replace(x, message=public(x.message), data=public(x.data))
    return x


async def call(env: Env, run: Run, op: str, args: dict | None = None) -> Any:
    """``op`` with ``args`` for ``run``'s caller in the console's process → its outcome (a change) or value (a read);
    a refusal there is :class:`Refused` here; the run's notes and plan are the console's. EVI's own accounts in the
    answer read «@evi» (:func:`public`)."""
    try:
        return public(await _call(env, run, op, args))
    except Refused as exc:
        raise Refused(exc.status, exc.code, realms.public(str(exc.detail)), **(exc.extra or {})) from None


async def _call(env: Env, run: Run, op: str, args: dict | None) -> Any:
    from ..web import console_local
    console = console_of(env)
    if console is not None:
        fn = console_local.HANDLERS.get(op)
        if fn is None:
            raise Refused(404, "not-found", "нет такой операции")
        return await fn(Env(console), run.caller, run, **(args or {}))
    body = {"caller": console_local.caller_json(run.caller), "dry": run.dry, "args": args or {}}
    try:
        conn = aiohttp.UnixConnector(path=str(sock()))
        async with aiohttp.ClientSession(connector=conn, timeout=aiohttp.ClientTimeout(total=TIMEOUT_S)) as s:
            async with s.post(f"http://console/call/{op}", json=body) as r:
                doc = await r.json(content_type=None)
    except TimeoutError:
        # taken and not answered in time: the change may have been made — «unavailable» would invite another one
        raise Refused(504, "console-timeout", "Консоль не ответила вовремя — изменение могло быть выполнено: "
                                              "проверьте результат, прежде чем повторять") from None
    except (aiohttp.ClientError, OSError, ValueError) as exc:
        raise Refused(503, "console-unavailable", f"консоль не отвечает — VDI недоступен ({exc})") from None
    if not isinstance(doc, dict) or not doc.get("ok"):
        doc = doc if isinstance(doc, dict) else {}
        raise Refused(int(doc.get("status") or 503), str(doc.get("code") or "console-unavailable"),
                      str(doc.get("detail") or "консоль не ответила"), **(doc.get("extra") or {}))
    if "value" in doc:
        return doc["value"]
    run.notes.extend(doc.get("notes") or [])
    run.plan.extend(doc.get("plan") or [])
    run.writes += int(doc.get("writes") or 0)
    return Outcome(message=str(doc.get("message") or ""), obj=str(doc.get("object") or ""), data=doc.get("data") or {},
                   cluster=doc.get("cluster"))
