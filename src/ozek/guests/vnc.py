# SPDX-License-Identifier: BUSL-1.1
"""The guest console's screen (1.38.0, docs/STAGE38.md §6): the VNC proxy of a running guest on its node — EVI's
``vncproxy`` for whoever may open its console (``vm.console`` at its scopes) — and the byte stream to the proxy's port
on the node (``ozek.pve.link.console_dial``: directly on the console's node, through the node's SSH master on the
others; 1.22.0 — not through a web service of the base system).

The console's link pages (``ozek.web.views.console``) relay the browser to this stream; the proxy's ticket and password
never leave the console's process."""
from __future__ import annotations

import asyncio
import contextlib
from typing import Any

import aiohttp

from ..pve import PveApiError, link
from .core import Caller, Env, conflict, locate, require, upstream

PRIV = "vm.console"


class _Msg:
    __slots__ = ("type", "data")

    def __init__(self, type_: Any, data: bytes):
        self.type = type_
        self.data = data


class VncStream:
    """The console's byte stream to a node's VNC/SPICE port, presented like an aiohttp websocket to the relay: binary
    messages in, ``send_bytes``/``send_str`` out."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, proc: Any = None):
        self._r = reader
        self._w = writer
        self._proc = proc
        self._closed = False

    def __aiter__(self):
        return self

    async def __anext__(self) -> _Msg:
        try:
            data = await self._r.read(65536)
        except (OSError, asyncio.IncompleteReadError):
            data = b""
        if not data:
            raise StopAsyncIteration
        return _Msg(aiohttp.WSMsgType.BINARY, data)

    async def send_bytes(self, data: bytes) -> None:
        self._w.write(data)
        await self._w.drain()

    async def send_str(self, data: str) -> None:
        await self.send_bytes(data.encode())

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(Exception):
            self._w.close()
        if self._proc is not None:
            with contextlib.suppress(Exception):
                self._proc.terminate()


async def proxy(env: Env, caller: Caller, cluster: str, vmid: Any, *, kind: str | None = None) -> dict:
    """EVI's VNC proxy of a running guest the caller may open → ``{"node", "kind", "port", "ticket", "password",
    "name", "scopes"}`` (the ticket and the password are the console's process's: never in an answer). EVI's refusal
    — :func:`upstream` (502) with EVI's words."""
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=PRIV, live=True)
    require(caller, PRIV, g.scopes)
    if g.status != "running":
        raise conflict("Консоль доступна только у работающей ВМ.")
    params: dict[str, Any] = {"websocket": 1}
    if g.kind == "qemu":
        params["generate-password"] = 1
    try:
        res = await api.post(f"/nodes/{g.node}/{g.kind}/{g.vmid}/vncproxy", **params) or {}
    except (PveApiError, ValueError) as exc:
        raise upstream(f"EVI не открыл консоль: {exc}") from None
    return {"node": g.node, "kind": g.kind, "port": str(res.get("port")), "ticket": str(res.get("ticket") or ""),
            "password": res.get("password") or "", "name": g.name, "scopes": g.scopes}


async def open_stream(env: Env, cluster: str, node: str, port: str) -> VncStream:
    """The stream to the guest's console port on ``node`` of ``cluster``."""
    reg = env.registry(env.model())
    local = reg.route(cluster).local
    kind, target = link.console_dial(node, port, local=local, base=getattr(reg, "sock_dir", None))
    if kind == "tcp":
        reader, writer = await asyncio.open_connection(target[0], target[1])
        return VncStream(reader, writer)
    proc = await asyncio.create_subprocess_exec(*target, stdin=asyncio.subprocess.PIPE,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    return VncStream(proc.stdout, proc.stdin, proc)
