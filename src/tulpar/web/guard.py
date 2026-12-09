# SPDX-License-Identifier: BUSL-1.1
"""Connection guard of the web servers (console 8443, provisioning 8090, first-boot web 8443).

aiohttp keeps a connection that never sends a request open for ever: in the stress test a few thousand idle TCP
connections from one host used up every descriptor of the console (``LimitNOFILE``) and nobody could open it any
more. The guard wraps the protocol of every accepted connection:

* the header of the first request must arrive within ``header_timeout`` seconds of the connection (or of the end
  of the TLS handshake) — silent and slow («slowloris») clients are cut; between requests aiohttp's keep-alive
  timeout applies;
* one address holds at most ``per_ip`` connections at a time — a single host cannot take the descriptors of
  everybody else;
* an idle keep-alive connection is closed after 75 s (``web.run_app`` does the same; a bare ``AppRunner`` keeps it
  for an hour).

``serve_sites`` starts an application on guarded TCP sites (the same objects ``web.run_app`` uses inside).

Every answer of these servers says ``Server: Tulpar`` (the audit of 1.18.0, DAST-05): the middleware of the
applications set it only on what passed through them, and what aiohttp answers by itself — a request line it cannot
read (400), an ``Expect`` it does not know (417), an error no handler caught (500) — named the versions of Python and
aiohttp. Those answers also get ``X-Content-Type-Options: nosniff`` where aiohttp lets a hook see them.
"""
from __future__ import annotations

import asyncio
import logging
import ssl
import time
from collections import Counter

from aiohttp import web, web_response

log = logging.getLogger("tulpar.web.guard")


class MalformedOneLine(logging.Filter):
    """A request aiohttp's parser refuses (a 400: a bad request line, header or method) — one line in the log, with no
    traceback: the pre-production check of 25.11.2026 (T-8) — hostile traffic left a traceback of 9–11 lines per
    malformed request in the console's log (1286 after 46 thousand requests); the handlers never failed. The text of
    the parser's refusal is cut to one line of printable characters (it quotes the client's bytes)."""

    def filter(self, record: logging.LogRecord) -> bool:
        from aiohttp.http_exceptions import HttpProcessingError
        exc = record.exc_info[1] if record.exc_info else None
        if isinstance(exc, HttpProcessingError):
            remote = record.args[0] if isinstance(record.args, tuple) and record.args else "?"
            why = "".join(ch if " " <= ch < "\x7f" else " " for ch in str(getattr(exc, "message", "") or exc))
            record.msg, record.args = "a malformed request from %s refused: %s", (remote, " ".join(why.split())[:200])
            record.exc_info = record.exc_text = None
            record.levelno, record.levelname = logging.WARNING, "WARNING"
        return True


MALFORMED = MalformedOneLine()

SERVER = "Tulpar"
# the default «Server» of every answer aiohttp prepares — those before or past any application too
web_response.SERVER_SOFTWARE = SERVER


async def _own_headers(request: web.BaseRequest, response: web.StreamResponse) -> None:
    """``on_response_prepare`` of every guarded application: no versions, no sniffing — also on the answers aiohttp
    made itself after the routing (an error no handler caught)."""
    response.headers["Server"] = SERVER
    response.headers.setdefault("X-Content-Type-Options", "nosniff")

HEADER_TIMEOUT = 30.0
PER_IP = 256
KEEPALIVE_TIMEOUT = 75.0   # an idle keep-alive connection between requests (aiohttp's AppRunner default: 1 hour)
LOG_EVERY = 60.0


class Guard:
    """Counters and limits shared by the connections of one site."""

    def __init__(self, *, header_timeout: float = HEADER_TIMEOUT, per_ip: int = PER_IP, name: str = "web"):
        self.header_timeout = header_timeout
        self.per_ip = per_ip
        self.name = name
        self.active: Counter[str] = Counter()
        self.refused = 0
        self.expired = 0
        self._logged = 0.0

    def admit(self, ip: str | None) -> bool:
        if ip is None:
            return True
        if self.active[ip] >= self.per_ip:
            self.refused += 1
            self._note(f"{self.name}: адрес {ip} держит {self.per_ip} соединений — новые отклоняются")
            return False
        self.active[ip] += 1
        return True

    def release(self, ip: str | None) -> None:
        if ip is None:
            return
        self.active[ip] -= 1
        if self.active[ip] <= 0:
            del self.active[ip]

    def expire(self, ip: str | None) -> None:
        self.expired += 1
        self._note(f"{self.name}: соединение {ip} без запроса {self.header_timeout:.0f} с — закрыто")

    def _note(self, msg: str) -> None:
        now = time.monotonic()
        if now - self._logged >= LOG_EVERY:   # a flood must not flood the log as well
            self._logged = now
            log.warning("%s (отклонено %d, закрыто по тайм-ауту %d)", msg, self.refused, self.expired)

    def stats(self) -> dict:
        return {"connections": sum(self.active.values()), "addresses": len(self.active), "refused": self.refused,
                "expired": self.expired}


class GuardedProtocol(asyncio.Protocol):
    """The protocol of one connection in front of aiohttp's request handler (every call is passed on)."""

    def __init__(self, inner: asyncio.Protocol, guard: Guard):
        self.inner = inner
        self.guard = guard
        self.transport: asyncio.BaseTransport | None = None
        self.ip: str | None = None
        self.admitted = False
        self.timer: asyncio.TimerHandle | None = None
        self.tail = b""

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport
        peer = transport.get_extra_info("peername")
        self.ip = str(peer[0]) if isinstance(peer, (tuple, list)) and peer else None
        if not self.guard.admit(self.ip):
            transport.abort()
            return
        self.admitted = True
        self.timer = asyncio.get_running_loop().call_later(self.guard.header_timeout, self._expire)
        self.inner.connection_made(transport)

    def data_received(self, data: bytes) -> None:
        if self.timer is not None:
            seen = self.tail + data
            if b"\r\n\r\n" in seen:                # the header of the first request is complete
                self.timer.cancel()
                self.timer = None
                self.tail = b""
            else:
                self.tail = seen[-3:]
        if self.admitted:
            self.inner.data_received(data)

    def eof_received(self) -> bool | None:
        return self.inner.eof_received() if self.admitted else None

    def connection_lost(self, exc: Exception | None) -> None:
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        if self.admitted:
            self.admitted = False
            self.guard.release(self.ip)
            self.inner.connection_lost(exc)

    def pause_writing(self) -> None:
        if self.admitted:
            self.inner.pause_writing()

    def resume_writing(self) -> None:
        if self.admitted:
            self.inner.resume_writing()

    def _expire(self) -> None:
        self.timer = None
        self.guard.expire(self.ip)
        if self.transport is not None:
            self.transport.abort()


class GuardedSite(web.TCPSite):
    """``web.TCPSite`` whose connections pass the :class:`Guard`."""

    def __init__(self, runner: web.BaseRunner, host: str | None = None, port: int | None = None, *,
                 guard: Guard | None = None, **kw):
        super().__init__(runner, host, port, **kw)
        self.guard = guard or Guard()

    async def start(self) -> None:
        await web.BaseSite.start(self)          # registers the site with its runner
        loop = asyncio.get_running_loop()
        server = self._runner.server
        if server is None:
            raise RuntimeError("the runner is not set up")
        guard = self.guard
        self._server = await loop.create_server(
            lambda: GuardedProtocol(server(), guard), self._host, self._port, ssl=self._ssl_context,
            backlog=self._backlog, reuse_address=self._reuse_address, reuse_port=self._reuse_port)


async def start_site(app: web.Application, host: str, port: int, *, ssl_context: ssl.SSLContext | None = None,
                     guard: Guard | None = None,
                     keepalive_timeout: float = KEEPALIVE_TIMEOUT) -> tuple[web.AppRunner, GuardedSite]:
    if not app.frozen and _own_headers not in app.on_response_prepare:
        app.on_response_prepare.append(_own_headers)
    server_log = logging.getLogger("aiohttp.server")
    if MALFORMED not in server_log.filters:
        server_log.addFilter(MALFORMED)
    runner = web.AppRunner(app, access_log=None, keepalive_timeout=keepalive_timeout)
    await runner.setup()
    site = GuardedSite(runner, host, port, ssl_context=ssl_context, guard=guard)
    await site.start()
    return runner, site


def serve_sites(app: web.Application, host: str, port: int, *, ssl_context: ssl.SSLContext | None = None,
                guard: Guard | None = None) -> None:
    """Run ``app`` on a guarded site until the process is stopped (the replacement of ``web.run_app``)."""
    async def run() -> None:
        runner, _site = await start_site(app, host, port, ssl_context=ssl_context, guard=guard)
        try:
            await asyncio.Event().wait()
        finally:
            await runner.cleanup()
    asyncio.run(run())


__all__ = ["MALFORMED", "Guard", "GuardedProtocol", "GuardedSite", "HEADER_TIMEOUT", "KEEPALIVE_TIMEOUT", "PER_IP",
           "MalformedOneLine", "serve_sites", "start_site"]
