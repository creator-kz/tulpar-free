# SPDX-License-Identifier: BUSL-1.1
"""Forwarding of the audit log and the platform's events to the organization's collector (docs/STAGE5.md §4).

The audit files themselves are the spool: every sink keeps its own read position (file + byte offset) in
``<state>/forward/<sink>.json`` and moves it only after the collector accepted a batch, so a collector that is down
loses nothing — it catches up when it is back (records older than the audit retention are gone with their files).

Sinks (``seed: logging.forward[]``):
* ``syslog`` — RFC 5424 over ``udp``, ``tcp`` or ``tls`` (octet counting, RFC 6587 / RFC 5425); structured data
  ``[tulpar@32473 …]`` and the record as JSON in MSG; facility authpriv (audit) or local0 (the rest), severity from the
  result;
* ``http`` — HTTPS POST: ``ndjson`` (one record per line), ``elastic`` (bulk API), ``splunk`` (HEC events), ``loki``
  (push API); a token from ``secrets.json`` goes to the header the format needs.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import json
import os
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .audit import FILE_RE, AuditLog

ENTERPRISE = 32473  # IANA example private enterprise number (RFC 5612) for the structured data id
FACILITY = {"audit": 10, "job": 16, "alert": 16, "log": 16}   # authpriv, local0
APP = "tulpar"
MAX_BATCH = 500
MAX_BATCH_BYTES = 1 << 20
BACKOFF_MAX = 300.0


def severity(rec: dict) -> int:
    res = str(rec.get("result") or "ok")
    if rec.get("cat") == "alert":
        return 2 if rec.get("severity") == "critical" else 4
    if res in ("denied", "failed", "error"):
        return 4
    return 6


def _sd_value(v: Any) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def rfc5424(rec: dict, hostname: str | None = None) -> bytes:
    """One RFC 5424 message (without transport framing)."""
    pri = FACILITY.get(rec.get("cat", "audit"), 16) * 8 + severity(rec)
    ts = rec.get("ts") or dt.datetime.now(dt.UTC).isoformat()
    host = (hostname or rec.get("host") or "-").replace(" ", "_")[:255]
    msgid = (str(rec.get("type") or rec.get("cat") or "-").replace(" ", "_") or "-")[:32]
    sd_items = []
    for k in ("user", "action", "result", "object", "ip", "seq"):
        if rec.get(k) not in (None, ""):
            sd_items.append(f'{k}="{_sd_value(rec[k])}"')
    sd = f"[{APP}@{ENTERPRISE} {' '.join(sd_items)}]" if sd_items else "-"
    msg = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
    return f"<{pri}>1 {ts} {host} {APP} {os.getpid()} {msgid} {sd} ".encode() + b"\xef\xbb\xbf" + msg.encode()


def octet_frame(msg: bytes) -> bytes:
    return str(len(msg)).encode() + b" " + msg


def http_body(fmt: str, recs: list[dict], sink: dict) -> tuple[bytes, str]:
    if fmt == "ndjson":
        return b"".join(json.dumps(r, ensure_ascii=False).encode() + b"\n" for r in recs), "application/x-ndjson"
    if fmt == "elastic":
        index = sink.get("index") or "tulpar-audit"
        lines = []
        for r in recs:
            lines.append(json.dumps({"create": {"_index": index}}))
            lines.append(json.dumps(dict(r, **{"@timestamp": r.get("ts")}), ensure_ascii=False))
        return ("\n".join(lines) + "\n").encode(), "application/x-ndjson"
    if fmt == "splunk":
        out = []
        for r in recs:
            t = _epoch(r.get("ts"))
            out.append(json.dumps({"time": t, "host": r.get("host"), "source": APP,
                                   "sourcetype": f"{APP}:{r.get('cat', 'audit')}",
                                   "index": sink.get("index") or None, "event": r}, ensure_ascii=False))
        return "".join(out).encode(), "application/json"
    if fmt == "loki":
        streams: dict[str, list] = {}
        for r in recs:
            streams.setdefault(r.get("cat", "audit"), []).append(
                [str(int(_epoch(r.get("ts")) * 1e9)), json.dumps(r, ensure_ascii=False)])
        body = {"streams": [{"stream": {"job": APP, "category": c, "host": socket.gethostname()}, "values": v}
                            for c, v in streams.items()]}
        return json.dumps(body, ensure_ascii=False).encode(), "application/json"
    raise ValueError(f"неизвестный формат {fmt}")


def _epoch(ts: str | None) -> float:
    if not ts:
        return time.time()
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


class SinkError(Exception):
    pass


class Sink:
    def __init__(self, cfg: dict, secrets: dict | None = None, ca_pem: str | None = None,
                 ca_error: str | None = None):
        self.cfg = cfg
        self.name = cfg["name"]
        self.secrets = secrets or {}
        self.ca_pem = ca_pem
        self.ca_error = ca_error
        self.categories = set(cfg.get("categories") or ["audit"])
        self.timeout = float(cfg.get("timeout", 10))

    def wants(self, rec: dict) -> bool:
        cat = rec.get("cat", "audit")
        if not isinstance(cat, str) or cat not in self.categories:   # a line made by hand: no category of a record
            return False
        if rec.get("type") == "access" and not self.cfg.get("reads", True):
            return False
        return True

    def _ctx(self) -> ssl.SSLContext:
        if self.ca_error:
            raise SinkError(self.ca_error)
        ctx = ssl.create_default_context(cadata=self.ca_pem) if self.ca_pem else ssl.create_default_context()
        cert = self.cfg.get("client_cert")
        if cert:
            ctx.load_cert_chain(cert, self.cfg.get("client_key"))
        return ctx

    def send(self, recs: list[dict]) -> None:
        if not recs:
            return
        t = self.cfg["type"]
        tls = self.cfg.get("protocol") == "tls" if t == "syslog" else str(self.cfg.get("url", "")).startswith("https")
        if tls and self.ca_error:
            raise SinkError(self.ca_error)
        try:
            if t == "syslog":
                self._syslog(recs)
            elif t == "http":
                self._http(recs)
            else:
                raise SinkError(f"неизвестный тип приёмника {t}")
        except (OSError, ssl.SSLError) as exc:
            raise SinkError(f"{type(exc).__name__}: {exc}") from exc

    def _syslog(self, recs: list[dict]) -> None:
        host, port = self.cfg["host"], int(self.cfg.get("port") or (6514 if self.cfg.get("protocol") == "tls"
                                                                   else 514))
        proto = self.cfg.get("protocol", "tcp")
        msgs = [rfc5424(r) for r in recs]
        if proto == "udp":
            with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
                for m in msgs:
                    s.sendto(m[:8192], (host, port))
            return
        raw = socket.create_connection((host, port), timeout=self.timeout)
        conn = raw
        try:
            if proto == "tls":
                conn = self._ctx().wrap_socket(raw, server_hostname=self.cfg.get("server_name") or host)
            conn.sendall(b"".join(octet_frame(m) for m in msgs))
            if proto == "tls":  # close_notify: the collector knows the stream ended cleanly
                with contextlib.suppress(OSError, ssl.SSLError):
                    conn.unwrap()
        finally:
            conn.close()

    def _http(self, recs: list[dict]) -> None:
        fmt = self.cfg.get("format", "ndjson")
        body, ctype = http_body(fmt, recs, self.cfg)
        headers = {"Content-Type": ctype, "User-Agent": f"{APP}-forwarder"}
        token = self.secrets.get(self.cfg["token_secret"]) if self.cfg.get("token_secret") else None
        if token:
            headers["Authorization"] = {"splunk": f"Splunk {token}", "elastic": f"ApiKey {token}"}.get(
                fmt, f"Bearer {token}")
        for k, v in (self.cfg.get("headers") or {}).items():
            headers[str(k)] = str(v)
        url = self.cfg["url"]
        if not url.startswith("https://") and not self.cfg.get("allow_plain_http"):
            raise SinkError("приёмник http: нужен https:// (или allow_plain_http для стенда)")
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310 - https only
        ctx = self._ctx() if url.startswith("https://") else None
        # no redirect is followed (the audit of 1.18.0, SCAN-03): the receiver's token went to the address of a
        # «Location», and a batch the redirect swallowed counted as delivered; a 3xx is a failure of the sink
        opener = urllib.request.build_opener(_NoRedirect(), *([urllib.request.HTTPSHandler(context=ctx)] if ctx
                                                              else []))
        try:
            # only https:// (or http:// with allow_plain_http) reaches this point: checked above
            with opener.open(req, timeout=self.timeout) as resp:  # nosec B310
                data = resp.read(65536)
                if resp.status >= 300:
                    raise SinkError(f"HTTP {resp.status}")
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                raise SinkError(f"HTTP {exc.code}: приёмник перенаправляет — перенаправления не выполняются, "
                                "укажите конечный адрес приёмника") from None
            raise
        if fmt == "elastic":
            try:
                if json.loads(data or b"{}").get("errors"):
                    raise SinkError("Elastic отклонил часть записей (errors=true)")
            except ValueError:
                pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the receiver's token must not reach another address (SCAN-03)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


class Forwarder:
    """Moves every sink along the audit files; ``step()`` sends at most one batch per sink and returns the state."""

    def __init__(self, audit: AuditLog, state_dir: str | os.PathLike, sinks: list[Sink], clock=time.time):
        self.audit = audit
        self.state_dir = Path(state_dir) / "forward"
        self.sinks = sinks
        self.clock = clock

    def _pos_path(self, sink: Sink) -> Path:
        return self.state_dir / f"{sink.name}.json"

    def position(self, sink: Sink) -> dict:
        try:
            return json.loads(self._pos_path(sink).read_text())
        except (OSError, ValueError):
            return {"file": None, "offset": 0, "sent": 0, "errors": 0}

    def _save(self, sink: Sink, pos: dict) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.state_dir, prefix=f".{sink.name}-")
        with os.fdopen(fd, "w") as fh:
            json.dump(pos, fh)
        os.replace(tmp, self._pos_path(sink))

    def _batch(self, pos: dict, sink: Sink) -> tuple[list[dict], dict, int]:
        """Records after ``pos`` for this sink (up to the batch limits) and the position after them; also the
        number of records skipped by the sink's categories (counted as forwarded)."""
        files = self.audit.files()
        if pos.get("file") and not any(p.name == pos["file"] for p in files):
            pos = {**pos, "file": None, "offset": 0, "lost": pos["file"]}   # pruned meanwhile: next existing file
        start = [p for p in files if pos.get("file") is None or p.name >= pos["file"]]
        recs: list[dict] = []
        size = 0
        new = dict(pos)
        for p in start:
            off = pos.get("offset", 0) if p.name == pos.get("file") else 0
            with p.open("rb") as fh:
                fh.seek(off)
                while True:
                    line = fh.readline()
                    if not line or not line.endswith(b"\n"):
                        break  # a line still being written is taken next time
                    off += len(line)
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(rec, dict):
                        continue      # no record (the check says it): passed, never a stop for the sinks behind it
                    new = {**new, "file": p.name, "offset": off}
                    if sink.wants(rec):
                        recs.append(rec)
                        size += len(line)
                        if len(recs) >= MAX_BATCH or size >= MAX_BATCH_BYTES:
                            return recs, new, 0
            new = {**new, "file": p.name, "offset": off}
        return recs, new, 0

    def _sink_lock(self, sink: Sink):
        """One sender per sink across processes (the monitor's thread and a test from the console)."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        fh = (self.state_dir / f".{sink.name}.lock").open("a")
        fcntl.flock(fh, fcntl.LOCK_EX)
        return fh

    def step(self, force: bool = False) -> dict:
        """One batch per sink; ``force`` ignores the back-off (a test from the console)."""
        out = {}
        for sink in self.sinks:
            lock = self._sink_lock(sink)
            try:
                out[sink.name] = self._step_sink(sink, force)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
                lock.close()
        return out

    def _step_sink(self, sink: Sink, force: bool) -> dict:
        now = self.clock()
        pos = self.position(sink)
        if pos.get("retry_at", 0) > now and not force:
            return dict(pos, state="ожидание повтора")
        recs, new, _ = self._batch(pos, sink)
        if not recs:
            if new != pos:
                self._save(sink, {**new, "retry_at": 0})
            return dict(new, state="ok", pending=0)
        try:
            sink.send(recs)
        except SinkError as exc:
            fails = int(pos.get("fails", 0)) + 1
            delay = min(BACKOFF_MAX, 2.0 ** min(fails, 8))
            pos.update(fails=fails, errors=int(pos.get("errors", 0)) + 1, last_error=str(exc)[:300],
                       last_error_at=now, retry_at=now + delay,
                       failing_since=pos.get("failing_since") if fails > 1 and pos.get("failing_since") else now)
            self._save(sink, pos)
            return dict(pos, state="ошибка")
        new.update(sent=int(pos.get("sent", 0)) + len(recs), fails=0, retry_at=0, last_ok_at=now,
                   last_error=pos.get("last_error"), errors=int(pos.get("errors", 0)), failing_since=None)
        self._save(sink, new)
        return dict(new, state="ok", batch=len(recs))

    def drain(self, max_steps: int = 100, force: bool = False) -> dict:
        state: dict = {}
        for i in range(max_steps):
            state = self.step(force=force and i == 0)
            if all(s.get("state") == "ok" and not s.get("batch") for s in state.values()):
                break
            if any(s.get("state") != "ok" for s in state.values()):
                break
        return state

    def lag(self, sink: Sink) -> int:
        """Records of the sink's categories not yet accepted by the collector."""
        pos = self.position(sink)
        n = 0
        for p in self.audit.files():
            if pos.get("file") and p.name < pos["file"]:
                continue
            off = pos.get("offset", 0) if p.name == pos.get("file") else 0
            with p.open("rb") as fh:
                fh.seek(off)
                for line in fh:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(rec, dict) and sink.wants(rec):
                        n += 1
        return n


def file_day(name: str) -> str | None:
    m = FILE_RE.fullmatch(name)
    return m[1] if m else None
