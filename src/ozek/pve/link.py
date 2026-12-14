# SPDX-License-Identifier: BUSL-1.1
"""The console's channel to the nodes' own API services (docs/STAGE22.md §2.1).

Every node of the base system has its API service on ``127.0.0.1:85`` only. The node the console runs on is reached
there directly; every other node through ``ozek-link`` (:mod:`ozek.pve.linkd`): one SSH master per node (the
controller's key, the nodes' pinned host keys) forwards ``<dir>/<node>.api`` to that node's ``127.0.0.1:85`` and
carries the streams of the VM consoles (``<dir>/<node>.ctl``). No web service of the base system is involved.

:class:`LinkTransport` is the API client's transport for URLs ``http://<node>/api2/json/…``: the host names the node.
A node without its socket fails at once with the reason ``ozek-link`` wrote to ``status.json``.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shlex
import shutil
import socket
import subprocess  # nosec B404 - argv lists only, no shell on this side
import urllib.parse
from pathlib import Path
from typing import Any

from tulpar import hostns

SOCK_DIR = Path("/run/ozek-link")
LOCAL_API = ("127.0.0.1", 85)
MAX_BODY = 32 * 1024 * 1024
# where the base system's web service put an upload: the node's API service takes the file there by its name
# (``tmpfilename``), and only on its own trusted port — a multipart body it refuses («501 for data too large»)
UPLOAD_DIR = "/var/tmp"  # noqa: S108  # nosec B108 - the base system's own place, a name of 128 random bits, 0600
_NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_PATH_RE = re.compile(r"^(/[A-Za-z0-9._:%@-]+)+$")
_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


def sock_dir(path: str | os.PathLike | None = None) -> Path:
    return Path(path or os.environ.get("OZEK_LINK_DIR") or SOCK_DIR)


def _node(node: str) -> str:
    if not isinstance(node, str) or not _NODE_RE.fullmatch(node) or ".." in node:
        raise ValueError(f"недопустимое имя узла: {node!r}")
    return node


def api_socket(node: str, base: str | os.PathLike | None = None) -> Path:
    """The forwarded socket of a node's API service."""
    return sock_dir(base) / f"{_node(node)}.api"


def ctl_socket(node: str, base: str | os.PathLike | None = None) -> Path:
    """The control socket of a node's SSH master (the streams of the VM consoles go through it)."""
    return sock_dir(base) / f"{_node(node)}.ctl"


def console_dial(node: str, port: int, *, local: str | None, base: str | os.PathLike | None = None):
    """How to reach a VM console's VNC/SPICE port on its node: a TCP address on the console's own node, else the
    ``ssh -W`` argv over that node's master (no new handshake — the master's control socket carries it)."""
    try:
        p = int(port)
    except (TypeError, ValueError):
        raise ValueError(f"недопустимый порт консоли: {port!r}") from None
    if not 1 <= p <= 65535:
        raise ValueError(f"недопустимый порт консоли: {port!r}")
    node = _node(node)
    if node == local:
        return ("tcp", ("127.0.0.1", p))
    ctl = ctl_socket(node, base)
    if not ctl.exists():
        raise LinkDown(node, link_reason(node, base))
    argv = ["ssh", "-S", str(ctl), "-o", "ControlMaster=no", "-o", "BatchMode=yes", node, "-W", f"127.0.0.1:{p}"]
    return ("ssh", argv)


def status(base: str | os.PathLike | None = None) -> dict:
    """``status.json`` of ``ozek-link``: ``{"nodes": {node: {"up", "since", "error"}}, "pid": …}`` or {}."""
    try:
        data = json.loads((sock_dir(base) / "status.json").read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def link_reason(node: str, base: str | os.PathLike | None = None) -> str:
    """Why a node has no socket, in Russian: the last error of its master, or that the link does not run."""
    st = status(base)
    rec = (st.get("nodes") or {}).get(node) if isinstance(st.get("nodes"), dict) else None
    if not st:
        return "канал SSH не поднят (служба ozek-link не запущена?)"
    if not isinstance(rec, dict):
        return "канал SSH не поднят (узла нет в модели площадки службы ozek-link)"
    err = str(rec.get("error") or "").strip()
    return f"канал SSH не поднят: {err}" if err else "канал SSH не поднят (соединение устанавливается)"


class LinkDown(ConnectionRefusedError):
    """The node has no socket of the link (or nobody listens on it): fails at once, with the reason."""

    def __init__(self, node: str, reason: str):
        super().__init__(111, reason)
        self.node = node
        self.reason = reason

    def __str__(self) -> str:
        return self.reason


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.path = str(path)

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.path)
        except BaseException:
            s.close()
            raise
        self.sock = s


class LinkTransport:
    """HTTP to the API service of the node named by the URL's host: ``local`` on ``local_api``, any other through
    its socket of the link. One request per connection (the link opens a channel per connection)."""

    breaker = True        # a node that did not answer in time is not asked again at once (ozek.pve.api._SILENT)
    warning = None        # no TLS of its own: the SSH link carries the calls

    def __init__(self, local: str | None, base: str | os.PathLike | None = None, *,
                 local_api: tuple[str, int] = LOCAL_API, upload_dir: str | os.PathLike = UPLOAD_DIR):
        self.local = local
        self.base = sock_dir(base)
        self.local_api = local_api
        self.upload_dir = Path(upload_dir)

    def _ssh(self, node: str, command: str) -> list[str]:
        ctl = ctl_socket(node, self.base)
        if not ctl.exists():
            raise LinkDown(node, link_reason(node, self.base))
        return ["ssh", "-S", str(ctl), "-o", "ControlMaster=no", "-o", "BatchMode=yes", node, "--", command]

    def stage_upload(self, node: str, path: str | os.PathLike, timeout: float) -> str:
        """Put a file on ``node`` as the base system's web service did — ``pveupload-<hex>`` in its /var/tmp, 0600 —
        for the upload to name (``tmpfilename``): a copy on the console's own node, else over that node's master.
        → its path on the node. The lab of 1.22.0: the node's API service refuses the multipart body."""
        node = _node(node)
        name = f"pveupload-{os.urandom(16).hex()}"
        if node == self.local:
            dst = self.upload_dir / name
            # the console runs with PrivateTmp=yes: the file goes in through PID 1's root, so that the node's API
            # service finds it in the host's /var/tmp (tulpar.hostns; the stand, 11.12.2026)
            real = hostns.path(dst)
            fd = os.open(real, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as out, open(path, "rb") as src:
                    shutil.copyfileobj(src, out, 1 << 20)
            except BaseException:
                real.unlink(missing_ok=True)
                raise
            return str(dst)
        remote = f"{UPLOAD_DIR}/{name}"
        argv = self._ssh(node, f"umask 077 && cat > {remote}")
        with open(path, "rb") as src:
            try:
                r = subprocess.run(argv, stdin=src, capture_output=True, timeout=timeout,  # nosec B603 - argv list
                                   check=False)
            except subprocess.TimeoutExpired:
                self.discard(node, remote)
                raise TimeoutError(f"файл не дошёл до {node} за {timeout:.0f} с") from None
        if r.returncode != 0:
            self.discard(node, remote)
            why = (r.stderr.decode("utf-8", "replace").strip().splitlines() or [f"код {r.returncode}"])[-1][:300]
            raise OSError(f"файл не положен на {node}: {why}")
        return remote

    def discard(self, node: str, staged: str) -> None:
        """Remove a file put for an upload the API service did not take (it removes the ones it takes)."""
        node = _node(node)
        if not re.fullmatch(r"pveupload-[0-9a-f]{32}", Path(staged).name):
            return
        try:
            if node == self.local:
                hostns.path(staged).unlink(missing_ok=True)
            else:
                subprocess.run(self._ssh(node, f"rm -f {shlex.quote(staged)}"), capture_output=True,  # nosec B603
                               timeout=60, check=False)
        except (OSError, subprocess.SubprocessError, LinkDown):
            pass

    def _connection(self, node: str, timeout: float) -> http.client.HTTPConnection:
        if node == self.local:
            return http.client.HTTPConnection(self.local_api[0], self.local_api[1], timeout=timeout)
        path = api_socket(node, self.base)
        if not path.exists():
            raise LinkDown(node, link_reason(node, self.base))
        return _UnixHTTPConnection(path, timeout)

    def __call__(self, method: str, url: str, headers: dict[str, str], body: Any,
                 timeout: float) -> tuple[int, str, bytes]:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "http" or not u.hostname:
            raise ValueError("канал к узлу: нужен адрес вида http://<узел>/api2/json/…")
        node = _node(u.hostname)
        target = u.path + (f"?{u.query}" if u.query else "")
        conn = self._connection(node, timeout)
        try:
            try:
                conn.request(method, target, body=body, headers=headers)
            except (ConnectionRefusedError, FileNotFoundError) as exc:
                if node == self.local:
                    raise
                raise LinkDown(node, link_reason(node, self.base)) from exc
            resp = conn.getresponse()
            return int(resp.status), str(resp.reason or ""), resp.read(MAX_BODY)
        finally:
            conn.close()

    def pvesh(self, via: str, method: str, path: str, pairs: list[tuple[str, str]],
              timeout: float) -> tuple[int, str, bytes]:
        """A read about a node outside the model: ``pvesh`` on the known node ``via`` (locally when it is this node),
        which reaches that node with the base system's own SSH between its nodes. GET only."""
        if method != "GET" or not _PATH_RE.fullmatch(path) or ".." in path:
            raise ValueError("evi api через узел: только чтение по проверенному пути")
        argv = ["pvesh", "get", path, "--output-format", "json"]
        for k, v in pairs:
            if not _KEY_RE.fullmatch(k):
                raise ValueError(f"недопустимый параметр: {k!r}")
            argv += [f"--{k}", v]
        if via != self.local:
            ctl = ctl_socket(via, self.base)
            if not ctl.exists():
                raise LinkDown(via, link_reason(via, self.base))
            # the remote side runs the command through its shell: every word quoted
            argv = ["ssh", "-S", str(ctl), "-o", "ControlMaster=no", "-o", "BatchMode=yes", _node(via), "--",
                    " ".join(shlex.quote(a) for a in argv)]
        try:
            r = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)  # nosec B603 - argv list
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"evi api через {via}: нет ответа за {timeout:.0f} с") from None
        if r.returncode != 0:
            why = (r.stderr.decode("utf-8", "replace").strip().splitlines() or [f"код {r.returncode}"])[0][:300]
            return 500, why, b'{"data":null}'
        try:
            data = json.loads(r.stdout.decode("utf-8") or "null")
        except ValueError:
            return 500, "evi api: ответ не в формате JSON", b'{"data":null}'
        return 200, "OK", json.dumps({"data": data}).encode()
