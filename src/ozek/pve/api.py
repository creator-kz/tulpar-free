# SPDX-License-Identifier: BUSL-1.1
"""Proxmox VE API client of Ozek: one object per PVE cluster.

* Transport (1.22.0, docs/STAGE22.md): HTTP to each node's own API service — ``127.0.0.1:85`` on the console's
  node, the socket of ``ozek-link`` (an SSH master with pinned host keys) for any other —
  :class:`ozek.pve.link.LinkTransport`. A call about a node goes to that node; a call of the whole cluster to
  the console's node or the head, then the next node (:mod:`ozek.pve.route`). ``Authorization:
  PVEAPIToken=ozek@pve!svc=<secret>``; no web service of the base system, no TLS of its own, no redirects.
* Timeout 15 s per request; idempotent GETs are retried once on network errors and 502/503/504/595/596.
* Errors are :class:`PveApiError` with Russian messages (``unreachable`` tells "no data" from "refused").
* Synchronous (``http.client``) for the monitor and the CLI; :class:`AsyncPveClient` runs the same calls in
  the default executor for aiohttp views.
* Unit tests inject ``transport(method, url, headers, body, timeout) -> (status, reason, body)``.
"""
from __future__ import annotations

import asyncio
import functools
import http.client
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .link import LinkDown, LinkTransport
from .route import Route, node_of

log = logging.getLogger("ozek.pve")
TOKEN_ID = "ozek@pve!svc"  # noqa: S105 - token id (user!name), not a secret
# 1.17.0 renamed the console (Tomahawk → Ozek): a site upgraded from 1.16 keeps its service token
# ``tomahawk@pve!svc`` (secret ``tomahawk_token_<cluster>``) until the deploy of the cluster makes the new one. 1.18.0:
# the deploy removes the old account once the new token answers; a cluster never deployed since 1.16 is read with the
# old one still — said in the journal, once a cluster (an update of the packages runs no deployment: the console must
# not lose a cluster for it; docs/STAGE18.md §10)
LEGACY_TOKEN_ID = "tomahawk@pve!svc"  # noqa: S105 - token id, not a secret
LEGACY_TOKEN_PREFIX = "tomahawk_token_"  # noqa: S105 - the name of a secret, not a secret
_LEGACY_SAID: set[str] = set()
TIMEOUT = 15.0
# VD/BUG-07: a cluster that did not answer in time is not asked again for this long — its callers get the same error
# at once instead of each holding a thread of the console's pool for 30.5 s (the pool has cpu+4 threads for everything)
SILENT_FOR = 20.0
# per endpoint, not per client object: the console makes a registry (and its clients) for every model it reads
_SILENT: dict[tuple[str, str], tuple[float, str]] = {}      # (cluster, node) -> (until, why)
_PROBING: dict[tuple[str, str], threading.Lock] = {}
_SILENT_LOCK = threading.Lock()
RETRY_DELAY = 0.5
MAX_BODY = 32 * 1024 * 1024
RETRY_STATUS = {502, 503, 504, 595, 596}

Transport = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, str, bytes]]

_NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_RULE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_SID_RE = re.compile(r"^(vm|ct):[1-9][0-9]{2,8}$")
_STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
_SECRET_RE = re.compile(r"^[A-Za-z0-9-]{8,128}$")
_TOKEN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z][A-Za-z0-9._-]*$")


def _in(cluster: str, why: str) -> str:
    """«кластер «c1»: <why>» — the cluster, then the reason as a message of its own: a page that already names the
    cluster shows the reason alone (:func:`ozek.web.pvedata.reason`), and either is said in the person's language."""
    return f"кластер «{cluster}»: {why}"


class PveApiError(Exception):
    """A failed API call. ``unreachable`` — no answer at all (network, TLS, missing token/CA); ``timed_out`` — of
    those, the API took longer than the client waits (an overloaded node, or the web service stuck — the monitor
    tells which by pvesh); ``dropped`` — the connection refused or broken off (1.14.0: the web service of EVI
    restarting — a step of the deployment restarts it for a few seconds)."""

    def __init__(self, message: str, *, cluster: str = "", status: int | None = None, method: str = "",
                 path: str = "", unreachable: bool = False, timed_out: bool = False, dropped: bool = False,
                 node: str = "", refused: bool = False, why: str = ""):
        super().__init__(message)
        self.cluster = cluster
        self.node = node
        self.why = why                # the reason alone (no cluster, no node): «соединение отклонено …»
        self.refused = refused        # nothing reached the node (no link, connection refused): safe to ask another
        self.status = status
        self.method = method
        self.path = path
        self.unreachable = unreachable
        self.timed_out = timed_out
        self.dropped = dropped


class PveConfigError(PveApiError):
    """The client cannot be built: no service token, or the cluster has no nodes in the model."""

    def __init__(self, message: str, *, cluster: str = ""):
        super().__init__(message, cluster=cluster, unreachable=True)


def _scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "1" if v else "0"
    return str(v)


def encode_params(params: dict[str, Any]) -> list[tuple[str, str]]:
    """API parameters → form/query pairs: None omitted, bool → 0/1, lists → repeated keys."""
    out: list[tuple[str, str]] = []
    for k, v in params.items():
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            out += [(k, _scalar(x)) for x in v]
        else:
            out.append((k, _scalar(v)))
    return out


def _timed_out(exc: BaseException) -> bool:
    inner = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    return isinstance(inner, (TimeoutError, socket.timeout))


def _dropped(exc: BaseException) -> bool:
    """The connection refused or broken off — the web service restarting (or stopped), not the network or TLS."""
    inner = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    return isinstance(inner, (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError,
                              http.client.HTTPException))


def _net_reason(exc: BaseException, timeout: float) -> str:
    """Russian reason of a network/TLS failure."""
    inner = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(inner, (TimeoutError, socket.timeout)):
        return f"нет ответа за {timeout:.0f} с"
    if isinstance(inner, LinkDown):
        return inner.reason
    if isinstance(inner, ConnectionRefusedError):
        return "соединение отклонено (служба API узла не запущена?)"
    if isinstance(inner, socket.gaierror):
        return "адрес не найден (DNS)"
    if isinstance(inner, (ConnectionResetError, BrokenPipeError, http.client.HTTPException)):
        return "соединение разорвано"
    if isinstance(inner, FileNotFoundError):
        return f"нет файла {getattr(inner, 'filename', '') or inner}"
    if isinstance(inner, OSError) and inner.errno in (101, 113):
        return "нет маршрута до узла"
    return str(inner) or type(inner).__name__


def _detail(reason: str, body: bytes) -> str:
    """Error text of a PVE response: per-parameter errors, message or the HTTP reason phrase."""
    try:
        payload = json.loads(body.decode("utf-8", "replace") or "null")
    except ValueError:
        payload = None
    parts: list[str] = []
    if isinstance(payload, dict):
        errs = payload.get("errors")
        if isinstance(errs, dict):
            parts += [f"{k}: {str(v).strip()}" for k, v in sorted(errs.items())]
        msg = payload.get("message")
        if msg and str(msg).strip() not in parts:
            parts.append(str(msg).strip())
    if not parts and reason:
        parts.append(reason.strip())
    return "; ".join(parts)[:500]


_TASK_LOG_RE = re.compile(r"/nodes/[^/]+/tasks/[^/]+/log")


def mended(line: str) -> str:
    """A line of a task's log as EVI's API gives it: EVI reads the log's UTF-8 bytes as Latin-1 characters (job 287:
    «ÐºÐ°Ð½Ð°Ð»» for «канал»), such a line is decoded back; any other — ASCII, characters beyond Latin-1, Latin-1 that
    is not UTF-8 — is left as it is."""
    if line.isascii() or max(line) > "\xff":
        return line
    try:
        return line.encode("latin-1").decode("utf-8")
    except UnicodeDecodeError:
        return line


class PveClient:
    """Synchronous client of one cluster of the base system. The secret is never logged, printed or put into errors."""

    def __init__(self, cluster: str, route: Route | str, *, secret: str, token_id: str = TOKEN_ID,
                 transport: Transport | None = None, timeout: float = TIMEOUT, retries: int = 1,
                 sleep: Callable[[float], None] = time.sleep, sock_dir: str | os.PathLike | None = None):
        if not _SECRET_RE.fullmatch(secret or ""):
            raise PveConfigError(_in(cluster, "секрет служебного токена повреждён"), cluster=cluster)
        if not _TOKEN_ID_RE.fullmatch(token_id or ""):
            raise PveConfigError(_in(cluster, f"неверный идентификатор токена {token_id!r}"), cluster=cluster)
        if isinstance(route, str):                  # one node (tools, tests)
            route = Route(cluster, [route], route, None)
        self.cluster = cluster
        self.route = route
        self.token_id = token_id
        self._secret = secret
        self.transport = transport if transport is not None else LinkTransport(route.local, sock_dir)
        self.timeout = float(timeout)
        self.retries = max(0, int(retries))
        self.sleep = sleep

    def __repr__(self) -> str:
        return f"PveClient({self.cluster!r}, nodes={self.route.nodes}, token={self.token_id})"

    @property
    def tls_warning(self) -> str | None:
        """A warning of the transport about its security, if it has one (the link has none)."""
        return getattr(self.transport, "warning", None)

    def url(self, node: str, path: str) -> str:
        """The address of a call on one node: the host is the node's name (:class:`ozek.pve.link.LinkTransport`)."""
        # «%» is kept: callers pre-encode segments that contain «/» (a volume id: local%3Aiso%2Fx.iso)
        return f"http://{node}/api2/json" + urllib.parse.quote(path, safe="/:@!$'()*+,;=-._~%")

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"PVEAPIToken={self.token_id}={self._secret}", "Accept": "application/json"}

    # -- core ------------------------------------------------------------------------------------
    def request(self, method: str, path: str, params: dict[str, Any] | None = None, *, full: bool = False) -> Any:
        """The call's ``data``; ``full`` — the whole answer with the platform's result attributes besides ``data``
        (``changes`` of a node's network: the diff of its pending configuration)."""
        method = method.upper()
        if method not in ("GET", "POST", "PUT", "DELETE"):
            raise ValueError(f"неподдерживаемый метод {method}")
        if not path.startswith("/") or ".." in path or "?" in path or "#" in path:
            raise ValueError(f"неверный путь API: {path!r}")
        pairs = encode_params(params or {})
        member = node_of(path)
        if member is not None and not self.route.known(member):
            return self._foreign(member, method, path, pairs, full)
        targets = self.route.targets(path)
        body: bytes | None = None
        headers = self._headers()
        query = ""
        if method in ("POST", "PUT"):
            body = urllib.parse.urlencode(pairs).encode("ascii")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif pairs:
            query = "?" + urllib.parse.urlencode(pairs)
        missed: list[PveApiError] = []
        for i, node in enumerate(targets):
            try:
                return self._call(node, method, path, self.url(node, path) + query, headers, body, full)
            except PveApiError as exc:
                # a call of the whole cluster goes on to the next node when this one did not answer at all — a GET
                # always, a change only when nothing reached the node
                if not (exc.unreachable and exc.status is None and (method == "GET" or exc.refused)):
                    raise
                missed.append(exc)
                if i + 1 < len(targets):
                    continue
                if len(missed) == 1:
                    raise
                why = "; ".join(f"{e.node}: {e.why}" for e in missed)
                raise PveApiError(_in(self.cluster, f"нет связи ни с одним узлом кластера — {why}"),
                                  cluster=self.cluster, method=method, path=path, unreachable=True,
                                  timed_out=any(e.timed_out for e in missed), dropped=all(e.dropped for e in missed),
                                  node=missed[0].node, refused=all(e.refused for e in missed), why=why) from None
        raise AssertionError("unreachable")  # pragma: no cover

    def _foreign(self, node: str, method: str, path: str, pairs: list[tuple[str, str]], full: bool) -> Any:
        """A node of the cluster outside the site's model (joined with the base system's own tools): it has no link
        (no pinned key), so it is only read — through ``pvesh`` on a known node (licensing counts its sockets)."""
        pvesh = getattr(self.transport, "pvesh", None)
        if method != "GET" or pvesh is None or not _NODE_RE.fullmatch(node):
            raise PveApiError(_in(self.cluster, f"узел {node} не описан в модели площадки — его можно только "
                                                f"смотреть; добавьте узел через «Подключение серверов»"),
                              cluster=self.cluster, method=method, path=path, node=node)
        via = self.route.via()
        try:
            status, reason, data = pvesh(via, method, path, pairs, self.timeout)
        except (OSError, ValueError) as exc:
            why = _net_reason(exc, self.timeout) if isinstance(exc, OSError) else str(exc)
            raise PveApiError(_in(self.cluster, f"нет связи с узлом {node} через {via} — {why}"),
                              cluster=self.cluster, method=method, path=path, unreachable=isinstance(exc, OSError),
                              node=node, why=why) from None
        return self._result(method, path, status, reason, data, full=full)

    def _call(self, node: str, method: str, path: str, url: str, headers: dict[str, str], body: bytes | None,
              full: bool) -> Any:
        attempts = 1 + (self.retries if method == "GET" else 0)
        probe = False
        ep = (self.cluster, node)       # VD/BUG-07: the node whose silence is remembered (module level)
        # the real transport only (a transport of the tests says ``breaker = True`` to take part)
        breaker = bool(getattr(self.transport, "breaker", False))
        silent = _SILENT.get(ep) if breaker else None
        with _SILENT_LOCK:
            probing = _PROBING.setdefault(ep, threading.Lock())
        if silent:
            # the node did not answer in time a moment ago: until the time is up — the same error at once; after it
            # one caller asks again (the probe), the others still get the error at once
            probe = time.monotonic() >= silent[0] and probing.acquire(blocking=False)
            if not probe:
                raise PveApiError(_in(self.cluster, f"нет связи с узлом {node} — {silent[1]}"),
                                  cluster=self.cluster, method=method, path=path, unreachable=True, timed_out=True,
                                  node=node, why=silent[1])
        try:
            for attempt in range(attempts):
                last = attempt == attempts - 1
                try:
                    status, reason, data = self.transport(method, url, headers, body, self.timeout)
                except (OSError, http.client.HTTPException) as exc:
                    down = isinstance(exc, LinkDown)
                    if not last and not _timed_out(exc) and not down:   # a time-out is not retried: 15 s said enough
                        self.sleep(RETRY_DELAY)
                        continue
                    why = _net_reason(exc, self.timeout)
                    if _timed_out(exc) and breaker:
                        _SILENT[ep] = (time.monotonic() + SILENT_FOR, why)
                    inner = exc.reason if isinstance(exc, urllib.error.URLError) else exc
                    raise PveApiError(_in(self.cluster, f"нет связи с узлом {node} — {why}"),
                                      cluster=self.cluster, method=method, path=path, unreachable=True,
                                      timed_out=_timed_out(exc), dropped=_dropped(exc), node=node, why=why,
                                      refused=isinstance(inner, (ConnectionRefusedError, FileNotFoundError))) from None
                _SILENT.pop(ep, None)                           # it answers
                if status in RETRY_STATUS and not last:
                    self.sleep(RETRY_DELAY)
                    continue
                return self._result(method, path, status, reason, data, full=full)
        finally:
            if probe:
                probing.release()
        raise AssertionError("unreachable")  # pragma: no cover

    def _result(self, method: str, path: str, status: int, reason: str, data: bytes, *, full: bool = False) -> Any:
        where = f"{method} {path}"
        if 200 <= status < 300:
            try:
                payload = json.loads(data.decode("utf-8") or "null")
            except ValueError:
                raise PveApiError(_in(self.cluster, f"{where} — ответ API не в формате JSON"),
                                  cluster=self.cluster, status=status, method=method, path=path) from None
            if full:
                return payload if isinstance(payload, dict) else {"data": payload}
            return payload.get("data") if isinstance(payload, dict) else payload
        detail = _detail(reason, data)
        kw = {"cluster": self.cluster, "status": status, "method": method, "path": path}
        if status == 401:
            raise PveApiError(_in(self.cluster, f"служебный токен {self.token_id} отклонён (401) — проверьте секрет "
                                                f"ozek_token_{self.cluster} и токен в EVI"), unreachable=True, **kw)
        cluster = self.cluster            # whole sentences: a language says them in its own order
        if status == 403:
            raise PveApiError(_in(cluster, f"у служебного токена нет прав на {where} (403: {detail})" if detail
                                  else f"у служебного токена нет прав на {where} (403)"), **kw)
        if status in (404, 501):
            raise PveApiError(_in(cluster, f"{where} — не найдено ({status}: {detail})" if detail else
                                  f"{where} — не найдено ({status})"), **kw)
        if status in (595, 596):
            raise PveApiError(_in(cluster, f"{where} — узел недоступен ({status}: {detail})" if detail else
                                  f"{where} — узел недоступен ({status})"), unreachable=True, **kw)
        raise PveApiError(_in(cluster, f"{where} — ошибка {status}: {detail}" if detail else
                              f"{where} — ошибка {status}"), **kw)

    def get(self, path: str, **params: Any) -> Any:
        res = self.request("GET", path, params)
        if isinstance(res, list) and _TASK_LOG_RE.fullmatch(path):
            res = [dict(x, t=mended(x["t"])) if isinstance(x, dict) and isinstance(x.get("t"), str) else x
                   for x in res]
        return res

    def get_full(self, path: str, **params: Any) -> dict:
        """GET with the platform's result attributes (``{"data": …, "changes": …}``)."""
        return self.request("GET", path, params, full=True)

    def post(self, path: str, **params: Any) -> Any:
        return self.request("POST", path, params)

    def put(self, path: str, **params: Any) -> Any:
        return self.request("PUT", path, params)

    def delete(self, path: str, **params: Any) -> Any:
        return self.request("DELETE", path, params)

    # -- helpers -----------------------------------------------------------------------------------
    @staticmethod
    def _list(v: Any) -> list[dict]:
        return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []

    def resources(self, type: str | None = None) -> list[dict]:  # noqa: A002 - PVE parameter name
        """``/cluster/resources`` (``type``: vm | storage | node | sdn)."""
        return self._list(self.get("/cluster/resources", type=type))

    def cluster_status(self) -> list[dict]:
        return self._list(self.get("/cluster/status"))

    def nodes(self) -> list[dict]:
        return self._list(self.get("/nodes"))

    def ha_rules(self) -> list[dict]:
        return self._list(self.get("/cluster/ha/rules"))

    def ha_resources(self) -> list[dict]:
        return self._list(self.get("/cluster/ha/resources"))

    def ha_manager_status(self) -> dict:
        v = self.get("/cluster/ha/status/manager_status")
        return v if isinstance(v, dict) else {}

    def create_ha_rule(self, rule: str, **params: Any) -> Any:
        _check(_RULE_RE, rule, "имя правила")
        return self.post("/cluster/ha/rules", rule=rule, **params)

    def update_ha_rule(self, rule: str, **params: Any) -> Any:
        _check(_RULE_RE, rule, "имя правила")
        return self.put(f"/cluster/ha/rules/{rule}", **params)

    def delete_ha_rule(self, rule: str) -> Any:
        _check(_RULE_RE, rule, "имя правила")
        return self.delete(f"/cluster/ha/rules/{rule}")

    def add_ha_resource(self, sid: str, state: str = "started", comment: str | None = None, **params: Any) -> Any:
        _check(_SID_RE, sid, "идентификатор HA-ресурса")
        return self.post("/cluster/ha/resources", sid=sid, state=state, comment=comment, **params)

    def guest_config(self, node: str, vmid: int, kind: str = "qemu") -> dict:
        _check(_NODE_RE, node, "имя узла")
        v = self.get(f"/nodes/{node}/{_kind(kind)}/{_vmid(vmid)}/config")
        return v if isinstance(v, dict) else {}

    def migrate_precondition(self, node: str, vmid: int, target: str | None = None) -> dict:
        """``GET /nodes/<node>/qemu/<vmid>/migrate`` (allowed/not allowed nodes, local disks)."""
        _check(_NODE_RE, node, "имя узла")
        v = self.get(f"/nodes/{node}/qemu/{_vmid(vmid)}/migrate", target=target)
        return v if isinstance(v, dict) else {}

    def migrate_vm(self, node: str, vmid: int, target: str, online: bool, targetstorage: str | None = None, *,
                   kind: str = "qemu", with_local_disks: bool | None = None) -> str:
        """Start a migration; returns the task UPID. HA-managed guests are handed to the HA manager by PVE.

        ``kind="lxc"``: containers cannot migrate live, ``online`` means a restart migration."""
        _check(_NODE_RE, node, "имя узла")
        _check(_NODE_RE, target, "имя целевого узла")
        if targetstorage is not None:
            for pair in targetstorage.split(","):
                for part in pair.split(":"):
                    _check(_STORAGE_RE, part, "хранилище")
        k = _kind(kind)
        path = f"/nodes/{node}/{k}/{_vmid(vmid)}/migrate"
        if k == "lxc":
            upid = self.post(path, target=target, restart=True if online else None,
                             **{"target-storage": targetstorage})
        else:
            upid = self.post(path, target=target, online=bool(online), targetstorage=targetstorage,
                             **{"with-local-disks": with_local_disks})
        return str(upid or "")


    # -- uploads and consoles (stage 5) --------------------------------------------------------------
    def upload(self, node: str, storage: str, content: str, filename: str, path: str | os.PathLike,
               checksum: str | None = None, timeout: float = 3600.0) -> str:
        """``POST /nodes/<node>/storage/<storage>/upload`` to the node's own API service: the file put on the node
        first, as the base system's web service did (``pveupload-<hex>`` in its /var/tmp — the link's
        ``stage_upload``), then named to the call (``tmpfilename``: the service takes it on its trusted port only;
        a multipart body it refuses — «501 for data too large», the lab of 1.22.0). The SHA-256 is checked by the
        base system; the file is removed by it, or here when the call did not take it. Returns the UPID of the copy
        task."""
        _check(_NODE_RE, node, "имя узла")
        _check(_STORAGE_RE, storage, "хранилище")
        if content not in ("iso", "vztmpl", "import"):
            raise ValueError(f"недопустимый тип содержимого: {content!r}")
        if not _FILENAME_RE.fullmatch(filename or ""):
            raise ValueError(f"недопустимое имя файла: {filename!r}")
        where = f"/nodes/{node}/storage/{storage}/upload"
        try:
            self.route.targets(where)
        except ValueError as exc:
            raise PveApiError(_in(self.cluster, str(exc)), cluster=self.cluster, method="POST", path=where) from None
        stage = getattr(self.transport, "stage_upload", None)
        if stage is None:
            raise PveApiError(_in(self.cluster, f"загрузка на {node}/{storage}: канал к узлам не кладёт файлы на узел"),
                              cluster=self.cluster, method="POST", path="upload", node=node)

        def cut_short(exc: BaseException) -> PveApiError:
            why = _net_reason(exc, timeout) if isinstance(exc, (OSError, http.client.HTTPException)) else str(exc)
            return PveApiError(_in(self.cluster, f"загрузка на {node}/{storage} прервана — {why}"),
                               cluster=self.cluster, method="POST", path="upload", unreachable=True, node=node)
        try:
            staged = stage(node, path, timeout)
        except (OSError, TimeoutError) as exc:
            raise cut_short(exc) from None
        fields = [("content", content), ("filename", filename), ("tmpfilename", staged)]
        if checksum:
            fields += [("checksum-algorithm", "sha256"), ("checksum", checksum)]
        body = urllib.parse.urlencode(fields).encode()
        headers = self._headers() | {"Content-Type": "application/x-www-form-urlencoded",
                                     "Content-Length": str(len(body))}
        try:
            status, reason, data = self.transport("POST", self.url(node, where), headers, body, timeout)
        except (OSError, http.client.HTTPException) as exc:
            self.transport.discard(node, staged)
            raise cut_short(exc) from None
        try:
            return str(self._result("POST", where, status, reason, data) or "")
        except PveApiError:
            self.transport.discard(node, staged)
            raise


_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$")


def _check(rx: re.Pattern, value: Any, what: str) -> None:
    if not isinstance(value, str) or not rx.match(value):
        raise ValueError(f"недопустимое значение ({what}): {value!r}")


def _vmid(v: Any) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ValueError(f"недопустимый VMID: {v!r}") from None
    if not 100 <= n <= 999_999_999:
        raise ValueError(f"недопустимый VMID: {v!r}")
    return n


def _kind(kind: str) -> str:
    if kind in ("qemu", "vm"):
        return "qemu"
    if kind in ("lxc", "ct"):
        return "lxc"
    raise ValueError(f"неизвестный тип ВМ: {kind!r}")


class AsyncPveClient:
    """The same API for aiohttp handlers: every call runs in the default executor (``run_in_executor``)."""

    def __init__(self, client: PveClient, executor: Any = None):
        self.client = client
        self.cluster = client.cluster
        self._executor = executor

    async def call(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._executor, functools.partial(fn, *args, **kwargs))

    async def get(self, path: str, **params: Any) -> Any:
        return await self.call(self.client.get, path, **params)

    async def post(self, path: str, **params: Any) -> Any:
        return await self.call(self.client.post, path, **params)

    async def put(self, path: str, **params: Any) -> Any:
        return await self.call(self.client.put, path, **params)

    async def delete(self, path: str, **params: Any) -> Any:
        return await self.call(self.client.delete, path, **params)

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self.client, name)
        if not callable(attr):
            return attr

        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            return await self.call(attr, *args, **kwargs)

        wrapper.__name__ = name
        return wrapper


def ca_path(cluster: str, clusters_dir: str | os.PathLike | None = None) -> Path:
    base = clusters_dir or os.environ.get("TULPAR_CLUSTERS_DIR") or "/etc/tulpar/clusters"
    return Path(base) / cluster / "ca.pem"


def read_token(cluster: str, secrets_path: str | os.PathLike | None = None) -> tuple[str, str]:
    """(token id, secret) of the Ozek service token of a cluster from the Tulpar secrets store.

    The secret ``ozek_token_<cluster>`` holds the token secret (UUID); ``<id>=<secret>`` and
    ``{"tokenid": …, "value": …}`` are accepted as well."""
    from tulpar import secrets as secrets_mod

    path = str(secrets_path or os.environ.get("TULPAR_SECRETS") or secrets_mod.DEFAULT_PATH)
    try:
        data = secrets_mod.load(path)
    except (OSError, ValueError) as exc:
        why = exc.strerror if isinstance(exc, OSError) and exc.strerror else exc
        raise PveConfigError(_in(cluster, f"не удалось прочитать секреты {path}: {why}"), cluster=cluster) from None
    raw: Any = None
    key = f"ozek_token_{cluster}"
    default_id = TOKEN_ID
    legacy = f"{LEGACY_TOKEN_PREFIX}{cluster}"
    for k, kid in ((key, TOKEN_ID), (key.replace("-", "_"), TOKEN_ID),
                   (legacy, LEGACY_TOKEN_ID), (legacy.replace("-", "_"), LEGACY_TOKEN_ID)):
        if isinstance(data, dict) and data.get(k):
            raw, default_id = data[k], kid
            break
    if not raw:
        raise PveConfigError(_in(cluster, f"нет служебного токена Ozek (секрет {key} в {path}) — выполните "
                                          f"развёртывание кластера, оно создаёт токен {TOKEN_ID}"), cluster=cluster)
    if default_id == LEGACY_TOKEN_ID and cluster not in _LEGACY_SAID:
        _LEGACY_SAID.add(cluster)
        log.warning("кластер %s: консоль работает через служебную учётную запись выпуска 1.16 (%s) — выполните "
                    "развёртывание кластера: оно создаст %s и удалит старую", cluster, LEGACY_TOKEN_ID, TOKEN_ID)
    token_id = default_id
    if isinstance(raw, dict):
        token_id = str(raw.get("tokenid") or raw.get("id") or default_id)
        raw = raw.get("value") or raw.get("secret") or ""
    secret = str(raw).strip()
    if "=" in secret and "!" in secret.split("=", 1)[0]:
        token_id, secret = secret.split("=", 1)
    return token_id, secret
