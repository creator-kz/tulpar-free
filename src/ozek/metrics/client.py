# SPDX-License-Identifier: BUSL-1.1
"""Client of the metrics platform (docs/STAGE6.md §1.2): MetricsQL over vmauth of the TSDB replicas.

* Transport: HTTPS to ``https://<replica ip>:8427`` with the read-only account ``ozek`` (password
  ``metrics_reader_password`` of ``secrets.json``); the chain and the host (the address is in the certificate's SANs)
  are verified against the site CA only (no system CAs), no proxies, no redirects.
* Replicas: the first that answers wins and is remembered; a replica that does not answer (network, TLS, 5xx) is
  skipped for ``RETRY_S`` seconds. A query the TSDB rejects (4xx: a syntax error) is not retried elsewhere.
* Scope: ``extra_filters`` (series selectors) are added to every query as ``extra_filters[]`` — VictoriaMetrics
  applies them to every series selector of the query, several filters with «or». The console passes the clusters and
  sites the user may see (``scope_filters``).
* Names: the platform's own metrics are stored as ``pve_*`` (the prefix of the metric push of the nodes, kept so the
  history stays one series) and shown as ``evi_*``: queries and selectors may use either (``stored_query``), names in
  results come back as ``evi_*`` (``public_name``).
* Unit tests inject ``transport(method, url, headers, body, timeout) -> (status, reason, body)``.
"""
from __future__ import annotations

import asyncio
import base64
import functools
import http.client
import json
import logging
import math
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

log = logging.getLogger("ozek.metrics")
PORT = 8427
USER = "ozek"
# 1.17.0 renamed the console's account of the TSDB (vmauth): the replicas of a site upgraded from 1.16 know only
# «tomahawk» until the role «metrics» runs again; the client falls back to it on 401 per replica (docs/STAGE17.md §2)
LEGACY_USER = "tomahawk"
TIMEOUT = 20.0
RETRY_S = 30.0
MAX_BODY = 64 * 1024 * 1024
MAX_QUERY = 4000
MAX_POINTS = 11000  # VictoriaMetrics' own limit per series of a range query is 30000; keep pages light
_LABEL_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

Transport = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, str, bytes]]

STORED, PUBLIC = "pve_", "evi_"
_QUOTED = re.compile(r'("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`)')
_NAME_MATCHER = re.compile(r"__name__\s*(?:=~|!~|!=|=)\s*$")


def _swap(text: str, old: str, new: str, *, quoted_names: bool = True) -> str:
    """``old`` → ``new`` as the prefix of metric names: in the query text outside strings, and inside the string of a
    matcher on ``__name__`` (``{__name__=~"evi_.*"}``); label values (``{storage="evi_data"}``) stay as they are."""
    rx = re.compile(rf"(?<![\w:]){old}(?=[A-Za-z_])")
    parts = _QUOTED.split(text)
    out = []
    for i, part in enumerate(parts):
        if i % 2 == 0:
            out.append(rx.sub(new, part))
        elif quoted_names and _NAME_MATCHER.search(parts[i - 1]):
            out.append(part[0] + re.sub(rf"(?<![\w:]){old}", new, part[1:-1]) + part[-1])
        else:
            out.append(part)
    return "".join(out)


def stored_query(q: str) -> str:
    """A query as the TSDB stores the names: ``evi_system_cpu`` → ``pve_system_cpu``."""
    return _swap(q, PUBLIC, STORED) if PUBLIC in q else q


def public_query(q: str) -> str:
    """A query as people read it: ``pve_system_cpu`` → ``evi_system_cpu``."""
    return _swap(q, STORED, PUBLIC) if STORED in q else q


def public_name(name: Any) -> Any:
    return PUBLIC + name[len(STORED):] if isinstance(name, str) and name.startswith(STORED) else name


def _public_labels(metric: dict) -> dict:
    n = metric.get("__name__")
    return {**metric, "__name__": public_name(n)} if isinstance(n, str) and n.startswith(STORED) else metric


class MetricsError(Exception):
    """A failed query. ``unreachable`` — no replica answered (network, TLS, credentials missing)."""

    def __init__(self, message: str, *, status: int | None = None, unreachable: bool = False):
        super().__init__(message)
        self.status = status
        self.unreachable = unreachable


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class HttpsTransport:
    """urllib over TLS with the site CA (cadata), host names checked (the replica's address is in its SANs)."""

    def __init__(self, ca_pem: str):
        ctx = ssl.create_default_context(cadata=ca_pem)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                                   urllib.request.HTTPSHandler(context=ctx))

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None,
                 timeout: float) -> tuple[int, str, bytes]:
        if not url.startswith("https://"):
            raise ValueError("только https")
        req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310 - https only
        try:
            with self._opener.open(req, timeout=timeout) as resp:  # nosec B310 - https only
                return int(resp.status), str(resp.reason or ""), resp.read(MAX_BODY)
        except urllib.error.HTTPError as exc:
            try:
                data = exc.read(MAX_BODY)
            except (OSError, http.client.HTTPException):
                data = b""
            return int(exc.code), str(exc.reason or ""), data


def scope_filters(clusters: list[str] | None, sites: list[str] | None) -> list[str] | None:
    """Series selectors for a user bound to some clusters and sites (None: everything)."""
    if clusters is None and sites is None:
        return None
    out = []
    if clusters:
        out.append('{cluster=~"' + "|".join(re.escape(c) for c in sorted(clusters)) + '"}')
    if sites:
        out.append('{site=~"' + "|".join(re.escape(s) for s in sorted(sites)) + '"}')
    return out or ['{cluster="-none-"}']  # bound to nothing: an empty answer, never everything


def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return None if math.isnan(f) or math.isinf(f) else f


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class MetricsClient:
    def __init__(self, replicas: list[tuple[str, str]], password: str, ca_pem: str, *, user: str = USER,
                 timeout: float = TIMEOUT, transport: Transport | None = None, clock: Callable[[], float] = time.time):
        """``replicas``: [(name, base URL)] in order of preference."""
        if not replicas:
            raise MetricsError("нет реплик TSDB в модели площадки", unreachable=True)
        self.replicas = list(replicas)
        self.timeout = timeout
        self.transport = transport or HttpsTransport(ca_pem)
        self._auths = [_basic(user, password)] + ([_basic(LEGACY_USER, password)] if user == USER else [])
        self._auth_of: dict[str, str] = {}      # replica → the account it accepted
        self._down: dict[str, float] = {}
        self._clock = clock
        self._lock = threading.Lock()
        self.last_replica: str | None = None
        self.last_errors: dict[str, str] = {}

    # -- transport ---------------------------------------------------------------------------------------------------

    def _order(self) -> list[tuple[str, str]]:
        now = self._clock()
        with self._lock:
            up = [r for r in self.replicas if self._down.get(r[0], 0) <= now]
            down = [r for r in self.replicas if self._down.get(r[0], 0) > now]
            if self.last_replica:
                up.sort(key=lambda r: r[0] != self.last_replica)
        return up + down  # all down: try them anyway (a replica may be back)

    def _accounts(self, name: str) -> list[str]:
        """The accounts to try with a replica: the one it accepted last first."""
        with self._lock:
            known = self._auth_of.get(name)
        return [known] + [a for a in self._auths if a != known] if known else list(self._auths)

    def _send(self, name: str, method: str, url: str, headers: dict[str, str], body: bytes | None,
              timeout: float) -> tuple[int, str, bytes]:
        """One request to a replica; on 401 the next account (the legacy one of 1.16), remembered when accepted."""
        status, reason, data = 0, "", b""
        for auth in self._accounts(name):
            status, reason, data = self.transport(method, url, {**headers, "Authorization": auth}, body, timeout)
            if status != 401:
                with self._lock:
                    self._auth_of[name] = auth
                break
        return status, reason, data

    def _call(self, path: str, params: list[tuple[str, str]], timeout: float | None = None) -> Any:
        body = urllib.parse.urlencode(params).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        errors: dict[str, str] = {}
        for name, base in self._order():
            try:
                status, reason, data = self._send(name, "POST", f"{base}{path}", headers, body,
                                                  timeout or self.timeout)
            except (OSError, ValueError, http.client.HTTPException, ssl.SSLError) as exc:
                errors[name] = f"{type(exc).__name__}: {exc}"[:300]
                self._mark_down(name)
                continue
            if len(data) >= MAX_BODY:
                raise MetricsError("ответ TSDB слишком большой — сузьте запрос (меньше рядов или период)",
                                   status=413)
            if status >= 500 or status in (401, 403):
                # 401/403: this replica rejects the account (password changed there): try the other one
                errors[name] = f"HTTP {status} {reason} {data[:200].decode('utf-8', 'replace')}".strip()
                self._mark_down(name)
                continue
            try:
                doc = json.loads(data or b"{}")
            except ValueError:
                errors[name] = f"HTTP {status}: ответ не JSON"
                self._mark_down(name)
                continue
            if status >= 400 or doc.get("status") == "error":
                msg = doc.get("error") or data[:300].decode("utf-8", "replace")
                raise MetricsError(f"запрос отклонён TSDB: {msg}", status=status)
            with self._lock:
                self.last_replica = name
                self._down.pop(name, None)
            self.last_errors = errors
            return doc.get("data")
        self.last_errors = errors
        why = "; ".join(f"{k}: {v}" for k, v in errors.items())
        raise MetricsError(f"ни одна реплика TSDB не ответила: {why}", unreachable=True)

    def _mark_down(self, name: str) -> None:
        with self._lock:
            self._down[name] = self._clock() + RETRY_S
            if self.last_replica == name:
                self.last_replica = None

    @staticmethod
    def _check(q: str) -> str:
        q = (q or "").strip()
        if not q:
            raise MetricsError("пустой запрос", status=400)
        if len(q) > MAX_QUERY:
            raise MetricsError(f"запрос длиннее {MAX_QUERY} символов", status=400)
        return stored_query(q)

    @staticmethod
    def _filters(params: list[tuple[str, str]], extra_filters: list[str] | None) -> list[tuple[str, str]]:
        return params + [("extra_filters[]", f) for f in extra_filters or []]

    # -- API ---------------------------------------------------------------------------------------------------------

    def query(self, q: str, *, at: float | None = None, extra_filters: list[str] | None = None) -> list[dict]:
        """Instant query → [{"metric": {labels}, "value": float|None}] (a scalar → one item without labels)."""
        params = [("query", self._check(q))]
        if at is not None:
            params.append(("time", str(int(at))))
        data = self._call("/api/v1/query", self._filters(params, extra_filters)) or {}
        kind, res = data.get("resultType"), data.get("result")
        if kind == "scalar":
            return [{"metric": {}, "value": _num((res or [None, None])[1])}]
        return [{"metric": _public_labels(r.get("metric") or {}), "value": _num((r.get("value") or [None, None])[1])}
                for r in res or [] if isinstance(r, dict)]

    def query_range(self, q: str, start: float, end: float, step: float, *,
                    extra_filters: list[str] | None = None) -> list[dict]:
        """Range query → [{"metric": {labels}, "points": [(ts, value)]}] (NaN points dropped)."""
        if end <= start:
            raise MetricsError("конец периода раньше начала", status=400)
        step = max(1.0, float(step), (end - start) / MAX_POINTS)
        params = [("query", self._check(q)), ("start", str(int(start))), ("end", str(int(end))),
                  ("step", f"{int(math.ceil(step))}s")]
        data = self._call("/api/v1/query_range", self._filters(params, extra_filters)) or {}
        out = []
        for r in data.get("result") or []:
            pts = [(int(float(t)), v) for t, raw in r.get("values") or [] if (v := _num(raw)) is not None]
            out.append({"metric": _public_labels(r.get("metric") or {}), "points": pts})
        return out

    def series(self, match: list[str], start: float, end: float, *, limit: int = 1000,
               extra_filters: list[str] | None = None) -> list[dict]:
        params = [("match[]", stored_query(m)) for m in match] + [("start", str(int(start))), ("end", str(int(end))),
                                                                   ("limit", str(int(limit)))]
        return [_public_labels(x) if isinstance(x, dict) else x
                for x in self._call("/api/v1/series", self._filters(params, extra_filters)) or []]

    def label_values(self, label: str, *, match: list[str] | None = None, start: float | None = None,
                     end: float | None = None, extra_filters: list[str] | None = None) -> list[str]:
        if not _LABEL_RE.fullmatch(label):
            raise MetricsError(f"недопустимое имя метки: {label!r}", status=400)
        params = [("match[]", stored_query(m)) for m in match or []]
        if start is not None:
            params.append(("start", str(int(start))))
        if end is not None:
            params.append(("end", str(int(end))))
        vals = self._call(f"/api/v1/label/{label}/values", self._filters(params, extra_filters)) or []
        return sorted(str(public_name(x) if label == "__name__" else x) for x in vals)

    def tsdb_status(self, top: int = 20, *, match: str | None = None,
                    extra_filters: list[str] | None = None) -> dict:
        params = [("topN", str(int(top)))]
        if match:
            params.append(("match[]", stored_query(match)))
        st = dict(self._call("/api/v1/status/tsdb", self._filters(params, extra_filters)) or {})
        for key in ("seriesCountByMetricName",):
            st[key] = [{**x, "name": public_name(x.get("name"))} if isinstance(x, dict) else x
                       for x in st.get(key) or []]
        return st

    def health(self) -> dict[str, str | None]:
        """replica → None (answers) or the error."""
        out: dict[str, str | None] = {}
        for name, base in self.replicas:
            try:
                status, reason, data = self._send(name, "GET", f"{base}/health", {}, None, min(5.0, self.timeout))
                out[name] = None if status == 200 else f"HTTP {status} {reason}".strip()
            except (OSError, ValueError, http.client.HTTPException, ssl.SSLError) as exc:
                out[name] = f"{type(exc).__name__}: {exc}"[:200]
        return out


class AsyncMetricsClient:
    """The same calls in the default executor (aiohttp views)."""

    def __init__(self, client: MetricsClient):
        self.sync = client

    def __getattr__(self, name: str) -> Any:
        fn = getattr(self.sync, name)
        if not callable(fn):
            return fn

        async def call(*args: Any, **kwargs: Any) -> Any:
            return await asyncio.get_running_loop().run_in_executor(None, functools.partial(fn, *args, **kwargs))
        return call


def replicas_of(model: dict | None) -> list[tuple[str, str]]:
    """[(node, https://ip:8427)] of the TSDB replicas of the model, controller first."""
    if not model:
        return []
    m = (model.get("components") or {}).get("metrics") or {}
    ips = {n["name"]: n["ip"] for n in model.get("nodes") or []}
    return [(t, f"https://{ips[t]}:{PORT}") for t in m.get("tsdb_nodes") or [] if t in ips]


def from_model(model: dict | None, secrets: dict, *, transport: Transport | None = None,
               timeout: float = TIMEOUT) -> MetricsClient | None:
    """The client of the site (None: no model, no replica, or no reader account/CA yet — metrics not deployed)."""
    reps = replicas_of(model)
    pw, ca = secrets.get("metrics_reader_password"), secrets.get("ca_cert_pem")
    if not reps or not pw or not ca:
        return None
    return MetricsClient(reps, pw, ca, transport=transport, timeout=timeout)
