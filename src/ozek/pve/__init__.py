# SPDX-License-Identifier: BUSL-1.1
"""Access to the clusters of a site: the API client (``api``) and a registry of one client per cluster.

The registry reads the resolved model (``ozek.topology``) and the service token of every cluster from the Tulpar
secrets store (``ozek_token_<cluster>`` in ``/etc/tulpar/secrets.json``, read-only; made by the role
``evi_cluster``). Since 1.22.0 (docs/STAGE22.md) every call goes to a node's own API service: the console's node
directly, the others through ``ozek-link`` (:mod:`ozek.pve.link`), routed by :mod:`ozek.pve.route`.
"""
from __future__ import annotations

import concurrent.futures
import os
import socket
from typing import Any

from .. import topology
from .api import (  # noqa: F401
    TIMEOUT,
    TOKEN_ID,
    AsyncPveClient,
    PveApiError,
    PveClient,
    PveConfigError,
    Transport,
    ca_path,
    read_token,
)
from .link import LinkTransport
from .route import Route

_POOLS: dict[str, concurrent.futures.ThreadPoolExecutor] = {}


def this_node() -> str:
    """The node the console runs on (its short host name — the name of the node in the base system)."""
    return socket.gethostname().split(".")[0]


class Registry:
    """One :class:`PveClient` per cluster of the resolved model (created lazily, cached)."""

    def __init__(self, cfg: dict | None, *, secrets_path: str | os.PathLike | None = None,
                 transport: Transport | None = None, timeout: float = TIMEOUT, use_loopback: bool = True,
                 sleep: Any = None, me: str | None = None, sock_dir: str | os.PathLike | None = None):
        self.cfg = cfg
        self.secrets_path = secrets_path
        self.transport = transport
        self.timeout = timeout
        self.use_loopback = use_loopback          # the console's own node directly, not through the link
        self.sleep = sleep
        self.me = me if me is not None else this_node()
        self.sock_dir = sock_dir
        self._clusters = {c["name"]: c for c in topology.clusters(cfg)}
        self.local = topology.local_cluster(cfg)
        self._clients: dict[str, PveClient] = {}

    def names(self) -> list[str]:
        return list(self._clusters)

    def cluster(self, name: str) -> dict:
        try:
            return self._clusters[name]
        except KeyError:
            raise PveConfigError(f"кластер «{name}» не описан в seed", cluster=name) from None

    def route(self, name: str) -> Route:
        c = self.cluster(name)
        try:
            return Route(name, [str(n) for n in c.get("nodes") or []], c.get("head"),
                         self.me if self.use_loopback else None)
        except ValueError as exc:
            raise PveConfigError(str(exc), cluster=name) from None

    def client(self, name: str) -> PveClient:
        if name in self._clients:
            return self._clients[name]
        route = self.route(name)
        token_id, secret = read_token(name, self.secrets_path)
        kw: dict[str, Any] = {}
        if self.sleep is not None:
            kw["sleep"] = self.sleep
        transport = self.transport if self.transport is not None else LinkTransport(route.local, self.sock_dir)
        cl = PveClient(name, route, secret=secret, token_id=token_id, transport=transport, timeout=self.timeout, **kw)
        self._clients[name] = cl
        return cl

    def aio(self, name: str) -> AsyncPveClient:
        # VD/BUG-07: every cluster's calls in a small pool of their own — a cluster that does not answer cannot take
        # the threads the sign-in of a directory user and the other clusters' pages wait for
        if name not in _POOLS:                    # per cluster for the life of the process, not per registry
            _POOLS[name] = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix=f"evi-{name}")
        return AsyncPveClient(self.client(name), _POOLS[name])
