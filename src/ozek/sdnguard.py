# SPDX-License-Identifier: BUSL-1.1
"""The guard of an SDN apply (docs/ru/NETWORK.md): the platform's SDN apply reloads the network of every node and
commits its pending configuration on the way — without the automatic rollback «Сеть узлов» promises. An apply is
refused while a node of the cluster has pending changes of its own network."""
from __future__ import annotations

import concurrent.futures
from typing import Any

from .pve import PveApiError

SCAN_PARALLEL = 16      # configuration reads of one cluster at a time


class OpError(Exception):
    """A refusal or a failure in a cluster, in words for the operator."""


def pending_node_networks(client: Any, parallel: int = SCAN_PARALLEL) -> tuple[list[str], list[str]]:
    """(nodes of a cluster with pending changes of their own network, errors of nodes not read). The platform's SDN
    apply reloads the network of every node and commits its pending configuration (``interfaces.new``) on the way —
    without the automatic rollback «Сеть узлов» promises (found by the system test of 1.12.0: a bridge staged on the
    node page went live with the acceptance's SDN apply). The platform reports them as ``changes`` of the node's
    network."""
    nodes = sorted(str(n["node"]) for n in client.get("/nodes") or []
                   if n.get("node") and n.get("status") == "online")

    def one(node: str) -> tuple[str, bool, str | None]:
        try:
            res = client.get_full(f"/nodes/{node}/network")
        except (PveApiError, ValueError) as exc:
            return node, False, str(exc)
        return node, bool((res or {}).get("changes")), None
    pending: list[str] = []
    errors: list[str] = []
    if nodes:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(parallel, len(nodes)))) as pool:
            for node, has, err in pool.map(one, nodes):
                if err:
                    errors.append(f"{node}: {err}")
                elif has:
                    pending.append(node)
    return pending, errors


def sdn_apply_guard(client: Any) -> None:
    """Refuse an SDN apply that would also apply the pending network of a node (see :func:`pending_node_networks`)."""
    pending, errors = pending_node_networks(client)
    if pending:
        names = ", ".join(pending)
        raise OpError(f"на узлах {names} есть отложенные изменения сети узла — применение SDN включило бы их без "
                      f"автоматического отката (платформа применяет их вместе с SDN). Примените их на странице узла "
                      f"(«Сеть узлов» → «Применить с автоматическим откатом») или отмените, затем примените SDN")
    if errors:
        raise OpError("не проверить, нет ли на узлах отложенных изменений сети: " + "; ".join(errors))
