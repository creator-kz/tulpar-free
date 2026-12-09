# SPDX-License-Identifier: BUSL-1.1
"""The route of a request of the platform's API (docs/STAGE22.md §2.2).

Since 1.22.0 no node passes a request on to another (the base system's web service did that): a call about one node
(``/nodes/<node>/…``) goes to that node's own API service, every other call of a cluster to the node the console runs
on when the cluster is its own, else to the cluster's head and, when the head does not answer, to the next node.
"""
from __future__ import annotations

from dataclasses import dataclass, field


def node_of(path: str) -> str | None:
    """The node a call is about (``/nodes/<node>`` and below), or None for a call of the whole cluster."""
    parts = path.split("/")
    if len(parts) >= 3 and parts[0] == "" and parts[1] == "nodes" and parts[2]:
        return parts[2]
    return None


@dataclass(frozen=True)
class Route:
    """Where the calls of one cluster go: ``nodes`` in the model's order, its ``head``, and ``local`` — the node the
    console runs on, kept only when it belongs to this cluster."""

    cluster: str
    nodes: list[str] = field(default_factory=list)
    head: str | None = None
    local: str | None = None

    def __post_init__(self) -> None:
        if not self.nodes:
            raise ValueError(f"кластер «{self.cluster}»: в модели нет его узлов")
        if self.local not in self.nodes:
            object.__setattr__(self, "local", None)
        if self.head not in self.nodes:
            object.__setattr__(self, "head", None)

    def targets(self, path: str) -> list[str]:
        """The nodes to ask, in order: one for a call about a node, the cluster's candidates otherwise."""
        node = node_of(path)
        if node is not None:
            if node not in self.nodes:
                raise ValueError(f"узел {node} не входит в кластер «{self.cluster}»")
            return [node]
        if self.local:
            return [self.local]
        first = self.head or self.nodes[0]
        return [first] + [n for n in self.nodes if n != first]

    def known(self, node: str) -> bool:
        return node in self.nodes

    def via(self) -> str:
        """The node to reach a member outside the model through (the base system's own SSH between its nodes)."""
        return self.local or self.head or self.nodes[0]
