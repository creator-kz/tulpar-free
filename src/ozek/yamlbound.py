# SPDX-License-Identifier: BUSL-1.1
"""YAML read within bounds (1.13). An alias («*a») repeats a part of the document by reference: nine aliases of nine
made 400 bytes into 387 million elements, and str() or json.dumps of them took gigabytes and minutes of the console;
deep nesting raised RecursionError past the YAML errors. Anchors of a sane size work as usual."""
from __future__ import annotations

from typing import Any

import yaml

YAML_NODES = 100_000


class YamlTooBig(yaml.YAMLError):
    pass


def _nodes(node: yaml.Node, memo: dict[int, int]) -> int:
    """The number of nodes of a YAML node with every alias expanded, counted once per node; a node inside itself (a
    recursive alias) counts as too many."""
    k = id(node)
    if k in memo:
        return memo[k]
    memo[k] = YAML_NODES + 1
    n = 1
    if isinstance(node, yaml.SequenceNode):
        for x in node.value:
            n += _nodes(x, memo)
            if n > YAML_NODES:
                break
    elif isinstance(node, yaml.MappingNode):
        for x, y in node.value:
            n += _nodes(x, memo) + _nodes(y, memo)
            if n > YAML_NODES:
                break
    memo[k] = n
    return n


def load_all(text: str) -> list[Any]:
    """The documents of a YAML text, safely and within bounds: an alias («*a») repeats a part of the document by
    reference — nine aliases of nine made 400 bytes into 387 million elements, and str() or json.dumps of them took
    gigabytes and minutes of the console (1.13: the assistant's check of a playbook and a change of the site
    description); deep nesting raised RecursionError past the YAML errors. Both are YAML errors now."""
    loader = yaml.SafeLoader(text)
    try:
        docs = []
        while loader.check_node():
            node = loader.get_node()
            if node is not None and _nodes(node, {}) > YAML_NODES:
                raise YamlTooBig(f"YAML раскрывается больше чем в {YAML_NODES} элементов (ссылки *имя на якоря "
                                 f"&имя или ссылка внутри себя) — раскройте ссылки")
            docs.append(loader.construct_document(node) if node is not None else None)
        return docs
    except RecursionError:
        raise YamlTooBig("слишком глубокая вложенность YAML") from None
    finally:
        loader.dispose()


def load_one(text: str) -> Any:
    """One document (``yaml.safe_load``): None for an empty text, a YAML error for several documents."""
    docs = load_all(text)
    if len(docs) > 1:
        raise yaml.YAMLError("ожидается один документ YAML, а не несколько (---)")
    return docs[0] if docs else None
