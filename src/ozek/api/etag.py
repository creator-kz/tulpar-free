# SPDX-License-Identifier: BUSL-1.1
"""ETags of the objects IaC manages (1.31.0, the provider for Terraform/OpenTofu).

An object's ETag is the SHA-1 of the canonical JSON of its *settings* — only what its PUT or PATCH takes — so a status,
a counter or a compliance report changing does not stale it. A read of one object answers it in the ``ETag`` header,
a read of several gives each item an ``etag`` field (a singleton inside a wider read, the firewall's options, an
``options_etag`` beside it). A change with ``If-Match`` compares it with the object as it is now, right before the core
is called: another value (or no such object) is 412 and nothing is sent; ``*`` is any existing object; no header — as
before 1.31, the change is made to what the core reads.

Objects that had an ETag before keep theirs (a configuration's digest from EVI, a pool's, a folder's, IPAM's, the
bindings' list); a rule list's is the SHA-1 of its read (``firewall.list_digest``: EVI's digest is its file's, shared by
several lists, and an empty list has none)."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

from aiohttp import web

from ..guests import core
from . import changes
from .problems import Problem

STALE = "объект изменён с тех пор, как его прочитали — прочитайте его и повторите"


def of(view: Any) -> str:
    """The ETag of a settings view (40 hex)."""
    raw = json.dumps(view, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha1(raw.encode("utf-8"), usedforsecurity=False).hexdigest()    # 40 hex, as If-Match takes


def pick(obj: dict | None, keys: Iterable[str]) -> dict | None:
    """The settings of ``obj`` — its ``keys`` (absent ones as None, so one shape for every read); None stays None."""
    if obj is None:
        return None
    return {k: obj.get(k) for k in keys}


def header(view: Any) -> dict[str, str]:
    return {"ETag": f'"{of(view)}"'} if view is not None else {}


def respond(got: Any, view: Any) -> web.Response:
    """A read of one object with the ETag of its settings."""
    return web.json_response(got, headers=header(view))


def mark(items: list[dict], settings: Callable[[dict], Any]) -> list[dict]:
    """Each item of a read of several with its ``etag``."""
    for item in items:
        item["etag"] = of(settings(item))
    return items


async def guard(request: web.Request, current: Callable[[], Awaitable[Any]]) -> None:
    """``If-Match`` of a change against the object's settings now (``await current()``; None or a 404 — no such
    object): another ETag — 412; no header — nothing is read."""
    given = changes.if_match(request)
    if given is None:
        return
    try:
        view = await current()
    except core.Refused as exc:
        if exc.status != 404:
            raise Problem(exc.status, exc.code, exc.detail) from None
        view = None
    if view is None or (given != "*" and given != of(view)):
        raise Problem(412, "precondition-failed", STALE)
