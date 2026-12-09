# SPDX-License-Identifier: BUSL-1.1
"""The pages the service console took (docs/STAGE18.md §6): ПСИ, «Обновления», «О продукте». An old address — a
bookmark, a link of a report or of a message — leads to the same page there; a form posted here is not taken (it
belongs to the other console's session): the page there opens instead."""
from __future__ import annotations

from aiohttp import web

from tulpar import ext

from .. import access, render

PREFIXES = ("/acceptance", "/updates", "/about")


async def to_service(request: web.Request) -> web.Response:
    base = render.base_url(request, render.SERVICE_PORT)
    if request.method in ("GET", "HEAD"):
        raise web.HTTPFound(base + request.path_qs)
    raise web.HTTPSeeOther(base + request.path)


def routes() -> list:
    # a page of a closed module that is not installed is not there either (docs/STAGE17.md §4)
    prefixes = [p for p in PREFIXES if ext.has(f"ozek.web.views{p.replace('/', '.')}")]
    paths = [p for prefix in prefixes for p in (prefix, prefix + "/{tail}")]
    access.register("R", "view", *paths)
    access.register("W", "view", *paths)
    out = []
    for prefix in prefixes:
        for path in (prefix, prefix + "/{tail:.*}"):
            out += [web.get(path, to_service), web.post(path, to_service)]
    return out
