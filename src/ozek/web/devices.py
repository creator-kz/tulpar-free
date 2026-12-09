# SPDX-License-Identifier: BUSL-1.1
"""The photos of the device library (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.1):
``/ui/devices/<slug>.<front|rear>.webp`` — a file of the library's ``images`` only when its index says the type has
that photo; any other name is 404. Like the rest of ``/ui/`` it needs no session: the photos are the public CC0
library's and say nothing of the site."""
from __future__ import annotations

import re

from aiohttp import web

from .. import devicetypes

NAME_RE = re.compile(r"([a-z0-9][a-z0-9_-]{0,99})\.(front|rear)\.webp")


async def image(request: web.Request) -> web.StreamResponse:
    name = request.match_info["name"]
    m = NAME_RE.fullmatch(name)
    lib = devicetypes.load() if m else None
    d = devicetypes.library_dir() if lib is not None else None
    t = lib.get(m.group(1)) if lib is not None and m else None
    if d is None or t is None or not t.has(m.group(2)):
        raise web.HTTPNotFound(text="нет такого изображения")
    path = d / "images" / name
    if not path.is_file():
        raise web.HTTPNotFound(text="нет такого изображения")
    return web.FileResponse(path, headers={"Content-Type": "image/webp", "Cache-Control": "public, max-age=86400"})
