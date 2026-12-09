# SPDX-License-Identifier: BUSL-1.1
"""The provider's mirror (1.31.0, docs/STAGE31.md): the Terraform/OpenTofu provider ``creator-kz/tulpar`` the release
was tested with, served by the console as a network mirror at ``/iac/providers/`` — the files the console's package
ships (``packaging/iac/mirror.py`` lays them out) and nothing else: without a sign-in (``tofu init`` of a closed site
reads it), read only, no listing, a name of a file only (no ``..``, nothing hidden, nothing outside the mirror)."""
from __future__ import annotations

import os
import re
from pathlib import Path

from aiohttp import web

MIRROR_ENV = "OZEK_IAC_MIRROR"
MIRROR_DEFAULT = "/usr/share/tulpar/iac/providers"
SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
TYPES = {".json": "application/json", ".zip": "application/zip"}


def mirror_dir() -> Path:
    return Path(os.environ.get(MIRROR_ENV) or MIRROR_DEFAULT)


async def mirror(request: web.Request) -> web.StreamResponse:
    parts = request.match_info["tail"].split("/")
    if len(parts) > 6 or any(not SEGMENT.fullmatch(p) or ".." in p for p in parts) or \
            Path(parts[-1]).suffix not in TYPES:
        raise web.HTTPNotFound()
    root = mirror_dir().resolve()
    path = root.joinpath(*parts)
    try:
        real = path.resolve(strict=True)     # the second registry's archives are links to the first's
    except (OSError, RuntimeError):
        raise web.HTTPNotFound() from None
    if not real.is_relative_to(root) or not real.is_file():
        raise web.HTTPNotFound()
    return web.FileResponse(real, headers={"Content-Type": TYPES[real.suffix], "Cache-Control": "public, max-age=300",
                                           "X-Content-Type-Options": "nosniff"})


def routes() -> list:
    return [web.get("/iac/providers/{tail:.*}", mirror)]      # «/iac/providers/» itself: no listing
