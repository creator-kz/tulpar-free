# SPDX-License-Identifier: BUSL-1.1
"""«О продукте» (docs/STAGE17.md §8, the licence audit): the version and the edition of Tulpar VE, the licences of its
parts, the base platform EVI and where its sources are, the components of this node by licence family (read from
dpkg and the packages' copyright files) and their bill of materials (CycloneDX JSON).

Of the whole site («Просмотр» at «/»); nothing on it is secret.
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from aiohttp import web

from tulpar import __version__ as TULPAR_VERSION
from tulpar import ext, sbom

from ... import __version__, licensing
from .. import render

HELP = (
    "Tulpar VE состоит из открытого ядра (бесплатная редакция; исходный код — по лицензии Business Source License "
    "1.1) и закрытых модулей коммерческой редакции (по лицензионному соглашению). Платформа EVI на узлах построена "
    "на открытом гипервизоре и Debian без изменения их кода; их пакеты сохраняют свои лицензии — список ниже и "
    "перечень состава (SBOM) в формате CycloneDX.\n"
    "Исходные тексты компонентов с лицензиями копилефт (GPL, AGPL, LGPL и др.) публикуют их авторы; кроме того, "
    "поставщик Tulpar предоставляет их по запросу (письменное предложение ниже)."
)
STATUS_PATH = Path(os.environ.get("TULPAR_DPKG_STATUS", "/var/lib/dpkg/status"))
_CACHE: dict[str, Any] = {}
_LOCK = threading.Lock()


def components() -> list[dict]:
    """The packages of this node with their licences — read again only when dpkg changed them."""
    from tulpar import durable
    stamp = durable.stamp(STATUS_PATH)               # dpkg replaces its status: a new inode within one tick too
    with _LOCK:
        if _CACHE.get("stamp") == stamp and "rows" in _CACHE:
            return _CACHE["rows"]
    rows = sbom.installed()
    with _LOCK:
        _CACHE.update(stamp=stamp, rows=rows, at=time.time())
    return rows


def _edition(request: web.Request) -> tuple[str, Any]:
    st = None
    reg = request.app.get("licensing")
    if reg is not None:
        try:
            st = reg.status()
        except Exception:  # noqa: BLE001 - the page still says what it can
            st = None
    commercial = ext.has("ozek.web.closed")             # the wiring of the closed modules: the commercial edition
    return ("коммерческая (открытое ядро и закрытые модули)" if commercial else "бесплатная (открытое ядро)"), st


def _evi() -> str:
    try:
        import subprocess
        out = subprocess.run(["pveversion"], capture_output=True, text=True, timeout=10).stdout.strip()
        return out.split("/")[1] if out.count("/") >= 1 else ""
    except (OSError, subprocess.SubprocessError, IndexError):
        return ""


async def index(request: web.Request) -> web.Response:
    loop = asyncio.get_running_loop()
    rows = await loop.run_in_executor(None, components)
    evi = await loop.run_in_executor(None, _evi)
    edition, st = _edition(request)
    s = sbom.summary(rows)
    strong = [c for c in rows if c["family"] in ("copyleft", "weak-copyleft")]
    from .. import integrity as integrity_view
    from .licence import MODE_TEXT
    return render.page(request, "about.html", title="О продукте", active="about", help=HELP, version=__version__,
                       tulpar_version=TULPAR_VERSION, evi=evi, edition=edition, st=st,
                       integrity=integrity_view.about(),
                       mode=MODE_TEXT.get(st.mode, ("muted", st.mode)) if st is not None else None,
                       mode_free=st is not None and st.mode in ("free", "readonly"), summary=s,
                       families=sbom.FAMILY_TITLES, order=sbom.FAMILIES, copyleft=strong,
                       free_sockets=licensing.FREE_SOCKETS)


async def sbom_json(request: web.Request) -> web.Response:
    rows = await asyncio.get_running_loop().run_in_executor(None, components)
    bom = sbom.cyclonedx(rows, "Tulpar VE (узел консоли)", __version__)
    return web.Response(body=json.dumps(bom, ensure_ascii=False, indent=1).encode("utf-8"),
                        content_type="application/vnd.cyclonedx+json",
                        headers={"Content-Disposition": f'attachment; filename="tulpar-{__version__}-node.sbom.json"'})


# 1.18.0: a page of the service console (docs/STAGE18.md §6), no access rule of the console


def routes() -> list:
    return [web.get("/about", index), web.get("/about/sbom.json", sbom_json)]
