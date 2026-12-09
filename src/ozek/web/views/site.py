# SPDX-License-Identifier: BUSL-1.1
"""Площадка: seed summary, address/VMID plan, validation, versions with diff, download."""

from __future__ import annotations

import difflib
import re

from aiohttp import web

from tulpar.config import all_guests

from ...svc import redact
from .. import data, render

BAK_RE = re.compile(r"^site\.yaml\.\d{9,11}\.bak$")


def _shown(text: str) -> str:
    """The seed as a page shows it: values of keys that hold a secret or its equivalent (``root_password_hash``),
    passwords inside URLs and private keys taken out — the file itself is ``site.manage`` (/site/site.yaml)."""
    return redact.Redactor().text(text, config=True)


def _baks(request: web.Request) -> list[dict]:
    p = data.ctx(request).seed_path
    out = []
    for f in sorted(p.parent.glob("site.yaml.*.bak"), reverse=True)[:50]:
        if BAK_RE.fullmatch(f.name):
            ts = int(f.name.split(".")[2])
            out.append({"name": f.name, "ts": ts, "size": f.stat().st_size})
    return out


async def index(request: web.Request) -> web.Response:
    p = data.ctx(request).seed_path
    text = p.read_text("utf-8") if p.exists() else ""
    cfg, warnings, errors = data.model(request)
    guests = all_guests(cfg) if cfg else []
    return render.page(
        request,
        "site.html",
        title="Площадка",
        active="site",
        text=_shown(text),
        cfg=cfg,
        warnings=warnings,
        errors=errors,
        guests=guests,
        baks=_baks(request),
        exists=p.exists(),
    )


async def diff(request: web.Request) -> web.Response:
    name = request.query.get("bak", "")
    if not name:                       # no version named: the versions to choose from
        raise web.HTTPFound("/site#versions")
    if not BAK_RE.fullmatch(name):
        raise web.HTTPNotFound(text="нет такой версии")
    p = data.ctx(request).seed_path
    old = p.with_name(name)
    if not old.is_file():
        raise web.HTTPNotFound(text="нет такой версии")
    lines = list(
        difflib.unified_diff(
            _shown(old.read_text("utf-8")).splitlines(),
            _shown(p.read_text("utf-8") if p.exists() else "").splitlines(),
            fromfile=name,
            tofile="site.yaml (текущий)",
            lineterm="",
        )
    )
    return render.page(request, "site_diff.html", title="Изменения seed", active="site", name=name, lines=lines)


async def download(request: web.Request) -> web.Response:
    p = data.ctx(request).seed_path
    if not p.exists():
        raise web.HTTPNotFound(text="seed ещё не создан")
    return web.Response(
        body=p.read_bytes(),
        content_type="application/x-yaml",
        charset="utf-8",
        headers={"Content-Disposition": 'attachment; filename="site.yaml"', "Cache-Control": "no-store"},
    )


def routes() -> list:
    return [web.get("/site", index), web.get("/site/diff", diff), web.get("/site/site.yaml", download)]
