# SPDX-License-Identifier: BUSL-1.1
"""«Справка → Руководство администратора» (1.40.0, docs/superpowers/specs/2026-12-08-admin-guide-design.md §6.3): the
contents, a chapter, search, the delivery's media and the chapters' diagrams — in the person's language; and the «?» of
every page of both consoles (:func:`href_for`): the section of the page's route, the contents when the page is not
described yet. Whoever may open «Справка» reads it all."""
from __future__ import annotations

import re

from aiohttp import web
from markupsafe import Markup

from ... import __version__, i18n
from ...guide import book
from .. import access, render

LANG_RE = re.compile(r"^(?:ru|en|kk)$")
MEDIA_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\.(png|mp4|vtt)$")
IMG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\.svg$")
TYPES = {"png": "image/png", "mp4": "video/mp4", "vtt": "text/vtt", "svg": "image/svg+xml"}
CONTENTS = "/help/guide"


def href_for(request: web.Request) -> str:
    """The «?» of a page: its section in the guide by the route it matched (``svc:`` in the service console, whose
    «?» leads to the console's guide); the contents when the route is not described or the guide cannot be read."""
    svc = bool(request.app.get("svc"))
    path = CONTENTS
    try:
        route = request.match_info.route
        canonical = getattr(route.resource, "canonical", None) if route.resource is not None else None
        if canonical:
            where = book.load(i18n.current()).where(f"svc:{canonical}" if svc else canonical)
            if where:
                path = f"{CONTENTS}/{where[0]}#{where[1]}"
    except Exception:  # noqa: BLE001 - a page never fails for its «?»: the contents then
        path = CONTENTS
    return render.base_url(request, render.CONSOLE_PORT) + path if svc else path


async def index(request: web.Request) -> web.Response:
    b = book.load(i18n.current())
    return render.page(request, "guide_index.html", title="Руководство администратора", active="help",
                       chapters=b.chapters, version=__version__, q="")


async def search(request: web.Request) -> web.Response:
    q = str(request.query.get("q", ""))[:book.QUERY_MAX]
    hits = book.load(i18n.current()).search(q)
    # the snippets are the book's: escaped there, only <mark> added (ozek.guide.book._snippet)
    marked = [h._replace(snippet=Markup(h.snippet)) for h in hits]  # noqa: S704  # nosec B704
    return render.page(request, "guide_search.html", title="Поиск по руководству", active="help", q=q, hits=marked)


async def chapter(request: web.Request) -> web.Response:
    b = book.load(i18n.current())
    c = b.chapter(request.match_info["chapter"])
    if c is None:
        raise web.HTTPNotFound(text="нет такой главы")
    at = b.chapters.index(c)
    return render.page(request, "guide_chapter.html", title=c.title, active="help", chapter=c,
                       html=Markup(c.html),  # noqa: S704  # nosec B704 - the renderer's own tags, every word escaped
                       prev=b.chapters[at - 1] if at > 0 else None,
                       next=b.chapters[at + 1] if at + 1 < len(b.chapters) else None, q="")


def _file(path, kind: str) -> web.FileResponse:
    return web.FileResponse(path, headers={"Content-Type": TYPES[kind], "Cache-Control": "private, max-age=3600"})


async def media(request: web.Request) -> web.StreamResponse:
    """A file of the delivery's media named in its manifest — nothing else of the directory."""
    lang, name = request.match_info["lang"], request.match_info["name"]
    m = MEDIA_RE.fullmatch(name)
    d = book.media_dir()
    if not LANG_RE.fullmatch(lang) or m is None or d is None or f"{lang}/{name}" not in book.media_files():
        raise web.HTTPNotFound(text="нет такого файла руководства")
    path = d / lang / name
    if not path.is_file():
        raise web.HTTPNotFound(text="нет такого файла руководства")
    return _file(path, m.group(1))


async def img(request: web.Request) -> web.StreamResponse:
    """A diagram of the chapters of a language (``guide/img/*.svg`` of its documents)."""
    lang, name = request.match_info["lang"], request.match_info["name"]
    if not LANG_RE.fullmatch(lang) or not IMG_RE.fullmatch(name):
        raise web.HTTPNotFound(text="нет такой схемы")
    for d in book.dirs(lang)[:1]:
        path = d / "img" / name
        if path.is_file():
            return _file(path, "svg")
    raise web.HTTPNotFound(text="нет такой схемы")


def routes() -> list:
    access.register("R", "view", CONTENTS, f"{CONTENTS}/search", f"{CONTENTS}/{{chapter}}",
                    f"{CONTENTS}/media/{{lang}}/{{name}}", f"{CONTENTS}/img/{{lang}}/{{name}}")
    return [web.get(CONTENTS, index), web.get(f"{CONTENTS}/search", search),
            web.get(CONTENTS + "/media/{lang:[a-z]{2}}/{name}", media),
            web.get(CONTENTS + "/img/{lang:[a-z]{2}}/{name}", img),
            web.get(CONTENTS + "/{chapter:[a-z0-9][a-z0-9-]{0,40}}", chapter)]
