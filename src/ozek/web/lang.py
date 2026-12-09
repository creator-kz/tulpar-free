# SPDX-License-Identifier: BUSL-1.1
"""The language and the theme of a request (docs/STAGE18.md §2.5, §4).

The language: the one asked for in the address (``?lang=kk`` — the sign-in page's choice; it sets the cookie), the
person's (the cookie ``ozek_lang``, set from their profile when they sign in or change it), the site's (the settings'
``ui.language``), the browser's (``Accept-Language``). The theme: the cookie ``ozek_theme`` (from the profile), else
the system's (``auto``). Both are in the request (``request["lang"]``, ``request["theme"]``) and the language in the
context of everything the request runs (``ozek.i18n``).
"""

from __future__ import annotations

import time
import urllib.parse
from typing import Any

from aiohttp import web

from .. import i18n, prefs
from . import access, data

COOKIE_LANG, COOKIE_THEME = "ozek_lang", "ozek_theme"
YEAR = 365 * 86400
SITE_TTL_S = 30.0


def site_language(app: Any) -> str | None:
    """The site's language from the settings — read at most every 30 s; a settings file that cannot be read: none
    (the settings' page says what is wrong with it)."""
    cache = app.get("site_lang") if hasattr(app, "get") else None
    now = time.monotonic()
    if cache is not None and cache.get("at") is not None and now - cache["at"] < SITE_TTL_S:
        return cache.get("lang")
    lang = None
    try:
        from .. import settings as settings_mod
        tk = app.get("tk") if hasattr(app, "get") else None
        lang = i18n.norm(settings_mod.load(getattr(tk, "settings_path", None))["ui"]["language"], default="") or None
    except Exception:  # noqa: BLE001 - a broken settings file must not break every page: the language falls back
        lang = None
    if cache is not None:
        cache.update(at=now, lang=lang)
    return lang


def resolve(request: web.Request) -> tuple[str, str, bool]:
    """(language, theme, asked in the address) of a request."""
    asked = i18n.norm(request.query.get("lang"), default="") if "lang" in request.query else ""
    lang = (asked or i18n.norm(request.cookies.get(COOKIE_LANG), default="") or site_language(request.app)
            or i18n.from_accept(request.headers.get("Accept-Language")))
    theme = prefs.norm_theme(request.cookies.get(COOKIE_THEME)) or "auto"       # 1.21.0: an old name read too
    return lang, theme, bool(asked)


def set_cookies(resp: web.StreamResponse, request: web.Request, *, lang: str | None = None,
                theme: str | None = None) -> None:
    """The person's choice into the browser (``lang`` "" — forgotten: the site's goes)."""
    secure = bool(request.app.get("secure_cookie", True))
    if lang is not None:
        if lang:
            resp.set_cookie(COOKIE_LANG, lang, max_age=YEAR, path="/", httponly=True, secure=secure, samesite="Lax")
        else:
            resp.del_cookie(COOKIE_LANG, path="/")
    if theme is not None:
        resp.set_cookie(COOKIE_THEME, theme, max_age=YEAR, path="/", httponly=True, secure=secure, samesite="Lax")


@web.middleware
async def mw(request: web.Request, handler: Any) -> web.StreamResponse:
    """The outermost: an error page and a redirect speak the person's language too."""
    lang, theme, asked = resolve(request)
    request["lang"], request["theme"] = lang, theme
    token = i18n.activate(lang)
    try:
        try:
            resp = await handler(request)
        except web.HTTPException as exc:
            exc.headers.setdefault("Content-Language", lang)
            if asked:
                set_cookies(exc, request, lang=lang)
            raise
    finally:
        i18n.deactivate(token)
    if not resp.prepared:
        resp.headers.setdefault("Content-Language", lang)
        if asked:
            set_cookies(resp, request, lang=lang)
    return resp


def _back(request: web.Request, value: str) -> str:
    """Where the person was (the form's «next», else the page that sent the form) — a local path only."""
    from .app import safe_local_path
    if not value:
        ref = request.headers.get("Referer", "")
        value = urllib.parse.urlsplit(ref).path if ref else ""
    return safe_local_path(value or "/")


def _state(request: web.Request) -> str:
    return data.state_root(data.ctx(request).state_dir)


async def profile_get(request: web.Request) -> web.Response:
    from . import render
    user = request.get("user")
    mine = prefs.get(_state(request), user) if user else {"lang": None, "theme": "auto"}
    return render.page(request, "profile.html", title=i18n.N_("Мой профиль"), active="", mine=mine,
                       site_lang=site_language(request.app) or i18n.SOURCE, THEMES=prefs.THEMES)


async def profile_post(request: web.Request) -> web.Response:
    """The person's language and theme: the profile's form, or one of them from the user's menu."""
    from . import render
    user = request.get("user")
    form = await request.post()
    lang = None if form.get("lang") is None else str(form.get("lang"))
    theme = None if form.get("theme") is None else str(form.get("theme"))
    try:
        mine = prefs.put(_state(request), str(user or ""), lang=lang, theme=theme)
    except ValueError as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPSeeOther("/profile") from None
    resp = web.HTTPSeeOther(_back(request, str(form.get("next") or "")))
    set_cookies(resp, request, lang=(mine["lang"] or "") if lang is not None else None,
                theme=mine["theme"] if theme is not None else None)
    if lang is not None:            # said on the next page, in the language chosen (``|t`` where the flash is shown)
        chosen = mine["lang"] or site_language(request.app) or i18n.SOURCE
        render.flash(request, "ok", i18n.N_("Язык интерфейса: {name}").format(name=i18n.NAMES[chosen]))
    raise resp


def cookies_at_login(resp: web.StreamResponse, request: web.Request, user: str) -> None:
    """At sign-in: the person's language and theme from their profile into the browser's cookies (a person with none
    keeps the browser's: the language they chose on the sign-in page)."""
    try:
        mine = prefs.get(_state(request), user)
    except Exception:  # noqa: BLE001 - a profile that cannot be read: the browser keeps what it has
        return
    set_cookies(resp, request, lang=mine["lang"] or None, theme=mine["theme"])


access.register("R", "view", "/profile")
access.register("W", "view", "/profile/prefs")        # a person's own language and theme


def routes() -> list:
    return [web.get("/profile", profile_get), web.post("/profile/prefs", profile_post)]
