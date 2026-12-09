# SPDX-License-Identifier: BUSL-1.1
"""The book of the administrator's guide (1.40.0): the chapters of a language, read where the documents are — as the
catalogue reads the test programme — and kept while their files are the same.

A chapter is ``NN-<slug>.md`` with a YAML header (``title``; ``routes`` and ``actions``: the consoles' canonical routes
it describes → the anchor of their section, ``svc:`` before a route of the service console). A chapter missing in a
language is the Russian one (``fallback``). Media marks are drawn from the delivery's media (``manifest.json`` of
:func:`media_dir`); without them a frame says it is in the delivery."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from .. import i18n
from .markdown import Section, esc, render

FILE_RE = re.compile(r"^(\d{2})-([a-z0-9][a-z0-9-]{0,40})\.md$")
MEDIA = Path("/usr/share/tulpar/guide/media")
SOURCE = "ru"
QUERY_MAX = 100
SNIPPET = 160
# the names of the guide's own pages under /help/guide/: a chapter of such a name could never be opened (1.44.0)
RESERVED = frozenset({"search"})


class Hit(NamedTuple):
    slug: str
    anchor: str
    title: str
    snippet: str


@dataclass
class Chapter:
    slug: str
    order: int
    title: str
    routes: dict[str, str]
    actions: dict[str, str]
    html: str
    sections: list[Section]
    fallback: bool = False


@dataclass
class Book:
    lang: str
    chapters: list[Chapter] = field(default_factory=list)

    def chapter(self, slug: str) -> Chapter | None:
        return next((c for c in self.chapters if c.slug == slug), None)

    def where(self, key: str) -> tuple[str, str] | None:
        """The (chapter, anchor) of a route: ``/path`` of the console, ``svc:/path`` of the service console."""
        for c in self.chapters:
            anchor = c.routes.get(key) or c.actions.get(key)
            if anchor:
                return c.slug, anchor
        return None

    def search(self, q: str, limit: int = 20) -> list[Hit]:
        """The sections that hold every word of ``q`` (case aside), the ones whose title holds them first."""
        words = [w for w in str(q or "")[:QUERY_MAX].casefold().split() if w]
        if not words:
            return []
        hits: list[tuple[int, int, int, Hit]] = []
        for ci, c in enumerate(self.chapters):
            for si, s in enumerate(c.sections):
                hay = f"{s.title} {s.text}".casefold()
                if all(w in hay for w in words):
                    first = 0 if all(w in s.title.casefold() for w in words) else 1
                    hits.append((first, ci, si, Hit(c.slug, s.anchor, s.title, _snippet(s.text, words))))
        return [h for *_k, h in sorted(hits, key=lambda x: x[:3])][:limit]


def _snippet(text: str, words: list[str]) -> str:
    # the match is found in the folded text and cut from the text itself: each folded letter knows its own letter
    # («ß» folds to «ss» — an offset of the folded text is not one of the text, 1.44.0)
    origin = [i for i, ch in enumerate(text) for _ in ch.casefold()]
    low = text.casefold()
    found = [x for x in (low.find(w) for w in words) if x >= 0]
    at = origin[min(found)] if found else 0
    start = max(0, at - SNIPPET // 3)
    cut = text[start:start + SNIPPET]
    out = esc(("…" if start else "") + cut + ("…" if start + SNIPPET < len(text) else ""))
    for w in sorted(set(words), key=len, reverse=True):
        out = re.sub(re.escape(esc(w)), lambda m: f"<mark>{m.group(0)}</mark>", out, flags=re.I)
    return out


def dirs(lang: str) -> list[Path]:
    """Where the chapters of ``lang`` may be: ``$TULPAR_DOCS``, the source tree, the package's documents."""
    out = []
    if os.environ.get("TULPAR_DOCS"):
        out.append(Path(os.environ["TULPAR_DOCS"]) / lang / "guide")
    out.append(Path(__file__).resolve().parents[3] / "docs" / lang / "guide")
    out.append(Path(f"/usr/share/doc/tulpar/{lang}/guide"))
    return [d for d in out if d.is_dir()]


def media_dir() -> Path | None:
    """The delivery's media: ``$OZEK_GUIDE_MEDIA`` or the package's, when it has its ``manifest.json``."""
    for d in ([Path(os.environ["OZEK_GUIDE_MEDIA"])] if os.environ.get("OZEK_GUIDE_MEDIA") else []) + [MEDIA]:
        if (d / "manifest.json").is_file():
            return d
    return None


def media_files() -> dict[str, Any]:
    d = media_dir()
    if d is None:
        return {}
    try:
        files = json.loads((d / "manifest.json").read_text("utf-8")).get("files") or {}
    except (OSError, ValueError):
        return {}
    return files if isinstance(files, dict) else {}


def _drawer(lang: str, files: dict[str, Any]):
    def draw(kind: str, name: str, alt: str) -> str:
        cap = f"<figcaption>{esc(alt)}</figcaption>" if alt else ""
        if kind == "img":
            return (f'<figure class="guide-diagram"><img src="/help/guide/img/{lang}/{name}" alt="{esc(alt)}">'
                    f"{cap}</figure>")
        if kind == "shot":
            if f"{lang}/{name}.png" in files:
                return (f'<figure class="guide-shot"><img src="/help/guide/media/{lang}/{name}.png" alt="{esc(alt)}"'
                        f' loading="lazy">{cap}</figure>')
            return (f'<figure class="guide-shot missing"><div class="guide-missing">'
                    f'{esc(i18n._("Снимок — в поставке"))}</div>{cap}</figure>')
        if f"{lang}/{name}.mp4" in files:
            track = (f'<track kind="subtitles" srclang="{lang}" src="/help/guide/media/{lang}/{name}.vtt" default>'
                     if f"{lang}/{name}.vtt" in files else "")
            return (f'<figure class="guide-tour"><video controls preload="none" '
                    f'src="/help/guide/media/{lang}/{name}.mp4">{track}</video>{cap}</figure>')
        return (f'<figure class="guide-tour missing"><div class="guide-missing">'
                f'{esc(i18n._("Видео — в поставке"))}</div>{cap}</figure>')
    return draw


def _header(text: str) -> tuple[dict[str, Any], str]:
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---\n", 4)
    if end < 0:
        return {}, text
    try:
        head = yaml.safe_load(text[4:end]) or {}
    except yaml.YAMLError:
        head = {}
    return (head if isinstance(head, dict) else {}), text[end + 5:]


def _map(value: Any) -> dict[str, str]:
    return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}


def _chapter(path: Path, order: int, slug: str, lang: str, files: dict[str, Any], fallback: bool) -> Chapter:
    head, body = _header(path.read_text("utf-8"))
    with i18n.use(lang):
        html, sections = render(body, media=_drawer(lang, files))
    title = str(head.get("title") or "")
    if not title:
        m = re.search(r"^#\s+(.+?)\s*$", body, re.M)
        title = m.group(1) if m else slug
    return Chapter(slug=slug, order=order, title=title, routes=_map(head.get("routes")),
                   actions=_map(head.get("actions")), html=html, sections=sections, fallback=fallback)


def _files(d: Path | None) -> dict[str, tuple[int, int, int, Path]]:
    """{name: (order, mtime, size, path)} of a directory's chapters."""
    out: dict[str, tuple[int, int, int, Path]] = {}
    if d is None:
        return out
    for p in d.iterdir():
        m = FILE_RE.fullmatch(p.name)
        if m and m.group(2) not in RESERVED and p.is_file():
            st = p.stat()
            out[p.name] = (int(m.group(1)), st.st_mtime_ns, st.st_size, p)
    return out


_CACHE: dict[str, tuple[tuple, Book]] = {}


def reset() -> None:
    """Forget the books read (the tests; a process reads them again when their files change anyway)."""
    _CACHE.clear()


def load(lang: str) -> Book:
    """The book of ``lang`` (an unknown language — Russian's), read again when a chapter or the media changed."""
    lang = lang if lang in i18n.LANGS else SOURCE
    src = next(iter(dirs(SOURCE)), None)
    own = next(iter(dirs(lang)), None) if lang != SOURCE else src
    base, mine = _files(src), _files(own)
    md = media_dir()
    stamp_of_media = (md / "manifest.json").stat().st_mtime_ns if md is not None else 0
    key = (str(src), str(own), tuple(sorted((n, v[:3]) for n, v in base.items())),
           tuple(sorted((n, v[:3]) for n, v in mine.items())), str(md), stamp_of_media)
    hit = _CACHE.get(lang)
    if hit is not None and hit[0] == key:
        return hit[1]
    files = media_files()
    chapters = []
    for name, (order, _mt, _sz, path) in sorted(base.items(), key=lambda kv: kv[1][0]):
        slug = FILE_RE.fullmatch(name).group(2)
        if name in mine:
            chapters.append(_chapter(mine[name][3], order, slug, lang, files, False))
        else:
            chapters.append(_chapter(path, order, slug, SOURCE, files, lang != SOURCE))
    b = Book(lang=lang, chapters=chapters)
    _CACHE[lang] = (key, b)
    return b
