# SPDX-License-Identifier: BUSL-1.1
"""The subset of Markdown the guide is written in (1.40.0), drawn by the console itself — no package of the node for
it, the chapters are read where the documents are shipped.

Blocks: headings ``#`` … ``####`` (``{#anchor}`` at the end makes a section: its id and an entry of search), paragraphs,
lists ``*``/``-``/``1.`` with one nested level, GFM tables, fenced code, notes (``>``), media marks on a line of their
own (``![alt](shot:name)``, ``tour:``, ``img:`` — drawn by the caller). Inline: ``**strong**``, ``*em*``, `` `code` ``,
links to the guide and the console (``/…``, ``#anchor``); any other target is its text only. Every word is escaped: the
only HTML is the renderer's."""
from __future__ import annotations

import html as _html
import re
from collections.abc import Callable
from typing import NamedTuple

# every line pattern holds to the end of the line: used with fullmatch (tests/unit/core/test_input_anchors.py)
HEAD_RE = re.compile(r"(#{1,4})\s+(.+?)(?:\s+\{#([a-z0-9][a-z0-9-]{0,63})\})?\s*")
LIST_RE = re.compile(r"(\s*)([*-]|\d{1,3}\.)\s+(.*)")
MEDIA_RE = re.compile(r"!\[([^\]]*)\]\(([a-z]+):([^)\s]*)\)")
SEP_RE = re.compile(r"\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*")
LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)\s]*)\)")
# a backslash nowhere: a browser reads «/\host» as «//host» — another site (1.44.0)
TARGET_RE = re.compile(r"^(/(?!/)[^\s\"'<>\\]*|#[a-z0-9][a-z0-9-]{0,63})$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}$")
KINDS = ("shot", "tour", "img")


class Section(NamedTuple):
    anchor: str
    title: str
    level: int
    text: str          # the section's words, for search


def esc(s: str) -> str:
    return _html.escape(s, quote=True)


def plain(s: str) -> str:
    """The words of a line without its marks."""
    s = LINK_RE.sub(r"\1", s)
    s = s.replace("**", "").replace("`", "")
    s = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"\1", s)
    return " ".join(s.split())


def _link(m: re.Match) -> str:
    text, target = m.group(1), _html.unescape(m.group(2))
    if TARGET_RE.fullmatch(target):
        return f'<a href="{esc(target)}">{text}</a>'
    return text


def _marks(escaped: str) -> str:
    t = LINK_RE.sub(_link, escaped)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    return re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", t)


def inline(s: str) -> str:
    """A line's words with their marks: code spans first (their text as it is), the rest escaped, then marked."""
    out = []
    for part in re.split(r"(`[^`]+`)", s):
        if len(part) >= 2 and part.startswith("`") and part.endswith("`"):
            out.append(f"<code>{esc(part[1:-1])}</code>")
        else:
            out.append(_marks(esc(part)))
    return "".join(out)


def _cells(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip() for c in line.split("|")]


def _starts_block(lines: list[str], i: int) -> bool:
    line = lines[i]
    return (line.startswith(("```", ">", "|")) or bool(HEAD_RE.fullmatch(line)) or bool(LIST_RE.fullmatch(line))
            or bool(MEDIA_RE.fullmatch(line.strip())))


def _list(lines: list[str], i: int) -> tuple[str, list[str], int]:
    first = LIST_RE.fullmatch(lines[i])
    ordered = first.group(2)[0].isdigit()
    base = len(lines[i]) - len(lines[i].lstrip(" "))   # the first item's indent: the list's own (1.40.0's review)
    items: list[list] = []                      # [text, children, children ordered]
    while i < len(lines) and lines[i].strip():
        line = lines[i]
        m = LIST_RE.fullmatch(line)
        indent = len(line) - len(line.lstrip(" ")) - base
        if m and indent < 2:
            if items and m.group(2)[0].isdigit() != ordered:
                break                           # another kind of list begins
            items.append([m.group(3).strip(), [], False])
        elif m and items:
            items[-1][1].append(m.group(3).strip())
            items[-1][2] = m.group(2)[0].isdigit()
        elif items and indent >= 2:
            if items[-1][1]:
                items[-1][1][-1] += " " + line.strip()
            else:
                items[-1][0] += " " + line.strip()
        else:
            break
        i += 1
    tag = "ol" if ordered else "ul"
    parts, words = [], []
    for text, children, child_ordered in items:
        words.append(plain(text))
        inner = ""
        if children:
            ctag = "ol" if child_ordered else "ul"
            inner = f"<{ctag}>" + "".join(f"<li>{inline(c)}</li>" for c in children) + f"</{ctag}>"
            words += [plain(c) for c in children]
        parts.append(f"<li>{inline(text)}{inner}</li>")
    return f"<{tag}>{''.join(parts)}</{tag}>", words, i


def render(text: str, *, media: Callable[[str, str, str], str]) -> tuple[str, list[Section]]:
    """The chapter's HTML and its sections (the headings with an anchor, level 2 and below)."""
    lines = text.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    sections: list[Section] = []
    cur: dict | None = None

    def said(*words: str) -> None:
        if cur is not None:
            cur["words"].extend(w for w in words if w)

    def close() -> None:
        if cur is not None:
            words = " ".join(" ".join(cur["words"]).split())
            sections.append(Section(cur["anchor"], cur["title"], cur["level"], words))

    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith("```"):
            j = i + 1
            while j < len(lines) and not lines[j].startswith("```"):
                j += 1
            code = "\n".join(lines[i + 1:j])
            out.append(f"<pre><code>{esc(code)}</code></pre>")
            said(code)
            i = j + 1
            continue
        m = HEAD_RE.fullmatch(line)
        if m:
            level, title, anchor = len(m.group(1)), m.group(2).strip(), m.group(3)
            if anchor and level >= 2:
                close()
                cur = {"anchor": anchor, "title": plain(title), "level": level, "words": []}
                out.append(f'<h{level} id="{anchor}">{inline(title)}</h{level}>')
            else:
                out.append(f"<h{level}>{inline(title)}</h{level}>")
                said(plain(title))
            i += 1
            continue
        m = MEDIA_RE.fullmatch(line.strip())
        if m:
            alt, kind, name = m.group(1), m.group(2), m.group(3)
            if kind in KINDS and NAME_RE.fullmatch(name) and ".." not in name:
                out.append(media(kind, name, alt))
            else:
                out.append(f"<p>{esc(alt)}</p>")
            said(alt)
            i += 1
            continue
        if line.startswith("|") and i + 1 < len(lines) and SEP_RE.fullmatch(lines[i + 1]):
            head = _cells(line)
            j, rows = i + 2, []
            while j < len(lines) and lines[j].startswith("|"):
                rows.append(_cells(lines[j]))
                j += 1
            out.append("<table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr></thead><tbody>"
                       + "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in rows)
                       + "</tbody></table>")
            said(*(plain(c) for c in head), *(plain(c) for r in rows for c in r))
            i = j
            continue
        if line.startswith(">"):
            j, parts = i, []
            while j < len(lines) and lines[j].startswith(">"):
                parts.append(lines[j][1:].strip())
                j += 1
            joined = " ".join(p for p in parts if p)
            out.append(f'<div class="note">{inline(joined)}</div>')
            said(plain(joined))
            i = j
            continue
        if LIST_RE.fullmatch(line):
            block, words, j = _list(lines, i)
            out.append(block)
            said(*words)
            i = max(j, i + 1)          # never the same line again, whatever a list makes of it
            continue
        j, parts = i, []
        while j < len(lines) and lines[j].strip() and (j == i or not _starts_block(lines, j)):
            parts.append(lines[j].strip())
            j += 1
        joined = " ".join(parts)
        out.append(f"<p>{inline(joined)}</p>")
        said(plain(joined))
        i = j
    close()
    return "\n".join(out), sections
