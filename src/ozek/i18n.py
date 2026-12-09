# SPDX-License-Identifier: BUSL-1.1
"""The languages of the console and of what it sends (docs/STAGE18.md §2): Russian — the source language — English and
Kazakh (Cyrillic).

A text's id (its msgid) is its Russian text. The catalogues ``locale/en.json`` and ``locale/kk.json`` give the
translations: ``{msgid: text}``, or ``{msgid: [form, …]}`` for a text with a plural. The language of the current
request or task is in a context variable (:func:`use`, :func:`activate`); a text without a translation is said in
Russian — never an error — and :func:`missing` names it.

* :func:`_` — a msgid's translation, then ``str.format`` with the values given;
* :func:`ngettext` — a text with a number: Russian has three forms, English two, Kazakh one after a number;
* :func:`t` — a text already made in Russian elsewhere (a message an operation returned, a line of the journal): its
  translation when it is a msgid or matches one with placeholders, the values put back — else the text itself;
* :func:`number` — a number written as the language writes it.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import math
import re
from collections.abc import Iterator
from functools import cache, lru_cache
from pathlib import Path
from string import Formatter
from typing import Any

LANGS = ("ru", "en", "kk")
SOURCE = "ru"
# each language by its own name and the units each writes: data, no msgids of the catalogues (tools/i18n)
__i18n_data__ = ("NAMES", "_UNITS")
NAMES = {"ru": "Русский", "en": "English", "kk": "Қазақша"}       # each in its own language
LOCALE = Path(__file__).parent / "locale"
CYRILLIC = re.compile(r"[А-Яа-яЁёӘәҒғҚқҢңӨөҰұҮүҺһІі]")

_lang: contextvars.ContextVar[str] = contextvars.ContextVar("ozek_lang", default=SOURCE)
_missing: dict[str, set[str]] = {}


def norm(lang: Any, default: str = SOURCE) -> str:
    """One of :data:`LANGS` for a language's name or tag («en-US» → en, «kk-KZ» and «kz» → kk); ``default`` else."""
    s = str(lang or "").strip().lower().replace("_", "-")
    if s in LANGS:
        return s
    head = s.split("-", 1)[0]
    if head in LANGS:
        return head
    return "kk" if head in ("kz", "kaz") else default


def current() -> str:
    return _lang.get()


def activate(lang: Any) -> contextvars.Token:
    """The language of what runs from here in this context (a request's middleware); ``deactivate`` with the token."""
    return _lang.set(norm(lang))


def deactivate(token: contextvars.Token) -> None:
    _lang.reset(token)


@contextlib.contextmanager
def use(lang: Any) -> Iterator[str]:
    """``with use("kk"):`` — the texts made within are in that language (a message for one person)."""
    token = activate(lang)
    try:
        yield _lang.get()
    finally:
        _lang.reset(token)


@cache
def catalogue(lang: str) -> dict[str, Any]:
    """The translations of ``lang`` (empty for the source language and for a catalogue that cannot be read); an empty
    translation is no translation."""
    if lang == SOURCE or lang not in LANGS:
        return {}
    try:
        data = json.loads((LOCALE / f"{lang}.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and v and (isinstance(v, str) or (
        isinstance(v, list) and v and all(isinstance(x, str) and x for x in v)))}


def reload() -> None:
    """The catalogues read again (the tests, and the extraction after it wrote them)."""
    catalogue.cache_clear()
    _patterns.cache_clear()
    _said.cache_clear()
    _say.cache_clear()
    _missing.clear()


def missing(lang: str | None = None) -> set[str]:
    """The msgids asked for in ``lang`` (all the languages: None) that had no translation since the start."""
    if lang is not None:
        return set(_missing.get(lang, ()))
    return set().union(*_missing.values()) if _missing else set()


def _format(text: str, values: dict[str, Any], fallback: str) -> str:
    if not values:
        return text
    try:
        return measures(text.format(**values))
    except (KeyError, IndexError, ValueError, AttributeError):
        try:                              # a translation with a broken placeholder: the source text, never an error
            return measures(fallback.format(**values))
        except (KeyError, IndexError, ValueError, AttributeError):
            return fallback


# a measured value's fraction — a number right before its unit or the per cent sign: the code makes its messages with
# a point (f"{x:.1f} ГиБ", English's mark), Russian and Kazakh write a comma («12,5 ГиБ», «0,25 с», «99,95%»)
_MEASURE = re.compile(r"(?<![\w.,])([+\-−]?\d+)\.(\d+)"
                      r"(?=\s?(?:%|(?:[КМГТП]и?Б|[КМГТ]?бит/с|мкс|мс|мин|сағ|ч|с|дн\.|күн)(?!\w)))")


def measures(text: str, lang: str | None = None) -> str:
    """``text`` with the fractions of its measured values in the decimal mark of ``lang`` (the current language): a
    comma in Russian and Kazakh, the point in English. A version (1.18.0), an address (10.0.0.5), a number without a
    unit stays as it is."""
    if "." not in text or (lang or _lang.get()) == "en":
        return text
    return _MEASURE.sub(r"\1,\2", text)


CTX = "\x04"         # a msgid with a context (``_ctx``): «context\x04msgid», as gettext's pgettext


def key(msgid: str, context: str | None = None) -> str:
    """The key of ``msgid`` in the catalogues: with its context, when the same Russian word says two things («Каталог»:
    a directory of accounts, a catalogue of backups)."""
    return f"{context}{CTX}{msgid}" if context else msgid


def _(msgid: str, **values: Any) -> str:
    """The translation of ``msgid`` into the current language, formatted with ``values`` (``_ctx``: its context)."""
    k = key(msgid, values.pop("_ctx", None))
    lang = _lang.get()
    if lang == SOURCE:
        return _format(msgid, values, msgid)
    tr = catalogue(lang).get(k)
    if tr is None:
        _missing.setdefault(lang, set()).add(k)
        return _format(msgid, values, msgid)
    if isinstance(tr, list):
        tr = tr[0]
    return _format(tr, values, msgid)


gettext = _


def N_(msgid: str) -> str:
    """A msgid marked for the catalogues and kept in Russian here: it is said later — ``t`` where it is shown, or ``_``
    in the language of its reader (a message for one person)."""
    return msgid


def plural_index(lang: str, n: int) -> int:
    """Which form of a text goes with the number ``n``: Russian — 0 (1, 21, 101…), 1 (2–4, 22–24…), 2 (the rest);
    English — 0 for one, 1 else; Kazakh — 0: the noun after a number stays in its singular form («5 түйін»)."""
    n = abs(int(n))
    if lang == "ru":
        if n % 10 == 1 and n % 100 != 11:
            return 0
        if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
            return 1
        return 2
    if lang == "en":
        return 0 if n == 1 else 1
    return 0


def nform(one: str, few: str, many: str, n: int) -> str:
    """The form of a text with the number ``n`` in the current language, not yet formatted: the Russian forms for 1,
    2–4 and 5 given here, the translations of the other languages under the msgid ``one`` (a list of their forms)."""
    lang = _lang.get()
    source = (one, few, many)[plural_index(SOURCE, n)]
    if lang == SOURCE:
        return source
    tr = catalogue(lang).get(one)
    if tr is None:
        _missing.setdefault(lang, set()).add(one)
        return source
    forms = tr if isinstance(tr, list) else [tr]
    return forms[min(plural_index(lang, n), len(forms) - 1)]


def ngettext(one: str, few: str, many: str, n: int, **values: Any) -> str:
    """A text with the number ``n`` (``{n}`` in it) in the current language (:func:`nform`), formatted."""
    values.setdefault("n", n)
    return _format(nform(one, few, many, n), values, (one, few, many)[plural_index(SOURCE, n)])


def _fields(text: str) -> list[tuple[str, str | None]] | None:
    """``text`` as (literal, placeholder key or None): ``{}`` and ``{0}`` — positional (p0, p1…), ``{node}`` — named
    (n_node); the format spec and conversion dropped. None: a text that is not a format string, or a placeholder with an
    attribute or an index."""
    try:
        items = list(Formatter().parse(text))
    except ValueError:
        return None
    out: list[tuple[str, str | None]] = []
    auto = 0
    for literal, field, _spec, _conv in items:
        if field is None:
            out.append((literal, None))
            continue
        if field == "":
            key, auto = f"p{auto}", auto + 1
        elif field.isdigit():
            key = f"p{int(field)}"
        elif field.isidentifier():
            key = f"n_{field}"
        else:
            return None
        out.append((literal, key))
    return out


def _compile(msgid: str) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """A msgid with placeholders as its literal parts and its placeholders' keys: ``parts[0] key0 parts[1] key1 …
    parts[-1]``. None: no placeholder, a placeholder this cannot match, or no Russian letter in the literal text (a
    pattern of glue alone — «{}: {}» — would match any text)."""
    fields = _fields(msgid)
    if not fields:
        return None
    parts, keys, pending = [], [], ""
    for literal, key in fields:
        pending += literal
        if key is not None:
            parts.append(pending)
            keys.append(key)
            pending = ""
    parts.append(pending)
    if not keys or not CYRILLIC.search("".join(parts)):
        return None
    return tuple(parts), tuple(keys)


def _match(parts: tuple[str, ...], keys: tuple[str, ...], text: str) -> dict[str, str] | None:
    """The placeholders' values when ``text`` is the msgid with some values put in (the leftmost place of each literal
    part — which finds a way whenever there is one; a value may be empty: a piece the code leaves out, «{where}» of
    «{where}Ceph на 1 узле»); None else. Linear in the text: no backtracking whatever the text."""
    first, last = parts[0], parts[-1]
    if not text.startswith(first) or not text.endswith(last):
        return None
    pos, end = len(first), len(text) - len(last)
    got: dict[str, str] = {}
    for i, key in enumerate(keys):
        sep = parts[i + 1] if i + 1 < len(keys) else ""
        if i + 1 < len(keys):
            j = text.find(sep, pos, end) if sep else pos
            if j < 0:
                return None
        else:
            j = end
        if j < pos:
            return None
        value = text[pos:j]
        if got.setdefault(key, value) != value:       # the same placeholder twice: the same text
            return None
        pos = j + len(sep)
    return got


@cache
def _patterns(lang: str) -> tuple[dict[str, list[tuple]], dict[str, list[tuple]], list[tuple]]:
    """The msgids with placeholders of ``lang``'s catalogue as patterns, a text tried against its own few: indexed by
    the first three characters of the literal text they begin with; those beginning with a placeholder by the last
    three of the text they end with; those with neither apart. The most specific first (the longest literal text). A
    translation with a placeholder its msgid has not: no pattern."""
    found = []
    for msgid, tr in catalogue(lang).items():
        if "{" not in msgid or isinstance(tr, list):
            continue
        c = _compile(msgid.strip())                # a text is matched without the spaces around it (:func:`_said`)
        out = _fields(tr.strip()) if c is not None else None
        if c is None or out is None or any(k is not None and k not in c[1] for _lit, k in out):
            continue
        parts, keys = c
        own = WORD.findall("".join(parts))
        # how many Russian words of its own, and whether one is more than a preposition («на», «из», «и»)
        words = (len(own), any(len(w) > 3 for w in own))
        found.append((parts, keys, tuple(out), sum(map(len, parts)), words))
    found.sort(key=lambda x: -x[3])
    heads: dict[str, list[tuple]] = {}
    tails: dict[str, list[tuple]] = {}
    loose: list[tuple] = []
    for parts, keys, out, n, words in found:
        entry = (-n, parts, keys, out, words)
        if len(parts[0]) >= 3:
            heads.setdefault(parts[0][:3], []).append(entry)
        elif len(parts[-1]) >= 3:
            tails.setdefault(parts[-1][-3:], []).append(entry)
        else:
            loose.append(entry)
    return heads, tails, loose


MAX_T = 4000           # a longer text is not a message of ours: as it is
DEPTH_T = 3            # a message within a message within a message
CHAIN_T = 8            # the joints «: » of a chain tried, the first ones (a chain of errors is a few layers deep)
# the placeholders that hold a message of ours (said in their turn); any other — a name, a number, a positional {} —
# stays as it was: a VM's or a person's own text is never translated, even when it happens to be a word of the console.
# The second line: the names the code gives to a piece of its own Russian put into a sentence («{noun} узла»,
# «после {gen}»); tools/i18n/fragments.py finds a piece under any other name. A module's constant ({HINT}) is ours too.
MESSAGE_KEYS = frozenset(f"n_{k}" for k in (
    "msg", "message", "reason", "error", "err", "exc", "e", "detail", "details", "why", "text", "result", "problem",
    "cause", "hint", "what", "status", "state", "label", "step", "action", "outcome", "note",
    "noun", "gen", "prep", "verb", "how", "when", "where", "kind", "via", "tail", "head", "extra", "which", "gone",
    "more", "failed", "todo", "have", "saved", "shown", "whom", "nobody", "many", "groups", "roles", "reasons",
    "errors", "problems", "blockers", "warnings", "severity"))
# the placeholders that may hold a person's own Russian (a site's title, a name): a pattern that puts Russian into
# any other is not the text's msgid — «состояние {value}» does not say «состояние юнитов systemd»
NAME_KEYS = frozenset(f"n_{k}" for k in (
    "site", "title", "name", "user", "folder", "group", "display", "who", "person", "owner", "author", "path",
    "description", "comment", "site_title", "full_name"))
WORD = re.compile(r"[А-Яа-яЁёӘәҒғҚқҢңӨөҰұҮүҺһІі]+")


def _kind(k: str) -> str:
    """``n_why2`` → ``n_why``: the second value of a kind in a sentence is of the same kind."""
    return k.rstrip("0123456789") or k


def said_key(k: str) -> bool:
    """A placeholder that holds a message of ours: one of :data:`MESSAGE_KEYS` or a module's constant (``{HINT}``)."""
    b = _kind(k)
    return b in MESSAGE_KEYS or (b.startswith("n_") and b[2:].isupper())


# a message the code composed — «Группа не сохранена: изменение seed …»: no name (a weak pattern «Группа {name}» would
# swallow the whole of it and leave it in Russian)
_COMPOSED = re.compile(r"[:;] [А-Яа-яЁё]|[А-Яа-яЁё]: ")


def _fits(got: dict[str, str], words: int) -> bool:
    """A match of a pattern whose placeholders took Russian only where Russian belongs: a message (said in its turn),
    a name — or the pattern is specific enough to be the text's own (two Russian words or more of its own)."""
    if words >= 2:
        return True
    return all(said_key(k) or (_kind(k) in NAME_KEYS and not _COMPOSED.search(v)) or not CYRILLIC.search(v)
               or _amount("en", v.strip()) is not None          # «19 ГиБ из 48 ГиБ»: an amount is said too
               for k, v in got.items())


class AsIs(str):
    """A person's own text — a name, a description, what they typed — shown as it is in every language, even when it
    happens to be a word of the console (``|data`` in the templates)."""


def data(value: Any) -> Any:
    """``value`` marked as a person's own text (a string; anything else as it is)."""
    return AsIs(value) if isinstance(value, str) and not hasattr(value, "__html__") else value


_LOG_HEAD = re.compile(r"\s*(?:\d{2}:\d{2}:\d{2}\s+)?(?:[-•*]\s+)?")


def lines(text: str) -> str:
    """A job's log — lines the code wrote in Russian, each after its time («00:02:48 инвентарь: …») — said line by
    line in the current language (the sweep of 1.18.0: a log was one text to :func:`t`, never a msgid); a line we have
    no words for stays as it is, and so does a line longer than a message of ours (:data:`MAX_T`). Linear in the log:
    the head (time, bullet) by a pattern that cannot backtrack, the spaces after by ``rstrip`` (the review of 1.18.0:
    a lazy pattern with spaces at its end took 9 s on a line with 40000 spaces in it, the console waiting)."""
    if not isinstance(text, str) or _lang.get() == SOURCE or not CYRILLIC.search(text):
        return text
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        end = line[len(body):]
        if len(body) <= MAX_T:
            head = _LOG_HEAD.match(body).group(0)
            core = body[len(head):].rstrip()
            if CYRILLIC.search(core):
                body = head + str(t(core)) + body[len(head) + len(core):]
        out.append(body + end)
    return "".join(out)


def t(text: Any, _depth: int = 0) -> Any:
    """A text made in Russian elsewhere, in the current language: its translation when it is a msgid, or matches a
    msgid with placeholders — the values put back as they were, those of :func:`said_key` translated in their turn
    (a message made of messages); else the text itself. Not a string, markup or a person's own text: as it is."""
    if not isinstance(text, str) or hasattr(text, "__html__") or isinstance(text, AsIs):
        return text
    lang = _lang.get()
    if lang == SOURCE or not CYRILLIC.search(text):
        return _public(measures(text, lang))
    return _public(measures(_said(lang, str(text), _depth), lang))


def _public(text: str) -> str:
    """No word of the base system reaches a person (tulpar.evi.public_text): «pveproxy» → «web», «/etc/pve» →
    «/etc/evi»…; a text without them as it is."""
    if "pve" not in text and "PVE" not in text and "roxmox" not in text:
        return text
    from tulpar import evi
    return evi.public_text(text)


@lru_cache(maxsize=65536)
def _said(lang: str, text: str, depth: int) -> str:
    return _say(lang, text, depth)[0]


# how well a text was said: all of it; all but a value shown as it is (a name of a person's own — «Папка
# «Архив» создана»); all but a message within it we have no words for («Не сохранено: <a library's Russian>»);
# not at all
ALL_SAID, NAMES_LEFT, PART_LEFT, UNSAID = 0, 1, 2, 3


@lru_cache(maxsize=65536)
def _say(lang: str, text: str, depth: int) -> tuple[str, int]:
    """``text`` in ``lang`` and how well (:data:`ALL_SAID` … :data:`UNSAID`). A msgid; else the first way of these
    that says all of it, or the best of them: the texts the code joined with «; »; the msgids with placeholders; a
    message after a message («Не сохранено: изменение seed не прошло проверку: …»); a sentence the code began with a
    capital letter («Кластер «c1»: …» of «кластер «{name}»: …»); a path of titles («Уведомления → Адрес веб-хука»);
    a msgid the code ended with a period of its own («Задание сохранено.»)."""
    cat = catalogue(lang)
    stripped = text.strip()
    tr = cat.get(text)                             # a piece with its own spaces («Создать »)
    if tr is not None:
        return (tr[0] if isinstance(tr, list) else tr), ALL_SAID
    tr = cat.get(stripped)
    if tr is None and stripped[:1].isupper() and stripped[1:2].islower():   # «Балансировка (DRS)» made of the
        tr = cat.get(stripped[0].lower() + stripped[1:])                     # msgid «балансировка (DRS)»: a word
        tr = tr[0] if isinstance(tr, list) else tr                          # put first in a sentence
        tr = tr[:1].upper() + tr[1:] if tr else None
    if tr is not None:
        tr = tr[0] if isinstance(tr, list) else tr
        return (tr if stripped == text else text.replace(stripped, tr, 1)), ALL_SAID
    if not CYRILLIC.search(stripped):
        return text, ALL_SAID
    amount = _amount(lang, stripped)       # «176 ГиБ», «0,5 мс»: a number with a unit of ours, no msgid needed
    if amount is not None:
        return (amount if stripped == text else text.replace(stripped, amount, 1)), ALL_SAID
    if len(stripped) > MAX_T or depth >= DEPTH_T:
        return text, UNSAID
    best: tuple[str, int] | None = None
    for way in (_joined, _matched, _chained, _capital, _path, _period, _listed, _unperiod):
        got = way(lang, stripped, depth)
        if got is not None and (best is None or got[1] < best[1]):
            best = got
            if got[1] == ALL_SAID:
                break
    if best is None:
        return text, UNSAID
    said, how = best
    return (said if stripped == text else text.replace(stripped, said, 1)), how


def _pieces(lang: str, text: str, sep: str, depth: int) -> tuple[str, int] | None:
    """``text`` made of pieces joined by ``sep``, each said in its turn — or None: no ``sep`` in it, or a piece of
    Russian without a translation (then the text stays as it is: half a sentence in two languages helps no one)."""
    if sep not in text:
        return None
    said = [_say(lang, p, depth + 1) for p in text.split(sep)]
    if any(how == UNSAID for _s, how in said):
        return None
    return sep.join(s for s, _how in said), max(how for _s, how in said)


def _joined(lang: str, text: str, depth: int) -> tuple[str, int] | None:
    """«ошибка 1; ошибка 2» — texts the code joined (before the patterns: one of them would swallow the others)."""
    return _pieces(lang, text, "; ", depth)


def _listed(lang: str, text: str, depth: int) -> tuple[str, int] | None:
    """«почта, Telegram» — a list of titles the code joined with commas. The last way: a sentence with commas of its
    own is a msgid or a pattern, and a piece of it alone is Russian without a translation (then nothing is said)."""
    return _pieces(lang, text, ", ", depth)


def _path(lang: str, text: str, depth: int) -> tuple[str, int] | None:
    """«Уведомления → Адрес веб-хука» — a path of titles."""
    return _pieces(lang, text, " → ", depth)


def _matched(lang: str, text: str, depth: int) -> tuple[str, int] | None:
    """The msgids with placeholders ``text`` matches, the most specific first: the first that says all of it; else
    the first that leaves only values shown as they are in Russian (a name); else the first that leaves a message
    within it unsaid («Ошибка: <a library's Russian>»)."""
    heads, tails, loose = _patterns(lang)
    names = partly = None
    for _n, parts, keys, out, (words, worded) in sorted(heads.get(text[:3], []) + tails.get(text[-3:], []) + loose,
                                                         key=lambda e: e[0]):
        got = _match(parts, keys, text)
        if got is None or not _fits(got, words):
            continue
        how, said = ALL_SAID, []
        for lit, k in out:
            said.append(lit)
            if k is None:
                continue
            value = got[k]
            if not CYRILLIC.search(value):
                said.append(value)
            elif said_key(k):
                s, q = _say(lang, value, depth + 1)
                how = max(how, PART_LEFT if q == UNSAID else q)
                said.append(s)
            elif _kind(k) not in NAME_KEYS and _AMOUNT.fullmatch(value.strip()):
                s, q = _say(lang, value, depth + 1)  # «100 ГиБ», «25 мин»: a number with a unit of ours
                how = max(how, NAMES_LEFT if q == UNSAID else q)
                said.append(s)
            elif _kind(k) == "n_title" and (got_title := _say(lang, value, depth + 1))[1] <= NAMES_LEFT:
                how = max(how, got_title[1])         # a title of ours — a job's, a component's: said; a person's
                said.append(got_title[0])           # own title is no msgid and stays as it is (the branch below)
            else:                                   # Russian taken as a name: as it is
                how = max(how, NAMES_LEFT)
                said.append(value)
        if how == ALL_SAID:
            return "".join(said), ALL_SAID
        if how == NAMES_LEFT and names is None:
            names = "".join(said)
        elif how == PART_LEFT and partly is None and worded:
            # a part said is worth it when it says a word («Ошибка: <a library's Russian>»); a preposition alone
            # («{what} на {name}») would leave «заполнен on 91 %» — the review of 1.18.0: Russian whole is better
            partly = "".join(said)
    if names is not None:
        return names, NAMES_LEFT
    return (partly, PART_LEFT) if partly is not None else None


def _chained(lang: str, text: str, depth: int) -> tuple[str, int] | None:
    """«Не сохранено: изменение seed не прошло проверку: drs.rules «web-apart»: противоречит …» — a message the code
    put after a message: the first head said whose rest is said in its turn (the rest at the same depth: it is
    shorter, and a chain of errors is as long as the layers that added to it)."""
    best = None
    cat = catalogue(lang)
    i = text.find(": ")
    tried = 0
    while i != -1 and tried < CHAIN_T:      # the review of 1.18.0: «я: » 1300 times took 4 s, every joint tried
        tried += 1
        pre = cat.get(text[:i + 2])         # the head as the code wrote it, colon and all: «Группа не сохранена: »
        if pre is not None:
            head, joint = ((pre[0] if isinstance(pre, list) else pre), ALL_SAID), ""
        else:
            head, joint = _say(lang, text[:i], depth + 1), ": "
        if head[1] != UNSAID:
            rest = _say(lang, text[i + 2:], depth)
            if rest[1] != UNSAID:
                got = head[0] + joint + rest[0], max(head[1], rest[1])
                if got[1] == ALL_SAID:
                    return got
                if best is None or got[1] < best[1]:
                    best = got
        i = text.find(": ", i + 2)
    return best


def _capital(lang: str, text: str, depth: int) -> tuple[str, int] | None:
    """«Кластер «c1»: применено изменений — 8» — a msgid with placeholders put first in a sentence."""
    if not (text[:1].isupper() and text[1:2].islower()):
        return None
    got = _matched(lang, text[0].lower() + text[1:], depth)
    return (got[0][:1].upper() + got[0][1:], got[1]) if got is not None else None


def _period(lang: str, text: str, depth: int) -> tuple[str, int] | None:
    """«Задание сохранено.» — the msgid «Задание сохранено» with a period the code put after it."""
    if len(text) < 2 or not text.endswith(".") or text.endswith(".."):
        return None
    said, how = _say(lang, text[:-1], depth)
    if how == UNSAID:
        return None
    return (said if said[-1:] in ".!?…" else said + "."), how


def _unperiod(lang: str, text: str, depth: int) -> tuple[str, int] | None:
    """«Кластер c2 без кворума: в сети 1 из 3 узлов» — a message the code put into a sentence of its own without its
    period (1.44.0: «Навык … не помог: <сигнал>; не помогло — …»): said as the message with the period, without it. Only
    the msgid or a pattern of the whole — no other way, so no loop with :func:`_period`."""
    if not text or text[-1] in ".!?…:;,":
        return None
    whole = text + "."
    tr = catalogue(lang).get(whole)
    if tr is not None:
        tr = tr[0] if isinstance(tr, list) else tr
        return (tr[:-1] if tr.endswith(".") else tr), ALL_SAID
    got = _matched(lang, whole, depth)
    if got is None or got[1] == UNSAID:
        return None
    said, how = got
    return (said[:-1] if said.endswith(".") else said), how


# a value that is a number with a unit of ours («100 ГиБ», «0,4 мс», «25 мин»): said even under a key of a value
_AMOUNT = re.compile(r"[-+]?\d[\d\s.,]*\s?(?:[КМГТП]?иБ|[КМГТП]?Б|[КМГТ]?бит/с|мкс|мс|с|мин|ч|дн\.|ядер)")

# units as each language writes them (Russian is the key); Kazakh writes most as Russian does
_UNITS = {
    "Б": ("B", "Б"), "КБ": ("KB", "КБ"), "МБ": ("MB", "МБ"), "ГБ": ("GB", "ГБ"), "ТБ": ("TB", "ТБ"), "ПБ": ("PB", "ПБ"),
    "КиБ": ("KiB", "КиБ"), "МиБ": ("MiB", "МиБ"), "ГиБ": ("GiB", "ГиБ"), "ТиБ": ("TiB", "ТиБ"), "ПиБ": ("PiB", "ПиБ"),
    "бит/с": ("bit/s", "бит/с"), "Кбит/с": ("kbit/s", "Кбит/с"), "Мбит/с": ("Mbit/s", "Мбит/с"),
    "Гбит/с": ("Gbit/s", "Гбит/с"), "Тбит/с": ("Tbit/s", "Тбит/с"), "/с": ("/s", "/с"), "K/с": ("K/s", "K/с"),
    "M/с": ("M/s", "M/с"), "к": ("k", "мың"), "мкс": ("µs", "мкс"), "мс": ("ms", "мс"), "с": ("s", "с"),
    "мин": ("min", "мин"), "ч": ("h", "сағ"), "дн.": ("d", "күн"), "д": ("d", "к"), "ядер": ("cores", "ядро"),
    "тыс.": ("K", "мың"), "млн": ("M", "млн"), "млрд": ("B", "млрд"),
}


_AMOUNT_WHOLE = re.compile(r"([-+−]?\d[\d\u00a0\u202f ]*(?:[.,]\d+)?)(\s?)(\S+)")


def _amount(lang: str, text: str) -> str | None:
    """A number and a unit of :data:`_UNITS` alone (the review of 1.18.0: the pools' quotas showed «176 ГиБ» to
    English readers): the unit as ``lang`` writes it, and in English the decimal point; None — not such a text."""
    m = _AMOUNT_WHOLE.fullmatch(text)
    if m is None or m.group(3) not in _UNITS:
        return None
    num, gap, ru = m.groups()
    if lang == "en":
        num = num.replace(",", ".").replace("\u00a0", ",").replace("\u202f", ",")
    return num + gap + _UNITS[ru][0 if lang == "en" else 1]


def unit(ru: str) -> str:
    """A unit (given in Russian: «ГиБ», «мс», «бит/с») as the current language writes it."""
    lang = _lang.get()
    if lang == SOURCE or ru not in _UNITS:
        return ru
    return _UNITS[ru][0 if lang == "en" else 1]


def number(x: Any, digits: int | None = None) -> str:
    """``x`` as the current language writes a number: «1 234,5» in Russian and Kazakh, «1,234.5» in English."""
    try:
        v = float(x)
    except (TypeError, ValueError, OverflowError):
        return str(x)
    if not math.isfinite(v):
        return str(x)
    s = f"{v:,.{digits}f}" if digits is not None else (f"{int(v):,}" if v == int(v) else f"{v:,}")
    if _lang.get() == "en":
        return s
    return s.replace(",", "\u00a0").replace(".", ",")          # a no-break space between thousands


def from_accept(header: str | None, default: str = SOURCE) -> str:
    """The language a browser asks for (``Accept-Language``), the first of ours by its weight; ``default`` else."""
    best, best_score = None, 0.0
    for i, part in enumerate(str(header or "").split(",")[:32]):
        tag, _sep, params = part.strip().partition(";")
        q = 1.0
        for p in params.split(";"):
            k, _e, v = p.strip().partition("=")
            if k == "q":
                try:
                    q = max(0.0, min(float(v), 1.0))
                except ValueError:
                    q = 0.0
        lang = norm(tag, default="")
        score = q - i * 1e-6                            # equal weights: the first one listed
        if lang and q > 0 and score > best_score:
            best, best_score = lang, score
    return best or default
