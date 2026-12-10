# SPDX-License-Identifier: BUSL-1.1
"""Lists of the integration API (spec §6.4): ``filter``, ``fields``, ``sort``, keyset pages, ``ETag``.

* ``filter`` — terms joined by «,», each ``field op value``; ``op``: ``==`` ``!=`` ``<`` ``<=`` ``>`` ``>=``, ``~``
  (contains, case-insensitive) and ``^=`` (begins with, case-insensitive); a value is bare (no «,») or "quoted" (``\\"``
  and ``\\\\`` inside); on a list field ``==`` means «contains»; numbers compare as numbers; a missing value never
  matches ``<`` ``>`` ``~`` ``^=``. At most 16 terms and 1024 characters; no regular expressions from a caller.
* ``sort`` — up to 4 fields, ``-`` for descending; ties by ``id``; missing values last either way; text without case.
* ``limit`` — 1…1000, 100 by default; ``cursor`` — the ``next`` of the previous page: the sort values and the id of its
  last object, so a walk neither repeats nor skips what stayed when objects come and go between pages.
* ``fields`` — what to give besides ``id``.
* ``ETag`` of the answer; ``If-None-Match`` with it → 304 without a body."""
from __future__ import annotations

import base64
import binascii
import bisect
import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from operator import itemgetter
from typing import Any

from aiohttp import web

from .problems import Problem

TYPES = ("str", "int", "float", "bool", "list")
OPS = ("==", "!=", "<=", ">=", "^=", "<", ">", "~")      # longest first
MAX_TERMS, MAX_FILTER, MAX_SORT, MAX_LIMIT, DEFAULT_LIMIT = 16, 1024, 4, 1000, 100
ORDERS_KEPT = 16       # the orderings of one snapshot kept (by filter and sort)
NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")


@dataclass(frozen=True)
class Field:
    name: str
    type: str
    sortable: bool = True


@dataclass(frozen=True)
class Spec:
    fields: dict[str, Field]
    default_sort: tuple[str, ...] = ("id",)


@dataclass(frozen=True)
class Term:
    field: Field
    op: str
    value: Any


@dataclass(frozen=True)
class Query:
    terms: tuple[Term, ...]
    fields: tuple[str, ...] | None
    sort: tuple[tuple[Field, bool], ...]       # (field, descending)
    limit: int
    after: tuple[list, str] | None              # (sort values, id) of the last object of the previous page
    qhash: str


def _bad(code: str, detail: str) -> Problem:
    return Problem(400, code, detail)


def _split_terms(text: str) -> list[str]:
    terms, cur, quoted, escaped = [], [], False, False
    for ch in text:
        if quoted:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
            cur.append(ch)
        elif ch == ",":
            terms.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    terms.append("".join(cur))
    return terms


def _typed(f: Field, raw: str, term: str) -> Any:
    if f.type in ("int", "float"):
        try:
            return int(raw) if f.type == "int" and raw.lstrip("-").isdigit() else float(raw)
        except ValueError:
            raise _bad("bad-filter", f"фильтр «{term}»: {f.name} — число") from None
    if f.type == "bool":
        if raw.lower() not in ("true", "false"):
            raise _bad("bad-filter", f"фильтр «{term}»: {f.name} — true или false")
        return raw.lower() == "true"
    return raw


def _term(spec: Spec, text: str) -> Term:
    term = text.strip()
    i = 0
    while i < len(term) and term[i] in NAME_CHARS:
        i += 1
    name, rest = term[:i], term[i:]
    op = next((o for o in OPS if rest.startswith(o)), None)
    if not name or op is None:
        raise _bad("bad-filter", f"фильтр «{term}»: поле, знак (== != < <= > >= ~ ^=) и значение")
    f = spec.fields.get(name)
    if f is None:
        raise _bad("bad-filter", f"фильтр «{term}»: поля {name} нет")
    raw = rest[len(op):]
    if raw.startswith('"'):
        if len(raw) < 2 or not raw.endswith('"') or raw.endswith('\\"') and not raw.endswith('\\\\"'):
            raise _bad("bad-filter", f"фильтр «{term}»: кавычка не закрыта")
        raw = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if f.type == "list" and op not in ("==", "!=", "~"):
        raise _bad("bad-filter", f"фильтр «{term}»: для списка — ==, != и ~")
    return Term(f, op, _typed(f, raw, term))


def _hash(params: Mapping[str, str]) -> str:
    raw = f"{params.get('filter') or ''}|{params.get('sort') or ''}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def parse(spec: Spec, params: Mapping[str, str]) -> Query:
    """The list's parameters of a request, or a 400 problem naming what is wrong."""
    flt = str(params.get("filter") or "")
    if len(flt) > MAX_FILTER:
        raise _bad("bad-filter", f"фильтр длиннее {MAX_FILTER} символов")
    texts = [t for t in _split_terms(flt) if t.strip()] if flt.strip() else []
    if len(texts) > MAX_TERMS:
        raise _bad("bad-filter", f"в фильтре не больше {MAX_TERMS} условий")
    terms = tuple(_term(spec, t) for t in texts)

    fields = None
    if params.get("fields"):
        names = [x.strip() for x in str(params["fields"]).split(",") if x.strip()]
        unknown = [n for n in names if n not in spec.fields]
        if unknown:
            raise _bad("bad-field", f"полей {', '.join(unknown[:5])} нет")
        fields = tuple(dict.fromkeys(["id", *names]))

    sort = []
    names = [x.strip() for x in str(params.get("sort") or "").split(",") if x.strip()] or list(spec.default_sort)
    if len(names) > MAX_SORT:
        raise _bad("bad-sort", f"сортировка — не больше {MAX_SORT} полей")
    for n in names:
        desc = n.startswith("-")
        f = spec.fields.get(n.lstrip("-+"))
        if f is None or not f.sortable:
            raise _bad("bad-sort", f"по полю {n.lstrip('-+')} не сортируется")
        sort.append((f, desc))

    raw_limit = str(params.get("limit") or DEFAULT_LIMIT)
    if not raw_limit.isdigit() or not 1 <= int(raw_limit) <= MAX_LIMIT:
        raise _bad("bad-limit", f"limit — от 1 до {MAX_LIMIT}")

    qhash = _hash(params)
    after = None
    if params.get("cursor"):
        after = _cursor(str(params["cursor"]), qhash, len(sort))
    return Query(terms, fields, tuple(sort), int(raw_limit), after, qhash)


def _cursor(text: str, qhash: str, nsort: int) -> tuple[list, str]:
    bad = _bad("bad-cursor", "курсор не от этой выборки: повторите её с начала с теми же filter и sort")
    try:
        got = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    except (ValueError, binascii.Error):
        raise bad from None
    if not isinstance(got, dict) or got.get("q") != qhash or not isinstance(got.get("after"), list) \
            or len(got["after"]) != nsort or not isinstance(got.get("id"), str):
        raise bad
    return got["after"], got["id"]


def _norm(f: Field, v: Any) -> Any:
    if v is None:
        return None
    if f.type == "str":
        return str(v).casefold()
    if f.type in ("int", "float"):
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    if f.type == "bool":
        return v if isinstance(v, bool) else None
    return v


def _match(t: Term, item: dict) -> bool:
    v = item.get(t.field.name)
    if t.field.type == "list":
        values = [str(x) for x in v] if isinstance(v, (list, tuple)) else []
        if t.op == "==":
            return str(t.value) in values
        if t.op == "!=":
            return str(t.value) not in values
        return any(str(t.value).casefold() in x.casefold() for x in values)
    if t.field.type in ("int", "float") and (not isinstance(v, (int, float)) or isinstance(v, bool)) or \
            t.field.type == "bool" and not isinstance(v, bool):
        v = None                                  # not a value of the field's type: missing, as the sort has it
    if v is None:
        return t.op == "!="
    if t.field.type == "str":
        a, b = str(v), str(t.value)
        if t.op == "~":
            return b.casefold() in a.casefold()
        if t.op == "^=":
            return a.casefold().startswith(b.casefold())
    else:
        a, b = v, t.value
        if t.op in ("~", "^="):
            return False
    return {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[t.op]


class _Desc:
    """A value ordered backwards: a descending text field inside one ascending key."""
    __slots__ = ("v",)

    def __init__(self, v: Any) -> None:
        self.v = v

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Desc) and self.v == other.v

    def __lt__(self, other: _Desc) -> bool:
        return other.v < self.v

    __hash__ = None  # type: ignore[assignment]


def _part(f: Field, desc: bool, v: Any) -> tuple:
    """One sort field of the key: present values first in their order, missing ones last either way."""
    n = _norm(f, v)
    if n is None:
        return (1,)
    if not desc:
        return (0, n)
    return (0, _Desc(n)) if isinstance(n, str) else (0, -float(n))       # numbers and booleans


def _order(q: Query) -> Callable[[dict], tuple]:
    """The key of an object in the list's order: the sort fields, then the id (ties)."""
    def key(item: dict) -> tuple:
        return (*(_part(f, desc, item.get(f.name)) for f, desc in q.sort), str(item.get("id")))
    return key


def _cursor_key(q: Query) -> tuple:
    """The key of the cursor's object: a page starts after it, whether it is still in the list or not."""
    values, last_id = q.after
    return (*(_part(f, desc, v) for (f, desc), v in zip(q.sort, values, strict=True)), str(last_id))


def _key(q: Query, item: dict) -> str:
    vals = [item.get(f.name) for f, _d in q.sort]
    vals = [v if isinstance(v, (str, int, float, bool)) or v is None else str(v) for v in vals]
    doc = {"after": vals, "id": str(item.get("id")), "q": q.qhash}
    return base64.urlsafe_b64encode(json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode()) \
        .decode().rstrip("=")


def run(q: Query, items: Iterable[dict], *, orders: dict | None = None) -> dict:
    """One page of ``items`` (the visible objects of a list) → ``{"items", "count", "next"}``. ``orders``: where a list
    that does not change (a snapshot of the inventory) keeps its orderings by filter and sort — a walk by pages orders
    it once, each page is a search by the cursor."""
    got = orders.get(q.qhash) if orders is not None else None
    if got is None:
        key = _order(q)
        pairs = sorted(((key(x), x) for x in items if all(_match(t, x) for t in q.terms)), key=itemgetter(0))
        got = ([k for k, _x in pairs], [x for _k, x in pairs])
        if orders is not None:
            if len(orders) >= ORDERS_KEPT:
                orders.pop(next(iter(orders)))                      # the oldest
            orders[q.qhash] = got
    keys, ordered = got
    start = bisect.bisect_right(keys, _cursor_key(q)) if q.after is not None else 0
    page = ordered[start:start + q.limit]
    nxt = _key(q, page[-1]) if len(ordered) - start > q.limit and page else None
    if q.fields is not None:
        page = [{k: x.get(k) for k in q.fields} for x in page]
    return {"items": page, "count": len(ordered), "next": nxt}


def matching(q: Query, items: Iterable[dict]) -> list[dict]:
    """Every item the query's filter keeps, in its order — no page (a bulk operation takes them all)."""
    key = _order(q)
    return [x for _k, x in sorted(((key(x), x) for x in items if all(_match(t, x) for t in q.terms)),
                                  key=itemgetter(0))]


def etag(body: bytes) -> str:
    return f'W/"{hashlib.sha256(body).hexdigest()[:32]}"'


def encode(body: dict) -> tuple[bytes, str]:
    """The answer's bytes (JSON) and their ETag."""
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return raw, etag(raw)


def respond(request: web.Request, body: dict, *, status: int = 200) -> web.Response:
    """The answer as JSON with its ETag; 304 to a request that has it already."""
    raw, tag = encode(body)
    return respond_raw(request, raw, tag, status=status)


def respond_raw(request: web.Request, raw: bytes, tag: str, *, status: int = 200) -> web.Response:
    """An answer encoded before (``encode``) — a page kept with its snapshot — with its ETag; 304 as ``respond``."""
    headers = {"ETag": tag, "Cache-Control": "private, no-cache"}
    asked = request.headers.get("If-None-Match", "")
    if asked and tag in [x.strip() for x in asked.split(",")]:
        return web.Response(status=304, headers=headers)
    return web.Response(body=raw, status=status, headers=headers, content_type="application/json")
