# SPDX-License-Identifier: BUSL-1.1
"""Rights through the integration API (1.28.0, docs/STAGE28.md): the roles and the bindings of the security policy —
what «Безопасность → Роли и назначения» changes, with its checks and its words. A built-in role is neither changed nor
deleted; a role in use is not deleted; a binding is deleted by its position with the list's digest (the console's
«Назначение изменилось» since 1.18); no change takes ``security.manage`` away from the one making it (``root@pam``
always keeps it — the way back in); the scopes are checked against the model — its clusters, sites, nodes and
folders. ``security.manage`` at «/»; every change is journaled first: one the journal cannot take is not made."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import Counter
from typing import Any

from tulpar import realms

from .. import topology
from ..guests.core import Caller, Env, Outcome, Refused, Run, conflict, invalid, not_found, require
from ..security import config as cfgmod
from ..security import rbac
from ..security.service import AuditUnavailable, Identity

PRIV = "security.manage"
NOTE_MAX = 200
LOCKOUT = ("Не сохранено: изменение лишит вас права «Безопасность» (security.manage), и вернуть его сами "
           "вы уже не сможете. Пусть его сделает другой администратор или root@pam.")
STALE = "Назначение изменилось — обновите страницу."
NEED_DIGEST = "удаление назначения по номеру — с If-Match: ETag списка назначений (GET /bindings)"
ID_RE = re.compile(r"^b-[0-9a-f]{16}$")     # 1.31.0: a binding's stable id — never all digits, unlike its number


def _sec(env: Env) -> Any:
    return env.app["security"]


# --- reads -----------------------------------------------------------------------------------------------------------

def roles(sec: Any) -> list[dict]:
    """Every role: the built-in ones first (fixed), then the policy's own by name; ``bound`` — how many bindings give
    it."""
    cfg = sec.config()
    bound = Counter(b.get("role") for b in cfg.get("bindings") or [])
    table = rbac.role_table(cfg)
    names = [n for n, r in table.items() if r.get("builtin")] + sorted(n for n, r in table.items()
                                                                       if not r.get("builtin"))
    return [{"name": n, "title": table[n].get("title") or n, "privileges": list(table[n].get("privileges") or []),
             "builtin": bool(table[n].get("builtin")), "bound": bound[n]} for n in names]


def role(sec: Any, name: str) -> dict:
    got = next((r for r in roles(sec) if r["name"] == name), None)
    if got is None:
        raise not_found(f"роли {name} нет")
    return got


def digest(rows: list[dict]) -> str:
    """The digest of the bindings' list as the policy holds it: 40 hex characters (an ETag of the API's form)."""
    raw = json.dumps(rows, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:40]


def binding_id(entry: dict) -> str:
    """1.31.0 (IaC): a binding's stable id — of its subject, role and scope, not of its place in the list (a binding
    repeating another is refused, so the id names one binding)."""
    key = f"{entry.get('subject') or ''}\n{entry.get('role') or ''}\n{entry.get('scope') or '/'}"
    return "b-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def bindings(sec: Any) -> tuple[list[dict], str]:
    """The bindings by their positions (each with its stable :func:`binding_id`), and the list's :func:`digest`."""
    rows = list(sec.config().get("bindings") or [])
    out = [{"index": i, "id": binding_id(b), "subject": b.get("subject"), "role": b.get("role"),
            "scope": b.get("scope") or "/", "note": b.get("note") or ""} for i, b in enumerate(rows)]
    return out, digest(rows)


def binding(sec: Any, bid: str) -> dict:
    """The binding of a stable id, as :func:`bindings` gives it — 404 when no binding has it."""
    found = next((b for b in bindings(sec)[0] if b["id"] == bid), None) if ID_RE.fullmatch(bid or "") else None
    if found is None:
        raise not_found("нет назначения с таким id")
    return found


# --- checks ----------------------------------------------------------------------------------------------------------

def locks_out(sec: Any, principal: Any, new: dict) -> bool:
    """Would the policy ``new`` take ``security.manage`` away from ``principal`` (a person by name, directory and
    groups; an application by name) who holds it now? Never for ``root@pam``."""
    if principal is None:
        return False
    if getattr(principal, "kind", None) == "app":
        name = str(principal.name)
        return (rbac.grants_for_app(name, sec.config()).allowed(PRIV)
                and not rbac.grants_for_app(name, new).allowed(PRIV))
    user = str(getattr(principal, "name", "") or "")
    if not user or user.casefold() == rbac.BREAK_GLASS:
        return False
    ident = Identity(user=user, provider=getattr(principal, "provider", None) or user.rpartition("@")[2],
                     groups=list(getattr(principal, "groups", ()) or ()),
                     legacy_admin=bool(getattr(principal, "legacy_admin", False)))
    return sec.grants(ident).allowed(PRIV) and not sec.grants(ident, new).allowed(PRIV)


def _context(env: Env) -> dict[str, Any]:
    """What the scopes are checked against: the model's clusters, sites, nodes and folders (none — not checked)."""
    try:
        cfg = env.model()
    except Refused:
        return {}
    return {"clusters": topology.cluster_names(cfg) or None,
            "sites": [s["name"] for s in topology.sites(cfg)] or None,
            "nodes": [n["name"] for n in topology.nodes(cfg)] or None,
            "folders": [int(f["id"]) for f in cfg.get("folders") or []]}


def _change(env: Env, caller: Caller, run: Run, principal: Any, mutate: Any, *, action: str, obj: str,
            details: dict, message: str, planned: str) -> Outcome:
    require(caller, PRIV, ())
    sec = _sec(env)
    cur = copy.deepcopy(sec.config())
    mutate(cur)
    if locks_out(sec, principal, cur):
        raise conflict(LOCKOUT)
    ctx = _context(env)
    errs = cfgmod.problems(cur, **ctx)
    if errs:
        raise invalid("Не сохранено: " + "; ".join(errs[:6]))
    if run.dry:
        run.plan.append({"method": "SECURITY", "path": action, "params": {"object": obj, **details}})
        return Outcome(message=planned, obj=obj, scopes=())
    rec = {"type": "security", "action": action, "user": caller.name, "object": obj, "result": "ok",
           "via": caller.via, "details": details}
    if caller.ip:
        rec["ip"] = caller.ip
    try:
        sec.audit(rec, required=True)         # a change the journal cannot take is not made
    except AuditUnavailable as exc:
        raise Refused(503, "audit-unavailable", f"журнал аудита недоступен — изменение не сделано: {exc}") from None
    try:
        sec.save(cur, **ctx)
    except cfgmod.ConfigError as exc:
        raise invalid("Не сохранено: " + "; ".join(exc.errors[:6])) from None
    run.writes += 1
    return Outcome(message=message, obj=obj, scopes=())


def _builtin(name: str) -> None:
    if name in rbac.BUILTIN_ROLES:
        raise conflict(f"встроенная роль «{name}» не меняется и не удаляется")


# --- changes ---------------------------------------------------------------------------------------------------------

async def role_put(env: Env, caller: Caller, run: Run, name: str, body: dict, *, principal: Any = None) -> Outcome:
    """A role created or replaced: its title (its name unless given) and its privileges (each known)."""
    require(caller, PRIV, ())
    _builtin(name)
    privs = sorted({str(p) for p in body.get("privileges") or []})
    unknown = [p for p in privs if not rbac.known(p)]
    if unknown:              # the policy's schema would refuse them too, in its own words (a list of every privilege)
        raise invalid(f"Не сохранено: роль {name}: неизвестные права {', '.join(unknown)}")
    title = " ".join(str(body.get("title") or "").split())[:80] or name

    def mutate(cfg: dict) -> None:
        cfg.setdefault("roles", {})[name] = {"title": title, "privileges": privs}
    return _change(env, caller, run, principal, mutate, action="role-save", obj=name,
                   details={"privileges": privs}, message=f"Роль «{name}» сохранена.",
                   planned=f"Роль «{name}» будет сохранена.")


async def role_delete(env: Env, caller: Caller, run: Run, name: str, *, principal: Any = None) -> Outcome:
    require(caller, PRIV, ())
    _builtin(name)
    sec = _sec(env)
    if name not in (sec.config().get("roles") or {}):
        raise not_found(f"роли {name} нет")
    used = [b for b in sec.config().get("bindings") or [] if b.get("role") == name]
    if used:
        raise conflict(f"Роль «{name}» назначена ({len(used)}) — удалите назначения сначала.")

    def mutate(cfg: dict) -> None:
        (cfg.get("roles") or {}).pop(name, None)
    return _change(env, caller, run, principal, mutate, action="role-delete", obj=name, details={},
                   message=f"Роль «{name}» удалена.", planned=f"Роль «{name}» будет удалена.")


def entry_of(body: dict) -> dict:
    """A binding as given: its subject (the directory's canonical name), role, scope («/» unless given), note."""
    subject = str(body.get("subject") or "").strip()
    if subject.startswith(("user:", "group:")):
        subject = realms.canonical(subject)
    out = {"subject": subject, "role": str(body.get("role") or ""), "scope": str(body.get("scope") or "/").strip()
           or "/"}
    note = " ".join(str(body.get("note") or "").split())[:NOTE_MAX]
    if note:
        out["note"] = note
    return out


async def binding_add(env: Env, caller: Caller, run: Run, body: dict, *, principal: Any = None) -> Outcome:
    """A binding added at the end of the list; its position and address in the answer."""
    require(caller, PRIV, ())
    e = entry_of(body)
    index = len(_sec(env).config().get("bindings") or [])

    def mutate(cfg: dict) -> None:
        cfg.setdefault("bindings", []).append(dict(e))
    out = _change(env, caller, run, principal, mutate, action="binding-add", obj=e["subject"], details=e,
                  message=f"Назначение добавлено: {e['subject']} — {e['role']} в {e['scope']}.",
                  planned=f"Будет добавлено назначение: {e['subject']} — {e['role']} в {e['scope']}.")
    if not run.dry:
        out.data.update(binding={"index": index, "id": binding_id(e), **e, "note": e.get("note", "")},
                        location=f"/api/v1/bindings/{index}")
    return out


async def binding_delete(env: Env, caller: Caller, run: Run, index: int, given: str | None, *,
                         principal: Any = None) -> Outcome:
    """The binding at ``index`` removed — only of the list whose digest the caller read (``given``; «*» — any)."""
    require(caller, PRIV, ())
    if given is None:
        raise invalid(NEED_DIGEST)
    rows, now = bindings(_sec(env))
    if given != "*" and given != now:
        raise Refused(412, "precondition-failed", STALE)
    if not 0 <= index < len(rows):
        raise not_found("нет назначения с таким номером")
    gone = {k: v for k, v in rows[index].items() if k not in ("index", "id") and (k != "note" or v)}

    def mutate(cfg: dict) -> None:
        rows = list(cfg.get("bindings") or [])
        if given != "*" and digest(rows) != now:     # saved meanwhile (the console, the other process): not that list
            raise Refused(412, "precondition-failed", STALE)
        cfg["bindings"] = [b for i, b in enumerate(rows) if i != index]
    return _change(env, caller, run, principal, mutate, action="binding-delete", obj=str(gone.get("subject")),
                   details=gone, message=f"Назначение удалено: {gone.get('subject')} — {gone.get('role')} в "
                   f"{gone.get('scope')}.", planned=f"Будет удалено назначение: {gone.get('subject')} — "
                   f"{gone.get('role')} в {gone.get('scope')}.")


async def binding_delete_id(env: Env, caller: Caller, run: Run, bid: str, *, principal: Any = None) -> Outcome:
    """1.31.0 (IaC): the binding of a stable id removed — no list digest needed: the binding is found by its id at the
    moment of the change, so a change of the list meanwhile cannot shift it."""
    require(caller, PRIV, ())
    gone = {k: v for k, v in binding(_sec(env), bid).items() if k not in ("index", "id") and (k != "note" or v)}

    def mutate(cfg: dict) -> None:
        rows = list(cfg.get("bindings") or [])
        if not any(binding_id(b) == bid for b in rows):     # removed meanwhile (the console, the other process)
            raise not_found("нет назначения с таким id")
        cfg["bindings"] = [b for b in rows if binding_id(b) != bid]
    return _change(env, caller, run, principal, mutate, action="binding-delete", obj=str(gone.get("subject")),
                   details=gone, message=f"Назначение удалено: {gone.get('subject')} — {gone.get('role')} в "
                   f"{gone.get('scope')}.", planned=f"Будет удалено назначение: {gone.get('subject')} — "
                   f"{gone.get('role')} в {gone.get('scope')}.")
