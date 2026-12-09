# SPDX-License-Identifier: BUSL-1.1
"""Лицензирование (1.37.0, IaC, stage 7; docs/STAGE37.md; the page — docs/STAGE21.md §5, docs/STAGE17.md §3): the
licence's keys as a core without HTTP — the keys the site holds (what each says and its state, never its text), a key
added and removed, the sockets of the nodes, what the present mode lets the site do, the vendor's list of revocations
the site holds and a newer one taken.

Rights as the page: the reads — «Чтение лицензии» (licence.read, of «Просмотр») at «/»; the changes — «Лицензия»
(licence.manage). A key's text is never in an answer, the journal or a log: a key refused names its reason only; so does
a list refused. The journal keeps the page's records (``type: licence``: licence.add, licence.remove,
licence.revocations)."""
from __future__ import annotations

from datetime import date
from typing import Any

from .. import licensing, revocations, topology
from ..guests.core import Caller, Env, Outcome, Run, conflict, invalid, not_found, require

READ, MANAGE = "licence.read", "licence.manage"
SITE = ("/",)
STATES = {"действует": "active", "отозвана": "revoked", "ещё не начался": "pending", "истёк": "expired"}
FIELDS = ("id", "type", "customer", "sockets", "not_before", "not_after", "end", "revoked", "revoked_reason", "issued")


def _lic(env: Env) -> licensing.Licensing:
    return env.app["licensing"]


def _status(env: Env) -> licensing.Status:
    try:
        return _lic(env).status()
    except licensing.LicenceError as exc:      # SUP-14: the site's id not read — said, never a new one made
        return licensing.Status("unknown", date.today(), 0, 0, reason=str(exc))


def _row(x: dict) -> dict:
    return {**{k: x.get(k) for k in FIELDS}, "state": STATES.get(str(x.get("state")), "unknown")}


def _refused(x: dict) -> dict:
    """A stored text that no longer verifies: its reason only (removed by its id «refused-…»)."""
    return {"id": x.get("id"), "state": "refused", "reason": x.get("reason") or "", "added": x.get("added")}


def keys(env: Env, caller: Caller) -> list[dict]:
    """The keys the site holds — what each says and its state; the texts that no longer verify, by their reason."""
    require(caller, READ, SITE)
    st = _status(env)
    return [_row(x) for x in st.licences] + [_refused(x) for x in st.refused]


def key(env: Env, caller: Caller, lid: str) -> dict:
    for x in keys(env, caller):
        if x["id"] == lid:
            return x
    raise not_found("нет такого ключа")


def assets(env: Env, caller: Caller) -> list[dict]:
    """The sockets of the nodes by cluster as the site's count takes them (a node not read yet as the most any other
    has); a node the model does not know under «—»."""
    require(caller, READ, SITE)
    st = _status(env)
    cfg = env.model()
    nm = topology.node_map(cfg) if cfg else {}
    groups: dict[str, list] = {}
    for node, (n, read) in sorted(licensing.node_sockets(st.sockets_by_node or {}).items()):
        groups.setdefault((nm.get(node) or {}).get("cluster") or "—", []).append(
            {"node": node, "sockets": n, "read": bool(read)})
    return [{"cluster": c, "nodes": rows, "sockets": sum(r["sockets"] for r in rows)}
            for c, rows in sorted(groups.items(), key=lambda kv: (kv[0] == "—", kv[0]))]


def features(env: Env, caller: Caller) -> list[dict]:
    """Every function the licence decides and whether the present mode lets it work (the console's gates)."""
    require(caller, READ, SITE)
    st = _status(env)
    out = []
    for kind, gates in (("free", licensing.FREE_GATES), ("pro", licensing.PRO_GATES)):
        for gate, name in gates.items():
            ok, why = licensing.allowed(st, gate)
            out.append({"gate": gate, "name": name[:1].upper() + name[1:], "kind": kind, "ok": ok, "why": why})
    return out


def held(env: Env, caller: Caller) -> dict:
    """The vendor's list the site holds (its number, day, how many) and why a copy held does not verify."""
    require(caller, READ, SITE)
    st = _status(env)
    return {"held": st.revocations, "error": st.revocations_error,
            "revoked": [_row(x) for x in st.licences if x.get("revoked")]}


def _audit(env: Env, caller: Caller, action: str, result: str, **details: Any) -> None:
    env.app["security"].audit({"cat": "audit", "type": "licence", "action": action, "user": caller.name,
                               "object": "licence", "result": result, "details": details})


def _forget(env: Env) -> None:
    """The status cached by this process (``licence_gate``) is read again at once."""
    cache = env.app.get("licence_cache") if hasattr(env.app, "get") else None
    if cache is not None:
        cache.clear()


def _text(text: Any, limit: int, empty: str, big: str) -> str:
    if not isinstance(text, str) or not text.strip():
        raise invalid(empty)
    if len(text) > limit:
        raise invalid(big)
    return text


async def add(env: Env, caller: Caller, run: Run, text: Any) -> Outcome:
    """A key loaded: checked against the vendor's keys and the site's id; refused — by its reason only."""
    require(caller, MANAGE, SITE)
    lic = _lic(env)
    try:
        body = _text(text, licensing.MAX_TEXT, "нужен текст ключа (key_text)",
                     "это не ключ лицензии (он слишком велик)")
        got = licensing.verify(body, lic.keys, lic.site())
    except Exception as exc:  # noqa: BLE001 - Refused (the text's own check) or LicenceError: the reason only
        why = getattr(exc, "detail", None) or str(exc)
        _audit(env, caller, "licence.add", "denied", reason=why)
        raise invalid(f"Ключ не принят: {why}") from None
    if any(x.id == got.id for x in lic.licences(lic.site())[0]):
        _audit(env, caller, "licence.add", "denied", reason="уже загружен", id=got.id)
        raise conflict(f"Ключ не принят: ключ {got.id} уже загружен")
    kind = "" if got.type == "production" else f" ({licensing.TYPE_TEXT[got.type]})"
    if run.dry:
        run.plan.append({"method": "POST", "path": "/licence/keys", "params": {"id": got.id}})
        return Outcome(message=f"Ключ {got.id}{kind} будет принят: {got.sockets} сокет(ов) с "
                               f"{got.not_before:%d.%m.%Y} по {got.not_after:%d.%m.%Y}.", obj=f"licence/{got.id}")
    try:
        got = lic.add(body, by=caller.name or "")
    except licensing.LicenceError as exc:
        _audit(env, caller, "licence.add", "denied", reason=str(exc))
        raise invalid(f"Ключ не принят: {exc}") from None
    _forget(env)
    run.writes += 1
    _audit(env, caller, "licence.add", "ok", id=got.id, sockets=got.sockets, until=got.not_after.isoformat(),
           type=got.type)
    if got.revoked is not None:
        why = revocations.REASONS.get(got.revoked_reason, got.revoked_reason)
        run.notes.append(f"Ключ {got.id} отозван поставщиком с {got.revoked:%d.%m.%Y}: {why}.")
    return Outcome(message=f"Ключ {got.id}{kind} принят: {got.sockets} сокет(ов) с {got.not_before:%d.%m.%Y} по "
                           f"{got.not_after:%d.%m.%Y}.", obj=f"licence/{got.id}",
                   data={"location": f"/api/v1/licence/keys/{got.id}"})


async def remove(env: Env, caller: Caller, run: Run, lid: str) -> Outcome:
    """A key removed by its id — or a stored text that no longer verifies, by «refused-<when it was added>»."""
    require(caller, MANAGE, SITE)
    if not licensing.ID_RE.fullmatch(str(lid or "")):
        raise not_found("нет такого ключа")
    if run.dry:
        if lid not in {x["id"] for x in keys(env, caller)}:
            raise not_found("нет такого ключа")
        run.plan.append({"method": "DELETE", "path": f"/licence/keys/{lid}", "params": {}})
        return Outcome(message=f"Ключ {lid} будет удалён.", obj=f"licence/{lid}")
    ok = _lic(env).remove(lid)
    _forget(env)
    _audit(env, caller, "licence.remove", "ok" if ok else "failed", id=lid)
    if not ok:
        raise not_found("нет такого ключа")
    run.writes += 1
    message = "Непринятый ключ удалён." if lid.startswith("refused-") else f"Ключ {lid} удалён."
    return Outcome(message=message, obj=f"licence/{lid}")


async def add_revocations(env: Env, caller: Caller, run: Run, text: Any) -> Outcome:
    """The vendor's list of revoked licences (a site without updates from the server gets it so): only a list of a
    greater number than the one held."""
    require(caller, MANAGE, SITE)
    lic = _lic(env)
    try:
        body = _text(text, revocations.MAX_TEXT, "нужен текст списка отзыва (key_text)",
                     "это не список отзыва (или он слишком велик)")
        got = revocations.verify(body, lic.keys)
    except Exception as exc:  # noqa: BLE001 - Refused (the text's own check) or RevocationError: the reason only
        why = getattr(exc, "detail", None) or str(exc)
        _audit(env, caller, "licence.revocations", "denied", reason=why)
        raise invalid(f"Список отзыва не принят: {why}") from None
    if run.dry:
        run.plan.append({"method": "POST", "path": "/licence/revocations", "params": {"number": got.number}})
        return Outcome(message=f"Список отзыва № {got.number} будет принят.", obj="licence")
    try:
        got, new = lic.add_revocations(body, by=caller.name or "")
    except revocations.RevocationError as exc:
        _audit(env, caller, "licence.revocations", "denied", reason=str(exc))
        raise invalid(f"Список отзыва не принят: {exc}") from None
    _forget(env)
    run.writes += 1
    count = len(got.entries)
    _audit(env, caller, "licence.revocations", "ok", number=got.number, count=count, new=new)
    return Outcome(message=f"Принят список отзыва № {got.number}: отозвано лицензий — {count}." if new
                   else f"Список отзыва № {got.number} уже принят.", obj="licence")
