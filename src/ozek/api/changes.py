# SPDX-License-Identifier: BUSL-1.1
"""A change through the integration API (1.25.0, spec §6.5): one wrapper around an operation of the guests' core.

* ``dry_run=true`` — the operation checks and reads all it would, its changes go into the plan, nothing is sent; one
  journal record ``dry-run``; the call holds no ``Idempotency-Key``.
* ``Idempotency-Key`` — per principal, a day: the same request again gets the first answer again
  (``Idempotent-Replayed: true``); while the first runs — 409; another request under the key — 422. A refusal before
  any change frees the key; one after a change is the answer to give again.
* The answer: an EVI task — ``202`` with ``Location`` of the API's task; done — ``200``; a dry run — ``200`` with the
  plan. The journal's details name the key and the task."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import urllib.parse
from collections.abc import Awaitable, Callable

from aiohttp import web

from ..guests.core import Caller, Outcome, Refused, Run
from . import problems
from .audit import who
from .ops import PREFIX, iso
from .problems import Problem

log = logging.getLogger("ozek.api")
KEY_RE = re.compile(r"^[!-~][ -~]{0,254}$")        # 1–255 printable ASCII, not starting with a space
IF_MATCH_RE = re.compile(r'^"([0-9a-f]{40})"$')     # one strong ETag of a configuration (EVI's digest)


def if_match(request: web.Request) -> str | None:
    """``If-Match`` of a change of a configuration: the digest the caller read, ``*`` (any), or None (not given)."""
    raw = request.headers.get("If-Match")
    if raw is None:
        return None
    raw = raw.strip()
    if raw == "*":
        return "*"
    m = IF_MATCH_RE.fullmatch(raw)
    if m is None:
        raise Problem(400, "bad-request", "If-Match — ETag объекта в кавычках (как его дало чтение) или *")
    return m[1]


def dry_run(request: web.Request) -> bool:
    raw = request.query.get("dry_run")
    if raw is None or raw in ("false", "0", ""):
        return False
    if raw in ("true", "1"):
        return True
    raise Problem(400, "bad-request", "dry_run — true или false")


def principal_key(principal) -> str:
    return f"{principal.kind}:{principal.name}@{principal.provider or ''}"


SECRET_FIELDS = ("password", "cipassword",   # a new guest's root password, cloud-init's
                 "secrets", "sip_password", "key_text", "api_key",   # 1.37.0: settings, on-call, GSM, licence, AI
                 "proxy_password")                                  # and the updates' proxy


def request_hash(request: web.Request, body: bytes) -> str:
    """What makes a request the same request: the method, the path, the query (but ``dry_run``), the body as data —
    without its secrets: the store keeps the fingerprint a day, and a password must not be guessable from it (a
    repeat that changed only the password is the same request: the guest was made with the first one)."""
    try:
        data = json.loads(body) if body else {}
    except ValueError:
        data = body.decode("utf-8", "replace")
    if isinstance(data, dict):
        data = {k: ("***" if k in SECRET_FIELDS else v) for k, v in data.items()}
    query = sorted((k, v) for k, v in request.query.items() if k != "dry_run")
    canon = json.dumps([request.method, request.path, query, data], sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


def caller_of(call, key: str | None = None) -> Caller:
    return Caller(name=who(call)["user"], grants=call.grants, ip=call.ip, via=call.via, idem=key)


def task_row(t: dict) -> dict:
    """An API task as ``/tasks`` shows it (the fields of the console's jobs and the EVI task's own)."""
    from .ops import REGISTRY
    op = next((o for o in REGISTRY if o.id == t["op"]), None)
    return {"id": t["id"], "kind": "evi", "title": op.summary if op else t["op"],
            "state": t.get("state") or "running", "progress": None, "created": iso(t["created"]),
            "started": iso(t["created"]), "finished": iso(t["finished"]), "user": t["user"], "cluster": t["cluster"],
            "error": t.get("error"), "node": t["node"], "upid": t["upid"], "object": t["obj"], "operation": t["op"]}


def evi_state(status: dict, cancelled: bool) -> tuple[str, str | None]:
    """The state of an EVI task (its ``…/status``) in the words of ``/tasks``: ``running``, ``succeeded``, ``failed``
    or ``cancelled`` (asked to cancel through the API), and the error."""
    if not isinstance(status, dict) or status.get("status") != "stopped":
        return "running", None
    exit_ = str(status.get("exitstatus") or "")
    if exit_ == "OK" or exit_.startswith("WARNINGS"):
        return "succeeded", None
    return ("cancelled" if cancelled else "failed"), exit_ or None


async def refresh(st, t: dict) -> dict | None:
    """A task whose end is not seen yet: its state from EVI. → the row ended now (once), else None. A task EVI does not
    know (another node's history after a failover) ends as ``unknown``."""
    from ..pve import PveApiError
    if t.get("finished") is not None:
        return None
    try:
        api = st.guest_env().client(t["cluster"])
        got = await api.get(f"/nodes/{t['node']}/tasks/{urllib.parse.quote(t['upid'], safe='')}/status")
    except PveApiError as exc:
        if exc.unreachable or exc.timed_out or exc.dropped:
            return None                                    # EVI not reached: the next look
        state, error = "unknown", str(exc)
    except Refused:
        state, error = "unknown", "кластера больше нет в модели площадки"
    else:
        state, error = evi_state(got, t.get("cancel", False))
        if state == "running":
            return None
    if st.tasks.finish(t["id"], state, error):
        return st.tasks.get(t["id"])
    return None


def started_event(t: dict, now: float):
    from .events import Event
    title = task_row(t)["title"]
    return Event(0, t["created"] or now, "task.started", "info", f"task/{t['id']}", tuple(t["scopes"]), "task.read",
                 f"Задание начато: {title}", {"kind": "evi", "title": title, "user": t["user"], "object": t["obj"],
                                              "operation": t["op"]})


def finished_event(t: dict, now: float):
    from .events import Event
    row = task_row(t)
    sev = "warning" if row["state"] in ("failed", "cancelled", "unknown") else "info"
    return Event(0, t["finished"] or now, "task.finished", sev, f"task/{t['id']}", tuple(t["scopes"]), "task.read",
                 f"Задание завершено ({row['state']}): {row['title']}",
                 {"kind": "evi", "state": row["state"], "title": row["title"], "error": row["error"],
                  "object": t["obj"], "operation": t["op"]})


SENT = "изменение отправлено в EVI, но ответ не получен — проверьте объект"
BROKEN = "внутренняя ошибка — подробности в журнале службы"


def sent(request: web.Request, st, pkey: str, key: str | None, text: str = SENT) -> web.Response:
    """The answer to a change that broke after EVI took it (its task not recorded, the answer not made): 500 «sent, no
    answer» — under a key the answer to give again, never «running» (a repeat would wait and then send it again)."""
    resp = problems.response(request, Problem(500, "internal", text))
    if key is not None:
        st.tasks.settle(pkey, key, resp.status, json.loads(resp.body), {})
    return resp


def _answer(stored: dict, *, replayed: bool = False) -> web.Response:
    headers = dict(stored.get("headers") or {})
    if replayed:
        headers["Idempotent-Replayed"] = "true"
    body = stored["body"]
    if isinstance(body, dict) and str(body.get("type", "")).startswith(problems.TYPE):
        return web.json_response(body, status=stored["status"], headers=headers, content_type=problems.CONTENT_TYPE)
    return web.json_response(body, status=stored["status"], headers=headers)


async def run(request: web.Request, call, op_id: str, fn: Callable[[Run], Awaitable[Outcome]], *, obj: str,
              privilege: str, scopes: tuple[str, ...] = ()) -> web.Response:
    """Run the change ``fn`` of ``op_id`` on ``obj`` with the API's mechanics. The task's scopes (who may see and cancel
    it besides its starter, with the operation's ``privilege``) are the outcome's — the object's as the operation
    found it — else ``scopes``."""
    st = request.app["api"]
    dry = dry_run(request)
    key = request.headers.get("Idempotency-Key")
    if key is not None and not KEY_RE.fullmatch(key):
        raise Problem(400, "bad-request", "Idempotency-Key — от 1 до 255 печатных символов ASCII, не с пробела")
    if dry:
        key = None                                        # a dry run holds no key: the real call under it runs
    pkey = principal_key(call.principal)
    request["audit_object"] = obj
    if key is not None:
        request["audit_details"] = {"idempotency_key": key}
        state, stored = await asyncio.to_thread(st.tasks.claim, pkey, key, op_id,
                                                request_hash(request, await request.read()))
        if state == "replay":
            request["audit_result"] = "replayed"
            return _answer(stored, replayed=True)
        if state == "running":
            raise Problem(409, "idempotency-in-progress", "запрос с этим Idempotency-Key ещё выполняется — повторите, "
                                                          "когда он завершится")
        if state == "reused":
            raise Problem(422, "idempotency-key-reused", "этот Idempotency-Key уже дан другому запросу — для нового "
                                                         "запроса нужен новый ключ")
    if not dry:
        try:
            await st.tasks_quota(call)                      # an application at its limit of running tasks: 429
        except Problem:
            if key is not None:
                st.tasks.release(pkey, key)
            raise
    r = Run(st.guest_env(), caller_of(call, key), dry=dry)
    try:
        try:
            out = await fn(r)
        finally:
            if r.writes and getattr(st, "inventory", None) is not None:
                st.inventory.touch(who(call)["user"])   # 1.38.0: the caller's next list shows what EVI took
    except Refused as exc:
        p = problems.of_refused(exc)
        if key is not None:
            if r.writes:                                    # a change was made before the refusal: it is the answer
                resp = problems.response(request, p)
                await asyncio.to_thread(st.tasks.settle, pkey, key, resp.status, json.loads(resp.body), {})
                return resp
            await asyncio.to_thread(st.tasks.release, pkey, key)
        raise p from None
    except BaseException as exc:
        return _broken(request, st, op_id, r, key, pkey, exc)
    try:
        return await _done(request, st, call, op_id, out, r, key, pkey, privilege, scopes)
    except BaseException as exc:
        return _broken(request, st, op_id, r, key, pkey, exc)


def _broken(request: web.Request, st, op_id: str, r: Run, key: str | None, pkey: str,
            exc: BaseException) -> web.Response:
    """A change that broke (not refused): nothing sent — the key is free and the error is the service's; EVI took the
    change — «sent, no answer», under the key the answer to give again (cancelled: kept, not answered)."""
    if not r.writes:
        if key is not None:
            st.tasks.release(pkey, key)
        raise exc
    if not isinstance(exc, Exception):
        if key is not None:
            sent(request, st, pkey, key)
        raise exc
    log.error("API %s: broken after EVI took the change", op_id, exc_info=exc)
    return sent(request, st, pkey, key)


async def _done(request: web.Request, st, call, op_id: str, out: Outcome, r: Run, key: str | None, pkey: str,
                privilege: str, scopes: tuple[str, ...]) -> web.Response:
    """The answer of a change run (its task recorded), kept under its key."""
    dry = r.dry
    if dry:
        request["audit_result"] = "dry-run"
        return web.json_response({"dry_run": True, "plan": r.plan, "notes": r.notes})
    headers: dict[str, str] = {}
    data = dict(out.data)
    once = data.pop("once", None)           # 1.29.0: in this answer only, never kept for a replay (a session's key)
    if r.notes:                             # 1.26.0: what the caller is told besides (the seed not written…)
        data.setdefault("notes", list(r.notes))
    job = data.pop("job", None)             # 1.26.0: a platform job of the console's kind (a component's run…)
    if data.pop("replayed", False):         # the operation found what an earlier call under the key made
        headers["Idempotent-Replayed"] = "true"
        request["audit_result"] = "replayed"
    if out.upid:
        task = await asyncio.to_thread(
            st.tasks.add, cluster=out.cluster or out.obj.split("/", 1)[0], node=out.node or out.upid.split(":")[1],
            upid=out.upid,
            op=op_id, privilege=privilege, obj=out.obj, scopes=tuple(out.scopes or scopes), pkey=pkey,
            user=who(call)["user"], idem=key)
        await st.task_started(task)
        status = 202
        body = {"task": task_row(task), "message": out.message, "object": out.obj, **data}
        headers["Location"] = f"{PREFIX}/tasks/{task['id']}"
        request["audit_details"] = {**(request.get("audit_details") or {}), "task": task["id"]}
    elif job:
        from .res_reads import task_row as job_row
        row = st.job_manager().get(job)
        status = 202
        body = {"task": job_row(row) if row else {"id": job}, "message": out.message, "object": out.obj, **data}
        headers["Location"] = f"{PREFIX}/tasks/{job}"
    else:
        location = data.pop("location", None)   # 1.28.0: the address of what the change created (a binding)
        status, body = (201 if location else 200), {"message": out.message, "object": out.obj, **data}
        if location:
            headers["Location"] = location
    if key is not None:
        await asyncio.to_thread(st.tasks.settle, pkey, key, status, body,
                                {k: v for k, v in headers.items() if k != "Idempotent-Replayed"})
    if once:
        body = given_once(body, once)
    return web.json_response(body, status=status, headers=headers)


def given_once(body: dict, once: dict) -> dict:
    """The answer with what is given once (an object's fields merged into the object of the same name)."""
    out = dict(body)
    for k, v in once.items():
        out[k] = {**out[k], **v} if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out
