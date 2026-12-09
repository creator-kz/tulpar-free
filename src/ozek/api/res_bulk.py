# SPDX-License-Identifier: BUSL-1.1
"""Bulk operations of the integration API (1.25.0, spec §6.5): power and snapshots of many guests in one call.

The objects are ``ids`` (``<cluster>/<vmid>``, up to 200) or a ``filter`` of the inventory's language (the objects the
caller may read that it keeps, up to 200 — more is refused, naming how many). They are run one after another, in their
order, each by the guests' core with its own result — a task, a message or a problem: a refusal of one never stops
the others. One call is one change of an application's rate; each task it starts counts against its running tasks
(``api.limits.tasks``: past it, the object's result is 429). Under an ``Idempotency-Key`` a repeat answers the same
results; ``dry_run`` gives each object's plan."""
from __future__ import annotations

import json
import logging

from aiohttp import web

from ..guests import power, snapshots
from ..guests.core import Refused, Run
from ..security import rbac
from . import changes, problems, query, res_inventory
from .audit import who
from .ops import operation
from .problems import Problem

log = logging.getLogger("ozek.api")
MAX = 200
ID = {"type": "string", "pattern": r"^[a-z][a-z0-9-]{0,14}/[1-9][0-9]{2,8}$"}
KINDS = {"vms": ("qemu", "vm"), "containers": ("lxc", "container")}
SUMMARY = {
    "vms": {"start": "ВМ: запустить многие (ids или filter, до 200)",
            "shutdown": "ВМ: выключить многие (ACPI; ids или filter, до 200)",
            "reboot": "ВМ: перезагрузить многие (ids или filter, до 200)",
            "stop": "ВМ: остановить многие принудительно (ids или filter, до 200)",
            "suspend": "ВМ: приостановить многие (ids или filter, до 200)",
            "resume": "ВМ: продолжить многие (ids или filter, до 200)",
            "reset": "ВМ: сбросить многие (reset; ids или filter, до 200)",
            "snapshot": "ВМ: снимок многих (ids или filter, до 200)"},
    "containers": {"start": "Контейнеры: запустить многие (ids или filter, до 200)",
                   "shutdown": "Контейнеры: выключить многие (ids или filter, до 200)",
                   "reboot": "Контейнеры: перезагрузить многие (ids или filter, до 200)",
                   "stop": "Контейнеры: остановить многие принудительно (ids или filter, до 200)",
                   "snapshot": "Контейнеры: снимок многих (ids или filter, до 200)"},
}
RESULTS = {"type": "object", "properties": {"results": {"type": "array", "items": {
    "type": "object", "required": ["id", "status"], "properties": {
        "id": {"type": "string"}, "status": {"type": "integer"}, "task": {"type": "object"},
        "message": {"type": "string"}, "problem": {"type": "object"}, "plan": {"type": "array"},
        "notes": {"type": "array"}}}}, "count": {"type": "integer"}}}


async def _targets(request: web.Request, call, kind: str) -> list[str]:
    """The objects of the call, in their order (each once)."""
    body = request.get("body") or {}
    ids, flt = body.get("ids"), body.get("filter")
    if (ids is None) == (flt is None):
        raise Problem(400, "bad-request", "задайте ids или filter — одно из двух")
    if ids is not None:
        return list(dict.fromkeys(ids))
    q = query.parse(res_inventory.SPECS[kind], {"filter": flt})
    inv = await request.app["api"].inventory.fresh(who(call)["user"])
    got = query.matching(q, res_inventory.visible(kind, call, inv))
    if len(got) > MAX:
        n = len(got)
        raise Problem(400, "bad-request", f"объектов по фильтру: {n} — за один вызов не больше {MAX}; уточните фильтр")
    return [r["id"] for r in got]


def _bulk(plural: str, op_id: str, privilege: str, work):
    """A bulk operation: ``await work(env, run, cluster, vmid, body)`` per object."""
    kind = KINDS[plural][1]

    async def handler(request: web.Request, call) -> web.Response:
        st = request.app["api"]
        dry = changes.dry_run(request)
        targets = await _targets(request, call, kind)
        key = None if dry else request.headers.get("Idempotency-Key")
        if key is not None and not changes.KEY_RE.fullmatch(key):
            raise Problem(400, "bad-request", "Idempotency-Key — от 1 до 255 печатных символов ASCII, не с пробела")
        pkey = changes.principal_key(call.principal)
        request["audit_object"] = ",".join(targets)[:400]
        if key is not None:
            request["audit_details"] = {"idempotency_key": key}
            state, stored = st.tasks.claim(pkey, key, op_id, changes.request_hash(request, await request.read()))
            if state == "replay":
                request["audit_result"] = "replayed"
                return changes._answer(stored, replayed=True)
            if state == "running":
                raise Problem(409, "idempotency-in-progress", "запрос с этим Idempotency-Key ещё выполняется — "
                                                              "повторите, когда он завершится")
            if state == "reused":
                raise Problem(422, "idempotency-key-reused", "этот Idempotency-Key уже дан другому запросу — для "
                                                             "нового запроса нужен новый ключ")
        body = request.get("body") or {}
        env = st.guest_env()
        results, writes = [], 0
        try:
            for target in targets:
                cluster, _, vmid = target.partition("/")
                r = Run(env, changes.caller_of(call), dry=dry)
                try:
                    if not dry:
                        await st.tasks_quota(call)              # an application at its limit: this object waits
                    out = await work(env, r, cluster, vmid, body)
                    if dry:
                        item = {"id": target, "status": 200, "plan": r.plan, "notes": r.notes}
                    elif out.upid:
                        task = st.tasks.add(cluster=cluster, node=out.node or out.upid.split(":")[1], upid=out.upid,
                                            op=op_id, privilege=privilege, obj=out.obj, scopes=tuple(out.scopes),
                                            pkey=pkey, user=changes.who(call)["user"], idem=key)
                        await st.task_started(task)
                        item = {"id": target, "status": 202, "task": changes.task_row(task), "message": out.message}
                    else:
                        item = {"id": target, "status": 200, "message": out.message}
                except Refused as exc:
                    item = {"id": target, "status": exc.status,
                            "problem": problems.body(request, Problem(exc.status, exc.code, exc.detail))}
                except Problem as p:
                    item = {"id": target, "status": p.status, "problem": problems.body(request, p)}
                except Exception:
                    # broken, not refused: its own result — «sent, no answer» when EVI took it — and the others go on
                    log.exception("API %s: %s broken", op_id, target)
                    p = Problem(500, "internal", changes.SENT if r.writes else changes.BROKEN)
                    item = {"id": target, "status": 500, "problem": problems.body(request, p)}
                finally:
                    writes += r.writes                      # counted even when the call ends here
                results.append(item)
        except BaseException:
            if key is not None:
                if writes:
                    p = Problem(500, "internal", "изменения отправлены в EVI, но ответ не получен — проверьте объекты")
                    resp = problems.response(request, p)
                    st.tasks.settle(pkey, key, resp.status, json.loads(resp.body), {})
                else:
                    st.tasks.release(pkey, key)
            raise
        if dry:
            request["audit_result"] = "dry-run"
        answer = {"results": results, "count": len(results), **({"dry_run": True} if dry else {})}
        if key is not None:
            st.tasks.settle(pkey, key, 200, answer, {})
        return web.json_response(answer)
    return handler


def _register() -> None:
    for plural, (core_kind, _inv_kind) in KINDS.items():
        ids = {"type": "array", "minItems": 1, "maxItems": MAX, "items": ID}
        flt = {"type": "string", "maxLength": 2000}
        for action in power.actions(core_kind):
            def work(env, run, cluster, vmid, body, _action=action, _kind=core_kind):
                return power.power(env, run.caller, run, cluster, vmid, _action, kind=_kind)
            priv = rbac.GUEST_OPS[f"power.{action}"]
            op_id = f"{plural}.bulk.power.{action}"
            operation("POST", f"/{plural}/actions/power/{action}", id=op_id, privilege=priv, kind="list",
                      change=True, dry_run=True, gate=power.gate(action), summary=SUMMARY[plural][action],
                      response=RESULTS,
                      body={"type": "object", "additionalProperties": False,
                            "properties": {"ids": ids, "filter": flt}})(_bulk(plural, op_id, priv, work))

        def snap(env, run, cluster, vmid, body, _kind=core_kind):
            return snapshots.create(env, run.caller, run, cluster, vmid, kind=_kind, name=body.get("name"),
                                    description=body.get("description") or "", vmstate=bool(body.get("vmstate")))
        props = {"ids": ids, "filter": flt, "name": {"type": "string", "maxLength": 40},
                 "description": {"type": "string", "maxLength": 1000}}
        if core_kind == "qemu":
            props["vmstate"] = {"type": "boolean"}
        priv = rbac.GUEST_OPS["snapshot.create"]
        op_id = f"{plural}.bulk.snapshot"
        operation("POST", f"/{plural}/actions/snapshot", id=op_id, privilege=priv, kind="list", change=True,
                  dry_run=True, summary=SUMMARY[plural]["snapshot"], response=RESULTS,
                  body={"type": "object", "additionalProperties": False, "required": ["name"], "properties": props})(
            _bulk(plural, op_id, priv, snap))


_register()
