# SPDX-License-Identifier: BUSL-1.1
"""A guest's configuration (1.25.0).

* Read with its digest — the API's ETag (EVI's SHA-1 of the file); a password of cloud-init is masked.
* Resources (vCPU, memory…) and options (name, autostart, protection, tags, notes…) changed under the digest the caller
  read (``If-Match``; ``*`` or none — the one read here): EVI refuses a change of a file changed since, and the API
  answers 412. A folder's tag is not set by hand; the guest's folder stays. Resources of a guest of a pool keep to its
  quota.
* Live changes of a running guest — applied now or refused with the reasons (the hotplug plan); nothing is left
  pending, the guest is never restarted — and a VM's preparation for them (applied at its next power-on).

What the console's «Оборудование» and «Параметры» did: its words, its checks, its journal (``guest.config.*``,
``guest.live``)."""
from __future__ import annotations

import re
from typing import Any

from .. import hotplug
from ..inventory import folders as F
from ..inventory import pools as P
from ..pve import PveApiError
from ..security import rbac
from ..security.audit import redact
from .core import Caller, Env, Outcome, Run, changed, conflict, invalid, locate, refusal, require, unavailable
from .lifecycle import NAME_RE, checked

DIGEST_RE = re.compile(r"^[0-9a-f]{40}$")
SECRET_KEYS = ("cipassword", "password")  # cloud-init's; a container's root one, should EVI ever keep it
TAG_RE = re.compile(r"^[a-z0-9_][a-z0-9_.+-]{0,63}$")
CPU_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,39}$")
OSTYPE_RE = re.compile(r"^(l26|l24|win11|win10|win8|win7|w2k8|wxp|w2k|solaris|other)$")
MEM_MAX = 4 * 1024 * 1024                # MiB
LIVE_FIELDS = {"qemu": {"vcpus": (1, 512), "memory": (16, hotplug.MAX_MEM), "balloon": (0, hotplug.MAX_MEM),
                        "cpuunits": (1, hotplug.CPUUNITS_MAX)},
               "lxc": {"cores": (1, 8192), "memory": (16, hotplug.MAX_MEM), "swap": (0, hotplug.MAX_MEM),
                       "cpuunits": (1, hotplug.CPUUNITS_MAX)}}
UNCHANGED = "Без изменений: значения те же — ничего не отправлено"


def number(change: dict, key: str, lo: int, hi: int) -> int:
    """The console's ``_int``: an integer of ``change`` within [lo, hi] — else its words."""
    v = change.get(key)
    if isinstance(v, bool) or not isinstance(v, int):
        raise invalid(f"{key}: ожидается целое число")
    if not lo <= v <= hi:
        raise invalid(f"{key}: допустимо от {lo} до {hi}")
    return v


def _digest(conf: dict, if_match: str | None) -> dict[str, str]:
    """The digest a change is sent under: the caller's (``If-Match``) — refused at once when the file read here is
    another one — else the one read here (``*`` or none)."""
    read = str(conf.get("digest") or "")
    if if_match and if_match != "*":
        if DIGEST_RE.fullmatch(read) and if_match != read:
            raise changed()
        return {"digest": if_match}
    return {"digest": read} if DIGEST_RE.fullmatch(read) else {}


async def _read(api: Any, path: str, **params: Any) -> Any:
    try:
        return await api.get(path, **params)
    except PveApiError as exc:     # the guest migrated meanwhile, its node does not answer
        raise refusal(exc) from None


async def get(env: Env, caller: Caller, cluster: str, vmid, *, kind: str,
              current: bool = False) -> tuple[dict, str, dict]:
    """(the configuration — its secrets masked, without its digest —, the digest, where the guest is and its state
    now: its node, its pool, its status — read on its node, EVI's list lags pvestatd's cycle —, a template; 1.31.0,
    IaC: a client reads back what it has just changed). ``current`` (1.38.0) — the values in force now, not with the
    pending changes applied (EVI's ``current=1``: the hotplug plan of the page compares them)."""
    api, g = await locate(env, caller, cluster, vmid, kind=kind, live=True)
    try:
        conf = await api.get(f"{g.base}/config", **({"current": 1} if current else {})) or {}
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    return ({k: ("***" if k in SECRET_KEYS else v) for k, v in conf.items() if k != "digest"},
            str(conf.get("digest") or ""),
            {"node": g.node, "pool": g.pool, "status": g.status, "template": g.template})



async def pending(env: Env, caller: Caller, cluster: str, vmid, *, kind: str) -> list[dict]:
    """EVI's pending changes of the guest (1.38.0): its keys with the value in force and the one pending (a secret of
    cloud-init masked)."""
    api, g = await locate(env, caller, cluster, vmid, kind=kind)
    try:
        got = await api.get(f"{g.base}/pending") or []
    except PveApiError as exc:
        raise unavailable(str(exc)) from None
    return [{k: ("***" if r.get("key") in SECRET_KEYS and k in ("value", "pending") and v is not None else v)
             for k, v in r.items()} for r in got if isinstance(r, dict)]

async def resources(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, change: dict,
                    if_match: str | None = None) -> Outcome:
    priv = rbac.GUEST_OPS["config.resources"]
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        params: dict[str, Any] = {}
        if "cores" in change:
            params["cores"] = number(change, "cores", 1, 512)
        if "memory" in change:
            params["memory"] = number(change, "memory", 16, MEM_MAX)
        if g.kind == "qemu":
            if "sockets" in change:
                params["sockets"] = number(change, "sockets", 1, 16)
            if change.get("cpu"):
                params["cpu"] = checked(CPU_RE, change["cpu"], "тип процессора")
            if "balloon" in change:
                params["balloon"] = number(change, "balloon", 0, params.get("memory") or MEM_MAX)
        elif "swap" in change:
            params["swap"] = number(change, "swap", 0, MEM_MAX)
        if not params:
            raise invalid("нечего менять")
        digest = _digest(conf, if_match)
        async with env.quota_lock(cluster):
            if g.pool:
                old = P.need(conf, g.kind, maxcpu=g.maxcpu)
                new = P.need({**conf, **{k: v for k, v in params.items() if k in ("cores", "sockets", "memory")}},
                             g.kind, maxcpu=g.maxcpu)
                await run.quota(cluster, g.pool, P.sub(new, old), g.obj)
            res = await run.call(cluster, "guest.config.resources", g.obj, "PUT", f"{g.base}/config", **params,
                                 **digest)
        run.forget(cluster, g.vmid)
    return Outcome(message="Параметры сохранены", obj=g.obj, upid=_upid(res), node=g.node, scopes=g.scopes)


async def options(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, change: dict,
                  if_match: str | None = None) -> Outcome:
    priv = rbac.GUEST_OPS["config.options"]
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        params: dict[str, Any] = {}
        if str(change.get("name") or "").strip():
            params["name" if g.kind == "qemu" else "hostname"] = checked(NAME_RE, change["name"], "имя")
        for key in ("onboot", "protection"):
            if key in change:
                params[key] = 1 if change[key] else 0
        if "tags" in change:
            tags = [str(x).strip().lower() for x in change.get("tags") or [] if str(x).strip()]
            for t in tags:
                checked(TAG_RE, t, f"метка «{t}»")
                if F.TAG_RE.fullmatch(t):
                    raise invalid(f"метка «{t}» — служебная (папка): переместите ВМ в папку на вкладке «Сводка»")
            tags = F.keep_folder(F.split_tags(conf.get("tags")), tags)   # the guest's folder stays
            if tags:
                params["tags"] = ";".join(tags)
            else:
                params["delete"] = "tags"
        if "description" in change:
            params["description"] = str(change.get("description") or "")[:8000]
        if g.kind == "qemu":
            if "agent" in change:
                params["agent"] = "enabled=1" if change["agent"] else "enabled=0"
            if change.get("ostype"):
                params["ostype"] = checked(OSTYPE_RE, change["ostype"], "тип ОС")
        if not params:
            raise invalid("нечего менять")
        res = await run.call(cluster, "guest.config.options", g.obj, "PUT", f"{g.base}/config", **params,
                             **_digest(conf, if_match))
        run.forget(cluster, g.vmid)
    return Outcome(message="Параметры сохранены", obj=g.obj, upid=_upid(res), node=g.node, scopes=g.scopes)


def _upid(res: Any) -> str | None:
    return res if isinstance(res, str) and res.startswith("UPID:") else None


async def _live_quota(env: Env, run: Run, api: Any, g, change: dict[str, Any]) -> None:
    """«Изменить на лету» of a guest of a pool: the memory (a VM; ``vcpus`` stays within ``sockets × cores``), the
    cores (a container) against the quota; the CPU weight is the pool's when the pool has a priority."""
    pool, kind = str(g.pool), g.kind
    conf = await _read(api, f"{g.base}/config") or {}
    units = P.cpuunits(P.of_cluster(env.model(), g.cluster), pool)
    now = int(conf["cpuunits"]) if str(conf.get("cpuunits") or "").isdigit() else 100
    if "cpuunits" in change and units is not None and int(change["cpuunits"]) not in (now, units):
        raise conflict(f"вес процессора гостей пула «{pool}» задаёт его приоритет ({units}): измените приоритет пула "
                       "или перенесите ВМ из пула")
    after = dict(conf)
    if "memory" in change:
        after["memory"] = hotplug.print_memory(conf, int(change["memory"])) if kind == "qemu" else change["memory"]
    if kind == "lxc" and "cores" in change:
        after["cores"] = change["cores"]
    delta = P.sub(P.need(after, kind, maxcpu=g.maxcpu), P.need(conf, kind, maxcpu=g.maxcpu))
    await run.quota(g.cluster, pool, delta, g.obj)


async def live(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, change: dict) -> Outcome:
    """vCPU, memory, the balloon's minimum, CPU limit and weight of a running guest — applied now or refused with the
    reasons; nothing is left for the next start and the guest is never restarted."""
    priv = rbac.GUEST_OPS["config.live"]
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    clean: dict[str, Any] = {}
    for key, (lo, hi) in LIVE_FIELDS[g.kind].items():
        if change.get(key) is not None:
            clean[key] = number(change, key, lo, hi)
    if change.get("cpulimit") is not None:
        v = change["cpulimit"]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v < 1000 or round(v, 2) != v:
            raise invalid("лимит CPU: число, например 2 или 1.5 (0 — без ограничения)")
        clean["cpulimit"] = float(v)
    if not clean:
        raise invalid("нечего менять")
    async with env.lock(cluster, g.vmid):
        async with env.quota_lock(cluster):
            if g.pool:
                await _live_quota(env, run, api, g, clean)
            try:
                res = await hotplug.apply(api, g.node, g.kind, g.vmid, clean, dry=run.dry)
            except hotplug.Refused as exc:
                run.journal("guest.live", g.obj, "refused", change=clean, reasons=exc.reasons)
                why = "; ".join(exc.reasons)
                raise conflict(f"Не применено на лету (ничего не изменилось): {why}") from None
            except PveApiError as exc:
                raise refusal(exc) from None
        if run.dry:
            if res.get("plan"):
                run.plan.append({"method": "PUT", "path": f"{g.base}/config", "params": redact(res["plan"])})
            run.notes.extend(res.get("notes") or [])
            return Outcome(message="", obj=g.obj, scopes=g.scopes)
        run.forget(cluster, g.vmid)
    if not res["changed"] and not res["failed"]:         # the same values (a second click): nothing was sent
        return Outcome(message=UNCHANGED, obj=g.obj, scopes=g.scopes,
                       data={"changed": {}, "failed": {}, "kept_running": True, "notes": []})
    run.writes += 1
    text = hotplug.summary(res)
    result = "failed" if res["failed"] and not res["changed"] else "ok"
    run.journal("guest.live", g.obj, result, change=clean, changed={k: list(v) for k, v in res["changed"].items()},
                failed=res["failed"], kept_running=res["kept_running"], pid=res.get("pid"), guest=res.get("guest"))
    if not res["kept_running"]:
        message = f"Процесс ВМ сменился во время изменения — проверьте её: {text}"
    elif res["failed"]:
        message = f"Применено частично: {text}"
    else:
        message = f"Применено на лету: {text}"
    return Outcome(message=message, obj=g.obj, scopes=g.scopes,
                   data={"changed": {k: list(v) for k, v in res["changed"].items()}, "failed": res["failed"],
                         "kept_running": res["kept_running"], "notes": list(res["notes"][:3])})


async def prepare(env: Env, caller: Caller, run: Run, cluster: str, vmid, *, kind: str, max_vcpus: int | None = None,
                  memory: bool = False) -> Outcome:
    """CPU and memory hotplug, NUMA, the maximum of vCPU of a VM — on a running VM applied at its next power-on (said
    so; it is never restarted here)."""
    priv = rbac.GUEST_OPS["config.live"]
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    require(caller, priv, g.scopes)
    if g.kind != "qemu":
        raise invalid("только для ВМ: у контейнеров ресурсы меняются на лету всегда")
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        top = number({"max_vcpus": max_vcpus}, "max_vcpus", 1, 512) if max_vcpus is not None else \
            hotplug.cpu_of(conf)["maxcpus"]
        plan = hotplug.prepare(conf, max_vcpus=top, memory=bool(memory))
        if plan.refused:
            why = "; ".join(plan.refused)
            raise conflict(f"Не подготовлено: {why}")
        if not plan.params:
            return Outcome(message="ВМ уже готова к горячему изменению процессоров и памяти" if memory else
                           "ВМ уже готова к горячему изменению процессоров", obj=g.obj, scopes=g.scopes,
                           data={"notes": []})
        st = await _read(api, f"{g.base}/status/current")
        running = isinstance(st, dict) and st.get("status") == "running"
        # the digest of the configuration the plan was made from: a change from elsewhere since is refused, not mixed
        digest = {"digest": conf["digest"]} if conf.get("digest") else {}
        await run.call(cluster, "guest.live.prepare", g.obj, "PUT", f"{g.base}/config", **plan.params, **digest)
    message = ("Подготовка сохранена — вступит в силу при следующем включении ВМ (выключите и включите её в окно "
               "обслуживания; консоль сама её не перезапускает)" if running else "Подготовка сохранена")
    return Outcome(message=message, obj=g.obj, scopes=g.scopes, data={"notes": list(plan.notes)})
