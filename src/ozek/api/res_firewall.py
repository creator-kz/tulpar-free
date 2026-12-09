# SPDX-License-Identifier: BUSL-1.1
"""The firewall of a cluster through the integration API (1.27.0, docs/STAGE27.md; ``ozek.manage.firewall``): its
options, the platform's group, its rules and the rules of its security groups (by position: ``If-Match`` — the ETag of
the list read, a list changed since is refused with 412), the security groups, the IP sets and their addresses, the
aliases — with the API's mechanics (``ozek.api.changes``: ``Idempotency-Key``, ``dry_run`` — the plan of the EVI
calls). An address of an IP set in a path is written with a dash instead of the slash: ``10.50.0.0-24``."""
from __future__ import annotations

from aiohttp import web

from ..guests import core
from ..manage import firewall as fw
from ..security import rbac
from . import changes, etag
from .ops import operation
from .problems import Problem

CHANGE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                           "object": {"type": "string"}, "notes": {"type": "array"}}}
TEXT = {"type": "string", "maxLength": 1000}
ADDR = {"type": "string", "maxLength": 512}
SHORT = {"type": "string", "maxLength": 200}
RULE_PROPS = {"type": {"type": "string", "maxLength": 8}, "action": {"type": "string", "maxLength": 20},
              "group": {"type": "string", "maxLength": 18}, "macro": {"type": "string", "maxLength": 40},
              "source": ADDR, "dest": ADDR, "proto": {"type": "string", "maxLength": 20}, "dport": SHORT,
              "sport": SHORT, "iface": {"type": "string", "maxLength": 20}, "log": {"type": "string", "maxLength": 8},
              "comment": TEXT, "enable": {"type": "boolean"}}
RULE_BODY = {"type": "object", "additionalProperties": False, "properties": RULE_PROPS}
LIST_BODY = {"type": "object", "additionalProperties": False, "required": ["rules"], "properties": {   # 1.31.0 (IaC)
    "rules": {"type": "array", "maxItems": fw.LIST_MAX, "items": RULE_BODY}}}
LIST_VIEW = {"type": "object", "required": ["rules", "digest"], "properties": {      # read as PUT takes it
    "rules": {"type": "array", "items": RULE_BODY}, "digest": {"type": "string"},
    "platform": {"type": "boolean"}}}
RULE_ADD = {"type": "object", "additionalProperties": False, "properties": {**RULE_PROPS, "last": {"type": "boolean"}}}
MOVE_BODY = {"type": "object", "additionalProperties": False, "required": ["to"],
             "properties": {"to": {"type": "integer", "minimum": 0, "maximum": 9999}}}
OPTIONS_BODY = {"type": "object", "additionalProperties": False,          # as EVI's: an option not given stays
                "properties": {"enable": {"type": "boolean"}, "policy_in": {"type": "string", "maxLength": 8},
                               "policy_out": {"type": "string", "maxLength": 8},
                               "confirm": {"type": "string", "maxLength": 64}}}
COMMENT_BODY = {"type": "object", "additionalProperties": False, "properties": {"comment": TEXT}}
ENTRY_BODY = {"type": "object", "additionalProperties": False, "required": ["cidr"],
              "properties": {"cidr": {"type": "string", "maxLength": 64}, "nomatch": {"type": "boolean"},
                             "comment": TEXT}}
ALIAS_BODY = {"type": "object", "additionalProperties": False, "required": ["cidr"],
              "properties": {"cidr": {"type": "string", "maxLength": 64}, "comment": TEXT}}
EMPTY = {"type": "object", "additionalProperties": False}
NAMED = {"type": "array", "items": {"type": "object"}}
STATE = {"type": "object", "required": ["cluster", "options", "rules", "platform"], "properties": {
    "cluster": {"type": "string"}, "options": {"type": "object"}, "rules": NAMED,
    "digest": {"type": ["string", "null"]}, "platform": {"type": "boolean"}, "groups": NAMED, "ipsets": NAMED,
    "aliases": NAMED, "macros": {"type": "array", "items": {"type": "string"}}}}
GROUP = {"type": "object", "required": ["group", "rules"], "properties": {
    "cluster": {"type": "string"}, "group": {"type": "string"}, "comment": {"type": "string"}, "rules": NAMED,
    "digest": {"type": ["string", "null"]}}}
IPSET = {"type": "object", "required": ["name", "entries"], "properties": {
    "cluster": {"type": "string"}, "name": {"type": "string"}, "comment": {"type": "string"}, "entries": NAMED}}
FLAG = {"type": "boolean"}
LEVEL = {"type": "string", "maxLength": 8}
POLICY = {"type": "string", "maxLength": 8}
NODE_OPTIONS = {"type": "object", "additionalProperties": False,         # as EVI's: an option not given stays
                "properties": {"enable": FLAG, "nosmurfs": FLAG, "tcpflags": FLAG, "log_level_in": LEVEL,
                               "log_level_out": LEVEL}}
GUEST_OPTIONS = {"type": "object", "additionalProperties": False,
                 "properties": {"enable": FLAG, "ipfilter": FLAG, "macfilter": FLAG, "dhcp": FLAG, "ndp": FLAG,
                                "radv": FLAG, "policy_in": POLICY, "policy_out": POLICY, "closed_ok": FLAG}}
NODE_STATE = {"type": "object", "required": ["node", "cluster", "options", "rules"], "properties": {
    "node": {"type": "string"}, "cluster": {"type": "string"}, "options": {"type": "object"}, "rules": NAMED,
    "digest": {"type": ["string", "null"]}}}
GUEST_STATE = {"type": "object", "required": ["cluster", "vmid", "options", "rules", "ipsets", "nics"], "properties": {
    "cluster": {"type": "string"}, "vmid": {"type": "integer"}, "kind": {"type": "string"},
    "options": {"type": "object"}, "rules": NAMED, "digest": {"type": ["string", "null"]}, "ipsets": NAMED,
    "nics": {"type": "array", "items": {"type": "string"}},
    "nics_without_firewall": {"type": "array", "items": {"type": "string"}}, "cluster_enabled": {"type": "boolean"}}}
SUMMARY = {
    "get": "Межсетевой экран кластера: параметры, правила (ETag — дайджест списка), группы, наборы IP, псевдонимы",
    "options": "Межсетевой экран кластера: включить или выключить, политики (не ACCEPT — только при группе платформы "
               "и с именем кластера в confirm)",
    "platform": "Межсетевой экран: группа платформы — узлы и сети платформы, консоль, API, шлюзы VDI; её правило "
                "первым",
    "rules.add": "Межсетевой экран кластера: новое правило (ниже группы платформы; last — в конец списка)",
    "rules.update": "Межсетевой экран кластера: изменить правило по номеру (If-Match — ETag списка правил)",
    "rules.delete": "Межсетевой экран кластера: удалить правило по номеру (If-Match — ETag списка правил)",
    "rules.move": "Межсетевой экран кластера: переместить правило на позицию to (If-Match — ETag списка правил)",
    "rules.list": "Межсетевой экран кластера: список правил целиком (без правила группы платформы — оно первое; ETag)",
    "rules.replace": "Межсетевой экран кластера: заменить список правил целиком (правило группы платформы остаётся "
                     "первым; If-Match — ETag списка)",
    "groups.get": "Группа безопасности: комментарий и правила (ETag — дайджест списка правил)",
    "groups.put": "Группа безопасности: создать или изменить комментарий",
    "groups.delete": "Группа безопасности: удалить (пустую; не группу платформы)",
    "groups.rules.add": "Группа безопасности: новое правило",
    "groups.rules.update": "Группа безопасности: изменить правило по номеру (If-Match — ETag списка правил)",
    "groups.rules.delete": "Группа безопасности: удалить правило по номеру (If-Match — ETag списка правил)",
    "groups.rules.move": "Группа безопасности: переместить правило (If-Match — ETag списка правил)",
    "groups.rules.list": "Группа безопасности: список правил целиком (ETag)",
    "groups.rules.replace": "Группа безопасности: заменить список правил целиком (If-Match — ETag списка)",
    "ipsets.get": "Набор IP: комментарий и адреса",
    "ipsets.put": "Набор IP: создать или изменить комментарий",
    "ipsets.delete": "Набор IP: удалить вместе с адресами (не наборы платформы tulpar-nodes и management)",
    "ipsets.entries.add": "Набор IP: добавить адрес или подсеть (nomatch — исключение)",
    "ipsets.entries.delete": "Набор IP: убрать адрес (в пути — через дефис: 10.50.0.0-24)",
    "aliases.put": "Псевдоним: создать или изменить адрес",
    "aliases.delete": "Псевдоним: удалить",
}
NODE_SUMMARY = {
    "get": "Межсетевой экран узла: параметры и правила (ETag — дайджест списка правил)",
    "options": "Межсетевой экран узла: включить, фильтры smurf и флагов TCP, уровни журнала",
    "rules.add": "Межсетевой экран узла: новое правило (last — в конец списка)",
    "rules.update": "Межсетевой экран узла: изменить правило по номеру (If-Match — ETag списка правил)",
    "rules.delete": "Межсетевой экран узла: удалить правило по номеру (If-Match — ETag списка правил)",
    "rules.move": "Межсетевой экран узла: переместить правило (If-Match — ETag списка правил)",
    "rules.list": "Межсетевой экран узла: список правил целиком (ETag)",
    "rules.replace": "Межсетевой экран узла: заменить список правил целиком (If-Match — ETag списка)",
}
GUEST_SUMMARY = {
    "vms": {
        "get": "ВМ: межсетевой экран — параметры, правила (ETag — дайджест списка), наборы IP, сетевые карты",
        "options": "ВМ: межсетевой экран — включить, политики, фильтры (DROP без разрешающих правил — с closed_ok)",
        "rules.add": "ВМ: межсетевой экран — новое правило (last — в конец списка)",
        "rules.update": "ВМ: межсетевой экран — изменить правило по номеру (If-Match — ETag списка правил)",
        "rules.delete": "ВМ: межсетевой экран — удалить правило по номеру (If-Match — ETag списка правил)",
        "rules.move": "ВМ: межсетевой экран — переместить правило (If-Match — ETag списка правил)",
        "rules.list": "ВМ: межсетевой экран — список правил целиком (ETag)",
        "rules.replace": "ВМ: межсетевой экран — заменить список правил целиком (If-Match — ETag списка)",
        "ipsets.get": "ВМ: набор IP межсетевого экрана и его адреса",
        "ipsets.put": "ВМ: набор IP межсетевого экрана — создать или изменить комментарий (фильтр IP — "
                      "ipfilter-net0 …)",
        "ipsets.delete": "ВМ: набор IP межсетевого экрана — удалить вместе с адресами",
        "ipsets.entries.add": "ВМ: набор IP — добавить адрес или подсеть",
        "ipsets.entries.delete": "ВМ: набор IP — убрать адрес (в пути — через дефис: 10.50.0.0-24)",
    },
    "containers": {
        "get": "Контейнер: межсетевой экран — параметры, правила (ETag — дайджест списка), наборы IP, сетевые карты",
        "options": "Контейнер: межсетевой экран — включить, политики, фильтры (DROP без разрешающих правил — с "
                   "closed_ok)",
        "rules.add": "Контейнер: межсетевой экран — новое правило (last — в конец списка)",
        "rules.update": "Контейнер: межсетевой экран — изменить правило по номеру (If-Match — ETag списка правил)",
        "rules.delete": "Контейнер: межсетевой экран — удалить правило по номеру (If-Match — ETag списка правил)",
        "rules.move": "Контейнер: межсетевой экран — переместить правило (If-Match — ETag списка правил)",
        "rules.list": "Контейнер: межсетевой экран — список правил целиком (ETag)",
        "rules.replace": "Контейнер: межсетевой экран — заменить список правил целиком (If-Match — ETag списка)",
        "ipsets.get": "Контейнер: набор IP межсетевого экрана и его адреса",
        "ipsets.put": "Контейнер: набор IP межсетевого экрана — создать или изменить комментарий",
        "ipsets.delete": "Контейнер: набор IP межсетевого экрана — удалить вместе с адресами",
        "ipsets.entries.add": "Контейнер: набор IP — добавить адрес или подсеть",
        "ipsets.entries.delete": "Контейнер: набор IP — убрать адрес (в пути — через дефис: 10.50.0.0-24)",
    },
}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _b(request: web.Request) -> dict:
    return request.get("body") or {}


def _pos(request: web.Request) -> int:
    raw = request.match_info["pos"]
    if not raw.isdigit() or len(raw) > 4:
        raise Problem(404, "not-found", "нет правила с таким номером")
    return int(raw)


def _where(request: web.Request) -> fw.Where:
    cluster = request.match_info["cluster"]
    group = request.match_info.get("group")
    return fw.Where(cluster, "group", group) if group is not None else fw.Where(cluster, "cluster")


def _change(op_id: str, priv: str, work, obj=lambda m: f"fw:{m['cluster']}"):
    """A change of a firewall by the core: ``await work(env, run, request)`` → its outcome (whose scopes are the
    task's: the cluster's, the node's or the guest's)."""
    async def handler(request: web.Request, call) -> web.Response:
        cluster = request.match_info.get("cluster")

        async def fn(run):
            return await work(_env(request), run, request)
        return await changes.run(request, call, op_id, fn, obj=obj(request.match_info),
                                 scopes=rbac.scopes_of(cluster) if cluster else (), privilege=priv)
    return handler


def _register_rules(prefix: str, rules: str, priv: str, obj, place, summary: dict, *, read_priv: str,
                    read_place) -> None:
    """The rules of a list — the cluster's, a security group's, a node's, a guest's: add, change, delete, move by
    position (``If-Match`` — the list's ETag); 1.31.0 (IaC): the list read and replaced whole. ``await place(env, run,
    request)`` → (where, client, scopes) for a change, ``await read_place(env, caller, request)`` → (where, client) for
    a read: the client None — the core places the cluster's and the groups' rules itself."""
    async def read_list(env, caller, rq):
        where, api = await read_place(env, caller, rq)
        return await fw.rules_list(env, caller, where, api=api)
    operation("GET", rules, id=f"{prefix}.list", etag=True, privilege=read_priv, kind="object", summary=summary["list"],
              response=LIST_VIEW)(_read(read_list))

    async def replace(env, run, rq):
        where, api, scopes = await place(env, run, rq)
        return await fw.rules_replace(env, run.caller, run, where, _b(rq).get("rules") or [],
                                      digest=changes.if_match(rq), api=api, scopes=scopes)
    operation("PUT", rules, id=f"{prefix}.replace", privilege=priv, kind="object", change=True, dry_run=True,
              if_match=True, summary=summary["replace"], body=LIST_BODY,
              response=CHANGE)(_change(f"{prefix}.replace", priv, replace, obj))

    async def add(env, run, rq):
        where, api, scopes = await place(env, run, rq)
        b = _b(rq)
        return await fw.rule_add(env, run.caller, run, where, b, last=bool(b.get("last")), api=api, scopes=scopes)
    operation("POST", rules, id=f"{prefix}.add", privilege=priv, kind="object", change=True, dry_run=True,
              summary=summary["add"], body=RULE_ADD, response=CHANGE)(_change(f"{prefix}.add", priv, add, obj))

    async def update(env, run, rq):
        where, api, scopes = await place(env, run, rq)
        return await fw.rule_update(env, run.caller, run, where, _pos(rq), _b(rq), digest=changes.if_match(rq),
                                    api=api, scopes=scopes)
    operation("PUT", f"{rules}/{{pos}}", id=f"{prefix}.update", privilege=priv, kind="object", change=True,
              dry_run=True, if_match=True, summary=summary["update"], body=RULE_BODY,
              response=CHANGE)(_change(f"{prefix}.update", priv, update, obj))

    async def delete(env, run, rq):
        where, api, scopes = await place(env, run, rq)
        return await fw.rule_delete(env, run.caller, run, where, _pos(rq), digest=changes.if_match(rq), api=api,
                                    scopes=scopes)
    operation("DELETE", f"{rules}/{{pos}}", id=f"{prefix}.delete", privilege=priv, kind="object", change=True,
              dry_run=True, if_match=True, summary=summary["delete"],
              response=CHANGE)(_change(f"{prefix}.delete", priv, delete, obj))

    async def move(env, run, rq):
        where, api, scopes = await place(env, run, rq)
        return await fw.rule_move(env, run.caller, run, where, _pos(rq), int(_b(rq)["to"]),
                                  digest=changes.if_match(rq), api=api, scopes=scopes)
    operation("POST", f"{rules}/{{pos}}/move", id=f"{prefix}.move", privilege=priv, kind="object", change=True,
              dry_run=True, if_match=True, summary=summary["move"], body=MOVE_BODY,
              response=CHANGE)(_change(f"{prefix}.move", priv, move, obj))


def _read(work):
    async def handler(request: web.Request, call) -> web.Response:
        try:
            got = await work(_env(request), changes.caller_of(call), request)
        except core.Refused as exc:
            raise Problem(exc.status, exc.code, exc.detail) from None
        digest = got.get("digest") or got.get("etag")     # a list's digest; an IP set's settings (1.31.0)
        return web.json_response(got, headers={"ETag": f'"{digest}"'} if digest else {})
    return handler


# 1.31.0 (IaC): the settings each object's ETag covers — what its PUT takes
CLUSTER_OPTS = ("enable", "policy_in", "policy_out")
NODE_OPTS = ("enable", "nosmurfs", "tcpflags", "log_level_in", "log_level_out")
GUEST_OPTS = ("enable", "ipfilter", "macfilter", "dhcp", "ndp", "radv", "policy_in", "policy_out")


def _ipset_settings(got: dict) -> dict:
    entries = [{"cidr": e.get("cidr"), "nomatch": bool(e.get("nomatch")), "comment": e.get("comment") or ""}
               for e in got.get("entries") or []]
    return {"comment": got.get("comment") or "", "entries": sorted(entries, key=lambda e: str(e["cidr"]))}


def _alias_settings(row: dict) -> dict:
    return {"cidr": row.get("cidr"), "comment": row.get("comment") or ""}


def _group_settings(row: dict) -> dict:
    return {"comment": row.get("comment") or ""}


def _with_etags(read, opts: tuple[str, ...]):
    """A firewall's read with the ETag of its options (``options_etag``) and, for a cluster, of its aliases and
    security groups (each ``etag``)."""
    async def work(env, caller, rq):
        got = await read(env, caller, rq)
        got["options_etag"] = etag.of(etag.pick(got.get("options") or {}, opts))
        etag.mark(got.get("aliases") or [], _alias_settings)
        etag.mark(got.get("groups") or [], _group_settings)
        return got
    return work


def _guarded(work, current):
    """``work`` after its ``If-Match`` is checked against ``await current(env, caller, rq)`` — the object's settings
    now (None: no such object)."""
    async def guarded(env, run, rq):
        await etag.guard(rq, lambda: current(env, run.caller, rq))
        return await work(env, run, rq)
    return guarded


async def _cluster_options(env, caller, rq):
    return etag.pick((await fw.read(env, caller, rq.match_info["cluster"]))["options"], CLUSTER_OPTS)


async def _alias_now(env, caller, rq):
    rows = (await fw.read(env, caller, rq.match_info["cluster"]))["aliases"]
    row = next((a for a in rows if a.get("name") == rq.match_info["name"]), None)
    return _alias_settings(row) if row else None


async def _group_now(env, caller, rq):
    return _group_settings(await fw.group_read(env, caller, rq.match_info["cluster"], rq.match_info["group"]))


async def _ipset_now(env, caller, rq):
    return _ipset_settings(await fw.ipset_read(env, caller, rq.match_info["cluster"], rq.match_info["name"]))


async def _group_read(env, caller, rq):
    got = await fw.group_read(env, caller, rq.match_info["cluster"], rq.match_info["group"])
    return {**got, "etag": etag.of(_group_settings(got))}       # the ETag header stays the rules' digest


async def _ipset_read(env, caller, rq):
    got = await fw.ipset_read(env, caller, rq.match_info["cluster"], rq.match_info["name"])
    return {**got, "etag": etag.of(_ipset_settings(got))}


def _register() -> None:  # noqa: PLR0915 - one operation after another
    base = "/firewall/{cluster}"
    op_p, platform_p, rule_p, group_p, ipset_p, alias_p = (
        rbac.PLATFORM_OPS[k] for k in ("fw.options", "fw.platform", "fw.rule", "fw.group", "fw.ipset", "fw.alias"))

    operation("GET", base, id="firewall.get",
              etag=True, privilege="network.read", kind="object", summary=SUMMARY["get"],
              response=STATE)(_read(_with_etags(lambda env, caller, rq: fw.read(env, caller, rq.match_info["cluster"]),
                                                CLUSTER_OPTS)))

    async def options(env, run, rq):
        return await fw.options(env, run.caller, run, rq.match_info["cluster"], _b(rq))
    operation("PUT", f"{base}/options", id="firewall.options", privilege=op_p, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["options"], body=OPTIONS_BODY,
              response=CHANGE)(_change("firewall.options", op_p, _guarded(options, _cluster_options)))

    async def platform(env, run, rq):
        return await fw.platform(env, run.caller, run, rq.match_info["cluster"])
    operation("POST", f"{base}/platform", id="firewall.platform", privilege=platform_p, kind="object", change=True,
              dry_run=True, summary=SUMMARY["platform"], body=EMPTY,
              response=CHANGE)(_change("firewall.platform", platform_p, platform))

    # the rules of the cluster and of its security groups: one shape, two places
    async def cluster_place(env, run, rq):
        return _where(rq), None, ()
    async def cluster_read(env, caller, rq):
        return _where(rq), None
    ops = ("add", "update", "delete", "move", "list", "replace")
    _register_rules("firewall.rules", f"{base}/rules", rule_p, lambda m: f"fw:{m['cluster']}", cluster_place,
                    {k: SUMMARY[f"rules.{k}"] for k in ops}, read_priv="network.read", read_place=cluster_read)
    _register_rules("firewall.groups.rules", f"{base}/groups/{{group}}/rules", rule_p,
                    lambda m: f"fw:{m['cluster']}:group:{m['group']}", cluster_place,
                    {k: SUMMARY[f"groups.rules.{k}"] for k in ops}, read_priv="network.read", read_place=cluster_read)

    group = f"{base}/groups/{{group}}"
    group_obj = lambda m: f"fw:{m['cluster']}:group:{m['group']}"  # noqa: E731
    operation("GET", group, id="firewall.groups.get", etag=True, privilege="network.read", kind="object",
              summary=SUMMARY["groups.get"], response=GROUP)(_read(_group_read))

    async def group_put(env, run, rq):
        return await fw.group(env, run.caller, run, rq.match_info["cluster"], rq.match_info["group"], _b(rq))
    operation("PUT", group, id="firewall.groups.put", privilege=group_p, kind="object", change=True, dry_run=True,
              if_match=True, summary=SUMMARY["groups.put"], body=COMMENT_BODY,
              response=CHANGE)(_change("firewall.groups.put", group_p, _guarded(group_put, _group_now), group_obj))

    async def group_delete(env, run, rq):
        return await fw.group(env, run.caller, run, rq.match_info["cluster"], rq.match_info["group"], {},
                              delete=True)
    operation("DELETE", group, id="firewall.groups.delete", privilege=group_p, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["groups.delete"],
              response=CHANGE)(_change("firewall.groups.delete", group_p, _guarded(group_delete, _group_now),
                                       group_obj))

    ipset = f"{base}/ipsets/{{name}}"
    ipset_obj = lambda m: f"fw:{m['cluster']}:ipset:{m['name']}"  # noqa: E731
    operation("GET", ipset, id="firewall.ipsets.get", etag=True, privilege="network.read", kind="object",
              summary=SUMMARY["ipsets.get"], response=IPSET)(_read(_ipset_read))

    async def ipset_put(env, run, rq):
        return await fw.ipset(env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"], _b(rq))
    operation("PUT", ipset, id="firewall.ipsets.put", privilege=ipset_p, kind="object", change=True, dry_run=True,
              if_match=True, summary=SUMMARY["ipsets.put"], body=COMMENT_BODY,
              response=CHANGE)(_change("firewall.ipsets.put", ipset_p, _guarded(ipset_put, _ipset_now), ipset_obj))

    async def ipset_delete(env, run, rq):
        return await fw.ipset(env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"], {}, delete=True)
    operation("DELETE", ipset, id="firewall.ipsets.delete", privilege=ipset_p, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["ipsets.delete"],
              response=CHANGE)(_change("firewall.ipsets.delete", ipset_p, _guarded(ipset_delete, _ipset_now),
                                       ipset_obj))

    async def entry_add(env, run, rq):
        b = _b(rq)
        return await fw.ipset_entry(env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"],
                                    b.get("cidr"), b)
    operation("POST", f"{ipset}/entries", id="firewall.ipsets.entries.add", privilege=ipset_p, kind="object",
              change=True, dry_run=True, if_match=True, summary=SUMMARY["ipsets.entries.add"], body=ENTRY_BODY,
              response=CHANGE)(_change("firewall.ipsets.entries.add", ipset_p, _guarded(entry_add, _ipset_now),
                                       ipset_obj))

    async def entry_delete(env, run, rq):
        return await fw.ipset_entry(env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"],
                                    fw.entry_of(rq.match_info["cidr"]), {}, remove=True)
    operation("DELETE", f"{ipset}/entries/{{cidr}}", id="firewall.ipsets.entries.delete", privilege=ipset_p,
              kind="object", change=True, dry_run=True, if_match=True, summary=SUMMARY["ipsets.entries.delete"],
              response=CHANGE)(_change("firewall.ipsets.entries.delete", ipset_p, _guarded(entry_delete, _ipset_now),
                                       ipset_obj))

    alias = f"{base}/aliases/{{name}}"
    alias_obj = lambda m: f"fw:{m['cluster']}:alias:{m['name']}"  # noqa: E731

    async def alias_put(env, run, rq):
        return await fw.alias(env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"], _b(rq))
    operation("PUT", alias, id="firewall.aliases.put", privilege=alias_p, kind="object", change=True, dry_run=True,
              if_match=True, summary=SUMMARY["aliases.put"], body=ALIAS_BODY,
              response=CHANGE)(_change("firewall.aliases.put", alias_p, _guarded(alias_put, _alias_now), alias_obj))

    async def alias_delete(env, run, rq):
        return await fw.alias(env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"], {}, delete=True)
    operation("DELETE", alias, id="firewall.aliases.delete", privilege=alias_p, kind="object", change=True,
              dry_run=True, if_match=True, summary=SUMMARY["aliases.delete"],
              response=CHANGE)(_change("firewall.aliases.delete", alias_p, _guarded(alias_delete, _alias_now),
                                       alias_obj))


def _register_nodes() -> None:
    base = "/nodes/{node}/firewall"
    op_p, rule_p = rbac.PLATFORM_OPS["fw.options"], rbac.PLATFORM_OPS["fw.rule"]
    obj = lambda m: f"node/{m['node']}"  # noqa: E731
    operation("GET", base, id="nodes.firewall.get", etag=True, privilege="network.read", kind="object",
              summary=NODE_SUMMARY["get"], response=NODE_STATE)(
        _read(_with_etags(lambda env, caller, rq: fw.node_read(env, caller, rq.match_info["node"]), NODE_OPTS)))

    async def options(env, run, rq):
        return await fw.node_options(env, run.caller, run, rq.match_info["node"], _b(rq))
    async def options_now(env, caller, rq):
        return etag.pick((await fw.node_read(env, caller, rq.match_info["node"]))["options"], NODE_OPTS)
    operation("PUT", f"{base}/options", id="nodes.firewall.options", privilege=op_p, kind="object", change=True,
              dry_run=True, if_match=True, summary=NODE_SUMMARY["options"], body=NODE_OPTIONS,
              response=CHANGE)(_change("nodes.firewall.options", op_p, _guarded(options, options_now), obj))

    async def place(env, run, rq):
        return await fw.node_rules(env, run.caller, rq.match_info["node"])

    async def read_place(env, caller, rq):
        cluster, api, _w = fw.node_place(env, caller, rq.match_info["node"], None)
        return fw.Where(cluster, "node", rq.match_info["node"]), api
    _register_rules("nodes.firewall.rules", f"{base}/rules", rule_p, obj, place,
                    {k: NODE_SUMMARY[f"rules.{k}"] for k in ("add", "update", "delete", "move", "list", "replace")},
                    read_priv="network.read", read_place=read_place)


def _register_guests(plural: str, kind: str) -> None:
    base = f"/{plural}/{{cluster}}/{{vmid}}/firewall"
    read = "vm.read" if kind == "qemu" else "container.read"
    guest_p = rbac.PLATFORM_OPS["fw.guest"]
    obj = lambda m: f"{m['cluster']}/{m['vmid']}"  # noqa: E731
    who = GUEST_SUMMARY[plural]

    def cv(rq):
        return rq.match_info["cluster"], rq.match_info["vmid"]

    operation("GET", base, id=f"{plural}.firewall.get", etag=True, privilege=read, kind="object", summary=who["get"],
              response=GUEST_STATE)(_read(_with_etags(
                  lambda env, caller, rq: fw.guest_read(env, caller, *cv(rq), kind=kind), GUEST_OPTS)))

    async def options(env, run, rq):
        return await fw.guest_options(env, run.caller, run, *cv(rq), _b(rq), kind=kind)
    async def options_now(env, caller, rq):
        return etag.pick((await fw.guest_read(env, caller, *cv(rq), kind=kind))["options"], GUEST_OPTS)
    operation("PUT", f"{base}/options", id=f"{plural}.firewall.options", privilege=guest_p, kind="object",
              change=True, dry_run=True, if_match=True, summary=who["options"], body=GUEST_OPTIONS,
              response=CHANGE)(_change(f"{plural}.firewall.options", guest_p, _guarded(options, options_now), obj))

    async def place(env, run, rq):
        return await fw.guest_rules(env, run.caller, *cv(rq), kind=kind)

    async def read_place(env, caller, rq):
        api, g = await fw.guest_place(env, caller, *cv(rq), kind=kind, priv=None)
        return fw.Where(rq.match_info["cluster"], "vm", g), api
    _register_rules(f"{plural}.firewall.rules", f"{base}/rules", guest_p, obj, place,
                    {k: who[f"rules.{k}"] for k in ("add", "update", "delete", "move", "list", "replace")},
                    read_priv=read, read_place=read_place)

    ipset = f"{base}/ipsets/{{name}}"

    async def ipset_get(env, caller, rq):
        guest = await fw.guest_of(env, caller, *cv(rq), kind=kind, change=False)
        got = await fw.ipset_read(env, caller, rq.match_info["cluster"], rq.match_info["name"], guest=guest)
        return {**got, "etag": etag.of(_ipset_settings(got))}

    async def ipset_now(env, caller, rq):
        guest = await fw.guest_of(env, caller, *cv(rq), kind=kind, change=False)
        return _ipset_settings(await fw.ipset_read(env, caller, rq.match_info["cluster"], rq.match_info["name"],
                                                   guest=guest))
    operation("GET", ipset, id=f"{plural}.firewall.ipsets.get", etag=True, privilege=read, kind="object",
              summary=who["ipsets.get"], response=IPSET)(_read(ipset_get))

    def ipset_change(op: str, method: str, path: str, body, run_it):
        async def work(env, run, rq):
            guest = await fw.guest_of(env, run.caller, *cv(rq), kind=kind, change=True)
            return await run_it(env, run, rq, guest)
        operation(method, path, id=f"{plural}.firewall.{op}", privilege=guest_p, kind="object", change=True,
                  dry_run=True, if_match=True, summary=who[op], body=body,
                  response=CHANGE)(_change(f"{plural}.firewall.{op}", guest_p, _guarded(work, ipset_now), obj))

    ipset_change("ipsets.put", "PUT", ipset, COMMENT_BODY, lambda env, run, rq, g: fw.ipset(
        env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"], _b(rq), guest=g))
    ipset_change("ipsets.delete", "DELETE", ipset, None, lambda env, run, rq, g: fw.ipset(
        env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"], {}, delete=True, guest=g))
    ipset_change("ipsets.entries.add", "POST", f"{ipset}/entries", ENTRY_BODY, lambda env, run, rq, g: fw.ipset_entry(
        env, run.caller, run, rq.match_info["cluster"], rq.match_info["name"], _b(rq).get("cidr"), _b(rq), guest=g))
    ipset_change("ipsets.entries.delete", "DELETE", f"{ipset}/entries/{{cidr}}", None,
                 lambda env, run, rq, g: fw.ipset_entry(env, run.caller, run, rq.match_info["cluster"],
                                                        rq.match_info["name"], fw.entry_of(rq.match_info["cidr"]), {},
                                                        remove=True, guest=g))


_register()
_register_nodes()
_register_guests("vms", "qemu")
_register_guests("containers", "lxc")
