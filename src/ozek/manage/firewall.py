# SPDX-License-Identifier: BUSL-1.1
"""The firewall of a cluster, its nodes and its guests (1.27.0, docs/STAGE27.md): the core of the console's «Сеть →
Межсетевой экран» and of the integration API.

The console's checks stay: an inbound policy other than ACCEPT for the cluster only with the platform's group among
its rules (the nodes and the networks of the platform among themselves, the console, the API, the VDI gateways) and the
cluster's name typed in; the platform group's rule neither deleted nor disabled while that policy holds; a new rule of
the cluster below the platform group's; the group ``tulpar-platform`` and the sets ``tulpar-nodes`` and ``management``
are not deleted, nor addresses taken from those sets; a guest's inbound policy other than ACCEPT with no allowing rule
needs an explicit «closed» (``closed_ok``). A rule is addressed by its position, as EVI addresses it: under the digest
of the list it was read from (``If-Match``), a list changed since is refused (412), never another rule changed."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import weakref
from dataclasses import dataclass
from typing import Any

from .. import topology
from ..guests.core import (
    Caller,
    Env,
    Outcome,
    Refused,
    Run,
    changed,
    conflict,
    invalid,
    locate,
    not_found,
    refusal,
    require,
)
from ..pve import PveApiError
from ..security import rbac
from .nodes import _where as node_where  # a node by its name: its cluster, its scopes
from .sdn import _place as place  # the cluster's network: read where the caller may, priv held there
from .sdn import line, norm_cidr

GROUP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,17}$")
IPSET_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,63}$")
ADDR_RE = re.compile(r"^[A-Za-z0-9+./:_,!-]{1,512}$")
PORT_RE = re.compile(r"^[A-Za-z0-9:,-]{1,200}$")
PROTO_RE = re.compile(r"^[a-z0-9-]{1,20}$")
MACRO_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
RIFACE_RE = re.compile(r"^[a-z0-9_.-]{1,20}$")
CIDR_RE = re.compile(r"^[0-9a-fA-F.:]{2,45}(/\d{1,3})?$")
DIGEST_RE = re.compile(r"^[0-9a-f]{40,64}$")
ACTIONS = ("ACCEPT", "DROP", "REJECT")
LOG_LEVELS = ("nolog", "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
RULE_FIELDS = ("macro", "source", "dest", "proto", "dport", "sport", "iface", "log", "comment")
PLATFORM_GROUP = "tulpar-platform"
PLATFORM_IPSET = "tulpar-nodes"
PROTECTED_IPSETS = (PLATFORM_IPSET, "management")
DIRECTIONS = {"in": "входящее", "out": "исходящее", "group": "группа", "forward": "транзитное"}
NODE_FLAGS = ("enable", "nosmurfs", "tcpflags")
GUEST_FLAGS = ("enable", "ipfilter", "macfilter", "dhcp", "ndp", "radv")
LEVELS = ("log_level_in", "log_level_out")
NIC_RE = re.compile(r"^net[0-9]{1,2}$")


@dataclass(frozen=True)
class Where:
    """Whose rules: the cluster's (``owner`` None), a security group's (its name), a node's (its name) or a guest's
    (the guest located by ``ozek.guests.core.locate``)."""
    cluster: str
    scope: str                                   # cluster | group | node | vm
    owner: Any = None

    @property
    def path(self) -> str:
        if self.scope == "cluster":
            return "/cluster/firewall/rules"
        if self.scope == "group":
            return f"/cluster/firewall/groups/{self.owner}"
        if self.scope == "node":
            return f"/nodes/{self.owner}/firewall/rules"
        return f"{guest_base(self.owner)}/firewall/rules"

    @property
    def obj(self) -> str:
        if self.scope == "cluster":
            return f"fw:{self.cluster}"
        if self.scope == "group":
            return f"fw:{self.cluster}:group:{self.owner}"
        if self.scope == "node":
            return f"fw:{self.cluster}:node:{self.owner}"
        return self.owner.obj


def guest_base(g: Any) -> str:
    """A located guest's own path in EVI."""
    return f"/nodes/{g.node}/{g.kind}/{g.vmid}"


# --- rules as the platform takes them --------------------------------------------------------------------------------

def rule_spec(body: dict, *, groups: list[str], scope: str) -> dict[str, Any]:
    """The parameters of a rule from the caller's body — the console's checks and words (the platform checks them
    strictly again). ``enable`` — true unless said otherwise."""
    rtype = str(body.get("type", "in"))
    allowed = ("in", "out", "group") + (("forward",) if scope in ("cluster", "node") else ())
    if scope == "group":
        allowed = ("in", "out")
    if rtype not in allowed:
        raise invalid("направление: " + ", ".join(DIRECTIONS[a] for a in allowed))
    p: dict[str, Any] = {"type": rtype, "enable": 0 if body.get("enable") is False else 1}
    if rtype == "group":
        g = str(body.get("group") or "")
        if g not in groups:
            raise invalid("выберите группу безопасности")
        p["action"] = g
        iface = str(body.get("iface") or "").strip()
        if iface:
            if not RIFACE_RE.fullmatch(iface):
                raise invalid("интерфейс: недопустимое значение")
            p["iface"] = iface
    else:
        action = str(body.get("action") or "")
        if action not in ACTIONS:
            raise invalid("действие: ACCEPT, DROP или REJECT")
        p["action"] = action
        for key, rx, what in (("macro", MACRO_RE, "макрос"), ("source", ADDR_RE, "источник"),
                              ("dest", ADDR_RE, "назначение"), ("proto", PROTO_RE, "протокол"),
                              ("dport", PORT_RE, "порт назначения"), ("sport", PORT_RE, "порт источника"),
                              ("iface", RIFACE_RE, "интерфейс")):
            v = str(body.get(key) or "").strip()
            if v:
                if not rx.fullmatch(v):
                    raise invalid(f"{what}: недопустимое значение")
                p[key] = v
        if (p.get("dport") or p.get("sport")) and not p.get("proto") and not p.get("macro"):
            raise invalid("порт указывается вместе с протоколом (tcp, udp) или макросом")
        lvl = str(body.get("log") or "nolog")
        if lvl not in LOG_LEVELS:
            raise invalid("уровень журнала")
        if lvl != "nolog":
            p["log"] = lvl
    comment = line(body.get("comment"))
    if comment:
        p["comment"] = comment
    return p


def rule_body(rule: dict) -> dict[str, Any]:
    """A rule as EVI keeps it in the shape :func:`rule_spec` takes — what ``PUT …/rules`` takes back unchanged
    (1.31.0, IaC): a group's rule names its group in ``group``, ``enable`` is true or false, an empty field and the log
    level ``nolog`` are left out."""
    out: dict[str, Any] = {"type": rule.get("type")}
    out["group" if rule.get("type") == "group" else "action"] = rule.get("action")
    for k in RULE_FIELDS:
        v = rule.get(k)
        if v not in (None, "") and not (k == "log" and v == "nolog"):
            out[k] = str(v)
    out["enable"] = on(rule.get("enable"))
    return out


def entry_of(key: Any) -> str:
    """The API's name of an IP set's address («10.50.0.0-24», «10.10.0.11») → its address or subnet."""
    key = str(key or "")
    addr, dash, mask = key.rpartition("-")
    return f"{addr}/{mask}" if dash and mask.isdigit() else key


def has_platform(rules: list[dict] | None) -> bool:
    return any(r.get("type") == "group" and r.get("action") == PLATFORM_GROUP and r.get("enable") and
               not r.get("iface") for r in rules or [])


def digest_of(rules: list[dict] | None) -> str | None:
    """The digest of a list of rules as EVI gives it (each rule carries its file's)."""
    return next((str(r["digest"]) for r in rules or [] if DIGEST_RE.fullmatch(str(r.get("digest") or ""))), None)


def platform_networks(cfg: dict) -> list[str]:
    """The networks of the platform (management, Ceph, corosync links, migration…) and the addresses of all nodes of
    the site (other clusters too: the SDN fabric, joined clusters)."""
    nets: list[str] = []
    for value in (cfg.get("network") or {}).values():
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict) and item.get("cidr"):
                nets.append(str(item["cidr"]))
    nets += [n["ip"] for n in topology.nodes(cfg) if n.get("ip")]
    return list(dict.fromkeys(nets))


def platform_rules(cfg: dict) -> list[dict[str, Any]]:
    vdi = cfg.get("vdi") or {}
    rules: list[dict[str, Any]] = [
        {"type": "in", "action": "ACCEPT", "source": f"+{PLATFORM_IPSET}", "comment": "узлы и сети платформы"},
        {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "8443", "comment": "консоль Ozek"},
        {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "5480", "comment": "сервисная консоль Ozek"},
        {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "8450:8499",
         "comment": "веб-управление прикладным ПО в консоли"}]
    # 1.24.0: the integration API — from the networks the seed opens it to (by default the management network)
    api = cfg.get("api") or {}
    allow = api.get("allow") or [((cfg.get("network") or {}).get("management") or {}).get("cidr")]
    rules.append({"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": str(api.get("port") or 8444),
                  "source": ",".join(str(x) for x in allow if x), "comment": "API Tulpar"})
    # 1.29.0: the data channel of backup sessions (tulpar backup-ext on the VM's node) — to whom the API is open
    rules.append({"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "10810:10869",
                  "source": ",".join(str(x) for x in allow if x),
                  "comment": "канал данных сторонних СРК (сеансы резервного копирования)"})
    for key, title, default in (("gateway", "шлюз SPICE VDI", 3129), ("rdp_gateway", "шлюз RDP VDI", 3389)):
        gw = vdi.get(key) or {}
        if vdi.get("enabled") and gw.get("enabled"):
            rules.append({"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": str(gw.get("port") or default),
                          "comment": title})
    return rules


# --- where and who ---------------------------------------------------------------------------------------------------

async def get(api: Any, path: str, default: Any = None, **params: Any) -> Any:
    try:
        got = await api.get(path, **params)
    except (PveApiError, ValueError) as exc:
        raise refusal(exc) from None
    return default if got is None else got


async def lists(api: Any) -> dict[str, Any]:
    """The cluster's security groups, IP sets, aliases and macros (the names the rules refer to)."""
    groups = await get(api, "/cluster/firewall/groups", [])
    ipsets = await get(api, "/cluster/firewall/ipset", [])
    aliases = await get(api, "/cluster/firewall/aliases", [])
    macros = await get(api, "/cluster/firewall/macros", [])
    return {"groups": [{"name": g.get("group"), "comment": g.get("comment") or ""} for g in groups if g.get("group")],
            "ipsets": [{"name": s.get("name"), "comment": s.get("comment") or ""} for s in ipsets if s.get("name")],
            "aliases": [{"name": a.get("name"), "cidr": a.get("cidr"), "comment": a.get("comment") or ""}
                        for a in aliases if a.get("name")],
            "macros": sorted((m.get("macro") for m in macros if m.get("macro")), key=str.lower)}


async def group_names(api: Any) -> list[str]:
    return [g.get("group") for g in await get(api, "/cluster/firewall/groups", []) if g.get("group")]


# --- reads -----------------------------------------------------------------------------------------------------------

async def read(env: Env, caller: Caller, cluster: str) -> dict[str, Any]:
    """The cluster's firewall: its options, its rules (with their positions) and their digest, the security groups,
    IP sets, aliases and macros; ``platform`` — the platform's group is among the rules."""
    _cfg, api, _w = place(env, caller, cluster, None)
    options = await get(api, "/cluster/firewall/options", {})
    rules = await get(api, "/cluster/firewall/rules", [])
    return {"cluster": cluster, "options": options, "rules": [_public(r) for r in rules], "digest": digest_of(rules),
            "platform": has_platform(rules), **await lists(api)}


async def group_read(env: Env, caller: Caller, cluster: str, name: str) -> dict[str, Any]:
    _cfg, api, _w = place(env, caller, cluster, None)
    if not GROUP_RE.fullmatch(str(name)):
        raise not_found("нет такой группы безопасности")
    groups = await get(api, "/cluster/firewall/groups", [])
    g = next((x for x in groups if x.get("group") == name), None)
    if g is None:
        raise not_found("нет такой группы безопасности")
    rules = await get(api, f"/cluster/firewall/groups/{name}", [])
    return {"cluster": cluster, "group": name, "comment": g.get("comment") or "", "rules": [_public(r) for r in rules],
            "digest": digest_of(rules)}


async def ipset_read(env: Env, caller: Caller, cluster: str, name: str, *, guest: Any = None) -> dict[str, Any]:
    """An IP set of the cluster (or of a guest: ``guest`` — the ``(client, guest)`` pair) with its addresses."""
    if guest is None:
        _cfg, api, _w = place(env, caller, cluster, None)
        base = "/cluster/firewall/ipset"
    else:
        api, base = guest[0], f"{guest_base(guest[1])}/firewall/ipset"
    if not IPSET_RE.fullmatch(str(name)):
        raise not_found("нет такого набора IP")
    s = next((x for x in await get(api, base, []) if x.get("name") == name), None)
    if s is None:
        raise not_found("нет такого набора IP")
    entries = await get(api, f"{base}/{name}", [])
    return {"cluster": cluster, "name": name, "comment": s.get("comment") or "",
            "entries": [_public(e) for e in entries]}


def _public(rule: dict) -> dict:
    return {k: v for k, v in rule.items() if k != "digest"}


# --- options and the platform's group --------------------------------------------------------------------------------

def on(value: Any) -> bool:
    """An option of EVI as it reads (1, "1", True) — on."""
    return str(value).strip().lower() in ("1", "true")


def given(body: dict, flags: tuple[str, ...], *, policies: tuple[str, ...] = (),
          levels: tuple[str, ...] = ()) -> dict[str, Any]:
    """The options a caller gives, as EVI takes them (an option not given stays as it is): flags 1/0, policies and
    levels of the journal checked; 400 when nothing is given."""
    out: dict[str, Any] = {k: 1 if body[k] else 0 for k in flags if k in body}
    for k in policies:
        if k in body:
            if str(body[k]) not in ACTIONS:
                raise invalid("политика: ACCEPT, DROP или REJECT")
            out[k] = str(body[k])
    for k in levels:
        if k in body:
            if str(body[k]) not in LOG_LEVELS:
                raise invalid("уровень журнала")
            out[k] = str(body[k])
    if not out:
        names = ", ".join((*flags, *policies, *levels))
        raise invalid(f"не задан ни один из параметров: {names}")
    return out


async def options(env: Env, caller: Caller, run: Run, cluster: str, body: dict) -> Outcome:
    """The cluster's firewall on or off, its policies — what is given (EVI's defaults: off, DROP in, ACCEPT out). The
    firewall on with a policy other than ACCEPT: the platform's group among the rules and the cluster's name typed in
    (``confirm``)."""
    _cfg, api, where = place(env, caller, cluster, rbac.PLATFORM_OPS["fw.options"])
    change = given(body, ("enable",), policies=("policy_in", "policy_out"))
    cur = await get(api, "/cluster/firewall/options", {})
    enable = on(change.get("enable", cur.get("enable", 0)))
    pin = change.get("policy_in", cur.get("policy_in") or "DROP")
    pout = change.get("policy_out", cur.get("policy_out") or "ACCEPT")
    if enable and (pin != "ACCEPT" or pout != "ACCEPT"):
        rules = await get(api, "/cluster/firewall/rules", [])
        if not has_platform(rules):
            raise conflict(f"политика {pin if pin != 'ACCEPT' else pout} закроет узлы: сначала добавьте группу "
                           "платформы (кнопка «Группа платформы») — она пропускает узлы и сети платформы между собой, "
                           "консоль и шлюзы VDI")
        if str(body.get("confirm") or "").strip() != cluster:
            raise invalid(f"для политики, отличной от ACCEPT, введите имя кластера «{cluster}» в поле подтверждения")
    await run.call(cluster, "network.fw.options", f"fw:{cluster}", "PUT", "/cluster/firewall/options", **change)
    return Outcome(message=f"Межсетевой экран кластера включён (входящая политика {pin})." if enable else
                   "Межсетевой экран кластера выключен.", obj=f"fw:{cluster}", scopes=where, cluster=cluster)


async def platform(env: Env, caller: Caller, run: Run, cluster: str) -> Outcome:
    """The platform's group (before any DROP policy): the nodes and networks of the platform among themselves, the
    console, the API, the VDI gateways; its rule goes first in the rules of the cluster."""
    cfg, api, where = place(env, caller, cluster, rbac.PLATFORM_OPS["fw.platform"])
    obj = f"fw:{cluster}"
    sets = {s.get("name") for s in await get(api, "/cluster/firewall/ipset", [])}
    have: set = set()
    if PLATFORM_IPSET not in sets:
        await run.call(cluster, "network.fw.ipset.create", obj, "POST", "/cluster/firewall/ipset", name=PLATFORM_IPSET,
                       comment="Tulpar: узлы и сети платформы")
    else:
        have = {norm_cidr(e.get("cidr")) for e in await get(api, f"/cluster/firewall/ipset/{PLATFORM_IPSET}", [])}
    for c in platform_networks(cfg):
        if norm_cidr(c) not in have:
            await run.call(cluster, "network.fw.ipset.add", obj, "POST", f"/cluster/firewall/ipset/{PLATFORM_IPSET}",
                           cidr=c, comment="платформа")
    groups = await group_names(api)
    current: list[dict] = []
    if PLATFORM_GROUP not in groups:
        await run.call(cluster, "network.fw.group.create", obj, "POST", "/cluster/firewall/groups",
                       group=PLATFORM_GROUP, comment="Tulpar: платформа, консоль, шлюзы VDI")
    else:
        current = await get(api, f"/cluster/firewall/groups/{PLATFORM_GROUP}", [])
    sig = {(r.get("type"), r.get("action"), r.get("source"), r.get("proto"), r.get("dport")) for r in current}
    for r in platform_rules(cfg):
        if (r["type"], r["action"], r.get("source"), r.get("proto"), r.get("dport")) not in sig:
            await run.call(cluster, "network.fw.rule.add", obj, "POST", f"/cluster/firewall/groups/{PLATFORM_GROUP}",
                           enable=1, **r)
    rules = await get(api, "/cluster/firewall/rules", [])
    mine = [r for r in rules if r.get("type") == "group" and r.get("action") == PLATFORM_GROUP]
    if not mine:
        await run.call(cluster, "network.fw.rule.add", obj, "POST", "/cluster/firewall/rules", type="group",
                       action=PLATFORM_GROUP, enable=1, comment="Tulpar: платформа")     # a new rule goes first
    else:
        if not mine[0].get("enable"):
            await run.call(cluster, "network.fw.rule.update", obj, "PUT", f"/cluster/firewall/rules/{mine[0]['pos']}",
                           enable=1)
        if mine[0].get("pos") != 0:     # moveto ignores the other parameters of the call
            await run.call(cluster, "network.fw.rule.move", obj, "PUT", f"/cluster/firewall/rules/{mine[0]['pos']}",
                           moveto=0)
    return Outcome(message=f"Группа «{PLATFORM_GROUP}» и набор «{PLATFORM_IPSET}» на месте, правило группы — первым в "
                           "правилах кластера.", obj=obj, scopes=where, cluster=cluster)


# --- rules -----------------------------------------------------------------------------------------------------------

async def _policy_closes(api: Any) -> bool:
    """The cluster's firewall is on under an inbound policy other than ACCEPT: the platform group's rule keeps the
    hosts open."""
    opts = await get(api, "/cluster/firewall/options", {})
    return bool(opts.get("enable")) and (opts.get("policy_in") or "DROP") != "ACCEPT"


async def _closes_hosts(api: Any, pos: int) -> bool:
    """Deleting or disabling the rule at ``pos`` would leave the hosts closed (a non-ACCEPT policy and no other enabled
    rule of the platform group)."""
    if not await _policy_closes(api):
        return False
    rules = await get(api, "/cluster/firewall/rules", [])
    return not has_platform([r for r in rules if r.get("pos") != pos])


def _lets_the_platform_in(p: dict) -> bool:
    """A rule as given is the platform group's as :func:`has_platform` counts it: the group, enabled, on every
    interface."""
    return p.get("type") == "group" and p.get("action") == PLATFORM_GROUP and bool(p.get("enable")) \
        and not p.get("iface")


# 1.31.0 (final review of IaC stage 1): one change of a rule list at a time in this process — the replace of a list and
# a change by position read the list's digest and write under one lock: a second apply of the same list (a pipeline
# retried while the first runs, the console meanwhile) waits and finds its ETag stale instead of mixing its calls in
_LISTS: weakref.WeakKeyDictionary[Any, dict[tuple[str, str], asyncio.Lock]] = weakref.WeakKeyDictionary()


def _serial(env: Env, where: Where) -> asyncio.Lock:
    """The lock of one list of rules (a cluster's, a group's, a node's, a guest's) in this application."""
    locks = _LISTS.setdefault(env.app, {})
    return locks.setdefault((where.cluster, where.path), asyncio.Lock())


async def _rules_of(api: Any, where: Where, pos: int | None, digest: str | None) -> list[dict]:
    """The list the position is in: a caller's digest of another list is refused at once (412) — the list's own
    (:func:`list_digest`, what its read gives) or EVI's of its file (the firewall's read); a position past its end is
    404."""
    rules = await get(api, where.path, [])
    read = digest_of(rules)
    if digest and digest != "*" and digest != list_digest(where, rules) and digest != read:
        raise changed()
    if pos is not None and not 0 <= pos < len(rules):
        raise not_found("нет правила с таким номером")
    return rules


def _digest(digest: str | None) -> dict[str, str]:
    return {"digest": digest} if digest and DIGEST_RE.fullmatch(digest) else {}


def _check_scope(where: Where) -> None:
    if where.scope == "group" and not GROUP_RE.fullmatch(str(where.owner)):
        raise not_found("нет такой группы безопасности")


async def _groups_for(api: Any, where: Where) -> list[str]:
    names = await group_names(api)
    if where.scope == "group" and where.owner not in names:
        raise not_found("нет такой группы безопасности")
    return names


async def rule_add(env: Env, caller: Caller, run: Run, where: Where, body: dict, *, last: bool = False,
                   api: Any = None, scopes: tuple[str, ...] = ()) -> Outcome:
    """A new rule: the platform puts it first; the cluster's goes below the platform group's, or last when asked."""
    api, scopes = await _rules_place(env, caller, where, api, scopes)
    _check_scope(where)
    p = rule_spec(body, groups=await _groups_for(api, where), scope=where.scope)
    async with _serial(env, where):         # added and moved in place before another change of the list
        await run.call(where.cluster, "network.fw.rule.add", where.obj, "POST", where.path, **p)
        if not run.dry:
            rules = await get(api, where.path, [])
            to = len(rules) if last else next(
                (i + 1 for i, r in enumerate(rules) if i > 0 and r.get("type") == "group" and
                 r.get("action") == PLATFORM_GROUP and where.scope == "cluster"), None)
            if to is not None and len(rules) > 1:
                await run.call(where.cluster, "network.fw.rule.move", where.obj, "PUT", f"{where.path}/0", moveto=to)
    return Outcome(message="Правило сохранено.", obj=where.obj, scopes=scopes, cluster=where.cluster)


async def rule_update(env: Env, caller: Caller, run: Run, where: Where, pos: int, body: dict, *,
                      digest: str | None = None, api: Any = None, scopes: tuple[str, ...] = ()) -> Outcome:
    api, scopes = await _rules_place(env, caller, where, api, scopes)
    _check_scope(where)
    p = rule_spec(body, groups=await _groups_for(api, where), scope=where.scope)
    async with _serial(env, where):
        await _rules_of(api, where, pos, digest)
        # the final review of 1.27.0: the platform group's rule changed into another (enabled) rule closes the nodes as
        # its deletion does
        if where.scope == "cluster" and not _lets_the_platform_in(p) and await _closes_hosts(api, pos):
            if not p.get("enable") and p.get("type") == "group" and p.get("action") == PLATFORM_GROUP:
                raise conflict("правило группы платформы нельзя выключить при входящей политике DROP/REJECT")
            raise conflict("это правило группы платформы при входящей политике DROP/REJECT — без него узлы закроются. "
                           "Сначала верните политику ACCEPT")
        cleared = [k for k in RULE_FIELDS if k not in p]          # an emptied field is removed from the rule
        await run.call(where.cluster, "network.fw.rule.update", where.obj, "PUT", f"{where.path}/{pos}", **p,
                       **({"delete": ",".join(cleared)} if cleared else {}), **_digest(digest))
    return Outcome(message="Правило сохранено.", obj=where.obj, scopes=scopes, cluster=where.cluster)


async def rule_delete(env: Env, caller: Caller, run: Run, where: Where, pos: int, *, digest: str | None = None,
                      api: Any = None, scopes: tuple[str, ...] = ()) -> Outcome:
    api, scopes = await _rules_place(env, caller, where, api, scopes)
    _check_scope(where)
    async with _serial(env, where):
        await _rules_of(api, where, pos, digest)
        if where.scope == "cluster" and await _closes_hosts(api, pos):
            raise conflict("это правило группы платформы при входящей политике DROP/REJECT — без него узлы закроются. "
                           "Сначала верните политику ACCEPT")
        await run.call(where.cluster, "network.fw.rule.delete", where.obj, "DELETE", f"{where.path}/{pos}",
                       **_digest(digest))
    return Outcome(message="Правило удалено.", obj=where.obj, scopes=scopes, cluster=where.cluster)


async def rule_move(env: Env, caller: Caller, run: Run, where: Where, pos: int, to: int, *,
                    digest: str | None = None, api: Any = None, scopes: tuple[str, ...] = ()) -> Outcome:
    api, scopes = await _rules_place(env, caller, where, api, scopes)
    _check_scope(where)
    async with _serial(env, where):
        rules = await _rules_of(api, where, pos, digest)
        if not 0 <= to <= len(rules):
            raise invalid("неверная позиция правила")
        await run.call(where.cluster, "network.fw.rule.move", where.obj, "PUT", f"{where.path}/{pos}", moveto=to,
                       **_digest(digest))
    return Outcome(message="Правило перемещено.", obj=where.obj, scopes=scopes, cluster=where.cluster)


async def _rules_place(env: Env, caller: Caller, where: Where, api: Any,
                       scopes: tuple[str, ...]) -> tuple[Any, tuple[str, ...]]:
    """The cluster's and its groups' rules: ``network.firewall.rule`` at the cluster; a node's and a guest's are placed
    by their callers (``api``, ``scopes`` given)."""
    if api is not None:
        return api, scopes
    _cfg, api, where_ = place(env, caller, where.cluster, rbac.PLATFORM_OPS["fw.rule"])
    return api, where_



# --- 1.31.0 (IaC): a list of rules read and replaced whole ---------------------------------------------------------

LIST_MAX = 500              # rules in a list the API takes whole (its body's schema, for the console's calls too)


def _platform_first(rule: dict) -> bool:
    """The platform group's rule on every interface — the one Tulpar puts first (``POST /firewall/{cluster}/platform``);
    standing first, enabled or not, it is outside the cluster's list."""
    return rule.get("type") == "group" and rule.get("action") == PLATFORM_GROUP and not rule.get("iface")


def list_view(where: Where, rules: list[dict]) -> dict[str, Any]:
    """A list of rules as EVI gives it, in the shape its read answers: the rules as ``PUT`` takes them
    (:func:`rule_body`) and, for the cluster, whether the platform group's rule stands first (outside the list)."""
    out: dict[str, Any] = {}
    if where.scope == "cluster":
        out["platform"] = bool(rules) and _platform_first(rules[0])
        rules = rules[1:] if out["platform"] else rules
    out["rules"] = [rule_body(r) for r in rules]
    return out


def list_digest(where: Where, rules: list[dict]) -> str:
    """A list's ETag (1.31.0, IaC): the SHA-1 of its read (:func:`list_view`). EVI's digest is its file's — the
    cluster's rules, every security group, the options, IP sets and aliases share cluster.fw, a guest's rules the rest
    of its file — so an apply changing two lists found the second stale; and a list without rules has none (the lab,
    job iac31-002)."""
    raw = json.dumps(list_view(where, rules), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha1(raw.encode("utf-8"), usedforsecurity=False).hexdigest()


async def rules_list(env: Env, caller: Caller, where: Where, *, api: Any = None) -> dict[str, Any]:
    """A list of rules as IaC reads it: the rules in order, each in the shape ``PUT`` takes (:func:`rule_body`), and the
    list's digest (its ETag);
    for the cluster ``platform`` — the platform group's rule stands first and is not in the list. The cluster's and
    its groups' lists are read where the caller may read the network; a node's and a guest's are placed for reading by
    their callers (``api`` given)."""
    if api is None:
        _cfg, api, _w = place(env, caller, where.cluster, None)
        if where.scope == "group":
            _check_scope(where)
            await _groups_for(api, where)
    rules = await get(api, where.path, [])
    return {"digest": list_digest(where, rules), **list_view(where, rules)}


UNCARRIED = ("icmp-type",)         # a rule's fields EVI has and the API does not: a list replaced whole clears them


def _same(have: dict, want: dict, groups: list[str], scope: str) -> bool:
    """A rule as EVI has it is the one wanted: compared as the console's checks would write it; one carrying a field the
    list does not (:data:`UNCARRIED`) is not."""
    if any(have.get(k) not in (None, "") for k in UNCARRIED):
        return False
    try:
        return rule_spec(rule_body(have), groups=groups, scope=scope) == want
    except Refused:            # a rule the checks would not write (its group since deleted) is not the one wanted
        return False


def _evi_params(rule: dict) -> dict[str, Any]:
    """A rule as EVI keeps it, as the parameters that write it again (a list put back after a refusal)."""
    out = {k: str(rule[k]) for k in ("type", "action", *RULE_FIELDS, *UNCARRIED) if rule.get(k) not in (None, "")}
    return {**out, "enable": 1 if on(rule.get("enable")) else 0}


def _list_calls(where: Where, have: list[dict], offset: int, want: list[dict], same, clear) -> list[tuple]:
    """The calls that make ``have`` (EVI's rules from position ``offset``) into ``want`` (the parameters of each rule)
    in an order that keeps a list in place at every moment: a changed rule changed in place (``clear(have, want)`` —
    the fields it loses), a new one added — EVI puts it first — and moved to the end, the rules past the new end deleted
    from the end. → [(what, method, path, params)]."""
    calls: list[tuple] = []
    for i, w in enumerate(want):
        at = i + offset
        if i < len(have):
            if not same(have[i], w):
                cleared = clear(have[i], w)
                calls.append(("network.fw.rule.update", "PUT", f"{where.path}/{at}",
                              {**w, **({"delete": ",".join(cleared)} if cleared else {})}))
        else:
            calls.append(("network.fw.rule.add", "POST", where.path, dict(w)))
            calls.append(("network.fw.rule.move", "PUT", f"{where.path}/0", {"moveto": at + 1}))
    calls += [("network.fw.rule.delete", "DELETE", f"{where.path}/{pos}", {})
              for pos in reversed(range(len(want) + offset, len(have) + offset))]
    return calls


async def _put_back(run: Run, api: Any, where: Where, rules: list[dict]) -> bool:
    """The list as it was before a replace EVI refused midway (the whole list, its first rule too: a rule added and
    not yet moved stands before the platform's). → whether EVI took it back."""
    try:
        now = await get(api, where.path, [])
        for what, method, path, params in _list_calls(
                where, now, 0, [_evi_params(r) for r in rules], lambda h, w: _evi_params(h) == w,
                lambda h, w: [k for k in (*RULE_FIELDS, *UNCARRIED) if h.get(k) not in (None, "") and k not in w]):
            await run.call(where.cluster, what, where.obj, method, path, **params)
    except Refused:
        return False
    return True


async def rules_replace(env: Env, caller: Caller, run: Run, where: Where, rules: list[dict], *,
                        digest: str | None = None, api: Any = None, scopes: tuple[str, ...] = ()) -> Outcome:
    """The list of rules made ``rules`` in an order that keeps a list in place at every moment (:func:`_list_calls`);
    the cluster's platform rule stays first, outside the list. Before any call: a bad rule — 400, a stale ``digest`` —
    412, a list that drops the platform group's last rule under the inbound policy DROP/REJECT — 409 (as
    :func:`rule_delete`). EVI has no call for a whole list: a call per rule, and a refusal midway puts the list back
    as it was — all or nothing for the caller (a list not put back is said)."""
    api, scopes = await _rules_place(env, caller, where, api, scopes)
    _check_scope(where)
    groups = await _groups_for(api, where)
    want = [rule_spec(r, groups=groups, scope=where.scope) for r in rules]
    if where.scope == "cluster" and want and _platform_first(want[0]):
        raise invalid("правило группы платформы Tulpar ставит первым сам (POST …/platform) — в список его не включают")
    async with _serial(env, where):         # the digest read and the calls made before another change of the list
        current = await _rules_of(api, where, None, digest)
        offset = 1 if where.scope == "cluster" and current and _platform_first(current[0]) else 0
        if where.scope == "cluster" and has_platform(current) and not has_platform(current[:offset] + want) \
                and await _policy_closes(api):
            raise conflict("список без правила группы платформы при входящей политике DROP/REJECT закроет узлы — "
                           "оставьте правило в списке или сначала верните политику ACCEPT")
        calls = _list_calls(where, current[offset:], offset, want, lambda h, w: _same(h, w, groups, where.scope),
                            lambda h, w: [k for k in RULE_FIELDS if k not in w] +
                            [k for k in UNCARRIED if h.get(k) not in (None, "")])
        for n, (what, method, path, params) in enumerate(calls):
            try:
                await run.call(where.cluster, what, where.obj, method, path, **params)
            except Refused as exc:
                if not n:
                    raise
                back = await _put_back(run, api, where, current)
                raise Refused(exc.status, exc.code, f"{exc.detail} — список правил возвращён к прежнему" if back else
                              f"{exc.detail} — список правил изменён частично: прочитайте его и повторите",
                              **exc.extra) from None
    return Outcome(message="Список правил сохранён.", obj=where.obj, scopes=scopes, cluster=where.cluster)


# --- security groups, IP sets, aliases -------------------------------------------------------------------------------

async def group(env: Env, caller: Caller, run: Run, cluster: str, name: str, body: dict, *,
                delete: bool = False) -> Outcome:
    _cfg, api, where = place(env, caller, cluster, rbac.PLATFORM_OPS["fw.group"])
    if not GROUP_RE.fullmatch(str(name)):
        raise invalid("имя группы: латиница, цифры, «_», «-», 2–18 символов, с буквы")
    obj = f"fw:{cluster}:group:{name}"
    names = await group_names(api)
    if delete:
        if name == PLATFORM_GROUP:
            raise conflict("группу платформы не удаляют из консоли и API: на ней держится доступ к узлам")
        if name not in names:
            raise not_found("нет такой группы безопасности")
        if await get(api, f"/cluster/firewall/groups/{name}", []):
            raise conflict(f"в группе «{name}» есть правила — сначала удалите их (платформа удаляет только пустую "
                           "группу)")
        await run.call(cluster, "network.fw.group.delete", obj, "DELETE", f"/cluster/firewall/groups/{name}")
        return Outcome(message=f"Группа безопасности «{name}» удалена.", obj=obj, scopes=where, cluster=cluster)
    comment = line(body.get("comment")) or None
    if name in names:              # the platform: «rename» to the same name updates the comment of one there
        await run.call(cluster, "network.fw.group.update", obj, "POST", "/cluster/firewall/groups", group=name,
                       rename=name, comment=comment or "")
    else:
        await run.call(cluster, "network.fw.group.create", obj, "POST", "/cluster/firewall/groups", group=name,
                       comment=comment)
    return Outcome(message=f"Группа безопасности «{name}» сохранена.", obj=obj, scopes=where, cluster=cluster)


async def _ipset_base(env: Env, caller: Caller, cluster: str, guest: Any) -> tuple[Any, tuple[str, ...], str, str]:
    """(the EVI client, the scopes, the IP sets' path, the journal's prefix): the cluster's (``network.firewall.ipset``
    at the cluster) or a guest's (``vm.config.firewall`` at its scopes)."""
    if guest is None:
        _cfg, api, where = place(env, caller, cluster, rbac.PLATFORM_OPS["fw.ipset"])
        return api, where, "/cluster/firewall/ipset", "network.fw.ipset"
    api, g = guest
    return api, g.scopes, f"{guest_base(g)}/firewall/ipset", "network.fw.vm.ipset"


async def ipset(env: Env, caller: Caller, run: Run, cluster: str, name: str, body: dict, *, delete: bool = False,
                guest: Any = None) -> Outcome:
    """A set of the cluster's (or of a guest's: ``guest`` — ``(api, located guest)``): create, its comment, delete."""
    api, where, base, act = await _ipset_base(env, caller, cluster, guest)
    if not IPSET_RE.fullmatch(str(name)):
        raise invalid("имя набора: латиница, цифры, «_», «-», с буквы (для фильтра IP — ipfilter-net0 …)"
                      if guest is not None else "имя набора: латиница, цифры, «_», «-», с буквы")
    obj = guest[1].obj if guest is not None else f"fw:{cluster}:ipset:{name}"
    names = {s.get("name") for s in await get(api, base, [])}
    if delete:
        if guest is None and name in PROTECTED_IPSETS:
            raise conflict(f"набор «{name}» удерживает доступ к узлам — его не удаляют из консоли и API")
        if name not in names:
            raise not_found("нет такого набора IP")
        await run.call(cluster, f"{act}.delete", obj, "DELETE", f"{base}/{name}", force=1)
        return Outcome(message=f"Набор IP «{name}» удалён.", obj=obj, scopes=where, cluster=cluster)
    comment = line(body.get("comment")) or None
    if name in names:
        await run.call(cluster, f"{act}.update", obj, "POST", base, name=name, rename=name, comment=comment or "")
    else:
        await run.call(cluster, f"{act}.create", obj, "POST", base, name=name, comment=comment)
    return Outcome(message=f"Набор IP «{name}» сохранён.", obj=obj, scopes=where, cluster=cluster)


async def ipset_entry(env: Env, caller: Caller, run: Run, cluster: str, name: str, cidr: str, body: dict, *,
                      remove: bool = False, guest: Any = None) -> Outcome:
    api, where, base, _act = await _ipset_base(env, caller, cluster, guest)
    act = "network.fw.ipset"                    # the console's journal: one action for the addresses of any set
    obj = guest[1].obj if guest is not None else f"fw:{cluster}:ipset:{name}"
    if not IPSET_RE.fullmatch(str(name)):
        raise not_found("нет такого набора IP")
    cidr = str(cidr or "").strip()
    if not CIDR_RE.fullmatch(cidr) or norm_cidr(cidr) is None:
        raise invalid("адрес или подсеть")
    if remove:
        if guest is None and name in PROTECTED_IPSETS:
            raise conflict("из этого набора адреса не удаляют из консоли и API: на нём держится доступ к узлам")
        await run.call(cluster, f"{act}.remove", obj, "DELETE", f"{base}/{name}/{cidr.replace('/', '%2F')}")
        return Outcome(message=f"Адрес {cidr} убран из набора «{name}».", obj=obj, scopes=where, cluster=cluster)
    await run.call(cluster, f"{act}.add", obj, "POST", f"{base}/{name}", cidr=cidr,
                   nomatch=1 if body.get("nomatch") else None, comment=line(body.get("comment")) or None)
    return Outcome(message=f"Адрес {cidr} добавлен в набор «{name}».", obj=obj, scopes=where, cluster=cluster)


async def alias(env: Env, caller: Caller, run: Run, cluster: str, name: str, body: dict, *,
                delete: bool = False) -> Outcome:
    _cfg, api, where = place(env, caller, cluster, rbac.PLATFORM_OPS["fw.alias"])
    if not IPSET_RE.fullmatch(str(name)):
        raise invalid("имя псевдонима: латиница, цифры, «_», «-», с буквы")
    obj = f"fw:{cluster}:alias:{name}"
    names = {a.get("name") for a in await get(api, "/cluster/firewall/aliases", [])}
    if delete:
        if name not in names:
            raise not_found("нет такого псевдонима")
        await run.call(cluster, "network.fw.alias.delete", obj, "DELETE", f"/cluster/firewall/aliases/{name}")
        return Outcome(message=f"Псевдоним «{name}» удалён.", obj=obj, scopes=where, cluster=cluster)
    cidr = str(body.get("cidr") or "").strip()
    if not CIDR_RE.fullmatch(cidr) or norm_cidr(cidr) is None:
        raise invalid("адрес или подсеть псевдонима")
    comment = line(body.get("comment")) or None
    if name in names:
        await run.call(cluster, "network.fw.alias.update", obj, "PUT", f"/cluster/firewall/aliases/{name}", cidr=cidr,
                       comment=comment or "")
    else:
        await run.call(cluster, "network.fw.alias.create", obj, "POST", "/cluster/firewall/aliases", name=name,
                       cidr=cidr, comment=comment)
    return Outcome(message=f"Псевдоним «{name}» сохранён.", obj=obj, scopes=where, cluster=cluster)


# --- the firewall of a node ------------------------------------------------------------------------------------------

def node_place(env: Env, caller: Caller, node: str, priv: str | None) -> tuple[str, Any, tuple[str, ...]]:
    """(the node's cluster, its EVI client, the node's scopes) for a caller who may read the network there (404
    otherwise) and holds ``priv`` there. A node is named alone: its cluster is the model's."""
    cluster, where = node_where(env, node)
    if not caller.grants.allowed("network.read", where):
        raise not_found(f"узел {node} не найден или вне ваших областей")
    if priv is not None:
        require(caller, priv, where)
    return cluster, env.client(cluster), where


async def node_read(env: Env, caller: Caller, node: str) -> dict[str, Any]:
    cluster, api, _w = node_place(env, caller, node, None)
    opts = await get(api, f"/nodes/{node}/firewall/options", {})
    rules = await get(api, f"/nodes/{node}/firewall/rules", [])
    return {"node": node, "cluster": cluster, "options": opts, "rules": [_public(r) for r in rules],
            "digest": digest_of(rules)}


async def node_options(env: Env, caller: Caller, run: Run, node: str, body: dict) -> Outcome:
    """A node's firewall: on or off, the filters of smurfs and TCP flags, the levels of its journal — what is given."""
    cluster, _api, where = node_place(env, caller, node, rbac.PLATFORM_OPS["fw.options"])
    change = given(body, NODE_FLAGS, levels=LEVELS)
    obj = f"fw:{cluster}:node:{node}"
    await run.call(cluster, "network.fw.node.options", obj, "PUT", f"/nodes/{node}/firewall/options", **change)
    return Outcome(message="Параметры межсетевого экрана узла сохранены.", obj=obj, scopes=where, cluster=cluster)


async def node_rules(env: Env, caller: Caller, node: str) -> tuple[Where, Any, tuple[str, ...]]:
    """(where a node's rules are, its EVI client, its scopes) — ``network.firewall.rule`` at the node."""
    cluster, api, where = node_place(env, caller, node, rbac.PLATFORM_OPS["fw.rule"])
    return Where(cluster, "node", node), api, where


# --- the firewall of a guest -----------------------------------------------------------------------------------------

async def guest_place(env: Env, caller: Caller, cluster: str, vmid: str | int, *, kind: str,
                      priv: str | None) -> tuple[Any, Any]:
    """(the cluster's EVI client, the located guest) for a caller who may read it (404 otherwise, as 2a's) and holds
    ``priv`` at its scopes."""
    api, g = await locate(env, caller, cluster, vmid, kind=kind, attempt=priv)
    if priv is not None:
        require(caller, priv, g.scopes)
    return api, g


async def guest_read(env: Env, caller: Caller, cluster: str, vmid: str | int, *, kind: str) -> dict[str, Any]:
    """A guest's firewall: its options, rules (and their digest), IP sets; its network cards and those without
    ``firewall=1`` (the firewall does not filter them); whether the cluster's firewall is on."""
    api, g = await guest_place(env, caller, cluster, vmid, kind=kind, priv=None)
    base = guest_base(g)
    conf = await get(api, f"{base}/config", {})
    opts = await get(api, f"{base}/firewall/options", {})
    rules = await get(api, f"{base}/firewall/rules", [])
    ipsets = await get(api, f"{base}/firewall/ipset", [])
    cluster_fw = await get(api, "/cluster/firewall/options", {})
    nics = sorted((k for k in conf if NIC_RE.fullmatch(k)), key=lambda k: int(k[3:]))
    return {"cluster": cluster, "vmid": g.vmid, "kind": g.kind, "options": opts, "rules": [_public(r) for r in rules],
            "digest": digest_of(rules),
            "ipsets": [{"name": s.get("name"), "comment": s.get("comment") or ""} for s in ipsets if s.get("name")],
            "nics": nics, "nics_without_firewall": [k for k in nics if "firewall=1" not in str(conf[k])],
            "cluster_enabled": on(cluster_fw.get("enable"))}


async def guest_options(env: Env, caller: Caller, run: Run, cluster: str, vmid: str | int, body: dict, *,
                        kind: str) -> Outcome:
    """A guest's firewall: on or off, its policies and filters — what is given (EVI's defaults: off, DROP in). On with
    an inbound policy other than ACCEPT and no allowing rule — only with ``closed_ok`` (the console's «Понимаю…»)."""
    api, g = await guest_place(env, caller, cluster, vmid, kind=kind, priv=rbac.PLATFORM_OPS["fw.guest"])
    base = f"{guest_base(g)}/firewall"
    change = given(body, GUEST_FLAGS, policies=("policy_in", "policy_out"))
    cur = await get(api, f"{base}/options", {})
    pin = change.get("policy_in", cur.get("policy_in") or "DROP")
    if on(change.get("enable", cur.get("enable", 0))) and pin != "ACCEPT" and not body.get("closed_ok"):
        rules = await get(api, f"{base}/rules", [])
        if not any(r.get("enable") and (r.get("type") == "group" or (r.get("type") == "in" and
                                                                     r.get("action") == "ACCEPT")) for r in rules):
            raise conflict(f"входящая политика {pin} без разрешающих правил закроет все входящие соединения к ВМ "
                           "(включая консольный доступ по сети) — добавьте правила или подтвердите закрытие "
                           "(«Понимаю, входящие соединения будут закрыты» в консоли, closed_ok в API)")
    await run.call(cluster, "network.fw.vm.options", g.obj, "PUT", f"{base}/options", **change)
    return Outcome(message="Параметры межсетевого экрана ВМ сохранены.", obj=g.obj, scopes=g.scopes, cluster=cluster)


async def guest_rules(env: Env, caller: Caller, cluster: str, vmid: str | int, *,
                      kind: str) -> tuple[Where, Any, tuple[str, ...]]:
    """(where a guest's rules are, its EVI client, its scopes) — ``vm.config.firewall`` at the guest."""
    api, g = await guest_place(env, caller, cluster, vmid, kind=kind, priv=rbac.PLATFORM_OPS["fw.guest"])
    return Where(cluster, "vm", g), api, g.scopes


async def guest_of(env: Env, caller: Caller, cluster: str, vmid: str | int, *, kind: str,
                   change: bool) -> tuple[Any, Any]:
    """A guest for its IP sets: the ``(client, guest)`` pair :func:`ipset` and :func:`ipset_entry` take."""
    return await guest_place(env, caller, cluster, vmid, kind=kind,
                             priv=rbac.PLATFORM_OPS["fw.guest"] if change else None)
