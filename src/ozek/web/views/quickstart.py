# SPDX-License-Identifier: BUSL-1.1
"""«Быстрый старт» (docs/STAGE15.md §5): the cluster in four cards — nodes, networks, storage, HA and DRS — as vCenter's
Cluster Quickstart. The facts come from the nodes (their reports, the disks EVI lists, the members of the cluster);
:mod:`ozek.quickstart` proposes and checks; the seed is written through the lifecycle (a .bak copy, the audit)
and «Применить» starts the deployment exactly as the last step of the wizard does. 1.39.0: the facts are the API's —
the inventory's nodes, ``/nodes/{node}/disks``, the node reports — the page reads no EVI itself.
"""
from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import re
from typing import Any

from aiohttp import web

from tulpar import ext
from tulpar.lifecycle import LifecycleError

from ... import nodereports, quickstart, topology
from .. import access, apiclient, data, guestdata, nodedata, render
from . import pve as pvev

HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
HELP = ("Быстрый старт собирает кластер в четыре шага, как Quickstart vCenter: узлы, сети, хранилище, HA и DRS. "
        "Каждая карточка смотрит, что есть на узлах (порты со связью и скоростью, свободные диски), предлагает "
        "настройку и записывает её в seed; «Применить» запускает развёртывание — то же, что последний шаг мастера.\n"
        "Узел, установленный с ISO, добавляется по адресу, паролю root и отпечатку ключа SSH с его экрана; без "
        "отпечатка консоль сначала покажет ключ узла по сети — пароль уходит только узлу с ключом, сверенным с "
        "экраном. Серверы без ОС ставит автопилот («Управление → Серверы»).")
STATE_TITLE = {"todo": ("muted", "не настроено"), "done": ("ok", "готово"), "attention": ("warn", "требует внимания")}


class _Fail(Exception):
    pass


async def _members(request: web.Request, cfg: dict) -> dict[str, bool]:
    """Node → online in its cluster now (False: in the cluster, offline; absent: not a member) — the inventory's nodes
    (1.39.0): a node its cluster neither counts nor lists is «unknown»; a cluster that does not answer — its nodes are
    not members here."""
    try:
        rows, _w = await guestdata.rows(request, "/nodes")
    except web.HTTPException:
        return {}
    return {str(r.get("id")): r.get("status") == "online" for r in rows
            if r.get("status") in ("online", "offline") and not r.get("stale")}


async def _ports(request: web.Request, cfg: dict, nodes: list[str]) -> dict[str, list[dict]]:
    reps = await nodedata.reports(request, cfg, topology.cluster_names(cfg))
    nm = topology.node_map(cfg)
    out = {}
    for n in nodes:
        e = ((reps.get(nm.get(n, {}).get("cluster")) or {}).get("nodes") or {}).get(n) or {}
        hw = nodereports.hardware_view(e.get("hardware"))
        if hw is not None:
            out[n] = quickstart.ports_of(hw)
    return out


async def _disks(request: web.Request, cfg: dict, nodes: list[str]) -> tuple[dict[str, list[dict]], dict[str, str]]:
    """EVI's disks of each node — the API's ``/nodes/{node}/disks`` (1.39.0) → (free disks, why not read)."""
    async def one(n: str):
        got, note = await apiclient.read(request, f"/nodes/{n}/disks")
        guestdata.noted(request, note)
        return got.get("items") or []
    got = await asyncio.gather(*(one(n) for n in nodes), return_exceptions=True)
    disks, errors = {}, {}
    for n, v in zip(nodes, got, strict=True):
        if isinstance(v, apiclient.ApiProblem):
            errors[n] = v.detail[:200]
        elif isinstance(v, BaseException):
            raise v
        else:
            disks[n] = quickstart.free_disks(v or [])
    return disks, errors


def _seed(request: web.Request) -> dict:
    return data.lifecycle(request)._seed()


def _listed_clusters(seed: dict) -> list[str]:
    return [str(c["name"]) for c in (seed.get("topology") or {}).get("clusters") or [] if c.get("name")]


def _write(request: web.Request, mutate, *, action: str, detail: str) -> None:
    try:
        data.lifecycle(request).update_seed(mutate, user=request.get("user"), action=action, component="quickstart",
                                            detail=detail)
    except LifecycleError as exc:
        details = "; ".join(str(d) for d in (exc.details or []))[:600]
        raise _Fail(f"{exc}" + (f": {details}" if details else "")) from None


def _replace(new: dict):
    def mutate(seed: dict) -> None:
        seed.clear()
        seed.update(new)
    return mutate


async def _context(request: web.Request, *, form: dict | None = None, errors: dict | None = None) -> dict:
    cfg = pvev._model(request)
    seed = _seed(request)
    nodes = [n["name"] for n in cfg["nodes"]]
    members, ports, (disks, disk_errors) = await asyncio.gather(
        _members(request, cfg), _ports(request, cfg, nodes), _disks(request, cfg, nodes))
    pview = ext.module("ozek.web.views.provision")   # the provisioning of servers: a closed module
    prov = pview.store_of(request.app).all() if pview is not None else []
    shared = bool((cfg.get("components") or {}).get("ceph", {}).get("enabled")) or \
        bool((cfg.get("storage") or {}).get("san"))
    cards = quickstart.cards(seed, members=members, provisioning=prov, shared_storage=shared)
    net = quickstart.propose_network(ports) if ports else {"ports": [], "bond": [], "mode": None, "uplink": None,
                                                          "mtu": 1500, "notes": ["узлы ещё не прислали отчёт об "
                                                                                 "оборудовании (раз в 15 минут)"]}
    store = quickstart.propose_storage(disks, unread=disk_errors)
    ha = quickstart.propose_ha(len(nodes), shared or store["kind"] == "ceph")
    net_form = form if form is not None and form.get("_card") == "network" else {
        "bond": " ".join(net["bond"]), "mode": net.get("mode") or "active-backup", "uplink": net.get("uplink") or "",
        "mtu": str(net.get("mtu") or 1500),
        **{f"{k}_{f}": str(((seed.get("network") or {}).get(k) or {}).get(f, "") or "")
           for k in ("ceph_public", "ceph_cluster", "migration") for f in ("cidr", "vlan")},
        "vm_vlans": ""}
    rows = [{"name": n["name"], "ip": n["ip"], "member": n["name"] in members, "online": members.get(n["name"]),
             "controller": n["name"] == cfg.get("controller")} for n in cfg["nodes"]]
    busy = data.busy(request)
    return {"cards": {c["id"]: dict(c, badge=STATE_TITLE[c["state"]]) for c in cards},
            "order": [c["id"] for c in cards],
            "rows": rows, "provisioning": [r for r in prov if r.get("state") not in ("ready", "rejected")][:20],
            "net": net, "net_form": net_form, "store": store, "disk_errors": disk_errors,
            "disks": disks, "ha": ha, "drs": seed.get("drs") or {}, "guests_ha": (seed.get("guests") or {}).get("ha"),
            "errors": errors or {}, "card": (form or {}).get("_card"), "busy": busy, "help": HELP,
            "node_clusters": _listed_clusters(seed),
            "prov_titles": getattr(ext.module("tulpar.provision"), "STATE_TITLES", {}),
            "home_cluster": next((n.get("cluster") for n in cfg["nodes"] if n["name"] == cfg.get("controller")), None),
            "node_form": form if form is not None and form.get("_card") == "node" else {}}


async def page(request: web.Request) -> web.Response:
    return render.page(request, "quickstart.html", title="Быстрый старт", active="quickstart",
                       **await _context(request))


async def _again(request: web.Request, form: dict, errors: dict, *, notice: str | None = None) -> web.Response:
    ctx = await _context(request, form=form, errors=errors)
    ctx["node_notice"] = notice
    return render.page(request, "quickstart.html", title="Быстрый старт", active="quickstart",
                       status=200 if notice and not errors else 422, **ctx)


def _busy_refused(request: web.Request) -> None:
    b = data.busy(request)
    if b:
        raise _Fail(f"выполняется «{b.get('title')}» — seed меняется после её завершения")


async def node_add(request: web.Request) -> web.Response:
    """A node installed with the ISO: the controller's key onto it with the root password (once), its host key
    pinned (the fingerprint typed from its screen must match), the node into the seed."""
    from tulpar import nodes as nodes_mod
    form = dict(await request.post())
    form["_card"] = "node"
    errors: dict[str, str] = {}
    ip = str(form.get("ip", "")).strip()
    pw = str(form.get("password", ""))
    fp = str(form.get("fingerprint", "")).strip()
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        errors["ip"] = "адрес узла — IPv4, как на экране узла"
    if not pw or len(pw) > 1024:
        errors["password"] = "пароль root узла"    # noqa: S105 — a message
    if fp and not FP_RE.fullmatch(fp):
        errors["fingerprint"] = "отпечаток: SHA256: и 43 символа — как на экране узла (SSH ED25519)"
    cfg = pvev._model(request)
    if not errors and any(n["ip"] == ip for n in cfg["nodes"]):
        errors["ip"] = "узел с этим адресом уже в seed"
    # a seed that lists its clusters (topology.clusters): the node goes into one of them — the only one, or the one
    # chosen; the resolver refuses a node outside every cluster
    listed = _listed_clusters(_seed(request))
    cluster = str(form.get("cluster", "")).strip() or (listed[0] if len(listed) == 1 else "")
    if listed and cluster not in listed:
        errors["cluster"] = "выберите кластер: " + ", ".join(listed)
    if errors:
        form.pop("password", None)
        return await _again(request, form, errors)
    if not fp:
        # the password goes only to a key the person has compared with the node's screen: first the key, read over
        # the network without logging in; the form comes back with it filled in, the password not kept
        form.pop("password", None)
        try:
            got = await asyncio.get_running_loop().run_in_executor(
                None, functools.partial(nodes_mod.host_fingerprint, ip))
        except Exception as exc:  # noqa: BLE001 — no route, refused, not SSH: said, nothing sent
            why = str(exc)[:200] or type(exc).__name__
            return await _again(request, form, {"ip": f"узел не отвечает по SSH: {why}"})
        form["fingerprint"] = got
        return await _again(request, form, {}, notice=(
            f"Отпечаток ключа узла {ip} по сети: {got}. Сверьте его со строкой «SSH ED25519» на экране узла; если "
            "совпадает — введите пароль root ещё раз и подключите узел. Пароль пока никуда не отправлен."))
    try:
        _busy_refused(request)
        facts = await asyncio.get_running_loop().run_in_executor(
            None, functools.partial(nodes_mod.bootstrap_node, ip, pw, expected_fingerprint=fp))
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound("/quickstart#nodes") from None
    except Exception as exc:  # noqa: BLE001 — SSH: refused, wrong password, another fingerprint, no route
        form.pop("password", None)
        msg = str(exc) or type(exc).__name__
        if "Authentication" in msg:
            msg = "пароль root не подошёл"
        return await _again(request, form, {"ip": f"подключиться не удалось: {msg[:300]}"})
    finally:
        pw = ""
    name = str(facts.get("hostname") or "").strip().lower()
    if not HOST_RE.fullmatch(name):
        render.flash(request, "err", f"имя узла «{name[:64]}» не подходит для seed — задайте его на экране узла (F2)")
        raise web.HTTPFound("/quickstart#nodes")
    if facts.get("in_cluster"):
        render.flash(request, "err", f"узел {name} уже в кластере EVI — добавлять его нечего")
        raise web.HTTPFound("/quickstart#nodes")
    if any(n["name"] == name for n in cfg["nodes"]):
        render.flash(request, "err", f"узел с именем {name} уже в seed — переименуйте новый узел на его экране (F2)")
        raise web.HTTPFound("/quickstart#nodes")

    def mutate(seed: dict) -> None:
        nodes = seed.setdefault("nodes", [])
        # by its address only — never «match»: a node of the seed with match is a planned server of the provisioning,
        # and this one is installed (review 1.15.0, finding 1)
        entry: dict[str, Any] = {"name": name, "ip": ip}
        nodes.append(entry)
        for c in (seed.get("topology") or {}).get("clusters") or []:
            if c.get("name") == cluster:
                c.setdefault("nodes", []).append(name)
    try:
        _write(request, mutate, action="node-add",
               detail=f"узел {name} ({ip}), ключ {facts.get('host_key_fingerprint')}")
    except _Fail as exc:
        render.flash(request, "err", f"узел {name} не записан в seed: {exc}")
        raise web.HTTPFound("/quickstart#nodes") from None
    render.flash(request, "ok", f"Узел {name} ({ip}) добавлен: ключ консоли установлен, ключ узла "
                                f"{facts.get('host_key_fingerprint')} закреплён. «Применить» введёт его в кластер.")
    raise web.HTTPFound("/quickstart#nodes")


async def network(request: web.Request) -> web.Response:
    form = dict(await request.post())
    form["_card"] = "network"
    cfg = pvev._model(request)
    nodes = [n["name"] for n in cfg["nodes"]]
    ports = await _ports(request, cfg, nodes)
    try:
        _busy_refused(request)
        plan, errors = quickstart.check_network(form, ports, _seed(request))
        if errors:
            return await _again(request, form, errors)
        _write(request, lambda s: _replace(quickstart.apply_network(s, plan, nodes))(s), action="network",
               detail=("агрегат " + "+".join(plan["bond"]) if plan["bond"] else "порт " + str(plan["uplink"] or "—"))
               + (", сети " + ", ".join(plan["nets"]) if plan["nets"] else ""))
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound("/quickstart#network") from None
    render.flash(request, "ok", "Сети записаны в seed. «Применить» настроит узлы (с откатом через 300 с, если узел "
                                "потеряет связь).")
    raise web.HTTPFound("/quickstart#network")


async def storage(request: web.Request) -> web.Response:
    form = await request.post()
    kind = str(form.get("kind", ""))
    cfg = pvev._model(request)
    nodes = [n["name"] for n in cfg["nodes"]]
    try:
        _busy_refused(request)
        if kind not in ("ceph", "local"):
            raise _Fail("выберите Ceph или локальные диски")
        disks, unread = await _disks(request, cfg, nodes)
        plan = quickstart.propose_storage(disks, unread=unread)
        if kind == "ceph" and plan["kind"] != "ceph":
            raise _Fail("Ceph здесь не получится: " + "; ".join(plan["notes"]))
        # ValueError of apply_storage (Ceph is not switched off here) leaves the seed untouched
        _write(request, lambda s: _replace(quickstart.apply_storage(s, plan, kind))(s), action="storage",
               detail="Ceph на свободных дисках узлов" if kind == "ceph" else "локальные диски узлов")
    except (_Fail, ValueError) as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound("/quickstart#storage") from None
    render.flash(request, "ok", "Хранилище записано в seed. «Применить» его развернёт.")
    raise web.HTTPFound("/quickstart#storage")


async def ha(request: web.Request) -> web.Response:
    form = await request.post()
    try:
        _busy_refused(request)
        automation = str(form.get("automation", "manual"))
        _write(request, lambda s: _replace(quickstart.apply_ha(s, ha=form.get("ha") == "on",
                                                                drs=form.get("drs") == "on",
                                                                automation=automation))(s),
               action="ha", detail=f"HA {'вкл' if form.get('ha') == 'on' else 'выкл'}, DRS "
                                   f"{'вкл' if form.get('drs') == 'on' else 'выкл'} ({automation})")
    except ValueError as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound("/quickstart#ha") from None
    except _Fail as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound("/quickstart#ha") from None
    render.flash(request, "ok", "HA и DRS записаны в seed. «Применить» их включит.")
    raise web.HTTPFound("/quickstart#ha")


async def apply(request: web.Request) -> web.Response:
    """The deployment of the seed — what the last step of the wizard and POST /api/deploy start."""
    from tulpar import runner
    from tulpar import secrets as secrets_mod
    from tulpar.config import SeedError, load_seed_file, resolve
    c = data.ctx(request)
    try:
        _busy_refused(request)
        r = resolve(load_seed_file(str(c.seed_path)))
        runner.select(r.config, [])
        sec = secrets_mod.ensure_site(r.config["site"]["name"], config=r.config)
    except (_Fail, SeedError, ValueError, OSError) as exc:
        render.flash(request, "err", f"Развёртывание не запущено: {exc}")
        raise web.HTTPFound("/quickstart") from None
    job = data.jobs(request).start("deploy", "Развёртывание: быстрый старт", runner.deploy, r.config, sec, only=[],
                                   check=False, local_controller=True, mark_state=True, user=request.get("user"))
    with contextlib.suppress(Exception):
        request.app["security"].audit({"cat": "audit", "type": "change", "action": "quickstart.apply",
                                       "user": request.get("user"), "object": "seed", "result": "ok",
                                       "details": {"job": job}})
    raise web.HTTPFound(f"/jobs/{job}")


def routes() -> list:
    access.register("R", "site.manage", "/quickstart")
    access.register("W", "site.manage", "/quickstart/node", "/quickstart/network", "/quickstart/storage",
                    "/quickstart/ha", "/quickstart/apply")
    return [web.get("/quickstart", page), web.post("/quickstart/node", node_add),
            web.post("/quickstart/network", network), web.post("/quickstart/storage", storage),
            web.post("/quickstart/ha", ha),
            web.post("/quickstart/apply", apply)]
