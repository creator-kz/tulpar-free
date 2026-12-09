# SPDX-License-Identifier: BUSL-1.1
"""The management of guests through the integration API (1.25.0, spec §6.5): VMs (``/vms``) and containers
(``/containers``) — each action an operation with its own privilege, run by the guests' core (``ozek.guests``) with the
API's mechanics (``ozek.api.changes``: a task of EVI answered with 202, ``Idempotency-Key``, ``dry_run``)."""
from __future__ import annotations

from aiohttp import web

from ..guests import cloudinit, config, core, create, devices, lifecycle, power, snapshots
from ..manage import consoles
from ..security import rbac
from . import changes
from .ops import operation
from .problems import Problem

KINDS = {"vms": ("qemu", "ВМ"), "containers": ("lxc", "Контейнер")}
# the operations' summaries (msgids: whole texts, each kind its own)
SUMMARY = {
    "vms": {"power.start": "ВМ: запустить", "power.shutdown": "ВМ: выключить (ACPI)",
            "power.reboot": "ВМ: перезагрузить", "power.stop": "ВМ: остановить принудительно",
            "power.suspend": "ВМ: приостановить", "power.resume": "ВМ: продолжить",
            "power.reset": "ВМ: сбросить (reset)",
            "snapshots.list": "ВМ: снимки", "snapshots.create": "ВМ: создать снимок",
            "snapshots.rollback": "ВМ: откатить к снимку (confirm — имя снимка)",
            "snapshots.delete": "ВМ: удалить снимок", "template": "ВМ: преобразовать в шаблон (confirm — имя)",
            "delete": "ВМ: удалить вместе с дисками (confirm — имя)",
            "clone": "ВМ: клонировать (из шаблона без full — связанный клон)",
            "migrate": "ВМ: перенести на другой узел",
            "config.get": "ВМ: конфигурация (ETag — её дайджест)",
            "config.resources": "ВМ: процессоры и память (If-Match — ETag конфигурации)",
            "config.options": "ВМ: имя, автозапуск, защита, метки, заметки, тип ОС (If-Match — ETag конфигурации)",
            "config.cloudinit": "ВМ: облачная инициализация — пользователь, ключи SSH, пароль, адреса, DNS (If-Match — "
                                "ETag конфигурации)",
            "config.live": "ВМ: изменить работающую на лету (без перезапуска)",
            "config.prepare": "ВМ: подготовить к горячему изменению (вступит в силу при следующем включении)",
            "disks.add": "ВМ: добавить диск (на свободный разъём шины)",
            "disks.resize": "ВМ: увеличить диск",
            "disks.move": "ВМ: перенести диск на другое хранилище",
            "disks.detach": "ВМ: отключить диск (остаётся на хранилище как unused)",
            "disks.attach": "ВМ: подключить отключённый диск",
            "disks.destroy": "ВМ: удалить отключённый диск с хранилища (confirm — его ключ)",
            "cdrom": "ВМ: образ ISO в привод (null — извлечь)",
            "nics.add": "ВМ: добавить сетевой адаптер",
            "nics.update": "ВМ: изменить сетевой адаптер (null — убрать параметр)",
            "nics.delete": "ВМ: удалить сетевой адаптер",
            "create": "Создать ВМ (с образа ISO или из готового образа диска с cloud-init)",
            "console": "ВМ: одноразовая ссылка на консоль (60 с; сеанс — пока есть право, до 8 ч)"},
    "containers": {"power.start": "Контейнер: запустить", "power.shutdown": "Контейнер: выключить",
                   "power.reboot": "Контейнер: перезагрузить", "power.stop": "Контейнер: остановить принудительно",
                   "snapshots.list": "Контейнер: снимки", "snapshots.create": "Контейнер: создать снимок",
                   "snapshots.rollback": "Контейнер: откатить к снимку (confirm — имя снимка)",
                   "snapshots.delete": "Контейнер: удалить снимок",
                   "template": "Контейнер: преобразовать в шаблон (confirm — имя)",
                   "delete": "Контейнер: удалить вместе с дисками (confirm — имя)",
                   "clone": "Контейнер: клонировать (из шаблона без full — связанный клон)",
                   "migrate": "Контейнер: перенести на другой узел (работающий — с перезапуском)",
                   "config.get": "Контейнер: конфигурация (ETag — её дайджест)",
                   "config.resources": "Контейнер: процессоры и память (If-Match — ETag конфигурации)",
                   "config.options": ("Контейнер: имя, автозапуск, защита, метки, заметки "
                                      "(If-Match — ETag конфигурации)"),
                   "config.live": "Контейнер: изменить работающий на лету",
                   "disks.add": "Контейнер: добавить точку монтирования",
                   "disks.resize": "Контейнер: увеличить диск",
                   "disks.move": "Контейнер: перенести диск на другое хранилище",
                   "disks.destroy": "Контейнер: удалить отключённый диск с хранилища (confirm — его ключ)",
                   "nics.add": "Контейнер: добавить сетевой адаптер",
                   "nics.update": "Контейнер: изменить сетевой адаптер (null — убрать параметр)",
                   "nics.delete": "Контейнер: удалить сетевой адаптер",
                   "create": "Создать контейнер (из шаблона)",
                   "console": "Контейнер: одноразовая ссылка на консоль (60 с; сеанс — пока есть право, до 8 ч)"},
}
CHANGE_RESPONSE = {"type": "object", "properties": {"task": {"type": "object"}, "message": {"type": "string"},
                                                    "object": {"type": "string"}}}


def _env(request: web.Request):
    return request.app["api"].guest_env()


def _power(plural: str, kind: str, action: str):
    op_id = f"{plural}.power.{action}"

    async def handler(request: web.Request, call) -> web.Response:
        cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]

        async def fn(run):
            return await power.power(_env(request), run.caller, run, cluster, vmid, action, kind=kind)
        return await changes.run(request, call, op_id, fn, obj=f"{cluster}/{vmid}",
                                 privilege=rbac.GUEST_OPS[f"power.{action}"])
    return handler


def _guest_change(op_id: str, action: str, work):
    """A change of one guest by the core: ``await work(env, run, request, cluster, vmid)`` → its outcome."""
    async def handler(request: web.Request, call) -> web.Response:
        cluster, vmid = request.match_info["cluster"], request.match_info["vmid"]

        async def fn(run):
            return await work(_env(request), run, request, cluster, vmid)
        return await changes.run(request, call, op_id, fn, obj=f"{cluster}/{vmid}", privilege=rbac.GUEST_OPS[action])
    return handler


def _body(request: web.Request) -> dict:
    return request.get("body") or {}


def _snapshots_list(kind: str):
    async def handler(request: web.Request, call) -> dict:
        try:
            items = await snapshots.list_(_env(request), changes.caller_of(call), request.match_info["cluster"],
                                          request.match_info["vmid"], kind=kind)
        except core.Refused as exc:
            raise Problem(exc.status, exc.code, exc.detail) from None
        return {"items": items, "count": len(items)}
    return handler


SNAPSHOT = {"type": "object", "properties": {"name": {"type": "string"}, "description": {"type": "string"},
                                             "time": {"type": ["integer", "null"]}, "vmstate": {"type": "boolean"},
                                             "parent": {"type": ["string", "null"]}}}


def flag(request: web.Request, name: str) -> bool:
    """A boolean parameter of a query: ``1``/``true`` or ``0``/``false`` (absent — false)."""
    raw = str(request.query.get(name, "")).lower()
    if raw in ("", "0", "false"):
        return False
    if raw in ("1", "true"):
        return True
    raise Problem(400, "bad-request", f"{name} — 1, true, 0 или false")


def _config_get(kind: str):
    async def handler(request: web.Request, call) -> web.Response:
        current = flag(request, "current")
        try:
            conf, digest, guest = await config.get(_env(request), changes.caller_of(call),
                                                   request.match_info["cluster"], request.match_info["vmid"], kind=kind,
                                                   current=current)
        except core.Refused as exc:
            raise Problem(exc.status, exc.code, exc.detail) from None
        headers = {"ETag": f'"{digest}"'} if digest else {}
        out = {"config": conf, "digest": digest, "guest": guest}   # 1.31.0 (IaC): where it is, its state now
        if kind == "qemu":                          # 1.31.0 (IaC): read in the shape PATCH …/config/cloudinit takes
            out["cloudinit"] = cloudinit.view(conf)
        return web.json_response(out, headers=headers)
    return handler


# 1.31.0 (IaC): where a guest is and its state now, read on its node (the inventory lags)
GUEST = {"type": "object", "required": ["node", "pool", "status", "template"], "properties": {
    "node": {"type": "string"}, "pool": {"type": ["string", "null"]}, "status": {"type": "string"},
    "template": {"type": "boolean"}}}


def _register_config(plural: str, kind: str) -> None:
    base = f"/{plural}/{{cluster}}/{{vmid}}"
    read = "vm.read" if kind == "qemu" else "container.read"
    operation("GET", f"{base}/config", id=f"{plural}.config.get", etag=True, privilege=read, kind="object",
              summary=SUMMARY[plural]["config.get"], params={"current": {"type": "boolean"}},
              response={"type": "object", "properties": {"config": {"type": "object"}, "digest": {"type": "string"},
                                                         "cloudinit": {"type": "object"}, "guest": GUEST}})(
        _config_get(kind))
    ints = {"type": "integer"}
    res_props = {"cores": ints, "memory": ints}
    res_props.update({"sockets": ints, "cpu": {"type": "string", "maxLength": 40}, "balloon": ints}
                     if kind == "qemu" else {"swap": ints})

    async def resources(env, run, request, cluster, vmid):
        return await config.resources(env, run.caller, run, cluster, vmid, kind=kind, change=_body(request),
                                      if_match=changes.if_match(request))
    operation("PATCH", f"{base}/config/resources", id=f"{plural}.config.resources",
              privilege="vm.config.resources", kind="object", change=True, dry_run=True, if_match=True,
              summary=SUMMARY[plural]["config.resources"], response=CHANGE_RESPONSE,
              body={"type": "object", "additionalProperties": False, "minProperties": 1, "properties": res_props})(
        _guest_change(f"{plural}.config.resources", "config.resources", resources))
    opt_props = {"name": {"type": "string", "maxLength": 63}, "onboot": {"type": "boolean"},
                 "protection": {"type": "boolean"},
                 "tags": {"type": "array", "maxItems": 64, "items": {"type": "string", "maxLength": 64}},
                 "description": {"type": "string", "maxLength": 8000}}
    if kind == "qemu":
        opt_props.update({"agent": {"type": "boolean"}, "ostype": {"type": "string", "maxLength": 16}})

    async def options(env, run, request, cluster, vmid):
        return await config.options(env, run.caller, run, cluster, vmid, kind=kind, change=_body(request),
                                    if_match=changes.if_match(request))
    operation("PATCH", f"{base}/config/options", id=f"{plural}.config.options", privilege="vm.config.options",
              kind="object", change=True, dry_run=True, if_match=True, summary=SUMMARY[plural]["config.options"],
              response=CHANGE_RESPONSE,
              body={"type": "object", "additionalProperties": False, "minProperties": 1, "properties": opt_props})(
        _guest_change(f"{plural}.config.options", "config.options", options))
    if kind == "qemu":
        _register_cloudinit(plural, base)
    live_props = {k: ints for k in config.LIVE_FIELDS[kind]}
    live_props["cpulimit"] = {"type": "number", "minimum": 0, "maximum": 999.99}

    async def live(env, run, request, cluster, vmid):
        return await config.live(env, run.caller, run, cluster, vmid, kind=kind, change=_body(request))
    operation("POST", f"{base}/live", id=f"{plural}.config.live", privilege="vm.config.live", kind="object",
              change=True, dry_run=True, summary=SUMMARY[plural]["config.live"], response=CHANGE_RESPONSE,
              body={"type": "object", "additionalProperties": False, "minProperties": 1, "properties": live_props})(
        _guest_change(f"{plural}.config.live", "config.live", live))
    if kind != "qemu":
        return

    async def prepare(env, run, request, cluster, vmid):
        b = _body(request)
        return await config.prepare(env, run.caller, run, cluster, vmid, kind=kind, max_vcpus=b.get("max_vcpus"),
                                    memory=bool(b.get("memory")))
    operation("POST", f"{base}/live/prepare", id=f"{plural}.config.prepare", privilege="vm.config.live",
              kind="object", change=True, dry_run=True, summary=SUMMARY[plural]["config.prepare"],
              response=CHANGE_RESPONSE,
              body={"type": "object", "additionalProperties": False, "properties": {
                  "max_vcpus": {"type": "integer", "minimum": 1, "maximum": 512}, "memory": {"type": "boolean"}}})(
        _guest_change(f"{plural}.config.prepare", "config.live", prepare))


NULL_TEXT = {"type": ["string", "null"], "maxLength": 512}
CLOUDINIT_BODY = {"type": "object", "additionalProperties": False, "properties": {
    "user": {"type": ["string", "null"], "maxLength": 32}, "ssh_keys": {"type": ["string", "null"], "maxLength": 16384},
    "password": NULL_TEXT, "nameserver": NULL_TEXT, "searchdomain": NULL_TEXT,
    "ip": {"type": ["array", "null"], "maxItems": 32, "items": {
        "type": ["object", "null"], "additionalProperties": False, "required": ["address"], "properties": {
            "address": {"type": "string", "maxLength": 64}, "gateway": {"type": ["string", "null"], "maxLength": 64}}}},
    "storage": {"type": "string", "maxLength": 64}}}


def _register_cloudinit(plural: str, base: str) -> None:
    """1.31.0 (IaC): a VM's cloud-init — user, keys, password (write-only), addresses, DNS — under the config's ETag."""
    async def change(env, run, request, cluster, vmid):
        return await cloudinit.change(env, run.caller, run, cluster, vmid, _body(request),
                                      if_match=changes.if_match(request))
    operation("PATCH", f"{base}/config/cloudinit", id=f"{plural}.config.cloudinit", privilege="vm.config.cloudinit",
              kind="object", change=True, dry_run=True, if_match=True, summary=SUMMARY[plural]["config.cloudinit"],
              response=CHANGE_RESPONSE, body=CLOUDINIT_BODY)(
        _guest_change(f"{plural}.config.cloudinit", "config.cloudinit", change))


def _device(plural: str, kind: str, action: str, op: str, work):
    """A change of a device: ``await work(env, run, body, match_info, if_match)`` by the core."""
    async def device(env, run, request, cluster, vmid):
        return await work(env, run, cluster, vmid, _body(request), request.match_info, changes.if_match(request))
    return _guest_change(f"{plural}.{op}", action, device)


def _register_devices(plural: str, kind: str) -> None:
    base = f"/{plural}/{{cluster}}/{{vmid}}"
    text = {"type": "string", "maxLength": 255}
    ints = {"type": "integer"}
    vm = kind == "qemu"

    def change(method: str, path: str, op: str, action: str, work, *, body=None, status: int = 200) -> None:
        operation(method, f"{base}{path}", id=f"{plural}.{op}", privilege=rbac.GUEST_OPS[action], kind="object",
                  change=True, dry_run=True, if_match=True, status=status, summary=SUMMARY[plural][op], body=body,
                  response=CHANGE_RESPONSE)(_device(plural, kind, action, op, work))

    add = {"storage": text, "size_gib": ints, **({"bus": text} if vm else {"mountpoint": text})}
    change("POST", "/disks", "disks.add", "config.disk",
           lambda env, run, c, v, b, m, im: devices.disk_add(
               env, run.caller, run, c, v, kind=kind, storage=b.get("storage"), size_gib=b.get("size_gib"),
               bus=b.get("bus"), mountpoint=b.get("mountpoint"), if_match=im),
           body={"type": "object", "additionalProperties": False, "properties": add,
                 "required": ["storage", "size_gib"] + ([] if vm else ["mountpoint"])})
    change("POST", "/disks/{disk}/resize", "disks.resize", "config.disk",
           lambda env, run, c, v, b, m, im: devices.disk_resize(
               env, run.caller, run, c, v, kind=kind, disk=m["disk"], grow_gib=b.get("grow_gib"), if_match=im),
           body={"type": "object", "additionalProperties": False, "required": ["grow_gib"],
                 "properties": {"grow_gib": ints}})
    change("POST", "/disks/{disk}/move", "disks.move", "config.disk",
           lambda env, run, c, v, b, m, im: devices.disk_move(
               env, run.caller, run, c, v, kind=kind, disk=m["disk"], storage=b.get("storage"), if_match=im),
           body={"type": "object", "additionalProperties": False, "required": ["storage"],
                 "properties": {"storage": text}}, status=202)
    if vm:
        change("POST", "/disks/{disk}/detach", "disks.detach", "config.disk",
               lambda env, run, c, v, b, m, im: devices.disk_detach(
                   env, run.caller, run, c, v, kind=kind, disk=m["disk"], if_match=im))
        change("POST", "/disks/{unused}/attach", "disks.attach", "config.disk",
               lambda env, run, c, v, b, m, im: devices.disk_attach(
                   env, run.caller, run, c, v, kind=kind, unused=m["unused"], bus=b.get("bus"), if_match=im),
               body={"type": "object", "additionalProperties": False, "properties": {"bus": text}})
    change("POST", "/disks/{unused}/destroy", "disks.destroy", "config.disk",
           lambda env, run, c, v, b, m, im: devices.disk_destroy(
               env, run.caller, run, c, v, kind=kind, unused=m["unused"], confirm=b.get("confirm"), if_match=im),
           body={"type": "object", "additionalProperties": False, "required": ["confirm"],
                 "properties": {"confirm": text}})
    if vm:
        change("PUT", "/cdrom/{drive}", "cdrom", "config.cdrom",
               lambda env, run, c, v, b, m, im: devices.cdrom(
                   env, run.caller, run, c, v, kind=kind, drive=m["drive"], iso=b.get("iso"), if_match=im),
               body={"type": "object", "additionalProperties": False, "required": ["iso"],
                     "properties": {"iso": {"type": ["string", "null"], "maxLength": 352}}})
    nullable = {"integer": {"type": ["integer", "null"]}, "number": {"type": ["number", "null"]},
                "string": {"type": ["string", "null"], "maxLength": 255}}
    flag = {"type": "boolean"}
    nic = {"bridge": {"type": "string", "maxLength": 64}, "mac": nullable["string"], "vlan": nullable["integer"],
           "firewall": flag, "mtu": nullable["integer"], "rate": nullable["number"], "trunks": nullable["string"],
           "link_down": flag}
    nic.update({"model": {"type": "string", "maxLength": 16}, "queues": nullable["integer"]} if vm else
               {"ip": nullable["string"], "gw": nullable["string"]})
    change("POST", "/nics", "nics.add", "config.network",
           lambda env, run, c, v, b, m, im: devices.nic_add(env, run.caller, run, c, v, kind=kind, spec=b,
                                                            if_match=im),
           body={"type": "object", "additionalProperties": False, "required": ["bridge"], "properties": nic})
    change("PATCH", "/nics/{key}", "nics.update", "config.network",
           lambda env, run, c, v, b, m, im: devices.nic_update(env, run.caller, run, c, v, kind=kind, key=m["key"],
                                                               spec=b, if_match=im),
           body={"type": "object", "additionalProperties": False, "minProperties": 1, "properties": nic})
    change("DELETE", "/nics/{key}", "nics.delete", "config.network",
           lambda env, run, c, v, b, m, im: devices.nic_delete(env, run.caller, run, c, v, kind=kind, key=m["key"],
                                                               if_match=im))


def _create(plural: str, kind: str):
    """A new guest: the core's :func:`ozek.guests.create.vm` or :func:`~ozek.guests.create.container`."""
    async def handler(request: web.Request, call) -> web.Response:
        b = _body(request)
        cluster = str(b.get("cluster") or "")
        common = {"cluster": cluster, "node": b.get("node"), "placement": b.get("placement") or "node",
                  "name": b.get("name"), "vmid": b.get("vmid"), "pool": b.get("pool"), "storage": b.get("storage"),
                  "disk_gib": b.get("disk_gib"), "bridge": b.get("bridge"), "vlan": b.get("vlan"),
                  "start": bool(b.get("start")), "description": b.get("description")}

        async def fn(run):
            env = _env(request)
            if kind == "qemu":
                return await create.vm(env, run.caller, run, **common, cores=b.get("cores", 2),
                                       memory=b.get("memory", 2048), cpu=b.get("cpu"), ostype=b.get("ostype"),
                                       source=b.get("source"), media_volid=b.get("media"), ciuser=b.get("ciuser"),
                                       ssh_keys=b.get("ssh_keys"))
            return await create.container(env, run.caller, run, **common, cores=b.get("cores", 2),
                                          memory=b.get("memory", 1024), ostemplate=b.get("ostemplate"),
                                          password=b.get("password"), ssh_keys=b.get("ssh_keys"), ip=b.get("ip"),
                                          gw=b.get("gw"), privileged=bool(b.get("privileged")), swap=b.get("swap"),
                                          onboot=bool(b.get("onboot")))
        obj = f"{cluster}/{b['vmid']}" if b.get("vmid") else cluster
        return await changes.run(request, call, f"{plural}.create", fn, obj=obj, privilege=rbac.GUEST_OPS["create"])
    return handler


def _register_create(plural: str, kind: str) -> None:
    text = {"type": "string", "maxLength": 255}
    maybe = {"type": ["string", "null"], "maxLength": 255}
    ints = {"type": "integer"}
    props = {"cluster": text, "node": text, "placement": text, "name": text, "vmid": {"type": ["integer", "null"]},
             "pool": maybe, "storage": text, "disk_gib": ints, "cores": ints, "memory": ints, "bridge": text,
             "vlan": {"type": ["integer", "null"]}, "start": {"type": "boolean"},
             "description": {"type": ["string", "null"], "maxLength": 8000}, "ssh_keys": {
                 "type": ["string", "null"], "maxLength": 16384}}
    if kind == "qemu":
        props.update(cpu=text, ostype=text, source=text, media={"type": ["string", "null"], "maxLength": 352},
                     ciuser=maybe)
        required = ["cluster", "node", "name", "storage", "bridge"]
    else:
        props.update(ostemplate={"type": "string", "maxLength": 352},
                     password={"type": ["string", "null"], "maxLength": 512}, ip=maybe, gw=maybe,
                     privileged={"type": "boolean"}, swap=ints, onboot={"type": "boolean"})
        required = ["cluster", "node", "name", "storage", "bridge", "ostemplate"]
    response = {"type": "object", "properties": {**CHANGE_RESPONSE["properties"], "vmid": {"type": "integer"},
                                                  "node": {"type": "string"}, "placed_by": {"type": "string"},
                                                  "address": {"type": "object"}}}
    operation("POST", f"/{plural}", id=f"{plural}.create", privilege=rbac.GUEST_OPS["create"], kind="object",
              change=True, dry_run=True, status=202, summary=SUMMARY[plural]["create"], response=response,
              body={"type": "object", "additionalProperties": False, "required": required, "properties": props})(
        _create(plural, kind))


def _register_lifecycle(plural: str, kind: str) -> None:
    base = f"/{plural}/{{cluster}}/{{vmid}}"
    read = "vm.read" if kind == "qemu" else "container.read"
    operation("GET", f"{base}/snapshots", id=f"{plural}.snapshots.list", privilege=read, kind="object",
              summary=SUMMARY[plural]["snapshots.list"],
              response={"type": "object", "properties": {"items": {"type": "array", "items": SNAPSHOT},
                                                         "count": {"type": "integer"}}})(_snapshots_list(kind))
    create_body = {"type": "object", "additionalProperties": False, "required": ["name"], "properties": {
        "name": {"type": "string", "maxLength": 40}, "description": {"type": "string", "maxLength": 1000}}}
    if kind == "qemu":
        create_body["properties"]["vmstate"] = {"type": "boolean"}

    async def create(env, run, request, cluster, vmid):
        b = _body(request)
        return await snapshots.create(env, run.caller, run, cluster, vmid, kind=kind, name=b.get("name"),
                                      description=b.get("description") or "", vmstate=bool(b.get("vmstate")))
    operation("POST", f"{base}/snapshots", id=f"{plural}.snapshots.create", privilege="vm.snapshot.create",
              kind="object", change=True, dry_run=True, status=202, summary=SUMMARY[plural]["snapshots.create"],
              body=create_body, response=CHANGE_RESPONSE)(_guest_change(f"{plural}.snapshots.create",
                                                                         "snapshot.create", create))
    rollback_body = {"type": "object", "additionalProperties": False, "required": ["confirm"], "properties": {
        "confirm": {"type": "string", "maxLength": 64}}}
    if kind == "qemu":
        rollback_body["properties"]["start"] = {"type": "boolean"}

    async def rollback(env, run, request, cluster, vmid):
        b = _body(request)
        return await snapshots.rollback(env, run.caller, run, cluster, vmid, kind=kind,
                                        name=request.match_info["name"], confirm=b.get("confirm"),
                                        start=bool(b.get("start")))
    operation("POST", f"{base}/snapshots/{{name}}/rollback", id=f"{plural}.snapshots.rollback",
              privilege="vm.snapshot.rollback", kind="object", change=True, dry_run=True, status=202,
              summary=SUMMARY[plural]["snapshots.rollback"], body=rollback_body,
              response=CHANGE_RESPONSE)(_guest_change(f"{plural}.snapshots.rollback", "snapshot.rollback", rollback))

    async def delete_snapshot(env, run, request, cluster, vmid):
        return await snapshots.delete(env, run.caller, run, cluster, vmid, kind=kind,
                                      name=request.match_info["name"])
    operation("DELETE", f"{base}/snapshots/{{name}}", id=f"{plural}.snapshots.delete",
              privilege="vm.snapshot.delete", kind="object", change=True, dry_run=True, status=202,
              summary=SUMMARY[plural]["snapshots.delete"], response=CHANGE_RESPONSE)(
        _guest_change(f"{plural}.snapshots.delete", "snapshot.delete", delete_snapshot))

    async def template(env, run, request, cluster, vmid):
        return await lifecycle.template(env, run.caller, run, cluster, vmid, kind=kind,
                                        confirm=_body(request).get("confirm"))
    operation("POST", f"{base}/template", id=f"{plural}.template", privilege="vm.template", kind="object",
              change=True, dry_run=True, status=202, summary=SUMMARY[plural]["template"],
              body={"type": "object", "additionalProperties": False, "required": ["confirm"],
                    "properties": {"confirm": {"type": "string", "maxLength": 128}}},
              response=CHANGE_RESPONSE)(_guest_change(f"{plural}.template", "template", template))

    clone_body = {"type": "object", "additionalProperties": False, "required": ["name"], "properties": {
        "name": {"type": "string", "maxLength": 63},
        "newid": {"type": "integer", "minimum": 100, "maximum": 999_999_999},
        "pool": {"type": "string", "maxLength": 100}, "target": {"type": "string", "maxLength": 63},
        "full": {"type": "boolean"}, "storage": {"type": "string", "maxLength": 100},
        "description": {"type": "string", "maxLength": 8000}}}

    async def clone(env, run, request, cluster, vmid):
        b = _body(request)
        return await lifecycle.clone(env, run.caller, run, cluster, vmid, kind=kind, name=b.get("name"),
                                     newid=b.get("newid"), pool=b.get("pool", ""), target=b.get("target"),
                                     full=b.get("full"), storage=b.get("storage"), description=b.get("description"))
    operation("POST", f"{base}/clone", id=f"{plural}.clone", privilege="vm.clone", kind="object", change=True,
              dry_run=True, status=202, summary=SUMMARY[plural]["clone"], body=clone_body,
              response=CHANGE_RESPONSE)(_guest_change(f"{plural}.clone", "clone", clone))
    migrate_body = {"type": "object", "additionalProperties": False, "required": ["target"], "properties": {
        "target": {"type": "string", "maxLength": 63}}}
    if kind == "qemu":
        migrate_body["properties"]["with_local_disks"] = {"type": "boolean"}

    async def migrate(env, run, request, cluster, vmid):
        b = _body(request)
        return await lifecycle.migrate(env, run.caller, run, cluster, vmid, kind=kind, target=b.get("target"),
                                       with_local_disks=bool(b.get("with_local_disks")))
    operation("POST", f"{base}/migrate", id=f"{plural}.migrate", privilege="vm.migrate", kind="object", change=True,
              dry_run=True, status=202, summary=SUMMARY[plural]["migrate"], body=migrate_body,
              response=CHANGE_RESPONSE)(_guest_change(f"{plural}.migrate", "migrate", migrate))

    async def delete(env, run, request, cluster, vmid):
        return await lifecycle.delete(env, run.caller, run, cluster, vmid, kind=kind,
                                      confirm=request.query.get("confirm"))
    operation("DELETE", base, id=f"{plural}.delete", privilege="vm.delete", kind="object", change=True,
              dry_run=True, status=202, summary=SUMMARY[plural]["delete"],
              params={"confirm": {"type": "string", "maxLength": 128}},
              response=CHANGE_RESPONSE)(_guest_change(f"{plural}.delete", "delete", delete))


CONSOLE_RESPONSE = {"type": "object", "required": ["url", "expires"], "additionalProperties": False,
                    "properties": {"url": {"type": "string"}, "expires": {"type": "string"}}}
NO_REPEAT = "ссылка на консоль не повторяется по ключу Idempotency-Key: каждая открывается один раз"


def _console(kind: str):
    """A one-time link to the guest's console (1.26.0, ``ozek.manage.consoles``): not a change — no dry run, no repeat
    by a key (the answer holds the link's key: it is said once and stored nowhere)."""
    async def handler(request: web.Request, call) -> dict:
        if request.query.get("dry_run") in ("true", "1"):
            raise Problem(400, "bad-request", "пробный прогон (dry_run) этой операции не поддерживается")
        if "Idempotency-Key" in request.headers:
            raise Problem(400, "bad-request", NO_REPEAT)
        st = request.app["api"]
        tickets = consoles.Tickets(st.state_dir / consoles.DB, clock=st.clock)
        try:
            out = await consoles.ticket(_env(request), changes.caller_of(call), tickets,
                                        consoles.principal_of(call.principal), request.match_info["cluster"],
                                        request.match_info["vmid"], kind=kind,
                                        base=consoles.console_base(request.host, consoles.CONSOLE_PORT),
                                        bind=(request.get("body") or {}).get("bind"))
        except core.Refused as exc:
            raise Problem(exc.status, exc.code, exc.detail) from None
        return out.data
    return handler


# 1.38.0: ``bind`` — the console's page of a person names its console session (the SHA-256 of its id): the link opens
# only in that session's browser and its console closes with it
CONSOLE_BODY = {"type": "object", "additionalProperties": False, "properties": {"bind": {
    "type": "string", "pattern": "^[0-9a-f]{64}$",
    "description": "SHA-256 сеанса консоли: ссылка откроется только в нём и закроется вместе с ним"}}}


def _register() -> None:
    for plural, (kind, _title) in KINDS.items():
        operation("POST", f"/{plural}/{{cluster}}/{{vmid}}/console", id=f"{plural}.console", privilege="vm.console",
                  kind="object", gate=None, summary=SUMMARY[plural]["console"], response=CONSOLE_RESPONSE,
                  body=CONSOLE_BODY)(_console(kind))
        for action in power.actions(kind):
            operation("POST", f"/{plural}/{{cluster}}/{{vmid}}/power/{action}", id=f"{plural}.power.{action}",
                      privilege=rbac.GUEST_OPS[f"power.{action}"], kind="object", change=True, dry_run=True,
                      gate=power.gate(action), status=202, summary=SUMMARY[plural][f"power.{action}"],
                      response=CHANGE_RESPONSE,
                      body={"type": "object", "additionalProperties": False})(_power(plural, kind, action))
        _register_lifecycle(plural, kind)
        _register_config(plural, kind)
        _register_devices(plural, kind)
        _register_create(plural, kind)


_register()
