# SPDX-License-Identifier: BUSL-1.1
"""Cloud-init of a VM (1.31.0, IaC): its user, SSH keys, password, the addresses of its network cards and DNS.

* Changed under the configuration's digest (``If-Match``), as the other parts of a configuration: a file changed since
  the caller read it is refused (412) before anything is sent.
* Only the keys given change; ``null`` clears one; ``ip`` is the whole list — ``ip[i]`` is the address of ``netI``
  (``null`` — none for it), the cards past its end lose theirs.
* A VM without a cloud-init drive gets one on ``storage`` (the first free IDE slot, ``ide2`` first) — without it 409.
* The password goes to EVI (which keeps its hash) and nowhere else: the journal and the plan show ``***``, reads only
  ``password_set``.

Read with the configuration (:func:`view`): what IaC writes it reads back in the same shape."""
from __future__ import annotations

import re
import urllib.parse
from typing import Any

from ..security import rbac
from .config import _digest, _read
from .core import Caller, Env, Outcome, Run, conflict, invalid, locate, require
from .create import CIUSER_RE
from .devices import CIDR4_RE, IP4_RE
from .lifecycle import checked

NET_KEY_RE = re.compile(r"^net(\d+)$")
KEY_LINE_RE = re.compile(r"^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)"
                         r"@openssh\.com) [A-Za-z0-9+/=]{16,16384}( [ -~]{0,255})?$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}"
                       r"[A-Za-z0-9])?$")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
DRIVE_SLOTS = ("ide2", "ide0", "ide1", "ide3")      # where a cloud-init drive goes: ide2 as EVI's guide has it
DONE = "Облачная инициализация сохранена: действует при следующем запуске ВМ."


DRIVE_VOLUME_RE = re.compile(r"(^|[:/])(vm-\d+-)?cloudinit(\.(qcow2|raw))?$")    # «s:cloudinit», «s:vm-101-cloudinit»


def drive_of(conf: dict) -> str | None:
    """The slot of the VM's cloud-init drive, if it has one."""
    for k, v in conf.items():
        if re.fullmatch(r"(ide|sata|scsi)\d+", str(k)) and DRIVE_VOLUME_RE.search(str(v).split(",", 1)[0]):
            return str(k)
    return None


def _nics(conf: dict) -> list[int]:
    return sorted(int(m[1]) for k in conf if (m := NET_KEY_RE.fullmatch(str(k))))


def _ipconfig(raw: str) -> dict[str, Any]:
    """«ip=10.0.0.5/24,gw=10.0.0.1» → {"address", "gateway"} (IPv6 keys, which IaC does not set, are not shown)."""
    parts = dict(p.split("=", 1) for p in str(raw or "").split(",") if "=" in p)
    return {"address": parts.get("ip") or "dhcp", "gateway": parts.get("gw")}


def view(conf: dict) -> dict[str, Any]:
    """Cloud-init as a read gives it: the user, the keys (one a line), whether a password is set, the addresses in the
    order of the cards, DNS — never the password itself."""
    top = max((int(k[8:]) for k in conf if re.fullmatch(r"ipconfig\d+", str(k))), default=-1)
    ips: list[dict | None] = [_ipconfig(conf[f"ipconfig{n}"]) if f"ipconfig{n}" in conf else None
                              for n in range(top + 1)]          # ip[i] is netI's; a card without one — null
    keys = urllib.parse.unquote(str(conf.get("sshkeys") or "")).strip()
    return {"drive": drive_of(conf) is not None, "user": conf.get("ciuser") or None, "ssh_keys": keys or None,
            "password_set": bool(conf.get("cipassword")), "ip": ips,
            "nameserver": conf.get("nameserver") or None, "searchdomain": conf.get("searchdomain") or None}


def _keys(raw: str) -> str:
    lines = [ln.strip() for ln in str(raw).replace("\r\n", "\n").split("\n") if ln.strip()]
    for ln in lines:
        if not KEY_LINE_RE.fullmatch(ln):
            raise invalid(f"ключ SSH: «{ln[:40]}…» — не открытый ключ OpenSSH (ssh-ed25519 …, ssh-rsa …)")
    return urllib.parse.quote("\n".join(lines), safe="")


def _addresses(items: list, nics: list[int]) -> dict[str, str]:
    out: dict[str, str] = {}
    for i, item in enumerate(items):
        if item is None:                 # netI without an address of cloud-init
            continue
        if i not in nics:
            raise invalid(f"адрес для net{i}: у ВМ нет сетевого адаптера net{i}")
        addr = str(item.get("address") or "dhcp").strip()
        if addr != "dhcp":
            checked(CIDR4_RE, addr, f"адрес net{i} (CIDR, например 10.0.0.5/24, или dhcp)")
        gw = str(item.get("gateway") or "").strip()
        if gw and addr == "dhcp":
            raise invalid(f"шлюз net{i}: при dhcp шлюз задаёт DHCP")
        out[f"ipconfig{i}"] = f"ip={addr}" + (f",gw={checked(IP4_RE, gw, f'шлюз net{i}')}" if gw else "")
    return out


def _params(body: dict, conf: dict) -> tuple[dict[str, Any], list[str]]:
    """The EVI parameters of the change and the keys it deletes."""
    params: dict[str, Any] = {}
    delete: list[str] = []

    def put(key: str, value: Any) -> None:
        if value is None:
            if key in conf:
                delete.append(key)
        else:
            params[key] = value
    if "user" in body:
        put("ciuser", None if body["user"] is None else checked(CIUSER_RE, str(body["user"]).strip(), "пользователь"))
    if "ssh_keys" in body:
        raw = body["ssh_keys"]
        put("sshkeys", _keys(raw) if raw and str(raw).strip() else None)
    if "password" in body:
        pw = body["password"]
        if pw is not None and (not str(pw) or any(ord(ch) < 32 for ch in str(pw))):
            raise invalid("пароль: непустая строка без управляющих символов")
        put("cipassword", None if pw is None else str(pw))
    if "ip" in body:
        items = body["ip"] or []
        given = _addresses(items, _nics(conf))
        params.update(given)
        delete += [k for k in conf if re.fullmatch(r"ipconfig\d+", str(k)) and k not in given]
    if "nameserver" in body:
        ns = body["nameserver"]
        if ns is not None:
            for a in str(ns).split():
                checked(IP4_RE, a, "DNS-сервер (адрес IPv4)")
        put("nameserver", " ".join(str(ns).split()) if ns and str(ns).split() else None)
    if "searchdomain" in body:
        sd = body["searchdomain"]
        if sd is not None:
            for d in str(sd).split():
                checked(DOMAIN_RE, d, "домен поиска")
        put("searchdomain", " ".join(str(sd).split()) if sd and str(sd).split() else None)
    return params, delete


async def change(env: Env, caller: Caller, run: Run, cluster: str, vmid: Any, body: dict, *,
                 if_match: str | None = None) -> Outcome:
    """Cloud-init of a VM changed as ``body`` says (the module's rules)."""
    priv = rbac.GUEST_OPS["config.cloudinit"]
    api, g = await locate(env, caller, cluster, vmid, kind="qemu", attempt=priv)
    require(caller, priv, g.scopes)
    async with env.lock(cluster, g.vmid):
        conf = await _read(api, f"{g.base}/config") or {}
        digest = _digest(conf, if_match)
        params, delete = _params(body, conf)
        if drive_of(conf) is None:
            storage = str(body.get("storage") or "").strip()
            if not storage:
                raise conflict("у ВМ нет диска облачной инициализации — укажите storage, чтобы его добавить")
            slot = next((s for s in DRIVE_SLOTS if s not in conf), None)
            if slot is None:
                raise conflict("у ВМ заняты все слоты IDE — диску облачной инициализации некуда встать")
            params[slot] = f"{checked(STORAGE_RE, storage, 'хранилище')}:cloudinit"
        if not params and not delete:
            raise invalid("нечего менять")
        res = await run.call(cluster, "guest.config.cloudinit", g.obj, "PUT", f"{g.base}/config", **params,
                             **({"delete": ",".join(delete)} if delete else {}), **digest)
        run.forget(cluster, g.vmid)
    upid = res if isinstance(res, str) and res.startswith("UPID:") else None
    return Outcome(message=DONE, obj=g.obj, upid=upid, node=g.node, scopes=g.scopes)
