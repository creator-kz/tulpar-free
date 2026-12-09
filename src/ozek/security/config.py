# SPDX-License-Identifier: BUSL-1.1
"""``/etc/tulpar/security.yaml``: directories (LDAP / AD), custom roles, role bindings, audit and log forwarding
settings (docs/STAGE5.md). Edited in the console «Безопасность»; every save keeps a ``.bak`` copy and is audited.
Secrets (the directories' service passwords, collector tokens) live in ``secrets.json`` and are referenced by name.
"""
from __future__ import annotations

import copy
import ipaddress
import logging
import os
import re
import shutil
import tempfile
import time
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from tulpar import realms
from tulpar.config import strict_validator

from . import rbac

DEFAULT_PATH = os.environ.get("TULPAR_SECURITY", "/etc/tulpar/security.yaml")
PROXIES_MAX = 32
PROXY_PREFIX_MIN = {4: 8, 6: 16}   # a wider network is not «our proxies» but anyone: the limits would be forged
ID_RE = r"^[a-z][a-z0-9_-]{0,31}$"
SECRET_NAME = r"^[a-z][a-z0-9_]{0,63}$"  # noqa: S105 - pattern of a secret name
RESERVED_PROVIDERS = set(realms.RESERVED)   # pam, pve, evi, local: the built-in directories
KEEP_BAK = 50   # previous versions of security.yaml kept next to it

SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "version": {"type": "integer", "minimum": 0},
        "legacy_pve_admins": {"type": "boolean"},   # read as legacy_evi_admins (the name in the file since 1.18.0)
        "legacy_evi_admins": {"type": "boolean"},
        "providers": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["id", "type", "urls", "base_dn"],
            "properties": {
                "id": {"type": "string", "pattern": ID_RE},
                "type": {"const": "ldap"},
                "title": {"type": "string", "maxLength": 80},
                "kind": {"enum": ["ad", "openldap"]},
                "enabled": {"type": "boolean"},
                "urls": {"type": "array", "minItems": 1,
                         "items": {"type": "string", "pattern": r"^ldaps?://[A-Za-z0-9.\-\[\]:]+(:\d+)?/?$"}},
                "starttls": {"type": "boolean"},
                "base_dn": {"type": "string", "minLength": 3, "maxLength": 512},
                "group_base_dn": {"type": "string", "maxLength": 512},
                "bind_dn": {"type": "string", "maxLength": 512},
                "bind_secret": {"type": "string", "pattern": SECRET_NAME},
                "login_attr": {"type": "string", "pattern": r"^[A-Za-z][A-Za-z0-9-]{0,63}$"},
                "user_filter": {"type": "string", "maxLength": 512, "pattern": r"^\(.*\)$"},
                "group_filter": {"type": "string", "maxLength": 512, "pattern": r"^\(.*\)$"},
                "group_name_attr": {"type": "string", "pattern": r"^[A-Za-z][A-Za-z0-9-]{0,63}$"},
                "nested": {"type": "boolean"},
                "ca": {"type": "string", "maxLength": 4096},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 60},
                # the NetBIOS domain of AD for RDP files of VDI (default: the first DC= of base_dn)
                "netbios": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$"},
            }}},
        "roles": {"type": "object", "additionalProperties": {
            "type": "object", "additionalProperties": False, "required": ["privileges"],
            "properties": {"title": {"type": "string", "maxLength": 80},
                           "privileges": {"type": "array", "items": {"enum": sorted(rbac.catalogue())}}}}},
        "bindings": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["subject", "role"],
            "properties": {"subject": {"type": "string", "maxLength": 300}, "role": {"type": "string"},
                           "scope": {"type": "string"}, "note": {"type": "string", "maxLength": 200}}}},
        # 1.24.0: the applications of the integration API (ozek.api.apps): their secrets as hashes only
        "apps": {"type": "object", "maxProperties": 256, "propertyNames": {"pattern": r"^[a-z][a-z0-9-]{1,31}$"},
                 "additionalProperties": {
                     "type": "object", "additionalProperties": False, "required": ["secret_sha256"],
                     "properties": {
                         "title": {"type": "string", "maxLength": 120},
                         "created": {"type": "string", "maxLength": 40},
                         "expires": {"type": ["string", "null"], "pattern": r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"},
                         "allow": {"type": "array", "maxItems": 32, "uniqueItems": True,
                                   "items": {"type": "string", "maxLength": 49}},
                         "secret_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
                         "cert_sha256": {"type": ["string", "null"], "pattern": r"^[0-9a-f]{64}$"},
                         "disabled": {"type": "boolean"},
                         # when the secret was last changed (unix time): the tokens made before it are refused
                         "rotated": {"type": "number", "minimum": 0}}}},
        "audit": {"type": "object", "additionalProperties": False, "properties": {
            "reads": {"type": "boolean"}, "retention_days": {"type": "integer", "minimum": 30, "maximum": 3650}}},
        # AUTH-02: the reverse proxies in front of the console whose «X-Forwarded-For» it believes (the sign-in
        # limits, the addresses of the journal); none — the header is never read
        "trusted_proxies": {"type": "array", "maxItems": PROXIES_MAX, "uniqueItems": True,
                            "items": {"type": "string", "maxLength": 49, "pattern": r"^[0-9A-Fa-f.:]+(/[0-9]{1,3})?$"}},
        # INF-06: the networks the team of a resource pool may attach its guests to (ozek.security.netpolicy)
        "pool_networks": {"type": "array", "maxItems": 1000, "items": {
            "type": "object", "additionalProperties": False, "required": ["cluster", "pool", "networks"],
            "properties": {
                "cluster": {"type": "string", "pattern": r"^[a-z][a-z0-9-]{0,14}$"},
                "pool": {"type": "string",
                         "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}(/[A-Za-z0-9][A-Za-z0-9._-]{0,31}){0,2}$"},
                "networks": {"type": "array", "maxItems": 64, "uniqueItems": True, "items": {
                    "type": "string", "pattern": r"^[A-Za-z][A-Za-z0-9_.-]{0,15}(:(\*|[0-9]{1,4}(-[0-9]{1,4})?))?$"}},
                "note": {"type": "string", "maxLength": 200}}}},
        "forward": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["name", "type"],
            "properties": {
                "name": {"type": "string", "pattern": ID_RE},
                "type": {"enum": ["syslog", "http"]},
                "enabled": {"type": "boolean"},
                "categories": {"type": "array", "items": {"enum": ["audit", "job", "alert", "log"]}},
                "reads": {"type": "boolean"},
                "nodes": {"type": "boolean"},   # syslog: also the journal of every node (rsyslog, 91-log-forward)
                "host": {"type": "string", "pattern": r"^[A-Za-z0-9.\-:]{1,253}$"},
                "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                "protocol": {"enum": ["udp", "tcp", "tls"]},
                "server_name": {"type": "string", "maxLength": 253},
                "url": {"type": "string", "pattern": r"^https?://\S+$"},
                "format": {"enum": ["ndjson", "elastic", "splunk", "loki"]},
                "index": {"type": "string", "maxLength": 200},
                "token_secret": {"type": "string", "pattern": SECRET_NAME},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "ca": {"type": "string", "maxLength": 4096},
                "client_cert": {"type": "string"},
                "client_key": {"type": "string"},
                "allow_plain_http": {"type": "boolean"},
                "timeout": {"type": "number", "minimum": 1, "maximum": 120},
            }}},
    },
}

log = logging.getLogger(__name__)

DEFAULT: dict[str, Any] = {"version": 0, "legacy_pve_admins": True, "providers": [], "roles": {}, "bindings": [],
                           "audit": {"reads": True, "retention_days": 400}, "forward": [], "trusted_proxies": [],
                           "pool_networks": []}


class ConfigError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


SCHEMA_MAX_RETENTION = 3650      # a damaged policy prunes nothing of the journal


def _read_policy(p: Path) -> tuple[dict, bool]:
    """→ (the mapping of the file, is it damaged): empty, not YAML, not a mapping, or not passing the schema."""
    try:
        text = p.read_text("utf-8")
        loaded = yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return {}, True
    if not isinstance(loaded, dict) or not text.strip():
        return {}, True
    known = {k: v for k, v in loaded.items() if k in SCHEMA["properties"] or k == "legacy_evi_admins"}
    probe = {("legacy_pve_admins" if k == "legacy_evi_admins" else k): v for k, v in known.items()}
    if any(True for _ in strict_validator(SCHEMA).iter_errors({**DEFAULT, **probe})):
        return {}, True
    return loaded, False


def load(path: str | os.PathLike | None = None) -> dict:
    p = Path(path or DEFAULT_PATH)
    data: dict = {}
    damaged = False
    if p.exists():
        data, damaged = _read_policy(p)
        if damaged:
            # VD/BUG-04: a file that exists and is empty, cut or not a policy is DAMAGE (a power cut, a full disk),
            # not «no policy yet». The defaults would switch «EVI administrators are console administrators» back
            # on, drop the directories, the bindings and the forwarding, and cut the retention of the journal to
            # 400 days (the next pruning deletes the rest). The newest copy save() kept is used instead; without
            # one — only root@pam gets in (break-glass), until the policy is saved again.
            log.error("политика безопасности %s повреждена (пустой или обрезанный файл)", p)
            for bak in sorted(p.parent.glob(f"{p.name}.*.bak"), key=lambda x: x.stat().st_mtime, reverse=True):
                data, bad = _read_policy(bak)
                if not bad:
                    log.error("политика безопасности взята из копии %s — проверьте и сохраните её заново", bak.name)
                    damaged = False
                    break
            else:
                data = {"legacy_evi_admins": False, "audit": {"retention_days": SCHEMA_MAX_RETENTION}}
    out = copy.deepcopy(DEFAULT)
    out.update({k: v for k, v in data.items() if k in SCHEMA["properties"]})
    out["audit"] = {**DEFAULT["audit"], **(data.get("audit") or {})}
    # 1.18.0: the file says legacy_evi_admins (no «pve» in the product); the code keeps its one key
    if "legacy_evi_admins" in out:
        out["legacy_pve_admins"] = bool(out.pop("legacy_evi_admins"))
    return out


def problems(data: dict, *, clusters: list[str] | None = None, sites: list[str] | None = None,
             nodes: list[str] | None = None, folders: list[int] | None = None) -> list[str]:
    errs = []
    v = strict_validator(SCHEMA)
    for e in sorted(v.iter_errors(data), key=lambda e: list(e.path)):
        where = "/".join(str(x) for x in e.path) or "(корень)"
        errs.append(f"{where}: {e.message}")
    if errs:
        return errs
    ids = [p["id"] for p in data.get("providers") or []]
    for pid in ids:
        if pid in RESERVED_PROVIDERS:
            errs.append(f"каталог «{pid}»: имя зарезервировано за EVI")
        if ids.count(pid) > 1:
            errs.append(f"каталог «{pid}» описан дважды")
    for p in data.get("providers") or []:
        for url in p["urls"]:
            if url.lower().startswith("ldap://") and not p.get("starttls"):
                errs.append(f"каталог {p['id']}: {url} без шифрования — ldaps:// или starttls: true")
        if p.get("bind_dn") and not p.get("bind_secret"):
            errs.append(f"каталог {p['id']}: для bind_dn укажите bind_secret (имя секрета с паролем)")
    names = [s["name"] for s in data.get("forward") or []]
    for s in data.get("forward") or []:
        if names.count(s["name"]) > 1:
            errs.append(f"приёмник «{s['name']}» описан дважды")
        if s["type"] == "syslog" and not s.get("host"):
            errs.append(f"приёмник {s['name']}: укажите host")
        if s.get("nodes") and s["type"] != "syslog":
            errs.append(f"приёмник {s['name']}: журналы узлов пересылаются только по syslog")
        if s["type"] == "http" and not s.get("url"):
            errs.append(f"приёмник {s['name']}: укажите url")
        if s["type"] == "http" and str(s.get("url", "")).startswith("http://") and not s.get("allow_plain_http"):
            errs.append(f"приёмник {s['name']}: нужен https://")
    for name, app in sorted((data.get("apps") or {}).items()):
        for net in app.get("allow") or []:
            try:
                ipaddress.ip_network(net, strict=False)
            except ValueError:
                errs.append(f"приложение {name}: адрес или сеть «{net}» не по правилам")
        if app.get("expires"):
            try:
                date.fromisoformat(app["expires"])
            except ValueError:
                errs.append(f"приложение {name}: срок «{app['expires']}» — дата ГГГГ-ММ-ДД")
    errs += _proxy_problems(data.get("trusted_proxies") or [])
    errs += _pool_network_problems(data.get("pool_networks") or [])
    errs += rbac.validate(data, clusters=clusters, sites=sites, providers=["pam", "pve"] + ids, nodes=nodes,
                          folders=folders)
    return errs


def proxy_networks(items) -> tuple:
    """The networks of ``trusted_proxies`` (an entry that is not one is skipped: :func:`problems` refuses it)."""
    import ipaddress
    out = []
    for x in items or []:
        try:
            net = ipaddress.ip_network(str(x), strict=False)
        except ValueError:
            continue
        if net.prefixlen >= PROXY_PREFIX_MIN[net.version]:
            out.append(net)
    return tuple(out)


def _pool_network_problems(items) -> list[str]:
    errs, seen = [], set()
    for e in items:
        key = (e["cluster"], e["pool"])
        if key in seen:
            errs.append(f"сети пула {e['pool']} (кластер {e['cluster']}) описаны дважды")
        seen.add(key)
        for network in e["networks"]:
            _, _, vlan = network.partition(":")
            lo, _, hi = vlan.partition("-")
            if lo.isdigit() and not (1 <= int(lo) <= int(hi or lo) <= 4094):
                errs.append(f"сети пула {e['pool']}: «{network}» — VLAN от 1 до 4094, начало диапазона не больше "
                            "конца")
    return errs


def _proxy_problems(items) -> list[str]:
    import ipaddress
    errs = []
    for x in items:
        try:
            net = ipaddress.ip_network(str(x), strict=False)
        except ValueError:
            errs.append(f"обратный прокси «{x}»: не адрес и не сеть")
            continue
        if net.prefixlen < PROXY_PREFIX_MIN[net.version]:
            errs.append(f"обратный прокси «{x}»: сеть слишком широка — укажите адреса своих прокси")
    return errs


def save(data: dict, path: str | os.PathLike | None = None, **ctx) -> dict:
    """Validate, bump ``version``, keep ``security.yaml.<time>.bak``, write atomically (0640)."""
    errs = problems(data, **ctx)
    if errs:
        raise ConfigError(errs)
    p = Path(path or DEFAULT_PATH)
    out = copy.deepcopy(data)
    if "legacy_pve_admins" in out:     # written under its name for people (load reads both)
        out = {("legacy_evi_admins" if k == "legacy_pve_admins" else k): v for k, v in out.items()}
    old_version = int(load(p).get("version", 0))
    out["version"] = old_version + 1
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        shutil.copy2(p, p.with_name(f"{p.name}.{time.strftime('%Y%m%d-%H%M%S')}-v{old_version}.bak"))
        for old in sorted(p.parent.glob(f"{p.name}.*.bak"), key=lambda x: x.stat().st_mtime)[:-KEEP_BAK]:
            old.unlink(missing_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".security-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        yaml.safe_dump(out, fh, allow_unicode=True, sort_keys=False)
    os.chmod(tmp, 0o640)
    from tulpar import durable
    durable.replace(tmp, p)                         # VD/BUG-04
    return out


def provider(data: dict, pid: str) -> dict | None:
    return next((p for p in data.get("providers") or [] if p["id"] == pid and p.get("enabled", True)), None)


def subject_ok(s: str) -> bool:
    return bool(rbac.SUBJECT_RE.fullmatch(s))


SAFE_DN = re.compile(r"^[^\x00\n\r]{1,512}$")
