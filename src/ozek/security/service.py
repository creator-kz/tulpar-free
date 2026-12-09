# SPDX-License-Identifier: BUSL-1.1
"""The security services of one console process: configuration (``security.yaml``), the directories, role
resolution and the audit log (docs/STAGE5.md)."""
from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import config as cfgmod
from . import rbac
from .audit import AuditLog

log = logging.getLogger("ozek.security")
SEALED = "audit_chain_signed"  # secrets.json: the audit log has had a signed head (AUTH-07)
PVE_ADMINS = "pve-admins"   # pseudo group of PVE users with Sys.Modify + VM.Allocate on / (legacy_pve_admins)


@dataclass
class Identity:
    user: str                       # name@provider
    provider: str                   # pam | pve | <directory id>
    groups: list[str] = field(default_factory=list)   # name@provider
    display: str | None = None
    legacy_admin: bool = False      # a PVE administrator (Sys.Modify + VM.Allocate on /)


class AuditUnavailable(RuntimeError):
    pass


class SecurityService:
    def __init__(self, *, config_path: str | os.PathLike | None = None, secrets_path: str | os.PathLike | None = None,
                 audit_dir: str | os.PathLike | None = None):
        from tulpar import secrets as secrets_mod
        self.config_path = Path(config_path or os.environ.get("TULPAR_SECURITY") or cfgmod.DEFAULT_PATH)
        self.secrets_path = Path(secrets_path or os.environ.get("TULPAR_SECRETS") or secrets_mod.DEFAULT_PATH)
        self.audit_dir = Path(audit_dir or os.environ.get("TULPAR_AUDIT_DIR") or "/var/lib/tulpar/audit")
        self._lock = threading.RLock()  # audit_log() reads the configuration under the same lock
        self._cfg: tuple[tuple | None, dict] | None = None
        self._audit: AuditLog | None = None
        self.last_verify: dict | None = None   # the last integrity check from the console
        self._proxies: tuple[dict, tuple] | None = None

    # -- configuration ----------------------------------------------------------------------------------------
    def config(self) -> dict:
        from tulpar import durable
        key = durable.stamp(self.config_path)       # a rewrite by the command line within one clock tick too
        with self._lock:
            if self._cfg is None or self._cfg[0] != key:
                self._cfg = (key, cfgmod.load(self.config_path))
            return self._cfg[1]

    def save(self, data: dict, **ctx: Any) -> dict:
        out = cfgmod.save(data, self.config_path, **ctx)
        with self._lock:
            self._cfg = None
        return out

    def secrets(self) -> dict:
        from tulpar import secrets as secrets_mod
        try:
            return secrets_mod.load(self.secrets_path)
        except (OSError, ValueError):
            return {}

    def set_secret(self, name: str, value: str) -> None:
        from tulpar import secrets as secrets_mod
        with secrets_mod.locked(self.secrets_path) as data:   # the CLI and deployments write the same file
            data[name] = value

    def drop_secret(self, name: str) -> None:
        """The secret of an entry that is gone (a directory, a sink): it must not wait for a namesake."""
        from tulpar import secrets as secrets_mod
        with secrets_mod.locked(self.secrets_path) as data:
            data.pop(name, None)

    # -- audit ------------------------------------------------------------------------------------------------
    def audit_log(self) -> AuditLog:
        with self._lock:
            if self._audit is None:
                from tulpar import secrets as secrets_mod
                key = self.secrets().get("audit_hmac_key")
                if not key:
                    try:
                        key = secrets_mod.ensure(self.secrets_path).get("audit_hmac_key")
                    except (OSError, ValueError) as exc:
                        raise OSError(f"нет ключа журнала аудита (audit_hmac_key): {exc}") from exc
                if not key:
                    raise OSError("нет ключа журнала аудита (audit_hmac_key в secrets.json)")
                # the log has had a signed head (AUTH-07): kept where the key is, out of reach of a writer of the log
                self._audit = AuditLog(self.audit_dir, key, sealed=bool(self.secrets().get(SEALED)))
            self._audit.retention_days = int(self.config().get("audit", {}).get("retention_days", 400))
            return self._audit

    def audit(self, rec: dict, *, required: bool = False) -> dict | None:
        """Write an audit record. ``required``: a failure raises :class:`AuditUnavailable` (changes are refused when
        they cannot be audited); otherwise it is logged."""
        try:
            alog = self.audit_log()
            out = alog.append(rec)
        except OSError as exc:
            log.error("audit log unavailable: %s", exc)
            if required:
                raise AuditUnavailable(str(exc)) from exc
            return None
        if not alog.sealed:          # the first signed head: from now on the log must keep one
            try:
                self.set_secret(SEALED, "1")
                alog.sealed = True
            except (OSError, ValueError) as exc:
                log.warning("audit log: the mark of the signed head is not saved: %s", exc)
        return out

    def trusted_proxies(self) -> tuple:
        """The networks of the reverse proxies whose «X-Forwarded-For» the console believes (AUTH-02); parsed once
        per version of the policy."""
        cfg = self.config()
        cached = self._proxies
        if cached is None or cached[0] is not cfg:
            cached = self._proxies = (cfg, cfgmod.proxy_networks(cfg.get("trusted_proxies")))
        return cached[1]

    # -- identity -----------------------------------------------------------------------------------------------
    def providers(self) -> list[dict]:
        return [p for p in self.config().get("providers") or [] if p.get("enabled", True)]

    def ldap(self, pid: str):
        from .ldap import LdapProvider
        p = cfgmod.provider(self.config(), pid)
        if p is None:
            return None
        sec = self.secrets()
        return LdapProvider(p, sec.get(p.get("bind_secret") or ""), self.ca_pem(p.get("ca"), "site"))

    def ca_pem(self, ca: str | None, default: str = "site") -> str | None:
        """PEM of the CAs to trust: ``site`` (the platform CA), ``system`` (None: the system store), inline PEM or
        a file path. An unreadable file raises — never a silent fallback to other CAs."""
        ca = (ca or default).strip()
        if ca == "site":
            pem = self.secrets().get("ca_cert_pem")
            if not pem:
                raise OSError("нет сертификата CA площадки (ca_cert_pem в secrets.json)")
            return pem
        if ca == "system":
            return None
        if ca.startswith("-----BEGIN"):
            return ca
        pem = _read(ca)
        if not pem:
            raise OSError(f"файл CA {ca} не читается")
        return pem

    def sinks(self, names: list[str] | None = None) -> list:
        """The enabled forwarding sinks (``ozek.security.forward.Sink``); a sink whose CA cannot be read reports
        the error on each attempt."""
        from .forward import Sink
        sec = self.secrets()
        out = []
        for s in self.config().get("forward") or []:
            if not s.get("enabled", True) or (names is not None and s["name"] not in names):
                continue
            try:
                ca, err = self.ca_pem(s.get("ca"), "system"), None
            except OSError as exc:
                ca, err = None, str(exc)
            out.append(Sink(s, secrets=sec, ca_pem=ca, ca_error=err))
        return out

    def grants(self, ident: Identity, config: dict | None = None) -> rbac.Grants:
        """What ``ident`` may do under the policy in force (or under ``config``: a change being checked)."""
        cfg = self.config() if config is None else config
        groups = list(ident.groups)
        g = rbac.grants_for(ident.user, groups, cfg)
        if ident.legacy_admin and cfg.get("legacy_pve_admins", True) and not g.allowed("security.manage"):
            by = dict(g.by_scope)
            by["/"] = frozenset(set(by.get("/", ())) | rbac.expand(rbac.PRIVILEGES))
            g = rbac.Grants(by, tuple(dict.fromkeys((*g.roles, "Administrator"))))
        return g

    def policy_version(self) -> int:
        return int(self.config().get("version", 0))


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text()
    except OSError:
        return None
