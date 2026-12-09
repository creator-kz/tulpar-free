# SPDX-License-Identifier: BUSL-1.1
"""Login against LDAP directories: Active Directory and OpenLDAP (docs/STAGE5.md §1).

The account is found with the service account (``bind_dn``, password in ``secrets.json``), the password is checked
by binding as the account itself over LDAPS (or StartTLS) with the server certificate verified, and the groups are
read for the role bindings: in AD with nested groups (matching rule ``LDAP_MATCHING_RULE_IN_CHAIN``), in OpenLDAP by
``member`` / ``uniqueMember`` / ``memberUid``. Disabled AD accounts are refused, an empty password never reaches the
directory (an LDAP bind with an empty password is an anonymous bind that "succeeds").
"""
from __future__ import annotations

import logging
import ssl
from dataclasses import dataclass, field

log = logging.getLogger("ozek.security.ldap")
DEFAULTS = {
    # AD groups are named by sAMAccountName, unique in the domain (AUTH-05: cn is unique only within its container —
    # two groups «Admins» in two OUs gave the same roles); «group_name_attr: cn» keeps the old naming
    "ad": {"login_attr": "sAMAccountName", "user_filter": "(&(objectCategory=person)(objectClass=user))",
           "group_filter": "(objectClass=group)", "group_name_attr": "sAMAccountName"},
    "openldap": {"login_attr": "uid", "user_filter": "(objectClass=inetOrgPerson)",
                 "group_filter": ("(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)"
                                  "(objectClass=posixGroup))"),
                 "group_name_attr": "cn"},
}
AD_DISABLED = 0x2
AD_LOCKED = 0x10
IN_CHAIN = "1.2.840.113556.1.4.1941"
MAX_LOGIN = 256


class LdapAuthError(Exception):
    """Wrong credentials, a refused account or no answer: the message is shown to the user (Russian)."""


@dataclass
class Identity:
    user: str                    # login@provider
    login: str
    provider: str
    dn: str
    display: str | None = None
    mail: str | None = None
    groups: list[str] = field(default_factory=list)   # group names (group_name_attr), without the provider


def _first(entry, attr: str) -> str | None:
    try:
        v = entry[attr].value
    except (KeyError, IndexError, AttributeError):
        return None
    if isinstance(v, list):
        return str(v[0]) if v else None
    return None if v is None else str(v)


def _answered(conn, directory: str, *, groups: bool = False) -> None:
    """The directory answered the search (success, or the size limit: two accounts of one name, read as none). A
    refusal — busy, unavailable, a time limit — tells nothing of the account: it is a check that cannot be made now,
    not «the account is gone» or «it has no groups» (the review of 1.19.0: every session of the directory ended at its
    next check). The connections raise no exceptions of their own for a result: it is read here."""
    res = getattr(conn, "result", None) or {}
    code = res.get("result", 0)
    if code not in (0, 4):
        why = res.get("description") or code
        if groups:
            raise LdapAuthError(f"каталог {directory}: поиск групп учётной записи не удался ({why})")
        raise LdapAuthError(f"каталог {directory}: поиск учётной записи не удался ({why})")


def filetime(value) -> float | None:
    """``pwdLastSet`` of Active Directory as a Unix time: 100-ns intervals since 1601 (a date when ldap3 knows the
    schema); 0 — «must change the password at the next logon» (an administrator reset it); None — not given."""
    if value is None or value == "":
        return None
    if hasattr(value, "timestamp"):
        return float(value.timestamp())
    try:
        n = int(str(value))
    except ValueError:
        from datetime import UTC, datetime
        try:      # «1601-01-01 00:00:00+00:00» or a date: what _first makes of a date of ldap3
            t = datetime.fromisoformat(str(value))
        except ValueError:
            return None
        t = t if t.tzinfo else t.replace(tzinfo=UTC)
        return 0.0 if t.year <= 1601 else t.timestamp()
    return 0.0 if n <= 0 else n / 10_000_000 - 11_644_473_600


class LdapProvider:
    """One directory (``security.yaml`` → ``providers[]`` with ``type: ldap``)."""

    def __init__(self, cfg: dict, bind_password: str | None, ca_pem: str | None = None):
        self.cfg = cfg
        self.id = cfg["id"]
        self.kind = cfg.get("kind", "ad")
        d = DEFAULTS[self.kind]
        self.login_attr = cfg.get("login_attr") or d["login_attr"]
        self.user_filter = cfg.get("user_filter") or d["user_filter"]
        self.group_filter = cfg.get("group_filter") or d["group_filter"]
        self.group_name_attr = cfg.get("group_name_attr") or d["group_name_attr"]
        self.base_dn = cfg["base_dn"]
        self.group_base_dn = cfg.get("group_base_dn") or self.base_dn
        self.bind_dn = cfg.get("bind_dn")
        self.bind_password = bind_password
        self.ca_pem = ca_pem
        self.timeout = int(cfg.get("timeout", 5))

    # -- connections ---------------------------------------------------------------------------------------
    def _tls(self):
        from ldap3 import Tls
        kw = {"validate": ssl.CERT_REQUIRED, "version": ssl.PROTOCOL_TLS_CLIENT}
        if self.ca_pem:
            kw["ca_certs_data"] = self.ca_pem
        return Tls(**kw)

    def _pool(self):
        from ldap3 import FIRST, Server, ServerPool
        servers = []
        for url in self.cfg["urls"]:
            ssl_on = url.lower().startswith("ldaps://")
            if not ssl_on and not self.cfg.get("starttls"):
                raise LdapAuthError(f"каталог {self.id}: {url} без TLS — используйте ldaps:// или starttls")
            servers.append(Server(url, use_ssl=ssl_on, tls=self._tls(), connect_timeout=self.timeout,
                                  get_info="NO_INFO"))
        return ServerPool(servers, FIRST, active=1, exhaust=True)

    def _connect(self, user: str | None, password: str | None):
        from ldap3 import SIMPLE, Connection
        from ldap3.core.exceptions import LDAPException
        conn = Connection(self._pool(), user=user, password=password, authentication=SIMPLE,
                          receive_timeout=self.timeout, raise_exceptions=False, read_only=True, auto_referrals=False)
        try:
            conn.open()  # ldap3 returns None here; failures raise (socket, TLS) or leave the connection closed
            if conn.closed:
                raise LdapAuthError(f"каталог {self.id} недоступен")
            if self.cfg.get("starttls") and not conn.server.ssl and not conn.start_tls():
                raise LdapAuthError(f"каталог {self.id}: StartTLS не удался")
            ok = conn.bind()
        except LDAPException as exc:
            log.warning("directory %s: %s: %s", self.id, type(exc).__name__, exc)
            raise LdapAuthError(f"каталог {self.id} недоступен: {type(exc).__name__}") from exc
        if not ok:
            conn.unbind()
            return None
        return conn

    # -- the login ---------------------------------------------------------------------------------------------
    def authenticate(self, login: str, password: str) -> Identity:
        from ldap3.utils.conv import escape_filter_chars
        login = (login or "").strip()
        if not login or len(login) > MAX_LOGIN or not password:
            raise LdapAuthError("неверное имя пользователя или пароль")
        if "@" in login and self.kind == "ad" and self.login_attr == "sAMAccountName":
            login = login.split("@", 1)[0]  # user@domain → its sAMAccountName
        svc = self._connect(self.bind_dn, self.bind_password)
        if svc is None:
            raise LdapAuthError(f"каталог {self.id}: служебная учётная запись не принята — проверьте bind_dn и пароль")
        try:
            flt = f"(&{self.user_filter}({self.login_attr}={escape_filter_chars(login)}))"
            attrs = ["displayName", "mail", "userAccountControl", self.login_attr, "uid"]
            svc.search(self.base_dn, flt, attributes=attrs, size_limit=2)
            entries = [e for e in svc.entries]
            if len(entries) != 1:
                raise LdapAuthError("неверное имя пользователя или пароль")
            entry = entries[0]
            dn = entry.entry_dn
            uac = _first(entry, "userAccountControl")
            if self.kind == "ad" and uac and int(uac) & (AD_DISABLED | AD_LOCKED):
                raise LdapAuthError("учётная запись отключена или заблокирована в каталоге")
            user_conn = self._connect(dn, password)
            if user_conn is None:
                raise LdapAuthError("неверное имя пользователя или пароль")
            user_conn.unbind()
            groups = self._groups(svc, dn, _first(entry, "uid") or login)
            name = _first(entry, self.login_attr) or login
            return Identity(user=f"{name}@{self.id}", login=name, provider=self.id, dn=dn,
                            display=_first(entry, "displayName"), mail=_first(entry, "mail"), groups=groups)
        finally:
            svc.unbind()

    def _groups(self, conn, dn: str, uid: str) -> list[str]:
        from ldap3.utils.conv import escape_filter_chars
        edn = escape_filter_chars(dn)
        if self.kind == "ad" and self.cfg.get("nested", True):
            member = f"(member:{IN_CHAIN}:={edn})"
        else:
            member = f"(|(member={edn})(uniqueMember={edn})(memberUid={escape_filter_chars(uid)}))"
        out = []
        for e in conn.extend.standard.paged_search(self.group_base_dn, f"(&{self.group_filter}{member})",
                                                   attributes=[self.group_name_attr], paged_size=500,
                                                   generator=True):
            if e.get("type") != "searchResEntry":
                continue
            vals = (e.get("attributes") or {}).get(self.group_name_attr)
            name = vals[0] if isinstance(vals, list) and vals else vals
            if name:
                out.append(str(name))
        return sorted(set(out), key=str.casefold)

    def groups_of(self, login: str) -> list[str]:
        """Groups of an account looked up with the service account (no password of the user): «ozek security
        whois --lookup»."""
        from ldap3.utils.conv import escape_filter_chars
        svc = self._connect(self.bind_dn, self.bind_password)
        if svc is None:
            raise LdapAuthError(f"каталог {self.id}: служебная учётная запись не принята")
        try:
            flt = f"(&{self.user_filter}({self.login_attr}={escape_filter_chars(login)}))"
            svc.search(self.base_dn, flt, attributes=["uid"], size_limit=2)
            if len(svc.entries) != 1:
                raise LdapAuthError(f"учётная запись {login} не найдена")
            entry = svc.entries[0]
            return self._groups(svc, entry.entry_dn, _first(entry, "uid") or login)
        finally:
            svc.unbind()

    def recheck(self, login: str, since: float):
        """The account as the directory has it now, looked up by the service account (no password of the user):
        gone, disabled, its password changed after ``since`` (Active Directory), or its groups — a session checks its
        account again with it (AUTH-06)."""
        from ldap3.utils.conv import escape_filter_chars

        from .recheck import Account
        svc = self._connect(self.bind_dn, self.bind_password)
        if svc is None:
            raise LdapAuthError(f"каталог {self.id}: служебная учётная запись не принята")
        try:
            flt = f"(&{self.user_filter}({self.login_attr}={escape_filter_chars(login)}))"
            svc.search(self.base_dn, flt, attributes=["userAccountControl", "pwdLastSet", "uid"], size_limit=2)
            _answered(svc, self.id)
            entries = list(svc.entries)
            if len(entries) != 1:
                return Account(gone=True)
            entry = entries[0]
            uac = _first(entry, "userAccountControl")
            if self.kind == "ad" and uac and int(uac) & (AD_DISABLED | AD_LOCKED):
                return Account(disabled=True)
            if self.kind == "ad":
                changed = filetime(_first(entry, "pwdLastSet"))
                if changed is not None and (changed == 0 or changed > since):
                    return Account(password_changed=True)
            groups = self._groups(svc, entry.entry_dn, _first(entry, "uid") or login)
            _answered(svc, self.id, groups=True)
            return Account(groups=groups)
        finally:
            svc.unbind()

    def check(self) -> dict:
        """Connectivity check for the console: the service account binds, the base is readable."""
        svc = self._connect(self.bind_dn, self.bind_password)
        if svc is None:
            return {"ok": False, "error": "служебная учётная запись не принята"}
        try:
            svc.search(self.base_dn, "(objectClass=*)", search_scope="BASE", attributes=["objectClass"])
            return {"ok": bool(svc.entries), "server": str(svc.server.host)}
        finally:
            svc.unbind()
