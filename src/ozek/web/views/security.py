# SPDX-License-Identifier: BUSL-1.1
"""Безопасность (docs/STAGE5.md): directories (LDAP / Active Directory) and the check of a login with its groups and
roles, custom roles, role bindings of users and directory groups at a scope, audit settings, forwarding of the
journal to the organization's collector (state, test event); Журнал безопасности: every audit record with filters,
chain verification, export. Every change is validated, saved with a .bak copy and audited; passwords and tokens go to
secrets.json and are never shown back."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
import time
import urllib.parse

from aiohttp import web

from tulpar import realms as accounts
from tulpar.web import app as core

from ... import i18n, topology
from ...security import config as cfgmod
from ...security import forward as fwd
from ...security import rbac
from ...security.ldap import LdapAuthError
from ...security.service import Identity
from .. import data, render

HELP = (
    "Вход в консоль — локальной учётной записью EVI или каталога организации (Active Directory, LDAP). Что "
    "может пользователь, определяют роли: роль — набор прав (просмотр, питание ВМ, сеть, Kubernetes, безопасность…), "
    "назначение — роль пользователю или группе каталога в области: вся платформа «/», кластер или площадка. Права "
    "суммируются по всем назначениям пользователя и его групп (вложенные группы AD учитываются). Без назначений "
    "войти нельзя. root@pam — всегда администратор: это аварийный вход на случай, если каталог недоступен.\n"
    "Пароль служебной учётной записи каталога и токены приёмников журналов хранятся в /etc/tulpar/secrets.json и "
    "в консоли не показываются. Соединение с каталогом — только LDAPS или StartTLS с проверкой сертификата (CA "
    "площадки, системные CA или свой).\n"
    "Журнал безопасности записывает каждый вход и выход, каждое изменение и отказ в доступе, а также (если включено) "
    "каждый просмотр страниц. Записи связаны цепочкой HMAC: удаление, вставка или правка записи обнаруживаются "
    "проверкой целостности. Пересылка отправляет записи во внешнюю систему (syslog RFC 5424 по UDP/TCP/TLS или "
    "HTTPS: NDJSON, Elastic, Splunk HEC, Loki) с повтором при недоступности приёмника: ничего не теряется."
)
ID_RE = re.compile(cfgmod.ID_RE)


def _sec(request: web.Request):
    return request.app["security"]


def _ctx_lists(request: web.Request) -> tuple[list[str], list[str]]:
    cfg, _w, _e = data.model(request)
    if not cfg:
        return [], []
    return topology.cluster_names(cfg), [s["name"] for s in topology.sites(cfg)]


def _audit(request: web.Request, action: str, **kw) -> None:
    _sec(request).audit({"type": "security", "action": action, "user": request.get("user"),
                         "ip": core.client_ip(request), "result": "ok", **kw})


def _locks_out(request: web.Request, new: dict) -> bool:
    """Would the policy ``new`` take the right to manage security away from the person saving it? (root@pam is
    always an administrator — the way back in.)"""
    sess = request.get("session")
    user = str(getattr(sess, "user", "") or request.get("user") or "")
    if not user or user.casefold() == rbac.BREAK_GLASS:
        return False
    ident = Identity(user=user, provider=getattr(sess, "provider", None) or user.rpartition("@")[2],
                     groups=list(getattr(sess, "groups", ()) or ()),
                     legacy_admin=bool(getattr(sess, "legacy_admin", False)))
    return (_sec(request).grants(ident).allowed("security.manage")
            and not _sec(request).grants(ident, new).allowed("security.manage"))


def _save(request: web.Request, mutate, action: str, *, secret: tuple[str, str] | None = None,
          drop: str | None = None, **kw) -> web.HTTPFound:
    """Save the changed policy. ``secret`` (name, value): written once the policy passed its checks, before the
    policy that refers to it (the audit of 1.18.0, AUTH-11: a refused form left the password behind); ``drop``: the
    secret of a removed entry, deleted once the policy without it is saved."""
    sec = _sec(request)
    cur = json.loads(json.dumps(sec.config()))
    mutate(cur)
    if _locks_out(request, cur):
        why = ("изменение лишит вас права «Безопасность» (security.manage), и вернуть его сами вы уже не "
               "сможете. Пусть его сделает другой администратор или root@pam")
        _audit(request, action, result="refused", details={"reason": why, **(kw.get("details") or {})},
               **{k: v for k, v in kw.items() if k != "details"})
        render.flash(request, "err", f"Не сохранено: {why}.")
        return web.HTTPFound("/security")
    clusters, sites = _ctx_lists(request)
    errors = cfgmod.problems(cur, clusters=clusters or None, sites=sites or None)
    if errors:
        render.flash(request, "err", "Не сохранено: " + "; ".join(errors[:6]))
        return web.HTTPFound("/security")
    if secret is not None:
        sec.set_secret(*secret)
    try:
        sec.save(cur, clusters=clusters or None, sites=sites or None)
    except cfgmod.ConfigError as exc:
        render.flash(request, "err", "Не сохранено: " + "; ".join(exc.errors[:6]))
        return web.HTTPFound("/security")
    if drop:
        sec.drop_secret(drop)
    _audit(request, action, **kw)
    render.flash(request, "ok", "Сохранено (предыдущая версия — security.yaml.<время>.bak).")
    return web.HTTPFound("/security")


def _sink_state(request: web.Request, sinks: list[dict]) -> dict[str, dict]:
    sec = _sec(request)
    out: dict[str, dict] = {}
    try:
        fw = fwd.Forwarder(sec.audit_log(), forward_state_dir(sec), [fwd.Sink(s) for s in sinks])
    except OSError:
        return out
    for s in fw.sinks:
        pos = fw.position(s)
        try:
            lag = fw.lag(s)
        except OSError:
            lag = None
        out[s.name] = dict(pos, lag=lag)
    return out


def samba_preset(request: web.Request) -> dict | None:
    """The directory entry for the platform's own Samba AD (component samba_ad): its DCs over LDAPS checked with
    the site CA, the service account svc-tulpar (its password is already in secrets.json), nested groups."""
    cfg, _w, _e = data.model(request)
    sad = ((cfg or {}).get("components") or {}).get("samba_ad") or {}
    if not sad.get("enabled") or not sad.get("instances"):
        return None
    realm = str(sad.get("realm") or "")
    return {"id": "samba", "type": "ldap", "title": f"Samba AD площадки ({realm})", "kind": "ad",
            "urls": [f"ldaps://{g['fqdn']}:636" for g in sad["instances"] if g.get("fqdn")],
            "base_dn": ",".join(f"DC={x}" for x in str(sad.get("realm_lower") or realm.lower()).split(".") if x),
            "bind_dn": f"svc-tulpar@{realm}", "bind_secret": "samba_bind_password", "ca": "site", "nested": True,
            "enabled": True}


async def samba_add(request: web.Request) -> web.Response:
    await request.post()
    entry = samba_preset(request)
    if entry is None:
        render.flash(request, "err", "Компонент Samba AD не включён в seed площадки.")
        raise web.HTTPFound("/security")

    def mutate(cfg: dict) -> None:
        cfg["providers"] = [p for p in cfg.get("providers") or [] if p["id"] != "samba"] + [entry]

    raise _save(request, mutate, "provider-save", object="samba", details=entry)


def _scope_hints(request: web.Request) -> list[str]:
    """The scopes of the model the binding's form suggests besides its list (1.28.0): the nodes of each cluster and
    the folders — a guest and a tag are typed."""
    cfg, _w, _e = data.model(request)
    if not cfg:
        return []
    out = [f"/cluster/{e['cluster']}/node/{n}" for n, e in topology.node_map(cfg).items() if e.get("cluster")]
    return out + [f"/folder/{int(f['id'])}" for f in cfg.get("folders") or []]


async def index(request: web.Request) -> web.Response:
    from ...manage import rights
    sec = _sec(request)
    cfg = sec.config()
    clusters, sites = _ctx_lists(request)
    preset = samba_preset(request)
    has_samba = any(p["id"] == "samba" for p in cfg.get("providers") or [])
    roles = rbac.role_table(cfg)
    sinks = cfg.get("forward") or []
    from ...api import apps as api_apps
    return render.page(
        request, "security.html", title="Безопасность", active="security", cfg=cfg, roles=roles,
        privileges=rbac.catalogue(), clusters=clusters, sites=sites, providers=cfg.get("providers") or [],
        bindings=list(enumerate(cfg.get("bindings") or [])), bindings_digest=rights.bindings(sec)[1],
        scope_hints=_scope_hints(request), sinks=sinks, sink_state=_sink_state(request, sinks),
        secrets_set={k for k in sec.secrets() if k.startswith(("ldap_", "forward_")) or k == "samba_bind_password"},
        help=HELP, samba=None if has_samba else preset,
        realms=["pve", "pam"] + [p["id"] for p in cfg.get("providers") or []], sessions=_sessions(request),
        apps=api_apps.listed(sec), new_secret=_app_secret_shown(request))


# --- the networks of the pools (INF-06) -----------------------------------------------------------------------------

async def pool_networks_save(request: web.Request) -> web.Response:
    """The networks the team of a resource pool may attach its guests to (ozek.security.netpolicy)."""
    form = await request.post()
    cluster, pool = str(form.get("cluster", "")).strip(), str(form.get("pool", "")).strip().strip("/")
    networks = [x for x in re.split(r"[\s,;]+", str(form.get("networks", ""))[:4096]) if x]
    entry = {"cluster": cluster, "pool": pool, "networks": list(dict.fromkeys(networks))}
    note = str(form.get("note", "")).strip()[:200]
    if note:
        entry["note"] = note

    def mutate(cfg: dict) -> None:
        cfg["pool_networks"] = [e for e in cfg.get("pool_networks") or []
                                if (e.get("cluster"), e.get("pool")) != (cluster, pool)] + [entry]

    raise _save(request, mutate, "pool-networks", object=f"{cluster}/{pool}", details=entry)


async def pool_networks_delete(request: web.Request) -> web.Response:
    form = await request.post()
    cluster, pool = str(form.get("cluster", "")), str(form.get("pool", ""))

    def mutate(cfg: dict) -> None:
        cfg["pool_networks"] = [e for e in cfg.get("pool_networks") or []
                                if (e.get("cluster"), e.get("pool")) != (cluster, pool)]

    raise _save(request, mutate, "pool-networks-delete", object=f"{cluster}/{pool}")


# --- the sessions (AUTH-06) -----------------------------------------------------------------------------------------

SESSIONS_SHOWN = 500


def _sid_id(sid: str) -> str:
    """What the page names a session by: never its cookie."""
    import hashlib
    return hashlib.sha256(sid.encode()).hexdigest()[:16]


def _sessions(request: web.Request) -> list[dict]:
    """The sessions in force, the latest activity first: who, from where, since when — and which is the viewer's."""
    state = request.app["state"]
    now = time.time()
    mine = request.cookies.get(request.app.get("session_cookie", core.SESSION_COOKIE), "")
    out = []
    for sid, s in list(state.sessions.items()):
        if now - s.last > core.SESSION_IDLE or now - s.created > core.SESSION_MAX:
            continue
        out.append({"id": _sid_id(sid), "user": s.user, "provider": s.provider or "api", "ip": s.ip or "—",
                    "created": s.created, "last": s.last, "checked": getattr(s, "checked", s.created),
                    "mine": sid == mine})
    return sorted(out, key=lambda x: -x["last"])[:SESSIONS_SHOWN]


async def session_end(request: web.Request) -> web.Response:
    """End one session, or every session of an account (a person who left, a password that leaked)."""
    form = await request.post()
    state = request.app["state"]
    sid_id, user = str(form.get("id", "")), accounts.canonical(str(form.get("user", "")))
    gone = [sid for sid, s in list(state.sessions.items())
            if (sid_id and _sid_id(sid) == sid_id) or (user and not sid_id and s.user == user)]
    ended = sorted({state.sessions[sid].user for sid in gone if sid in state.sessions})
    for sid in gone:
        state.sessions.pop(sid, None)
    if not gone:
        render.flash(request, "err", "Такого сеанса уже нет.")
        raise web.HTTPFound("/security#sessions")
    _audit(request, "session-end", object=", ".join(ended), details={"sessions": len(gone)})
    render.flash(request, "ok", f"Завершено сеансов: {len(gone)}.")
    raise web.HTTPFound("/security#sessions")


# --- directories ----------------------------------------------------------------------------------------------------

async def provider_save(request: web.Request) -> web.Response:
    form = await request.post()
    pid = str(form.get("id", "")).strip().lower()
    if not ID_RE.fullmatch(pid):
        render.flash(request, "err", "Имя каталога: латиница в нижнем регистре, цифры, «_», «-», с буквы.")
        raise web.HTTPFound("/security")
    entry: dict = {"id": pid, "type": "ldap", "title": str(form.get("title", "")).strip()[:80] or pid,
                   "kind": "openldap" if form.get("kind") == "openldap" else "ad",
                   "urls": [u for u in re.split(r"[\s,]+", str(form.get("urls", ""))) if u],
                   "base_dn": str(form.get("base_dn", "")).strip(), "enabled": bool(form.get("enabled", "1")),
                   "starttls": bool(form.get("starttls")), "nested": bool(form.get("nested"))}
    for key in ("group_base_dn", "bind_dn", "login_attr", "user_filter", "group_filter", "group_name_attr"):
        v = str(form.get(key, "")).strip()
        if v:
            entry[key] = v
    ca = str(form.get("ca", "site")).strip()
    entry["ca"] = ca if ca in ("site", "system") else (str(form.get("ca_path", "")).strip() or "site")
    password = str(form.get("bind_password", ""))
    old = next((p for p in _sec(request).config().get("providers") or [] if p.get("id") == pid), None)
    secret = None
    if password and not entry.get("bind_dn"):
        # AUTH-11: the password was dropped without a word
        render.flash(request, "err", "Пароль указан без служебной учётной записи (DN) и без неё не сохраняется — "
                                     "укажите учётную запись или очистите поле пароля.")
        raise web.HTTPFound("/security")
    if entry.get("bind_dn"):
        if password:     # write-only, into the directory's own secret (written after the checks, see _save)
            entry["bind_secret"] = f"ldap_{pid.replace('-', '_')}_bind"
            secret = (entry["bind_secret"], password)
        elif old is None or not old.get("bind_secret"):
            render.flash(request, "err", "Введите пароль служебной учётной записи: у этого каталога сохранённого "
                                         "пароля нет.")
            raise web.HTTPFound("/security")
        elif _moved(old, entry, ("urls", "starttls", "ca")):
            # AUTH-09: the saved password would go to a server it was never typed for
            render.flash(request, "err", "Адрес каталога или проверка соединения изменились — введите пароль "
                                         "служебной учётной записи ещё раз: сохранённый пароль не отправляется "
                                         "туда, для чего его не вводили.")
            raise web.HTTPFound("/security")
        else:
            entry["bind_secret"] = old["bind_secret"]

    def mutate(cfg: dict) -> None:
        cfg["providers"] = [p for p in cfg.get("providers") or [] if p["id"] != pid] + [entry]

    raise _save(request, mutate, "provider-save", secret=secret, object=pid,
                details={k: v for k, v in entry.items()})


def _moved(old: dict, new: dict, keys: tuple[str, ...]) -> bool:
    """Where a saved secret would go, or how the connection is checked, is not what it was saved for."""
    return any(old.get(k) != new.get(k) for k in keys)


async def provider_delete(request: web.Request) -> web.Response:
    await request.post()
    pid = request.match_info["id"]
    used = [b for b in _sec(request).config().get("bindings") or [] if str(b.get("subject", "")).endswith(f"@{pid}")]
    if used:
        render.flash(request, "err", f"Каталог «{pid}» используется в назначениях ({len(used)}) — удалите их сначала.")
        raise web.HTTPFound("/security")

    def mutate(cfg: dict) -> None:
        cfg["providers"] = [p for p in cfg.get("providers") or [] if p["id"] != pid]

    # its own password goes with it (a directory made later under the same name must not find it); a shared one
    # («samba_bind_password» of the Samba AD component) stays
    raise _save(request, mutate, "provider-delete", drop=f"ldap_{pid.replace('-', '_')}_bind", object=pid)


async def provider_test(request: web.Request) -> web.Response:
    """Connectivity, and — with a login and password — the groups of that account and the roles they give (no
    session is created)."""
    form = await request.post()
    pid = request.match_info["id"]
    sec = _sec(request)
    directory = sec.ldap(pid)
    if directory is None:
        raise web.HTTPNotFound(text="нет такого каталога")
    login, password = str(form.get("login", "")).strip(), str(form.get("password", ""))
    loop = asyncio.get_running_loop()
    try:
        res = await loop.run_in_executor(None, directory.check)
        if not res.get("ok"):
            render.flash(request, "err", f"Каталог {pid}: {res.get('error') or 'база не читается'}.")
        elif login:
            ident = await loop.run_in_executor(None, directory.authenticate, login, password)
            grants = sec.grants(Identity(user=ident.user, provider=pid, groups=[f"{g}@{pid}" for g in ident.groups]))
            groups = ", ".join(ident.groups) or "нет"
            roles = ", ".join(grants.roles) or "нет"
            render.flash(request, "ok", f"Вход {ident.user} ({ident.display or ident.dn}) — группы: {groups}; "
                                        f"роли: {roles}.")
        else:
            render.flash(request, "ok", f"Каталог {pid}: соединение и служебная учётная запись в порядке "
                                        f"({res.get('server')}).")
    except LdapAuthError as exc:
        render.flash(request, "err", f"Каталог {pid}: {exc}")
    _audit(request, "provider-test", object=pid, details={"login": login or None})
    raise web.HTTPFound("/security")


# --- roles and bindings -----------------------------------------------------------------------------------------------

async def _rights(request: web.Request, method: str, path: str, body: dict | None, form, *,
                  headers: dict | None = None) -> web.HTTPFound:
    """A change of the roles or bindings through the integration API (1.28.0) with the person's token: its message, or
    the API's words in the flash (a refusal is never worked around)."""
    from .pve import _api_call
    got = await _api_call(request, method, path, body, form=form, back="/security", headers=headers,
                          refusals="flash")
    if isinstance(got, web.HTTPException):
        return got
    render.flash(request, "ok", str(got[1].get("message") or "Сохранено."))
    return web.HTTPFound("/security")


def _role_path(name: str) -> str:
    return "/roles/" + urllib.parse.quote(name, safe="")


async def role_save(request: web.Request) -> web.Response:
    form = await request.post()
    name = str(form.get("name", "")).strip()
    privs = sorted({p for p in form.getall("privileges", []) if rbac.known(p)})
    if not rbac.NAME_RE.fullmatch(name):       # the API's address of the role: its name
        render.flash(request, "err", f"Не сохранено: роль «{name}»: латиница, цифры, «_», «.», «-», с буквы, до 48 "
                                     "символов")
        raise web.HTTPFound("/security")
    raise await _rights(request, "PUT", _role_path(name), {"title": str(form.get("title", "")).strip()[:80],
                                                          "privileges": privs}, form)


async def role_delete(request: web.Request) -> web.Response:
    form = await request.post()
    raise await _rights(request, "DELETE", _role_path(request.match_info["name"]), None, form)


async def binding_add(request: web.Request) -> web.Response:
    form = await request.post()
    kind = {"group": "group", "app": "app"}.get(str(form.get("kind", "")), "user")
    name, realm = str(form.get("name", "")).strip(), accounts.realm_canonical(str(form.get("realm", "")))
    subject = f"app:{name}" if kind == "app" else f"{kind}:{name}@{realm}"     # an application has no directory
    # 1.28.0: any scope — a node, one guest, a folder, a tag — typed over the list's site, cluster or «/»
    scope = str(form.get("scope_custom", "")).strip() or str(form.get("scope", "/")) or "/"
    body = {"subject": subject, "role": str(form.get("role", "")), "scope": scope}
    note = str(form.get("note", "")).strip()[:200]
    if note:
        body["note"] = note
    raise await _rights(request, "POST", "/bindings", body, form)


async def binding_delete(request: web.Request) -> web.Response:
    form = await request.post()
    try:
        idx = int(str(form.get("index", "")))
    except ValueError:
        raise web.HTTPBadRequest(text="неверный номер") from None
    from ...manage import rights
    rows, now = rights.bindings(_sec(request))
    given = str(form.get("digest", "")).strip()
    if not given:       # a form of a page before 1.28.0: the binding still the one it showed, the list as it is now
        subject = accounts.canonical(str(form.get("subject", "")))
        if not 0 <= idx < len(rows) or rows[idx].get("subject") != subject:
            render.flash(request, "err", rights.STALE)
            raise web.HTTPFound("/security")
        given = now
    raise await _rights(request, "DELETE", f"/bindings/{idx}", None, form, headers={"If-Match": f'"{given}"'})


async def audit_settings(request: web.Request) -> web.Response:
    form = await request.post()
    try:
        days = int(str(form.get("retention_days", "400")))
    except ValueError:
        days = 0

    def mutate(cfg: dict) -> None:
        cfg["audit"] = {"reads": bool(form.get("reads")), "retention_days": days}

    raise _save(request, mutate, "audit-settings", details={"reads": bool(form.get("reads")), "retention_days": days})


async def proxies_settings(request: web.Request) -> web.Response:
    """AUTH-02: the reverse proxies in front of the console whose «X-Forwarded-For» it believes."""
    form = await request.post()
    items = [x for x in re.split(r"[\s,;]+", str(form.get("proxies", ""))[:4096]) if x]

    def mutate(cfg: dict) -> None:
        cfg["trusted_proxies"] = items

    raise _save(request, mutate, "proxies", details={"trusted_proxies": items})


# --- forwarding --------------------------------------------------------------------------------

async def sink_save(request: web.Request) -> web.Response:
    form = await request.post()
    name = str(form.get("name", "")).strip().lower()
    kind = "http" if form.get("type") == "http" else "syslog"
    entry: dict = {"name": name, "type": kind, "enabled": True,
                   "categories": [c for c in form.getall("categories", []) if c in ("audit", "job", "alert", "log")]
                   or ["audit"], "reads": bool(form.get("reads"))}
    if kind == "syslog":
        entry.update(host=str(form.get("host", "")).strip(), protocol=str(form.get("protocol", "tls")))
        if form.get("nodes"):
            entry["nodes"] = True
        port = str(form.get("port", "")).strip()
        if port.isdigit():
            entry["port"] = int(port)
    else:
        entry.update(url=str(form.get("url", "")).strip(), format=str(form.get("format", "ndjson")))
        if str(form.get("index", "")).strip():
            entry["index"] = str(form.get("index")).strip()
    ca = str(form.get("ca", "")).strip()
    if ca:
        entry["ca"] = ca
    token = str(form.get("token", ""))
    secret = None
    if kind == "http" and token:      # write-only (written after the checks, see _save)
        entry["token_secret"] = f"forward_{name.replace('-', '_')}_token"
        secret = (entry["token_secret"], token)
    elif kind == "http" and form.get("keep_token"):
        old = next((s for s in _sec(request).config().get("forward") or [] if s.get("name") == name), None)
        if old is None or not old.get("token_secret"):
            render.flash(request, "err", "У этого приёмника сохранённого токена нет — введите токен.")
            raise web.HTTPFound("/security#sinks")
        if _moved(old, entry, ("type", "url", "ca")):
            # AUTH-09: the saved token would go to a server it was never typed for
            render.flash(request, "err", "Адрес приёмника или проверка сертификата изменились — введите токен ещё "
                                         "раз: сохранённый токен не отправляется туда, для чего его не вводили.")
            raise web.HTTPFound("/security#sinks")
        entry["token_secret"] = old["token_secret"]

    def mutate(cfg: dict) -> None:
        cfg["forward"] = [s for s in cfg.get("forward") or [] if s["name"] != name] + [entry]

    raise _save(request, mutate, "sink-save", secret=secret, object=name, details=entry)


LOG_FORWARD_PART = "91-log-forward.yml"


async def sinks_apply_nodes(request: web.Request) -> web.Response:
    """Apply the syslog sinks marked «журналы узлов» on every node (rsyslog) — a job of the component «cluster»."""
    await request.post()
    from tulpar.lifecycle import LifecycleError
    lc = data.lifecycle(request)
    try:
        job = data.jobs(request).start("component", "Пересылка журналов узлов", lc.run, "cluster", "reapply",
                                       user=request.get("user"), params=None, mode="disable",
                                       playbook_runner=request.app.get("playbook_runner"), playbook=LOG_FORWARD_PART)
    except LifecycleError as exc:
        render.flash(request, "err", str(exc))
        raise web.HTTPFound("/security#sinks") from None
    _audit(request, "sinks-apply-nodes", details={"job": job})
    render.flash(request, "ok", "Пересылка журналов узлов применяется заданием (rsyslog на каждом узле).")
    raise web.HTTPFound(f"/jobs/{job}")


async def sink_delete(request: web.Request) -> web.Response:
    await request.post()
    name = request.match_info["name"]

    def mutate(cfg: dict) -> None:
        cfg["forward"] = [s for s in cfg.get("forward") or [] if s["name"] != name]

    raise _save(request, mutate, "sink-delete", drop=f"forward_{name.replace('-', '_')}_token", object=name)


def forward_state_dir(sec):
    """Positions of the sinks — shared with the forwarder of ozek-monitor (next to the audit directory)."""
    return sec.audit_dir / ".forward-state"


async def sink_test(request: web.Request) -> web.Response:
    await request.post()
    name = request.match_info["name"]
    sec = _sec(request)
    sinks = sec.sinks([name])
    if not sinks:
        raise web.HTTPNotFound(text="нет такого приёмника (или он выключен)")
    sec.audit({"type": "test", "action": "forward-test", "user": request.get("user"), "object": name,
               "result": "ok", "details": {"message": "тестовое событие Ozek"}})
    fw = fwd.Forwarder(sec.audit_log(), forward_state_dir(sec), sinks)
    st = (await asyncio.get_running_loop().run_in_executor(None, lambda: fw.drain(force=True)))[name]
    if st.get("state") == "ok":
        render.flash(request, "ok", f"Приёмник {name}: записи доставлены (отправлено всего {st.get('sent', 0)}).")
    else:
        render.flash(request, "err", f"Приёмник {name}: {st.get('last_error')} — повтор "
                                     f"через {max(0, int(st.get('retry_at', 0) - st.get('last_error_at', 0)))} с.")
    raise web.HTTPFound("/security#sinks")


# --- the journal -------------------------------------------------------------------------------

def _query(request: web.Request) -> tuple[dict, list[dict]]:
    q = {k: request.query.get(k, "").strip() for k in ("since", "until", "user", "action", "result", "cat", "text")}
    limit = 5000 if request.path.startswith("/audit/export") else 500
    recs = _sec(request).audit_log().query(
        since=q["since"] or None, until=(q["until"] + "T23:59:59.999Z") if q["until"] else None,
        user=accounts.canonical(q["user"]) or None, action=q["action"] or None, result=q["result"] or None,
        cat=q["cat"] or None, text=q["text"] or None, limit=limit)
    return q, recs


async def audit_index(request: web.Request) -> web.Response:
    q, recs = _query(request)
    from urllib.parse import urlencode
    qs = urlencode({k: v for k, v in q.items() if v})
    return render.page(request, "audit.html", title="Журнал безопасности", active="journal", q=q, recs=recs,
                       verify=_sec(request).last_verify, request_qs=qs)


async def audit_export(request: web.Request) -> web.Response:
    fmt = request.match_info["fmt"]
    _q, recs = _query(request)
    recs = list(reversed(recs))  # chronological, as collectors and spreadsheets expect
    _audit(request, "audit-export", details={"format": fmt, "records": len(recs)})
    if fmt == "json":
        body = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs).encode()
        return web.Response(body=body, content_type="application/x-ndjson",
                            headers={"Content-Disposition": 'attachment; filename="tulpar-audit.jsonl"'})
    if fmt != "csv":
        raise web.HTTPNotFound(text="формат: csv или json")
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow([i18n._(h) for h in ("время (UTC)", "№", "категория", "тип", "пользователь", "каталог", "адрес",
                                     "действие", "объект", "результат", "код", "подробности")])
    from ...security.audit import csv_cell
    for r in recs:   # a report for people: the platform's directory reads «evi» (the JSON export stays as journaled)
        w.writerow([csv_cell(accounts.public(x) if isinstance(x, str) else x) for x in (
            r.get("ts"), r.get("seq"), r.get("cat"), r.get("type"), r.get("user"),
            accounts.realm_public(r.get("provider")) if r.get("provider") else None, r.get("ip"),
            r.get("action"), r.get("object"), r.get("result"), r.get("status"),
            json.dumps(r.get("details") or r.get("params") or {}, ensure_ascii=False))])
    return web.Response(body=("﻿" + buf.getvalue()).encode(), content_type="text/csv", charset="utf-8",
                        headers={"Content-Disposition": 'attachment; filename="tulpar-audit.csv"'})


async def audit_verify(request: web.Request) -> web.Response:
    await request.post()
    res = await asyncio.get_running_loop().run_in_executor(None, _sec(request).audit_log().verify)
    _sec(request).last_verify = res
    if res["ok"]:
        render.flash(request, "ok", f"Целостность журнала подтверждена: {res['records']} записей, цепочка не нарушена.")
    else:
        b = res["broken"]
        render.flash(request, "err", f"Журнал нарушен: {b['reason']} (файл {b['file']}, строка {b['line']}, "
                                     f"запись {b['seq']}).")
    _audit(request, "audit-verify", result="ok" if res["ok"] else "failed", details=res.get("broken"))
    raise web.HTTPFound("/audit")


# -- applications of the integration API (1.24.0, ozek.api.apps) -------------------------------------------------------

def _app_secret_once(request: web.Request, name: str, secret: str) -> None:
    """The secret of a new or rotated application: on the next page of this session only, never in a flash or log."""
    sess = request.get("session")
    if sess is not None:
        sess.api_secret_once = (name, secret)


def _app_secret_shown(request: web.Request) -> tuple[str, str] | None:
    sess = request.get("session")
    got = getattr(sess, "api_secret_once", None) if sess is not None else None
    if got is not None:
        sess.api_secret_once = None
    return got


def _app_args(request: web.Request) -> dict:
    return {"user": request.get("user") or "?", "ip": core.client_ip(request), "via": "console"}


async def app_add(request: web.Request) -> web.Response:
    from ...api import apps
    form = await request.post()
    name = str(form.get("name", "")).strip()
    allow = [x for x in re.split(r"[\s,;]+", str(form.get("allow", ""))) if x]
    try:
        secret = apps.create(_sec(request), name, title=str(form.get("title", "")), allow=allow,
                             expires=str(form.get("expires", "")).strip() or None, **_app_args(request))
    except ValueError as exc:
        render.flash(request, "err", f"Не добавлено: {exc}")
        raise web.HTTPFound("/security#apps") from None
    _app_secret_once(request, name, secret)
    render.flash(request, "ok", f"Приложение {name} добавлено. Назначьте ему роль ниже, в «Назначениях ролей».")
    raise web.HTTPFound("/security#apps")


async def app_action(request: web.Request) -> web.Response:
    from ...api import apps
    name, action = request.match_info["name"], request.match_info["action"]
    sec = _sec(request)
    try:
        if action == "rotate":
            _app_secret_once(request, name, apps.rotate(sec, name, **_app_args(request)))
            render.flash(request, "ok", f"Секрет приложения {name} сменён: прежний больше не работает.")
        elif action in ("disable", "enable"):
            apps.set_disabled(sec, name, action == "disable", **_app_args(request))
            render.flash(request, "ok", f"Приложение {name} отключено." if action == "disable"
                         else f"Приложение {name} включено.")
        elif action == "delete":
            apps.remove(sec, name, **_app_args(request))
            render.flash(request, "ok", f"Приложение {name} и его назначения удалены.")
        elif action == "cert":
            form = await request.post()
            pem = str(form.get("pem", "")).strip() or None
            apps.bind_cert(sec, name, pem, **_app_args(request))
            render.flash(request, "ok", f"Сертификат приложения {name} привязан." if pem
                         else f"Сертификат приложения {name} снят.")
        else:
            raise web.HTTPNotFound()
    except ValueError as exc:
        render.flash(request, "err", f"Не сделано: {exc}")
    raise web.HTTPFound("/security#apps")


def routes() -> list:
    return [
        web.get("/security", index),
        web.post("/security/apps", app_add),
        web.post("/security/apps/{name}/{action:rotate|disable|enable|delete|cert}", app_action),
        web.post("/security/providers", provider_save),
        web.post("/security/samba", samba_add),
        web.post("/security/providers/{id}/delete", provider_delete),
        web.post("/security/providers/{id}/test", provider_test),
        web.post("/security/roles", role_save),
        web.post("/security/roles/{name}/delete", role_delete),
        web.post("/security/bindings", binding_add),
        web.post("/security/bindings/delete", binding_delete),
        web.post("/security/audit", audit_settings),
        web.post("/security/proxies", proxies_settings),
        web.post("/security/sessions/end", session_end),
        web.post("/security/pool-networks", pool_networks_save),
        web.post("/security/pool-networks/delete", pool_networks_delete),
        web.post("/security/sinks", sink_save),
        web.post("/security/sinks/apply-nodes", sinks_apply_nodes),
        web.post("/security/sinks/{name}/delete", sink_delete),
        web.post("/security/sinks/{name}/test", sink_test),
        web.get("/audit", audit_index),
        web.get("/audit/export.{fmt}", audit_export),
        web.post("/audit/verify", audit_verify),
    ]
