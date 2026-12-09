# SPDX-License-Identifier: BUSL-1.1
"""Generation and storage of deployment secrets.

Secrets live in ``/etc/tulpar/secrets.json`` (mode 0600, root only) and are
passed to Ansible as the ``tulpar_secrets`` variable. Generation is idempotent:
existing values are never overwritten, so re-running a deployment keeps
passwords stable. Values are never logged.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import logging
import os
import re
import secrets as _rnd
import string
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import ext

DEFAULT_PATH = os.environ.get("TULPAR_SECRETS", "/etc/tulpar/secrets.json")
# secrets supplied with a zero-touch ISO (iso/build.sh --secrets-file → package tulpar-site): next to secrets.json
SITE_FILE = "site-secrets.json"
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MAX_VALUE = 4096
log = logging.getLogger("tulpar.secrets")

_ALNUM = string.ascii_letters + string.digits
_SPECIAL = "!#%+-.:=@^_"


def gen_password(length: int = 24, special: bool = True) -> str:
    """Password with at least one upper, lower, digit (and special) — satisfies AD complexity."""
    alphabet = _ALNUM + (_SPECIAL if special else "")
    while True:
        pw = "".join(_rnd.choice(alphabet) for _ in range(length))
        ok = (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
              and any(c.isdigit() for c in pw) and (not special or any(c in _SPECIAL for c in pw)))
        if ok and pw[0] not in "-=":
            return pw


def gen_token(nbytes: int = 32) -> str:
    return _rnd.token_hex(nbytes)


# key -> generator; keep in sync with docs/CONTRACTS.md
GENERATORS: dict[str, Any] = {
    "powerdns_api_key": lambda: gen_token(24),
    "samba_admin_password": lambda: gen_password(20),
    "samba_bind_password": lambda: gen_password(24),
    "lb_vrrp_password": lambda: gen_password(8, special=False),  # keepalived PASS auth: max 8 chars
    "lb_stats_password": lambda: gen_password(20, special=False),
    "pbs_admin_password": lambda: gen_password(20),
    "pbs_tulpar_password": lambda: gen_password(24),
    "gitlab_root_password": lambda: gen_password(24, special=False),
    "harbor_admin_password": lambda: gen_password(20, special=False),
    # Harbor's own secrets (the audit of 1.18.0, ANS-02: the chart's defaults are public — its encryption key, the
    # internal database's «changeit», the registry's password): a new installation takes these
    "harbor_secret_key": lambda: gen_password(16, special=False),       # the chart: exactly 16 characters
    "harbor_db_password": lambda: gen_password(32, special=False),
    "harbor_registry_password": lambda: gen_password(32, special=False),
    # the first administrator of the web console of HostStore on the controller (stage 11, docs/STAGE11.md §8)
    "hoststore_console_admin_password": lambda: gen_password(20, special=False),
    "web_session_secret": lambda: gen_token(32),
    "audit_hmac_key": lambda: gen_token(32),  # MAC chain of the console's audit log (ozek.security.audit)
    "api_token_key": lambda: gen_token(32),   # 1.24.0: the HMAC of the integration API's tokens (ozek.api.tokens)
    "cm_vault_key": lambda: gen_token(32),    # AES-256-GCM of the credentials of configuration management (stage 11)
    # metrics platform (vmauth accounts, docs/STAGE6.md §1.2): the agents write, the console reads
    "metrics_agent_password": lambda: gen_password(32, special=False),
    "metrics_reader_password": lambda: gen_password(32, special=False),
}


def reserved(name: str) -> bool:
    """Secrets Tulpar generates and owns (component passwords, the site CA, service tokens, data services)."""
    # tomahawk_token_*: the service tokens of a site upgraded from 1.16 (the console renamed in 1.17.0)
    return name in GENERATORS or name in ("ca_cert_pem", "ca_key_pem") or \
        name.startswith(("ozek_token_", "tomahawk_token_", "ds_"))


# Names other functions of Tulpar give the secrets they write and keep (1.34.0, the final review): an ingress
# middleware's users (bcrypt entries the ingress's job hands to Traefik), backup's S3 targets and SMB repositories, the
# BMCs of provisioning. A secret named by a person — a CHAP secret — never takes one: «login:$2y$…» passes as a CHAP
# password, and a person allowed to change the storage would set who passes an ingress's basic auth.
# 1.45.0: the passwords of the migrator's sources (migrate_src_<source id>, write-only)
OWNED_PREFIXES = ("k8s_ingress_auth_", "backup_", "bmc_", "migrate_")


def owned(name: str) -> bool:
    """A secret another function of Tulpar names and keeps (``OWNED_PREFIXES``)."""
    return name.startswith(OWNED_PREFIXES)


def site_problems(data: Any) -> list[str]:
    """What is wrong with secrets supplied for a site (names only — never values)."""
    if not isinstance(data, dict):
        return ["ожидается объект «имя: значение»"]
    out = []
    for name, value in data.items():
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            out.append(f"имя «{name}»: латиница в нижнем регистре, цифры и «_», с буквы, до 64 символов")
        elif reserved(name):
            out.append(f"{name}: служебный секрет Tulpar — его генерирует Tulpar")
        elif not isinstance(value, str) or not value or len(value) > MAX_VALUE or "\n" in value:
            out.append(f"{name}: значение — непустая строка без переводов строки, до {MAX_VALUE} символов")
    return out


def _site_secrets(path: str | os.PathLike) -> dict[str, str]:
    p = Path(path).with_name(SITE_FILE)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text("utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("%s не прочитан: %s", p, type(exc).__name__)
        return {}
    bad = site_problems(data)
    if bad:
        log.warning("%s: пропущено — %s", p, "; ".join(bad))
    return {k: v for k, v in data.items() if not site_problems({k: v})} if isinstance(data, dict) else {}


def load(path: str | os.PathLike = DEFAULT_PATH) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {}
    return json.loads(p.read_text("utf-8"))


def _lock_file(p: Path):
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lf = open(p.parent / f".{p.name}.lock", "a+")      # noqa: SIM115 - held by the caller's «with»
    os.chmod(lf.name, 0o600)
    fcntl.flock(lf, fcntl.LOCK_EX)
    return lf


def save(data: dict[str, Any], path: str | os.PathLike = DEFAULT_PATH) -> None:
    """Write atomically and durably: a unique temporary file in the same directory, fsync, rename, fsync of the
    directory — a power loss leaves either the old or the new file, never an empty one (tokens, the site CA). Under
    the store's lock — the one :func:`locked` holds."""
    p = Path(path)
    with _lock_file(p):
        _save(data, p)


def _leftovers(p: Path) -> int:
    """The temporary files of writers killed before their rename: each a whole copy of the secrets as they were — they
    go (the pre-production check of 25.11.2026, T-6: 21 of 40 kills left one, and the old passwords and tokens in
    them stayed after a change). Only under the store's lock: no writer of this store is half-way now."""
    gone = 0
    for q in p.parent.iterdir():
        if q.name.startswith(f".{p.name}.") and q.name.endswith(".tmp") and q.is_file():
            with contextlib.suppress(FileNotFoundError):
                q.unlink()
                gone += 1
    return gone


def _save(data: dict[str, Any], p: Path) -> None:
    """Under the store's lock (:func:`_lock_file` made the directory)."""
    _leftovers(p)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    os.chmod(p, 0o600)
    with contextlib.suppress(OSError):
        dfd = os.open(p.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


@contextlib.contextmanager
def locked(path: str | os.PathLike = DEFAULT_PATH) -> Iterator[dict[str, Any]]:
    """Read-modify-write under an exclusive lock shared by every process (console, CLI, deployment, timers):
    two writers never lose each other's change. The dict is saved when the block ends without an error."""
    p = Path(path)
    with _lock_file(p):
        data = load(p)
        before = json.dumps(data, sort_keys=True)
        yield data
        if json.dumps(data, sort_keys=True) != before or not p.exists():
            _save(data, p)


def ensure(path: str | os.PathLike = DEFAULT_PATH, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Load secrets, generate any missing keys, add the site's own secrets (``site-secrets.json`` of a zero-touch
    ISO: CHAP passwords and the like) that are not there yet, persist and return them. Nothing is overwritten."""
    with locked(path) as data:
        for key, gen in GENERATORS.items():
            if not data.get(key):
                data[key] = gen()
        for key, value in {**_site_secrets(path), **(extra or {})}.items():
            if key not in data:
                data[key] = value
        return dict(data)


def set_value(name: str, value: str, path: str | os.PathLike = DEFAULT_PATH) -> None:
    """Store an operator-supplied secret (``tulpar secrets <name> --set``); Tulpar's own secrets are refused."""
    bad = site_problems({name: value})
    if bad:
        raise ValueError("; ".join(bad))
    with locked(path) as data:
        data[name] = value


def ensure_site(site_name: str, path: str | os.PathLike = DEFAULT_PATH,
                config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Secrets plus the site CA (ca_cert_pem/ca_key_pem) — what every deployment needs; with the resolved model
    ``config`` also the passwords and keys of its data services (``ds_<instance>_…``, generated once)."""
    from . import pki
    ca_c, ca_k = pki.ensure_ca(site_name)
    ensure(path)
    with locked(path) as data:
        data["ca_cert_pem"], data["ca_key_pem"] = ca_c, ca_k
        dsv = ext.module("tulpar.dataservices") if config is not None else None   # a closed module
        if dsv is not None:
            data.update(dsv.missing_secrets(config, data))
        return dict(data)
