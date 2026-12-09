# SPDX-License-Identifier: BUSL-1.1
"""The configuration's backup (docs/STAGE18.md §6.1): one button — everything the site is configured by, nothing it
stores. The controller (``/etc/tulpar``, the console's state that is configuration), each EVI cluster's ``/etc/pve``
(read from one of its nodes) and each node's network, fabric, multipath, iSCSI, time and kernel files.

With a password — everything, the secrets too, encrypted: AES-256-GCM, the key derived from the password by scrypt,
the header ``TULPARCB1`` and the parameters before the ciphertext. Without one — no secret file, no binary file (it
cannot be looked through), every other file with its secrets and people's contacts replaced (:mod:`.redact`).

Restore puts back the controller's part (after its plan, with the files it replaces copied aside first); the clusters'
and the nodes' files are shown and given out one by one — a cluster's ``/etc/pve`` is the cluster's own."""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import re
import secrets as pysecrets
import shutil
import tarfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .. import __version__, topology
from . import redact

MAGIC = b"TULPARCB1"
SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P = 17, 8, 1        # 128 MiB, about a second: a password tried is a second spent
SCRYPT_MAX_WORK = 1 << 22                          # N·r·p a header may ask for: four times the product's own
MIN_PASSWORD = 12
KEEP = 10                                         # archives kept on the controller
MAX_FILE = 8 * 1024 * 1024                        # a larger file is no configuration (named in the manifest)
MAX_TOTAL = 256 * 1024 * 1024
MAX_REMOTE = 128 * 1024 * 1024                    # what one node may send
REMOTE_TIMEOUT = 120
NAME_RE = re.compile(r"tulpar-config-[a-z0-9-]{1,64}-\d{8}-\d{6}\.(tar\.gz|tcb)")

ETC = Path("/etc/tulpar")
STATE = Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))
SSH_KEY = "/etc/tulpar/ssh/id_ed25519"
KNOWN_HOSTS = "/var/lib/tulpar/known_hosts"
# the state directory's work, not its configuration: jobs, the journal, packages, reports, metrics, images, our own
# archives
STATE_SKIP = ("jobs", "audit", "audit.log", "updates", "node-report", "acceptance", "reports", "config-backups",
              "support-bundles", "provision/images", "cm/ansible-projects", "backup", "metrics", "tsdb", "forward",
              "proc", "lock", "tmp", "cache", "ozek/ai", "ozek/monitor", "ozek/reports", "ozek/acceptance")
SKIP_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".lock", ".log", ".tmp", ".pyc", ".bak", ".rrd")
# what may be put back of the state directory (the rest is the console's work)
RESTORE_STATE = ("licensing", "inventory", "ozek/vdi", "cm", "provision", "apps-ports.json")
# a cluster's configuration: /etc/pve without its logs and statistics
CLUSTER_PATHS = ("etc/pve",)
CLUSTER_SKIP = ("etc/pve/.rrd", "etc/pve/.clusterlog", "etc/pve/.debug")
# a node's own files
NODE_PATHS = ("etc/network/interfaces", "etc/network/interfaces.d", "etc/hosts", "etc/hostname", "etc/resolv.conf",
              "etc/frr", "etc/wireguard", "etc/multipath.conf", "etc/multipath", "etc/iscsi/iscsid.conf",
              "etc/iscsi/nodes", "etc/iscsi/send_targets", "etc/nvme", "etc/chrony", "etc/kernel/cmdline",
              "etc/default/grub", "etc/sysctl.d", "etc/modprobe.d", "etc/tulpar", "etc/ceph/ceph.conf",
              "etc/corosync/corosync.conf", "etc/hoststore-sds")
# what is not sent at all from a node for a backup without a password
NO_SECRET_SKIP = ("etc/pve/priv", "*.key", "*.keyring", "*.pw", "etc/tulpar/secrets.json", "etc/tulpar/ssh",
                  "etc/corosync/authkey")
_SECRET_NAMES = frozenset({"secrets.json", "backup-keys.json", "pins.json", "authkey", "authkey.key", "shadow.cfg",
                           "tfa.cfg", "token.cfg", "priv.cfg"})
_SECRET_SUFFIXES = (".key", ".keyring", ".pw")


class BackupError(ValueError):
    """A refusal with its reason, in Russian (the page and the job say it)."""


def secret_file(rel: str, data: bytes) -> bool:
    """A file that is a secret as a whole: it never enters a backup without a password."""
    name = rel.rsplit("/", 1)[-1]
    if name.endswith((".pub", ".crt")) or name == "known_hosts":
        return False
    if name in _SECRET_NAMES or name.endswith(_SECRET_SUFFIXES) or (name.startswith("id_") and "." not in name):
        return True
    if "/priv/" in f"/{rel}" or rel.startswith("licensing/") or "/licensing/" in rel:
        return True
    return b"PRIVATE KEY-----" in data


def binary(data: bytes) -> bool:
    if b"\0" in data[:8192]:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


@dataclass
class Item:
    arc: str
    data: bytes
    mode: int = 0o600
    redacted: bool = False


@dataclass
class Collected:
    items: list[Item] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)     # {"path", "why"}
    sources: dict[str, dict] = field(default_factory=dict)  # "cluster c1" / "node evi01": {"ok", "error", "host"}

    def skip(self, path: str, why: str) -> None:
        self.skipped.append({"path": path, "why": why})


# --- the controller ----------------------------------------------------------------------------------------------

def _skipped_state(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    if name.startswith(".") or name.endswith(SKIP_SUFFIXES) or name == "__pycache__":
        return True
    return any(rel == p or rel.startswith(p + "/") for p in STATE_SKIP)


def _walk(root: Path, prefix: str, out: Collected, *, skip: Callable[[str], bool]) -> None:
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        rel_dir = d.relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = sorted(n for n in dirnames if not skip(rel_dir + n))
        for name in sorted(filenames):
            rel = rel_dir + name
            if skip(rel):
                continue
            p = d / name
            try:
                st = p.lstat()
                if not p.is_file() or p.is_symlink():
                    continue
                if st.st_size > MAX_FILE:
                    out.skip(f"{prefix}{rel}", f"больше {MAX_FILE // 1024 // 1024} МиБ — не файл настройки")
                    continue
                out.items.append(Item(f"{prefix}{rel}", p.read_bytes(), st.st_mode & 0o777))
            except OSError as exc:
                out.skip(f"{prefix}{rel}", f"не читается: {exc.strerror or exc}")


def controller(out: Collected, *, etc: Path = ETC, state: Path = STATE) -> None:
    """``/etc/tulpar`` whole, of the state directory its configuration (:data:`STATE_SKIP` left out)."""
    _walk(etc, "controller/etc/tulpar/", out, skip=lambda rel: rel.rsplit("/", 1)[-1].startswith("."))
    _walk(state, "controller/var/lib/tulpar/", out, skip=_skipped_state)


# --- the clusters and the nodes ----------------------------------------------------------------------------------

Ssh = Callable[[str, list[str], float], tuple[int, bytes, str]]


def ssh_runner(*, key: str = SSH_KEY, known_hosts: str = KNOWN_HOSTS, limit: int = MAX_REMOTE) -> Ssh:
    """``ssh`` to a node as the controller does it (its key, the nodes' keys checked), the answer as bytes."""
    import subprocess

    from ..nodereports import ssh_argv

    def run(host: str, command: list[str], timeout: float) -> tuple[int, bytes, str]:
        argv = ssh_argv(host, command, key=key, known_hosts=known_hosts)
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=timeout, check=False)  # noqa: S603
        except subprocess.TimeoutExpired:
            return 124, b"", f"не ответил за {timeout:.0f} с"
        except OSError as exc:
            return 127, b"", f"на контроллере нет программы ssh ({exc})"
        if len(proc.stdout) > limit:
            return 1, b"", f"ответ больше {limit // 1024 // 1024} МиБ"
        return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", "replace")[-2000:]
    return run


def tar_command(paths: tuple[str, ...], skip: tuple[str, ...]) -> list[str]:
    """The fixed command a node runs: its files as a tar.gz to the output (a missing one is no error)."""
    return (["tar", "-C", "/", "-czf", "-", "--ignore-failed-read", "--warning=no-failed-read",
             "--warning=no-file-changed"] + [f"--exclude={p}" for p in skip] + ["--", *paths])


def _untar(blob: bytes, prefix: str, out: Collected, source: str) -> int:
    """The regular files of a node's answer into the backup under ``prefix``: no absolute path, no «..», no link."""
    n = 0
    try:
        tf = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise BackupError(f"{source}: ответ не архив tar.gz ({exc})") from exc
    with tf:
        for m in tf:
            name = m.name[2:] if m.name.startswith("./") else m.name
            if not m.isfile() or name.startswith("/") or ".." in name.split("/") or not name:
                continue
            if m.size > MAX_FILE:
                out.skip(prefix + name, f"больше {MAX_FILE // 1024 // 1024} МиБ — не файл настройки")
                continue
            fh = tf.extractfile(m)
            if fh is None:
                continue
            out.items.append(Item(prefix + name, fh.read(), m.mode & 0o777))
            n += 1
    return n


def remote(out: Collected, cfg: dict | None, *, ssh: Ssh, with_secrets: bool, log: Callable[[str], None],
           cancelled: Callable[[], bool] = lambda: False, timeout: float = REMOTE_TIMEOUT) -> None:
    """Each cluster's ``/etc/pve`` from the first of its nodes that answers, each node's own files — in parallel;
    a node that does not answer is named in the manifest, the backup is made of the rest."""
    nm = topology.node_map(cfg)
    skip_more = () if with_secrets else NO_SECRET_SKIP

    def one(kind: str, name: str, hosts: list[str], paths: tuple[str, ...], skip: tuple[str, ...], prefix: str):
        errors = []
        for host in hosts:
            if cancelled():
                return kind, name, host, None, "отменено"
            rc, blob, err = ssh(host, tar_command(paths, skip + skip_more), timeout)
            if rc == 0 and blob:
                return kind, name, host, blob, None
            errors.append(f"{host}: {(err or '').strip().splitlines()[-1] if (err or '').strip() else f'код {rc}'}")
        return kind, name, None, None, "; ".join(errors) or "нет адреса в seed"

    work = []
    for cl in topology.clusters(cfg):
        order = [cl.get("head")] + [n for n in cl.get("nodes") or [] if n != cl.get("head")]
        hosts = [str((nm.get(n) or {}).get("ip")) for n in order if (nm.get(n) or {}).get("ip")][:3]
        work.append(("cluster", cl["name"], hosts, CLUSTER_PATHS, CLUSTER_SKIP, f"clusters/{cl['name']}/"))
    for n in topology.nodes(cfg):
        if n.get("ip"):
            work.append(("node", n["name"], [str(n["ip"])], NODE_PATHS, (), f"nodes/{n['name']}/"))
    if not work:
        return
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(one, *w) for w in work]
        for (kind, name, _hosts, _paths, _skip, prefix), fut in zip(work, futures, strict=True):
            kind, name, host, blob, error = fut.result()
            key = f"{kind} {name}"
            what = f"кластер {name}" if kind == "cluster" else f"узел {name}"
            if error is not None:
                out.sources[key] = {"ok": False, "error": error}
                log(f"{what}: не прочитан — {error}")
                continue
            try:
                count = _untar(blob, prefix, out, what)
            except BackupError as exc:
                out.sources[key] = {"ok": False, "error": str(exc)}
                log(str(exc))
                continue
            out.sources[key] = {"ok": True, "host": host, "files": count}
            log(f"{what}: файлов {count} (с узла {host})")


# --- the archive -------------------------------------------------------------------------------------------------

def _redacted(item: Item, red: redact.Redactor) -> bytes:
    """A file with its secrets and contacts replaced — as it was when it has none (a document is written anew only
    when something in it changed: its comments and its layout stay otherwise)."""
    text = item.data.decode("utf-8")
    said_text = red.text(text, config=True)
    name = item.arc.rsplit("/", 1)[-1].lower()
    load: Callable[[str], Any] | None = None
    if name.endswith(".json"):
        load = json.loads
    elif name.endswith((".yaml", ".yml")):
        load = yaml.safe_load
    if load is not None:
        try:
            doc = load(text)
        except (ValueError, yaml.YAMLError):
            doc = None
        if isinstance(doc, (dict, list)):
            said = red.doc(doc)
            if said == doc and said_text == text:
                return item.data
            try:
                # the text said the same: its comments and layout kept (a secret in a comment taken out too — the
                # review of 1.18.0: a document with nothing to hide but its comment came back whole)
                if load(said_text) == said:
                    return said_text.encode()
            except (ValueError, yaml.YAMLError):
                pass
            if name.endswith(".json"):
                return (json.dumps(said, ensure_ascii=False, indent=1) + "\n").encode()
            return yaml.safe_dump(said, allow_unicode=True, sort_keys=False).encode()
    return item.data if said_text == text else said_text.encode()


def _without_codes(data: bytes) -> bytes | None:
    """The registry of the VDI devices without its registration codes: the key a code is checked with is as good as
    the code (the audit of 1.18.0, VDI-10) — whoever read a backup without a password or a diagnostic archive enrolled
    devices. The devices stay; the codes are made anew after a restore. None: not readable."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None
    if not doc.get("codes"):
        return data
    return (json.dumps({**doc, "codes": {}}, ensure_ascii=False, indent=1) + "\n").encode()


def without_secrets(col: Collected, red: redact.Redactor) -> Collected:
    """The backup without a password: the secret and binary files left out (named), the rest looked through."""
    out = Collected(skipped=list(col.skipped), sources=dict(col.sources))
    for it in col.items:
        rel = it.arc.split("/", 2)[-1] if it.arc.startswith("controller/") else it.arc
        if secret_file(rel, it.data):
            out.skip(it.arc, "секрет — только в копии с паролем")
            continue
        if binary(it.data):
            out.skip(it.arc, "двоичный файл — только в копии с паролем")
            continue
        src = it
        if rel.endswith("ozek/vdi/devices.json"):
            kept = _without_codes(it.data)
            if kept is None:
                out.skip(it.arc, "секрет — только в копии с паролем")
                continue
            src = Item(it.arc, kept, it.mode)
        data = _redacted(src, red)
        out.items.append(Item(it.arc, data, it.mode, redacted=data != it.data))
    return out


def site_name(cfg: dict | None) -> str:
    raw = str(((cfg or {}).get("site") or {}).get("name") or "site")
    return re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")[:64] or "site"


def manifest(col: Collected, *, site: str, with_secrets: bool, now: float) -> dict:
    return {
        "format": 1, "product": "Tulpar VE", "version": __version__, "site": site,
        "created": dt.datetime.fromtimestamp(now, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "with_secrets": with_secrets,
        "files": {it.arc: {"sha256": hashlib.sha256(it.data).hexdigest(), "size": len(it.data), "mode": it.mode,
                           "redacted": it.redacted} for it in col.items},
        "skipped": col.skipped, "sources": col.sources,
    }


def pack(col: Collected, man: dict, now: float) -> bytes:
    total = sum(len(it.data) for it in col.items)
    if total > MAX_TOTAL:
        raise BackupError(f"конфигурация больше {MAX_TOTAL // 1024 // 1024} МиБ — проверьте, что в /etc/tulpar нет "
                          f"посторонних больших файлов")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tf:
        def add(name: str, data: bytes, mode: int) -> None:
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), mode, int(now)
            ti.uid, ti.gid, ti.uname, ti.gname = 0, 0, "root", "root"
            tf.addfile(ti, io.BytesIO(data))
        add("MANIFEST.json", (json.dumps(man, ensure_ascii=False, indent=1) + "\n").encode(), 0o600)
        for it in col.items:
            add(it.arc, it.data, it.mode)
    return buf.getvalue()


def _key(password: str, salt: bytes, log_n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=1 << log_n, r=r, p=p, dklen=32,
                          maxmem=256 * 1024 * 1024)


def encrypt(data: bytes, password: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = pysecrets.token_bytes(16), pysecrets.token_bytes(12)
    head = MAGIC + bytes([SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P]) + salt + nonce
    return head + AESGCM(_key(password, salt, SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P)).encrypt(nonce, data, head)


def encrypted(blob: bytes) -> bool:
    return blob[:len(MAGIC)] == MAGIC


def decrypt(blob: bytes, password: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    n = len(MAGIC)
    head = blob[:n + 3 + 16 + 12]
    if len(head) < n + 31 or not encrypted(blob):
        raise BackupError("это не зашифрованная копия конфигурации Tulpar")
    log_n, r, p = blob[n], blob[n + 1], blob[n + 2]
    # the bounds of a header: the memory (hashlib's maxmem refuses more) and the work (a forged header must not keep
    # a worker busy for a minute)
    if not (10 <= log_n <= 22 and 1 <= r <= 32 and 1 <= p <= 8) or (1 << log_n) * r * p > SCRYPT_MAX_WORK:
        raise BackupError("параметры шифрования копии повреждены")
    salt, nonce = blob[n + 3:n + 19], blob[n + 19:n + 31]
    try:
        key = _key(password, salt, log_n, r, p)
    except (ValueError, MemoryError) as exc:     # parameters beyond the memory allowed: a forged or broken header
        raise BackupError("параметры шифрования копии повреждены") from exc
    try:
        return AESGCM(key).decrypt(nonce, blob[n + 31:], head)
    except InvalidTag as exc:
        raise BackupError("неверный пароль или копия повреждена") from exc


def mkdirs(path: Path, mode: int) -> None:
    """``path`` and every missing directory above it with ``mode`` exactly — ``Path.mkdir``'s parents take the
    umask's mode (0755: the programme of 1.18.0 found the directories a restore made, and the store of the copies
    made by the first restore, listable by anyone)."""
    missing = []
    d = Path(path)
    while not d.exists():
        missing.append(d)
        d = d.parent
    for d in reversed(missing):
        d.mkdir(mode=mode, exist_ok=True)
        os.chmod(d, mode)


def check_password(password: str, again: str) -> str | None:
    """None — the password may be used; else why not."""
    if password != again:
        return "пароль и его повтор не совпадают"
    if len(password) < MIN_PASSWORD:
        return f"пароль короче {MIN_PASSWORD} знаков"
    if len(password) > 1024:
        return "пароль длиннее 1024 знаков"
    return None


# --- the archives on the controller ------------------------------------------------------------------------------

def store_dir(state: Path = STATE) -> Path:
    return state / "config-backups"


def save(blob: bytes, *, site: str, encrypted_: bool, now: float, state: Path = STATE) -> str:
    d = store_dir(state)
    mkdirs(d, 0o700)
    os.chmod(d, 0o700)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    name = f"tulpar-config-{site}-{stamp}.{'tcb' if encrypted_ else 'tar.gz'}"
    tmp = d / f".{name}.part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(blob)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, d / name)
    prune(state)
    return name


def listing(state: Path = STATE) -> list[dict]:
    d = store_dir(state)
    out = []
    for p in sorted(d.glob("tulpar-config-*"), key=lambda x: x.stat().st_mtime, reverse=True) if d.is_dir() else []:
        if NAME_RE.fullmatch(p.name):
            st = p.stat()
            out.append({"name": p.name, "size": st.st_size, "time": st.st_mtime, "encrypted": p.name.endswith(".tcb")})
    return out


def prune(state: Path = STATE, keep: int = KEEP) -> None:
    for e in listing(state)[keep:]:
        (store_dir(state) / e["name"]).unlink(missing_ok=True)


def path_of(name: str, state: Path = STATE) -> Path | None:
    """The file of an archive by its name — only one of ours."""
    if not NAME_RE.fullmatch(name or ""):
        return None
    p = store_dir(state) / name
    return p if p.is_file() else None


# --- one button --------------------------------------------------------------------------------------------------

def create(ctx: Any = None, *, cfg: dict | None, password: str | None, etc: Path = ETC, state: Path = STATE,
           ssh: Ssh | None = None, secrets_doc: Any = None, now: float | None = None,
           user: str | None = None) -> dict:
    """The job of the button: the backup made, kept and named. ``password`` None — without the secrets."""
    log = ctx.log if ctx is not None else (lambda _m: None)
    progress = ctx.progress if ctx is not None else (lambda *_a, **_k: None)
    cancelled = ctx.cancelled if ctx is not None else (lambda: False)
    now = time.time() if now is None else now
    with_secrets = password is not None
    col = Collected()
    progress(5, "контроллер")
    controller(col, etc=etc, state=state)
    log(f"контроллер: файлов {len(col.items)}")
    progress(20, "кластеры и узлы")
    remote(col, cfg, ssh=ssh or ssh_runner(), with_secrets=with_secrets, log=log, cancelled=cancelled)
    if cancelled():
        raise BackupError("отменено")
    if not with_secrets:
        progress(70, "секреты убираются")
        if secrets_doc is None:
            try:
                secrets_doc = json.loads((etc / "secrets.json").read_text("utf-8"))
            except (OSError, ValueError):
                secrets_doc = {}
        col = without_secrets(col, redact.Redactor(redact.secret_values(secrets_doc) + redact.site_secret_values(etc)))
    site = site_name(cfg)
    man = manifest(col, site=site, with_secrets=with_secrets, now=now)
    progress(85, "архив")
    blob = pack(col, man, now)
    if with_secrets:
        progress(90, "шифрование")
        blob = encrypt(blob, password or "")
    name = save(blob, site=site, encrypted_=with_secrets, now=now, state=state)
    failed = sorted(k for k, v in col.sources.items() if not v.get("ok"))
    log(f"копия {name}: файлов {len(col.items)}, {len(blob) // 1024} КиБ")
    if failed:
        log(f"не прочитаны: {', '.join(failed)} — копия составлена из остального")
    result = {"name": name, "files": len(col.items), "size": len(blob), "with_secrets": with_secrets,
              "failed": failed, "skipped": len(col.skipped)}
    if ctx is not None:
        ctx.set_result(result)
    progress(100, "готово")
    return result


# --- restore -----------------------------------------------------------------------------------------------------

def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3])


def open_archive(blob: bytes, password: str | None) -> tuple[dict, dict[str, tuple[bytes, int]]]:
    """(manifest, {path: (data, mode)}) of an archive, every file checked against the manifest."""
    if encrypted(blob):
        if not password:
            raise BackupError("копия зашифрована — введите её пароль")
        blob = decrypt(blob, password)
    try:
        tf = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise BackupError("это не копия конфигурации Tulpar (не архив tar.gz)") from exc
    files: dict[str, tuple[bytes, int]] = {}
    man = None
    total = 0
    with tf:
        for m in tf:
            # a name of ours is a plain relative path: no empty segment («a//etc/x» — the remainder would be an
            # absolute path), no «.» or «..», no backslash or control character (AUTH-03)
            if not m.isfile() or not _plain(m.name):
                raise BackupError(f"в копии посторонняя запись: {m.name[:100]}")
            # a backup holds no file over MAX_FILE and no more than MAX_TOTAL: a larger one is no backup of ours (a
            # small archive that unpacks into gigabytes must not fill the memory — the review of 1.18.0)
            total += m.size
            if m.size > max(MAX_FILE, 64 * 1024 * 1024 if m.name == "MANIFEST.json" else 0) or total > MAX_TOTAL:
                raise BackupError("в копии запись больше допустимого — это не копия конфигурации Tulpar")
            fh = tf.extractfile(m)
            data = fh.read() if fh is not None else b""
            if m.name == "MANIFEST.json":
                try:
                    man = json.loads(data)
                except ValueError as exc:
                    raise BackupError("оглавление копии повреждено") from exc
            else:
                files[m.name] = (data, m.mode & 0o777)
    if not isinstance(man, dict) or man.get("product") != "Tulpar VE" or not isinstance(man.get("files"), dict):
        raise BackupError("в архиве нет оглавления копии конфигурации Tulpar")
    if set(files) != set(man["files"]):
        raise BackupError("состав копии не совпадает с её оглавлением")
    for name, (data, _mode) in files.items():
        if hashlib.sha256(data).hexdigest() != man["files"][name].get("sha256"):
            raise BackupError(f"файл копии изменён или повреждён: {name}")
    if _version(man.get("version", "0")) > _version(__version__):
        raise BackupError(f"копия сделана выпуском {man.get('version')}, этот — {__version__}: восстановите её на "
                          f"выпуске не старше копии")
    return man, files


def _plain(rel: str) -> bool:
    """A plain relative path: segments that are names — none empty, «.» or «..», no backslash, no control character."""
    return bool(rel) and "\\" not in rel and not any(ord(ch) < 32 or ord(ch) == 127 for ch in rel) \
        and all(seg not in ("", ".", "..") for seg in rel.split("/"))


def _under(base: Path, rel: str) -> Path | None:
    """``base``/``rel`` when it stays under ``base`` (``Path('/etc/tulpar') / '/etc/cron.d/x'`` is ``/etc/cron.d/x``:
    an absolute remainder replaced the base, and a restore wrote anywhere as root — AUTH-03); a link inside ``base``
    that leads out of it does not count either."""
    if not _plain(rel):
        return None
    target = base / rel
    try:
        if not target.resolve().is_relative_to(base.resolve()):
            return None
    except (OSError, RuntimeError):
        return None
    return target


OUTSIDE = "путь файла выходит за каталог настроек — не восстанавливается"


def _target(arc: str, etc: Path, state: Path) -> tuple[Path | None, str | None]:
    """Where a file of the controller's part goes back — or why it does not."""
    if arc.startswith("controller/etc/tulpar/"):
        target = _under(etc, arc[len("controller/etc/tulpar/"):])
        return (target, None) if target is not None else (None, OUTSIDE)
    if arc.startswith("controller/var/lib/tulpar/"):
        rel = arc[len("controller/var/lib/tulpar/"):]
        if any(rel == p or rel.startswith(p + "/") for p in RESTORE_STATE):
            target = _under(state, rel)
            return (target, None) if target is not None else (None, OUTSIDE)
        return None, "работа консоли, а не её настройка — не восстанавливается"
    return None, "файл кластера или узла — восстанавливается вручную (скачайте его)"


def _hidden(v: Any) -> bool:
    """A value of a copy without the secrets that cannot be written back as it is: hidden whole, or in part (the
    password of a URL, a token inside a command — «https://bot:<secret>@hooks…»)."""
    return isinstance(v, str) and (v in (redact.SECRET, redact.CONTACT) or redact.SECRET in v or redact.CONTACT in v)


def _merge(backup: Any, current: Any, path: str, lost: list[str]) -> Any:
    """A document of a copy without the secrets with the current values put back where the copy hides them (whole or
    in part: only the current value has the hidden part — the review of 1.18.0: a webhook's URL came back with
    «<secret>» in it); a hidden value with nothing to take is dropped (named: it is to be set again)."""
    if isinstance(backup, dict):
        cur = current if isinstance(current, dict) else {}
        out = {}
        for k, v in backup.items():
            if _hidden(v):
                if k in cur:
                    out[k] = cur[k]
                else:
                    lost.append(f"{path}{k}")
                continue
            out[k] = _merge(v, cur.get(k), f"{path}{k}.", lost)
        return out
    if isinstance(backup, list):
        cur = current if isinstance(current, list) else []
        key = _identity(backup, cur)
        if key is not None:     # records of people, rules, …: each takes the current values of its own record
            by = {str(c[key]): c for c in cur if isinstance(c, dict) and key in c}
            return [_merge(v, by.get(str(v[key])), f"{path}{i}.", lost) for i, v in enumerate(backup)]
        items = []
        for i, v in enumerate(backup):
            if _hidden(v) and i >= len(cur):
                lost.append(f"{path}{i}")
                continue
            items.append(cur[i] if _hidden(v) else _merge(v, cur[i] if i < len(cur) else None, f"{path}{i}.", lost))
        return items
    return backup


IDENTITY_KEYS = ("id", "name", "user", "username", "login", "key")


def _identity(backup: list, current: list) -> str | None:
    """The key a list of records is matched by — a name every record of the copy has, distinct, and none of them hidden:
    the records of the current file may stand in another order (the review of 1.18.0: matched by their places, a
    person's hidden phone would take the phone of whoever stands there now)."""
    if not backup or not all(isinstance(v, dict) for v in backup):
        return None
    for key in IDENTITY_KEYS:
        names = [v.get(key) for v in backup]
        if all(isinstance(n, (str, int)) and not isinstance(n, bool) and not _hidden(n) for n in names) \
                and len(set(map(str, names))) == len(names):
            return key
    return None


def _merged(name: str, data: bytes, current: bytes | None, lost: list[str]) -> bytes | None:
    """The file of a copy without the secrets ready to be written — or None: it cannot be merged."""
    low = name.lower()
    try:
        if low.endswith(".json"):
            doc = json.loads(data)
            cur = json.loads(current) if current else None
            return (json.dumps(_merge(doc, cur, "", lost), ensure_ascii=False, indent=1) + "\n").encode()
        if low.endswith((".yaml", ".yml")):
            doc = yaml.safe_load(data)
            cur = yaml.safe_load(current) if current else None
            return yaml.safe_dump(_merge(doc, cur, "", lost), allow_unicode=True, sort_keys=False).encode()
    except (ValueError, yaml.YAMLError):
        return None
    return None


def plan(blob: bytes, password: str | None, *, etc: Path = ETC, state: Path = STATE) -> dict:
    """What a restore would do: ``entries`` {arc, path, action: add|change|same|skip, why, lost}; the files to write
    are in ``writes`` (kept in memory by the caller, never on a disk unencrypted)."""
    man, files = open_archive(blob, password)
    entries, writes = [], {}
    for arc in sorted(files):
        data, mode = files[arc]
        target, why = _target(arc, etc, state)
        e = {"arc": arc, "path": str(target) if target else "", "action": "skip", "why": why or "", "lost": []}
        if target is not None:
            mode &= 0o750           # a backup never makes a file of the controller readable by everyone (the review)
            try:
                current = target.read_bytes() if target.is_file() else None
            except OSError:
                current = None
            if man["files"][arc].get("redacted"):
                merged = _merged(arc, data, current, e["lost"])
                if merged is None:
                    e["why"] = ("в копии без пароля значения скрыты — файл оставлен как есть" if current is not None
                                else "в копии без пароля значения скрыты — задайте файл заново")
                    entries.append(e)
                    continue
                data = merged
            e["action"] = "add" if current is None else ("same" if current == data else "change")
            if e["action"] != "same":
                writes[str(target)] = (data, mode)
        entries.append(e)
    return {"manifest": {k: man.get(k) for k in ("version", "site", "created", "with_secrets")},
            "skipped": man.get("skipped") or [], "sources": man.get("sources") or {}, "entries": entries,
            "writes": writes, "files": {arc: files[arc][0] for arc in files}}


def apply(pl: dict, *, state: Path = STATE, restart: Callable[[], str | None] | None = None,
          now: float | None = None) -> dict:
    """Put the controller's files of a plan back: the files to replace copied aside first (``pre-restore-<time>``,
    0700 — undo is putting them back), each written whole (a temporary file renamed), then the console restarted."""
    now = time.time() if now is None else now
    aside = store_dir(state) / f"pre-restore-{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}"
    mkdirs(aside, 0o700)
    written = 0
    for path, (data, mode) in sorted(pl["writes"].items()):
        target = Path(path)
        if target.is_file():
            dest = aside / target.relative_to(target.anchor)
            mkdirs(dest.parent, 0o700)
            shutil.copy2(target, dest)
        mkdirs(target.parent, 0o750)
        tmp = target.with_name(f".{target.name}.restore")
        tmp.unlink(missing_ok=True)          # a file left by a restore broken off (never followed if a link)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode or 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode or 0o600)
        os.replace(tmp, target)
        written += 1
    error = restart() if restart is not None else None
    return {"written": written, "aside": str(aside), "restart_error": error}


def restart_console() -> str | None:
    """The console and its services read the restored files again; None, or why they did not restart."""
    import subprocess
    try:
        proc = subprocess.run(["systemctl", "try-restart", "ozek", "ozek-monitor", "ozek-ai"],  # noqa: S607
                              capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc)
    return None if proc.returncode == 0 else (proc.stderr.strip()[-300:] or f"код {proc.returncode}")
