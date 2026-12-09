# SPDX-License-Identifier: BUSL-1.1
"""The signed list of a package's files (1.23.0): what the guard checks a node against.

Each package of a delivery (free, paid) carries ``/usr/share/tulpar/files/<package>.json`` — every file it installs
with its SHA-256, size and mode, and the release, the delivery, the architecture and the build — and the vendor's
signature of it beside, ``<package>.sig``: ``<key id> <base64 of the signature>``. The list is the build's own (the
same tree gives the same bytes), so a release is signed in two passes: the build writes the lists, the vendor's
signing service signs them, the build packs the packages and checks that each signed list is the one it made.

The keys are the vendor's keys of releases (``ozek/updates/keys.json``: an Ed25519 key's raw bytes in base64, or
``{"alg": "ed25519" | "ecdsa-p256", "pub": …}`` — a token's P-256 key signs r‖s over SHA-256, as ``ozek.vendorsig``
reads it); a laboratory build signs with a key of its own and says ``"lab": true``. The core's own module: a node
without the console (no ``ozek``) checks its packages too.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

DIR = "/usr/share/tulpar/files"
VERSION = 1
FIELDS = ("package", "release", "delivery", "arch", "build", "lab")
MAX_LIST = 32 * 2**20
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def paths(package: str) -> tuple[str, str]:
    """Where the list of ``package`` and its signature are installed."""
    return f"{DIR}/{package}.json", f"{DIR}/{package}.sig"


def file_entry(path: Path) -> list:
    """[sha256, size, mode] of a regular file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    st = path.stat()
    return [h.hexdigest(), st.st_size, stat.S_IMODE(st.st_mode)]


def make(stage: Path, *, package: str, release: str, delivery: str, arch: str, build: str, lab: bool) -> dict:
    """The list of the files a package staged in ``stage`` installs (DEBIAN/ and the list's own pair left out). The
    configuration under /etc is the admin's to edit (Debian's rule): not listed — an edit of it never switches the
    closed functions off (the final review of 1.23.0)."""
    stage = Path(stage)
    own = set(paths(package))
    files: dict[str, list] = {}
    for p in sorted(stage.rglob("*")):
        rel = p.relative_to(stage).as_posix()
        if rel in ("DEBIAN", "etc") or rel.startswith(("DEBIAN/", "etc/")):
            continue
        if p.is_symlink():
            raise ValueError(f"символическая ссылка в пакете {package}: /{rel} — перечень их не принимает")
        if p.is_dir():
            continue
        if "/" + rel in own:
            continue
        files["/" + rel] = file_entry(p)
    return {"v": VERSION, "package": package, "release": release, "delivery": delivery, "arch": arch,
            "build": build, "lab": bool(lab), "files": files}


def canonical(doc: dict) -> bytes:
    """The bytes a list is signed and installed as."""
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(doc: dict, key: Ed25519PrivateKey, kid: str) -> bytes:
    """The ``.sig`` of a list signed with an Ed25519 key (a laboratory build; the tests)."""
    return f"{kid} ".encode() + base64.b64encode(key.sign(canonical(doc))) + b"\n"


def _public(entry):
    """The public key of an entry of a keys file: base64 of a raw Ed25519 key, or {"alg", "pub"}."""
    if isinstance(entry, str):
        alg, raw = "ed25519", entry
    elif isinstance(entry, dict):
        alg, raw = entry.get("alg"), entry.get("pub")
    else:
        raise ValueError("ключ поставщика в неверном виде")
    try:
        pub = base64.b64decode(str(raw), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("ключ поставщика в неверном виде") from None
    if alg == "ed25519" and len(pub) == 32:
        return alg, Ed25519PublicKey.from_public_bytes(pub)
    if alg == "ecdsa-p256" and len(pub) == 65 and pub[0] == 4:
        return alg, ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
    raise ValueError("ключ поставщика в неверном виде")


def _check(entry, signature: bytes, data: bytes) -> None:
    alg, pub = _public(entry)
    if alg == "ed25519":
        pub.verify(signature, data)
        return
    if len(signature) != 64:
        raise InvalidSignature
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (0 < r < P256_ORDER and 0 < s < P256_ORDER):
        raise InvalidSignature
    pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))


def parse(data: bytes) -> dict:
    """The list of ``data`` as a node reads it, its signature aside — the vendor's signing service reads what it is
    asked to sign with this code; ValueError in words otherwise."""
    if not isinstance(data, bytes) or len(data) > MAX_LIST:
        raise ValueError("перечень файлов пакета повреждён")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("перечень файлов пакета повреждён") from None
    if not isinstance(doc, dict) or doc.get("v") != VERSION or not all(k in doc for k in FIELDS) or \
            not isinstance(doc.get("files"), dict) or canonical(doc) != data:
        raise ValueError("перечень файлов пакета повреждён")
    for path, e in doc["files"].items():
        if not (isinstance(path, str) and path.startswith("/") and isinstance(e, list) and len(e) == 3
                and isinstance(e[0], str) and len(e[0]) == 64 and all(isinstance(x, int) for x in e[1:])):
            raise ValueError("перечень файлов пакета повреждён")
    return doc


def verify(data: bytes, sig: bytes, keys: dict) -> dict:
    """The list of ``data`` when ``sig`` is a signature of it by one of ``keys`` ({key id: entry}); ValueError in
    words otherwise."""
    if not isinstance(data, bytes) or len(data) > MAX_LIST:
        raise ValueError("перечень файлов пакета повреждён")
    try:
        kid, b64 = sig.decode("ascii").strip().split(" ", 1)
        signature = base64.b64decode(b64.strip(), validate=True)
    except (UnicodeDecodeError, ValueError, binascii.Error):
        raise ValueError("подпись перечня файлов пакета повреждена") from None
    if kid not in keys:
        raise ValueError(f"перечень файлов пакета подписан неизвестным ключом ({kid})")
    try:
        _check(keys[kid], signature, data)
    except InvalidSignature:
        raise ValueError("подпись перечня файлов пакета неверна: перечень изменён или подписан не поставщиком") \
            from None
    return parse(data)


_STRANGER = re.compile(r"посторонний файл (\S+)")
_ELSEWHERE = re.compile(r"модуль (\S+) загружен не из пакета")
_OF_OZEK = re.compile(r"dist-packages/ozek/|\bozek\b")
_OF_TULPAR = re.compile(r"dist-packages/tulpar/|\btulpar\b")


_VERSION = re.compile(r"[0-9][0-9A-Za-z.+~-]{0,63}")      # a Debian version: what may go into the command


def remedy(problem: str, release: str | None = None) -> str:
    """What a person does about a problem the guard names (1.23.0 lab): a file of no package is removed — reinstalling
    a package leaves it — and a module loaded from elsewhere is taken off Python's path; a changed or missing file, a
    list not the vendor's: the package reinstalled from its file of the same release (``release``: the version of the
    node's list, else any) — a node has no apt source of Tulpar's packages (the final review of 1.23.0)."""
    p = str(problem)
    m = _STRANGER.fullmatch(p)
    if m:
        path = m.group(1)
        return f"Удалите посторонний файл {path}: его нет ни в одном пакете поставки"
    m = _ELSEWHERE.fullmatch(p)
    if m:
        name = m.group(1)
        return f"Уберите с пути Python то, откуда загружен модуль {name} (PYTHONPATH, файл .pth), и перезапустите " \
               "службу"
    ver = release if isinstance(release, str) and _VERSION.fullmatch(release) else "*"
    if _OF_OZEK.search(p) or _OF_TULPAR.search(p):
        pkg = "ozek" if _OF_OZEK.search(p) else "tulpar"
        return (f"Переустановите пакет {pkg} того же выпуска из его файла: apt install --reinstall "
                f"./{pkg}_{ver}_amd64.deb — файл есть на ISO выпуска и в зеркале обновлений "
                "консоли")
    return (f"Переустановите пакеты tulpar и ozek того же выпуска из их файлов: apt install --reinstall "
            f"./tulpar_{ver}_amd64.deb ./ozek_{ver}_amd64.deb — файлы есть на ISO выпуска и в "
            "зеркале обновлений консоли")


def lab_key(path: Path) -> Ed25519PrivateKey:
    """The key a laboratory build signs its lists with (made 0600 when missing; never committed, never shipped)."""
    from cryptography.hazmat.primitives import serialization
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        return key
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path}: не ключ Ed25519")
    return key
