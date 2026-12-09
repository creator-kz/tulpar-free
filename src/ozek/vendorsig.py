# SPDX-License-Identifier: BUSL-1.1
"""The signatures of the vendor (docs/STAGE19.md §2): the public keys the product trusts and the check of a signature.

A key is Ed25519 (its raw 32 bytes) or ECDSA on P-256 (the 65 bytes of its uncompressed point, 04‖X‖Y). The tokens the
vendor keeps its keys in (Nitrokey HSM, YubiHSM; SoftHSM in a lab) all hold P-256 keys, not all of them Ed25519 ones.
The algorithm is the key's, never the signature's: an ECDSA signature is r‖s — 64 bytes, big-endian — over SHA-256 of
the data, as a token's CKM_ECDSA gives it.

The files of the keys (``licence_keys.json``, ``updates/keys.json``) map a key's id to the base64 of a raw Ed25519 key
(as up to 1.18) or to ``{"alg": "ed25519" | "ecdsa-p256", "pub": "base64"}``. An Ed25519 key is kept as its raw bytes
(as before 1.19.0), a P-256 key as a ``VendorKey``; ``check`` takes either.
"""
from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ALGS = ("ed25519", "ecdsa-p256")
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
MAX_KEYS = 64


@dataclass(frozen=True)
class VendorKey:
    alg: str
    raw: bytes

    def __post_init__(self) -> None:
        if self.alg == "ed25519":
            ok = len(self.raw) == 32
        elif self.alg == "ecdsa-p256":
            ok = len(self.raw) == 65 and self.raw[0] == 4
        else:
            ok = False
        if not ok:
            raise ValueError("неверный открытый ключ поставщика")

    def public(self):
        if self.alg == "ed25519":
            return Ed25519PublicKey.from_public_bytes(self.raw)
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), self.raw)


def _p256_der(signature: bytes) -> bytes:
    if len(signature) != 64:
        raise InvalidSignature
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (0 < r < P256_ORDER and 0 < s < P256_ORDER):
        raise InvalidSignature
    return encode_dss_signature(r, s)


def check(key: bytes | VendorKey, signature: bytes, data: bytes) -> None:
    """Raises ``InvalidSignature`` unless ``signature`` is the key's signature of ``data`` (``ValueError`` for a key
    that is not one). Raw bytes are an Ed25519 key, as the files held up to 1.18 and the tests write them."""
    if isinstance(key, (bytes, bytearray)):
        key = VendorKey("ed25519", bytes(key))
    if not isinstance(key, VendorKey):
        raise ValueError("неверный открытый ключ поставщика")
    if not isinstance(signature, (bytes, bytearray)) or not isinstance(data, (bytes, bytearray)):
        raise InvalidSignature
    pub = key.public()
    if key.alg == "ed25519":
        pub.verify(bytes(signature), bytes(data))
    else:
        pub.verify(_p256_der(bytes(signature)), bytes(data), ec.ECDSA(hashes.SHA256()))


def key_of(value) -> bytes | VendorKey | None:
    """A key of the file: an Ed25519 one as its raw bytes, a P-256 one as a ``VendorKey``; None for anything else."""
    try:
        if isinstance(value, str):
            alg, b64 = "ed25519", value
        elif isinstance(value, dict) and set(value) == {"alg", "pub"}:
            alg, b64 = value["alg"], value["pub"]
        else:
            return None
        if alg not in ALGS or not isinstance(b64, str):
            return None
        raw = base64.b64decode(b64, validate=True)
        key = VendorKey(alg, raw)
        if alg == "ecdsa-p256":
            key.public()                       # a point on the curve, or not a key
            return key
        return raw
    except (binascii.Error, ValueError, TypeError):
        return None


def load(path: Path) -> dict[str, bytes | VendorKey]:
    """The keys of a file (none when it is missing or broken; a broken entry is left out)."""
    try:
        raw = json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, bytes | VendorKey] = {}
    for kid, value in (raw.items() if isinstance(raw, dict) else []):
        key = key_of(value)
        if isinstance(kid, str) and 0 < len(kid) <= 64 and key is not None and len(out) < MAX_KEYS:
            out[kid] = key
    return out


def entry(key: bytes | VendorKey) -> str | dict:
    """The value of a key in a keys file (the vendor's tools write them so)."""
    if isinstance(key, (bytes, bytearray)):
        return base64.b64encode(bytes(key)).decode()
    if key.alg == "ed25519":
        return base64.b64encode(key.raw).decode()
    return {"alg": key.alg, "pub": base64.b64encode(key.raw).decode()}
