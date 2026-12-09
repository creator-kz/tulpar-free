# SPDX-License-Identifier: BUSL-1.1
"""Site certificate authority and server certificates (python3-cryptography)."""
from __future__ import annotations

import datetime as dt
import fcntl
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PKI_DIR = Path(os.environ.get("TULPAR_PKI_DIR", "/etc/tulpar/pki"))


def _write(path: Path, data: bytes, mode: int) -> None:
    """Whole or not at all: a server reading the pair never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def ensure_ca(site_name: str, pki_dir: Path = PKI_DIR) -> tuple[str, str]:
    """Return (cert_pem, key_pem) of the site CA, creating it on first use."""
    crt, key = pki_dir / "ca.crt", pki_dir / "ca.key"
    if crt.exists() and key.exists():
        return crt.read_text(), key.read_text()
    k = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Tulpar"),
                      x509.NameAttribute(NameOID.COMMON_NAME, f"Tulpar Site CA ({site_name})")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
            .sign(k, hashes.SHA384()))
    _write(key, _key_pem(k), 0o600)
    _write(crt, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    return crt.read_text(), key.read_text()


def issue(ca_cert_pem: str, ca_key_pem: str, common_name: str, dns_names: list[str],
          ips: list[str], days: int = 825) -> tuple[str, str]:
    """Issue a TLS server certificate signed by the site CA. Returns (cert_pem, key_pem)."""
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem.encode())
    ca_key = serialization.load_pem_private_key(ca_key_pem.encode(), password=None)
    k = ec.generate_private_key(ec.SECP256R1())
    sans: list[x509.GeneralName] = [x509.DNSName(d) for d in dict.fromkeys(dns_names) if d]
    sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in dict.fromkeys(ips) if i]
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64])]))
            .issuer_name(ca_cert.subject).public_key(k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), _key_pem(k).decode()


RENEW_DAYS = 30         # a server certificate of the platform CA is issued anew this long before it expires


def expires_within(crt: Path, days: int) -> bool:
    """The (first) certificate of the file expires within ``days`` — or is not readable."""
    try:
        cert = x509.load_pem_x509_certificate(crt.read_bytes())
    except (OSError, ValueError):
        return True
    return cert.not_valid_after_utc < dt.datetime.now(dt.UTC) + dt.timedelta(days=days)


def sans_of(crt: Path) -> tuple[set[str], set[str]] | None:
    """The DNS names and the addresses of the (first) certificate of the file; None when it does not read."""
    try:
        cert = x509.load_pem_x509_certificate(crt.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (OSError, ValueError, x509.ExtensionNotFound):
        return None
    return set(san.get_values_for_type(x509.DNSName)), {str(i) for i in san.get_values_for_type(x509.IPAddress)}


def ensure_server_cert(name: str, dns_names: list[str], ips: list[str], site_name: str,
                       pki_dir: Path = PKI_DIR, days: int = 365, exact: bool = False) -> tuple[Path, Path]:
    """A server certificate of the platform CA: made on first use, made anew ``RENEW_DAYS`` before it expires
    (web servers reload it while running: ``tulpar.web.app.keep_tls_fresh``); ``exact`` — also when its names and
    addresses are not the ones asked (the console's address of the multi-controller changed in the seed)."""
    crt, key = pki_dir / f"{name}.crt", pki_dir / f"{name}.key"
    pki_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    want = ({d for d in dns_names if d}, {str(ipaddress.ip_address(i)) for i in ips if i})
    with open(pki_dir / ".issue.lock", "a") as lock:      # the console and tulpar web share the «web» pair
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not (crt.exists() and key.exists()) or expires_within(crt, RENEW_DAYS) or \
                (exact and sans_of(crt) != want):
            ca_c, ca_k = ensure_ca(site_name, pki_dir)
            c, k = issue(ca_c, ca_k, dns_names[0] if dns_names else name, dns_names, ips, days=days)
            _write(key, k.encode(), 0o600)
            _write(crt, (c + ca_c).encode(), 0o644)
    return crt, key


def fingerprint_sha256(cert_pem: str) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))
