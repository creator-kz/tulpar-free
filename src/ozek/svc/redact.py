# SPDX-License-Identifier: BUSL-1.1
"""What leaves the site in a configuration backup without a password and in a diagnostics bundle (docs/STAGE18.md
§6.1, §6.2): no secret and no person's contact. The value of a key that holds a secret becomes ``<secret>``, of a key
that holds a contact ``<contact>``; any value of the site's secrets found anywhere is replaced, and so are private keys,
tokens and passwords in any text. On request («Обезличить») no name or address of the site either: stable pseudonyms,
the table of what is what kept on the controller only."""
from __future__ import annotations

import bisect
import ipaddress
import re
from collections.abc import Iterable
from typing import Any

SECRET = "<secret>"  # noqa: S105 - the mark of a value taken out, no password
CONTACT = "<contact>"

# the parts of a key's name that make its value a secret («smtp_password», «wg.privateKey», «sim-pin»); a «key» alone
# names many things that are no secret (an alert's key, a sort key) and is taken only with a word before it
_SECRET_PARTS = frozenset({
    "password", "passwd", "passphrase", "pass", "pwd", "secret", "secrets", "token", "tokens", "psk", "pin", "pins",
    "otp", "totp", "credential", "credentials", "community", "cookie", "ticket", "keyring", "privatekey", "privkey",
    "presharedkey", "apikey", "authkey"})
_SECRET_PAIRS = frozenset({("private", "key"), ("api", "key"), ("auth", "key"), ("licence", "key"), ("license", "key"),
                           ("secret", "key"), ("shared", "key"), ("preshared", "key"), ("enrollment", "code"),
                           ("enroll", "code"), ("recovery", "key"), ("recovery", "keys"), ("recovery", "code"),
                           ("recovery", "codes"), ("link", "code"), ("bot", "token"), ("sip", "password")})
_CONTACT_PARTS = frozenset({"phone", "phones", "tel", "mobile", "msisdn", "email", "emails", "mail", "chat", "chats",
                            "telegram", "contact", "contacts", "numbers", "number"})
_CONTACT_PAIRS = frozenset({("chat", "id"), ("sms", "to")})
_SPLIT = re.compile(r"[_.\-\s/]+|(?<=[a-z0-9])(?=[A-Z])")


def _parts(key: str) -> list[str]:
    return [p.lower() for p in _SPLIT.split(str(key)) if p]


def secret_key(key: Any) -> bool:
    """The name of a key whose value is a secret."""
    parts = _parts(key)
    pairs = zip(parts, parts[1:], strict=False)
    return any(p in _SECRET_PARTS for p in parts) or any(pair in _SECRET_PAIRS for pair in pairs)


def contact_key(key: Any) -> bool:
    """The name of a key whose value is a person's contact (a phone, an e-mail, a chat)."""
    parts = _parts(key)
    pairs = zip(parts, parts[1:], strict=False)
    return any(p in _CONTACT_PARTS for p in parts) or any(pair in _CONTACT_PAIRS for pair in pairs)


# a private key in PEM: its armour to the END of the same kind (keys_out — linear in the text)
_PEM_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----")
_PEM_END = re.compile(r"-----END ([A-Z0-9 ]*)PRIVATE KEY-----")
_URL_PASS = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\s:@\"']+:)[^@\s/\"']+@")
_AUTH = re.compile(r"(?i)(\bauthorization\s*[:=]\s*(?:bearer|basic|token|pveapitoken)?[\s=]*)[^\s\"',;]+")
_API_TOKEN = re.compile(r"(?i)(\bPVEAPIToken=)[^\s\"',;]+")
_COOKIES = re.compile(r"(?i)\b(PVEAuthCookie|CSRFPreventionToken|tulpar_sid|tulpar_svc|tulpar_login|ticket|"
                      r"access_token|refresh_token|id_token|api_key|apikey)(=|\":\s*\"|:\s*)([^;\s\"',&]+)")
# «token=…», «password=…» inside a line (a command, a URL's query, an exception's message); «"…password…": "…"» of
# JSON; «key = value», «key: value» of a configuration file whose key names a secret (WireGuard's PrivateKey,
# iSCSI's node.session.auth.password, «password: …» of YAML put in a text). The name is taken whole (possessive: a
# run is read once) and its word looked for in it — the review of 1.18.0: a pattern with the word inside the name,
# «[\w.-]*(?:password|…)[\w.-]*», scanned the rest of the run from every word boundary and every occurrence (13 s for
# 20 KB of «1-1-1-…», 1 s for a line of «token» 4000 times) — the same texts found as by those patterns
_SECRET_WORD = re.compile(r"(?i)password|passwd|secret|token|apikey|api_key|psk|private_key")
_JSON_WORD = re.compile(r"(?i)password|passwd|passphrase|secret|token|psk|pin|apikey|api_key|private_?key|privkey|"
                        r"presharedkey|authkey|credentials?")
_LINE_WORD = re.compile(r"(?i)password|passwd|passphrase|secret|token|psk|privatekey|private_key|presharedkey|apikey|"
                        r"api_key|authkey|community")
_INLINE_KEY = re.compile(r"(?<![\w.-])[\w.-]*+=")
_INLINE_VALUE = re.compile(r"(?!<secret>)[^\s&;,\"'<>]+")
_JSON_KEY = re.compile(r"\"([\w.-]*+)\"\s*:\s*(?=\")")
_JSON_VALUE = re.compile(r"\"(?:[^\"\\]|\\.)*\"")
_LINE_SECRET = re.compile(r"(?m)^([ \t]*+(?:[#;][ \t]*+)?)([\w.\-]*+)([ \t]*[=:][ \t]*)(\S.*)$")  # «# password: x» too


def _pairs_out(text: str, keys: re.Pattern, word: re.Pattern, value: re.Pattern, *, quoted: bool) -> str:
    """Every value after a name of a secret (``keys`` finds the names, ``word`` the secret's word in one, ``value``
    the value after it) as :data:`SECRET` — «"<secret>"» when ``quoted``; a name inside a value taken out is not
    looked at. Linear: each name and each value read once."""
    out: list[str] = []
    pos = 0
    for m in keys.finditer(text):
        if m.start() < pos or not word.search(m.group(1) if m.lastindex else m.group(0)):
            continue
        v = value.match(text, m.end())
        if v is None:
            continue
        out += [text[pos:m.end()], f'"{SECRET}"' if quoted else SECRET]
        pos = v.end()
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


# «neighbor 10.0.0.1 password s3cr3t», «key-string …» of FRR and switches (configuration files only: in a journal a
# sentence «password expired» is no secret)
_WORD_SECRET = re.compile(r"(?i)(\b(?:password|secret|key-string|authentication-key|pre-shared-key)[ \t]+"
                          r"(?:[0-7][ \t]+)?)(?![=:<])(\S+)")
_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])")
_PHONE = re.compile(r"(?<![\w+])\+\d{10,15}(?!\d)")


def _line_secret(m: re.Match) -> str:
    """A line «name = value» whose name has a secret's word: the value as :data:`SECRET` (one already is, kept)."""
    if not _LINE_WORD.search(m.group(2)):
        return m.group(0)
    return m.group(1) + m.group(2) + m.group(3) + (m.group(4) if m.group(4).startswith(SECRET) else SECRET)


def keys_out(text: str) -> str:
    """``text`` with every private key in PEM — from its armour to the END of the same kind, the first after it — as
    :data:`SECRET`. Linear in the text (the review of 1.18.0: a pattern looking for the END from each BEGIN took 138 s
    on 900 KB of BEGINs without one — a journal a stranger can write to): the ENDs found once, each BEGIN's own by
    bisection; a BEGIN inside a key already taken out, or without an END of its kind after it, is left."""
    if "PRIVATE KEY-----" not in text:
        return text
    ends: dict[str, list[tuple[int, int]]] = {}
    for m in _PEM_END.finditer(text):
        ends.setdefault(m.group(1), []).append((m.start(), m.end()))
    out: list[str] = []
    pos = 0
    for m in _PEM_BEGIN.finditer(text):
        if m.start() < pos:
            continue
        own = ends.get(m.group(1))
        k = bisect.bisect_left(own, (m.end(), -1)) if own else 0
        if not own or k == len(own):
            continue
        out += [text[pos:m.start()], SECRET]
        pos = own[k][1]
    out.append(text[pos:])
    return "".join(out)


class Redactor:
    """Takes the secrets and the contacts out of a document or a text. ``secrets``: values that are secrets wherever
    they are found (the site's ``secrets.json``) — a value shorter than 6 characters is not looked for (it would hit
    ordinary words); ``pseudonyms``: the names and addresses of the site replaced too («Обезличить»)."""

    def __init__(self, secrets: Iterable[str] = (), pseudonyms: Pseudonyms | None = None):
        values = sorted({str(s) for s in secrets if isinstance(s, (str, int)) and len(str(s)) >= 6}, key=len,
                        reverse=True)
        self._values = re.compile("|".join(re.escape(v) for v in values)) if values else None
        self.pseudonyms = pseudonyms

    def text(self, text: str, *, config: bool = False) -> str:
        """A text: a journal, a command's output — or a configuration file (``config``: «password s3cr3t» too)."""
        out = keys_out(text)
        if self._values is not None:
            out = self._values.sub(SECRET, out)
        out = _URL_PASS.sub(lambda m: m.group(1) + SECRET + "@", out)
        out = _AUTH.sub(lambda m: m.group(1) + SECRET, out)
        out = _API_TOKEN.sub(lambda m: m.group(1) + SECRET, out)
        out = _COOKIES.sub(lambda m: m.group(1) + m.group(2) + SECRET, out)
        out = _pairs_out(out, _INLINE_KEY, _SECRET_WORD, _INLINE_VALUE, quoted=False)
        out = _pairs_out(out, _JSON_KEY, _JSON_WORD, _JSON_VALUE, quoted=True)
        out = _LINE_SECRET.sub(_line_secret, out)
        if config:
            out = _WORD_SECRET.sub(lambda m: m.group(1) + SECRET, out)
        out = _EMAIL.sub(CONTACT, out)
        out = _PHONE.sub(CONTACT, out)
        if self.pseudonyms is not None:
            out = self.pseudonyms.apply(out)
        return out

    def doc(self, doc: Any, *, under: str | None = None) -> Any:
        """A document read from JSON or YAML: the values under the keys of a secret or a contact replaced (a mapping
        under such a key — every value in it), every other text looked through as :meth:`text`."""
        if isinstance(doc, dict):
            out = {}
            for k, v in doc.items():
                kind = under or ("secret" if secret_key(k) else "contact" if contact_key(k) else None)
                key = self.pseudonyms.apply(k) if self.pseudonyms is not None and isinstance(k, str) else k
                out[key] = self.doc(v, under=kind)
            return out
        if isinstance(doc, (list, tuple)):
            return [self.doc(v, under=under) for v in doc]
        if under == "secret" and doc not in (None, "", True, False):
            return SECRET
        if under == "contact" and isinstance(doc, (str, int)) and doc not in ("", True, False):
            return CONTACT
        if isinstance(doc, str):
            return self.text(doc, config=True)
        return doc


def own_secret_key(key: Any) -> bool:
    """A key whose value is itself a secret — its last word names one («bind_password», «bot_token», «api_key»), not a
    key about secrets («token_ttl», «password_policy»): what such a key holds is looked for in every text, so a word
    of a policy must not become one."""
    parts = _parts(key)
    return bool(parts) and (parts[-1] in _SECRET_PARTS or tuple(parts[-2:]) in _SECRET_PAIRS)


def keyed_secret_values(doc: Any) -> list[str]:
    """The texts under the keys of a secret anywhere in a document (:func:`own_secret_key`) — the console's settings
    keep the bot's token, the webhook's token and the mail's password there, not in ``secrets.json``: they are looked
    for in every text as the site's secrets are (the review of 1.18.0: a journal line could carry one). Texts only:
    a number under «llm_max_tokens» is no secret."""
    def texts(v: Any) -> list[str]:
        if isinstance(v, str):
            return [v]
        items = v.values() if isinstance(v, dict) else v if isinstance(v, (list, tuple)) else ()
        return [x for w in items for x in texts(w)]

    out: list[str] = []
    if isinstance(doc, dict):
        for k, v in doc.items():
            out += texts(v) if own_secret_key(k) else keyed_secret_values(v)
    elif isinstance(doc, (list, tuple)):
        for v in doc:
            out += keyed_secret_values(v)
    return out


def site_secret_values(etc: Any) -> list[str]:
    """Every secret value of the controller's configuration: ``secrets.json`` whole, and the values under secret keys
    of its other documents (``ozek.yaml``, ``security.yaml``, …)."""
    import json
    from pathlib import Path

    import yaml
    root = Path(etc)
    out: list[str] = []
    try:
        out += secret_values(json.loads((root / "secrets.json").read_text("utf-8")))
    except (OSError, ValueError):
        pass
    for f in sorted(root.glob("*.y*ml")) + sorted(root.glob("*.json")):
        if f.name == "secrets.json" or not f.is_file() or f.stat().st_size > 4 * 1024 * 1024:
            continue
        try:
            text = f.read_text("utf-8")
            doc = json.loads(text) if f.suffix == ".json" else yaml.safe_load(text)
        except (OSError, ValueError, yaml.YAMLError):
            continue
        out += keyed_secret_values(doc)
    return out


def secret_values(doc: Any) -> list[str]:
    """Every text value of a document of secrets (``secrets.json``): what is looked for in every other file."""
    out: list[str] = []
    if isinstance(doc, dict):
        for v in doc.values():
            out += secret_values(v)
    elif isinstance(doc, (list, tuple)):
        for v in doc:
            out += secret_values(v)
    elif isinstance(doc, (str, int)) and not isinstance(doc, bool):
        out.append(str(doc))
    return out


_IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.]*\d)")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:]{2,39}(?![0-9A-Fa-f:])")
_MAC = re.compile(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}")


class Pseudonyms:
    """«Обезличить»: the site's names (sites, clusters, nodes, VMs, the domain) and its IP addresses as stable
    pseudonyms — ``node-01``, ``cluster-01``, ``vm-17``, ``site.example``; an IPv4 network /24 as one of
    198.18.0.0/15 with the host's number kept (who is next to whom stays readable), an IPv6 /64 as one of
    2001:db8::/32. :attr:`table` — what is what, for the controller only."""

    def __init__(self, names: dict[str, Iterable[str]] | None = None, domain: str | None = None):
        self.table: dict[str, str] = {}
        for kind, values in (names or {}).items():
            for i, v in enumerate(sorted({str(x) for x in values if x and len(str(x)) >= 2}), 1):
                self.table.setdefault(v, f"{kind}-{i:02d}")
        if domain:
            self.table.setdefault(domain, "site.example")
        keys = sorted(self.table, key=len, reverse=True)
        self._names = re.compile("(?<![\\w-])(?:" + "|".join(re.escape(k) for k in keys) + ")(?![\\w-])") \
            if keys else None
        self._net4: dict[str, str] = {}
        self._net6: dict[str, str] = {}

    def _v4(self, m: re.Match) -> str:
        octets = [int(x) for x in m.groups()]
        if any(o > 255 for o in octets):
            return m.group(0)
        ip = ipaddress.IPv4Address(".".join(map(str, octets)))
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or octets[0] == 255 \
                or ip in ipaddress.IPv4Network("198.18.0.0/15"):
            return m.group(0)
        net = ".".join(map(str, octets[:3]))
        if net not in self._net4:
            n = len(self._net4)          # 512 networks in 198.18.0.0/15, then 16 384 in 100.64.0.0/10
            self._net4[net] = f"198.{18 + n // 256}.{n % 256}" if n < 512 else \
                f"100.{64 + (n - 512) // 256 % 64}.{(n - 512) % 256}"
            self.table[net + ".0/24"] = self._net4[net] + ".0/24"
        return f"{self._net4[net]}.{octets[3]}"

    def _v6(self, m: re.Match) -> str:
        text = m.group(0)
        if _MAC.fullmatch(text):
            return text
        try:
            ip = ipaddress.IPv6Address(text)
        except ValueError:
            return text
        if not ip.is_global:
            return text
        net = str(ipaddress.IPv6Network(f"{ip}/64", strict=False).network_address)
        if net not in self._net6:
            self._net6[net] = f"2001:db8:{len(self._net6) + 1:x}"
            self.table[net + "/64"] = self._net6[net] + "::/64"
        host = int(ip) & ((1 << 64) - 1)
        return str(ipaddress.IPv6Address(int(ipaddress.IPv6Address(self._net6[net] + "::")) | host))

    def apply(self, text: str) -> str:
        out = text
        if self._names is not None:
            out = self._names.sub(lambda m: self.table[m.group(0)], out)
        out = _IPV4.sub(self._v4, out)
        return _IPV6.sub(self._v6, out)
