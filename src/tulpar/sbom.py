# SPDX-License-Identifier: BUSL-1.1
"""The bill of materials (1.17.0, the licence audit — docs/STAGE17.md §8): the packages of an image or of this node,
their versions and licences, as CycloneDX 1.5 JSON and as a table by licence.

A package's licences are read from its ``/usr/share/doc/<package>/copyright``: the machine-readable form (DEP-5) gives
the short names of its «License:» fields; any other form is searched for the known names and marked as guessed. The
licences of Tulpar's own packages are known here (``OWN``). Each package gets a family — copyleft (GPL, AGPL),
weak copyleft (LGPL, MPL, EPL), permissive, Tulpar's own, or unknown — the strongest of its licences.
"""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import tarfile
import time
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

# Tulpar's own packages: the open core (BUSL-1.1) and the closed modules (LicenseRef-Tulpar-Commercial) of each
OWN: dict[str, dict[str, Any]] = {
    "tulpar": {"licences": ["BUSL-1.1", "LicenseRef-Tulpar-Commercial"], "includes": []},
    "ozek": {"licences": ["BUSL-1.1", "LicenseRef-Tulpar-Commercial"],
             "includes": [("noVNC", "MPL-2.0"), ("pako", "MIT AND Zlib"),
                          ("Apache ECharts", "Apache-2.0 AND BSD-3-Clause"),
                          # 1.50.0: the migrator's agent and what its Go binaries carry
                          ("Tulpar migration agent", "LicenseRef-Tulpar-Commercial"),
                          ("Go standard library", "BSD-3-Clause"), ("golang.org/x/sys", "BSD-3-Clause"),
                          # 1.52.0: the device library of the racks (tools/devicetypes/SOURCE)
                          ("NetBox devicetype-library", "CC0-1.0")]},
    "hoststore-sds": {"licences": ["LicenseRef-Tulpar-Commercial"], "includes": []},
    "tulpar-vdi-client": {"licences": ["LicenseRef-Tulpar-Commercial"], "includes": []},
    "tulpar-site": {"licences": ["LicenseRef-Tulpar-Commercial"], "includes": []},      # the seed of a site
}
# what Tulpar wraps into a package of its own (iso/build.py, packaging/build_debs.py): what each carries — the packages
# of the guests' repository are listed in the bill one by one besides
WRAPPED: dict[str, list[tuple[str, str]]] = {
    "tulpar-dataservices": [("Keycloak", "Apache-2.0"), ("OpenBao", "MPL-2.0"), ("Jenkins", "MIT"),
                            ("Jenkins plugins", "NOASSERTION")],
    "tulpar-vdi-thinclient": [("Debian live system of the thin client", "NOASSERTION"),
                              ("Tulpar VDI client", "LicenseRef-Tulpar-Commercial")],
    "tulpar-repo": [("Debian packages of the guests' repository", "NOASSERTION")],
    "tulpar-templates": [("Debian 13 LXC template", "NOASSERTION")],
}
# DEP-5 short names → SPDX identifiers (the rest are kept as names)
SPDX_OF = {
    "GPL-1": "GPL-1.0-only", "GPL-1+": "GPL-1.0-or-later", "GPL-2": "GPL-2.0-only", "GPL-2+": "GPL-2.0-or-later",
    "GPL-2.0": "GPL-2.0-only", "GPL-2.0+": "GPL-2.0-or-later", "GPL-3": "GPL-3.0-only", "GPL-3+": "GPL-3.0-or-later",
    "GPL-3.0": "GPL-3.0-only", "GPL-3.0+": "GPL-3.0-or-later", "AGPL-3": "AGPL-3.0-only",
    "AGPL-3+": "AGPL-3.0-or-later", "AGPL-3.0": "AGPL-3.0-only", "AGPL-3.0+": "AGPL-3.0-or-later",
    "LGPL-2": "LGPL-2.0-only", "LGPL-2+": "LGPL-2.0-or-later", "LGPL-2.1": "LGPL-2.1-only",
    "LGPL-2.1+": "LGPL-2.1-or-later", "LGPL-3": "LGPL-3.0-only", "LGPL-3+": "LGPL-3.0-or-later",
    "Expat": "MIT", "MIT": "MIT", "BSD-2-clause": "BSD-2-Clause", "BSD-3-clause": "BSD-3-Clause",
    "BSD-4-clause": "BSD-4-Clause", "Apache-2.0": "Apache-2.0", "Apache-2": "Apache-2.0", "MPL-1.1": "MPL-1.1",
    "MPL-2.0": "MPL-2.0", "ISC": "ISC", "Zlib": "Zlib", "zlib": "Zlib", "PSF-2": "PSF-2.0", "Python-2.0": "Python-2.0",
    "OpenSSL": "OpenSSL", "curl": "curl", "X11": "X11", "BSL-1.0": "BSL-1.0", "CC0-1.0": "CC0-1.0",
    "CC-BY-4.0": "CC-BY-4.0", "CC-BY-SA-4.0": "CC-BY-SA-4.0", "Artistic": "Artistic-1.0-Perl",
    "Artistic-2.0": "Artistic-2.0", "EPL-1.0": "EPL-1.0", "EPL-2.0": "EPL-2.0", "MIT-0": "MIT-0",
    "Unicode-DFS-2016": "Unicode-DFS-2016", "OFL-1.1": "OFL-1.1", "WTFPL": "WTFPL", "Unlicense": "Unlicense",
    "BUSL-1.1": "BUSL-1.1",
}
FAMILIES = ("copyleft", "weak-copyleft", "permissive", "own", "unknown")
FAMILY_TITLES = {"copyleft": "сильный копилефт (GPL, AGPL)", "weak-copyleft": "слабый копилефт (LGPL, MPL, EPL)",
                 "permissive": "разрешительные (MIT, BSD, Apache и др.)", "own": "Tulpar (BSL 1.1 и коммерческая)",
                 "unknown": "не определено"}
_STRONG = re.compile(r"^(A?GPL|GFDL|CC-BY-SA|EUPL|OSL|Sleepycat|QPL|CECILL(?!-[BC]))", re.I)
_WEAK = re.compile(r"^(LGPL|MPL|EPL|CDDL|CPL|IPL|Ms-RL|CECILL-C)", re.I)
_OWN = re.compile(r"^(BUSL|LicenseRef-Tulpar)", re.I)
_UNKNOWN = re.compile(r"^(NOASSERTION|unknown|other|custom|see|non-free|proprietary|LicenseRef-firmware)", re.I)
# guesses in a copyright file that is not DEP-5: (pattern, short name) — the strongest first
_GUESS = [(re.compile(r"GNU AFFERO GENERAL PUBLIC LICENSE|AGPL", re.I), "AGPL-3+"),
          (re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE|GNU LIBRARY GENERAL PUBLIC|LGPL", re.I), "LGPL-2.1+"),
          (re.compile(r"GNU GENERAL PUBLIC LICENSE|/usr/share/common-licenses/GPL|\bGPL\b", re.I), "GPL-2+"),
          (re.compile(r"Mozilla Public License", re.I), "MPL-2.0"),
          (re.compile(r"Apache License", re.I), "Apache-2.0"),
          (re.compile(r"Apache[- ](License|2\.0)", re.I), "Apache-2.0"),
          (re.compile(r"Permission is hereby granted, free of charge", re.I), "Expat"),
          (re.compile(r"Permission to use, copy, modify,? (and/or )?distribute,? and sell", re.I), "X11"),
          (re.compile(r"Permission to use, copy, modify,? and(/or)? distribute this software for any purpose", re.I),
           "ISC"),
          (re.compile(r"Redistribution and use in source and binary forms", re.I), "BSD-3-clause"),
          (re.compile(r"public domain", re.I), "public-domain"),
          (re.compile(r"(firmware|microcode).{0,200}(may not|redistribut)", re.I | re.S), "LicenseRef-firmware")]


def family(licence: str) -> str:
    name = licence.strip()
    if _OWN.match(name):
        return "own"
    if _STRONG.match(name):
        return "copyleft"
    if _WEAK.match(name):
        return "weak-copyleft"
    if not name or _UNKNOWN.match(name):
        return "unknown"
    return "permissive"


def strongest(licences: Iterable[str]) -> str:
    """The family of a package: the strongest of its licences (own wins: it is ours to say)."""
    fams = {family(x) for x in licences}
    for f in ("own", "copyleft", "weak-copyleft", "permissive"):
        if f in fams:
            return f
    return "unknown"


def _short(field: str) -> list[str]:
    """«GPL-2+ or Artistic», «LGPL-2.1+ and BSD-3-clause» → the names."""
    first = field.strip().splitlines()[0] if field.strip() else ""
    parts = re.split(r"\s+(?:or|and|,)\s+|\s*[,|&]\s*", first)
    return [p.strip().rstrip(",") for p in parts if p.strip() and p.strip().lower() not in ("with", "exception")]


def parse_copyright(text: str) -> tuple[list[str], bool]:
    """→ (the licences, read from DEP-5 — not guessed)."""
    if not text:
        return [], False
    if re.match(r"\s*Format:\s*\S*copyright-format|\s*Format-Specification:", text, re.I):
        names: list[str] = []
        for m in re.finditer(r"(?m)^License:[ \t]*(.*)$", text):
            for n in _short(m.group(1)):
                n = re.sub(r"\s+with\s+.*$", "", n, flags=re.I)
                if n and n not in names and len(n) <= 60:
                    names.append(n)
        return names, True
    for rx, name in _GUESS:
        if rx.search(text):
            return [name], False
    return [], False


def _spdx(name: str) -> str:
    return SPDX_OF.get(name, name)


def _ar_index(fh: Any, end: int) -> dict[str, tuple[int, int]]:
    """The members of an ar archive (a package deb): name → (offset, size), from the headers only. A header that is
    not one — a size that is not a number, a member beyond the end — is an error (1.17.0 review: a size of «-60»
    looped for ever)."""
    fh.seek(0)
    if fh.read(8) != b"!<arch>\n":
        raise ValueError("не пакет deb")
    out, pos = {}, 8
    while pos + 60 <= end:
        fh.seek(pos)
        h = fh.read(60)
        size_s = h[48:58].decode("ascii", "replace").strip()
        if h[58:60] != b"`\n" or not size_s.isdigit():
            raise ValueError("повреждённый пакет deb: заголовок члена архива")
        size = int(size_s)
        if pos + 60 + size > end:
            raise ValueError("повреждённый пакет deb: член архива за концом файла")
        out[h[:16].decode("ascii", "replace").strip().rstrip("/")] = (pos + 60, size)
        pos += 60 + size + (size % 2)
    return out


def _ar_members(data: bytes) -> dict[str, bytes]:
    return {n: data[o:o + z] for n, (o, z) in _ar_index(io.BytesIO(data), len(data)).items()}


class _Part(io.RawIOBase):
    """``size`` bytes of ``fh`` from where it stands: a member of the archive read in place, never copied whole."""

    def __init__(self, fh: Any, size: int):
        self.fh, self.left = fh, size

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        if self.left <= 0:
            return 0
        n = self.fh.readinto(memoryview(b)[:min(len(b), self.left)]) or 0
        self.left -= n
        return n


MEMBER_MAX = 2 * 1024 * 1024


def _find(stream: io.BufferedReader, name_re: re.Pattern) -> tuple[str, bytes] | None:
    """The first file of a tar stream (gz, xz, bz2, zstd or plain) whose name matches, read up to 2 MiB; the stream
    is read as far as the file only (zstd is decompressed by «zstd -dc» as it goes, never whole in memory)."""
    def scan(t: tarfile.TarFile) -> tuple[str, bytes] | None:
        for m in t:
            n = m.name.lstrip("./")
            if name_re.fullmatch(n) and m.isfile():
                f = t.extractfile(m)
                return n, f.read(MEMBER_MAX) if f else b""
        return None

    if stream.peek(4)[:4] != b"\x28\xb5\x2f\xfd":
        with tarfile.open(fileobj=stream, mode="r|*") as t:
            return scan(t)
    import shutil
    import threading
    proc = subprocess.Popen(["zstd", "-dc"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,  # noqa: S603, S607
                            stderr=subprocess.DEVNULL)

    def feed() -> None:
        try:
            shutil.copyfileobj(stream, proc.stdin, 1024 * 1024)
        except OSError:
            pass                                          # zstd stopped: the file was found before the end
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    th = threading.Thread(target=feed, daemon=True)
    th.start()
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as t:
            return scan(t)
    finally:
        proc.kill()
        proc.wait()
        th.join(timeout=10)


def _tar_member(blob: bytes, name_re: re.Pattern) -> tuple[str, bytes] | None:
    return _find(io.BufferedReader(io.BytesIO(blob)), name_re)


def _control_fields(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    key = None
    for ln in text.splitlines():
        if ln[:1] in (" ", "\t") and key:
            out[key] += "\n" + ln.strip()
        elif ":" in ln:
            key, _, v = ln.partition(":")
            key = key.strip()
            out[key] = v.strip()
    return out


def from_deb(path: str | os.PathLike) -> dict:
    """One package file → its component (name, version, source, maintainer, licences). The archive is read in place:
    the control member, and of the data member only as far as the copyright file — never for Tulpar's own and
    wrapped packages (1.17.0 review: every package was read whole, its data copied, zstd decompressed whole)."""
    with open(path, "rb") as fh:
        ar = _ar_index(fh, os.fstat(fh.fileno()).st_size)

        def member(prefix: str) -> io.BufferedReader | None:
            at = next((v for k, v in ar.items() if k.startswith(prefix)), None)
            if at is None:
                return None
            fh.seek(at[0])
            return io.BufferedReader(_Part(fh, at[1]), 1024 * 1024)

        ctl_stream = member("control.tar")
        if ctl_stream is None:
            raise ValueError("в пакете нет control.tar")
        _n, ctl = _find(ctl_stream, re.compile(r"control")) or ("", b"")
        f = _control_fields(ctl.decode("utf-8", "replace"))
        name = f.get("Package", Path(path).name.split("_")[0])
        text = ""
        if name not in OWN and name not in WRAPPED:
            data = member("data.tar")
            got = _find(data, re.compile(rf"usr/share/doc/{re.escape(name)}/copyright")) if data else None
            text = got[1].decode("utf-8", "replace") if got else ""
    return _component(name, f.get("Version", ""), f.get("Architecture", ""), f.get("Source", "").split(" ")[0] or name,
                      f.get("Maintainer", ""), f.get("Homepage", ""), text)


def _component(name: str, version: str, arch: str, source: str, maintainer: str, homepage: str,
               copyright_text: str) -> dict:
    if name in OWN:
        lic, machine = list(OWN[name]["licences"]), True
    else:
        lic, machine = parse_copyright(copyright_text)
    includes = OWN.get(name, {}).get("includes") or WRAPPED.get(name) or []
    origin = ("tulpar" if name in OWN or name in WRAPPED or name.startswith("tulpar-") else
              "proxmox" if "proxmox" in maintainer.lower() else "debian")
    return {"name": name, "version": version, "arch": arch, "source": source, "maintainer": maintainer,
            "homepage": homepage, "licences": [_spdx(x) for x in lic], "machine_readable": machine,
            "includes": [{"name": n, "licence": li} for n, li in includes],
            "family": strongest([_spdx(x) for x in lic] + [li for _n, li in includes]) if (lic or includes)
            else "unknown", "origin": origin,
            "note": "" if lic else ("в пакете нет файла copyright — он у пакета-источника " + source
                                    if not copyright_text else "лицензия не распознана")}


def from_debs(paths: Iterable[str | os.PathLike], workers: int = 0) -> list[dict]:
    """The components of package files (read in parallel), sorted by name; a file that cannot be read is listed with
    its error (the bill is never silently short)."""
    paths = sorted({Path(p) for p in paths})

    def one(p: Path) -> dict:
        try:
            return from_deb(p)
        except Exception as exc:  # noqa: BLE001 - said in the bill
            return {"name": p.name.split("_")[0], "version": "", "arch": "", "source": "", "maintainer": "",
                    "homepage": "", "licences": [], "machine_readable": False, "includes": [], "family": "unknown",
                    "origin": "", "note": f"файл не прочитан: {type(exc).__name__}: {exc}"[:200]}
    with ThreadPoolExecutor(max_workers=workers or min(8, os.cpu_count() or 2)) as pool:
        out = list(pool.map(one, paths))
    return sorted(by_source(out), key=lambda c: (c["name"], c["version"]))


def by_source(components: list[dict]) -> list[dict]:
    """A package whose copyright file is its source package's (/usr/share/doc/<name> a link — libraries, -common
    parts) takes the licences of a package of the same source that has the file."""
    known: dict[str, dict] = {}
    for c in components:
        if c["licences"] and c.get("source"):
            known.setdefault(c["source"], c)
    for c in components:
        if not c["licences"] and c.get("source") in known and "copyright" in (c.get("note") or ""):
            src = known[c["source"]]
            c.update(licences=list(src["licences"]), machine_readable=src.get("machine_readable", True),
                     family=src["family"], note=f"лицензии пакета-источника {c['source']} (по {src['name']})")
    return components


def installed(root: str | os.PathLike = "/", query: Any = None) -> list[dict]:
    """The packages installed on this node (dpkg) with their licences — for «О продукте»."""
    root = Path(root)
    if query is None:
        def query() -> str:
            return subprocess.run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\t"
                                   "${Architecture}\t${source:Package}\t${Maintainer}\t${Homepage}\n"],
                                  capture_output=True, text=True, timeout=60, check=False).stdout
    out = []
    for ln in query().splitlines():
        parts = ln.split("\t")
        if len(parts) < 7 or not parts[0].startswith("ii"):
            continue
        _st, name, version, arch, source, maint, home = parts[:7]
        p = root / "usr/share/doc" / name / "copyright"
        try:
            text = p.read_text("utf-8", errors="replace")[:2 * 1024 * 1024] if p.is_file() else ""
        except OSError:
            text = ""
        out.append(_component(name, version, arch, source or name, maint, home, text))
    return sorted(by_source(out), key=lambda c: c["name"])


def summary(components: list[dict]) -> dict:
    """Counts by family and by licence; the packages of each family."""
    fam: dict[str, list[str]] = {f: [] for f in FAMILIES}
    by_licence: dict[str, int] = {}
    for c in components:
        fam[c["family"]].append(c["name"])
        for li in c["licences"] or ["NOASSERTION"]:
            by_licence[li] = by_licence.get(li, 0) + 1
    return {"total": len(components), "families": {k: len(v) for k, v in fam.items()},
            "packages": fam, "licences": dict(sorted(by_licence.items(), key=lambda kv: (-kv[1], kv[0])))}


DISTRO = ("debian", "13")      # the base of EVI 9.2: the packages' distribution for the scanners (SCAN-04)


def _purl(c: dict) -> str:
    """The package URL (purl, type deb): its distribution (``distro=debian-13``) and its source package
    (``upstream``) as qualifiers, the version percent-encoded — the audit of 1.18.0, SCAN-04: without them trivy and
    grype matched nothing and the SBOM of the ISO read «0 vulnerabilities»."""
    from urllib.parse import quote
    ns = "proxmox" if c.get("origin") == "proxmox" else "tulpar" if c.get("origin") == "tulpar" else "debian"
    q = {}
    if c.get("arch"):
        q["arch"] = c["arch"]
    if ns != "tulpar":
        q["distro"] = f"{DISTRO[0]}-{DISTRO[1]}"
    if c.get("source") and c["source"] != c["name"]:
        q["upstream"] = c["source"]
    tail = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in sorted(q.items()))
    return f"pkg:deb/{ns}/{c['name']}@{quote(str(c['version']), safe='.-_~')}" + (f"?{tail}" if tail else "")


def cyclonedx(components: list[dict], product: str, version: str, *, built: str | None = None) -> dict:
    """CycloneDX 1.5 JSON of the components (each package with its licences; what a package of Tulpar carries of
    others — noVNC, the vendor's files of the data services — as its sub-components)."""
    ids = set(SPDX_OF.values())

    def lic(names: list[str]) -> list[dict]:
        out: list[dict] = []
        for n in names:
            if " AND " in n or " OR " in n:
                out.append({"expression": n})
            elif n in ids:
                out.append({"license": {"id": n}})
            else:
                out.append({"license": {"name": n}})
        return out
    # the distribution the packages come from, as a component: what the scanners take the OS of the SBOM from
    comps: list[dict[str, Any]] = [{"type": "operating-system", "bom-ref": f"os:{DISTRO[0]}-{DISTRO[1]}",
                                    "name": DISTRO[0], "version": DISTRO[1]}]
    for c in components:
        item: dict[str, Any] = {"type": "library" if c["name"].startswith("lib") else "application",
                                "bom-ref": _purl(c), "name": c["name"], "version": c["version"], "purl": _purl(c)}
        if c.get("maintainer"):
            item["supplier"] = {"name": c["maintainer"]}
        if c["licences"]:
            item["licenses"] = lic(c["licences"])
        props = [{"name": "tulpar:family", "value": c["family"]}, {"name": "tulpar:origin", "value": c["origin"]}]
        if c.get("source") and c["source"] != c["name"]:
            props.append({"name": "deb:source", "value": c["source"]})
        if c.get("note"):
            props.append({"name": "tulpar:note", "value": c["note"]})
        if not c.get("machine_readable", True):
            props.append({"name": "tulpar:licence-guessed", "value": "true"})
        item["properties"] = props
        if c.get("includes"):
            item["components"] = [{"type": "library", "name": i["name"], "licenses": lic([i["licence"]])}
                                  for i in c["includes"]]
        comps.append(item)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": built or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                         "component": {"type": "operating-system", "name": product, "version": version},
                         "tools": {"components": [{"type": "application", "name": "tulpar-sbom",
                                                   "version": version}]}},
            "components": comps}


def table(components: list[dict], title: str) -> str:
    """The bill as Markdown: the counts by family, then every package by family."""
    s = summary(components)
    lines = [f"# {title}", "", f"Пакетов: {s['total']}.", "", "| Семейство лицензий | Пакетов |", "|---|---|"]
    lines += [f"| {FAMILY_TITLES[f]} | {s['families'][f]} |" for f in FAMILIES]
    for f in FAMILIES:
        rows = [c for c in components if c["family"] == f]
        if not rows:
            continue
        lines += ["", f"## {FAMILY_TITLES[f]}", "", "| Пакет | Версия | Источник | Лицензии | Примечание |",
                  "|---|---|---|---|---|"]
        for c in rows:
            lic = ", ".join(c["licences"]) or "—"
            if c.get("includes"):
                lic += "; внутри: " + ", ".join(f"{i['name']} ({i['licence']})" for i in c["includes"])
            note = c.get("note") or ("" if c.get("machine_readable", True) else "по тексту, не DEP-5")
            lines.append(f"| {c['name']} | {c['version']} | {c['origin']} | {lic} | {note} |")
    return "\n".join(lines) + "\n"


def write(components: list[dict], out_base: str | os.PathLike, product: str, version: str) -> tuple[Path, Path]:
    """``<out_base>.sbom.json`` (CycloneDX) and ``<out_base>.sbom.md`` (the table)."""
    base = Path(out_base)
    j = base.with_name(base.name + ".sbom.json")
    m = base.with_name(base.name + ".sbom.md")
    j.write_text(json.dumps(cyclonedx(components, product, version), ensure_ascii=False, indent=1), "utf-8")
    m.write_text(table(components, f"Состав {product} {version}"), "utf-8")
    return j, m
