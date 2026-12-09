# SPDX-License-Identifier: BUSL-1.1
"""Catalogue of checks (from the ПМИ fragments shipped with Tulpar, falling back to the check playbooks).

The Russian fragments are the source (the ids, the components, which checks are manual); the English and Kazakh ones
(``docs/{en,kk}/pmi``, docs/STAGE18.md §8 phase 6) give the title, the method, the expected result and the type in the
reader's language — a check they lack stays as the Russian says it."""

from __future__ import annotations

import functools
import os
import re
from pathlib import Path

import tulpar
from tulpar import runner

from .. import i18n

PREFIX_COMPONENT = {
    "CLU": "cluster",
    "CEPH": "ceph",
    "SDN": "sdn",
    "FAB": "sdn",
    "PDNS": "powerdns",
    "SAD": "samba_ad",
    "LB": "lb",
    "PBS": "pbs",
    "K8S": "devops",
    "MIG": "migrator",
    "SAN": "san",
    "TUN": "tuning",
    "HSTR": "hoststore",
    "BKP": "backup",
    # the components of later stages (1.6–1.15): their checks were listed nowhere — not on their own pages until a run
    # brought them, and in Russian in every language on «Справка» (the sweep of 1.18.0)
    "MET": "metrics",
    "PRV": "provision",
    "DS": "dataservices",
    "HA": "cluster",                 # the availability groups: the cluster's more checks (check/availability.yml)
    "IPAM": "sdn",                   # the fabric's IPAM (check/sdn.yml)
    "HW": None,
    "GEN": None,
}
ROW = re.compile(r"^\|\s*([A-Z][A-Z0-9]*-[0-9A-Z]+)\s*\|(.+)\|\s*$")
CHECK = re.compile(r"name:\s*[\"']?CHECK\s+([A-Z][A-Z0-9]*-[0-9A-Z]+)\s*\|\s*(.+?)\s*[\"']?\s*(?:#.*)?$")


def _pmi_dirs(lang: str = i18n.SOURCE) -> list[Path]:
    out = []
    if os.environ.get("TULPAR_DOCS"):
        out.append(Path(os.environ["TULPAR_DOCS"]) / lang / "pmi")
    out.append(Path(tulpar.__file__).resolve().parents[2] / "docs" / lang / "pmi")
    out.append(Path(f"/usr/share/doc/tulpar/{lang}/pmi"))
    return [d for d in out if d.is_dir()]


def _cells(line: str) -> tuple[str, list[str]] | None:
    m = ROW.fullmatch(line)
    if not m:
        return None
    return m.group(1), [c.strip() for c in m.group(2).split("|")]


def _said(cells: list[str]) -> dict[str, str]:
    """The title, the method, the expected result and the type of a row (a row of three cells has no method)."""
    return {"title": cells[0] if cells else "",
            "method": (cells[1] if len(cells) > 2 else "").replace("`", ""),
            "expected": (cells[2] if len(cells) > 3 else (cells[1] if len(cells) > 1 else "")).replace("`", ""),
            "type": cells[-1] if len(cells) >= 4 else ""}


@functools.lru_cache(maxsize=4)
def _translated(lang: str) -> dict[str, dict[str, str]]:
    """{id: the row's words} from the fragments of ``lang`` (none for Russian, the source)."""
    out: dict[str, dict[str, str]] = {}
    if lang == i18n.SOURCE:
        return out
    for d in _pmi_dirs(lang)[:1]:
        for f in sorted(d.glob("*.md")):
            for line in f.read_text("utf-8").splitlines():
                row = _cells(line)
                if row and row[0].split("-")[0] in PREFIX_COMPONENT:
                    out.setdefault(row[0], _said(row[1]))
    return out


def checks(lang: str | None = None) -> dict[str, dict]:
    """{id: {"id", "title", "method", "expected", "type", "component", "manual"}} in ``lang`` (the reader's when
    not given)."""
    base = _source_checks()
    words = _translated(i18n.norm(lang) if lang else i18n.current())
    if not words:
        return base
    return {cid: ({**c, **words[cid]} if cid in words else c) for cid, c in base.items()}


@functools.lru_cache(maxsize=1)
def _source_checks() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for d in _pmi_dirs()[:1]:
        for f in sorted(d.glob("*.md")):
            for line in f.read_text("utf-8").splitlines():
                row = _cells(line)
                if not row:
                    continue
                cid, cells = row
                prefix = cid.split("-")[0]
                if prefix not in PREFIX_COMPONENT:
                    continue
                out.setdefault(cid, {"id": cid, **_said(cells), "component": PREFIX_COMPONENT[prefix],
                                     "manual": "ручная" in line})
    # playbooks are the source of truth for automated checks
    adir = runner.ansible_dir()
    files = sorted((adir / "playbooks" / "check").glob("*.yml")) + sorted((adir / "roles").glob("*/tasks/check*.yml"))
    for f in files:
        for line in f.read_text("utf-8").splitlines():
            m = CHECK.search(line)
            if m and m.group(1) not in out:
                prefix = m.group(1).split("-")[0]
                out[m.group(1)] = {
                    "id": m.group(1),
                    "title": m.group(2).strip().strip('"'),
                    "method": "",
                    "expected": "",
                    "type": "А",
                    "component": PREFIX_COMPONENT.get(prefix),
                    "manual": False,
                }
    return dict(sorted(out.items(), key=lambda kv: (kv[1]["component"] or "~", _num(kv[0]))))


def _num(cid: str) -> tuple:
    head, _, tail = cid.partition("-")
    return (head, int(tail) if tail.isdigit() else 999, tail)


def for_component(name: str) -> list[dict]:
    return [c for c in checks().values() if c["component"] == name]
