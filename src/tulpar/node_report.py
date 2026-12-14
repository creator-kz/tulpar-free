# SPDX-License-Identifier: BUSL-1.1
"""Node reporter: ``hardware.json``, ``san.json``, ``tuning.json`` (docs/STAGE2.md §3), ``fabric.json``
(docs/STAGE3.md §4) and ``hoststore.json`` (HostStore SDS on this node) of this node.

``tulpar node-report`` (oneshot; ``tulpar-node-report.timer`` every 2 minutes) collects the documents and
writes them atomically to ``/etc/pve/nodes/<node>/tulpar/`` — replicated by pmxcfs to every node of the cluster,
so the controller (Ozek) reads the whole local cluster without SSH. When ``/etc/pve`` is not mounted
(pve-cluster down, node outside a cluster during installation) they go to ``/var/lib/tulpar/node-report/``.

* every file ≤ 256 KiB: larger documents are shortened (the largest lists are cut, ``"truncated": true`` and an
  error are added) — pmxcfs is a replicated configuration store, not a data store;
* the timer runs ``tulpar node-report --if-changed``: unchanged content (apart from ``collected``) is not rewritten
  for 10 minutes, so an idle cluster does not churn corosync; ``collected`` is therefore at most ~13 minutes old on a
  healthy node (Ozek: stale after 15). A plain ``tulpar node-report`` (console after a rescan) always writes;
* ``hardware`` comes from ``tulpar.hardware.inventory()``, ``tuning`` from ``tulpar.tuning.status()`` (settings
  applied on this node), ``san`` from ``tulpar.san.discover()``, ``fabric`` from ``tulpar.fabric.status()`` (the SDN
  fabric: tunnels, BGP EVPN, VNIs — ``managed: false`` without the Tulpar fabric; never any private key); a module
  that is missing or fails gives a document with the common envelope and the error instead (``version``, ``node``,
  ``collected``, ``errors``).

``tulpar node-report --dump`` prints the reports of all nodes of the local cluster as one JSON document — Ozek
fetches remote clusters with ``ssh root@<head> tulpar node-report --dump``::

    {"version": 1, "generated": <ts>, "node": "<this node>", "cluster": "<corosync cluster_name>|null",
     "source": "pve|local", "nodes": {"evi01": {"hardware": {...}, "san": {...}, "tuning": {...},
     "fabric": {...}}, ...}, "errors": []}
"""
from __future__ import annotations

import copy
import hashlib
import importlib
import json
import os
import re
import socket
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import ext

VERSION = 1
KINDS = ("hardware", "san", "tuning", "fabric", "hoststore", "integrity")
MAX_BYTES = 256 * 1024
REFRESH_S = 600
INTEGRITY_REFRESH_S = 6 * 3600   # the package integrity is hashed at most every 6 h (защита кода 1.23.0)
PVE_ROOT = Path(os.environ.get("TULPAR_PVE_ROOT", "/etc/pve"))
FALLBACK_DIR = Path(os.environ.get("TULPAR_NODE_REPORT_DIR", "/var/lib/tulpar/node-report"))

Collector = Callable[[str, int, dict], dict]


def node_name() -> str:
    try:
        name = Path("/etc/hostname").read_text("utf-8").strip()
    except OSError:
        name = ""
    return (name or socket.gethostname()).split(".")[0]


def pve_mounted(pve_root: Path) -> bool:
    """pmxcfs is mounted (``/etc/pve`` is a mount point with ``nodes/``); tests may set TULPAR_PVE_ASSUME_MOUNTED."""
    if not (pve_root / "nodes").is_dir():
        return False
    return os.path.ismount(pve_root) or os.environ.get("TULPAR_PVE_ASSUME_MOUNTED") == "1"


def report_dir(node: str, *, pve_root: Path = PVE_ROOT, fallback: Path = FALLBACK_DIR) -> Path:
    return pve_root / "nodes" / node / "tulpar" if pve_mounted(pve_root) else fallback


def envelope(node: str, now: int, errors: list[str] | None = None) -> dict:
    return {"version": VERSION, "node": node, "collected": now, "errors": list(errors or [])}


def _normalize(doc: Any, node: str, now: int) -> dict:
    if not isinstance(doc, dict):
        return envelope(node, now, [f"неверный документ отчёта: {type(doc).__name__}"])
    doc = dict(doc)
    doc.setdefault("version", VERSION)
    doc["node"] = node
    doc.setdefault("collected", now)
    errs = doc.get("errors")
    doc["errors"] = [str(e) for e in errs] if isinstance(errs, list) else ([str(errs)] if errs else [])
    return doc


def _module(name: str) -> tuple[Any, str | None]:
    try:
        return importlib.import_module(f"tulpar.{name}"), None
    except Exception as exc:  # noqa: BLE001 - another engineer's module: report the problem, keep reporting
        return None, f"модуль tulpar.{name} недоступен: {exc}"


def _installed_build(sysroot: str | os.PathLike = "/") -> str | None:
    """The build id of the installed delivery, read cheaply from a signed file list (no hashing) — so a package
    reinstalled between the 6-hourly checks is noticed at once. None when there is no list (a source installation)."""
    for pkg in ("ozek", "tulpar"):
        p = Path(sysroot) / "usr/share/tulpar/files" / f"{pkg}.json"
        try:
            return json.loads(p.read_text("utf-8")).get("build")
        except (OSError, ValueError):
            continue
    return None


def _fw_files(fw_dir: Path, splash: Path, state: Path) -> str:
    """What the firmware's status is read from — each image and its original, the splash and its original, the
    brand's state — as one digest of (name, size, time, inode): dpkg and the brand replace files by a rename."""
    from . import fwbrand
    paths = [fw_dir / rel for rel in fwbrand.IMAGES] + [fwbrand._aside(fw_dir / rel) for rel in fwbrand.IMAGES]
    seen = []
    for p in [*paths, splash, fwbrand._aside(splash), state]:
        try:
            st = p.stat()
            seen.append([p.name, st.st_size, st.st_mtime_ns, st.st_ino])
        except OSError:
            seen.append([p.name, None])
    return hashlib.sha256(json.dumps(seen).encode()).hexdigest()


def vm_firmware(sysroot: str | os.PathLike = "/", prior: dict | None = None, now: int | None = None) -> dict | None:
    """What the guests boot with (tulpar.fwbrand.status; 1.56.3): «stale» — the base system updated its firmware and
    the brand was not made again, the guests boot the older one — is an alert of the console. None on a node without
    the guests' firmware or when it cannot be read. Read every run, unlike the package hash: the base system's update
    may come any time.

    1.56.5: the status unpacks four images and their originals (about a second of CPU), so the last run's status
    (``prior``) is kept while the files it was read from are the same (``files``). ``stale_since`` — when this node
    first saw the stale firmware: the console waits ten minutes before its alert, as the package's trigger brands an
    update at the end of the same apt run."""
    try:
        from . import fwbrand
    except ImportError:
        return None
    root = Path(sysroot)
    fw_dir = root / str(fwbrand.FW_DIR).lstrip("/")
    if not fw_dir.is_dir():
        return None
    state = fwbrand._state_path() if root == Path("/") else root / "var/lib/tulpar/fwbrand.json"
    splash = root / str(fwbrand.SPLASH).lstrip("/")
    files = _fw_files(fw_dir, splash, state)
    prior = prior if isinstance(prior, dict) else None
    if prior and prior.get("files") == files and isinstance(prior.get("firmware"), dict):
        return prior                                     # the same files: the same status, nothing unpacked
    try:
        got = fwbrand.status(fw_dir=fw_dir, splash=splash, state=state)
    except OSError:
        return None
    got["files"] = files
    if any(v == "stale" for v in got["firmware"].values()):
        got["stale_since"] = (prior or {}).get("stale_since") or now
    return got


def default_collectors(sysroot: str | os.PathLike = "/", run: Any = None,
                       prior: Callable[[str], dict | None] | None = None) -> dict[str, Collector]:
    """kind → collector(node, now, done) where ``done`` holds the documents collected so far (tuning reuses the
    hardware facts instead of probing twice). ``prior(kind)`` gives the last written document of a kind, if any —
    the integrity collector reuses its verdict for up to 6 h instead of hashing every file each run."""
    def hardware(node: str, now: int, _done: dict) -> dict:
        mod, err = _module("hardware")
        if mod is None:
            return envelope(node, now, [err or ""])
        kw = {"run": run} if run else {}
        return mod.inventory(sysroot, node=node, now=now, **kw)

    def san(node: str, now: int, _done: dict) -> dict:
        mod, err = _module("san")
        if mod is None:
            return envelope(node, now, [err or ""])
        return mod.discover(sysroot, run, node=node, now=now)

    def tuning(node: str, now: int, done: dict) -> dict:
        mod, err = _module("tuning")
        if mod is None:
            return envelope(node, now, [err or ""])
        hw = done.get("hardware")
        facts = hw if hw and not hw.get("truncated") and "cpu" in hw else None
        kw = {"run": run} if run else {}
        # cfg None: the settings the role tuning applied on this node (/etc/tulpar/tuning.json), not a possibly
        # stale copy of the seed
        return mod.status(None, sysroot=sysroot, node=node, now=now, facts=facts, **kw)

    def fabric(node: str, now: int, _done: dict) -> dict:
        mod, err = _module("fabric")
        if mod is None:
            return envelope(node, now, [err or ""])
        return mod.status(node=node, now=now, run=run, sysroot=sysroot)

    def hoststore(node: str, now: int, _done: dict) -> dict:
        mod, err = _module("hoststore")
        if mod is None:
            return envelope(node, now, [err or ""])
        return mod.report(node, now, run, sysroot=Path(sysroot))

    def integrity(node: str, now: int, _done: dict) -> dict:
        prev = prior("integrity") if prior else None
        # every run: the base system's update may come any time (the status read again only when its files change)
        fw = vm_firmware(sysroot, (prev or {}).get("vm_firmware"), now)
        if prev and prev.get("checked") is not None and 0 <= now - int(prev["checked"]) < INTEGRITY_REFRESH_S:
            build = _installed_build(sysroot)
            if build is None or build == prev.get("build"):   # nothing reinstalled: reuse the verdict, do not hash
                # keep ``checked`` (verdict age), refresh ``collected``
                return {**prev, "collected": now, "vm_firmware": fw}
        guard = ext.module("tulpar._guard")                   # closed module, reached by name — may be absent (source)
        if guard is None:
            return {**envelope(node, now), "ok": None, "problems": [], "delivery": None, "build": None,
                    "lab": False, "checked": now, "vm_firmware": fw}
        rep = guard.verify_all(str(sysroot))                  # hashes every listed file — the costly path
        return {**envelope(node, now), "ok": rep["ok"], "problems": rep["problems"], "delivery": rep.get("delivery"),
                "build": rep.get("build"), "lab": rep.get("lab"), "release": rep.get("release"), "checked": now,
                "vm_firmware": fw}

    out: dict[str, Collector] = {"hardware": hardware, "integrity": integrity}
    # the reports of the closed modules: only where they are installed (docs/STAGE17.md §4)
    for kind, fn in (("san", san), ("tuning", tuning), ("fabric", fabric), ("hoststore", hoststore)):
        if ext.has(f"tulpar.{kind}"):
            out[kind] = fn
    return out


def collect(node: str, now: int, collectors: dict[str, Collector]) -> dict[str, dict]:
    done: dict[str, dict] = {}
    for kind in KINDS:
        fn = collectors.get(kind)
        if fn is None:
            continue
        try:
            done[kind] = _normalize(fn(node, now, done), node, now)
        except Exception as exc:  # noqa: BLE001 - one failing collector must not stop the other reports
            done[kind] = envelope(node, now, [f"сбор {kind}: {type(exc).__name__}: {exc}"])
    return done


def _encode(doc: dict) -> bytes:
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=False).encode("utf-8")


def _largest_list(obj: Any, depth: int = 0) -> tuple[Any, Any, int] | None:
    """(container, key, encoded size) of the largest non-empty list (up to 4 levels deep)."""
    best: tuple[Any, Any, int] | None = None
    items = obj.items() if isinstance(obj, dict) else enumerate(obj) if isinstance(obj, list) else []
    for k, v in items:
        if isinstance(v, list) and v and k != "errors":
            size = len(_encode({"x": v}))
            if best is None or size > best[2]:
                best = (obj, k, size)
        if depth < 3 and isinstance(v, (dict, list)):
            sub = _largest_list(v, depth + 1)
            if sub and (best is None or sub[2] > best[2]):
                best = sub
    return best


def fit(doc: dict, limit: int = MAX_BYTES) -> tuple[bytes, bool]:
    """Encoded document within ``limit`` bytes; (data, truncated)."""
    data = _encode(doc)
    if len(data) <= limit:
        return data, False
    d = copy.deepcopy(doc)
    d["truncated"] = True
    d["errors"] = list(d.get("errors") or []) + [
        f"отчёт сокращён: {len(data)} байт больше предела {limit} — часть списков отброшена"]
    for _ in range(200):
        target = _largest_list(d)
        if target is None:
            break
        container, key, _size = target
        lst = container[key]
        container[key] = lst[: len(lst) // 2]
        data = _encode(d)
        if len(data) <= limit:
            return data, True
    minimal = {k: d.get(k) for k in ("version", "node", "collected")}
    minimal.update(truncated=True, errors=[f"отчёт {len(data)} байт не помещается в предел {limit} — сохранён "
                                           "только заголовок"])
    return _encode(minimal), True


def _same(old: dict, new: dict) -> bool:
    strip = ("collected", "generated")
    return {k: v for k, v in old.items() if k not in strip} == {k: v for k, v in new.items() if k not in strip}


def write_report(directory: Path, kind: str, doc: dict, *, now: int, limit: int = MAX_BYTES,
                 refresh: int = REFRESH_S, chmod: bool = True) -> str:
    """Atomic write of ``<directory>/<kind>.json`` (temp file + rename in the same directory).
    Returns ``written``, ``unchanged`` or ``truncated``."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{kind}.json"
    data, truncated = fit(doc, limit)
    try:
        old = json.loads(path.read_bytes()[: limit * 2] or b"{}")
    except (OSError, ValueError):
        old = None
    if isinstance(old, dict) and not truncated and _same(old, json.loads(data)) and \
            0 <= now - int(old.get("collected") or 0) < refresh:
        return "unchanged"
    fd, tmp = tempfile.mkstemp(dir=str(directory), prefix=f".{kind}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass  # pmxcfs: fsync is not essential, the rename is atomic
        if chmod:
            try:
                os.chmod(tmp, 0o644)
            except OSError:
                pass  # pmxcfs ignores modes
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return "truncated" if truncated else "written"


def run_report(*, node: str | None = None, now: float | None = None, pve_root: Path = PVE_ROOT,
               fallback: Path = FALLBACK_DIR, collectors: dict[str, Collector] | None = None,
               sysroot: str | os.PathLike = "/", run: Any = None, limit: int = MAX_BYTES, refresh: int = 0) -> dict:
    """Collect and write the reports (``KINDS``). ``refresh`` > 0 (timer): unchanged documents younger than that are
    not rewritten. Returns ``{"node", "dir", "files": {kind: written|unchanged|truncated|error}, "errors"}``."""
    node = node or node_name()
    ts = int(now if now is not None else time.time())
    directory = report_dir(node, pve_root=pve_root, fallback=fallback)

    def _prior(kind: str) -> dict | None:                 # the last written document of a kind (integrity's reuse)
        try:
            doc = json.loads((directory / f"{kind}.json").read_bytes())
            return doc if isinstance(doc, dict) else None
        except (OSError, ValueError):
            return None
    docs = collect(node, ts, collectors or default_collectors(sysroot, run, prior=_prior))
    out: dict[str, Any] = {"node": node, "dir": str(directory), "files": {}, "errors": []}
    on_pve = directory != fallback
    for kind, doc in docs.items():
        try:
            out["files"][kind] = write_report(directory, kind, doc, now=ts, limit=limit, refresh=refresh,
                                              chmod=not on_pve)
        except OSError as exc:
            out["files"][kind] = "error"
            out["errors"].append(f"{directory}/{kind}.json: {exc}")
        out[f"{kind}_errors"] = len(doc.get("errors") or [])
    return out


def _cluster_name(pve_root: Path) -> str | None:
    try:
        m = re.search(r"^\s*cluster_name:\s*(\S+)", (pve_root / "corosync.conf").read_text("utf-8"), re.M)
    except OSError:
        return None
    return m.group(1) if m else None


def _read_doc(path: Path, errors: list[str]) -> dict | None:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        errors.append(f"{path}: {exc}")
        return None
    if len(raw) > MAX_BYTES * 2:
        errors.append(f"{path}: {len(raw)} байт — больше предела, пропущен")
        return None
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        errors.append(f"{path}: неверный JSON ({exc})")
        return None
    return doc if isinstance(doc, dict) else None


def dump(*, pve_root: Path = PVE_ROOT, fallback: Path = FALLBACK_DIR, node: str | None = None,
         now: float | None = None) -> dict:
    """Reports of every node of the local cluster (``/etc/pve/nodes/*/tulpar``), or of this node only from the
    local fallback directory when /etc/pve is not mounted."""
    me = node or node_name()
    out: dict[str, Any] = {"version": VERSION, "generated": int(now if now is not None else time.time()), "node": me,
                           "cluster": None, "source": "local", "nodes": {}, "errors": []}
    if pve_mounted(pve_root):
        out["source"] = "pve"
        out["cluster"] = _cluster_name(pve_root)
        for n in sorted(os.listdir(pve_root / "nodes")):
            if not (pve_root / "nodes" / n).is_dir():
                continue
            entry: dict[str, dict] = {}
            for kind in KINDS:
                doc = _read_doc(pve_root / "nodes" / n / "tulpar" / f"{kind}.json", out["errors"])
                if doc is not None:
                    entry[kind] = doc
            out["nodes"][n] = entry
    else:
        entry = {}
        for kind in KINDS:
            doc = _read_doc(fallback / f"{kind}.json", out["errors"])
            if doc is not None:
                entry[kind] = doc
        out["nodes"][me] = entry
    return out
