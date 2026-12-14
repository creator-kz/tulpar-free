# SPDX-License-Identifier: BUSL-1.1
"""The diagnostics bundle (docs/STAGE18.md §6.2): one archive the vendor's engineers read to find the product's faults
and make it steadier — the logs (the controller's services, the jobs, every node's services and kernel), the telemetry
(the monitor's samples of the period, its snapshot, the alerts, the AI's incidents), the product's work (versions,
the diagnostics' checks, the nodes' reports) and the configuration as in a backup without a password; and what a
program reads: ``INDEX.json``, ``errors.json`` (failures grouped by their trace), ``jobs.json``, ``health.json``.

No secret and no person's contact ever enters (:mod:`.redact`); «Обезличить» replaces the site's names and addresses
by stable pseudonyms, the table kept on the controller only. A node that does not answer is named in the index, the
bundle is made of the rest."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import tarfile
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .. import __version__, topology
from . import confbackup as cb
from . import redact

PARTS = ("logs", "telemetry", "product", "config")
KEEP = 3
MAX_LOG = 32 * 1024 * 1024            # a log's last 32 MiB
MAX_JOB_LOG = 2 * 1024 * 1024
NAME_RE = re.compile(r"tulpar-support-[a-z0-9-]{1,64}-\d{8}-\d{6}\.tar\.gz(\.sha256)?")
CONTROLLER_UNITS = ("ozek", "ozek-service", "ozek-monitor", "ozek-ai", "ozek-update-resume", "ozek-power-resume",
                    "ozek-api",
                    "tulpar-metrics-agent",
                    "tulpar-vmauth", "tulpar-node-report", "tulpar-dcui", "tulpar-autodeploy", "pvedaemon",
                    "pve-cluster", "corosync", "chrony")
NODE_UNITS = ("pve-cluster", "pvedaemon", "pvestatd", "pve-ha-lrm", "pve-ha-crm", "corosync",
              "ceph-mon@*", "ceph-mgr@*", "ceph-osd@*", "ceph-mds@*", "hstr-node", "tulpar-metrics-agent",
              "tulpar-node-report", "tulpar-dcui", "frr", "chrony", "multipathd", "iscsid", "wg-quick@*")
PACKAGES = ("tulpar*", "ozek*", "hstr*", "hoststore*", "proxmox-ve", "pve-manager", "pve-qemu-kvm", "qemu-server",
            "pve-cluster", "corosync", "ceph-common", "ceph-osd", "frr", "zfsutils-linux", "lxc-pve")
_TS_PREFIX = re.compile(r"^(\S+) \S+ [^:\[]+(?:\[\d+\])?: ")


class BundleError(ValueError):
    pass


def store_dir(state: Path) -> Path:
    return state / "support-bundles"


def listing(state: Path) -> list[dict]:
    d = store_dir(state)
    out = []
    for p in sorted(d.glob("tulpar-support-*.tar.gz"), key=lambda x: x.stat().st_mtime, reverse=True) \
            if d.is_dir() else []:
        if NAME_RE.fullmatch(p.name):
            st = p.stat()
            sha = d / f"{p.name}.sha256"
            out.append({"name": p.name, "size": st.st_size, "time": st.st_mtime,
                        "sha256": sha.read_text().split()[0] if sha.is_file() else "",
                        "anonymized": (d / f"{p.name}.map.json").is_file()})
    return out


def path_of(name: str, state: Path) -> Path | None:
    if not NAME_RE.fullmatch(name or ""):
        return None
    p = store_dir(state) / name
    return p if p.is_file() else None


def prune(state: Path, keep: int = KEEP) -> None:
    d = store_dir(state)
    for e in listing(state)[keep:]:
        for suffix in ("", ".sha256", ".map.json"):
            (d / f"{e['name']}{suffix}").unlink(missing_ok=True)


# --- what a program reads ----------------------------------------------------------------------------------------

def tracebacks(lines: Iterable[str]) -> list[dict]:
    """The Python tracebacks of a journal: ``{"ts", "type", "where", "text"}`` — the exception, its last frame."""
    out: list[dict] = []
    cur: list[str] | None = None
    ts = ""
    for raw in lines:
        m = _TS_PREFIX.match(raw)
        stamp, line = (m.group(1), raw[m.end():]) if m else ("", raw)
        if line.startswith("Traceback (most recent call last):"):
            cur, ts = [line], stamp
            continue
        if cur is None:
            continue
        if line.startswith((" ", "\t")) or line.startswith(("During handling", "The above exception")) or not line:
            cur.append(line)
            continue
        cur.append(line)                       # the exception's own line ends the trace
        frames = [x.strip() for x in cur if x.strip().startswith('File "')]
        where = re.sub(r'File "(?:.*/)?([^"/]+)", line (\d+), in (\S+)', r"\1:\2 \3", frames[-1]) if frames else ""
        out.append({"ts": ts, "type": line.split(":", 1)[0].strip()[:120], "where": where[:200],
                    "text": "\n".join(cur)[-8000:]})
        cur = None
    return out


def group_errors(found: list[dict]) -> list[dict]:
    """The failures by their signature (type and last frame): how many, the first and the last time, one example."""
    groups: dict[str, dict] = {}
    for f in found:
        sig = f"{f['type']} @ {f['where']}" if f.get("where") else f["type"]
        g = groups.setdefault(sig, {"signature": sig, "type": f["type"], "where": f.get("where", ""), "count": 0,
                                    "first": f.get("ts") or "", "last": f.get("ts") or "", "sources": [],
                                    "example": f["text"]})
        g["count"] += 1
        if f.get("ts"):
            g["first"] = min(g["first"] or f["ts"], f["ts"])
            g["last"] = max(g["last"], f["ts"])
        if f.get("source") and f["source"] not in g["sources"]:
            g["sources"].append(f["source"])
    return sorted(groups.values(), key=lambda g: (-g["count"], g["signature"]))


# --- the bundle --------------------------------------------------------------------------------------------------

class Writer:
    """The archive written as it is collected (logs may be large): every text through the redactor, every name of
    a node through the pseudonyms; the index of what is in it."""

    def __init__(self, path: Path, red: redact.Redactor, now: float):
        self.path, self.red, self.now = path, red, now
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        self.fh = os.fdopen(fd, "wb")
        self.tf = tarfile.open(fileobj=self.fh, mode="w:gz", compresslevel=6)
        self.files: dict[str, dict] = {}

    def name(self, name: str) -> str:
        return self.red.pseudonyms.apply(name) if self.red.pseudonyms is not None else name

    def add(self, name: str, data: bytes) -> None:
        name = self.name(name)
        ti = tarfile.TarInfo(name)
        ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = len(data), 0o600, int(self.now), 0, 0, \
            "root", "root"
        self.tf.addfile(ti, io.BytesIO(data))
        self.files[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def text(self, name: str, text: str, *, config: bool = False) -> None:
        self.add(name, self.red.text(text, config=config).encode("utf-8"))

    def doc(self, name: str, doc: Any) -> None:
        self.add(name, (json.dumps(self.red.doc(doc), ensure_ascii=False, indent=1, default=str) + "\n").encode())

    def close(self) -> None:
        self.tf.close()
        self.fh.flush()
        os.fsync(self.fh.fileno())
        self.fh.close()


def _tail(data: str, limit: int) -> str:
    return data if len(data) <= limit else "…(начало отброшено)\n" + data[-limit:]  # i18n: data


def pseudonyms_of(cfg: dict | None, snap: dict | None) -> redact.Pseudonyms:
    names = {"node": [n["name"] for n in topology.nodes(cfg)], "cluster": topology.cluster_names(cfg),
             "site": [s.get("name") for s in topology.sites(cfg) if s.get("name")]
             + [s.get("title") for s in topology.sites(cfg) if s.get("title")],
             "vm": [g.get("name") for g in (snap or {}).get("guests") or [] if g.get("name")]}
    site = (cfg or {}).get("site") or {}
    if site.get("name"):
        names["site"].append(site["name"])
    return redact.Pseudonyms(names, domain=site.get("domain"))


def _integrity(snap: dict | None, name: Callable[[str], str] = lambda s: s) -> dict:
    """The package-integrity verdict for the bundle (защита кода 1.23.0): this console's own, and each node's from
    the latest snapshot. File paths only — no secrets; node keys go through ``name`` (the bundle's pseudonyms)."""
    out: dict[str, Any] = {}
    try:
        from ..web import integrity as ig
        out["console"] = ig.verdict()
    except Exception as exc:  # noqa: BLE001 - the bundle is made of what can be read
        out["console"] = {"error": str(exc)}
    nodes: dict[str, Any] = {}
    nr = (snap or {}).get("node_reports") or {}
    for c in (nr.get("clusters") or {}).values():
        for node, n in (c.get("nodes") or {}).items():
            d = (n or {}).get("integrity")
            if isinstance(d, dict):
                nodes[name(node)] = d
    out["nodes"] = nodes
    return out


def create(ctx: Any = None, *, cfg: dict | None, hours: int = 24, nodes: list[str] | None = None,
           parts: Iterable[str] = PARTS, anonymize: bool = False, etc: Path = cb.ETC, state: Path = cb.STATE,
           ssh: cb.Ssh | None = None, run: Callable | None = None, store: Any = None, jobs: Any = None,
           health: dict | None = None, now: float | None = None, user: str | None = None) -> dict:
    """The job of the button «Собрать пакет диагностики»."""
    from . import system
    log = ctx.log if ctx is not None else (lambda _m: None)
    progress = ctx.progress if ctx is not None else (lambda *_a, **_k: None)
    cancelled = ctx.cancelled if ctx is not None else (lambda: False)
    run = run or system.runner()
    ssh = ssh or cb.ssh_runner()
    now = time.time() if now is None else now
    since = int(now - max(1, min(int(hours), 24 * 31)) * 3600)
    parts = [p for p in PARTS if p in set(parts)] or list(PARTS)
    snap = None
    if store is not None:
        try:
            snap = store.latest(now)
        except Exception:  # noqa: BLE001 - the bundle is made of what can be read
            snap = None
    try:
        secrets_doc = json.loads((etc / "secrets.json").read_text("utf-8"))
    except (OSError, ValueError):
        secrets_doc = {}
    ps = pseudonyms_of(cfg, snap) if anonymize else None
    red = redact.Redactor(redact.secret_values(secrets_doc) + redact.site_secret_values(etc), ps)
    all_nodes = [n for n in topology.nodes(cfg) if n.get("ip")]
    chosen = [n for n in all_nodes if nodes is None or n["name"] in nodes]
    site = "site" if anonymize else cb.site_name(cfg)
    d = store_dir(state)
    cb.mkdirs(d, 0o700)
    os.chmod(d, 0o700)
    name = f"tulpar-support-{site}-{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}.tar.gz"
    tmp = d / f".{name}.part"
    w = Writer(tmp, red, now)
    missing: list[dict] = []
    errors_found: list[dict] = []
    node_state: dict[str, dict] = {}
    try:
        if "logs" in parts:
            progress(5, "журналы контроллера")
            for unit in CONTROLLER_UNITS:
                rc, out, err = run(["journalctl", "-u", f"{unit}.service", "--since", f"@{since}", "--no-pager",
                                    "-o", "short-iso"], 120)
                if rc != 0:
                    missing.append({"what": f"controller/logs/{unit}.log", "why": (err or f"код {rc}").strip()[-200:]})
                    continue
                if out.strip() and "-- No entries --" not in out[:200]:
                    w.text(f"controller/logs/{unit}.log", _tail(out, MAX_LOG))
                    for t in tracebacks(out.splitlines()):
                        errors_found.append(dict(t, source=f"controller:{unit}"))
            rc, out, err = run(["journalctl", "-k", "--since", f"@{since}", "--no-pager", "-o", "short-iso"], 120)
            if rc == 0 and out.strip():
                w.text("controller/logs/kernel.log", _tail(out, MAX_LOG))
            progress(15, "задания")
            jobs_doc = _jobs(w, jobs, since, now, errors_found)
            w.doc("jobs.json", jobs_doc)
        if cancelled():
            raise BundleError("отменено")
        if "logs" in parts or "config" in parts:
            progress(25, "узлы")
            node_state = _nodes(w, chosen, ssh=ssh, since=since, logs="logs" in parts, config="config" in parts,
                                log=log, cancelled=cancelled, errors_found=errors_found)
        if cancelled():
            raise BundleError("отменено")
        if "telemetry" in parts:
            progress(60, "телеметрия")
            _telemetry(w, store, snap, state, since, now, missing)
        if "product" in parts:
            progress(75, "работа продукта")
            _product(w, run, state, health, missing)
            w.doc("integrity.json", _integrity(snap, w.name))
        if "config" in parts:
            progress(85, "конфигурация")
            col = cb.Collected()
            cb.controller(col, etc=etc, state=state)
            col = cb.without_secrets(col, red)
            for it in col.items:
                w.add(f"config/{it.arc}", it.data)
            w.doc("config/skipped.json", col.skipped)
        w.doc("errors.json", group_errors(errors_found))
        w.doc("health.json", health or {})
        index = {"format": 1, "product": "Tulpar VE", "version": __version__, "site": site,
                 "created": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now)), "period_hours": int(hours),
                 "since": since, "anonymized": bool(anonymize), "parts": parts,
                 "nodes": {w.name(k): v for k, v in node_state.items()}, "missing": missing,
                 "files": dict(sorted(w.files.items()))}
        w.add("INDEX.json", (json.dumps(red.doc(index), ensure_ascii=False, indent=1) + "\n").encode())
        w.close()
    except BaseException:
        try:
            w.close()
        finally:
            tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, d / name)
    sha = hashlib.sha256((d / name).read_bytes()).hexdigest()
    (d / f"{name}.sha256").write_text(f"{sha}  {name}\n")
    os.chmod(d / f"{name}.sha256", 0o600)
    if ps is not None:
        fd = os.open(d / f"{name}.map.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(ps.table, fh, ensure_ascii=False, indent=1)
    prune(state)
    failed = sorted(k for k, v in node_state.items() if not v.get("ok"))
    result = {"name": name, "size": (d / name).stat().st_size, "sha256": sha, "files": len(w.files),
              "errors": len(group_errors(errors_found)), "failed": failed, "anonymized": bool(anonymize)}
    log(f"пакет {name}: файлов {len(w.files)}, {result['size'] // 1024} КиБ")
    if failed:
        log(f"не ответили: {', '.join(failed)} — пакет составлен из остального")
    if ctx is not None:
        ctx.set_result(result)
    progress(100, "готово")
    return result


def _jobs(w: Writer, jobs: Any, since: int, now: float, errors_found: list[dict]) -> dict:
    """The jobs of the period: their state and log; the failed and the long ones in ``jobs.json``."""
    doc: dict[str, list] = {"failed": [], "long": []}
    if jobs is None:
        return doc
    try:
        items = jobs.list(limit=500)
    except Exception:  # noqa: BLE001
        return doc
    for j in items:
        if (j.get("created") or 0) < since:
            continue
        jid = j.get("id") or ""
        w.doc(f"controller/jobs/{jid}/state.json", j)
        try:
            text, _off = jobs.read_log(jid, 0, MAX_JOB_LOG)
        except Exception:  # noqa: BLE001
            text = ""
        if text:
            w.text(f"controller/jobs/{jid}/log.txt", text)
        took = (j.get("finished") or now) - (j.get("started") or j.get("created") or now)
        entry = {"id": jid, "kind": j.get("kind"), "title": j.get("title"), "status": j.get("status"),
                 "error": j.get("error"), "seconds": int(took), "tail": text.strip().splitlines()[-20:]}
        if j.get("status") == "failed":
            doc["failed"].append(entry)
            for t in tracebacks(text.splitlines()):
                errors_found.append(dict(t, source=f"job:{j.get('kind')}"))
            if j.get("error") and not tracebacks(text.splitlines()):
                errors_found.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(j.get("finished") or now)),
                                     "type": f"job {j.get('kind')} failed", "where": "",
                                     "text": str(j.get("error"))[:4000], "source": f"job:{j.get('kind')}"})
        elif took > 1800:
            doc["long"].append(entry)
    return doc


def _nodes(w: Writer, chosen: list[dict], *, ssh: cb.Ssh, since: int, logs: bool, config: bool,
           log: Callable[[str], None], cancelled: Callable[[], bool], errors_found: list[dict]) -> dict[str, dict]:
    """Each node in parallel: its services' journal and its kernel's, its own files (no secret sent at all)."""
    def one(n: dict) -> tuple[str, dict, list[tuple[str, bytes]]]:
        host, got, errs = str(n["ip"]), [], []
        if logs:
            units = []
            for u in NODE_UNITS:
                units += ["-u", u if "*" in u else f"{u}.service"]
            for fname, argv in (("logs/services.log", ["journalctl", "--since", f"@{since}", "--no-pager", "-o",
                                                       "short-iso", *units]),
                                ("logs/kernel.log", ["journalctl", "-k", "-b", "--no-pager", "-o", "short-iso"])):
                if cancelled():
                    break
                rc, out, err = ssh(host, argv, 180)
                if rc == 0:
                    got.append((fname, out[-MAX_LOG:]))
                else:
                    errs.append(f"{fname}: {(err or '').strip().splitlines()[-1] if (err or '').strip() else rc}")
        if config and not cancelled():
            rc, out, err = ssh(host, cb.tar_command(cb.NODE_PATHS, cb.NO_SECRET_SKIP), 180)
            if rc == 0:
                got.append(("config.tar.gz", out))
            else:
                errs.append(f"config: {(err or '').strip().splitlines()[-1] if (err or '').strip() else rc}")
        return n["name"], {"ok": not errs, "host": host, "errors": errs}, got

    state: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for name, st, got in pool.map(one, chosen):
            state[name] = st
            for fname, data in got:
                if fname == "config.tar.gz":
                    col = cb.Collected()
                    try:
                        cb._untar(data, f"nodes/{name}/config/", col, f"узел {name}")
                    except cb.BackupError as exc:
                        st["errors"].append(str(exc))
                        st["ok"] = False
                        continue
                    for it in cb.without_secrets(col, w.red).items:
                        w.add(it.arc, it.data)
                else:
                    text = data.decode("utf-8", "replace")
                    w.text(f"nodes/{name}/{fname}", text)
                    if fname == "logs/services.log":       # the Python services of a node fail too
                        for t in tracebacks(text.splitlines()):
                            errors_found.append(dict(t, source=w.name(f"node:{name}")))
            if st["ok"]:
                log(f"узел {name}: собран")
            else:
                why = "; ".join(st["errors"])
                log(f"узел {name}: собран частично — {why}")
    return state


def _telemetry(w: Writer, store: Any, snap: dict | None, state: Path, since: int, now: float,
               missing: list[dict]) -> None:
    if store is None:
        missing.append({"what": "telemetry", "why": "база мониторинга недоступна"})
    else:
        if snap is not None:
            w.doc("telemetry/snapshot.json", snap)
        try:
            w.doc("telemetry/alerts.json", {"active": store.alerts_active(),
                                            "period": store.alerts_history(since=since, until=int(now), limit=5000)})
        except Exception as exc:  # noqa: BLE001
            missing.append({"what": "telemetry/alerts.json", "why": str(exc)[:200]})
        try:
            buf = io.StringIO()
            out = csv.writer(buf)
            out.writerow(("kind", "key", "metric", "ts", "value"))
            for kind, key, metric in store.all_series():
                for ts, value in store.samples(kind, key, metric, since, int(now)):
                    out.writerow((kind, key, metric, ts, value))
            w.text("telemetry/samples.csv", buf.getvalue())
        except Exception as exc:  # noqa: BLE001
            missing.append({"what": "telemetry/samples.csv", "why": str(exc)[:200]})
    for name in ("incidents.json", "anomalies.json", "forecasts.json", "health.json"):
        p = state / "ozek" / "ai" / name
        if p.is_file():
            try:
                w.doc(f"telemetry/ai/{name}", json.loads(p.read_text("utf-8")))
            except (OSError, ValueError) as exc:
                missing.append({"what": f"telemetry/ai/{name}", "why": str(exc)[:200]})


def _product(w: Writer, run: Callable, state: Path, health: dict | None, missing: list[dict]) -> None:
    lines = []
    for argv in (["dpkg-query", "-W", "-f", "${Package} ${Version} ${db:Status-Abbrev}\\n", *PACKAGES],
                 ["pveversion", "-v"], ["uname", "-a"], ["cat", "/etc/os-release"]):
        rc, out, err = run(argv, 60)
        lines.append(f"$ {' '.join(argv)}\n{out if rc == 0 else (err or f'код {rc}')}".rstrip())
    w.text("product/versions.txt", "\n\n".join(lines) + "\n")
    w.doc("product/health.json", health or {})
    reports = state / "node-report"
    if reports.is_dir():
        for p in sorted(reports.glob("*.json"))[:500]:
            try:
                w.doc(f"product/node-reports/{p.name}", json.loads(p.read_text("utf-8")))
            except (OSError, ValueError) as exc:
                missing.append({"what": f"product/node-reports/{p.name}", "why": str(exc)[:200]})
