# SPDX-License-Identifier: BUSL-1.1
"""Metrics of every node (docs/STAGE6.md §1).

The controller writes ``/etc/pve/priv/tulpar/metrics.json`` (:func:`cluster_doc`) into the pmxcfs of every cluster of
the site; pmxcfs replicates it to every node of that cluster, including a node that joins later. Every node runs
``tulpar metrics tick`` (``tulpar-metrics-tick.timer``, every 30 s), which:

* renders the agent (vmagent) configuration from the document — scrape targets of this node (node exporter, FRR
  exporter when FRR runs, Ceph mgr when this node runs a mgr, the TSDB and vmauth when this node keeps a TSDB replica,
  the agent itself), the listener of the PVE metric push, remote write to every replica with the site CA and the
  agent account, the labels ``site``, ``cluster``, ``node`` and the relabeling of the PVE push — and (re)starts
  ``tulpar-metrics-agent.service`` when anything changed. Without a document the agent is stopped: a node outside a
  cluster, or a cluster the controller has not configured yet;
* writes ``tulpar.prom`` into the textfile directory of the node exporter (:func:`collect`): corosync (quorum, knet
  links per peer), HA (resources located here, maintenance), WireGuard peers, iSCSI sessions, NVMe-oF controllers,
  FC ports, SAN paths per LUN, unapplied tuning rules and the age of the Tulpar node reports;
* starts once the hardware collectors that make sense on this node (SMART when there are disks, NVMe, BMC sensors
  when ``/dev/ipmi*`` exists) and the FRR exporter while FRR runs.

Nothing here listens on the network: the exporters bind to 127.0.0.1 (drop-ins of the tulpar package), the PVE push
goes to 127.0.0.1:8089 and the agent only connects out.
"""
from __future__ import annotations

import grp
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from . import ext

DOC_VERSION = 1
CONF_REL = "priv/tulpar/metrics.json"
PVE_ROOT = Path(os.environ.get("TULPAR_PVE_ROOT", "/etc/pve"))
# not under /etc/tulpar (0700, secrets of the controller): the agent and vmauth run as _victoria-metrics
ETC = Path(os.environ.get("TULPAR_METRICS_ETC", "/etc/tulpar-metrics"))
STATE = Path(os.environ.get("TULPAR_METRICS_STATE", "/var/lib/tulpar-metrics"))  # the agent's queue (its user)
TEXTFILE = Path(os.environ.get("TULPAR_TEXTFILE_DIR", "/var/lib/prometheus/node-exporter"))
PORTS = {"node": 9100, "frr": 9342, "ceph": 9283, "push": 8089, "agent": 8429, "tsdb": 8428, "vmauth": 8427,
         "vmauth_internal": 8426}
WRITE_PATH = "/api/v1/write"
AGENT_USER = "tulpar-agent"
READER_USER = "ozek"
SERVICE_GROUP = "_victoria-metrics"
AGENT_UNIT = "tulpar-metrics-agent.service"
FRR_EXPORTER_UNIT = "prometheus-frr-exporter.service"
NODE_EXPORTER_UNIT = "prometheus-node-exporter.service"
# hardware collectors of prometheus-node-exporter-collectors: timer → condition on this node
COLLECTOR_TIMERS = {
    "prometheus-node-exporter-smartmon.timer": "disks",
    "prometheus-node-exporter-nvme.timer": "nvme",
    "prometheus-node-exporter-ipmitool-sensor.timer": "ipmi",
    "prometheus-node-exporter-apt.timer": "always",
}
INTERVAL_RANGE = (10, 300)
QUEUE_RANGE_MB = (64, 65536)
LABEL_RE = re.compile(r"^[A-Za-z0-9_.:@/-]{1,128}$")
# path states of a SAN LUN (same sets as ozek.nodereports)
USABLE_STATES = {"active", "ghost", "live", "ready", "running", "optimized", "non-optimized"}
FAILED_STATES = {"failed", "faulty", "offline", "dead", "shaky", "blocked", "lost", "missing"}
REPORT_KINDS = ("hardware", "san", "tuning", "fabric", "hoststore")

# The PVE metric push (InfluxDB line protocol: measurement,object=…,host=… fields) becomes pve_<measurement>_<field>.
# «host» means the node for object=nodes, the guest's name for qemu/lxc and the storage id for storages: it is
# renamed to «guest» / «storage» and dropped, so «node» (added by the agent) is the only node label.
RELABEL: list[dict[str, Any]] = [
    {"if": '{object=~"qemu|lxc"}', "source_labels": ["host"], "target_label": "guest"},
    {"if": '{object="storages"}', "source_labels": ["host"], "target_label": "storage"},
    {"if": '{object=~".+"}', "action": "labeldrop", "regex": "host|nodename"},
    {"if": '{object=~".+"}', "source_labels": ["__name__"], "target_label": "__name__", "replacement": "pve_$1"},
]

Run = Callable[[list[str], float], tuple[int, str, str]]


def default_run(argv: list[str], timeout: float) -> tuple[int, str, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"{argv[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]}: timeout {timeout:.0f} s"


def node_name() -> str:
    from .node_report import node_name as _n
    return _n()


# --- the cluster document (controller side) ----------------------------------------------------------------------

def cluster_doc(model: dict, cluster: str, secrets: dict) -> dict:
    """The document the controller writes into the pmxcfs of ``cluster`` (its ``metrics`` role; the Ansible filter
    ``tulpar_metrics_doc`` builds the same). No timestamp: an unchanged model never rewrites it."""
    m = (model.get("components") or {}).get("metrics") or {}
    by_name = {n["name"]: n for n in model.get("nodes") or []}
    tsdb = [t for t in m.get("tsdb_nodes") or [] if t in by_name]
    return {
        "version": DOC_VERSION,
        "installation": (model.get("site") or {}).get("name"),
        "cluster": cluster,
        "nodes": {n["name"]: {"site": n.get("site") or "default"} for n in model.get("nodes") or []
                  if n.get("cluster") == cluster},
        "urls": [f"https://{by_name[t]['ip']}:{PORTS['vmauth']}{WRITE_PATH}" for t in tsdb],
        "tsdb_nodes": tsdb,
        "user": AGENT_USER,
        "password": secrets.get("metrics_agent_password") or "",
        "ca_pem": (secrets.get("ca_cert_pem") or "").strip() + "\n",
        "interval_s": int(m.get("interval_s") or 30),
        "queue_max_mb": int(m.get("queue_max_mb") or 1024),
    }


def validate_doc(doc: Any) -> list[str]:
    """Problems of a cluster document (an invalid document never replaces a working agent configuration)."""
    if not isinstance(doc, dict):
        return ["документ метрик — не объект JSON"]
    errs: list[str] = []
    if doc.get("version") != DOC_VERSION:
        errs.append(f"неизвестная версия документа: {doc.get('version')!r}")
    urls = doc.get("urls")
    if not isinstance(urls, list) or not urls or not all(isinstance(u, str) and re.match(r"^https://[^\s/]+/", u)
                                                        for u in urls):
        errs.append("urls: нужен список адресов https:// приёмников")
    for key in ("user", "password", "cluster"):
        if not isinstance(doc.get(key), str) or not doc.get(key):
            errs.append(f"{key}: пусто")
    if isinstance(doc.get("cluster"), str) and doc["cluster"] and not LABEL_RE.fullmatch(doc["cluster"]):
        errs.append("cluster: недопустимые символы")
    if "BEGIN CERTIFICATE" not in str(doc.get("ca_pem") or ""):
        errs.append("ca_pem: нет сертификата CA площадки")
    iv = doc.get("interval_s")
    if not isinstance(iv, int) or not INTERVAL_RANGE[0] <= iv <= INTERVAL_RANGE[1]:
        errs.append(f"interval_s: от {INTERVAL_RANGE[0]} до {INTERVAL_RANGE[1]}")
    q = doc.get("queue_max_mb")
    if not isinstance(q, int) or not QUEUE_RANGE_MB[0] <= q <= QUEUE_RANGE_MB[1]:
        errs.append(f"queue_max_mb: от {QUEUE_RANGE_MB[0]} до {QUEUE_RANGE_MB[1]}")
    if not isinstance(doc.get("nodes"), dict):
        errs.append("nodes: нужен объект")
    return errs


def load_doc(pve_root: Path = PVE_ROOT) -> tuple[dict | None, str | None]:
    """(document, error); (None, None) when there is none."""
    p = pve_root / CONF_REL
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{p}: {exc.strerror or exc}"
    try:
        return json.loads(raw), None
    except ValueError as exc:
        return None, f"{p}: не JSON ({exc})"


def install_doc(doc: Any, pve_root: Path = PVE_ROOT) -> str:
    """Write the cluster document into pmxcfs when it differs (``changed``/``unchanged``); invalid → ValueError."""
    problems = validate_doc(doc)
    if problems:
        raise ValueError("; ".join(problems))
    p = pve_root / CONF_REL
    data = json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
    try:
        if p.read_text("utf-8") == data:
            return "unchanged"
    except (OSError, UnicodeDecodeError):
        pass
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".metrics.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass  # pmxcfs: /etc/pve/priv is root-only by itself, modes are not supported
        os.replace(tmp, p)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return "changed"


# --- the agent configuration (node side) ---------------------------------------------------------------------------

def node_site(doc: dict, node: str) -> str:
    site = ((doc.get("nodes") or {}).get(node) or {}).get("site")
    return str(site) if site and LABEL_RE.fullmatch(str(site)) else "default"


def scrape_config(doc: dict, node: str, *, frr: bool = False, ceph_mgr: bool = False, tsdb: bool = False,
                  etc: Path = ETC) -> dict:
    iv = int(doc["interval_s"])
    jobs: list[dict] = []

    def job(name: str, port: int, **extra: Any) -> None:
        jobs.append({"job_name": name, **extra,
                     "static_configs": [{"targets": [f"127.0.0.1:{port}"], "labels": {"instance": node}}]})

    job("node", PORTS["node"])
    if frr:
        job("frr", PORTS["frr"])
    if ceph_mgr:
        # only the active mgr answers with data; the standbys return an empty page
        job("ceph", PORTS["ceph"], honor_labels=True)
    # self-monitoring of the pipeline: without the command-line flags (~500 series each) and Go runtime internals
    own = {"metric_relabel_configs": [{"action": "drop", "source_labels": ["__name__"], "regex": "flag|go_.*"}]}
    job("agent", PORTS["agent"], **own)
    if tsdb:
        job("tsdb", PORTS["tsdb"], **own)
        job("vmauth", PORTS["vmauth_internal"], scheme="https",
            tls_config={"ca_file": str(etc / "ca.pem"), "server_name": node}, **own)
    return {"global": {"scrape_interval": f"{iv}s", "scrape_timeout": f"{max(5, int(iv * 0.8))}s"},
            "scrape_configs": jobs}


def agent_args(doc: dict, node: str, *, etc: Path = ETC, state: Path = STATE) -> list[str]:
    urls = list(doc["urls"])
    args = [f"-promscrape.config={etc / 'scrape.yml'}",
            f"-influxListenAddr=127.0.0.1:{PORTS['push']}",
            f"-httpListenAddr=127.0.0.1:{PORTS['agent']}",
            f"-remoteWrite.tmpDataPath={state / 'queue'}",
            f"-remoteWrite.relabelConfig={etc / 'relabel.yml'}",
            "-remoteWrite.flushInterval=5s",
            "-promscrape.suppressDuplicateScrapeTargetErrors",
            "-loggerLevel=WARN",
            f"-remoteWrite.label=site={node_site(doc, node)}",
            f"-remoteWrite.label=cluster={doc['cluster']}",
            f"-remoteWrite.label=node={node}"]
    for u in urls:  # every per-URL flag once per URL, in the order of the URLs
        args += [f"-remoteWrite.url={u}",
                 f"-remoteWrite.basicAuth.username={doc['user']}",
                 f"-remoteWrite.basicAuth.passwordFile={etc / 'password'}",
                 f"-remoteWrite.tlsCAFile={etc / 'ca.pem'}",
                 f"-remoteWrite.maxDiskUsagePerURL={int(doc['queue_max_mb'])}MiB"]
    return args


def agent_files(doc: dict, node: str, *, frr: bool = False, ceph_mgr: bool = False, tsdb: bool = False,
                etc: Path = ETC, state: Path = STATE) -> dict[str, tuple[str, int]]:
    """file name → (content, mode) of ``/etc/tulpar-metrics`` (the agent's part)."""
    args = " ".join(agent_args(doc, node, etc=etc, state=state))
    return {
        "vmagent.env": (f"# tulpar metrics agent (generated by `tulpar metrics tick`, do not edit)\n"
                        f"VMAGENT_ARGS=\"{args}\"\n", 0o640),
        "scrape.yml": (yaml.safe_dump(scrape_config(doc, node, frr=frr, ceph_mgr=ceph_mgr, tsdb=tsdb, etc=etc),
                                      sort_keys=False), 0o640),
        "relabel.yml": (yaml.safe_dump(RELABEL, sort_keys=False), 0o640),
        "ca.pem": (str(doc["ca_pem"]).strip() + "\n", 0o644),
        "password": (str(doc["password"]), 0o640),
    }


def _group_id(name: str) -> int | None:
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def write_files(etc: Path, files: dict[str, tuple[str, int]], group: str | None = SERVICE_GROUP) -> list[str]:
    """Atomic writes of the files that differ; returns the names written. Group-readable files belong to ``group``
    (the agent runs as that user) when it exists."""
    etc.mkdir(parents=True, exist_ok=True)
    gid = _group_id(group) if group else None
    if gid is not None:
        try:
            os.chown(etc, 0, gid)
            os.chmod(etc, 0o750)  # noqa: S103  # nosec B103 - the group is the agent's own user
        except OSError:
            pass
    changed: list[str] = []
    for name, (content, mode) in sorted(files.items()):
        p = etc / name
        try:
            same = p.read_text("utf-8") == content
        except (OSError, UnicodeDecodeError):
            same = False
        if same:
            continue
        fd, tmp = tempfile.mkstemp(dir=str(etc), prefix=f".{name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.chmod(tmp, mode)
            if gid is not None:
                try:
                    os.chown(tmp, 0, gid)
                except OSError:
                    pass
            os.replace(tmp, p)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        changed.append(name)
    return changed


def probe_node(node: str, *, pve_root: Path = PVE_ROOT, sysroot: Path = Path("/"), run: Run = default_run,
               etc: Path = ETC) -> dict[str, bool]:
    """What runs on this node: FRR, a Ceph mgr, a TSDB replica; which hardware collectors apply."""
    rc, _, _ = run(["systemctl", "is-active", "--quiet", "frr.service"], 10)
    mgr_dir = sysroot / "var/lib/ceph/mgr"
    ceph_mgr = (pve_root / "ceph.conf").exists() and mgr_dir.is_dir() and any(mgr_dir.glob(f"ceph-{node}*"))
    block = sysroot / "sys/block"
    disks = [d.name for d in block.iterdir()] if block.is_dir() else []
    return {
        "frr": rc == 0,
        "ceph_mgr": bool(ceph_mgr),
        "tsdb": (etc / "tsdb.env").exists(),
        "disks": any(re.match(r"^(sd|nvme|vd|hd)", d) for d in disks),
        "nvme": any(d.startswith("nvme") for d in disks),
        "ipmi": any((sysroot / p).exists() for p in ("dev/ipmi0", "dev/ipmi/0", "dev/ipmidev/0")),
        "always": True,
    }


def _active(run: Run, unit: str) -> bool:
    return run(["systemctl", "is-active", "--quiet", unit], 10)[0] == 0


def sync(*, node: str | None = None, pve_root: Path = PVE_ROOT, etc: Path = ETC, state: Path = STATE,
         sysroot: Path = Path("/"), run: Run = default_run, facts: dict | None = None) -> dict:
    """Bring the agent of this node in line with the cluster document. Returns a status document."""
    node = node or node_name()
    out: dict[str, Any] = {"node": node, "state": "unconfigured", "changed": [], "actions": [], "errors": []}
    doc, err = load_doc(pve_root)
    if err:
        out["errors"].append(err)
    if doc is None:
        if (etc / "vmagent.env").exists():
            # no document (left the cluster, metrics removed): stop sending; the unit's condition keeps it down
            (etc / "vmagent.env").unlink()
            run(["systemctl", "stop", AGENT_UNIT], 60)
            out["actions"].append("agent stopped")
        return out
    problems = validate_doc(doc)
    if problems:
        out["state"] = "invalid"
        out["errors"] += problems
        return out  # the running agent keeps its last good configuration
    facts = facts if facts is not None else probe_node(node, pve_root=pve_root, sysroot=sysroot, run=run, etc=etc)
    out["facts"] = facts
    files = agent_files(doc, node, frr=facts.get("frr", False), ceph_mgr=facts.get("ceph_mgr", False),
                        tsdb=facts.get("tsdb", False), etc=etc, state=state)
    out["changed"] = write_files(etc, files)
    out["state"] = "configured"
    state.mkdir(parents=True, exist_ok=True)
    gid = _group_id(SERVICE_GROUP)
    if gid is not None:
        try:
            uid = __import__("pwd").getpwnam(SERVICE_GROUP).pw_uid
            os.chown(state, uid, gid)
            os.chmod(state, 0o750)  # noqa: S103  # nosec B103 - owned by the agent's user
        except (KeyError, OSError):
            pass
    if out["changed"]:
        run(["systemctl", "enable", AGENT_UNIT], 30)
        run(["systemctl", "restart", AGENT_UNIT], 60)
        out["actions"].append("agent restarted")
    elif not _active(run, AGENT_UNIT):
        run(["systemctl", "start", AGENT_UNIT], 60)
        out["actions"].append("agent started")
    # the node's exporter is its package's service: stopped by hand, nothing else started it again and the agent had
    # nothing to send (the acceptance of 1.11.0 on the system test's node: MET-01, MET-03, MET-06)
    if not _active(run, NODE_EXPORTER_UNIT):
        run(["systemctl", "start", NODE_EXPORTER_UNIT], 30)
        out["actions"].append("node exporter started")
    # the FRR exporter follows FRR (SDN fabric): without FRR it would only log connection errors
    frr_exp = _active(run, FRR_EXPORTER_UNIT)
    if facts.get("frr") and not frr_exp:
        run(["systemctl", "start", FRR_EXPORTER_UNIT], 30)
        out["actions"].append("frr exporter started")
    elif not facts.get("frr") and frr_exp:
        run(["systemctl", "stop", FRR_EXPORTER_UNIT], 30)
        out["actions"].append("frr exporter stopped")
    out["actions"] += _collector_timers(facts, state, run)
    return out


def _collector_timers(facts: dict, state: Path, run: Run) -> list[str]:
    """Start (once) the hardware collector timers that apply here; stop those that do not. Remembered in
    ``timers.json`` so a node does not call systemctl for them every tick."""
    want = {t: bool(facts.get(cond)) for t, cond in COLLECTOR_TIMERS.items()}
    p = state / "timers.json"
    try:
        have = json.loads(p.read_text())
    except (OSError, ValueError):
        have = {}
    if have == want:
        return []
    actions = []
    for timer, on in want.items():
        if have.get(timer) == on:
            continue
        if on:
            run(["systemctl", "enable", "--now", timer], 30)
            actions.append(f"{timer} started")
        else:
            run(["systemctl", "disable", "--now", timer], 30)
            actions.append(f"{timer} stopped")
    try:
        p.write_text(json.dumps(want, sort_keys=True))
    except OSError:
        pass
    return actions


# --- the node collector (tulpar.prom) ------------------------------------------------------------------------------

def _esc(v: Any) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class Exposition:
    """Prometheus text format, one HELP/TYPE header per metric."""

    def __init__(self) -> None:
        self._meta: dict[str, tuple[str, str]] = {}
        self._samples: dict[str, list[str]] = {}

    def add(self, name: str, value: float | int | bool, labels: dict[str, Any] | None = None, *,
            help_: str = "", kind: str = "gauge") -> None:
        self._meta.setdefault(name, (help_, kind))
        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in (labels or {}).items() if v is not None)
        v = float(value) if not isinstance(value, bool) else (1.0 if value else 0.0)
        txt = repr(v) if v != int(v) or abs(v) >= 1e15 else str(int(v))
        self._samples.setdefault(name, []).append(f"{name}{{{lab}}} {txt}" if lab else f"{name} {txt}")

    def text(self) -> str:
        out: list[str] = []
        for name in sorted(self._samples):
            h, k = self._meta[name]
            if h:
                out.append(f"# HELP {name} {h}")
            out.append(f"# TYPE {name} {k}")
            out += self._samples[name]
        return "\n".join(out) + "\n"


def _read_json(p: Path) -> Any:
    try:
        return json.loads(p.read_bytes())
    except (OSError, ValueError):
        return None


def _read(p: Path) -> str:
    try:
        return p.read_text("utf-8", "replace").strip()
    except OSError:
        return ""


def parse_knet_stats(text: str) -> dict[tuple[int, int], dict[str, float]]:
    """``corosync-cmapctl -m stats`` → {(nodeid, link): {connected, latency_ave, latency_max, down_count, …}}."""
    out: dict[tuple[int, int], dict[str, float]] = {}
    for line in (text or "").splitlines():
        m = re.fullmatch(r"^stats\.knet\.node(\d+)\.link(\d+)\.(\w+) \([a-z0-9]+\) = (-?[\d.]+)\s*$", line.strip())
        if m:
            out.setdefault((int(m.group(1)), int(m.group(2))), {})[m.group(3)] = float(m.group(4))
    return out


def _corosync(x: Exposition, node: str, pve_root: Path, run: Run, errors: list[str]) -> None:
    members = _read_json(pve_root / ".members")
    if not isinstance(members, dict) or not (members.get("cluster") or {}).get("name"):
        return  # a node outside a cluster (pmxcfs in local mode): no corosync, nothing to report
    cl = members.get("cluster") or {}
    nodelist = members.get("nodelist") or {}
    x.add("tulpar_corosync_quorate", bool(cl.get("quorate")), help_="1 — раздел кластера этого узла в кворуме")
    x.add("tulpar_corosync_nodes", sum(1 for n in nodelist.values() if isinstance(n, dict) and n.get("online")),
          {"state": "online"}, help_="узлы кластера по данным кластерной файловой системы")
    x.add("tulpar_corosync_nodes", len(nodelist), {"state": "total"})
    names = {int(v.get("id")): k for k, v in nodelist.items() if isinstance(v, dict) and str(v.get("id", "")).isdigit()}
    my_id = (nodelist.get(node) or {}).get("id")
    rc, out, err = run(["corosync-cmapctl", "-m", "stats"], 10)
    if rc != 0:
        if rc != 127:
            errors.append(f"corosync-cmapctl: код {rc} {err.strip()[:120]}")
        return
    for (nid, link), st in sorted(parse_knet_stats(out).items()):
        if my_id is not None and nid == int(my_id):
            continue  # the local «link» to itself
        lab = {"peer": names.get(nid, f"node{nid}"), "link": link}
        if "connected" in st:
            x.add("tulpar_corosync_link_connected", st["connected"] >= 1, lab,
                  help_="1 — канал knet corosync к узлу установлен")
        if "latency_ave" in st:
            x.add("tulpar_corosync_link_latency_seconds", st["latency_ave"] / 1e6, lab,
                  help_="средняя задержка канала knet (с)")
        if "down_count" in st:
            x.add("tulpar_corosync_link_down_total", st["down_count"], lab, help_="число разрывов канала knet",
                  kind="counter")


def _ha(x: Exposition, node: str, pve_root: Path) -> None:
    ms = _read_json(pve_root / "ha/manager_status")
    if not isinstance(ms, dict):
        return
    ns = (ms.get("node_status") or {}).get(node)
    if ns:
        x.add("tulpar_ha_node_state", 1, {"state": ns}, help_="состояние узла в HA (online, maintenance, fence…)")
        x.add("tulpar_ha_node_maintenance", ns == "maintenance", help_="1 — узел в режиме обслуживания HA")
    for sid, st in sorted((ms.get("service_status") or {}).items()):
        if isinstance(st, dict) and st.get("node") == node:
            x.add("tulpar_ha_resource_state", 1, {"sid": sid, "state": st.get("state") or "unknown"},
                  help_="ресурс HA, размещённый на этом узле, и его состояние")


def _wireguard(x: Exposition, node: str, pve_root: Path, run: Run, now: float, errors: list[str]) -> None:
    if not shutil.which("wg") and run is default_run:
        return
    rc, out, err = run(["wg", "show", "all", "dump"], 10)
    if rc != 0:  # never quote stdout: it holds the private keys
        if rc != 127 and "No such device" not in (err or ""):
            errors.append(f"wg show: код {rc}")
        return
    fabric = ext.module("tulpar.fabric")       # the WireGuard of the EVPN fabric: a closed module
    if fabric is None:
        return
    dump = fabric.parse_wg_dump(out)
    report = _read_json(pve_root / "nodes" / node / "tulpar/fabric.json") or {}
    key_to_node = {p.get("public_key"): p.get("node") for w in report.get("wireguard") or []
                   for p in w.get("peers") or [] if isinstance(p, dict) and p.get("node")}
    for iface, d in sorted(dump.items()):
        for p in d.get("peers") or []:
            peer = key_to_node.get(p.get("public_key")) or (p.get("endpoint") or "unknown").rsplit(":", 1)[0]
            lab = {"interface": iface, "peer": peer}
            hs = p.get("latest_handshake") or 0
            x.add("tulpar_wireguard_peer_handshake_age_seconds", (now - hs) if hs else -1, lab,
                  help_="секунд с последнего рукопожатия WireGuard (-1 — не было ни одного)")
            x.add("tulpar_wireguard_peer_receive_bytes_total", p.get("rx_bytes") or 0, lab, kind="counter",
                  help_="принято через туннель WireGuard")
            x.add("tulpar_wireguard_peer_transmit_bytes_total", p.get("tx_bytes") or 0, lab, kind="counter",
                  help_="передано через туннель WireGuard")


def _storage_paths(x: Exposition, sysroot: Path) -> None:
    for s in sorted((sysroot / "sys/class/iscsi_session").glob("session*")):
        st = _read(s / "state")
        x.add("tulpar_iscsi_session_up", st == "LOGGED_IN",
              {"session": s.name, "target": _read(s / "targetname") or "unknown"},
              help_="1 — сеанс iSCSI в состоянии LOGGED_IN")
    for c in sorted((sysroot / "sys/class/nvme").glob("nvme*")):
        transport = _read(c / "transport")
        if transport in ("", "pcie"):
            continue
        x.add("tulpar_nvmeof_controller_live", _read(c / "state") == "live",
              {"controller": c.name, "transport": transport, "nqn": _read(c / "subsysnqn") or "unknown"},
              help_="1 — контроллер NVMe-oF в состоянии live")
    for h in sorted((sysroot / "sys/class/fc_host").glob("host*")):
        x.add("tulpar_fc_port_online", _read(h / "port_state") == "Online",
              {"host": h.name, "wwpn": _read(h / "port_name") or "unknown"}, help_="1 — порт FC в сети")


def _reports(x: Exposition, node: str, pve_root: Path, now: float) -> None:
    d = pve_root / "nodes" / node / "tulpar"
    for kind in REPORT_KINDS:
        doc = _read_json(d / f"{kind}.json")
        if not isinstance(doc, dict):
            continue
        x.add("tulpar_node_report_age_seconds", max(0.0, now - float(doc.get("collected") or 0)), {"kind": kind},
              help_="возраст отчёта узла Tulpar (с)")
        x.add("tulpar_node_report_errors", len(doc.get("errors") or []), {"kind": kind},
              help_="ошибок сбора в отчёте узла")
        if kind == "tuning":
            pend = [r for r in doc.get("rules") or [] if isinstance(r, dict) and r.get("enabled") and
                    r.get("status") in ("pending", "failed")]
            x.add("tulpar_tuning_rules_unapplied", len(pend), help_="включённых правил оптимизации не применено")
        if kind == "san":
            for lun in doc.get("luns") or []:
                if not isinstance(lun, dict) or not lun.get("multipath"):
                    continue
                paths = [p for p in lun.get("paths") or [] if isinstance(p, dict)]
                failed = sum(1 for p in paths if p.get("state") in FAILED_STATES or p.get("dm_state") == "failed")
                usable = sum(1 for p in paths if p.get("state") in USABLE_STATES and p.get("dm_state") != "failed")
                lab = {"wwid": lun.get("wwid") or "unknown", "alias": lun.get("alias") or "",
                       "transport": lun.get("transport") or "unknown"}
                x.add("tulpar_san_lun_paths", len(paths), dict(lab, state="total"), help_="пути multipath к LUN")
                x.add("tulpar_san_lun_paths", usable, dict(lab, state="usable"))
                x.add("tulpar_san_lun_paths", failed, dict(lab, state="failed"))


def _hoststore(x: Exposition, run: Run, sysroot: Path) -> None:
    """``hoststore_*`` of HostStore SDS on this node (nothing when it is not installed — the product, or this closed
    module of the console)."""
    hoststore = ext.module("tulpar.hoststore")
    if hoststore is not None:
        hoststore.exposition(x, hoststore.snapshot(run, sysroot=sysroot))


def collect(*, node: str | None = None, pve_root: Path = PVE_ROOT, sysroot: Path = Path("/"), run: Run = default_run,
            now: float | None = None) -> tuple[str, list[str]]:
    """The ``tulpar.prom`` text of this node and the collection errors."""
    node = node or node_name()
    now = time.time() if now is None else now
    started = time.monotonic()
    x = Exposition()
    errors: list[str] = []
    for part in (lambda: _corosync(x, node, pve_root, run, errors), lambda: _ha(x, node, pve_root),
                 lambda: _wireguard(x, node, pve_root, run, now, errors), lambda: _storage_paths(x, sysroot),
                 lambda: _reports(x, node, pve_root, now), lambda: _hoststore(x, run, sysroot)):
        try:
            part()
        except Exception as exc:  # noqa: BLE001 - one source failing must not hide the others
            errors.append(f"{type(exc).__name__}: {exc}")
    x.add("tulpar_metrics_collect_errors", len(errors), help_="ошибок последнего сбора tulpar.prom")
    x.add("tulpar_metrics_collect_duration_seconds", round(time.monotonic() - started, 3),
          help_="длительность сбора tulpar.prom")
    x.add("tulpar_metrics_collect_timestamp_seconds", int(now), help_="время последнего сбора tulpar.prom")
    return x.text(), errors


def write_textfile(text: str, directory: Path = TEXTFILE, name: str = "tulpar.prom") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(directory), prefix=f".{name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, directory / name)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return directory / name


def tick(*, node: str | None = None, pve_root: Path = PVE_ROOT, etc: Path = ETC, state: Path = STATE,
         textfile: Path = TEXTFILE, sysroot: Path = Path("/"), run: Run = default_run) -> dict:
    """One timer run: the agent configuration, then the node collector."""
    node = node or node_name()
    res = sync(node=node, pve_root=pve_root, etc=etc, state=state, sysroot=sysroot, run=run)
    text, errors = collect(node=node, pve_root=pve_root, sysroot=sysroot, run=run)
    try:
        write_textfile(text, textfile)
    except OSError as exc:
        errors.append(f"{textfile}: {exc.strerror or exc}")
    res["collect_errors"] = errors
    try:
        state.mkdir(parents=True, exist_ok=True)
        (state / "last.json").write_text(json.dumps(dict(res, at=int(time.time())), ensure_ascii=False))
    except OSError:
        pass
    return res


def status(*, state: Path = STATE, run: Run = default_run) -> dict:
    last = _read_json(state / "last.json") or {}
    return {"agent_active": _active(run, AGENT_UNIT), "last_tick": last}
