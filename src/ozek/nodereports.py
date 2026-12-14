# SPDX-License-Identifier: BUSL-1.1
"""Node reports — ``hardware.json``, ``san.json``, ``tuning.json`` (docs/STAGE2.md §3, §6) and ``fabric.json``
(docs/STAGE3.md §4) of every node.

The node reporter (``tulpar node-report``, timer every 2 minutes) writes ``/etc/pve/nodes/<node>/tulpar/<kind>.json``
(replicated by pmxcfs to every node of the cluster; ``/var/lib/tulpar/node-report/<kind>.json`` on a node whose
/etc/pve is not mounted). The console and the monitor read them through :class:`Source`:

* the controller's own cluster — the files (``evi_nodes`` is injectable; env ``OZEK_PVE_NODES``);
* every other cluster of the model — ``ssh root@<head> tulpar node-report --dump`` with the controller's deploy key
  (``tulpar.inventory.SSH_KEY``), strict host key checking against the known_hosts the deployment maintains
  (``tulpar.inventory.KNOWN_HOSTS``; never updated from here, the system-wide file is not consulted), batch mode,
  connect and command timeouts. The head is asked first; when it cannot be reached over SSH, up to two other nodes
  of that cluster (the reports are replicated, any node can dump all of them).

Nothing here raises for missing or broken data: a missing file means «узел ещё не прислал отчёт», a document older
than ``STALE_S`` is stale (shown with its age; the alert rules treat it as «нет данных»), errors are Russian texts.

Pure helpers turn the documents into the views of the pages (:func:`san_view`, :func:`cluster_luns`,
:func:`hardware_view`, :func:`tuning_view`, :func:`fabric_view`, :func:`seed_fabric`) and into :func:`summarize` —
the compact part of the monitor snapshot (``snap["node_reports"]``) used by the alert rules, the stored samples and
the dashboard tiles (:func:`dashboard_counts`, :func:`fabric_counts`).

Fields read from ``hardware.json`` / ``tuning.json`` / ``fabric.json`` (their exact shape belongs to
``tulpar.hardware`` / ``tulpar.tuning`` / ``tulpar.fabric``) are listed in docs/OZEK.md «Node reports»; common
alternative key names are accepted. Of the WireGuard keys only public keys are read, and only shown shortened.
"""
from __future__ import annotations

import importlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import topology

Run = Callable[[list[str], float], tuple[int, str, str]]

KINDS = ("hardware", "san", "tuning", "fabric", "hoststore", "integrity")
# The reporter runs every 2 minutes but rewrites an unchanged report only every 10 minutes (pmxcfs is not churned
# by an idle cluster, tulpar.node_report.REFRESH_S): ``collected`` of a healthy node is up to ~12 minutes old.
STALE_S = 900
HANDSHAKE_S = 300                # default of thresholds.fabric_handshake_s (WireGuard rekeys every 2 minutes)
MAX_FILE = 1024 * 1024           # contract: ≤ 256 KiB per file; anything above 1 MiB is not a node report
MAX_DUMP = 64 * 1024 * 1024
PVE_NODES = "/etc/pve/nodes"
FALLBACK_DIR = "/var/lib/tulpar/node-report"
SSH_TIMEOUT = 25.0
CONNECT_TIMEOUT = 5
REMOTE_TRIES = 3
DUMP_CMD = ("tulpar", "node-report", "--dump")
RESCAN_CMD = ("tulpar", "san", "rescan")
REPORT_CMD = ("tulpar", "node-report")
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
LOCAL = "локально"

# multipath / NVMe path states (lower case)
USABLE_STATES = {"active", "ghost", "live", "ready", "running", "optimized", "non-optimized"}
FAILED_STATES = {"failed", "faulty", "offline", "dead", "shaky", "blocked", "lost", "missing"}
TRANSPORTS = {"fc": "FC", "iscsi": "iSCSI", "sas": "SAS", "nvmeof": "NVMe-oF", "virtual": "виртуальный",
              "unknown": "неизвестно"}
BOOT_STATES: dict[str, tuple[str, str]] = {
    "not-applicable": ("muted", "не требуется"),
    "pending": ("warn", "ожидает перевода"),
    "converted": ("warn", "переведён, нужна перезагрузка"),
    "verified": ("ok", "проверено"),
    "failed": ("crit", "ошибка перевода"),
}
IN_USE = {"empty": "пуст", "partitioned": "есть разделы", "unknown": "неизвестно"}

# tuning: statuses of a rule on a node → (normalized, badge class, Russian text)
TUNING_STATUS: dict[str, str] = {
    "applied": "applied", "ok": "applied", "compliant": "applied", "in-sync": "applied", "done": "applied",
    "active": "applied",
    "pending": "pending", "drift": "pending", "not-applied": "pending", "needs-apply": "pending",
    "differs": "pending", "changed": "pending",
    "reboot": "reboot", "reboot-required": "reboot", "pending-reboot": "reboot", "needs-reboot": "reboot",
    "disabled": "disabled", "off": "disabled", "not-enabled": "disabled", "excluded": "disabled",
    "not-applicable": "na", "n/a": "na", "na": "na", "skipped": "na", "skip": "na", "unsupported": "na",
    "failed": "failed", "error": "failed",
}
TUNING_BADGE: dict[str, tuple[str, str]] = {
    "applied": ("ok", "применено"), "pending": ("warn", "не применено"), "reboot": ("warn", "нужна перезагрузка"),
    "disabled": ("muted", "отключено"), "na": ("muted", "не применимо"), "failed": ("crit", "ошибка"),
    "unknown": ("muted", "неизвестно"),
}
PENDING = ("pending", "reboot", "failed")
PROFILES: dict[str, tuple[str, str]] = {
    "keep": ("Не менять", "Tulpar не меняет настройки узлов: правила только проверяются и показываются здесь. "
                          "Включённые явно правила (список «включить») применяются и в этом профиле."),
    "balanced": ("Сбалансированный", "Рекомендуемый профиль по умолчанию: безопасные настройки ядра, дисков и "
                                     "сетевых карт для узлов виртуализации без роста энергопотребления. Правила, "
                                     "требующие перезагрузки, применяются только если включены явно."),
    "performance": ("Производительность", "Всё из сбалансированного профиля и правила максимальной "
                                          "производительности ценой энергопотребления и нагрева (например, "
                                          "режим процессора performance). Правила, требующие перезагрузки, — "
                                          "только если включены явно."),
}


# --- process runner -------------------------------------------------------------------------------------------

def default_run(argv: list[str], timeout: float) -> tuple[int, str, str]:
    """subprocess without a shell (UTF-8); never raises: 124 timeout, 127 binary missing on the controller."""
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, check=False,
                           env=dict(os.environ, LC_ALL="C.UTF-8"))
    except subprocess.TimeoutExpired:
        return 124, "", f"превышено время ожидания ({timeout:.0f} с)"
    except FileNotFoundError:
        return 127, "", f"на контроллере нет программы {argv[0]}"
    except OSError as exc:
        return 126, "", str(exc)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def _is_ip(v: Any) -> bool:
    try:
        ipaddress.ip_address(str(v))
        return True
    except ValueError:
        return False


def _tail(text: str) -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return (lines[-1] if lines else "")[:300]


def ssh_argv(host: str, command: tuple[str, ...] | list[str], *, key: str, known_hosts: str,
             connect_timeout: int = CONNECT_TIMEOUT) -> list[str]:
    """``ssh`` argv for one fixed command as root on ``host`` (an IP address from the model, checked here)."""
    addr = str(ipaddress.ip_address(host))
    return ["ssh", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "UpdateHostKeys=no", "-o", f"ConnectTimeout={int(connect_timeout)}", "-o", "ServerAliveInterval=5",
            "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR", "-T", "-e", "none", "-l", "root", "--", addr,
            shlex.join(list(command))]


# --- documents ---------------------------------------------------------------------------------------------------

def empty_entry() -> dict:
    return {**{k: None for k in KINDS}, "errors": {}}


def _load(path: Path) -> tuple[dict | None, str | None]:
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{path.name} не читается: {exc.strerror or exc}"
    if size > MAX_FILE:
        return None, f"{path.name} больше 1 МиБ — это не отчёт узла, файл пропущен"
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"{path.name} не читается: {exc.strerror or exc}"
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, f"{path.name}: повреждённый JSON"
    if not isinstance(doc, dict):
        return None, f"{path.name}: ожидался объект JSON"
    return doc, None


def read_dir(d: Path) -> dict:
    """``{"hardware", "san", "tuning", "fabric": doc | None, "errors": {kind: text}}`` of one report directory."""
    entry = empty_entry()
    for kind in KINDS:
        doc, err = _load(d / f"{kind}.json")
        entry[kind] = doc
        if err:
            entry["errors"][kind] = err
    return entry


def kind_of(doc: dict) -> str | None:
    """Kind of a bare document (``kind`` field or its typical keys)."""
    k = doc.get("kind") or doc.get("type")
    if k in KINDS:
        return str(k)
    if any(x in doc for x in ("wireguard", "bgp", "evpn", "default_route")) or isinstance(doc.get("fabric"), dict):
        return "fabric"
    if "luns" in doc or "boot" in doc or "fc_hosts" in doc:
        return "san"
    if "rules" in doc and "luns" not in doc:
        return "tuning"
    if "pci" in doc or "cpu" in doc or "nics" in doc:
        return "hardware"
    return None


def _fill(entry: dict, v: Any) -> None:
    if isinstance(v, list):  # {node: [doc, …]}
        for d in v:
            if isinstance(d, dict) and kind_of(d):
                entry[kind_of(d)] = d
        return
    for kind in KINDS:
        d = v.get(kind, v.get(f"{kind}.json"))
        if isinstance(d, dict):
            entry[kind] = d
        elif d is not None:
            entry["errors"][kind] = "неожиданный формат документа в выводе --dump"
    errs = v.get("errors")
    if isinstance(errs, dict):
        for k, m in errs.items():
            if k in KINDS and m:
                entry["errors"][k] = str(m)[:300]


_DUMP_ERR_RE = re.compile(r"/nodes/([A-Za-z0-9][A-Za-z0-9.-]{0,62})/tulpar/(" + "|".join(KINDS) + r")\.json: (.+)$")


def parse_dump(text: str) -> dict[str, dict]:
    """Output of ``tulpar node-report --dump`` → ``{node: entry}``. The reporter prints ``{"version", "generated",
    "node", "cluster", "source", "nodes": {node: {kind: doc}}, "errors": [...]}`` (errors naming a node's file are
    attributed to that node and kind); also accepted: ``{node: {kind: doc}}``, ``{"nodes": [{"node": n, kind: doc}]}``
    and a list of bare documents. Raises ValueError for anything else."""
    obj = json.loads(text)
    dump_errors = obj.get("errors") if isinstance(obj, dict) and isinstance(obj.get("errors"), list) else []
    if isinstance(obj, dict) and isinstance(obj.get("nodes"), (dict, list)):
        obj = obj["nodes"]
    out: dict[str, dict] = {}
    for e in dump_errors:
        m = _DUMP_ERR_RE.search(str(e))
        if m:
            out.setdefault(m.group(1), empty_entry())["errors"][m.group(2)] = m.group(3)[:300]
    if isinstance(obj, dict):
        for name, v in obj.items():
            if NODE_RE.fullmatch(str(name)) and isinstance(v, (dict, list)):
                _fill(out.setdefault(str(name), empty_entry()), v)
    elif isinstance(obj, list):
        for v in obj:
            if not isinstance(v, dict):
                continue
            name = str(v.get("node") or v.get("name") or "")
            if not NODE_RE.fullmatch(name):
                continue
            # {"node", <kind>: doc} — but a bare fabric.json also has a «fabric» key (its section, not a document)
            if any(isinstance(v.get(k), dict) and ("collected" in v[k] or "version" in v[k]) for k in KINDS):
                _fill(out.setdefault(name, empty_entry()), v)
            elif kind_of(v):
                out.setdefault(name, empty_entry())[kind_of(v)] = v
    else:
        raise ValueError("unexpected --dump document")
    return out


def collected(doc: dict | None) -> float | None:
    try:
        v = (doc or {}).get("collected")
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def freshness(entry: dict | None, kind: str, now: float) -> dict:
    """``{"state": ok|stale|missing, "collected", "age_s", "error", "doc_errors"}`` of one report of a node."""
    entry = entry or {}
    doc = entry.get(kind)
    err = (entry.get("errors") or {}).get(kind)
    if not isinstance(doc, dict):
        return {"state": "missing", "collected": None, "age_s": None, "error": err, "doc_errors": [],
                "truncated": False}
    c = collected(doc)
    age = None if c is None else max(0, int(now - c))
    state = "stale" if age is None or age > STALE_S else "ok"
    errs = [str(e)[:300] for e in doc.get("errors") or [] if e] if isinstance(doc.get("errors"), list) else []
    return {"state": state, "collected": c, "age_s": age, "error": err, "doc_errors": errs,
            "truncated": bool(doc.get("truncated"))}


# --- source --------------------------------------------------------------------------------------------------

class Source:
    """Reads the node reports of one cluster of the model (local files or SSH dump); thread-safe, never raises."""

    def __init__(self, *, evi_nodes: str | os.PathLike | None = None, fallback: str | os.PathLike | None = None,
                 ssh_key: str | None = None, known_hosts: str | None = None, run: Run | None = None,
                 ssh_timeout: float = SSH_TIMEOUT, connect_timeout: int = CONNECT_TIMEOUT,
                 clock: Callable[[], float] = time.time):
        from tulpar import inventory

        root = os.environ.get("TULPAR_PVE_ROOT")
        self.evi_nodes = Path(evi_nodes or os.environ.get("OZEK_PVE_NODES") or
                              (str(Path(root) / "nodes") if root else PVE_NODES))
        self.fallback = Path(fallback or os.environ.get("OZEK_NODE_REPORT_DIR") or
                             os.environ.get("TULPAR_NODE_REPORT_DIR") or FALLBACK_DIR)
        self.ssh_key = str(ssh_key or inventory.SSH_KEY)
        self.known_hosts = str(known_hosts or inventory.KNOWN_HOSTS)
        self.run = run or default_run
        self.ssh_timeout = float(ssh_timeout)
        self.connect_timeout = int(connect_timeout)
        self.clock = clock

    # -- one cluster
    def cluster(self, cfg: dict, name: str) -> dict:
        """``{"cluster", "source": local|ssh, "ok", "error", "host", "fetched", "fallback",
        "nodes": {node: entry}}`` — every node of the cluster in the model is present (entry may be empty)."""
        if name == topology.local_cluster(cfg):
            return self.local(cfg, name)
        return self.remote(cfg, name)

    def _result(self, cfg: dict, name: str, source: str) -> dict:
        cl = topology.cluster(cfg, name)
        return {"cluster": name, "source": source, "ok": False, "error": None, "host": None,
                "fetched": self.clock(), "fallback": False,
                "nodes": {n: empty_entry() for n in (cl or {}).get("nodes") or []}}

    def local(self, cfg: dict, name: str) -> dict:
        res = self._result(cfg, name, "local")
        try:
            if self.evi_nodes.is_dir():
                for n in res["nodes"]:
                    res["nodes"][n] = read_dir(self.evi_nodes / n / "tulpar")
            else:  # pmxcfs not mounted: only the controller's own report, written next to it
                ctrl = cfg.get("controller")
                if ctrl in res["nodes"]:
                    res["nodes"][ctrl] = read_dir(self.fallback)
                    res["fallback"] = True
            res["ok"] = True
        except OSError as exc:
            reports_dir = self.evi_nodes
            res["error"] = f"каталог отчётов {reports_dir} не читается: {exc.strerror or exc}"
        return res

    def hosts(self, cfg: dict, name: str) -> list[str]:
        """Addresses to ask: the head first, then the other nodes of the cluster (seed order)."""
        cl = topology.cluster(cfg, name) or {}
        nm = topology.node_map(cfg)
        order = [cl.get("head")] + [n for n in cl.get("nodes") or [] if n != cl.get("head")]
        out: list[str] = []
        for n in order:
            ip = (nm.get(n) or {}).get("ip")
            if n == cl.get("head") and not _is_ip(ip):
                ip = (cl.get("api") or {}).get("host")
            if _is_ip(ip) and str(ip) not in out:
                out.append(str(ip))
        return out

    def precheck(self) -> str | None:
        if not os.path.isfile(self.ssh_key):
            return f"нет ключа SSH контроллера {self.ssh_key} — он создаётся при первой загрузке контроллера"
        if not os.path.isfile(self.known_hosts):
            return (f"нет файла известных ключей узлов {self.known_hosts} (его ведёт развёртывание) — без него "
                    f"подключение по SSH со строгой проверкой ключей невозможно")
        return None

    def ssh(self, host: str, command: tuple[str, ...] | list[str], timeout: float) -> tuple[int, str, str]:
        argv = ssh_argv(host, command, key=self.ssh_key, known_hosts=self.known_hosts,
                        connect_timeout=self.connect_timeout)
        try:
            return self.run(argv, timeout)
        except Exception as exc:  # noqa: BLE001 - an injected runner must not break a page
            return 1, "", str(exc)

    def ssh_error(self, host: str, rc: int, err: str, what: str = "tulpar node-report --dump") -> str:
        """Russian text of a failed SSH command."""
        low = (err or "").lower()
        hint = _tail(err)
        if rc == 124 or "превышено время" in low:
            return f"узел {host}: «{what}» не ответила за {self.ssh_timeout:.0f} с"
        if "host key verification failed" in low or "remote host identification has changed" in low \
                or "no matching host key" in low or "host key for" in low:
            return (f"узел {host}: ключ SSH узла не совпадает с записью в {self.known_hosts} или узла нет в этом "
                    f"файле — подключение отклонено (строгая проверка ключей узлов)")
        if "permission denied" in low:
            return (f"узел {host}: ключ контроллера {self.ssh_key} не принят (Permission denied) — его открытая "
                    f"часть должна быть в /root/.ssh/authorized_keys узла")
        if "connection refused" in low:
            return f"узел {host}: подключение по SSH отклонено (порт 22 закрыт)"
        if "timed out" in low or "no route to host" in low or "network is unreachable" in low \
                or "connection closed" in low or "connection reset" in low:
            return f"узел {host}: недоступен по SSH ({hint})"
        if rc == 127 and "на контроллере нет программы" in low:
            return f"{hint} (пакет openssh-client)"
        if rc == 127:
            return (f"узел {host}: нет команды «{what.split(' --')[0]}» — обновите пакет tulpar на узлах "
                    f"кластера до версии со stage 2")
        if rc == 255:
            return f"узел {host}: ошибка SSH: {hint}" if hint else f"узел {host}: ошибка SSH"
        return f"узел {host}: «{what}» завершилась с кодом {rc}: {hint}" if hint else \
            f"узел {host}: «{what}» завершилась с кодом {rc}"

    def remote(self, cfg: dict, name: str) -> dict:
        res = self._result(cfg, name, "ssh")
        hosts = self.hosts(cfg, name)
        if not hosts:
            res["error"] = "в seed нет IP-адресов узлов кластера"
            return res
        pre = self.precheck()
        if pre:
            res["error"] = pre
            return res
        errors: list[str] = []
        for host in hosts[:REMOTE_TRIES]:
            rc, out, err = self.ssh(host, DUMP_CMD, self.ssh_timeout)
            if rc == 0:
                if len(out) > MAX_DUMP:
                    errors.append(f"узел {host}: ответ «tulpar node-report --dump» больше 64 МиБ")
                    break
                try:
                    nodes = parse_dump(out)
                except ValueError:  # json.JSONDecodeError is a ValueError
                    errors.append(f"узел {host}: ответ «tulpar node-report --dump» не в формате отчётов узлов")
                    break
                for n in res["nodes"]:
                    if n in nodes:
                        res["nodes"][n] = nodes[n]
                res.update(ok=True, host=host, error=None)
                return res
            errors.append(self.ssh_error(host, rc, err))
            if rc != 255:  # the node answered (or hung): another node of the cluster would not do better
                break
        res["error"] = errors[0] + ("; пробовали также: " + "; ".join(errors[1:]) if len(errors) > 1 else "")
        return res

    def exec_on(self, cfg: dict, node: str, command: tuple[str, ...] | list[str],
                timeout: float) -> tuple[int, str, str, str]:
        """Run a fixed command on a node of the model: the controller locally, other nodes over SSH (as root).
        Returns ``(rc, stdout, stderr, where)`` with ``where`` = ``LOCAL`` or the node's address."""
        n = topology.node_map(cfg).get(node)
        if n is None:
            return 2, "", f"узел {node} не описан в seed", node
        if node == cfg.get("controller"):
            try:
                rc, out, err = self.run(list(command), timeout)
            except Exception as exc:  # noqa: BLE001
                rc, out, err = 1, "", str(exc)
            return rc, out, err, LOCAL
        ip = n.get("ip")
        if not _is_ip(ip):
            return 2, "", f"у узла {node} нет IP-адреса в seed", node
        pre = self.precheck()
        if pre:
            return 255, "", pre, str(ip)
        rc, out, err = self.ssh(str(ip), command, timeout)
        return rc, out, err, str(ip)


# --- SAN -----------------------------------------------------------------------------------------------------

def seed_san(cfg: dict | None) -> dict:
    """``storage.san`` of the resolved model with defaults; every LUN has ``cluster`` and ``nodes``."""
    san = dict(((cfg or {}).get("storage") or {}).get("san") or {})
    names = topology.cluster_names(cfg)
    luns = []
    for raw in san.get("luns") or []:
        if not isinstance(raw, dict) or not raw.get("wwid"):
            continue
        lun = dict(raw)
        lun["cluster"] = lun.get("cluster") or (names[0] if names else None)
        if not lun.get("nodes"):
            lun["nodes"] = list((topology.cluster(cfg, lun["cluster"]) or {}).get("nodes") or [])
        lun.setdefault("content", ["images", "rootdir"])
        luns.append(lun)
    try:
        min_paths = max(1, int(san.get("min_paths") or 2))
    except (TypeError, ValueError):
        min_paths = 2
    return {"boot_multipath": str(san.get("boot_multipath") or "auto"), "min_paths": min_paths, "luns": luns}


def seed_storage(cfg: dict | None) -> dict:
    st = (cfg or {}).get("storage") or {}
    iscsi = st.get("iscsi") or {}
    return {"san": seed_san(cfg),
            "iscsi": {"initiator_prefix": iscsi.get("initiator_prefix"),
                      "targets": [t for t in iscsi.get("targets") or [] if isinstance(t, dict)]},
            "nvmeof": {"targets": [t for t in (st.get("nvmeof") or {}).get("targets") or [] if isinstance(t, dict)]}}


def short_wwid(wwid: str) -> str:
    w = str(wwid or "")
    return w if len(w) <= 20 else f"{w[:8]}…{w[-8:]}"


def lun_name(lun: dict) -> str:
    alias = lun.get("alias")
    return f"{alias} ({short_wwid(lun['wwid'])})" if alias else short_wwid(lun["wwid"])


def fmt_wwn(v: Any) -> str:
    """``0x21000024ff7a1b2c`` → ``21:00:00:24:ff:7a:1b:2c`` (the format zoning tools and LUN masking accept)."""
    s = str(v or "").strip().lower()
    h = s[2:] if s.startswith("0x") else s.replace(":", "").replace("-", "")
    if len(h) == 16 and all(c in "0123456789abcdef" for c in h):
        return ":".join(h[i:i + 2] for i in range(0, 16, 2))
    return str(v or "")


def path_row(p: dict) -> dict:
    state = str(p.get("state") or "unknown").lower()
    dm = str(p.get("dm_state") or "").lower() or None
    failed = state in FAILED_STATES or dm == "failed"
    return {"dev": str(p.get("dev") or "—"), "hctl": str(p.get("hctl") or ""), "state": state, "dm_state": dm,
            "priority": p.get("priority"), "group": p.get("group"), "failed": failed,
            "usable": not failed and state in USABLE_STATES}


def lun_row(lun: dict, min_paths: int) -> dict:
    """One LUN as one node sees it, with path health (``degraded``, ``severity``, Russian ``reasons``)."""
    paths = [path_row(p) for p in lun.get("paths") or [] if isinstance(p, dict)]
    usable = sum(1 for p in paths if p["usable"])
    failed = [p for p in paths if p["failed"]]
    multipath = bool(lun.get("multipath"))
    reasons: list[str] = []
    if multipath:
        if usable < min_paths:
            reasons.append(f"рабочих путей {usable} из {len(paths)} (нужно не меньше {min_paths})" if usable
                           else f"нет ни одного рабочего пути (путей {len(paths)})")
        if failed:
            reasons.append("отказ: " + ", ".join(f"{p['dev']}" + (f" [{p['hctl']}]" if p["hctl"] else "") +
                                                 f" — {p['state'] if p['state'] in FAILED_STATES else 'failed'}"
                                                 for p in failed))
    degraded = bool(reasons)
    try:
        size = int(lun.get("size_bytes") or 0)
    except (TypeError, ValueError):
        size = 0
    in_use = str(lun.get("in_use") or "unknown")
    transport = str(lun.get("transport") or "unknown")
    return {"wwid": str(lun.get("wwid")), "alias": lun.get("alias") or None, "vendor": str(lun.get("vendor") or ""),
            "product": str(lun.get("product") or ""), "size_bytes": size, "transport": transport,
            "transport_title": TRANSPORTS.get(transport, transport), "multipath": multipath,
            "dm": lun.get("dm") or None, "paths": paths, "usable": usable, "total": len(paths), "failed": len(failed),
            "boot": bool(lun.get("boot")), "in_use": in_use, "in_use_title": in_use_title(in_use),
            "hwtable": lun.get("hwtable") or None, "alua": lun.get("alua"), "degraded": degraded,
            "severity": ("critical" if usable == 0 else "warning") if degraded else None, "reasons": reasons}


def in_use_title(v: str) -> str:
    if v == "lvm:-":
        return "метка LVM, VG не определена"
    if v == "lvm:pve":       # the node's own volume group, as the installer of the platform made it
        return "LVM, системная группа томов узла"
    if v.startswith("lvm:"):
        return f"LVM, VG {v[4:]}"
    if v.startswith("fs:"):
        return f"файловая система {v[3:]}"
    return IN_USE.get(v, v)


def boot_view(b: Any) -> dict | None:
    if not isinstance(b, dict):
        return None
    state = str(b.get("state") or "not-applicable")
    on_san, mp = bool(b.get("on_san")), bool(b.get("multipath"))
    problem = "critical" if state == "failed" else ("warning" if on_san and not mp else None)
    return {"on_san": on_san, "multipath": mp, "wwid": b.get("wwid") or None, "state": state,
            "detail": str(b.get("detail") or ""), "badge": BOOT_STATES.get(state, ("muted", state)),
            "problem": problem}


def fc_view(h: dict) -> dict:
    state = str(h.get("state") or "unknown")
    return {"host": str(h.get("host") or "—"), "wwpn": fmt_wwn(h.get("wwpn")), "wwpn_raw": str(h.get("wwpn") or ""),
            "wwnn": fmt_wwn(h.get("wwnn")), "state": state, "speed": str(h.get("speed") or ""),
            "online": state.strip().lower() == "online", "port_type": h.get("port_type") or None,
            "fabric": fmt_wwn(h.get("fabric_name") or h.get("fabric")) if h.get("fabric_name") or h.get("fabric")
            else None,
            "model": h.get("model") or None, "driver": h.get("driver") or None}


def san_view(doc: dict | None, min_paths: int = 2) -> dict | None:
    """Normalized san.json of one node (None without a report)."""
    if not isinstance(doc, dict):
        return None
    iscsi = doc.get("iscsi") if isinstance(doc.get("iscsi"), dict) else {}
    nvme = doc.get("nvme") if isinstance(doc.get("nvme"), dict) else {}
    sessions = [{"target": str(s.get("target") or ""), "portal": str(s.get("portal") or ""),
                 "state": str(s.get("state") or "unknown"),
                 "ok": str(s.get("state") or "").upper() == "LOGGED_IN"}
                for s in iscsi.get("sessions") or [] if isinstance(s, dict)]
    subs = []
    for s in nvme.get("subsystems") or []:
        if isinstance(s, dict):
            ps = [{"address": str(p.get("address") or ""), "state": str(p.get("state") or "unknown"),
                   "ok": str(p.get("state") or "").lower() == "live"} for p in s.get("paths") or []
                  if isinstance(p, dict)]
            subs.append({"nqn": str(s.get("nqn") or ""), "paths": ps})
    luns = [lun_row(x, min_paths) for x in doc.get("luns") or [] if isinstance(x, dict) and x.get("wwid")]
    return {"luns": luns, "boot": boot_view(doc.get("boot")),
            "fc": [fc_view(h) for h in doc.get("fc_hosts") or [] if isinstance(h, dict)],
            "iscsi": {"initiator": iscsi.get("initiator") or None, "sessions": sessions},
            "nvme": {"hostnqn": nvme.get("hostnqn") or None, "subsystems": subs},
            "errors": [str(e)[:300] for e in doc.get("errors") or [] if e] if isinstance(doc.get("errors"), list)
            else []}


SEVERITY = {None: 0, "warning": 1, "critical": 2}


def cluster_luns(views: dict[str, dict | None], seed_luns: list[dict]) -> list[dict]:
    """LUNs of one cluster aggregated by WWID over its nodes (``views``: node → :func:`san_view` | None) and joined
    with the seed LUNs of that cluster. Problems first."""
    rows: dict[str, dict] = {}
    for node, v in views.items():
        for lun in (v or {}).get("luns") or []:
            r = rows.setdefault(lun["wwid"], {"wwid": lun["wwid"], "alias": None, "vendor": "", "product": "",
                                              "size_bytes": 0, "transport": lun["transport"],
                                              "transport_title": lun["transport_title"], "alua": None,
                                              "hwtable": None, "nodes": [], "boot": False, "seed": None})
            for k in ("alias", "vendor", "product", "size_bytes", "hwtable"):
                if not r[k] and lun[k]:
                    r[k] = lun[k]
            if r["alua"] is None and lun["alua"] is not None:
                r["alua"] = bool(lun["alua"])
            r["boot"] = r["boot"] or lun["boot"]
            r["nodes"].append(dict(lun, node=node))
    for s in seed_luns:
        r = rows.setdefault(s["wwid"], {"wwid": s["wwid"], "alias": s.get("alias"), "vendor": "", "product": "",
                                        "size_bytes": 0, "transport": "unknown",
                                        "transport_title": TRANSPORTS["unknown"], "alua": None, "hwtable": None,
                                        "nodes": [], "boot": False, "seed": None})
        r["seed"] = s
        r["alias"] = r["alias"] or s.get("alias")
    out = []
    for r in rows.values():
        seen = {n["node"] for n in r["nodes"]}
        r["degraded"] = any(n["degraded"] for n in r["nodes"])
        r["severity"] = max((n["severity"] for n in r["nodes"]), key=lambda s: SEVERITY[s], default=None)
        r["in_use"] = sorted({n["in_use"] for n in r["nodes"]})
        r["in_use_titles"] = [in_use_title(x) for x in r["in_use"]]
        vg = next((x[4:] for x in r["in_use"] if x.startswith("lvm:") and x != "lvm:-"), None)
        r["vg"] = (r["seed"] or {}).get("vg") or vg
        r["storage"] = (r["seed"] or {}).get("storage_id")
        want = (r["seed"] or {}).get("nodes") or []
        r["missing_on"] = [n for n in want if n not in seen and views.get(n) is not None]
        r["not_found"] = bool(r["seed"]) and not r["nodes"]
        r["problem"] = r["degraded"] or bool(r["missing_on"]) or r["not_found"]
        r["paths_ok"] = sum(n["usable"] for n in r["nodes"])
        r["paths_total"] = sum(n["total"] for n in r["nodes"])
        out.append(r)
    return sorted(out, key=lambda r: (not r["problem"], -SEVERITY[r["severity"]], not r["boot"],
                                      str(r["alias"] or "~"), r["wwid"]))


# --- hardware ---------------------------------------------------------------------------------------------------

def _first(d: dict, *keys: str, default: Any = None) -> Any:
    for k in keys:
        v = d.get(k)
        if v not in (None, "", [], {}):
            return v
    return default


def _int(v: Any) -> int | None:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _list(v: Any) -> list:
    if isinstance(v, list):
        return v
    if isinstance(v, dict):
        return [dict(x, name=k) if isinstance(x, dict) and "name" not in x else x for k, x in v.items()]
    return []


_CLASS_RE = re.compile(r"\[([0-9a-fA-F]{4})\]")
HINT_NET = ("Драйвер сетевой карты не загружен: проверьте «lspci -nnk -s {slot}» и журнал ядра (dmesg). Для новых "
            "моделей может понадобиться более новое ядро EVI (opt-in kernel) или более новый пакет "
            "микропрограмм узла.")
HINT_STORAGE = ("Контроллер хранения без драйвера: диски и LUN за ним не видны. Сверьте модель со списком "
                "поддерживаемых ядром EVI (qla2xxx, lpfc, mpt3sas, megaraid_sas, nvme …), обновите микропрограмму "
                "контроллера и пакет микропрограмм узла.")
HINT_OTHER = ("Устройство без драйвера ядра. Если оно сознательно не используется, замечание можно не учитывать "
              "(или выключить оповещения об оборудовании в «Настройках»); иначе проверьте «lspci -nnk -s {slot}» "
              "и журнал ядра.")
HINT_FIRMWARE = ("Ядро не смогло загрузить микропрограмму устройства: обновите (или переустановите) пакет "
                 "микропрограмм узла из репозитория обновлений EVI, проверьте наличие файла в /lib/firmware и "
                 "перезагрузите узел (или перезагрузите модуль драйвера).")


def pci_class(p: dict) -> str:
    cid = str(_first(p, "class_id", "class_code", "classid", default="") or "").lower().removeprefix("0x")
    if len(cid) >= 4 and all(c in "0123456789abcdef" for c in cid[:4]):
        return cid[:4]
    m = _CLASS_RE.search(str(p.get("class") or ""))
    return m.group(1).lower() if m else ""


def missing_hint(cls: str, slot: str) -> str:
    if cls.startswith("02"):
        return HINT_NET.format(slot=slot)
    if cls.startswith("01") or cls == "0c04":
        return HINT_STORAGE
    return HINT_OTHER.format(slot=slot)


def pci_row(p: dict) -> dict:
    """One PCI device; ``missing`` — no driver bound although the device needs one (``needs_driver`` of
    hardware.json; without it: storage, network and FC controllers need a driver)."""
    slot = str(_first(p, "slot", "address", "bdf", "pci", default="—"))
    cls = pci_class(p)
    vid, did = _first(p, "vendor_id", "vendorid"), _first(p, "device_id", "deviceid")
    driver = _first(p, "driver", "kernel_driver", "driver_in_use")
    modules = _first(p, "modules", "kernel_modules", default=[])
    if isinstance(modules, str):
        modules = [m.strip() for m in modules.replace(",", " ").split() if m.strip()]
    needs = bool(p["needs_driver"]) if "needs_driver" in p else (cls.startswith(("01", "02")) or cls == "0c04")
    return {"slot": slot, "class": str(_CLASS_RE.sub("", str(p.get("class") or p.get("class_name") or "")).strip()),
            "class_id": cls, "vendor": str(_first(p, "vendor", "vendor_name", default="")),
            "device": str(_first(p, "device", "device_name", "name", "description", default="")),
            "ids": f"{vid}:{did}" if vid and did else "", "driver": str(driver) if driver else None,
            "modules": [str(m) for m in modules] if isinstance(modules, list) else [],
            "missing": bool(p.get("missing_driver")) or (not driver and needs),
            "no_driver_reason": p.get("no_driver_reason") or None, "vf": bool(p.get("vf")),
            "numa_node": p.get("numa_node"), "iommu_group": p.get("iommu_group"), "hint": p.get("hint") or None}


def _rings(n: dict) -> dict:
    """``{"rx", "tx", "rx_max", "tx_max"}`` from ``rings: {rx, rx_max, tx, tx_max}`` or
    ``rings: {current: {rx, tx}, max: {rx, tx}}``."""
    rings = n.get("rings") if isinstance(n.get("rings"), dict) else {}
    if isinstance(rings.get("current"), dict) or isinstance(rings.get("max"), dict):
        cur, mx = rings.get("current") or {}, rings.get("max") or {}
        raw = {"rx": cur.get("rx"), "tx": cur.get("tx"), "rx_max": mx.get("rx"), "tx_max": mx.get("tx")}
    else:
        raw = {k: rings.get(k) for k in ("rx", "tx", "rx_max", "tx_max")}
    return {k: _int(v) for k, v in raw.items()}


def _missing_rows(doc: dict, pci: list[dict]) -> list[dict]:
    """Devices without a needed driver: ``problems`` (kind missing_driver, Russian text and hint of the node), else
    ``missing_drivers``, else the PCI devices that need a driver and have none."""
    rows = []
    if isinstance(doc.get("problems"), list):
        by_slot = {p["slot"]: p for p in pci}
        for x in doc["problems"]:
            if isinstance(x, dict) and x.get("kind") == "missing_driver":
                slot = str(x.get("slot") or "—")
                p = by_slot.get(slot) or pci_row({"slot": slot, "device": x.get("device")})
                name = " ".join(v for v in (p["class"], p["vendor"], p["device"]) if v).strip()
                rows.append({"slot": slot, "name": str(x.get("device") or name or "устройство PCI"), "ids": p["ids"],
                             "class_id": p["class_id"], "text": str(x.get("text") or ""),
                             "reason": x.get("reason") or None, "driver": x.get("driver") or None,
                             "hint": str(x.get("hint") or missing_hint(p["class_id"], slot))})
        return rows
    source = [pci_row(m) for m in _list(doc.get("missing_drivers")) if isinstance(m, dict)] \
        if "missing_drivers" in doc else [p for p in pci if p["missing"]]
    for p in source:
        rows.append({"slot": p["slot"], "name": " ".join(v for v in (p["class"], p["vendor"], p["device"])
                                                         if v).strip() or "устройство PCI",
                     "ids": p["ids"], "class_id": p["class_id"], "text": "", "reason": None, "driver": None,
                     "hint": str(p.get("hint") or missing_hint(p["class_id"], p["slot"]))})
    return rows


def _firmware_rows(doc: dict) -> list[dict]:
    """Firmware load errors: ``problems`` (kind firmware_error) joined with ``firmware_errors`` for the kernel log
    line, else ``firmware_errors`` alone."""
    fe = doc.get("firmware_errors")
    if fe is None and isinstance(doc.get("firmware"), dict):
        fe = doc["firmware"].get("errors")
    raw = [f if isinstance(f, dict) else {"message": str(f)} for f in _list(fe)]
    if isinstance(doc.get("problems"), list):
        out = []
        for x in doc["problems"]:
            if isinstance(x, dict) and x.get("kind") == "firmware_error":
                line = next((f for f in raw if (x.get("file") and f.get("file") == x.get("file"))
                             or (x.get("device") and f.get("device") == x.get("device"))), {})
                out.append({"text": str(x.get("text") or line.get("message") or "ошибка загрузки микропрограммы"),
                            "message": line.get("message") or None, "file": x.get("file") or line.get("file"),
                            "driver": x.get("driver") or line.get("driver"),
                            "device": x.get("device") or line.get("device"), "reason": x.get("reason") or None,
                            "count": line.get("count"), "hint": str(x.get("hint") or HINT_FIRMWARE)})
        return out
    return [{"text": str(_first(f, "message", "text", "line", "error", default="ошибка загрузки микропрограммы")),
             "message": None, "file": f.get("file") or f.get("firmware") or None,
             "driver": f.get("driver") or f.get("module") or None, "device": f.get("device") or f.get("slot") or None,
             "reason": None, "count": f.get("count"), "hint": str(f.get("hint") or HINT_FIRMWARE)} for f in raw]


def hardware_view(doc: dict | None, san_doc: dict | None = None) -> dict | None:
    """Normalized hardware.json of one node (FC ports, IQN and hostnqn fall back to san.json)."""
    if not isinstance(doc, dict) and not isinstance(san_doc, dict):
        return None
    doc = doc if isinstance(doc, dict) else {}
    san = san_doc if isinstance(san_doc, dict) else {}
    cpu = doc.get("cpu") if isinstance(doc.get("cpu"), dict) else {}
    mem = doc.get("memory") if isinstance(doc.get("memory"), dict) else (
        doc.get("ram") if isinstance(doc.get("ram"), dict) else {})
    numa_raw = mem.get("numa") if isinstance(mem.get("numa"), list) else doc.get("numa")
    numa = _list(numa_raw.get("nodes") if isinstance(numa_raw, dict) else numa_raw)
    pci = [pci_row(p) for p in _list(_first(doc, "pci", "pci_devices", "devices", default=[])) if isinstance(p, dict)]
    missing = _missing_rows(doc, pci)
    missing_slots = {m["slot"] for m in missing}
    for p in pci:
        p["missing"] = p["slot"] in missing_slots
    nics = []
    for n in _list(_first(doc, "nics", "network", "interfaces", default=[])):
        if not isinstance(n, dict):
            continue
        ring = _rings(n)
        speed = _int(_first(n, "speed_mbps", "speed"))
        link = n.get("link", n.get("carrier"))
        low = any(ring[d] and ring[f"{d}_max"] and ring[d] < ring[f"{d}_max"] for d in ("rx", "tx"))
        nics.append({"name": str(_first(n, "name", "ifname", "iface", default="—")),
                     "driver": _first(n, "driver"), "version": _first(n, "driver_version", "version"),
                     "firmware": _first(n, "firmware", "firmware_version", "fw_version"),
                     "bus": _first(n, "bus", "bus_info", "pci", "pci_slot", "slot"), "mac": _first(n, "mac", "address"),
                     "model": _first(n, "model"), "master": _first(n, "master"),
                     "speed_mbps": speed if speed and speed > 0 else None,
                     "max_speed_mbps": _int(n.get("max_speed_mbps")),
                     "link": None if link is None else bool(link), "mtu": _int(n.get("mtu")), "rings": ring,
                     "rings_low": low, "vf": bool(n.get("vf"))})
    disks = []
    for d in _list(_first(doc, "disks", "block", default=[])):
        if isinstance(d, dict):
            rot = d.get("rotational", d.get("rota"))
            disks.append({"name": str(_first(d, "name", "dev", default="—")), "model": _first(d, "model"),
                          "size_bytes": _int(_first(d, "size_bytes", "size")) or 0,
                          "rotational": None if rot is None else bool(int(rot) if str(rot).isdigit() else rot),
                          "scheduler": _first(d, "scheduler"), "transport": _first(d, "transport", "tran"),
                          "serial": _first(d, "serial"), "wwn": _first(d, "wwn"),
                          "multipath_member": bool(d.get("multipath_member"))})
    fc_src = doc.get("fc_hosts") if doc.get("fc_hosts") is not None else san.get("fc_hosts")
    iscsi = doc.get("iscsi") if isinstance(doc.get("iscsi"), dict) and doc["iscsi"].get("initiator") else (
        san.get("iscsi") if isinstance(san.get("iscsi"), dict) else {})
    nvme = doc.get("nvme") if isinstance(doc.get("nvme"), dict) and doc["nvme"].get("hostnqn") else (
        san.get("nvme") if isinstance(san.get("nvme"), dict) else {})
    total_mem = _int(_first(mem, "total_bytes", "total", "size_bytes")) or _int(doc.get("mem_total_bytes"))
    kernel = doc.get("kernel")
    complete = doc.get("complete") if isinstance(doc.get("complete"), dict) else {}
    iommu = cpu.get("iommu") if isinstance(cpu.get("iommu"), dict) else {}
    cpufreq = cpu.get("cpufreq") if isinstance(cpu.get("cpufreq"), dict) else None
    return {
        "cpu": {"model": _first(cpu, "model", "model_name", "name"), "sockets": _int(_first(cpu, "sockets")),
                "cores": _int(_first(cpu, "cores", "cores_total")),
                "threads": _int(_first(cpu, "threads", "cpus", "logical")),
                "mhz": _int(_first(cpu, "mhz", "max_mhz")), "vendor": _first(cpu, "vendor"),
                "virtualization": _first(cpu, "virtualization"), "kvm": cpu.get("kvm"),
                "iommu": bool(iommu.get("enabled")) if iommu else None,
                "governors": (cpufreq or {}).get("governors") or [], "cpufreq_driver": (cpufreq or {}).get("driver")},
        "memory": {"total_bytes": total_mem, "dimms": _int(_first(mem, "dimms", "modules")),
                   "swap_bytes": _int(mem.get("swap_bytes")),
                   "hugepages": _first(mem, "hugepages_total", "hugepages")},
        "numa": [{"node": _first(x, "node", "id", "name", default=i), "cpus": _first(x, "cpus", "cpulist"),
                  "memory_bytes": _int(_first(x, "total_bytes", "memory_bytes", "mem_total", "size_bytes", "memory"))}
                 for i, x in enumerate(numa) if isinstance(x, dict)],
        "pci": pci, "missing": missing, "firmware": _firmware_rows(doc), "nics": nics, "disks": disks,
        "fc": [fc_view(h) for h in _list(fc_src) if isinstance(h, dict)],
        "iqn": iscsi.get("initiator") or doc.get("iscsi_initiator") or None,
        "hostnqn": nvme.get("hostnqn") or doc.get("nvme_hostnqn") or None,
        "kernel": (kernel.get("release") if isinstance(kernel, dict) else kernel) or doc.get("kernel_release"),
        # a check never passes on missing data: HW alerts keep their state while these sources are incomplete
        "pci_complete": complete.get("pci", True) is not False,
        "kernel_log_complete": complete.get("kernel_log", True) is not False,
        "errors": [str(e)[:300] for e in doc.get("errors") or [] if e] if isinstance(doc.get("errors"), list)
        else [],
        "system": system_view(doc.get("system")),
    }


SYSTEM_KEYS = ("vendor", "product", "version", "family", "sku", "board_vendor", "board")


def system_view(raw: Any) -> dict | None:
    """1.52.0: the server's maker and model as its report says them (DMI, ``tulpar.hardware``): the known keys only,
    texts at most 128 characters, the chassis type a number; no report of it — ``None``."""
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {k: (str(raw[k])[:128] if raw.get(k) not in (None, "") else None) for k in SYSTEM_KEYS}
    ct = raw.get("chassis_type")
    out["chassis_type"] = ct if isinstance(ct, int) and not isinstance(ct, bool) else (
        int(ct) if isinstance(ct, str) and ct.isdigit() else None)
    return out


# --- tuning ----------------------------------------------------------------------------------------------------

def tuning_value(v: Any) -> str | None:
    """Short text of a rule value as the node reports it: a string or number, a bool (kernel command line), a list
    (CPU governors) or a mapping target → value (sysctl/module parameter, disk → scheduler, NIC → rings)."""
    if v is None:
        return None
    if isinstance(v, bool):
        return "да" if v else "нет"
    if isinstance(v, dict):
        text = ", ".join(f"{k} = {'?' if x is None else tuning_value(x)}" for k, x in v.items())
    elif isinstance(v, (list, tuple)):
        text = ", ".join("?" if x is None else str(x) for x in v)
    else:
        text = str(v)
    return text[:300] or None


def tuning_change(current: Any, desired: Any) -> str | None:
    """«current → wanted» of a rule that is not applied; per target for mappings
    («vm.swappiness: 60 → 10», «nvme0n1: mq-deadline → none», «ens1f0: 2048/2048 → 8160/8160»)."""
    if current is None and desired is None:
        return None
    if isinstance(current, dict):
        want = desired if isinstance(desired, dict) else {k: desired for k in current}
        keys = list(dict.fromkeys([*current, *want]))
        parts = [f"{k}: {tuning_value(current.get(k)) or '?'} → {tuning_value(want.get(k)) or '?'}" for k in keys]
        differ = [p for k, p in zip(keys, parts, strict=True) if current.get(k) != want.get(k)]
        return "; ".join(differ or parts)[:300] or None
    return f"{tuning_value(current) or '—'} → {tuning_value(desired) or '—'}"[:300]


def tuning_status(raw: Any) -> str:
    return TUNING_STATUS.get(str(raw or "").strip().lower(), "unknown")


def tuning_view(doc: dict | None) -> dict | None:
    """Normalized tuning.json of one node (``tulpar.tuning.status()``)."""
    if not isinstance(doc, dict):
        return None
    raw = _first(doc, "rules", "results", "statuses", default=[])
    items = [dict(v, id=k) if isinstance(v, dict) and "id" not in v else v for k, v in raw.items()] \
        if isinstance(raw, dict) else raw if isinstance(raw, list) else []
    rules = []
    for r in items:
        if not isinstance(r, dict) or not r.get("id"):
            continue
        st = tuning_status(r.get("status"))
        prof = r.get("profiles")
        cur, want = _first(r, "current", "actual", "value"), _first(r, "wanted", "desired", "expected", "target")
        rules.append({"id": str(r["id"]), "title": str(r.get("title") or r.get("name") or ""),
                      "description": str(_first(r, "why", "description", default="")), "status": st,
                      "raw_status": str(r.get("status") or ""),
                      "reason": str(_first(r, "reason", "detail", "message", default="")),
                      "current": tuning_value(cur), "desired": tuning_value(want),
                      "change": tuning_change(cur, want) if st in PENDING else None,
                      "reboot": bool(r.get("reboot")), "enabled": r.get("enabled"),
                      "profiles": [str(x) for x in prof] if isinstance(prof, list) else None,
                      "kind": r.get("kind") or None, "risk": r.get("risk") or None, "badge": TUNING_BADGE[st]})
    return {"profile": doc.get("profile"), "managed": doc.get("managed"), "rules": rules,
            "reboot_required": bool(doc.get("reboot_required")), "activated": doc.get("activated"),
            "errors": [str(e)[:300] for e in doc.get("errors") or [] if e] if isinstance(doc.get("errors"), list)
            else []}


def _tuning_module():
    try:
        return importlib.import_module("tulpar.tuning")
    except Exception:  # noqa: BLE001 - optional module of the node side
        return None


def tuning_catalog() -> list[dict] | None:
    """Rules of ``tulpar.tuning.rules()`` (node side) as ``[{"id", "title", "description", "profiles", "reboot",
    "risk"}]``; None when that module is not available."""
    mod = _tuning_module()
    try:
        raw = mod.rules() if mod is not None else None
    except Exception:  # noqa: BLE001 - a broken rules file must not break the page
        raw = None
    if raw is None:
        return None
    items = list(raw.values()) if isinstance(raw, dict) else list(raw or [])
    out = []
    for r in items:
        get = r.get if isinstance(r, dict) else (lambda k, d=None, _r=r: getattr(_r, k, d))
        rid = get("id")
        if not rid:
            continue
        prof = get("profiles") or get("profile") or []
        out.append({"id": str(rid), "title": str(get("title") or get("name") or rid),
                    "description": str(get("why") or get("description") or get("desc") or ""),
                    "profiles": [str(p) for p in ([prof] if isinstance(prof, str) else list(prof))],
                    "reboot": bool(get("reboot")), "risk": get("risk") or None})
    return out


def profile_texts() -> dict[str, tuple[str, str]]:
    """``{profile: (title, description)}`` — ``tulpar.tuning.profiles()`` when available, else the console's."""
    out = dict(PROFILES)
    mod = _tuning_module()
    try:
        raw = mod.profiles() if mod is not None and hasattr(mod, "profiles") else {}
    except Exception:  # noqa: BLE001
        raw = {}
    for k, v in (raw or {}).items():
        if k in out and isinstance(v, dict) and v.get("title"):
            out[k] = (str(v["title"]), " ".join(str(v.get("description") or out[k][1]).split()))
    return out


def seed_tuning(cfg: dict | None) -> dict:
    t = (cfg or {}).get("tuning") or {}
    profile = str(t.get("profile") or "balanced")
    return {"profile": profile if profile in PROFILES else "balanced",
            "enable": [str(x) for x in t.get("enable") or []], "disable": [str(x) for x in t.get("disable") or []]}


# --- fabric (stage 3) --------------------------------------------------------------------------------------------

FABRIC_DOC = "docs/ru/FABRIC.md"
PROTOCOLS = {"wireguard": "WireGuard (шифрованные туннели между узлами)",
             "openfabric": "OpenFabric (маршрутизируемая сеть ЦОД)", "ospf": "OSPF (маршрутизируемая сеть ЦОД)",
             "bgp": "BGP (маршрутизируемая сеть ЦОД)"}
IFACE_DOWN = {"down", "lowerlayerdown", "notpresent", "missing", "absent", "dormant"}
VNI_MAX = 16777215


def short_key(key: Any) -> str | None:
    """A WireGuard public key shortened for display (``xTIBA5rb…6xg=``). Private keys are never read."""
    s = str(key or "").strip()
    if not s:
        return None
    return s if len(s) <= 14 else f"{s[:8]}…{s[-4:]}"


def fmt_dur(seconds: Any) -> str:
    """«45 с», «12 мин», «3 ч 5 мин», «2 д 4 ч» (the same format as the pages)."""
    s = _int(seconds)
    if s is None or s < 0:
        return "—"
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return f"{d} д {h} ч"
    if h:
        return f"{h} ч {m} мин"
    return f"{m} мин" if m else f"{s} с"


def _epoch(v: Any) -> int | None:
    i = _int(v)
    return i if i is not None and i > 0 else None


def _strs(v: Any, limit: int = 64) -> list[str]:
    if isinstance(v, str):
        v = v.replace(",", " ").split()
    return [str(x)[:100] for x in v if x not in (None, "")][:limit] if isinstance(v, list) else []


def _flag(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower() if v is not None else ""
    if s in ("up", "true", "yes", "1", "on"):
        return True
    if s in ("down", "false", "no", "0", "off"):
        return False
    return None


def _ip_only(v: Any) -> str | None:
    """``10.250.1.1/32`` → ``10.250.1.1``."""
    s = str(v or "").strip().split("/")[0]
    return s[:64] or None


def _text(v: Any, limit: int = 100) -> str | None:
    return str(v)[:limit] if v not in (None, "") else None


def _section_available(sec: dict, items: str) -> bool | None:
    """``available`` of a bgp/evpn section; without the key: True when the section lists its items."""
    v = sec.get("available")
    if isinstance(v, bool):
        return v
    if v is None:
        return True if isinstance(sec.get(items), list) else None
    return bool(v)


def _wg_peer(p: dict, collected_ts: float | None, handshake_s: float) -> dict:
    hs = _epoch(p.get("latest_handshake"))
    age = max(0, int(collected_ts - hs)) if hs is not None and collected_ts is not None else None
    if hs is None:
        state = "never"
    elif age is None:
        state = "unknown"
    else:
        state = "up" if age <= handshake_s else "stale"
    ka = _int(p.get("keepalive"))
    return {"node": _text(p.get("node"), 63), "public_key": short_key(p.get("public_key")),
            "endpoint": _text(p.get("endpoint")), "allowed_ips": _strs(p.get("allowed_ips")),
            "latest_handshake": hs, "age_s": age, "rx_bytes": _int(p.get("rx_bytes")),
            "tx_bytes": _int(p.get("tx_bytes")), "keepalive": ka if ka and ka > 0 else None, "state": state,
            "up": state == "up"}


def _wg_iface(x: dict, collected_ts: float | None, handshake_s: float) -> dict:
    peers = [_wg_peer(p, collected_ts, handshake_s) for p in x.get("peers") or [] if isinstance(p, dict)]
    return {"iface": str(x.get("iface") or x.get("name") or "wg0")[:32], "up": _flag(x.get("up")),
            "listen_port": _int(x.get("listen_port")), "public_key": short_key(x.get("public_key")),
            "mtu": _int(x.get("mtu")), "peers": peers, "up_peers": sum(1 for p in peers if p["up"])}


def _bgp_peer(p: dict) -> dict:
    state = str(p.get("state") or "unknown")[:40]
    est = state.strip().lower() == "established"
    bfd = p.get("bfd")
    bfd = None if bfd in (None, "", "null") else str(bfd).strip().lower()[:20]
    return {"peer": _text(p.get("peer"), 64), "node": _text(p.get("node"), 63), "state": state, "established": est,
            "uptime_s": _int(p.get("uptime_s")) if est else None, "pfx_rcvd": _int(p.get("pfx_rcvd")), "bfd": bfd}


def _vni_row(x: dict) -> dict | None:
    vni = _int(x.get("vni"))
    if vni is None or not 0 < vni <= VNI_MAX:
        return None
    typ = str(x.get("type") or "").strip().upper()
    if typ not in ("L2", "L3"):
        typ = "L3" if x.get("vrf") and not x.get("vnet") else "L2"
    return {"vni": vni, "type": typ, "vnet": _text(x.get("vnet"), 32), "vrf": _text(x.get("vrf"), 32),
            "remote_vteps": _strs(x.get("remote_vteps")), "macs": _int(x.get("macs"))}


def _interfaces(raw: Any) -> list[dict]:
    """``{"wg0": "up", …}`` (or ``[{"name", "state"}]``) → ``[{"name", "state", "down"}]`` sorted by name."""
    items = raw.items() if isinstance(raw, dict) else (
        [(x.get("name") or x.get("ifname"), x.get("state") or x.get("operstate")) for x in raw if isinstance(x, dict)]
        if isinstance(raw, list) else [])
    out = []
    for name, state in items:
        if not name:
            continue
        st = ("up" if state else "down") if isinstance(state, bool) else str(state or "unknown").strip().lower()[:20]
        out.append({"name": str(name)[:32], "state": st, "down": st in IFACE_DOWN})
    return sorted(out, key=lambda x: x["name"])


def fabric_view(doc: dict | None, handshake_s: float = HANDSHAKE_S) -> dict | None:
    """Normalized fabric.json of one node (docs/STAGE3.md §4); None without a report.

    ``managed: False`` — the Tulpar fabric is not configured on the node (no sections). A section the node did not
    report is None (``wireguard`` — routed underlay; ``bgp``/``evpn`` with ``available: False`` — no frr/vtysh).
    A WireGuard peer is ``up`` with a handshake at most ``handshake_s`` before ``collected`` (the age is taken at
    collection time, so a report that was not rewritten is not mistaken for a dead tunnel), ``stale`` with an older
    one, ``never`` without any. Only public keys are read, shortened."""
    if not isinstance(doc, dict):
        return None
    cts = collected(doc)
    managed = doc.get("managed")
    managed = managed is True or (managed is None and isinstance(doc.get("fabric"), dict))
    fab = doc.get("fabric") if isinstance(doc.get("fabric"), dict) else {}
    proto = _text(fab.get("protocol"), 20)
    wg_raw = doc.get("wireguard")
    wg = [_wg_iface(x, cts, handshake_s) for x in wg_raw if isinstance(x, dict)] if isinstance(wg_raw, list) else None
    if not wg and proto and proto != "wireguard":  # a routed underlay reports «wireguard: []»
        wg = None
    b = doc.get("bgp") if isinstance(doc.get("bgp"), dict) else None
    bgp = None if b is None else {
        "available": _section_available(b, "peers"), "router_id": _text(b.get("router_id"), 64),
        "asn": _int(b.get("asn")), "error": _text(b.get("error"), 300),
        "peers": [_bgp_peer(p) for p in b.get("peers") or [] if isinstance(p, dict)]}
    e = doc.get("evpn") if isinstance(doc.get("evpn"), dict) else None
    vnis = [r for r in (_vni_row(x) for x in (e or {}).get("vnis") or [] if isinstance(x, dict)) if r]
    evpn = None if e is None else {"available": _section_available(e, "vnis"), "error": _text(e.get("error"), 300),
                                   "vnis": sorted(vnis, key=lambda r: (r["type"] != "L2", r["vni"]))}
    dr = doc.get("default_route") if isinstance(doc.get("default_route"), dict) else None
    default_route = None if dr is None else {
        "vrf": _text(dr.get("vrf"), 32), "present": dr["present"] if isinstance(dr.get("present"), bool) else None,
        "nexthops": _strs(dr.get("nexthops"), 8), "idle": dr.get("idle") is True}
    rp = doc.get("return_path") if isinstance(doc.get("return_path"), dict) else None
    return_path = None if rp is None else {
        "needed": rp.get("needed") is True, "iface": _text(rp.get("iface"), 16), "effective": _int(rp.get("effective"))}
    exit_node = fab.get("exit_node")
    return {"managed": managed, "collected": cts,
            "fabric": {"id": _text(fab.get("id"), 16), "protocol": proto,
                       "protocol_title": PROTOCOLS.get(proto or "", proto) if proto else None,
                       "loopback": _ip_only(fab.get("loopback")), "zone": _text(fab.get("zone"), 16),
                       "vrf": _text(fab.get("vrf"), 32),
                       "exit_node": exit_node if isinstance(exit_node, bool) else None},
            "wireguard": wg, "bgp": bgp, "evpn": evpn, "default_route": default_route, "return_path": return_path,
            "interfaces": _interfaces(doc.get("interfaces")),
            "errors": [str(x)[:300] for x in doc.get("errors") or [] if x] if isinstance(doc.get("errors"), list)
            else []}


def fabric_problems(v: dict | None) -> tuple[list[str], str | None]:
    """Problems one node reports about itself (Russian) and their severity: critical when the node is cut off from
    the fabric — no working tunnel or no established BGP session; warning otherwise. Problems that need the other
    nodes (missing VNIs and BGP sessions) come from :func:`fabric_cross`."""
    if not v or not v.get("managed"):
        return [], None
    out: list[str] = []
    peers = [p for i in v["wireguard"] or [] for p in i["peers"]]
    for i in v["wireguard"] or []:
        if i["up"] is False:
            out.append(f"интерфейс {i['iface']} не активен")
        for p in i["peers"]:
            who = p["node"] or p["endpoint"] or "?"
            if p["state"] == "stale":
                out.append(f"туннель с {who}: нет рукопожатия {fmt_dur(p['age_s'])}")
            elif p["state"] == "never":
                out.append(f"туннель с {who}: рукопожатий не было")
    crit = bool(peers) and not any(p["up"] for p in peers)
    b = v["bgp"]
    if b is not None:
        if b["available"] is not True:
            why = b["error"]
            out.append(f"BGP: нет данных — vtysh недоступен или FRR не запущен ({why})" if why else
                       "BGP: нет данных — vtysh недоступен или FRR не запущен")
        else:
            for p in b["peers"]:
                who = p["node"] or p["peer"] or "?"
                if not p["established"]:
                    out.append(f"BGP с {who}: {p['state']}")
                elif p["bfd"] == "down":
                    out.append(f"BFD с {who}: down")
            crit = crit or (bool(b["peers"]) and not any(p["established"] for p in b["peers"]))
    e = v["evpn"]
    if e is not None and e["available"] is not True:
        why = e["error"]
        out.append(f"EVPN: нет данных — vtysh недоступен или FRR не запущен ({why})" if why else
                   "EVPN: нет данных — vtysh недоступен или FRR не запущен")
    dr = v["default_route"]
    if dr is not None and dr["present"] is False and v["fabric"]["exit_node"] is not True:  # exit: main table
        out.append(f"нет маршрута по умолчанию в VRF {dr['vrf'] or v['fabric']['vrf'] or '?'} через узлы выхода: "
                   f"ВМ узла не выйдут во внешние сети")
    rp = v.get("return_path")
    if rp and rp["needed"] and rp["effective"] not in (None, 0):  # docs/ru/FABRIC.md §5
        out.append(f"фильтр обратного пути (rp_filter {rp['effective']}) на {rp['iface'] or 'мосту L3 VNI'}: "
                   "ответы ВМ, вернувшиеся через другой узел выхода, отбрасываются — примените SDN повторно")
    out += [f"интерфейс {i['name']}: {i['state']}" for i in v["interfaces"] if i["down"]]
    out += v["errors"]
    return out, ("critical" if crit else ("warning" if out else None))


def fabric_expected_vnis(model: dict | None) -> set[int] | None:
    """VNIs every node of the fabric must have — the fabric VNets and the zone's L3 VNI of :func:`seed_fabric` —
    or None when the model does not say (then every VNI another node has counts)."""
    if not model or not model.get("configured"):
        return None
    out = {v["vni"] for v in model.get("vnets") or [] if v.get("vni")}
    if model.get("vrf_vxlan"):
        out.add(model["vrf_vxlan"])
    return out or None


def fabric_cross(nodes: dict[str, dict | None], expected: set[int] | None = None) -> None:
    """Fill ``evpn.missing`` — VNIs other nodes of the cluster have and this one lacks
    (``[{"vni", "type", "vnet", "vrf", "on": [nodes]}]``), only the fabric's own VNIs when ``expected`` is known
    (VNIs of other EVPN zones or a VNet just removed from the seed are not the fabric's) — and ``bgp.missing`` —
    other nodes' loopbacks without a BGP session here (``[{"peer", "node"}]``) — of the fabric summaries of one
    cluster (``{node: summary}``), in place. Only fresh reports of managed nodes whose section is available take
    part."""
    fab = {n: s for n, s in nodes.items() if isinstance(s, dict) and not s.get("stale") and s.get("managed")}
    evpn = {n: s["evpn"] for n, s in fab.items() if isinstance(s.get("evpn"), dict)
            and s["evpn"].get("available") is True}
    for n, e in evpn.items():
        mine = {x["vni"] for x in e.get("vnis") or []}
        extra: dict[int, dict] = {}
        for m, o in evpn.items():
            if m == n:
                continue
            for x in o.get("vnis") or []:
                if x["vni"] not in mine and (expected is None or x["vni"] in expected):
                    extra.setdefault(x["vni"], dict(x, on=[]))["on"].append(m)
        e["missing"] = [extra[k] for k in sorted(extra)]
    for n, s in fab.items():
        b = s.get("bgp")
        if not isinstance(b, dict) or b.get("available") is not True:
            continue
        seen = {p.get("peer") for p in b.get("peers") or []} | {p.get("node") for p in b.get("peers") or []}
        b["missing"] = [{"peer": o["loopback"], "node": m} for m, o in fab.items()
                        if m != n and o.get("loopback") and o["loopback"] not in seen and m not in seen]


# what the resolved model says about the fabric of a cluster (docs/STAGE3.md §2); every value may be missing

def _fabric_model_of(sdn: dict, per: dict | None, cluster: str | None, members: list[str]) -> dict | None:
    """``sdn.fabric_model[c]`` (contract), a single model whose nodes are this cluster's, a list item with
    ``cluster``, or ``sdn.by_cluster[c].fabric_model|fabric``."""
    fm = sdn.get("fabric_model")
    if isinstance(fm, dict):
        if isinstance(fm.get(cluster or ""), dict):
            return fm[cluster]
        if isinstance(fm.get("nodes"), list):
            names = {str((x or {}).get("node")) for x in fm["nodes"] if isinstance(x, dict)}
            return fm if names & set(members) else None
    if isinstance(fm, list):
        hit = next((x for x in fm if isinstance(x, dict) and x.get("cluster") == cluster), None)
        if hit is not None:
            return hit
    for key in ("fabric_model", "fabric"):
        x = (per or {}).get(key)
        if isinstance(x, dict) and (isinstance(x.get("nodes"), list) or x.get("protocol")):
            return x
    return None


def _fabric_vnets(lists: dict, fm: dict | None, sec: dict | None, zone: str | None) -> list[dict]:
    """Fabric VNets: the cluster model's, the seed section's ``vnets`` and the generated SDN VNets of the zone (with
    their subnets), merged by id."""
    rows: dict[str, dict] = {}

    def add(v: dict) -> None:
        vid = _text(v.get("id") or v.get("vnet"), 32)
        if not vid:
            return
        r = rows.setdefault(vid, {"id": vid, "vni": None, "alias": None, "cidr": None, "gateway": None,
                                  "snat": None})
        for k, val in (("vni", _int(v.get("vni", v.get("tag")))), ("alias", _text(v.get("alias"))),
                       ("cidr", _text(v.get("cidr"), 64)), ("gateway", _text(v.get("gateway"), 64)),
                       ("snat", v.get("snat") if isinstance(v.get("snat"), bool) else None)):
            if r[k] is None and val is not None:
                r[k] = val

    for src in ((fm or {}).get("vnets"), (sec or {}).get("vnets")):
        for v in src if isinstance(src, list) else []:
            if isinstance(v, dict):
                add(v)
    if zone:
        subnets = {s.get("vnet"): s for s in lists.get("subnets") or [] if isinstance(s, dict)}
        for v in lists.get("vnets") or []:
            if isinstance(v, dict) and v.get("zone") == zone and v.get("id"):
                sub = subnets.get(v["id"]) or {}
                add(dict(v, cidr=v.get("cidr") or sub.get("cidr"), gateway=v.get("gateway") or sub.get("gateway"),
                         snat=v.get("snat", sub.get("snat"))))
    for r in rows.values():
        if r["alias"] == r["id"]:
            r["alias"] = None
    return sorted(rows.values(), key=lambda r: (r["vni"] is None, r["vni"] or 0, r["id"]))


def seed_fabric(cfg: dict | None, cluster: str | None, zone_hint: str | None = None) -> dict:
    """The Tulpar fabric of one cluster as the resolved model describes it: ``components.sdn.fabric`` (seed section),
    the cluster's fabric model (``sdn.fabric_model[c]`` or under ``sdn.by_cluster[c]``) and the generated SDN objects
    (EVPN zone, controller, VNets, subnets). Read defensively: what the model does not say is None («нет данных»).
    ``configured``: SDN is enabled and the model has a fabric section or a fabric model for the cluster."""
    comps = (cfg or {}).get("components") or {}
    sdn = comps.get("sdn") if isinstance(comps.get("sdn"), dict) else {}
    sec = sdn.get("fabric") if isinstance(sdn.get("fabric"), dict) else None
    bc = sdn.get("by_cluster")
    per = bc.get(cluster) if isinstance(bc, dict) and isinstance(bc.get(cluster or ""), dict) else None
    cl = topology.cluster(cfg, cluster) if cluster else None
    members = list((cl or {}).get("nodes") or [])
    fm = _fabric_model_of(sdn, per, cluster, members)
    lists = per if per is not None and any(isinstance(per.get(k), list) for k in ("vnets", "zones")) else sdn
    zone = _text((sec or {}).get("zone") or (fm or {}).get("zone"), 16) or zone_hint
    zobj = next((z for z in lists.get("zones") or [] if isinstance(z, dict) and z.get("id") == zone), None) \
        if zone else None
    ctrl_id = (zobj or {}).get("controller") or (fm or {}).get("id")
    ctrl = next((c for c in lists.get("controllers") or [] if isinstance(c, dict) and c.get("id") == ctrl_id), None)
    exits: Any = (fm or {}).get("exit_nodes")
    if not isinstance(exits, list):
        zx = (zobj or {}).get("exitnodes")
        exits = _strs(zx) if isinstance(zx, (list, str)) and zx else None
    if exits is None and sec is not None:
        se = sec.get("exit_nodes")
        exits = _strs(se) if isinstance(se, list) else (str(se) if se else None)
    mtu_m = (fm or {}).get("mtu") if isinstance((fm or {}).get("mtu"), dict) else {}
    nm = topology.node_map(cfg)
    nodes: dict[str, dict] = {}
    for x in (fm or {}).get("nodes") or []:
        if not isinstance(x, dict) or not x.get("node"):
            continue
        ifs = [i for i in x.get("interfaces") or [] if isinstance(i, dict)]
        wg = next((i for i in ifs if str(i.get("name") or "").startswith("wg")), None)
        nodes[str(x["node"])] = {"loopback": _ip_only(x.get("ip")), "endpoint": _text(x.get("endpoint"), 64),
                                 "tunnel": _text((wg or {}).get("ip"), 64),
                                 "interfaces": [str(i["name"]) for i in ifs if i.get("name")],
                                 "peers": _strs(x.get("peers"))}
    for n in members:  # nodes[].fabric of the model: loopback / tunnel / endpoint / interfaces
        nf = (nm.get(n) or {}).get("fabric")
        if isinstance(nf, dict):
            row = nodes.setdefault(n, {"loopback": None, "endpoint": None, "tunnel": None, "interfaces": [],
                                       "peers": []})
            row["loopback"] = row["loopback"] or _ip_only(nf.get("loopback"))
            row["tunnel"] = row["tunnel"] or _text(nf.get("tunnel"), 64)
            row["endpoint"] = row["endpoint"] or _text(nf.get("endpoint"), 64)
            row["interfaces"] = row["interfaces"] or _strs(nf.get("interfaces"))
    site_of = (fm or {}).get("site_of") if isinstance((fm or {}).get("site_of"), dict) else {}
    s, f, z = sec or {}, fm or {}, zobj or {}

    def first(*vals: Any) -> Any:
        return next((v for v in vals if v not in (None, "")), None)

    return {
        "configured": bool(sdn.get("enabled")) and (sec is not None or fm is not None),
        "sdn_enabled": bool(sdn.get("enabled")), "section": sec is not None, "model": fm is not None,
        "id": _text(first(f.get("id"), s.get("id")), 16),
        "protocol": _text(first(f.get("protocol"), s.get("underlay")), 20),
        "loopbacks": _text(first(f.get("ip_prefix"), s.get("loopbacks")), 64),
        "tunnels": _text(first(s.get("tunnels"), f.get("tunnels")), 64), "prefix": _text(s.get("prefix"), 64),
        "port": _int(first(f.get("port"), s.get("port"))),
        "keepalive": _int(first(f.get("keepalive"), s.get("keepalive"))),
        "asn": _int(first(s.get("asn"), f.get("asn"), (ctrl or {}).get("asn"))),
        "zone": zone, "vrf": _text(first(s.get("vrf"), f.get("vrf")), 32) or (f"vrf_{zone}" if zone else None),
        "vrf_vxlan": _int(first(s.get("vrf_vxlan"), f.get("vrf_vxlan"), z.get("vrf_vxlan"), z.get("vrf-vxlan"))),
        "exit_nodes": exits, "exit_primary": _text(first(s.get("exit_primary"), z.get("exitnodes_primary")), 63),
        "exit_local_routing": s.get("exit_local_routing") if isinstance(s.get("exit_local_routing"), bool) else None,
        "advertise_subnets": s.get("advertise_subnets") if isinstance(s.get("advertise_subnets"), bool) else None,
        "mtu": {"underlay": _int(first(mtu_m.get("underlay"), s.get("underlay_mtu"))),
                "tunnel": _int(mtu_m.get("tunnel")),
                "vnet": _int(first(mtu_m.get("vnet"), z.get("mtu"), s.get("mtu")))},
        "nodes": nodes, "site_of": {str(k): str(v) for k, v in site_of.items()},
        "vnets": _fabric_vnets(lists, fm, sec, zone),
        "externals": _fabric_externals(f),
        "local_exit": _fabric_local_exit(f),
        "anycast_mac": _text(first(s.get("anycast_mac"), z.get("mac")), 17),
    }


def _fabric_externals(fm: dict) -> list[dict]:
    """The other clusters' nodes this cluster's fabric is joined with (docs/STAGE3.md §8): node, cluster, loopback."""
    out = []
    for e in fm.get("externals") or []:
        if isinstance(e, dict) and e.get("node"):
            out.append({"node": str(e["node"])[:63], "cluster": _text(e.get("cluster"), 63),
                        "loopback": _ip_only(e.get("ip")), "endpoint": _text(e.get("endpoint"), 64)})
    return out


def _fabric_local_exit(fm: dict) -> dict | None:
    le = fm.get("local_exit")
    if not isinstance(le, dict):
        return None
    return {"remote_exits": _strs(le.get("remote_exits")), "local_pref": _int(le.get("local_pref"))}


# --- summary for the monitor --------------------------------------------------------------------------------

def _san_summary(doc: dict, min_paths: int, now: float) -> dict:
    f = freshness({"san": doc}, "san", now)
    out: dict[str, Any] = {"collected": f["collected"], "stale": f["state"] != "ok"}
    if out["stale"]:
        return out
    v = san_view(doc, min_paths) or {}
    luns = v.get("luns") or []
    out["luns"] = len(luns)
    out["multipath"] = sum(1 for x in luns if x["multipath"])
    out["degraded"] = [{"wwid": x["wwid"], "name": lun_name(x), "usable": x["usable"], "total": x["total"],
                        "failed": x["failed"], "severity": x["severity"], "boot": x["boot"],
                        "reasons": x["reasons"]} for x in luns if x["degraded"]]
    out["boot"] = v.get("boot")
    out["fc"] = [{"host": h["host"], "wwpn": h["wwpn"], "state": h["state"], "online": h["online"]}
                 for h in v.get("fc") or []]
    return out


def _integrity_summary(doc: dict, now: float) -> dict:
    """The node's package-integrity verdict (защита кода 1.23.0). ``checked`` is the verdict's own time (the hash is
    at most 6-hourly), ``collected`` the report's — so a healthy report is fresh even while the verdict is hours old."""
    f = freshness({"integrity": doc}, "integrity", now)
    out: dict[str, Any] = {"collected": f["collected"], "stale": f["state"] != "ok"}
    if out["stale"]:
        return out
    out["ok"] = doc.get("ok")
    out["problems"] = [str(p) for p in (doc.get("problems") or [])]
    for k in ("delivery", "build", "lab", "release", "checked"):
        out[k] = doc.get(k)
    # 1.56.3: the guests' firmware the base system updated and the brand did not follow (tulpar.fwbrand «stale»)
    fw = doc.get("vm_firmware") if isinstance(doc.get("vm_firmware"), dict) else {}
    out["vm_firmware_stale"] = sorted(str(rel) for rel, v in (fw.get("firmware") or {}).items() if v == "stale")
    # 1.56.5: since when the node sees it (an older node says nothing: its report is taken as it is)
    out["vm_firmware_stale_since"] = fw.get("stale_since") if out["vm_firmware_stale"] else None
    return out


def _hw_summary(doc: dict, now: float) -> dict:
    """``missing`` / ``firmware`` are None when the node could not read that source (``complete`` of the report)."""
    f = freshness({"hardware": doc}, "hardware", now)
    out: dict[str, Any] = {"collected": f["collected"], "stale": f["state"] != "ok"}
    if out["stale"]:
        return out
    v = hardware_view(doc, None) or {}
    out["missing"] = [{"slot": m["slot"], "name": m["name"], "ids": m["ids"], "text": m["text"], "hint": m["hint"]}
                      for m in v.get("missing") or []] if v.get("pci_complete", True) else None
    out["firmware"] = [{"text": x["text"], "file": x["file"], "driver": x["driver"], "hint": x["hint"]}
                       for x in v.get("firmware") or []] if v.get("kernel_log_complete", True) else None
    return out


def _tuning_summary(doc: dict, now: float) -> dict:
    f = freshness({"tuning": doc}, "tuning", now)
    out: dict[str, Any] = {"collected": f["collected"], "stale": f["state"] != "ok"}
    if out["stale"]:
        return out
    v = tuning_view(doc) or {}
    out["profile"] = v.get("profile")
    out["rules"] = len(v.get("rules") or [])
    out["pending"] = [{"id": r["id"], "title": r["title"], "status": r["status"], "reason": r["reason"],
                       "current": r["current"], "desired": r["desired"], "change": r["change"]}
                      for r in v.get("rules") or [] if r["status"] in PENDING]
    return out


def fabric_summary(doc: dict, now: float) -> dict:
    """Fabric part of a node in the snapshot: threshold-free (peer handshake ages at collection time — the alert
    rules and tiles apply ``thresholds.fabric_handshake_s``), no keys at all; ``missing`` lists are filled per
    cluster by :func:`fabric_cross`."""
    f = freshness({"fabric": doc}, "fabric", now)
    out: dict[str, Any] = {"collected": f["collected"], "stale": f["state"] != "ok"}
    if out["stale"]:
        return out
    v = fabric_view(doc) or {}
    out["managed"] = bool(v.get("managed"))
    if not out["managed"]:
        return out
    fab = v["fabric"]
    out.update(protocol=fab["protocol"], loopback=fab["loopback"], exit_node=fab["exit_node"])
    wg = v["wireguard"]
    out["wg"] = None if wg is None else {
        "ifaces": [{"iface": i["iface"], "up": i["up"]} for i in wg],
        "peers": [{"node": p["node"], "endpoint": p["endpoint"], "age_s": p["age_s"],
                   "handshake": p["latest_handshake"]} for i in wg for p in i["peers"]]}
    b = v["bgp"]
    out["bgp"] = None if b is None else {
        "available": b["available"], "error": b["error"], "missing": [],
        "peers": [{"peer": p["peer"], "node": p["node"], "state": p["state"], "established": p["established"],
                   "bfd": p["bfd"]} for p in b["peers"]]}
    e = v["evpn"]
    out["evpn"] = None if e is None else {
        "available": e["available"], "error": e["error"], "missing": [],
        "vnis": [{"vni": x["vni"], "type": x["type"], "vnet": x["vnet"], "vrf": x["vrf"]} for x in e["vnis"]]}
    dr = v["default_route"]
    out["default_route"] = None if dr is None else {"vrf": dr["vrf"], "present": dr["present"]}
    out["ifaces_down"] = [i["name"] for i in v["interfaces"] if i["down"]]
    return out


def summarize(cfg: dict | None, results: dict[str, dict], now: float) -> dict:
    """Compact, JSON-serializable state of the node reports for the monitor snapshot (``snap["node_reports"]``).

    Every cluster and node of the model is present; a kind without a report is None, a stale one has only
    ``collected`` and ``stale: True`` (no data for the alert rules)."""
    san = seed_san(cfg)
    out: dict[str, Any] = {"ts": int(now), "stale_after_s": STALE_S, "clusters": {}}
    for name in topology.cluster_names(cfg):
        res = results.get(name) or {}
        cl = topology.cluster(cfg, name) or {}
        c: dict[str, Any] = {"source": res.get("source"), "ok": bool(res.get("ok")), "error": res.get("error"),
                             "pending": not res, "min_paths": san["min_paths"],
                             "boot_multipath": san["boot_multipath"], "nodes": {}}
        for node in cl.get("nodes") or []:
            e = (res.get("nodes") or {}).get(node) or {}
            n: dict[str, Any] = {"san": None, "hardware": None, "tuning": None, "fabric": None, "integrity": None}
            if c["ok"]:
                if isinstance(e.get("san"), dict):
                    n["san"] = _san_summary(e["san"], san["min_paths"], now)
                if isinstance(e.get("hardware"), dict):
                    n["hardware"] = _hw_summary(e["hardware"], now)
                if isinstance(e.get("tuning"), dict):
                    n["tuning"] = _tuning_summary(e["tuning"], now)
                if isinstance(e.get("fabric"), dict):
                    n["fabric"] = fabric_summary(e["fabric"], now)
                if isinstance(e.get("integrity"), dict):
                    n["integrity"] = _integrity_summary(e["integrity"], now)
            c["nodes"][node] = n
        fabric_cross({k: v["fabric"] for k, v in c["nodes"].items()}, fabric_expected_vnis(seed_fabric(cfg, name)))
        out["clusters"][name] = c
    return out


def fabric_state(s: Any, handshake_s: float = HANDSHAKE_S) -> dict | None:
    """Numbers of one node's fabric summary (None unless fresh and managed): tunnels up/total, BGP sessions
    established/total (missing ones included), ``problem`` and ``critical`` (the node is cut off: no working tunnel
    or no established session)."""
    if not isinstance(s, dict) or s.get("stale") or not s.get("managed"):
        return None
    out = {"wireguard": False, "tunnels": 0, "tunnels_up": 0, "bgp": 0, "bgp_up": 0, "vni_missing": 0,
           "problem": False, "critical": False}
    wg = s.get("wg")
    if isinstance(wg, dict):
        peers = wg.get("peers") or []
        up = sum(1 for p in peers if p.get("age_s") is not None and p["age_s"] <= handshake_s)
        out.update(wireguard=True, tunnels=len(peers), tunnels_up=up)
        out["problem"] = up < len(peers) or any(i.get("up") is False for i in wg.get("ifaces") or [])
        out["critical"] = bool(peers) and not up
    b = s.get("bgp")
    if isinstance(b, dict):
        if b.get("available") is True:
            est = sum(1 for p in b.get("peers") or [] if p.get("established"))
            total = len(b.get("peers") or []) + len(b.get("missing") or [])
            out.update(bgp=total, bgp_up=est)
            out["problem"] = out["problem"] or est < total or any(p.get("bfd") == "down" for p in b.get("peers") or [])
            out["critical"] = out["critical"] or (total > 0 and est == 0)
        else:
            out["problem"] = True
    e = s.get("evpn")
    if isinstance(e, dict):
        out["vni_missing"] = len(e.get("missing") or [])
        out["problem"] = out["problem"] or bool(out["vni_missing"]) or e.get("available") is not True
    if ((s.get("default_route") or {}).get("present") is False and s.get("exit_node") is not True) \
            or s.get("ifaces_down"):
        out["problem"] = True
    out["problem"] = out["problem"] or out["critical"]
    return out


def fabric_counts(summary: dict | None, handshake_s: float = HANDSHAKE_S) -> dict | None:
    """Fabric numbers for the dashboard tile from ``snap["node_reports"]``; None when no node of a readable cluster
    reports a managed fabric."""
    if not isinstance(summary, dict):
        return None
    out = {"nodes": 0, "wireguard": False, "tunnels": 0, "tunnels_up": 0, "bgp": 0, "bgp_up": 0,
           "vni_missing_nodes": 0, "problem_nodes": 0, "critical_nodes": 0}
    for c in (summary.get("clusters") or {}).values():
        if not c.get("ok"):
            continue
        for n in (c.get("nodes") or {}).values():
            st = fabric_state((n or {}).get("fabric"), handshake_s)
            if st is None:
                continue
            out["nodes"] += 1
            out["wireguard"] = out["wireguard"] or st["wireguard"]
            for k in ("tunnels", "tunnels_up", "bgp", "bgp_up"):
                out[k] += st[k]
            out["vni_missing_nodes"] += 1 if st["vni_missing"] else 0
            out["problem_nodes"] += 1 if st["problem"] else 0
            out["critical_nodes"] += 1 if st["critical"] else 0
    return out if out["nodes"] else None


def dashboard_counts(summary: dict | None) -> dict | None:
    """Numbers for the dashboard tiles from ``snap["node_reports"]`` (None without data)."""
    if not isinstance(summary, dict):
        return None
    out = {"luns": 0, "degraded": 0, "critical": 0, "san_nodes": 0, "hw_nodes": 0, "hw_problem_nodes": 0,
           "tuning_nodes": 0, "tuning_pending_nodes": 0, "boot_problems": 0, "boot_critical": 0}
    for c in (summary.get("clusters") or {}).values():
        for n in (c.get("nodes") or {}).values():
            s = n.get("san")
            if s and not s.get("stale"):
                out["san_nodes"] += 1
                out["luns"] += int(s.get("multipath") or 0)
                out["degraded"] += len(s.get("degraded") or [])
                out["critical"] += sum(1 for d in s.get("degraded") or [] if d.get("severity") == "critical")
                out["boot_problems"] += 1 if (s.get("boot") or {}).get("problem") else 0
                out["boot_critical"] += 1 if (s.get("boot") or {}).get("problem") == "critical" else 0
            h = n.get("hardware")
            if h and not h.get("stale"):
                out["hw_nodes"] += 1
                out["hw_problem_nodes"] += 1 if (h.get("missing") or h.get("firmware")) else 0
            t = n.get("tuning")
            if t and not t.get("stale"):
                out["tuning_nodes"] += 1
                out["tuning_pending_nodes"] += 1 if t.get("pending") else 0
    return out
