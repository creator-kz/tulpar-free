# SPDX-License-Identifier: BUSL-1.1
"""Component lifecycle: enable / disable / purge / re-apply / check, with state and audit.

The admin console and the CLI call this module; it is the only place that changes the
``enabled`` flags of the site seed after the initial deployment.

State file ``<state>/components.json``::

    {"ceph": {"state": "enabled", "since": 1793..., "job": "…", "mode": null,
              "error": null, "user": "root@pam"}, ...}

States: ``disabled`` (never deployed or switched off), ``enabling``, ``enabled``,
``disabling``, ``failed``. ``purged`` is reported as ``disabled`` with ``mode: purge``.
The audit log ``<state>/audit.log`` is append-only JSON lines.
"""
from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from . import __version__, durable
from .config import SeedError, load_seed_file, resolve
from .jobs import JobFailed

STATE_DIR = Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))

# name -> metadata. deploy/remove/check are playbook paths relative to ansible/playbooks.
# "section": the top-level seed section holding the component's parameters (default: components.<name>);
# the enabled flag always lives in components.<name>.enabled.
# Lifecycle._seed_enabled: path → ((mtime_ns, size, inode), components turned on)
_SEED_ENABLED: dict[str, tuple[tuple[int, int, int], dict[str, bool]]] = {}
_SEED_LOCK = threading.Lock()

# the components of the commercial edition (packaging/editions.py: their playbooks are closed)
CLOSED_COMPONENTS = {"tuning", "san", "provision", "hoststore", "powerdns", "samba_ad", "lb", "pbs", "backup",
                     "devops", "dataservices", "migrator"}
COMPONENTS: dict[str, dict[str, Any]] = {
    "cluster": {"title": "Кластер EVI", "deploy": "20-cluster.yml", "remove": None,
                "check": "check/cluster.yml", "core": True, "parts": ("91-log-forward.yml",),
                # the checks of HA (availability groups, HA-NN) and of the multi-controller (CTL-NN): closed
                # modules, run where installed
                "more_checks": ("check/availability.yml", "check/controller.yml"),
                "desc": "Кворум, corosync, узлы. Базовый компонент — не отключается."},
    "tuning": {"title": "Оптимизация узлов", "deploy": "12-tuning.yml", "remove": "remove/12-tuning.yml",
               "check": "check/tuning.yml", "section": "tuning",
               "desc": "Профиль настройки узлов (sysctl, планировщики дисков, очереди сетевых карт, режим CPU). "
                       "Отключение возвращает исходные значения."},
    "san": {"title": "СХД (SAN) и multipath", "deploy": "15-san.yml", "remove": "remove/15-san.yml",
            "check": "check/san.yml", "section": "storage",
            "desc": "LUN по FC, iSCSI, SAS и NVMe-oF: multipath, сеансы iSCSI/NVMe-oF, общий LVM в EVI. "
                    "Отключение снимает хранилища и сеансы, данные на LUN не удаляются."},
    "metrics": {"title": "Метрики", "deploy": "25-metrics.yml", "remove": None, "check": "check/metrics.yml",
                "core": True, "section": "metrics",
                "desc": "TSDB VictoriaMetrics (контроллер и реплика), агенты и экспортёры на каждом узле, метрики всех "
                        "ВМ от EVI. Базовый компонент — не отключается; новые узлы подключаются сами."},
    "ceph": {"title": "Ceph", "deploy": "30-ceph.yml", "remove": "remove/30-ceph.yml", "check": "check/ceph.yml",
             "desc": "Распределённое хранилище: MON/MGR, OSD, пулы RBD, CephFS."},
    "hoststore": {"title": "HostStore SDS", "deploy": "35-hoststore.yml", "remove": "remove/35-hoststore.yml",
                  "check": "check/hoststore.yml",
                  "desc": "Диски ВМ на дисках самих узлов: журнал на NVMe, сегменты EC на HDD, тома по NBD. "
                          "Хранилище локальное: у каждого узла свои тома. Отключение снимает хранилище и "
                          "останавливает узлы HostStore, данные на дисках остаются."},
    "sdn": {"title": "SDN", "deploy": "40-sdn.yml", "remove": "remove/40-sdn.yml", "check": "check/sdn.yml",
            "desc": "Зоны, VNet (VLAN), подсети, IPAM, DHCP; фабрика EVPN-VXLAN между площадками кластера "
                    "(WireGuard или маршрутизируемая сеть ЦОД)."},
    "powerdns": {"title": "PowerDNS", "deploy": "50-powerdns.yml", "remove": "remove/50-powerdns.yml",
                 "check": "check/powerdns.yml", "desc": "Авторитетный DNS + рекурсор, записи площадки."},
    "samba_ad": {"title": "Samba AD DC", "deploy": "55-samba-ad.yml", "remove": "remove/55-samba-ad.yml",
                 "check": "check/samba_ad.yml", "desc": "Контроллеры домена, каталог AD для входа в EVI."},
    "lb": {"title": "Балансировщик", "deploy": "60-lb.yml", "remove": "remove/60-lb.yml", "check": "check/lb.yml",
           "desc": "HAProxy + keepalived, VIP, публикация сервисов."},
    "pbs": {"title": "EVI Backup Server", "deploy": "70-pbs.yml", "remove": "remove/70-pbs.yml",
            "check": "check/pbs.yml", "desc": "Резервное копирование ВМ и контейнеров."},
    "backup": {"title": "Резервное копирование", "deploy": "75-backup.yml", "remove": "remove/75-backup.yml",
               "check": "check/backup.yml", "section": "backup",
               "desc": "Хранилища копий (каталог, NFS, SMB, LUN iSCSI/FC), копии на S3, сменные диски и ленты "
                       "(D2D2T) с ротацией GFS, каталог, восстановление из любой копии, проверки восстановлением, "
                       "шифрование. Отключение останавливает копирования; хранилища и копии остаются."},
    "devops": {"title": "Комплект DevOps", "deploy": "80-devops.yml", "remove": "remove/80-devops.yml",
               "check": "check/devops.yml", "desc": "Kubernetes + Helm + Cilium + Traefik + GitLab + Harbor.",
               # parts applied alone (Lifecycle.run(playbook=…)): the routes of the ingress (Ozek → Kubernetes)
               "parts": ("80-devops-ingress.yml",)},
    "dataservices": {"title": "Сервисы данных", "deploy": "85-dataservices.yml",
                     "remove": "remove/85-dataservices.yml", "check": "check/dataservices.yml",
                     "desc": "Keycloak, OpenBao (Vault), Redis, Valkey, RabbitMQ, PostgreSQL (Patroni) и MariaDB "
                             "(Galera) на отдельных ВМ — одиночно или в отказоустойчивых схемах с виртуальным IP. "
                             "Экземпляры добавляются мастером в разделе «Сервисы данных». Отключение останавливает "
                             "их ВМ, полное удаление — удаляет ВМ вместе с данными."},
    "migrator": {"title": "Мигратор VMware → KVM", "deploy": None, "remove": None, "check": "check/migrator.yml",
                 "desc": "Миграция ВМ группами из VMware, KVM, Hyper-V, XenServer, Nutanix, OpenStack, машин с "
                         "агентом и файлов OVA. Включайте на время миграции."},
    "provision": {"title": "Автоматическая подготовка серверов", "deploy": "17-provision.yml",
                  "remove": "remove/17-provision.yml", "check": "check/provision.yml",
                  "desc": "Установка новых серверов и ввод их в кластер с контроллера: PXE/iPXE (proxy-DHCP или свой "
                          "DHCP) и BMC по Redfish, ответ установщику EVI, одобрение в консоли («Серверы»)."},
}
ORDER = list(COMPONENTS)


def _linked(cfg: dict, name: str) -> list[str]:
    """The deployed components whose own configuration ``name``'s changes: the model links them, and their deploy
    playbook puts the change in place. The load balancer publishes the Kubernetes API as its service k8s-api
    (``resolve._link_lb_k8s``): the stand, 14.12 — the cluster made from the console stopped at «VIP балансировщика
    … не принимает соединения», the balancer never told of it."""
    c = cfg["components"]
    if name == "devops" and c["lb"]["enabled"] and (c["devops"].get("api_endpoint") or {}).get("via") == "lb":
        return ["lb"]
    return []


def _hard_deps(cfg: dict) -> dict[str, list[tuple[str, str]]]:
    """component -> [(component it needs, reason)] for the *current* configuration."""
    c = cfg["components"]
    deps: dict[str, list[tuple[str, str]]] = {k: [] for k in COMPONENTS}
    dv = c["devops"]
    if dv["enabled"]:
        if dv.get("api_endpoint") and dv["api_endpoint"].get("via") == "lb":
            deps["devops"].append(("lb", "API Kubernetes опубликован через VIP балансировщика"))
        if dv.get("storage_class") == "ceph-rbd":
            deps["devops"].append(("ceph", "тома Kubernetes хранятся в Ceph RBD"))
        if dv.get("ldap"):
            deps["devops"].append(("samba_ad", "вход в GitLab/Harbor через LDAP AD"))
    pbs = c["pbs"]
    if pbs["enabled"] and pbs.get("instance"):
        storages = {p["storage_id"] for p in c["ceph"]["pools"]} if c["ceph"]["enabled"] else set()
        st = pbs["instance"].get("storage")
        if c["ceph"]["enabled"] and (st in storages or st == "auto"):
            deps["pbs"].append(("ceph", "datastore PBS размещён на Ceph"))
    san_ids = {lun["storage_id"] for lun in ((cfg.get("storage") or {}).get("san") or {}).get("luns") or []}
    for name in ("powerdns", "samba_ad", "lb", "pbs", "devops", "dataservices"):
        if name == "dataservices":
            g = [m for i in (c[name].get("instances") or []) for m in i["members"]]
        else:
            g = c[name].get("instances") or ([c[name]["instance"]] if c[name].get("instance") else []) \
                or (c[name].get("control_planes", []) + c[name].get("workers", []))
        if c[name]["enabled"] and c["ceph"]["enabled"] and any(x.get("storage") in ("auto",) for x in g):
            deps[name].append(("ceph", "диски ВМ на Ceph RBD (storage: auto)"))
        used = {x.get("storage") for x in g} | {m.get("storage") for x in g for m in x.get("extra_mounts") or []}
        if c[name]["enabled"] and san_ids & used:
            deps[name].append(("san", f"диски ВМ на общем LVM СХД ({', '.join(sorted(san_ids & used))})"))
        hs = c.get("hoststore") or {}
        if c[name]["enabled"] and hs.get("enabled") and hs.get("storage_id") in used:
            deps[name].append(("hoststore", f"диски ВМ на хранилище HostStore {hs['storage_id']}"))
    return deps


# sections of the seed by the release that added them («components.provision.autopilot» — a key inside a section):
# a downgrade below that release moves them aside (``Lifecycle.downgrade_seed``, the package's prerm) — the older
# resolver refuses a key it does not know — and the next upgrade takes them back (``migrate_seed``, the postinst).
# docs/STAGE14.md §8, docs/STAGE15.md §8
SEED_SINCE: dict[str, tuple[str, ...]] = {"1.14.0": ("resource_pools", "folders", "tag_colors"),
                                          "1.15.0": ("components.provision.autopilot",),
                                          "1.18.0": ("site.language",)}


def _seed_pop(seed: dict, key: str) -> tuple[bool, Any]:
    """Take ``key`` (dotted: a key inside sections) out of the seed → (found, value)."""
    *path, leaf = key.split(".")
    node: Any = seed
    for part in path:
        node = node.get(part) if isinstance(node, dict) else None
    if not isinstance(node, dict) or leaf not in node:
        return False, None
    return True, node.pop(leaf)


def _seed_has(seed: dict, key: str) -> bool | None:
    """Is ``key`` in the seed: True, False — or None when a section it lives in is gone."""
    *path, leaf = key.split(".")
    node: Any = seed
    for part in path:
        node = node.get(part) if isinstance(node, dict) else None
    return (leaf in node) if isinstance(node, dict) else None


def _seed_put(seed: dict, key: str, value: Any) -> None:
    *path, leaf = key.split(".")
    node = seed
    for part in path:
        node = node[part]
    node[leaf] = value


def version_tuple(v: str) -> tuple[int, ...]:
    """«1.13.4», «1.14.0~rc1», «2:1.14.0-1» → (1, 13, 4)…: the numbers of the release, for ordering."""
    import re
    core = str(v).split(":", 1)[-1]
    nums = re.match(r"^(\d+(?:\.\d+)*)", core)
    return tuple(int(x) for x in nums.group(1).split(".")) if nums else (0,)


class LifecycleError(JobFailed):
    def __init__(self, message: str, *, code: str = "error", details: Any = None):
        super().__init__(message)
        self.code = code
        self.details = details


class Lifecycle:
    def __init__(self, seed_path: str | os.PathLike = "/etc/tulpar/site.yaml",
                 state_dir: str | os.PathLike | None = None):
        self.seed_path = Path(seed_path)
        self.state_dir = Path(state_dir) if state_dir else STATE_DIR
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.state_dir / "components.json"
        self.audit_file = self.state_dir / "audit.log"
        self._lock = threading.RLock()

    # -- state ------------------------------------------------------------
    def states(self) -> dict[str, dict]:
        try:
            data = json.loads(self.state_file.read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        seed_enabled = self._seed_enabled()
        out = {}
        for name in COMPONENTS:
            st = dict(data.get(name) or {})
            if not st:
                # first look: derive from the seed (initial deployment marks components enabled)
                deployed = (self.state_dir / ".deployed").exists()
                st = {"state": "enabled" if (seed_enabled.get(name) and (deployed or name == "cluster"))
                      else "disabled", "since": None, "job": None, "mode": None, "error": None, "user": None}
            if st.get("state") in ("enabling", "disabling") and st.get("job") and not self._job_running(st["job"]):
                st = dict(st, state="failed", error="операция прервана (служба перезапущена или процесс завершён) — "
                                                    "повторите действие")
            out[name] = st
        return out

    def _job_running(self, job_id: str) -> bool:
        from .jobs import JobManager
        try:
            st = JobManager(self.state_dir).get(job_id)
        except OSError:
            return True
        return bool(st) and st.get("status") in ("queued", "running")

    def state(self, name: str) -> dict:
        return self.states()[name]

    def is_enabled(self, name: str) -> bool:
        return self.state(name).get("state") == "enabled"

    def _set(self, name: str, **kw: Any) -> None:
        with self._lock:
            data = self.states()
            data[name].update(kw)
            data[name]["since"] = time.time()
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), "utf-8")
            os.replace(tmp, self.state_file)

    def mark(self, names: list[str], state: str, *, job: str | None = None, user: str | None = None) -> None:
        """Record the outcome of a full deployment (wizard/CLI/autodeploy) for several components."""
        for n in names:
            if n in COMPONENTS:
                self._set(n, state=state, job=job, user=user, error=None, mode=None)

    def audit(self, user: str | None, action: str, component: str, **kw: Any) -> None:
        rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "user": user or "system", "action": action,
               "component": component, **kw}
        with self._lock, self.audit_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        from . import events
        result = kw.get("result") or ("started" if action.endswith("-start") else "ok")
        events.emit({"cat": "audit", "type": "change", "user": user or "system", "action": f"{component}.{action}",
                     "object": component, "result": result,
                     "details": {k: v for k, v in kw.items() if k != "result"}})

    def audit_tail(self, limit: int = 200) -> list[dict]:
        """The last ``limit`` records, newest first. At a newline only and objects only: split as text, a record with
        U+2028, U+2029 or U+0085 in a value was lost, and a line that is no object broke the pages that show them (the
        review before pre-production, round 4)."""
        try:
            data = self.audit_file.read_bytes()
        except OSError:
            return []
        out: list[dict] = []
        for ln in reversed(data.decode("utf-8", "replace").split("\n")):
            if len(out) >= limit:
                break
            try:
                rec = json.loads(ln)
            except ValueError:
                continue
            if isinstance(rec, dict):
                out.append(rec)
        return out

    # -- seed helpers -----------------------------------------------------
    def _seed(self) -> dict:
        if not self.seed_path.exists():
            raise LifecycleError("seed площадки ещё не создан — пройдите мастер развёртывания", code="no_seed")
        return load_seed_file(str(self.seed_path))

    def _seed_enabled(self) -> dict[str, bool]:
        """Components the seed turns on. Read once per version of the file: every page of the console asks
        (the menu), and parsing a seed of a large site took most of the time of a simple page."""
        path = str(self.seed_path)
        try:
            st = os.stat(path)
        except OSError:
            return {}
        key = (st.st_mtime_ns, st.st_size, st.st_ino)
        with _SEED_LOCK:
            hit = _SEED_ENABLED.get(path)
        if hit is not None and hit[0] == key:
            return dict(hit[1])
        out = self._read_seed_enabled(path)
        if out:
            with _SEED_LOCK:
                _SEED_ENABLED[path] = (key, out)
        return dict(out)

    @staticmethod
    def _read_seed_enabled(path: str) -> dict[str, bool]:
        try:
            seed = load_seed_file(path)
        except (OSError, SeedError):
            return {}
        comps = seed.get("components") or {}
        out = {k: bool((comps.get(k) or {}).get("enabled")) for k in COMPONENTS}
        out["cluster"] = (comps.get("cluster") or {}).get("enabled", len(seed.get("nodes") or []) > 1)
        # stage 2 (same rule as the resolver and the console): without components.<name>.enabled, SAN is on when the
        # seed has a storage section and tuning is on by default (profile balanced)
        out["san"] = bool((comps.get("san") or {}).get("enabled", bool(seed.get("storage"))))
        out["tuning"] = bool((comps.get("tuning") or {}).get("enabled", True))
        return out

    def _write_seed(self, seed: dict) -> None:
        resolve(seed)  # never persist an invalid seed
        p = self.seed_path
        if p.exists():
            durable.keep_copy(p)                    # BUG-08: a numbered copy, the newest 50 kept
            self._unpin_gone(yaml.safe_load(p.read_text("utf-8")) or {}, seed)
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".site.", suffix=".yaml")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            yaml.safe_dump(seed, fh, sort_keys=False, allow_unicode=True)
        os.chmod(tmp, 0o600)
        durable.replace(tmp, p)                     # VD/BUG-04: the seed survives a power cut whole

    def _unpin_gone(self, old: dict, new: dict) -> None:
        """A node gone from the seed, or its address now another node's: the key pinned for that address is
        forgotten — a new server planned on the address must not be taken for the installed node it replaced
        (tulpar.provision.discover; review 1.15.0)."""
        from . import hostkeys
        gone = hostkeys.gone_addresses(old, new)
        if not gone:
            return
        try:
            n = hostkeys.unpin(self.state_dir / "known_hosts", gone)
        except OSError as exc:
            self.audit("system", "known-hosts-unpin", "site", result="failed", addresses=gone, error=str(exc)[:200])
            return
        if n:
            self.audit("system", "known-hosts-unpin", "site", result="ok", addresses=gone, entries=n)

    def update_seed(self, mutate: Callable[[dict], Any], *, user: str | None, action: str, component: str,
                    **fields: Any) -> dict:
        """Change the seed outside a component operation (e.g. availability groups edited in the console).

        ``mutate(seed)`` edits a copy in place; the result is validated with ``resolve()``, written with the
        ``site.yaml.<time>.bak`` copy (same as component actions) and audited with ``fields``. Returns
        ``{"config", "warnings", "seed"}``. An invalid result raises :class:`LifecycleError` (``code="invalid"``,
        ``details`` — Russian messages of the resolver) and leaves the seed untouched. Writers are serialized with a
        lock file."""
        import fcntl
        with self._lock, (self.state_dir / ".seed.lock").open("a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                seed = copy.deepcopy(self._seed())
                mutate(seed)
                r = resolve(seed)
            except SeedError as exc:
                raise LifecycleError("изменение seed не прошло проверку", code="invalid", details=exc.errors) from exc
            self._write_seed(seed)
            self.audit(user, action, component, result="ok", **fields)
            return {"config": r.config, "warnings": list(r.warnings), "seed": seed}

    def newer_path(self) -> Path:
        """The sections of the seed a downgrade moved aside (``downgrade_seed``) until an upgrade takes them back."""
        return self.seed_path.with_name(self.seed_path.name + ".newer.yaml")

    def downgrade_seed(self, to: str, user: str | None = "system") -> list[str]:
        """Before a downgrade to the release ``to`` (the package's prerm): the sections and keys added after it
        (``SEED_SINCE``; a key inside a section is written «components.provision.autopilot») are moved to
        ``site.yaml.newer.yaml`` — the older resolver refuses a key it does not know, and the console of that release
        would not load the seed at all. ``migrate_seed`` of a later release takes them back. Returns what was moved
        (Russian)."""
        keys = [k for rel, ks in SEED_SINCE.items() if version_tuple(rel) > version_tuple(to) for k in ks]
        if not keys or not self.seed_path.exists():
            return []
        import fcntl
        with self._lock, (self.state_dir / ".seed.lock").open("a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            seed = self._seed()
            aside = {}
            for k in keys:
                found, value = _seed_pop(seed, k)
                if found:
                    aside[k] = value
            if not aside:
                return []
            side = self.newer_path()
            kept: dict = {}
            if side.exists():
                loaded = yaml.safe_load(side.read_text("utf-8")) or {}
                kept = loaded if isinstance(loaded, dict) else {}
            kept.update(aside)
            fd, tmp = tempfile.mkstemp(dir=str(side.parent), prefix=".site-newer.", suffix=".yaml")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                yaml.safe_dump(kept, fh, sort_keys=False, allow_unicode=True)
            os.chmod(tmp, 0o600)
            os.replace(tmp, side)          # first the copy, then the seed without the sections
            self._write_seed(seed)
            self.audit(user, "seed.downgrade", "seed", result="ok", to=to, moved=sorted(aside), file=str(side))
        file, names = side.name, ", ".join(sorted(aside))
        return [f"разделы seed, которых нет в {to}, сохранены в {file} и вернутся при обновлении: {names}"]

    def _restore_newer(self, user: str | None) -> list[str]:
        """The sections a downgrade moved aside, back into the seed (those this release knows and the seed lacks)."""
        side = self.newer_path()
        if not side.exists():
            return []
        loaded = yaml.safe_load(side.read_text("utf-8")) or {}
        kept = loaded if isinstance(loaded, dict) else {}
        known = {k for rel, ks in SEED_SINCE.items() if version_tuple(rel) <= version_tuple(__version__) for k in ks}
        seed = self._seed()
        back = {k: v for k, v in kept.items() if k in known and _seed_has(seed, k) is False}
        # a key whose section is gone from the seed meanwhile (provisioning removed…) waits for it, said why
        orphan = sorted(k for k in kept if k in known and _seed_has(seed, k) is None)
        done: list[str] = []
        if back:
            def put(s: dict) -> None:
                for k, v in back.items():
                    if _seed_has(s, k) is False:
                        _seed_put(s, k, v)
            try:
                self.update_seed(put, user=user, action="seed.migrate", component="seed",
                                 change="разделы, сохранённые при откате, возвращены: " + ", ".join(sorted(back)))
            except LifecycleError as exc:     # the seed changed meanwhile (a cluster removed…): kept aside, said why
                file, names = side.name, ", ".join(sorted(back))
                why = "; ".join(str(d) for d in (exc.details or []))[:500]
                return [f"разделы {names} из {file} не возвращены — {exc}: {why}"]
            done.append("разделы seed, сохранённые при откате, возвращены: " + ", ".join(sorted(back)))
        if orphan:
            done.append(f"в {side.name} остаются {', '.join(orphan)}: раздела seed, в который они входят, нет — "
                        "верните его, и при следующем «tulpar seed migrate» они вернутся")
        rest = {k: v for k, v in kept.items() if k not in known or k in orphan}   # for a later release still
        if rest:
            side.write_text(yaml.safe_dump(rest, sort_keys=False, allow_unicode=True), "utf-8")
        else:
            side.unlink(missing_ok=True)
        return done

    def migrate_seed(self, user: str | None = "system") -> list[str]:
        """Changes of the seed a new release needs on a site deployed by an older one (run by the package's postinst,
        idempotent). Returns what was changed (Russian), nothing when the seed is up to date or absent.

        * 1.11.0 — new Kubernetes VMs are named master1…/worker1…: a site whose DevOps add-on was ever deployed keeps
          k8s-cp01…/k8s-w01… (``components.devops.node_names: legacy``), its live nodes are not renamed.
        * 1.14.0 — the sections a downgrade moved aside (``downgrade_seed``) come back."""
        if not self.seed_path.exists():
            return []
        restored = self._restore_newer(user)
        seed = self._seed()
        dv = (seed.get("components") or {}).get("devops") or {}
        done: list[str] = []
        if dv.get("enabled") and "node_names" not in dv and self.states()["devops"]["state"] != "disabled":
            def pin(s: dict) -> None:
                s["components"]["devops"]["node_names"] = "legacy"
            self.update_seed(pin, user=user, action="seed.migrate", component="devops",
                             change="components.devops.node_names: legacy (прежние имена ВМ Kubernetes)")
            done.append("Kubernetes: развёрнутые ВМ сохраняют прежние имена k8s-cp01…/k8s-w01… "
                        "(components.devops.node_names: legacy)")
        return restored + done

    @staticmethod
    def _with(seed: dict, name: str, enabled: bool | None, params: dict | None = None) -> dict:
        """``seed`` with ``params`` of the component ``name`` and its flag ``enabled`` — ``None``: the flag as the seed
        has it, absent if absent (1.56.6: a flag the seed does not set takes the resolver's default — on for node
        tuning, on for the cluster of several nodes)."""
        s = copy.deepcopy(seed)
        if params:
            section = COMPONENTS.get(name, {}).get("section")
            if section:  # parameters of san/tuning live in their own top-level section (storage, tuning)
                if not isinstance(s.get(section), dict):
                    s[section] = {}
                target = s[section]
            else:
                target = s.setdefault("components", {}).setdefault(name, {})
            target.update({k: v for k, v in params.items() if k != "enabled"})
        if enabled is not None:
            s.setdefault("components", {}).setdefault(name, {})["enabled"] = enabled
        return s

    def _keep_asked(self, name: str, params: dict) -> None:
        """The parameters of an enable or reapply go into the seed when its run starts, the component's flag as it is
        (1.56.6). The flag changes only when the run succeeds, as before; the parameters were kept only then too, and
        a run that failed lost what was asked: the console's form, the API's read and «Повторное применение» gave the
        seed's — for a component never deployed, the defaults (the stand, 14.12: a Kubernetes cluster without GitLab
        and Harbor failed in an add-on, and the retry deployed both)."""
        seed = self._seed()
        asked = self._with(seed, name, None, params)
        if asked != seed:
            self._write_seed(asked)

    # -- planning (no side effects) -----------------------------------------
    def plan(self, name: str, action: str, *, params: dict | None = None, mode: str = "disable") -> dict:
        """Validate an action; returns {config, seed, warnings, blockers}."""
        if name not in COMPONENTS:
            raise LifecycleError(f"неизвестный компонент: {name}", code="unknown")
        meta = COMPONENTS[name]
        states = self.states()
        seed = self._seed()
        blockers: list[str] = []
        warnings: list[str] = []
        if states[name]["state"] in ("enabling", "disabling"):
            blockers.append(f"над компонентом уже выполняется операция ({states[name]['state']})")
        if action == "enable" or action == "reapply":
            new_seed = self._with(seed, name, True, params)
            try:
                r = resolve(new_seed)
            except SeedError as exc:
                raise LifecycleError("параметры компонента неверны", code="invalid", details=exc.errors) from exc
            warnings += r.warnings
            for dep, why in _hard_deps(r.config)[name]:
                if not r.config["components"][dep]["enabled"] or states[dep]["state"] != "enabled":
                    if dep == "ceph" and "storage: auto" in why:
                        continue  # storage auto falls back to local storage
                    warnings.append(f"зависимость «{COMPONENTS[dep]['title']}» не включена: {why}")
            return {"config": r.config, "seed": new_seed, "warnings": warnings, "blockers": blockers}
        if action == "disable":
            if meta.get("core"):
                blockers.append(f"«{meta['title']}» — базовый компонент и не отключается")
            if mode not in ("disable", "purge"):
                raise LifecycleError("режим должен быть disable или purge", code="invalid")
            if states[name]["state"] == "disabled" and mode == "disable":
                warnings.append("компонент уже отключён — будет выполнена повторная очистка")
            try:
                r = resolve(self._with(seed, name, True))  # removal needs the full description
            except SeedError as exc:
                raise LifecycleError("seed содержит ошибки", code="invalid", details=exc.errors) from exc
            cur = resolve(seed).config if (seed.get("components") or {}).get(name, {}).get("enabled") else r.config
            for other, deps in _hard_deps(cur).items():
                if other == name or states[other]["state"] != "enabled":
                    continue
                for dep, why in deps:
                    if dep == name:
                        blockers.append(f"от компонента зависит «{COMPONENTS[other]['title']}»: {why}. "
                                        f"Сначала отключите «{COMPONENTS[other]['title']}».")
            if name == "powerdns" and states["sdn"]["state"] == "enabled":
                warnings.append("DNS-плагин будет снят с зон SDN; записи ВМ в DNS перестанут обновляться")
            if mode == "purge":
                warnings.append("ПОЛНОЕ УДАЛЕНИЕ: ВМ и их данные будут уничтожены без возможности восстановления")
            return {"config": r.config, "seed": self._with(seed, name, False), "warnings": warnings,
                    "blockers": blockers}
        raise LifecycleError(f"неизвестное действие: {action}", code="invalid")

    # -- execution (job bodies) ---------------------------------------------
    def _licensed(self, name: str, action: str) -> None:
        """A component of the commercial edition is enabled or applied again only while the licence lets the
        commercial functions run (1.17.0 review: «Компоненты» and the command line ran them in the free edition).
        Disabling one is always allowed; without the console (a node) nothing is checked here."""
        if name not in CLOSED_COMPONENTS or action not in ("enable", "reapply"):
            return
        from . import ext
        lic = ext.module("ozek.licensing")
        if lic is None:
            return
        ok, why = lic.commercial(self.state_dir)
        if not ok:
            raise LifecycleError(f"«{COMPONENTS[name]['title']}» — функция коммерческой редакции: {why}. Загрузите "
                                 "ключ лицензии в разделе «Лицензирование».", code="blocked")

    def run(self, ctx, name: str, action: str, *, user: str | None = None, params: dict | None = None,
            mode: str = "disable", secrets: dict | None = None,
            playbook_runner: Callable[..., tuple[int, dict]] | None = None, playbook: str | None = None) -> dict:
        """Job body: performs the action, updates seed/state/audit. Raises on failure.

        ``playbook`` (``reapply`` only): run this part of the component instead of its whole deploy playbook, e.g.
        ``80-devops-ingress.yml`` for the routes of the Kubernetes ingress edited in the console."""
        if playbook is not None and (action != "reapply" or playbook not in (COMPONENTS.get(name) or {}).get(
                "parts", ())):
            raise LifecycleError(f"часть {playbook} для «{name}» ({action}) не предусмотрена", code="invalid")
        self._licensed(name, action)
        from . import runner
        p = self.plan(name, action, params=params, mode=mode)
        if p["blockers"]:
            raise LifecycleError("; ".join(p["blockers"]), code="blocked")
        for w in p["warnings"]:
            ctx.log(f"ВНИМАНИЕ: {w}")
        meta = COMPONENTS[name]
        busy = "enabling" if action in ("enable", "reapply") else "disabling"
        prev = self.state(name)
        self._set(name, state=busy, job=ctx.id, user=user, error=None, mode=mode if action == "disable" else None)
        self.audit(user, f"{action}-start", name, job=ctx.id, mode=mode if action == "disable" else None)
        run_pb = playbook_runner or runner.run_playbook
        try:
            if params is not None and action in ("enable", "reapply"):
                self._keep_asked(name, params)
            if name == "migrator":
                ctx.progress(50, phase=meta["title"])
                if action == "disable":
                    self._ensure_no_migrations(ctx, self.state_dir)
            else:
                pb = playbook or (meta["deploy"] if action in ("enable", "reapply") else meta["remove"])
                if not pb:
                    raise LifecycleError(f"для «{meta['title']}» действие {action} не предусмотрено", code="invalid")
                sec = secrets if secrets is not None else _site_secrets(p["config"])
                # the deployed components this change links (1.56.1): updated before the component when it comes or
                # changes, after it when it goes — each with the model as it will be
                linked = [COMPONENTS[d]["deploy"] for d in _linked(p["config"], name)
                          if self.states()[d]["state"] == "enabled"] if playbook is None else []
                with runner.run_dir("tulpar-lc-") as td:
                    files = runner.write_workdir(p["config"], sec, Path(td), local_controller=True)
                    (Path(td) / "tmp").mkdir(exist_ok=True)
                    after = None
                    if action == "disable" and linked:
                        after = runner.write_workdir(resolve(p["seed"]).config, sec, Path(td) / "after",
                                                     local_controller=True)
                        (Path(td) / "after" / "tmp").mkdir(exist_ok=True)
                    if action in ("enable", "reapply") and not meta.get("core") and playbook is None:
                        steps = [("10-evi-base.yml", files), *((x, files) for x in linked), (pb, files)]
                    else:
                        steps = [(pb, files), *((x, after) for x in (linked if after else []))]
                    for i, (step, step_files) in enumerate(steps):
                        ctx.check_cancel()
                        ctx.progress(100.0 * i / len(steps), phase=meta["title"], detail=step)
                        ctx.log(f"===== {meta['title']}: {step} =====")
                        extra = ["-e", f"tulpar_remove_mode={mode}"] if action == "disable" and step == pb else []
                        rc, recap = run_pb(ctx, step_files, step, extra_args=extra)
                        if rc != 0:
                            raise LifecycleError(f"{step} завершился с ошибкой (код {rc})", code="playbook")
            if action in ("enable", "reapply", "disable"):
                self._write_seed(p["seed"])
            final = "enabled" if action in ("enable", "reapply") else "disabled"
            self._set(name, state=final, job=ctx.id, user=user, error=None,
                      mode=mode if action == "disable" else None)
            self.audit(user, action, name, job=ctx.id, result="ok", mode=mode if action == "disable" else None)
            ctx.progress(100, phase="Готово")
            return {"component": name, "action": action, "state": final, "warnings": p["warnings"]}
        except Exception as exc:
            self._set(name, state="failed", job=ctx.id, user=user, error=str(exc)[:500],
                      mode=prev.get("mode"))
            self.audit(user, action, name, job=ctx.id, result="failed", error=str(exc)[:300])
            raise

    def run_dataservices(self, ctx, action: str, names: list[str], *, user: str | None = None,
                         secrets: dict | None = None,
                         playbook_runner: Callable[..., tuple[int, dict]] | None = None) -> dict:
        """Job body of some instances of the data services (docs/STAGE11.md §5): ``deploy`` — their VMs and services
        (85-dataservices.yml -e ds_only=…; the component becomes «enabled»); ``purge`` — their VMs are destroyed with
        the data (remove/85-dataservices.yml) and the instances leave the seed. The instances must be in the seed."""
        from . import runner
        if action not in ("deploy", "purge"):
            raise LifecycleError(f"неизвестное действие: {action}", code="invalid")
        if action == "deploy":
            self._licensed("dataservices", "enable")
        seed = self._seed()
        enabled = self._with(seed, "dataservices", True)
        try:
            config = resolve(enabled).config
        except SeedError as exc:
            raise LifecycleError("seed содержит ошибки", code="invalid", details=exc.errors) from exc
        have = {i["name"]: i for i in config["components"]["dataservices"]["instances"]}
        missing = [n for n in names if n not in have]
        if not names or missing:
            names_ = ", ".join(missing or ["—"])
            raise LifecycleError(f"нет таких экземпляров: {names_}", code="invalid")
        if action == "purge":
            users = sorted({i["name"] for i in have.values() for d in i.get("depends") or [] if d in names
                            and i["name"] not in names})
            if users:
                raise LifecycleError(f"экземпляр PostgreSQL используется Keycloak: {', '.join(users)} — сначала "
                                     "удалите их или переведите на другую базу", code="blocked")
        state = self.state("dataservices")
        if state.get("state") in ("enabling", "disabling") and state.get("job") != getattr(ctx, "id", None):
            raise LifecycleError("над сервисами данных уже выполняется операция", code="busy")
        what = ", ".join(names)
        self.audit(user, f"instance-{action}-start", "dataservices", job=ctx.id, instances=names)
        run_pb = playbook_runner or runner.run_playbook
        sec = secrets if secrets is not None else _site_secrets(config)
        try:
            with runner.run_dir("tulpar-ds-") as td:
                files = runner.write_workdir(config, sec, Path(td), local_controller=True)
                (Path(td) / "tmp").mkdir(exist_ok=True)
                pb = "85-dataservices.yml" if action == "deploy" else "remove/85-dataservices.yml"
                extra = ["-e", f"ds_only={','.join(names)}"]
                if action == "purge":
                    extra += ["-e", "tulpar_remove_mode=purge"]
                ctx.progress(5, phase="Сервисы данных", detail=what)
                ctx.log(f"===== Сервисы данных: {pb} ({what}) =====")
                rc, _recap = run_pb(ctx, files, pb, extra_args=extra)
                if rc != 0:
                    raise LifecycleError(f"{pb} завершился с ошибкой (код {rc})", code="playbook")
            if action == "deploy":
                if not ((seed.get("components") or {}).get("dataservices") or {}).get("enabled"):
                    self._write_seed(enabled)
                self._set("dataservices", state="enabled", job=ctx.id, user=user, error=None, mode=None)
            else:
                def drop(s: dict) -> None:
                    ds = s["components"]["dataservices"]
                    ds["instances"] = [i for i in ds.get("instances") or [] if i.get("name") not in names]
                self.update_seed(drop, user=user, action="instance-removed", component="dataservices",
                                 instances=names)
            self.audit(user, f"instance-{action}", "dataservices", job=ctx.id, result="ok", instances=names)
            ctx.progress(100, phase="Готово")
            return {"component": "dataservices", "action": action, "instances": names}
        except Exception as exc:
            self.audit(user, f"instance-{action}", "dataservices", job=ctx.id, result="failed", instances=names,
                       error=str(exc)[:300])
            raise

    @staticmethod
    def _ensure_no_migrations(ctx, state_dir: Path) -> None:
        from .jobs import JobManager
        running = [j for j in JobManager(state_dir).list(limit=50, kind="migrate")
                   if j["status"] in ("queued", "running") and j["id"] != getattr(ctx, "id", None)]
        if running:
            ids = ", ".join(j["id"] for j in running)
            raise LifecycleError(f"идут миграции: {ids} — дождитесь завершения или отмените их", code="busy")
        ctx.log("активных миграций нет")


def _site_secrets(config: dict) -> dict:
    from . import secrets as secrets_mod
    return secrets_mod.ensure_site(config["site"]["name"], config=config)


def is_enabled(name: str) -> bool:
    """Shortcut for feature gates (e.g. the migrator API)."""
    seed = os.environ.get("TULPAR_SEED", "/etc/tulpar/site.yaml")
    return Lifecycle(seed).is_enabled(name)
