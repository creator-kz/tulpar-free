# SPDX-License-Identifier: BUSL-1.1
"""Runs the component playbooks with ansible-playbook and streams output into a job."""
from __future__ import annotations

import collections
import json
import os
import queue
import re
import shutil
import signal
import subprocess  # nosec B404 - fixed argv, no shell
import tempfile
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import yaml

from . import controller_role, hostns, inventory
from .jobs import JobContext, known_values, redact


def _on(name: str) -> Callable[[dict], bool]:
    return lambda c: bool((c["components"].get(name) or {}).get("enabled"))


# (component key, playbook file, predicate on the resolved model, title)
PLAYBOOKS: list[tuple[str, str, Callable[[dict], bool], str]] = [
    ("preflight", "00-preflight.yml", lambda c: True, "Проверка узлов"),
    ("base", "10-evi-base.yml", lambda c: True, "Базовая настройка EVI"),
    # stage 2: node tuning and SAN (sessions, multipath, shared LVM) before the cluster and Ceph
    ("tuning", "12-tuning.yml", _on("tuning"), "Оптимизация узлов"),
    ("san", "15-san.yml", _on("san"), "СХД (SAN) и multipath"),
    ("cluster", "20-cluster.yml", lambda c: c["components"]["cluster"]["enabled"], "Кластер EVI"),
    # stage 6: the metrics platform right after the cluster (every later component is watched while it deploys)
    ("metrics", "25-metrics.yml", lambda c: True, "Метрики"),
    ("ceph", "30-ceph.yml", lambda c: c["components"]["ceph"]["enabled"], "Ceph"),
    ("hoststore", "35-hoststore.yml", _on("hoststore"), "HostStore SDS"),
    ("sdn", "40-sdn.yml", lambda c: c["components"]["sdn"]["enabled"], "SDN"),
    ("powerdns", "50-powerdns.yml", lambda c: c["components"]["powerdns"]["enabled"], "PowerDNS"),
    ("samba_ad", "55-samba-ad.yml", lambda c: c["components"]["samba_ad"]["enabled"], "Samba AD DC"),
    ("lb", "60-lb.yml", lambda c: c["components"]["lb"]["enabled"], "Балансировщик"),
    ("pbs", "70-pbs.yml", lambda c: c["components"]["pbs"]["enabled"], "EVI Backup Server"),
    ("backup", "75-backup.yml", _on("backup"), "Резервное копирование"),
    ("devops", "80-devops.yml", lambda c: c["components"]["devops"]["enabled"], "DevOps (K8s/GitLab/Harbor)"),
    # stage 7: automatic provisioning of servers (PXE on the controller)
    ("provision", "17-provision.yml", lambda c: c["components"].get("provision", {}).get("enabled", False),
     "Автоматическая подготовка серверов"),
    # stage 20: the multi-controller last — the platform in place before the controller is; also when it is switched
    # off on a node that was a candidate (the role is given back)
    ("controller_ha", "92-controller-ha.yml",
     lambda c: bool((c.get("controller_ha") or {}).get("enabled")) or bool(controller_role.info()), "Мультиконтроллер"),
]
COMPONENTS = [p[0] for p in PLAYBOOKS]
ALWAYS = {"preflight", "base"}
NO_PLAYBOOK = {"migrator"}  # switched on/off by the lifecycle gate only
_RECAP_RE = re.compile(r"^(\S+)\s+:\s+ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)"
                       r"(?:\s+skipped=(\d+))?(?:\s+rescued=(\d+))?(?:\s+ignored=(\d+))?")


def ansible_dir() -> Path:
    env = os.environ.get("TULPAR_ANSIBLE_DIR")
    if env:
        return Path(env)
    for cand in (Path(__file__).resolve().parents[2] / "ansible", Path("/usr/share/tulpar/ansible")):
        if (cand / "playbooks").is_dir():
            return cand
    raise FileNotFoundError("ansible directory not found (set TULPAR_ANSIBLE_DIR)")


def select(config: dict, only: Iterable[str] | None = None, skip: Iterable[str] | None = None) -> list[tuple]:
    only_s = set(only or []) - NO_PLAYBOOK
    skip_s = set(skip or []) - NO_PLAYBOOK
    unknown = (only_s | skip_s) - set(COMPONENTS)
    if unknown:
        raise ValueError(f"неизвестные компоненты: {', '.join(sorted(unknown))}")
    out = []
    for key, pb, pred, title in PLAYBOOKS:
        if key in skip_s:
            continue
        if only_s and key not in only_s and key not in ALWAYS:
            continue
        if pred(config):
            out.append((key, pb, title))
    return out


def parse_recap(lines: list[str]) -> dict[str, dict[str, int]]:
    recap: dict[str, dict[str, int]] = {}
    in_recap = False
    for line in lines:
        if line.startswith("PLAY RECAP"):
            in_recap = True
            continue
        if in_recap:
            m = _RECAP_RE.match(line.strip())
            if m:
                recap[m.group(1)] = {"ok": int(m.group(2)), "changed": int(m.group(3)),
                                     "unreachable": int(m.group(4)), "failed": int(m.group(5))}
    return recap


def write_workdir(config: dict, secrets: dict, workdir: Path, *, local_controller: bool | None = None) -> dict:
    config = controller_role.runtime(config)      # the multi-controller: the active node is the controller
    workdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    inv = inventory.build(config, local_controller=local_controller)
    (workdir / "inventory.yml").write_text(yaml.safe_dump(inv, sort_keys=False), "utf-8")
    (workdir / "vars.json").write_text(json.dumps({"tulpar": config}, ensure_ascii=False), "utf-8")
    sp = workdir / "secrets.json"
    fd = os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"tulpar_secrets": secrets}, fh)
    return {"inventory": workdir / "inventory.yml", "vars": workdir / "vars.json", "secrets": sp}


STOP_GRACE_S = 30       # after SIGTERM to the process group of ansible-playbook, SIGKILL
# A run's files when the process has mounts of its own (the console's units, PrivateTmp=yes): their /tmp is not
# the host's, and the playbook runs in the host's mounts (tulpar.hostns). /run is the same in both.
RUN_BASE = Path("/run/tulpar/deploy")
RECAP_LINES = 20000     # the recap is at the end: only the tail of a long output is kept in memory


def _with_parent(cmd: list[str]) -> list[str]:
    """ansible-playbook runs in a session of its own (so that it is stopped as a group) and so outlived the tulpar
    process that ran it: when that process died (1.9.0 system test: the SSH session of a command-line acceptance
    dropped), the orphan went on changing SDN behind a job marked as interrupted while the operator repeated it.
    setpriv --pdeathsig: ansible-playbook gets SIGTERM when its parent goes (util-linux, on every node)."""
    import shutil
    setpriv = shutil.which("setpriv")
    return [setpriv, "--pdeathsig", "TERM", "--", *cmd] if setpriv else cmd


def _signal_group(proc: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def run_playbook(ctx: JobContext | None, files: dict, playbook: str, *, check: bool = False,
                 extra_args: list[str] | None = None, log: Callable[[str], None] | None = None,
                 timeout: int = 4 * 3600, env_extra: dict[str, str] | None = None,
                 secrets: dict | None = None) -> tuple[int, dict]:
    """Run one playbook, its output line by line into the job. The output is read by a thread, so that a
    cancellation and the ``timeout`` act within a second even while ansible prints nothing (an SSH that hangs);
    ansible-playbook runs in its own process group, which is stopped as a whole (its ssh children too):
    SIGTERM, then SIGKILL after 30 s. → (exit code; -9 on timeout, -15 when cancelled, recap). ``secrets``: the
    site's — each of their values is masked wherever a line shows it (the audit of 1.18.0, CORE-05: a task without
    ``no_log`` printed one inside JSON, which the masking of markers did not see)."""
    known = known_values(secrets) if secrets else None
    adir = ansible_dir()
    binary = os.environ.get("TULPAR_ANSIBLE_PLAYBOOK", "ansible-playbook")
    cmd = [binary, "-i", str(files["inventory"]), "-e", f"@{files['vars']}", "-e", f"@{files['secrets']}",
           str(adir / "playbooks" / playbook)]
    if check:
        cmd += ["--check", "--diff"]
    cmd += extra_args or []
    env = dict(os.environ)
    env.update({"ANSIBLE_CONFIG": str(adir / "ansible.cfg"), "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_FORCE_COLOR": "0", "PYTHONUNBUFFERED": "1",
                "ANSIBLE_LOCAL_TEMP": str(Path(files["inventory"]).parent / "tmp")})
    env.update(env_extra or {})
    emit = log or (ctx.log if ctx else print)
    emit("$ " + redact(" ".join(cmd), known))
    lines: collections.deque[str] = collections.deque(maxlen=RECAP_LINES)
    # In PID 1's mounts: what the tasks on the console's own node mount (an OSD's directory), and the guests they
    # start, must be the host's. Found on the stand, 11.12.2026: the controller's OSD never came up. The run's
    # files must be where the host sees them (run_dir); a run whose files it does not see stays as before.
    run_cmd = cmd
    if hostns.private_mounts():
        if hostns.path(Path(files["inventory"]).absolute()).exists():
            run_cmd = hostns.argv(cmd, private=True)
        else:
            emit("--- файлы прогона не видны узлу: сценарий выполняется в монтированиях службы")
    proc = subprocess.Popen(_with_parent(run_cmd), cwd=adir, env=env, stdout=subprocess.PIPE,  # nosec B603
                            stderr=subprocess.STDOUT, text=True, bufsize=1, start_new_session=True)
    if proc.stdout is None:
        raise RuntimeError("ansible-playbook stdout not captured")
    out: queue.Queue[str | None] = queue.Queue()

    def pump() -> None:
        try:
            for raw in proc.stdout:  # type: ignore[union-attr]
                out.put(raw)
        finally:
            out.put(None)
    reader = threading.Thread(target=pump, name=f"ansible-{playbook}", daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    stopped: str | None = None
    kill_at = 0.0
    while True:
        try:
            raw = out.get(timeout=1.0)
        except queue.Empty:
            raw = ""
        if raw is None:
            break
        if raw:
            line = raw.rstrip("\n")
            lines.append(line)
            emit(redact(line, known))
        now = time.monotonic()
        if stopped is None and ((ctx is not None and ctx.cancelled()) or now > deadline):
            stopped = "cancelled" if now <= deadline else "timeout"
            why = "отмена задания" if stopped == "cancelled" else f"превышено время ({timeout} с)"
            emit(f"--- ansible-playbook остановлен: {why}")
            _signal_group(proc, signal.SIGTERM)
            kill_at = now + STOP_GRACE_S
        elif stopped is not None and kill_at and now > kill_at:
            _signal_group(proc, signal.SIGKILL)
            kill_at = 0.0
    try:
        rc = proc.wait(timeout=STOP_GRACE_S)
    except subprocess.TimeoutExpired:
        _signal_group(proc, signal.SIGKILL)
        rc = proc.wait()
    reader.join(timeout=5)
    if stopped == "timeout":
        rc = -9
    elif stopped == "cancelled":
        rc = -15
    return rc, parse_recap(list(lines))


def run_base() -> Path | None:
    """Where a run keeps its files: tempfile's default, or :data:`RUN_BASE` (0700) from mounts of its own."""
    if not hostns.private_mounts():
        return None
    RUN_BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    RUN_BASE.chmod(0o700)
    return RUN_BASE


# a run's directory in RUN_BASE: its prefix, the process that made it, tempfile's part
_RUN_NAME = re.compile(r"(?:[a-z]+-)+(\d+)-[A-Za-z0-9_]+")


def run_dir(prefix: str) -> tempfile.TemporaryDirectory:
    """The temporary directory of a run's files (inventory, model, secrets, the checks' results): every caller of
    :func:`write_workdir` takes it from here, so that the playbook in PID 1's mounts sees them (:func:`run_base`).

    In :data:`RUN_BASE` the name carries the process, and the directories of processes that are gone go first: /run
    outlives a console killed in the middle of a run (the review of 11.12.2026), the site's secrets among its files.
    """
    base = run_base()
    if base is None:
        return tempfile.TemporaryDirectory(prefix=prefix)
    for d in base.iterdir():
        m = _RUN_NAME.fullmatch(d.name)
        if m and d.is_dir() and not d.is_symlink() and not Path(f"/proc/{m.group(1)}").exists():
            shutil.rmtree(d, ignore_errors=True)
    return tempfile.TemporaryDirectory(prefix=f"{prefix}{os.getpid()}-", dir=base)


def _mark(ctx: JobContext, names: list[str], user: str | None) -> None:
    from .lifecycle import COMPONENTS, Lifecycle
    names = [n for n in names if n in COMPONENTS]
    if names:
        lc = Lifecycle()
        lc.mark(names, "enabled", job=getattr(ctx, "id", None), user=user)
        for n in names:
            lc.audit(user, "deploy", n, job=getattr(ctx, "id", None), result="ok")


def deploy(ctx: JobContext, config: dict, secrets: dict, *, only: Iterable[str] | None = None,
           skip: Iterable[str] | None = None, check: bool = False, workdir: str | None = None,
           local_controller: bool | None = None, mark_state: bool = False,
           user: str | None = None) -> dict[str, Any]:
    """Job body: run all selected component playbooks in order; stop at the first failure.

    ``mark_state`` records successfully deployed components as enabled in the lifecycle state
    (used by the web console, the CLI and autodeploy; not by tests or check mode).
    """
    config = controller_role.runtime(config)
    why = controller_role.refusal(config)
    if why:
        raise RuntimeError(why)
    steps = select(config, only, skip)
    if any(key == "controller_ha" for key, _pb, _t in steps) and \
            not (ansible_dir() / "playbooks" / "92-controller-ha.yml").exists():
        raise RuntimeError("мультиконтроллер (controller_ha) — модуль коммерческой редакции, а он не установлен")
    tmp_ctx = run_dir("tulpar-run-") if workdir is None else None
    wd = Path(workdir or tmp_ctx.name)  # type: ignore[union-attr]
    results: dict[str, Any] = {"steps": []}
    try:
        files = write_workdir(config, secrets, wd, local_controller=local_controller)
        (wd / "tmp").mkdir(exist_ok=True, mode=0o700)
        for i, (key, pb, title) in enumerate(steps):
            ctx.check_cancel()
            ctx.progress(100.0 * i / max(1, len(steps)), phase=title, detail=pb)
            ctx.log(f"===== [{i + 1}/{len(steps)}] {title} ({pb}) =====")
            rc, recap = run_playbook(ctx, files, pb, check=check, secrets=secrets)
            results["steps"].append({"component": key, "playbook": pb, "rc": rc, "recap": recap})
            ctx.check_cancel()   # a cancelled job ends «cancelled», not as a failed step
            if rc != 0:
                raise RuntimeError(f"шаг '{title}' завершился с ошибкой (код {rc})")
            if mark_state and not check:
                _mark(ctx, [key], user)
        if mark_state and not check and config["components"].get("migrator", {}).get("enabled") \
                and (not only or "migrator" in set(only)):
            _mark(ctx, ["migrator"], user)
        ctx.progress(100.0, phase="Готово", detail="")
        return results
    finally:
        sp = wd / "secrets.json"
        if sp.exists():
            sp.unlink()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
