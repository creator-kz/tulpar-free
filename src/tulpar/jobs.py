# SPDX-License-Identifier: BUSL-1.1
"""Background job manager shared by the deployment engine and the migrator.

A job is a Python callable executed in a worker thread. It receives a
:class:`JobContext` used to append log lines, report progress and check for
cancellation. State is persisted under ``<state_dir>/jobs/<id>/`` so the web UI
and CLI can follow jobs across restarts of the API process:

  state.json  — {"id","kind","title","status","progress","phase","detail",
                 "created","started","finished","error","result"}
  log.txt     — append-only, UTF-8, one line per message

Status values: queued | running | succeeded | failed | cancelled.
Secrets must never be passed to ``log``; use :func:`redact` for command lines.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import threading
import time
import traceback
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

DEFAULT_STATE_DIR = os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar")
_SECRET_RE = re.compile(r"(?i)(password|passwd|secret|token|key|authorization)([=: ]+)(\S+)")
# the audit of 1.18.0, CORE-05: the forms the marker above missed. JSON and Python dicts (Ansible's «FAILED! => {…}»):
# a quoted name holding a secret's word, then its quoted value; «Authorization: Bearer <token>» — the token, not the
# word «Bearer»; a password in a URL; an option «--password 'x y'» quoted. Possessive and anchored: each run is read
# once (a pattern scanning from every word boundary took seconds on a long line of a journal)
_QUOTED_PAIR = re.compile(r"(?i)([\"'])([\w.-]*+)\1(\s*+:\s*+)([\"'])((?:(?!\4)[^\\]|\\.)*+)\4")
_SECRET_WORD = re.compile(r"(?i)password|passwd|passphrase|secret|token|apikey|api_key|private_?key|psk")
_AUTH_HEADER = re.compile(r"(?i)(\bauthorization\s*+[:=]\s*+(?:bearer|basic|token|pveapitoken)?[\s=]*+)[^\s\"',;]++")
_URL_PASSWORD = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}+://[^/\s:@\"']++:)[^@\s/\"']++@")
_QUOTED_OPTION = re.compile(r"(?i)(--[\w-]{0,64}?(?:password|passwd|secret|token)[\w-]{0,64}+[= ])"
                            r"('[^']*+'|\"[^\"]*+\")")
# the analysis of 25.11.2026 (1.21.4): what the patterns of 1.18 still left. A private key in PEM (or OpenPGP's
# armour) — its body to the END of the same armour, to the END of another or to the end of a log cut short
# (:func:`_pem_key`); a certificate is public and stays. «Cookie:» and
# «Set-Cookie:» — the rest of the line; the console's and EVI's cookies and the CSRF token where they stand. «pass=»
# and «pwd=» of mount options and connection strings (an «=» right after: «3 passed» stays). A line «name = value»
# of a configuration whose name holds CHAP's, a password's or a community's word (iscsid.conf, snmpd.conf). SNMP's
# community: after «community» or «rocommunity», after «-c» of the snmp tools.
_PEM_KEY = re.compile(r"(-----BEGIN ((?:[A-Z0-9]++ ){0,4})PRIVATE KEY( BLOCK|)-----)(?:[^-]|-(?!----END ))*+"
                      r"(?:(-----END \2PRIVATE KEY\3-----)|(?=-----END )|\Z)")
_COOKIE_LINE = re.compile(r"(?im)(\b(?:set-)?cookie[ \t]*+:[ \t]*+)[^\r\n]++")
_COOKIE_VALUE = re.compile(r"(?i)\b(PVEAuthCookie|CSRFPreventionToken|tulpar_sid|tulpar_svc|tulpar_login)"
                           r"(=|[ \t]*+:[ \t]*+)[^;\s\"',&]++")
_SHORT_PASS = re.compile(r"(?i)(?<![\w.-])(pass|pwd)=[^\s&;,\"'<>]++")
_CONF_SECRET = re.compile(r"(?im)^([ \t]*+[\w.\-]{0,64}?(?:chap|password|passwd|community)[\w.\-]{0,64}+[ \t]*+"
                          r"[=:][ \t]*+)(?!\*\*\*)\S[^\r\n]*+")
_COMMUNITY = re.compile(r"(?i)(\b(?:ro|rw)?community6?[ \t]++)(?!string\b|\*\*\*)[^\s'\"]++")
# the line of an snmp tool, from its first name on; then every «-c <community>» of the rest of the line. A pattern that
# looked for «-c» from each name read the rest of the line again from each: «snmpget snmpget …» without «-c», 128 kB in
# one line, took 26 s (the pre-production check of 25.11.2026, T-2) — and the names of a configuration's line and of a
# quoted option are bounded for the same reason (64 characters each side of the word)
_SNMP_LINE = re.compile(r"(?im)^([^\r\n]*?\bsnmp(?:walk|bulkwalk|get|getnext|bulkget|set|table|trap|inform|status|df"
                        r"|netstat)\b)([^\r\n]*+)")
_SNMP_C = re.compile(r"([ \t]-c[ \t]*+)[^\s'\"]++")
KNOWN_MIN = 6        # a known secret shorter than this is not looked for: it would hit ordinary words and numbers


def _pem_key(m: re.Match) -> str:
    """A private key's body masked, its armour's lines kept. The body ends at its own END — or at the END of another
    armour (a key cut short in a log that goes on; its own END with another label), or at the end of the text (the
    review of 1.21.5: those two left the body as it was)."""
    if m.group(4):
        return f"{m.group(1)}\n***\n{m.group(4)}"
    return f"{m.group(1)}\n***" + ("\n" if m.end() < len(m.string) else "")


def _quoted_pair(m: re.Match) -> str:
    if not _SECRET_WORD.search(m.group(2)):
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}{m.group(4)}***{m.group(4)}"


def known_values(data: object, out: set[str] | None = None) -> set[str]:
    """Every string of ``data`` (the site's secrets: a dict of strings, lists and dicts) long enough to look for."""
    out = set() if out is None else out
    if isinstance(data, str):
        if len(data) >= KNOWN_MIN:
            out.add(data)
    elif isinstance(data, dict):
        for v in data.values():
            known_values(v, out)
    elif isinstance(data, (list, tuple, set)):
        for v in data:
            known_values(v, out)
    return out


def mask_known(text: str, known: set[str] | frozenset[str] | None = None) -> str:
    """The precise part of :func:`redact`: each of the ``known`` values wherever it stands, quoted secrets of JSON and
    dicts, the token of an Authorization header, a password in a URL, a quoted password option — never a word after
    «key» (the log of a person's playbook keeps its own words)."""
    for v in sorted(known or (), key=len, reverse=True):     # the longest first: one inside another is taken whole
        if v in text:
            text = text.replace(v, "***")
    text = _PEM_KEY.sub(_pem_key, text)
    text = _QUOTED_PAIR.sub(_quoted_pair, text)
    text = _AUTH_HEADER.sub(lambda m: m.group(1) + "***", text)
    text = _COOKIE_LINE.sub(lambda m: m.group(1) + "***", text)
    text = _COOKIE_VALUE.sub(lambda m: m.group(1) + m.group(2) + "***", text)
    text = _URL_PASSWORD.sub(lambda m: m.group(1) + "***@", text)
    text = _QUOTED_OPTION.sub(lambda m: m.group(1) + "***", text)
    text = _SHORT_PASS.sub(lambda m: m.group(1) + "=***", text)
    text = _CONF_SECRET.sub(lambda m: m.group(1) + "***", text)
    text = _COMMUNITY.sub(lambda m: m.group(1) + "***", text)
    return _SNMP_LINE.sub(lambda m: m.group(1) + _SNMP_C.sub(lambda c: c.group(1) + "***", m.group(2)), text)


def redact(text: str, known: set[str] | frozenset[str] | None = None) -> str:
    """Mask values following password/secret/token/key markers, and everything :func:`mask_known` masks."""
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}***", mask_known(text, known))


class JobCancelled(Exception):
    pass


class JobBusy(Exception):
    """A platform job runs already (one at a time): ``job`` — its state."""

    def __init__(self, job: dict):
        super().__init__(job.get("title") or job.get("id") or "")
        self.job = job


# the platform's jobs — one at a time, whichever process starts them (the console, the API's service, the CLI);
# 1.34.0: a data service's deployment too (Ansible on the platform, the seed changed by a removal)
PLATFORM_KINDS = ("deploy", "component", "acceptance", "dataservices")
CANCEL_FILE = "cancel"         # 1.26.0: a cancel asked by another process — the job's own one stops it after its step


class JobFailed(Exception):
    """An expected failure of a job's work — a playbook or a run that ended with an error, a refusal: the log gets its
    message, the operator no Python traceback (kept for the unexpected). Found by the form fuzzer of stage 12: a failed
    Ansible run showed «Traceback (most recent call last)» on its job's page."""


class JobContext:
    def __init__(self, manager: JobManager, job_id: str):
        self._m = manager
        self.id = job_id
        self.user: str | None = None
        self._cancel = threading.Event()

    # -- reporting --------------------------------------------------------
    def log(self, msg: str) -> None:
        self._m._append_log(self.id, msg)

    def progress(self, pct: float | None = None, phase: str | None = None,
                 detail: str | None = None) -> None:
        upd: dict[str, Any] = {}
        if pct is not None:
            upd["progress"] = max(0.0, min(100.0, round(float(pct), 1)))
        if phase is not None:
            upd["phase"] = phase
        if detail is not None:
            upd["detail"] = detail
        if upd:
            self._m._update(self.id, **upd)

    def set_result(self, result: Any) -> None:
        self._m._update(self.id, result=result)

    # -- cancellation -----------------------------------------------------
    def cancelled(self) -> bool:
        """Asked to stop: in this process, or by another one (the job's ``cancel`` file, 1.26.0)."""
        if not self._cancel.is_set() and (self._m.root / self.id / CANCEL_FILE).exists():
            self._cancel.set()
        return self._cancel.is_set()

    def check_cancel(self) -> None:
        if self.cancelled():
            raise JobCancelled()


# jobs running in this process, shared by every JobManager instance (the web app, Lifecycle, CLI)
_LIVE: dict[str, JobContext] = {}
_LIVE_LOCK = threading.RLock()


def _proc_start(pid: int) -> str | None:
    """The start time of a process (clock ticks since boot, /proc/<pid>/stat field 22); None — cannot tell."""
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="ascii", errors="replace") as fh:
            return fh.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError, ValueError):
        return None


def _proc_started_at(pid: int) -> float | None:
    """When a process started, in seconds since the epoch (the boot's time from /proc/stat and the process's ticks);
    None — cannot tell. Exact to a second: the boot's time is a whole second."""
    ticks = _proc_start(pid)
    try:
        with open("/proc/stat", encoding="ascii", errors="replace") as fh:
            btime = next(int(line.split()[1]) for line in fh if line.startswith("btime "))
        return btime + int(ticks) / os.sysconf("SC_CLK_TCK") if ticks is not None else None
    except (OSError, StopIteration, ValueError, IndexError):
        return None


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


class JobManager:
    def __init__(self, state_dir: str | os.PathLike = DEFAULT_STATE_DIR, max_workers: int = 4):
        self.root = Path(state_dir) / "jobs"
        self.root.mkdir(parents=True, exist_ok=True, mode=0o750)
        self._lock = threading.RLock()
        self._ctx = _LIVE
        self._sem = threading.BoundedSemaphore(max_workers)

    # -- public API -------------------------------------------------------
    def start(self, kind: str, title: str, func: Callable[..., Any], *args: Any, job_result: dict | None = None,
              **kwargs: Any) -> str:
        """Run ``func(ctx, *args, **kwargs)`` in a thread; returns the job id. ``job_result``: the result the job
        has from the start (the objects it works on — so that a second request sees them at once)."""
        job_id = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        d = self.root / job_id
        d.mkdir(mode=0o750)
        # 1.24.0: who started it and the cluster it works on — the integration API shows a job where its cluster is
        user, cluster = kwargs.get("user"), kwargs.get("cluster")
        if not isinstance(cluster, str) and isinstance(job_result, dict):
            cluster = job_result.get("cluster")
        state = {"id": job_id, "kind": kind, "title": title, "status": "queued", "progress": 0.0,
                 "phase": "", "detail": "", "created": time.time(), "started": None,
                 "finished": None, "error": None, "result": job_result, "pid": os.getpid(), "boot": _boot_id(),
                 "pstart": _proc_start(os.getpid()), "user": user if isinstance(user, str) else None,
                 "cluster": cluster if isinstance(cluster, str) else None}
        ctx = JobContext(self, job_id)
        with _LIVE_LOCK:
            self._ctx[job_id] = ctx
        self._write_state(job_id, state)
        (d / "log.txt").touch(mode=0o640)
        t = threading.Thread(target=self._run, args=(ctx, func, args, kwargs), daemon=True,
                             name=f"job-{job_id}")
        from . import events
        ctx.user = kwargs.get("user")
        events.emit({"cat": "job", "type": "job-start", "user": ctx.user or "system", "action": kind,
                     "object": job_id, "result": "started", "details": {"title": title}})
        t.start()
        return job_id

    def run_sync(self, kind: str, title: str, func: Callable[..., Any], *args: Any,
                 **kwargs: Any) -> dict:
        """Start a job and wait for it (used by the CLI)."""
        job_id = self.start(kind, title, func, *args, **kwargs)
        while True:
            st = self.get(job_id)
            if st and st["status"] in ("succeeded", "failed", "cancelled"):
                return st
            time.sleep(0.2)

    def cancel(self, job_id: str) -> bool:
        """Ask a queued or running job to stop — of this process or another one (the console, the API's service): its
        own process stops it after its step. False when there is no such job or it has ended."""
        with _LIVE_LOCK:
            ctx = self._ctx.get(job_id)
        if ctx:
            ctx._cancel.set()
            return True
        st = self.get(job_id)
        if not st or st.get("status") not in ("queued", "running"):
            return False
        with contextlib.suppress(FileExistsError):
            (self.root / job_id / CANCEL_FILE).touch(mode=0o640, exist_ok=False)
        return True

    def busy(self, kinds: tuple[str, ...] = PLATFORM_KINDS,
             match: Callable[[dict], bool] | None = None) -> dict | None:
        """The platform job queued or running now, of any process (None: none); ``match`` — of those, only one it
        takes (1.27.0: the network of one node)."""
        for kind in kinds:
            for j in self.list(limit=20, kind=kind):
                if j["status"] in ("queued", "running") and (match is None or match(j)):
                    return j
        return None

    def start_exclusive(self, kind: str, title: str, func: Callable[..., Any], *args: Any,
                        kinds: tuple[str, ...] = PLATFORM_KINDS, match: Callable[[dict], bool] | None = None,
                        **kwargs: Any) -> str:
        """:meth:`start` when no job of ``kinds`` (that ``match`` takes) is queued or running in any process — decided
        and started under the lock of the jobs' directory (the console and the API's service start them at once
        otherwise); :class:`JobBusy` naming the one that runs."""
        with (self.root / ".start.lock").open("a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                running = self.busy(kinds, match)
                if running is not None:
                    raise JobBusy(running)
                return self.start(kind, title, func, *args, **kwargs)
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    def get(self, job_id: str) -> dict | None:
        if not re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}", job_id or ""):
            return None
        p = self.root / job_id / "state.json"
        if not p.exists():
            return None
        try:
            st = json.loads(p.read_text("utf-8"))
        except json.JSONDecodeError:
            return None
        if st.get("status") in ("queued", "running") and not self._alive(st):
            # read again: a job of this process writes its final state before it leaves the live set, so a job that
            # has just finished between the read above and the check is not taken for one whose process is gone
            # (that overwrote the result of a finished job with «прервано» — a page polling at that moment)
            try:
                st = json.loads(p.read_text("utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
            if st.get("status") in ("queued", "running") and not self._alive(st):
                # the process that ran the job is gone (service restart, reboot, killed CLI)
                st.update(status="failed", finished=time.time(),
                          error="задание прервано: процесс tulpar завершился во время выполнения")
                with self._lock:
                    self._write_state(job_id, st)
        return st

    def _alive(self, st: dict) -> bool:
        if st.get("id") in self._ctx:
            return True
        pid, boot = st.get("pid"), st.get("boot")
        if not pid:
            return True  # job written by an older version: cannot tell
        if boot and boot != _boot_id():
            return False
        if pid == os.getpid():
            return False  # our process, but not one of our live jobs
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        # VD/CORE-09: the PID lives — but is it the process that ran the job? Its start time says (a PID is reused)
        was, now = st.get("pstart"), _proc_start(int(pid))
        if was and now:
            return was == now
        # a state without it (written by 1.18.0; the analysis of 25.11.2026): a process that started after the job
        # was made is not the job's — two seconds for the boot's whole second and the clock's step
        started, created = _proc_started_at(int(pid)), st.get("created")
        return not (started is not None and isinstance(created, (int, float)) and started > created + 2)

    def _names(self) -> list[str]:
        """The job directories, newest first; listed again only when the directory changed (VD/BUG-01). The change is
        its time and its number of links (one per job directory): two jobs started within one tick of the kernel's
        clock keep one mtime (the lab, 1.19.0), not one count."""
        try:
            st = self.root.stat()
        except OSError:
            return []
        key = (st.st_mtime_ns, st.st_nlink)
        cached = self.__dict__.get("_dir")
        if cached is None or cached[0] != key or time.time() - cached[2] > 30:
            cached = self.__dict__["_dir"] = (key, sorted((d.name for d in self.root.iterdir()), reverse=True),
                                             time.time())
        return cached[1]

    def list(self, limit: int = 50, kind: str | None = None) -> list[dict]:
        """VD/BUG-01: a finished job never changes — its state is parsed once and kept (kind and status only decide
        here), so a page no longer reads the whole history from the disk in the event loop of the console."""
        done: dict[str, dict] = self.__dict__.setdefault("_done", {})
        out = []
        for name in self._names():
            st = done.get(name)
            if st is None:
                st = self.get(name)
                if st and st.get("status") in ("succeeded", "failed", "cancelled"):
                    done[name] = st
            if st and (kind is None or st.get("kind") == kind):          # VD/BUG-05: no KeyError on a stub
                out.append(dict(st))
            if len(out) >= limit:
                break
        return out

    def prune(self, keep_days: int = 90, keep_min: int = 500) -> int:
        """Remove finished jobs older than ``keep_days`` beyond the newest ``keep_min`` (VD/BUG-01: the history was
        never cleaned). → how many were removed."""
        import shutil
        gone, cutoff = 0, time.time() - keep_days * 86400
        for name in self._names()[keep_min:]:
            st = self.get(name)
            if st and st.get("status") in ("succeeded", "failed", "cancelled") and \
                    float(st.get("finished") or st.get("created") or 0) < cutoff:
                shutil.rmtree(self.root / name, ignore_errors=True)
                self.__dict__.get("_done", {}).pop(name, None)
                gone += 1
        return gone

    def read_log(self, job_id: str, offset: int = 0, max_bytes: int = 256 * 1024) -> tuple[str, int]:
        """Return (text, next_offset) starting at byte ``offset``."""
        if self.get(job_id) is None:
            raise KeyError(job_id)
        p = self.root / job_id / "log.txt"
        with p.open("rb") as fh:
            fh.seek(max(0, offset))
            data = fh.read(max_bytes)
        return data.decode("utf-8", errors="replace"), max(0, offset) + len(data)

    # -- internals --------------------------------------------------------
    def _run(self, ctx: JobContext, func, args, kwargs) -> None:
        with self._sem:
            self._update(ctx.id, status="running", started=time.time())
            try:
                result = func(ctx, *args, **kwargs)
                if result is not None:
                    self._update(ctx.id, result=result)
                done: dict[str, Any] = {}
                st = self.get(ctx.id) or {}
                if float(st.get("progress") or 0) < 100 and st.get("phase"):
                    # the job ended on a step of its own («проверка»): the page said «успешно · проверка» (1.21.3)
                    done = {"phase": "Готово", "detail": ""}
                self._update(ctx.id, status="succeeded", progress=100.0, finished=time.time(), **done)
            except JobCancelled:
                ctx.log("job cancelled")
                self._update(ctx.id, status="cancelled", finished=time.time())
            except JobFailed as exc:
                ctx.log("ERROR: " + redact(str(exc)))
                self._update(ctx.id, status="failed", error=redact(str(exc)), finished=time.time())
            except Exception as exc:  # noqa: BLE001 - report every failure
                ctx.log("ERROR: " + redact(str(exc)))
                ctx.log(redact(traceback.format_exc()))
                self._update(ctx.id, status="failed", error=redact(str(exc)), finished=time.time())
            finally:
                with _LIVE_LOCK:
                    self._ctx.pop(ctx.id, None)
                st = self.get(ctx.id) or {}
                from . import events
                events.emit({"cat": "job", "type": "job-end", "user": getattr(ctx, "user", None) or "system",
                             "action": st.get("kind"), "object": ctx.id,
                             "result": {"succeeded": "ok", "cancelled": "cancelled"}.get(st.get("status"), "failed"),
                             "details": {"title": st.get("title"), "status": st.get("status"),
                                         "error": st.get("error")}})

    def _write_state(self, job_id: str, state: dict) -> None:
        p = self.root / job_id / "state.json"
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False), "utf-8")
        if state.get("status") in ("succeeded", "failed", "cancelled"):
            # the end of a job survives a power cut (the audit of 1.18.0, BUG-04: a cut file lost the job from the
            # list); the many progress updates in between need no fsync — a lost one is replaced by the next
            from .durable import replace
            replace(tmp, p)
        else:
            os.replace(tmp, p)

    def _update(self, job_id: str, **kw: Any) -> None:
        with self._lock:
            st = self.get(job_id) or {}
            st.update(kw)
            self._write_state(job_id, st)

    def _append_log(self, job_id: str, msg: str) -> None:
        line = time.strftime("%H:%M:%S ") + msg.rstrip("\n") + "\n"
        with self._lock, (self.root / job_id / "log.txt").open("a", encoding="utf-8") as fh:
            fh.write(line)
