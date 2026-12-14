# SPDX-License-Identifier: BUSL-1.1
"""Network changes of a node with a dead man's switch (docs/STAGE11.md §7.3), ``tulpar net``.

The EVI API writes changes of a node's network into ``/etc/network/interfaces.new`` (pending). ``apply`` checks that
file, keeps the running configuration, arms a rollback (a transient systemd timer) and only then switches and reloads
the network. Unless ``confirm`` comes within the time — the console confirms once it reaches the node again and the
cluster still sees it — the timer puts the previous configuration back by itself: a change that cut the node off
undoes itself. ``rollback`` returns to the configuration before an apply at any time; ``status`` shows the pending
diff, the armed timer and the last apply.

The record of the last apply (``last.json``) is the truth the console reads when an answer is lost: «applying» while
the network reloads, «applied» once it is switched, «failed» when the reload failed and the previous network is back,
«confirmed», «rolled back». A confirmation is taken for «applied» only — never for a switch still under way or cut
short — and is recorded before the timer is stopped, so the timer's rollback finds it whatever happens in between.

Since 1.19 (the audit of 1.18.0, STO-05): the window counts from the end of the reload (the timer is armed again
then); a node restarted within it — the transient timer goes with the reboot — has the change undone at boot, before
its network comes up (``recover``, ``tulpar-net-recover.service``); the timer is ``tulpar-net-change``, not the
deployment's ``tulpar-net-rollback`` that the role ``evi_base`` stops; a configuration put back is written whole
(rename), and a reload that fails then is said.
"""
from __future__ import annotations

import difflib
import fcntl
import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

STATE = Path(os.environ.get("TULPAR_NET_STATE", "/var/lib/tulpar/net"))
IFACES = Path(os.environ.get("TULPAR_NET_IFACES", "/etc/network/interfaces"))
UNIT = "tulpar-net-change"          # the deployment (role evi_base) has «tulpar-net-rollback» of its own
KEEP = 10
STAMP_RE = re.compile(r"^[0-9]{8}-[0-9]{6}$")
TIMED_OUT = 124             # a command that did not finish in its time (as coreutils' timeout): no verdict on its work


class Refused(Exception):
    """Why a network change is refused (Russian, shown as is)."""


def _pending() -> Path:
    return IFACES.with_name(IFACES.name + ".new")


def _run(argv: list[str], timeout: int = 120) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
    except subprocess.TimeoutExpired:
        return TIMED_OUT, f"{argv[0]}: не закончилась за {timeout} с"
    except OSError as exc:
        return 127, str(exc)
    return r.returncode, (r.stdout + r.stderr).strip()


def _waits(window: int) -> tuple[int, int]:
    """(the check of a configuration, a reload of the network) in seconds for a change with this window: a minute
    and three on a node as it should be — more on a slow one, whose window is longer (the system test of 1.12.0 on an
    emulated node under load: ifquery over 60 s, the reload 150 s). A reload is never cut short within the window: a
    killed ifreload leaves the network half switched, and the timer covers a reload that takes longer."""
    return max(60, window // 4), max(180, window)


def _ifreload(wait: int) -> tuple[int, str]:
    """ifreload -a; another ifupdown2 run holding its lock (networking at boot, a reload of the EVI API) is waited
    for a little rather than taken for a broken configuration."""
    try:
        Path("/run/network").mkdir(exist_ok=True)       # ifupdown2's lock lives there (made at boot by networking)
    except OSError:
        pass
    for _ in range(10):
        rc, out = _run(["ifreload", "-a"], timeout=wait)
        if rc == 0 or "Another instance" not in out:
            return rc, out
        time.sleep(3)
    return rc, out


def _last() -> dict[str, Any]:
    try:
        return json.loads((STATE / "last.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def _save_last(doc: dict[str, Any]) -> None:
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = STATE / ".last.json.tmp"
    tmp.write_text(json.dumps(doc, ensure_ascii=False), "utf-8")
    os.replace(tmp, STATE / "last.json")


def armed() -> bool:
    rc, out = _run(["systemctl", "is-active", f"{UNIT}.timer"], timeout=20)
    return rc == 0 and out.strip() == "active"


def _disarm() -> None:
    _run(["systemctl", "stop", f"{UNIT}.timer"], timeout=30)


def _body(lines: list[str]) -> list[str]:
    """The file without its header: the comments and blank lines it begins with. The base system's API writes its
    own header (the investor film's stand, 11.12.2026: its name in the job's log, ten lines that change nothing)."""
    i = 0
    while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
        i += 1
    return lines[i:]


def status() -> dict[str, Any]:
    pending = _pending()
    diff = ""
    if pending.exists():
        old = IFACES.read_text("utf-8").splitlines(keepends=True) if IFACES.exists() else []
        new = pending.read_text("utf-8").splitlines(keepends=True)
        diff = "".join(difflib.unified_diff(_body(old), _body(new), str(IFACES), str(pending)))
    backups = sorted(p.name.split(".")[0] for p in STATE.glob("*.interfaces")) if STATE.is_dir() else []
    return {"pending": pending.exists(), "diff": diff[-60000:], "armed": armed(), "last": _last(),
            "backups": backups[-KEEP:]}


def check(path: Path, wait: int) -> None:
    """The configuration parses (ifupdown2 reads it the way ifreload will)."""
    rc, out = _run(["ifquery", "-a", "-i", str(path)], timeout=wait)
    if rc == TIMED_OUT:
        raise Refused(f"проверка конфигурации сети (ifquery) не закончилась за {wait} с — узел перегружен; ничего не "
                      "изменено: повторите позже или увеличьте окно подтверждения («Настройки» → «Сеть узлов»)")
    if rc != 0:
        why = out.splitlines()[-1] if out else f"ifquery: код {rc}"
        raise Refused(f"конфигурация сети не читается: {why}")


def apply(timeout: int, *, tulpar: str = "/usr/bin/tulpar") -> dict[str, Any]:
    if not 30 <= timeout <= 1800:
        raise Refused("время на подтверждение: 30–1800 секунд")
    pending = _pending()
    if not pending.exists():
        raise Refused("отложенных изменений сети нет")
    if armed():
        raise Refused("предыдущее изменение ещё ждёт подтверждения — подтвердите или откатите его")
    query, reload_ = _waits(timeout)
    check(pending, query)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = STATE / f"{stamp}.interfaces"
    shutil.copy2(IFACES, backup)
    # armed for the reload and the window: a reload that never ends is covered too
    rc, out = _arm(stamp, reload_ + timeout, tulpar)
    if rc != 0:
        raise Refused(f"не удалось взвести автоматический откат: {out}")
    doc = {"stamp": stamp, "time": int(time.time()), "timeout": timeout, "state": "applying"}
    _save_last(doc)
    os.replace(pending, IFACES)
    rc, out = _ifreload(reload_)
    if rc != 0:
        _restore(stamp, reload_)
        _disarm()
        _save_last({**doc, "time": int(time.time()), "state": "failed", "error": out[-500:]})
        raise Refused(f"ifreload не применил конфигурацию ({out.splitlines()[-1] if out else rc}); "
                      "прежняя конфигурация возвращена")
    # the window for the confirmation from now — the reload may have taken most of the first one, and a good change
    # would be undone before the console could confirm it (STO-05)
    _disarm()
    rc, out = _arm(stamp, timeout, tulpar)
    if rc != 0:
        rc2, out2 = _restore(stamp, reload_)
        _save_last({**doc, "time": int(time.time()), "state": "failed",
                    "error": f"откат не взведён заново: {out}"[-500:]})
        reload_error = out2[-200:]
        raise Refused(f"не удалось взвести откат заново ({out}); прежняя конфигурация возвращена"
                      + ("" if rc2 == 0 else f", но ifreload: {reload_error}"))
    _save_last({**doc, "state": "applied", "applied": int(time.time())})
    _prune()
    return {"stamp": stamp, "confirm_within": timeout, "state": "applied"}


def _arm(stamp: str, seconds: int, tulpar: str) -> tuple[int, str]:
    return _run(["systemd-run", f"--unit={UNIT}", f"--on-active={seconds}s", "--timer-property=AccuracySec=1s",
                 "--description=Tulpar: откат сети без подтверждения",  # i18n: data — a unit's description
                 tulpar, "net", "rollback", "--stamp", stamp, "--auto"], timeout=30)


def confirm(stamp: str) -> dict[str, Any]:
    last = _last()
    if not STAMP_RE.fullmatch(stamp or "") or last.get("stamp") != stamp:
        raise Refused("подтверждать нечего: последнее изменение другое или уже откачено")
    if last.get("state") == "applying":         # apply holds the lock while it switches: its run was cut short
        raise Refused(f"применение изменения {stamp} прервано, не закончив переключение сети — подтверждать нечего: "
                      "узел вернёт прежнюю сеть сам по таймеру")
    if last.get("state") != "applied":
        raise Refused(f"изменение {stamp} уже {'откачено' if 'rolled' in str(last.get('state')) else 'закрыто'}")
    last.update(state="confirmed", confirmed=int(time.time()))
    _save_last(last)              # first: the timer's rollback that fires meanwhile finds it confirmed and does nothing
    _disarm()
    return {"stamp": stamp, "state": "confirmed"}


def _put_back(stamp: str) -> None:
    """The configuration before the change back in place, whole: a copy and a rename (a copy over the file left half
    a configuration when it was cut short — STO-05)."""
    backup = STATE / f"{stamp}.interfaces"
    if not backup.exists():
        raise Refused(f"нет сохранённой конфигурации {stamp}")
    if IFACES.exists():
        shutil.copy2(IFACES, STATE / f"{stamp}.rejected")
    tmp = IFACES.with_name(f".{IFACES.name}.tulpar-restore")
    shutil.copy2(backup, tmp)
    with open(tmp, "rb") as fh:
        os.fsync(fh.fileno())
    os.replace(tmp, IFACES)


def _restore(stamp: str, wait: int) -> tuple[int, str]:
    _put_back(stamp)
    return _ifreload(wait)


def rollback(stamp: str | None = None, *, auto: bool = False) -> dict[str, Any]:
    last = _last()
    stamp = stamp or last.get("stamp")
    if not stamp or not STAMP_RE.fullmatch(stamp):
        raise Refused("откатывать нечего")
    if auto and (last.get("stamp") != stamp or last.get("state") not in ("applied", "applying")):
        return {"stamp": stamp, "state": last.get("state"), "skipped": True}     # confirmed meanwhile
    rc, out = _restore(stamp, _waits(int(last.get("timeout") or 0) if last.get("stamp") == stamp else 0)[1])
    if not auto:
        _disarm()
    state = "rolled back (automatically)" if auto else "rolled back"
    last = dict(last if last.get("stamp") == stamp else {"stamp": stamp}, state=state, rolled_back=int(time.time()))
    if rc != 0:         # the files are back; the network may not be — said, not hidden behind «rolled back» (STO-05)
        last.update(state=f"{state}, ifreload failed", error=out[-500:])
    _save_last(last)
    return {"stamp": stamp, "state": last["state"], **({"error": last["error"]} if rc != 0 else {})}


def recover() -> dict[str, Any]:
    """At boot, before the network comes up (``tulpar-net-recover.service``): a change neither confirmed nor rolled
    back — the node restarted within its window, and the transient timer of the rollback went with the reboot (the
    audit of 1.18.0, STO-05) — is undone: the configuration before it goes back in place, the boot brings it up."""
    last = _last()
    stamp = str(last.get("stamp") or "")
    if last.get("state") not in ("applying", "applied") or not STAMP_RE.fullmatch(stamp):
        return {"stamp": stamp or None, "state": last.get("state"), "skipped": True}
    _put_back(stamp)
    last = dict(last, state="rolled back (at boot)", rolled_back=int(time.time()))
    _save_last(last)
    return {"stamp": stamp, "state": last["state"]}


@contextmanager
def _locked() -> Iterator[None]:
    """apply, confirm and rollback one at a time: a confirmation that comes while the timer's rollback is putting the
    previous configuration back waits for it and is refused then (the console must not report a change confirmed
    that the node has just undone), and a rollback that comes after a confirmation finds it and does nothing."""
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(STATE / "lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _prune() -> None:
    for kind in ("interfaces", "rejected"):
        files = sorted(STATE.glob(f"*.{kind}"))
        for p in files[:-KEEP]:
            p.unlink(missing_ok=True)


def main(action: str, *, timeout: int = 120, stamp: str | None = None, auto: bool = False) -> tuple[int, dict]:
    try:
        if action == "status":
            return 0, status()
        if action == "apply":
            with _locked():
                return 0, apply(timeout)
        if action == "confirm":
            with _locked():
                return 0, confirm(stamp or "")
        if action == "rollback":
            with _locked():
                return 0, rollback(stamp, auto=auto)
        if action == "recover":
            with _locked():
                return 0, recover()
    except Refused as exc:
        return 3, {"error": str(exc)}
    return 2, {"error": "действие: status | apply | confirm | rollback | recover"}
