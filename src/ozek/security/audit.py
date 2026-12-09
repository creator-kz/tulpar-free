# SPDX-License-Identifier: BUSL-1.1
"""Tamper-evident audit log (docs/STAGE5.md §3).

JSON lines, one file per UTC day (``audit-YYYY-MM-DD.jsonl``) in ``/var/lib/tulpar/audit``. Every record carries
``prev`` — the MAC of the record before it — and ``mac`` = HMAC-SHA256(key, canonical JSON of the record without
``mac``): removing, reordering or editing a record breaks the chain at that place, and without the key (in
``secrets.json``) nobody can rebuild it. Writers of several processes (console, monitor, jobs) are serialized with
a lock file; the chain head lives in ``chain.json``. Pruning old days keeps the MAC of the last pruned record as the
anchor of the remaining chain.

Since 1.19 (the audit of 1.18.0, AUTH-07, VA-06) the head and the anchor carry ``hmac`` with the same key: the last
records or the first days removed by someone without the key no longer pass the check. Records of 1.19 carry
``"v": 2``; a head or an anchor without ``hmac`` is believed only beside records of an older version (a rollback). A
log that has had a signed head (``secrets.json``: ``audit_chain_signed``) may not lose it: the check reports it, and
the next record is written after a record that says the head was lost. Against root, who reads the key, only the
forwarding to an outside sink protects.

Records never contain secrets: :func:`redact` drops values of keys that look like passwords, tokens or keys.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import socket
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

_open = open                     # the files of the journal are opened through this (the tests count what is read)
TAIL_CHUNK = 1 << 16

log = logging.getLogger("ozek.security.audit")

DEFAULT_DIR = os.environ.get("TULPAR_AUDIT_DIR", "/var/lib/tulpar/audit")
FILE_RE = re.compile(r"^audit-(\d{4}-\d{2}-\d{2})\.jsonl$")
SECRET_KEY_RE = re.compile(r"(pass|secret|token|key|csrf|pem|private|otp|cookie|authorization)", re.I)


def csv_cell(v) -> str:
    """A CSV cell that a spreadsheet will not run: values starting with = + - @ TAB CR (formula injection — a
    login attempt with the user name «=HYPERLINK(…)» lands in the journal and in its CSV export) get a leading «'»."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


CATEGORIES = ("audit", "job", "alert", "log")
GENESIS = "0" * 64
VERSION = 2              # the records of a version that signs the head of the chain and its anchor
HEAD_LOST = "head-lost"  # the action of the record written after a lost head
REPAIRED = "torn-tail"   # the action of the record written after a torn tail was cut off
MAX_TAIL = 1024 * 1024   # a torn tail is at most a record: more than this after the last newline is said, not cut
RECORD_READ = 8 * MAX_TAIL  # a tail up to this is read and looked at (a record of ours lacking its newline)


def redact(value: Any, depth: int = 0) -> Any:
    """A copy without the values of secret-looking keys (passwords, tokens, keys, CSRF, PEM) and long blobs."""
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        return {str(k): ("***" if SECRET_KEY_RE.search(str(k)) else redact(v, depth + 1)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, depth + 1) for v in list(value)[:100]]
    if isinstance(value, str):
        return value if len(value) <= 2000 else value[:2000] + "…"
    return value


def _tail_start(fh, size: int, limit: int | None) -> int | None:
    """Where the bytes after the last newline of an open file of ``size`` bytes start (0: no line ended in it); None
    when more than ``limit`` of them (read back in chunks, never more than ``limit`` and a chunk)."""
    pos, start = size, None
    while pos > 0 and start is None and (limit is None or size - pos <= limit):
        step = min(65536, pos)
        pos -= step
        fh.seek(pos)
        cut = fh.read(step).rfind(b"\n")
        if cut >= 0:
            start = pos + cut + 1
    if start is None and pos == 0:
        start = 0                                           # no line ended in the file: all of it is the tail
    if start is None or (limit is not None and size - start > limit):
        return None
    return start


def _int(value: Any, default: int = 0) -> int:
    """A number of a record or a head as read; what is no number is ``default`` — a line or a head made by hand is said
    by the check, it never raises in a record or a check (the final review of the pre-production fixes, 26.11.2026)."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def canonical(rec: dict) -> bytes:
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def utc_now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _lines_backwards(path: Path, chunk: int = TAIL_CHUNK) -> Iterator[bytes]:
    """The lines of ``path``, the last first — read from the file's end, a chunk at a time (1.26.0: the events'
    producer asks for the newest records every step; it read and split the whole day's file each time)."""
    with _open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell()
        rest = b""
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            fh.seek(pos)
            parts = (fh.read(step) + rest).split(b"\n")
            rest = parts[0]                        # it may go on in the chunk before
            yield from reversed(parts[1:])
        yield rest


def _records_backwards(path: Path) -> Iterator[dict]:
    """The numbered records of a file of the journal, the newest first (a line that is no such record — skipped)."""
    for line in _lines_backwards(path):
        try:
            rec = json.loads(line.decode("utf-8", "replace"))
        except ValueError:
            continue
        if isinstance(rec, dict) and isinstance(rec.get("seq"), int):
            yield rec


def _record(line: bytes) -> dict | None:
    """A line of a day file as a record (None: no JSON object — a cut line, an empty one)."""
    try:
        rec = json.loads(line.decode("utf-8", "replace"))
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


class AuditLog:
    def __init__(self, directory: str | os.PathLike = DEFAULT_DIR, key: bytes | str = b"",
                 retention_days: int = 400, fsync: bool = True, sealed: bool = False):
        self.dir = Path(directory)
        self.key = key.encode() if isinstance(key, str) else key
        self.retention_days = retention_days
        self.fsync = fsync
        self.host = socket.gethostname()
        self.sealed = sealed     # the log has had a signed head: it must keep one

    def seal(self, kind: str, d: dict) -> str:
        """The HMAC of the head («head») or the anchor («anchor») of the chain."""
        body = {k: v for k, v in d.items() if k != "hmac"}
        return hmac.new(self.key, canonical({"kind": kind, **body}), hashlib.sha256).hexdigest()

    def _signed(self, kind: str, d: dict) -> bool:
        return isinstance(d.get("hmac"), str) and hmac.compare_digest(d["hmac"], self.seal(kind, d))

    # -- writing ----------------------------------------------------------------------------------------------
    def _lock(self):
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        fh = (self.dir / ".lock").open("a")
        fcntl.flock(fh, fcntl.LOCK_EX)
        return fh

    def _head(self) -> dict:
        """The head as read; one that does not read — or is no head: no object, no MAC, no number — is the genesis's
        (a signed log then says the head lost; the check, that the last records are gone)."""
        try:
            head = json.loads((self.dir / "chain.json").read_text())
        except (OSError, ValueError):
            head = None
        if isinstance(head, dict) and isinstance(head.get("mac"), str) and isinstance(head.get("seq"), int):
            return head
        return {"seq": 0, "mac": GENESIS}

    def _write_head(self, head: dict) -> None:
        """The head written whole or not at all: a failure before the rename leaves the head as it was (and no
        temporary file); once renamed, the head is in place — the fsync of the directory is not a reason to fail."""
        head = {k: v for k, v in head.items() if k != "hmac"}
        head["hmac"] = self.seal("head", head)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".chain-")
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(head, fh)
                if self.fsync:
                    fh.flush()
                    os.fsync(fh.fileno())
            os.replace(tmp, self.dir / "chain.json")
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        if self.fsync:                               # VD/BUG-04: the head is as durable as its record
            from tulpar import durable
            try:
                durable.fsync_dir(self.dir)
            except OSError as exc:
                log.warning("the directory of the audit journal not synced: %s", exc)

    def _tail_lines(self, path: Path, size: int = 262144) -> list[bytes]:
        """The last lines of a day file (its tail only: an append costs the same whatever the file's size)."""
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            end = fh.tell()
            fh.seek(max(0, end - size))
            chunk = fh.read()
        # lines end at a newline only: the text of a record may hold U+2028, U+2029, U+0085 raw (the final review)
        return chunk.split(b"\n")[(1 if end > size else 0):]

    def _tail(self, path: Path, size: int = 262144) -> list[dict]:
        """The last records of a day file."""
        return [rec for rec in map(_record, self._tail_lines(path, size)) if rec is not None]

    def _head_lost(self, head: dict) -> bool:
        """The head may not be believed: a log that had a signed head has none, or one whose signature does not match,
        or an unsigned one at a record of this version (an older version writes it unsigned only after its own)."""
        if "hmac" in head:
            return not self._signed("head", head)
        if not self.sealed:
            return False
        files = self.files()
        recs = self._tail(files[-1]) if files else []
        at = next((r for r in reversed(recs) if r.get("mac") == head.get("mac") and self._ours(r)), None)
        return at is None or int(at.get("v", 1) or 1) >= VERSION

    def _ours(self, rec: dict) -> bool:
        """The MAC of ``rec`` holds: a record this journal wrote."""
        return hmac.compare_digest(str(rec.get("mac", "")), self.mac(rec))

    def _continued(self) -> dict:
        """After a lost head: the last record of the newest file whose MAC is ours (or the genesis)."""
        files = self.files()
        for r in reversed(self._tail(files[-1]) if files else []):
            if hmac.compare_digest(str(r.get("mac", "")), self.mac(r)):
                return {"seq": r.get("seq", 0), "mac": r["mac"], "file": files[-1].name}
        return {"seq": 0, "mac": GENESIS}

    def _caught_up(self, head: dict) -> dict:
        """The head after a power cut between a record and its head (VD/BUG-04): the record is on the disk (fsync),
        the head is the one before it, or unreadable. Records at the end of the newest file that continue the chain
        from the head with a valid MAC are taken into the head; with no readable head beside records — the last
        valid record. The head only moves forward over records of ours (the MAC), so nothing is hidden by it."""
        files = self.files()
        if not files:
            return head
        lines = self._tail_lines(files[-1])
        # 1.26.0: the usual case parses the last record only — every record parsed the whole tail (a thousand
        # records, milliseconds of the interpreter's lock per record: the API's synced records waited, job 281)
        last = next((r for r in map(_record, reversed(lines)) if r is not None), None)
        if last is None or last.get("mac") == head.get("mac"):
            return head                                           # the usual case: one line read
        recs = [r for r in map(_record, lines) if r is not None]
        cur = head
        if _int(head.get("seq")) == 0 and head.get("mac") == GENESIS and _int(recs[-1].get("seq")) > 1:
            ok = [r for r in recs if hmac.compare_digest(str(r.get("mac", "")), self.mac(r))]
            if ok:
                cur = {"seq": ok[-1]["seq"], "mac": ok[-1]["mac"], "file": files[-1].name}
        else:
            for r in recs:
                if r.get("prev") == cur["mac"] and _int(r.get("seq"), -1) == _int(cur["seq"]) + 1 and self._ours(r):
                    cur = {"seq": r["seq"], "mac": r["mac"], "file": files[-1].name}
        if cur is not head:
            self._write_head(cur)
        return cur

    def mac(self, rec: dict) -> str:
        return hmac.new(self.key, canonical({k: v for k, v in rec.items() if k != "mac"}), hashlib.sha256).hexdigest()

    def _repair(self, *, manual: bool = False) -> dict | None:
        """Under the lock, before a record: the newest file ends inside a line — a power cut in the middle of a write.
        A whole record of ours that lacks only its newline gets it (the next step takes it into the head); anything
        else is no record that was ever taken — its head was never written, its caller never told yes: it is cut off,
        its bytes kept beside the journal (``torn-<time>-<hash>.bin``, best effort) → what the record of the repair
        says. Before 1.21.8 the next record went on the same line: the check said «not a record» for ever, and that
        record was lost as well (the review of the pre-production fixes, 26.11.2026)."""
        files = self.files()
        if not files:
            return None
        path = files[-1]
        with path.open("rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            if size == 0:
                return None
            fh.seek(size - 1)
            if fh.read(1) == b"\n":
                return None
            start = _tail_start(fh, size, None if manual else MAX_TAIL)
            if start is None:
                raise OSError(f"журнал аудита повреждён: в конце {path.name} больше {MAX_TAIL} байт не записи — "
                              "нужна проверка вручную (ozek audit repair-tail)")
            tail = b""
            if size - start <= RECORD_READ:                 # what may be a record of ours is read and looked at
                fh.seek(start)
                tail = fh.read()
        try:
            rec = json.loads(tail.decode("utf-8")) if tail else None
        except (UnicodeDecodeError, ValueError):
            rec = None
        if isinstance(rec, dict) and hmac.compare_digest(str(rec.get("mac", "")), self.mac(rec)):
            with path.open("ab") as fh:
                fh.write(b"\n")
                fh.flush()
                if self.fsync:
                    os.fsync(fh.fileno())
            return None
        digest, kept = self._keep(path, start, size, must=manual)
        os.truncate(path, start)
        if self.fsync:
            with path.open("rb") as fh:
                os.fsync(fh.fileno())
        log.warning("the audit journal %s ended inside a record (%d bytes): cut off", path.name, size - start)
        return {"file": path.name, "bytes": size - start, "sha256": digest, "kept": kept}

    def _keep(self, path: Path, start: int, size: int, *, must: bool) -> tuple[str, str]:
        """The bytes ``start``..``size`` of ``path`` beside the journal (``torn-<time>-<hash>.bin``): their sha256 and
        the name of the copy. A record's cut keeps them best effort (no copy: "" — the journal goes on, the record says
        it); a person's cut (``must``) is refused without its copy."""
        h = hashlib.sha256()
        with path.open("rb") as src:
            src.seek(start)
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                h.update(chunk)
        digest = h.hexdigest()
        kept = f"torn-{int(time.time())}-{digest[:12]}.bin"
        try:
            fd = os.open(self.dir / kept, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError as exc:
            if must:
                raise OSError(exc.errno, f"байты конца {path.name} не сохранены рядом ({exc.strerror}): ничего не "
                                         "отрезано") from exc
            log.error("the torn tail of %s is not kept beside it: %s", path.name, exc)   # a file of that name stays
            return digest, ""
        try:
            with path.open("rb") as src:
                src.seek(start)
                left = size - start
                while left:
                    chunk = memoryview(src.read(min(left, 1024 * 1024)))
                    if not chunk:
                        raise OSError(errno.EIO, "the file got shorter while copied")
                    left -= len(chunk)
                    while chunk:                            # a write may take less (a nearly full disk)
                        n = os.write(fd, chunk)
                        if n <= 0:
                            raise OSError(errno.EIO, "the copy took no byte")
                        chunk = chunk[n:]
            if self.fsync:
                os.fsync(fd)
        except OSError as exc:
            with contextlib.suppress(OSError):
                (self.dir / kept).unlink()
            if must:
                raise OSError(exc.errno, f"байты конца {path.name} не сохранены рядом ({exc.strerror or exc}): ничего "
                                         "не отрезано") from exc
            log.error("the torn tail of %s is not kept beside it: %s", path.name, exc)
            return digest, ""
        finally:
            os.close(fd)
        return digest, kept

    def torn_tail(self) -> dict | None:
        """What the next record would find at the end of the newest file: None when it ends at a newline (or there is
        none), else {"file", "bytes"} — the bytes after its last newline, however many."""
        files = self.files()
        if not files:
            return None
        path = files[-1]
        with path.open("rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            if size == 0:
                return None
            fh.seek(size - 1)
            if fh.read(1) == b"\n":
                return None
            start = _tail_start(fh, size, None)
        return {"file": path.name, "bytes": size - start}

    def repair_tail(self, user: str) -> dict | None:
        """A tail longer than ``MAX_TAIL`` after the last newline — no record takes it off by itself (it may be more
        than a torn record): a person cuts it (``ozek audit repair-tail --yes``). Its bytes are kept beside the
        journal, the cut is said in the chain with who did it; None when there was nothing to cut (the review before
        pre-production, round 4: «нужна проверка вручную» had no procedure)."""
        lock = self._lock()
        try:
            repaired = self._repair(manual=True)
            if repaired is not None:
                repaired["manual"] = True
                self._ready(repaired, user=user)
            return repaired
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()

    def append(self, rec: dict) -> dict:
        """Write one record (``cat``, ``type``, ``user``, ``action``, ``result``… — free form, redacted) and return it
        as stored (with ``ts``, ``seq``, ``host``, ``v``, ``prev``, ``mac``)."""
        lock = self._lock()
        try:
            head = self._ready(self._repair())
            return self._stored(self._write(head, rec))
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()

    def _ready(self, repaired: dict | None, *, user: str = "system") -> dict:
        """Under the lock: the head the next record goes on from — after the record of a lost head, of a cut tail."""
        head = self._head()
        if self._head_lost(head):
            # the console keeps writing (a change it cannot audit is refused), but not as if nothing happened:
            # the record of the loss stays in the chain, and the check reports it
            head = self._write(self._continued(), {
                "type": "audit-chain", "action": HEAD_LOST, "result": "failed", "user": "system",
                "reason": "голова цепочки журнала удалена или подменена: записи перед этой могли быть удалены"})
        else:
            head = self._caught_up(head)
        if repaired is not None:
            # the bytes cut off were no record of the chain: said in it before the record asked for
            head = self._write(head, {
                "type": "audit-chain", "action": REPAIRED, "result": "ok", "user": user, "details": repaired,
                "reason": "конец файла журнала — не запись: отрезан по решению человека, байты сохранены рядом"
                if repaired.get("manual") else
                "конец файла журнала — не целая запись (обрыв записи): отрезан, байты сохранены рядом"})
        return head

    def _write(self, head: dict, rec: dict) -> dict:
        """One record after ``head``; the new head, with the record under «record»."""
        out = {"ts": utc_now(), "seq": int(head["seq"]) + 1, "host": self.host, "cat": "audit"}
        out.update(redact({k: v for k, v in rec.items() if v is not None and k not in ("ts", "seq", "mac", "prev",
                                                                                      "v")}))
        out["v"] = VERSION
        out["prev"] = head["mac"]
        out["mac"] = self.mac(out)
        day = out["ts"][:10]
        path = self.dir / f"audit-{day}.jsonl"
        files = self.files()
        if files and files[-1].name > path.name:
            # the clock went back over midnight (an RTC ahead at boot, then NTP): the record goes on in the newest file,
            # with its own time — the chain is read file after file, and the forwarder never goes back to an older
            # one (the final review of the pre-production fixes, 26.11.2026: «the chain is broken» for good, and the
            # records of the older day never sent)
            path = files[-1]
        size = path.stat().st_size if path.exists() else None
        new = {"seq": out["seq"], "mac": out["mac"], "file": path.name}
        try:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(out, ensure_ascii=False) + "\n")
                fh.flush()
                if self.fsync:
                    os.fsync(fh.fileno())
            os.chmod(path, 0o640)
            self._write_head(new)
        except BaseException:
            # a record whose head was not written is not the journal's: its line comes off, the caller is told no
            # and does nothing (the pre-production check of 25.11.2026: on a full disk two records stayed in the
            # file though their callers were refused). A head already in place names it: it stays (what broke came
            # after the rename — the record is the journal's, its head says so)
            if self._head().get("mac") == out["mac"]:
                raise
            try:
                if size is None:
                    path.unlink(missing_ok=True)
                else:
                    os.truncate(path, size)
            except OSError as exc:
                log.error("a record that failed stays in %s: %s", path.name, exc)
            raise
        return {**new, "record": out}

    @staticmethod
    def _stored(head: dict) -> dict:
        return head["record"]

    def last(self) -> dict:
        """The last record of ours (its MAC holds) of the newest day file that has one: ``{seq, mac, file}``; the
        genesis when there is none."""
        for path in reversed(self.files()):
            for r in reversed(self._tail(path)):
                if hmac.compare_digest(str(r.get("mac", "")), self.mac(r)):
                    return {"seq": int(r.get("seq", 0)), "mac": r["mac"], "file": path.name}
        return {"seq": 0, "mac": GENESIS}

    def _aside(self, last: dict) -> list[str]:
        """What follows the last record of ours — the start of a record that did not come whole, day files without a
        record of ours — goes beside the journal (``<file>.partial``): out of the chain, kept. → the files written."""
        moved: list[str] = []
        name = last.get("file")
        for p in self.files():
            if name is None or p.name > name:
                q = p.with_name(p.name + ".partial")
                with p.open("rb") as src, q.open("ab") as dst:
                    shutil.copyfileobj(src, dst)
                p.unlink()
                moved.append(q.name)
        if name is None:
            return moved
        p = self.dir / name
        size = p.stat().st_size
        start = max(0, size - 262144)
        with p.open("rb") as fh:
            fh.seek(start)
            chunk = fh.read()
        end, pos = None, 0
        for line in chunk.split(b"\n"):
            stop = pos + len(line)
            try:
                rec = json.loads(line)
            except ValueError:
                rec = None
            if isinstance(rec, dict) and rec.get("mac") == last["mac"]:
                end = start + stop
            pos = stop + 1
        if end is None:
            return moved
        with p.open("r+b") as fh:
            fh.seek(end)
            tail = fh.read()
            if tail.strip(b"\n"):
                q = p.with_name(p.name + ".partial")
                with q.open("ab") as dst:
                    dst.write(tail.lstrip(b"\n"))
                moved.append(q.name)
            fh.seek(end)
            fh.write(b"\n")
            fh.truncate()
            fh.flush()
            if self.fsync:
                os.fsync(fh.fileno())
        return moved

    def resume(self, rec: dict) -> dict:
        """The controller moved to this node (docs/STAGE20.md §3): the chain goes on from the last record of ours it
        holds — the head of its replica may name records that did not reach it — and ``rec`` says so (with the files
        set aside, if any). → the record as stored."""
        lock = self._lock()
        try:
            last = self.last()
            moved = self._aside(last)
            return self._stored(self._write(last, {**rec, "aside": moved or None}))
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()

    # -- reading ----------------------------------------------------------------------------------------------
    def files(self) -> list[Path]:
        if not self.dir.is_dir():
            return []
        return sorted(p for p in self.dir.iterdir() if FILE_RE.fullmatch(p.name))

    def records(self, files: list[Path] | None = None) -> Iterator[tuple[Path, int, dict | None, str]]:
        """(file, line number, record or None when the line is no JSON object, raw line) in chain order."""
        for p in files if files is not None else self.files():
            with p.open(encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    line = line.rstrip("\n")
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        rec = None
                    yield p, n, rec if isinstance(rec, dict) else None, line

    def verify(self) -> dict:
        """Check the whole chain: ``{ok, records, files, first, last, broken: {file, line, seq, reason} | None}``.

        The head is read first: a head that names a record of the chain with records of ours after it lags — a
        writer stopped between a record and its head (killed, a power cut, a full disk); the next record takes it
        forward (:meth:`_caught_up`). Only a head naming no record of the chain says records were removed (the
        pre-production check of 25.11.2026, T-5: the check said «the last records removed» after every such stop).
        A lagging head is said as ``behind`` — the records after it."""
        anchors = self._anchors()
        head = self._head()
        at = None                   # the number of records up to the one the head names
        prev = None
        count = 0
        first = last = None
        last_rec: dict | None = None
        files: set[str] = set()

        def broken(where: dict, reason: str) -> dict:
            return {"ok": False, "records": count, "first": first, "last": last, "broken": dict(where, reason=reason)}

        if "hmac" in anchors and not self._signed("anchor", anchors):
            return broken({"file": "anchor.json", "line": None, "seq": anchors.get("seq")},
                          "якорь начала журнала изменён (подпись не совпадает)")
        for p, n, rec, _raw in self.records():
            files.add(p.name)
            where = {"file": p.name, "line": n, "seq": (rec or {}).get("seq")}
            if rec is None:
                return {"ok": False, "records": count, "first": first, "last": last,
                        "broken": dict(where, reason="строка не является записью JSON")}
            if prev is None:  # first record kept: the genesis or the anchor left by pruning
                expected = anchors.get("prev", GENESIS)
            else:
                expected = prev
            if rec.get("prev") != expected:
                return broken(where, "нарушена цепочка: запись удалена, переставлена или вставлена")
            if not hmac.compare_digest(str(rec.get("mac", "")), self.mac(rec)):
                return broken(where, "запись изменена (MAC не совпадает)")
            if prev is None and expected != GENESIS and "hmac" not in anchors and \
                    int(rec.get("v", 1) or 1) >= VERSION:
                # a version that signs the anchor wrote the record after it: its anchor is signed
                return broken(where, "якорь начала журнала не подписан — первые дни журнала могли быть удалены")
            if rec.get("type") == "audit-chain" and rec.get("action") == HEAD_LOST:
                return broken(where, "журнал продолжен после потери головы цепочки — записи перед этой могли быть "
                                     "удалены")
            prev = rec["mac"]
            last_rec = rec
            count += 1
            first = first or rec.get("ts")
            last = rec.get("ts")
            if rec["mac"] == head.get("mac") and rec.get("seq") == head.get("seq"):
                at = count
        at_head = {"file": head.get("file"), "line": None, "seq": head.get("seq")}
        if count and head.get("mac") != prev and at is None:
            return broken(at_head, "последние записи журнала удалены (голова цепочки не совпадает)")
        if "hmac" in head and not self._signed("head", head):
            return broken(at_head, "голова цепочки изменена (подпись не совпадает)")
        if "hmac" not in head and self.sealed and (last_rec is None or int(last_rec.get("v", 1) or 1) >= VERSION):
            return broken(at_head, "голова цепочки не подписана — последние записи журнала могли быть удалены"
                          if count else "журнал пуст, хотя в нём были записи: удалены его файлы и голова цепочки")
        if not count and "hmac" in head and head.get("mac") != anchors.get("prev"):
            return broken(at_head, "записи журнала удалены (голова цепочки указывает на запись, которой нет)")
        # «files»: «Журнал не нарушен: N записей, файлов ?» since 1.5.0 — the key was never there (the upgrade test)
        out = {"ok": True, "records": count, "files": len(files), "first": first, "last": last, "broken": None}
        if count and at is not None and at < count:
            out["behind"] = count - at
        return out

    def query(self, *, since: str | None = None, until: str | None = None, user: str | None = None,
              action: str | None = None, result: str | None = None, cat: str | None = None,
              text: str | None = None, type_: str | None = None, limit: int = 500) -> list[dict]:
        """Newest first. ``since``/``until``: ISO timestamps (prefix compare); string filters: case-insensitive
        substring; ``type_``: the record's type, exactly (1.24.0, the integration API)."""
        out: list[dict] = []
        files = self.files()
        if since:
            files = [p for p in files if FILE_RE.fullmatch(p.name)[1] >= since[:10]]
        if until:
            # the records up to ``until`` may go on in the first file after it: written while the clock was back
            later = [p for p in files if FILE_RE.fullmatch(p.name)[1] > until[:10]]
            files = [p for p in files if FILE_RE.fullmatch(p.name)[1] <= until[:10]] + later[:1]
        u, a, t = (user or "").casefold(), (action or "").casefold(), (text or "").casefold()
        for p in reversed(files):
            # at a newline only: split as text, a record with U+2028, U+2029 or U+0085 in it was in no query and no
            # export, though the check passed (the final review of the pre-production fixes, 26.11.2026)
            lines = p.read_bytes().decode("utf-8", "replace").split("\n")
            for line in reversed(lines):
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue                                # no record: the check says it
                ts = rec.get("ts")
                ts = ts if isinstance(ts, str) else ""
                if (since and ts < since) or (until and ts > until):
                    continue
                if u and u not in str(rec.get("user", "")).casefold():
                    continue
                if a and a not in str(rec.get("action", "")).casefold():
                    continue
                if result and rec.get("result") != result:
                    continue
                if cat and rec.get("cat") != cat:
                    continue
                if type_ and rec.get("type") != type_:
                    continue
                if t and t not in line.casefold():
                    continue
                out.append(rec)
                if len(out) >= limit:
                    return out
        return out

    def after(self, seq: int, limit: int = 1000) -> list[dict]:
        """1.24.0, the events of the integration API: the records after ``seq``, oldest first — the oldest ``limit``
        of them (the caller asks again for the rest)."""
        out: list[dict] = []
        for p in reversed(self.files()):
            done = False
            for rec in _records_backwards(p):
                if rec["seq"] <= seq:
                    done = True
                    break
                out.append(rec)
            if done:
                break
        out.reverse()
        return out[:limit]

    def last_seq(self) -> int:
        """The number of the newest record (0: none)."""
        for p in reversed(self.files()):
            for rec in _records_backwards(p):
                return rec["seq"]
        return 0

    # -- retention --------------------------------------------------------------------------------------------
    def _anchors(self) -> dict:
        try:
            anchors = json.loads((self.dir / "anchor.json").read_text())
        except (OSError, ValueError):
            return {}
        return anchors if isinstance(anchors, dict) else {}

    def prune(self, now: float | None = None) -> list[str]:
        """Delete day files older than the retention; the MAC of the last deleted record anchors the chain."""
        cutoff = dt.datetime.fromtimestamp(now if now is not None else time.time(), dt.UTC).date() - \
            dt.timedelta(days=self.retention_days)
        lock = self._lock()
        removed: list[str] = []
        try:
            for p in self.files():
                day = dt.date.fromisoformat(FILE_RE.fullmatch(p.name)[1])
                if day >= cutoff:
                    break
                last = None
                for _p, _n, rec, _raw in self.records([p]):
                    if rec is not None and isinstance(rec.get("mac"), str):
                        last = rec
                if last is not None:
                    anchor = {"prev": last["mac"], "seq": last.get("seq"), "pruned": p.name}
                    anchor["hmac"] = self.seal("anchor", anchor)
                    fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".anchor-")
                    with os.fdopen(fd, "w") as fh:
                        json.dump(anchor, fh)
                    os.replace(tmp, self.dir / "anchor.json")
                p.unlink()
                removed.append(p.name)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()
        return removed
