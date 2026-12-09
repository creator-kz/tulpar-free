# SPDX-License-Identifier: BUSL-1.1
"""Durable replacement of a file (VD/BUG-04): what ``tulpar.secrets.save`` does since the power-cut tests, for the
other files of the state — fsync of the temporary file, rename, fsync of the directory. A power loss leaves the old
file or the new one, never an empty or a cut one."""
from __future__ import annotations

import contextlib
import os
import re
import tempfile
import time
from pathlib import Path


def fsync_file(fh) -> None:
    """Flush an open file object and its data to the disk (before the rename)."""
    fh.flush()
    os.fsync(fh.fileno())


def fsync_dir(directory: str | os.PathLike) -> None:
    with contextlib.suppress(OSError):
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def replace(tmp: str | os.PathLike, dst: str | os.PathLike) -> None:
    """``os.replace`` of a temporary file whose data is on the disk already or is put there now, then the directory."""
    fd = os.open(tmp, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, dst)
    fsync_dir(Path(dst).parent)


def stamp(path: str | os.PathLike) -> tuple[int, int, int] | None:
    """What says a file was rewritten, for a cache of what was read from it: its inode, size and modification time
    (None: no file). The time alone is not enough — Linux stamps a file with a coarse clock, and two writes within the
    same tick of a few milliseconds keep one mtime (the lab, 1.19.0: a cache of the vendor's revocation list kept a
    list replaced a moment later). A replacement (``replace``) gives a new inode, an edit in place a new size or time.
    """
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns


KEEP_COPIES = 50                     # previous versions of the seed kept beside it (the page «Площадка» lists 50)


def keep_copy(path: str | os.PathLike, keep: int = KEEP_COPIES) -> Path | None:
    """The file as it is now, kept as ``<name>.<seconds>.bak`` (mode 0600) before it is replaced (the audit of 1.18.0,
    BUG-08: two writes within one second overwrote the copy, and the copies were never removed). A second copy within
    the same second takes the next free second, so the names keep their order; only the newest ``keep`` stay.
    None: there was no file."""
    p = Path(path)
    try:
        text = p.read_bytes()
    except FileNotFoundError:
        return None
    ts = int(time.time())
    newest = [int(m[1]) for f in p.parent.glob(f"{p.name}.*.bak")
              if (m := re.fullmatch(re.escape(p.name) + r"\.(\d{9,11})\.bak", f.name))]
    # after the newest one, even when the clock went back (a list, not «*(…)» in a display: Cython 3.0 refuses it)
    ts = max([ts] + [n + 1 for n in newest])
    bak = p.with_name(f"{p.name}.{ts}.bak")
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.bak-")
    with os.fdopen(fd, "wb") as fh:
        fh.write(text)
        fsync_file(fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, bak)
    for n in sorted(newest + [ts])[:-keep] if keep > 0 else []:
        with contextlib.suppress(OSError):
            p.with_name(f"{p.name}.{n}.bak").unlink()
    return bak
