# SPDX-License-Identifier: BUSL-1.1
"""Output files named on the command line (``ozek audit export --out``, ``tulpar migrate plan -o``).

A typo must not overwrite a system file or a disk: the fool-proofing sweep of the command line wrote the security
journal over ``../../../etc/shadow`` (the commands run as root). A new file is created; an existing one is replaced
only with ``--force`` and only when it is a regular file; symbolic links are not followed.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import TextIO


class OutputRefused(Exception):
    """The output file was not opened (the message is for the operator)."""


def open_output(path: str, *, force: bool = False, mode: int = 0o640) -> TextIO:
    p = Path(path)
    if p.is_symlink():
        raise OutputRefused(f"{path}: символическая ссылка — запись отклонена (укажите сам файл)")
    if p.exists():
        if not p.is_file():
            raise OutputRefused(f"{path}: это не обычный файл (каталог, устройство) — запись отклонена")
        if not force:
            raise OutputRefused(f"{path}: файл уже существует — добавьте --force, чтобы перезаписать его")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | (0 if force else os.O_EXCL)
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise OutputRefused(f"{path}: файл уже существует — добавьте --force, чтобы перезаписать его") from exc
    except OSError as exc:
        raise OutputRefused(f"{path}: {exc.strerror or exc}") from exc
    return os.fdopen(fd, "w", encoding="utf-8", newline="")


__all__ = ["OutputRefused", "open_output"]
