# SPDX-License-Identifier: BUSL-1.1
"""Delivery channels of the console (docs/STAGE13.md): e-mail (SMTP or the local postfix) and Telegram — alerts with
a chart of the metric, scheduled status digests, reports — and the Telegram bot that answers linked console users.

* :mod:`.charts` — PNG line charts (Pillow, DejaVu Sans);
* :mod:`.mail` — messages with inline charts, SMTP with verified TLS or ``sendmail``;
* :mod:`.telegram` — the Bot API client (HTTPS, optional proxy, own Bot API server);
* :mod:`.content` — the text of alerts and digests, chart specifications of alert rules;
* :mod:`.deliver` — delivery to every channel, the outbox of retries of a channel that failed (the others are not
  sent twice) and the journal of deliveries for the «Уведомления» page;
* :mod:`.links` — one-time codes and the links of Telegram accounts to console accounts;
* :mod:`.bot` — the bot: commands, rights, questions to the AI assistant.

E-mail, the content and the outbox belong to the open core; Telegram, the bot, the webhook and calls are closed modules
(docs/STAGE17.md §4): :mod:`.deliver` reaches them by name through ``tulpar.ext`` and works without them.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def notify_dir(state_dir: str | os.PathLike) -> Path:
    return Path(state_dir) / "ozek" / "notify"


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None


def write_json(path: Path, data: Any, mode: int = 0o600) -> None:
    """Atomic and durable write (temporary file, fsync, rename): after a power loss the file is the old one or the
    new one, never empty — the links of employees and the outbox survive a crash of the controller."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class PartialDelivery(RuntimeError):
    """A channel reached some of its recipients and failed for a passing reason on the others. A channel's error
    class mixes it in and sets ``chats`` (the recipients to retry — only they are, so nobody gets a message twice),
    ``sent`` (how many got it) and ``retry_after`` (seconds, or None)."""

    chats: list[str]
    sent: int
    retry_after: int | None = None
    permanent = False
