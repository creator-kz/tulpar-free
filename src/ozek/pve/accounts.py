# SPDX-License-Identifier: BUSL-1.1
"""Local accounts of EVI (realms pam/pve) as EVI's API tells them: the administrator test of a console sign-in, the
check of a session's account while it lasts (ozek.security.recheck), the calls of duty (ozek.channels.bot)."""
from __future__ import annotations

import urllib.parse
from typing import Any


def evi_account(api: Any, user: str, now: float) -> tuple[bool, bool]:
    """(enabled, platform administrator) of a local account (realms pam/pve) by EVI's API — the administrator test of
    a console sign-in (Sys.Modify on /nodes and VM.Allocate on /vms). Raises when EVI cannot answer; an unknown
    account is (False, False). Also the calls of duty use it (DTMF 1 takes an alert in the person's name)."""
    from .api import PveApiError
    try:
        u = api.get("/access/users/" + urllib.parse.quote(user, safe="@")) or {}
    except PveApiError as exc:
        if exc.status == 404 or (exc.status == 500 and "no such user" in str(exc).lower()):
            return False, False
        raise
    expire = int(u.get("expire") or 0)
    enabled = str(u.get("enable", 1)) not in ("0", "False", "false") and not (expire and expire <= now)
    caps = {}
    for path in ("/nodes", "/vms"):
        perms = api.request("GET", "/access/permissions", {"userid": user, "path": path}) or {}
        caps[path] = perms.get(path) or {}
    return enabled, bool(caps["/nodes"].get("Sys.Modify") and caps["/vms"].get("VM.Allocate"))
