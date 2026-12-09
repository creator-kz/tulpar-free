# SPDX-License-Identifier: BUSL-1.1
"""A signed-in person's account checked again while the session lasts (the audit of 1.18.0, AUTH-06).

A session used to outlive for up to 12 hours what happened to its account: disabled or deleted in the directory or in
EVI, taken out of its groups, its password changed. Now the account is looked up again at most every
:data:`RECHECK_S` seconds, on a request of the session (the service account of the directory; EVI's API for the
accounts of EVI), and

* an account that is gone or disabled, or (Active Directory) whose password changed after the sign-in, ends the
  session;
* new groups (a directory) or a new administrator flag (EVI) take effect at once: the grants follow, and an account
  left without roles ends its session;
* a directory or EVI that cannot answer is asked again a minute later; when it cannot answer for :data:`GRACE_S`
  seconds, the session ends (a check that cannot be made does not keep a session forever: «closed on failure»).

``root@pam`` is never checked: it is the way in when the directory or EVI is broken.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from tulpar import realms

from . import rbac

log = logging.getLogger("ozek.security.recheck")
RECHECK_S = 300        # an account is looked up again at most this often
RETRY_S = 60           # a look-up that failed is tried again after this long
GRACE_S = 1800         # a look-up failing this long ends the session
TIMEOUT_S = 15         # one look-up at most this long
PASSWORD_SKEW_S = 120  # the directory's clock may run this much ahead of the console's


@dataclass
class Account:
    """What the directory or EVI says of an account now."""
    gone: bool = False
    disabled: bool = False
    password_changed: bool = False
    groups: list[str] | None = None      # a directory: the groups (names without the directory)
    admin: bool | None = None            # EVI: Sys.Modify and VM.Allocate on /
    extra: dict = field(default_factory=dict)


def evi_account(request: Any, user: str, now: float) -> Account:
    """EVI's answer about a local account (realms pam/pve), by the console's service token; raises when EVI cannot
    answer (or the site has no model to find the local cluster in)."""
    from ..pve.accounts import evi_account as lookup
    from ..topology import cluster_names, local_cluster
    from ..web import data
    cfg, _w, _e = data.model(request)
    cluster = local_cluster(cfg or {}) or next(iter(cluster_names(cfg or {})), None)
    if cluster is None:
        raise RuntimeError("нет модели площадки: учётную запись EVI не проверить")
    enabled, admin = lookup(data.pve_registry(request, cfg).client(cluster), user, now)
    return Account(disabled=not enabled, admin=admin)


class Rechecker:
    """``app["session_recheck"]``: ``await recheck(request, session)`` → None, or why the session ends."""

    def __init__(self, *, clock=time.time, evi=evi_account):
        self.clock = clock
        self.evi = evi
        self._busy: dict[int, asyncio.Future] = {}

    async def __call__(self, request: Any, sess: Any) -> str | None:
        now = self.clock()
        if now - getattr(sess, "checked", now) < RECHECK_S or sess.user.casefold() == rbac.BREAK_GLASS:
            return None
        key = id(sess)
        fut = self._busy.get(key)
        if fut is None:          # one look-up at a time per session: the requests made meanwhile wait for it
            fut = asyncio.ensure_future(self._check(request, sess, now))
            self._busy[key] = fut
            fut.add_done_callback(lambda _f: self._busy.pop(key, None))
        return await asyncio.shield(fut)

    async def _check(self, request: Any, sess: Any, now: float) -> str | None:
        sec = request.app["security"]
        provider = getattr(sess, "provider", None) or sess.user.rsplit("@", 1)[-1]
        loop = asyncio.get_running_loop()
        try:
            if provider in realms.LOCAL:
                got = await asyncio.wait_for(loop.run_in_executor(None, self.evi, request, sess.user, now), TIMEOUT_S)
            else:
                directory = sec.ldap(provider)
                if directory is None:
                    return "каталог учётной записи отключён или удалён из политики"
                login = sess.user.rsplit("@", 1)[0]
                got = await asyncio.wait_for(
                    loop.run_in_executor(None, directory.recheck, login, sess.created + PASSWORD_SKEW_S), TIMEOUT_S)
        except Exception as exc:  # noqa: BLE001 - the directory or EVI did not answer: asked again, within the grace
            failing = getattr(sess, "failing_since", None) or now
            sess.failing_since = failing
            sess.checked = now - RECHECK_S + RETRY_S
            log.warning("session of %s: the account cannot be checked: %s: %s", sess.user, type(exc).__name__, exc)
            if now - failing >= GRACE_S:
                minutes = GRACE_S // 60
                return f"учётную запись не удаётся проверить дольше {minutes} минут"
            return None
        sess.failing_since = None
        sess.checked = now
        if got.gone:
            return "учётной записи больше нет"
        if got.disabled:
            return "учётная запись отключена или заблокирована"
        if got.password_changed:
            return "пароль учётной записи сменён после входа"
        changed = False
        if got.groups is not None:
            groups = tuple(sorted({f"{g}@{provider}" for g in got.groups}, key=str.casefold))
            if groups != tuple(sorted(getattr(sess, "groups", ()) or (), key=str.casefold)):
                sess.groups, changed = groups, True
        if got.admin is not None and bool(got.admin) != bool(getattr(sess, "legacy_admin", False)):
            sess.legacy_admin, changed = bool(got.admin), True
        if changed:
            from .service import Identity
            sess.grants = sec.grants(Identity(user=sess.user, provider=provider, groups=list(sess.groups),
                                              legacy_admin=bool(getattr(sess, "legacy_admin", False))))
            sess.policy_version = sec.policy_version()
            if sess.grants.empty:
                return "у учётной записи больше нет ролей в консоли"
        return None
