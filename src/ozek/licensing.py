# SPDX-License-Identifier: BUSL-1.1
"""Licences by installed CPU sockets, the trial, the grace period and the free edition (1.17.0, docs/STAGE17.md §B).

One commercial edition with every function: a licence is sockets × term, a JSON payload signed by the vendor
(Ed25519), bound to the site; licences add up, each with its own end; cores are never counted.

The life of a site (the owner's decisions, 16.11.2026):

* **trial** — 60 days from the first start of the site, every function;
* **licensed** — the active licences cover the installed sockets; **over** — they cover fewer: new nodes wait for a
  licence, everything else works;
* **grace** — 30 days after the trial or the last licence ended: everything works, a banner and an alert every day;
* then a site of at most 6 sockets is the **free** edition: virtualization and basic monitoring only (the closed
  functions stop: HA, backups, DRS, the AI, on-call and notifications, reports, VDI, HostStore, the autopilot…);
* a site of more than 6 sockets is **read-only**: HA, backups, monitoring and on-call stop, nothing can be changed —
  but the VMs keep running and a person can still shut down or stop a VM.

Time: the licence's dates are days (UTC). The clock of the controller can be wrong both ways. The effective time
(``effective``) goes by a mark kept in the state — the boot of the controller, its monotonic clock and the effective
time at that moment — read by every process of the site: within a boot it never runs slower than real time (a clock
turned back pauses nothing) and catches up with the clock at twice real time at most (a clock set a year ahead by
mistake ends nothing early); across a boot it may move a day ahead of the latest time seen. 1.17.0 review: the mark was
of each object — every new object let it move a day ahead, every call of a service moved the licence's date a day.

The audit of 1.18.0 (SUP-02): a node whose clock starts in a plausible past (a flat CMOS battery, a new board in a
closed network) recorded the trial's start there; after NTP the effective time caught up at twice real time, the trial
and the grace burned in 46 days and a paid licence was «not yet begun» all that time, with no banner. Now: no effective
time is earlier than the day the package was built (``BUILD_FLOOR``); a clock synchronized by NTP (the kernel's own
state, ``clock_synced``) is the truth when it is ahead — the effective time goes to it at once (never back: a clock
turned back by anyone stays a pause of nothing); a trial begun on an unsynchronized clock keeps the days it used when
the clock is first synchronized, and ``clock_reset`` keeps them too; the console warns when the clock and the effective
time part by more than a day either way.

The honest limit: the base of the nodes is open and the customer is root on them; this stops honest mistakes and
casual misuse, not a determined administrator. HA and backups are functions of the base: the console takes its HA
resources out and disables its backup jobs, the base's own tools can bring them back.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import fcntl
import json
import os
import re
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from . import revocations as rv
from . import vendorsig

TRIAL_DAYS = 60
GRACE_DAYS = 30
FREE_SOCKETS = 6
WARN_DAYS = (90, 30, 7)              # before the end of the licences
TRIAL_WARN_DAYS = (30, 7)            # before the end of the trial (60 days: 90 would warn from its first day)
MAX_SOCKETS = 4096
MAX_TEXT = 8192                       # a licence is well under 1 KiB; anything bigger is not one
ARMOR_BEGIN = "-----BEGIN TULPAR LICENSE-----"
ARMOR_END = "-----END TULPAR LICENSE-----"
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SLACK = 86400.0                       # what the latest time seen may run ahead at a new boot of the controller
SLACK_RUN = 300.0                     # within a boot: ahead of real time since the mark
CATCH_UP = 2.0                        # within a boot the effective time catches up with the clock at most this fast
FIRST_DAY = date(2000, 1, 1)          # the days a state may hold (1.17.0 review: «9999-12-31» broke the status)
LAST_DAY = date(2099, 12, 31)

# The gates of the console's views, commands and services. «free» gates belong to the free edition (virtualization
# and basic monitoring); «pro» ones to the commercial edition only. Never gated: reading anything, logging in, the page
# «Лицензирование» and the upload of a licence, shutting down and stopping a VM.
FREE_GATES = {
    "vm.create": "создание ВМ",
    "vm.clone": "клонирование ВМ",
    "vm.start": "включение ВМ",
    "vm.migrate": "перенос ВМ",
    "vm.config": "изменение настроек ВМ",
    "network.config": "изменение сетей",
    "storage.config": "изменение хранилищ",
    "cluster.config": "изменение кластера",
    "node.add": "добавление узлов",
    "monitor.basic": "мониторинг",
}
PRO_GATES = {
    "ha": "высокая доступность (HA)",
    "backup": "резервное копирование",
    "drs": "балансировка (DRS)",
    "ai": "ИИ-аналитика и ИИ-дежурный",
    "oncall": "дежурство",
    "notify": "уведомления",
    "reports": "отчёты",
    "vdi": "VDI",
    "hoststore": "HostStore SDS",
    "provision": "автопилот серверов",
    "updates": "обновления",
    "apps": "прикладное ПО",
    "ipam": "IPAM",
    "cm": "управление конфигурациями",
    "migrate": "миграция с VMware",
    "gsm": "GSM",
    "monitor.pro": "расширенный мониторинг",
    "san": "СХД (SAN)",
    "fabric": "сетевая фабрика EVPN",
    "k8s": "Kubernetes",
    "services": "сервисы данных",
    "tuning": "оптимизация узлов",
    "acceptance": "ПСИ",
}
GATED = {**FREE_GATES, **PRO_GATES}
NODE_GATES = {"node.add", "provision"}            # refused while over the licensed sockets
STOP_GATES = {"vm.stop", "vm.shutdown"}           # allowed even read-only


class LicenceError(ValueError):
    """A licence refused; the message is the reason, in Russian, without the licence's text."""


TYPES = ("production", "test", "demo")
TYPE_DAYS = {"test": 365, "demo": 90}      # the longest term of a test and of a demo licence (the owner, 18.11.2026)
MARKS = {"test": "Тестовая", "demo": "Демо"}
TYPE_TEXT = {"production": "продуктивная", "test": "тестовая", "demo": "демо"}
TERM_TEXT = {"test": "срок тестовой лицензии", "demo": "срок демо-лицензии"}


@dataclass(frozen=True)
class Licence:
    id: str
    customer: str
    sockets: int
    not_before: date
    not_after: date
    site: str
    issued: date
    key: str
    type: str = "production"          # production | test | demo (a key of format 1 is a production one)
    revoked: date | None = None       # the first day it no longer works: the vendor's list of revocations
    revoked_reason: str = ""

    @property
    def end(self) -> date:
        """The last day the licence works: its term, or the day before its revocation."""
        if self.revoked is not None:
            return min(self.not_after, self.revoked - timedelta(days=1))
        return self.not_after

    def active(self, today: date) -> bool:
        return self.not_before <= today <= self.end

    def worked(self) -> bool:
        """Did it ever work (a licence revoked before its start never did: no grace follows it)?"""
        return self.end >= self.not_before

    def as_dict(self) -> dict:
        return {"id": self.id, "customer": self.customer, "sockets": self.sockets,
                "not_before": self.not_before.isoformat(), "not_after": self.not_after.isoformat(),
                "site": self.site, "issued": self.issued.isoformat(), "key": self.key, "type": self.type,
                "revoked": self.revoked and self.revoked.isoformat(), "revoked_reason": self.revoked_reason}


def _b64(s: str) -> bytes:
    s = "".join(s.split())
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]*", s):
        raise LicenceError("ключ лицензии повреждён: недопустимые символы")
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_" if ("-" in s or "_" in s) else None,
                                validate=False)
    except (binascii.Error, ValueError):
        raise LicenceError("ключ лицензии повреждён") from None


def armor(payload: bytes, signature: bytes) -> str:
    """The text of a licence as the vendor's tool writes it (also used by the tests)."""
    body = base64.b64encode(payload).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join([ARMOR_BEGIN, *lines, "", base64.b64encode(signature).decode(), ARMOR_END]) + "\n"


def payload_bytes(fields: dict) -> bytes:
    """The canonical payload the signature covers (the vendor's tool signs exactly these bytes)."""
    return json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def split(text: str) -> tuple[bytes, bytes]:
    """The payload and the signature of a licence's text (armor, blank line between them)."""
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        raise LicenceError("это не ключ лицензии")
    t = text.replace("\r\n", "\n").strip()
    if ARMOR_BEGIN not in t or ARMOR_END not in t:
        raise LicenceError("это не ключ лицензии: нет строк BEGIN/END TULPAR LICENSE")
    inner = t.split(ARMOR_BEGIN, 1)[1].split(ARMOR_END, 1)[0].strip("\n")
    parts = [p for p in re.split(r"\n\s*\n", inner) if p.strip()]
    if len(parts) != 2:
        raise LicenceError("ключ лицензии повреждён: ожидались данные и подпись")
    return _b64(parts[0]), _b64(parts[1])


def _day(v, what: str) -> date:
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        raise LicenceError(f"ключ лицензии повреждён: поле {what}")
    try:
        return date.fromisoformat(v)
    except ValueError:
        raise LicenceError(f"ключ лицензии повреждён: поле {what}") from None


def verify(text: str, keys: dict[str, bytes], site: str | None = None) -> Licence:
    """The licence of ``text`` if its signature is one of the vendor's ``keys`` (key id → its public key, vendorsig) and
    it is bound to ``site`` (or to every site, «*»). Its dates are not judged here (``evaluate`` does)."""
    payload, sig = split(text)
    try:
        fields = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise LicenceError("ключ лицензии повреждён") from None
    if not isinstance(fields, dict):
        raise LicenceError("ключ лицензии повреждён")
    version = fields.get("v")
    if isinstance(version, bool) or version not in (1, 2):
        raise LicenceError("ключ лицензии другой версии: нужен выпуск Tulpar новее")
    kid = fields.get("key")
    raw = keys.get(kid) if isinstance(kid, str) else None
    if raw is None:
        raise LicenceError("ключ лицензии подписан неизвестным ключом поставщика")
    try:
        vendorsig.check(raw, sig, payload)
    except (InvalidSignature, ValueError):
        raise LicenceError("подпись ключа лицензии неверна: ключ изменён или повреждён") from None
    lid, customer, sockets = fields.get("id"), fields.get("customer"), fields.get("sockets")
    if not isinstance(lid, str) or not ID_RE.fullmatch(lid):
        raise LicenceError("ключ лицензии повреждён: поле id")
    if not isinstance(customer, str) or not customer.strip() or len(customer) > 200:
        raise LicenceError("ключ лицензии повреждён: поле customer")
    if isinstance(sockets, bool) or not isinstance(sockets, int) or not 1 <= sockets <= MAX_SOCKETS:
        raise LicenceError("ключ лицензии повреждён: поле sockets")
    nb, na, issued = (_day(fields.get("not_before"), "not_before"), _day(fields.get("not_after"), "not_after"),
                      _day(fields.get("issued"), "issued"))
    if na < nb:
        raise LicenceError("ключ лицензии повреждён: срок кончается раньше, чем начинается")
    bound = fields.get("site")
    if not isinstance(bound, str) or not (bound == "*" or _is_uuid(bound)):
        raise LicenceError("ключ лицензии повреждён: поле site")
    kind = "production"
    if version == 2:
        kind = fields.get("type")
        if kind not in TYPES:
            raise LicenceError("ключ лицензии повреждён: поле type")
        days = (na - nb).days + 1
        if kind in TYPE_DAYS and days > TYPE_DAYS[kind]:
            raise LicenceError(f"{TERM_TEXT[kind]} — не больше {TYPE_DAYS[kind]} дней, в ключе — {days}: ключ не "
                               "принят")
    if bound != "*" and site is not None and bound != site:
        raise LicenceError("ключ лицензии выдан для другой площадки (её идентификатор — в разделе «Лицензирование»)")
    return Licence(lid, customer.strip(), sockets, nb, na, bound, issued, kid, kind)


def _is_uuid(s: str) -> bool:
    try:
        return str(uuid.UUID(s)) == s                 # the canonical form only (lower case, with hyphens)
    except ValueError:
        return False


def _seconds(v) -> float | None:
    """A time a state may hold (1.17.0 review: 1e300 broke the status): seconds of 2000–2099, else None."""
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return None
    v = float(v)
    return v if 9.4e8 <= v <= 4.1e9 else None


def _mark_of(v) -> dict | None:
    if not isinstance(v, dict) or not isinstance(v.get("boot"), str) or _seconds(v.get("at")) is None:
        return None
    m = v.get("mono")
    return v if isinstance(m, (int, float)) and not isinstance(m, bool) and m >= 0 else None


def effective(now: float, mono: float, boot: str, latest: float | None, mark: dict | None,
              built: float | None = None) -> float:
    """The time licensing goes by. ``mark`` — {boot, mono, at}: the effective time ``at`` when the monotonic clock of
    the boot ``boot`` showed ``mono``; ``latest`` — the latest effective time seen. Within the mark's boot: at least
    the mark plus the real time since (a clock turned back pauses nothing), at most the mark plus twice that and
    ``SLACK_RUN`` (a clock set ahead is caught up with, slowly). Another boot (or none yet): from the latest time seen
    to a day ahead of it. Never earlier than ``built`` — the day the package was built (SUP-02)."""
    if mark is not None and mark.get("boot") == boot and mono >= float(mark["mono"]):
        el = mono - float(mark["mono"])
        floor, ceiling = float(mark["at"]) + el, float(mark["at"]) + CATCH_UP * el + SLACK_RUN
    elif latest is not None:
        floor, ceiling = latest, latest + SLACK
    else:
        return max(now, built or 0.0)
    return max(floor, min(now, ceiling), latest or 0.0, built or 0.0)


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


def _build_floor(path: Path | None = None) -> float | None:
    """The day the package was built (``build_floor.json`` beside this module, written by packaging/build_debs.py), as
    the seconds of its midnight (UTC): no effective time is earlier. None in a source tree or when the file is wrong."""
    try:
        raw = json.loads((path or Path(__file__).with_name("build_floor.json")).read_text("utf-8"))
        day = date.fromisoformat(raw["date"])
    except (OSError, ValueError, TypeError, KeyError):
        return None
    if not FIRST_DAY <= day <= LAST_DAY:
        return None
    return datetime(day.year, day.month, day.day, tzinfo=UTC).timestamp()


BUILD_FLOOR = _build_floor()


def clock_synced() -> bool | None:
    """Is the kernel's clock synchronized (chrony, systemd-timesyncd)? adjtimex(2), read only (modes 0): the state
    TIME_ERROR (5) — STA_UNSYNC — is «not synchronized». None when it cannot be told."""
    import ctypes
    import ctypes.util
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        buf = ctypes.create_string_buffer(512)          # struct timex: 208 bytes on 64-bit Linux; zero modes — a read
        state = libc.adjtimex(buf)
    except (OSError, AttributeError):
        return None
    return None if state < 0 else state != 5


class Clock:
    """The effective time of one process, its mark in memory (``Licensing`` keeps the mark in the site's state, shared
    by every process)."""

    def __init__(self, latest: float | None, now=time.time, mono=time.monotonic, boot: Callable[[], str] = _boot_id):
        self._now, self._mono, self._boot = now, mono, boot
        self.latest = _seconds(latest) if latest is not None else None
        if latest is not None and self.latest is None and isinstance(latest, (int, float)):
            self.latest = float(latest)
        self.mark: dict | None = None

    def tick(self) -> float:
        """The effective now; advances ``latest`` and moves the mark."""
        now, mono, boot = float(self._now()), float(self._mono()), self._boot()
        eff = effective(now, mono, boot, self.latest, self.mark)
        if self.mark is None or self.mark.get("boot") != boot or eff - float(self.mark["at"]) >= PERSIST_EVERY_S:
            self.mark = {"boot": boot, "mono": mono, "at": eff}
        self.latest = max(self.latest or 0.0, eff)
        return eff

    def turned_back(self) -> bool:
        """The clock is more than a day behind the latest time seen."""
        return self.latest is not None and float(self._now()) < self.latest - SLACK


def today_of(ts: float) -> date:
    return datetime.fromtimestamp(ts, UTC).date()


@dataclass
class Status:
    mode: str                       # trial | licensed | over | grace | free | readonly
    today: date
    sockets_used: int
    sockets_licensed: int
    trial_ends: date | None = None
    ends: date | None = None        # the last day of the present mode (trial, licences, grace); None: no end
    days_left: int | None = None
    warn: int | None = None         # the threshold (90, 30, 7) the site is under, if any
    licences: list[dict] = field(default_factory=list)
    reason: str = ""
    site: str = ""
    refused: list[dict] = field(default_factory=list)     # stored texts that do not verify (the reason only)
    clock_back: bool = False
    # SUP-02: the controller's clock is more than a day ahead of the effective time (not synchronized: the effective
    # time catches up slowly) — how many days; the console says so, a paid licence may not have begun yet
    clock_ahead: int = 0
    sockets_by_node: dict = field(default_factory=dict)
    mark: str | None = None         # demo | test: the site runs on a demo or a test licence (the console and protocols)
    revocations: dict | None = None   # the vendor's list the site holds: {number, issued, count}
    revocations_error: str = ""       # the list held does not verify (the reason)

    def as_dict(self) -> dict:
        d = {k: getattr(self, k) for k in ("mode", "sockets_used", "sockets_licensed", "days_left", "warn",
                                           "licences", "reason", "site", "refused", "clock_back", "clock_ahead",
                                           "sockets_by_node", "mark", "revocations", "revocations_error")}
        d.update(today=self.today.isoformat(), trial_ends=self.trial_ends and self.trial_ends.isoformat(),
                 ends=self.ends and self.ends.isoformat())
        return d


def _count(n: object) -> int | None:
    return n if isinstance(n, int) and not isinstance(n, bool) and n >= 1 else None


def node_sockets(per_node: dict[str, int | None]) -> dict[str, tuple[int, bool]]:
    """What each node counts for: (sockets, read). A node never counted as the most any other node has (the servers of
    a site are much alike), 1 when none was counted — no node left out by being silent. The audit of 1.18.0, SUP-15:
    a node never counted was 1, so silent nodes made a site smaller than it is."""
    counts = {node: _count(n) for node, n in per_node.items()}
    guess = max((c for c in counts.values() if c is not None), default=1)
    return {node: (c if c is not None else guess, c is not None) for node, c in counts.items()}


def sockets_used(per_node: dict[str, int | None]) -> int:
    """The installed sockets of the site: what its nodes count for (:func:`node_sockets`)."""
    return sum(c for c, _read in node_sockets(per_node).values())


def _state(lic: Licence, today: date) -> str:
    if lic.revoked is not None and today >= lic.revoked:
        return "отозвана"
    if lic.active(today):
        return "действует"
    return "ещё не начался" if today < lic.not_before else "истёк"


def _mark(licences: list[Licence]) -> str | None:
    """«Демо» before «Тестовая»: the site runs (if only in part) on such a licence."""
    kinds = {x.type for x in licences}
    return "demo" if "demo" in kinds else ("test" if "test" in kinds else None)


def evaluate(licences: list[Licence], per_node: dict[str, int | None], trial_start: date | None,
             today: date) -> Status:
    used = sockets_used(per_node)
    lines = []
    active = []
    for lic in sorted(licences, key=lambda x: (x.end, x.id)):
        lines.append({**lic.as_dict(), "state": _state(lic, today), "end": lic.end.isoformat()})
        if lic.active(today):
            active.append(lic)
    licensed = sum(x.sockets for x in active)
    trial_ends = trial_start + timedelta(days=TRIAL_DAYS - 1) if trial_start else None
    in_trial = trial_ends is not None and trial_start <= today <= trial_ends
    if active and licensed >= used:
        st = Status("licensed", today, used, licensed, trial_ends, _coverage_end(active, used, licences, today),
                    licences=lines, mark=_mark(active))
    elif active:
        st = Status("over", today, used, licensed, trial_ends, _coverage_end(active, 1, licences, today),
                    licences=lines, mark=_mark(active),
                    reason=f"установлено сокетов: {used}, по лицензиям: {licensed} — новые узлы ждут лицензию")
    elif in_trial:
        st = Status("trial", today, used, 0, trial_ends, trial_ends, licences=lines)
    else:
        # the end of what kept the site licensed: the trial or the latest licence that ended (by its term or by its
        # revocation, 1.19.0) before today — a licence revoked before its start never worked and gives no grace
        done = [x for x in licences if x.worked() and x.end < today]
        ended = [x.end for x in done]
        if trial_ends is not None and trial_ends < today:
            ended.append(trial_ends)
        last = max(ended) if ended else None
        lastlic = max((x for x in done if x.end == last), key=lambda x: x.id, default=None)
        what = "срок лицензий закончился" if licences and last != trial_ends else "пробный период закончился"
        if lastlic is not None and lastlic.end < lastlic.not_after:
            what = f"лицензия {lastlic.id} отозвана {lastlic.revoked.strftime('%d.%m.%Y')}"
            when = ""
        else:
            when = f" {last.strftime('%d.%m.%Y')}" if last else ""
        if last is None:
            what = "лицензии нет"
        grace_ends = last + timedelta(days=GRACE_DAYS) if last else None
        if grace_ends is not None and today <= grace_ends:
            st = Status("grace", today, used, 0, trial_ends, grace_ends, licences=lines,
                        mark=_mark([lastlic]) if lastlic is not None and last != trial_ends else None,
                        reason=f"{what}{when}: льготный срок до "
                               f"{grace_ends.strftime('%d.%m.%Y')}, затем "
                               + ("бесплатная редакция" if used <= FREE_SOCKETS else "только чтение"))
        elif used <= FREE_SOCKETS:
            st = Status("free", today, used, 0, trial_ends, None, licences=lines,
                        reason=f"{what}: бесплатная редакция (до {FREE_SOCKETS} сокетов) — виртуализация и базовый "
                               "мониторинг")
        else:
            st = Status("readonly", today, used, 0, trial_ends, None, licences=lines,
                        reason=f"{what}, установлено сокетов: {used} (бесплатно — до {FREE_SOCKETS}): только "
                               "чтение; ВМ работают, выключить их можно")
    if st.ends is not None:
        st.days_left = (st.ends - today).days + 1
        if st.mode in ("licensed", "over", "trial"):
            levels = TRIAL_WARN_DAYS if st.mode == "trial" else WARN_DAYS
            st.warn = next((w for w in sorted(levels) if st.days_left <= w), None)
    return st


def _coverage_end(active: list[Licence], need: int, licences: list[Licence] | None = None,
                  today: date | None = None) -> date:
    """The last day up to which, day after day, the licences cover ``need`` sockets — a renewal that begins the day
    after another ends carries the coverage on (1.17.0 review: a renewal already loaded still raised the alerts of the
    end). A licence counts to its ``end``: its term, or the day before its revocation (1.19.0)."""
    pool = list(licences if licences is not None else active)
    start = today or min(x.not_before for x in active)
    pool = [x for x in pool if x.end >= start and x.worked()]

    def covered(d: date) -> int:
        return sum(x.sockets for x in pool if x.not_before <= d <= x.end)
    days = sorted({x.end for x in pool}
                  | {x.not_before - timedelta(days=1) for x in pool if x.not_before > start})
    for d in days:
        if d >= start and covered(d + timedelta(days=1)) < need:
            return d
    return max(x.end for x in pool)


def allowed(status: Status, gate: str) -> tuple[bool, str]:
    """May the console do ``gate`` now (a person's change or a service's function)? The reason when not."""
    if gate in STOP_GATES or gate not in GATED:
        return True, ""
    mode = status.mode
    if mode in ("trial", "licensed", "grace"):
        return True, ""
    label = _upper_first(GATED[gate])          # a msgid put first in a sentence: i18n.t says it under this name
    if mode == "over":
        if gate in NODE_GATES:
            return False, f"{label}: {status.reason}"
        return True, ""
    if mode == "free" and gate in FREE_GATES:
        return True, ""
    tail = "Загрузите ключ лицензии в разделе «Лицензирование»."
    if mode == "free":
        return False, f"{label} — функция коммерческой редакции: {status.reason}. {tail}"
    return False, f"{label} недоступно: {status.reason}. {tail}"


def _upper_first(text: str) -> str:
    """The first letter up, the rest as written (1.17.0 review: ``capitalize`` made «Hoststore sds», «Vdi»)."""
    return text[:1].upper() + text[1:]


# -- the keys of the vendor ------------------------------------------------------------------------------------------

KEYS_FILE = Path(__file__).with_name("licence_keys.json")   # {"key id": key} (vendorsig: Ed25519 or ECDSA P-256)


def vendor_keys(path: Path | None = None) -> dict[str, bytes | vendorsig.VendorKey]:
    """The vendor's public keys the product trusts (built in; none until the vendor's key exists — then only the trial
    and the free edition)."""
    return vendorsig.load(path or KEYS_FILE)


# -- the state of the site --------------------------------------------------------------------------------------------

CLUSTER_DIR = Path(os.environ.get("OZEK_LICENCE_CLUSTER_DIR", "/etc/pve/tulpar"))
MAX_LICENCES = 200
PERSIST_EVERY_S = 3600.0          # the latest time seen is written at most hourly (and when the clock turned back)


class Licensing:
    """The licences of the site, its id, the start of its trial, the sockets of its nodes, the latest time seen.

    Files under ``<state_dir>/licensing`` (0600): ``state.json`` and ``licences.json`` (the texts as uploaded, verified
    again at every reading: a changed file is a refused licence, never a valid one). The site's id and the start of its
    trial are also kept in the cluster's file system (``/etc/pve/tulpar/site.json``) when this host is a node, so that a
    console installed again finds them.
    """

    def __init__(self, state_dir: str | os.PathLike, *, keys: dict[str, bytes] | None = None,
                 now: Callable[[], float] = time.time, mono: Callable[[], float] = time.monotonic,
                 cluster_dir: Path | None = None, boot: Callable[[], str] = _boot_id,
                 synced: Callable[[], bool | None] | None = None, built: float | None = BUILD_FLOOR):
        self.dir = Path(state_dir) / "licensing"
        self.keys = vendor_keys() if keys is None else keys
        self._now, self._mono, self._boot = now, mono, boot
        # whether the clock is synchronized is a fact about the kernel's clock: asked only of the real one
        self._synced = synced if synced is not None else (clock_synced if now is time.time else (lambda: None))
        self._built = built
        self.cluster_dir = CLUSTER_DIR if cluster_dir is None else cluster_dir
        self._lock = threading.Lock()

    # files
    def _read(self, name: str, default):
        try:
            data = json.loads((self.dir / name).read_text("utf-8"))
        except (OSError, ValueError):
            return default
        return data if isinstance(data, type(default)) else default

    def _dict(self, name: str) -> dict | None:
        """A JSON object of the state's directory; None when the file is missing, unreadable or not an object."""
        try:
            data = json.loads((self.dir / name).read_text("utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _read_state(self) -> dict:
        """``state.json``, or its copy before the last write when it is damaged (SUP-14)."""
        st = self._dict("state.json")
        if st is None:
            st = self._dict("state.json.prev")
        return st if st is not None else {}

    def _write(self, name: str, data) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=str(self.dir), prefix=f".{name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=1)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            if name == "state.json" and self._dict("state.json") is not None:
                # the copy of the last good state: a damaged state.json is read from it (SUP-14)
                with contextlib.suppress(OSError):
                    os.replace(self.dir / name, self.dir / "state.json.prev")
            os.replace(tmp, self.dir / name)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def _write_text(self, name: str, text: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=str(self.dir), prefix=f".{name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.dir / name)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            with open(self.dir / ".lock", "a+") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX)
                yield

    # the site
    def _mirror(self) -> dict:
        try:
            data = json.loads((self.cluster_dir / "site.json").read_text("utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write_mirror(self, site: str, trial_start: str, latest: float | None = None) -> bool:
        """Best effort: only where the cluster's file system is mounted here (this host is a node) and writable — the
        console's; ozek-monitor and ozek-ai see /etc/pve read-only (1.17.0 review: the copy was written only by
        whoever made the state first — often the monitor, which cannot). → False when this host is a node and the
        copy could not be written (a read-only process, a cluster without quorum)."""
        if not self.cluster_dir.parent.is_dir():
            return True
        try:
            self.cluster_dir.mkdir(exist_ok=True)
            tmp = self.cluster_dir / ".site.json.tmp"
            data = {"site": site, "trial_start": trial_start}
            if latest is not None:
                data["latest_seen"] = latest
            tmp.write_text(json.dumps(data), "utf-8")
            os.replace(tmp, self.cluster_dir / "site.json")
        except OSError:
            return False
        return True

    def _ensure(self, st: dict) -> dict:
        """The site's id and trial: kept, or adopted from the cluster, or made now — the earliest trial start of the
        two (1.17.0 review: a later one of the state overrode the cluster's), days and times in their ranges, and the
        cluster's copy written again where it is missing or behind."""
        m = self._mirror()
        mine = st.get("site") if _is_uuid(st.get("site") or "") else None
        site = mine or (m.get("site") if _is_uuid(m.get("site") or "") else None)
        if site is None:
            self._may_begin()
            site = str(uuid.uuid4())
        starts = [d for d in (st.get("trial_start"), m.get("trial_start") if m.get("site") == site else None)
                  if _iso_day(d)]
        new = {**st, "site": site}
        if starts:
            trial = min(starts)
        else:
            # the first start of the site: never before the package was built; begun on an unsynchronized clock,
            # the trial is provisional — the first synchronization keeps the days it used (SUP-02)
            trial = today_of(max(float(self._now()), self._built or 0.0)).isoformat()
            if not self._synced():
                new["trial_anchor"] = "provisional"
        new["trial_start"] = trial
        latest = max([v for v in (_seconds(st.get("latest_seen")),
                                  _seconds(m.get("latest_seen")) if m.get("site") == site else None) if v] or [0.0])
        if latest:
            new["latest_seen"] = latest
        else:
            new.pop("latest_seen", None)
        if _mark_of(new.get("clock_mark")) is None:
            new.pop("clock_mark", None)
        if new != st:
            self._write("state.json", new)
        if (m.get("site"), m.get("trial_start")) != (site, trial) or (latest and (_seconds(m.get("latest_seen")) or 0)
                                                                       < latest - PERSIST_EVERY_S):
            self._write_mirror(site, trial, latest or None)
        return new

    def _may_begin(self) -> None:
        """A new id of the site is made only for a site that has none yet: never when its state is there but cannot be
        read, or when licences are loaded (they name the id they were issued for) — the audit of 1.18.0, SUP-14: a
        damaged state.json on a controller that started before the cluster's file system made a new id, and every
        licence was refused as «issued for another site». Raises ``LicenceError`` — the callers go on as they were."""
        damaged = [n for n in ("state.json", "state.json.prev") if (self.dir / n).exists() and self._dict(n) is None]
        if damaged or self._texts():
            what, where, mirror = ", ".join(damaged) or "licences.json", self.dir, self.cluster_dir / "site.json"
            raise LicenceError(f"идентификатор площадки не прочитан ({what} в {where}, копии {mirror} нет): новый "
                               "не создан, загруженные лицензии сохраняются — дождитесь кворума кластера или "
                               "восстановите state.json из копии")

    def state(self) -> dict:
        with self._locked():
            return self._ensure(self._read_state())

    def site(self) -> str:
        return self.state()["site"]

    # the clock
    def _effective_now(self, st: dict) -> tuple[float, bool]:
        """The effective now (``effective`` over the mark of the state, shared by every process) and whether the clock
        is turned back. The mark moves — written — once a boot and then at most hourly; never back. A clock that NTP
        synchronized and that is ahead is the truth: the effective time goes to it at once, and a provisional trial
        moves with it, keeping the days it used (SUP-02)."""
        now, mono, boot = float(self._now()), float(self._mono()), self._boot()
        latest, mark = _seconds(st.get("latest_seen")), _mark_of(st.get("clock_mark"))
        eff = effective(now, mono, boot, latest, mark, self._built)
        provisional = st.get("trial_anchor") == "provisional"
        synced = self._synced() if (now - eff > SLACK_RUN or provisional) else None
        if synced and (now - eff > SLACK_RUN or provisional) and self._settle(now, mono, boot):
            eff = max(eff, now)
            fresh = self._read_state()          # the trial may have moved: the caller goes by the new state
            if _iso_day(fresh.get("trial_start")):
                st.clear()
                st.update(fresh)
        elif mark is None or mark.get("boot") != boot or eff - float(mark["at"]) >= PERSIST_EVERY_S or latest is None:
            with self._locked():
                cur = self._ensure(self._read_state())
                cmark = _mark_of(cur.get("clock_mark"))
                if not (cmark and cmark.get("boot") == boot and float(cmark["at"]) >= eff):
                    cur["clock_mark"] = {"boot": boot, "mono": mono, "at": eff}
                    cur["latest_seen"] = max(_seconds(cur.get("latest_seen")) or 0.0, eff)
                    self._write("state.json", cur)
        back = now < max(latest or 0.0, eff) - SLACK
        return eff, back

    def _settle(self, now: float, mono: float, boot: str) -> bool:
        """The clock is synchronized: the effective time goes to it if it is ahead, and a provisional trial moves by as
        much, keeping the days it used — both or neither: a process that cannot write the cluster's copy of the trial
        (ozek-monitor, ozek-ai; a cluster without quorum) leaves them to the console, else the copy's earlier start
        would win back and the days of the jump be lost."""
        with self._locked():
            cur = self._ensure(self._read_state())
            before = effective(now, mono, boot, _seconds(cur.get("latest_seen")), _mark_of(cur.get("clock_mark")),
                               self._built)
            eff = max(before, now)
            start = cur["trial_start"]
            if cur.get("trial_anchor") == "provisional":
                shift = (today_of(eff) - today_of(before)).days
                start = min(date.fromisoformat(start) + timedelta(days=max(0, shift)), today_of(eff)).isoformat()
                if not self._write_mirror(cur["site"], start, eff):
                    return False
                cur.pop("trial_anchor", None)
            cur["trial_start"] = start
            cur["clock_mark"] = {"boot": boot, "mono": mono, "at": eff}
            cur["latest_seen"] = max(_seconds(cur.get("latest_seen")) or 0.0, eff)
            self._write("state.json", cur)
            return True

    def clock_reset(self) -> None:
        """The effective time set to the clock (``ozek licence clock-reset``: a clock set in the future and corrected
        later — root on the controller, journaled by the command). Every process of the site goes by it at its next
        reading. The trial keeps the days it used on the wrong clock (the audit of 1.18.0, SUP-02: a trial begun in a
        past corrected by the reset ended at once — read-only; 1.17.0 review: one begun in the future was no licence
        at all). A clock earlier than the day the package was built is wrong: refused."""
        now = float(self._now())
        if self._built and now < self._built:
            raise LicenceError(f"часы контроллера ({today_of(now):%d.%m.%Y}) раньше даты сборки пакета "
                               f"({today_of(self._built):%d.%m.%Y}): исправьте часы (NTP) и повторите")
        mono, boot = float(self._mono()), self._boot()
        with self._locked():
            st = self._ensure(self._read_state())
            before = effective(now, mono, boot, _seconds(st.get("latest_seen")), _mark_of(st.get("clock_mark")),
                               self._built)
            used = max(0, (today_of(before) - date.fromisoformat(st["trial_start"])).days)
            st["trial_start"] = (today_of(now) - timedelta(days=used)).isoformat()
            st.pop("trial_anchor", None)
            if not self._write_mirror(st["site"], st["trial_start"], now):
                raise LicenceError("не удалось записать копию состояния лицензии в файловую систему кластера (кластер "
                                   "без кворума?): повторите, когда кластер будет в кворуме")
            st["latest_seen"] = now
            st["clock_mark"] = {"boot": boot, "mono": mono, "at": now}
            self._write("state.json", st)

    # the sockets of the nodes (the monitor reads them from EVI)
    def set_sockets(self, per_node: dict[str, int | None]) -> None:
        clean = {str(n): (int(v) if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 64 else None)
                 for n, v in per_node.items() if isinstance(n, str) and n}
        with self._locked():
            st = self._ensure(self._read_state())
            known = st.get("sockets") if isinstance(st.get("sockets"), dict) else {}
            # a node that did not answer keeps its last count; a node no longer in the site is dropped
            st["sockets"] = {n: (v if v is not None else known.get(n)) for n, v in clean.items()}
            st["sockets_at"] = float(self._now())
            self._write("state.json", st)

    # the licences
    def _texts(self) -> list[dict]:
        rows = self._read("licences.json", [])
        return [r for r in rows if isinstance(r, dict) and isinstance(r.get("text"), str)]

    def licences(self, site: str) -> tuple[list[Licence], list[dict]]:
        """The licences that verify — each revoked one with the day of its revocation (the vendor's list the site
        holds) — and the rows that do not (with the reason; their text never shown)."""
        good, bad = [], []
        for r in self._texts():
            try:
                good.append(verify(r["text"], self.keys, site))
            except LicenceError as exc:
                bad.append({"added": r.get("added"), "by": r.get("by"), "reason": str(exc),
                            "id": f"refused-{r.get('added')}"})
        held, _err = self.revocations()
        return [revoked(x, held) for x in good], bad

    # the vendor's list of revocations (1.19.0)
    def _list_at(self, path: Path) -> tuple[rv.Revocations | None, str]:
        try:
            text = path.read_text("utf-8")
        except FileNotFoundError:
            return None, ""
        except (OSError, UnicodeDecodeError):
            return None, "список отзыва не прочитать"
        try:
            return rv.verify(text, self.keys), ""
        except rv.RevocationError as exc:
            return None, str(exc)

    def revocations(self) -> tuple[rv.Revocations | None, str]:
        """The list of the greatest number the site holds (its own copy or the cluster's — a console installed again
        finds it there) and why a copy held does not verify (empty: nothing to say)."""
        mine, err = self._list_at(self.dir / "revocations.txt")
        theirs, err2 = self._list_at(self.cluster_dir / "revocations.txt")
        best = max((x for x in (mine, theirs) if x is not None), key=lambda x: x.number, default=None)
        seen = self._read_state().get("revocations_number")
        if isinstance(seen, int) and not isinstance(seen, bool) and (best.number if best else 0) < seen:
            # the copies held are older than a list taken before (a state restored from a backup): kept, and said
            return best, (f"список отзыва № {seen} был принят, а сейчас на площадке "
                          + (f"№ {best.number}" if best else "его нет") + " — загрузите список отзыва снова")
        return best, ("" if best is not None else (err or err2))

    def add_revocations(self, text: str, by: str = "") -> tuple[rv.Revocations, bool]:
        """A list of the vendor taken (True) — or the same list already held (False). An older list, or another list of
        the number held, is refused: a copy of an old list never brings a licence back."""
        new = rv.verify(text, self.keys)
        with self._locked():
            st = self._ensure(self._read_state())
            seen = st.get("revocations_number")
            seen = seen if isinstance(seen, int) and not isinstance(seen, bool) and seen > 0 else 0
            cur, _err = self.revocations()
            top = max(seen, cur.number if cur else 0)
            if new.number < top:
                raise rv.RevocationError(f"список отзыва № {new.number} старше принятого № {top} — не принят")
            if cur is not None and new.number == cur.number:
                if new.payload == cur.payload:
                    return cur, False
                raise rv.RevocationError(f"список отзыва № {new.number} уже принят, а этот отличается от него — не "
                                         "принят: сообщите поставщику")
            self._write_text("revocations.txt", text.strip() + "\n")
            st["revocations_number"] = new.number
            st["revocations_at"] = float(self._now())
            st["revocations_by"] = str(by)[:64]
            self._write("state.json", st)
            self._write_list_mirror(text.strip() + "\n")
        return new, True

    def _write_list_mirror(self, text: str) -> None:
        """Best effort, as the site's id: only where the cluster's file system is mounted and writable."""
        if not self.cluster_dir.parent.is_dir():
            return
        try:
            self.cluster_dir.mkdir(exist_ok=True)
            tmp = self.cluster_dir / ".revocations.txt.tmp"
            tmp.write_text(text, "utf-8")
            os.replace(tmp, self.cluster_dir / "revocations.txt")
        except OSError:
            pass

    def add(self, text: str, by: str = "") -> Licence:
        st = self.state()
        lic = verify(text, self.keys, st["site"])
        with self._locked():
            rows = self._texts()
            for r in rows:
                try:
                    same = verify(r["text"], self.keys, st["site"]).id == lic.id
                except LicenceError:
                    same = False                     # a refused row is never a reason to refuse a good key
                if same:
                    raise LicenceError(f"ключ {lic.id} уже загружен")
            if len(rows) >= MAX_LICENCES:
                raise LicenceError("слишком много ключей: удалите истёкшие")
            rows.append({"text": text.strip() + "\n", "added": int(self._now()), "by": by[:64]})
            self._write("licences.json", rows)
        return revoked(lic, self.revocations()[0])

    def remove(self, lid: str) -> bool:
        """A licence removed by its id — or a refused row by «refused-<when it was added>» (1.17.0 review: a key that
        no longer verifies stayed among the refused for ever)."""
        with self._locked():
            st = self._ensure(self._read_state())
            rows = self._texts()
            keep = []
            for r in rows:
                try:
                    same = verify(r["text"], self.keys, st["site"]).id == lid
                except LicenceError:
                    same = lid == f"refused-{r.get('added')}"
                if not same:
                    keep.append(r)
            if len(keep) == len(rows):
                return False
            self._write("licences.json", keep)
            return True

    # the status
    def status(self) -> Status:
        st = self.state()
        eff, back = self._effective_now(st)
        good, bad = self.licences(st["site"])
        sockets = st.get("sockets") if isinstance(st.get("sockets"), dict) else {}
        sockets = {str(n): v for n, v in sockets.items() if v is None or (isinstance(v, int) and not isinstance(v, bool)
                                                                         and 1 <= v <= 64)}
        status = evaluate(good, sockets or {"?": None}, date.fromisoformat(st["trial_start"]), today_of(eff))
        held, err = self.revocations()
        status.revocations = held.summary() if held is not None else None
        status.revocations_error = err
        status.site = st["site"]
        status.refused = bad
        status.clock_back = back
        ahead = float(self._now()) - eff
        status.clock_ahead = int(ahead // 86400) if ahead > SLACK else 0
        status.sockets_by_node = dict(sorted(sockets.items()))
        return status

    def allowed(self, gate: str) -> tuple[bool, str]:
        try:
            return allowed(self.status(), gate)
        except Exception:  # noqa: BLE001 - a broken licensing state never stops the site: the trial's rules
            return True, ""


def revoked(lic: Licence, held: rv.Revocations | None) -> Licence:
    """The licence as the vendor's list says: revoked from its day, or as it is."""
    if held is None or lic.id not in held.entries:
        return lic
    day, reason = held.entries[lic.id]
    return replace(lic, revoked=day, revoked_reason=reason)


def _iso_day(v) -> bool:
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        return False
    try:
        d = date.fromisoformat(v)
    except ValueError:
        return False
    return FIRST_DAY <= d <= LAST_DAY


# -- for the services (ozek-ai, backups, VDI, the bot, configuration management) --------------------------------------

_COMMERCIAL: dict[str, tuple[float, bool, str]] = {}
COMMERCIAL_MODES = ("trial", "licensed", "over", "grace")


def commercial(state_dir: str | os.PathLike, *, ttl: float = 30.0,
               mono: Callable[[], float] = time.monotonic) -> tuple[bool, str]:
    """May the commercial functions run now (trial, licensed, over the sockets, grace)? The reason when not. Read
    at most every ``ttl`` seconds per state directory; a broken licensing state never stops a service."""
    key = str(state_dir)
    t = mono()
    cached = _COMMERCIAL.get(key)
    if cached and t - cached[0] < ttl:
        return cached[1], cached[2]
    try:
        st = Licensing(state_dir).status()
        ok, why = st.mode in COMMERCIAL_MODES, ("" if st.mode in COMMERCIAL_MODES else st.reason)
    except Exception:  # noqa: BLE001
        ok, why = True, ""
    _COMMERCIAL[key] = (t, ok, why)
    return ok, why


# -- HA and the backup jobs of EVI outside the commercial modes ------------------------------------------------------

def suspended(state_dir: str | os.PathLike) -> dict:
    """What the console suspended when the commercial functions stopped: {"ha": {cluster: {sid: state}},
    "backup": {cluster: {job id: enabled}}} — restored as they were when the site is licensed again."""
    try:
        data = json.loads((Path(state_dir) / "licensing" / "suspended.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_suspended(state_dir: str | os.PathLike, data: dict) -> None:
    lic = Licensing(state_dir, keys={})
    with lic._locked():
        if data.get("ha") or data.get("backup"):
            lic._write("suspended.json", data)
        else:
            with contextlib.suppress(OSError):
                (lic.dir / "suspended.json").unlink()
