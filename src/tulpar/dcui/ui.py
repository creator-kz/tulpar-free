# SPDX-License-Identifier: BUSL-1.1
"""The screen of a node on its console (docs/STAGE15.md §3) — what ESXi calls the DCUI: the product, the server, the
address to open, the cluster, the fingerprints and the problems; <F2> the settings of the node, <F12> a restart or a
power-off. Every action asks for the password of root first; three wrong passwords lock the screen for a minute —
the count is kept in /run, so a restart of the screen does not reset it, and Ctrl-C, Ctrl-\\ and Ctrl-Z do nothing
here. A part opened with the password goes back to the main page after five minutes without a key (the password
again); the shell of the screen ends itself after ten idle minutes (TMOUT).

The screen is redrawn every few seconds (facts every 30 s) and survives a resize; it never exits on its own — systemd
starts it again if it does (tulpar-dcui.service).
"""
from __future__ import annotations

import contextlib
import curses
import json
import locale
import os
import signal
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from . import actions as act
from .facts import Facts
from .text import Text, main_lines

FACTS_EVERY = 30.0
LOCK_AFTER = 3
LOCK_S = 60
KEYS_WAIT_S = 20          # «Перезапустить службы управления» waits no longer for another heal or EVI's making of a key
LOCK_FILE = Path("/run/tulpar-dcui-lock.json")   # the count of wrong passwords outlives a restart of the screen
IDLE_S = 300             # a part opened with the password: back to the main page after this long without a key
SHELL_TMOUT = 600        # the shell of the screen ends itself after this long idle at its prompt
POWER_WAIT = 90          # after `systemctl reboot` the screen keeps its message until systemd stops it

KEY_ESC = 27
F2_KEYS = {curses.KEY_F2}
F12_KEYS = {curses.KEY_F12}


class Idle(Exception):  # noqa: N818 — a way back, not an error
    """Nobody pressed a key for IDLE_S in a part opened with the password: back to the main page."""


def code_stamp() -> tuple[int, int] | None:
    """What the installed package is now: dpkg writes every file of a new version anew (a new inode), and a removal
    takes it away. The screen compares it at its main page: a package upgraded under it — the screen ends there and
    systemd starts the new one (Restart=always); never in the middle of a dialog or of the shell of the screen, where
    an «apt upgrade» may be running — a restart by the package would kill it with the service."""
    import tulpar
    try:
        st = Path(tulpar.__file__).stat()
    except OSError:
        return None
    return st.st_ino, st.st_mtime_ns


class App:
    def __init__(self, scr, facts_fn: Callable[[], Facts], t: Text, *, root: Path = Path("/"),
                 run: act.Runner = act.default_run, clock: Callable[[], float] = time.monotonic,
                 shell: Callable[[], None] | None = None, stamp: Callable[[], object] = code_stamp,
                 font: Callable[..., bool] | None = None, on_lang: Callable[..., None] | None = None,
                 cyrillic: str = "ru"):
        self.scr = scr
        self.font = font              # the language chosen by the font: kept (or reloaded) at every refresh
        self.cyrillic = cyrillic      # the site's language when the font has its letters: ru or kk
        self.on_lang = on_lang
        self.stamp = stamp
        self.stamp_at_start = stamp()
        self.facts_fn = facts_fn
        self.t = t
        self.root = root
        self.run = run
        self.clock = clock
        self.shell = shell or self._shell
        self.facts = facts_fn()
        self.facts_at = clock()
        self.session = False          # a part opened with the password is on the screen
        self.session_at = 0.0
        self._colors()

    # --- drawing --------------------------------------------------------------------------------------------------

    def _colors(self) -> None:
        self.attr = {k: curses.A_NORMAL for k in ("text", "strong", "url", "dim", "ok", "warn", "bar", "sel", "blank")}
        self.attr["strong"] = curses.A_BOLD
        self.attr["bar"] = curses.A_REVERSE
        self.attr["sel"] = curses.A_REVERSE
        try:
            curses.start_color()
            curses.use_default_colors()
            pairs = {"bar": (curses.COLOR_WHITE, curses.COLOR_BLUE), "url": (curses.COLOR_YELLOW, -1),
                     "ok": (curses.COLOR_GREEN, -1), "warn": (curses.COLOR_RED, -1), "dim": (curses.COLOR_CYAN, -1),
                     "sel": (curses.COLOR_BLACK, curses.COLOR_YELLOW)}
            for i, (k, (fg, bg)) in enumerate(pairs.items(), 1):
                curses.init_pair(i, fg, bg)
                self.attr[k] = curses.color_pair(i) | (curses.A_BOLD if k in ("bar", "url", "warn") else 0)
        except curses.error:
            pass

    def put(self, y: int, x: int, text: str, style: str = "text", width: int | None = None) -> None:
        h, w = self.scr.getmaxyx()
        if y < 0 or y >= h or x >= w:
            return
        room = (w - x) if width is None else min(width, w - x)
        if y == h - 1:
            room -= 1          # the last cell of the screen cannot be written without an error
        text = text[:max(room, 0)]
        try:
            self.scr.addstr(y, x, text, self.attr.get(style, curses.A_NORMAL))
        except curses.error:
            pass

    def bar(self, y: int, text: str) -> None:
        _, w = self.scr.getmaxyx()
        self.put(y, 0, (" " + text).ljust(w), "bar")

    def frame(self, title: str, footer: str) -> tuple[int, int]:
        self.scr.erase()
        h, w = self.scr.getmaxyx()
        head = self.facts.product + (f" · {self.facts.evi}" if self.facts.evi else "")
        self.bar(0, f"{head}   —   {title}" if title else head)
        self.bar(h - 1, footer)
        return h, w

    def draw_main(self) -> None:
        h, _ = self.frame("", self.t("footer_main"))
        y = 2
        for style, line in main_lines(self.facts, self.t):
            if y >= h - 2:
                break
            if style != "blank":
                self.put(y, 3, line, style)
            y += 1
        self.scr.refresh()

    # --- input ----------------------------------------------------------------------------------------------------

    def key(self):
        if not self.session:
            try:
                return self.scr.get_wch()
            except curses.error:
                return None
        # opened with the password: a key is awaited a second at a time, the idle time counted (review 1.15.0)
        self.scr.timeout(1000)
        while True:
            try:
                k = self.scr.get_wch()
            except curses.error:
                k = None
            if k is not None:
                self.session_at = self.clock()
                return k
            if self.clock() - self.session_at >= IDLE_S:
                raise Idle

    def wait_enter(self) -> None:
        self.scr.timeout(-1)
        while True:
            k = self.key()
            if k in ("\n", "\r", curses.KEY_ENTER, KEY_ESC, "\x1b"):
                break
        self.scr.timeout(1000)

    def edit(self, y: int, x: int, width: int, value: str = "", secret: bool = False):
        """A line of input; returns the text, None on Esc, ("tab", text) when Tab or Down moves to the next field."""
        buf = list(value)
        curses.curs_set(1)
        self.scr.timeout(-1)
        try:
            while True:
                shown = ("*" * len(buf)) if secret else "".join(buf)
                self.put(y, x, shown[-(width - 1):].ljust(width - 1), "sel")
                try:
                    self.scr.move(y, x + min(len(shown), width - 1))
                except curses.error:
                    pass
                self.scr.refresh()
                k = self.key()
                if k in ("\n", "\r", curses.KEY_ENTER):
                    return "".join(buf)
                if k in (KEY_ESC, "\x1b"):
                    return None
                if k in ("\t", curses.KEY_DOWN):
                    return ("tab", "".join(buf))
                if k == curses.KEY_UP:
                    return ("up", "".join(buf))
                if k in (curses.KEY_BACKSPACE, "\x7f", "\b", "\x08"):
                    if buf:
                        buf.pop()
                elif isinstance(k, str) and k.isprintable() and len(buf) < 200:
                    buf.append(k)
        finally:
            curses.curs_set(0)
            self.scr.timeout(1000)

    def message(self, title: str, lines: list[tuple[str, str]] | list[str]) -> None:
        h, w = self.frame(title, self.t("footer_any"))
        y = 2
        for item in lines:
            style, text = item if isinstance(item, tuple) else ("text", item)
            for chunk in wrap(text, w - 6):
                self.put(y, 3, chunk, style)
                y += 1
        self.scr.refresh()
        self.wait_enter()

    def confirm(self, title: str, text: str) -> bool:
        h, w = self.frame(title, self.t("yes_no"))
        y = 2
        for chunk in wrap(text, w - 6):
            self.put(y, 3, chunk, "strong")
            y += 1
        self.scr.refresh()
        self.scr.timeout(-1)
        try:
            while True:
                k = self.key()
                if k in ("\n", "\r", curses.KEY_ENTER):
                    return True
                if k in (KEY_ESC, "\x1b"):
                    return False
        finally:
            self.scr.timeout(1000)

    # --- the password of root ---------------------------------------------------------------------------------------

    @staticmethod
    def _lock() -> tuple[int, float]:
        """(wrong passwords in a row, locked until — wall clock) as the screen left them, also before a restart."""
        try:
            d = json.loads(LOCK_FILE.read_text())
            return int(d.get("bad") or 0), float(d.get("until") or 0)
        except (OSError, ValueError, TypeError, AttributeError):
            return 0, 0.0

    @staticmethod
    def _set_lock(bad: int, until: float) -> None:
        try:
            fd = os.open(LOCK_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump({"bad": bad, "until": until}, fh)
        except OSError:
            pass

    def authorize(self) -> bool:
        bad, until = self._lock()
        now = time.time()
        if now < until:
            self.message(self.t("auth_title"), [("warn", self.t("auth_locked", s=int(until - now) + 1))])
            return False
        h, w = self.frame(self.t("auth_title"), self.t("footer_form"))
        self.put(2, 3, self.t("auth_prompt"), "strong")
        pw = self.edit(4, 3, min(40, w - 6), secret=True)
        if isinstance(pw, tuple):
            pw = pw[1]
        if pw is None:
            return False
        if act.check_password(pw, self.root):
            self._set_lock(0, 0.0)
            return True
        bad, until = self._lock()          # another screen may have counted meanwhile
        bad += 1
        act.journal("неверный пароль root на экране узла", self.run)
        if bad >= LOCK_AFTER:
            self._set_lock(0, time.time() + LOCK_S)
            self.message(self.t("auth_title"), [("warn", self.t("auth_locked", s=LOCK_S))])
        else:
            self._set_lock(bad, until)
            self.message(self.t("auth_title"), [("warn", self.t("auth_bad"))])
        return False

    def opened(self, title: str, items: list[tuple[str, str, Callable[[], None]]]) -> None:
        """A menu behind the password: back to the main page after IDLE_S without a key."""
        self.session, self.session_at = True, self.clock()
        try:
            self.menu(title, items)
        except Idle:
            pass
        finally:
            self.session = False
            self.scr.timeout(1000)

    # --- menus ----------------------------------------------------------------------------------------------------

    def menu(self, title: str, items: list[tuple[str, str, Callable[[], None]]]) -> None:
        sel = 0
        while True:
            h, w = self.frame(title, self.t("footer_menu"))
            left = max(len(name) for name, _, _ in items) + 4
            for i, (name, _, _) in enumerate(items):
                self.put(2 + i, 2, f" {name} ".ljust(left), "sel" if i == sel else "text")
            for j, chunk in enumerate(wrap(items[sel][1], max(w - left - 6, 20))):
                self.put(2 + j, left + 4, chunk, "dim")
            self.scr.refresh()
            self.scr.timeout(-1)
            k = self.key()
            self.scr.timeout(1000)
            if k in (curses.KEY_UP, "k"):
                sel = (sel - 1) % len(items)
            elif k in (curses.KEY_DOWN, "j", "\t"):
                sel = (sel + 1) % len(items)
            elif k in ("\n", "\r", curses.KEY_ENTER):
                items[sel][2]()
                self.refresh_facts(force=True)
            elif k in (KEY_ESC, "\x1b"):
                return

    def customize(self) -> None:
        if not self.authorize():
            return
        t = self.t
        self.opened(t("custom_title"), [
            (t("m_password"), t("m_password_d"), self.do_password),
            (t("m_network"), t("m_network_d"), self.do_network),
            (t("m_netrestart"), t("m_netrestart_d"), self.do_netrestart),
            (t("m_nettest"), t("m_nettest_d"), self.do_nettest),
            (t("m_services"), t("m_services_d"), self.do_services),
            (t("m_logs"), t("m_logs_d"), self.do_logs),
            (t("m_shell"), t("m_shell_d"), self.shell),
        ])

    def power_menu(self) -> None:
        if not self.authorize():
            return
        t = self.t
        self.opened(t("power_title"), [
            (t("m_reboot"), t("m_reboot_d"), lambda: self.do_power("reboot")),
            (t("m_poweroff"), t("m_poweroff_d"), lambda: self.do_power("poweroff")),
        ])

    # --- the actions ----------------------------------------------------------------------------------------------

    def do_password(self) -> None:
        t = self.t
        h, w = self.frame(t("m_password"), t("footer_form"))
        self.put(2, 3, t("pw_new"), "strong")
        pw = self.edit(3, 3, min(40, w - 6), secret=True)
        pw = pw[1] if isinstance(pw, tuple) else pw
        if pw is None:
            return
        self.put(5, 3, t("pw_again"), "strong")
        again = self.edit(6, 3, min(40, w - 6), secret=True)
        again = again[1] if isinstance(again, tuple) else again
        if again is None:
            return
        problem = act.password_problem(pw, again)
        if problem:
            self.message(t("m_password"), [("warn", t(problem))])
            return
        try:
            act.set_password(pw, self.run)
        except act.Refused as exc:
            self.message(t("m_password"), [("warn", t(exc.key, arg=exc.arg))])
            return
        self.message(t("m_password"), [("ok", t("pw_done"))])

    def do_network(self) -> None:
        t, f = self.t, self.facts
        if f.cluster:
            self.message(t("m_network"), [("warn", t("in_cluster", arg=f.cluster["name"]))])
            return
        fields = [("cidr", t("f_cidr")), ("gateway", t("f_gateway")), ("dns", t("f_dns")), ("fqdn", t("f_fqdn"))]
        values = {"cidr": f.cidr or "", "gateway": f.gateway or "", "dns": " ".join(f.dns),
                  "fqdn": f.fqdn or f.hostname}
        errors: dict[str, str] = {}
        i = 0
        while True:
            h, w = self.frame(t("m_network"), t("footer_form"))
            label_w = max(len(lbl) for _, lbl in fields) + 2
            for j, (k, lbl) in enumerate(fields):
                y = 2 + j * 3
                self.put(y, 3, lbl, "strong")
                self.put(y, 3 + label_w, values[k].ljust(30), "text")
                if k in errors:
                    self.put(y + 1, 3 + label_w, t(errors[k]), "warn")
            k, _ = fields[i]
            got = self.edit(2 + i * 3, 3 + label_w, min(40, w - label_w - 6), values[k])
            if got is None:
                return
            if isinstance(got, tuple):
                values[k] = got[1]
                i = (i + (1 if got[0] == "tab" else -1)) % len(fields)
                continue
            values[k] = got
            plan, errors = act.check_network(f, values, self.root)
            if errors:
                i = next(j for j, (key, _) in enumerate(fields) if key in errors)
                continue
            if not self.confirm(t("m_network"), t("net_confirm")):
                return
            try:
                act.apply_network(f, plan, self.root, self.run)
            except act.Refused as exc:
                self.message(t("m_network"), [("warn", t(exc.key, arg=exc.arg))])
                return
            self.message(t("m_network"), [("ok", t("net_done", cidr=plan["cidr"]))])
            return

    def do_netrestart(self) -> None:
        ok = act.restart_network(self.run)
        self.message(self.t("m_netrestart"), [("ok", self.t("netrestart_done")) if ok
                                              else ("warn", self.t("netrestart_bad"))])

    def do_nettest(self) -> None:
        t = self.t
        lines = []
        for what, addr, ok in act.test_network(self.facts, self.run):
            lines.append(("ok" if ok else "warn",
                          f"{t('test_' + what)} {addr}: {t('test_ok') if ok else t('test_bad')}"))
        self.message(t("test_title"), lines or [("warn", t("no_ip"))])

    def notice(self, title: str, text: str) -> None:
        """What runs now, shown until it ends (the screen takes no key meanwhile)."""
        h, w = self.frame(title, self.t("footer_wait"))
        y = 2
        for chunk in wrap(text, w - 6):
            self.put(y, 3, chunk, "strong")
            y += 1
        self.scr.refresh()

    def do_services(self) -> None:
        t = self.t
        self.notice(t("m_services"), t("services_running"))
        keys = act.heal_and_restart(self.root, self.run, KEYS_WAIT_S)
        st = keys["state"]
        if st == "busy":
            self.message(t("m_services"), [("warn", t("keys_busy_lock" if keys.get("by") == "lock" else "keys_busy"))])
            return
        lines = [("ok", t("keys_healed", list=", ".join(keys["files"])))] if st == "healed" else \
            [("warn", t("keys_failed", why=keys["why"]))] if st == "failed" else \
            [("warn", t("keys_no_pmxcfs"))] if st == "skipped" and keys.get("by") == "pmxcfs" else []
        # the console is restarted without waiting (--no-block): its restart is started, not done (1.17.0, backlog)
        now = [(u, ok) for u, ok in keys.get("then") or [] if u != "ozek"]
        console = next((ok for u, ok in keys.get("then") or [] if u == "ozek"), None)
        done = [("ok", t("services_done", list=", ".join(u + ("" if ok else " (!)") for u, ok in now)))] if now else []
        if console is not None:
            done.append(("ok", t("console_restart")) if console else ("warn", t("console_restart_failed")))
        if not keys.get("then"):
            done = [("warn", t("services_not_restarted"))]
        self.message(t("m_services"), [*lines, *done])

    def do_logs(self) -> None:
        lines = act.logs(self.run)
        if not lines:
            self.message(self.t("m_logs"), [("ok", self.t("logs_empty"))])
            return
        top = max(len(lines) - 1, 0)
        while True:
            h, w = self.frame(self.t("m_logs"), self.t("footer_pager"))
            page = h - 3
            top = max(0, min(top, len(lines) - page))
            for j, line in enumerate(lines[top:top + page]):
                self.put(1 + j, 1, line, "warn" if " err" in line.lower() or "fail" in line.lower() else "text")
            self.scr.refresh()
            self.scr.timeout(-1)
            k = self.key()
            self.scr.timeout(1000)
            if k == curses.KEY_UP:
                top -= 1
            elif k == curses.KEY_DOWN:
                top += 1
            elif k == curses.KEY_PPAGE:
                top -= page
            elif k == curses.KEY_NPAGE:
                top += page
            elif k == curses.KEY_HOME:
                top = 0
            elif k == curses.KEY_END:
                top = len(lines)
            elif k in (KEY_ESC, "\x1b", "\n", "\r", curses.KEY_ENTER, "q"):
                return

    def do_power(self, action: str) -> None:
        t, f = self.t, self.facts
        what = t("m_reboot") if action == "reboot" else t("m_poweroff")
        name = f.hostname
        if f.vms_running or f.cts_running:
            h, w = self.frame(what, t("footer_form"))
            y = 2
            for chunk in wrap(t("power_guests", vms=f.vms_running, cts=f.cts_running, name=name), w - 6):
                self.put(y, 3, chunk, "warn")
                y += 1
            typed = self.edit(y + 1, 3, min(40, w - 6))
            typed = typed[1] if isinstance(typed, tuple) else typed
            if typed is None:
                return
            if typed.strip() != name:
                self.message(what, [("warn", t("power_wrong"))])
                return
        elif not self.confirm(what, t("power_confirm", what=what, name=name)):
            return
        self.frame(what, "")
        self.put(2, 3, t("rebooting") if action == "reboot" else t("powering_off"), "strong")
        self.scr.refresh()
        act.power(action, self.run)
        end = self.clock() + POWER_WAIT
        while self.clock() < end:
            time.sleep(0.25)

    def _shell(self) -> None:
        curses.def_prog_mode()
        curses.endwin()
        try:
            subprocess.call(["/bin/bash", "-l"], env=dict(os.environ, HOME="/root", PS1="[tulpar-dcui] \\h:\\w# ",
                                                          TMOUT=str(SHELL_TMOUT)),
                            preexec_fn=_default_signals)  # noqa: PLW1509 — the screen is single-threaded
        finally:
            self.session_at = self.clock()      # back from the shell: the idle time counts from now
            curses.reset_prog_mode()
            self.scr.refresh()

    # --- the loop -------------------------------------------------------------------------------------------------

    def refresh_facts(self, force: bool = False) -> None:
        if force or self.clock() - self.facts_at >= FACTS_EVERY:
            try:
                self.facts = self.facts_fn()
            except Exception:  # noqa: BLE001, S110 — the screen keeps the facts it had rather than stop
                pass
            self.facts_at = self.clock()
            self.keep_language()

    def keep_language(self) -> None:
        """The font with Cyrillic lost (the graphics driver of the server took the console) is loaded again; the
        screen turns to Russian once the font is there and to English while it cannot be."""
        if self.font is None:
            return
        why: list[str] = []
        try:
            want = self.cyrillic if self.font(why=why) else "en"
        except Exception:  # noqa: BLE001 — the screen goes on in the language it has
            return
        if want != self.t.lang:
            self.t = Text(want)
            if self.on_lang is not None:
                with contextlib.suppress(Exception):
                    self.on_lang(want, why or None)
            self.scr.clear()

    def loop(self, max_iterations: int | None = None) -> None:
        curses.curs_set(0)
        self.scr.keypad(True)
        self.scr.timeout(1000)
        n = 0
        while max_iterations is None or n < max_iterations:
            n += 1
            if self.stamp() != self.stamp_at_start:
                return          # the package was upgraded or removed: systemd starts the screen of the new one
            self.refresh_facts()
            self.draw_main()
            k = self.key()
            if k in F2_KEYS:
                self.customize()
            elif k in F12_KEYS:
                self.power_menu()
            elif k == curses.KEY_RESIZE:
                curses.update_lines_cols()


def wrap(text: str, width: int) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    if cur:
        lines.append(cur)
    return lines or [""]


_QUIET = (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP)


def _default_signals() -> None:
    """The shell of the screen: Ctrl-C and the others act there as usual."""
    for sig in _QUIET:
        signal.signal(sig, signal.SIG_DFL)


def run_screen(facts_fn: Callable[[], Facts], lang: str, **kw) -> None:
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "50")
    # on the console of the node (the service sets TULPAR_DCUI_KIOSK): Ctrl-C, Ctrl-\ and Ctrl-Z do nothing — they
    # would end the screen and systemd would start a new one; `tulpar dcui` in a terminal of SSH ends with Ctrl-C
    if os.environ.get("TULPAR_DCUI_KIOSK") == "1":
        for sig in _QUIET:
            signal.signal(sig, signal.SIG_IGN)

    def body(scr):
        App(scr, facts_fn, Text(lang), **kw).loop()

    curses.wrapper(body)
