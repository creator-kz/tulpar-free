# SPDX-License-Identifier: BUSL-1.1
"""`ozek` command: web console, monitor, alerts, reports, settings."""
from __future__ import annotations

import argparse
import logging
import os
import sys

from . import __version__


def cmd_web(a) -> int:
    from .web.app import serve
    host, _, port = a.listen.rpartition(":")
    serve(host or "0.0.0.0", int(port))  # noqa: S104  # nosec B104
    return 0


def cmd_service(a) -> int:
    from .svc.app import serve
    host, _, port = a.listen.rpartition(":")
    serve(host or "0.0.0.0", int(port))  # noqa: S104  # nosec B104
    return 0


def cmd_link(a) -> int:
    from .pve import linkd
    if a.link_cmd == "status":
        return linkd.status_cli()
    from tulpar import svcguard
    if svcguard.refused("ozek", "link run"):
        return 2
    return linkd.run_cli()


def cmd_api(a) -> int:
    from tulpar import svcguard
    if svcguard.refused("ozek", "api"):
        return 2
    from .api.app import serve
    host, port = "0.0.0.0", None  # noqa: S104  # nosec B104
    if a.listen:
        h, _, p = a.listen.rpartition(":")
        host, port = h or host, int(p)
    serve(host, port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ozek", description="Ozek — консоль администрирования, мониторинга и "
                                                             "отчётности платформы Tulpar")
    p.add_argument("--version", action="version", version=f"ozek {__version__}")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("web", help="запустить веб-консоль (служба ozek)")
    sp.add_argument("--listen", default=os.environ.get("OZEK_LISTEN", "0.0.0.0:8443"))  # noqa: S104  # nosec B104
    sp.set_defaults(func=cmd_web)
    sp = sub.add_parser("service", help="запустить сервисную консоль (служба ozek-service, порт 5480)")
    sp.add_argument("--listen", default=os.environ.get("OZEK_SERVICE_LISTEN", "0.0.0.0:5480"))  # noqa: S104  # nosec B104
    sp.set_defaults(func=cmd_service)
    sp = sub.add_parser("link", help="канал к API узлов (служба ozek-link): run | status")
    sp.add_argument("link_cmd", choices=["run", "status"], nargs="?", default="run")
    sp.set_defaults(func=cmd_link)
    try:
        from . import cli_backend
        cli_backend.register(sub)
    except ImportError as exc:  # pragma: no cover - backend not installed
        logging.getLogger("ozek").debug("backend CLI unavailable: %s", exc)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    a = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    done = _audit_cli(a)
    rc = 1
    try:
        rc = int(a.func(a) or 0)
        return rc
    except KeyboardInterrupt:
        print("прервано", file=sys.stderr)
        rc = 130
        return rc
    except Exception as exc:  # noqa: BLE001 - «защита от ошибочных действий»: a message, not a traceback (-v shows it)
        if a.verbose:
            raise
        print(f"ozek: ошибка: {_explain(exc)}", file=sys.stderr)
        print("подробности: повторите команду с -v", file=sys.stderr)
        return rc
    finally:
        if done is not None:
            done(rc)


def _explain(exc: BaseException) -> str:
    """One line an operator can act on (the type only when the message alone says nothing)."""
    if isinstance(exc, FileNotFoundError) and exc.filename:
        return f"нет файла или каталога: {exc.filename}"
    if isinstance(exc, PermissionError):
        return f"нет прав: {exc.filename or exc} (команде нужны права root?)"
    if isinstance(exc, KeyError):
        return f"не найдено: {exc.args[0] if exc.args else exc}"
    text = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
    return f"{type(exc).__name__}: {text}" if not text or len(text) < 12 else text


def _audit_cli(a) -> object:
    """The invocation in the security journal (ozek.security.process) when the console is installed here."""
    try:
        from ozek.security.process import cli_audit
    except ImportError:
        return None
    return cli_audit("ozek", _command_name(a))


def _command_name(a) -> str:
    """Sub-command words only (never argument values: they may carry passwords)."""
    words = [v for k in ("cmd", "command", "sub", "subcmd", "action") if isinstance(v := getattr(a, k, None), str)]
    words += [v for k, v in sorted(vars(a).items()) if k.endswith("_cmd") and isinstance(v, str)]
    fn = getattr(getattr(a, "func", None), "__name__", "")
    return " ".join(words) or fn.removeprefix("cmd_").replace("_", "-")


if __name__ == "__main__":
    sys.exit(main())
