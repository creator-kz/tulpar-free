# SPDX-License-Identifier: BUSL-1.1
"""`tulpar` command line interface."""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
from pathlib import Path

import yaml

from . import __version__, ext
from . import secrets as secrets_mod
from .config import SeedError, load_seed_file, resolve, summarize

DEFAULT_SEED = os.environ.get("TULPAR_SEED", "/etc/tulpar/site.yaml")


def _load(path: str):
    try:
        return resolve(load_seed_file(path))
    except SeedError as exc:
        print("Ошибки в seed-файле:", file=sys.stderr)
        for e in exc.errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(2)
    except FileNotFoundError:
        print(f"seed-файл не найден: {path}", file=sys.stderr)
        sys.exit(2)


def cmd_validate(a) -> int:
    r = _load(a.seed)
    for w in r.warnings:
        print(f"предупреждение: {w}")
    print("seed корректен")
    return 0


def cmd_plan(a) -> int:
    r = _load(a.seed)
    if a.json:
        print(r.to_json())
        return 0
    print("\n".join(summarize(r.config)))
    for w in r.warnings:
        print(f"предупреждение: {w}")
    return 0


def cmd_inventory(a) -> int:
    from . import inventory
    r = _load(a.seed)
    print(yaml.safe_dump(inventory.build(r.config), sort_keys=False))
    return 0


def _cli_user() -> str:
    import getpass
    return f"{getpass.getuser()}@cli"


def _site_secrets(config: dict) -> dict:
    return secrets_mod.ensure_site(config["site"]["name"], config=config)


def cmd_deploy(a) -> int:
    from . import runner
    from .jobs import JobManager
    r = _load(a.seed)
    for w in r.warnings:
        print(f"предупреждение: {w}")
    sec = _site_secrets(r.config)
    only = [x for x in (a.only or "").split(",") if x]
    skip = [x for x in (a.skip or "").split(",") if x]
    steps = runner.select(r.config, only, skip)
    print("Будут выполнены: " + ", ".join(t for _k, _p, t in steps))
    jm = JobManager()
    job_id = jm.start("deploy", "Развёртывание (CLI)", runner.deploy, r.config, sec, only=only, skip=skip,
                      check=a.check, mark_state=not a.check, user=_cli_user())
    print(f"задание {job_id}")
    return _follow(jm, job_id)


def _follow(jm, job_id: str) -> int:
    """Print the job's log until it ends. The job runs in this process: a terminal that goes away (the SSH session
    dropped — SIGHUP, a broken pipe) must not end it halfway (1.9.0 system test: an acceptance run of an hour died
    with its session and left SDN «interrupted»). The printing stops, the job goes on and ends as it would; its
    log stays in «tulpar jobs <id>»."""
    import signal
    import time
    shown = {"ok": True}

    def say(text: str) -> None:
        if not text or not shown["ok"]:
            return
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except (OSError, ValueError):            # BrokenPipeError, EIO of a closed terminal, a closed stream
            shown["ok"] = False
            try:                                 # nothing more reaches the terminal, and no error at exit
                devnull = os.open(os.devnull, os.O_WRONLY)
                os.dup2(devnull, sys.stdout.fileno())
                os.dup2(devnull, sys.stderr.fileno())
            except (OSError, ValueError, AttributeError):
                pass

    try:
        old = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    except (ValueError, OSError, AttributeError):     # not the main thread, or no SIGHUP here
        old = None
    try:
        off = 0
        while True:
            text, off = jm.read_log(job_id, off)
            say(text)
            st = jm.get(job_id)
            if st and st["status"] in ("succeeded", "failed", "cancelled"):
                text, off = jm.read_log(job_id, off)
                say(text)
                say(f"\nзадание {job_id}: {st['status']}" + (f" — {st['error']}" if st.get("error") else "") + "\n")
                return 0 if st["status"] == "succeeded" else 1
            time.sleep(0.5)
    finally:
        if old is not None:
            signal.signal(signal.SIGHUP, old)


def cmd_jobs(a) -> int:
    from .jobs import JobManager
    jm = JobManager()
    if a.job:
        return _follow(jm, a.job)
    for st in jm.list(limit=a.limit):
        print(f"{st['id']}  {st['kind']:<8} {st['status']:<10} {st.get('progress', 0):>5.1f}%  {st['title']}")
    return 0


def cmd_secrets(a) -> int:
    if a.set:
        if not a.key:
            print("укажите имя секрета: tulpar secrets <имя> --set", file=sys.stderr)
            return 2
        import getpass
        value = getpass.getpass(f"значение {a.key}: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        try:
            secrets_mod.set_value(a.key, value, secrets_mod.DEFAULT_PATH)
        except ValueError as exc:
            print(f"секрет не сохранён: {exc}", file=sys.stderr)
            return 1
        print(f"{a.key}: сохранён в {secrets_mod.DEFAULT_PATH} ({len(value)} символов)")
        return 0
    data = secrets_mod.load()
    if a.key:
        if a.key not in data:
            print(f"нет ключа {a.key}", file=sys.stderr)
            return 1
        print(data[a.key])
    else:
        for k in sorted(data):
            print(k)
    return 0


def cmd_answer(a) -> int:
    from .answer import build_answer
    r = _load(a.seed)
    from .answer import KEY_RE
    try:        # a file of keys as authorized_keys: a key a line, comments and empty lines skipped
        keys = []
        for f in a.ssh_key:
            for no, ln in enumerate(Path(f).read_text("utf-8").splitlines(), 1):
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                if not KEY_RE.fullmatch(ln):        # the file and the line, not its text (it may be a secret)
                    raise ValueError(f"{f}, строка {no}: не открытый ключ SSH (ssh-ed25519, ssh-rsa, ecdsa-sha2-…)")
                keys.append(ln)
        text = build_answer(r.config, root_password_hash=a.root_password_hash, ssh_keys=keys,
                            hostname=a.hostname, static_ip=a.ip)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"answer.toml не создан: {exc}", file=sys.stderr)
        return 2
    print(text)
    return 0


def cmd_firstboot(a) -> int:
    from . import firstboot
    return {"identity": firstboot.identity, "post": firstboot.post,
            "autodeploy": firstboot.autodeploy}[a.phase]()


def cmd_verify(a) -> int:
    """Целостность установленных пакетов (ADR 0003, защита кода 1.23.0): 0 — цел, 1 — нарушена, 2 — перечня нет
    (установка из исходников). Запускается и сборщиком отчёта узла раз в 6 ч, и проверкой площадки."""
    from . import ext
    guard = ext.module("tulpar._guard")                 # закрытый модуль: через ext, его может не быть (исходники)
    rep = guard.verify_all() if guard is not None else {"ok": None, "problems": [], "delivery": None,
                                                        "build": None, "lab": False, "checked": None}
    if a.json:
        print(json.dumps(rep, ensure_ascii=False))
        return {True: 0, False: 1, None: 2}[rep["ok"]]
    where = f"поставка {rep['delivery']}, сборка {rep['build']}" + (", лаборатория" if rep.get("lab") else "")
    if rep["ok"] is None:
        print("целостность: перечня файлов поставщика нет — похоже, установка из исходников, проверять нечего")
        return 2
    if rep["ok"]:
        print(f"целостность пакетов в порядке ({where})")
        return 0
    print(f"целостность пакетов нарушена ({where}):")
    for p in rep["problems"]:
        print(f"  — {p}")
    from .pkgfiles import remedy
    release = rep.get("release")
    todo = list(dict.fromkeys(remedy(p, release) for p in rep["problems"])) or [remedy("", release)]
    print("Что сделать:")
    for line in todo:
        print(f"  — {line}")
    return 1


FIRMWARE_STATES = {"tulpar": "логотип Tulpar", "base": "логотип платформы",
                   "stale": "устарела: обновление прошивки платформы ждёт логотипа — выполните «tulpar firmware brand»",
                   "unknown": "прошивка неизвестного устройства: логотип платформы", "absent": "не установлена"}


def cmd_firmware(a) -> int:
    """Заставка прошивки ВМ (1.56.0): логотип Tulpar вместо логотипа платформы в OVMF (UEFI) и заставка SeaBIOS.
    Пакет tulpar делает это сам (postinst и триггер обновлений прошивки); команда — для проверки и ручного запуска."""
    from . import fwbrand
    try:
        if a.action == "brand":
            for line in fwbrand.brand():
                print(line)
            return 0
        if a.action == "unbrand":
            fwbrand.unbrand()
            print("прошивка ВМ и заставка — файлы платформы")
            return 0
        st = fwbrand.status()
    except (fwbrand.BrandError, OSError) as exc:
        print(f"tulpar firmware: {exc}", file=sys.stderr)
        return 1
    stale = any(v == "stale" for v in st["firmware"].values())
    if a.json:
        print(json.dumps(st, ensure_ascii=False))
        return 1 if stale else 0
    for rel, v in st["firmware"].items():
        print(f"{rel:30} {FIRMWARE_STATES.get(v, v)}")
    print(f"{'bootsplash.jpg':30} {FIRMWARE_STATES.get(st['splash'], st['splash'])}")
    return 1 if stale else 0


def cmd_web(a) -> int:
    """Compatibility: the web console is Ozek (package ozek, service ozek)."""
    try:
        from ozek.web.app import serve
    except ImportError:
        print("веб-консоль — пакет ozek (служба ozek); он не установлен", file=sys.stderr)
        return 1
    host, _, port = a.listen.rpartition(":")
    serve(host or "0.0.0.0", int(port))  # noqa: S104  # nosec B104
    return 0


def cmd_node_add(a) -> int:
    from .nodes import FP_RE, bootstrap_node, host_fingerprint
    fp = (a.fingerprint or "").strip()
    if fp and not FP_RE.fullmatch(fp):
        print("tulpar: --fingerprint — SHA256: и 43 символа base64, как выводит ssh-keygen -lf", file=sys.stderr)
        return 2
    if not fp:
        # the password goes only to a key compared with the node's screen (the audit of 1.18.0, CORE-06): first the
        # key, read over the network without logging in
        got = host_fingerprint(a.ip)
        print(f"Отпечаток ключа узла {a.ip} по сети: {got}. Сверьте его со строкой «SSH ED25519» на экране узла; "
              f"если совпадает — повторите: tulpar node-add {a.ip} --fingerprint {got}. Пароль не отправлен.",
              file=sys.stderr)
        return 2
    pw = Path(a.password_file).read_text().strip() if a.password_file else getpass.getpass(
        f"пароль root@{a.ip}: ")
    info = bootstrap_node(a.ip, pw, expected_fingerprint=fp)
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def cmd_finalize(a) -> int:
    from . import runner
    from .jobs import JobManager
    r = _load(a.seed)
    sec = _site_secrets(r.config)

    def job(ctx):
        with runner.run_dir("tulpar-fin-") as td:
            files = runner.write_workdir(r.config, sec, Path(td))
            rc, _ = runner.run_playbook(ctx, files, "95-finalize.yml", secrets=sec)
            if rc:
                raise RuntimeError(f"finalize rc={rc}")
    jm = JobManager()
    return _follow(jm, jm.start("finalize", "Финализация и ужесточение", job))


def _busy(jm) -> dict | None:
    for kind in ("deploy", "component", "acceptance"):
        for j in jm.list(limit=20, kind=kind):
            if j["status"] in ("queued", "running"):
                return j
    return None


STATE_RU = {"enabled": "включён", "disabled": "отключён", "failed": "ОШИБКА", "enabling": "включается…",
            "disabling": "отключается…", "single-node": "одиночный узел"}


def cmd_component(a) -> int:
    import json as _json
    import time as _time

    from .jobs import JobManager
    from .lifecycle import COMPONENTS, ORDER, Lifecycle, LifecycleError
    lc = Lifecycle(a.seed)
    if a.action == "list":
        states = lc.states()
        if a.json:
            print(_json.dumps(states, ensure_ascii=False, indent=1))
            return 0
        for n in ORDER:
            st = states[n]
            when = _time.strftime("%Y-%m-%d %H:%M", _time.localtime(st["since"])) if st.get("since") else ""
            extra = f" (режим {st['mode']})" if st.get("mode") else ""
            err = f" — {st['error']}" if st.get("error") else ""
            print(f"{n:<10} {STATE_RU.get(st.get('state'), st.get('state')):<16} {when:<17} "
                  f"{COMPONENTS[n]['title']}{extra}{err}")
        return 0
    if a.action == "audit":
        for rec in reversed(lc.audit_tail(a.limit)):
            print(_json.dumps(rec, ensure_ascii=False))
        return 0
    if not a.name:
        print("укажите компонент: " + ", ".join(ORDER), file=sys.stderr)
        return 2
    jm = JobManager()
    busy = _busy(jm)
    if busy:
        print(f"выполняется другая операция: {busy['title']} ({busy['id']})", file=sys.stderr)
        return 3
    user = _cli_user()
    if a.action == "check":
        from . import acceptance
        job_id = jm.start("acceptance", f"Проверка: {COMPONENTS.get(a.name, {}).get('title', a.name)} (CLI)",
                          acceptance.run, seed_path=a.seed, user=user, components=[a.name],
                          functional=a.functional, cycle=[])
        return _follow(jm, job_id)
    mode = "purge" if getattr(a, "purge", False) else "disable"
    params = None
    if getattr(a, "params", None):
        params = yaml.safe_load(Path(a.params).read_text("utf-8"))
    try:
        if mode == "purge" and a.confirm != a.name:
            print(f"полное удаление: добавьте --confirm {a.name}", file=sys.stderr)
            return 2
        p = lc.plan(a.name, a.action, params=params, mode=mode)
    except LifecycleError as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 2
    for w in p["warnings"]:
        print(f"внимание: {w}")
    if p["blockers"]:
        for b in p["blockers"]:
            print(f"нельзя: {b}", file=sys.stderr)
        return 3
    verb = {"enable": "Включение", "disable": "Полное удаление" if mode == "purge" else "Отключение",
            "reapply": "Повторное применение"}[a.action]
    job_id = jm.start("component", f"{verb}: {COMPONENTS[a.name]['title']} (CLI)", lc.run, a.name, a.action,
                      user=user, params=params, mode=mode)
    return _follow(jm, job_id)


def cmd_seed(a) -> int:
    """``tulpar seed migrate``: what a new release changes in the seed of a deployed site (postinst of the package)."""
    import json as _json

    from .lifecycle import Lifecycle, LifecycleError
    try:
        if a.action == "downgrade":
            if not a.to:
                print("укажите --to <выпуск>, на который откатывают (например 1.13.4)", file=sys.stderr)
                return 2
            lc = Lifecycle(a.seed)
            done = lc.downgrade_seed(a.to)
            provision = ext.module("tulpar.provision")
            servers = provision.downgrade(provision.Store(lc.state_dir / "provision"), a.to) if provision else []
            if servers:
                lc.audit("system", "provision.downgrade", "provision", result="ok", to=a.to, changed=servers)
            done += servers
        else:
            done = Lifecycle(a.seed).migrate_seed()
    except LifecycleError as exc:
        print(f"seed не обновлён: {exc}" + (f" ({'; '.join(exc.details)})" if exc.details else ""), file=sys.stderr)
        return 1
    if a.json:
        print(_json.dumps({"changed": done}, ensure_ascii=False))
    else:
        print("\n".join(done) if done else "seed не требует изменений")
    return 0


def cmd_net(a) -> int:
    """Network of this node with a dead man's switch (the console's «Сеть → Узлы»): status, apply with an armed
    rollback, confirm, rollback. JSON on stdout."""
    from . import netapply
    rc, doc = netapply.main(a.action, timeout=a.timeout, stamp=a.stamp, auto=a.auto)
    print(json.dumps(doc, ensure_ascii=False))
    return rc


def cmd_acceptance(a) -> int:
    import json as _json

    from . import acceptance
    from .jobs import JobManager
    if a.action == "list":
        for r in acceptance.list_reports():
            t = r.get("totals") or {}
            print(f"{r['id']}  {r.get('kind', ''):<10} {r.get('verdict_text', ''):<26} "
                  f"проверок {t.get('total', 0)}, не пройдено {t.get('failed', 0)}  {r.get('started', '')}")
        return 0
    if a.action == "show":
        try:
            path = acceptance.protocol_path(a.id or "", a.format)
        except KeyError:
            print("нет такого протокола", file=sys.stderr)
            return 1
        sys.stdout.write(path.read_text("utf-8"))
        return 0
    jm = JobManager()
    busy = _busy(jm)
    if busy:
        print(f"выполняется другая операция: {busy['title']} ({busy['id']})", file=sys.stderr)
        return 3
    cycle = [x for x in (a.cycle or "").split(",") if x]
    from .lifecycle import COMPONENTS
    wrong = [n for n in cycle if n not in COMPONENTS or COMPONENTS[n].get("core")]
    if wrong:      # checked before a job starts: a typo is an answer, not a failed job with a traceback in its log
        print(f"--cycle: {', '.join(wrong)} — нет такого компонента или он не отключается; можно: "
              f"{', '.join(n for n, m in COMPONENTS.items() if not m.get('core'))}", file=sys.stderr)
        return 2
    job_id = jm.start("acceptance", "ПСИ (CLI)", acceptance.run, seed_path=a.seed,
                      user=_cli_user(), components=None, functional=a.functional, cycle=cycle)
    rc = _follow(jm, job_id)
    st = jm.get(job_id) or {}
    res = st.get("result") or {}
    if res.get("report"):
        d = acceptance._dir() / res["report"]
        print(f"протокол: {d}/protocol.md, {d}/protocol.html")
        if a.json:
            print(_json.dumps(res, ensure_ascii=False))
        return 0 if res.get("verdict") == "accepted" else 4
    return rc or 1


def _count(v: str) -> int:
    """argparse type: a number of records — an integer above zero."""
    try:
        n = int(v)
    except ValueError:
        n = 0
    if n < 1:
        raise argparse.ArgumentTypeError(f"ожидается целое число больше 0, а не «{v}»")
    return n


# the commands of the controller: refused on a standby of the multi-controller (its settings may be stale, its state
# is the active's replica); the commands of a node (net, hw, san, tuning, metrics, backup, …) run anywhere
CONTROLLER_COMMANDS = ("deploy", "jobs", "secrets", "answer", "node-add", "finalize", "component", "seed",
                       "acceptance", "provision", "ipam", "migrate")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tulpar", description="Tulpar — автоматизация платформы EVI")
    p.add_argument("--version", action="version", version=f"tulpar {__version__}")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    def seed_arg(sp):
        sp.add_argument("--seed", default=DEFAULT_SEED, help=f"seed-файл (по умолчанию {DEFAULT_SEED})")

    sp = sub.add_parser("validate", help="проверить seed-файл")
    seed_arg(sp)
    sp.set_defaults(func=cmd_validate)
    sp = sub.add_parser("plan", help="показать план развёртывания")
    seed_arg(sp)
    sp.add_argument("--json", action="store_true", help="вывести полную модель (JSON)")
    sp.set_defaults(func=cmd_plan)
    sp = sub.add_parser("inventory", help="показать Ansible-инвентарь")
    seed_arg(sp)
    sp.set_defaults(func=cmd_inventory)
    sp = sub.add_parser("deploy", help="развернуть компоненты")
    seed_arg(sp)
    sp.add_argument("--only", help="только эти компоненты (через запятую): "
                    "cluster,ceph,sdn,powerdns,samba_ad,lb,pbs,devops")
    sp.add_argument("--skip", help="пропустить компоненты")
    sp.add_argument("--check", action="store_true", help="пробный запуск (ansible --check)")
    sp.set_defaults(func=cmd_deploy)
    sp = sub.add_parser("jobs", help="список заданий / следить за заданием")
    sp.add_argument("job", nargs="?")
    sp.add_argument("--limit", type=_count, default=20)
    sp.set_defaults(func=cmd_jobs)
    sp = sub.add_parser("secrets", help="показать пароли (root); --set — задать свой секрет (например CHAP)")
    sp.add_argument("key", nargs="?")
    sp.add_argument("--set", action="store_true",
                    help="задать значение секрета <key>: со стандартного ввода или с запросом без эха")
    sp.set_defaults(func=cmd_secrets)
    sp = sub.add_parser("answer", help="сгенерировать answer.toml для автоустановки EVI")
    seed_arg(sp)
    sp.add_argument("--root-password-hash", required=True)
    sp.add_argument("--ssh-key", action="append", default=[], help="файл открытого ключа (можно несколько)")
    sp.add_argument("--hostname")
    sp.add_argument("--ip")
    sp.set_defaults(func=cmd_answer)
    sp = sub.add_parser("firstboot", help="(systemd) этапы первой загрузки")
    sp.add_argument("phase", choices=["identity", "post", "autodeploy"])
    sp.set_defaults(func=cmd_firstboot)
    sp = sub.add_parser("web", help="запустить веб-консоль Ozek (совместимость; служба ozek)")
    sp.add_argument("--listen", default=os.environ.get("TULPAR_LISTEN", "0.0.0.0:8443"))  # noqa: S104  # nosec B104
    sp.set_defaults(func=cmd_web)
    sp = sub.add_parser("verify", help="проверить целостность установленных пакетов (0 — цел, 1 — нарушена, "
                                       "2 — перечня нет)")
    sp.add_argument("--json", action="store_true", help="вывести отчёт в JSON")
    sp.set_defaults(func=cmd_verify)
    sp = sub.add_parser("firmware", help="заставка прошивки ВМ: логотип Tulpar (brand), файлы платформы "
                                         "(unbrand), состояние (status; 1 — обновление ждёт логотипа)")
    sp.add_argument("action", choices=["brand", "unbrand", "status"])
    sp.add_argument("--json", action="store_true", help="состояние в JSON")
    sp.set_defaults(func=cmd_firmware)
    sp = sub.add_parser("node-add", help="подключить узел: установить ключ контроллера по паролю root")
    sp.add_argument("ip")
    sp.add_argument("--fingerprint", help="отпечаток ключа SSH узла (строка «SSH ED25519» на его экране); без него "
                                          "команда показывает отпечаток по сети и пароль не отправляет")
    sp.add_argument("--password-file")
    sp.set_defaults(func=cmd_node_add)
    sp = sub.add_parser("finalize", help="ужесточение после развёртывания (SSH, удаление ключа установки)")
    seed_arg(sp)
    sp.set_defaults(func=cmd_finalize)
    sp = sub.add_parser("component", help="компоненты: list | enable | disable | reapply | check | audit")
    seed_arg(sp)
    sp.add_argument("action", choices=["list", "enable", "disable", "reapply", "check", "audit"])
    sp.add_argument("name", nargs="?",
                    help="cluster, tuning, san, metrics, ceph, hoststore, sdn, powerdns, samba_ad, lb, pbs, "
                         "backup, devops, migrator, provision")
    sp.add_argument("--purge", action="store_true", help="disable: полностью удалить ВМ и данные")
    sp.add_argument("--confirm", help="disable --purge: повторите имя компонента")
    sp.add_argument("--params", help="enable/reapply: YAML-файл с параметрами компонента (секция seed)")
    sp.add_argument("--functional", action="store_true", help="check: функциональные тесты")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--limit", type=_count, default=50)
    sp.set_defaults(func=cmd_component)
    sp = sub.add_parser("seed", help="seed площадки: migrate — изменения, нужные новому выпуску; downgrade — перед "
                                      "откатом на прежний выпуск убрать разделы, которых он не знает")
    seed_arg(sp)
    sp.add_argument("action", choices=["migrate", "downgrade"])
    sp.add_argument("--to", help="downgrade: выпуск, на который откатывают (например 1.13.4)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_seed)
    sp = sub.add_parser("net", help="сеть узла: status | apply (с автоматическим откатом) | confirm | rollback")
    sp.add_argument("action", choices=["status", "apply", "confirm", "rollback", "recover"])
    sp.add_argument("--timeout", type=int, default=120, help="секунд на подтверждение после apply (30–1800)")
    sp.add_argument("--stamp", help="изменение (YYYYmmdd-HHMMSS) для confirm/rollback")
    sp.add_argument("--auto", action="store_true", help=argparse.SUPPRESS)
    sp.set_defaults(func=cmd_net)
    sp = sub.add_parser("acceptance", help="приёмо-сдаточные испытания (ПСИ): run | list | show")
    seed_arg(sp)
    sp.add_argument("action", choices=["run", "list", "show"])
    sp.add_argument("id", nargs="?", help="show: номер протокола")
    sp.add_argument("--format", choices=["md", "html", "json"], default="md")
    sp.add_argument("--functional", action="store_true", help="включить функциональные тесты")
    sp.add_argument("--cycle", help="компоненты для цикла отключения/включения (через запятую)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_acceptance)
    # 1.15.0 (docs/STAGE15.md §3, §4): the screen of the node on tty1; the check of a new node under load
    sp = sub.add_parser("dcui", help="экран узла (DCUI): tulpar dcui [--print] [--lang ru|en]", add_help=False)
    sp.add_argument("args", nargs=argparse.REMAINDER)
    sp.set_defaults(func=lambda a: __import__("tulpar.dcui", fromlist=["main"]).main(a.args))
    if ext.has("tulpar.burnin"):          # the autopilot's check of a new node: a closed module
        sp = sub.add_parser("burnin", help="проверка нового узла под нагрузкой: процессор, память, диски, сеть",
                            add_help=False)
        sp.add_argument("args", nargs=argparse.REMAINDER)
        sp.set_defaults(func=lambda a: __import__("tulpar.burnin", fromlist=["main"]).main(a.args))
    migrate_cli = ext.module("tulpar.migrate.cli")    # the migrator: a closed module (docs/STAGE17.md §4)
    if migrate_cli is not None:
        migrate_cli.register(sub)
    # stage 2/3/6 command groups live in their own modules (cli_san: san; cli_hw: hw, node-report; cli_tuning: tuning;
    # cli_fabric: fabric; cli_ipam: ipam; cli_metrics: metrics; cli_provision: provision; cli_hoststore: hoststore;
    # cli_backup: backup; cli_controller: controller, 1.20.0) — the closed ones are simply not there in the free
    # edition built from the published source
    import importlib
    for mod in ("cli_san", "cli_hw", "cli_tuning", "cli_fabric", "cli_ipam", "cli_metrics", "cli_provision",
                "cli_hoststore", "cli_backup", "cli_controller"):
        try:
            importlib.import_module(f".{mod}", __package__).register(sub)
        except ModuleNotFoundError as exc:
            if exc.name != f"{__package__}.{mod}":
                raise
    return p


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args and args[0] in ("dcui", "burnin"):     # 1.15.0: their own options (argparse's REMAINDER drops «--x»)
        import importlib
        return int(importlib.import_module(f".{args[0]}", __package__).main(args[1:]) or 0)
    parser = build_parser()
    a = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if a.cmd in CONTROLLER_COMMANDS:
        from . import controller_role
        if controller_role.standby():
            print(f"tulpar: этот узел — резервный контроллер: команды контроллера выполняются на активном "
                  f"({controller_role.active() or 'не выбран'}), здесь — только команды узла", file=sys.stderr)
            return 2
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
        print(f"tulpar: ошибка: {_explain(exc)}", file=sys.stderr)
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
    """The invocation in the security journal (ozek.security.process) when the console is installed here.
    Runs of systemd timers (node reports, the metrics tick) set TULPAR_CLI_AUDIT=0: they are not actions of a person
    and would flood the journal (a record every 30 s); so do the commands of services (``no_audit``: the replica of
    the controller, received every minute)."""
    if os.environ.get("TULPAR_CLI_AUDIT") == "0" or getattr(a, "no_audit", False):
        return None
    try:
        from ozek.security.process import cli_audit
    except ImportError:
        return None
    return cli_audit("tulpar", _command_name(a))


def _command_name(a) -> str:
    """Sub-command words only (never argument values: they may carry passwords)."""
    words = [v for k in ("cmd", "command", "sub", "subcmd", "action") if isinstance(v := getattr(a, k, None), str)]
    words += [v for k, v in sorted(vars(a).items()) if k.endswith("_cmd") and isinstance(v, str)]
    fn = getattr(getattr(a, "func", None), "__name__", "")
    return " ".join(words) or fn.removeprefix("cmd_").replace("_", "-")


if __name__ == "__main__":
    sys.exit(main())
