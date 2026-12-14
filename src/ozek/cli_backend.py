# SPDX-License-Identifier: BUSL-1.1
"""Backend subcommands of the ``ozek`` CLI: monitor, alerts, settings, the journal, licences — the open core's; the
commands of the closed modules (VDI, the AI, reports, HA, the links of Telegram) are ``ozek.cli_pro``'s.

``register(sub)`` adds them to the argparse sub-parsers of ``ozek.cli``; every handler takes the parsed
namespace and returns the exit code (0 — success, 1 — operation failed, 2 — invalid input).
"""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
import time
from typing import Any

import yaml

from tulpar import ext

from . import settings as settings_mod


def _count(v: str) -> int:
    """argparse type: a number of records — an integer above zero."""
    try:
        n = int(v)
    except ValueError:
        n = 0
    if n < 1:
        raise argparse.ArgumentTypeError(f"ожидается целое число больше 0, а не «{v}»")
    return n


def _iso_time(v: str) -> str:
    """argparse type: a date or a time in ISO (2026-11-01, 2026-11-01T10:00); the string itself is kept."""
    import datetime as dt
    try:
        dt.datetime.fromisoformat(v.strip())
    except ValueError:
        raise argparse.ArgumentTypeError(f"ожидается дата ISO (2026-11-01 или 2026-11-01T10:00), а не «{v}»") from None
    return v.strip()


SEV_RU = {"critical": "КРИТИЧНО", "warning": "предупр."}
STATE_RU = {"firing": "активно", "resolved": "снято"}


def _seed_path() -> str:
    return os.environ.get("TULPAR_SEED", "/etc/tulpar/site.yaml")


def _store():
    from .monitor.store import DEFAULT_DB, Store
    return Store(os.environ.get("OZEK_DB") or DEFAULT_DB)


def _user() -> str:
    try:
        return f"{getpass.getuser()}@cli"
    except Exception:  # noqa: BLE001
        return "root@cli"


def _ts(v: Any) -> str:
    return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(v)) if v else "—"


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _settings_or_exit() -> dict | None:
    try:
        return settings_mod.load()
    except ValueError as exc:
        _err(str(exc))
        return None


# --- monitor ------------------------------------------------------------------------------------------

def _monitor(**kw: Any):
    from .monitor.service import Monitor
    return Monitor(seed_path=_seed_path(), **kw)


def cmd_monitor_run(a) -> int:
    from tulpar import svcguard
    if svcguard.refused("ozek", "monitor run"):
        return 2
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    _monitor().run_forever()
    return 0


def cmd_monitor_tick(a) -> int:
    mon = _monitor()
    # the people on duty are paged by the service only: a call queued here would die with this process (the review
    # of 1.16.0, M3), and the service pages on its own cycle anyway
    mon.oncall_active = False
    res = mon.tick()
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1, default=str))
        return 0 if res.get("ok") else 1
    al = res.get("alerts") or {}
    print(f"Цикл мониторинга {_ts(res['ts'])}: данные собраны" if res.get("alerts") is not None
          else f"Цикл мониторинга {_ts(res['ts'])}")
    if res.get("alerts") is not None:
        print(f"  оповещения: новых {al.get('fired', 0)}, снято {al.get('resolved', 0)}, "
              f"активных {al.get('active', 0)}; отправлено уведомлений: {res.get('notified', 0)}")
    ch = res.get("checks")
    if ch:
        if ch.get("skipped"):
            print(f"  периодические проверки пропущены: {ch['skipped']}")
        else:
            for name, r in (ch.get("results") or {}).items():
                print(f"  проверки {name}: всего {r['total']}, не пройдено {r['failed']}")
    av = res.get("availability") or {}
    if av.get("skipped"):
        print(f"  группы доступности: согласование пропущено — {av['skipped']}")
    for name, c in (av.get("clusters") or {}).items():
        print(f"  группы доступности, кластер {name}: изменений {c['actions']}, применено {c['applied']}"
              + (f", конфликтов {c['conflicts']}" if c.get("conflicts") else ""))
    for r in res.get("reports") or []:
        print(f"  отчёт ({r['kind']}): {r.get('id') or 'не сформирован'}")
    if (res.get("oncall") or {}).get("skipped"):
        print(f"  дежурство: {res['oncall']['skipped']}")
    if res.get("pruned"):
        print(f"  очистка: {res['pruned']}")
    for e in res.get("errors") or []:
        print(f"  ошибка: {e}")
    return 0 if res.get("ok") else 1


def cmd_monitor_status(a) -> int:
    st = _store()
    snap = st.latest()
    from .monitor.service import STATE_PATH
    try:
        state = json.loads(open(os.environ.get("OZEK_STATE") or STATE_PATH, encoding="utf-8").read())
    except (OSError, json.JSONDecodeError):
        state = {}
    info = st.info()
    active = st.alerts_active()
    last = st.last_checks()
    if a.json:
        print(json.dumps({"snapshot": snap, "state": state, "db": info, "alerts_active": active,
                          "last_checks": {k: {x: v[x] for x in ("ts", "total", "passed", "failed", "skipped",
                                                                "failed_ids")} for k, v in last.items()}},
                         ensure_ascii=False, indent=1, default=str))
        return 0
    if snap is None:
        print("Данных мониторинга ещё нет (служба ozek-monitor не запускалась?).")
    else:
        cl = snap.get("cluster") or {}
        print(f"Последний снимок: {_ts(snap.get('ts'))} ({snap.get('age_s')} с назад)")
        from .monitor.collect import known

        q = {True: "есть", False: "НЕТ", None: "—"}[cl.get("quorate")]
        online = (f"{cl.get('nodes_online', 0)} из {cl.get('nodes_total', 0)}"
                  if known(snap, "nodes") and cl.get("nodes_total") else "нет данных")
        print(f"Кластер: {cl.get('name') or 'одиночный узел'}; кворум: {q}; узлов в сети {online}")
        src = snap.get("sources") or {}
        via = (src.get("via") or {}).get("resources")
        if via:                       # 1.13.3: through the API of EVI or through pvesh, and why
            late = (src.get("late") or {}).get("resources")
            print("Сбор: " + ("API EVI" if via == "api" else "pvesh" + (f" (API EVI: {src['api']})" if src.get("api")
                                                                         else ""))
                  + (f"; ответ пришёл после прошлого цикла, {late} с назад" if late else ""))
        for e in snap.get("errors") or []:
            print(f"  сбор данных: {e}")
        for n in snap.get("nodes") or []:
            print(f"  узел {n['name']}: {n['status']}, CPU {n['cpu_pct']:.0f}%, память {n['mem_pct']:.0f}%, "
                  f"корневой раздел {n['rootfs_pct']:.0f}%")
        for s in snap.get("storages") or []:
            print(f"  хранилище {s['id']} ({s['type']}): {s['status']}, заполнено {s['used_pct']:.1f}%")
        if snap.get("ceph"):
            c = snap["ceph"]
            print(f"  Ceph: {c['health']}, OSD up/in {c['osd_up']}/{c['osd_in']} из {c['osd_total']}, "
                  f"заполнено {c['used_pct']:.1f}%")
    print(f"Активных оповещений: {len(active)} (критичных: {sum(1 for x in active if x['severity'] == 'critical')})")
    for comp, r in sorted(last.items()):
        print(f"  проверки {comp} от {_ts(r['ts'])}: пройдено {r['passed']} из {r['total']}"
              + (f", не пройдены: {', '.join(r['failed_ids'])}" if r["failed"] else ""))
    if state:
        print(f"Служба: последний цикл {_ts(state.get('last_tick'))}, проверки {_ts(state.get('checks_ts'))}, "
              f"очистка {_ts(state.get('prune_ts'))}")
        for e in state.get("last_errors") or []:
            print(f"  ошибка: {e}")
    size = info.get("size_bytes")
    print(f"База: {info['path']} ({'—' if size is None else f'{size / 1048576:.1f} МБ'}), рядов метрик "
          f"{info['series']}, отсчётов {info['samples']}, почасовых {info['rollup']}")
    return 0


# --- alerts ----------------------------------------------------------------------------------------------

def cmd_alerts(a) -> int:
    if getattr(a, "alerts_cmd", None) == "ack":
        return cmd_alerts_ack(a)
    st = _store()
    items = st.alerts_history(0, None, limit=a.limit) if a.all else st.alerts_active()
    if a.json:
        print(json.dumps(items, ensure_ascii=False, indent=1))
        return 0
    if not items:
        print("Активных оповещений нет." if not a.all else "Оповещений нет.")
        return 0
    for x in items:
        ack = f" [подтвердил {x['acked_by']}]" if x.get("acked_by") else ""
        print(f"#{x['id']:<5} {SEV_RU.get(x['severity'], x['severity']):<9} {STATE_RU.get(x['state'], x['state']):<8} "
              f"{_ts(x['first_ts'])}  {x['title']} ({x['key']}){ack}")
        print(f"       {x['message']}")
    return 0


def cmd_alerts_ack(a) -> int:
    st = _store()
    al = st.alert(a.id)
    if al is None:
        _err(f"оповещение #{a.id} не найдено")
        return 2
    if al["state"] != "firing":
        _err(f"оповещение #{a.id} уже снято — подтверждать нечего")
        return 1
    if not st.alert_ack(a.id, _user(), a.comment or ""):
        _err(f"не удалось подтвердить оповещение #{a.id}")
        return 1
    print(f"оповещение #{a.id} подтверждено ({_user()}); напоминания отключены до ухудшения состояния")
    return 0


# --- reports ------------------------------------------------------------------------------------------------


# --- settings ----------------------------------------------------------------------------------------------

def cmd_settings_show(a) -> int:
    cfg = _settings_or_exit()
    if cfg is None:
        return 2
    if a.json:
        print(json.dumps(settings_mod.public(cfg), ensure_ascii=False, indent=1))
    else:
        print(yaml.safe_dump(settings_mod.public(cfg), sort_keys=False, allow_unicode=True), end="")
    return 0


def cmd_settings_validate(a) -> int:
    try:
        settings_mod.load()
        extra = settings_mod.unknown(settings_mod.read_file())
    except ValueError as exc:
        _err(str(exc))
        return 2
    p = settings_mod._path(None)
    print(f"настройки корректны ({p if p.exists() else 'файл отсутствует — используются значения по умолчанию'})")
    if extra:
        print(f"не используются — их не знает этот выпуск: {', '.join(extra)} (их записал более поздний выпуск "
              "до отката, или это опечатка)")
    return 0


def cmd_pools_status(a) -> int:
    """The resource pools as the inventory service of the console saw them last (docs/ru/POOLS.md)."""
    from .inventory import pools as P
    from .inventory.service import read_status
    st = read_status(_monitor().state_dir)
    if st is None:
        _err("служба учёта консоли ещё не публиковала состояние пулов (консоль запущена? раз в 5 минут)")
        return 2
    if a.json:
        print(json.dumps(st, ensure_ascii=False, indent=1))
        return 0
    print(f"состояние на {time.strftime('%d.%m.%Y %H:%M:%S', time.localtime(st.get('time') or 0))}")
    for cluster, c in sorted((st.get("clusters") or {}).items()):
        print(f"кластер {cluster}" + (f": ошибка — {c['error']}" if c.get("error") else "") +
              (" (у служебного токена нет Pool.Allocate: примените «Кластер EVI» повторно)"
               if c.get("can_allocate") is False else ""))
        for name, p in sorted((c.get("pools") or {}).items()):
            parts = []
            for k in P.KEYS:
                used = float((p.get("usage") or {}).get(k) or 0)
                q = (p.get("quota") or {}).get(k)
                parts.append(f"{P.TITLE[k]} {P.fmt(used, k)}" + (f"/{P.fmt(float(q), k)}" if q else ""))
            flag = "" if p.get("managed") else " [внешний]"
            print(f"  {name}{flag}: " + ", ".join(parts))
    return 0


def cmd_notify_status(a) -> int:
    """Channels, the retry queue, the last deliveries, the bot and the links (docs/STAGE13.md §2–3)."""
    from .channels import charts, deliver, notify_dir, read_json
    links_mod = ext.module("ozek.channels.links")     # the links of Telegram: a closed module
    cfg = _settings_or_exit()
    if cfg is None:
        return 2
    mon = _monitor()
    site = mon._site()
    n, t = cfg["notify"], cfg["telegram"]
    out = {"email": {"recipients": deliver.Channels.recipients(cfg, site),
                     "via": f"SMTP {n['smtp_host']}:{n['smtp_port']} ({n['smtp_security']})" if n["smtp_host"]
                     else "postfix узла"},
           "webhook": bool(n["webhook_url"]), "telegram": {"enabled": t["enabled"], "chats": len(t["chats"]),
                                                          "bot": t["bot"]},
           "charts": charts.available() or "ok", "outbox": len(deliver.outbox_rows(mon.state_dir)),
           "bot_status": read_json(notify_dir(mon.state_dir) / "bot.json") or {},
           "links": len(links_mod.Links(mon.state_dir).all()) if links_mod else 0,
           "journal": deliver.journal_rows(mon.state_dir, a.limit)}
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0
    e = out["email"]
    print(f"почта: {', '.join(e['recipients']) or 'адреса не заданы'} — {e['via']}")
    print(f"веб-хук: {'задан' if out['webhook'] else 'не задан'}")
    print(f"Telegram: {'включено' if t['enabled'] else 'выключено'}, чатов {len(t['chats'])}, бот "
          f"{'отвечает' if t['bot'] else 'выключен'}, привязок {out['links']}")
    bs = out["bot_status"]
    if bs:
        print(f"  бот @{bs.get('username') or '—'}: " + (f"ошибка: {bs['error']}" if bs.get("error") else
                                                         f"последний опрос {bs.get('ok_ts') or '—'}"))
    print(f"графики: {out['charts']}; очередь повтора: {out['outbox']}")
    for j in out["journal"]:
        print(f"  {time.strftime('%d.%m %H:%M', time.localtime(j['ts']))} {j['channel']:<8} {j['kind']:<7} "
              f"{j['result']:<8} {j['title']} — {j['detail']}")
    return 0


def _mail_only_unless_licensed(cfg: dict) -> dict:
    """The settings as the edition of the site lets the channels use them: the free edition — mail only (1.17.0
    review: the commands tested and sent Telegram and the webhook all the same)."""
    from tulpar.lifecycle import STATE_DIR

    from . import licensing
    from .monitor.service import Monitor
    ok, _why = licensing.commercial(STATE_DIR)
    return cfg if ok else Monitor._mail_only(cfg)


def cmd_notify_test(a) -> int:
    cfg = _settings_or_exit()
    if cfg is None:
        return 2
    cfg = _mail_only_unless_licensed(cfg)
    mon = _monitor()
    try:
        via = mon.channels().test(a.channel, cfg, mon._site(), f"{_whoami()} (командная строка)")
    except Exception as exc:  # noqa: BLE001 - the reason for the operator
        _err(f"{a.channel}: {exc}")
        return 1
    print(f"проверка отправлена: {a.channel} — {via}")
    return 0


def cmd_notify_digest(a) -> int:
    cfg = _settings_or_exit()
    if cfg is None:
        return 2
    cfg = _mail_only_unless_licensed(cfg)
    chans = [c for c, on in (("email", a.email), ("telegram", a.telegram and not cfg.get("mail_only"))) if on] or None
    res = _monitor().digest_now(cfg, channels=chans, user=f"{_whoami()} (командная строка)")
    if not res:
        _err("сводка никуда не отправлена: включите её (notify.digest_email, telegram.digest) или укажите "
             "--email/--telegram")
        return 1
    bad = 0
    for ch, r in res.items():
        print(f"{ch}: {r}")
        bad += not r.startswith("ok")
    return 1 if bad else 0


def _whoami() -> str:
    import getpass
    try:
        return f"{getpass.getuser()}@pam"
    except Exception:  # noqa: BLE001
        return "root@pam"


def _audit_cli(action: str, obj: str) -> None:
    try:
        from .security.service import SecurityService
        SecurityService().audit({"cat": "audit", "type": "change", "action": action, "user": _whoami(),
                                 "object": obj, "result": "ok", "details": {"via": "cli"}})
    except Exception as exc:  # noqa: BLE001 - the change is done; the journal reports its own failure
        _err(f"журнал безопасности: {exc}")


def cmd_settings_set(a) -> int:
    try:
        key, value = settings_mod.parse_assignment(a.assignment)
    except ValueError as exc:
        _err(str(exc))
        return 2
    p = settings_mod._path(None)
    try:
        current = settings_mod.read_file(p)
    except ValueError as exc:
        _err(str(exc))
        return 1
    data = settings_mod.set_value(current, key, value)
    try:
        settings_mod.save(data)
    except ValueError as exc:
        _err(str(exc))
        return 2
    shown = settings_mod.SECRET_MASK if key in settings_mod.secret_keys() and value else json.dumps(
        value, ensure_ascii=False)
    print(f"сохранено: {key} = {shown} ({p})")
    print("служба ozek-monitor применит изменения в следующем цикле")
    return 0


# --- availability groups ------------------------------------------------------------------------------------


# --- security journal (stage 5) ---------------------------------------------------------------------------------

def _security():
    from .security.service import SecurityService
    return SecurityService()


def cmd_audit_verify(a: argparse.Namespace) -> int:
    res = _security().audit_log().verify()
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    elif res["ok"]:
        print(f"Журнал не нарушен: {res['records']} записей, файлов {res.get('files', '?')}.")
    else:
        b = res["broken"]
        print(f"ЖУРНАЛ НАРУШЕН: {b['reason']} — файл {b['file']}, строка {b['line']}, запись {b.get('seq')}",
              file=sys.stderr)
    return 0 if res["ok"] else 1


def cmd_audit_export(a: argparse.Namespace) -> int:
    sec = _security()
    recs = sec.audit_log().query(since=a.since, until=a.until, user=a.user, action=a.action_part, result=a.result,
                                 cat=a.cat, text=a.text, limit=a.limit)
    recs.reverse()  # chronological
    from tulpar.outfile import OutputRefused, open_output
    try:
        out = open_output(a.out, force=a.force) if a.out else sys.stdout
    except OutputRefused as exc:
        print(f"выгрузка не записана: {exc}", file=sys.stderr)
        return 2
    try:
        if a.format == "csv":
            import csv
            w = csv.writer(out, delimiter=";")
            w.writerow(["ts", "seq", "cat", "type", "user", "provider", "ip", "action", "object", "result", "status"])
            from .security.audit import csv_cell
            for r in recs:
                w.writerow([csv_cell(r.get(k)) for k in ("ts", "seq", "cat", "type", "user", "provider", "ip", "action",
                                                         "object", "result", "status")])
        else:
            for r in recs:
                out.write(json.dumps(r, ensure_ascii=False) + "\n")
    finally:
        if a.out:
            out.close()
    sec.audit({"type": "security", "action": "audit-export", "user": None, "result": "ok", "via": "cli",
               "details": {"format": a.format, "records": len(recs)}})
    if a.out:
        print(f"{len(recs)} записей → {a.out}", file=sys.stderr)
    elif not recs:  # a mistyped filter answered with silence before
        used = [f"--{k} {v}" for k, v in (("user", a.user), ("action", a.action_part), ("result", a.result),
                                            ("text", a.text), ("cat", a.cat)) if v]
        print("записей не найдено" + (f" (фильтры: {', '.join(used)}; результаты в журнале: ok, failed, denied, "
                                      "refused, started)" if used else ""), file=sys.stderr)
    return 0


def cmd_audit_tail(a: argparse.Namespace) -> int:
    recs = _security().audit_log().query(limit=a.n, cat=a.cat)
    for r in reversed(recs):
        status = f" {r['status']}" if r.get("status") else ""
        print(f"{r.get('ts')} {r.get('cat')}/{r.get('type')} {r.get('user') or '-'} {r.get('ip') or ''} "
              f"{r.get('action')} {r.get('object') or ''} → {r.get('result')}{status}")
    return 0


def cmd_audit_repair_tail(a: argparse.Namespace) -> int:
    """More than MAX_TAIL bytes after the last newline of the journal: no record cuts them by itself, the console
    refuses changes until a person does it here (the review before pre-production, round 4)."""
    from tulpar import controller_role

    from .security.process import _login
    if controller_role.standby():
        print("Это резервный контроллер: его журнал — копия журнала активного. Выполните команду на активном "
              "контроллере.", file=sys.stderr)
        return 1
    log = _security().audit_log()
    torn = log.torn_tail()
    if torn is None:
        print("Конец журнала цел: отрезать нечего.")
        return 0
    if not a.yes:
        print(f"В конце {torn['file']} {torn['bytes']} байт — не целая запись. С --yes команда отрежет их, сохранит "
              "рядом с журналом (torn-<время>-<хеш>.bin) и запишет об этом в журнал от вашего имени.", file=sys.stderr)
        return 2
    done = log.repair_tail(_login())
    if done is None:
        print("Конец журнала оказался целой записью: строка завершена, ничего не отрезано.")
        return 0
    print(f"Отрезано {done['bytes']} байт в конце {done['file']}, они сохранены в {done['kept']} (sha256 "
          f"{done['sha256']}). Проверьте журнал: ozek audit verify")
    return 0


def cmd_forward_status(a: argparse.Namespace) -> int:
    from .security import forward as fwd
    sec = _security()
    sinks = sec.sinks()
    if not sinks:
        print("Пересылка журналов не настроена (Безопасность → Пересылка журналов).")
        return 0
    fw = fwd.Forwarder(sec.audit_log(), sec.audit_dir / ".forward-state", sinks)
    rows = []
    for s in sinks:
        pos = fw.position(s)
        rows.append({"sink": s.name, "type": s.cfg["type"], "sent": pos.get("sent", 0), "pending": fw.lag(s),
                     "errors": pos.get("errors", 0), "last_error": pos.get("last_error") if pos.get("fails") else None})
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
    else:
        for r in rows:
            print(f"{r['sink']} ({r['type']}): отправлено {r['sent']}, в очереди {r['pending']}"
                  + (f", ошибка: {r['last_error']}" if r["last_error"] else ""))
    return 1 if any(r["last_error"] for r in rows) else 0


def cmd_api_app(a: argparse.Namespace) -> int:
    """Applications of the integration API (docs/ru/API.md): add, rotate, disable, enable, remove, cert, list."""
    from .api import apps
    from .security.process import _login
    sec = _security()
    user, ip = _login(), (os.environ.get("SSH_CLIENT") or "").split(" ")[0] or None
    try:
        if a.app_cmd == "list":
            rows = apps.listed(sec)
            if not rows:
                print("Приложений нет.")
            for app, binds in rows:
                roles = ", ".join(f"{b.get('role')} {b.get('scope') or '/'}" for b in binds) or "ролей нет"
                state = "отключено" if app.disabled else "включено"
                term = app.expires.isoformat() if app.expires else "бессрочно"
                nets = ", ".join(app.allow) or "любые адреса"
                cert = "сертификат привязан" if app.cert_sha256 else "без сертификата"
                print(f"{app.name}\t{app.title}\t{state}\t{term}\t{nets}\t{cert}\t{roles}")
            return 0
        if a.app_cmd in ("add", "rotate"):
            if a.app_cmd == "add":
                secret = apps.create(sec, a.name, title=a.title, expires=a.expires, allow=a.allow, user=user,
                                     role=a.role, scope=a.scope, ip=ip, via="cli")
            else:
                secret = apps.rotate(sec, a.name, user=user, ip=ip, via="cli")
            print(f"Приложение {a.name}: секрет {secret}")
            print("сохраните секрет: он показан один раз")
            return 0
        if a.app_cmd in ("disable", "enable"):
            apps.set_disabled(sec, a.name, a.app_cmd == "disable", user=user, ip=ip, via="cli")
        elif a.app_cmd == "remove":
            apps.remove(sec, a.name, user=user, ip=ip, via="cli")
        elif a.app_cmd == "cert":
            from pathlib import Path
            if not a.remove and not a.file:
                raise ValueError("укажите файл сертификата PEM или --remove")
            pem = None if a.remove else Path(a.file).read_text("utf-8")
            apps.bind_cert(sec, a.name, pem, user=user, ip=ip, via="cli")
    except (ValueError, OSError) as exc:
        print(f"ozek: {exc}", file=sys.stderr)
        return 1
    print("Готово.")
    return 0


def cmd_security_check(a: argparse.Namespace) -> int:
    """Validate security.yaml (as the console does before saving)."""
    from .security import config as cfgmod
    sec = _security()
    errs = cfgmod.problems(sec.config())
    for e in errs:
        print(f"ошибка: {e}", file=sys.stderr)
    if not errs:
        cfg = sec.config()
        print(f"security.yaml в порядке: каталогов {len(cfg.get('providers') or [])}, своих ролей "
              f"{len(cfg.get('roles') or {})}, назначений {len(cfg.get('bindings') or [])}, приёмников "
              f"{len(cfg.get('forward') or [])}.")
    return 1 if errs else 0


def cmd_security_whois(a: argparse.Namespace) -> int:
    """Roles of a user (and of their directory groups) — what the console would give at login."""
    from .security.service import Identity
    sec = _security()
    from tulpar import realms
    suffix = a.user.rpartition("@")[2] if "@" in a.user else ""
    if suffix and realms.realm_canonical(suffix) not in realms.LOCAL:   # a directory: name@directory as typed
        user, provider = a.user, suffix
    else:
        provider, user = realms.resolve(a.user, "local")
    groups = [realms.canonical(g) if "@" in g else f"{g}@{provider}" for g in a.group]
    if a.lookup and provider not in realms.LOCAL:
        d = sec.ldap(provider)
        if d is None:
            print(f"нет каталога {provider}", file=sys.stderr)
            return 2
        groups += [f"{g}@{provider}" for g in d.groups_of(user.rsplit("@", 1)[0])]
    g = sec.grants(Identity(user=user, provider=provider, groups=groups))
    print(f"{realms.public(user)}: роли {', '.join(g.roles) or 'нет (вход запрещён)'}")
    for scope, privs in sorted(g.by_scope.items()):
        print(f"  {scope}: {', '.join(sorted(privs))}")
    return 0 if not g.empty else 1


# --- registration --------------------------------------------------------------------------------------------


def cmd_diag(a) -> int:
    """``ozek diag``: what is wrong on the site now and what to do (docs/STAGE10.md §5) — from the monitor's
    snapshot, the active alerts and the last checks; no language model involved. Exit status 2 — critical
    findings, 1 — warnings, 0 — all is well."""
    from . import diagnostics
    from . import settings as settings_mod
    st = _store()
    try:
        snap, alerts, checks = st.latest(), st.alerts_active(), st.last_checks()
    except Exception as exc:  # noqa: BLE001 - no database yet: the report says so
        snap, alerts, checks = None, [], {}
        print(f"база мониторинга недоступна: {exc}", file=sys.stderr)
    try:
        th = (settings_mod.load() or {}).get("thresholds") or {}
    except Exception:  # noqa: BLE001 - defaults are fine for a report
        th = {}
    rep = diagnostics.report(snap, alerts, checks, thresholds=th)
    if a.json:
        print(json.dumps(rep, ensure_ascii=False, indent=1))
    else:
        print(diagnostics.text(rep))
    return {"crit": 2, "warn": 1}.get(rep["status"], 0)


# -- the licence (1.17.0, docs/STAGE17.md §3) -------------------------------------------------------------------------

def _licensing():
    from tulpar.lifecycle import STATE_DIR

    from .licensing import Licensing
    return Licensing(STATE_DIR)


MODE_WORDS = {"trial": "пробный период", "licensed": "лицензия действует", "over": "сокетов больше, чем по лицензиям",
              "grace": "льготный срок", "free": "бесплатная редакция", "readonly": "только чтение"}


# every invocation of the command line is journaled by ozek.cli (security.process.cli_audit)
def cmd_licence_status(a) -> int:
    from .licensing import MARKS, TYPE_TEXT
    from .revocations import REASONS
    st = _licensing().status()
    d = st.as_dict()
    if a.json:
        print(json.dumps(d, ensure_ascii=False, indent=1, default=str))
        return 0
    print(f"Площадка: {st.site}")
    print(f"Режим: {MODE_WORDS.get(st.mode, st.mode)}" + (f" — {st.reason}" if st.reason else ""))
    if st.ends:
        print(f"До: {st.ends:%d.%m.%Y} (осталось {st.days_left} дн.)")
    if st.mark:
        print(f"Пометка: {MARKS[st.mark]} — консоль и протоколы помечены")
    print(f"Сокетов установлено: {st.sockets_used}, по лицензиям: {st.sockets_licensed}")
    for x in st.licences:
        kind = "" if x.get("type", "production") == "production" else f", {TYPE_TEXT[x['type']]}"
        gone = f", отзыв с {x['revoked']}: {REASONS.get(x['revoked_reason'], x['revoked_reason'])}" \
            if x.get("revoked") else ""
        print(f"  {x['id']}: {x['customer']}, {x['sockets']} сок.{kind}, {x['not_before']} — {x['not_after']} "
              f"({x['state']}{gone})")
    for r in st.refused:
        print(f"  не принят: {r['reason']}")
    if st.revocations:
        print(f"Список отзыва № {st.revocations['number']} от {st.revocations['issued']}: отозвано лицензий — "
              f"{st.revocations['count']}")
    if st.revocations_error:
        print(f"Список отзыва: {st.revocations_error}")
    if st.clock_back:
        print("Часы контроллера отстают от времени, которое консоль уже видела: проверьте NTP.")
    if st.clock_ahead:
        print(f"Часы контроллера впереди времени лицензирования на {st.clock_ahead} дн. и не синхронизированы: "
              "настройте NTP; если часы верны — «ozek licence clock-reset».")
    return 0


def cmd_licence_add(a) -> int:
    from .licensing import MAX_TEXT, LicenceError
    try:
        with open(a.file, encoding="utf-8") as fh:
            text = fh.read(MAX_TEXT + 1)
    except OSError as exc:
        print(f"не удалось прочитать {a.file}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    try:
        lic = _licensing().add(text, by="cli")
    except LicenceError as exc:
        print(f"ключ не принят: {exc}", file=sys.stderr)
        return 1
    print(f"Ключ {lic.id} принят: {lic.sockets} сокет(ов), {lic.not_before:%d.%m.%Y} — {lic.not_after:%d.%m.%Y}")
    return 0


def cmd_licence_revocations(a) -> int:
    """The vendor's list of revoked licences from a file (a site without the update server, 1.19.0)."""
    from .revocations import MAX_TEXT, RevocationError
    try:
        with open(a.file, encoding="utf-8", errors="replace") as fh:
            text = fh.read(MAX_TEXT + 1)
    except OSError as exc:
        print(f"не удалось прочитать {a.file}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    try:
        got, new = _licensing().add_revocations(text, by="cli")
    except RevocationError as exc:
        print(f"список отзыва не принят: {exc}", file=sys.stderr)
        return 1
    print(f"Принят список отзыва № {got.number}: отозвано лицензий — {len(got.entries)}" if new
          else f"Список отзыва № {got.number} уже принят")
    return 0


def cmd_licence_remove(a) -> int:
    from .licensing import ID_RE
    if not ID_RE.fullmatch(a.id):
        print("неверный номер ключа", file=sys.stderr)
        return 2
    ok = _licensing().remove(a.id)
    print(f"Ключ {a.id} удалён" if ok else f"Ключа {a.id} нет")
    return 0 if ok else 1


def cmd_licence_clock_reset(a) -> int:
    from .licensing import LicenceError
    try:
        _licensing().clock_reset()
    except LicenceError as exc:
        print(f"не сделано: {exc}", file=sys.stderr)
        return 1
    print("Время лицензирования теперь — текущее время контроллера; дни, уже прошедшие в пробном периоде, сохранены.")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    sp = sub.add_parser("diag", help="диагностика площадки: что не так сейчас и что сделать (без ИИ)")
    sp.add_argument("--json", action="store_true", help="отчёт в JSON")
    sp.set_defaults(func=cmd_diag)

    mon = sub.add_parser("monitor", help="служба мониторинга: запуск, один цикл, состояние")
    msub = mon.add_subparsers(dest="monitor_cmd", required=True)
    sp = msub.add_parser("run", help="запустить службу (systemd: ozek-monitor.service)")
    sp.set_defaults(func=cmd_monitor_run)
    sp = msub.add_parser("tick", help="выполнить один цикл сбора и оценки")
    sp.add_argument("--json", action="store_true", help="результат в JSON")
    sp.set_defaults(func=cmd_monitor_tick)
    sp = msub.add_parser("status", help="последний снимок, оповещения, проверки, база")
    sp.add_argument("--json", action="store_true", help="результат в JSON")
    sp.set_defaults(func=cmd_monitor_status)

    lp = sub.add_parser("licence", help="лицензия площадки: состояние, ключи (docs/STAGE17.md §3)")
    lsub = lp.add_subparsers(dest="licence_cmd", required=True)
    sp = lsub.add_parser("status", help="режим, сроки, сокеты узлов и ключи")
    sp.add_argument("--json", action="store_true", help="вывод в JSON")
    sp.set_defaults(func=cmd_licence_status)
    sp = lsub.add_parser("add", help="загрузить ключ лицензии из файла")
    sp.add_argument("file", help="файл ключа (BEGIN TULPAR LICENSE …)")
    sp.set_defaults(func=cmd_licence_add)
    sp = lsub.add_parser("revocations", help="загрузить список отзыва поставщика из файла (BEGIN TULPAR REVOCATIONS …)")
    sp.add_argument("file", help="файл списка отзыва")
    sp.set_defaults(func=cmd_licence_revocations)
    sp = lsub.add_parser("remove", help="удалить ключ по номеру")
    sp.add_argument("id", help="номер ключа")
    sp.set_defaults(func=cmd_licence_remove)
    sp = lsub.add_parser("clock-reset", help="часы контроллера были неверны и исправлены: считать временем "
                                             "лицензирования текущее (дни пробного периода сохраняются)")
    sp.set_defaults(func=cmd_licence_clock_reset)

    al = sub.add_parser("alerts", help="оповещения: список и подтверждение")
    al.add_argument("--all", action="store_true", help="вся история, а не только активные")
    al.add_argument("--json", action="store_true", help="вывод в JSON")
    al.add_argument("--limit", type=_count, default=200, help="не более N записей истории (по умолчанию 200)")
    al.set_defaults(func=cmd_alerts, alerts_cmd=None)
    asub = al.add_subparsers(dest="alerts_cmd")
    sp = asub.add_parser("ack", help="подтвердить оповещение (отключает напоминания)")
    sp.add_argument("id", type=int, help="номер оповещения")
    sp.add_argument("--comment", default="", help="комментарий")
    sp.set_defaults(func=cmd_alerts_ack)

    au = sub.add_parser("audit", help="журнал безопасности: проверка целостности, выгрузка, пересылка")
    ausub = au.add_subparsers(dest="audit_cmd", required=True)
    sp = ausub.add_parser("verify", help="проверить цепочку HMAC (удаление, вставка, правка записей)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_audit_verify)
    sp = ausub.add_parser("export", help="выгрузить записи (JSON lines или CSV)")
    from .security.audit import CATEGORIES
    for opt, text in (("--since", "с (ISO: 2026-11-01 или 2026-11-01T10:00)"), ("--until", "по (ISO)")):
        sp.add_argument(opt, type=_iso_time, help=text)
    for opt, text in (("--user", "пользователь"), ("--action", "действие (подстрока)"),
                      ("--result", "ok|failed|denied"), ("--text", "подстрока в записи"), ("--out", "файл")):
        # not «action»: that attribute is a word of the command journaled for every call (cli._command_name)
        sp.add_argument(opt, help=text, **({"dest": "action_part"} if opt == "--action" else {}))
    sp.add_argument("--cat", choices=CATEGORIES, help="категория записей")
    sp.add_argument("--force", action="store_true", help="перезаписать существующий файл --out")
    sp.add_argument("--format", choices=["json", "csv"], default="json")
    sp.add_argument("--limit", type=_count, default=1_000_000)
    sp.set_defaults(func=cmd_audit_export)
    sp = ausub.add_parser("tail", help="последние записи")
    sp.add_argument("-n", type=_count, default=50)
    sp.add_argument("--cat", choices=CATEGORIES, help="категория записей")
    sp.set_defaults(func=cmd_audit_tail)
    sp = ausub.add_parser("repair-tail", help="отрезать конец файла журнала, который не запись (больше 1 МиБ)")
    sp.add_argument("--yes", action="store_true", help="отрезать (без него — только показать)")
    sp.set_defaults(func=cmd_audit_repair_tail)
    sp = ausub.add_parser("forward-status", help="состояние пересылки во внешние системы")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_forward_status)

    se = sub.add_parser("security", help="RBAC и каталоги: проверка security.yaml, роли пользователя")
    sesub = se.add_subparsers(dest="security_cmd", required=True)
    sp = sesub.add_parser("check", help="проверить /etc/tulpar/security.yaml")
    sp.set_defaults(func=cmd_security_check)
    sp = sesub.add_parser("whois", help="роли и права пользователя")
    sp.add_argument("user", help="имя или имя@каталог (ivanov@corp, admin@evi, root@pam; без каталога: root — "
                                 "системная учётная запись, остальные — EVI)")
    sp.add_argument("--group", action="append", default=[], help="группа пользователя (можно несколько)")
    sp.add_argument("--lookup", action="store_true", help="узнать группы в каталоге (служебной учётной записью)")
    sp.set_defaults(func=cmd_security_whois)

    from .cli import cmd_api
    api = sub.add_parser("api", help="интеграционный API: без команды — служба ozek-api (порт api.port модели, 8444); "
                                     "app — приложения (docs/ru/API.md)")
    api.add_argument("--listen", default=os.environ.get("OZEK_API_LISTEN"),
                     help="адрес:порт службы (по умолчанию — 0.0.0.0 и порт из модели)")
    api.set_defaults(func=cmd_api)
    apisub = api.add_subparsers(dest="api_cmd")
    ap = apisub.add_parser("app", help="приложения API: добавить, сменить секрет, отключить, удалить, сертификат")
    appsub = ap.add_subparsers(dest="app_cmd", required=True)
    sp = appsub.add_parser("add", help="добавить приложение (секрет показывается один раз)")
    sp.add_argument("name", help="имя: строчные латинские буквы, цифры и «-», от 2 до 32 символов")
    sp.add_argument("--title", required=True, help="название для людей")
    sp.add_argument("--expires", help="последний день работы, ГГГГ-ММ-ДД (без него — бессрочно)")
    sp.add_argument("--allow", action="append", default=[], help="адрес или сеть, откуда можно (можно несколько)")
    sp.add_argument("--role", help="роль приложения (например, CmdbReader или MetricsReader)")
    sp.add_argument("--scope", default="/", help="область роли (по умолчанию «/»)")
    for name, text in (("rotate", "сменить секрет (прежний перестаёт работать сразу)"), ("disable", "отключить"),
                       ("enable", "включить"), ("remove", "удалить приложение и его назначения")):
        sp = appsub.add_parser(name, help=text)
        sp.add_argument("name")
    sp = appsub.add_parser("cert", help="привязать сертификат клиента от CA площадки (или снять: --remove)")
    sp.add_argument("name")
    sp.add_argument("file", nargs="?", help="файл сертификата PEM")
    sp.add_argument("--remove", action="store_true")
    appsub.add_parser("list", help="приложения, их роли, сроки и адреса (без секретов)")
    ap.set_defaults(func=cmd_api_app)

    pl = sub.add_parser("pools", help="пулы ресурсов: квоты и использование (по данным службы учёта консоли)")
    psub = pl.add_subparsers(dest="pools_cmd", required=True)
    sp = psub.add_parser("status", help="пулы всех кластеров: использование и квоты")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_pools_status)

    nt = sub.add_parser("notify", help="уведомления: каналы, проверка, сводка, привязки Telegram")
    nsub = nt.add_subparsers(dest="notify_cmd", required=True)
    sp = nsub.add_parser("status", help="каналы, очередь повтора, последние отправки, бот")
    sp.add_argument("--limit", type=_count, default=20, help="сколько последних отправок показать")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_notify_status)
    sp = nsub.add_parser("test", help="отправить проверочное сообщение в канал")
    sp.add_argument("channel", choices=["email", "webhook", "telegram"])
    sp.set_defaults(func=cmd_notify_test)
    sp = nsub.add_parser("digest", help="отправить сводку состояния сейчас")
    sp.add_argument("--email", action="store_true", help="на почту")
    sp.add_argument("--telegram", action="store_true", help="в Telegram")
    sp.set_defaults(func=cmd_notify_digest)
    st = sub.add_parser("settings", help="настройки консоли (/etc/tulpar/ozek.yaml)")
    ssub = st.add_subparsers(dest="settings_cmd", required=True)
    sp = ssub.add_parser("show", help="показать действующие настройки (секреты скрыты)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_settings_show)
    sp = ssub.add_parser("validate", help="проверить файл настроек")
    sp.set_defaults(func=cmd_settings_validate)
    sp = ssub.add_parser("set", help="изменить параметр: раздел.параметр=значение")
    sp.add_argument("assignment", metavar="КЛЮЧ=ЗНАЧЕНИЕ", help="например thresholds.storage_warn_pct=75")
    sp.set_defaults(func=cmd_settings_set)
    # 1.56.0: the power-off and the start of a whole cluster
    from . import cli_power
    cli_power.register(sub)
    # the commands of the closed modules (VDI, the AI, reports, HA, the links of Telegram): docs/STAGE17.md §4
    closed = ext.module("ozek.cli_pro")
    if closed is not None:
        closed.register(sub, notify=nsub)
