# SPDX-License-Identifier: BUSL-1.1
"""ПСИ (приёмо-сдаточные испытания, acceptance testing) and health checks.

* checks   — read-only check playbooks (``ansible/playbooks/check/*.yml``) for every enabled
             component; tasks named ``CHECK <ID> | <title>`` are collected by the
             ``tulpar_checks`` callback;
* functional — optional self-tests that create and delete temporary objects
             (an RBD image, a DNS record, an LDAP bind, …) — ``tulpar_check_functional=true``;
* cycle    — optional enable/disable cycle for the listed components: disable (data kept) →
             verify the disabled state → enable → full checks again.

The result is a protocol (JSON + Markdown + HTML) in ``<state>/acceptance/<id>/``.
"""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import re
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__, runner
from .config import resolve
from .lifecycle import COMPONENTS, ORDER, Lifecycle, LifecycleError

STATE_DIR = Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))
REPORT_DIR = Path(os.environ.get("TULPAR_ACCEPTANCE_DIR", str(STATE_DIR / "acceptance")))
REPORT_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
PREFIX = {"cluster": "CLU", "tuning": "TUN", "san": "SAN", "ceph": "CEPH", "sdn": "SDN", "powerdns": "PDNS",
          "samba_ad": "SAD", "lb": "LB", "pbs": "PBS", "devops": "K8S", "migrator": "MIG", "hoststore": "HSTR",
          "backup": "BKP"}
STATUS_RU = {"passed": "пройдена", "failed": "НЕ ПРОЙДЕНА", "skipped": "не применима"}
CHECK_ENV = {"ANSIBLE_CALLBACKS_ENABLED": "tulpar_checks"}


def _now() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _aggregate(raw: list[dict]) -> list[dict]:
    """Group per-host results by check ID (failed if any host failed)."""
    by: dict[str, dict] = {}
    for r in raw:
        c = by.setdefault(r["id"], {"id": r["id"], "title": r.get("title", ""), "hosts": []})
        c["hosts"].append({"host": r.get("host") or "—", "status": r.get("status", "failed"),
                           "evidence": str(r.get("evidence") or "")[:600]})
    out = []
    for c in by.values():
        st = {h["status"] for h in c["hosts"]}
        c["status"] = "failed" if "failed" in st else ("passed" if "passed" in st else "skipped")
        out.append(c)
    return out


def _synthetic(cid: str, title: str, status: str, evidence: str) -> dict:
    return {"id": cid, "title": title, "status": status,
            "hosts": [{"host": "—", "status": status, "evidence": evidence[:600]}]}


def run_checks(ctx, files: dict, name: str, *, functional: bool = False,
               run_pb: Callable[..., tuple[int, dict]] | None = None, playbook: str | None = None,
               extra: list[str] | None = None, tag: str | None = None) -> dict:
    """Run the check playbook of a component — and its more checks (``more_checks``: playbooks of closed modules,
    each run where it is installed, docs/STAGE17.md §4); returns {"rc", "checks": [aggregated]}."""
    out = _run_one(ctx, files, name, functional=functional, run_pb=run_pb, playbook=playbook, extra=extra, tag=tag)
    if playbook is None:
        for i, more in enumerate(COMPONENTS[name].get("more_checks") or (), 1):
            if not (runner.ansible_dir() / "playbooks" / more).exists():
                continue
            r = _run_one(ctx, files, name, functional=functional, run_pb=run_pb, playbook=more, extra=extra,
                         tag=f"{tag or name}-{i}")
            out["checks"] += r["checks"]
            if r["rc"] not in (0, None) and out["rc"] in (0, None):
                out["rc"] = r["rc"]
    return out


def _run_one(ctx, files: dict, name: str, *, functional: bool, run_pb: Callable[..., tuple[int, dict]] | None,
             playbook: str | None, extra: list[str] | None, tag: str | None) -> dict:
    run_pb = run_pb or runner.run_playbook
    pb = playbook or COMPONENTS[name]["check"]
    prefix = PREFIX.get(name, name.upper())
    if not (runner.ansible_dir() / "playbooks" / pb).exists():
        return {"rc": None, "checks": [_synthetic(f"{prefix}-00", "Сценарий проверки", "failed",
                                                  f"сценарий {pb} отсутствует в поставке")]}
    res = Path(files["inventory"]).parent / f"checks-{tag or name}.jsonl"
    res.unlink(missing_ok=True)
    args = ["-e", f"tulpar_check_functional={'true' if functional else 'false'}"] + (extra or [])
    env = dict(CHECK_ENV, TULPAR_CHECK_RESULTS=str(res))
    rc, recap = run_pb(ctx, files, pb, extra_args=args, env_extra=env)
    raw: list[dict] = []
    if res.exists():
        for line in res.read_text("utf-8").splitlines():
            try:
                raw.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    checks = _aggregate(raw)
    bad = {h: r for h, r in (recap or {}).items() if r.get("unreachable") or r.get("failed")}
    if rc != 0 or bad:
        detail = "; ".join(f"{h}: unreachable={r.get('unreachable', 0)} failed={r.get('failed', 0)}"
                           for h, r in bad.items()) or f"ansible-playbook завершился с кодом {rc}"
        checks.append(_synthetic(f"{prefix}-RUN", "Сценарий проверки выполнен без сбоев", "failed", detail))
    elif not checks:
        checks.append(_synthetic(f"{prefix}-00", "Сценарий проверки", "failed", "сценарий не вернул ни одной проверки"))
    return {"rc": rc, "checks": checks}


def _totals(items: list[dict]) -> dict:
    t = {"total": 0, "passed": 0, "failed": 0, "skipped": 0}
    for c in items:
        t["total"] += 1
        t[c["status"]] = t.get(c["status"], 0) + 1
    return t


def run(ctx, *, seed_path: str | os.PathLike = "/etc/tulpar/site.yaml", user: str | None = None,
        components: list[str] | None = None, functional: bool = False, cycle: list[str] | None = None,
        secrets: dict | None = None, playbook_runner: Callable[..., tuple[int, dict]] | None = None,
        lifecycle: Lifecycle | None = None, report_dir: str | os.PathLike | None = None,
        licence: dict | None = None) -> dict:
    """Job body: run checks (and optional cycles) and write the protocol. Returns the report. ``licence``: the mark of
    a demo or a test licence ({"mark", "text", "ids"}; read from the site's licensing when not given, 1.19.0)."""
    lc = lifecycle or Lifecycle(seed_path)
    for n in list(components or []) + list(cycle or []):
        if n not in COMPONENTS:
            raise LifecycleError(f"неизвестный компонент: {n}", code="unknown")
    for n in cycle or []:
        if COMPONENTS[n].get("core"):
            raise LifecycleError(f"«{COMPONENTS[n]['title']}» не участвует в цикле включения/отключения",
                                 code="invalid")
    seed = lc._seed()
    cfg = resolve(seed).config
    run_pb = playbook_runner or runner.run_playbook
    from .lifecycle import _site_secrets
    sec = secrets if secrets is not None else _site_secrets(cfg)
    states = lc.states()
    targets = [n for n in ORDER if components is None or n in components]
    kind = "acceptance" if components is None else "check"
    rep: dict[str, Any] = {
        "id": ctx.id, "kind": kind, "started": _now(), "finished": None, "user": user or "system",
        "version": __version__,
        "site": {"name": cfg["site"]["name"], "domain": cfg["site"]["domain"]},
        "nodes": [{"name": n["name"], "ip": n["ip"]} for n in cfg["nodes"]],
        "options": {"components": components, "functional": bool(functional), "cycle": list(cycle or [])},
        "components": [], "cycle": [],
    }
    mark = licence if licence is not None else licence_mark()
    if mark:
        rep["licence"] = mark
    total_steps = len(targets) + 4 * len(cycle or [])
    step = 0
    with tempfile.TemporaryDirectory(prefix="tulpar-acc-") as td:
        files = runner.write_workdir(cfg, sec, Path(td), local_controller=True)
        (Path(td) / "tmp").mkdir(exist_ok=True)
        try:
            for name in targets:
                meta = COMPONENTS[name]
                st = states[name]["state"]
                entry: dict[str, Any] = {"name": name, "title": meta["title"], "state": st, "checks": []}
                if name == "cluster":
                    entry["state"] = "enabled" if cfg["components"]["cluster"]["enabled"] else "single-node"
                elif st != "enabled":
                    entry["note"] = "компонент не включён — проверки не выполнялись"
                    rep["components"].append(entry)
                    step += 1
                    continue
                ctx.check_cancel()
                ctx.progress(100.0 * step / max(1, total_steps), phase=f"Проверки: {meta['title']}")
                ctx.log(f"===== Проверки: {meta['title']} =====")
                entry.update(run_checks(ctx, files, name, functional=functional, run_pb=run_pb))
                entry["totals"] = _totals(entry["checks"])
                rep["components"].append(entry)
                step += 1
            for name in cycle or []:
                ctx.check_cancel()
                ctx.progress(100.0 * step / max(1, total_steps), phase=f"Цикл: {COMPONENTS[name]['title']}")
                rep["cycle"].append(_cycle(ctx, lc, name, seed=seed, secrets=sec, run_pb=run_pb,
                                           user=user, functional=functional, td=Path(td)))
                step += 4
        finally:
            rep["finished"] = _now()
            _summarize(rep)
            save(rep, report_dir)
    ctx.progress(100, phase="Готово")
    ctx.log(f"Итог: {rep['verdict_text']} — проверок {rep['totals']['total']}, "
            f"пройдено {rep['totals']['passed']}, не пройдено {rep['totals']['failed']}")
    return {"report": rep["id"], "verdict": rep["verdict"], "totals": rep["totals"]}


def _cycle(ctx, lc: Lifecycle, name: str, *, seed: dict, secrets: dict, run_pb, user, functional: bool,
           td: Path) -> dict:
    """disable (keep data) → verify disabled → enable → full checks."""
    meta = COMPONENTS[name]
    p = f"CYC-{PREFIX[name]}"
    out: dict[str, Any] = {"name": name, "title": meta["title"], "steps": []}
    steps = out["steps"]
    if not lc.is_enabled(name):
        steps.append(_synthetic(f"{p}-0", "Компонент включён перед началом цикла", "failed",
                                f"состояние: {lc.state(name).get('state')}"))
        return out
    ctx.log(f"===== Цикл {meta['title']}: отключение =====")
    try:
        lc.run(ctx, name, "disable", user=user, mode="disable", secrets=secrets, playbook_runner=run_pb)
        steps.append(_synthetic(f"{p}-1", "Отключение компонента (данные сохраняются)", "passed",
                                f"состояние: {lc.state(name).get('state')}"))
    except Exception as exc:  # noqa: BLE001 — recorded in the protocol
        steps.append(_synthetic(f"{p}-1", "Отключение компонента (данные сохраняются)", "failed", str(exc)))
        return out
    # the disabled-state check needs the component description (forced enabled)
    full = resolve(Lifecycle._with(lc._seed(), name, True)).config
    files = runner.write_workdir(full, secrets, td / f"cyc-{name}", local_controller=True)
    (td / f"cyc-{name}" / "tmp").mkdir(exist_ok=True)
    res = run_checks(ctx, files, name, run_pb=run_pb, playbook="check/disabled.yml",
                     extra=["-e", f"tulpar_check_component={name}"], tag=f"disabled-{name}")
    ok = all(c["status"] != "failed" for c in res["checks"])
    steps.append({"id": f"{p}-2", "title": "Компонент действительно отключён", "status": "passed" if ok else "failed",
                  "hosts": [h | {"evidence": f"{c['id']} {c['title']}: {h['evidence']}"}
                            for c in res["checks"] for h in c["hosts"]]})
    ctx.log(f"===== Цикл {meta['title']}: включение =====")
    try:
        lc.run(ctx, name, "enable", user=user, secrets=secrets, playbook_runner=run_pb)
        steps.append(_synthetic(f"{p}-3", "Повторное включение компонента", "passed",
                                f"состояние: {lc.state(name).get('state')}"))
    except Exception as exc:  # noqa: BLE001
        steps.append(_synthetic(f"{p}-3", "Повторное включение компонента", "failed", str(exc)))
        return out
    cfg = resolve(lc._seed()).config
    files = runner.write_workdir(cfg, secrets, td / f"cyc-{name}-on", local_controller=True)
    (td / f"cyc-{name}-on" / "tmp").mkdir(exist_ok=True)
    res = run_checks(ctx, files, name, functional=functional, run_pb=run_pb, tag=f"after-{name}")
    failed = [c for c in res["checks"] if c["status"] == "failed"]
    steps.append(_synthetic(f"{p}-4", "Все проверки компонента пройдены после включения",
                            "failed" if failed else "passed",
                            ("не пройдены: " + ", ".join(c["id"] for c in failed)) if failed
                            else f"пройдено {sum(1 for c in res['checks'] if c['status'] == 'passed')} проверок"))
    out["checks_after"] = res["checks"]
    return out


def _summarize(rep: dict) -> None:
    items = [c for comp in rep["components"] for c in comp.get("checks", [])]
    items += [s for cyc in rep["cycle"] for s in cyc["steps"]]
    rep["totals"] = _totals(items)
    remarks = [f"{c['id']} {c['title']}" for c in items if c["status"] == "failed"]
    rep["remarks"] = remarks
    complete = rep["finished"] is not None and items
    rep["verdict"] = "accepted" if complete and not remarks else "rejected"
    rep["verdict_text"] = "ПРИНЯТО" if rep["verdict"] == "accepted" else f"НЕ ПРИНЯТО (замечаний: {len(remarks)})"


# --- storage ---------------------------------------------------------------------------------

def _dir(report_dir=None) -> Path:
    return Path(report_dir or REPORT_DIR)


def save(rep: dict, report_dir=None) -> Path:
    d = _dir(report_dir) / rep["id"]
    d.mkdir(parents=True, exist_ok=True, mode=0o750)
    for fname, data in (("report.json", json.dumps(rep, ensure_ascii=False, indent=1)),
                        ("protocol.md", to_markdown(rep)), ("protocol.html", to_html(rep))):
        p = d / fname
        p.write_text(data, "utf-8")
        os.chmod(p, 0o640)
    return d


def list_reports(report_dir=None, limit: int = 50) -> list[dict]:
    out = []
    root = _dir(report_dir)
    if not root.is_dir():
        return out
    def key(x: Path):
        try:
            return (x.name[:15], (x / "report.json").stat().st_mtime_ns)
        except OSError:
            return (x.name[:15], 0)
    for d in sorted((x for x in root.iterdir() if REPORT_ID_RE.fullmatch(x.name)), key=key, reverse=True)[:limit]:
        try:
            r = json.loads((d / "report.json").read_text("utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        out.append({k: r.get(k) for k in ("id", "kind", "started", "finished", "user", "verdict", "verdict_text",
                                          "totals", "options")})
    return out


def load(report_id: str, report_dir=None) -> dict:
    if not REPORT_ID_RE.fullmatch(report_id or ""):
        raise KeyError(report_id)
    try:
        return json.loads((_dir(report_dir) / report_id / "report.json").read_text("utf-8"))
    except OSError as exc:
        raise KeyError(report_id) from exc


def protocol_path(report_id: str, fmt: str, report_dir=None) -> Path:
    if not REPORT_ID_RE.fullmatch(report_id or "") or fmt not in ("md", "html", "json"):
        raise KeyError(report_id)
    p = _dir(report_dir) / report_id / ("report.json" if fmt == "json" else f"protocol.{fmt}")
    if not p.is_file():
        raise KeyError(report_id)
    return p


# --- rendering -------------------------------------------------------------------------------

def _state_ru(s: str) -> str:
    return {"enabled": "включён", "disabled": "отключён", "failed": "ошибка", "enabling": "включается",
            "disabling": "отключается", "single-node": "одиночный узел"}.get(s, s)


def _md(s: Any) -> str:
    return str(s if s is not None else "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").strip()


def _evidence(c: dict) -> str:
    parts = []
    for h in c["hosts"]:
        ev = h["evidence"] or ""
        parts.append(f"{h['host']}: {ev}" if h["host"] != "—" else ev)
    return "; ".join(p for p in parts if p)[:900]


def licence_mark(state_dir: str | os.PathLike | None = None) -> dict | None:
    """«Демо» or «Тестовая» of the site's licence for a protocol (None: a production licence, the trial, the free
    edition — or a licensing state that cannot be read)."""
    sd = Path(state_dir or os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))
    if not (sd / "licensing" / "state.json").is_file():       # no console here: nothing to read, nothing written
        return None
    try:
        from ozek import licensing
        st = licensing.Licensing(sd).status()
    except Exception:  # noqa: BLE001 - a protocol is never refused for the licence
        return None
    if not st.mark:
        return None
    ids = [x["id"] for x in st.licences if x.get("type") == st.mark and x.get("state") == "действует"]
    return {"mark": st.mark, "text": licensing.MARKS[st.mark], "ids": ids}


def _licence_ru(rep: dict) -> str | None:
    lic = rep.get("licence") or {}
    if lic.get("mark") not in ("demo", "test"):
        return None
    what = "демо-лицензия" if lic["mark"] == "demo" else "тестовая лицензия"
    return f"{lic.get('text') or what} — {what}" + (f" ({', '.join(lic.get('ids') or [])})" if lic.get("ids") else "")


def _kind_ru(rep: dict) -> str:
    o = rep.get("options") or {}
    parts = ["проверки состояния"]
    if o.get("functional"):
        parts.append("функциональные тесты")
    if o.get("cycle"):
        parts.append("цикл отключения/включения: " + ", ".join(COMPONENTS[n]["title"] for n in o["cycle"]))
    return "; ".join(parts)


def to_markdown(rep: dict) -> str:
    t = rep.get("totals") or {}
    lines = [
        "# Протокол приёмо-сдаточных испытаний (ПСИ) Tulpar" if rep.get("kind") == "acceptance"
        else "# Протокол проверки компонентов Tulpar", "",
        *([f"**{_md((rep['licence'].get('text') or '').upper())}: протокол получен на площадке, которая работает по "
           f"{'демо-лицензии' if rep['licence']['mark'] == 'demo' else 'тестовой лицензии'}.**", ""]
          if _licence_ru(rep) else []),
        "| Параметр | Значение |", "|---|---|",
        f"| Номер протокола | {rep['id']} |",
        f"| Площадка | {_md(rep['site']['name'])} ({_md(rep['site']['domain'])}) |",
        f"| Версия Tulpar | {rep['version']} |",
        f"| Начало | {rep['started']} |", f"| Окончание | {rep.get('finished') or '—'} |",
        f"| Инициатор | {_md(rep.get('user'))} |",
        f"| Объём | {_md(_kind_ru(rep))} |",
        "| Узлы | " + _md(", ".join(f"{n['name']} ({n['ip']})" for n in rep["nodes"])) + " |",
        *([f"| Лицензия | **{_md(_licence_ru(rep))}** |"] if _licence_ru(rep) else []),
        "", f"## Итог: {rep.get('verdict_text', '—')}", "",
        f"Проверок: {t.get('total', 0)}; пройдено: {t.get('passed', 0)}; не пройдено: {t.get('failed', 0)}; "
        f"не применимо: {t.get('skipped', 0)}.", "",
    ]
    for i, comp in enumerate(rep["components"], 1):
        lines += [f"## {i}. {comp['title']} — {_state_ru(comp['state'])}", ""]
        if comp.get("note"):
            lines += [comp["note"] + ".", ""]
            continue
        lines += ["| ID | Проверка | Результат | Подтверждение |", "|---|---|---|---|"]
        for c in comp["checks"]:
            lines.append(f"| {c['id']} | {_md(c['title'])} | {STATUS_RU.get(c['status'], c['status'])} | "
                         f"{_md(_evidence(c))} |")
        lines.append("")
    if rep.get("cycle"):
        lines += ["## Циклы отключения и повторного включения", ""]
        for cyc in rep["cycle"]:
            lines += [f"### {cyc['title']}", "", "| ID | Шаг | Результат | Подтверждение |", "|---|---|---|---|"]
            for s in cyc["steps"]:
                lines.append(f"| {s['id']} | {_md(s['title'])} | {STATUS_RU.get(s['status'], s['status'])} | "
                             f"{_md(_evidence(s))} |")
            lines.append("")
    lines += ["## Замечания", ""]
    lines += [f"{i}. {_md(r)}" for i, r in enumerate(rep.get("remarks") or [], 1)] or ["Замечаний нет."]
    lines += ["", "## Подписи", "",
              "| Роль | ФИО | Подпись | Дата |", "|---|---|---|---|",
              "| Представитель Заказчика |  |  |  |", "| Представитель Исполнителя |  |  |  |", ""]
    return "\n".join(lines)


_CSS = """body{font:14px/1.45 system-ui,sans-serif;margin:24px;color:#1b1f24}h1{font-size:22px}h2{font-size:17px;
margin-top:26px}table{border-collapse:collapse;width:100%;margin:8px 0}td,th{border:1px solid #c9d1d9;padding:5px 8px;
vertical-align:top;text-align:left}th{background:#f2f4f7}.passed{color:#116329}.failed{color:#b42318;font-weight:600}
.skipped{color:#6e7781}.verdict{font-size:18px;padding:8px 12px;border-radius:6px;display:inline-block}
.accepted{background:#dafbe1}.rejected{background:#ffebe9}td.ev{font-family:ui-monospace,monospace;font-size:12px;
word-break:break-word}.mark{font-size:16px;font-weight:700;color:#b42318;border:2px solid #b42318;border-radius:6px;
padding:6px 10px;display:inline-block}@media print{body{margin:0}}"""


def to_html(rep: dict) -> str:
    e = html.escape
    t = rep.get("totals") or {}
    # the pairs first: Cython 3.0 cannot compile a generator over a tuple reading a variable of an outer scope
    pairs = (
        ("Номер протокола", rep["id"]), ("Площадка", f"{rep['site']['name']} ({rep['site']['domain']})"),
        ("Версия Tulpar", rep["version"]), ("Начало", rep["started"]), ("Окончание", rep.get("finished") or "—"),
        ("Инициатор", rep.get("user")), ("Объём", _kind_ru(rep)),
        ("Узлы", ", ".join(f"{n['name']} ({n['ip']})" for n in rep["nodes"])),
        *((("Лицензия", _licence_ru(rep)),) if _licence_ru(rep) else ()))
    rows = "".join(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in pairs)
    marked = ""
    if _licence_ru(rep):
        marked = (f"<p class=\"mark\">{e((rep['licence'].get('text') or '').upper())}: протокол получен на площадке, "
                  "которая работает по " + ("демо-лицензии" if rep["licence"]["mark"] == "demo"
                                            else "тестовой лицензии") + ".</p>")

    def table(items: list[dict], head: str) -> str:
        body = "".join(f"<tr><td>{e(c['id'])}</td><td>{e(c['title'])}</td><td class=\"{e(c['status'])}\">"
                       f"{e(STATUS_RU.get(c['status'], c['status']))}</td><td class=\"ev\">{e(_evidence(c))}</td></tr>"
                       for c in items)
        return f"<table><tr><th>ID</th><th>{head}</th><th>Результат</th><th>Подтверждение</th></tr>{body}</table>"

    parts = [f"<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><title>Протокол {e(rep['id'])}</title>"
             f"<style>{_CSS}</style></head><body>",
             "<h1>Протокол приёмо-сдаточных испытаний (ПСИ) Tulpar</h1>" if rep.get("kind") == "acceptance"
             else "<h1>Протокол проверки компонентов Tulpar</h1>",
             marked,
             f"<table>{rows}</table>",
             f"<p class=\"verdict {e(rep.get('verdict', 'rejected'))}\">Итог: {e(rep.get('verdict_text', '—'))}</p>",
             f"<p>Проверок: {t.get('total', 0)}; пройдено: {t.get('passed', 0)}; не пройдено: {t.get('failed', 0)}; "
             f"не применимо: {t.get('skipped', 0)}.</p>"]
    for i, comp in enumerate(rep["components"], 1):
        parts.append(f"<h2>{i}. {e(comp['title'])} — {e(_state_ru(comp['state']))}</h2>")
        parts.append(f"<p>{e(comp['note'])}.</p>" if comp.get("note") else table(comp["checks"], "Проверка"))
    if rep.get("cycle"):
        parts.append("<h2>Циклы отключения и повторного включения</h2>")
        for cyc in rep["cycle"]:
            parts.append(f"<h3>{e(cyc['title'])}</h3>" + table(cyc["steps"], "Шаг"))
    rem = rep.get("remarks") or []
    parts.append("<h2>Замечания</h2>" + ("<ol>" + "".join(f"<li>{e(r)}</li>" for r in rem) + "</ol>" if rem
                                         else "<p>Замечаний нет.</p>"))
    parts.append("<h2>Подписи</h2><table><tr><th>Роль</th><th>ФИО</th><th>Подпись</th><th>Дата</th></tr>"
                 "<tr><td>Представитель Заказчика</td><td></td><td></td><td></td></tr>"
                 "<tr><td>Представитель Исполнителя</td><td></td><td></td><td></td></tr></table></body></html>")
    return "".join(parts)
