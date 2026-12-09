# SPDX-License-Identifier: BUSL-1.1
"""Настройки консоли (1.37.0, IaC, stage 7; docs/STAGE37.md; the page — docs/STAGE13.md): the console's settings as a
core without HTTP — read whole and by section, their write-only values never answered (``secrets_set`` names those
the site keeps); patched by the keys named (``None`` — the default) into the file as it is written (the parameters of
a later release stay in it, as the page keeps them), checked by the schema and the site's rules, journaled with the
names of what changed — never a secret's value; the test notification.

Rights as the page: «Настройки консоли» (settings.manage) at «/», the reads too. A secret travels only in ``secrets``
(``section.key`` → a value, or ``None`` to clear it), never in ``values``: the API's request fingerprint masks that
field (``ozek.api.changes.SECRET_FIELDS``)."""
from __future__ import annotations

import asyncio
import copy
import time
from typing import Any

from .. import settings as settings_mod
from ..guests.core import Caller, Env, Outcome, Refused, Run, conflict, invalid, not_found, require, upstream
from . import seedjob

READ = MANAGE = "settings.manage"
SITE = ("/",)
TEST_TITLE = "Тестовое уведомление Ozek"


def _props() -> dict[str, dict]:
    return settings_mod.SCHEMA["properties"]


def _secret(section: str, key: str) -> bool:
    return bool(((_props().get(section) or {}).get("properties") or {}).get(key, {}).get("writeOnly"))


def schema() -> dict:
    """The schema of the settings (titles and descriptions in the console's words)."""
    return copy.deepcopy(settings_mod.SCHEMA)


def _path(env: Env) -> Any:
    return getattr(env.app["tk"], "settings_path", None)


def _load(env: Env) -> dict:
    """The settings in force (defaults merged); a file the console cannot read is a conflict — a patch writes it anew,
    as the page's «Сохранить» does."""
    try:
        return settings_mod.load(_path(env))
    except ValueError as exc:
        raise conflict(f"{exc}\nPATCH /settings запишет файл заново (прежний останется в .bak).") from None


def in_force(env: Env) -> dict:
    """The settings in force for the other cores (the channels, duty): a file the console cannot read — the defaults,
    as the pages read them."""
    try:
        return settings_mod.load(_path(env))
    except ValueError:
        return settings_mod.defaults()


def _masked(section: str, values: dict) -> dict:
    return {k: (None if _secret(section, k) else copy.deepcopy(v)) for k, v in values.items()}


def _set(section: str, values: dict) -> list[str]:
    return sorted(k for k, v in values.items() if _secret(section, k) and v)


def whole(env: Env, caller: Caller) -> dict:
    """``{"values": {section: {key: value}}, "secrets_set": ["section.key", …]}`` — every write-only value ``None``."""
    require(caller, READ, SITE)
    full = _load(env)
    return {"values": {s: _masked(s, full.get(s) or {}) for s in _props()},
            "secrets_set": [f"{s}.{k}" for s in _props() for k in _set(s, full.get(s) or {})]}


def section(env: Env, caller: Caller, name: str) -> dict:
    """One section: its title, its values, the write-only keys the site keeps, its defaults."""
    require(caller, READ, SITE)
    spec = _props().get(str(name or ""))
    if spec is None:
        raise not_found("нет такого раздела настроек")
    full = _load(env)
    values = full.get(name) or {}
    return {"section": name, "title": spec.get("title", name), "values": _masked(name, values),
            "secrets_set": _set(name, values), "defaults": _masked(name, settings_mod.defaults().get(name) or {})}


def _known(data: dict) -> dict:
    """``data`` without the parameters a later release wrote (kept in the file, never checked here)."""
    out: dict = {}
    for sec, val in data.items():
        props = (_props().get(sec) or {}).get("properties")
        if props is None:
            continue
        out[sec] = {k: v for k, v in val.items() if k in props} if isinstance(val, dict) else val
    return out


def _changes(values: Any, secrets: Any) -> tuple[dict, dict]:
    """The request's ``values`` ({section: {key: value | None}}) and ``secrets`` ({"section.key": str | None}),
    checked against the schema's names — never a secret among the values, never a plain value among the secrets."""
    if values is None:
        values = {}
    if secrets is None:
        secrets = {}
    if not isinstance(values, dict) or any(not isinstance(v, dict) for v in values.values()):
        raise invalid("values — разделы настроек с их параметрами (раздел → параметр → значение)")
    if not isinstance(secrets, dict):
        raise invalid("secrets — секретные параметры («раздел.параметр» → значение)")
    bad_sections = sorted(str(s) for s in values if s not in _props())
    if bad_sections:
        listed = ", ".join(bad_sections)
        raise invalid(f"неизвестные разделы настроек: {listed}")
    unknown = sorted(f"{s}.{k}" for s, keys in values.items() for k in keys
                     if k not in (_props()[s].get("properties") or {}))
    if unknown:
        listed = ", ".join(unknown)
        raise invalid(f"неизвестные параметры: {listed}")
    hidden = sorted(f"{s}.{k}" for s, keys in values.items() for k in keys if _secret(s, k))
    if hidden:
        listed = ", ".join(hidden)
        raise invalid(f"секретные параметры передаются в secrets, не в values: {listed}")
    plain = sorted(str(n) for n in secrets if not (isinstance(n, str) and n.count(".") == 1 and _secret(*n.split("."))))
    if plain:
        listed = ", ".join(plain)
        raise invalid(f"не секретные параметры (их место — values): {listed}")
    if any(v is not None and not isinstance(v, str) for v in secrets.values()):
        raise invalid("секретный параметр — строка (или null, чтобы удалить его)")
    return values, secrets


async def patch(env: Env, caller: Caller, run: Run, values: Any = None, secrets: Any = None) -> Outcome:
    """The keys named changed (``None`` — back to the default), the secrets named set (``None`` — removed), the rest of
    the file as it is; refused whole with the errors (``errors``) when the schema or the site's rules refuse it."""
    require(caller, MANAGE, SITE)
    values, secrets = _changes(values, secrets)
    names = sorted([f"{s}.{k}" for s, keys in values.items() for k in keys] + list(secrets))
    if not names:
        raise invalid("нечего менять: назовите параметры в values или secrets")
    try:                       # the file as written: the parameters of a later release stay, as the page keeps them
        current = settings_mod.merge(settings_mod.defaults(), settings_mod.read_file(_path(env)))
    except ValueError:
        current = settings_mod.defaults()
    defaults = settings_mod.defaults()
    new = copy.deepcopy(current)
    for sec, keys in values.items():
        dst = new.get(sec)
        if not isinstance(dst, dict):              # a section of a wrong type in the file: written anew, as the page
            dst = new[sec] = {}
        for key, value in keys.items():
            dst[key] = copy.deepcopy(defaults[sec][key]) if value is None else value
    for name, value in secrets.items():
        sec, key = name.split(".")
        new.setdefault(sec, {})[key] = "" if value is None else value
    errors = settings_mod.validate(_known(new))
    if errors:
        why = "; ".join(errors)
        raise Refused(400, "invalid", f"Настройки не сохранены: {why}", errors=errors)
    listed = ", ".join(names)
    if run.dry:
        run.plan.append({"method": "PATCH", "path": "/settings", "params": {"keys": names}})
        return Outcome(message=f"Будут сохранены: {listed}.", obj="settings")
    try:
        await asyncio.get_running_loop().run_in_executor(None, settings_mod.save, new, _path(env))
    except ValueError as exc:                            # a check of save() that validate() did not make
        raise Refused(400, "invalid", f"Настройки не сохранены: {exc}", errors=[str(exc)]) from None
    run.writes += 1
    seedjob.lifecycle(env).audit(caller.name, "settings", "ozek", changed=listed)
    lang = env.app.get("site_lang") if hasattr(env.app, "get") else None
    if lang is not None:                                # 1.18.0: the site's language from the next page on
        lang.clear()
    return Outcome(message=f"Настройки сохранены: {listed}. Служба мониторинга применит их в течение минуты.",
                   obj="settings")


async def test_notify(env: Env, caller: Caller, run: Run) -> Outcome:
    """A test notification to every channel of the settings (the free edition: mail only — never the webhook)."""
    from ..monitor import notify
    require(caller, MANAGE, SITE)
    s = _load(env)
    if not env.licence("notify")[0]:
        s = copy.deepcopy(s)
        s.setdefault("notify", {})["webhook_url"] = ""
        s["mail_only"] = True
    if run.dry:
        run.plan.append({"method": "POST", "path": "/settings/test-notify", "params": {}})
        return Outcome(message="Тестовое уведомление будет отправлено.", obj="settings")
    cfg = env.model()
    now, user = int(time.time()), caller.name
    event = {"id": 0, "rule": "test", "key": "test", "severity": "warning", "state": "firing", "title": TEST_TITLE,
             "message": f"Проверка доставки уведомлений, отправил {user}.", "first_ts": now, "last_ts": now}
    errors = await asyncio.get_running_loop().run_in_executor(
        None, lambda: notify.send([event], s, cfg["site"] if cfg else None))
    if errors:
        why = "; ".join(errors)
        raise upstream(f"Не удалось отправить: {why}")
    run.writes += 1
    return Outcome(message="Тестовое уведомление отправлено. Проверьте почту и/или получателя webhook.",
                   obj="settings")
