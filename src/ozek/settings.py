# SPDX-License-Identifier: BUSL-1.1
"""Console settings: ``/etc/tulpar/ozek.yaml`` (mode 0600; absent file → defaults).

``SCHEMA`` is a JSON Schema (draft 2020-12). Every property carries a Russian ``title`` and
``description`` and a ``default``: the web UI renders the settings form from it. Secret fields are
marked ``"writeOnly": true`` (never shown back to the user, see :func:`public`).

The file holds only the parameters that differ from the defaults (1.13.1). Up to 1.13.0 it held every parameter,
the defaults of its release included: a later default never reached a site that had saved its settings once (1.13.0
raised ``ai.llm_max_tokens`` to 2048 — upgraded sites kept 1024), and the release before refused the whole file after
a rollback, for the parameters it did not know. A file written in full is read without the values that were defaults
of earlier releases (``FORMER_DEFAULTS``); parameters this release does not know (a later release wrote them) are
not used and are kept in the file as they are.
"""
from __future__ import annotations

import copy
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from tulpar import ext
from tulpar.config import strict_validator

from .i18n import NAMES as LANGUAGE_NAMES

log = logging.getLogger(__name__)

DEFAULT_PATH = os.environ.get("OZEK_SETTINGS", "/etc/tulpar/ozek.yaml")
SECRET_MASK = "***"  # noqa: S105 - display mask, not a secret
# the first line of the file as 1.13.0 and earlier wrote it — with every parameter
__i18n_data__ = ("FULL_HEADER", "HEADER")       # the settings file's own comments: data, not texts of the console
FULL_HEADER = "# Настройки консоли Ozek (мониторинг, оповещения, отчёты). Права 0600."
HEADER = ("# Настройки консоли Ozek: только изменённые параметры, остальные действуют по умолчанию\n"
          "# (все значения: ozek settings show). Права 0600.\n")
# defaults of earlier releases that have changed since: a file those releases wrote in full holds them as values that
# nobody chose, so they give way to the current default
FORMER_DEFAULTS: dict[tuple[str, str], tuple[Any, ...]] = {
    ("ai", "llm_max_tokens"): (1024,),     # up to 1.12.0
    ("ai", "llm_timeout_s"): (90,),        # up to 1.13.0
}

_EMAIL_RE = r"^[^@\s,;]+@[^@\s,;]+$"
_TIME_RE = r"^([01][0-9]|2[0-3]):[0-5][0-9]$"


def _int(default: int, title: str, description: str, minimum: int, maximum: int, unit: str = "") -> dict:
    p = {"type": "integer", "default": default, "minimum": minimum, "maximum": maximum,
         "title": title, "description": description}
    if unit:
        p["x-unit"] = unit
    return p


def _bool(default: bool, title: str, description: str) -> dict:
    return {"type": "boolean", "default": default, "title": title, "description": description}


def _procedures() -> dict[str, dict]:
    """Stage 16: the procedures of the AI on duty (ozek.ai.procedures) — three keys each, flat (none without the
    closed module of the AI)."""
    pr = ext.module("ozek.ai.procedures")
    if pr is None:
        return {}
    sched = r"^(every [0-9]{1,4}(m|h)|daily ([01][0-9]|2[0-3]):[0-5][0-9]|weekly (mon|tue|wed|thu|fri|sat|sun) " \
            r"([01][0-9]|2[0-3]):[0-5][0-9])$"
    out: dict[str, dict] = {}
    for p in pr.PROCEDURES:
        k = pr.key_of(p.id)
        what = p.title                    # a msgid: said in its turn in the titles below
        out[f"{k}_enabled"] = _bool(True, p.title, p.summary)
        out[f"{k}_schedule"] = {"type": "string", "default": p.schedule, "pattern": sched,
                                "title": f"{what}: расписание",
                                "description": "«every 15m», «every 2h», «daily 09:00», «weekly mon 09:00» — местное "
                                               "время площадки."}
        out[f"{k}_send"] = {"type": "array", "default": list(p.send), "uniqueItems": True,
                            "maxItems": 2 if p.sends else 0,
                            "items": {"type": "string", "enum": list(pr.CHANNELS)},
                            "title": f"{what}: куда отчёт",
                            "description": "telegram, mail (в консоли — всегда)." if p.sends else
                            "Не рассылается: находки обхода становятся оповещениями (раз в 15 минут — не в чат)."}
    return out


def _skill_policies() -> dict[str, dict]:
    """Stage 16: the automation policies of the skills' actions (ozek.ai.skills.ACTIONS) — «policy_<action>»,
    the keys ozek.automation.settings_of reads (none without the closed module of the AI)."""
    skills = ext.module("ozek.ai.skills")
    return {"policy_" + a.replace(".", "_"): m for a, m in skills.ACTIONS.items()} if skills is not None else {}


def _section(title: str, description: str, props: dict) -> dict:
    return {"type": "object", "title": title, "description": description, "additionalProperties": False,
            "default": {k: copy.deepcopy(v["default"]) for k, v in props.items()}, "properties": props}


SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "Настройки консоли Ozek",
    "description": "Мониторинг, пороги оповещений, уведомления и отчёты. Файл /etc/tulpar/ozek.yaml.",
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "monitor": _section("Мониторинг", "Сбор метрик, периодические проверки и хранение истории.", {
            "interval_s": _int(60, "Интервал сбора метрик", "Как часто служба ozek-monitor опрашивает "
                               "EVI и Ceph (секунды).", 15, 3600, "с"),
            "checks_interval_min": _int(60, "Интервал периодических проверок", "Как часто запускать проверки "
                                        "включённых компонентов (только чтение, сценарии check/*). 0 — не "
                                        "запускать.", 0, 10080, "мин"),
            "checks_functional": _bool(False, "Функциональные тесты в периодических проверках",
                                       "Дополнительно создавать и удалять временные объекты (образ RBD, запись "
                                       "DNS, …). Обычно выключено: такие тесты запускают при ПСИ."),
            "retention_raw_days": _int(7, "Хранение подробных метрик", "Сколько дней хранить метрики с исходным "
                                       "интервалом сбора.", 1, 90, "дн."),
            "retention_rollup_days": _int(90, "Хранение почасовых метрик", "Сколько дней хранить почасовые "
                                          "средние значения (для графиков и отчётов за длинный период).",
                                          7, 1830, "дн."),
        }),
        "thresholds": _section("Пороги оповещений", "Когда создавать оповещения о состоянии платформы.", {
            "storage_warn_pct": _int(80, "Хранилище: предупреждение", "Заполнение хранилища, при котором "
                                     "создаётся предупреждение.", 1, 100, "%"),
            "storage_crit_pct": _int(90, "Хранилище: критично", "Заполнение хранилища, при котором оповещение "
                                     "становится критичным. Используется и для прогноза в отчётах.", 1, 100, "%"),
            "rootfs_warn_pct": _int(85, "Корневой раздел узла: предупреждение", "Заполнение корневой файловой "
                                    "системы узла EVI для предупреждения.", 1, 100, "%"),
            "rootfs_crit_pct": _int(95, "Корневой раздел узла: критично", "Заполнение корневой файловой системы "
                                    "узла EVI для критичного оповещения.", 1, 100, "%"),
            "mem_warn_pct": _int(90, "Память узла", "Использование оперативной памяти узла для "
                                 "предупреждения.", 1, 100, "%"),
            "cpu_warn_pct": _int(90, "Процессор узла", "Загрузка процессора узла для предупреждения (если "
                                 "держится дольше заданного времени).", 1, 100, "%"),
            "cpu_warn_minutes": _int(10, "Длительность высокой загрузки процессора", "Сколько минут подряд "
                                     "загрузка процессора должна быть выше порога.", 1, 1440, "мин"),
            "node_offline_minutes": _int(2, "Недоступность узла или ВМ", "Через сколько минут недоступности "
                                         "узла, остановки служебной ВМ включённого компонента или "
                                         "недоступности хранилища создаётся оповещение.", 0, 1440, "мин"),
            "ceph_warn_minutes": _int(10, "Длительность HEALTH_WARN в Ceph", "Сколько минут подряд Ceph должен "
                                      "быть в состоянии HEALTH_WARN для предупреждения (HEALTH_ERR — сразу).",
                                      0, 1440, "мин"),
            "san_path_minutes": _int(2, "Деградация путей к СХД", "Сколько минут подряд у LUN должно быть меньше "
                                     "рабочих путей, чем storage.san.min_paths (или отказавший путь), а порт FC — "
                                     "не в сети, прежде чем появится оповещение. Короткие переключения путей "
                                     "(обслуживание коммутатора или контроллера массива) оповещений не вызывают. "
                                     "0 — сразу.", 0, 1440, "мин"),
            "tuning_pending_minutes": _int(30, "Неприменённая оптимизация",
                                           "Сколько минут включённое правило оптимизации может оставаться "
                                           "неприменённым на узле до оповещения — время на повторное применение "
                                           "компонента «Оптимизация узлов» после смены профиля.",
                                           0, 10080, "мин"),
            "hw_alerts": _bool(True, "Оповещения об оборудовании", "Оповещать об устройствах PCI без драйвера и "
                               "ошибках загрузки микропрограмм по отчётам узлов. Выключите, если на узлах есть "
                               "устройства, которые сознательно не используются."),
            "fabric_handshake_s": _int(300, "Сетевая фабрика: нет рукопожатия WireGuard",
                                       "Сколько секунд туннель WireGuard "
                                       "между узлами фабрики может оставаться без рукопожатия, прежде чем он "
                                       "считается отказавшим и появится оповещение. Работающий туннель обновляет "
                                       "рукопожатие каждые 2 минуты (по нему всегда идут сессии BGP), поэтому "
                                       "меньше 150 секунд задать нельзя.", 150, 86400, "с"),
            "fabric_minutes": _int(2, "Сетевая фабрика: сессии BGP и VNI", "Сколько минут подряд сессия BGP EVPN между "
                                   "узлами фабрики может быть не установлена, а на узле — не быть VNI, которые есть "
                                   "на других узлах кластера, прежде чем появится оповещение. Короткие перезапуски "
                                   "FRR и повторное применение SDN оповещений не вызывают. 0 — сразу.",
                                   0, 1440, "мин"),
            "update_stalled_minutes": _int(60, "Остановленное обновление с noout Ceph",
                                           "Через сколько минут остановленное обновление площадки, держащее "
                                           "выставленный им флаг noout Ceph (пока он стоит, Ceph не "
                                           "восстанавливает данные отказавших OSD), становится критичным "
                                           "оповещением. Остановленное обновление — предупреждение сразу.",
                                           0, 10080, "мин"),
            "controller_standby_stale_minutes": _int(5, "Отставание резервного контроллера",
                                                     "Сколько минут резервный контроллер может не получать "
                                                     "реплику состояния активного, прежде чем появится "
                                                     "оповещение. Реплика уходит раз в минуту; если отстают все "
                                                     "резервные, оповещение критично: при отказе узла активного "
                                                     "контроллера роль принять некому.", 2, 1440, "мин"),
        }),
        "notify": _section("Уведомления", "Оповещения, сводки состояния и отчёты по электронной почте (SMTP-сервер "
                           "или postfix узла) и через веб-хук. Telegram — в своём разделе.", {
            "email": {"type": "array", "default": [], "title": "Адреса электронной почты",
                      "description": "Получатели уведомлений и отчётов. Пусто — адрес site.mailto из seed "
                                     "(если задан). Почта уходит через локальный postfix узла EVI.",
                      "items": {"type": "string", "pattern": _EMAIL_RE, "maxLength": 254},
                      "maxItems": 20, "uniqueItems": True},
            "webhook_url": {"type": "string", "default": "", "maxLength": 2000, "title": "Адрес веб-хука",
                            "description": "HTTPS-адрес, на который отправляется POST с JSON {\"site\", "
                                           "\"events\"}. http:// допускается только для 127.0.0.1/localhost. "
                                           "Пусто — веб-хук не используется.",
                            "pattern": r"^(|https://\S+|http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/\S*)?)$"},
            "webhook_token": {"type": "string", "default": "", "maxLength": 500, "writeOnly": True,
                              "pattern": "^[\\x21-\\x7e]*$",
                              "title": "Токен веб-хука",
                              "description": "Передаётся в заголовке Authorization: Bearer <токен>. Хранится в "
                                             "файле настроек (права 0600) и не отображается."},
            "min_severity": {"type": "string", "enum": ["warning", "critical"], "default": "warning",
                             "title": "Минимальная важность",
                             "description": "Уведомлять только об оповещениях этой важности и выше.",
                             "x-enum-titles": {"warning": "предупреждение", "critical": "критично"}},
            "repeat_hours": _int(24, "Повтор уведомлений", "Через сколько часов напоминать о неподтверждённом "
                                 "активном оповещении. 0 — не напоминать.", 0, 720, "ч"),
            "ack_hours": _int(24, "Срок подтверждения", "Сколько часов действует подтверждение активного "
                              "оповещения. Потом оповещение снова неподтверждённое, и о нём снова напоминают (по "
                              "«Повтор уведомлений»). 0 — подтверждение действует, пока оповещение не снимется или не "
                              "усилится.", 0, 720, "ч"),
            "on_resolve": _bool(True, "Уведомлять об устранении", "Отправлять уведомление, когда оповещение "
                                "снято (проблема устранена)."),
            # stage 13 (docs/STAGE13.md §2): SMTP, charts, the status digest
            "smtp_host": {"type": "string", "default": "", "maxLength": 253, "title": "SMTP-сервер",
                          "description": "Почтовый сервер для уведомлений, отчётов и сводок (например mail.corp.kz). "
                                         "Пусто — письма уходят через локальный postfix узла EVI, как раньше.",
                          "pattern": r"^(|(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                                     r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])$"},
            "smtp_port": _int(587, "Порт SMTP", "Обычно 587 для STARTTLS и 465 для SSL/TLS.", 1, 65535),
            "smtp_security": {"type": "string", "enum": ["starttls", "ssl", "none"], "default": "starttls",
                              "title": "Шифрование SMTP",
                              "description": "Сертификат сервера проверяется по доверенным CA узла и CA площадки. "
                                             "Без шифрования — только для сервера на этом узле (127.0.0.1).",
                              "x-enum-titles": {"starttls": "STARTTLS", "ssl": "SSL/TLS",
                                                "none": "без шифрования (только 127.0.0.1)"}},
            "smtp_user": {"type": "string", "default": "", "maxLength": 254, "title": "Пользователь SMTP",
                          "description": "Пусто — без входа (сервер принимает почту узла по адресу).",
                          "pattern": r"^[^\s\x00-\x1f\x7f]*$"},
            "smtp_password": {"type": "string", "default": "", "maxLength": 500, "writeOnly": True,
                              "title": "Пароль SMTP", "description": "Хранится в файле настроек (права 0600) и не "
                                                                    "отображается."},
            "from_address": {"type": "string", "default": "", "maxLength": 254, "title": "Адрес отправителя",
                             "description": "Пусто — root@<имя узла>. Многие серверы принимают письма только от "
                                            "адреса своего домена.", "pattern": r"^(|[^@\s,;<>]+@[^@\s,;<>]+)$"},
            "charts": _bool(True, "Графики в письмах", "Прикладывать к письму об оповещении график показателя, по "
                            "которому оно сработало (нужна платформа метрик)."),
            "digest_email": _bool(False, "Сводка состояния по почте", "Отправлять по расписанию сводку: общее "
                                  "состояние, кластер и узлы, оповещения, хранилища, Ceph, диагностика, графики."),
            "digest_times": {"type": "array", "default": ["09:00"], "title": "Время сводки",
                             "description": "Местное время ЧЧ:ММ, до 4 раз в день (сводка уходит в течение получаса "
                                            "после этого времени).",
                             "items": {"type": "string", "pattern": _TIME_RE}, "maxItems": 4, "uniqueItems": True},
            "digest_days": {"type": "string", "default": "1,2,3,4,5,6,7", "title": "Дни сводки",
                            "description": "Дни недели через запятую: 1 — понедельник … 7 — воскресенье.",
                            "pattern": r"^[1-7](,[1-7]){0,6}$"},
            "digest_charts": _bool(True, "Графики в сводке", "Загрузка процессора и памяти узлов за сутки, "
                                   "заполнение хранилищ за неделю."),
        }),
        "telegram": _section("Telegram и бот", "Уведомления, сводки и отчёты в чаты Telegram и бот для сотрудников, "
                             "привязавших свой Telegram к учётной записи консоли. Telegram — внешний сервис: данные "
                             "уходят за периметр (адреса маскируются, если не выключено).", {
            "enabled": _bool(False, "Уведомления в Telegram", "Отправлять оповещения в чаты из списка ниже."),
            "token": {"type": "string", "default": "", "maxLength": 100, "writeOnly": True, "title": "Токен бота",
                      "description": "Выдаёт @BotFather (вид 123456789:AA…). Хранится в файле настроек (права 0600) "
                                     "и не отображается.", "pattern": r"^(|[0-9]{5,20}:[A-Za-z0-9_-]{30,64})$"},
            "api_url": {"type": "string", "default": "https://api.telegram.org", "maxLength": 300,
                        "title": "Адрес Bot API",
                        "description": "https://api.telegram.org или свой сервер Bot API (telegram-bot-api) внутри "
                                       "периметра. http:// допускается только для 127.0.0.1/localhost.",
                        "pattern": r"^(https://\S+|http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/\S*)?)$"},
            "proxy": {"type": "string", "default": "", "maxLength": 300, "title": "Прокси",
                      "description": "HTTP-прокси для обращений к Telegram (метод CONNECT, обмен с Telegram идёт по "
                                     "TLS через него), например http://proxy.corp:3128. Пусто — напрямую "
                                     "(переменные окружения службы не используются).",
                      "pattern": r"^(|http://[A-Za-z0-9.:\[\]-]+:\d+/?)$"},
            "chats": {"type": "array", "default": [], "title": "Чаты для уведомлений",
                      "description": "Идентификаторы чатов (число; у групп — со знаком минус). Узнать свой: "
                                     "напишите боту /id. Бот отвечает в группах только из этого списка.",
                      "items": {"type": "string", "pattern": r"^-?[0-9]{1,20}$"}, "maxItems": 20,
                      "uniqueItems": True},
            "min_severity": {"type": "string", "enum": ["warning", "critical"], "default": "warning",
                             "title": "Минимальная важность в Telegram",
                             "description": "Не ниже общей «Минимальной важности» уведомлений.",
                             "x-enum-titles": {"warning": "предупреждение", "critical": "критично"}},
            "on_resolve": _bool(True, "Уведомлять об устранении в Telegram", "Сообщать, когда оповещение снято."),
            "charts": _bool(True, "Графики в Telegram", "Отправлять вместе с оповещением график показателя."),
            "mask_addresses": _bool(True, "Маскировать адреса", "Заменять IP-адреса в сообщениях Telegram на «‹IP›»."),
            "digest": _bool(False, "Сводка состояния в Telegram", "Отправлять сводку по расписанию из раздела "
                            "«Уведомления» (время и дни сводки)."),
            "reports": _bool(False, "Отчёты в Telegram", "Отправлять отчёты по расписанию файлом HTML."),
            "bot": _bool(False, "Бот отвечает на запросы", "Сотрудники, привязавшие Telegram к своей учётной записи "
                         "консоли, получают по запросу состояние, оповещения, узлы, ВМ, хранилища, резервные копии, "
                         "графики — только в пределах своих прав. Из бота можно подтвердить оповещение; изменения "
                         "в системе — только в консоли."),
            "bot_ai": _bool(True, "Вопросы ИИ-ассистенту из бота", "Свободный текст боту уходит ИИ-ассистенту "
                            "(если он включён) с правами сотрудника; ответ приходит в чат."),
            "bot_groups": _bool(False, "Бот в группах", "Отвечать привязанным сотрудникам и в группах из списка "
                                "чатов (иначе — только в личных сообщениях)."),
            "bot_rate_per_min": _int(20, "Запросов к боту в минуту", "Ограничение для одного сотрудника.", 1, 120),
            "link_ttl_days": _int(90, "Срок привязки Telegram", "Через сколько дней привязку нужно подтвердить заново "
                                  "(новым кодом из консоли). 0 — без срока.", 0, 3650, "дн."),
        }),
        "reports": _section("Отчёты", "Автоматические отчёты о доступности, ёмкости и инцидентах.", {
            "daily": _bool(True, "Ежедневный отчёт", "Формировать отчёт за последние сутки."),
            "daily_at": {"type": "string", "pattern": _TIME_RE, "default": "07:00", "title": "Время формирования",
                         "description": "Местное время (ЧЧ:ММ), в которое формируются ежедневный и еженедельный "
                                        "отчёты."},
            "weekly": _bool(True, "Еженедельный отчёт", "Формировать отчёт за последние 7 дней."),
            "weekly_day": {"type": "integer", "minimum": 1, "maximum": 7, "default": 1,
                           "title": "День еженедельного отчёта",
                           "description": "День недели: 1 — понедельник … 7 — воскресенье.",
                           "x-enum-titles": {"1": "понедельник", "2": "вторник", "3": "среда", "4": "четверг",
                                             "5": "пятница", "6": "суббота", "7": "воскресенье"}},
            "email": _bool(True, "Отправлять отчёты по почте", "Отправлять сформированные по расписанию отчёты "
                           "получателям уведомлений."),
            "keep_days": _int(180, "Хранение отчётов", "Через сколько дней удалять старые отчёты.", 7, 3650,
                              "дн."),
        }),
        # stage 6 (docs/STAGE6.md §4–6)
        "ai": _section("ИИ-аналитика", "Модели аномалий, прогнозов и инцидентов (служба ozek-ai) и ИИ-ассистент.", {
            "z_threshold": _int(4, "Порог аномалии", "Во сколько робастных стандартных отклонений значение "
                                "показателя должно отличаться от нормы для этого часа недели. Больше — меньше "
                                "срабатываний.", 3, 10, "σ"),
            "persist_points": _int(3, "Длительность аномалии", "Сколько 5-минутных точек подряд значение должно "
                                   "оставаться за порогом (3 — 15 минут).", 2, 12, "точек"),
            "train_days": _int(28, "Окно обучения", "За сколько дней история показателей используется для обучения "
                               "(переобучение — каждую ночь в 02:30).", 7, 90, "дн."),
            "max_guests": _int(2000, "ВМ в моделях", "Сколько самых активных ВМ учитывать в моделях "
                               "аномалий.", 100, 20000),
            "incident_window_min": _int(15, "Окно группировки инцидентов", "Аномалии и оповещения связанных "
                                        "объектов, начавшиеся в пределах этого окна, объединяются в один инцидент.",
                                        5, 120, "мин"),
            "llm_enabled": _bool(False, "ИИ-ассистент", "Языковая модель внутри периметра (llama.cpp llama-server, "
                                 "vLLM, Ollama, LocalAI — OpenAI-совместимый API) объясняет инциденты и отвечает на "
                                 "вопросы с инструментами только для чтения. Ключ API задаётся на странице "
                                 "«ИИ-аналитика» и хранится в secrets.json."),
            "llm_url": {"type": "string", "default": "", "maxLength": 300, "title": "Адрес API модели",
                        "description": "Базовый адрес OpenAI-совместимого API, например https://llm.corp:8080/v1. "
                                       "http:// допускается только для 127.0.0.1/localhost.",
                        "pattern": r"^(|https://\S+|http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/\S*)?)$"},
            "llm_model": {"type": "string", "default": "", "maxLength": 200, "title": "Модель",
                          "description": "Имя модели в API (например qwen2.5-7b-instruct). Пусто — модель сервера по "
                                         "умолчанию.", "pattern": r"^[A-Za-z0-9._:/@+-]*$"},
            "llm_timeout_s": _int(300, "Время ожидания ответа модели", "Сколько секунд ждать ответа на один "
                                  "запрос к модели (на сервере без GPU ответ занимает минуты).", 5, 600, "с"),
            "llm_max_tokens": _int(2048, "Длина ответа", "Наибольшее число токенов в ответе модели (сценарии "
                                   "автоматизации длиннее обычного ответа).", 64, 16384),
            "llm_max_rounds": _int(8, "Шагов с инструментами", "Сколько раз за один вопрос модель может обратиться к "
                                   "инструментам (диагностика, документация, данные площадки).", 1, 20),
            "llm_actions": _bool(True, "Предложения изменений", "Ассистент может готовить изменения (действия с ВМ и "
                                 "узлами, повторное применение компонентов, изменение описания площадки, сохранение "
                                 "сценариев автоматизации). Изменение выполняется только после подтверждения "
                                 "сотрудником с нужными правами; всё — в журнале аудита."),
            "llm_mask_addresses": _bool(True, "Маскировать адреса", "Заменять IP-адреса в данных, которые уходят "
                                        "модели, условными обозначениями (обратно — в ответе)."),
            "llm_route_tools": _bool(True, "Только инструменты вопроса", "Передавать модели описания только тех "
                                     "инструментов, что нужны вопросу по его теме (втрое короче запрос: быстрее на "
                                     "сервере без GPU, хватает контекста 8 тыс. токенов). Выключите для модели с "
                                     "большим контекстом, чтобы она видела все инструменты."),
            "llm_rate_per_hour": _int(30, "Запросов в час на пользователя", "Ограничение частоты обращений к "
                                      "ассистенту для одного пользователя.", 1, 1000),
        }),
        "automation": _section("Автоматизация", "Политики действий, предлагаемых DRS и ИИ-аналитикой, и защитные "
                               "ограничения автоматического режима.", {
            "policy_drs_migrate": {"type": "string", "default": "follow-drs", "title": "Живая миграция (DRS)",
                                   "description": "Что делать с рекомендациями DRS. «По уровню DRS»: полная "
                                                  "автоматизация кластера — автоматически, иначе — после "
                                                  "подтверждения.",
                                   "enum": ["follow-drs", "off", "recommend", "approve", "auto"],
                                   "x-enum-titles": {"follow-drs": "по уровню автоматизации DRS", "off": "выключено",
                                                     "recommend": "только рекомендация",
                                                     "approve": "после подтверждения", "auto": "автоматически"}},
            "policy_node_evacuate": {"type": "string", "default": "approve", "title": "Обслуживание узла с эвакуацией",
                                     "description": "Предложение перевести узел в обслуживание (узел в зоне риска "
                                                    "отказа оборудования). Автоматический режим не допускается.",
                                     "enum": ["off", "recommend", "approve"],
                                     "x-enum-titles": {"off": "выключено", "recommend": "только рекомендация",
                                                       "approve": "после подтверждения"}},
            "policy_service_restart": {"type": "string", "default": "auto", "title": "Перезапуск службы узла",
                                       "description": "Перезапуск разрешённых служб узла (агент метрик, экспортёры, "
                                                      "отчёт узла), например когда узел перестал передавать метрики.",
                                       "enum": ["off", "recommend", "approve", "auto"],
                                       "x-enum-titles": {"off": "выключено", "recommend": "только рекомендация",
                                                         "approve": "после подтверждения", "auto": "автоматически"}},
            # stage 16: the actions of the skills of the AI on duty (docs/STAGE16.md §2)
            **{key: {"type": "string", "default": "auto" if meta.get("auto") else "approve",
                     "title": meta["title"],
                     "description": meta["description"],
                     # the risk, a sentence of its own (said on its own in the person's language)
                     "x-note": "Риск низкий: может выполняться автоматически." if meta.get("auto") else
                     "Риск средний: только после подтверждения человеком." if meta.get("risk") == "medium" else
                     "Риск высокий: только после подтверждения человеком.",
                     "enum": ["off", "recommend", "approve", "auto"] if meta.get("auto") else
                     ["off", "recommend", "approve"],
                     "x-enum-titles": {"off": "выключено", "recommend": "только рекомендация",
                                       "approve": "после подтверждения", "auto": "автоматически"}}
               for key, meta in _skill_policies().items()},
            "max_per_hour": _int(6, "Автоматических действий в час", "Не больше стольких автоматических действий в "
                                 "час на кластер.", 1, 100),
            "cooldown_min": _int(30, "Пауза для объекта", "Сколько минут после действия с объектом (ВМ, узел, "
                                 "служба) следующее действие с ним не выполняется.", 0, 1440, "мин"),
            "dry_run": _bool(False, "Пробный режим", "Автоматические действия только записываются в журнал и не "
                             "выполняются."),
            "window_enabled": _bool(False, "Окно обслуживания", "Автоматические действия — только в окно "
                                    "обслуживания (подтверждённые человеком — в любое время)."),
            "window_days": {"type": "string", "default": "1,2,3,4,5,6,7", "title": "Дни окна",
                            "description": "Дни недели через запятую: 1 — понедельник … 7 — воскресенье.",
                            "pattern": r"^[1-7](,[1-7]){0,6}$"},
            "window_start": {"type": "string", "pattern": _TIME_RE, "default": "00:00", "title": "Начало окна",
                             "description": "Местное время ЧЧ:ММ."},
            "window_end": {"type": "string", "pattern": _TIME_RE, "default": "23:59", "title": "Конец окна",
                           "description": "Местное время ЧЧ:ММ (меньше начала — окно через полночь)."},
        }),
        # stage 16 (docs/STAGE16.md §2–§3): the AI on duty
        "skills": _section("ИИ-дежурный: навыки", "Навыки восстановления: что делать с оповещениями и находками обхода "
                           "здоровья. Действия идут через автоматизацию с её политиками.", {
            "enabled": _bool(True, "Навыки включены", "Навыки берут оповещения монитора и находки обхода здоровья."),
            "disabled": {"type": "string", "default": "", "maxLength": 1000, "title": "Выключенные навыки",
                         "description": "Идентификаторы навыков через запятую (список — «ИИ-дежурный» → «Навыки»).",
                         "pattern": r"^[a-z0-9, -]*$"},
        }),
        "procedures": _section("ИИ-дежурный: регламенты", "Обход здоровья, утренняя сводка и обзоры по расписанию.",
                               _procedures()),
        "network": _section("Сеть узлов", "Применение изменений сети узла с автоматическим откатом («Сеть» → узел).", {
            "confirm_timeout_s": _int(120, "Окно подтверждения изменения сети узла",
                                      "За это время после применения консоль должна убедиться, что узел отвечает и "
                                      "кластер его видит (на проверку — две трети окна); иначе узел сам вернёт "
                                      "прежнюю сеть. Увеличьте для узлов, где перезагрузка сети идёт долго.",
                                      30, 1800, "с"),
        }),
        # 1.18.0 (docs/STAGE18.md §2.5): the language of the site — of a person who chose none, the thin clients (the
        # VDI API's policy), the bot, SMS and calls
        "ui": _section("Интерфейс", "Язык площадки: консоли (для тех, кто не выбрал свой), тонких клиентов, бота, SMS "
                                    "и звонков.", {
            "language": {"type": "string", "enum": ["auto", "ru", "en", "kk"], "default": "auto",
                         "title": "Язык площадки",
                         "description": "Каждый может выбрать свой язык в профиле; этот — для остальных и для "
                                        "тонких клиентов. «По языку браузера»: консоль — на языке браузера, тонкие "
                                        "клиенты — на выбранном при установке, бот, SMS и звонки — по-русски.",
                         # a language by its own name in every language (i18n.NAMES): no msgids of the catalogues
                         "x-enum-titles": {"auto": "по языку браузера", **LANGUAGE_NAMES}},
        }),
    },
}


# --- helpers ------------------------------------------------------------------------------------

def _path(path: str | os.PathLike | None) -> Path:
    return Path(path or os.environ.get("OZEK_SETTINGS") or DEFAULT_PATH)


def defaults() -> dict:
    return {name: copy.deepcopy(sec["default"]) for name, sec in SCHEMA["properties"].items()}


def merge(base: dict, patch: dict | None) -> dict:
    """Deep merge: dicts are merged recursively, everything else replaces."""
    out = copy.deepcopy(base)
    for k, v in (patch or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _title(path: list) -> str:
    """Russian name of a field from its JSON path (e.g. ["thresholds", "cpu_warn_pct"])."""
    node: Any = SCHEMA
    names = []
    for p in path:
        if isinstance(p, int):
            names.append(f"элемент {p + 1}")
            node = node.get("items", {}) if isinstance(node, dict) else {}
            continue
        node = (node.get("properties") or {}).get(p, {}) if isinstance(node, dict) else {}
        names.append(node.get("title") or str(p))
    return " → ".join(names) or "настройки"


def _message(err: jsonschema.ValidationError) -> str:
    v = err.validator
    where = _title(list(err.absolute_path))
    if v == "type":
        kinds = {"integer": "целым числом", "number": "числом", "boolean": "да/нет (true/false)",
                 "string": "строкой", "array": "списком", "object": "разделом (словарём)"}
        want = err.validator_value if isinstance(err.validator_value, str) else err.validator_value[0]
        what = kinds.get(want, want)                    # a msgid: said in its turn under this name
        return f"{where}: значение должно быть {what}"
    if v == "minimum":
        return f"{where}: значение должно быть не меньше {err.validator_value}"
    if v == "maximum":
        return f"{where}: значение должно быть не больше {err.validator_value}"
    if v == "enum":
        return f"{where}: допустимые значения — {', '.join(map(str, err.validator_value))}"
    if v == "pattern" and err.schema.get("writeOnly"):
        # 1.37.0: a secret's value typed wrong is never said back (the API keeps a refused answer a day)
        return f"{where}: неверный формат значения"
    if v == "pattern":
        # i18n: data — the field's title, matched, not shown
        if where.endswith("Время формирования"):
            return f"{where}: укажите время в формате ЧЧ:ММ (например, 07:00)"
        # i18n: data — a word of the field's title, matched, not shown
        if "веб-хука" in where:
            return f"{where}: нужен адрес https://… (http:// — только для 127.0.0.1/localhost)"
        # i18n: data — a word of the field's title, matched, not shown
        if "почты" in where:
            return f"{where}: неверный адрес электронной почты «{err.instance}»"
        return f"{where}: неверный формат значения «{err.instance}»"
    if v == "additionalProperties":
        extra = sorted(set(err.instance) - set(err.schema.get("properties", {})))
        return f"{where}: неизвестные параметры: {', '.join(extra)}"
    if v == "maxLength":
        return f"{where}: слишком длинное значение (не более {err.validator_value} символов)"
    if v == "maxItems":
        return f"{where}: не более {err.validator_value} элементов"
    if v == "uniqueItems":
        return f"{where}: значения не должны повторяться"
    return f"{where}: недопустимое значение"


def validate(data: Any) -> list[str]:
    """Russian error messages, [] if valid. Partial data is allowed (missing keys take defaults)."""
    if not isinstance(data, dict):
        return ["настройки должны быть YAML-объектом (словарём)"]
    validator = strict_validator(SCHEMA)
    errors = [_message(e) for e in sorted(validator.iter_errors(data), key=lambda e: list(map(str, e.absolute_path)))]
    if errors:
        return errors
    full = merge(defaults(), data)
    th = full["thresholds"]
    if th["storage_warn_pct"] >= th["storage_crit_pct"]:
        errors.append("Пороги оповещений: порог предупреждения для хранилища должен быть меньше критичного")
    if th["rootfs_warn_pct"] >= th["rootfs_crit_pct"]:
        errors.append("Пороги оповещений: порог предупреждения для корневого раздела должен быть меньше критичного")
    mon = full["monitor"]
    if mon["retention_rollup_days"] < mon["retention_raw_days"]:
        errors.append("Мониторинг: почасовые метрики должны храниться не меньше подробных")
    if 0 < mon["checks_interval_min"] < 5:
        errors.append("Мониторинг: интервал периодических проверок — не меньше 5 минут (или 0 — выключено)")
    from .channels import mail as mail_mod
    why = mail_mod.check(full["notify"])
    if why:
        errors.append(f"Уведомления: {why}")
    tg = full["telegram"]
    tg_mod = ext.module("ozek.channels.telegram")     # Telegram: a closed module (docs/STAGE17.md §4)
    for why in ((tg_mod.check_api_url(tg["api_url"]), tg_mod.check_proxy(tg["proxy"])) if tg_mod else ()):
        if why:
            errors.append(f"Telegram: {why}")
    if (tg["enabled"] or tg["bot"]) and not tg["token"]:
        errors.append("Telegram: укажите токен бота (его выдаёт @BotFather)")
    if tg["enabled"] and not tg["chats"]:
        errors.append("Telegram: укажите хотя бы один чат для уведомлений (свой номер чата бот покажет по /id)")
    if full["notify"]["min_severity"] == "critical" and tg["min_severity"] == "warning" and tg["enabled"]:
        errors.append("Telegram: минимальная важность не может быть ниже общей (Уведомления → Минимальная важность)")
    return errors


def unknown(data: Any) -> list[str]:
    """Names of the parameters this release does not know (``раздел`` or ``раздел.параметр``): a later release wrote
    them, or a typo."""
    if not isinstance(data, dict):
        return []
    out = []
    for sec, val in data.items():
        props = (SCHEMA["properties"].get(sec) or {}).get("properties")
        if props is None:
            out.append(str(sec))
        elif isinstance(val, dict):
            out += [f"{sec}.{k}" for k in val if k not in props]
    return out


def _known(data: dict) -> dict:
    """``data`` without the parameters :func:`unknown` names (a known section of a wrong type stays for validate)."""
    out = {}
    for sec, val in data.items():
        props = (SCHEMA["properties"].get(sec) or {}).get("properties")
        if props is None:
            continue
        out[sec] = {k: v for k, v in val.items() if k in props} if isinstance(val, dict) else val
    return out


def read_file(path: str | os.PathLike | None = None) -> dict:
    """The parameters set in the file, {} without one; ValueError if it cannot be read or is not a YAML mapping.
    A file written in full (1.13.0 and earlier, ``FULL_HEADER``) loses the values that were defaults of those
    releases (``FORMER_DEFAULTS``)."""
    p = _path(path)
    try:
        text = p.read_text("utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"не удалось прочитать файл настроек {p}: {exc.strerror or exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"файл настроек {p}: ошибка YAML: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"файл настроек {p}: настройки должны быть YAML-объектом (словарём)")
    if text.startswith(FULL_HEADER):
        for (sec, name), olds in FORMER_DEFAULTS.items():
            sect = data.get(sec)
            if isinstance(sect, dict) and name in sect and any(sect[name] == o and type(sect[name]) is type(o)
                                                               for o in olds):
                del sect[name]
    return data


def load(path: str | os.PathLike | None = None) -> dict:
    """Defaults deep-merged with the file. Invalid file → ValueError with Russian messages. Parameters this release
    does not know are left out (a warning in the log): after a rollback a later release's file still works."""
    p = _path(path)
    data = read_file(p)
    extra = unknown(data)
    if extra:
        log.warning("файл настроек %s: параметры, неизвестные этому выпуску, не используются: %s", p,
                    ", ".join(extra))
    data = _known(data)
    errors = validate(data)
    if errors:
        raise ValueError(f"файл настроек {p} содержит ошибки:\n" + "\n".join(f"  - {e}" for e in errors))
    return merge(defaults(), data)


def changed(data: dict) -> dict:
    """The parameters of ``data`` that differ from the defaults, by section (empty sections left out)."""
    base = defaults()
    out: dict = {}
    for sec, val in data.items():
        if not isinstance(val, dict) or not isinstance(base.get(sec), dict):
            out[sec] = copy.deepcopy(val)
            continue
        diff = {k: copy.deepcopy(v) for k, v in val.items()
                if k not in base[sec] or v != base[sec][k] or type(v) is not type(base[sec][k])}
        if diff:
            out[sec] = diff
    return out


def save(data: dict, path: str | os.PathLike | None = None) -> None:
    """Validate (ValueError), write atomically with mode 0600 and keep the previous file as <path>.bak. Only the
    parameters that differ from the defaults are written; those this release does not know are kept as they are."""
    known = _known(data)
    errors = validate(known)
    if errors:
        raise ValueError("настройки содержат ошибки:\n" + "\n".join(f"  - {e}" for e in errors))
    p = _path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    out = changed(merge(defaults(), known))
    for name in unknown(data):
        sec, _, key = name.partition(".")
        if key:
            out.setdefault(sec, {})[key] = copy.deepcopy(data[sec][key])
        else:
            out[sec] = copy.deepcopy(data[sec])
    text = HEADER + (yaml.safe_dump(out, sort_keys=False, allow_unicode=True) if out else "")
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".ozek.", suffix=".yaml")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(text)
        if p.exists():
            bak = p.with_name(p.name + ".bak")
            fdb = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fdb, "wb") as fh:
                os.fchmod(fh.fileno(), 0o600)
                fh.write(p.read_bytes())
        from tulpar import durable
        durable.replace(tmp, p)                     # VD/BUG-04
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def public(data: dict) -> dict:
    """Copy safe to show: write-only (secret) fields replaced by a mask when set."""
    out = copy.deepcopy(data)
    for sec_name, sec in SCHEMA["properties"].items():
        for key, prop in sec["properties"].items():
            if prop.get("writeOnly") and isinstance(out.get(sec_name), dict) and out[sec_name].get(key):
                out[sec_name][key] = SECRET_MASK
    return out


def secret_keys() -> list[str]:
    """Dotted names of write-only fields (e.g. ``notify.webhook_token``)."""
    return [f"{s}.{k}" for s, sec in SCHEMA["properties"].items() for k, p in sec["properties"].items()
            if p.get("writeOnly")]


def fields() -> list[dict]:
    """Flat field list for docs/CLI: [{"key", "section", "title", "description", "default", "type"}]."""
    out = []
    for s, sec in SCHEMA["properties"].items():
        for k, p in sec["properties"].items():
            out.append({"key": f"{s}.{k}", "section": sec["title"], "title": p["title"],
                        "description": p["description"], "default": p["default"], "type": p["type"],
                        "unit": p.get("x-unit", ""), "secret": bool(p.get("writeOnly"))})
    return out


def parse_assignment(text: str) -> tuple[str, Any]:
    """``"thresholds.cpu_warn_pct=85"`` → ("thresholds.cpu_warn_pct", 85). Values are YAML scalars/lists."""
    if "=" not in text:
        raise ValueError("ожидается запись вида раздел.параметр=значение")
    key, raw = text.split("=", 1)
    key = key.strip()
    if not re.fullmatch(r"[a-z_]+\.[a-z_]+", key):
        raise ValueError(f"неверное имя параметра «{key}» (ожидается раздел.параметр)")
    sec, name = key.split(".")
    prop = (SCHEMA["properties"].get(sec) or {}).get("properties", {}).get(name)
    if prop is None:
        raise ValueError(f"неизвестный параметр «{key}»")
    if prop["type"] == "string":
        return key, raw
    if prop["type"] == "array" and (prop.get("items") or {}).get("type") == "string":
        return key, _string_list(raw)
    try:
        value = yaml.safe_load(raw) if raw.strip() else ([] if prop["type"] == "array" else None)
    except yaml.YAMLError as exc:
        raise ValueError(f"не удалось разобрать значение «{raw}»") from exc
    if prop["type"] == "array" and isinstance(value, str):
        value = [x.strip() for x in value.split(",") if x.strip()]
    return key, value


def _string_list(raw: str) -> list[str]:
    """A list of strings as an operator types it: «a,b», «-1001234», «["09:00", "18:00"]», «[09:00, 18:00]» — never
    through YAML's scalars (it reads «09:00» as 540 and «-1001234» as a number)."""
    r = raw.strip()
    if r.startswith("[") and r.endswith("]"):
        try:
            got = json.loads(r)
        except ValueError:
            got = None
        if isinstance(got, list):
            return [x if isinstance(x, str) else json.dumps(x) if isinstance(x, (dict, list)) else str(x) for x in got]
        r = r[1:-1]
    return [x.strip().strip("'\"").strip() for x in r.split(",") if x.strip().strip("'\"").strip()]


def set_value(data: dict, key: str, value: Any) -> dict:
    sec, name = key.split(".", 1)
    out = copy.deepcopy(data)
    out.setdefault(sec, {})[name] = value
    return out
