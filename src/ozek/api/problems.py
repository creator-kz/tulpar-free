# SPDX-License-Identifier: BUSL-1.1
"""Errors of the integration API as RFC 9457 problems: ``application/problem+json`` with ``type``
(``urn:tulpar:problem:<code>``), ``title``, ``status``, ``detail`` — in the language of ``Accept-Language`` (Russian,
English, Kazakh; Russian when none of them) — and the fields a problem adds (a challenge, the limits)."""
from __future__ import annotations

from aiohttp import web

from .. import i18n

TYPE = "urn:tulpar:problem:"
CONTENT_TYPE = "application/problem+json"

# code → title (a msgid); the status is the problem's own
TITLES: dict[str, str] = {
    "unauthenticated": "Нужен вход",
    "bad-credentials": "Неверные учётные данные",
    "malformed": "Токен не по правилам",
    "token-expired": "Срок токена истёк",
    "revoked": "Токен отозван",
    "sign-in-too-old": "Вход старше 12 часов",
    "second-factor-required": "Нужен код второго фактора",
    "challenge-expired": "Время ввода кода истекло",
    "session-ended": "Сеанс завершён",
    "certificate-required": "Нужен сертификат клиента",
    "app-disabled": "Приложение отключено",
    "app-expired": "Срок приложения кончился",
    "forbidden": "Нет права",
    "no-roles": "Нет ролей",
    "source-not-allowed": "Адрес не допущен к API",
    "not-found": "Не найдено",
    "method-not-allowed": "Метод не разрешён",
    "bad-request": "Запрос не по правилам",
    "payload-too-large": "Тело запроса слишком велико",
    "too-many-attempts": "Слишком много попыток",
    "too-many-streams": "Слишком много потоков",
    "too-many-subscriptions": "Слишком много подписок",
    "bad-url": "Адрес не годится",
    "metrics-unavailable": "Хранилище метрик недоступно",
    "monitor-unavailable": "Мониторинг недоступен",
    "auth-unavailable": "Служба аутентификации недоступна",
    "audit-unavailable": "Журнал аудита недоступен",
    "internal": "Внутренняя ошибка",
    # lists (ozek.api.query)
    "bad-filter": "Фильтр не по правилам",
    "bad-field": "Нет такого поля",
    "bad-sort": "Сортировка не по правилам",
    "bad-limit": "Размер страницы не по правилам",
    "bad-cursor": "Курсор не от этой выборки",
    # changes (1.25.0, ozek.api.changes, ozek.guests)
    "invalid": "Недопустимое значение",
    "conflict": "Состояние объекта не позволяет",
    "exists": "Объект с таким именем уже есть",        # 1.31.0 (IaC): a create that would take another's name
    "quota-exceeded": "Квота пула не позволяет",
    "precondition-failed": "Объект изменён с тех пор, как его прочитали",
    "idempotency-in-progress": "Запрос с этим ключом ещё выполняется",
    "idempotency-key-reused": "Ключ уже дан другому запросу",
    "rate-limited": "Слишком много запросов",
    "too-many-tasks": "Слишком много заданий",
    "evi-unavailable": "EVI недоступен",
    "cluster-not-ready": "Кластер ещё не готов",     # 1.39.0: no service token yet (not deployed), not described
    "console-unavailable": "Консоль недоступна",     # 1.33.0: VDI's operations run in the console's process
    "console-timeout": "Консоль не ответила вовремя",  # taken, not answered: the change may have been made
    "busy": "Выполняется задание платформы",          # 1.34.0: one platform job at a time — Retry-After
    "vdi-unavailable": "VDI недоступен",              # 1.33.0: the console's VDI service is not running
    "upstream": "Сервер сервиса отказал",               # 1.35.0: Jenkins or Puppet refused a change, in its words
    "licence": "Не позволяет лицензия площадки",
}
WWW_AUTHENTICATE = 'Bearer realm="tulpar", Basic realm="tulpar"'


class Problem(Exception):
    """A refusal of the API: ``status``, ``code`` (a key of :data:`TITLES`), a Russian ``detail`` and extra fields."""

    def __init__(self, status: int, code: str, detail: str, *, headers: dict[str, str] | None = None, **extra):
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.headers = dict(headers or {})
        self.extra = extra


def of_refused(exc) -> Problem:
    """A core's refusal (``ozek.guests.core.Refused``) as the API answers it: its ``retry_after`` (a busy platform,
    1.34.0) — the header ``Retry-After``, not a field."""
    extra = dict(exc.extra or {})
    after = extra.pop("retry_after", None)
    return Problem(exc.status, exc.code, exc.detail, headers={"Retry-After": str(after)} if after else None, **extra)


def language(request: web.Request) -> str:
    """The first language of ``Accept-Language`` the console speaks (``ru`` otherwise)."""
    head = request.headers.get("Accept-Language", "")
    for part in head.split(",")[:8]:
        tag = part.split(";", 1)[0].strip()
        lang = i18n.norm(tag, default="")
        if lang:
            return lang
    return i18n.SOURCE


def body(request: web.Request, p: Problem) -> dict:
    """The problem as RFC 9457 says it, in the caller's language (a bulk operation's result of one object too)."""
    with i18n.use(language(request)):
        return {"type": TYPE + p.code, "title": i18n.t(TITLES.get(p.code, TITLES["bad-request"])),
                "status": p.status, "detail": i18n.t(p.detail), **p.extra}


def response(request: web.Request, p: Problem) -> web.Response:
    body_ = body(request, p)
    headers = dict(p.headers)
    if p.status == 401 and "WWW-Authenticate" not in headers:
        headers["WWW-Authenticate"] = WWW_AUTHENTICATE
    return web.json_response(body_, status=p.status, headers=headers, content_type=CONTENT_TYPE)


def of_http(exc: web.HTTPException) -> Problem:
    """aiohttp's own refusals (no route, a method, a body over the bound) as problems."""
    headers = {"Allow": exc.headers["Allow"]} if "Allow" in exc.headers else {}
    if exc.status == 404:
        return Problem(404, "not-found", "такого адреса в API нет")
    if exc.status == 405:
        return Problem(405, "method-not-allowed", "этот метод для адреса не разрешён", headers=headers)
    if exc.status == 413:
        return Problem(413, "payload-too-large", "тело запроса больше 64 КиБ")
    return Problem(exc.status if 400 <= exc.status < 500 else 400, "bad-request", "запрос не по правилам")
