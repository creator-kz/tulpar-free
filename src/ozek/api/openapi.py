# SPDX-License-Identifier: BUSL-1.1
"""The OpenAPI 3.1 document of the integration API, made from the operations themselves (``ops.REGISTRY``): their
paths and parameters, the privilege each needs (``x-privilege``), the schema of each answer and the RFC 9457 problem
of every refusal. Served at ``GET /api/v1/openapi.json`` to anyone (it holds no secret) in the caller's language, and in
the console («Справка → API»)."""
from __future__ import annotations

from aiohttp import web

from .. import __version__, i18n
from ..security import rbac
from . import ops, problems
from .ops import operation

PROBLEM = {"type": "object", "required": ["type", "title", "status"], "properties": {
    "type": {"type": "string", "description": "urn:tulpar:problem:<код>"}, "title": {"type": "string"},
    "status": {"type": "integer"}, "detail": {"type": "string"}}}
DESCRIPTION = ("Интеграционный API Tulpar VE: чтение ресурсов, события, подписки, метрики, управление ВМ и "
               "контейнерами, приложения API. Вход: POST /session (человек — учётная запись консоли, приложение — имя "
               "и секрет) → токен Bearer; приложение может передавать имя и секрет в Basic. Права — привилегии "
               "операций в областях (x-privilege у каждой операции); отказ — задача RFC 9457 "
               "(application/problem+json). Изменение, запустившее задачу EVI, — 202 и Location задачи; "
               "Idempotency-Key — тот же ответ на повтор 24 часа; dry_run — план без изменений; If-Match — ETag "
               "конфигурации.")
STATUS_TEXT = {200: "Ответ", 201: "Создано", 202: "Принято", 204: "Без тела ответа"}
TASK_TEXT = {"200": "Выполнено сразу", "202": "Запущена задача EVI: Location — её адрес /api/v1/tasks/<id>"}
PROBLEM_TEXT = {
    "400": "Запрос не по правилам (тело, параметры, значения)",
    "401": "Нет входа или он недействителен",
    "403": "Нет права (или адрес вызывающего не разрешён)",
    "404": "Нет такого объекта или он вне ваших областей",
    "409": "Отказ по состоянию объекта, квоте или политике; запрос с этим ключом ещё выполняется",
    "412": "Конфигурацию изменили после чтения (If-Match)",
    "422": "Idempotency-Key уже дан другому запросу",
    "429": "Превышен лимит приложения (Retry-After — когда повторить)",
    "503": "EVI или журнал аудита недоступны",
}


def _registered() -> list[ops.Operation]:
    from . import app  # noqa: F401 - the application imports every module of operations
    return list(ops.REGISTRY)


def _params(op: ops.Operation) -> list[dict]:
    out = [{"name": seg.strip("{}"), "in": "path", "required": True, "schema": {"type": "string"}}
           for seg in op.path.split("/") if seg.startswith("{") and seg.endswith("}")]
    if op.method == "GET" or op.raw_body:      # 1.26.0: a body that is a file — its parameters in the query
        out += [{"name": name, "in": "query", "required": False, "schema": schema}
                for name, schema in op.params.items()]
    if op.dry_run:              # the changes' runner: a dry run, a key of the request
        out += [{"name": "dry_run", "in": "query", "required": False, "schema": {"type": "boolean"},
                 "description": i18n.t("Пробный прогон: план вызовов EVI, ничего не меняется")},
                {"name": "Idempotency-Key", "in": "header", "required": False,
                 "schema": {"type": "string", "minLength": 1, "maxLength": 255},
                 "description": i18n.t("Ключ запроса: повтор с ним 24 часа получает тот же ответ")}]
    if op.if_match:
        out.append({"name": "If-Match", "in": "header", "required": False, "schema": {"type": "string"},
                    "description": i18n.t("ETag объекта (из его чтения) в кавычках или *: другой — 412")})
    return out


def _operation(op: ops.Operation) -> dict:
    tag = op.path.split("/")[1] if op.path else "api"
    o: dict = {"operationId": op.id, "summary": i18n.t(op.summary), "tags": [tag], "x-privilege": op.privilege,
               "x-kind": op.kind}
    if op.privilege:
        o["description"] = i18n.t("Право: «{title}» ({privilege})").format(title=i18n.t(rbac.title(op.privilege)),
                                                                          privilege=op.privilege)
    params = _params(op)
    if params:
        o["parameters"] = params
    if op.raw_body:                              # 1.26.0: the body is the file itself (an upload), streamed
        o["requestBody"] = {"required": True, "content": {op.raw_body: {"schema": {"type": "string",
                                                                                   "format": "binary"}}}}
    elif op.body is not None:
        o["requestBody"] = {"required": bool(op.body.get("required") or op.body.get("minProperties")),
                            "content": {"application/json": {"schema": op.body}}}
    elif op.method in ("POST", "PUT", "PATCH") and op.params:
        o["requestBody"] = {"required": True, "content": {"application/json": {"schema": {
            "type": "object", "properties": dict(op.params)}}}}
    ok: dict = {"description": i18n.t(STATUS_TEXT.get(op.status, "Ответ"))}
    if op.status != 204:
        ok["content"] = {op.media: {"schema": dict(op.response) or {}}}
    if op.etag or "cursor" in op.params:       # 1.31.0: the ETag a change's If-Match takes; a list's for 304
        ok["headers"] = {"ETag": {"description": i18n.t("ETag: If-Match изменений объекта; у списка — If-None-Match"),
                                  "schema": {"type": "string"}}}
    responses = {str(op.status): ok}
    if "task" in (op.response.get("properties") or {}):     # done at once, or a task of EVI started
        for code, text in TASK_TEXT.items():
            responses[code] = {"description": i18n.t(text), "content": {op.media: {"schema": dict(op.response)}}}
        responses["202"]["headers"] = {"Location": {"description": i18n.t("Адрес задачи"),
                                                    "schema": {"type": "string"}}}
    if "cursor" in op.params:
        responses["304"] = {"description": i18n.t("Не изменилось (If-None-Match)")}
    problem = {"content": {problems.CONTENT_TYPE: {"schema": {"$ref": "#/components/schemas/Problem"}}}}
    if op.change:                # the refusals a change may meet, each named
        codes = ["400", "401", "403", "409", "429", "503"]
        if op.kind == "object":
            codes.append("404")
        if op.if_match:
            codes.append("412")
        if op.dry_run:
            codes.append("422")
        for code in sorted(codes):
            responses[code] = {"description": i18n.t(PROBLEM_TEXT[code]), **problem}
    responses["4XX"] = {"description": i18n.t("Отказ: задача RFC 9457"), **problem}
    responses["5XX"] = {"description": i18n.t("Сбой: задача RFC 9457"), **problem}
    o["responses"] = responses
    if op.kind == "public":
        o["security"] = []
    return o


def document(version: str) -> dict:
    """The document, its texts in the current language (``i18n.use``)."""
    paths: dict[str, dict] = {}
    for op in _registered():
        paths.setdefault(op.path or "/", {})[op.method.lower()] = _operation(op)
    return {
        "openapi": "3.1.0",
        "info": {"title": "Tulpar VE API", "version": version, "description": i18n.t(DESCRIPTION)},
        "servers": [{"url": "/api/v1"}],
        "security": [{"bearer": []}, {"basic": []}],
        "components": {"securitySchemes": {
            "bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "tlp1"},
            "basic": {"type": "http", "scheme": "basic", "description": i18n.t("Только приложения: имя и секрет")}},
            "schemas": {"Problem": PROBLEM}},
        "paths": dict(sorted(paths.items())),
    }


def operations() -> list[dict]:
    """The operations for the console's help page: method, path, privilege and its title, summary."""
    return [{"id": op.id, "method": op.method, "path": "/api/v1" + op.path, "privilege": op.privilege,
             "privilege_title": rbac.title(op.privilege) if op.privilege else None, "summary": op.summary,
             "kind": op.kind, "change": op.change}
            for op in sorted(_registered(), key=lambda o: (o.path, o.method))]


@operation("GET", "/openapi.json", id="openapi.get", privilege=None, kind="public", audited=False,
           summary="Документ OpenAPI 3.1 этого API",
           response={"type": "object", "required": ["openapi", "info", "paths"]})
async def openapi_get(request: web.Request, call) -> dict:
    with i18n.use(problems.language(request)):
        return document(__version__)
