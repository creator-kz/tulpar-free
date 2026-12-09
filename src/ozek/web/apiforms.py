# SPDX-License-Identifier: BUSL-1.1
"""The console's forms as clients of the integration API (1.33.0 VDI, 1.34.0 shared by Kubernetes, services, SAN and
tuning): a change as the person, through ``apiclient.change`` — the API's refusal in its words on the page the form
came from; the API's service down — the same core in the console (``via: console-local``), with its note."""
from __future__ import annotations

from aiohttp import web

from .. import guestref


async def call(request: web.Request, method: str, path: str, body: dict | None = None, *, back: str,
               params: dict | None = None, what: str = "", words: dict[str, str] | None = None,
               names: dict[int, str] | None = None, timeout: float | None = None,
               headers: dict[str, str] | None = None, here: bool = False) -> dict:
    """A change through the integration API as the person → its answer. A refusal — the API's words on ``back``
    (``what`` «save» — «Не сохранено: …», «codes» — «Коды не созданы: …», «san-lun», «san-iscsi» — the SAN forms';
    ``words`` — the console's own words for a
    problem's code; ``names`` — VMs by their names), 403 but the licence's — the console's 403 page; the API down —
    the same core here, with its note; ``here`` — run here at once (a body larger than the service takes)."""
    from . import apiclient, render  # here, not at import: render's menu imports the views that import it
    try:
        _status, got, note = await apiclient.change(request, method, path, body, params=params, timeout=timeout,
                                                    headers=headers, here=here)
    except apiclient.ApiProblem as p:
        if p.status == 403 and p.code != "licence":
            raise web.HTTPForbidden(text=p.detail) from None
        exc = guestref.humanize((words or {}).get(p.code, p.detail), names or {})   # «exc»: the forms' own messages
        if what == "save":
            exc = f"Не сохранено: {exc}"
        elif what == "codes":
            exc = f"Коды не созданы: {exc}"
        elif what == "san-lun":                   # 1.34.0: the SAN forms' own words
            exc = f"LUN не добавлен в seed: {exc}"
        elif what == "san-iscsi":
            exc = f"Цель не добавлена в seed: {exc}"
        render.flash(request, "err", exc)
        raise web.HTTPFound(back) from None
    if note:
        render.flash(request, "warn", note)
    for n in got.get("notes") or []:
        render.flash(request, "warn", str(n))
    return got
