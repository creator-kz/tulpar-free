# SPDX-License-Identifier: BUSL-1.1
"""«Питание» of a cluster (1.56.0, ``ozek.power``): the plan of a whole power-off with its form (the cluster's name
typed, a guest's time), the run's steps and log, «Остановить», «Запустить кластер», «Продолжить» a run its runner left
— the changes through the integration API (``clusters.power.*``), the page reads the API's ``GET /clusters/{c}/power``.
The banner of every page while a run is open is :func:`banner` (``data.chrome``)."""
from __future__ import annotations

from typing import Any

from aiohttp import web

from ...power import run as R
from ...security import rbac
from .. import access, data, guestdata, render
from . import objects
from . import pve as pvev

STEPS = {
    "shutdown": [("ha", "HA: остановка ресурсов"), ("guests", "Гости: выключение"), ("ceph", "Ceph: флаги"),
                 ("agents", "Агенты HA"), ("nodes", "Узлы"), ("controller", "Узел консоли")],
    "start": [("nodes", "Узлы и кворум"), ("agents", "Агенты HA"), ("ceph", "Ceph"), ("ha", "HA: состояния"),
              ("guests", "Гости: запуск"), ("checks", "Проверки")],
}
STATE_KIND = {"running": "warn", "off": "warn", "starting": "info", "failed": "err", "cancelled": "warn",
              "done": "ok"}
ACTIONS = ("shutdown", "start", "cancel")


def steps(run: dict | None) -> list[dict]:
    """The run's steps with their state: done, current (failed when the run stopped on it), pending."""
    if not run:
        return []
    mode = "start" if run.get("mode") == "start" else "shutdown"
    rows = STEPS[mode]
    names = [k for k, _t in rows]
    state, phase = run.get("state"), run.get("phase")
    if state == "done" or (state == "off" and not run.get("controller_in")):
        at = len(names)
    elif state == "off":
        at = names.index("controller")
    else:
        at = names.index(phase) if phase in names else 0
    out = []
    for i, (key, title) in enumerate(rows):
        if i < at or (state == "off" and key == "controller" and not run.get("controller_in")):
            st = "done"
        elif i == at:
            st = "failed" if state == "failed" else ("stopped" if state == "cancelled" else "current")
        else:
            st = "pending"
        out.append({"key": key, "title": title, "state": st})
    return out


def banner(request: web.Request) -> dict | None:
    """What every page says while a cluster's run is open (to who may see the cluster)."""
    run = R.load(data.ctx(request).state_dir)
    if not run or run.get("state") not in R.OPEN:
        return None
    cluster = str(run.get("cluster") or "")
    grants = request.get("grants")
    if grants is not None and not grants.allowed("view", rbac.scopes_of(cluster)):
        return None
    state = run["state"]
    text = {"running": f"Кластер {cluster} выключается — ход на странице «Питание» кластера",
            "off": f"Кластер {cluster} выключен консолью — запустите его, когда узлы будут включены",
            "starting": f"Кластер {cluster} запускается — ход на странице «Питание» кластера",
            "failed": f"Прогон кластера {cluster} остановлен отказом — откройте страницу «Питание» кластера",
            "cancelled": f"Выключение кластера {cluster} остановлено — запустите кластер, чтобы вернуть выключенное",
            }[state]
    return {"kind": STATE_KIND[state], "text": text, "href": f"/clusters/{cluster}/power"}


async def page(request: web.Request) -> web.Response:
    cfg = data.model(request)[0]
    name = request.match_info["cluster"]
    cl = objects._cluster_or_404(cfg, name)
    if not objects._sees_cluster(request, cfg, cl):
        raise web.HTTPForbidden(text="Недостаточно прав: «Просмотр» для этого кластера.")
    st, error = await guestdata.soft(request, f"/clusters/{name}/power")
    st = st or {}
    run = st.get("run")
    ctx: dict[str, Any] = {"cl": cl, "tab": "power", "st": st, "run": run, "plan": st.get("plan"), "error": error,
                           "steps": steps(run), "kinds": STATE_KIND, "words": R.STATE_WORDS,
                           "cancellable": bool(run and run.get("mode") == "shutdown"
                                               and run.get("state") in ("running", "failed")
                                               and run.get("phase") in R.CANCELLABLE),
                           "log": list(reversed((run or {}).get("log") or []))[:60],
                           "t_min": R.GUEST_TIMEOUT_MIN, "t_max": R.GUEST_TIMEOUT_MAX,
                           "t_default": R.GUEST_TIMEOUT_DEFAULT}
    return render.page(request, "cluster_power.html", title=f"Кластер {name}: питание", active="topology", **ctx)


async def change(request: web.Request) -> web.Response:
    """A power-off, a start or a stop — through the API's operation (its privilege, its journal)."""
    cfg = data.model(request)[0]
    name, action = request.match_info["cluster"], request.match_info["action"]
    objects._cluster_or_404(cfg, name)
    if action not in ACTIONS:
        raise web.HTTPNotFound(text="нет такого действия")
    form = await request.post()
    body: dict[str, Any] = {}
    if action == "shutdown":
        body["confirm"] = str(form.get("confirm", ""))
        raw = str(form.get("guest_timeout", "") or "").strip()
        body["guest_timeout"] = int(raw) if raw.isdigit() else (R.GUEST_TIMEOUT_DEFAULT if not raw else -1)
    back = f"/clusters/{name}/power"
    raise await pvev._api_change(request, name, "POST", f"/clusters/{name}/power/{action}", body, form=form,
                                 back=back)


def routes() -> list:
    access.register("R", "view", "/clusters/{cluster}/power")
    access.SITE_CHECKED.add("/clusters/{cluster}/power")     # a user of a site of the cluster: the handler decides
    access.register("W", "cluster.power", "/clusters/{cluster}/power/{action}")
    access.THROUGH_API.add("/clusters/{cluster}/power/{action}")
    return [web.get("/clusters/{cluster}/power", page), web.post("/clusters/{cluster}/power/{action}", change)]
