# SPDX-License-Identifier: BUSL-1.1
"""Is this node a standby of the multi-controller (docs/STAGE20.md §2)? Its copy of the controller's state is a replica
the active overwrites: the core writes nothing into it there — the security journal first of all. Without the
multi-controller (no ``/etc/tulpar/controller-ha``) a node is never a standby: the console's node is the controller, as
up to 1.19.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

MARKER = Path(os.environ.get("TULPAR_CONTROLLER_HA", "/etc/tulpar/controller-ha"))
STATUS = Path(os.environ.get("TULPAR_CONTROLLER_STATUS", "/etc/pve/tulpar/controller.json"))   # the election's
ROLE_FILE = Path(os.environ.get("TULPAR_CONTROLLER_ROLE", "/run/tulpar/controller-role"))   # the manager writes it


def info(marker: Path | None = None) -> dict:
    """What the role controller_ha wrote into the mark (its model's ``controller_ha``: the console's ``address``,
    ``prefix``, ``bridge``, the candidates, the console's ``names`` and ``ips``); {} without the multi-controller."""
    try:
        data = json.loads((marker or MARKER).read_text("utf-8") or "{}")
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def console_ip(cfg: dict) -> str:
    """The address of the console in a resolved model: the floating one with the multi-controller, else the address
    of the controller's node."""
    hac = cfg.get("controller_ha") or {}
    if hac.get("enabled") and hac.get("address"):
        return str(hac["address"])
    return next(n["ip"] for n in cfg["nodes"] if n["name"] == cfg["controller"])


def active() -> str | None:
    """The node the election made active (``/etc/pve/tulpar/controller.json``); None before the first election or
    when the cluster's file system does not read."""
    try:
        data = json.loads(STATUS.read_text("utf-8"))
    except (OSError, ValueError):
        return None
    return str(data["active"]) if isinstance(data, dict) and data.get("active") else None


def runtime(config: dict) -> dict:
    """The model as the controller's work sees it (a deployment, the console, the update of the site): with the
    multi-controller ``controller`` is the active node and ``controller_seed`` the seed's; what the seed placed on its
    node (the nodes' flag ``controller``) stays there. As it is without the multi-controller, before the first
    election, or when the active node is no candidate of this model (:func:`refusal` says so)."""
    hac = config.get("controller_ha") or {}
    if not hac.get("enabled"):
        return config
    act = active()
    if not act or act == config.get("controller") or act not in (hac.get("nodes") or []):
        return config
    return {**config, "controller": act, "controller_seed": config.get("controller")}


def refusal(config: dict) -> str | None:
    """Why the controller's work may not run with this model, said; None — it may. The active node must be the one
    the model calls the controller: a candidate of its controller_ha, or — the multi-controller switched off or never
    switched on — the seed's controller (whose state is no replica)."""
    act = active() if MARKER.exists() else None
    if not act:
        return None
    hac = config.get("controller_ha") or {}
    seed = config.get("controller_seed") or config.get("controller")
    if hac.get("enabled") and act not in (hac.get("nodes") or []):
        return (f"активный контроллер — {act}, а его нет среди controller_ha.nodes: сначала передайте роль "
                f"кандидату (tulpar controller handover <узел>)")
    if not hac.get("enabled") and act != seed:
        return (f"мультиконтроллер выключается, а активный контроллер — {act}, не узел controller: true ({seed}): "
                f"сначала передайте ему роль (tulpar controller handover {seed})")
    return None


def standby() -> bool:
    """A candidate whose manager does not say «active» — a stopped manager too: the services stop with it."""
    if not MARKER.exists():
        return False
    try:
        return ROLE_FILE.read_text().strip() != "active"
    except OSError:
        return True
