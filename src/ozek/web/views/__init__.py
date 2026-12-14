# SPDX-License-Identifier: BUSL-1.1
"""Page handlers of the Ozek console."""

from __future__ import annotations

import logging

from tulpar import ext

log = logging.getLogger("ozek.web")
MODULES = [
    "dashboard",
    "components",
    "jobs",
    "journal",
    "monitoring",
    "alerts",
    "reports",
    "settings",
    "help",
    "guide",            # 1.40.0: the administrator's guide (docs/superpowers/specs/2026-12-08-admin-guide-design.md)
    "site",
    "topology",
    "availability",
    "hardware",
    "racks",            # 1.52.0: «Стойки» (docs/superpowers/specs/2026-12-09-device-visualization-design.md)
    "san",
    "hoststore",
    "fabric",
    "k8s",
    "security",
    "pve",
    "pve_backups",
    "pools",
    "inventory",
    "console",
    "tuning",
    "migration",        # 1.45.0: the migrator's groups (docs/STAGE45.md); 1.51.0: the wizard is its step
    "wizard",
    "quickstart",
    "metrics",
    "ai",
    "ai_duty",
    "drs",
    "automation",
    "provision",
    "vdi",
    "vdi_stations",
    "vdi_clients",
    "vdi_portal",
    "vdi_api",
    "backup",
    "services",
    "cm_ansible",
    "cm_puppet",
    "cm_jenkins",
    "network",
    "ipam",
    "apps",
    "notify",
    "oncall",
    "licence",
    "gsm",
    "frame",            # 1.18.0: the tree, the panel of recent tasks and alarms, search, «Действия» (STAGE18 §3)
    "moved",            # 1.18.0: ПСИ, «Обновления», «О продукте» — in the service console (STAGE18 §6)
    "objects",          # 1.18.0: the pages of a cluster and of a site (STAGE18 §3)
    "clusterpower",     # 1.56.0: «Питание» of a cluster — its power-off and start in order
    "controllers",      # 1.20.0: the multi-controller (STAGE20 §6)
    "iac_mirror",       # 1.31.0: the Terraform/OpenTofu provider's mirror (STAGE31)
]


def routes() -> list:
    """The routes of every page module this installation has: the pages of a closed module that is not installed
    (the free edition built from the published source, docs/STAGE17.md §4) are simply not there."""
    out: list = []
    for name in MODULES:
        try:
            mod = ext.module(f"{__name__}.{name}")
        except Exception:  # noqa: BLE001 - one broken page must not take the whole console down
            log.exception("page module %s unavailable", name)
            continue
        if mod is not None:
            out += mod.routes()
    return out
