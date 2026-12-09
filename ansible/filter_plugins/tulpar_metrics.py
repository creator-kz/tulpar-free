# SPDX-License-Identifier: BUSL-1.1
"""Filters of the metrics platform (ansible/roles/metrics, docs/STAGE6.md §1).

Self-contained (Ansible may run in its own virtualenv): ``tulpar_metrics_doc`` must stay equal to
``tulpar.metrics.cluster_doc`` — a unit test compares them.
"""
from __future__ import annotations

DOC_VERSION = 1
VMAUTH_PORT = 8427
AGENT_USER = "tulpar-agent"
# volume estimate: series of one node (node exporter, collectors, ~20 guests of the PVE push), bytes per sample on
# disk (VictoriaMetrics compresses to well under one byte; one byte leaves room), index and merge overhead
SERIES_PER_NODE = 6000
BYTES_PER_SAMPLE = 1.0
OVERHEAD = 1.1


def tulpar_metrics_doc(model: dict, cluster: str, secrets: dict) -> dict:
    """The cluster document of /etc/pve/priv/tulpar/metrics.json (see tulpar.metrics.cluster_doc)."""
    m = (model.get("components") or {}).get("metrics") or {}
    by_name = {n["name"]: n for n in model.get("nodes") or []}
    tsdb = [t for t in m.get("tsdb_nodes") or [] if t in by_name]
    return {
        "version": DOC_VERSION,
        "installation": (model.get("site") or {}).get("name"),
        "cluster": cluster,
        "nodes": {n["name"]: {"site": n.get("site") or "default"} for n in model.get("nodes") or []
                  if n.get("cluster") == cluster},
        "urls": [f"https://{by_name[t]['ip']}:{VMAUTH_PORT}/api/v1/write" for t in tsdb],
        "tsdb_nodes": tsdb,
        "user": AGENT_USER,
        "password": (secrets or {}).get("metrics_agent_password") or "",
        "ca_pem": ((secrets or {}).get("ca_cert_pem") or "").strip() + "\n",
        "interval_s": int(m.get("interval_s") or 30),
        "queue_max_mb": int(m.get("queue_max_mb") or 1024),
    }


def tulpar_metrics_estimate(model: dict) -> int:
    """Bytes the TSDB needs for the retention of the whole site (every replica keeps everything)."""
    m = (model.get("components") or {}).get("metrics") or {}
    nodes = len(model.get("nodes") or [])
    per_day = 86400 / max(10, int(m.get("interval_s") or 30))
    return int(nodes * SERIES_PER_NODE * per_day * int(m.get("retention_days") or 31) * BYTES_PER_SAMPLE * OVERHEAD)


class FilterModule:
    def filters(self) -> dict:
        return {"tulpar_metrics_doc": tulpar_metrics_doc, "tulpar_metrics_estimate": tulpar_metrics_estimate}
