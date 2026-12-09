# SPDX-License-Identifier: BUSL-1.1
"""Jinja2 filters of the Kubernetes add-on (docs/STAGE4.md): Traefik values and objects, worker scale-down.

* ``tulpar_traefik_values(devops)`` — Helm values of the Traefik chart (pinned version, validated against its
  ``values.schema.json`` in the unit tests): replicas with one pod per worker (required anti-affinity), the
  LoadBalancer service on the ingress address with ``externalTrafficPolicy: Local`` (the client address reaches
  Traefik — IP allow lists, logs —, only nodes with a Traefik pod announce the address, a lost node takes no
  traffic), git over SSH on port 22 when GitLab is on, the default IngressClass ``traefik``.
* ``tulpar_traefik_objects(ingress, issuer, gitlab, extra_routes)`` — the IngressRoutes, Middlewares and
  cert-manager Certificates of the model's routes (and the TCP route of GitLab SSH; with ``tulpar_console_routes``
  the Hubble UI for the console), labelled ``app.kubernetes.io/managed-by: tulpar`` in the namespace
  ``tulpar-ingress``.
* ``tulpar_traefik_stale(current, objects)`` — managed objects of the cluster that the model no longer has.
* ``tulpar_k8s_scale_down(resources, devops)`` — worker VMs of the add-on beyond the model (highest numbers), and the
  control planes beyond it (refused by the playbook: etcd membership is not shrunk automatically).

Checks (playbooks/check/devops.yml): ``tulpar_k8s_spread`` (K8S-14/15, one VM of a role per hypervisor),
``tulpar_traefik_pods`` (K8S-16), ``tulpar_k8s_route_probes`` / ``tulpar_k8s_route_result`` (K8S-17),
``tulpar_cilium_tunnel`` (K8S-18).
"""
from __future__ import annotations

import json
import re

LABEL = "app.kubernetes.io/managed-by"
MANAGED = "tulpar"
API_TRAEFIK = "traefik.io/v1alpha1"
API_CERT = "cert-manager.io/v1"
REDIRECT = "tulpar-https-redirect"   # built-in middleware of the HTTP twin of every TLS route
SSH_ENTRYPOINT = "gitlab-ssh"        # git over SSH: Traefik TCP entrypoint on :22 → gitlab-gitlab-shell:22
# the VMs of the add-on: master1…/worker1… (1.11.0 and later) or k8s-cp01…/k8s-w01… (components.devops.node_names:
# legacy)
VM_RE = re.compile(r"^(?:(master)([1-9]\d{0,2})|(worker)([1-9]\d{0,2})|k8s-(cp|w)(\d{2}))$")


def _vm_role(name: str) -> tuple[str, int] | None:
    """(«cp» | «w», number) of a VM name of the add-on, None for any other name."""
    m = VM_RE.match(name)
    if not m:
        return None
    if m.group(1):
        return "cp", int(m.group(2))
    if m.group(3):
        return "w", int(m.group(4))
    return m.group(5), int(m.group(6))


def _doc(value):
    if isinstance(value, str):
        return json.loads(value or "null")
    return value


def tulpar_traefik_values(devops: dict) -> dict:
    ing = (devops or {}).get("ingress") or {}
    replicas = int(ing.get("replicas") or 1)
    values = {
        "deployment": {"replicas": replicas},
        # one Traefik pod per worker: a second one never lands on the same node
        "affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
            {"labelSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}},
             "topologyKey": "kubernetes.io/hostname"}]}},
        "ingressClass": {"enabled": True, "isDefaultClass": True, "name": ing.get("class") or "traefik"},
        "providers": {"kubernetesCRD": {"enabled": True, "allowCrossNamespace": True},
                      "kubernetesIngress": {"enabled": True, "publishedService": {"enabled": True}}},
        # one address, one service (no LB-IPAM sharing: every service sharing an address would elect its own L2
        # announcer); Local: no second hop that hides the client address, no traffic for the pods of a lost node
        "service": {"enabled": True,
                    "annotations": {"lbipam.cilium.io/ips": str((devops or {}).get("ingress_ip") or "")},
                    "spec": {"type": "LoadBalancer", "externalTrafficPolicy": "Local"}},
        "ingressRoute": {"dashboard": {"enabled": False}},
        # with a replica on every worker the surge pod of a rolling update has no node (anti-affinity): replace one
        # pod at a time instead; with free workers the surge pod lands on one of them (no gap)
        "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": (
            {"maxUnavailable": 0, "maxSurge": 1} if replicas < len((devops or {}).get("workers") or [])
            else {"maxUnavailable": 1, "maxSurge": 0})},
    }
    if replicas >= 2:
        values["podDisruptionBudget"] = {"enabled": True, "minAvailable": 1}
    if ((devops or {}).get("gitlab") or {}).get("enabled"):
        values["ports"] = {SSH_ENTRYPOINT: {"port": 2222, "exposedPort": 22, "expose": {"default": True},
                                            "protocol": "TCP"}}
    return values


def _meta(name: str, ns: str, route: str | None = None) -> dict:
    labels = {LABEL: MANAGED}
    if route:
        labels["tulpar.io/route"] = route
    return {"name": name, "namespace": ns, "labels": labels}


def _match(host: str, path: str) -> str:
    if host.startswith("*."):
        rule = "HostRegexp(`^[a-z0-9-]+" + re.escape(host[1:]).replace("\\-", "-") + "$`)"
    else:
        rule = f"Host(`{host}`)"
    return rule if path in ("", "/") else f"{rule} && PathPrefix(`{path}`)"


def _mw_spec(m: dict, ns: str) -> dict:
    t = m["type"]
    if t == "redirect_https":
        return {"redirectScheme": {"scheme": "https", "permanent": True}}
    if t == "ip_allow":
        return {"ipAllowList": {"sourceRange": list(m.get("sources") or [])}}
    if t == "basic_auth":
        return {"basicAuth": {"secret": f"tulpar-mw-{m['name']}"}}
    if t == "headers":
        spec: dict = {}
        if m.get("sts_seconds") is not None:
            spec.update(stsSeconds=int(m["sts_seconds"]), stsIncludeSubdomains=True)
        if m.get("frame_deny"):
            spec["frameDeny"] = True
        return {"headers": spec}
    if t == "strip_prefix":
        return {"stripPrefix": {"prefixes": list(m.get("prefixes") or [])}}
    if t == "rate_limit":
        rl = {"average": int(m["average"])}
        if m.get("burst"):
            rl["burst"] = int(m["burst"])
        return {"rateLimit": rl}
    raise ValueError(f"unknown middleware type {t}")


def tulpar_console_routes(tulpar: dict) -> list[dict]:
    """Routes of the platform's console (docs/STAGE11.md §8): the Hubble UI of Cilium as hubble.<domain>, reachable
    only from the addresses of the console (the controller node) — the UI has no sign-in of its own; the console
    opens it behind its own sign-in and rights. Same shape as the routes of the model, plus their middleware."""
    t = tulpar or {}
    ctrl = next((n.get("ip") for n in t.get("nodes") or [] if n.get("name") == t.get("controller")), None)
    domain = (t.get("site") or {}).get("domain")
    if not ctrl or not domain:
        return []
    return [{"name": "tulpar-hubble", "host": f"hubble.{domain}", "path": "/", "tls": True,
             "service": {"namespace": "kube-system", "name": "hubble-ui", "port": 80},
             "middlewares": ["tulpar-console-only"],
             "middleware_specs": [{"name": "tulpar-console-only", "type": "ip_allow", "sources": [f"{ctrl}/32"]}]}]


def tulpar_traefik_objects(ingress: dict, issuer: str = "tulpar-ca", gitlab: bool = False,
                           extra_routes: list | None = None) -> list[dict]:
    ing = dict(ingress or {})
    extra = list(extra_routes or [])
    if extra:      # the console's own routes: their middlewares first, the routes after the model's
        ing["middlewares"] = list(ing.get("middlewares") or []) + [m for r in extra for m in r.get("middleware_specs")
                                                                    or []]
        ing["routes"] = list(ing.get("routes") or []) + [{k: v for k, v in r.items() if k != "middleware_specs"}
                                                         for r in extra]
    ns = ing.get("namespace") or "tulpar-ingress"
    out: list[dict] = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": {LABEL: MANAGED}}}]
    routes = list(ing.get("routes") or [])
    if any(r.get("tls") for r in routes):
        out.append({"apiVersion": API_TRAEFIK, "kind": "Middleware", "metadata": _meta(REDIRECT, ns),
                    "spec": {"redirectScheme": {"scheme": "https", "permanent": True}}})
    for m in ing.get("middlewares") or []:
        out.append({"apiVersion": API_TRAEFIK, "kind": "Middleware", "metadata": _meta(m["name"], ns),
                    "spec": _mw_spec(m, ns)})
    for r in routes:
        svc = r["service"]
        rule = {"match": _match(r["host"], r.get("path") or "/"), "kind": "Rule",
                "services": [{"name": svc["name"], "namespace": svc.get("namespace") or "default",
                              "port": int(svc["port"])}]}
        mws = [{"name": x, "namespace": ns} for x in r.get("middlewares") or []]
        if mws:
            rule["middlewares"] = mws
        if r.get("tls"):
            secret = f"tulpar-route-{r['name']}-tls"
            cert = _meta(f"tulpar-route-{r['name']}", ns, r["name"])
            out.append({"apiVersion": API_CERT, "kind": "Certificate", "metadata": cert,
                        "spec": {"secretName": secret, "dnsNames": [r["host"]],
                                 "issuerRef": {"name": issuer, "kind": "ClusterIssuer"}}})
            out.append({"apiVersion": API_TRAEFIK, "kind": "IngressRoute", "metadata": _meta(r["name"], ns, r["name"]),
                        "spec": {"entryPoints": ["websecure"], "routes": [rule], "tls": {"secretName": secret}}})
            http = {"match": rule["match"], "kind": "Rule", "services": rule["services"],
                    "middlewares": [{"name": REDIRECT, "namespace": ns}]}
            out.append({"apiVersion": API_TRAEFIK, "kind": "IngressRoute",
                        "metadata": _meta(f"{r['name']}-http", ns, r["name"]),
                        "spec": {"entryPoints": ["web"], "routes": [http]}})
        else:
            out.append({"apiVersion": API_TRAEFIK, "kind": "IngressRoute", "metadata": _meta(r["name"], ns, r["name"]),
                        "spec": {"entryPoints": ["web"], "routes": [rule]}})
    if gitlab:
        out.append({"apiVersion": API_TRAEFIK, "kind": "IngressRouteTCP", "metadata": _meta(SSH_ENTRYPOINT, ns),
                    "spec": {"entryPoints": [SSH_ENTRYPOINT], "routes": [
                        {"match": "HostSNI(`*`)", "services": [{"name": "gitlab-gitlab-shell", "namespace": "gitlab",
                                                                "port": 22}]}]}})
    return out


def tulpar_traefik_basic_auth(ingress: dict) -> list[dict]:
    """[{name (Secret), key (secrets.json)}] of the basic_auth middlewares; the role writes them with no_log."""
    return [{"name": f"tulpar-mw-{m['name']}", "key": m["secret"]} for m in (ingress or {}).get("middlewares") or []
            if m.get("type") == "basic_auth" and m.get("secret")]


def tulpar_htpasswd_lines(value) -> str:
    """The users of a basic_auth middleware as stored in secrets.json (``login:hash`` entries joined by commas — one
    line, as every secret there) → the ``users`` key of its Secret (one entry per line, as Traefik reads it)."""
    return "\n".join(x.strip() for x in str(value or "").split(",") if x.strip())


def tulpar_traefik_stale(current, objects) -> list[str]:
    """``kind/name`` of managed IngressRoutes, Middlewares and Certificates (``kubectl get … -l managed-by=tulpar -o
    json``) that ``objects`` no longer has: deleted by the role; objects of others are never touched."""
    want = {(o["kind"], o["metadata"]["name"]) for o in objects or []}
    out = []
    for item in (_doc(current) or {}).get("items") or []:
        md = item.get("metadata") or {}
        if (md.get("labels") or {}).get(LABEL) != MANAGED:
            continue
        key = (item.get("kind"), md.get("name"))
        if key[0] in ("IngressRoute", "IngressRouteTCP", "Middleware", "Certificate") and key not in want:
            out.append(f"{key[0].lower()}/{key[1]}")
    return sorted(out)


def tulpar_k8s_scale_down(resources, devops: dict) -> dict:
    """``pvesh get /cluster/resources --type vm`` → ``{workers: [{name, vmid, node}], control_planes: [...]}`` — VMs of
    the add-on (tag ``k8s``, name ``workerN``/``masterN`` or ``k8s-wNN``/``k8s-cpNN``) the model no longer has."""
    dv = devops or {}
    keep = {g["name"] for g in (dv.get("control_planes") or []) + (dv.get("workers") or [])}
    # only VMs named the way the model names them: on a site whose seed has not been migrated (k8s-w01… live, the
    # model wants worker1…) the old VMs are someone else's, never «no longer in the model»
    legacy = (dv.get("node_names") or "ordinal") == "legacy"
    out: dict[str, list[dict]] = {"workers": [], "control_planes": []}
    for vm in _doc(resources) or []:
        if not isinstance(vm, dict) or vm.get("type") not in (None, "qemu"):
            continue
        name = str(vm.get("name") or "")
        tags = str(vm.get("tags") or "").replace(",", ";").split(";")
        role = _vm_role(name)
        if role is None or "k8s" not in tags or name in keep or name.startswith("k8s-") != legacy:
            continue
        item = {"name": name, "vmid": int(vm.get("vmid") or 0), "node": vm.get("node")}
        out["workers" if role[0] == "w" else "control_planes"].append(item)
    for k in out:     # the highest numbers first (worker10 before worker9)
        out[k].sort(key=lambda x: (_vm_role(x["name"]) or ("", 0))[1], reverse=True)
    return out


def tulpar_k8s_spread(resources, names) -> dict:
    """K8S-14/15: the current hypervisor of each VM of ``names`` (``pvesh get /cluster/resources --type vm``) →
    ``{nodes: {vm: node}, missing: [vm], shared: {node: [vm, …]}}``; the VMs of one role must be on distinct nodes."""
    want = [str(n) for n in names or []]
    nodes: dict[str, str] = {}
    for vm in _doc(resources) or []:
        if isinstance(vm, dict) and vm.get("type") in (None, "qemu") and vm.get("name") in want:
            nodes[vm["name"]] = str(vm.get("node") or "")
    by_node: dict[str, list[str]] = {}
    for vm in want:
        if vm in nodes:
            by_node.setdefault(nodes[vm], []).append(vm)
    return {"nodes": {vm: nodes[vm] for vm in want if vm in nodes}, "missing": [vm for vm in want if vm not in nodes],
            "shared": {n: vms for n, vms in sorted(by_node.items()) if len(vms) > 1},
            "lines": [f"{vm} → {nodes[vm]}" for vm in want if vm in nodes]}


def tulpar_traefik_pods(lines, workers) -> dict:
    """K8S-16: ``pod=node=Ready`` lines of the Traefik pods → ``{ready: [pod], nodes: {pod: node},
    shared: {node: [pod]}, off_workers: [pod]}`` — the replicas must be Ready on distinct workers."""
    work = {str(w) for w in workers or []}
    ready: list[str] = []
    nodes: dict[str, str] = {}
    for line in lines if isinstance(lines, list) else str(lines or "").splitlines():
        parts = str(line).strip().split("=")
        if len(parts) != 3 or not parts[0]:
            continue
        pod, node, status = parts
        nodes[pod] = node
        if status == "True":
            ready.append(pod)
    by_node: dict[str, list[str]] = {}
    for pod in ready:
        by_node.setdefault(nodes[pod], []).append(pod)
    return {"ready": ready, "nodes": nodes, "shared": {n: p for n, p in sorted(by_node.items()) if len(p) > 1},
            "off_workers": [p for p in ready if nodes[p] not in work], "lines": [f"{p} → {nodes[p]}" for p in ready]}


def tulpar_k8s_route_probes(ingress) -> list[dict]:
    """K8S-17: one HTTP probe per route of the model — ``{name, host, path, tls}``; a wildcard host is probed as
    ``tulpar-check.<domain>``."""
    out = []
    for r in (ingress or {}).get("routes") or []:
        host = r["host"]
        if host.startswith("*."):
            host = "tulpar-check" + host[1:]
        out.append({"name": r["name"], "host": host, "path": r.get("path") or "/", "tls": bool(r.get("tls"))})
    return out


TRAEFIK_404 = "404 page not found"


def tulpar_k8s_route_result(stdout) -> dict:
    """K8S-17: ``<status> <body…>`` of a probe → ``{status, ok, why}``. A route answers when its router exists and the
    backend replies: any status below 500 except the 404 Traefik itself returns for a host/path without a router;
    401/403/429 (basic auth, IP allow list, rate limit) and redirects count as answers."""
    text = str(stdout or "").strip()
    head, _, body = text.partition(" ")
    try:
        status = int(head)
    except ValueError:
        return {"status": 0, "ok": False, "why": text[:200] or "нет ответа"}
    if status == 404 and body.strip() == TRAEFIK_404:
        return {"status": status, "ok": False, "why": "нет маршрутизатора Traefik для этого имени (404 Traefik)"}
    if status >= 500 or status < 100:
        return {"status": status, "ok": False, "why": f"HTTP {status}: {body[:120]}"}
    return {"status": status, "ok": True, "why": f"HTTP {status}"}


def tulpar_cilium_tunnel(stdout) -> str:
    """K8S-18: the tunnel protocol of ``cilium-dbg status`` (``Routing: Network: Tunnel [geneve]  Host: BPF``)."""
    m = re.search(r"Tunnel \[([a-z]+)\]", str(stdout or ""))
    return m.group(1) if m else ""


class FilterModule:
    def filters(self):
        return {
            "tulpar_traefik_values": tulpar_traefik_values,
            "tulpar_traefik_objects": tulpar_traefik_objects,
            "tulpar_console_routes": tulpar_console_routes,
            "tulpar_traefik_basic_auth": tulpar_traefik_basic_auth,
            "tulpar_htpasswd_lines": tulpar_htpasswd_lines,
            "tulpar_traefik_stale": tulpar_traefik_stale,
            "tulpar_k8s_scale_down": tulpar_k8s_scale_down,
            "tulpar_k8s_spread": tulpar_k8s_spread,
            "tulpar_traefik_pods": tulpar_traefik_pods,
            "tulpar_k8s_route_probes": tulpar_k8s_route_probes,
            "tulpar_k8s_route_result": tulpar_k8s_route_result,
            "tulpar_cilium_tunnel": tulpar_cilium_tunnel,
        }
