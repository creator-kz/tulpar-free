# SPDX-License-Identifier: BUSL-1.1
"""First-boot logic of an installed Tulpar node.

identity   (before networking/pve-cluster): match this machine to a node of the
           seed (MAC / DMI serial / UUID / current hostname) and rewrite hostname,
           /etc/hosts and the vmbr0 address so every node can be installed from
           the same ISO. A node installed by automatic provisioning (docs/STAGE7.md)
           already has its name and address from the controller's answer: kept.
post       (after pve-cluster): make empty or missing keys and certificates of the
           node again (a first boot cut short, ``tulpar.pvecerts``), regenerate
           PVE node certificates after a rename, drop the temporary node
           directory, make sure the controller SSH key and web certificate exist.
autodeploy (controller only, seeded ISO): wait until every node of the seed is
           reachable and run the full deployment — after a failure again, three
           times in all; then, or after a cancel, it is left to a person.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

from . import pvecerts
from . import secrets as secrets_mod
from .config import load_seed_file, resolve

log = logging.getLogger("tulpar.firstboot")

ETC = Path(os.environ.get("TULPAR_ETC", "/etc/tulpar"))
STATE = Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar"))
SEED = ETC / "site.yaml"
SSH_KEY = ETC / "ssh" / "id_ed25519"
# the first-boot hook the PVE installer stored: the controller's script of automatic provisioning carries this mark
FIRST_BOOT_HOOK = "/var/lib/proxmox-first-boot/proxmox-first-boot"
PROVISION_MARK = "# Tulpar: first boot of a provisioned node"
ROOT = Path(os.environ.get("TULPAR_ROOT", "/"))  # tests run against a fake root


def _p(path: str) -> Path:
    return ROOT / path.lstrip("/")


def _write(path: str, text: str) -> None:
    """Replace a system file atomically (temporary file, fsync, rename; mode and owner kept): a power loss while
    the node renames itself leaves the old or the new /etc/network/interfaces, never half of one."""
    dst = _p(path)
    st = dst.stat() if dst.exists() else None
    tmp = dst.with_name(f".{dst.name}.tulpar-tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    if st is not None:
        os.chmod(tmp, st.st_mode & 0o7777)
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass
    os.replace(tmp, dst)


def _read(path: str) -> str:
    try:
        return _p(path).read_text()
    except OSError:
        return ""


def machine_identity() -> dict:
    macs = []
    base = _p("/sys/class/net")
    if base.is_dir():
        for nic in sorted(os.listdir(base)):
            if (base / nic / "device").exists():
                mac = (base / nic / "address").read_text().strip().lower()
                if mac and mac != "00:00:00:00:00:00":
                    macs.append(mac)
    return {
        "macs": macs,
        "serial": _read("/sys/class/dmi/id/product_serial").strip(),
        "uuid": _read("/sys/class/dmi/id/product_uuid").strip().lower(),
        "hostname": _read("/etc/hostname").strip().split(".")[0],
    }


def match_node(seed_nodes: list[dict], ident: dict) -> dict | None:
    """Pick the seed node describing this machine. Never guesses between several."""
    macs = {m.lower() for m in ident["macs"]}
    for n in seed_nodes:
        m = n.get("match") or {}
        if macs & {x.lower() for x in m.get("mac", [])}:
            return n
        if m.get("serial") and m["serial"] == ident["serial"]:
            return n
        if m.get("uuid") and m["uuid"].lower() == ident["uuid"]:
            return n
    for n in seed_nodes:
        if n["name"] == ident["hostname"]:
            return n
    if len(seed_nodes) == 1 and not (seed_nodes[0].get("match")):
        return seed_nodes[0]
    return None


def _rewrite_interfaces(text: str, new_cidr: str, gateway: str) -> str:
    out, in_vmbr0 = [], False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("iface "):
            in_vmbr0 = s.split()[1] == "vmbr0"
        elif s.startswith(("auto ", "allow-", "source")):
            in_vmbr0 = False
        if in_vmbr0 and s.startswith("address "):
            line = re.sub(r"address\s+\S+", f"address {new_cidr}", line)
        elif in_vmbr0 and s.startswith("gateway "):
            line = re.sub(r"gateway\s+\S+", f"gateway {gateway}", line)
        out.append(line)
    return "\n".join(out) + "\n"


def _rewrite_hosts(text: str, old: str, new_ip: str, fqdn: str, name: str) -> str:
    out = []
    replaced = False
    for line in text.splitlines():
        parts = line.split()
        if parts and not line.lstrip().startswith("#") and (old in parts[1:] or name in parts[1:]) \
                and not parts[0].startswith(("127.", "::1")):
            if not replaced:
                out.append(f"{new_ip} {fqdn} {name}")
                replaced = True
            continue
        out.append(line)
    if not replaced:
        out.insert(1 if out else 0, f"{new_ip} {fqdn} {name}")
    return "\n".join(out) + "\n"


def identity() -> int:
    STATE.mkdir(parents=True, exist_ok=True)
    done = STATE / ".identity-done"
    if done.exists():
        return 0
    if PROVISION_MARK in _read(FIRST_BOOT_HOOK):
        host = _read("/etc/hostname").strip()
        log.info("installed by automatic provisioning: the controller's answer gave %s its name and address", host)
        (STATE / "identity.json").write_text(json.dumps({"old_hostname": host, "new_hostname": host,
                                                         "provisioned": True}))
        done.touch()
        return 0
    if not SEED.exists():
        log.info("no site seed: generic installation, keeping installer identity")
        done.touch()
        return 0
    seed = load_seed_file(str(SEED))
    resolved = resolve(seed).config
    ident = machine_identity()
    node = match_node(seed["nodes"], ident)
    if node is None:
        log.warning("this machine (MACs %s, serial %s) matches no node of the seed — "
                    "assign it in the web UI", ident["macs"], ident["serial"])
        (STATE / "unassigned.json").write_text(json.dumps(ident))
        return 0
    rnode = next(n for n in resolved["nodes"] if n["name"] == node["name"])
    mgmt = resolved["network"]["management"]
    old = ident["hostname"]
    new_cidr = f"{rnode['ip']}/{mgmt['prefix']}"
    _write("/etc/hostname", rnode["name"] + "\n")
    _write("/etc/hosts", _rewrite_hosts(_read("/etc/hosts"), old, rnode["ip"], rnode["fqdn"],
                                               rnode["name"]))
    ifaces = _read("/etc/network/interfaces")
    if ifaces:
        _write("/etc/network/interfaces", _rewrite_interfaces(ifaces, new_cidr, mgmt["gateway"]))
    for f in ("/etc/mailname",):
        if _p(f).exists():
            _write(f, rnode["fqdn"] + "\n")
    main_cf = _read("/etc/postfix/main.cf")
    if main_cf:
        _write("/etc/postfix/main.cf", re.sub(r"(?m)^myhostname\s*=.*$", f"myhostname={rnode['fqdn']}",
                                                     main_cf))
    if ROOT == Path("/"):
        try:
            socket.sethostname(rnode["name"])
        except OSError:
            pass
    (STATE / "identity.json").write_text(json.dumps({"old_hostname": old, "new_hostname": rnode["name"],
                                                     "ip": rnode["ip"], "controller": rnode["controller"]}))
    done.touch()
    log.info("identity applied: %s -> %s (%s)", old, rnode["name"], new_cidr)
    return 0


def _run(cmd: list[str], check: bool = False, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, capture_output=True, text=True, timeout=timeout)


def ensure_ssh_key() -> None:
    if SSH_KEY.exists():
        return
    SSH_KEY.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"tulpar-controller@{socket.gethostname()}",
          "-f", str(SSH_KEY)], check=True)


def _run_rc(argv: list[str], timeout: float = 300) -> tuple[int, str]:
    try:
        p = _run(argv, timeout=int(timeout))
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def post() -> int:
    done = STATE / ".post-done"
    if done.exists():
        return 0
    ident_file = STATE / "identity.json"
    info = json.loads(ident_file.read_text()) if ident_file.exists() else {}
    old, new = info.get("old_hostname"), info.get("new_hostname")
    renamed = bool(old and old != new)
    # a first boot cut short (a power cut, a very slow machine) leaves the CA key of the node empty and no certificate:
    # EVI never makes an existing file again — its web service would stay down on a node nothing deploys yet. A node
    # that renamed itself needs a certificate of its new name: the same step under the same lock (force)
    try:
        healed = pvecerts.heal(ROOT, _run_rc, force=renamed)
    except Exception as exc:  # noqa: BLE001 - the SSH key, the secrets and the boot menu below are made anyway
        log.exception("the keys and certificates of the node were not checked")
        healed = {"state": "failed", "files": [], "why": f"{type(exc).__name__}: {exc}"}
    if healed["state"] == "healed":
        log.warning("the keys and certificates of the node were empty or missing, made again: %s",
                    ", ".join(healed["files"]))
    elif healed["state"] in ("failed", "busy"):
        log.error("the keys and certificates of the node could not be made again: %s", healed["why"])
    if renamed:
        # the directory of the installer's name, unless a guest is configured there. Before 1.19 the test was
        # «any(generators)» — always true: the directory stayed (the audit of 1.18.0, BUG-06)
        old_dir = _p("/etc/pve/nodes") / old
        if old_dir.is_dir() and not any(any((old_dir / d).glob("*.conf")) for d in ("qemu-server", "lxc")):
            shutil.rmtree(old_dir, ignore_errors=True)
    ensure_ssh_key()
    auth = Path("/root/.ssh/authorized_keys")
    pub = SSH_KEY.with_suffix(".pub").read_text().strip()
    auth.parent.mkdir(mode=0o700, exist_ok=True)
    if pub not in (auth.read_text() if auth.exists() else ""):
        with auth.open("a") as fh:
            fh.write(pub + "\n")
        os.chmod(auth, 0o600)
    secrets_mod.ensure()
    boot_menu()
    done.touch()
    return 0


GRUB_DROPIN = "/etc/default/grub.d/tulpar-evi.cfg"   # GRUB_DISTRIBUTOR="EVI" (package tulpar)
EVI_ENTRY = "'EVI GNU/Linux'"                         # the menu's entry once the drop-in is in grub.cfg


def boot_menu() -> None:
    """The boot menu of the node names the platform EVI: the drop-in of the package sets GRUB_DISTRIBUTOR, update-grub
    writes the entries (nodes booted by GRUB; systemd-boot of a ZFS root keeps its own entries) — only when grub.cfg
    does not name EVI yet, and then flushed to its place on the disk.

    The lab, 1.21.1 (jobs 208, 212): the power cut 25 s into the first boot left a node that stopped at «grub>». This
    function had rewritten grub.cfg 9 s before (a fresh node's grub.cfg names EVI already: the installer configured
    the package); the new file was still in the journal of ext4, which GRUB does not replay, and GRUB read the
    installer's grub.cfg from blocks the rewrite had freed — they held a compiled module of Python by then. Now a
    fresh node writes nothing here, and a rewrite is synced to its place on the disk at once."""
    cfg = _p("/boot/grub/grub.cfg")
    if not (_p(GRUB_DROPIN).exists() and cfg.exists() and shutil.which("update-grub")):
        return
    try:
        if EVI_ENTRY in cfg.read_text("utf-8", errors="replace"):
            return
    except OSError:
        pass                                            # unreadable: written again below
    _run(["update-grub"], timeout=600)
    _run(["sync"], timeout=600)


def _node_ready(ip: str) -> bool:
    r = _run(["ssh", "-i", str(SSH_KEY), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
              "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=/var/lib/tulpar/known_hosts",
              f"root@{ip}", "test -e /var/lib/tulpar/.identity-done && pveversion"], timeout=30)
    return r.returncode == 0


AUTODEPLOY_TRIES = 3            # deployments the controller starts by itself (the audit of 1.18.0, SUP-11)
AUTODEPLOY_STOPPED = 2          # exit status of «given up» or «cancelled»: RestartPreventExitStatus= of the unit
STOPPED_NAME = ".autodeploy-stopped"    # in STATE; the unit does not start while it exists (ConditionPathExists=!)
FAILED_NAME = ".autodeploy-failed"      # in STATE: failed deployments so far


def _failed_so_far(path: Path) -> int:
    try:
        return max(0, int(json.loads(path.read_text("utf-8")).get("failed", 0)))
    except (OSError, ValueError, TypeError, AttributeError):
        return 0


def autodeploy(max_wait: int = 6 * 3600) -> int:
    """Deploy the seed once every node answers. A failed deployment is started again by the unit (Restart=), but
    only ``AUTODEPLOY_TRIES`` times in all: a cause that does not pass by itself (a wrong seed value, a disk that is
    not empty) would otherwise restart the whole deployment every few minutes for ever and hold the controller's one
    operation at a time, so that the corrected deployment could not be started from the console. A person who
    cancels the job takes it over the same way. Either way the controller leaves it to the console or
    ``tulpar deploy``, until the stop file is removed."""
    marker, stopped, failed_path = STATE / ".deployed", STATE / STOPPED_NAME, STATE / FAILED_NAME
    if marker.exists() or not SEED.exists():
        return 0
    if stopped.exists():
        log.info("automatic deployment stopped earlier (%s): run the deployment from the console or with "
                 "`tulpar deploy`", stopped)
        return 0
    seed = load_seed_file(str(SEED))
    cfg = resolve(seed).config
    me = socket.gethostname().split(".")[0]
    if cfg["controller"] != me:
        log.info("not the controller (%s); nothing to deploy here", cfg["controller"])
        return 0
    deadline = time.time() + max_wait
    while True:
        missing = [n["name"] for n in cfg["nodes"] if n["name"] != me and not _node_ready(n["ip"])]
        if not missing:
            break
        if time.time() > deadline:
            log.error("nodes still unreachable after %ss: %s", max_wait, missing)
            return 1
        log.info("waiting for nodes: %s", ", ".join(missing))
        time.sleep(30)
    from . import runner
    from .jobs import JobManager
    sec = secrets_mod.ensure_site(cfg["site"]["name"], config=cfg)
    jm = JobManager()
    st = jm.run_sync("deploy", "Автоматическое развёртывание (seed)", runner.deploy, cfg, sec,
                     local_controller=True, mark_state=True, user="autodeploy")
    if st["status"] == "succeeded":
        marker.write_text(json.dumps({"job": st["id"], "time": time.time()}))
        failed_path.unlink(missing_ok=True)
        return 0
    if st["status"] == "cancelled":
        stopped.write_text(json.dumps({"why": "cancelled", "job": st["id"], "time": time.time()}))
        log.warning("autodeploy cancelled (job %s): the controller does not start it again by itself — run the "
                    "deployment from the console or with `tulpar deploy`", st["id"])
        return AUTODEPLOY_STOPPED
    failed = _failed_so_far(failed_path) + 1
    log.error("autodeploy failed (%d of %d): %s (job %s)", failed, AUTODEPLOY_TRIES, st.get("error"), st["id"])
    if failed >= AUTODEPLOY_TRIES:
        stopped.write_text(json.dumps({"why": "failed", "failed": failed, "job": st["id"], "time": time.time()}))
        failed_path.unlink(missing_ok=True)
        log.error("the controller does not start the deployment again by itself: fix the cause (the log of job %s) "
                  "and run the deployment from the console or with `tulpar deploy`", st["id"])
        return AUTODEPLOY_STOPPED
    failed_path.write_text(json.dumps({"failed": failed, "job": st["id"], "time": time.time()}))
    return 1
