# SPDX-License-Identifier: BUSL-1.1
"""What the screen of a node shows (docs/STAGE15.md §3): the product, the server, the address to open, the cluster, the
fingerprints to compare when a node is added by its address, the problems worth a look.

Every source is a file or a short command; `root` prefixes every file that is read and `run(argv) -> (rc, stdout)`
executes the commands, so the tests point both at a made-up node. A source that cannot be read leaves its field empty:
the screen shows what it has, it never stops because of one missing file.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .. import __version__
from ..hardware import parse_cpuinfo, parse_meminfo

Runner = Callable[[list[str]], tuple[int, str]]


def default_run(argv: list[str], timeout: float = 10) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return 127, ""


@dataclass
class Facts:
    product: str = f"Tulpar VE {__version__}"
    evi: str | None = None                      # "EVI 9.2.1"
    server: str | None = None                   # "Dell Inc. PowerEdge R650"
    cpu: str | None = None                      # "2 × Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz"
    cores: int | None = None
    threads: int | None = None
    virtualization: str | None = None           # "VT-x" | "AMD-V" | None (the BIOS has it off)
    memory_bytes: int | None = None
    hostname: str = "localhost"
    fqdn: str | None = None
    iface: str | None = None                    # the interface of the management address (vmbr0)
    cidr: str | None = None                     # "10.10.0.14/24"
    gateway: str | None = None
    dns: list[str] = field(default_factory=list)
    console_url: str | None = None              # the console of Tulpar (Ozek): this node or the controller
    console_here: bool = False
    cluster: dict | None = None                 # {"name", "nodes", "online", "quorate"}
    ssh_keys: list[tuple[str, str]] = field(default_factory=list)   # [("ED25519", "SHA256:…")]
    cert_sha256: str | None = None              # the certificate of the web service of EVI on this node
    vms_running: int = 0
    cts_running: int = 0
    problems: list[tuple[str, str]] = field(default_factory=list)   # [(key of the message, its argument)]

    @property
    def ip(self) -> str | None:
        return self.cidr.split("/")[0] if self.cidr else None


def _read(root: Path, path: str) -> str | None:
    try:
        return (root / path.lstrip("/")).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


JUNK = re.compile(r"^(|to be filled.*|default string|system product name|system manufacturer|not specified|"
                  r"o\.e\.m\.|oem|none|n/a)$", re.I)


def server_name(root: Path) -> str | None:
    parts = []
    for f in ("sys_vendor", "product_name"):
        v = (_read(root, f"/sys/class/dmi/id/{f}") or "").strip()
        if v and not JUNK.fullmatch(v) and v not in parts:
            parts.append(v)
    return " ".join(parts) or None


def ssh_fingerprint(pub: str) -> tuple[str, str] | None:
    """("ED25519", "SHA256:…") of a line of ssh_host_*_key.pub — as `ssh-keygen -lf` prints it."""
    parts = pub.split()
    if len(parts) < 2:
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        return None
    kind = {"ssh-ed25519": "ED25519", "ssh-rsa": "RSA"}.get(parts[0])
    if kind is None and parts[0].startswith("ecdsa-sha2-"):
        kind = "ECDSA"
    if kind is None:
        return None
    fp = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return kind, f"SHA256:{fp}"


def host_keys(root: Path) -> list[tuple[str, str]]:
    out = []
    for kind in ("ed25519", "ecdsa", "rsa"):
        text = _read(root, f"/etc/ssh/ssh_host_{kind}_key.pub")
        fp = ssh_fingerprint(text) if text else None
        if fp:
            out.append(fp)
    return out


def cert_sha256(root: Path) -> str | None:
    """SHA-256 of the certificate the console serves: an uploaded one (pveproxy-ssl.pem, the base system's name), else
    the node's."""
    for f in ("/etc/pve/local/pveproxy-ssl.pem", "/etc/pve/local/pve-ssl.pem"):
        pem = _read(root, f)
        if not pem or "BEGIN CERTIFICATE" not in pem:
            continue
        m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
        try:
            der = ssl.PEM_cert_to_DER_cert(m.group(0)) if m else None
        except ValueError:
            der = None
        if der:
            return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())
    return None


def addresses(run: Runner) -> list[dict]:
    """Global IPv4 addresses: [{"iface", "cidr"}] in the order of `ip -j -4 addr`."""
    rc, out = run(["ip", "-j", "-4", "addr", "show", "scope", "global"])
    if rc != 0:
        return []
    try:
        items = json.loads(out or "[]")
    except ValueError:
        return []
    res = []
    for it in items:
        for a in it.get("addr_info", []):
            if a.get("family") == "inet" and a.get("local"):
                res.append({"iface": it.get("ifname"), "cidr": f"{a['local']}/{a.get('prefixlen', 32)}"})
    return res


def default_gateway(run: Runner) -> str | None:
    rc, out = run(["ip", "-j", "-4", "route", "show", "default"])
    try:
        routes = json.loads(out or "[]") if rc == 0 else []
    except ValueError:
        routes = []
    for r in routes:
        if r.get("gateway"):
            return r["gateway"]
    return None


def resolvers(root: Path) -> list[str]:
    return re.findall(r"(?m)^\s*nameserver\s+(\S+)", _read(root, "/etc/resolv.conf") or "")


def host_address(root: Path, names: set[str]) -> str | None:
    """The address /etc/hosts gives the node's own name (how EVI finds its management address)."""
    for line in (_read(root, "/etc/hosts") or "").splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and names & set(parts[1:]):
            try:
                ip = ipaddress.ip_address(parts[0])
            except ValueError:
                continue
            if ip.version == 4 and not ip.is_loopback:
                return parts[0]
    return None


def members(root: Path) -> dict | None:
    """The cluster as pmxcfs sees it (/etc/pve/.members): None for a node outside any cluster."""
    text = _read(root, "/etc/pve/.members")
    if not text:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    c = doc.get("cluster") or {}
    nodes = doc.get("nodelist") or {}
    if not c.get("name") or not nodes:
        return None
    return {"name": c["name"], "nodes": len(nodes), "online": sum(1 for n in nodes.values() if n.get("online")),
            "quorate": bool(c.get("quorate"))}


def console(root: Path, me: str, my_ip: str | None) -> tuple[str | None, bool]:
    """The console of Tulpar: the floating address with the multi-controller (here when this node is the active
    one); this node when Ozek runs here, else the controller named by the seed."""
    from .. import controller_role
    ha = controller_role.info(root / "etc/tulpar/controller-ha")
    if ha.get("address"):
        try:
            here = (root / "run/tulpar/controller-role").read_text().strip() == "active"
        except OSError:
            here = False
        return f"https://{ha['address']}:8443/", here
    if (root / "usr/lib/systemd/system/ozek.service").exists():
        return (f"https://{my_ip}:8443/" if my_ip else None), True
    seed = root / "etc/tulpar/site.yaml"
    if seed.exists():
        try:
            from ..config import load_seed_file, resolve
            cfg = resolve(load_seed_file(str(seed))).config
            ctrl = next((n for n in cfg["nodes"] if n["name"] == cfg["controller"]), None)
            if ctrl and ctrl["name"] != me:
                return f"https://{ctrl['ip']}:8443/", False
        except Exception:  # noqa: BLE001 — a seed that does not load leaves the line out, the screen stays
            return None, False
    return None, False


def running_guests(root: Path) -> tuple[int, int]:
    vms = 0
    for pid_file in (root / "run/qemu-server").glob("*.pid"):
        try:
            pid = int(pid_file.read_text().strip())
        except (OSError, ValueError):
            continue
        if (root / "proc" / str(pid)).exists():
            vms += 1
    cg = root / "sys/fs/cgroup/lxc"
    cts = sum(1 for d in cg.iterdir() if d.is_dir() and d.name.isdigit()) if cg.is_dir() else 0
    return vms, cts


SERVICES = ("pve-cluster", "pvedaemon", "pvestatd")


def used_share(path: Path) -> float | None:
    """The used share of the file system of `path` (blocks reserved for root counted as used, as df does)."""
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    return (st.f_blocks - st.f_bavail) / st.f_blocks if st.f_blocks else None


def problems(root: Path, run: Runner, f: Facts,
             usage: Callable[[Path], float | None] = used_share) -> list[tuple[str, str]]:
    """What is wrong at a glance: services of EVI down, failed units, a full root, unsynchronised time, no
    virtualization, no quorum, no address — as (key of the message, its argument): the screen words them."""
    out: list[tuple[str, str]] = []
    down = []
    for unit in SERVICES:
        rc, txt = run(["systemctl", "is-active", unit])
        if rc != 0 and txt.strip() not in ("", "unknown"):
            down.append(unit)
    if down:
        out.append(("services_down", ", ".join(down)))
    rc, txt = run(["systemctl", "--failed", "--plain", "--no-legend", "--no-pager"])
    failed = [ln.split()[0] for ln in txt.splitlines() if ln.strip()] if rc == 0 else []
    failed = [u for u in failed if u.removesuffix(".service") not in down]
    if failed:
        out.append(("units_failed", ", ".join(failed[:3]) + (f" (+{len(failed) - 3})" if len(failed) > 3 else "")))
    share = usage(root)
    if share is not None and share > 0.9:
        out.append(("root_full", str(int(share * 100))))
    rc, txt = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    if rc == 0 and txt.strip() == "no":
        out.append(("time", ""))
    if f.cpu and f.virtualization is None:
        out.append(("no_virt", ""))
    if f.cluster and not f.cluster["quorate"]:
        out.append(("no_quorum", f.cluster["name"]))
    if not f.cidr:
        out.append(("no_address", ""))
    return out


def collect(root: str | os.PathLike = "/", run: Runner = default_run,
            usage: Callable[[Path], float | None] = used_share) -> Facts:
    root = Path(root)
    f = Facts()
    rc, out = run(["pveversion"])
    m = re.search(r"pve-manager/(\d+\.\d+(?:\.\d+)?)", out or "") if rc == 0 else None
    f.evi = f"EVI {m.group(1)}" if m else None
    f.server = server_name(root)
    cpu = parse_cpuinfo(_read(root, "/proc/cpuinfo") or "")
    if cpu.get("model"):
        f.cpu = (f"{cpu['sockets']} × " if (cpu.get("sockets") or 0) > 1 else "") + re.sub(r"\s+", " ", cpu["model"])
    elif cpu.get("threads"):
        f.cpu = "aarch64"
    f.cores, f.threads, f.virtualization = cpu.get("cores"), cpu.get("threads"), cpu.get("virtualization")
    if not f.virtualization and (root / "dev/kvm").exists():
        f.virtualization = "KVM"
    f.memory_bytes = parse_meminfo(_read(root, "/proc/meminfo") or "").get("MemTotal")
    f.hostname = ((_read(root, "/etc/hostname") or "").strip() or "localhost").split(".")[0]
    names = {f.hostname}
    for line in (_read(root, "/etc/hosts") or "").splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 3 and f.hostname in parts[2:] and "." in parts[1]:
            f.fqdn = parts[1]
            break
    addrs = addresses(run)
    want = host_address(root, names | ({f.fqdn} if f.fqdn else set()))
    pick = next((a for a in addrs if a["cidr"].split("/")[0] == want), None) \
        or next((a for a in addrs if a["iface"] == "vmbr0"), None) or (addrs[0] if addrs else None)
    if pick:
        f.iface, f.cidr = pick["iface"], pick["cidr"]
    f.gateway = default_gateway(run)
    f.dns = resolvers(root)
    f.cluster = members(root)
    f.console_url, f.console_here = console(root, f.hostname, f.ip)
    f.ssh_keys = host_keys(root)
    f.cert_sha256 = cert_sha256(root)
    f.vms_running, f.cts_running = running_guests(root)
    f.problems = problems(root, run, f, usage)
    return f


FONTS = ("/usr/share/consolefonts/CyrAsia-Terminus16.psf.gz", "/usr/share/consolefonts/Uni2-Terminus16.psf.gz",
         "/usr/share/consolefonts/Uni2-Fixed16.psf.gz")


def _run_both(argv: list[str], timeout: float = 10) -> tuple[int, str]:
    """(code, stdout and stderr): setfont says why on stderr."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)


def setfont(run: Runner = _run_both, why: list[str] | None = None) -> bool:
    """Load a console font with Cyrillic (the screen is in Russian then; without one it falls back to English).
    ``why`` gets the reason it could not — the screen writes it to the journal (1.17.0: the lab saw the screen in
    English on a node that had the fonts, and nothing said why)."""
    if not shutil.which("setfont"):
        if why is not None:
            why.append("нет программы setfont (пакет kbd)")
        return False
    tried = False
    for font in FONTS:
        if not os.path.exists(font):
            continue
        tried = True
        rc, out = run(["setfont", "-C", "/dev/tty1", font] if os.path.exists("/dev/tty1") else ["setfont", font])
        if rc == 0:
            return True
        if why is not None:
            why.append(f"setfont {os.path.basename(font)}: код {rc} {out.strip()[:200]}")
    if not tried and why is not None:
        why.append("нет шрифта консоли с кириллицей (пакет console-setup-linux)")
    return False


KDFONTOP, KD_FONT_OP_GET = 0x4B72, 1
_FONT_OP = "=IIIIIxxxxQ"                # struct console_font_op: op, flags, width, height, charcount, data


def font_glyphs(dev: str = "/dev/tty1") -> int | None:
    """The glyphs of the font the console ``dev`` shows now — 512 for the fonts with Cyrillic of the screen, 256 for
    the kernel's own; None — the console has no driver that keeps fonts yet (1.17.0, the lab: the screen started
    before the graphics of the server, setfont got ENOSYS; the driver came a little later)."""
    import fcntl
    import struct
    try:
        fd = os.open(dev, os.O_RDONLY | os.O_NOCTTY)
    except OSError:
        return None
    try:
        buf = bytearray(struct.pack(_FONT_OP, KD_FONT_OP_GET, 0, 32, 32, 512, 0))
        fcntl.ioctl(fd, KDFONTOP, buf)
        return int(struct.unpack(_FONT_OP, bytes(buf))[4])
    except OSError:
        return None
    finally:
        os.close(fd)


def keep_font(run: Runner = _run_both, why: list[str] | None = None,
              glyphs: Callable[[], int | None] = font_glyphs) -> bool:
    """The font with Cyrillic on the console now: loaded again when the console lost it — the graphics driver of the
    server took the screen after the screen of the node started and the kernel's font came back."""
    if glyphs() == 512:
        return True
    if setfont(run, why):
        return True
    if why is not None and glyphs() is None:
        why.append("у консоли ещё нет драйвера со шрифтами (графика сервера не загружена)")
    return False
