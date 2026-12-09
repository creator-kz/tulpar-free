# SPDX-License-Identifier: BUSL-1.1
"""The installation in three questions on the ISO of Tulpar VE (docs/STAGE15.md §2) and the agent of the autopilot in
the installer environment of a server provisioned by PXE or by its BMC (docs/STAGE15.md §4).

The installer environment of EVI is the ISO's <product>-installer.squashfs over <product>-base.squashfs: the PID 1 of
/boot/initrd.img (its /init) mounts them as an overlay and runs /sbin/unconfigured.sh in it. GRUB loads a second
initramfs after the first one when the `initrd` line names two files; the kernel unpacks the second over the first, so a
file of the second replaces the file of the same name in the first. /boot/tulpar-installer.img is that second
initramfs:

* /init — the init of the ISO with one step more: before switching to the installer it copies /tulpar-installer into
  the installer's root (the overlay is writable: its upper layer is a tmpfs);
* /tulpar-installer/usr/sbin/unconfigured.sh — the script of the ISO that runs tulpar-ask before the installers: with
  the kernel argument tulpar-ask the three questions write the answer the automatic installer reads; with
  tulpar-agent=<URL> the agent of the autopilot reports the hardware to the controller and waits for its word
  (install — the automatic installer fetches its answer as it always does —, reboot, power off);
* /tulpar-installer/usr/bin/tulpar-ask (tulpar/data/installer/tulpar-ask) and its defaults (the product, the version,
  the time zone, the keyboard and the country of the answer).

The ISO build (iso/build.py) makes it for the ISO; the controller makes it again for a prepared image of automatic
provisioning (tulpar.provision.prepare_image) — from that image's own init and unconfigured.sh.

Nothing of the ISO's own files changes: the other entries of the boot menu load only the first initramfs and run the
installers of EVI as they are. Both scripts are patched at known places; a place not found stops the build — the next
ISO of EVI changed them and the patch has to be looked at again — rather than give an ISO that boots into a half-changed
installer.
"""
from __future__ import annotations

import gzip
import json
import lzma
import os
import re
import secrets
import subprocess
from pathlib import Path

__i18n_data__ = ("UNCONF_ASK",)                # a shell script of the installer, not a text of the console

HERE = Path(__file__).resolve().parent
ASK = HERE / "data" / "installer" / "tulpar-ask"
IMAGE = "/boot/tulpar-installer.img"          # the path of the second initramfs on the ISO
ROOT_DIR = "tulpar-installer"                  # inside it: the files copied over the installer's root
MTIME = 1767225600                            # 2026-01-01: a fixed time keeps the image the same build to build

INIT_ANCHOR = "    cp /.cd-info /mnt/.installer-mp/ || true\n"
INIT_ADD = ("    # Tulpar VE: the installation in three questions (docs/STAGE15.md §2): files of the second initramfs\n"
            f"    if [ -d /{ROOT_DIR} ]; then cp -a /{ROOT_DIR}/. /mnt/.installer-mp/ || true; fi\n")

UNCONF_DISPATCH = "/usr/bin/proxmox-low-level-installer dump-env\n\nif [ $proxtui -ne 0 ]; then\n"
UNCONF_ASK = """/usr/bin/proxmox-low-level-installer dump-env

# Tulpar VE: the installation in three questions (docs/STAGE15.md §2). The answers become the answer file of the
# automatic installer; «расширенная установка» starts the text installer of EVI instead; anything else stops here.
# With tulpar-agent=<URL> (automatic provisioning, docs/STAGE15.md §4) the agent of the autopilot reports the hardware
# and waits for the controller's word: install (the automatic installer goes on and fetches its answer), reboot,
# power off.
tulpar_answer=0
if grep -qw tulpar-ask /proc/cmdline; then
    tulpar_rc=0
    /usr/bin/tulpar-ask || tulpar_rc=$?
    case $tulpar_rc in
        0) start_auto_installer=1; proxtui=0; tulpar_answer=1 ;;
        3) start_auto_installer=0; proxtui=1 ;;
        *) err_reboot ;;
    esac
elif grep -q "tulpar-agent=" /proc/cmdline; then
    tulpar_rc=0
    /usr/bin/tulpar-ask --agent || tulpar_rc=$?
    case $tulpar_rc in
        0) ;;
        4) reboot_action="poweroff"; real_reboot ;;
        5) real_reboot ;;
        *) err_reboot ;;
    esac
fi

if [ $proxtui -ne 0 ]; then
"""
UNCONF_FETCH = "    if [ -f /cdrom/auto-installer-mode.toml ]; then\n"
UNCONF_FETCH_NEW = ("    if [ \"$tulpar_answer\" -eq 1 ]; then\n"
                    "        echo \"Tulpar VE: the answers of the three questions\"\n"
                    "    elif [ -f /cdrom/auto-installer-mode.toml ]; then\n")

GRUB_ANCHOR = re.compile(r"^menuentry '[^']*\(Graphical\)'", re.M)
SERIAL_CONSOLE = re.compile(r"proxtui((?: console=\S+)+)")


class PatchError(RuntimeError):
    pass


def _once(text: str, anchor: str, what: str) -> int:
    n = text.count(anchor)
    if n != 1:
        raise PatchError(f"{what}: the place to patch is found {n} times instead of once — the installer of this ISO "
                         "differs from the one the patch was made for (docs/STAGE15.md §2)")
    return text.index(anchor)


def patch_init(text: str) -> str:
    """The init of the ISO with the copy of /tulpar-installer before the switch to the installer's root."""
    if INIT_ADD in text:
        return text
    i = _once(text, INIT_ANCHOR, "initrd /init") + len(INIT_ANCHOR)
    return text[:i] + INIT_ADD + text[i:]


def patch_unconfigured(text: str) -> str:
    """unconfigured.sh with tulpar-ask before the installers (kernel argument tulpar-ask)."""
    if "/usr/bin/tulpar-ask" in text:
        return text
    i = _once(text, UNCONF_DISPATCH, "unconfigured.sh: the choice of the installer")
    text = text[:i] + UNCONF_ASK + text[i + len(UNCONF_DISPATCH):]
    i = _once(text, UNCONF_FETCH, "unconfigured.sh: the answer of the automatic installer")
    return text[:i] + UNCONF_FETCH_NEW + text[i + len(UNCONF_FETCH):]


# --- cpio (newc) ------------------------------------------------------------------------------------------------------

def decompress(data: bytes) -> bytes:
    """An initramfs as the ISO has it: zstd, gzip, xz or plain cpio."""
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return subprocess.run(["zstd", "-dcq"], input=data, capture_output=True, check=True).stdout
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    if data[:6] == b"\xfd7zXZ\x00":
        return lzma.decompress(data)
    if data[:6] == b"070701":
        return data
    raise PatchError("initrd.img: unknown compression")


def read_cpio(data: bytes) -> dict[str, tuple[int, bytes]]:
    """The members of a newc archive (concatenated archives too): name -> (mode, data)."""
    out: dict[str, tuple[int, bytes]] = {}
    pos = 0
    while pos < len(data):
        if data[pos:pos + 6] != b"070701":
            if data[pos:pos + 1] == b"\x00":     # the padding between concatenated archives
                pos += 1
                continue
            raise PatchError(f"initrd.img: not a newc cpio at byte {pos}")
        h = data[pos:pos + 110]
        mode = int(h[14:22], 16)
        size = int(h[54:62], 16)
        nlen = int(h[94:102], 16)
        name = data[pos + 110:pos + 110 + nlen - 1].decode("utf-8", "replace")
        pos = (pos + 110 + nlen + 3) & ~3
        body = data[pos:pos + size]
        pos = (pos + size + 3) & ~3
        if name == "TRAILER!!!":
            continue
        out[name] = (mode, body)
    return out


def _entry(ino: int, name: str, mode: int, body: bytes) -> bytes:
    raw = name.encode() + b"\x00"
    head = ("070701" + "".join(f"{v:08X}" for v in (
        ino, mode, 0, 0, 2 if mode & 0o040000 else 1, MTIME, len(body), 0, 0, 0, 0, len(raw), 0))).encode()
    out = head + raw
    out += b"\x00" * (-len(out) % 4)
    out += body + b"\x00" * (-len(body) % 4)
    return out


def write_cpio(members: list[tuple[str, int, bytes]]) -> bytes:
    """A newc archive of the members (name, mode with the type bits, data), directories before what is in them."""
    out = b"".join(_entry(i, name, mode, body) for i, (name, mode, body) in enumerate(members, 1))
    out += _entry(0, "TRAILER!!!", 0, b"")
    return out + b"\x00" * (-len(out) % 512)


def overlay(init_text: str, unconfigured_text: str, *, defaults: dict, ask_text: str | None = None) -> bytes:
    """The second initramfs: the patched init and the files of the three questions."""
    ask = ask_text if ask_text is not None else ASK.read_text(encoding="utf-8")
    d, f, x = 0o040755, 0o100644, 0o100755
    members = [
        ("init", x, patch_init(init_text).encode()),
        (ROOT_DIR, d, b""),
        (f"{ROOT_DIR}/usr", d, b""),
        (f"{ROOT_DIR}/usr/bin", d, b""),
        (f"{ROOT_DIR}/usr/bin/tulpar-ask", x, ask.encode()),
        (f"{ROOT_DIR}/usr/sbin", d, b""),
        (f"{ROOT_DIR}/usr/sbin/unconfigured.sh", x, patch_unconfigured(unconfigured_text).encode()),
        (f"{ROOT_DIR}/usr/share", d, b""),
        (f"{ROOT_DIR}/usr/share/tulpar-ask", d, b""),
        (f"{ROOT_DIR}/usr/share/tulpar-ask/defaults.json", f,
         (json.dumps(defaults, ensure_ascii=False, indent=1) + "\n").encode()),
    ]
    return write_cpio(members)


def defaults(*, version: str, timezone: str = "Asia/Almaty", keyboard: str = "en-us", country: str = "kz",
             domain: str = "tulpar.local") -> dict:
    return {"product": "Tulpar VE", "version": version, "timezone": timezone, "keyboard": keyboard,
            "country": country, "domain": domain}


# --- the boot menu ----------------------------------------------------------------------------------------------------

def _entry_text(title: str, args: str, extra: str = "") -> str:
    return (f"menuentry '{title}' --class debian --class gnu-linux --class gnu --class os {{\n"
            f"{extra}"
            "    echo    'Loading Tulpar VE installer ...'\n"
            f"    linux   /boot/linux26 ro ramdisk_size=16777216 rw {args}\n"
            "    echo    'Loading initial ramdisk ...'\n"
            f"    initrd  /boot/initrd.img {IMAGE}\n"
            "}\n\n")


def grub_entries(cfg: str) -> str:
    """The boot menu with «Install Tulpar VE» first (before the installers of EVI; after the automated entry of an
    automated ISO) and a timeout of 10 s also when the ISO is not automated."""
    if IMAGE in cfg:
        return cfg
    m = GRUB_ANCHOR.search(cfg)
    if not m or len(GRUB_ANCHOR.findall(cfg)) != 1:
        raise PatchError("grub.cfg: the entry of the graphical installer is not found once (docs/STAGE15.md §2)")
    serial = SERIAL_CONSOLE.search(cfg)
    if not serial:
        raise PatchError("grub.cfg: the serial console of the text installer is not found (docs/STAGE15.md §2)")
    text_mode = "    set background_color=black\n    gfxpayload=800x600x16,800x600\n"
    block = ("# Tulpar VE: the installation in three questions (docs/STAGE15.md §2)\n"
             "if [ ! -f auto-installer-mode.toml ]; then\n"
             "    set timeout-style=menu\n"
             "    set timeout=10\n"
             "fi\n\n"
             + _entry_text("Install Tulpar VE", "quiet splash=silent tulpar-ask", text_mode)
             + _serial_entry("Install Tulpar VE (Serial Console)", "", serial.group(1))
             + _entry_text("Install Tulpar VE (English)", "quiet splash=silent tulpar-ask tulpar-lang=en", text_mode)
             + _serial_entry("Install Tulpar VE (English, Serial Console)", " tulpar-lang=en", serial.group(1))
             # 1.18.0: the questions in Kazakh (the menu's font of GRUB has no Cyrillic: the entry's name in Latin)
             + _entry_text("Install Tulpar VE (Kazakh)", "quiet splash=silent tulpar-ask tulpar-lang=kk", text_mode)
             + _serial_entry("Install Tulpar VE (Kazakh, Serial Console)", " tulpar-lang=kk", serial.group(1)))
    return cfg[:m.start()] + block + cfg[m.start():]


def _serial_entry(title: str, lang: str, consoles: str) -> str:
    """An entry for a server reached over its serial console only (IPMI SOL) — in each language of the questions, as
    the menu shows them when GRUB has a serial console (1.18.0: English and Kazakh too, not Russian alone)."""
    return ("if [ x\"${show_serial_entry}\" == 'xy' ]; then\n"
            + "    " + _entry_text(title, f"splash=verbose tulpar-ask{lang}{consoles}").replace("\n", "\n    ").rstrip()
            + "\nfi\n\n")


# --- from the ISO -----------------------------------------------------------------------------------------------------

# an ISO prepared by proxmox-auto-install-assistant keeps the partition table of the ISO it was made from — its backup
# header lies past the end of the smaller image, and xorriso says SORRY (exit 32 by default) although it reads and
# writes the image correctly; only a real failure counts (the PXE lab of 1.15.0: the agent was never added to an
# image prepared from the real ISO)
XORRISO = ["xorriso", "-return_with", "FAILURE", "32"]
# only the text of a file is wanted: the squashfs of the installer carries «trusted.*» attributes on its directories,
# which a process without CAP_SYS_ADMIN (the build container) may not write — unsquashfs then fails
UNSQUASHFS = ["unsquashfs", "-no-xattrs", "-no-progress", "-f"]


def _xorriso_extract(iso: Path, src: str, dst: Path) -> None:
    subprocess.run([*XORRISO, "-osirrox", "on", "-indev", str(iso), "-extract", src, str(dst)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not dst.is_file() or not dst.stat().st_size:
        raise PatchError(f"{src} не извлечён из образа")
    dst.chmod(0o644)


def installer_squashfs(iso: Path) -> str:
    """The ISO path of the installer's squashfs (<product>-installer.squashfs)."""
    ls = subprocess.run([*XORRISO, "-indev", str(iso), "-ls", "/"], capture_output=True, text=True,
                        check=True).stdout
    names = [n.strip().strip("'") for n in ls.splitlines()]
    found = [n for n in names if n.endswith("-installer.squashfs")]
    if len(found) != 1:
        raise PatchError(f"the ISO has {len(found)} installer squashfs images instead of one")
    return "/" + found[0]


def build(iso: Path, work: Path, *, version: str, timezone: str = "Asia/Almaty", keyboard: str = "en-us",
          country: str = "kz") -> Path:
    """tulpar-installer.img for the ISO: its init and unconfigured.sh patched, tulpar-ask and the defaults added."""
    w = work / "tulpar-installer"
    w.mkdir(parents=True, exist_ok=True)
    _xorriso_extract(iso, "/boot/initrd.img", w / "initrd.img")
    members = read_cpio(decompress((w / "initrd.img").read_bytes()))
    if "init" not in members:
        raise PatchError("initrd.img has no /init")
    init_text = members["init"][1].decode()
    sq = w / "installer.squashfs"
    _xorriso_extract(iso, installer_squashfs(iso), sq)
    try:
        subprocess.run([*UNSQUASHFS, "-d", str(w / "sq"), str(sq), "usr/sbin/unconfigured.sh"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        sq.unlink()
    unconf = (w / "sq/usr/sbin/unconfigured.sh").read_text()
    out = w / "tulpar-installer.img"
    out.write_bytes(overlay(init_text, unconf, defaults=defaults(version=version, timezone=timezone,
                                                                  keyboard=keyboard, country=country)))
    # the patched scripts are checked by bash and sh before they go to the ISO
    for name, shell in (("init", "sh"), (f"{ROOT_DIR}/usr/sbin/unconfigured.sh", "bash")):
        body = read_cpio(out.read_bytes())[name][1]
        subprocess.run([shell, "-n"], input=body, check=True)
    return out


def sample_answer(work: Path, *, mirror: bool = False, perl: str = "perl") -> Path:
    """The answer tulpar-ask writes for a made-up server — an SSD (two for a mirror) and an interface with a DHCP lease,
    Enter on every question: the build gives it to the validator of the automatic installer
    (proxmox-auto-install-assistant validate-answer), so an ISO never asks questions whose answer the installer
    would refuse."""
    d = work / ("tulpar-ask-sample-zfs" if mirror else "tulpar-ask-sample")
    disks = []
    for i, name in enumerate(("sda", "sdb") if mirror else ("sda",)):
        b = d / "sysroot/sys/block" / name
        (b / "queue").mkdir(parents=True, exist_ok=True)
        (b / "queue/rotational").write_text("0\n")
        (b / "removable").write_text("0\n")
        disks.append([i, f"/dev/{name}", 480 * 2**30 // 512, "SAMPLE SSD", 512, f"/sys/block/{name}"])
    env = {"disks": disks, "total_memory": 65536, "hvm_supported": 1, "cpu_vendor_id": "GenuineIntel",
           "boot_type": "efi",
           "network": {"interfaces": {"eno1": {"name": "eno1", "mac": "b0:7b:25:00:00:01", "state": "UP",
                                               "driver": "ixgbe", "pinned_id": "0",
                                               "addresses": [{"family": "inet", "address": "10.10.0.57",
                                                              "prefix": 24}]}},
                       "routes": {"gateway4": {"dev": "eno1", "gateway": "10.10.0.1"}},
                       "dns": {"dns": ["10.10.0.2"], "domain": "dc1.local"}, "hostname": "evi01"}}
    (d / "run-env-info.json").write_text(json.dumps(env))
    (d / "defaults.json").write_text(json.dumps(defaults(version="sample")))
    out = d / "answer.toml"
    pw = secrets.token_urlsafe(18)
    lines = ["", "1 2" if mirror else "", "", "", "", "", "", pw, pw, "да"]
    p = subprocess.run([perl, str(ASK)], input="".join(x + "\n" for x in lines), capture_output=True, text=True,
                       timeout=60, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                        "TULPAR_ASK_RUN_ENV": str(d / "run-env-info.json"),
                                        "TULPAR_ASK_OUT": str(out), "TULPAR_ASK_DEFAULTS": str(d / "defaults.json"),
                                        "TULPAR_ASK_SYS": str(d / "sysroot"), "TULPAR_ASK_CMDLINE": "tulpar-ask"})
    if p.returncode != 0 or not out.exists():
        raise PatchError(f"tulpar-ask gave no answer for the sample server (rc={p.returncode}): {p.stdout[-400:]}")
    if pw in out.read_text() or pw in p.stdout:
        raise PatchError("tulpar-ask: the password is in its answer or on its screen")
    return out


# --- the agent of the autopilot in a prepared image of automatic provisioning (docs/STAGE15.md §4) -----------------

AUTO_ENTRY = re.compile(r"(menuentry '[^']*\(Automated\)'[^{]*\{.*?\n\s*\})", re.S)


def agent_grub(cfg: str, agent_url: str) -> str:
    """The automated entry of a prepared image boots the agent: its kernel argument and the second initramfs."""
    if not re.fullmatch(r"http://[A-Za-z0-9.:\[\]-]+(:\d+)?/[A-Za-z0-9/._-]*", agent_url):
        raise PatchError(f"адрес агента: {agent_url!r}")
    entries = AUTO_ENTRY.findall(cfg)
    if not entries:
        raise PatchError("grub.cfg подготовленного образа: нет пункта автоматической установки")
    out = cfg
    for e in entries:
        if "tulpar-agent=" in e:
            continue
        new = re.sub(r"(\n\s*linux\s+\S+[^\n]*?proxmox-start-auto-installer)", rf"\1 tulpar-agent={agent_url}", e,
                     count=1)
        new = re.sub(r"(\n\s*initrd\s+/boot/initrd\.img)(\s*\n)", rf"\1 {IMAGE}\2", new, count=1)
        if new == e or IMAGE not in new or "tulpar-agent=" not in new:
            raise PatchError("grub.cfg подготовленного образа: строки linux/initrd пункта автоматической установки "
                             "не такие, как ожидалось")
        out = out.replace(e, new)
    return out


def agent_cd(iso: Path, overlay_img: Path, work: Path, agent_url: str) -> None:
    """The automated entry of the boot menu of a bootable prepared image (the virtual CD of a BMC) boots the agent:
    the overlay goes into the image, the entry loads it and names the agent's address."""
    w = Path(work) / ".agent-cd"
    w.mkdir(parents=True, exist_ok=True)
    try:
        _xorriso_extract(Path(iso), "/boot/grub/grub.cfg", w / "grub.cfg")
        (w / "grub.new").write_text(agent_grub((w / "grub.cfg").read_text(), agent_url))
        subprocess.run([*XORRISO, "-dev", str(iso), "-boot_image", "any", "keep",
                        "-map", str(w / "grub.new"), "/boot/grub/grub.cfg", "-map", str(overlay_img), IMAGE],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # read back: xorriso's SORRY is tolerated (the stale partition table), so a write it did not make must be
        # seen here, not in a server that boots without the agent
        try:
            _xorriso_extract(Path(iso), "/boot/grub/grub.cfg", w / "grub.back")
            _xorriso_extract(Path(iso), IMAGE, w / "overlay.back")
            same = (w / "grub.back").read_bytes() == (w / "grub.new").read_bytes() and \
                (w / "overlay.back").read_bytes() == Path(overlay_img).read_bytes()
        except (subprocess.CalledProcessError, PatchError, OSError):
            same = False
        if not same:
            raise PatchError("образ для BMC: меню загрузки или агент не записаны в образ")
    finally:
        import shutil
        shutil.rmtree(w, ignore_errors=True)


def iso_defaults(iso: Path, work: Path) -> dict | None:
    """The defaults of the questions the image was built with (its /tulpar/build-info.json: the version, the time
    zone, the keyboard, the country) — None for an image without them (EVI's own, or older than 1.15.0)."""
    dst = Path(work) / ".build-info.json"
    try:
        _xorriso_extract(Path(iso), "/tulpar/build-info.json", dst)
        info = json.loads(dst.read_text("utf-8"))
    except (PatchError, subprocess.CalledProcessError, OSError, ValueError):
        return None
    finally:
        dst.unlink(missing_ok=True)
    if not isinstance(info, dict) or not info.get("tulpar"):
        return None
    q = info.get("installer") if isinstance(info.get("installer"), dict) else {}
    keep = {k: str(q[k]) for k in ("timezone", "keyboard", "country") if q.get(k)}
    return defaults(version=str(info["tulpar"]), **keep)


def agent_image(initrd: Path, iso: Path, work: Path, *, agent_url: str | None, version: str = "") -> Path:
    """The second initramfs for a prepared image — from that image's own init (initrd.img) and unconfigured.sh (its
    installer squashfs) — as work/tulpar-installer.img; with ``agent_url`` the automated entry of the boot menu of
    ``iso`` (a bootable image: the virtual CD of a BMC) boots the agent too (``agent_cd``)."""
    members = read_cpio(decompress(Path(initrd).read_bytes()))
    if "init" not in members:
        raise PatchError("initrd.img: нет /init")
    w = Path(work) / ".agent"
    w.mkdir(parents=True, exist_ok=True)
    sq = w / "installer.squashfs"
    import shutil
    try:
        _xorriso_extract(Path(iso), installer_squashfs(Path(iso)), sq)
        subprocess.run([*UNSQUASHFS, "-d", str(w / "sq"), str(sq), "usr/sbin/unconfigured.sh"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out = Path(work) / "tulpar-installer.img"
        # 1.17.0 (backlog): the defaults the image was built with — the menu entries of a prepared CD showed none
        out.write_bytes(overlay(members["init"][1].decode(), (w / "sq/usr/sbin/unconfigured.sh").read_text(),
                                defaults=iso_defaults(Path(iso), w) or defaults(version=version or "")))
        for name, shell in (("init", "sh"), (f"{ROOT_DIR}/usr/sbin/unconfigured.sh", "bash")):
            subprocess.run([shell, "-n"], input=read_cpio(out.read_bytes())[name][1], check=True)
    finally:
        shutil.rmtree(w, ignore_errors=True)
    if agent_url:
        agent_cd(Path(iso), out, Path(work), agent_url)
    return out
