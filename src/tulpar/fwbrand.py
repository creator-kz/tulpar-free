# SPDX-License-Identifier: BUSL-1.1
"""The VM firmware's splash under Tulpar's name (1.56.0): a guest that boots showed the base system's logo — OVMF's
(UEFI guests, and Windows shows it again while it boots, from the firmware's boot graphics table) and SeaBIOS's boot
splash. Both are replaced on the node, the base system's files kept aside by dpkg's diversions (``*.evi``): an update of
EVI's firmware goes to the diverted name and the package's trigger brands it again (``tulpar firmware brand``).

OVMF's logo is the HII image package of its LogoDxe driver, inside the DXE volume that EDK II compresses with LZMA into
FVMAIN_COMPACT. It is replaced in place — the same size and format (an 8-bit image of 400×120 with its palette), so the
volume decompresses to the same size at the same place — and the volume is compressed again into the room its file has
up to the end of FVMAIN_COMPACT. A firmware of another layout is copied as it is: the guests boot, with the base
system's logo (said). The firmware of confidential guests (SEV, TDX) is left as the vendor measured it.
"""
from __future__ import annotations

import functools
import hashlib
import json
import lzma
import os
import struct
import subprocess
import tempfile
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

LZMA_GUID = uuid.UUID("EE4E5898-3914-4259-9D6E-DC7BD79403CF")
LOGO_FILE = uuid.UUID("F74D20EE-37E7-48FC-97F7-9B1047749C69")      # MdeModulePkg's LogoDxe
FW_DIR = Path("/usr/share/pve-edk2-firmware")
IMAGES = ("OVMF_CODE_4M.fd", "OVMF_CODE_4M.secboot.fd", "legacy/OVMF_CODE.fd", "legacy/OVMF_CODE.secboot.fd")
SPLASH = Path("/usr/share/qemu-server/bootsplash.jpg")            # SeaBIOS's boot splash (QEMU's -boot splash=)
ASSETS = Path("/usr/share/tulpar/firmware")                       # bootsplash.jpg, ovmf-logo.bin
ASIDE = ".evi"                                                    # the base system's file, diverted
RUN: Callable[..., Any] = subprocess.run                          # dpkg-divert
LOGO_MAGIC = b"TLOGO1"
WIDTH, HEIGHT = 400, 120
IIBT_IMAGE_8BIT, IIBT_END, HII_IMAGES = 0x14, 0x00, 0x06
SEC_GUIDED, SEC_PE32, SEC_FV_IMAGE = 0x02, 0x10, 0x17


class BrandError(Exception):
    """The firmware is not of the layout this module knows: left as it is."""


class Logo(NamedTuple):
    """An 8-bit image: ``pixels`` — one palette index a pixel, row by row; ``palette`` — 256 colours of 3 bytes in the
    firmware's order (blue, green, red)."""
    width: int
    height: int
    pixels: bytes
    palette: bytes


def read_logo(path: str | os.PathLike) -> Logo:
    data = Path(path).read_bytes()
    if data[:6] != LOGO_MAGIC:
        raise BrandError(f"{path}: не логотип прошивки")
    w, h = struct.unpack_from("<HH", data, 6)
    pixels, palette = data[10:10 + w * h], data[10 + w * h:10 + w * h + 768]
    if len(pixels) != w * h or len(palette) != 768:
        raise BrandError(f"{path}: логотип прошивки обрезан")
    return Logo(w, h, pixels, palette)


def write_logo(path: str | os.PathLike, logo: Logo) -> None:
    Path(path).write_bytes(LOGO_MAGIC + struct.pack("<HH", logo.width, logo.height) + logo.pixels + logo.palette)


# -- the firmware's volumes (PI specification, volume 3) ---------------------------------------------------------------

def _guid(b: bytes) -> uuid.UUID:
    return uuid.UUID(bytes_le=bytes(b))


def _volume(buf: bytes | bytearray, off: int) -> tuple[int, int] | None:
    """(where its files begin, its length) of the volume at ``off``, or None."""
    if off + 0x40 > len(buf) or buf[off + 40:off + 44] != b"_FVH":
        return None
    length, = struct.unpack_from("<Q", buf, off + 32)
    hlen, _csum, ext = struct.unpack_from("<HHH", buf, off + 48)
    start = off + hlen
    if ext:
        ext_size, = struct.unpack_from("<I", buf, off + ext + 16)
        start = off + ext + ext_size
    return (start + 7) & ~7, length


def _files(buf: bytes | bytearray, off: int) -> Iterator[dict]:
    got = _volume(buf, off)
    if got is None:
        return
    p, end = got[0], off + got[1]
    while p + 24 <= end and buf[p:p + 24] != b"\xff" * 24:
        attr = buf[p + 19]
        size, hdr = int.from_bytes(buf[p + 20:p + 23], "little"), 24
        if attr & 0x01:                                                    # FFS_ATTRIB_LARGE_FILE
            size, hdr = struct.unpack_from("<Q", buf, p + 24)[0], 32
        if size < hdr or p + size > end:
            return
        yield {"off": p, "name": _guid(buf[p:p + 16]), "type": buf[p + 18], "attr": attr, "size": size, "hdr": hdr,
               "end": end}
        p = (p + size + 7) & ~7


def _sections(buf: bytes | bytearray, off: int, end: int) -> Iterator[dict]:
    p = off
    while p + 4 <= end:
        size, hdr = int.from_bytes(buf[p:p + 3], "little"), 4
        if size == 0xFFFFFF:
            size, hdr = struct.unpack_from("<I", buf, p + 4)[0], 8
        if size < hdr or p + size > end:
            return
        yield {"off": p, "type": buf[p + 3], "size": size, "hdr": hdr}
        p = (p + size + 3) & ~3


def _volumes(buf: bytes | bytearray) -> Iterator[int]:
    """The offsets of the top volumes of a flash image (4 KiB apart at least)."""
    off = 0
    while off < len(buf):
        got = _volume(buf, off)
        if got is None:
            off += 0x1000
            continue
        yield off
        off += max(got[1], 0x1000)


def _compressed(buf: bytes | bytearray) -> Iterator[tuple[dict, dict, int]]:
    """(file, section, its data's offset) of every LZMA-compressed section of the top volumes' files."""
    for v in _volumes(buf):
        for f in _files(buf, v):
            for s in _sections(buf, f["off"] + f["hdr"], f["off"] + f["size"]):
                if s["type"] == SEC_GUIDED and _guid(buf[s["off"] + s["hdr"]:s["off"] + s["hdr"] + 16]) == LZMA_GUID:
                    data_off, = struct.unpack_from("<H", buf, s["off"] + s["hdr"] + 16)
                    yield f, s, data_off


def _image_package(raw: bytes | bytearray) -> int | None:
    """Where LogoDxe's HII image package is in a decompressed DXE volume."""
    for s in _sections(raw, 0, len(raw)):
        if s["type"] != SEC_FV_IMAGE:
            continue
        for f in _files(raw, s["off"] + s["hdr"]):
            if f["name"] != LOGO_FILE:
                continue
            for pe in _sections(raw, f["off"] + f["hdr"], f["off"] + f["size"]):
                if pe["type"] != SEC_PE32:
                    continue
                for i in range(pe["off"] + pe["hdr"], pe["off"] + pe["size"] - 12):
                    word, info = struct.unpack_from("<II", raw, i)
                    ln = word & 0xFFFFFF
                    if word >> 24 == HII_IMAGES and info == 12 and 12 < ln <= pe["off"] + pe["size"] - i:
                        return i
    return None


def _logo_at(raw: bytes | bytearray, pkg: int) -> tuple[Logo, int, int]:
    """(the logo, where its pixels are, where its palette's colours are) of the image package at ``pkg``."""
    ln = struct.unpack_from("<I", raw, pkg)[0] & 0xFFFFFF
    pal_off, = struct.unpack_from("<I", raw, pkg + 8)
    block = raw[pkg + 12]
    if block != IIBT_IMAGE_8BIT:
        raise BrandError(f"логотип LogoDxe — не 8-bit изображение с палитрой (блок {block:#x})")
    w, h = struct.unpack_from("<HH", raw, pkg + 14)
    if (w, h) != (WIDTH, HEIGHT):
        raise BrandError(f"логотип LogoDxe {w}×{h}, а не 400×120")
    px = pkg + 18
    if raw[px + w * h] != IIBT_END or not pal_off or pal_off + 4 + 768 > ln:
        raise BrandError("логотип LogoDxe: неизвестное устройство пакета изображений")
    count, size = struct.unpack_from("<HH", raw, pkg + pal_off)
    if count != 1 or size != 768:
        raise BrandError(f"логотип LogoDxe: палитр {count}, размер {size}")
    pal = pkg + pal_off + 4
    return Logo(w, h, bytes(raw[px:px + w * h]), bytes(raw[pal:pal + 768])), px, pal


def _dxe(image: bytes | bytearray) -> tuple[dict, dict, int, bytes, int]:
    """(file, section, data offset, the decompressed volume, its image package) of the DXE volume with LogoDxe."""
    for f, s, data_off in _compressed(image):
        comp = bytes(image[s["off"] + data_off:s["off"] + s["size"]])
        try:
            raw = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(comp)
        except lzma.LZMAError as exc:
            raise BrandError(f"сжатый том не распаковывается: {exc}") from None
        pkg = _image_package(raw)
        if pkg is not None:
            return f, s, data_off, raw, pkg
    raise BrandError("в прошивке нет LogoDxe с пакетом изображений")


def _readable(fn: Callable[..., Any]) -> Callable[..., Any]:
    """1.56.3: a file cut short (a full disk, a copy broken off) or damaged makes the parser read past its end or into
    nonsense (IndexError, struct.error, ValueError of a GUID) — a refusal like any unknown layout, never a crash: the
    brand leaves it as it is and goes on to the others, the status says «unknown», the node report keeps its verdict."""
    @functools.wraps(fn)
    def readable(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except (IndexError, ValueError, struct.error):
            raise BrandError("файл прошивки обрезан или повреждён (не читается как образ OVMF)") from None
    return readable


@_readable
def ovmf_logo(image: bytes | bytearray) -> Logo:
    """The logo OVMF ``image`` shows."""
    _f, _s, _d, raw, pkg = _dxe(image)
    return _logo_at(raw, pkg)[0]


@_readable
def patch_ovmf(image: bytes | bytearray, logo: Logo) -> bytes:
    """``image`` with ``logo`` instead of its own (same length); :class:`BrandError` — the layout is not known."""
    if (logo.width, logo.height, len(logo.pixels), len(logo.palette)) != (WIDTH, HEIGHT, WIDTH * HEIGHT, 768):
        raise BrandError("логотип для прошивки — 400×120, 256 цветов")
    f, s, data_off, raw, pkg = _dxe(image)
    raw = bytearray(raw)
    _old, px, pal = _logo_at(raw, pkg)
    raw[px:px + len(logo.pixels)] = logo.pixels
    raw[pal:pal + 768] = logo.palette
    comp = bytes(image[s["off"] + data_off:s["off"] + s["size"]])
    props, dict_size = comp[0], int.from_bytes(comp[1:5], "little")
    lc, rest = props % 9, props // 9
    new = lzma.compress(bytes(raw), format=lzma.FORMAT_ALONE,
                        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": lc, "lp": rest % 5,
                                  "pb": rest // 5}])
    new = new[:5] + len(raw).to_bytes(8, "little") + new[13:]      # EDK II reads the size from the header
    if s["hdr"] != 4 or f["hdr"] != 24 or (f["attr"] & 0x40):     # a large section or file, a checked file's data
        raise BrandError("сжатый том: неизвестное устройство файла")
    if s["off"] + s["size"] != f["off"] + f["size"]:
        raise BrandError("сжатый том: в файле есть что-то после него")
    nxt = (f["off"] + f["size"] + 7) & ~7
    if nxt < f["end"] and any(b != 0xFF for b in image[nxt:f["end"]]):
        raise BrandError("сжатый том: после его файла есть другие файлы")
    sec_size = data_off + len(new)
    file_size = s["off"] - f["off"] + sec_size
    if f["off"] + file_size > f["end"] or sec_size >= 0xFFFFFF:
        raise BrandError("сжатому тому с новым логотипом не хватает места в прошивке")
    out = bytearray(image)
    out[s["off"]:s["off"] + 3] = sec_size.to_bytes(3, "little")
    out[s["off"] + data_off:s["off"] + data_off + len(new)] = new
    out[f["off"] + file_size:f["end"]] = b"\xff" * (f["end"] - f["off"] - file_size)   # erased up to the end
    out[f["off"] + 20:f["off"] + 23] = file_size.to_bytes(3, "little")
    hdr = bytearray(out[f["off"]:f["off"] + 24])
    hdr[16] = hdr[17] = hdr[23] = 0
    out[f["off"] + 16] = (-sum(hdr)) & 0xFF                        # the header's checksum (State and File as zero)
    out[f["off"] + 17] = 0xAA                                       # no checksum of the data (FFS_FIXED_CHECKSUM)
    return bytes(out)


# -- the node: diversions, the brand and its undoing -------------------------------------------------------------------
#
# A VM may start at any moment and QEMU opens the firmware's file by its name: the name never goes missing. The base
# system's file is linked aside first, the diversion recorded without a rename, ours put in its place by a rename; given
# back the other way round (a rename of the base system's file over ours, then the record). A run broken half-way is
# finished by the next one. A running VM keeps the file it opened (its inode): it sees the new firmware when it starts.

def _state_path() -> Path:
    return Path(os.environ.get("TULPAR_STATE_DIR", "/var/lib/tulpar")) / "fwbrand.json"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _aside(path: Path) -> Path:
    return path.with_name(path.name + ASIDE)


def _who(run: Callable[..., Any], path: Path) -> str:
    """Who diverts ``path``: «tulpar», another package, «LOCAL» (the administrator) or nobody («»)."""
    p = run(["dpkg-divert", "--listpackage", str(path)], capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        raise BrandError(f"{path}: dpkg-divert — {(p.stderr or p.stdout or '').strip()[-200:]}")
    return (p.stdout or "").strip()


def _record(run: Callable[..., Any], path: Path, action: str) -> None:
    p = run(["dpkg-divert", "--package", "tulpar", "--divert", str(_aside(path)), "--no-rename", action, str(path)],
            capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        raise BrandError(f"{path}: dpkg-divert — {(p.stderr or p.stdout or '').strip()[-200:]}")


def _link_aside(path: Path) -> None:
    """``path``'s file under the diverted name too (a hard link: the same file, the name ``path`` stays)."""
    tmp = path.with_name(f".{path.name}{ASIDE}.tmp")
    tmp.unlink(missing_ok=True)
    os.link(path, tmp)
    os.replace(tmp, _aside(path))


def _divert(run: Callable[..., Any], path: Path) -> str | None:
    """The base system's ``path`` kept aside (``path.evi``), where its package's updates go from now on; None — done,
    or why ``path`` is left as it is."""
    who = _who(run, path)
    if who and who != "tulpar":
        return f"отведён {who} — оставлен как есть"
    if who == "tulpar":
        if not _aside(path).exists() and path.exists():     # given back half-way: what is in place is the base's
            _link_aside(path)
        return None
    _link_aside(path)
    _record(run, path, "--add")
    return None


def _state(path: Path) -> dict:
    try:
        got = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def brand(*, fw_dir: Path | None = None, splash: Path | None = None, assets: Path | None = None,
          state: Path | None = None, run: Callable[..., Any] | None = None) -> list[str]:
    """Tulpar's splash for the guests' firmware: what was done, one line a file."""
    fw_dir, splash, assets = fw_dir or FW_DIR, splash or SPLASH, assets or ASSETS
    state, run = state or _state_path(), run or RUN
    said: list[str] = []
    logo = read_logo(assets / "ovmf-logo.bin")
    logo_sha = _sha((assets / "ovmf-logo.bin").read_bytes())
    st = _state(state)
    for rel in IMAGES:
        path = fw_dir / rel
        if not path.exists() and not _aside(path).exists():
            continue                                    # not installed (the legacy firmware is a package of its own)
        why = _divert(run, path)
        if why:
            said.append(f"{rel}: {why}")
            continue
        orig = _aside(path).read_bytes()
        mark = {"base": _sha(orig), "logo": logo_sha}
        done = st.get(rel) or {}
        if path.exists() and done.get("base") == mark["base"] and done.get("logo") == logo_sha and \
                done.get("out") == _sha(path.read_bytes()):
            said.append(f"{rel}: уже с логотипом Tulpar")
            continue
        try:
            out, how = patch_ovmf(orig, logo), "логотип Tulpar"
        except BrandError as exc:
            why = str(exc)
            out, how = orig, f"оставлена как есть ({why})"
        _write(path, out)
        st[rel] = dict(mark, out=_sha(out), branded=out != orig)
        said.append(f"{rel}: {how}")
    if splash.exists() or _aside(splash).exists():
        why = _divert(run, splash)
        if why:
            said.append(f"{splash.name}: {why}")
        else:
            ours = (assets / "bootsplash.jpg").read_bytes()
            if not splash.exists() or splash.read_bytes() != ours:
                _write(splash, ours)
            said.append(f"{splash.name}: заставка Tulpar")
    state.parent.mkdir(parents=True, exist_ok=True)
    _write(state, json.dumps(st, indent=1).encode())
    return said


def _give_back(run: Callable[..., Any], path: Path) -> None:
    if _who(run, path) != "tulpar":
        return
    if _aside(path).exists():
        os.replace(_aside(path), path)                  # the base system's file over ours: the name never goes missing
    _record(run, path, "--remove")


def unbrand(*, fw_dir: Path | None = None, splash: Path | None = None, state: Path | None = None,
            run: Callable[..., Any] | None = None) -> None:
    """The base system's files back in their places (the package removed, or a release before 1.56 installed)."""
    fw_dir, splash, run = fw_dir or FW_DIR, splash or SPLASH, run or RUN
    for rel in IMAGES:
        _give_back(run, fw_dir / rel)
    _give_back(run, splash)
    (state or _state_path()).unlink(missing_ok=True)


def status(*, fw_dir: Path | None = None, splash: Path | None = None, state: Path | None = None) -> dict:
    """What the guests boot with, a file each: «tulpar», «base» (the base system's), «stale» (the base system's
    firmware updated, the brand not made again: guests boot the older one), «unknown» (not a firmware this module
    reads), «absent»."""
    fw_dir, splash = fw_dir or FW_DIR, splash or SPLASH
    st = _state(state or _state_path())
    out: dict[str, Any] = {"firmware": {}}
    for rel in IMAGES:
        path, base = fw_dir / rel, _aside(fw_dir / rel)
        if not path.exists():
            out["firmware"][rel] = "absent"
            continue
        if base.exists() and (st.get(rel) or {}).get("base") not in (None, _sha(base.read_bytes())):
            out["firmware"][rel] = "stale"
            continue
        try:
            logo = ovmf_logo(path.read_bytes())
            out["firmware"][rel] = "tulpar" if base.exists() and ovmf_logo(base.read_bytes()) != logo else "base"
        except BrandError:
            out["firmware"][rel] = "unknown"
    out["splash"] = "tulpar" if _aside(splash).exists() and splash.exists() else ("base" if splash.exists() else
                                                                                   "absent")
    return out
