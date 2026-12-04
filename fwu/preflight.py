"""Image parsing and pre-write gates.

Pure functions over a CSME firmware image plus values read from the ME. No
device access happens here, so every gate is unit-testable offline.

A wrong image fails closed, because the ME verifies manifests before it
commits. A malformed *sequence* has no such protection, which is why these
gates run before anything is sent.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

FPT_SIGNATURE = b"$FPT"
MN2_SIGNATURE = b"$MN2"

# The fixed lead of a full update, in the exact order Intel's v15 Linux
# FWUpdLcl streams it: the literal "FTPR" then the name table at rodata
# 0x2b308 ("FTPR NFTP RBEP"). Missing-from-image is a hard error.
MANDATORY_STREAM_ORDER = ("FTPR", "NFTP", "RBEP")

# IUP names the native tool never streams even when the ME lists them
# (0x17802: compared against "LOCL" 0x4c434f4c and "WCOD" 0x444f4357).
IUP_SKIP = frozenset({"LOCL", "WCOD"})

# Independent Update Partitions a full image is expected to carry.
REQUIRED_IUPS = ("PMCP", "PCHC")

_FPT_ENTRY_LEN = 0x20


class ImageError(ValueError):
    """The image is not a usable CSME update image."""


@dataclass
class Partition:
    name: str
    offset: int
    length: int
    flags: int

    @property
    def present(self) -> bool:
        """Zero-length or 0xFF-flagged entries are placeholders, not data."""
        return self.length > 0 and (self.flags >> 24) != 0xFF


@dataclass
class Manifest:
    offset: int
    version: tuple
    date: int

    @property
    def version_str(self) -> str:
        return ".".join(str(v) for v in self.version)


@dataclass
class Image:
    data: bytes
    partitions: list = field(default_factory=list)
    manifests: list = field(default_factory=list)

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def partition(self, name):
        for p in self.partitions:
            if p.name == name and p.present:
                return p
        return None

    @property
    def fw_version(self) -> tuple:
        """Operational firmware version, from the manifest inside FTPR."""
        ftpr = self.partition("FTPR")
        if ftpr is None:
            raise ImageError("no FTPR partition, cannot determine version")
        for m in self.manifests:
            if ftpr.offset <= m.offset < ftpr.offset + ftpr.length:
                return m.version
        raise ImageError("no manifest inside FTPR")

    @property
    def fw_version_str(self) -> str:
        return ".".join(str(v) for v in self.fw_version)

    def stream_order(self, iup_inventory):
        """The partitions to stream, in the native tool's order.

        Mirrors Intel's v15 Linux FWUpdLcl full-update builder (0x17600):

          1. a fixed lead of FTPR, NFTP, RBEP (0x2b308); each MUST be present;
          2. then one entry per IUP the ME reports via FWU 0x1A, in the ME's
             order, skipping LOCL/WCOD (0x17802) and skipping any IUP that is
             not present in this image (0x17150 returns found=0 -> the caller
             logs and moves on).

        This is image x live-ME: the IUP set and order come from the running
        ME, not from the image or a static list. `iup_inventory` is the ordered
        list of IUP names from fwu.get_iup_inventory.

        Returns a list of Partition, in stream order.
        """
        order = []
        for name in MANDATORY_STREAM_ORDER:
            p = self.partition(name)
            if p is None:
                raise ImageError(
                    f"mandatory partition {name} missing from image")
            order.append(p)
        for name in iup_inventory:
            if name in IUP_SKIP:
                continue
            p = self.partition(name)
            if p is None:
                continue   # native skips an inventoried IUP absent here
            order.append(p)
        return order

    def update_stream(self, iup_inventory):
        """Assemble the bytes the ME expects, in the native order.

        The ME is not sent the image file. The native tool allocates a buffer
        the size of the summed selected-partition lengths and concatenates them
        with no header (sum at 0x16f4d, malloc 0x16fe9, copy 0x17048), then
        declares that total as the FWU_START image length.

        `iup_inventory` is the ordered IUP-name list from the live ME (FWU
        0x1A). Returns (payload, [(name, offset, length), ...]).
        """
        chunks, used = [], []
        for part in self.stream_order(iup_inventory):
            end = part.offset + part.length
            if end > self.size:
                # Intel refuses the same way, its error 0x1F9, at 0x170a0.
                raise ImageError(
                    f"partition {part.name} runs past end of image "
                    f"({end} > {self.size})")
            chunks.append(self.data[part.offset:end])
            used.append((part.name, part.offset, part.length))

        if not chunks:
            raise ImageError("no partitions to stream")
        return b"".join(chunks), used


def _parse_manifest_at(data, sig_offset):
    """Decode the manifest header whose $MN2 signature sits at sig_offset."""
    start = sig_offset - 0x1C
    if start < 0 or start + 0x34 > len(data):
        return None
    date = struct.unpack_from("<I", data, start + 0x14)[0]
    major, minor, hotfix, build = struct.unpack_from("<4H", data, start + 0x24)
    return Manifest(offset=start, version=(major, minor, hotfix, build), date=date)


def parse_image(data: bytes) -> Image:
    """Parse the $FPT partition table and every $MN2 manifest."""
    if not data:
        raise ImageError("image is empty")

    fpt = data.find(FPT_SIGNATURE)
    if fpt < 0:
        raise ImageError("no $FPT partition table found")

    count = struct.unpack_from("<I", data, fpt + 4)[0]
    header_len = data[fpt + 10]
    if not 0 < count <= 128:
        raise ImageError(f"implausible $FPT entry count {count}")
    if header_len < 0x20:
        raise ImageError(f"implausible $FPT header length {header_len}")

    partitions = []
    for i in range(count):
        off = fpt + header_len + i * _FPT_ENTRY_LEN
        if off + _FPT_ENTRY_LEN > len(data):
            break
        name = data[off:off + 4].rstrip(b"\x00\xff").decode("ascii", "replace")
        p_off, p_len = struct.unpack_from("<II", data, off + 8)
        flags = struct.unpack_from("<I", data, off + 28)[0]
        partitions.append(Partition(name, p_off, p_len, flags))

    manifests = []
    pos = 0
    while True:
        pos = data.find(MN2_SIGNATURE, pos)
        if pos < 0:
            break
        m = _parse_manifest_at(data, pos)
        if m is not None:
            manifests.append(m)
        pos += 4

    return Image(data=data, partitions=partitions, manifests=manifests)


def check_structure(image: Image) -> list:
    """Structural gates. Returns failure strings; empty list means pass."""
    problems = []

    for name in MANDATORY_STREAM_ORDER:
        if image.partition(name) is None:
            problems.append(f"mandatory partition {name} missing")

    for name in REQUIRED_IUPS:
        if image.partition(name) is None:
            problems.append(f"required IUP {name} not stitched into the image")

    for p in image.partitions:
        if p.present and p.offset + p.length > image.size:
            problems.append(
                f"partition {p.name} runs past end of image "
                f"({p.offset + p.length} > {image.size})")

    if not image.manifests:
        problems.append("no $MN2 manifests found")

    return problems


def check_against_platform(image: Image, running_version) -> list:
    """Gates comparing the image against the ME's running version.

    running_version is the operational version as a 4-tuple.

    Note: we deliberately do NOT gate on FWU 0x18 ("updatable size"). That
    value is the ME's total updatable region and includes partitions the
    native tool does not stream (e.g. IVBP), so it is not the length of the
    assembled stream and an equality check against it is meaningless.
    """
    problems = []
    img = image.fw_version
    running = tuple(running_version)

    if img[0] != running[0]:
        problems.append(
            f"major version differs: image {img[0]}, running {running[0]}; "
            "the ME rejects cross-major updates")

    if img <= running:
        problems.append(
            f"image {image.fw_version_str} is not newer than running "
            f"{'.'.join(str(v) for v in running)}; same-or-older needs the "
            "allow-same-version path, which is not implemented")

    return problems
