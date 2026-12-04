"""An in-memory fake CSME ME for testing the FWU write path offline.

This is a test double, not an emulator. It speaks just enough of the MEI/HECI
protocol -- the MKHI version and FWCAPS queries, and the FWU 0x12/0x18/0x1A
queries plus the START/DATA/END update sequence -- to exercise the real client
end to end without a device.

The END structure check reproduces the native tool's assembly CONTRACT, read
out of Intel's v15 Linux FWUpdLcl (builder 0x17600):

    stream = FTPR, NFTP, RBEP            (fixed lead, rodata 0x2b308)
             + each IUP the ME reports via FWU 0x1A, in the ME's order,
               skipping LOCL/WCOD (0x17802) and skipping any IUP absent from
               the image (0x17150 returns found=0 -> caller logs and moves on).

The lead names and skip set are hardcoded HERE, independently of fwu.preflight,
so a wrong constant in the code under test is still caught. What this does NOT
model is Intel's signature verification -- a green test means the client obeys
the observable contract, not that a real flash would be accepted.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from fwu import clients, preflight

# FWU reply statuses (subset; values match fwu.status where they overlap).
S_SUCCESS = 0x000
S_BAD_ENV = 0x081
S_BAD_LENGTH = 0x206
S_NOT_STARTED = 0x2C7
S_SEQUENCE = 0x2C8
S_WRONG_STRUCTURE = 0x2C9

UNKNOWN_RESPONSE = 0xFF
STATUS_UNKNOWN = 0x8D

CMD_START, CMD_DATA, CMD_END = 0x02, 0x04, 0x06
CMD_Q12, CMD_Q18, CMD_Q1A, CMD_LEGACY = 0x12, 0x18, 0x1A, 0x00

FWU_MAX_MSG, FWU_PROTO = 4096, 1
MKHI_MAX_MSG, MKHI_PROTO = 2048, 2

_IDLE, _STARTED, _ENDED = "idle", "started", "ended"

# Native facts, hardcoded here on purpose (independent of fwu.preflight).
_LEAD = ("FTPR", "NFTP", "RBEP")
_SKIP = frozenset({"LOCL", "WCOD"})


def _u32(b, off=0):
    return struct.unpack_from("<I", b, off)[0]


def _fwu_reply(code, status, data=b""):
    return struct.pack("<2I", code, status) + data


def _unknown_reply():
    return struct.pack("<2I", UNKNOWN_RESPONSE, STATUS_UNKNOWN)


def native_stream(image_bytes, iup_inventory):
    """The bytes the native tool would stream for this image + ME inventory.

    Written here independently of fwu.preflight.update_stream. `iup_inventory`
    is the ordered list of IUP names the ME reports.
    """
    img = preflight.parse_image(image_bytes)
    names = list(_LEAD)
    for name in iup_inventory:
        if name in _SKIP:
            continue
        if img.partition(name) is None:
            continue
        names.append(name)
    chunks = []
    for name in names:
        p = img.partition(name)
        if p is None:
            raise ValueError(f"fake oracle: mandatory {name} missing from image")
        chunks.append(image_bytes[p.offset:p.offset + p.length])
    return b"".join(chunks), names


@dataclass
class FakeMe:
    """A fake ME. Shared across connections; holds the update oracle."""

    expected_assembly: bytes
    updatable_size: int
    fw_versions: list
    iups: list                             # [(name, (maj,min,hotfix,build)), ...]
    local_update_enabled: bool = True
    busy_toggle_0x18: bool = False
    committed: bytes | None = None
    _q18_calls: int = 0

    @classmethod
    def from_image(cls, image_bytes, iups=None, fw_versions=None, **kw):
        if iups is None:
            iups = [("PMCP", (150, 2, 10, 1020)), ("PCHC", (15, 0, 0, 1021))]
        inv_names = [n for n, _ in iups]
        assembly, _ = native_stream(image_bytes, inv_names)
        fw = fw_versions or [
            ("operational", (15, 0, 42, 2384)),
            ("recovery", (15, 0, 20, 1466)),
            ("fitc", (15, 0, 42, 2384)),
        ]
        return cls(expected_assembly=assembly, updatable_size=len(assembly),
                   fw_versions=fw, iups=iups, **kw)

    def connect(self, guid):
        if guid == clients.FWU:
            return _FwuConn(self)
        if guid == clients.MKHI:
            return _MkhiConn(self)
        raise ValueError(f"fake ME has no client {guid}")

    def _iup_blob(self):
        entry_len = 0x30
        blob = bytearray(16)
        struct.pack_into("<I", blob, 8, entry_len)
        struct.pack_into("<I", blob, 12, len(self.iups))
        for name, quad in self.iups:
            e = bytearray(entry_len)
            e[0:4] = name.encode("ascii").ljust(4, b"\x00")[:4]
            struct.pack_into("<4H", e, 8, *quad)
            blob += e
        return bytes(blob)


class _Conn:
    max_msg = 0
    proto_ver = 0

    def __init__(self, me):
        self.me = me
        self._reply = b""

    def send(self, payload):
        self._reply = self.handle(bytes(payload))
        return len(payload)

    def recv(self, timeout=None):
        return self._reply

    def close(self):
        pass

    def handle(self, request):   # pragma: no cover - overridden
        raise NotImplementedError


class _MkhiConn(_Conn):
    max_msg = MKHI_MAX_MSG
    proto_ver = MKHI_PROTO

    def handle(self, req):
        group, command = req[0], req[1]
        if group == 0xFF and command == 0x02:
            body = b"".join(
                struct.pack("<4H", minor, major, build, hotfix)
                for _, (major, minor, hotfix, build) in self.me.fw_versions)
            return bytes([0xFF, 0x82, 0x00, 0x00]) + body
        if group == 0x03 and command == 0x02:
            rule = _u32(req, 4)
            val = 1 if (rule == 7 and self.me.local_update_enabled) else 0
            return (bytes([0x03, 0x82, 0x00, 0x00])
                    + struct.pack("<I", rule) + bytes([4]) + struct.pack("<I", val))
        return bytes([group, command | 0x80, 0x00, 0x01])


class _FwuConn(_Conn):
    max_msg = FWU_MAX_MSG
    proto_ver = FWU_PROTO

    def __init__(self, me):
        super().__init__(me)
        self.state = _IDLE
        self.declared = 0
        self.buf = bytearray()

    def handle(self, req):
        if len(req) < 4:
            return _unknown_reply()
        cmd = _u32(req, 0)

        if cmd == CMD_LEGACY:
            return _unknown_reply()
        if cmd == CMD_Q12:
            return _fwu_reply(0x13, S_SUCCESS, b"\x00" * 16)
        if cmd == CMD_Q18:
            self.me._q18_calls += 1
            if self.me.busy_toggle_0x18 and self.me._q18_calls % 2 == 1:
                return _fwu_reply(0x19, 0x2BE)
            return _fwu_reply(0x19, S_SUCCESS,
                              struct.pack("<I", self.me.updatable_size))
        if cmd == CMD_Q1A:
            return _fwu_reply(0x1B, S_SUCCESS, self.me._iup_blob())

        if cmd == CMD_START:
            return self._start(req)
        if cmd == CMD_DATA:
            return self._data(req)
        if cmd == CMD_END:
            return self._end(req)
        return _unknown_reply()

    def _start(self, req):
        if len(req) < 90:
            return _fwu_reply(0x03, S_BAD_LENGTH)
        length, env = _u32(req, 4), req[12]
        if env != 0:
            return _fwu_reply(0x03, S_BAD_ENV)
        if length == 0 or length != self.me.updatable_size:
            return _fwu_reply(0x03, S_BAD_LENGTH)
        self.state, self.declared, self.buf = _STARTED, length, bytearray()
        return _fwu_reply(0x03, S_SUCCESS, b"\x00" * 16)

    def _data(self, req):
        if self.state != _STARTED:
            return _fwu_reply(0x05, S_NOT_STARTED)
        if len(req) < 11:
            return _fwu_reply(0x05, S_BAD_LENGTH)
        clen = _u32(req, 4)
        payload = req[11:11 + clen]
        if len(payload) != clen:
            return _fwu_reply(0x05, S_BAD_LENGTH)
        self.buf += payload
        if len(self.buf) > self.declared:
            return _fwu_reply(0x05, S_BAD_LENGTH)
        return _fwu_reply(0x05, S_SUCCESS)

    def _end(self, req):
        if self.state != _STARTED:
            return _fwu_reply(0x07, S_SEQUENCE)
        if len(self.buf) != self.declared:
            return _fwu_reply(0x07, S_BAD_LENGTH)
        if bytes(self.buf) != self.me.expected_assembly:
            self.state = _IDLE
            return _fwu_reply(0x07, S_WRONG_STRUCTURE)
        self.state = _ENDED
        self.me.committed = bytes(self.buf)
        return _fwu_reply(0x07, S_SUCCESS)


# ---------------------------------------------------------------------------
# A synthetic CSME-shaped image, so tests need no Intel firmware on disk.
# ---------------------------------------------------------------------------
def build_image(partitions, ftpr_version=(15, 0, 56, 2834)):
    """Lay out a minimal $FPT image.

    `partitions` is a list of (name, length) in $FPT-table order. Body offsets
    are assigned sequentially after the table (so table order == offset order).
    A $MN2 manifest carrying `ftpr_version` is embedded inside FTPR.
    """
    header_len = entry_len = 0x20
    count = len(partitions)
    offset = header_len + count * entry_len
    layout = []
    for name, length in partitions:
        layout.append((name, offset, length))
        offset += length
    total = offset

    img = bytearray(total)
    img[0:4] = b"$FPT"
    struct.pack_into("<I", img, 4, count)
    img[10] = header_len
    for i, (name, off, length) in enumerate(layout):
        e = header_len + i * entry_len
        img[e:e + 4] = name.encode("ascii").ljust(4, b"\x00")[:4]
        struct.pack_into("<I", img, e + 8, off)
        struct.pack_into("<I", img, e + 12, length)

    for name, off, length in layout:
        img[off:off + length] = bytes((i + (off & 0xFF)) & 0xFF for i in range(length))
        if name == "FTPR":
            sig = off + 0x40
            img[sig:sig + 4] = b"$MN2"
            struct.pack_into("<4H", img, sig + 8, *ftpr_version)
    return bytes(img)
