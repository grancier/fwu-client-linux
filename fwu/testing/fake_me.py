"""An in-memory fake CSME ME for testing the FWU write path offline.

This is a test double, not an emulator. It speaks just enough of the MEI/HECI
protocol -- the MKHI version and FWCAPS queries, and the FWU START/DATA/END
update sequence -- to exercise the real client end to end without a device.

What it DOES model (the checkable write-verification contract):

  * per-connection update state and ordering: DATA or END before START is
    refused; a second START is refused;
  * FWU_START validation of the UpdateEnvironment byte (0 accepted, else the
    bad-environment status the live ME returns) and of the declared length
    (must equal the summed updatable-partition size);
  * FWU_DATA accumulation with per-chunk length framing and overflow refusal;
  * FWU_END structural check: the reassembled stream must equal an expected
    assembly computed INDEPENDENTLY of fwu.update (select the code partitions,
    concatenate in ascending flash offset), else status 0x2C9, "Wrong
    structure of Update Image" -- the exact refusal the real ME gave once.

What it does NOT model: Intel's RSA/manifest signature verification. We do not
have Intel's keys and would not forge them, so a green test here means "the
client obeys the observable FWU contract", NOT "the real flash will succeed".
That last claim is only settleable by a real write, which this exists to avoid.

Routing is by client GUID, so the same fake threads through the whole stack
(preflight, probe, discover_env, run_update) via the existing `device=`
parameter: `MeiChannel` treats any non-string device as a transport object.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from fwu import clients, preflight

# FWU reply statuses (subset; values match fwu.status where they overlap).
S_SUCCESS = 0x000
S_BAD_ENV = 0x081           # UpdateEnvironment not accepted
S_BAD_LENGTH = 0x206        # declared/received length wrong (also env-probe row)
S_NOT_STARTED = 0x2C7       # DATA/END with no live START on this connection
S_SEQUENCE = 0x2C8          # END with nothing received, or double START
S_WRONG_STRUCTURE = 0x2C9   # reassembled image does not match expectations

# Unknown-command envelope, observed live.
UNKNOWN_RESPONSE = 0xFF
STATUS_UNKNOWN = 0x8D

# Command codes (the ME's numbering).
CMD_START, CMD_DATA, CMD_END = 0x02, 0x04, 0x06
CMD_Q12, CMD_Q18, CMD_Q1A, CMD_LEGACY = 0x12, 0x18, 0x1A, 0x00

FWU_MAX_MSG, FWU_PROTO = 4096, 1
MKHI_MAX_MSG, MKHI_PROTO = 2048, 2

_IDLE, _STARTED, _ENDED = "idle", "started", "ended"


def _u32(b, off=0):
    return struct.unpack_from("<I", b, off)[0]


def _fwu_reply(code, status, data=b""):
    return struct.pack("<2I", code, status) + data


def _unknown_reply():
    return struct.pack("<2I", UNKNOWN_RESPONSE, STATUS_UNKNOWN)


@dataclass
class FakeMe:
    """A fake ME. Shared across connections; holds the update oracle."""

    expected_assembly: bytes
    updatable_size: int
    fw_versions: list                      # [(name, (maj,min,hotfix,build)), ...]
    iups: list                             # [(name, (maj,min,hotfix,build)), ...]
    local_update_enabled: bool = True
    busy_toggle_0x18: bool = False         # emulate the 0x18 success/BUSY alternation
    committed: bytes | None = None         # set when an END fully validates
    _q18_calls: int = 0

    @classmethod
    def from_image(cls, image_bytes, **kw):
        """Build the oracle from an image, independently of fwu.update.

        Uses the shared $FPT parser for ground truth, then selects the code
        partitions and orders them by ascending flash offset here -- the
        ordering decision is made in this file, not borrowed from the code
        under test.
        """
        img = preflight.parse_image(image_bytes)
        code = sorted(
            (p for p in img.partitions
             if p.name in preflight.CODE_PARTITIONS and p.present),
            key=lambda p: p.offset,
        )
        assembly = b"".join(image_bytes[p.offset:p.offset + p.length] for p in code)
        size = sum(p.length for p in code)
        fw = kw.pop("fw_versions", [
            ("operational", (15, 0, 42, 2384)),
            ("recovery", (15, 0, 20, 1466)),
            ("fitc", (15, 0, 42, 2384)),
        ])
        iups = kw.pop("iups", [("PMCP", (150, 2, 10, 1020)),
                               ("PCHC", (15, 0, 0, 1021))])
        return cls(expected_assembly=assembly, updatable_size=size,
                   fw_versions=fw, iups=iups, **kw)

    # -- transport interface used by MeiChannel ----------------------------
    def connect(self, guid):
        if guid == clients.FWU:
            return _FwuConn(self)
        if guid == clients.MKHI:
            return _MkhiConn(self)
        raise ValueError(f"fake ME has no client {guid}")

    # -- helpers for the responders ----------------------------------------
    def _iup_blob(self):
        entry_len = 0x30
        blob = bytearray(16)
        struct.pack_into("<I", blob, 8, entry_len)          # _IUP_SIZE_OFFSET
        struct.pack_into("<I", blob, 12, len(self.iups))    # _IUP_COUNT_OFFSET
        for name, quad in self.iups:
            e = bytearray(entry_len)
            e[0:4] = name.encode("ascii").ljust(4, b"\x00")[:4]
            struct.pack_into("<4H", e, 8, *quad)            # _IUP_VERSION_OFFSET
            blob += e
        return bytes(blob)


class _Conn:
    """Bridges MeiChannel's send/recv to a synchronous responder."""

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
        if group == 0xFF and command == 0x02:            # GET_FW_VERSION
            body = b"".join(
                struct.pack("<4H", minor, major, build, hotfix)
                for _, (major, minor, hotfix, build) in self.me.fw_versions)
            return bytes([0xFF, 0x82, 0x00, 0x00]) + body
        if group == 0x03 and command == 0x02:            # FWCAPS GET_RULE
            rule = _u32(req, 4)
            val = 1 if (rule == 7 and self.me.local_update_enabled) else 0
            return (bytes([0x03, 0x82, 0x00, 0x00])
                    + struct.pack("<I", rule) + bytes([4]) + struct.pack("<I", val))
        return bytes([group, command | 0x80, 0x00, 0x01])  # result != 0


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
                return _fwu_reply(0x19, 0x2BE)            # STATUS_BUSY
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
        # A header-only probe (4 bytes) is recognised but fails on length.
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
    are assigned sequentially after the table. A $MN2 manifest carrying
    `ftpr_version` is embedded inside FTPR so Image.fw_version resolves.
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
        # flags at e+28 left 0 -> present

    for name, off, length in layout:
        img[off:off + length] = bytes((i + (off & 0xFF)) & 0xFF for i in range(length))
        if name == "FTPR":
            sig = off + 0x40                       # start = sig-0x1C is inside FTPR
            img[sig:sig + 4] = b"$MN2"
            struct.pack_into("<4H", img, sig + 8, *ftpr_version)  # start+0x24
    return bytes(img)
