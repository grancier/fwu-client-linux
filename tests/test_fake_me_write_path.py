"""End-to-end exercise of the FWU write path against an in-memory fake ME.

The client's START/DATA/END sequence has never run on real silicon. These
tests run it in full against `fwu.testing.fake_me.FakeMe`, whose END check
reproduces the native tool's assembly contract (fixed FTPR, NFTP, RBEP lead,
then the ME's 0x1A IUP inventory in order, skipping LOCL/WCOD and IUPs absent
from the image) -- grounded in Intel's v15 Linux disassembly, not in the code
under test. A pass means the client obeys that contract, NOT that a real flash
would be accepted (no signature verification is modelled).
"""
import pytest

from fwu import flash, probe, update
from fwu.preflight import ImageError, parse_image
from fwu.testing.fake_me import FakeMe, build_image

# $FPT-table order (== offset order here) is deliberately NOT the native stream
# order: IVBP sits first by offset, FTPR fourth. The native order leads with
# FTPR regardless, so any lingering offset/table-order bug is visible.
PARTITIONS = [
    ("IVBP", 300), ("RBEP", 500), ("NFTP", 4000), ("FTPR", 6000),
    ("PMCP", 300), ("PPHY", 150), ("PCHC", 120),
]

# The ME's 0x1A inventory order: not sorted, PCHC before PMCP, and it contains
# LOCL (must be skipped) and SAMF (absent from the image -> skipped).
INVENTORY = [
    ("PCHC", (15, 0, 0, 1021)),
    ("PMCP", (150, 2, 10, 1020)),
    ("LOCL", (1, 0, 0, 0)),
    ("PPHY", (12, 14, 215, 2015)),
    ("SAMF", (1, 17, 0, 0)),
]
INV_NAMES = [n for n, _ in INVENTORY]

# Native stream order for this image + inventory.
EXPECTED_ORDER = ["FTPR", "NFTP", "RBEP", "PCHC", "PMCP", "PPHY"]


@pytest.fixture
def image_bytes():
    return build_image(PARTITIONS)


@pytest.fixture
def fake(image_bytes):
    return FakeMe.from_image(image_bytes, iups=INVENTORY)


def _stream(image_bytes):
    return parse_image(image_bytes).update_stream(INV_NAMES)


def test_update_stream_is_native_order(image_bytes):
    _, used = _stream(image_bytes)
    assert [name for name, _o, _l in used] == EXPECTED_ORDER


def test_ivbp_and_skipped_iups_are_not_streamed(image_bytes):
    _, used = _stream(image_bytes)
    names = {name for name, _o, _l in used}
    assert "IVBP" not in names     # present in image, not mandatory, not inventory
    assert "LOCL" not in names     # inventory, but on the skip list
    assert "SAMF" not in names     # inventory, but absent from the image


def test_iup_tail_follows_inventory_not_sort(image_bytes):
    _, used = _stream(image_bytes)
    tail = [name for name, _o, _l in used][3:]
    assert tail == ["PCHC", "PMCP", "PPHY"]   # inventory order, not sorted/offset


def test_full_write_sequence_succeeds(image_bytes, fake):
    payload, used = _stream(image_bytes)
    reply = flash.run_update(payload, device=fake, env=0)

    assert reply.ok
    assert reply.code == update.END_RESPONSE_CODE       # 7
    assert fake.committed == payload
    assert [name for name, _o, _l in used] == EXPECTED_ORDER


def test_progress_callback_sees_every_stage(image_bytes, fake):
    stages = []
    payload, _ = _stream(image_bytes)
    flash.run_update(payload, device=fake, env=0,
                     progress=lambda stage, i, n, r: stages.append(stage))
    assert stages[0] == "start" and stages[-1] == "end"
    assert stages.count("data") >= 2


def test_sending_the_raw_file_is_refused_at_start(image_bytes, fake):
    with pytest.raises(flash.UpdateAborted) as exc:
        flash.run_update(image_bytes, device=fake, env=0)
    assert "FWU_START refused" in str(exc.value)
    assert fake.committed is None


def test_wrong_environment_is_refused_at_start(image_bytes, fake):
    payload, _ = _stream(image_bytes)
    with pytest.raises(flash.UpdateAborted) as exc:
        flash.run_update(payload, device=fake, env=1)
    assert "FWU_START refused" in str(exc.value)
    assert fake.committed is None


def test_wrong_order_is_refused_at_end(image_bytes, fake):
    """Right length and framing, wrong assembly order -> 0x2C9 at END."""
    img = parse_image(image_bytes)
    parts = img.stream_order(INV_NAMES)
    bad = b"".join(image_bytes[p.offset:p.offset + p.length] for p in reversed(parts))
    assert len(bad) == fake.updatable_size             # same length, wrong order

    with pytest.raises(flash.UpdateAborted) as exc:
        flash.run_update(bad, device=fake, env=0)
    assert "FWU_END refused" in str(exc.value) and "0x2C9" in str(exc.value)
    assert fake.committed is None


def test_missing_mandatory_partition_raises():
    img = build_image([("IVBP", 300), ("NFTP", 4000), ("FTPR", 6000),
                       ("PMCP", 300), ("PCHC", 120)])   # no RBEP
    with pytest.raises(ImageError) as exc:
        parse_image(img).update_stream(INV_NAMES)
    assert "RBEP" in str(exc.value)


def test_preflight_passes_against_fake(image_bytes, fake, tmp_path, monkeypatch):
    monkeypatch.setattr(flash, "_sysfs", lambda name: "ENABLED")
    path = tmp_path / "update.bin"
    path.write_bytes(image_bytes)

    report = flash.run_preflight(str(path), device=fake, expect_sha256=None)

    assert report.ok, report.problems
    assert report.running_version == (15, 0, 42, 2384)
    assert [n for n, _v in report.installed_iups] == INV_NAMES
    assert report.local_update_enabled is True


def test_probe_classifies_the_update_triple(fake):
    findings = probe.run(device=fake)
    assert probe.controls_valid(findings)
    triple = {f.command: f for f in findings if f.command in (0x02, 0x04, 0x06)}
    assert all(f.implemented for f in triple.values())


def test_discover_env_identifies_zero(fake):
    value, rows = flash.discover_env(device=fake)
    assert value == 0
    assert dict(rows)[0x00] != dict(rows)[0x01]


def test_updatable_size_retries_through_busy(image_bytes):
    from fwu import fwu as fwu_mod
    fake = FakeMe.from_image(image_bytes, iups=INVENTORY, busy_toggle_0x18=True)
    assert fwu_mod.get_updatable_size(device=fake) == fake.updatable_size
