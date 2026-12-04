"""End-to-end exercise of the FWU write path against an in-memory fake ME.

The real client's START/DATA/END sequence has never run, because nobody will
fire it at live silicon. These tests run it in full against `fwu.testing.
fake_me.FakeMe`, which enforces the observable FWU contract (ordering, env,
declared length, and a structural check computed independently of fwu.update).

A pass means the client obeys that contract; it is NOT evidence that a real
flash would succeed -- the fake does not verify Intel signatures.
"""
import pytest

from fwu import flash, probe, update
from fwu.preflight import CODE_PARTITIONS, parse_image
from fwu.testing.fake_me import FakeMe, build_image

# $FPT-table order == offset order here; FTPR is large enough to force several
# DATA chunks over a 4096-byte channel (chunk ceiling 4084).
PARTITIONS = [
    ("IVBP", 100), ("RBEP", 200), ("FTPR", 6000), ("NFTP", 3000),
    ("PMCP", 300), ("PPHY", 150), ("PCHC", 120),
]
CODE_TOTAL = sum(n for name, n in PARTITIONS if name in CODE_PARTITIONS)


@pytest.fixture
def image_bytes():
    return build_image(PARTITIONS)


@pytest.fixture
def fake(image_bytes):
    return FakeMe.from_image(image_bytes)


def _payload(image_bytes):
    payload, _ = parse_image(image_bytes).update_stream()
    return payload


def test_oracle_matches_updatable_size(fake):
    assert fake.updatable_size == CODE_TOTAL


def test_full_write_sequence_succeeds(image_bytes, fake):
    payload = _payload(image_bytes)
    assert len(payload) == CODE_TOTAL

    reply = flash.run_update(payload, device=fake, env=0)

    assert reply.ok
    assert reply.code == update.END_RESPONSE_CODE      # 7
    assert fake.committed == payload                   # every byte, in order
    assert len(fake.committed) == fake.updatable_size


def test_progress_callback_sees_every_stage(image_bytes, fake):
    stages = []
    flash.run_update(_payload(image_bytes), device=fake, env=0,
                     progress=lambda stage, i, n, r: stages.append(stage))
    assert stages[0] == "start"
    assert stages[-1] == "end"
    assert stages.count("data") >= 2                   # multi-chunk payload


def test_sending_the_raw_file_is_refused_at_start(image_bytes, fake):
    """The file is larger than the updatable size, so START's length is wrong."""
    with pytest.raises(flash.UpdateAborted) as exc:
        flash.run_update(image_bytes, device=fake, env=0)
    assert "FWU_START refused" in str(exc.value)
    assert fake.committed is None


def test_wrong_environment_is_refused_at_start(image_bytes, fake):
    with pytest.raises(flash.UpdateAborted) as exc:
        flash.run_update(_payload(image_bytes), device=fake, env=1)
    assert "FWU_START refused" in str(exc.value)
    assert fake.committed is None


def test_wrong_partition_order_is_refused_at_end(image_bytes, fake):
    """Correct length and framing, wrong assembly order -> 0x2C9 at END."""
    img = parse_image(image_bytes)
    code = sorted((p for p in img.partitions
                   if p.name in CODE_PARTITIONS and p.present),
                  key=lambda p: p.offset)
    bad = b"".join(image_bytes[p.offset:p.offset + p.length]
                   for p in reversed(code))
    assert len(bad) == fake.updatable_size            # same length, wrong order

    with pytest.raises(flash.UpdateAborted) as exc:
        flash.run_update(bad, device=fake, env=0)
    assert "FWU_END refused" in str(exc.value)
    assert "0x2C9" in str(exc.value)
    assert fake.committed is None                     # fail closed, nothing written


def test_preflight_passes_against_fake(image_bytes, fake, tmp_path, monkeypatch):
    monkeypatch.setattr(flash, "_sysfs", lambda name: "ENABLED")
    path = tmp_path / "update.bin"
    path.write_bytes(image_bytes)

    report = flash.run_preflight(str(path), device=fake, expect_sha256=None)

    assert report.ok, report.problems
    assert report.running_version == (15, 0, 42, 2384)
    assert report.updatable_size == CODE_TOTAL
    assert report.local_update_enabled is True


def test_probe_classifies_the_update_triple(fake):
    findings = probe.run(device=fake)
    assert probe.controls_valid(findings)
    triple = {f.command: f for f in findings if f.command in (0x02, 0x04, 0x06)}
    assert all(f.implemented for f in triple.values())


def test_discover_env_identifies_zero(fake):
    value, rows = flash.discover_env(device=fake)
    assert value == 0
    by_env = dict(rows)
    assert by_env[0x00] != by_env[0x01]               # env 0 distinguishable


def test_updatable_size_retries_through_busy(image_bytes):
    from fwu import fwu as fwu_mod
    fake = FakeMe.from_image(image_bytes, busy_toggle_0x18=True)
    assert fwu_mod.get_updatable_size(device=fake) == CODE_TOTAL
