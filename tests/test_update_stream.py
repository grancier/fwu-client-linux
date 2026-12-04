"""The assembled update stream.

The ME is sent concatenated partitions, not the image file, in the native
tool's order (Intel v15 Linux FWUpdLcl, builder 0x17600): a fixed FTPR, NFTP,
RBEP lead, then the IUPs the ME reports via FWU 0x1A -- in the ME's order,
skipping LOCL/WCOD (0x17802) and any IUP absent from the image (0x17150). The
set and order come from the live ME, so update_stream takes the inventory.
"""
import pytest

from fwu import preflight

from .test_preflight import FULL, build_image

# A representative ME 0x1A inventory order for the FULL image.
INV = ["PMCP", "PPHY", "PCHC"]
# IVBP is present in FULL but is neither mandatory nor in the inventory, so the
# native tool does not stream it; the lead is FTPR, NFTP, RBEP regardless of
# the $FPT/offset order (IVBP, RBEP, FTPR, ...).
NATIVE_ORDER = ["FTPR", "NFTP", "RBEP", "PMCP", "PPHY", "PCHC"]


def image_with(parts, versions=None, total=0x40000):
    return preflight.parse_image(build_image(parts, versions, total))


def test_stream_order_is_the_native_order_not_the_table():
    image = image_with(FULL, {0x9000: (15, 0, 56, 2834)})
    _, used = image.update_stream(INV)
    assert [n for n, _o, _l in used] == NATIVE_ORDER


def test_ivbp_is_not_streamed():
    image = image_with(FULL, {0x9000: (15, 0, 56, 2834)})
    _, used = image.update_stream(INV)
    assert "IVBP" not in [n for n, _o, _l in used]


def test_iup_order_follows_inventory():
    """Reordering the ME inventory reorders the tail; it is not sorted."""
    image = image_with(FULL, {0x9000: (15, 0, 56, 2834)})
    _, used = image.update_stream(["PCHC", "PMCP", "PPHY"])
    assert [n for n, _o, _l in used] == ["FTPR", "NFTP", "RBEP",
                                         "PCHC", "PMCP", "PPHY"]


def test_locl_and_wcod_are_skipped():
    image = image_with(FULL, {0x9000: (15, 0, 56, 2834)})
    _, used = image.update_stream(["LOCL", "PMCP", "WCOD", "PCHC"])
    names = [n for n, _o, _l in used]
    assert "LOCL" not in names and "WCOD" not in names
    assert names == ["FTPR", "NFTP", "RBEP", "PMCP", "PCHC"]


def test_inventoried_iup_absent_from_image_is_skipped():
    image = image_with(FULL, {0x9000: (15, 0, 56, 2834)})
    _, used = image.update_stream(["PMCP", "SAMF", "PCHC"])  # no SAMF in image
    assert "SAMF" not in [n for n, _o, _l in used]


def test_stream_is_a_plain_concatenation_with_no_header():
    data = bytearray(build_image(FULL, {0x9000: (15, 0, 56, 2834)}))
    tag = {name: i + 1 for i, (name, _o, _l) in enumerate(FULL)}
    for name, off, length in FULL:
        data[off:off + length] = bytes([tag[name]]) * length
    image = preflight.parse_image(bytes(data))
    payload, used = image.update_stream(INV)

    cursor = 0
    for name, _off, length in used:
        assert payload[cursor:cursor + length] == bytes([tag[name]]) * length
        cursor += length
    assert cursor == len(payload)


def test_stream_excludes_data_partitions():
    without = image_with(FULL, {0x9000: (15, 0, 56, 2834)})
    with_data = image_with(FULL + [("MFS", 0x20000, 0x5000)],
                           {0x9000: (15, 0, 56, 2834)})
    assert len(with_data.update_stream(INV)[0]) == len(without.update_stream(INV)[0])
    assert with_data.partition("MFS") is not None


def test_stream_reports_source_offsets():
    image = image_with(FULL, {0x9000: (15, 0, 56, 2834)})
    _, used = image.update_stream(INV)
    for name, offset, length in used:
        part = image.partition(name)
        assert (part.offset, part.length) == (offset, length)


def test_partition_past_end_of_image_is_refused():
    """A streamed partition running past the image end -> Intel's 0x1F9."""
    image = image_with(FULL[:-1] + [("PCHC", 0x3F000, 0x9000)],
                       {0x9000: (15, 0, 56, 2834)})
    with pytest.raises(preflight.ImageError, match="past end"):
        image.update_stream(INV)


def test_missing_mandatory_partition_is_refused():
    image = image_with([p for p in FULL if p[0] != "FTPR"],
                       {0xC000: (15, 0, 56, 2834)})
    with pytest.raises(preflight.ImageError, match="FTPR"):
        image.update_stream(INV)
