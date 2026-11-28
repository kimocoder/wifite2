"""Regression tests for the hostap 2026-1 Basic MLE Link ID bounds check.

These encode the exact invariant added by the two upstream fixes:
  * wpa_supplicant bss.c  (commit 00e74b2f6e21...): STA/BSS Basic MLE path.
  * hostapd ieee802_11_eht.c (commit 708a42475819...): AP Per-STA Profile path.

Valid Link IDs are 0..MAX_NUM_MLD_LINKS-1 (0..14); Link ID 15 is the
out-of-range value both patches reject. The tests work on frame bytes only;
nothing is transmitted.
"""

import subprocess
import sys

import pytest

from wifite.util import mle_validation as mle


def test_constants_match_upstream():
    # src/common/defs.h and src/common/ieee802_11_defs.h, wpa_supplicant 2.11.
    assert mle.MAX_NUM_MLD_LINKS == 15
    assert mle.EHT_ML_LINK_ID_MSK == 0x0F
    assert mle.BASIC_MLE_STA_CTRL_LINK_ID_MASK == 0x000F


@pytest.mark.parametrize("link_id", range(0, 15))
def test_valid_link_ids_accepted(link_id):
    assert mle.link_id_is_valid(link_id) is True
    assert mle.classify_link_id(link_id)["status"] == "in_range"


def test_reserved_link_id_15_is_rejected():
    # The exact value an unpatched parser mishandles (indexes links[15] of a
    # 15-element array / sets BIT(15) beyond the valid-links range).
    assert mle.link_id_is_valid(15) is False
    result = mle.classify_link_id(15)
    assert result["status"] == "out_of_range"
    assert result["accepted_by_patched_parser"] is False
    assert "MAX_NUM_MLD_LINKS" in result["note"]


# --- STA / BSS path: link_id = common_info.variable[0] & EHT_ML_LINK_ID_MSK ---

@pytest.mark.parametrize("high_nibble", [0x00, 0x30, 0xA0, 0xF0])
def test_basic_mle_extraction_masks_high_bits(high_nibble):
    # Only the low nibble is the Link ID; upper bits belong to other fields.
    for link_id in range(0, 16):
        byte = high_nibble | link_id
        assert mle.extract_basic_mle_link_id(byte) == link_id


def test_basic_mle_valid_vs_invalid_frame_byte():
    # Link ID Info byte carrying Link ID 14 (valid) then 15 (rejected).
    assert mle.link_id_is_valid(mle.extract_basic_mle_link_id(0x2E)) is True   # ..1110
    assert mle.link_id_is_valid(mle.extract_basic_mle_link_id(0x2F)) is False  # ..1111


# --- AP path: control = WPA_GET_LE16(pos); link_id = control & 0x000F ---

@pytest.mark.parametrize("link_id", range(0, 16))
def test_per_sta_profile_little_endian_extraction(link_id):
    # STA Control low nibble holds the Link ID; build the LE16 on the wire.
    control = 0x0A00 | link_id  # arbitrary upper bits + link_id
    sta_control_bytes = bytes([control & 0xFF, (control >> 8) & 0xFF])
    assert mle.extract_per_sta_profile_link_id_bytes(sta_control_bytes) == link_id
    assert mle.extract_per_sta_profile_link_id(control) == link_id


def test_per_sta_profile_rejects_link_id_15_on_wire():
    sta_control_bytes = bytes([0x0F, 0x00])  # LE16 = 0x000F -> link_id 15
    link_id = mle.extract_per_sta_profile_link_id_bytes(sta_control_bytes)
    assert link_id == 15
    assert mle.link_id_is_valid(link_id) is False


def test_per_sta_profile_requires_two_bytes():
    with pytest.raises(ValueError):
        mle.extract_per_sta_profile_link_id_bytes(b"\x0f")


# --- observation scanning --------------------------------------------------

def test_scan_separates_anomalies_from_valid():
    report = mle.scan_observed_link_ids([
        0, 14,
        ("per-sta-profile", 15),
        ("basic-mle", 15),
    ])
    assert report["observed"] == 4
    assert report["out_of_range"] == 2
    assert all(f["advisory"] == mle.ADVISORY for f in report["findings"])
    assert report["source"].startswith("https://w1.fi/")


def test_scan_accepts_tuples_and_bare_ints():
    report = mle.scan_observed_link_ids([7, ("per-sta-profile", 3)])
    assert report["out_of_range"] == 0
    assert report["findings"][0]["path"] == "basic-mle"
    assert report["findings"][1]["path"] == "per-sta-profile"


# --- input validation ------------------------------------------------------

@pytest.mark.parametrize("bad", [True, 1.0, "3", None, -1, 256])
def test_extract_basic_mle_rejects_non_byte(bad):
    with pytest.raises(ValueError):
        mle.extract_basic_mle_link_id(bad)


@pytest.mark.parametrize("bad", [True, 1.5, "0", -1, 0x10000])
def test_extract_per_sta_profile_rejects_bad_control(bad):
    with pytest.raises(ValueError):
        mle.extract_per_sta_profile_link_id(bad)


# --- CLI -------------------------------------------------------------------

def _run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "wifite.util.mle_validation", *args],
        capture_output=True, text=True)


def test_cli_valid_basic_mle_exits_zero():
    result = _run_cli("0x0e")
    assert result.returncode == 0
    assert "status:         in_range" in result.stdout


def test_cli_out_of_range_basic_mle_exits_one():
    result = _run_cli("0x0f")
    assert result.returncode == 1
    assert "status:         out_of_range" in result.stdout


def test_cli_per_sta_profile_little_endian():
    result = _run_cli("--path", "per-sta-profile", "0f00")
    assert result.returncode == 1
    assert "link_id:        15" in result.stdout


def test_cli_decimal_link_id():
    assert _run_cli("14").returncode == 0
    assert _run_cli("15").returncode == 1


def test_cli_rejects_malformed_hex():
    result = _run_cli("0xZZ")
    assert result.returncode == 2
    assert "error" in result.stderr
