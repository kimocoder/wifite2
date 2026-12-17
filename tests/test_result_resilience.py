"""Regression tests for cracked.json persistence hardening (CrackResult).

Covers: never dropping prior results when the file is corrupt/unexpected,
atomic writes, and malformed-JSON tolerance in load_all/load_ignored/load.
"""

import json

import pytest

from wifite.model.result import CrackResult
from wifite.model.wpa_result import CrackResultWPA


@pytest.fixture
def cracked(tmp_path, monkeypatch):
    path = tmp_path / "cracked.json"
    monkeypatch.setattr(CrackResult, "cracked_file", str(path))
    return path


def _wpa(essid="net", bssid="AA:BB:CC:DD:EE:FF", key="pass"):
    return CrackResultWPA(bssid=bssid, essid=essid,
                          handshake_file="/tmp/hs.cap", key=key)


def test_save_preserves_prior_entries(cracked):
    _wpa(essid="one", bssid="AA:AA:AA:AA:AA:AA").save()
    _wpa(essid="two", bssid="BB:BB:BB:BB:BB:BB").save()
    data = json.loads(cracked.read_text())
    assert isinstance(data, list) and len(data) == 2
    assert {d["essid"] for d in data} == {"one", "two"}


def test_corrupt_file_is_backed_up_not_wiped(cracked, tmp_path):
    cracked.write_text("{ this is not valid json")
    _wpa(essid="new").save()
    # The new result is saved...
    assert [d["essid"] for d in json.loads(cracked.read_text())] == ["new"]
    # ...and the unreadable data is preserved, not silently dropped.
    backups = list(tmp_path.glob("cracked.json.corrupt-*"))
    assert backups, "corrupt file must be backed up, not discarded"
    assert "not valid json" in backups[0].read_text()


def test_non_list_json_is_backed_up(cracked, tmp_path):
    cracked.write_text('{"type": "WPA"}')  # valid JSON, wrong shape
    _wpa(essid="new").save()
    assert isinstance(json.loads(cracked.read_text()), list)
    assert list(tmp_path.glob("cracked.json.corrupt-*"))


def test_save_is_atomic_no_temp_leftover(cracked):
    _wpa(essid="a").save()
    assert json.loads(cracked.read_text())              # valid JSON
    assert list(cracked.parent.glob(".cracked-*.tmp")) == []  # no leftovers


def test_load_all_empty_on_non_list(cracked):
    cracked.write_text('{"not": "a list"}')
    assert CrackResult.load_all() == []


def test_load_all_filters_non_dict_items(cracked):
    cracked.write_text(json.dumps([1, {"type": "IGN", "bssid": "AA"}, "x"]))
    assert CrackResult.load_all() == [{"type": "IGN", "bssid": "AA"}]


def test_load_ignored_bssids_survives_malformed(cracked):
    # The original startup crash: item.get() over list-of-scalars.
    cracked.write_text(json.dumps([1, 2, 3]))
    assert CrackResult.load_ignored_bssids() == []


def test_load_tolerates_missing_fields(cracked):
    # Previously raised KeyError on a WPA row missing handshake_file/key/date.
    result = CrackResult.load({"type": "WPA", "bssid": "AA", "essid": "x"})
    assert result is not None


def test_load_rejects_non_dict():
    assert CrackResult.load("not-a-dict") is None
