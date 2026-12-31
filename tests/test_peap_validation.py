"""Tests for the CVE-2023-52160 PEAP/TTLS client-profile exposure check."""

import json
import subprocess
import sys

import pytest

from wifite.util import peap_validation as peap


def test_exposed_no_ca_no_name_match():
    result = peap.classify_profile({
        "eap": "PEAP", "inner": "MSCHAPV2",
        "ca_cert": False, "server_name_check": False})
    assert result["status"] == "exposed"
    assert result["advisory"] == "CVE-2023-52160"
    assert result["source"].startswith("https://security-tracker.debian.org/")


def test_protected_ca_and_name_match():
    result = peap.classify_profile({
        "eap": "PEAP", "inner": "MSCHAPV2",
        "ca_cert": True, "server_name_check": True})
    assert result["status"] == "protected"


def test_ca_set_but_no_name_match_is_not_this_cve():
    # A pinned CA prevents the CVE-2023-52160 Phase-2 bypass; the missing
    # server-name check is a separate weakness, surfaced as a note not as
    # this CVE.
    result = peap.classify_profile({
        "eap": "TTLS", "inner": "PAP",
        "ca_cert": True, "server_name_check": False})
    assert result["status"] == "protected"
    assert "not CVE-2023-52160" in result["note"]


def test_no_ca_is_exposed_even_with_name_check():
    # ca_cert absent is the CVE's precondition, regardless of server-name check.
    result = peap.classify_profile({
        "eap": "PEAP", "inner": "MSCHAPV2",
        "ca_cert": False, "server_name_check": True})
    assert result["status"] == "exposed"


def test_incomplete_when_ca_unknown():
    result = peap.classify_profile({
        "eap": "PEAP", "inner": "GTC",
        "ca_cert": None, "server_name_check": True})
    assert result["status"] == "incomplete"


def test_incomplete_when_methods_unknown():
    assert peap.classify_profile(
        {"inner": "MSCHAPV2", "ca_cert": False,
         "server_name_check": False})["status"] == "incomplete"


@pytest.mark.parametrize("profile", [
    {"eap": "TLS", "inner": "TLS", "ca_cert": False, "server_name_check": False},
    {"eap": "PEAP", "inner": "TLS", "ca_cert": False, "server_name_check": False},
    {"eap": "PWD", "inner": "MSCHAPV2", "ca_cert": False, "server_name_check": False},
])
def test_out_of_scope_profiles_are_not_applicable(profile):
    result = peap.classify_profile(profile)
    assert result["status"] == "protected"
    assert "not" in result["reason"].lower()


@pytest.mark.parametrize("inner", ["MSCHAPV2", "GTC", "PAP"])
def test_all_password_inners_in_scope(inner):
    result = peap.classify_profile({
        "eap": "PEAP", "inner": inner,
        "ca_cert": False, "server_name_check": False})
    assert result["status"] == "exposed"


def test_case_insensitive_methods():
    result = peap.classify_profile({
        "eap": "peap", "inner": "mschapv2",
        "ca_cert": False, "server_name_check": False})
    assert result["status"] == "exposed"


@pytest.mark.parametrize("profile", [
    "not-a-dict",
    {"eap": 5, "inner": "MSCHAPV2"},
    {"eap": "PEAP", "inner": "MSCHAPV2", "ca_cert": "false"},
    {"eap": "PEAP", "inner": "MSCHAPV2", "server_name_check": 1},
    {"eap": "PEAP", "inner": "MSCHAPV2", "name": 7},
])
def test_input_validation_rejects_bad_profiles(profile):
    with pytest.raises(ValueError):
        peap.classify_profile(profile)


def test_scan_profiles_counts_and_shape():
    report = peap.scan_profiles([
        {"name": "corp", "eap": "PEAP", "inner": "MSCHAPV2",
         "ca_cert": False, "server_name_check": False},
        {"name": "safe", "eap": "PEAP", "inner": "MSCHAPV2",
         "ca_cert": True, "server_name_check": True},
    ])
    assert report["scanned"] == 2
    assert report["exposed"] == 1
    assert report["advisory"] == "CVE-2023-52160"
    assert len(report["limitations"]) >= 1


def test_scan_accepts_single_object():
    report = peap.scan_profiles({"eap": "PEAP", "inner": "MSCHAPV2",
                                 "ca_cert": False, "server_name_check": False})
    assert report["scanned"] == 1
    assert report["exposed"] == 1


def _run_cli(tmp_path, payload):
    path = tmp_path / "profiles.json"
    path.write_text(json.dumps(payload))
    return subprocess.run(
        [sys.executable, "-m", "wifite.util.peap_validation", str(path)],
        capture_output=True, text=True)


def test_cli_exposed_exits_one(tmp_path):
    result = _run_cli(tmp_path, {"eap": "PEAP", "inner": "MSCHAPV2",
                                 "ca_cert": False, "server_name_check": False})
    assert result.returncode == 1
    assert '"exposed": 1' in result.stdout


def test_cli_clean_exits_zero(tmp_path):
    result = _run_cli(tmp_path, {"eap": "PEAP", "inner": "MSCHAPV2",
                                 "ca_cert": True, "server_name_check": True})
    assert result.returncode == 0
    assert '"exposed": 0' in result.stdout


def test_cli_bad_json_exits_two(tmp_path):
    path = tmp_path / "profiles.json"
    path.write_text("{not json")
    result = subprocess.run(
        [sys.executable, "-m", "wifite.util.peap_validation", str(path)],
        capture_output=True, text=True)
    assert result.returncode == 2
    assert "error" in result.stderr


def test_cli_missing_file_exits_two(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "wifite.util.peap_validation",
         str(tmp_path / "nope.json")],
        capture_output=True, text=True)
    assert result.returncode == 2
