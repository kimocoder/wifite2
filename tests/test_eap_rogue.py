"""Tests for the offline enterprise rogue-AP orchestration module."""

import json
import subprocess
import sys

import pytest

from wifite.util import eap_rogue
from wifite.util import eap_credentials


# RFC 2759 section 9.2 test vectors (shared with eap_credentials tests).
RFC_AUTH_CHALLENGE = "5B5D7C7D7B3F2F3E3C2C602132262628"
RFC_PEER_CHALLENGE = "21402324255E262A28295F2B3A337C7E"
RFC_USERNAME = "User"
RFC_NT_RESPONSE = "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"
RFC_CHALLENGE_HASH = "d02e4386bce91226"


def test_config_contains_key_directives():
    config = eap_rogue.build_hostapd_config("CorpWiFi", 6, "wlan0")
    for directive in ("ieee8021x=1", "eap_server=1", "ssid=CorpWiFi",
                      "channel=6", "interface=wlan0", "wpa_key_mgmt=WPA-EAP",
                      "eap_user_file=", "server_cert=", "private_key="):
        assert directive in config


def test_hw_mode_switches_by_channel():
    assert "hw_mode=g" in eap_rogue.build_hostapd_config("x", 11, "wlan0")
    assert "hw_mode=a" in eap_rogue.build_hostapd_config("x", 36, "wlan0")
    assert eap_rogue.hw_mode_for_channel(14) == "g"
    assert eap_rogue.hw_mode_for_channel(36) == "a"


def test_optional_private_key_passwd():
    assert "private_key_passwd=" not in eap_rogue.build_hostapd_config("x", 1, "wlan0")
    config = eap_rogue.build_hostapd_config("x", 1, "wlan0", private_key_passwd="whatever")
    assert "private_key_passwd=whatever" in config


@pytest.mark.parametrize("ssid,channel,interface", [
    ("", 6, "wlan0"),
    ("x" * 33, 6, "wlan0"),
    ("x", 0, "wlan0"),
    ("x", -1, "wlan0"),
    ("x", 15, "wlan0"),
    ("x", 200, "wlan0"),
    ("x", True, "wlan0"),
    ("x", "6", "wlan0"),
    ("x", 6, ""),
    ("x", 6, "   "),
])
def test_invalid_inputs_raise(ssid, channel, interface):
    with pytest.raises(ValueError):
        eap_rogue.build_hostapd_config(ssid, channel, interface)
    with pytest.raises(ValueError):
        eap_rogue.plan_capture(ssid, channel, interface)


def test_plan_references_eap_credentials_and_mode_5500():
    plan = eap_rogue.plan_capture("CorpWiFi", 6, "wlan0")
    assert plan["target_ssid"] == "CorpWiFi"
    assert plan["channel"] == 6
    assert plan["interface"] == "wlan0"
    blob = json.dumps(plan)
    assert "wifite.util.eap_credentials" in blob
    assert plan["output"]["hashcat_mode"] == 5500
    assert plan["limitations"]
    assert any("hostapd-wpe" in lim or "FreeRADIUS" in lim
               for lim in plan["limitations"])


def test_credentials_from_capture_matches_eap_credentials_rfc_vector():
    via_rogue = eap_rogue.credentials_from_capture(
        RFC_USERNAME, RFC_AUTH_CHALLENGE, RFC_PEER_CHALLENGE, RFC_NT_RESPONSE)
    direct = eap_credentials.build_crackable(
        RFC_USERNAME, RFC_AUTH_CHALLENGE, RFC_PEER_CHALLENGE, RFC_NT_RESPONSE)
    assert via_rogue == direct
    assert via_rogue["challenge_hash"] == RFC_CHALLENGE_HASH
    assert via_rogue["hashcat_mode"] == 5500


def _run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "wifite.util.eap_rogue", *args],
        capture_output=True, text=True)


def test_cli_config_output():
    result = _run_cli("config", "--ssid", "CorpWiFi", "--channel", "6",
                      "--interface", "wlan0")
    assert result.returncode == 0
    assert "ieee8021x=1" in result.stdout
    assert "ssid=CorpWiFi" in result.stdout


def test_cli_plan_output_json():
    result = _run_cli("plan", "--ssid", "CorpWiFi", "--channel", "36",
                      "--interface", "wlan1")
    assert result.returncode == 0
    plan = json.loads(result.stdout)
    assert plan["channel"] == 36
    assert plan["output"]["hashcat_mode"] == 5500


def test_cli_rejects_invalid_channel():
    result = _run_cli("config", "--ssid", "x", "--channel", "999",
                      "--interface", "wlan0")
    assert result.returncode == 2
    assert "error" in result.stderr
