"""Tests for WPA3 transition-mode downgrade planning (offline logic)."""

import subprocess
import sys

import pytest

from wifite.util import transition_downgrade as td


@pytest.mark.parametrize("akms,expected", [
    ("SAE PSK", True),
    ("SAE,PSK", True),
    (["SAE", "PSK"], True),
    ("SAE", False),
    ("PSK", False),
    ("FT-SAE FT-PSK", True),
    ("", False),
    (None, False),
])
def test_is_transition_mode(akms, expected):
    assert td.is_transition_mode(akms) is expected


def test_pmf_optional_plans_evil_twin_downgrade():
    plan = td.plan_downgrade("SAE PSK", pmf_status="optional")
    assert plan["viable"] is True
    assert plan["method"] == "evil-twin-downgrade"
    assert plan["rogue_rsn"] == {
        "proto": "WPA2", "akm": "PSK", "pairwise": "CCMP",
        "mfp_capable": False, "mfp_required": False,
    }


def test_pmf_disabled_plans_evil_twin_downgrade():
    plan = td.plan_downgrade("SAE PSK", pmf_status="disabled")
    assert plan["method"] == "evil-twin-downgrade"
    assert plan["rogue_rsn"] is not None


def test_pmf_required_falls_back_to_pmkid_not_deauth():
    plan = td.plan_downgrade("SAE PSK", pmf_status="required")
    assert plan["viable"] is True
    assert plan["method"] == "pmkid"
    assert plan["rogue_rsn"] is None
    assert "deauth" in plan["reason"].lower()


def test_wps_takes_priority_in_transition():
    plan = td.plan_downgrade("SAE PSK", pmf_status="optional", has_wps=True)
    assert plan["method"] == "wps"


def test_sae_only_is_not_downgradable():
    plan = td.plan_downgrade("SAE", pmf_status="required")
    assert plan["viable"] is False
    assert plan["method"] is None
    assert "dragonblood" in plan["reason"].lower()


def test_psk_only_is_not_transition():
    plan = td.plan_downgrade("PSK", pmf_status="disabled")
    assert plan["transition_mode"] is False
    assert plan["viable"] is False


def test_plan_from_target_infers_from_encryption_fields():
    class FakeTarget:
        full_authentication_string = "SAE PSK"
        primary_encryption = "WPA3"
        pmf_status = "optional"
        wps = None
    plan = td.plan_from_target(FakeTarget())
    assert plan["method"] == "evil-twin-downgrade"


def test_cli_exit_codes():
    viable = subprocess.run(
        [sys.executable, "-m", "wifite.util.transition_downgrade", "SAE PSK",
         "--pmf", "optional"], capture_output=True, text=True)
    assert viable.returncode == 0
    assert "evil-twin-downgrade" in viable.stdout

    not_viable = subprocess.run(
        [sys.executable, "-m", "wifite.util.transition_downgrade", "PSK"],
        capture_output=True, text=True)
    assert not_viable.returncode == 1
