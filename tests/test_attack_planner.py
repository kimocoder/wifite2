"""Tests for the PMF-aware attack planner (offline decision logic)."""

import subprocess
import sys

from wifite.util import attack_planner as ap


def _attacks(plan):
    return [s["attack"] for s in plan]


def _step(plan, attack):
    return next(s for s in plan if s["attack"] == attack)


def test_wep_is_single_direct_attack():
    plan = ap.plan_attacks(encryption="WEP")
    assert _attacks(plan) == ["wep"]


def test_open_network_is_evil_twin_only():
    plan = ap.plan_attacks(encryption="OPN")
    assert _attacks(plan) == ["evil-twin"]


def test_owe_has_no_crack_path():
    plan = ap.plan_attacks(encryption="OWE")
    assert _attacks(plan) == ["owe-transition-check"]


def test_enterprise_routes_to_eap_capture():
    plan = ap.plan_attacks(encryption="WPA2", akms="MGT")
    assert _attacks(plan) == ["enterprise-eap"]
    assert "5500" in _step(plan, "enterprise-eap")["reason"]


def test_wpa2_prefers_pmkid_before_handshake():
    plan = ap.plan_attacks(encryption="WPA2", akms="PSK", pmf_status="disabled")
    attacks = _attacks(plan)
    assert attacks.index("pmkid") < attacks.index("wpa-handshake")
    assert _step(plan, "pmkid")["needs_deauth"] is False
    assert _step(plan, "wpa-handshake")["needs_deauth"] is True


def test_pmf_required_deprioritizes_deauth_and_marks_ineffective():
    plan = ap.plan_attacks(encryption="WPA2", akms="PSK", pmf_status="required")
    handshake = _step(plan, "wpa-handshake")
    pmkid = _step(plan, "pmkid")
    assert handshake["deauth_effective"] is False
    # Deauth-dependent step is pushed behind the deauth-free PMKID.
    assert pmkid["priority"] < handshake["priority"]
    assert _attacks(plan).index("pmkid") < _attacks(plan).index("wpa-handshake")


def test_present_client_removes_deauth_requirement():
    plan = ap.plan_attacks(encryption="WPA2", akms="PSK", pmf_status="disabled",
                           has_clients=True)
    assert _step(plan, "wpa-handshake")["needs_deauth"] is False


def test_wps_unlocked_runs_before_key_attacks():
    plan = ap.plan_attacks(encryption="WPA2", akms="PSK", wps="unlocked")
    attacks = _attacks(plan)
    assert attacks[0] == "wps"
    assert attacks.index("wps") < attacks.index("pmkid")
    assert _step(plan, "wps")["viable"] is True


def test_transition_includes_downgrade_and_pmkid():
    plan = ap.plan_attacks(encryption="WPA3", akms="SAE PSK", pmf_status="optional")
    attacks = _attacks(plan)
    assert "transition-downgrade" in attacks
    assert "pmkid" in attacks
    downgrade = _step(plan, "transition-downgrade")
    assert downgrade["viable"] is True
    assert downgrade["needs_deauth"] is True


def test_sae_only_has_no_handshake_capture():
    plan = ap.plan_attacks(encryption="WPA3", akms="SAE", pmf_status="required")
    attacks = _attacks(plan)
    assert "wpa3-sae" in attacks
    assert "wpa-handshake" not in attacks


def test_plan_is_sorted_by_priority():
    plan = ap.plan_attacks(encryption="WPA2", akms="PSK", wps="unlocked",
                           pmf_status="optional")
    priorities = [s["priority"] for s in plan]
    assert priorities == sorted(priorities)


def test_plan_from_target_adapter():
    class FakeTarget:
        primary_encryption = "WPA2"
        full_authentication_string = "PSK"
        pmf_status = "required"
        wps = None
        clients = []
    plan = ap.plan_from_target(FakeTarget())
    assert "pmkid" in _attacks(plan)
    assert _step(plan, "wpa-handshake")["deauth_effective"] is False


def test_order_items_by_plan_follows_plan():
    plan = ap.plan_attacks(encryption="WPA2", akms="PSK", pmf_status="required")
    items = [{"kind": "wpa-handshake"}, {"kind": "pmkid"}]
    ordered = ap.order_items_by_plan(items, lambda it: it["kind"], plan)
    assert [it["kind"] for it in ordered] == ["pmkid", "wpa-handshake"]


def test_order_items_by_plan_keeps_unknowns_last_and_stable():
    plan = ap.plan_attacks(encryption="WPA2", akms="PSK", pmf_status="disabled")
    items = ["pmkid", "mystery-a", "wpa-handshake", "mystery-b"]
    ordered = ap.order_items_by_plan(items, lambda s: s, plan)
    assert ordered.index("pmkid") < ordered.index("wpa-handshake")
    # planned labels precede unknowns; unknowns keep their original order
    assert ordered.index("wpa-handshake") < ordered.index("mystery-a")
    assert ordered.index("mystery-a") < ordered.index("mystery-b")


def test_cli_outputs_json_plan():
    result = subprocess.run(
        [sys.executable, "-m", "wifite.util.attack_planner", "WPA2",
         "--akms", "PSK", "--pmf", "required"],
        capture_output=True, text=True)
    assert result.returncode == 0
    assert '"attack": "pmkid"' in result.stdout
