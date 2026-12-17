from types import SimpleNamespace
from unittest.mock import Mock, patch

from wifite.attack.wpa3 import AttackWPA3SAE
from wifite.attack.wpa3_strategy import WPA3AttackStrategy
from wifite.util.crack import CrackHelper
from wifite.util.sae_crack import SAECracker


def test_sae_cracker_does_not_convert_or_call_hashcat():
    with patch.object(SAECracker, "_prepare_hash_file") as prepare:
        assert SAECracker.crack_sae_handshake(SimpleNamespace(), wordlist="unused") is None
    prepare.assert_not_called()


def test_sae_labeled_22000_is_not_reported_as_cracked_sae():
    record = {"type": "SAE", "essid": "test", "bssid": "00:11:22:33:44:55",
              "filename": "sae_test.22000"}
    with patch.object(CrackHelper, "crack_pmkid") as crack_pmkid, \
            patch.object(CrackHelper, "crack_sae") as crack_sae:
        CrackHelper.crack(record, "hashcat")
    crack_sae.assert_called_once()
    crack_pmkid.assert_not_called()


def test_timing_partition_does_not_run_fake_sae_cracking():
    attack = AttackWPA3SAE.__new__(AttackWPA3SAE)
    attack.view = None
    attack.capture_sae_handshake = Mock()
    assert not attack._crack_with_wordlist("unused")
    attack.capture_sae_handshake.assert_not_called()


def test_sae_strategy_description_does_not_claim_offline_cracking():
    explanation = WPA3AttackStrategy.STRATEGY_EXPLANATIONS[WPA3AttackStrategy.SAE_CAPTURE]
    assert "not directly crackable" in explanation
