from types import SimpleNamespace
from unittest.mock import Mock

from wifite.attack.wps import AttackWPS
from wifite.config import Configuration


def make_attack(monkeypatch, *, null_pin, pixie=False, reaver=True, bully=True, use_bully=False):
    attack = AttackWPS.__new__(AttackWPS)
    attack.target = SimpleNamespace(essid="test", bssid="00:11:22:33:44:55")
    attack.null_pin = null_pin
    attack.pixie_dust = pixie
    attack.view = None
    attack.success = False
    attack.run_reaver = Mock(return_value=True)
    attack.run_bully = Mock(return_value=True)
    for name, value in {"use_pmkid_only": False, "no_wps": False, "wps_pixie": True,
                        "wps_pin": True, "wps_no_nullpin": True, "use_bully": use_bully}.items():
        monkeypatch.setattr(Configuration, name, value)
    monkeypatch.setattr("wifite.attack.wps.Reaver.exists", lambda: reaver)
    monkeypatch.setattr("wifite.attack.wps.Bully.exists", lambda: bully)
    monkeypatch.setattr("wifite.attack.wps.Reaver.is_pixiedust_supported", lambda: True)
    return attack


def test_null_pin_skips_when_only_bully_is_available(monkeypatch):
    attack = make_attack(monkeypatch, null_pin=True, reaver=False)
    assert not attack.run()
    attack.run_bully.assert_not_called()
    attack.run_reaver.assert_not_called()


def test_null_pin_does_not_override_bully_selection(monkeypatch):
    attack = make_attack(monkeypatch, null_pin=True, use_bully=True)
    assert not attack.run()
    attack.run_bully.assert_not_called()
    attack.run_reaver.assert_not_called()


def test_null_pin_uses_reaver(monkeypatch):
    attack = make_attack(monkeypatch, null_pin=True)
    assert attack.run()
    attack.run_reaver.assert_called_once()
    attack.run_bully.assert_not_called()


def test_other_bully_modes_still_dispatch(monkeypatch):
    attack = make_attack(monkeypatch, null_pin=False, reaver=False)
    assert attack.run()
    attack.run_bully.assert_called_once()
