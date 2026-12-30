#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for --ignore-failed flag, failed BSSID tracking, and infinite-mode filtering."""

import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from wifite.args import Arguments
from wifite.attack import all as attack_all
from wifite.config import Configuration
from wifite.config.defaults import initialize_defaults
from wifite.config.parsers.settings import parse_settings_args
from wifite.model.result import CrackResult
from wifite.model.target import Target, WPSState
from wifite.tools.airodump import Airodump
from wifite.util.scanner import Scanner


def _make_target(bssid, essid='TestNet', power=-50, channel=6, encryption='WPA2',
                 auth='PSK', wps=WPSState.NONE):
    fields = [
        bssid,
        '2026-01-01 00:00:00',
        '2026-01-01 00:00:10',
        str(channel),
        '54',
        encryption,
        'CCMP',
        auth,
        str(power),
        '10',
        '0',
        '0.  0.  0.  0',
        str(len(essid)),
        essid,
        '',
    ]
    target = Target(fields)
    target.wps = wps
    return target


@pytest.fixture(autouse=True)
def _reset_configuration(monkeypatch):
    """Ensure Configuration filter and failure state does not leak across tests."""
    monkeypatch.setattr(Configuration, 'min_power', 0)
    monkeypatch.setattr(Configuration, 'clients_only', False)
    monkeypatch.setattr(Configuration, 'encryption_filter', ['WEP', 'WPA', 'WPA3', 'OWE', 'WPS'])
    monkeypatch.setattr(Configuration, 'ignore_essids', None)
    monkeypatch.setattr(Configuration, 'ignore_cracked', False)
    monkeypatch.setattr(Configuration, 'ignore_captured', False)
    monkeypatch.setattr(Configuration, 'ignore_failed', False)
    monkeypatch.setattr(Configuration, 'failed_bssids', set())
    monkeypatch.setattr(Configuration, 'target_bssid', None)
    monkeypatch.setattr(Configuration, 'target_essid', None)
    monkeypatch.setattr(Configuration, 'infinite_mode', False)
    monkeypatch.setattr(Configuration, 'scan_time', 0)
    monkeypatch.setattr(Configuration, 'attack_max', 0)
    monkeypatch.setattr(Configuration, 'use_eviltwin', False)
    monkeypatch.setattr(Configuration, 'wps_only', False)
    monkeypatch.setattr(Configuration, 'use_pmkid_only', False)
    monkeypatch.setattr(Configuration, 'dont_use_pmkid', False)
    monkeypatch.setattr(Configuration, 'wpa3_only', False)
    monkeypatch.setattr(Configuration, 'wpa3_force_sae', False)


def _parse_cli_args(monkeypatch, cli_args):
    class Config:
        pass

    initialize_defaults(Config)
    monkeypatch.setattr(sys, 'argv', ['wifite'] + cli_args)
    monkeypatch.setattr(
        CrackResult,
        'cracked_file',
        '.nonexistent-ignore-failed-test-cracked.json',
    )
    args = Arguments(Config).args
    with patch('wifite.config.parsers.settings.Color.pl'), \
            patch('wifite.config.parsers.settings.Color.p'):
        parse_settings_args(Config, args)
    return Config, args


class TestIgnoreFailedConfigAndArgs:
    """Verify CLI parsing, defaults, and config wiring for --ignore-failed."""

    def test_defaults_disable_ignore_failed_and_initialize_empty_set(self):
        class Config:
            pass

        initialize_defaults(Config)
        assert Config.ignore_failed is False
        assert Config.failed_bssids == set()
        assert Config.ignore_cracked is False

    def test_cli_flag_off_by_default(self, monkeypatch):
        config, args = _parse_cli_args(monkeypatch, [])
        assert args.ignore_failed is False
        assert config.ignore_failed is False
        assert config.failed_bssids == set()

    def test_cli_flag_enables_ignore_failed(self, monkeypatch):
        config, args = _parse_cli_args(monkeypatch, ['--ignore-failed'])
        assert args.ignore_failed is True
        assert config.ignore_failed is True
        assert isinstance(config.failed_bssids, set)


class TestAirodumpIgnoreFailedFiltering:
    """Verify Airodump.filter_targets respects --ignore-failed and keeps --ignore-cracked intact."""

    def test_failed_bssid_filtered_when_ignore_failed_on(self):
        t_failed = _make_target('AA:BB:CC:DD:EE:01', 'FailedAP')
        t_ok = _make_target('AA:BB:CC:DD:EE:02', 'HealthyAP')

        Configuration.ignore_failed = True
        Configuration.mark_failed_bssid('aa:bb:cc:dd:ee:01')

        filtered = Airodump.filter_targets([t_failed, t_ok])
        assert [t.bssid for t in filtered] == ['AA:BB:CC:DD:EE:02']

    def test_failed_bssid_included_when_ignore_failed_off(self):
        t_failed = _make_target('AA:BB:CC:DD:EE:01', 'FailedAP')
        t_ok = _make_target('AA:BB:CC:DD:EE:02', 'HealthyAP')

        Configuration.ignore_failed = False
        Configuration.mark_failed_bssid('AA:BB:CC:DD:EE:01')

        filtered = Airodump.filter_targets([t_failed, t_ok])
        assert [t.bssid for t in filtered] == ['AA:BB:CC:DD:EE:01', 'AA:BB:CC:DD:EE:02']

    def test_cracked_filtering_unchanged(self):
        t_cracked = _make_target('AA:BB:CC:DD:EE:10', 'CrackedAP')
        t_failed = _make_target('AA:BB:CC:DD:EE:11', 'FailedAP')
        t_open = _make_target('AA:BB:CC:DD:EE:12', 'OtherAP')

        Configuration.ignore_cracked = ['AA:BB:CC:DD:EE:10']
        Configuration.ignore_failed = False
        Configuration.mark_failed_bssid('AA:BB:CC:DD:EE:11')

        # Cracked is filtered; failed stays included because --ignore-failed is off
        filtered = Airodump.filter_targets([t_cracked, t_failed, t_open])
        assert [t.bssid for t in filtered] == ['AA:BB:CC:DD:EE:11', 'AA:BB:CC:DD:EE:12']

        # With both enabled, both cracked and failed are filtered
        Configuration.ignore_failed = True
        filtered_both = Airodump.filter_targets([t_cracked, t_failed, t_open])
        assert [t.bssid for t in filtered_both] == ['AA:BB:CC:DD:EE:12']


class _FakeAttack:
    supervised = False
    crack_error = False
    outcome = False
    capture = False
    attacked_bssids = []

    def __init__(self, target):
        self.target = target
        self.success = False
        self.capture_success = False
        self.crack_result = SimpleNamespace(save=lambda: None)

    def run(self):
        self.__class__.attacked_bssids.append(self.target.bssid)
        self.capture_success = self.__class__.capture
        self.success = self.__class__.outcome
        return self.__class__.outcome


class TestFailedBssidTrackingAndInfiniteMode:
    """Verify AttackAll records failed targets and infinite mode skips them when enabled."""

    def test_attack_failure_records_failed_bssid(self, monkeypatch):
        class FailingAttack(_FakeAttack):
            outcome = False
            capture = False
            attacked_bssids = []

        monkeypatch.setattr(attack_all, 'AttackPMKID', FailingAttack)
        monkeypatch.setattr(attack_all, 'AttackWPA', FailingAttack)

        target = _make_target('11:22:33:44:55:01', 'FailTarget')
        with patch('wifite.attack.all.Color.pl'):
            assert attack_all.AttackAll.attack_single(target, 0) is True

        assert '11:22:33:44:55:01' in Configuration.failed_bssids

    def test_attack_success_does_not_mark_failed_and_clears_prior_failure(self, monkeypatch):
        class PassingAttack(_FakeAttack):
            outcome = True
            capture = True
            attacked_bssids = []

        monkeypatch.setattr(attack_all, 'AttackPMKID', PassingAttack)
        monkeypatch.setattr(attack_all, 'AttackWPA', PassingAttack)

        target = _make_target('11:22:33:44:55:02', 'PassTarget')
        Configuration.mark_failed_bssid(target.bssid)

        with patch('wifite.attack.all.Color.pl'):
            assert attack_all.AttackAll.attack_single(target, 0) is True

        assert '11:22:33:44:55:02' not in Configuration.failed_bssids

    def test_captured_but_uncracked_not_marked_failed(self, monkeypatch):
        class CapturedOnlyAttack(_FakeAttack):
            outcome = False
            capture = True
            attacked_bssids = []

        monkeypatch.setattr(attack_all, 'AttackPMKID', CapturedOnlyAttack)
        monkeypatch.setattr(attack_all, 'AttackWPA', CapturedOnlyAttack)

        target = _make_target('11:22:33:44:55:03', 'CapturedTarget')
        with patch('wifite.attack.all.Color.pl'):
            assert attack_all.AttackAll.attack_single(target, 0) is True

        assert '11:22:33:44:55:03' not in Configuration.failed_bssids

    def test_wpa_enterprise_target_marked_failed(self):
        target = _make_target('11:22:33:44:55:04', 'CorpWiFi', auth='MGT')
        with patch('wifite.attack.all.Color.pl'):
            assert attack_all.AttackAll.attack_single(target, 0) is True

        assert '11:22:33:44:55:04' in Configuration.failed_bssids

    def test_infinite_mode_excludes_failed_targets_when_enabled(self, monkeypatch):
        class FailingAttack(_FakeAttack):
            outcome = False
            capture = False
            attacked_bssids = []

        monkeypatch.setattr(attack_all, 'AttackPMKID', FailingAttack)
        monkeypatch.setattr(attack_all, 'AttackWPA', FailingAttack)
        Configuration.infinite_mode = True
        Configuration.scan_time = 10
        Configuration.ignore_failed = True

        t1 = _make_target('AA:BB:CC:DD:EE:21', 'AP1')
        t2 = _make_target('AA:BB:CC:DD:EE:22', 'AP2')

        scanner = Scanner.__new__(Scanner)
        scanner.target = None
        scanner.err_msg = None

        # Round 1: t1 is discovered, selected, and fails
        scanner.targets = Airodump.filter_targets([t1])
        round1_targets = scanner.select_targets()
        assert [t.bssid for t in round1_targets] == ['AA:BB:CC:DD:EE:21']

        with patch('wifite.attack.all.Color.pl'):
            attack_all.AttackAll.attack_multiple(round1_targets)
        assert 'AA:BB:CC:DD:EE:21' in Configuration.failed_bssids

        # Round 2: rescan sees both t1 and t2; t1 must be filtered out
        t1_rescan = _make_target('AA:BB:CC:DD:EE:21', 'AP1')
        scanner.targets = Airodump.filter_targets([t1_rescan, t2])
        round2_targets = scanner.select_targets()
        assert [t.bssid for t in round2_targets] == ['AA:BB:CC:DD:EE:22']

        # Round 3: even if t1 is still present in scanner.targets (e.g. native path),
        # select_targets filters it and returns [] cleanly in infinite mode
        scanner.targets = [_make_target('AA:BB:CC:DD:EE:21', 'AP1')]
        with patch.object(Scanner, '_diagnose_no_targets'), \
                patch('wifite.util.scanner.Color.pl'):
            round3_targets = scanner.select_targets()
        assert round3_targets == []

    def test_infinite_mode_keeps_failed_targets_when_disabled(self, monkeypatch):
        class FailingAttack(_FakeAttack):
            outcome = False
            capture = False
            attacked_bssids = []

        monkeypatch.setattr(attack_all, 'AttackPMKID', FailingAttack)
        monkeypatch.setattr(attack_all, 'AttackWPA', FailingAttack)
        Configuration.infinite_mode = True
        Configuration.scan_time = 10
        Configuration.ignore_failed = False

        t1 = _make_target('AA:BB:CC:DD:EE:31', 'AP1')

        scanner = Scanner.__new__(Scanner)
        scanner.target = None
        scanner.err_msg = None

        # Round 1: t1 fails
        scanner.targets = Airodump.filter_targets([t1])
        with patch('wifite.attack.all.Color.pl'):
            attack_all.AttackAll.attack_multiple(scanner.select_targets())
        assert 'AA:BB:CC:DD:EE:31' in Configuration.failed_bssids

        # Round 2: because --ignore-failed is off, t1 remains eligible
        t1_rescan = _make_target('AA:BB:CC:DD:EE:31', 'AP1')
        scanner.targets = Airodump.filter_targets([t1_rescan])
        round2_targets = scanner.select_targets()
        assert [t.bssid for t in round2_targets] == ['AA:BB:CC:DD:EE:31']

        FailingAttack.attacked_bssids = []
        with patch('wifite.attack.all.Color.pl'):
            attacked = attack_all.AttackAll.attack_multiple(round2_targets)
        assert attacked == 1
        assert 'AA:BB:CC:DD:EE:31' in FailingAttack.attacked_bssids

    def test_attack_multiple_skips_failed_targets_when_enabled(self, monkeypatch):
        class FailingAttack(_FakeAttack):
            outcome = False
            capture = False
            attacked_bssids = []

        monkeypatch.setattr(attack_all, 'AttackPMKID', FailingAttack)
        monkeypatch.setattr(attack_all, 'AttackWPA', FailingAttack)
        Configuration.ignore_failed = True
        Configuration.mark_failed_bssid('AA:BB:CC:DD:EE:41')

        t_failed = _make_target('AA:BB:CC:DD:EE:41', 'FailedAP')
        t_new = _make_target('AA:BB:CC:DD:EE:42', 'NewAP')

        with patch('wifite.attack.all.Color.pl'):
            attacked = attack_all.AttackAll.attack_multiple([t_failed, t_new])

        assert attacked == 1
        assert 'AA:BB:CC:DD:EE:41' not in FailingAttack.attacked_bssids
        assert 'AA:BB:CC:DD:EE:42' in FailingAttack.attacked_bssids
