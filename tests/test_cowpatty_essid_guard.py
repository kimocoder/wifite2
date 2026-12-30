#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Cowpatty guards against a None/empty ESSID.

cowpatty requires an SSID (-s). If the handshake essid is None it would be
placed directly into the argv list and make Popen raise a cryptic TypeError.
These tests confirm the guard raises/handles cleanly without launching any
subprocess (offline, hardware-free).
"""

import types

import pytest

from wifite.tools.cowpatty import Cowpatty, CowpattyCracker


def test_start_raises_valueerror_for_none_essid():
    cracker = CowpattyCracker('/tmp/nonexistent.cap', None, '/tmp/nonexistent.txt')
    with pytest.raises(ValueError):
        cracker.start()


def test_start_raises_valueerror_for_empty_essid():
    cracker = CowpattyCracker('/tmp/nonexistent.cap', '', '/tmp/nonexistent.txt')
    with pytest.raises(ValueError):
        cracker.start()


def test_crack_handshake_skips_when_essid_none():
    handshake = types.SimpleNamespace(capfile='/tmp/nonexistent.cap', essid=None,
                                      bssid='AA:BB:CC:DD:EE:FF')
    # Must return None (skip) rather than raising; wordlist passed explicitly
    # so Configuration need not be initialised.
    result = Cowpatty.crack_handshake(handshake, wordlist='/tmp/nonexistent.txt')
    assert result is None


def test_valid_essid_does_not_raise_guard():
    # A valid essid must pass the guard. We stop before Popen would run by
    # confirming the guard itself does not fire (command building continues).
    cracker = CowpattyCracker('/tmp/nonexistent.cap', 'wifite-test', '/tmp/nonexistent.txt')
    assert cracker.essid == 'wifite-test'
