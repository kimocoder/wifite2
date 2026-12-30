#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Robustness of Aircrack._hex_and_ascii_key WEP key parsing.

The parser reads the aircrack-ng key file, which is written as a hex string
followed by a trailing newline. A naive int(byt, 16) over fixed 2-char slices
raises ValueError on that newline (or any other non-hex byte). These tests
pin the hardened behaviour and run fully offline (no hardware / subprocess).
"""

from wifite.tools.aircrack import Aircrack


def test_plain_hex_key_ascii_printable():
    hex_key, ascii_key = Aircrack._hex_and_ascii_key('756E636C65')
    assert hex_key == '75:6E:63:6C:65'
    assert ascii_key == 'uncle'


def test_trailing_newline_is_stripped():
    # This is the exact shape of a real wepkey.txt read: key + '\n'.
    hex_key, ascii_key = Aircrack._hex_and_ascii_key('756E636C65\n')
    assert hex_key == '75:6E:63:6C:65'
    assert ascii_key == 'uncle'


def test_surrounding_whitespace_stripped():
    hex_key, ascii_key = Aircrack._hex_and_ascii_key('  756E636C65 \r\n')
    assert hex_key == '75:6E:63:6C:65'
    assert ascii_key == 'uncle'


def test_non_printable_hex_yields_none_ascii():
    hex_key, ascii_key = Aircrack._hex_and_ascii_key('A1B1C1D1E1')
    assert hex_key == 'A1:B1:C1:D1:E1'
    assert ascii_key is None


def test_none_input_returns_none_none():
    assert Aircrack._hex_and_ascii_key(None) == (None, None)


def test_empty_string_returns_empty_key():
    hex_key, ascii_key = Aircrack._hex_and_ascii_key('')
    assert hex_key == ''
    # No bytes consumed -> ascii_key stays the initial empty string.
    assert ascii_key == ''


def test_stray_non_hex_byte_does_not_crash():
    # A garbled file with a stray 'ZZ' pair must not raise; it is skipped.
    hex_key, ascii_key = Aircrack._hex_and_ascii_key('6162ZZ6364')
    assert hex_key == '61:62:63:64'
    assert ascii_key == 'abcd'
