#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Client association filtering.

Client.__init__ upper-cases the BSSID, so an unassociated client whose BSSID
is airodump's '(not associated)' becomes '(NOT ASSOCIATED)'. Airodump filters
these out, and the comparison must be case-insensitive or the filter is a
permanent no-op. These tests run offline (no hardware).
"""

from wifite.model.client import Client


def _client(bssid):
    # fields: station, first_seen, last_seen, power, packets, bssid, probes
    return Client(['AA:BB:CC:DD:EE:FF', '', '', '-67', '2', bssid, 'HOME'])


def test_unassociated_client_is_not_associated():
    client = _client(' (not associated) ')
    # Stored upper-cased...
    assert client.bssid == '(NOT ASSOCIATED)'
    # ...but still detected as unassociated.
    assert client.associated is False


def test_unassociated_upper_input():
    client = _client('(NOT ASSOCIATED)')
    assert client.associated is False


def test_associated_client_is_associated():
    client = _client('00:11:22:33:44:55')
    assert client.bssid == '00:11:22:33:44:55'
    assert client.associated is True


def test_filter_keeps_only_associated_clients():
    rows = [
        ['AA:AA:AA:AA:AA:AA', '', '', '-40', '5', '(not associated)', 'x'],
        ['BB:BB:BB:BB:BB:BB', '', '', '-50', '9', '00:11:22:33:44:55', 'y'],
    ]
    clients = [Client(r) for r in rows]
    associated = [c for c in clients if c.associated]
    assert len(associated) == 1
    assert associated[0].bssid == '00:11:22:33:44:55'
