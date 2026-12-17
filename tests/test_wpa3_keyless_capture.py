"""A WPA3 capture without a recovered key must not be reported as cracked.

Keyless SAE captures and downgrade captures used to set success=True, so
all.py marked the target complete and wrote a key-less entry to cracked.json.
They now record a *capture* (capture_success) and leave success False.
"""

from wifite.attack.wpa3 import AttackWPA3SAE


class _HS:
    bssid = 'AA:BB:CC:DD:EE:FF'
    essid = 'net'
    capfile = '/tmp/x.cap'


class _Target:
    bssid = 'AA:BB:CC:DD:EE:FF'
    essid = 'net'
    channel = 1


def _attack():
    a = AttackWPA3SAE.__new__(AttackWPA3SAE)
    a.success = False
    a.capture_success = False
    a.crack_result = None
    a.view = None
    a.target = _Target()
    return a


def test_keyless_sae_capture_is_not_a_cracked_success():
    a = _attack()
    a._finalize_sae_success(_HS(), key=None)
    assert a.success is False          # not reported as a crack
    assert a.capture_success is True   # recorded as a capture
    assert a.crack_result is not None  # still kept for the user


def test_sae_capture_with_key_is_a_success():
    a = _attack()
    a._finalize_sae_success(_HS(), key='password')
    assert a.success is True


def test_downgrade_capture_without_key_is_not_cracked(monkeypatch):
    a = _attack()
    monkeypatch.setattr(a, 'attempt_downgrade', lambda: _HS())
    assert a._try_downgrade() is True   # the capture succeeded...
    assert a.success is False           # ...but it is not a crack
    assert a.capture_success is True
    assert a.crack_result is not None
