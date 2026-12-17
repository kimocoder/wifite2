"""Tests for EAP-MSCHAPv2 crackable-hash conversion.

The authoritative vectors come from RFC 2759 section 9.2.
"""

import subprocess
import sys

import pytest

from wifite.util import eap_credentials as eap


# RFC 2759 section 9.2 test vectors.
RFC_AUTH_CHALLENGE = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
RFC_PEER_CHALLENGE = bytes.fromhex("21402324255E262A28295F2B3A337C7E")
RFC_USERNAME = "User"
RFC_CHALLENGE_HASH = bytes.fromhex("D02E4386BCE91226")
RFC_NT_RESPONSE = bytes.fromhex(
    "82309ECD8D708B5EA08FAA3981CD8354"
    "4233114A3D85D6DF")


def test_challenge_hash_matches_rfc2759():
    assert eap.challenge_hash(
        RFC_PEER_CHALLENGE, RFC_AUTH_CHALLENGE, RFC_USERNAME) == RFC_CHALLENGE_HASH


def test_challenge_hash_accepts_hex_strings():
    assert eap.challenge_hash(
        RFC_PEER_CHALLENGE.hex(), RFC_AUTH_CHALLENGE.hex(), RFC_USERNAME
    ) == RFC_CHALLENGE_HASH


def test_build_crackable_formats():
    result = eap.build_crackable(
        RFC_USERNAME, RFC_AUTH_CHALLENGE, RFC_PEER_CHALLENGE, RFC_NT_RESPONSE)
    assert result["challenge_hash"] == "d02e4386bce91226"
    assert result["hashcat_mode"] == 5500
    assert result["john_netntlm"] == (
        "User:$NETNTLM$d02e4386bce91226$"
        "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")
    assert result["hashcat_5500"] == (
        "User::::82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df:"
        "d02e4386bce91226")


def test_hashcat_line_field_shape():
    # user::::<48 hex NT response>:<16 hex challenge>
    line = eap.to_hashcat_5500(RFC_USERNAME, RFC_CHALLENGE_HASH, RFC_NT_RESPONSE)
    user, rest = line.split("::::", 1)
    nt, chal = rest.split(":")
    assert user == "User"
    assert len(nt) == 48
    assert len(chal) == 16


@pytest.mark.parametrize("field,length", [
    ("authenticator_challenge", 16),
    ("peer_challenge", 16),
    ("nt_response", 24),
])
def test_length_validation(field, length):
    kwargs = dict(
        username="User",
        authenticator_challenge=RFC_AUTH_CHALLENGE,
        peer_challenge=RFC_PEER_CHALLENGE,
        nt_response=RFC_NT_RESPONSE)
    kwargs[field] = b"\x00" * (length - 1)  # one byte short
    with pytest.raises(ValueError):
        eap.build_crackable(**kwargs)


def test_empty_username_rejected():
    with pytest.raises(ValueError):
        eap.build_crackable("", RFC_AUTH_CHALLENGE, RFC_PEER_CHALLENGE,
                            RFC_NT_RESPONSE)


def test_bad_hex_rejected():
    with pytest.raises(ValueError):
        eap.challenge_hash("zz", RFC_AUTH_CHALLENGE, RFC_USERNAME)


def test_cli_outputs_json():
    result = subprocess.run(
        [sys.executable, "-m", "wifite.util.eap_credentials",
         "--username", RFC_USERNAME,
         "--authenticator-challenge", RFC_AUTH_CHALLENGE.hex(),
         "--peer-challenge", RFC_PEER_CHALLENGE.hex(),
         "--nt-response", RFC_NT_RESPONSE.hex()],
        capture_output=True, text=True)
    assert result.returncode == 0
    assert "d02e4386bce91226" in result.stdout
    assert '"hashcat_mode": 5500' in result.stdout


def test_cli_rejects_bad_length():
    result = subprocess.run(
        [sys.executable, "-m", "wifite.util.eap_credentials",
         "--username", "User",
         "--authenticator-challenge", "00",
         "--peer-challenge", RFC_PEER_CHALLENGE.hex(),
         "--nt-response", RFC_NT_RESPONSE.hex()],
        capture_output=True, text=True)
    assert result.returncode == 2
    assert "error" in result.stderr
