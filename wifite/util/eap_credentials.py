"""Offline conversion of captured EAP-MSCHAPv2 material to crackable hashes.

wifite can already capture WPA/WPA2 handshakes and PMKIDs and hand them to
hashcat/john. Enterprise (802.1X) networks that use EAP-PEAP or EAP-TTLS
with MSCHAPv2 as the inner method expose a different crackable artifact: the
MSCHAPv2 Authenticator/Peer challenges plus the client's 24-byte NT-Response.
A rogue AP + RADIUS server (hostapd-wpe / FreeRADIUS) elicits that exchange;
this module turns the captured fields into john NETNTLM and hashcat -m 5500
inputs for offline cracking of the account password.

It performs no network activity. It only derives the 8-byte MSCHAPv2
ChallengeHash (RFC 2759) and formats hashes. The rogue-AP/RADIUS capture is
handled by the existing hostapd tooling.

Reference: RFC 2759 "Microsoft PPP CHAP Extensions, Version 2", section 8.2
(ChallengeHash) and the test vectors in section 9.2.
"""

import argparse
import hashlib
import json
import sys


AUTH_CHALLENGE_LEN = 16
PEER_CHALLENGE_LEN = 16
NT_RESPONSE_LEN = 24
CHALLENGE_HASH_LEN = 8


def _as_bytes(name, value, length):
    if isinstance(value, str):
        try:
            value = bytes.fromhex(value.replace(":", "").replace(" ", ""))
        except ValueError:
            raise ValueError("%s must be hex" % name)
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError("%s must be bytes or hex" % name)
    value = bytes(value)
    if len(value) != length:
        raise ValueError("%s must be %d bytes, got %d" % (name, length, len(value)))
    return value


def challenge_hash(peer_challenge, authenticator_challenge, username):
    """RFC 2759 ChallengeHash: first 8 bytes of SHA1(peer || auth || username).

    ``username`` is the bare account name as sent on the wire (no domain),
    encoded as its wire bytes.
    """
    peer = _as_bytes("peer_challenge", peer_challenge, PEER_CHALLENGE_LEN)
    auth = _as_bytes("authenticator_challenge", authenticator_challenge,
                     AUTH_CHALLENGE_LEN)
    if isinstance(username, str):
        username_bytes = username.encode("utf-8")
    elif isinstance(username, (bytes, bytearray)):
        username_bytes = bytes(username)
    else:
        raise ValueError("username must be str or bytes")
    digest = hashlib.sha1(peer + auth + username_bytes).digest()
    return digest[:CHALLENGE_HASH_LEN]


def to_netntlm_john(username, challenge8, nt_response):
    """john 'netntlm' line: user:$NETNTLM$<challenge-hex>$<response-hex>."""
    chal = _as_bytes("challenge8", challenge8, CHALLENGE_HASH_LEN)
    resp = _as_bytes("nt_response", nt_response, NT_RESPONSE_LEN)
    return "%s:$NETNTLM$%s$%s" % (username, chal.hex(), resp.hex())


def to_hashcat_5500(username, challenge8, nt_response):
    """hashcat -m 5500 (NetNTLMv1) line: user::::<response-hex>:<challenge-hex>."""
    chal = _as_bytes("challenge8", challenge8, CHALLENGE_HASH_LEN)
    resp = _as_bytes("nt_response", nt_response, NT_RESPONSE_LEN)
    return "%s::::%s:%s" % (username, resp.hex(), chal.hex())


def build_crackable(username, authenticator_challenge, peer_challenge, nt_response):
    """Derive the ChallengeHash and both crackable hash lines from a capture.

    Inputs accept raw bytes or hex strings. Returns a dict with the derived
    challenge and the john/hashcat formats; the recovered password is *not*
    computed here -- that is the offline cracker's job (mode 5500 / NETNTLM).
    """
    if not isinstance(username, (str, bytes, bytearray)) or not username:
        raise ValueError("username must be a non-empty string")
    peer = _as_bytes("peer_challenge", peer_challenge, PEER_CHALLENGE_LEN)
    auth = _as_bytes("authenticator_challenge", authenticator_challenge,
                     AUTH_CHALLENGE_LEN)
    resp = _as_bytes("nt_response", nt_response, NT_RESPONSE_LEN)
    user = username.decode("utf-8") if isinstance(username, (bytes, bytearray)) \
        else username
    chal = challenge_hash(peer, auth, user)
    return {
        "username": user,
        "challenge_hash": chal.hex(),
        "nt_response": resp.hex(),
        "john_netntlm": to_netntlm_john(user, chal, resp),
        "hashcat_5500": to_hashcat_5500(user, chal, resp),
        "hashcat_mode": 5500,
        "inner_method": "MSCHAPv2",
        "note": "Offline-crackable MSCHAPv2 material; recover the password with "
                "hashcat -m 5500 or john --format=netntlm against a wordlist.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Convert captured EAP-MSCHAPv2 fields to john/hashcat "
                    "crackable hashes (offline; no network activity).")
    parser.add_argument("--username", required=True)
    parser.add_argument("--authenticator-challenge", required=True,
                        help="16-byte Authenticator Challenge (hex).")
    parser.add_argument("--peer-challenge", required=True,
                        help="16-byte Peer Challenge (hex).")
    parser.add_argument("--nt-response", required=True,
                        help="24-byte NT-Response (hex).")
    args = parser.parse_args(argv)
    try:
        result = build_crackable(args.username, args.authenticator_challenge,
                                 args.peer_challenge, args.nt_response)
    except ValueError as error:
        print("eap credentials error: %s" % error, file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
