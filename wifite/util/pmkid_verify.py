"""Verify one supplied WPA2-PSK credential against an existing PMKID record.

This offline utility reads a hashcat 22000 WPA*01 record. It does not capture
traffic, try password lists, or verify SAE, enterprise EAP, or EAPOL records.
"""

import argparse
from dataclasses import dataclass
import getpass
import hashlib
import hmac
import re
import sys


_HEX = re.compile(r"[0-9a-fA-F]*\Z")


def _hex_field(value, name, expected_bytes=None, max_bytes=None):
    if (not _HEX.fullmatch(value) or len(value) % 2 or
            (expected_bytes is not None and len(value) != expected_bytes * 2) or
            (max_bytes is not None and len(value) > max_bytes * 2)):
        raise ValueError("invalid %s field" % name)
    return bytes.fromhex(value)


@dataclass(frozen=True)
class PMKIDRecord:
    pmkid: bytes
    ap: bytes
    station: bytes
    ssid: bytes

    @classmethod
    def parse(cls, line):
        fields = line.rstrip("\r\n").split("*")
        if len(fields) != 9 or fields[:2] != ["WPA", "01"]:
            raise ValueError("expected a WPA*01 PMKID record with nine fields")
        if fields[6] or fields[7] or fields[8]:
            raise ValueError("unsupported PMKID trailing fields")
        ssid = _hex_field(fields[5], "SSID", max_bytes=32)
        if not ssid:
            raise ValueError("SSID is missing; a known SSID is required")
        return cls(_hex_field(fields[2], "PMKID", expected_bytes=16),
                   _hex_field(fields[3], "AP address", expected_bytes=6),
                   _hex_field(fields[4], "station address", expected_bytes=6), ssid)

    def verify(self, candidate):
        """Check a WPA2 passphrase or a raw 64-hex-character PSK."""
        try:
            encoded = candidate.encode("ascii")
        except UnicodeEncodeError as error:
            raise ValueError("passphrase must contain printable ASCII characters") from error
        if len(encoded) == 64 and _HEX.fullmatch(candidate):
            pmk = bytes.fromhex(candidate)
        elif 8 <= len(encoded) <= 63 and all(32 <= byte <= 126 for byte in encoded):
            pmk = hashlib.pbkdf2_hmac("sha1", encoded, self.ssid, 4096, dklen=32)
        else:
            raise ValueError("use an 8-63 character printable ASCII passphrase or a 64-digit hex PSK")
        actual = hmac.digest(pmk, b"PMK Name" + self.ap + self.station, "sha1")[:16]
        return hmac.compare_digest(actual, self.pmkid)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record_file", help="text file containing exactly one WPA*01 record")
    args = parser.parse_args(argv)
    try:
        with open(args.record_file, encoding="ascii") as source:
            data = source.read(4097)
        if len(data) > 4096:
            raise ValueError("record file exceeds 4096 characters")
        lines = [line for line in data.splitlines() if line.strip()]
        if len(lines) != 1:
            raise ValueError("file must contain exactly one non-empty record")
        record = PMKIDRecord.parse(lines[0])
        candidate = getpass.getpass("WPA2 passphrase or raw PSK: ")
        matched = record.verify(candidate)
    except (OSError, UnicodeError, ValueError, EOFError, KeyboardInterrupt) as error:
        print("verification failed: %s" % (str(error) or "cancelled"), file=sys.stderr)
        return 2
    print("Candidate matches PMKID." if matched else "Candidate does not match PMKID.")
    return 0 if matched else 1


if __name__ == "__main__":
    raise SystemExit(main())
