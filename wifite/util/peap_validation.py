"""Offline exposure check for CVE-2023-52160 (wpa_supplicant PEAP/TTLS).

CVE-2023-52160 affects wpa_supplicant before 2.11. For an enterprise
(802.1X) PEAP or TTLS client profile that uses an inner password method,
wpa_supplicant could complete authentication to a *rogue* access point
without the inner Phase-2 authentication actually succeeding, when the
profile does not pin and validate the authentication server. An attacker who
knows the SSID can then stand up a look-alike network and have the victim
client associate, enabling on-path interception.

The auditor-facing exposure condition for a client profile is therefore:

  * the outer method is PEAP or TTLS, and
  * the inner (Phase-2) method is a password method (MSCHAPv2 / GTC / PAP),
    not an inner-TLS/certificate method, and
  * no CA is pinned (`ca_cert` / `ca_path`), so the authentication-server
    certificate is not validated. This is the specific precondition for
    CVE-2023-52160: a pinned CA defeats the Phase-2 bypass, because an
    attacker cannot present a certificate that chains to the pinned CA.

A profile that pins a CA is therefore not exposed by CVE-2023-52160. A
missing server-name check (`domain_match`, `domain_suffix_match`,
`subject_match`, `altsubject_match`) is a separate, weaker enterprise
misconfiguration; it is reported as a note, not as this CVE. Where evidence
is missing the result is "incomplete".

This module performs no network access and transmits nothing; it only
classifies supplied client-profile settings. A "protected" result reflects
only the supplied evidence and is not proof that a profile is secure.

Reference: https://security-tracker.debian.org/tracker/CVE-2023-52160
(wpa_supplicant fixed in 2.11; see also the upstream advisory).
"""

import argparse
import json
import sys


ADVISORY = "CVE-2023-52160"
ADVISORY_SOURCE = "https://security-tracker.debian.org/tracker/CVE-2023-52160"

MAX_INPUT_BYTES = 1048576  # 1 MiB, matching advisory_inventory.py.

# Outer EAP methods whose inner Phase-2 password auth is in scope.
_IN_SCOPE_EAP = {"PEAP", "TTLS", "EAP-PEAP", "EAP-TTLS"}
# Inner methods that carry a crackable/relayable password (in scope).
_PASSWORD_INNER = {"MSCHAPV2", "MSCHAP", "GTC", "PAP", "CHAP", "MD5",
                   "EAP-MSCHAPV2", "EAP-GTC", "MSCHAPV2-SHA256"}


def _norm(value, name):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("%s must be a string or null" % name)
    return value.strip().upper()


def _tribool(value, name):
    if value is None or isinstance(value, bool):
        return value
    raise ValueError("%s must be true, false, or null" % name)


def classify_profile(profile):
    """Classify one enterprise client profile against CVE-2023-52160.

    ``profile`` is a dict with: ``eap`` (outer method), ``inner`` (Phase-2
    method), ``ca_cert`` (bool/None -- a CA pinned via ca_cert or ca_path),
    ``server_name_check`` (bool/None -- any of domain_match /
    domain_suffix_match / subject_match / altsubject_match set).

    Returns a dict with ``status`` ('exposed' | 'protected' | 'incomplete'),
    ``reason``, ``advisory`` and ``source``.
    """
    if not isinstance(profile, dict):
        raise ValueError("profile must be an object")
    name = profile.get("name")
    if name is not None and not isinstance(name, str):
        raise ValueError("name must be a string or null")

    eap = _norm(profile.get("eap"), "eap")
    inner = _norm(profile.get("inner"), "inner")
    ca_cert = _tribool(profile.get("ca_cert"), "ca_cert")
    server_name_check = _tribool(profile.get("server_name_check"),
                                 "server_name_check")

    def result(status, reason):
        out = {"status": status, "reason": reason,
               "advisory": ADVISORY, "source": ADVISORY_SOURCE}
        if name is not None:
            out["name"] = name
        return out

    # Scope: need both outer and inner methods to decide applicability.
    if eap is None or inner is None:
        return result("incomplete",
                      "Outer EAP and inner Phase-2 methods are required to "
                      "determine whether this profile is in scope.")

    if eap not in _IN_SCOPE_EAP:
        return result("protected",
                      "Outer method %s is not PEAP/TTLS; CVE-2023-52160 does "
                      "not apply." % eap)
    if inner not in _PASSWORD_INNER:
        return result("protected",
                      "Inner method %s is not a password method (no Phase-2 "
                      "password exchange to bypass); not in scope." % inner)

    # CVE-2023-52160 specifically requires that the authentication-server
    # certificate is not validated -- i.e. no CA is pinned. A pinned CA
    # defeats the Phase-2 bypass even when the server name is not checked, so
    # ca_cert is the deciding field for this CVE.
    if ca_cert is None:
        return result("incomplete",
                      "In scope, but CA pinning (ca_cert/ca_path) is unknown; "
                      "it determines CVE-2023-52160 exposure.")
    if ca_cert is False:
        return result("exposed",
                      "%s/%s profile pins no CA (ca_cert/ca_path), so the "
                      "authentication-server certificate is not validated: "
                      "wpa_supplicant can be driven to accept a rogue server "
                      "and skip Phase-2 (CVE-2023-52160)." % (eap, inner))

    # ca_cert is True -> not exposed to CVE-2023-52160. A missing server-name
    # check is a separate, weaker issue, surfaced as a note rather than as
    # this CVE.
    out = result("protected",
                 "%s/%s profile pins a CA, which prevents the CVE-2023-52160 "
                 "Phase-2 bypass." % (eap, inner))
    if server_name_check is False:
        out["note"] = ("Separate weakness (not CVE-2023-52160): no server-name "
                       "check (domain_match/domain_suffix_match/subject_match/"
                       "altsubject_match) is set, so any certificate trusted by "
                       "the pinned CA would be accepted.")
    elif server_name_check is None:
        out["note"] = ("Server-name check (domain_match/domain_suffix_match/"
                       "subject_match/altsubject_match) is unknown; it is "
                       "recommended in addition to CA pinning.")
    return out


def scan_profiles(profiles):
    """Classify a profile or list of profiles; return an aggregate report."""
    if isinstance(profiles, dict):
        profiles = [profiles]
    if not isinstance(profiles, list):
        raise ValueError("expected a profile object or a list of profiles")
    findings = [classify_profile(p) for p in profiles]
    exposed = [f for f in findings if f["status"] == "exposed"]
    return {
        "advisory": ADVISORY,
        "source": ADVISORY_SOURCE,
        "scanned": len(findings),
        "exposed": len(exposed),
        "findings": findings,
        "limitations": [
            "Classifies supplied client-profile settings only; it does not "
            "probe any supplicant or network.",
            "A 'protected' result reflects only the supplied evidence and is "
            "not proof that a profile is secure.",
            "Fixed in wpa_supplicant 2.11; vendor backports to older releases "
            "require vendor verification.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Offline CVE-2023-52160 exposure check for PEAP/TTLS "
                    "client profiles. Classifies supplied settings; performs "
                    "no network activity.")
    parser.add_argument("profiles", help="JSON file: a profile object or a "
                                         "list of profile objects.")
    args = parser.parse_args(argv)
    try:
        with open(args.profiles, encoding="utf-8") as source:
            data = source.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise ValueError("profiles file exceeds 1 MiB")
        report = scan_profiles(json.loads(data))
    except (OSError, UnicodeError, ValueError) as error:
        # ValueError also covers json.JSONDecodeError (its subclass).
        print("peap validation error: %s" % error, file=sys.stderr)
        return 2
    json.dump(report, sys.stdout, ensure_ascii=True, indent=2)
    print()
    return 0 if report["exposed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
