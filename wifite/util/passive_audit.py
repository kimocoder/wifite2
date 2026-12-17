"""Assess security settings from an existing airodump-ng CSV file.

This module reads observations from disk. It never scans or transmits frames.
"""

import argparse
import csv
import json
import re
import sys
from collections import defaultdict


_BSSID = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\Z")
_TOKEN = re.compile(r"[A-Z0-9]+")
_HEADER = ("bssid", "first time seen", "last time seen", "channel", "speed",
           "privacy", "cipher", "authentication", "power", "# beacons", "# iv",
           "lan ip", "id-length", "essid")
_LIMITATIONS = [
    "The CSV does not establish WPS or protected management frame status.",
    "Advertised settings do not establish identity, patch status, password strength, or exploitability.",
    "Compare observations with the authorized network inventory and access point configuration.",
    "An empty report or a report without findings does not establish that a network is secure.",
]


def _tokens(value):
    return set(_TOKEN.findall(value.upper()))


def read_observations(path, selected_bssids=()):
    """Read access-point rows; client rows and the CSV key column are ignored."""
    selected = {item.upper() for item in selected_bssids}
    if any(not _BSSID.fullmatch(item) for item in selected):
        raise ValueError("BSSID filters must use six colon-separated hex octets")
    observations = []
    saw_header = False
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as source:
        for row in csv.reader(source):
            if not row or not row[0].strip():
                continue
            first = row[0].strip()
            if first.lower() == "bssid":
                if tuple(field.strip().lower() for field in row[:14]) != _HEADER:
                    raise ValueError("Unexpected airodump-ng access-point columns")
                saw_header = True
                continue
            if first.lower() == "station mac":
                break
            if not saw_header or len(row) < 14 or not _BSSID.fullmatch(first):
                continue
            bssid = first.upper()
            if selected and bssid not in selected:
                continue
            # airodump may emit commas inside an ESSID without quoting it;
            # its final column is the key and must never enter a report.
            essid = ",".join(row[13:-1] if len(row) > 14 else row[13:14]).strip()
            observations.append({
                "bssid": bssid,
                "essid": essid,
                "channel": row[3].strip(),
                "privacy": row[5].strip(),
                "cipher": row[6].strip(),
                "authentication": row[7].strip(),
            })
    if not saw_header:
        raise ValueError("No airodump-ng access-point header found")
    return observations


def read_configuration(path):
    """Read optional administrator-provided configuration."""
    with open(path, encoding="utf-8") as source:
        config = json.load(source)
    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object keyed by BSSID")
    normalized = {}
    for bssid, settings in config.items():
        if not isinstance(bssid, str) or not _BSSID.fullmatch(bssid) or not isinstance(settings, dict):
            raise ValueError("Each configuration entry must map a BSSID to an object")
        allowed = {"wps", "wps_pin", "wps_lockout", "pmf", "eap_server_validation", "guest", "client_isolation"}
        if set(settings) - allowed:
            raise ValueError("Configuration contains unsupported settings")
        for field in ("wps", "wps_pin", "wps_lockout", "eap_server_validation", "client_isolation"):
            if settings.get(field, "unknown") not in ("enabled", "disabled", "unknown"):
                raise ValueError("%s must be enabled, disabled, or unknown" % field)
        if "guest" in settings and not isinstance(settings["guest"], bool):
            raise ValueError("guest must be a boolean")
        if settings.get("pmf", "unknown") not in ("required", "optional", "disabled", "unknown"):
            raise ValueError("pmf must be required, optional, disabled, or unknown")
        normalized_bssid = bssid.upper()
        if normalized_bssid in normalized:
            raise ValueError("Configuration contains duplicate BSSIDs")
        normalized[normalized_bssid] = settings
    return normalized


def assess(observations, configuration=None):
    """Return findings based only on explicitly advertised CSV fields."""
    findings = []
    networks_by_name = defaultdict(list)

    def add(observation, code, severity, message, recommendation, config_evidence=None):
        findings.append({
            "bssid": observation["bssid"], "essid": observation["essid"],
            "code": code, "severity": severity, "message": message,
            "recommendation": recommendation,
            "evidence": {key: observation[key] for key in ("privacy", "cipher", "authentication")},
        })
        if config_evidence is not None:
            findings[-1]["provided_configuration"] = config_evidence

    for ap in observations:
        privacy, cipher, auth = (_tokens(ap[key]) for key in ("privacy", "cipher", "authentication"))
        owe = "OWE" in privacy or "OWE" in auth
        if "WEP" in privacy or "WEP" in cipher:
            add(ap, "legacy_wep", "high", "WEP is advertised.",
                "Replace WEP with WPA3 or, where necessary, WPA2 with AES/CCMP.")
        if "WPA" in privacy:
            add(ap, "legacy_wpa", "high", "Legacy WPA is advertised.",
                "Disable WPA and use WPA3 or WPA2 with AES/CCMP.")
        if "TKIP" in cipher:
            add(ap, "legacy_tkip", "high", "TKIP is advertised.",
                "Disable TKIP and configure AES/CCMP or a current WPA3 cipher.")
        if not owe and ("OPN" in privacy or "OPEN" in privacy):
            add(ap, "unencrypted_open", "high", "An open network is advertised.",
                "Use authenticated WPA3 or WPA2; where public access is needed, assess Enhanced Open and client isolation.")
        if owe:
            add(ap, "enhanced_open", "info", "Enhanced Open (OWE) is advertised.",
                "OWE encrypts traffic but does not authenticate the network; verify the service separately.")
        if not privacy and not owe:
            add(ap, "security_unknown", "review", "Security information is missing from this observation.",
                "Check the access point configuration or obtain a more complete observation.")
        if ("WPA3" in privacy or "SAE" in auth) and ("WPA2" in privacy or "PSK" in auth):
            add(ap, "wpa3_transition", "medium", "WPA2/WPA3 transition mode may be advertised.",
                "Review client compatibility and use WPA3-only mode when feasible.")
        settings = (configuration or {}).get(ap["bssid"], {})
        if settings.get("wps") == "enabled":
            add(ap, "wps_enabled", "medium", "WPS is enabled according to supplied configuration.",
                "Disable WPS when it is not required, and review the access point's provisioning settings.",
                {"wps": "enabled"})
        if settings.get("wps_pin") == "enabled":
            add(ap, "wps_pin_enabled", "medium", "WPS PIN provisioning is enabled according to supplied configuration.",
                "Disable WPS PIN provisioning where possible, and verify the vendor's firmware and lockout policy.",
                {"wps_pin": "enabled"})
            if settings.get("wps_lockout") == "disabled":
                add(ap, "wps_pin_no_lockout", "high", "WPS PIN lockout is disabled according to supplied configuration.",
                    "Disable WPS PIN provisioning or enable and verify effective lockout controls.",
                    {"wps_pin": "enabled", "wps_lockout": "disabled"})
        if settings.get("pmf") in ("disabled", "optional") and privacy & {"WPA2", "WPA3"}:
            add(ap, "pmf_not_required", "medium", "Protected management frames are not required according to supplied configuration.",
                "Require protected management frames where the access point and clients support them.",
                {"pmf": settings["pmf"]})
        if settings.get("eap_server_validation") == "disabled" and auth & {"MGT", "EAP", "8021X"}:
            add(ap, "eap_server_validation_disabled", "high", "Enterprise client server-certificate validation is disabled according to supplied configuration.",
                "Require clients to validate the authentication server certificate and identity.",
                {"eap_server_validation": "disabled"})
        if settings.get("guest") is True and settings.get("client_isolation") == "disabled":
            add(ap, "guest_isolation_disabled", "medium", "Client isolation is disabled on a supplied guest network configuration.",
                "Enable and verify guest client isolation where appropriate.",
                {"guest": True, "client_isolation": "disabled"})
        if ap["essid"] and not re.fullmatch(r"(?:\\x00|\x00)+", ap["essid"]):
            networks_by_name[ap["essid"]].append((ap, privacy, cipher, auth))

    for entries in networks_by_name.values():
        # Different BSSIDs with one name can be legitimate. Flag only a
        # security difference that merits comparison with the inventory.
        signatures = {(frozenset(p), frozenset(c), frozenset(a)) for _, p, c, a in entries if p}
        if len({ap["bssid"] for ap, _, _, _ in entries}) > 1 and len(signatures) > 1:
            for ap, privacy, _, _ in entries:
                if privacy:
                    add(ap, "same_ssid_different_security", "review",
                        "The same SSID was observed with differing security settings.",
                        "Check each BSSID against the authorized inventory; legitimate multi-AP deployments can differ.")
    return {"observations": observations, "findings": findings, "limitations": _LIMITATIONS}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", help="existing airodump-ng CSV file")
    parser.add_argument("--bssid", action="append", default=[], help="restrict to this BSSID; repeatable")
    parser.add_argument("--config", help="optional JSON file containing administrator-provided settings")
    parser.add_argument("--json", action="store_true", help="output machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        config = read_configuration(args.config) if args.config else None
        report = assess(read_observations(args.csv_file, args.bssid), config)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(2, "audit: %s\n" % error)
    if args.json:
        json.dump(report, sys.stdout, ensure_ascii=True, indent=2)
        print()
    else:
        print("Audited %d observed access point(s); %d finding(s)." % (
            len(report["observations"]), len(report["findings"])))
        for finding in report["findings"]:
            # JSON escaping prevents terminal control sequences in SSIDs.
            print("[%s] %s %s: %s" % (finding["severity"].upper(), finding["bssid"],
                  json.dumps(finding["essid"], ensure_ascii=True), finding["message"]))
            print("  " + finding["recommendation"])
        for limitation in report["limitations"]:
            print("Note: " + limitation)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
