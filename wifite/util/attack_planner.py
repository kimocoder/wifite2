"""PMF-aware attack planning for a Wi-Fi target (offline decision logic).

Given a target's advertised security properties, this chooses an ordered,
*viable* attack chain and explains each choice. Its main job is to stop
wasting time on attacks that cannot work against a given network -- most
importantly, to recognise when 802.11w Protected Management Frames (PMF)
make deauthentication useless and pivot to deauth-free techniques (PMKID,
WPS, transition downgrade, or enterprise capture) instead.

It performs no radio activity; it returns a plan the existing attack modules
(wps, pmkid, wpa, wpa3, eviltwin, enterprise EAP capture) execute.
"""

import argparse
import json
import sys

from wifite.util import transition_downgrade as td


PMF_REQUIRED = "required"
PMF_OPTIONAL = "optional"
PMF_DISABLED = "disabled"

ENTERPRISE_AKMS = {"MGT", "802.1X", "EAP", "WPA-EAP", "FT-802.1X", "EAP-SHA256"}


def _norm_akms(akms):
    return td.normalize_akms(akms)


def _deauth_effective(pmf_status):
    # PMF-required networks protect deauth frames; forced disconnects fail.
    return (pmf_status or "").lower() != PMF_REQUIRED


def is_enterprise(akms):
    return bool(_norm_akms(akms) & ENTERPRISE_AKMS)


def plan_attacks(encryption="", akms=None, pmf_status=None, wps=None,
                 has_clients=False):
    """Return an ordered list of attack steps for a target.

    Each step is a dict: ``attack``, ``viable``, ``needs_deauth``,
    ``deauth_effective``, ``priority`` (lower runs first), and ``reason``.
    The returned list is sorted by priority.
    """
    enc = (encryption or "").upper()
    akm_set = _norm_akms(akms)
    pmf = (pmf_status or "").lower() or None
    wps_state = (str(getattr(wps, "name", wps) or "")).upper()
    wps_unlocked = wps_state in {"UNLOCKED", "WPSSTATE.UNLOCKED"}
    wps_present = wps_unlocked or wps_state in {"LOCKED", "WPSSTATE.LOCKED"}
    deauth_ok = _deauth_effective(pmf)

    steps = []

    def add(attack, priority, reason, viable=True, needs_deauth=False):
        steps.append({
            "attack": attack,
            "viable": viable,
            "needs_deauth": needs_deauth,
            "deauth_effective": (deauth_ok if needs_deauth else None),
            "priority": priority if not (needs_deauth and not deauth_ok)
            else priority + 100,
            "reason": reason,
        })

    # Open / OWE: nothing to crack offline.
    if enc in {"", "OPN", "OPEN"} and not akm_set and "OWE" not in enc:
        add("evil-twin", 90,
            "Open network; no key to crack. Rogue AP / captive portal only.")
        return _finalize(steps)
    if enc == "OWE" or "OWE" in akm_set:
        add("owe-transition-check", 80,
            "OWE/enhanced-open; no passphrase to crack. Check for OWE "
            "transition downgrade (handled by the OWE module).", viable=True)
        return _finalize(steps)

    # WEP: fast and unconditional.
    if enc == "WEP":
        add("wep", 10, "WEP is directly breakable (IV/ARP replay).",
            needs_deauth=False)
        return _finalize(steps)

    # Enterprise 802.1X: PSK attacks do not apply; capture inner EAP creds.
    if is_enterprise(akm_set) or "MGT" in enc or "EAP" in enc:
        add("enterprise-eap", 10,
            "802.1X/EAP network: no PSK. Stand up a rogue AP + RADIUS to "
            "capture EAP-MSCHAPv2, then crack offline "
            "(wifite.util.eap_credentials -> hashcat -m 5500).",
            needs_deauth=False)
        return _finalize(steps)

    transition = td.is_transition_mode(akm_set)
    sae_only = td.has_sae(akm_set) and not td.has_psk(akm_set)

    # WPS first when present: clientless and independent of PMF/SAE. A single
    # "wps" label covers pixie-dust, null-PIN and PIN attacks so they stay
    # grouped ahead of the key attacks when a plan is applied.
    if wps_present:
        add("wps", 20,
            "WPS %s; attempt WPS before key attacks (clientless, no deauth/PMF "
            "interaction)." % ("unlocked" if wps_unlocked else "present but locked"),
            viable=wps_unlocked)

    # PMKID: clientless and deauth-free -- the preferred first key attack,
    # and the fallback when PMF defeats deauth.
    if td.has_psk(akm_set) or enc in {"WPA", "WPA2", "WPA3"}:
        add("pmkid", 30,
            "PMKID is clientless and needs no deauth%s."
            % (" -- preferred since PMF is required" if not deauth_ok else ""),
            needs_deauth=False)

    # WPA3 transition: target the WPA2-PSK side.
    if transition:
        down = td.plan_downgrade(akm_set, pmf_status=pmf, has_wps=wps_present)
        add("transition-downgrade", 40, down["reason"],
            viable=down["viable"], needs_deauth=(down["method"] == "evil-twin-downgrade"))

    # WPA/WPA2-PSK handshake capture (needs deauth unless a client is present).
    if (td.has_psk(akm_set) or enc in {"WPA", "WPA2"}) and not sae_only:
        needs = not has_clients
        add("wpa-handshake", 50,
            "Capture the four-way handshake%s."
            % ("" if has_clients else " (deauth a client to trigger it)"),
            needs_deauth=needs)

    # WPA3-SAE only: SAE/Dragonblood rather than handshake capture.
    if sae_only or enc == "WPA3":
        add("wpa3-sae", 60,
            "WPA3-SAE: no offline-crackable PSK handshake. Use SAE / "
            "Dragonblood side-channel tooling.", viable=True, needs_deauth=False)

    if not steps:
        add("none", 99, "No applicable attack for the advertised security.",
            viable=False)
    return _finalize(steps)


def _finalize(steps):
    return sorted(steps, key=lambda s: (s["priority"], s["attack"]))


def order_items_by_plan(items, label_of, plan):
    """Stably reorder ``items`` to match the attack order in ``plan``.

    ``plan`` is the list returned by :func:`plan_attacks` / :func:`plan_from_target`.
    ``label_of`` maps an item to a planner attack label (e.g. an attack
    instance -> "pmkid"). Items whose label is absent from the plan keep their
    original relative order, placed after all planned items.
    """
    order = {step["attack"]: index for index, step in enumerate(plan)}
    fallback = len(order)
    return sorted(items, key=lambda item: order.get(label_of(item), fallback))


def plan_from_target(target):
    """Adapter for a wifite Target object (reads attributes defensively)."""
    enc = getattr(target, "primary_encryption", None) \
        or getattr(target, "encryption", "") or ""
    akms = getattr(target, "full_authentication_string", None) \
        or getattr(target, "authentication", "") or ""
    return plan_attacks(
        encryption=enc,
        akms=akms,
        pmf_status=getattr(target, "pmf_status", None),
        wps=getattr(target, "wps", None),
        has_clients=bool(getattr(target, "clients", None)))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Plan a PMF-aware attack chain for a target (offline; "
                    "emits a decision, performs no radio activity).")
    parser.add_argument("encryption", help="e.g. WPA2, WPA3, WEP, OWE.")
    parser.add_argument("--akms", default="", help="AKM tokens, e.g. 'SAE PSK'.")
    parser.add_argument("--pmf", choices=[PMF_REQUIRED, PMF_OPTIONAL, PMF_DISABLED],
                        default=None)
    parser.add_argument("--wps", choices=["unlocked", "locked", "none"], default=None)
    parser.add_argument("--clients", action="store_true",
                        help="At least one associated client is present.")
    args = parser.parse_args(argv)
    plan = plan_attacks(encryption=args.encryption, akms=args.akms,
                        pmf_status=args.pmf, wps=args.wps, has_clients=args.clients)
    json.dump(plan, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
