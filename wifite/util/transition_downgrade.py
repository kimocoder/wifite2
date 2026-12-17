"""WPA3 transition-mode downgrade planning (offline logic only).

A WPA3 "transition mode" BSS advertises both SAE (WPA3) and PSK (WPA2) under
one SSID so legacy clients can still associate. The same passphrase backs
both AKMs, so an auditor can target the weaker WPA2-PSK path -- capture a
WPA2 four-way handshake (or a PMKID) and crack it offline -- instead of
attacking SAE directly.

This module only *decides* whether that downgrade is worth attempting and
describes the WPA2-only RSN a rogue/evil-twin BSS would advertise to elicit
the WPA2 path. It performs no radio activity; the actual capture is carried
out by the existing hostapd / airodump / aireplay tooling.

Key constraint: forcing a client off its SAE association relies on
deauthentication, which 802.11w Protected Management Frames (PMF) defeat.
When PMF is *required*, active downgrade is not viable, but the WPA2 PMKID
(clientless, deauth-free) may still be obtainable.
"""

import argparse
import json
import sys


PMF_REQUIRED = "required"
PMF_OPTIONAL = "optional"
PMF_DISABLED = "disabled"


def normalize_akms(akms):
    """Return a normalized upper-case set of AKM tokens from str/iterable."""
    if akms is None:
        return set()
    if isinstance(akms, str):
        tokens = akms.replace(",", " ").split()
    else:
        tokens = list(akms)
    return {str(t).strip().upper() for t in tokens if str(t).strip()}


# Backwards-compatible internal alias.
_normalize_akms = normalize_akms


def has_sae(akms):
    tokens = _normalize_akms(akms)
    return "SAE" in tokens or "FT-SAE" in tokens


def has_psk(akms):
    tokens = _normalize_akms(akms)
    return bool(tokens & {"PSK", "FT-PSK", "WPA-PSK", "PSK-SHA256"})


def is_transition_mode(akms):
    """True when a BSS offers both SAE and PSK (WPA3/WPA2 transition)."""
    return has_sae(akms) and has_psk(akms)


def downgrade_rogue_rsn():
    """RSN an evil-twin BSS advertises to attract the WPA2-PSK path."""
    return {
        "proto": "WPA2",
        "akm": "PSK",
        "pairwise": "CCMP",
        "mfp_capable": False,
        "mfp_required": False,
    }


def plan_downgrade(akms, pmf_status=None, has_wps=False):
    """Decide how to target a (possibly transition-mode) BSS for offline cracking.

    Returns a dict with ``viable``, a ``method`` (``evil-twin-downgrade``,
    ``pmkid``, ``wps``, or ``None``), the ``reason``, and -- when an active
    downgrade applies -- the ``rogue_rsn`` to advertise.
    """
    pmf = (pmf_status or "").lower() or None
    transition = is_transition_mode(akms)
    result = {
        "transition_mode": transition,
        "pmf_status": pmf,
        "viable": False,
        "method": None,
        "reason": "",
        "rogue_rsn": None,
    }

    if not transition:
        if has_sae(akms) and not has_psk(akms):
            result["reason"] = (
                "WPA3-SAE only (no WPA2 fallback); no transition downgrade. "
                "Use SAE/Dragonblood tooling instead.")
        else:
            result["reason"] = "Not a WPA3/WPA2 transition BSS; nothing to downgrade."
        return result

    # Transition mode: the WPA2-PSK path is the soft target.
    if has_wps:
        result.update(viable=True, method="wps",
                      reason="Transition BSS exposes WPS; try WPS first "
                             "(clientless, no SAE/PMF interaction).")
        return result

    if pmf == PMF_REQUIRED:
        # Deauth-driven downgrade is blocked, but PMKID needs no deauth.
        result.update(viable=True, method="pmkid",
                      reason="Transition BSS with PMF required: deauth-based "
                             "downgrade is ineffective; attempt the WPA2 PMKID "
                             "(clientless, deauth-free).")
        return result

    # PMF optional/disabled: an evil-twin WPA2-only BSS plus deauth of the
    # SAE association herds the client onto the capturable WPA2 handshake.
    result.update(viable=True, method="evil-twin-downgrade",
                  reason="Transition BSS with PMF %s: advertise a WPA2-PSK-only "
                         "BSS and deauth the SAE association to capture the "
                         "WPA2 four-way handshake."
                         % (pmf or "unset"),
                  rogue_rsn=downgrade_rogue_rsn())
    return result


def plan_from_target(target):
    """Adapter for a wifite Target; reads attributes defensively."""
    akms = getattr(target, "full_authentication_string", None) \
        or getattr(target, "authentication", "") or ""
    enc = (getattr(target, "primary_encryption", "") or "").upper()
    # A bare "WPA3"/"WPA2" split in the encryption field can also signal
    # transition when the AKM string is terse.
    akm_tokens = _normalize_akms(akms)
    if "WPA3" in enc and "SAE" not in akm_tokens:
        akm_tokens.add("SAE")
    if "WPA2" in enc and not has_psk(akm_tokens):
        akm_tokens.add("PSK")
    pmf = getattr(target, "pmf_status", None)
    wps = getattr(target, "wps", None)
    has_wps = str(wps).upper() in {"WPSSTATE.UNLOCKED", "UNLOCKED", "1"} \
        or getattr(wps, "name", "") == "UNLOCKED"
    return plan_downgrade(akm_tokens, pmf_status=pmf, has_wps=has_wps)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Plan a WPA3 transition-mode downgrade (offline; emits a "
                    "decision, performs no radio activity).")
    parser.add_argument("akms", help="AKM tokens, e.g. 'SAE PSK' or 'SAE,PSK'.")
    parser.add_argument("--pmf", choices=[PMF_REQUIRED, PMF_OPTIONAL, PMF_DISABLED],
                        default=None, help="802.11w PMF status.")
    parser.add_argument("--wps", action="store_true", help="BSS exposes WPS.")
    args = parser.parse_args(argv)
    plan = plan_downgrade(args.akms, pmf_status=args.pmf, has_wps=args.wps)
    json.dump(plan, sys.stdout, indent=2)
    print()
    return 0 if plan["viable"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
