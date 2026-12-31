"""Offline validation for Basic Multi-Link Element (MLE) Link ID fields.

This module encodes the bounds check that upstream hostap added for the
2026-1 advisory ("missing multi-link parsing validation"). It performs no
network access, transmits no frames, and triggers nothing on a remote
device. It is a *verifier*: given Link ID bytes taken from a capture or a
local inventory, it reports whether the value is in range or whether it is
the out-of-range value that the unpatched parsers mishandle.

Why this is a verifier and not an active check
----------------------------------------------
The 2026-1 issue is a memory-safety defect: an unpatched access point or
client that receives a Basic MLE carrying ``link_id == 15`` reads/writes
past the end of its per-link array, whose only externally visible outcome
is "process termination or unexpected behavior" (the upstream wording).
There is therefore no non-destructive way to actively confirm the bug on a
third-party device -- the positive signal *is* the crash. Verification that
does not disrupt the target is done two ways, both offline:

  * inventory evidence (software version plus patch status), handled by
    :mod:`wifite.util.advisory_inventory`; and
  * passive observation of frames a device already emits, classified here.

Upstream references
-------------------
  * hostapd (AP MLD): commit 708a4247581c98c0cc46504e4abb874b4c835ffe,
    "AP MLD: Fix link ID validation in Basic MLE parsing"
    (src/ap/ieee802_11_eht.c, hostapd_process_ml_assoc_req).
  * wpa_supplicant (STA/BSS): commit 00e74b2f6e21e4d01aa58433a441ca4c81fb10ab,
    "BSS: Add bounds check for link_id in Basic MLE parsing"
    (wpa_supplicant/bss.c, wpa_bss_parse_basic_ml_element).

Constants mirror src/common/defs.h and src/common/ieee802_11_defs.h in
wpa_supplicant 2.11.
"""

import argparse
import sys


# src/common/defs.h: #define MAX_NUM_MLD_LINKS 15
# Valid Link IDs are therefore 0..14; 15 is reserved/invalid and is the
# value the fixes reject.
MAX_NUM_MLD_LINKS = 15

# src/common/ieee802_11_defs.h
#   #define EHT_ML_LINK_ID_MSK              0x0f   (STA / BSS path)
#   #define BASIC_MLE_STA_CTRL_LINK_ID_MASK 0x000F (AP Per-STA Profile path)
EHT_ML_LINK_ID_MSK = 0x0F
BASIC_MLE_STA_CTRL_LINK_ID_MASK = 0x000F

ADVISORY = "hostap 2026-1 (missing multi-link parsing validation)"
ADVISORY_SOURCE = "https://w1.fi/security/2026-1/"


def extract_basic_mle_link_id(link_id_info_byte):
    """Return the Link ID encoded in a Basic MLE Common Info Link ID byte.

    Mirrors wpa_supplicant bss.c:
        link_id = ml_basic_common_info->variable[0] & EHT_ML_LINK_ID_MSK;
    """
    _require_u8("link_id_info_byte", link_id_info_byte)
    return link_id_info_byte & EHT_ML_LINK_ID_MSK


def extract_per_sta_profile_link_id(sta_control):
    """Return the Link ID encoded in a Per-STA Profile STA Control field.

    ``sta_control`` is the 16-bit little-endian STA Control value, matching
    hostapd ieee802_11_eht.c:
        control = WPA_GET_LE16(pos);
        link_id = control & BASIC_MLE_STA_CTRL_LINK_ID_MASK;
    """
    if not isinstance(sta_control, int) or isinstance(sta_control, bool):
        raise ValueError("sta_control must be an integer")
    if not 0 <= sta_control <= 0xFFFF:
        raise ValueError("sta_control must be a 16-bit value")
    return sta_control & BASIC_MLE_STA_CTRL_LINK_ID_MASK


def extract_per_sta_profile_link_id_bytes(sta_control_bytes):
    """Return the Link ID from the first two bytes of a Per-STA Profile.

    ``sta_control_bytes`` is the raw little-endian STA Control field as seen
    on the wire; this applies WPA_GET_LE16 before masking.
    """
    data = _as_bytes("sta_control_bytes", sta_control_bytes)
    if len(data) < 2:
        raise ValueError("STA Control field is two bytes")
    control = data[0] | (data[1] << 8)  # WPA_GET_LE16
    return extract_per_sta_profile_link_id(control)


def link_id_is_valid(link_id):
    """True when ``link_id`` is within MAX_NUM_MLD_LINKS, as the fixes require."""
    if not isinstance(link_id, int) or isinstance(link_id, bool):
        raise ValueError("link_id must be an integer")
    return 0 <= link_id < MAX_NUM_MLD_LINKS


def classify_link_id(link_id, path="basic-mle"):
    """Classify an extracted Link ID against the 2026-1 bounds check.

    Returns a dict describing whether the value is accepted by the patched
    parsers or is the out-of-range value an unpatched parser mishandles.
    This is an observation about a *frame*, never a claim about whether any
    device is or is not vulnerable.
    """
    valid = link_id_is_valid(link_id)
    return {
        "path": path,
        "link_id": link_id,
        "max_valid_link_id": MAX_NUM_MLD_LINKS - 1,
        "status": "in_range" if valid else "out_of_range",
        "accepted_by_patched_parser": valid,
        "note": (
            "Valid Link ID; patched and unpatched parsers both accept it."
            if valid else
            "Out-of-range Link ID (>= MAX_NUM_MLD_LINKS); patched parsers "
            "reject it, unpatched parsers index past the per-link array. "
            "Observing this value is an anomaly/trigger indicator, not proof "
            "that any receiver is vulnerable."
        ),
        "advisory": ADVISORY,
        "source": ADVISORY_SOURCE,
    }


def scan_observed_link_ids(observations):
    """Classify a list of observed Link IDs from captured MLE frames.

    ``observations`` is an iterable of ``(path, link_id)`` pairs or bare
    integers (treated as basic-mle). Returns a report separating in-range
    values from out-of-range anomalies worth flagging to an operator.
    """
    findings = []
    for entry in observations:
        if isinstance(entry, (tuple, list)) and len(entry) == 2:
            path, link_id = entry
        else:
            path, link_id = "basic-mle", entry
        findings.append(classify_link_id(link_id, path=str(path)))
    anomalies = [f for f in findings if f["status"] == "out_of_range"]
    return {
        "advisory": ADVISORY,
        "source": ADVISORY_SOURCE,
        "max_valid_link_id": MAX_NUM_MLD_LINKS - 1,
        "observed": len(findings),
        "out_of_range": len(anomalies),
        "findings": findings,
        "limitations": [
            "Classifies frame contents only; it does not transmit frames or "
            "probe any device.",
            "An out-of-range Link ID is an anomaly indicator; confirming "
            "whether a receiver is affected requires inventory/patch "
            "evidence, not an active trigger.",
        ],
    }


def _require_u8(name, value):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s must be an integer" % name)
    if not 0 <= value <= 0xFF:
        raise ValueError("%s must be a single byte (0..255)" % name)


def _as_bytes(name, value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise ValueError("%s must be bytes" % name)


def _parse_hex(text):
    cleaned = text.strip().replace(" ", "").replace(":", "")
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0:
        raise ValueError("expected an even number of hex digits")
    return bytes.fromhex(cleaned)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Offline Basic MLE Link ID validator for hostap 2026-1. "
                    "Reports whether a Link ID is in range; it never "
                    "transmits frames or probes a device.")
    parser.add_argument(
        "--path", choices=["basic-mle", "per-sta-profile"], default="basic-mle",
        help="Which parser path the bytes come from (default: basic-mle).")
    parser.add_argument(
        "value",
        help="Link ID source. For basic-mle: one hex byte (the Link ID Info "
             "field). For per-sta-profile: two hex bytes (little-endian STA "
             "Control). A bare decimal Link ID is also accepted.")
    args = parser.parse_args(argv)

    try:
        if args.value.isdigit():
            link_id = int(args.value)
            if not 0 <= link_id <= 0xFF:
                raise ValueError("decimal Link ID must be 0..255")
        elif args.path == "per-sta-profile":
            link_id = extract_per_sta_profile_link_id_bytes(_parse_hex(args.value))
        else:
            data = _parse_hex(args.value)
            if len(data) != 1:
                raise ValueError("basic-mle expects exactly one hex byte")
            link_id = extract_basic_mle_link_id(data[0])
    except ValueError as error:
        print("mle validation error: %s" % error, file=sys.stderr)
        return 2

    result = classify_link_id(link_id, path=args.path)
    print("path:           %s" % result["path"])
    print("link_id:        %d" % result["link_id"])
    print("max_valid:      %d" % result["max_valid_link_id"])
    print("status:         %s" % result["status"])
    print("patched_accept: %s" % result["accepted_by_patched_parser"])
    print("note:           %s" % result["note"])
    print("advisory:       %s (%s)" % (result["advisory"], result["source"]))
    return 0 if result["accepted_by_patched_parser"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
