# Basic MLE Link ID validation (hostap 2026-1)

Offline helpers for the hostap *2026-1* advisory, "missing multi-link
parsing validation." They let an operator reason about the Wi-Fi 7
multi-link element (MLE) Link ID bounds issue **without transmitting a
single frame**.

## The issue

A Basic Multi-Link Element carries a 4-bit Link ID (mask `0x0f`, so values
`0..15`). The valid range is `0 .. MAX_NUM_MLD_LINKS - 1` = `0 .. 14`.
Link ID `15` is reserved and invalid. Before the 2026-1 fixes, two parsers
used the extracted Link ID to index a per-link array without checking it:

| Side | File / function | Fix commit |
|------|-----------------|------------|
| AP (hostapd) | `src/ap/ieee802_11_eht.c` `hostapd_process_ml_assoc_req` | `708a4247581c98c0cc46504e4abb874b4c835ffe` |
| STA (wpa_supplicant) | `wpa_supplicant/bss.c` `wpa_bss_parse_basic_ml_element` | `00e74b2f6e21e4d01aa58433a441ca4c81fb10ab` |

Both fixes add the same guard — reject `link_id >= MAX_NUM_MLD_LINKS` — so a
malformed MLE can no longer read or write past the per-link array.

## Why verification here is offline

The only externally visible result of triggering the bug on an unpatched
device is "process termination or unexpected behavior" — i.e. a crash.
There is no safe active probe: the positive signal *is* the disruption of
the device under test. So this tooling never sends frames. Exposure is
established two non-destructive ways:

1. **Inventory evidence** — software version plus patch status, via
   `python -m wifite.util.advisory_inventory inventory.json`.
2. **Passive observation** — classify the Link ID values a device already
   emits in captured MLEs, via `wifite.util.mle_validation`. An observed
   out-of-range Link ID is an anomaly/trigger indicator worth
   investigating; it is *not* proof that any receiver is vulnerable.

## Usage

```bash
# Classify a Basic MLE Common Info Link ID byte (low nibble is the Link ID).
python -m wifite.util.mle_validation 0x0e      # in_range  (exit 0)
python -m wifite.util.mle_validation 0x0f      # out_of_range (exit 1)

# Classify a Per-STA Profile STA Control field (little-endian 16-bit).
python -m wifite.util.mle_validation --path per-sta-profile 0f00
```

As a library:

```python
from wifite.util import mle_validation as mle

mle.link_id_is_valid(14)                     # True
mle.classify_link_id(15)["status"]           # "out_of_range"
mle.scan_observed_link_ids([0, 14, ("per-sta-profile", 15)])
```

## Scope and limits

- Classifies frame contents / inventory only; transmits nothing and probes
  nothing.
- An out-of-range Link ID is an indicator, not a vulnerability confirmation.
- `not_indicated` / `in_range` never means a device is secure; it means the
  supplied evidence did not show the condition.
