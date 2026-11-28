"""Tests for AttackAll._smart_order (the --smart-order runtime wiring).

Regression guard: every WPS variant (pixie-dust, null-PIN, PIN) must stay
grouped ahead of the key attacks after reordering, in its original relative
order, and the reorder must be a pure permutation (no attacks dropped or
duplicated).
"""

from wifite.attack.all import AttackAll


# Spoof the attack classes by name; _smart_order keys off type(a).__name__.
class AttackWPS:
    def __init__(self, pixie_dust=False, null_pin=False):
        self.pixie_dust = pixie_dust
        self.null_pin = null_pin


class AttackPMKID:
    pass


class AttackWPA:
    pass


class _Target:
    primary_encryption = "WPA2"
    full_authentication_string = "PSK"
    authentication = "PSK"
    pmf_status = "disabled"
    wps = "unlocked"   # read by plan_from_target -> planner emits a 'wps' step
    clients = []


def test_smart_order_keeps_all_wps_variants_grouped():
    pixie = AttackWPS(pixie_dust=True)
    nul = AttackWPS(null_pin=True)
    pin = AttackWPS()
    pmkid = AttackPMKID()
    wpa = AttackWPA()
    attacks = [pixie, nul, pin, pmkid, wpa]  # wifite's default build order

    ordered = AttackAll._smart_order(_Target(), attacks)

    names = [type(a).__name__ for a in ordered]
    # Every WPS variant precedes the key attacks...
    assert names.index("AttackWPS") < names.index("AttackPMKID")
    assert ordered[:3] == [pixie, nul, pin]      # ...in their original order
    assert ordered.index(pmkid) < ordered.index(wpa)
    # Pure permutation: nothing dropped or duplicated.
    assert len(ordered) == len(attacks)
    assert set(id(a) for a in ordered) == set(id(a) for a in attacks)


def test_smart_order_is_best_effort_on_bad_target():
    # A target that makes planning raise must leave the order untouched.
    class Boom:
        @property
        def primary_encryption(self):
            raise RuntimeError("boom")

    attacks = [AttackPMKID(), AttackWPA()]
    ordered = AttackAll._smart_order(Boom(), attacks)
    assert ordered == attacks
