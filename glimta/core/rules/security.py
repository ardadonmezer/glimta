"""Security of the user's own network: class and flags per BSS, and whether
its bands agree.

The class comes from the parser's label; the flags from the RSN details the
parser reads. A field that is None was NOT RECORDED (a scan file from before
those details were parsed): it is listed in not_recorded, and the flags that
depend on it are not asserted either way - a missing "wps" flag then means
"unknown", not "no".
"""

from __future__ import annotations

from collections import Counter

from glimta.core.models import BAND_6, Network
from glimta.core.rules.model import (
    NO_OWN_NETWORK,
    OWN_NETWORK_HIDDEN,
    Result,
    Subject,
    computed,
    unknown,
)

_LABEL_CLASS = {
    "Open": "open",
    "WPA": "wpa_legacy",
    "WPA2": "wpa2",
    "WPA2/WPA3": "transition",
    "WPA3": "wpa3",
    "OWE": "owe",
    "WPA2-Enterprise": "enterprise",
}
# What a 6 GHz radio is required to use. When the own network's labels
# differ, its 6 GHz BSSs carrying one of these are set aside; if every BSS
# left carries one and the same label (WPA2/WPA3, WPA2 or even Open), the
# bands differ only in the way 6 GHz requires.
_6GHZ_ONLY_LABELS = ("WPA3", "OWE")
# The RSN-detail fields the flags are read from.
FLAG_FIELDS = ("mfp", "group_cipher", "pairwise_ciphers", "akm_suites", "wps")


def security_class(n: Network) -> str | None:
    """3b's class for one BSS, or None for a label this table does not know."""
    label = n.security
    if label is None:
        return "undetermined" if n.encrypted else None
    if label in _LABEL_CLASS:
        return _LABEL_CLASS[label]
    if label.startswith("WPA/"):
        return "wpa_mixed"
    return None


def security_flags(n: Network) -> list[str]:
    """mfp_required and mfp_capable are exclusive: they name the MFP state
    the AP advertises, "required" rather than both."""
    flags = []
    ciphers = [*(n.pairwise_ciphers or []), *([n.group_cipher] if n.group_cipher else [])]
    if "TKIP" in ciphers:
        flags.append("tkip")
    if n.mfp == "required":
        flags.append("mfp_required")
    elif n.mfp == "capable":
        flags.append("mfp_capable")
    if n.wps is True:
        flags.append("wps")
    if n.akm_suites is not None and "SAE-EXT-KEY" in n.akm_suites:
        flags.append("sae_ext_key")
    return flags


def _own_or_reason(s: Subject) -> str | None:
    if s.own_hidden:
        return OWN_NETWORK_HIDDEN
    if not s.own:
        return NO_OWN_NETWORK
    return None


def security_own(s: Subject) -> Result:
    reason = _own_or_reason(s)
    if reason:
        return unknown(reason)
    rows = [
        {
            "ap": n.bssid,
            "band": n.band,
            "label": n.security,
            "class": security_class(n),
            "flags": security_flags(n),
            "not_recorded": [f for f in FLAG_FIELDS if getattr(n, f) is None],
        }
        for n in s.own
    ]
    present = sorted({r["class"] for r in rows if r["class"] is not None})
    return computed({"bss": rows, "classes_present": present})


def security_consistency(s: Subject) -> Result:
    reason = _own_or_reason(s)
    if reason:
        return unknown(reason)
    per_band: dict[str, list] = {}
    for n in s.own:
        labels = per_band.setdefault(str(n.band), [])
        if n.security not in labels:
            labels.append(n.security)
    value: dict = {"per_band": per_band}

    labels = {n.security for n in s.own}
    if len(labels) == 1:
        return computed(value, "consistent")
    rest = {n.security for n in s.own
            if not (n.band == BAND_6 and n.security in _6GHZ_ONLY_LABELS)}
    if len(rest) == 1:
        return computed(value, "expected_6ghz")
    # The differing BSSs: those not carrying the most common label.
    common = Counter(n.security for n in s.own).most_common(1)[0][0]
    value["common_label"] = common
    value["differing"] = [
        {"ap": n.bssid, "band": n.band, "label": n.security}
        for n in s.own if n.security != common
    ]
    return computed(value, "inconsistent")
