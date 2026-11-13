"""Canonical names for RSN cipher and AKM suites.

A scan file carries suite NAMES from a closed list tied to the IEEE suite
selectors, not whatever the scanning tool printed. `iw` says "CCMP" and
"FT/SAE"; another platform's API gives the selector numbers; both end up as
"CCMP-128" and "FT-SAE". A suite that is not in the list is written raw, as
its selector: "00-0F-AC:<n>" (n decimal), or "<OUI, dashes, upper>:<n>" for
a vendor suite. Readers never reject an unknown value.

The tables here are the contract.

`iw` names. Ground truth is iw's own output: the strings seen in the recorded
fixtures are marked "seen in a capture". The others were read from the iw 6.17
binary on the development machine (`strings /usr/sbin/iw`, the name table of
its cipher and AKM printers) and follow iw's naming pattern; they are marked
"not observed in a capture". Several short names (PSK, SAE, IEEE 802.1X,
FILS/SHA-256, PSK/SHA-384, SAE-EXT-KEY) do not appear as separate strings in
the binary because the compiler stored them as the tails of their FT/ forms.
A suite iw has no name for is printed as "%.02x-%.02x-%.02x:%d" - lowercase
OUI, decimal number - and is parsed as a raw selector.
"""

from __future__ import annotations

import re

IEEE_OUI = "00-0F-AC"
WFA_OUI = "50-6F-9A"

# AKM suite selectors -> canonical name. 21 (PASN) is not in the list: no
# definition of it was found on the development machine (the kernel header
# include/linux/ieee80211.h stops at 20 and DPP), so it stays raw.
AKM = {
    (IEEE_OUI, 1): "802.1X",
    (IEEE_OUI, 2): "PSK",
    (IEEE_OUI, 3): "FT-802.1X",
    (IEEE_OUI, 4): "FT-PSK",
    (IEEE_OUI, 5): "802.1X-SHA256",
    (IEEE_OUI, 6): "PSK-SHA256",
    (IEEE_OUI, 7): "TDLS",
    (IEEE_OUI, 8): "SAE",
    (IEEE_OUI, 9): "FT-SAE",
    (IEEE_OUI, 10): "APPEERKEY",
    (IEEE_OUI, 11): "802.1X-SUITE-B",
    (IEEE_OUI, 12): "802.1X-SUITE-B-192",
    (IEEE_OUI, 13): "FT-802.1X-SHA384",
    (IEEE_OUI, 14): "FILS-SHA256",
    (IEEE_OUI, 15): "FILS-SHA384",
    (IEEE_OUI, 16): "FT-FILS-SHA256",
    (IEEE_OUI, 17): "FT-FILS-SHA384",
    (IEEE_OUI, 18): "OWE",
    (IEEE_OUI, 19): "FT-PSK-SHA384",
    (IEEE_OUI, 20): "PSK-SHA384",
    (IEEE_OUI, 24): "SAE-EXT-KEY",
    (IEEE_OUI, 25): "FT-SAE-EXT-KEY",
    (WFA_OUI, 1): "OSEN",
    (WFA_OUI, 2): "DPP",
}

# Cipher suite selectors -> canonical name.
CIPHER = {
    (IEEE_OUI, 0): "USE-GROUP",
    (IEEE_OUI, 1): "WEP-40",
    (IEEE_OUI, 2): "TKIP",
    (IEEE_OUI, 4): "CCMP-128",
    (IEEE_OUI, 5): "WEP-104",
    (IEEE_OUI, 6): "BIP-CMAC-128",
    (IEEE_OUI, 7): "NO-GROUP-ADDRESSED",
    (IEEE_OUI, 8): "GCMP-128",
    (IEEE_OUI, 9): "GCMP-256",
    (IEEE_OUI, 10): "CCMP-256",
    (IEEE_OUI, 11): "BIP-GMAC-128",
    (IEEE_OUI, 12): "BIP-GMAC-256",
    (IEEE_OUI, 13): "BIP-CMAC-256",
}

# What iw prints -> canonical name.
IW_AKM = {
    "PSK": "PSK",                                   # seen in a capture
    "SAE": "SAE",                                   # seen in a capture
    "FT/SAE": "FT-SAE",                             # seen in a capture
    "PSK/SHA-256": "PSK-SHA256",                    # seen in a capture
    "SAE-EXT-KEY": "SAE-EXT-KEY",                   # seen in a capture
    "IEEE 802.1X": "802.1X",                        # not observed in a capture
    "FT/IEEE 802.1X": "FT-802.1X",                  # not observed in a capture
    "FT/PSK": "FT-PSK",                             # not observed in a capture
    "IEEE 802.1X/SHA-256": "802.1X-SHA256",         # not observed in a capture
    "TDLS/TPK": "TDLS",                             # not observed in a capture
    "IEEE 802.1X/SUITE-B": "802.1X-SUITE-B",        # not observed in a capture
    "IEEE 802.1X/SUITE-B-192": "802.1X-SUITE-B-192",  # not observed in a capture
    "FT/IEEE 802.1X/SHA-384": "FT-802.1X-SHA384",   # not observed in a capture
    "FILS/SHA-256": "FILS-SHA256",                  # not observed in a capture
    "FILS/SHA-384": "FILS-SHA384",                  # not observed in a capture
    "FT/FILS/SHA-256": "FT-FILS-SHA256",            # not observed in a capture
    "FT/FILS/SHA-384": "FT-FILS-SHA384",            # not observed in a capture
    "OWE": "OWE",                                   # not observed in a capture
    "FT/PSK/SHA-384": "FT-PSK-SHA384",              # not observed in a capture
    "PSK/SHA-384": "PSK-SHA384",                    # not observed in a capture
    "FT/SAE-EXT-KEY": "FT-SAE-EXT-KEY",             # not observed in a capture
    "DPP": "DPP",                                   # not observed in a capture
}
IW_CIPHER = {
    "CCMP": "CCMP-128",                             # seen in a capture
    "GCMP-256": "GCMP-256",                         # seen in a capture
    "Use group cipher suite": "USE-GROUP",          # not observed in a capture
    "WEP-40": "WEP-40",                             # not observed in a capture
    "TKIP": "TKIP",                                 # not observed in a capture
    "WEP-104": "WEP-104",                           # not observed in a capture
    "AES-128-CMAC": "BIP-CMAC-128",                 # not observed in a capture
    "NO-GROUP": "NO-GROUP-ADDRESSED",               # not observed in a capture
    "GCMP": "GCMP-128",                             # not observed in a capture
    "BIP-GMAC-128": "BIP-GMAC-128",                 # not observed in a capture
    "BIP-GMAC-256": "BIP-GMAC-256",                 # not observed in a capture
    "BIP-CMAC-256": "BIP-CMAC-256",                 # not observed in a capture
}

# An RSN element that leaves a field out means the standard default.
DEFAULT_AKM = ["802.1X"]
DEFAULT_PAIRWISE = ["CCMP-128"]
DEFAULT_GROUP = "CCMP-128"

_RAW = re.compile(r"([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}):(\d+)$")


def from_selector(oui: str, number: int, table: dict) -> str:
    """Canonical name for a selector, or its raw form when not in the list."""
    oui = oui.upper()
    return table.get((oui, number), f"{oui}:{number}")


def _parse(text: str, iw_names: dict, table: dict) -> list[str]:
    """Names in the order iw printed them. iw names can contain spaces ("IEEE
    802.1X"), so the line is matched against the known names, longest first,
    never split on spaces. A token that is neither a known name nor a raw
    selector is kept verbatim - nothing is guessed, nothing is dropped."""
    names = sorted(iw_names, key=len, reverse=True)
    out: list[str] = []
    rest = text.strip()
    while rest:
        for name in names:
            if rest == name or rest.startswith(name + " "):
                out.append(iw_names[name])
                rest = rest[len(name):].lstrip()
                break
        else:
            token, _, rest = rest.partition(" ")
            rest = rest.lstrip()
            raw = _RAW.match(token)
            out.append(from_selector(raw.group(1), int(raw.group(2)), table) if raw else token)
    return out


def parse_akms(text: str) -> list[str]:
    return _parse(text, IW_AKM, AKM)


def parse_ciphers(text: str) -> list[str]:
    return _parse(text, IW_CIPHER, CIPHER)


def is_ft(akm: str) -> bool:
    return akm.startswith("FT-")
