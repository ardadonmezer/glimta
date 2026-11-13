"""MAC-address helpers shared by anything that reasons about BSSIDs.

Kept out of anonymise.py so a second caller does not have to import the
anonymiser to ask a question about six bytes. The vendor table is that second
caller.
"""

from __future__ import annotations


def is_locally_administered(bssid: str) -> bool:
    """True when the address was assigned by the device, not by a manufacturer.

    Bit 1 of the first octet. Such addresses have no OUI to look up, and a
    lookup would return either nothing or somebody else's name.
    """
    try:
        return bool(int(bssid.split(":")[0], 16) & 0b10)
    except (ValueError, IndexError):
        return False


#: The high nibble of octet 6 is kept, the low nibble is dropped. See
#: sibling_key for why the number is this and not 0xFF or 0x00.
_SIBLING_OCTET6_MASK = 0xF0


def sibling_key(bssid: str) -> tuple[int, int, int]:
    """A key that is equal for two BSSIDs broadcast by the same radio.

    A multi-BSSID access point derives its virtual BSSIDs from one base MAC:
    octets 4 and 5 (1-indexed) stay fixed and the low nibble of octet 6 acts
    as a per-BSS index. So two addresses are inference-siblings when octets
    4-5 match exactly and octet 6 matches on its high nibble only. The key is
    the tuple ``(octet4, octet5, octet6 & 0xF0)`` - in 0-indexed terms,
    ``bytes[3]``, ``bytes[4]`` and ``bytes[5] & 0xF0``.

    This is what lets a locally-administered BSSID, which has no real OUI,
    borrow the manufacturer of a globally-administered sibling seen in the
    same scan.

    The width of the rule - octets 4-5 exact, mask 0xF0 on octet 6 - is
    measurement-derived, not guessed. Narrower masks missed real sibling pairs
    in the fixtures (a 3-bit mask on octet 6 lost one of them); wider ones
    added no matches and no cross-OUI ambiguity.

    Raises ValueError if `bssid` is not six colon-separated hex octets.
    """
    octets = bssid.split(":")
    if len(octets) != 6:
        raise ValueError(f"not a 6-octet MAC address: {bssid!r}")
    b4, b5, b6 = (int(octets[i], 16) for i in (3, 4, 5))
    return b4, b5, b6 & _SIBLING_OCTET6_MASK
