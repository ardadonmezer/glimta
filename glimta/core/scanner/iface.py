"""Parsing `iw dev` output. The choice of an interface from the list is in
glimta.core.scanner.selection.

Output shape (fixture: fixtures/intel-ax56-iw-dev.txt):

    phy#1
        Interface wlx025a563e91c4
            ifindex 5
            type managed
    phy#0
        Interface wlp7s0
            ssid bvj
            channel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
            multicast TXQ:
                qsz-byt qsz-pkt ...
                0       0       ...

Points worth remembering:
- Fields are "key value", NOT "key: value".
- The table under "multicast TXQ:" (header row plus numbers) matches no field
  shape at all; it is indented by three tabs and therefore skipped (edge case 19).
- phy ordering is not guaranteed - phy#1 comes before phy#0 in the fixture - so
  selection is decided by how many candidates there are, never by order.
- A connected interface carries extra lines (ssid, channel) that an unconnected
  one does not. There is no branching on field presence: a missing field is None.
"""

from __future__ import annotations

import re

from glimta.core import bounds
from glimta.core.models.interface import WirelessInterface
from glimta.core.scanner.selection import (  # noqa: F401 - importable from here as well
    scannable,
    select_interface,
    select_link_interface,
)
from glimta.core.scanner.ssid import decode_ssid

# Digits bounded in length and ASCII-only, as in every parser (see
# glimta.core.scanner.numbers): a longer run is not a number, and the field stays unknown.
_PHY = re.compile(r"^phy#(\d{1,10})(?!\d)")
_INTERFACE = re.compile(r"^\tInterface\s+(\S+)")
# Any other block header at the same depth. iw 6.17 prints
# "\tUnnamed/non-netdev interface" for a P2P device: a block with fields but no
# name. It has to END the current interface rather than be ignored, or its addr
# and type land on whichever interface was printed before it - which on this
# machine would turn the real card into a P2P-device and remove it from the
# candidate list entirely.
_OTHER_BLOCK = re.compile(r"^\t(?!Interface\s)\S")
_CHANNEL = re.compile(r"^([0-9]{1,10})\s+\(([0-9]{1,10})\s*MHz\)")
_WIDTH = re.compile(r"width:\s*([0-9]{1,10})\s*MHz")

_MLD_LINKS = "MLD with links:"

# Only recognised fields are read; everything else - the multicast TXQ table
# included - is ignored.
_FIELDS = {"ifindex", "wdev", "addr", "type", "ssid", "channel", "txpower"}


# WirelessInterface, the model this parser fills, and the selection rules that
# choose from it live in glimta.core.models.interface and
# glimta.core.scanner.selection; both are imported above and stay reachable
# here.


def parse_iw_dev(text: str) -> list[WirelessInterface]:
    """Return the interfaces in `iw dev` output, in the order they appear."""
    interfaces: list[WirelessInterface] = []
    phy: str | None = None
    current: WirelessInterface | None = None

    for line in text.split("\n"):
        m = _PHY.match(line)
        if m:
            phy = f"phy#{m.group(1)}"
            current = None
            continue

        m = _INTERFACE.match(line)
        if m:
            current = WirelessInterface(name=m.group(1), phy=phy)
            interfaces.append(current)
            continue

        if _OTHER_BLOCK.match(line):
            # A nameless block: nothing to list, and nothing after it belongs
            # to the interface before it.
            current = None
            continue

        if current is None:
            continue
        # Fields are indented by exactly two tabs. Anything deeper (the
        # multicast TXQ table) is skipped.
        if not line.startswith("\t\t") or line.startswith("\t\t\t"):
            continue

        # A multi-link connection: no channel line of the card's own, and the
        # links under this one, indented by spaces after the two tabs.
        if line.strip() == _MLD_LINKS:
            current.multi_link = True
            continue
        key, _, value = line[2:].partition(" ")
        if key not in _FIELDS:
            continue
        _apply_field(current, key, value)

    return interfaces


def _apply_field(iface: WirelessInterface, key: str, value: str) -> None:
    if key == "ifindex":
        # Not isdigit() alone: true of "\u00b2" too, which int() refuses.
        iface.ifindex = int(value) if value.isascii() and value.isdigit() and len(value) <= 10 else None
    elif key == "wdev":
        pass  # not carried
    elif key == "addr":
        iface.addr = value or None
    elif key == "type":
        iface.type = value or None
    elif key == "ssid":
        # Decoded like the scan and link parsers' names. An interface that
        # is associated knows the real name, so the all-NUL "hidden" shape
        # does not occur here and there is no hidden flag to set.
        iface.ssid = decode_ssid(value) or None
    elif key == "txpower":
        pass  # not carried
    elif key == "channel":
        m = _CHANNEL.match(value)
        if m:
            iface.channel = bounds.octet(int(m.group(1)))
            iface.freq_mhz = bounds.frequency_mhz(int(m.group(2)))
        m = _WIDTH.search(value)
        if m:
            iface.width_mhz = bounds.channel_width_mhz(int(m.group(1)))
