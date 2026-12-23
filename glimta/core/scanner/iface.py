"""Parsing `iw dev` output and selecting an interface.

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
from dataclasses import dataclass

from glimta.core import bounds
from glimta.core.scanner.errors import (
    AmbiguousInterface,
    AmbiguousLinkInterface,
    NoInterfaceFound,
    UnknownInterface,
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

# Only recognised fields are read; everything else - the multicast TXQ table
# included - is ignored.
_FIELDS = {"ifindex", "wdev", "addr", "type", "ssid", "channel", "txpower"}


@dataclass
class WirelessInterface:
    # `phy` is an nl80211 concept ("phy#1"): the radio behind the interface. It
    # is also the key the band information is joined on, so a platform without
    # phy numbering leaves it None and gets bands=None - unknown rather than
    # borrowed. Nothing else depends on it.
    name: str
    phy: str | None = None
    ifindex: int | None = None
    addr: str | None = None
    type: str | None = None
    # The fields below only appear on connected interfaces; otherwise None.
    ssid: str | None = None
    channel: int | None = None
    freq_mhz: int | None = None
    width_mhz: int | None = None

    # Bands the card can listen on, from `iw phy`. None means "not known" -
    # either no phy recording was available or its numbering did not match, and
    # neither is an excuse to borrow another card's capabilities.
    bands: list[str] | None = None

    # /sys/class/net/<name>/operstate, raw ("up", "down", "dormant",
    # "unknown", ...), carried as it is read and decided nothing from. It does
    # NOT tell a card that is off from one that is merely not associated: both
    # read "down". `ip link set down` gives "down" (measured 2026-09-19), and
    # so does a card that is up with no carrier - the idle USB adapter on the
    # development machine, flags 0x1003 with operstate "down" and carrier 0
    # (measured 2026-10-09, fixtures/ax210-ax56-sysfs-net-dongle-idle.txt).
    # None means the file could not be read.
    operstate: str | None = None

    # Whether the card is administratively up: the IFF_UP bit of
    # /sys/class/net/<name>/flags. False is the one state the page shows as
    # off (`ip link set down`). True says nothing about association; an up
    # card with no carrier is a normal, scannable card. None means the flags
    # could not be read - not "down": an unreadable state is a normal card.
    # Presentation only: the selection rules below never look at it.
    admin_up: bool | None = None

    @property
    def connected(self) -> bool:
        """Connectedness is derived from the presence of an ssid field."""
        return self.ssid is not None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "phy": self.phy,
            "ifindex": self.ifindex,
            "addr": self.addr,
            "type": self.type,
            "ssid": self.ssid,
            "channel": self.channel,
            "freq_mhz": self.freq_mhz,
            "width_mhz": self.width_mhz,
            "bands": self.bands,
            "operstate": self.operstate,
            "admin_up": self.admin_up,
        }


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


def scannable(interfaces: list[WirelessInterface]) -> list[WirelessInterface]:
    """Interfaces a scan can run on (type managed)."""
    return [i for i in interfaces if i.type == "managed"]


def select_interface(
    interfaces: list[WirelessInterface], requested: str | None = None
) -> WirelessInterface:
    """Pick the interface to use.

    - If `requested` is given, only that one is looked for (UnknownInterface
      when it is missing).
    - If exactly one managed candidate exists, it is chosen.
    - If several exist, NO choice is made: AmbiguousInterface is raised and all
      candidates are listed. Silently taking the first would mean scanning on
      the wrong interface.
    """
    if requested is not None:
        for iface in interfaces:
            if iface.name == requested:
                return iface
        raise UnknownInterface(requested, [i.name for i in interfaces])

    candidates = scannable(interfaces)
    if not candidates:
        raise NoInterfaceFound()
    if len(candidates) > 1:
        # The whole interface is handed over, not just the names: the error
        # message says which one is connected, which is what makes the choice
        # possible.
        raise AmbiguousInterface(candidates)
    return candidates[0]


def select_link_interface(
    interfaces: list[WirelessInterface], requested: str | None = None
) -> WirelessInterface | None:
    """Pick the interface the connected-network view should read.

    Different from the scan rule on purpose. A scan on the wrong adapter shows
    fewer networks than exist and the user may not notice; the link view has no
    such failure mode, because being associated is a fact the card list
    already carries. So this one CAN choose, and the user never has to learn a
    flag:

    - one candidate: it, connected or not. There is nothing to be ambiguous
      about, and `iw link` on an idle interface answers "Not connected" -
      which is the right answer, with the adapter named.
    - several candidates, exactly one associated: that one, automatically.
    - several candidates, none associated: None. Not an error - the answer is
      known already, and no `iw link` call of the reading is made to produce
      it. None is returned rather than an arbitrary interface because naming
      one of several idle adapters would be a guess about which the user
      meant.
    - several associated: AmbiguousLinkInterface. Two connections mean two
      different signals; showing one unlabelled would attribute a reading to the
      wrong adapter.

    "Associated" is each candidate's `connected` as handed in; this function
    runs no command. `iw dev` alone does not always say it: an associated
    iwlwifi card can print a channel line but no ssid line (measured
    2026-12-14). RealScanner.resolve_link_interface therefore completes,
    before choosing among several cards, each managed card that has a
    channel but no ssid line from its own `iw dev <if> link`
    (Scanner._complete_ssids); an idle card has no channel line and is
    not asked, so with every card idle no link command is run at all.
    """
    if requested is not None:
        for iface in interfaces:
            if iface.name == requested:
                return iface
        raise UnknownInterface(requested, [i.name for i in interfaces])

    candidates = scannable(interfaces)
    if not candidates:
        raise NoInterfaceFound()
    if len(candidates) == 1:
        return candidates[0]

    connected = [i for i in candidates if i.connected]
    if len(connected) == 1:
        return connected[0]
    if not connected:
        return None
    raise AmbiguousLinkInterface(connected)
