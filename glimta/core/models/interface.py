"""A wireless interface: the card the scan and link views are about.

A model: the web layer, the CLI, the messages and the capability object read
it. Filling it from `iw dev` output, and choosing one, is the scanner's
business (glimta.core.scanner.iface and glimta.core.scanner.selection).
"""

from __future__ import annotations

from dataclasses import dataclass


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
    # Presentation only: the selection rules (glimta.core.scanner.selection)
    # never look at it.
    admin_up: bool | None = None

    # The card is associated over the links of a multi-link (WiFi 7)
    # connection: its channels are its links', and `channel` stays None. Only
    # the scanner's own evidence that the card is associated when no name came
    # with the listing; not in to_dict().
    multi_link: bool = False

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
