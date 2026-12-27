"""A multi-link (WiFi 7) connection for the tests: one access point with three
links, and the scan that lists them beside two other networks.

The Link is built by hand, not read from text, so a test of what is done with
such a connection does not depend on the reader of any platform.
"""

from __future__ import annotations

from glimta.core.models import Network, band_for_freq, channel_for_freq
from glimta.core.models.link import Bitrate, Link, LinkPart
from glimta.core.models.station import Station
from scanner_seam import bssid

#: The address of the whole connection, and of another access point's.
MLD, OTHER_MLD = bssid(0x05), bssid(0x15)
#: (link id, frequency, signal in the scan) of the three links.
LINKS = ((0, 2412, -69.0), (1, 5500, -81.0), (2, 6295, -76.0))
#: The BSSIDs of the links of the first access point, and of the other.
BSSIDS, OTHER_BSSIDS = (tuple(bssid(first + n) for n, _freq, _dbm in LINKS) for first in (0x06, 0x16))
#: Two networks that have nothing to do with the connection.
NEIGHBOURS = (bssid(0x21), bssid(0x22))
#: An ordinary access point of the same network.
PLAIN = bssid(0x31)


def parts(bssids=BSSIDS, only=None) -> tuple[LinkPart, ...]:
    return tuple(LinkPart(address, number, freq) for address, (number, freq, _dbm) in zip(bssids, LINKS, strict=True)
                 if only is None or number in only)


def link(mld=MLD, links=None, ssid="example-1", dbm=-69.0, **fields) -> Link:
    """The reading of a multi-link connection; all three links by default."""
    fields.setdefault("hidden", ssid is None)
    read = Link(connected=True, interface="wifi7", ssid=ssid, signal_dbm=dbm, source="iw:wifi7",
                rx=Bitrate(mbps=34.4, mcs=1, nss=2), tx=Bitrate(mbps=86.0, mcs=7, nss=1),
                rx_bytes=176224, rx_packets=685, tx_bytes=34937, tx_packets=200, **fields)
    return read.of_links(mld, parts() if links is None else links)


def plain_link(address=PLAIN, freq=5180, ssid="example-1", dbm=-60.0) -> Link:
    """The reading of an ordinary connection."""
    return Link(connected=True, interface="wifi7", bssid=address, ssid=ssid, freq_mhz=freq,
                band=band_for_freq(freq), channel=channel_for_freq(freq), signal_dbm=dbm)


def station(address=MLD, dbm=-69.0, since=10.0, retries=0) -> Station:
    """The station entry of a connection: it carries the address of the whole."""
    return Station(mac=address, interface="wifi7", signal_dbm=dbm, signal_avg_dbm=dbm + 1, tx_retries=retries,
                   tx_failed=0, beacon_loss=0, rx_bytes=176224, tx_bytes=34937, associated_at_boottime_s=since)


def network(address, freq, dbm, ssid="example-1", **fields) -> Network:
    fields.setdefault("hidden", ssid is None)
    return Network(bssid=address, ssid=ssid, freq_mhz=freq, band=band_for_freq(freq), channel=channel_for_freq(freq),
                   signal_dbm=dbm, width_mhz=20, generation=7, encrypted=True, security="WPA3", **fields)


def scan(ssid="example-1", associated=True, mld=MLD) -> list[Network]:
    """The three links and the two neighbours. `associated` None and `mld`
    None: a scan that says neither."""
    own = [network(address, freq, dbm, ssid, associated=associated, mld_address=mld,
                   mlo_link_id=number if mld else None)
           for address, (number, freq, dbm) in zip(BSSIDS, LINKS, strict=True)]
    return [*own, network(NEIGHBOURS[0], 2437, -60.0, "example-2", associated=False),
            network(NEIGHBOURS[1], 5180, -70.0, "example-3", associated=False)]
