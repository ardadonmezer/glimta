"""MockScanner's DEFAULT recordings describe one card.

`--mock` is what the walk-test screens are exercised against, so the three
recordings a walk-test reads - `iw link`, `iw station dump`, `iw scan` -
must agree with each other the way a real card's output does: the same
interface, the link's AP present in the station dump (that is where the
rates and retries come from) and in the scan (that is where the closing
scan's surroundings come from), on the channel the link names, with
neighbours to compare against. A default that drifts apart again turns
every mock walk-test back into "closing scan failed", which is what these
pin.
"""

from __future__ import annotations

from glimta.core.scanner.iw_parser import interface_in_scan, parse_scan
from glimta.core.scanner.link_parser import interface_in_link, parse_link
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.station_parser import interface_in_station_dump, parse_station_dump


def _texts():
    scanner = MockScanner()
    return (
        scanner._read(scanner.link_fixture),
        scanner._read(scanner.station_fixture),
        scanner._read(scanner.scan_fixture),
    )


def test_the_three_default_recordings_are_the_same_interface():
    link_text, station_text, scan_text = _texts()
    link_iface = interface_in_link(link_text)
    assert link_iface == "wlx025a563e91c4"
    assert interface_in_station_dump(station_text) == link_iface
    assert interface_in_scan(scan_text) == link_iface


def test_iw_dev_calls_the_link_interface_the_associated_one():
    """`iw dev` is where the interface list's "connected" mark comes from;
    it must name the card the link recording is on - and say the same
    ssid and channel."""
    scanner = MockScanner()
    link = parse_link(scanner._read(scanner.link_fixture))
    connected = [i for i in scanner.list_interfaces() if i.connected]
    assert [i.name for i in connected] == [link.interface]
    assert (connected[0].ssid, connected[0].freq_mhz) == (link.ssid, link.freq_mhz)


def test_the_links_ap_is_in_the_station_dump_and_in_the_scan():
    link_text, station_text, scan_text = _texts()
    link = parse_link(link_text)
    assert link.connected and link.bssid == "04:d9:f5:83:7a:50"

    stations = parse_station_dump(station_text)
    assert link.bssid in {s.mac for s in stations}
    station = next(s for s in stations if s.mac == link.bssid)
    # the fields the walk sample takes from the station: all filled
    assert station.signal_dbm is not None
    assert station.tx_bitrate.mbps is not None and station.rx_bitrate.mbps is not None
    assert station.tx_bitrate.mcs is not None and station.rx_bitrate.mcs is not None
    assert station.tx_retries is not None and station.tx_failed is not None

    networks = parse_scan(scan_text)
    by_bssid = {n.bssid: n for n in networks}
    assert link.bssid in by_bssid
    ap = by_bssid[link.bssid]
    assert ap.freq_mhz == link.freq_mhz == 2437  # the channel the link names
    others = [n for n in networks if n.bssid != link.bssid]
    assert any(n.channel == ap.channel and n.band == ap.band for n in others)  # a same-channel neighbour
    assert any(n.hidden for n in networks)                                       # a hidden one
