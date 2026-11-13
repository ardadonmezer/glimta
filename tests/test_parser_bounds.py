"""The parsers never raise, whatever the numbers look like.

Every case here is a fuzz case, shrunk to the line that mattered and
rebuilt as a string: a 310-digit frequency overflowed int(float()), 4300
digits tripped Python's int() limit, a Unicode digit passed str.isdigit()
and failed int(). The rule is the one every parser already had for
unreadable input: the field is unknown (None), never an exception. And
two inputs that used to take quadratic time.
"""

from __future__ import annotations

import time

import pytest

from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.phy_parser import parse_iw_phy, phy_index
from glimta.core.scanner.station_parser import parse_station_dump

BIG = "9" * 310        # float() gives inf, int(inf) used to raise OverflowError
HUGE = "9" * 4300      # over sys.int_info.str_digits_check_threshold: int() used to raise
SUP2 = "²"        # SUPERSCRIPT TWO: isdigit() True, int() ValueError
CIRCLED1 = "①"    # CIRCLED DIGIT ONE: the same

SCAN = "BSS 04:42:1a:ba:aa:21(on wlp2s0)\n"
LINK = "Connected to 04:d9:f5:a5:cb:81 (on wlp7s0)\n"
STATION = "Station 36:c5:99:e1:4a:a6 (on wlp2s0)\n"

CASES = [
    # (fuzz case, parser, text)
    ("01-scan-OverflowError", parse_scan, SCAN + f"\tfreq: {BIG}\n"),
    ("02-link-OverflowError", parse_link, LINK + f"\tfreq: {BIG}\n"),
    ("03-station-OverflowError", parse_station_dump, STATION + f"\tinactive time:\t{BIG} ms\n"),
    ("04-phy-OverflowError", parse_iw_phy, f"Wiphy phy0\n\t\t\t* {BIG} MHz [1] (20.0 dBm)\n"),
    ("05-scan-ValueError", parse_scan, SCAN + f"\tDS Parameter set: channel {HUGE}\n"),
    ("06-phy-ValueError", parse_iw_phy, f"Wiphy phy0\n\t\t\t* 2412 MHz [{HUGE}] (20.0 dBm)\n"),
    ("07-phy-ValueError", parse_iw_phy, f"Wiphy phy{HUGE}\n\t\t\t* 2412 MHz [1] (20.0 dBm)\n"),
    ("08-link-ValueError", parse_link, LINK + f"\tRX: {HUGE} bytes (1 packets)\n"),
    ("09-link-ValueError", parse_link, LINK + f"\trx bitrate: 1.0 MBit/s MCS {HUGE}\n"),
    ("10-dev-ValueError", parse_iw_dev, f"phy#0\n\tInterface wlp2s0\n\t\tchannel {HUGE} (2412 MHz), width: 20 MHz\n"),
    ("11-scan-ValueError", parse_scan, SCAN + f"\tHT operation:\n\t\t * primary channel: {SUP2}\n"),
    ("12-scan-ValueError", parse_scan, SCAN + f"\tfreq: 5180\n\tVHT operation:\n\t\t * center freq segment 1: {SUP2}\n"),
    ("13-scan-ValueError", parse_scan, SCAN + f"\tBSS Load:\n\t\t * station count: {SUP2}\n"),
    ("14-scan-ValueError", parse_scan, SCAN + "\tfreq: 5955\n\tHE Operation:\n\t\t6 GHz Operation Information: 0x0103000000\n"
                                       f"\t\tPrimary Channel: {SUP2}\n"),
    ("15-scan-ValueError", parse_scan, SCAN + "\tfreq: 5955\n\tEHT Operation:\n\t\tEHT Operation Info: 0x044f00\n"
                                       f"\t\tChannel Width: {SUP2}\n"),
    ("16-dev-ValueError", parse_iw_dev, f"phy#0\n\tInterface wlp2s0\n\t\tifindex {SUP2}\n"),
    ("17-station-ValueError", parse_station_dump, STATION + f"\trx bitrate:\t1.0 MBit/s MCS {HUGE}\n"),
    ("18-link-ValueError", parse_link, LINK + f"\tTX: 4 bytes ({HUGE} packets)\n"),
    ("19-scan-ValueError", parse_scan, SCAN + "\tfreq: 5260\n\tVHT operation:\n\t\t * center freq segment 1: 8\n"
                                       f"\t\t * center freq segment 2: {CIRCLED1}\n"),
    ("20-station-ValueError", parse_station_dump, STATION + f"\trx bitrate:\t1.0 MBit/s NSS {HUGE}\n"),
    ("21-link-ValueError", parse_link, LINK + f"\ttx bitrate: {HUGE} MBit/s\n"),
    ("phy-index-huge", parse_iw_dev, f"phy#{HUGE}\n\tInterface wlp2s0\n"),
    ("dev-width-huge", parse_iw_dev, f"phy#0\n\tInterface wlp2s0\n\t\tchannel 1 (2412 MHz), width: {HUGE} MHz\n"),
]


@pytest.mark.parametrize("name, parser, text", CASES, ids=[c[0] for c in CASES])
def test_no_parser_raises_on_a_fuzz_case(name, parser, text):
    parser(text)  # no exception is the assertion


def test_an_out_of_bounds_number_is_unknown_not_its_first_digits():
    """A bounded pattern alone would read "999...9" as 9999999999."""
    network = parse_scan(SCAN + f"\tfreq: {BIG}\n\tsignal: -{HUGE}.00 dBm\n")[0]
    assert network.freq_mhz is None and network.signal_dbm is None
    network = parse_scan(SCAN + f"\tfreq: 2437\n\tDS Parameter set: channel {HUGE}\n")[0]
    assert (network.channel, network.channel_source) == (6, "freq")
    link = parse_link(LINK + f"\tRX: {HUGE} bytes (12 packets)\n\trx bitrate: 1.0 MBit/s MCS {HUGE} {HUGE}MHz\n")
    assert link.rx_bytes is None and link.rx_packets is None
    assert link.rx.mcs is None and link.rx.width_mhz is None and link.rx.mbps == 1.0
    assert phy_index(f"phy{HUGE}") is None and phy_index("phy#1") == 1
    iface = parse_iw_dev(f"phy#0\n\tInterface wlp2s0\n\t\tifindex {HUGE}\n\t\tchannel 1 (2412 MHz), width: {HUGE} MHz\n")[0]
    assert iface.ifindex is None and iface.channel == 1 and iface.width_mhz is None


def test_a_digit_that_is_not_ascii_is_not_a_number():
    """'٣' (ARABIC-INDIC THREE) passes isdigit() and int() reads it as 3:
    a channel nobody printed. Only ASCII digits are numbers here."""
    network = parse_scan(SCAN + "\tfreq: 2437\n\tHT operation:\n\t\t * primary channel: ٣\n")[0]
    assert (network.channel, network.channel_source) == (6, "freq")
    assert parse_iw_dev("phy#0\n\tInterface wlp2s0\n\t\tifindex ٣\n")[0].ifindex is None


def test_the_valid_shapes_still_read():
    """The bounds must not cost a real reading: iw's own widths."""
    network = parse_scan(SCAN + "\tfreq: 5180\n\tsignal: -55.00 dBm\n\tlast seen: 12465.015s [boottime]\n"
                         "\tDS Parameter set: channel 36\n\tBSS Load:\n\t\t * station count: 12\n")[0]
    assert (network.freq_mhz, network.signal_dbm, network.last_seen_boottime_s) == (5180, -55.0, 12465.015)
    assert (network.channel, network.station_count) == (36, 12)
    link = parse_link(LINK + "\tRX: 829228767 bytes (614981 packets)\n\trx bitrate: 115.6 MBit/s VHT-MCS 9 80MHz VHT-NSS 2\n")
    assert (link.rx_bytes, link.rx_packets) == (829228767, 614981)
    assert (link.rx.mbps, link.rx.mcs, link.rx.width_mhz, link.rx.nss) == (115.6, 9, 80, 2)
    phy = parse_iw_phy("Wiphy phy2\n\t\t\t* 5260.0 MHz [52] (22.0 dBm) (no IR, radar detection)\n")[0]
    assert phy.index == 2 and phy.channels["5"][0].channel == 52


@pytest.mark.parametrize("parser, text", [
    (parse_link, LINK + "\tRX: " + "9" * 20000 + " x\n"),
    (parse_station_dump, STATION + "\t" * 20000 + "x\n"),
], ids=["link-counters", "station-field"])
def test_a_long_line_is_read_in_linear_time(parser, text):
    """20k digits before a missing "bytes", 20k tabs before a missing colon:
    both used to be quadratic (0.16 s at 4k, ~40 s at 64k)."""
    started = time.perf_counter()
    parser(text)
    assert time.perf_counter() - started < 0.5
