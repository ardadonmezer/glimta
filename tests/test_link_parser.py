"""`iw link` parser tests.

The values come from the real capture in fixtures/intel-link-legacy-tx.txt. The
disconnected case has no fixture - it is exercised synthetically, because a
panel that crashes when the machine is offline is the most likely way this
breaks in practice.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta.core.scanner.link_parser import interface_in_link, parse_link
from glimta.core.scanner.mock import MockScanner

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
LINK = FIXTURES / "intel-link-legacy-tx.txt"
# A second real capture of the same adapter, taken during the hardware run.
LINK_2 = FIXTURES / "intel-link-mcs-both.txt"
# A third capture of the same connection: rx carries an MCS index with no GI.
LINK_NO_GI = FIXTURES / "intel-link-mcs-no-gi.txt"


@pytest.fixture(scope="module")
def link():
    return parse_link(LINK.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def link2():
    return parse_link(LINK_2.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def link_no_gi():
    return parse_link(LINK_NO_GI.read_text(encoding="utf-8"))


# --- header ----------------------------------------------------------------


def test_header_fields(link):
    """The link header has a SPACE before "(on ...)"; the scan header does not."""
    assert link.connected is True
    assert link.bssid == "04:d9:f5:a5:cb:81"
    assert link.interface == "wlp7s0"
    assert link.ssid == "bvj"
    assert link.hidden is False


def test_interface_in_link():
    assert interface_in_link(LINK.read_text(encoding="utf-8")) == "wlp7s0"


def test_associated_bssid_matches_the_scan_fixture(link):
    """The same BSSID carries "-- associated" in the intel scan fixture."""
    from glimta.core.scanner.iw_parser import parse_scan

    scan = parse_scan((FIXTURES / "intel-scan-2.4ghz.txt").read_text(encoding="utf-8"))
    associated = [n.bssid for n in scan if n.associated]
    assert associated == [link.bssid]


# --- frequency, band, channel ----------------------------------------------


def test_channel_derived_from_frequency(link):
    """`iw link` carries no DS or HT IE, so the frequency is the only source."""
    assert link.freq_mhz == 2437
    assert link.band == "2.4"
    assert (link.channel, link.channel_source) == (6, "freq")


def test_signal(link):
    assert link.signal_dbm == -63.0
    assert link.signal_avg_dbm is None  # not printed in this capture


# --- bitrates: asymmetric detail is normal ---------------------------------


def test_rx_bitrate_carries_mcs_and_gi(link):
    assert link.rx.mbps == 115.6
    assert link.rx.mcs == 13
    assert link.rx.short_gi is True
    assert link.rx.raw == "115.6 MBit/s MCS 13 short GI"


def test_tx_bitrate_has_no_mcs_and_none_is_invented(link):
    """The tx line is bare "1.0 MBit/s": missing detail stays None."""
    assert link.tx.mbps == 1.0
    assert link.tx.mcs is None
    assert link.tx.nss is None
    assert link.tx.width_mhz is None
    assert link.tx.raw == "1.0 MBit/s"


def test_short_gi_is_never_false(link):
    """Absence of "short GI" is not proof of a long GI - some iw builds omit it."""
    assert link.tx.short_gi is None


def test_short_gi_stays_none_beside_an_mcs_index(link_no_gi):
    """The shape the rule was written for, finally recorded.

    Until this capture the rule rested on a hand-written line: every recorded
    bitrate that carried an MCS index also said "short GI", so nothing proved
    the two were read independently. Here rx has an MCS and no GI while tx, on
    the same connection at the same moment, has both.
    """
    assert (link_no_gi.rx.mcs, link_no_gi.rx.short_gi) == (5, None)
    assert (link_no_gi.tx.mcs, link_no_gi.tx.short_gi) == (4, True)
    assert link_no_gi.rx.raw == "52.0 MBit/s MCS 5"


def test_bss_flags_change_over_time_on_one_connection(link, link2, link_no_gi):
    """Three captures of the same link, two different answers.

    The middle one reports "short-slot-time"; the other two print the key with
    nothing after it. The field is not a property of the connection that can be
    filled in once - which is exactly why an empty value stays None instead of
    becoming [].
    """
    assert [c.bss_flags for c in (link, link2, link_no_gi)] == [
        None, ["short-slot-time"], None
    ]


def test_raw_bitrate_line_is_kept(link):
    """Parsing the rate is lossy by nature, so the original text is preserved."""
    assert "MCS 13" in link.rx.raw
    assert link.rx.raw.startswith("115.6")


@pytest.mark.parametrize(
    "raw, mbps, mcs, nss, width, short_gi",
    [
        ("866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2", 866.7, 9, 2, 80, True),
        ("1200.9 MBit/s HE-MCS 11 160MHz HE-NSS 2 HE-GI 0", 1200.9, 11, 2, 160, None),
        ("54.0 MBit/s", 54.0, None, None, None, None),
        # Both HT shapes are recorded now: with a GI in intel-link-mcs-both.txt,
        # and without one in intel-link-mcs-no-gi.txt. These rows only
        # extend the range of MCS indexes; the rule itself is pinned against the
        # fixtures - see test_short_gi_stays_none_beside_an_mcs_index.
        ("65.0 MBit/s MCS 6 short GI", 65.0, 6, None, None, True),
        ("78.0 MBit/s MCS 12", 78.0, 12, None, None, None),
    ],
)
def test_bitrate_variants(raw, mbps, mcs, nss, width, short_gi):
    """VHT and HE lines are synthetic; see the comments for the HT ones."""
    text = f"Connected to 04:d9:f5:a5:cb:81 (on wlp7s0)\n\trx bitrate: {raw}\n"
    rate = parse_link(text).rx
    assert (rate.mbps, rate.mcs, rate.nss, rate.width_mhz, rate.short_gi) == (
        mbps, mcs, nss, width, short_gi
    )


# --- tab separators and the blank line -------------------------------------


def test_tab_separated_fields(link):
    """"dtim period:" and "beacon int:" use a TAB after the colon, not a space."""
    assert link.dtim_period == 3
    assert link.beacon_int_tu == 100


def test_beacon_interval_is_kept_in_tu(link):
    """100 TU is not 100 ms (1 TU = 1024 us); no unit conversion is performed."""
    assert link.beacon_int_tu == 100


def test_empty_bss_flags_is_none_not_empty_list(link):
    """"bss flags:" arrives with an empty value.

    "no flags set" and "flags not reported" cannot be told apart, so neither is
    claimed.
    """
    assert link.bss_flags is None


def test_bss_flags_are_parsed_when_present():
    text = (
        "Connected to 04:d9:f5:a5:cb:81 (on wlp7s0)\n"
        "\tbss flags:\tshort-slot-time short-preamble\n"
    )
    assert parse_link(text).bss_flags == ["short-slot-time", "short-preamble"]


def test_both_bss_flag_cases_are_real_captures(link, link2):
    """The empty-vs-populated decision, with a real recording on each side.

    The first capture prints "bss flags:" with nothing after it, the second
    prints "short-slot-time". Empty stays None rather than becoming [], because
    "no flags set" and "the driver reported none" are indistinguishable here -
    and an empty list would claim the former.
    """
    assert link.bss_flags is None
    assert link2.bss_flags == ["short-slot-time"]


def test_blank_line_does_not_end_the_block(link):
    """There is a blank line before "bss flags:" in the capture."""
    raw = LINK.read_text(encoding="utf-8")
    assert "\n\n" in raw  # the blank line really is there
    assert link.dtim_period == 3  # and the fields after it were still read


def test_second_capture_reads_the_same_way(link2):
    """Nothing about the parse depends on the first recording's quirks."""
    assert (link2.connected, link2.interface, link2.ssid) == (True, "wlp7s0", "bvj")
    assert link2.bssid == "04:d9:f5:83:7a:50"  # a different BSS of the same SSID
    assert (link2.signal_dbm, link2.freq_mhz, link2.channel) == (-62.0, 2437, 6)
    assert (link2.dtim_period, link2.beacon_int_tu) == (3, 100)
    assert (link2.rx.mbps, link2.rx.mcs, link2.rx.short_gi) == (65.0, 6, True)
    # Here BOTH directions carry an MCS - in the first capture only rx did.
    assert (link2.tx.mbps, link2.tx.mcs, link2.tx.short_gi) == (57.8, 5, True)
    assert (link2.rx_bytes, link2.tx_packets) == (1669255545, 538174)


def test_neither_capture_reports_an_average_signal(link, link2):
    """`signal avg` is absent from both: it stays None, never copied from signal."""
    assert (link.signal_avg_dbm, link2.signal_avg_dbm) == (None, None)


# --- byte counters ---------------------------------------------------------


def test_byte_and_packet_counters(link):
    assert (link.rx_bytes, link.rx_packets) == (829228767, 614981)
    assert (link.tx_bytes, link.tx_packets) == (27453488, 249258)


# --- not connected: no fixture, synthetic ----------------------------------


def test_not_connected():
    """`iw link` prints one line when the interface is idle."""
    result = parse_link("Not connected.\n")
    assert result.connected is False
    assert result.bssid is None
    assert result.ssid is None
    assert result.signal_dbm is None
    assert result.rx.mbps is None


def test_not_connected_without_trailing_period():
    assert parse_link("Not connected\n").connected is False


def test_empty_input_is_not_connected():
    """A panel must keep working on empty or unrecognised output."""
    assert parse_link("").connected is False
    assert parse_link("command failed: No such device (-19)\n").connected is False


def test_not_connected_serialises_cleanly():
    """to_dict must not blow up on the disconnected case."""
    data = parse_link("Not connected.\n").to_dict()
    assert data["connected"] is False
    assert data["rx"]["mbps"] is None
    assert set(data["rx"]) == {"mbps", "mcs", "nss", "width_mhz", "short_gi", "raw"}


# --- mock scanner wiring ---------------------------------------------------


def test_mock_link_reads_its_own_recording():
    """The link view must not inherit the scan fixture's interface.

    Paired here with the Intel link capture (--link-fixture), recorded on a
    different adapter than the default scan; resolving the link against the
    scan recording would file the reading under the wrong interface.
    """
    scanner = MockScanner(link_fixture=FIXTURES / "intel-link-legacy-tx.txt")
    result = scanner.link()
    assert result.interface == "wlp7s0"
    assert scanner.resolve_interface() == "wlx025a563e91c4"
    assert result.source.endswith("intel-link-legacy-tx.txt")


def test_mock_reports_that_the_fixtures_differ():
    scanner = MockScanner(link_fixture=FIXTURES / "intel-link-legacy-tx.txt")
    assert scanner.fixture_interfaces_differ() is True


def test_mock_reports_no_difference_when_fixtures_match():
    # the defaults: one dongle for both recordings
    assert MockScanner().fixture_interfaces_differ() is False
    intel = MockScanner(
        scan_fixture=FIXTURES / "intel-scan-2.4ghz.txt",
        link_fixture=FIXTURES / "intel-link-legacy-tx.txt",
    )
    assert intel.fixture_interfaces_differ() is False


# --- iw 6.17 ----------------------------------------------------------------
#
# The first link capture from a version other than 5.19, and the format moved
# in four places at once. All four were read correctly by the existing
# patterns, which is worth pinning precisely because nothing had to change:
# the next version's changes will be found by tests like these or not at all.

LINK_617 = FIXTURES / "ax56-link-he-5ghz.txt"


@pytest.fixture(scope="module")
def link617():
    return parse_link(LINK_617.read_text(encoding="utf-8"))


def test_617_header_and_signal(link617):
    assert (link617.connected, link617.interface) == (True, "wlx025a563e91c4")
    assert link617.bssid == "92:42:1a:ba:aa:2d"
    assert (link617.ssid, link617.signal_dbm) == ("bvj", -66.0)


def test_a_decimal_frequency_becomes_an_integer(link617):
    """6.17 prints "freq: 5560.0"; 5.19 printed "freq: 5560". The field stays an
    int either way - a float would change the JSON shape for every consumer."""
    assert "freq: 5560.0" in LINK_617.read_text(encoding="utf-8")
    assert link617.freq_mhz == 5560
    assert isinstance(link617.freq_mhz, int)
    assert (link617.band, link617.channel) == ("5", 112)


def test_the_he_bitrate_format_is_read_structurally(link617):
    """"960.7 MBit/s 80MHz HE-MCS 9 HE-NSS 2 HE-GI 0 HE-DCM 0" - a different
    shape from 5.19's "52.0 MBit/s MCS 5", and every field the model has is
    filled from it rather than the whole line falling back to `raw`."""
    rx = link617.rx
    assert (rx.mbps, rx.mcs, rx.nss, rx.width_mhz) == (960.7, 9, 2, 80)
    assert rx.raw == "960.7 MBit/s 80MHz HE-MCS 9 HE-NSS 2 HE-GI 0 HE-DCM 0"
    assert (link617.tx.mbps, link617.tx.mcs) == (720.6, 7)


def test_he_gi_is_not_mistaken_for_short_gi(link617):
    """HE encodes the guard interval as an index (0.8/1.6/3.2 us), not as the
    "short GI" flag 5.19 printed. "HE-GI 0" is not the same statement, so
    short_gi stays None rather than being read as True."""
    assert "HE-GI 0" in link617.rx.raw
    assert link617.rx.short_gi is None
    assert link617.tx.short_gi is None


def test_bss_flags_separated_by_a_space(link617):
    """5.19 wrote "bss flags:\\tshort-slot-time", 6.17 writes it with a space."""
    raw = LINK_617.read_text(encoding="utf-8")
    assert "\tbss flags: short-slot-time\n" in raw
    assert link617.bss_flags == ["short-slot-time"]


def test_the_fields_after_the_missing_blank_line_are_still_read(link617):
    """5.19 put a blank line before "bss flags:"; 6.17 does not. The parser
    never treated the blank line as a terminator, so both read the same."""
    assert "\n\n" not in LINK_617.read_text(encoding="utf-8")
    assert (link617.dtim_period, link617.beacon_int_tu) == (1, 100)


def test_counters_survive_the_format_change(link617):
    assert (link617.rx_bytes, link617.rx_packets) == (3964354574, 3030435)
    assert (link617.tx_bytes, link617.tx_packets) == (60938289, 287453)


def test_the_two_versions_reach_the_same_shape(link, link617):
    """Different text, same model. That is the whole point of the parser."""
    for capture in (link, link617):
        assert capture.connected is True
        assert isinstance(capture.freq_mhz, int)
        assert capture.rx.mbps is not None and capture.rx.mcs is not None
        assert capture.beacon_int_tu == 100
