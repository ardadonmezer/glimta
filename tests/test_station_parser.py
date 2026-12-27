"""`iw station dump` parser tests.

The real values come from fixtures/ax210-station-dump.txt, a live
capture on this machine's Intel AX210 (iwlwifi) - the only card available to
verify against at the time. The empty and
multi-station cases have no real capture (this machine's one card was
associated throughout) and are exercised against hand-written fixtures
instead; with no station associated, iw station dump prints nothing at all.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.station_parser import (
    interface_in_station_dump,
    parse_station_dump,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
STATION = FIXTURES / "ax210-station-dump.txt"
STATION_EMPTY = FIXTURES / "station-dump-empty.txt"
STATION_TWO = FIXTURES / "station-dump-two-stations.txt"
STATION_MISSING = FIXTURES / "station-dump-missing-fields.txt"
#: Two live captures of 2026-09-17, one per card of the development machine,
#: both associated: the Intel AX210 (HE, 160 MHz rx) and the AX56 dongle
#: (VHT, short GI). Read as station dumps here; the glob tests read every
#: fixture as scan output and see nothing in them.
STATION_TWO_CARDS = {
    "wlp2s0": FIXTURES / "ax210-station-dump-paired.txt",
    "wlx025a563e91c4": FIXTURES / "ax56-station-dump-paired.txt",
}


# --- the real capture -------------------------------------------------------


def test_header_and_mac():
    stations = parse_station_dump(STATION.read_text(encoding="utf-8"))
    assert len(stations) == 1
    s = stations[0]
    assert s.mac == "36:c5:99:e1:4a:a6"
    assert s.interface == "wlp2s0"


def test_interface_in_station_dump():
    assert interface_in_station_dump(STATION.read_text(encoding="utf-8")) == "wlp2s0"


def test_counters():
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert (s.rx_bytes, s.rx_packets) == (883297035, 757442)
    assert (s.tx_bytes, s.tx_packets) == (11199677, 57025)
    assert (s.tx_retries, s.tx_failed) == (12356, 29)
    assert s.rx_drop_misc == 49742


def test_inactive_time():
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.inactive_time_ms == 29


def test_signal_and_signal_avg_are_read_separately():
    """The pair the negative control was run against - see the module
    docstring. Different values on purpose: -76 and -80."""
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.signal_dbm == -76.0
    assert s.signal_avg_dbm == -80.0
    assert s.signal_dbm != s.signal_avg_dbm


def test_beacon_signal_avg_is_a_third_distinct_reading():
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.beacon_signal_avg_dbm == -80.0


def test_beacon_rx_is_read_despite_the_extra_tab():
    """"beacon rx:" sits two tabs deep, nested under "beacon loss:"."""
    raw = STATION.read_text(encoding="utf-8")
    assert "\t\tbeacon rx:" in raw
    s = parse_station_dump(raw)[0]
    assert (s.beacon_loss, s.beacon_rx) == (0, 96101)


def test_tx_and_rx_bitrate_are_not_swapped():
    """tx and rx differ in this capture: tx has HE-NSS 1, rx has HE-NSS 2 and
    a 160MHz width tx does not carry."""
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.tx_bitrate.mbps == 48.7
    assert s.tx_bitrate.mcs == 4
    assert s.tx_bitrate.nss == 1
    assert s.tx_bitrate.width_mhz is None
    assert s.rx_bitrate.mbps == 144.1
    assert s.rx_bitrate.mcs == 0
    assert s.rx_bitrate.nss == 2
    assert s.rx_bitrate.width_mhz == 160
    assert s.tx_bitrate.raw != s.rx_bitrate.raw


def test_he_gi_is_not_mistaken_for_short_gi():
    """Same rule as link_parser: "HE-GI 1" is not the "short GI" flag."""
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.tx_bitrate.short_gi is None
    assert s.rx_bitrate.short_gi is None


def test_fields_with_no_separator_after_the_colon():
    """"beacon interval:100" and "short slot time:yes" carry no space or tab
    between the colon and the value."""
    raw = STATION.read_text(encoding="utf-8")
    assert "beacon interval:100" in raw
    assert "short slot time:yes" in raw
    s = parse_station_dump(raw)[0]
    assert s.beacon_int_tu == 100


def test_dtim_period_is_capitalised_here_unlike_iw_link():
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.dtim_period == 1


def test_connected_time_and_associated_at_boottime():
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.connected_time_s == 18298
    assert s.associated_at_boottime_s == 5210.806


def test_boolean_and_string_flags():
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.authorized is True
    assert s.authenticated is True
    assert s.associated is True
    assert s.preamble == "long"
    assert s.wmm_wme is True
    assert s.mfp is True
    assert s.tdls_peer is False


def test_expected_throughput_is_never_invented():
    """Declared on the model, never seen on this hardware - see the module
    docstring on Station. Always None, not a guess at a format."""
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    assert s.expected_throughput is None


def test_serialises_cleanly():
    s = parse_station_dump(STATION.read_text(encoding="utf-8"))[0]
    data = s.to_dict()
    assert data["mac"] == "36:c5:99:e1:4a:a6"
    assert data["signal_dbm"] == -76.0
    assert set(data["tx_bitrate"]) == {"mbps", "mcs", "nss", "width_mhz", "short_gi", "raw"}


# --- empty output: no associated stations -----------------------------------


def test_empty_output_is_an_empty_list():
    """`station dump` prints nothing at all when nothing is associated - a
    complete, normal answer, not a parse failure."""
    assert parse_station_dump("") == []
    assert parse_station_dump(STATION_EMPTY.read_text(encoding="utf-8")) == []


def test_interface_in_station_dump_is_none_for_empty_output():
    assert interface_in_station_dump("") is None


# --- more than one station ---------------------------------------------------


def test_two_stations_are_both_parsed():
    stations = parse_station_dump(STATION_TWO.read_text(encoding="utf-8"))
    assert len(stations) == 2


def test_two_stations_have_distinct_macs():
    stations = parse_station_dump(STATION_TWO.read_text(encoding="utf-8"))
    assert [s.mac for s in stations] == ["36:c5:99:e1:4a:a6", "aa:bb:cc:dd:ee:ff"]


def test_two_stations_do_not_bleed_fields_into_each_other():
    """Each block's fields belong to that block alone."""
    first, second = parse_station_dump(STATION_TWO.read_text(encoding="utf-8"))
    assert first.signal_dbm == -55.0
    assert second.signal_dbm == -40.0
    assert first.tdls_peer is False
    assert second.tdls_peer is True


# --- missing fields: an older/simpler capture --------------------------------


def test_missing_beacon_loss_line_is_none():
    """The example the task called out: no "beacon loss" line at all."""
    s = parse_station_dump(STATION_MISSING.read_text(encoding="utf-8"))[0]
    assert s.beacon_loss is None
    assert s.beacon_rx is None


def test_other_missing_fields_are_also_none_not_guessed():
    s = parse_station_dump(STATION_MISSING.read_text(encoding="utf-8"))[0]
    assert s.preamble is None
    assert s.wmm_wme is None
    assert s.mfp is None
    assert s.tdls_peer is None
    assert s.dtim_period is None
    assert s.associated_at_boottime_s is None
    # But what the fixture DOES print still reads correctly.
    assert s.connected_time_s == 10
    assert s.signal_dbm == -70.0
    assert s.signal_avg_dbm == -71.0


# --- Scanner base contract: unwired, not orchestrated -----------------------


def test_mock_scanner_raw_station_dump_reads_its_fixture():
    scanner = MockScanner()
    text = scanner.raw_station_dump("wlx025a563e91c4")
    # the derived fixture: the AP of ax56-link-ht-2.4ghz.txt, the Intel
    # recording's counters; its comment header is skipped by the parser
    assert "Station 04:d9:f5:83:7a:50 (on wlx025a563e91c4)" in text
    stations = parse_station_dump(text)
    assert len(stations) == 1
    assert stations[0].mac == "04:d9:f5:83:7a:50"
    assert stations[0].tx_retries == 12356 and stations[0].tx_failed == 29


def test_base_scanner_default_raises_when_unimplemented():
    """RealScanner and MockScanner both override this; an IwTextScanner
    subclass that does not is a bug, not a silent empty answer."""
    from glimta.core.scanner.iwtext import IwTextScanner

    class Bare(IwTextScanner):
        def list_interfaces(self):
            return []

        def resolve_interface(self, requested=None):
            return None

        def raw_scan(self, interface):
            return ""

        def raw_link(self, interface):
            return "Not connected.\n"

        def source_label(self, interface):
            return "bare"

    with pytest.raises(NotImplementedError):
        Bare().raw_station_dump("wlp2s0")


# --- the two-card captures of 2026-09-17 -------------------------------------


def test_the_two_card_dumps_parse_and_name_their_card():
    for interface, path in STATION_TWO_CARDS.items():
        raw = path.read_text(encoding="utf-8")
        stations = parse_station_dump(raw)
        assert len(stations) == 1 and stations[0].interface == interface, interface
        assert interface_in_station_dump(raw) == interface


def test_the_intel_card_of_the_two_card_capture():
    s = parse_station_dump(STATION_TWO_CARDS["wlp2s0"].read_text(encoding="utf-8"))[0]
    assert s.mac == "36:c5:99:e1:4a:a6"
    assert (s.signal_dbm, s.signal_avg_dbm, s.beacon_signal_avg_dbm) == (-78, -78, -79)
    assert (s.tx_bitrate.mbps, s.tx_bitrate.mcs, s.tx_bitrate.nss, s.tx_bitrate.width_mhz) == (103.2, 4, 1, 40)
    assert (s.rx_bitrate.mbps, s.rx_bitrate.mcs, s.rx_bitrate.nss, s.rx_bitrate.width_mhz) == (144.1, 0, 2, 160)
    assert s.tx_bitrate.short_gi is None and s.rx_bitrate.short_gi is None  # HE-GI 0 is not "short GI"
    assert (s.rx_bytes, s.rx_packets, s.tx_bytes, s.tx_packets) == (4398561672, 4129532, 221399680, 834983)
    assert (s.tx_retries, s.tx_failed, s.beacon_loss, s.rx_drop_misc) == (127370, 398, 0, 536559)
    assert s.inactive_time_ms == 0 and s.connected_time_s == 48237
    assert s.associated_at_boottime_s == 38431.249


def test_the_ax56_dongle_of_the_two_card_capture():
    s = parse_station_dump(STATION_TWO_CARDS["wlx025a563e91c4"].read_text(encoding="utf-8"))[0]
    assert s.mac == "04:d9:f5:a5:cb:84"
    assert (s.signal_dbm, s.signal_avg_dbm, s.beacon_signal_avg_dbm) == (-59, -59, -59)
    assert (s.tx_bitrate.mbps, s.tx_bitrate.mcs, s.tx_bitrate.nss, s.tx_bitrate.width_mhz) == (650.0, 7, 2, 80)
    assert s.tx_bitrate.short_gi is True   # "short GI" spelled out, VHT
    assert (s.rx_bitrate.mbps, s.rx_bitrate.mcs, s.rx_bitrate.nss, s.rx_bitrate.width_mhz) == (702.0, 8, 2, 80)
    assert s.rx_bitrate.short_gi is None
    assert (s.rx_bytes, s.rx_packets, s.tx_bytes, s.tx_packets) == (533081, 3167, 13877, 108)
    assert (s.tx_retries, s.tx_failed, s.beacon_loss, s.rx_drop_misc) == (0, 0, 0, 60)
    assert s.inactive_time_ms == 2085 and s.connected_time_s == 118
    assert s.associated_at_boottime_s == 86555.621
