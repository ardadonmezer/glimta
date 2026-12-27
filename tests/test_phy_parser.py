"""`iw phy` parsing: which bands a card can actually listen on.

The recording was taken with both adapters plugged in and needed no root.

The rule under test throughout: a band is supported when at least one of its
frequencies is not `disabled`. `no IR` and `radar detection` restrict
TRANSMITTING - no initiating radiation, and DFS before use - while neither
prevents listening, and Glimta only listens.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fixture_files import fixture

from glimta.core.models.phy import PhyChannel
from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.phy_parser import (
    bands_by_phy,
    parse_iw_phy,
    phy_index,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
PHY = fixture("intel-ax56-iw-phy.txt")


@pytest.fixture(scope="module")
def phys():
    return {p.phy: p for p in parse_iw_phy(PHY.read_text(encoding="utf-8"))}


# --- the recording ---------------------------------------------------------


def test_both_cards_are_found(phys):
    assert list(phys) == ["phy2", "phy0"]
    assert [p.index for p in phys.values()] == [2, 0]


def test_band_support(phys):
    """The dongle covers both bands; the built-in card is 2.4 GHz only."""
    assert phys["phy2"].bands == ["2.4", "5"]
    assert phys["phy0"].bands == ["2.4"]


def test_frequency_counts(phys):
    """Pinned against the recording, including the frequencies it excludes."""
    assert phys["phy2"].counts["2.4"] == {
        "usable": 13, "disabled": 1, "no_ir": 0, "radar": 0
    }
    assert phys["phy2"].counts["5"] == {
        "usable": 25, "disabled": 3, "no_ir": 0, "radar": 16
    }
    assert phys["phy0"].counts["2.4"] == {
        "usable": 13, "disabled": 0, "no_ir": 2, "radar": 0
    }


def test_disabled_frequencies_are_really_in_this_recording():
    """Guards the tests above: they would pass vacuously on a recording with no
    disabled frequency at all."""
    raw = PHY.read_text(encoding="utf-8")
    assert "(disabled)" in raw
    assert "(no IR)" in raw
    assert "(radar detection)" in raw


# --- what counts as supported ----------------------------------------------


def _phy(*frequency_lines: str) -> list:
    text = "Wiphy phy9\n\tBand 1:\n" + "".join(
        f"\t\t\t* {line}\n" for line in frequency_lines
    )
    return parse_iw_phy(text)[0]


def test_no_ir_still_counts_as_supported():
    """"No initiating radiation" limits transmitting, not listening."""
    phy = _phy("2467 MHz [12] (14.0 dBm) (no IR)")
    assert phy.bands == ["2.4"]
    assert phy.counts["2.4"]["usable"] == 1


def test_radar_channels_still_count_as_supported():
    """A DFS channel is scannable; it is transmitting on it that is restricted."""
    phy = _phy("5260 MHz [52] (23.0 dBm) (radar detection)")
    assert phy.bands == ["5"]


def test_a_band_with_nothing_but_disabled_frequencies_is_not_supported():
    """The one flag that does remove a frequency. No real card in the fixtures
    is disabled across a whole band, but a different regulatory domain will do
    exactly this - channels 12-14 in the US, for instance."""
    phy = _phy("2412 MHz [1] (disabled)", "2417 MHz [2] (disabled)")
    assert phy.bands == []
    assert phy.counts["2.4"] == {"usable": 0, "disabled": 2, "no_ir": 0, "radar": 0}


def test_one_usable_frequency_is_enough():
    phy = _phy("2412 MHz [1] (disabled)", "2417 MHz [2] (20.0 dBm)")
    assert phy.bands == ["2.4"]


def test_the_band_comes_from_the_frequency_not_the_heading():
    """"Band 1:" is an ordinal in the driver's own list and means nothing on its
    own; the frequency is what says which band it is."""
    text = "Wiphy phy9\n\tBand 1:\n\t\t\t* 5180 MHz [36] (20.0 dBm)\n"
    assert parse_iw_phy(text)[0].bands == ["5"]


def test_bands_are_ordered_by_frequency():
    phy = _phy("5180 MHz [36] (20.0 dBm)", "2412 MHz [1] (20.0 dBm)")
    assert phy.bands == ["2.4", "5"]


def test_empty_and_unrecognised_input():
    assert parse_iw_phy("") == []
    assert parse_iw_phy("command failed: No such device (-19)\n") == []


# --- joining onto `iw dev` -------------------------------------------------


def test_phy_index_reads_both_spellings():
    """`iw dev` prints "phy#1", `iw phy` prints "phy2"."""
    assert phy_index("phy#1") == 1
    assert phy_index("phy2") == 2
    assert phy_index(None) is None
    assert phy_index("phy") is None


def test_a_phy_missing_from_the_recording_gets_no_bands():
    """The trap this rule exists for.

    phy numbers are not stable: a USB adapter comes back with a higher number
    after a replug, and the two recordings in this repository were taken at
    different moments - the dongle is phy#1 in the `iw dev` capture and phy2
    here. The interface whose number does not appear must come back with
    bands=None. Borrowing the other card's would report 5 GHz support for a
    card that has none, which is worse than saying nothing.
    """
    mapping = bands_by_phy(PHY.read_text(encoding="utf-8"))
    assert set(mapping) == {0, 2}

    interfaces = parse_iw_dev((FIXTURES / "intel-ax56-iw-dev.txt").read_text(encoding="utf-8"))
    by_name = {i.name: i for i in interfaces}
    assert phy_index(by_name["wlx025a563e91c4"].phy) == 1  # not in the phy recording
    assert 1 not in mapping


def test_the_scanner_joins_what_it_can_and_admits_the_rest():
    from glimta.core.scanner.mock import MockScanner

    by_name = {i.name: i for i in MockScanner().interfaces()}
    assert by_name["wlp7s0"].bands == ["2.4"]      # phy#0 -> phy0
    assert by_name["wlx025a563e91c4"].bands is None  # phy#1 -> absent


def test_interfaces_still_work_without_any_phy_data():
    """Band support is an enrichment; nothing depends on it."""
    from glimta.core.scanner.mock import MockScanner

    scanner = MockScanner()
    scanner.raw_phy = lambda: None
    assert all(i.bands is None for i in scanner.interfaces())
    assert len(scanner.interfaces()) == 2


def test_the_api_carries_bands_to_the_picker():
    from fastapi.testclient import TestClient

    from glimta.core.scanner.mock import MockScanner
    from glimta.web.app import create_app

    with TestClient(create_app(MockScanner())) as client:
        listed = client.get("/api/interfaces").json()["interfaces"]
    by_name = {i["name"]: i for i in listed}
    assert by_name["wlp7s0"]["bands"] == ["2.4"]
    assert by_name["wlx025a563e91c4"]["bands"] is None


# --- iw 6.17 ----------------------------------------------------------------
#
# The first recording from a version other than 5.19. Frequencies are printed
# as decimals now - "2412.0 MHz" instead of "2412 MHz" - and the pattern
# required an integer, so on 6.17 no frequency line matched at all.
#
# The failure was silent, which is what makes it worth a test rather than a
# note: every card reported no bands, and "bands unknown" is a legitimate
# answer here, so the listing and the picker looked reasonable while the data
# sat unread in the file.

PHY_617 = FIXTURES / "liteon-ax56-iw-phy.txt"


@pytest.fixture(scope="module")
def phys_617():
    return {p.phy: p for p in parse_iw_phy(PHY_617.read_text(encoding="utf-8"))}


def test_decimal_frequencies_are_read():
    raw = PHY_617.read_text(encoding="utf-8")
    assert "* 2412.0 MHz [1]" in raw  # the shape really is in this recording
    assert "* 2412 MHz [1]" not in raw


def test_both_iw_versions_produce_bands(phys, phys_617):
    """Side by side: the same conclusion from two output formats."""
    assert phys["phy2"].bands == ["2.4", "5"]      # 5.19, integer frequencies
    assert phys_617["phy1"].bands == ["2.4", "5"]  # 6.17, decimal ones


def test_the_617_counts(phys_617):
    """Pinned against the recording, so a future pattern change cannot pass by
    quietly returning fewer frequencies."""
    assert phys_617["phy1"].counts["2.4"] == {
        "usable": 13, "disabled": 1, "no_ir": 0, "radar": 0
    }
    assert phys_617["phy1"].counts["5"] == {
        "usable": 25, "disabled": 0, "no_ir": 0, "radar": 16
    }
    # The internal card, which the 5.19 recording did not include.
    assert phys_617["phy0"].counts["5"]["usable"] == 26
    # Was 10: only the "(no IR)" lines were counted, and the sixteen
    # "(no IR, radar detection)" lines were missed (see the tests below).
    assert phys_617["phy0"].counts["5"]["no_ir"] == 26


def test_a_decimal_frequency_still_lands_in_the_right_band():
    """int(float(...)), not a string prefix: 2412.0 must not become 2412.0 MHz
    of some other band, and 5180.0 must not read as 5180."""
    phy = _phy("2412.0 MHz [1] (20.0 dBm)", "5180.0 MHz [36] (23.0 dBm)")
    assert phy.bands == ["2.4", "5"]
    assert phy.counts["2.4"]["usable"] == 1
    assert phy.counts["5"]["usable"] == 1


# --- flags per channel, and the combined form ------------------------------
#
# iw 6.17 prints the AX210's restricted 5 GHz channels with both flags in ONE
# group: "(no IR, radar detection)". Reading each group as a single flag missed
# both, so the AX210 reported no DFS channel at all. The expected numbers below
# were counted with grep on the recording, not with this parser.

PHY2 = fixture("intel-ax56-iw-phy.txt")


def _channel(phy, band, number):
    return next(c for c in phy.channels[band] if c.channel == number)


def test_the_combined_form_is_counted(phys_617):
    """Every band of the 6.17 recording, against an independent grep count."""
    assert phys_617["phy1"].counts == {
        "2.4": {"usable": 13, "disabled": 1, "no_ir": 0, "radar": 0},
        "5": {"usable": 25, "disabled": 0, "no_ir": 0, "radar": 16},
    }
    assert phys_617["phy0"].counts == {
        "2.4": {"usable": 13, "disabled": 1, "no_ir": 2, "radar": 0},
        "5": {"usable": 26, "disabled": 1, "no_ir": 26, "radar": 16},
    }
    assert "(no IR, radar detection)" in PHY_617.read_text(encoding="utf-8")


def test_flags_are_kept_per_channel(phys_617):
    """One line of each kind from the recording:
    "* 5260.0 MHz [52] (20.0 dBm) (no IR, radar detection)",
    "* 5865.0 MHz [173] (disabled)", "* 2412.0 MHz [1] (20.0 dBm)"."""
    phy0 = phys_617["phy0"]
    assert _channel(phy0, "5", 52) == PhyChannel(
        freq_mhz=5260, channel=52, disabled=False, no_ir=True, radar=True
    )
    assert _channel(phy0, "5", 173) == PhyChannel(
        freq_mhz=5865, channel=173, disabled=True, no_ir=False, radar=False
    )
    assert _channel(phy0, "2.4", 1) == PhyChannel(
        freq_mhz=2412, channel=1, disabled=False, no_ir=False, radar=False
    )


def test_the_separate_group_form_per_channel():
    """"* 5260 MHz [52] (30.0 dBm) (radar detection)" in the 5.19 recording."""
    phy2 = {p.phy: p for p in parse_iw_phy(PHY2.read_text(encoding="utf-8"))}["phy2"]
    assert _channel(phy2, "5", 52) == PhyChannel(
        freq_mhz=5260, channel=52, disabled=False, no_ir=False, radar=True
    )


def test_channel_lists_keep_iws_order_and_the_disabled_ones(phys_617):
    """Every frequency line, in iw's order, disabled ones in place."""
    five = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124,
            128, 132, 136, 140, 144, 149, 153, 157, 161, 165]
    two = list(range(1, 15))
    assert [c.channel for c in phys_617["phy1"].channels["2.4"]] == two
    assert [c.channel for c in phys_617["phy1"].channels["5"]] == five
    assert [c.channel for c in phys_617["phy0"].channels["2.4"]] == two
    assert [c.channel for c in phys_617["phy0"].channels["5"]] == five + [169, 173]
    assert phys_617["phy1"].channels["2.4"][-1].disabled  # channel 14
