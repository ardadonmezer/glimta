"""Spectrum geometry tests.

The occupied ranges are derived from the real `iw` output in fixtures/. There is
no 80+80 example in the fixture; since that shape is part of the API contract it
is pinned here with a synthetic Network.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta.core.models import Network
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.spectrum import (
    DBM_FLOOR,
    DBM_TOP,
    PANEL_2_4,
    PANEL_5,
    PANEL_6,
    axis_for,
    bell_points,
    clamp_dbm,
    dbm_axis,
    span_for,
    spans,
    unknown_width,
    unplaced,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
AX56_SCAN = FIXTURES / "ax56-scan-2.4-5ghz.txt"
# One AP with all its radios on at once, and the only recording with a network
# on 6 GHz - the case that made the shared 5/6 panel untenable.
ALL_RADIOS = FIXTURES / "wifi7-ap-scan-all-radios.txt"


@pytest.fixture(scope="module")
def ax56_scan():
    return {n.bssid: n for n in parse_scan(AX56_SCAN.read_text(encoding="utf-8"))}


@pytest.fixture(scope="module")
def ax56_spans():
    return spans(parse_scan(AX56_SCAN.read_text(encoding="utf-8")))


@pytest.fixture(scope="module")
def all_radios_spans():
    return spans(parse_scan(ALL_RADIOS.read_text(encoding="utf-8")))


# --- occupied ranges -------------------------------------------------------


def test_160mhz_range_is_centred_on_the_centre_frequency(ax56_scan):
    """A network on 5500 occupies 5490-5650; on the primary it would be 5420-5580."""
    span = span_for(ax56_scan["a2:d9:f5:a5:cb:8d"])
    assert span["known"] is True
    assert len(span["ranges"]) == 1
    rng = span["ranges"][0]
    assert (rng["center_mhz"], rng["width_mhz"]) == (5570, 160)
    assert (rng["low_mhz"], rng["high_mhz"]) == (5490, 5650)
    assert span["primary_mhz"] == 5500


def test_40mhz_range_spills_into_neighbouring_channels(ax56_scan):
    """A 40 MHz network on channel 5 occupies 2422-2462: channels 1 and 6 too."""
    rng = span_for(ax56_scan["7c:f1:7e:fd:70:da"])["ranges"][0]
    assert (rng["low_mhz"], rng["high_mhz"]) == (2422, 2462)


def test_80mhz_range(ax56_scan):
    rng = span_for(ax56_scan["04:42:1a:ba:aa:24"])["ranges"][0]
    assert (rng["center_mhz"], rng["low_mhz"], rng["high_mhz"]) == (5290, 5250, 5330)


def test_20mhz_range_sits_around_the_primary(ax56_scan):
    rng = span_for(ax56_scan["04:d9:f5:83:7a:50"])["ranges"][0]
    assert (rng["low_mhz"], rng["high_mhz"]) == (2427, 2447)


# --- the 80+80 contract: one entry, two ranges -----------------------------


def test_80plus80_is_one_entry_with_two_ranges():
    """80+80 is not two spans: it is ONE span carrying two ranges.

    Two entries would corrupt network counts and lose the fact that both ranges
    belong to the same radio. This shape goes straight into the API.
    """
    network = Network(
        bssid="aa:bb:cc:dd:ee:ff",
        freq_mhz=5180,
        band="5",
        channel=36,
        width_mhz=80,
        center_freq_mhz=5210,
        center_freq2_mhz=5775,
        center_source="vht",
        signal_dbm=-60.0,
    )
    span = span_for(network)
    assert span["known"] is True
    assert len(span["ranges"]) == 2
    assert [(r["low_mhz"], r["high_mhz"]) for r in span["ranges"]] == [
        (5170, 5250),
        (5735, 5815),
    ]
    assert all(r["width_mhz"] == 80 for r in span["ranges"])


def test_ranges_is_always_a_list(ax56_scan):
    """Even an ordinary single-range network: the page has one code path."""
    for span in spans(list(ax56_scan.values())):
        assert isinstance(span["ranges"], list)


# --- unknown width: nothing is assumed -------------------------------------


def test_unknown_width_produces_no_bell(ax56_scan):
    """No 20 MHz assumption: known=False, empty ranges, primary still known."""
    span = span_for(ax56_scan["62:45:b7:81:f6:60"])
    assert span["known"] is False
    assert span["ranges"] == []
    assert span["primary_mhz"] == 5200


def test_three_networks_have_unknown_width(ax56_spans):
    unknown = {s["bssid"] for s in unknown_width(ax56_spans)}
    assert unknown == {
        "be:dd:c2:6f:78:6a",
        "62:45:b7:81:f6:60",
        "62:45:b6:24:99:43",
    }


# --- panel split -----------------------------------------------------------


def test_panel_distribution(ax56_spans):
    from collections import Counter

    assert dict(Counter(s["panel"] for s in ax56_spans)) == {
        PANEL_2_4: 7,
        PANEL_5: 13,
    }
    # The panels cover every network: none falls between them.
    assert sum(1 for s in ax56_spans if s["panel"] is None) == 0


def test_a_6ghz_network_no_longer_stretches_the_5ghz_panel(all_radios_spans):
    """Why 5 and 6 GHz stopped sharing a panel.

    On the shared axis this recording's single 6 GHz network pushed the range
    from 5150-5895 out to 5150-6440 and left the eleven 5 GHz networks in the
    left third of it. Split apart, the 5 GHz axis is exactly its base range and
    is not extended at all - the 6 GHz network is not on it.
    """
    axis5 = axis_for(all_radios_spans, PANEL_5)
    assert (axis5["low_mhz"], axis5["high_mhz"]) == (5150, 5895)
    assert axis5["extended"] is False

    from collections import Counter

    counts = Counter(s["panel"] for s in all_radios_spans)
    assert counts[PANEL_6] == 1
    assert counts[PANEL_5] == 11 and counts[PANEL_2_4] == 10
    assert sum(1 for s in all_radios_spans if s["panel"] is None) == 0


def test_the_6ghz_panel_holds_the_lumen_network_at_its_base_range(all_radios_spans):
    """160 MHz centred on 6345 occupies 6265-6425, and 6425 is exactly where the
    EU allocation ends - so the base range holds it without widening."""
    axis6 = axis_for(all_radios_spans, PANEL_6)
    assert (axis6["low_mhz"], axis6["high_mhz"]) == (5945, 6425)
    assert axis6["extended"] is False

    span = next(s for s in all_radios_spans if s["panel"] == PANEL_6)
    rng = span["ranges"][0]
    assert (rng["low_mhz"], rng["high_mhz"]) == (6265, 6425)


# --- MHz axis --------------------------------------------------------------


def test_axis_contains_the_160mhz_range(ax56_spans):
    axis = axis_for(ax56_spans, PANEL_5)
    assert axis["low_mhz"] <= 5490 and axis["high_mhz"] >= 5650
    assert (axis["low_mhz"], axis["high_mhz"]) == (5150, 5895)
    assert axis["extended"] is False


def test_24ghz_axis_base_range(ax56_spans):
    assert axis_for(ax56_spans, PANEL_2_4) == {
        "low_mhz": 2400,
        "high_mhz": 2500,
        "extended": False,
    }


def test_overflowing_bell_widens_the_axis_instead_of_being_clipped():
    """A range past the panel edge is not clipped; the axis grows outwards."""
    network = Network(
        bssid="aa:bb:cc:dd:ee:00",
        freq_mhz=5825,
        band="5",
        width_mhz=160,
        center_freq_mhz=5825,
        center_source="vht",
        signal_dbm=-55.0,
    )
    axis = axis_for(spans([network]), PANEL_5)
    assert axis["extended"] is True
    assert axis["high_mhz"] >= 5905  # the 5745-5905 range fits entirely
    assert axis["low_mhz"] == 5150  # the base range never narrows


def test_a_6ghz_network_above_the_eu_allocation_widens_its_own_panel():
    """The 6 GHz base range is 5945-6425, which is what the EU allocates.

    That is a display default and not a claim about what exists. A network
    higher up - legal in the US, and something a recording could arrive with
    tomorrow - widens the axis exactly like any other overflowing content
    rather than being clipped or dropped.
    """
    network = Network(
        bssid="aa:bb:cc:dd:ee:02",
        freq_mhz=6675,
        band="6",
        width_mhz=160,
        center_freq_mhz=6705,
        center_source="he-6ghz-inferred",
        signal_dbm=-60.0,
    )
    axis = axis_for(spans([network]), PANEL_6)
    assert axis["extended"] is True
    assert axis["high_mhz"] >= 6785  # 6625-6785 fits entirely
    assert axis["low_mhz"] == 5945  # the base range never narrows


def test_unknown_width_network_still_occupies_axis_space():
    """A network without a bell must still be inside the axis at its primary."""
    network = Network(bssid="aa:bb:cc:dd:ee:01", freq_mhz=2484, band="2.4", channel=14)
    axis = axis_for(spans([network]), PANEL_2_4)
    assert axis["low_mhz"] <= 2484 <= axis["high_mhz"]


# --- dBm axis --------------------------------------------------------------


def test_dbm_axis_base_range():
    axis = dbm_axis()
    assert (axis["floor_dbm"], axis["top_dbm"]) == (-100.0, -40.0)
    assert axis["ticks"] == [-100, -90, -80, -70, -60, -50, -40]
    assert axis["extended"] is False


def test_dbm_axis_never_narrows_to_the_data(ax56_scan):
    """The strongest network is -51 dBm but the ceiling stays at -40."""
    axis = dbm_axis([n.signal_dbm for n in ax56_scan.values()])
    assert (axis["floor_dbm"], axis["top_dbm"]) == (-100.0, -40.0)
    assert axis["extended"] is False


def test_dbm_axis_widens_for_out_of_range_signals():
    """No clipping: above -40 the axis opens upwards, below -100 downwards."""
    high = dbm_axis([-35.0])
    assert (high["top_dbm"], high["extended"]) == (-30.0, True)
    assert high["ticks"][-1] == -30

    low = dbm_axis([-104.0])
    assert (low["floor_dbm"], low["extended"]) == (-110.0, True)
    assert low["ticks"][0] == -110

    assert dbm_axis([-40.0])["extended"] is False  # exactly on the edge is inside


def test_weak_signal_stays_visible(ax56_scan):
    """The weakest network in the fixture (-84 dBm) must not sit on the floor."""
    weakest = min(
        (n for n in ax56_scan.values() if n.signal_dbm is not None),
        key=lambda n: n.signal_dbm,
    )
    assert weakest.signal_dbm == -84.0
    ratio = (clamp_dbm(weakest.signal_dbm) - DBM_FLOOR) / (DBM_TOP - DBM_FLOOR)
    assert ratio > 0.25  # more than a quarter of the panel height


def test_clamp_boundaries():
    assert clamp_dbm(-120.0) == DBM_FLOOR
    assert clamp_dbm(-10.0) == DBM_TOP
    assert clamp_dbm(-55.0) == -55.0
    assert clamp_dbm(None) is None


# --- bell curve ------------------------------------------------------------


def test_bell_peaks_at_the_centre_with_the_signal_value(ax56_scan):
    span = span_for(ax56_scan["a2:d9:f5:a5:cb:8d"])
    points = bell_points(span["ranges"][0], span["signal_dbm"])
    peak = max(points, key=lambda p: p[1])
    assert peak[0] == 5570
    assert peak[1] == pytest.approx(span["signal_dbm"])


def test_bell_lands_on_the_floor_at_its_edges(ax56_scan):
    span = span_for(ax56_scan["7c:f1:7e:fd:70:da"])
    points = bell_points(span["ranges"][0], span["signal_dbm"])
    assert points[0] == (2422, DBM_FLOOR)
    assert points[-1][0] == 2462
    assert points[-1][1] == pytest.approx(DBM_FLOOR)


def test_bell_is_symmetric(ax56_scan):
    span = span_for(ax56_scan["04:42:1a:ba:aa:24"])
    points = bell_points(span["ranges"][0], span["signal_dbm"], samples=21)
    for i in range(len(points) // 2):
        assert points[i][1] == pytest.approx(points[-1 - i][1])


def test_unknown_signal_produces_no_bell():
    rng = {"center_mhz": 5210, "width_mhz": 80, "low_mhz": 5170, "high_mhz": 5250}
    assert bell_points(rng, None) == []


# --- networks that fit on no panel ------------------------------------------


def test_a_network_without_a_band_belongs_to_no_panel():
    """Every other unknown still gets drawn somewhere - an unknown width becomes
    a dashed stem, an unknown signal a stem with no ring. An unknown band has
    nowhere to go, since both panels are defined by a frequency range."""
    nets = [
        Network(bssid="a", signal_dbm=-70.0),  # no frequency at all
        Network(bssid="b", freq_mhz=5180, band="5", signal_dbm=-58.0),
    ]
    assert [s["bssid"] for s in unplaced(spans(nets))] == ["a"]


def test_nothing_is_unplaced_in_a_real_scan():
    """iw always prints a frequency, so this is empty in practice - the report
    exists so the counts add up whatever fills the model."""
    fixtures = Path(__file__).resolve().parents[1] / "fixtures"
    networks = parse_scan(
        (fixtures / "ax56-scan-2.4-5ghz.txt").read_text(encoding="utf-8")
    )
    assert unplaced(spans(networks)) == []


def test_the_panels_and_the_unplaced_list_account_for_everything():
    """The property that matters: nothing falls between the two."""
    nets = [
        Network(bssid="a", signal_dbm=-70.0),
        Network(bssid="b", freq_mhz=5180, band="5", signal_dbm=-58.0),
        Network(bssid="c", freq_mhz=2412, band="2.4", signal_dbm=-60.0),
    ]
    spans_ = spans(nets)
    placed = sum(1 for s in spans_ if s["panel"] in (PANEL_2_4, PANEL_5))
    assert placed + len(unplaced(spans_)) == len(nets)
