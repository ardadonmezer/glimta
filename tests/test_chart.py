"""SVG coordinate tests.

This is the only way to check the chart without a browser: the drawing
coordinates are produced on the server, so they can be verified numerically
here. What matters most is that a polygon really sits on the range its span
occupies - the chart must not "look right" while showing the wrong frequencies.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta.core.models import Network
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core import spectrum
from glimta.web import chart

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
AX56_SCAN = FIXTURES / "ax56-scan-2.4-5ghz.txt"


@pytest.fixture(scope="module")
def networks():
    return parse_scan(AX56_SCAN.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def panels(networks):
    spans = spectrum.spans(networks)
    axes = {
        name: spectrum.axis_for(spans, name)
        for name in spectrum.PANELS
    }
    dicts = [n.to_dict() for n in networks]
    return {p["panel"]: p for p in chart.panels(spans, dicts, axes)}


def _points(bell) -> list[tuple[float, float]]:
    return [tuple(float(v) for v in pair.split(",")) for pair in bell["points"].split()]


def _bell(panel, bssid):
    return next(b for b in panel["bells"] if b["bssid"] == bssid)


# --- do the polygon ends match the span? -----------------------------------


def test_polygon_x_extremes_sit_on_the_span_boundaries(panels):
    """Each bell's first/last x must be exactly low_mhz/high_mhz projected."""
    for panel in panels.values():
        axis = panel["axis"]
        for bell in panel["bells"]:
            points = _points(bell)
            assert points[0][0] == pytest.approx(chart.x_for_mhz(bell["low_mhz"], axis), abs=0.01)
            assert points[-1][0] == pytest.approx(chart.x_for_mhz(bell["high_mhz"], axis), abs=0.01)
            assert (bell["x_low"], bell["x_high"]) == pytest.approx(
                (points[0][0], points[-1][0]), abs=0.01
            )


def test_160mhz_polygon_covers_5490_to_5650(panels):
    """The bell must sit on the centre (5570), not on the primary (5500)."""
    panel = panels[spectrum.PANEL_5]
    bell = _bell(panel, "a2:d9:f5:a5:cb:8d")
    axis = panel["axis"]
    points = _points(bell)
    assert points[0][0] == pytest.approx(chart.x_for_mhz(5490, axis), abs=0.01)
    assert points[-1][0] == pytest.approx(chart.x_for_mhz(5650, axis), abs=0.01)
    # The peak is at 5570; centred on the primary it would be at 5500.
    peak = min(points, key=lambda p: p[1])
    assert peak[0] == pytest.approx(chart.x_for_mhz(5570, axis), abs=0.01)


def test_peak_height_matches_the_signal(panels):
    bell = _bell(panels[spectrum.PANEL_5], "a2:d9:f5:a5:cb:8d")
    peak = min(_points(bell), key=lambda p: p[1])
    assert peak[1] == pytest.approx(chart.y_for_dbm(bell["signal_dbm"]), abs=0.01)


def test_bell_edges_rest_on_the_floor(panels):
    """The polygon's closing line must be the floor, so the edges are readable."""
    floor = chart.y_for_dbm(spectrum.DBM_FLOOR)
    for panel in panels.values():
        for bell in panel["bells"]:
            points = _points(bell)
            assert points[0][1] == pytest.approx(floor, abs=0.01)
            assert points[-1][1] == pytest.approx(floor, abs=0.01)


def test_coordinates_stay_inside_the_plot_area(panels):
    plot = {"x": chart.PLOT_X, "y": chart.PLOT_Y, "w": chart.PLOT_W, "h": chart.PLOT_H}
    for panel in panels.values():
        for bell in panel["bells"]:
            for x, y in _points(bell):
                assert plot["x"] - 0.01 <= x <= plot["x"] + plot["w"] + 0.01
                assert plot["y"] - 0.01 <= y <= plot["y"] + plot["h"] + 0.01


def test_40mhz_bell_covers_neighbouring_channels(panels):
    """A 40 MHz network on channel 5 must cover channels 3 to 7 on the chart.

    A bar chart would show it as "one network on channel 5" and the user would
    think channel 6 was free. The bell must not hide that it crosses channel 6.
    """
    panel = panels[spectrum.PANEL_2_4]
    bell = _bell(panel, "7c:f1:7e:fd:70:da")
    axis = panel["axis"]
    for channel_mhz in (2422, 2427, 2432, 2437, 2442):  # channels 3, 4, 5, 6, 7
        assert bell["x_low"] <= chart.x_for_mhz(channel_mhz, axis) <= bell["x_high"]
    # Channel 1's centre (2412) falls outside; the range starts at 2422.
    assert bell["x_low"] > chart.x_for_mhz(2412, axis)


# --- overlapping bells -----------------------------------------------------


def _overlap_groups(panel):
    groups: dict[tuple, list[dict]] = {}
    for bell in panel["bells"]:
        if bell["overlap"] > 1:
            groups.setdefault((bell["low_mhz"], bell["high_mhz"], bell["signal_dbm"]), []).append(bell)
    return groups


def test_two_groups_overlap_exactly(panels):
    """Two groups coincide pixel for pixel: four on 5490-5650, two on 5170-5250.

    Same range and same signal: neither fill transparency nor a stroke separates
    them.
    """
    groups = _overlap_groups(panels[spectrum.PANEL_5])
    assert {key: len(v) for key, v in groups.items()} == {
        (5490, 5650, -70.0): 4,
        (5170, 5250, -70.0): 2,
    }
    assert not _overlap_groups(panels[spectrum.PANEL_2_4])


def test_overlapping_bells_get_different_dash_phases(panels):
    """The dash patterns fill each other's gaps so every network stays visible."""
    groups = _overlap_groups(panels[spectrum.PANEL_5])
    assert len(groups) == 2  # an empty result would make the loop vacuous
    for members in groups.values():
        n = len(members)
        offsets = sorted(b["dash"]["offset"] for b in members)
        assert offsets == [9 * i for i in range(n)]
        # Dash 9, gap 9*(n-1): the patterns interleave exactly.
        for bell in members:
            assert bell["dash"]["array"] == [9, 9 * (n - 1)]
            assert bell["overlap"] == n


def test_non_overlapping_bell_has_a_solid_stroke(panels):
    """A bell on its own stays solid - dashes only ever mean overlap."""
    bell = _bell(panels[spectrum.PANEL_5], "a2:d9:f5:a5:cb:8d")
    assert bell["overlap"] == 1
    assert bell["dash"] is None


def test_hues_inside_an_overlap_group_are_spread(panels):
    """BSSID-derived hues can land arbitrarily close together (216 and 218).

    Inside a coincident group they are spread evenly around the wheel; otherwise
    two networks would share a colour despite having distinct dash patterns.
    """
    groups = _overlap_groups(panels[spectrum.PANEL_5])
    assert len(groups) == 2
    for members in groups.values():
        hues = sorted(b["hue"] for b in members)
        n = len(members)
        for previous, following in zip(hues, hues[1:]):
            assert following - previous == 360 // n
        assert len(set(hues)) == n


def test_every_network_keeps_its_own_colour(panels):
    """The hue comes from the BSSID: the same network keeps it across scans."""
    hues = {}
    for panel in panels.values():
        for item in panel["bells"] + panel["stems"]:
            hues.setdefault(item["bssid"], item["hue"])
            assert hues[item["bssid"]] == item["hue"]
    assert chart.hue_for("04:d9:f5:83:7a:50") == chart.hue_for("04:d9:f5:83:7a:50")
    assert chart.hue_for("04:d9:f5:83:7a:50") != chart.hue_for("7c:f1:7e:fd:70:da")


def test_wide_bells_are_drawn_at_the_back(panels):
    """Narrow bells must not disappear underneath wide ones."""
    for panel in panels.values():
        widths = [b["x_high"] - b["x_low"] for b in panel["bells"]]
        assert widths == sorted(widths, reverse=True)


# --- channel labels --------------------------------------------------------


def test_5ghz_labels_are_sparse_but_the_grid_is_dense(panels):
    ticks = panels[spectrum.PANEL_5]["channel_ticks"]
    labelled = [t["channel"] for t in ticks if t["label"]]
    assert labelled == [36, 52, 100, 149, 165]
    # A grid line on every 20 MHz channel: far denser than the labels.
    assert len(ticks) == 28
    assert len(ticks) > 5 * len(labelled)
    # U-NII-3 channels are not multiples of four (149, 153, ...): no modulo rule.
    assert 149 in [t["channel"] for t in ticks]
    assert 165 in [t["channel"] for t in ticks]


def test_all_24ghz_channels_are_labelled(panels):
    """Thirteen labels fit in the 2.4 GHz panel; no thinning needed."""
    ticks = panels[spectrum.PANEL_2_4]["channel_ticks"]
    assert [t["channel"] for t in ticks] == list(range(1, 15))  # 14 (2484) included
    assert all(t["label"] for t in ticks)


def test_channel_marks_sit_on_the_right_frequency(panels):
    for panel in panels.values():
        axis = panel["axis"]
        for tick in panel["channel_ticks"]:
            assert tick["x"] == pytest.approx(chart.x_for_mhz(tick["mhz"], axis), abs=0.01)


def test_dbm_grid(panels):
    grid = panels[spectrum.PANEL_2_4]["dbm_grid"]
    assert [g["dbm"] for g in grid] == [-100, -90, -80, -70, -60, -50, -40]
    assert grid[0]["y"] > grid[-1]["y"]  # -100 at the bottom, the ceiling on top
    assert grid[0]["y"] == pytest.approx(chart.PLOT_Y + chart.PLOT_H)
    assert grid[-1]["y"] == pytest.approx(chart.PLOT_Y)


def test_weak_network_sits_well_above_the_floor(panels):
    """A -84 dBm network must not stick to the floor line and vanish."""
    floor = chart.y_for_dbm(spectrum.DBM_FLOOR)
    peak = chart.y_for_dbm(-84.0)
    assert (floor - peak) / chart.PLOT_H > 0.25


def test_unit_label_does_not_overlap_the_tick_label(panels):
    """The "dBm" unit must not sit on top of the topmost tick label."""
    panel = panels[spectrum.PANEL_2_4]
    unit_y = panel["view"]["unit_label_y"]
    topmost_tick = min(g["y"] for g in panel["dbm_grid"])
    assert topmost_tick - unit_y >= 12  # at least one line height of clearance
    assert unit_y < chart.PLOT_Y  # outside the plot area


# --- dashed stems appear in both panels ------------------------------------


def test_dashed_stems_appear_in_both_panels(panels):
    """Of the three networks with unknown width, two are on 5 GHz and one on 2.4."""
    assert [s["bssid"] for s in panels[spectrum.PANEL_2_4]["stems"]] == [
        "be:dd:c2:6f:78:6a"
    ]
    assert {s["bssid"] for s in panels[spectrum.PANEL_5]["stems"]} == {
        "62:45:b7:81:f6:60",
        "62:45:b6:24:99:43",
    }


def test_stem_sits_at_the_primary_frequency_and_signal_height(panels):
    panel = panels[spectrum.PANEL_5]
    stem = next(s for s in panel["stems"] if s["bssid"] == "62:45:b7:81:f6:60")
    assert stem["primary_mhz"] == 5200
    assert stem["x"] == pytest.approx(chart.x_for_mhz(5200, panel["axis"]), abs=0.01)
    assert stem["y_top"] == pytest.approx(chart.y_for_dbm(-70.0), abs=0.01)
    assert stem["y_base"] == pytest.approx(chart.PLOT_Y + chart.PLOT_H)
    assert stem["signal_known"] is True


def test_unknown_width_network_produces_no_bell(panels):
    """No 20 MHz is assumed, so these must NOT appear among the bells."""
    drawn = {b["bssid"] for p in panels.values() for b in p["bells"]}
    for bssid in ("be:dd:c2:6f:78:6a", "62:45:b7:81:f6:60", "62:45:b6:24:99:43"):
        assert bssid not in drawn


def test_no_network_falls_off_the_chart(panels, networks):
    drawn = {
        item["bssid"] for p in panels.values() for item in p["bells"] + p["stems"]
    }
    assert drawn == {n.bssid for n in networks}


# --- 80+80: one network, two polygons --------------------------------------


def test_80plus80_produces_two_polygons():
    """One span carries two ranges, so the chart draws two separate bells."""
    network = Network(
        bssid="aa:bb:cc:dd:ee:ff",
        ssid="test",
        freq_mhz=5180,
        band="5",
        channel=36,
        width_mhz=80,
        center_freq_mhz=5210,
        center_freq2_mhz=5775,
        center_source="vht",
        signal_dbm=-60.0,
    )
    spans = spectrum.spans([network])
    axes = {name: spectrum.axis_for(spans, name) for name in spectrum.PANELS}
    result = {p["panel"]: p for p in chart.panels(spans, [network.to_dict()], axes)}
    bells = result[spectrum.PANEL_5]["bells"]
    assert len(bells) == 2
    assert {b["bssid"] for b in bells} == {"aa:bb:cc:dd:ee:ff"}
    assert sorted((b["low_mhz"], b["high_mhz"]) for b in bells) == [
        (5170, 5250),
        (5735, 5815),
    ]
    assert len({b["hue"] for b in bells}) == 1  # same radio, same colour


# --- empty panel -----------------------------------------------------------


def test_empty_panel():
    """With no 5/6 GHz network the panel comes back empty, not padded out."""
    network = Network(bssid="aa:bb:cc:dd:ee:01", freq_mhz=2412, band="2.4", channel=1,
                      width_mhz=20, center_freq_mhz=2412, center_source="primary",
                      signal_dbm=-50.0)
    spans = spectrum.spans([network])
    axes = {name: spectrum.axis_for(spans, name) for name in spectrum.PANELS}
    result = {p["panel"]: p for p in chart.panels(spans, [network.to_dict()], axes)}
    assert result[spectrum.PANEL_5]["count"] == 0
    assert result[spectrum.PANEL_5]["bells"] == []
    assert result[spectrum.PANEL_2_4]["count"] == 1


def test_hue_for_is_fixed_per_bssid():
    """The hue is a function of the BSSID alone - a colour must not change
    between releases, or a network a user has learnt to spot by colour moves.
    These two values were measured before the hash was marked
    usedforsecurity=False (audit, 2026-10-07) and must stay."""
    assert chart.hue_for("00:11:22:33:44:55") == 261
    assert chart.hue_for("a4:91:b1:70:cb:60") == 175
    assert 0 <= chart.hue_for("ff:ff:ff:ff:ff:ff") < 360
