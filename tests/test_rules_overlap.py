"""The overlap rules: overlap, 2.4 GHz 40 MHz, the 2.4 GHz plan, band
density, and channel.dfs by occupied span.

Real fixtures first, with the expected numbers worked out by hand from the
parsed scans (listed in each docstring); synthetic networks for the edges.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.rules import evaluate_scan
from glimta.core.rules.geometry import intersects, parts20
from glimta.core.scanner.mock import MockScanner
from glimta.core.models.phy import PhyBands, PhyChannel
from test_rules_foundation import scan_and_link

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
# The densest 2.4 GHz recording: 8 BSSes at >= -82 dBm on 2.4 GHz (entries 0,
# 1, 2, 3, 5, 10, 11, 20; entries 4 and 19 are at -92 and -89). No other scan
# fixture has more than 7.
DENSE_24 = "wifi7-ap-scan-all-radios.txt"

_OVERLAP_KEYS = ("primary_foreign", "primary_foreign_strong", "co_channel_foreign",
                 "secondary_only_foreign", "adjacent_24_foreign", "primary_own",
                 "excluded_unknown_width", "excluded_unknown_signal", "below_floor")


def _counts(result):
    return {k: result.value[k] for k in _OVERLAP_KEYS}


# --- real fixtures -------------------------------------------------------------


def test_f1_overlap_on_6ghz():
    """F1: subject 6 GHz ch 85, 160 MHz centred 6345 (6265-6425), primary
    6365-6385. The only other 6 GHz BSS is a hidden one on the same channel
    and width at -78: foreign, primary, co-channel, not strong."""
    networks, link = scan_and_link("F1")
    r = evaluate_scan(networks, link).results
    assert _counts(r["overlap.connected"]) == {
        "primary_foreign": 1, "primary_foreign_strong": 0, "co_channel_foreign": 1,
        "secondary_only_foreign": 0, "adjacent_24_foreign": None, "primary_own": 0,
        "excluded_unknown_width": 0, "excluded_unknown_signal": 0, "below_floor": 0,
    }
    assert r["overlap.width_24_40"].reason == "wrong_band"
    assert r["plan.channel_24"].reason == "wrong_band"
    # 2.4 GHz: own ch 11 at -74; foreign at -75 and -77; -83 is below the floor.
    assert r["density.band"].value["per_band"]["2.4"]["foreign_above_floor"] == 2
    assert r["density.band"].cls == "not_dense"


def test_f2_overlap_on_5ghz_with_a_touching_neighbour():
    """F2: subject 5 GHz ch 52, 80 MHz centred 5290 (5250-5330), primary
    5250-5270. Own ch 52 at -75: primary_own. Ch 36 at 80 MHz (5170-5250)
    only TOUCHES at 5250 - no overlap. Ch 100 at 160 MHz (5490-5650) is
    elsewhere. Ch 157 has no width: excluded."""
    networks, link = scan_and_link("F2")
    r = evaluate_scan(networks, link).results
    assert _counts(r["overlap.connected"]) == {
        "primary_foreign": 0, "primary_foreign_strong": 0, "co_channel_foreign": 0,
        "secondary_only_foreign": 0, "adjacent_24_foreign": None, "primary_own": 1,
        "excluded_unknown_width": 1, "excluded_unknown_signal": 0, "below_floor": 0,
    }
    per = r["density.band"].value["per_band"]
    # 2.4: 7 BSSes, all >= -82; own are three of them on ch 11; the four
    # foreign are on 1 and 11 -> share 1.0. 5 GHz: 9, own 3 -> 6 foreign.
    assert per["2.4"] == {"total": 7, "above_floor": 7, "foreign_above_floor": 4,
                          "distinct_networks": 3, "hidden": 0, "unnamed": 0, "share_1_6_11": 1.0}
    assert (per["5"]["total"], per["5"]["foreign_above_floor"], per["5"]["hidden"]) == (9, 6, 4)


@pytest.mark.parametrize("key, excluded_width, below", [
    # F3: subject ch 6 (2427-2447). Own ch 6 at -70, -69. Hidden ch 6 at -52:
    # foreign, strong, co-channel. Ch 1 has no width.
    ("F3", 1, 0),
    # F4: subject ch 6 at -74 (scan). Own ch 6 at -60, -66. Hidden ch 6 at
    # -51: foreign, strong, co-channel. Ch 1: no width. Ch 11 at -83 and the
    # 40 MHz ch 5 at -84: below the floor.
    ("F4", 1, 2),
])
def test_24ghz_overlap(key, excluded_width, below):
    networks, link = scan_and_link(key)
    r = evaluate_scan(networks, link).results
    assert _counts(r["overlap.connected"]) == {
        "primary_foreign": 1, "primary_foreign_strong": 1, "co_channel_foreign": 1,
        "secondary_only_foreign": 0, "adjacent_24_foreign": 0, "primary_own": 2,
        "excluded_unknown_width": excluded_width, "excluded_unknown_signal": 0,
        "below_floor": below,
    }
    assert r["overlap.width_24_40"].cls == "no"  # 20 MHz subject
    # Foreign 2.4 at >= -82: ch 1 and ch 6 -> 2 of 2 on {1,6,11}, 1 on {1,5,9,13}.
    plan = r["plan.channel_24"]
    assert plan.cls == "1_6_11"
    assert plan.value == {"on_1_6_11": 2, "on_1_5_9_13": 1, "total": 2,
                          "subject_channel": 6, "subject_class": "on_plan"}


def test_a_network_without_a_name_is_not_counted_as_hidden():
    def heard(n, ssid, hidden, band="2.4"):
        return Network(bssid=f"02:00:00:00:00:0{n}", ssid=ssid, hidden=hidden, band=band, channel=1, signal_dbm=-60.0)

    networks = [heard(1, "example", False), heard(2, None, True), heard(3, None, False), heard(4, None, False),
                heard(5, "caf\\xe9", False), heard(6, None, False, band="5")]
    per = evaluate_scan(networks, None).results["density.band"].value["per_band"]
    assert {band: (row["distinct_networks"], row["hidden"], row["unnamed"]) for band, row in per.items()} == {
        "2.4": (2, 1, 2), "5": (0, 0, 1), "6": (0, 0, 0)}


def test_the_densest_24ghz_fixture():
    """No link: everything is foreign. 2.4 GHz: 10 BSSes, 8 at >= -82
    (ch 6 x4, ch 1 x3, ch 10 x1), 6 distinct names, 2 hidden.
    {1,6,11}: 7 of 8. {1,5,9,13}: 3 (the ch 1 ones). Fewer than 10 -> not dense."""
    scanner = MockScanner(scan_fixture=FIXTURES / DENSE_24,
                          link_fixture=FIXTURES / "link-not-connected.txt")
    r = evaluate_scan(scanner.scan().networks, scanner.link()).results
    per = r["density.band"].value["per_band"]
    assert per["2.4"] == {"total": 10, "above_floor": 8, "foreign_above_floor": 8,
                          "distinct_networks": 6, "hidden": 2, "unnamed": 0, "share_1_6_11": 7 / 8}
    assert (per["5"]["total"], per["5"]["above_floor"], per["5"]["distinct_networks"], per["5"]["hidden"]) == (11, 7, 4, 1)
    assert r["density.band"].cls == "not_dense"
    assert r["plan.channel_24"].cls == "1_6_11"
    assert r["plan.channel_24"].value == {"on_1_6_11": 7, "on_1_5_9_13": 3, "total": 8,
                                          "subject_channel": None, "subject_class": None}
    assert r["overlap.connected"].reason == "no_connected_bss"


# --- synthetic -----------------------------------------------------------------


def _net(bssid, freq, width=20, center=None, signal=-60.0, ssid="other", band=None, channel=None):
    band = band or ("2.4" if freq < 3000 else "5")
    if channel is None:
        channel = (freq - 2407) // 5 if band == "2.4" else (freq - 5000) // 5
    return Network(bssid=bssid, ssid=ssid, band=band, channel=channel, freq_mhz=freq,
                   width_mhz=width, center_freq_mhz=(center or freq) if width else None,
                   signal_dbm=signal)


def _subject(freq, width=20, center=None, signal=-60.0):
    net = _net("me", freq, width, center, signal, ssid="home")
    link = Link(connected=True, bssid="me", ssid="home", band=net.band, channel=net.channel,
                freq_mhz=freq, signal_dbm=signal)
    return net, link


def _run(subject, link, *others, phy=None):
    return evaluate_scan([subject, *others], link, phy=phy).results


def test_touching_ranges_do_not_overlap():
    assert not intersects((5170, 5190), (5190, 5210))
    assert intersects((5170, 5191), (5190, 5210))
    me, link = _subject(5200)                 # ch 40: 5190-5210
    ov = _run(me, link, _net("x", 5180))["overlap.connected"].value  # ch 36: 5170-5190
    assert (ov["primary_foreign"], ov["secondary_only_foreign"]) == (0, 0)


@pytest.mark.parametrize("freq, adjacent", [(2422, 1), (2417, 0)])
def test_24ghz_channel_6_against_3_and_2(freq, adjacent):
    """20 MHz ranges: ch 6 is 2427-2447; ch 3 (2412-2432) overlaps, ch 2
    (2407-2427) only touches."""
    me, link = _subject(2437)
    ov = _run(me, link, _net("x", freq))["overlap.connected"].value
    assert (ov["primary_foreign"], ov["adjacent_24_foreign"], ov["co_channel_foreign"]) == (adjacent, adjacent, 0)


def test_a_40mhz_neighbour_over_the_primary_counts_as_primary():
    me, link = _subject(5220)                                  # ch 44: 5210-5230
    wide = _net("x", 5240, width=40, center=5230)             # ch 48, 40 MHz: 5210-5250
    ov = _run(me, link, wide)["overlap.connected"].value
    assert (ov["primary_foreign"], ov["co_channel_foreign"], ov["secondary_only_foreign"]) == (1, 0, 0)


def test_a_neighbour_on_the_upper_40_is_secondary_only():
    me, link = _subject(5180, width=80, center=5210)         # 5170-5250, primary 5170-5190
    upper = _net("x", 5220, width=40, center=5230)           # 5210-5250
    ov = _run(me, link, upper)["overlap.connected"].value
    assert (ov["primary_foreign"], ov["secondary_only_foreign"]) == (0, 1)
    assert ov["aps"]["secondary_only_foreign"] == ["x"]


def test_an_unknown_width_is_excluded_not_assumed_20():
    me, link = _subject(5180)
    blind = _net("x", 5180, width=None)                        # same primary, width unknown
    ov = _run(me, link, blind)["overlap.connected"].value
    assert (ov["primary_foreign"], ov["excluded_unknown_width"]) == (0, 1)


def test_the_subjects_own_unknown_width():
    me, link = _subject(5180, width=None)
    r = _run(me, link, _net("x", 5180))["overlap.connected"]
    assert (r.status, r.reason) == ("unknown", "width_unknown")


@pytest.mark.parametrize("signal, counted, below", [(-82.0, 1, 0), (-82.5, 0, 1)])
def test_the_floor_is_inclusive(signal, counted, below):
    me, link = _subject(5180)
    ov = _run(me, link, _net("x", 5180, signal=signal))["overlap.connected"].value
    assert (ov["primary_foreign"], ov["below_floor"]) == (counted, below)


def test_an_own_bss_is_counted_as_own_only():
    me, link = _subject(5180)
    mine = _net("mine", 5180, ssid="home", signal=-50.0)
    ov = _run(me, link, mine)["overlap.connected"].value
    assert (ov["primary_own"], ov["primary_foreign"], ov["primary_foreign_strong"]) == (1, 0, 0)


def test_an_unknown_signal_is_excluded():
    me, link = _subject(5180)
    ov = _run(me, link, _net("x", 5180, signal=None))["overlap.connected"].value
    assert (ov["primary_foreign"], ov["excluded_unknown_signal"]) == (0, 1)


def test_width_24_40():
    me, link = _subject(2437, width=40, center=2447)
    assert _run(me, link)["overlap.width_24_40"].cls == "yes"
    me, link = _subject(2437, width=None)
    assert _run(me, link)["overlap.width_24_40"].reason == "width_unknown"


def _plan(*channels, subject_channel=6):
    me, link = _subject(2407 + 5 * subject_channel)
    others = [_net(f"n{i}", 2407 + 5 * ch, signal=-70.0) for i, ch in enumerate(channels)]
    return _run(me, link, *others)["plan.channel_24"]


def test_plan_at_exactly_60_percent():
    r = _plan(6, 11, 11, 3, 3)                 # 3 of 5 on {1,6,11}
    assert (r.cls, r.value["subject_class"]) == ("1_6_11", "on_plan")


def test_plan_just_under_60_percent_is_mixed():
    r = _plan(6, 11, 11, 1, 1, 3, 3, 3, 3)      # 5 of 9 = 55.6 %; {1,5,9,13}: 2 of 9
    assert (r.cls, r.value["subject_class"]) == ("mixed", None)


def test_plan_1_5_9_13_needs_a_bss_on_5_9_or_13():
    r = _plan(5, 9, 13, 3, 3, subject_channel=6)  # 3 of 5, evidence on 5/9/13
    assert (r.cls, r.value["subject_class"]) == ("1_5_9_13", "off_plan")
    r = _plan(1, 1, 1)                             # channel 1 only: 1_6_11
    assert r.cls == "1_6_11"


def test_plan_with_no_foreign_24ghz_is_none():
    r = _plan(subject_channel=6)
    assert (r.cls, r.value["total"], r.value["subject_class"]) == ("none", 0, None)


def test_density_dense_at_ten_foreign():
    me, link = _subject(2437)
    ten = [_net(f"n{i}", 2412, signal=-82.0) for i in range(10)]
    assert _run(me, link, *ten)["density.band"].cls == "dense"
    assert _run(me, link, *ten[:9])["density.band"].cls == "not_dense"


# --- channel.dfs by occupied span ----------------------------------------------


def test_parts20():
    assert parts20((5170, 5330)) == [5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320]


def _own5(freq, width, center):
    me = _net("me", freq, width, center, ssid="home")
    link = Link(connected=True, bssid="me", ssid="home", band="5", channel=me.channel,
                freq_mhz=freq, signal_dbm=-60.0)
    return me, link


def _dfs_row(freq, width, center, phy=None):
    me, link = _own5(freq, width, center)
    return _run(me, link, phy=phy)["channel.dfs"].value["bss"][0]


def test_160_on_36_is_dfs_through_a_secondary_part():
    row = _dfs_row(5180, 160, 5250)            # 36-64
    assert (row["dfs"], row["dfs_part"], row["basis"]) == (True, "secondary", "range_52_144")


def test_80_on_36_is_not_dfs():
    row = _dfs_row(5180, 80, 5210)             # 36-48
    assert (row["dfs"], row["dfs_part"]) == (False, None)


def test_80_on_52_is_dfs_on_the_primary():
    row = _dfs_row(5260, 80, 5290)             # 52-64
    assert (row["dfs"], row["dfs_part"]) == (True, "primary")


def test_unknown_width_judges_the_primary_only():
    row = _dfs_row(5180, None, None)
    assert (row["dfs"], row["dfs_part"], row["width_unknown"]) == (False, None, True)


def _card(radar_channels):
    chans = [PhyChannel(freq_mhz=5000 + 5 * ch, channel=ch, disabled=False, no_ir=False,
                        radar=ch in radar_channels) for ch in range(36, 68, 4)]
    return PhyBands(phy="phy9", index=9, bands=["5"], channels={"5": chans})


def test_dfs_by_the_cards_flags_across_the_span():
    row = _dfs_row(5180, 160, 5250, phy=_card({52, 56, 60, 64}))
    assert (row["dfs"], row["dfs_part"], row["basis"]) == (True, "secondary", "adapter_flags")
    # A card that flags none of them: not DFS, on the card's word.
    row = _dfs_row(5180, 160, 5250, phy=_card(set()))
    assert (row["dfs"], row["dfs_part"], row["basis"]) == (False, None, "adapter_flags")
