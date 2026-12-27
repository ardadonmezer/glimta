"""The single-scan rules.

Real fixtures first: for each, the expected classes and values were worked
out by hand from the parsed scan and link (listed in the comments), not by
calling the rules. Synthetic Network/Link objects only for the boundaries and
the unknowns.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta.core.models import Network
from glimta.core.models.link import Bitrate, Link
from glimta.core.rules import CATALOG_R1, evaluate_scan
from glimta.core.models.phy import PhyBands, PhyChannel
from glimta.core.scanner.phy_parser import parse_iw_phy
from test_rules_foundation import scan_and_link

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
PHY_PAIRED = FIXTURES / "ax210-ax56-iw-phy-paired.txt"


def _phy(name):
    """A card of the 2026-09-17 recording: phy0 is the AX210 (wlp2s0), phy1
    the AX56 dongle (wlx...), per ax210-ax56-iw-dev-paired.txt."""
    return {p.phy: p for p in parse_iw_phy(PHY_PAIRED.read_text(encoding="utf-8"))}[name]


def _classes(results):
    # The first single-scan rules only; the overlap rules are checked in
    # tests/test_rules_overlap.py.
    return {k: (r.cls if r.status == "computed" else f"{r.status}/{r.reason}")
            for k, r in results.items() if k in CATALOG_R1}


# --- real fixtures -------------------------------------------------------------


def test_f1_6ghz_subject():
    """F1 (wlp2s0, AX210). Link: 6 GHz ch 85, -78 dBm, rx 160 / tx 40 MHz.
    Subject in the scan: 6 GHz ch 85, 160 MHz, -78, WiFi 7, no BSS Load.
    Own: + 2.4 GHz ch 11 at -74, + 5 GHz ch 52 at -88.
    -78: weak (-80 <= s < -72), 2 dB from -80 -> near_edge; < -75 -> drop_prone.
    max(160, 40) = 160 = BSS -> equal. Best own 2.4 is -74: 4 dB, not 10 -> no.
    Other band: -74 beats -78 by 4 -> note. All own below -72 -> edge_of_coverage.
    Scan generations: 7 x2, 4 x3, 5 x1, unknown x2."""
    networks, link = scan_and_link("F1")
    r = evaluate_scan(networks, link, phy=_phy("phy0")).results
    assert _classes(r) == {
        "signal.connected": "weak",
        "signal.drop_prone": "drop_prone",
        "link.width_vs_advertised": "equal",
        "band.better_option": "not_applicable/wrong_band",
        "band.weak_high_band_tradeoff": "no",
        "width.narrow_high_band": "no",
        "generation.connected": "current",
        "own.summary": None,
        "own.stronger_same_band": "no",
        "own.stronger_other_band": "note",
        "own.all_weak": "edge_of_coverage",
        "load.connected": "unknown/no_bss_load",
        "channel.dfs": None,
    }
    assert r["signal.connected"].value == {"signal_dbm": -78.0, "source": "link"}
    assert r["signal.connected"].flags == ("near_edge",)
    assert r["band.weak_high_band_tradeoff"].value["delta_db"] == 4.0
    assert r["own.stronger_other_band"].value["delta_db"] == 4.0
    assert r["own.stronger_other_band"].value["best"]["band"] == "2.4"
    # Of the two without a generation, the ch 1 BSS (2412) advertises only
    # legacy rates -> "legacy"; the 5 GHz ch 157 one advertises nothing.
    assert r["generation.connected"].value["visible"] == {
        "4": 3, "5": 1, "7": 2, "legacy": 1, "unknown": 1,
    }
    summary = r["own.summary"].value
    assert summary["bands_heard"] == ["2.4", "5", "6"] and summary["bands_not_heard"] == []
    assert {b: (v["count"], v["channels"]) for b, v in summary["per_band"].items()} == {
        "2.4": (1, [11]), "5": (1, [52]), "6": (1, [85]),
    }
    # 5260 MHz carries "(no IR, radar detection)" on phy0.
    assert [(row["channel"], row["dfs"], row["basis"]) for row in r["channel.dfs"].value["bss"]] == [
        (52, True, "adapter_flags"),
    ]
    assert r["channel.dfs"].flags == ("dfs",)


def test_f2_5ghz_subject():
    """F2 (wlx..., AX56). Link: 5 GHz ch 52, -59 dBm, 80/80 MHz. Subject in
    the scan: 5 GHz ch 52, 80 MHz, -60, WiFi 5, no BSS Load.
    Own: 5 GHz ch 52 at -75, ch 100 at -75; 2.4 GHz ch 11 at -50, -58, -61.
    -59: adequate, 8 dB from -67 -> no near_edge. Same band best -75: -15 -> no.
    Other band -50 beats -60 by 10 -> note. Subject not below -75 -> no tradeoff."""
    networks, link = scan_and_link("F2")
    r = evaluate_scan(networks, link, phy=_phy("phy1")).results
    assert _classes(r) == {
        "signal.connected": "adequate",
        "signal.drop_prone": "ok",
        "link.width_vs_advertised": "equal",
        "band.better_option": "not_applicable/wrong_band",
        "band.weak_high_band_tradeoff": "no",
        "width.narrow_high_band": "no",
        "generation.connected": "current",
        "own.summary": None,
        "own.stronger_same_band": "no",
        "own.stronger_other_band": "note",
        "own.all_weak": "no",
        "load.connected": "unknown/no_bss_load",
        "channel.dfs": None,
    }
    assert r["signal.connected"].flags == ()
    assert r["own.stronger_same_band"].value["delta_db"] == -15.0
    assert r["own.stronger_other_band"].value["delta_db"] == 10.0
    summary = r["own.summary"].value
    assert summary["bands_heard"] == ["2.4", "5"] and summary["bands_not_heard"] == ["6"]
    per = summary["per_band"]
    assert (per["2.4"]["count"], per["2.4"]["channels"], len(per["2.4"]["same_channel_pairs"])) == (3, [11], 3)
    assert (per["5"]["count"], per["5"]["channels"], len(per["5"]["same_channel_pairs"])) == (3, [52, 100], 1)
    # phy1 marks 5260 and 5500 "(radar detection)".
    assert [(row["channel"], row["dfs"], row["basis"]) for row in r["channel.dfs"].value["bss"]] == [
        (52, True, "adapter_flags"), (52, True, "adapter_flags"), (100, True, "adapter_flags"),
    ]


def test_f3_24ghz_subject():
    """F3 (Intel). Link: 2.4 GHz ch 6, -63 dBm, no widths on either rate line.
    Subject in the scan: ch 6, 20 MHz, -63, WiFi 4. Own: ch 6 at -70 and -69,
    all 2.4. -63: adequate. Same band best -69: -6 -> no. No 5/6 GHz own BSS:
    better_option none, channel.dfs not applicable. The widths are missing on
    every 2.4 GHz link fixture, so width_unknown is the expected answer."""
    networks, link = scan_and_link("F3")
    r = evaluate_scan(networks, link).results
    assert _classes(r) == {
        "signal.connected": "adequate",
        "signal.drop_prone": "ok",
        "link.width_vs_advertised": "unknown/width_unknown",
        "band.better_option": "none",
        "band.weak_high_band_tradeoff": "not_applicable/wrong_band",
        "width.narrow_high_band": "not_applicable/wrong_band",
        "generation.connected": "limited",
        "own.summary": None,
        "own.stronger_same_band": "no",
        "own.stronger_other_band": "no",
        "own.all_weak": "no",
        "load.connected": "unknown/no_bss_load",
        "channel.dfs": "not_applicable/wrong_band",
    }
    assert r["own.stronger_same_band"].value["delta_db"] == -6.0
    # The one without a generation (ch 1, 2412) is legacy-rates.
    assert r["generation.connected"].value["visible"] == {"4": 4, "legacy": 1}


def test_f4_default_mock():
    """F4 (default MockScanner). Link: 2.4 GHz ch 6, -71 dBm. Subject in the
    scan (not marked associated): ch 6, -74, WiFi 4, no BSS Load.
    Own 2.4: -60, -66. Own 5 GHz: ch 52 at -70, -65, -71; ch 100 at -60, -70, -70.
    -71 (link): usable, 1 dB from -72 -> near_edge.
    Same band, scan against scan: -60 - (-74) = 14 -> stronger_available.
    5/6 GHz own at >= -70: five of the six (-71 is out) -> available.
    Other band best -60: 14 dB -> note."""
    networks, link = scan_and_link("F4")
    r = evaluate_scan(networks, link).results
    assert _classes(r) == {
        "signal.connected": "usable",
        "signal.drop_prone": "ok",
        "link.width_vs_advertised": "unknown/width_unknown",
        "band.better_option": "available",
        "band.weak_high_band_tradeoff": "not_applicable/wrong_band",
        "width.narrow_high_band": "not_applicable/wrong_band",
        "generation.connected": "limited",
        "own.summary": None,
        "own.stronger_same_band": "stronger_available",
        "own.stronger_other_band": "note",
        "own.all_weak": "no",
        "load.connected": "unknown/no_bss_load",
        "channel.dfs": None,
    }
    assert r["signal.connected"].flags == ("near_edge",)
    assert r["own.stronger_same_band"].value["delta_db"] == 14.0
    assert r["own.stronger_other_band"].value["delta_db"] == 14.0
    assert sorted(o["signal_dbm"] for o in r["band.better_option"].value["options"]) == [
        -70.0, -70.0, -70.0, -65.0, -60.0,
    ]
    # Ch 1 (2412) is legacy-rates; 5200 and 5825 advertise nothing.
    assert r["generation.connected"].value["visible"] == {
        "4": 6, "5": 5, "6": 6, "legacy": 1, "unknown": 2,
    }
    per = r["own.summary"].value["per_band"]
    assert (per["5"]["count"], per["5"]["channels"], len(per["5"]["same_channel_pairs"])) == (6, [52, 100], 6)
    # No phy given: every own 5 GHz channel (52, 100) is DFS by range.
    assert {(row["channel"], row["dfs"], row["basis"]) for row in r["channel.dfs"].value["bss"]} == {
        (52, True, "range_52_144"), (100, True, "range_52_144"),
    }


def test_f5_disconnected():
    networks, link = scan_and_link("F5")
    assert _classes(evaluate_scan(networks, link).results) == {
        "signal.connected": "unknown/no_connected_bss",
        "signal.drop_prone": "unknown/no_connected_bss",
        "link.width_vs_advertised": "unknown/no_connected_bss",
        "band.better_option": "unknown/no_connected_bss",
        "band.weak_high_band_tradeoff": "unknown/no_connected_bss",
        "width.narrow_high_band": "unknown/no_connected_bss",
        "generation.connected": "unknown/no_connected_bss",
        "own.summary": "unknown/no_own_network",
        "own.stronger_same_band": "unknown/no_connected_bss",
        "own.stronger_other_band": "unknown/no_connected_bss",
        "own.all_weak": "unknown/no_own_network",
        "load.connected": "unknown/no_connected_bss",
        "channel.dfs": "unknown/no_own_network",
    }


# --- synthetic: boundaries and unknowns ----------------------------------------


def _net(bssid="aa", ssid="home", band="5", channel=36, freq=5180, signal=-60.0, **kw):
    return Network(bssid=bssid, ssid=ssid, band=band, channel=channel, freq_mhz=freq,
                   signal_dbm=signal, **kw)


def _link(bssid="aa", ssid="home", band="5", channel=36, freq=5180, signal=-60.0, rx=None, tx=None):
    return Link(connected=True, bssid=bssid, ssid=ssid, band=band, channel=channel, freq_mhz=freq,
                signal_dbm=signal, rx=Bitrate(width_mhz=rx), tx=Bitrate(width_mhz=tx))


def _one(rule_id, networks, link=None, **kw):
    return evaluate_scan(networks, link, **kw).results[rule_id]


@pytest.mark.parametrize("dbm, cls", [
    (-67.0, "adequate"), (-67.5, "usable"),
    (-72.0, "usable"), (-72.5, "weak"),
    (-80.0, "weak"), (-80.5, "very_weak"),
    (-50.0, "adequate"), (-95.0, "very_weak"),
])
def test_signal_class_boundaries_are_closed_from_below(dbm, cls):
    assert _one("signal.connected", [_net()], _link(signal=dbm)).cls == cls


@pytest.mark.parametrize("dbm, near", [
    (-65.0, True), (-64.9, False), (-69.0, True), (-69.1, False),
    (-70.0, True), (-74.0, True), (-74.5, False),
    (-78.0, True), (-82.0, True), (-82.5, False), (-76.0, False),
])
def test_near_edge_is_within_2_db_of_a_boundary(dbm, near):
    r = _one("signal.connected", [_net()], _link(signal=dbm))
    assert (r.flags == ("near_edge",)) is near


def test_the_link_signal_first_then_the_scan():
    r = _one("signal.connected", [_net(signal=-70.0)], _link(signal=None))
    assert r.value == {"signal_dbm": -70.0, "source": "scan"}
    r = _one("signal.connected", [_net(signal=None)], _link(signal=None))
    assert (r.status, r.reason) == ("unknown", "signal_unknown")


@pytest.mark.parametrize("dbm, cls", [(-75.0, "ok"), (-75.5, "drop_prone")])
def test_drop_prone_boundary(dbm, cls):
    assert _one("signal.drop_prone", [_net()], _link(signal=dbm)).cls == cls


@pytest.mark.parametrize("raw, pct, cls", [
    (125, 49, "low"),     # 125/255 = 49.0 %
    (128, 50, "busy"),    # 50.2 % -> 50
    (178, 70, "busy"),    # 69.8 % -> 70
    (181, 71, "heavy"),   # 70.98 % -> 71
])
def test_load_boundaries(raw, pct, cls):
    r = _one("load.connected", [_net(channel_utilisation=raw, station_count=4)], _link())
    assert r.value == {"channel_utilisation_pct": pct, "station_count": 4}
    assert r.cls == cls


def test_no_bss_load_is_not_zero_load():
    r = _one("load.connected", [_net(channel_utilisation=None, station_count=None)], _link())
    assert (r.status, r.reason) == ("unknown", "no_bss_load")


@pytest.mark.parametrize("rx, tx, bss, expected", [
    (80, 80, 80, "equal"),
    (40, 20, 80, "narrower"),
    (80, None, 80, "equal"),          # one direction at the BSS width is enough
    (40, None, 80, "unknown/width_unknown"),  # the other might be 80
    (None, None, 80, "unknown/width_unknown"),
    (80, 80, None, "unknown/width_unknown"),
])
def test_link_width_against_the_advertised_width(rx, tx, bss, expected):
    r = _one("link.width_vs_advertised", [_net(width_mhz=bss)], _link(rx=rx, tx=tx))
    got = r.cls if r.status == "computed" else f"{r.status}/{r.reason}"
    assert got == expected


def test_narrow_high_band_and_its_unknown():
    assert _one("width.narrow_high_band", [_net(width_mhz=20)], _link()).cls == "narrow"
    assert _one("width.narrow_high_band", [_net(width_mhz=40)], _link()).cls == "no"
    r = _one("width.narrow_high_band", [_net(width_mhz=None)], _link())
    assert (r.status, r.reason) == ("unknown", "width_unknown")


def test_generation_classes_and_unknown():
    assert _one("generation.connected", [_net(generation=5)], _link()).cls == "current"
    assert _one("generation.connected", [_net(generation=4)], _link()).cls == "limited"
    r = _one("generation.connected", [_net(generation=None)], _link())
    assert (r.status, r.reason) == ("unknown", "generation_unknown")


def test_better_option_threshold():
    """2.4 GHz subject; own 5 GHz exactly at -70 counts, -71 does not."""
    subject = _net("aa", band="2.4", channel=6, freq=2437, signal=-60.0)
    at = _net("bb", signal=-70.0)
    below = _net("cc", signal=-71.0)
    r = _one("band.better_option", [subject, at, below], _link(band="2.4", channel=6, freq=2437))
    assert r.cls == "available"
    assert [o["ap"] for o in r.value["options"]] == ["bb"]
    r = _one("band.better_option", [subject, below], _link(band="2.4", channel=6, freq=2437))
    assert r.cls == "none"


def test_weak_high_band_tradeoff_applies():
    """5 GHz at -76 (below -75) and an own 2.4 GHz BSS 10 dB stronger."""
    subject = _net("aa", signal=-76.0)
    low = _net("bb", band="2.4", channel=1, freq=2412, signal=-66.0)
    assert _one("band.weak_high_band_tradeoff", [subject, low], _link(signal=-76.0)).cls == "applies"
    low9 = _net("bb", band="2.4", channel=1, freq=2412, signal=-67.0)
    assert _one("band.weak_high_band_tradeoff", [subject, low9], _link(signal=-76.0)).cls == "no"


def test_stronger_same_band_uses_scan_signals_on_both_sides():
    """Scan: subject -75, other own -65 -> 10 dB. The link says -70; using it
    would make the gap 5 and hide the finding."""
    networks = [_net("aa", signal=-75.0), _net("bb", channel=40, freq=5200, signal=-65.0)]
    r = _one("own.stronger_same_band", networks, _link(signal=-70.0))
    assert r.cls == "stronger_available"
    assert r.value["delta_db"] == 10.0 and r.value["best"]["ap"] == "bb"


def test_all_weak_with_an_unmeasured_bss_is_unknown():
    networks = [_net("aa", signal=-75.0), _net("bb", channel=40, freq=5200, signal=None)]
    r = _one("own.all_weak", networks, None, picked_ssid="home")
    assert (r.status, r.reason) == ("unknown", "signal_unknown")
    networks[1] = _net("bb", channel=40, freq=5200, signal=-72.0)
    assert _one("own.all_weak", networks, None, picked_ssid="home").cls == "no"


def _card(*channels):
    return PhyBands(phy="phy9", index=9, bands=["5"], channels={"5": list(channels)})


def test_dfs_follows_the_card_when_it_lists_the_channel():
    """The card says 5260 has no radar flag (as a card outside the EU might);
    the range would have said DFS. The card wins, and says so."""
    networks = [_net("aa", channel=52, freq=5260), _net("bb", channel=36, freq=5180)]
    phy = _card(PhyChannel(freq_mhz=5260, channel=52, disabled=False, no_ir=False, radar=False))
    rows = _one("channel.dfs", networks, _link(channel=52, freq=5260), phy=phy).value["bss"]
    assert [(r["ap"], r["dfs"], r["basis"]) for r in rows] == [
        ("aa", False, "adapter_flags"),
        ("bb", False, "range_52_144"),  # 5180 is not in this card's list
    ]
    rows = _one("channel.dfs", networks, _link(channel=52, freq=5260)).value["bss"]
    assert [(r["ap"], r["dfs"], r["basis"]) for r in rows] == [
        ("aa", True, "range_52_144"),
        ("bb", False, "range_52_144"),
    ]


# --- the legacy class ----------------------------------------------------------


def test_legacy_on_a_legacy_rates_bss():
    """F1's scan has one 2.4 GHz BSS on ch 1 (2412) that advertises only
    Supported rates. A synthetic link to it makes it the subject."""
    networks, _ = scan_and_link("F1")
    legacy = [n for n in networks if (n.generation_basis or {}).get("ie") == "legacy-rates"]
    assert len(legacy) == 1 and (legacy[0].band, legacy[0].channel) == ("2.4", 1)
    target = legacy[0]
    link = Link(connected=True, bssid=target.bssid, ssid=target.ssid, band="2.4", channel=1,
                freq_mhz=2412, signal_dbm=target.signal_dbm)
    r = evaluate_scan(networks, link).results["generation.connected"]
    assert (r.cls, r.value["generation"]) == ("legacy", None)


def test_no_generation_ie_stays_unknown():
    bss = _net(generation=None, generation_basis={"ie": "no-generation-ie", "ignored": None})
    r = _one("generation.connected", [bss], _link())
    assert (r.status, r.reason) == ("unknown", "generation_unknown")


# --- the other links of the same connection -----------------------------------------


_OWN_MLD, _OTHER_MLD = "m1", "m2"
_ALTERNATIVE_RULES = {
    # rule -> (band of the connected BSS, the best other own BSS in its value, class with and without it)
    "band.better_option": ("2.4", lambda v: v["options"][0] if v["options"] else None, "available", "none"),
    "band.weak_high_band_tradeoff": ("5", lambda v: v["best_2_4"], "applies", "no"),
    "own.stronger_same_band": ("5", lambda v: v["best"], "stronger_available", "no"),
    "own.stronger_other_band": ("5", lambda v: v["best"], "note", "no"),
}


@pytest.mark.parametrize("rule", sorted(_ALTERNATIVE_RULES))
def test_a_link_of_the_same_connection_is_not_an_option(rule):
    band, best, found, none = _ALTERNATIVE_RULES[rule]
    where = {"2.4": {"band": "2.4", "channel": 1, "freq": 2412}, "5": {"band": "5", "channel": 36, "freq": 5180}}
    other_band = band if rule == "own.stronger_same_band" else ("5" if band == "2.4" else "2.4")

    def run(mine, theirs):
        networks = [_net("aa", signal=-80.0, mld_address=mine, **where[band]),
                    _net("bb", signal=-50.0, mld_address=theirs, **where[other_band])]
        return _one(rule, networks, _link("aa", signal=-80.0, **where[band]))

    same = run(_OWN_MLD, _OWN_MLD)
    assert (same.cls, best(same.value)) == (none, None)
    # Another multi-link AP, one that is not multi-link, and two records
    # without an MLD address are options as before.
    for mine, theirs in ((_OWN_MLD, _OTHER_MLD), (_OWN_MLD, None), (None, _OTHER_MLD), (None, None)):
        r = run(mine, theirs)
        assert r.cls == found and best(r.value)["ap"] == "bb", (mine, theirs)


def test_a_link_of_the_same_connection_is_still_the_own_network():
    networks = [_net("aa", mld_address=_OWN_MLD), _net("bb", band="2.4", channel=1, freq=2412, mld_address=_OWN_MLD)]
    summary = _one("own.summary", networks, _link("aa")).value
    assert summary["bands_heard"] == ["2.4", "5"]
    assert _one("own.all_weak", networks, _link("aa")).value["count"] == 2
