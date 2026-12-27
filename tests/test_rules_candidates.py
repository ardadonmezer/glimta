"""channel.candidates and the 2.4 GHz plan tie-break.

The real-fixture expectations were computed by a separate script that
re-implements the scoring with plain channel arithmetic (no glimta.core.rules
import) and checked by hand; they are written here as literals.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.rules import evaluate_scan
from glimta.core.scanner.mock import MockScanner
from glimta.core.models.phy import PhyBands, PhyChannel
from glimta.core.scanner.phy_parser import parse_iw_phy
from test_rules_foundation import scan_and_link

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
PHY_PAIRED = FIXTURES / "ax210-ax56-iw-phy-paired.txt"
DENSE_24 = "wifi7-ap-scan-all-radios.txt"


def _phy(name):
    return {p.phy: p for p in parse_iw_phy(PHY_PAIRED.read_text(encoding="utf-8"))}[name]


def _short(cands):
    return [(c["channel"], tuple(c["block"]), tuple(c["score"])) for c in cands]


def _cand(results):
    return results["channel.candidates"].value


# --- real fixtures -------------------------------------------------------------


def test_f1_6ghz_160_with_the_ax210_flags():
    """F1: subject 6 GHz ch 85 at 160 MHz (block 65-93). phy0 allows 1-93 on
    6 GHz (24 channels, every one "no IR" - which does not exclude them), no
    radar. The only foreign 6 GHz BSS is the hidden 160 MHz one on ch 85 at
    -78: medium primary for every channel of 65-93. 1-29 and 33-61 are clean.
    Ch 85 is a PSC (5 + 5 x 16)."""
    networks, link = scan_and_link("F1")
    v = _cand(evaluate_scan(networks, link, phy=_phy("phy0")).results)
    assert v["basis"] == "adapter_flags"
    assert v["current"] == {"channel": 85, "width": 160, "score": [0, 1, 0]}
    assert _short(v["candidates"]) == [(1, (1, 29), (0, 0, 0)), (5, (1, 29), (0, 0, 0)),
                                       (9, (1, 29), (0, 0, 0))]
    assert v["dfs_candidates"] == []
    assert (v["change_worthwhile"], v["narrower_width_option"], v["psc"]) == (False, False, True)


def test_f2_5ghz_80_with_the_ax56_flags():
    """F2: subject 5 GHz ch 52 at 80 MHz. phy1: 36-64, 100-144, 149-165
    allowed; 52-144 radar. Main 80 MHz blocks: 36-48 and 149-161; 52-64,
    100-112, 116-128, 132-144 are DFS. Foreign: ch 36/80 at -80 covers all
    of 36-48 (medium primary); the 160 MHz BSSes on 100 (-51, -69, -75, -75)
    sit in 100-128. 52-64: only the touching ch 36 block - clean."""
    networks, link = scan_and_link("F2")
    v = _cand(evaluate_scan(networks, link, phy=_phy("phy1")).results)
    assert v["basis"] == "adapter_flags"
    assert v["current"] == {"channel": 52, "width": 80, "score": [0, 0, 0]}
    assert _short(v["candidates"]) == [(149, (149, 161), (0, 0, 0)), (153, (149, 161), (0, 0, 0)),
                                       (157, (149, 161), (0, 0, 0))]
    assert _short(v["dfs_candidates"]) == [(52, (52, 64), (0, 0, 0)), (56, (52, 64), (0, 0, 0)),
                                           (60, (52, 64), (0, 0, 0))]
    assert (v["change_worthwhile"], v["narrower_width_option"], v["psc"]) == (False, False, None)


def test_f3_24ghz_without_card_flags():
    """F3: 2.4 GHz ch 6, plan 1_6_11 -> candidates 1, 6, 11 in both
    regions. The hidden ch 6 BSS at -52 is strong on 6; ch 1 has no width.
    Best is clean, current has one strong -> worth a change."""
    networks, link = scan_and_link("F3")
    v = _cand(evaluate_scan(networks, link).results)
    assert v["basis"] == "none"
    assert v["current"] == {"channel": 6, "width": 20, "score": [1, 0, 0]}
    expected = [(1, (1, 1), (0, 0, 0)), (11, (11, 11), (0, 0, 0)), (6, (6, 6), (1, 0, 0))]
    assert {r: _short(v["candidates"][r]) for r in ("eu", "us")} == {"eu": expected, "us": expected}
    assert v["dfs_candidates"] == {"eu": [], "us": []}
    assert v["change_worthwhile"] == {"eu": True, "us": True}
    assert v["narrower_width_option"] == {"eu": False, "us": False}
    assert v["psc"] is None


def test_the_dense_24ghz_fixture_with_a_subject_on_channel_3():
    """wifi7-ap-scan-all-radios plus a synthetic subject on ch 3 (2412-2432). Foreign at >=
    -82 with a width: ch 1 at -79, -80; ch 6 at -73, -63, -68, -62; ch 10
    at -44 (2447-2467). Ch 1: 2 medium. Ch 6: 2 strong, 2 medium. Ch 11
    (2452-2472): the ch 10 one, strong. Ch 3 itself overlaps ch 1 and ch 6:
    2 strong, 4 medium."""
    scanner = MockScanner(scan_fixture=FIXTURES / DENSE_24)
    me = Network(bssid="02:00:00:00:00:01", ssid="synthetic-home", band="2.4", channel=3,
                 freq_mhz=2422, width_mhz=20, center_freq_mhz=2422, signal_dbm=-60.0)
    link = Link(connected=True, bssid=me.bssid, ssid=me.ssid, band="2.4", channel=3,
                freq_mhz=2422, signal_dbm=-60.0)
    r = evaluate_scan([*scanner.scan().networks, me], link).results
    v = _cand(r)
    assert v["current"] == {"channel": 3, "width": 20, "score": [2, 4, 0]}
    expected = [(1, (1, 1), (0, 2, 0)), (11, (11, 11), (1, 0, 0)), (6, (6, 6), (2, 2, 0))]
    assert _short(v["candidates"]["eu"]) == _short(v["candidates"]["us"]) == expected
    assert v["change_worthwhile"] == {"eu": True, "us": True}
    assert r["overlap.connected"].value["primary_foreign"] == 6


@pytest.mark.parametrize("key, phy", [("F1", "phy0"), ("F2", "phy1"), ("F3", None)])
def test_the_current_score_agrees_with_overlap(key, phy):
    networks, link = scan_and_link(key)
    r = evaluate_scan(networks, link, phy=_phy(phy) if phy else None).results
    strong, medium, _ = r["channel.candidates"].value["current"]["score"]
    assert strong + medium == r["overlap.connected"].value["primary_foreign"]


# --- synthetic -----------------------------------------------------------------


def _net(bssid, freq, width=20, center=None, signal=-70.0, ssid="other"):
    band = "2.4" if freq < 3000 else ("5" if freq < 5925 else "6")
    base = {"2.4": 2407, "5": 5000, "6": 5950}[band]
    return Network(bssid=bssid, ssid=ssid, band=band, channel=(freq - base) // 5, freq_mhz=freq,
                   width_mhz=width, center_freq_mhz=(center or freq) if width else None,
                   signal_dbm=signal)


def _run(freq, width, center, *others, phy=None):
    me = _net("me", freq, width, center, signal=-55.0, ssid="home")
    link = Link(connected=True, bssid="me", ssid="home", band=me.band, channel=me.channel,
                freq_mhz=freq, signal_dbm=-55.0)
    return evaluate_scan([me, *others], link, phy=phy).results["channel.candidates"]


def _card(band, spec):
    """spec: channel -> set of flags among {"disabled", "no_ir", "radar"}."""
    base = {"5": 5000, "6": 5950}[band]
    chans = [PhyChannel(freq_mhz=base + 5 * ch, channel=ch, disabled="disabled" in f,
                        no_ir="no_ir" in f, radar="radar" in f) for ch, f in spec.items()]
    return PhyBands(phy="phy9", index=9, bands=[band], channels={band: chans})


def test_an_all_disabled_band_has_no_candidates():
    card = _card("5", {ch: {"disabled"} for ch in (36, 40, 44, 48)})
    v = _run(5180, 20, None, phy=card).value
    assert (v["candidates"], v["dfs_candidates"], v["change_worthwhile"]) == ([], [], None)


def test_a_disabled_part_makes_the_block_unusable():
    card = _card("5", {36: set(), 40: set(), 44: set(), 48: {"disabled"}})
    v = _run(5180, 80, 5210, phy=card).value
    assert (v["candidates"], v["dfs_candidates"]) == ([], [])


def test_one_radar_part_moves_the_block_to_dfs():
    card = _card("5", {36: set(), 40: set(), 44: set(), 48: {"radar"}})
    v = _run(5180, 80, 5210, phy=card).value
    assert v["candidates"] == []
    assert [c["channel"] for c in v["dfs_candidates"]] == [36, 40, 44]


def test_a_no_ir_channel_stays_a_candidate():
    card = _card("5", {36: {"no_ir"}, 40: set()})
    v = _run(5200, 20, None, phy=card).value
    assert [c["channel"] for c in v["candidates"]] == [36, 40]


def test_a_320_mhz_subject_gets_both_320_sets():
    """Without flags: EU 6 GHz is 1-93, so 320-1 centre 31 (1-61) and 320-2
    centre 63 (33-93) fit; the US set adds 95, 127, 159, 191."""
    v = _run(5955, 320, 6105).value                     # ch 1, centre 6105 (ch 31)
    assert {tuple(c["block"]) for c in v["candidates"]["eu"]} <= {(1, 61), (33, 93)}
    assert v["candidates"]["eu"][0]["block"] == [1, 61]
    card = _card("6", {ch: set() for ch in range(1, 234, 4)})
    v = _run(5955, 320, 6105, _net("x", 5955, 320, 6105), phy=card).value
    # The foreign copy of the subject's block pushes 1-61 and 33-93 down; the
    # clean blocks are 65-125 (centre 95) and up. Lowest clean channel: 65.
    assert v["candidates"][0] == {"channel": 65, "block": [65, 125], "score": [0, 0, 0]}


def test_a_tie_goes_to_the_lower_channel():
    v = _run(5180, 20, None).value                      # nothing foreign: all (0,0,0)
    assert [c["channel"] for c in v["candidates"]["eu"]] == [36, 40, 44]


@pytest.mark.parametrize("n_medium, worthwhile", [(3, True), (2, False)])
def test_change_worthwhile_on_medium(n_medium, worthwhile):
    """Equal strong (0); the best is clean, the current has n medium on its
    primary: worth it at 3 fewer, not at 2."""
    others = [_net(f"m{i}", 5180, signal=-75.0) for i in range(n_medium)]
    v = _run(5180, 20, None, *others).value
    assert v["current"]["score"] == [0, n_medium, 0]
    assert v["change_worthwhile"]["eu"] is worthwhile


def test_change_worthwhile_when_a_strong_is_removed():
    v = _run(5180, 20, None, _net("s", 5180, signal=-60.0)).value
    assert v["current"]["score"] == [1, 0, 0]
    assert v["change_worthwhile"]["eu"] is True


def test_narrower_width_option():
    """40 MHz subject. The card allows 36-44, 48 disabled: the only 40 MHz
    block is 36-40, and both its channels carry a foreign BSS. At 20 MHz, 44
    is allowed and clean."""
    card = _card("5", {36: set(), 40: set(), 44: set(), 48: {"disabled"}})
    busy = [_net("a", 5180), _net("b", 5200)]
    v = _run(5180, 40, 5190, *busy, phy=card).value
    assert v["narrower_width_option"] is True
    # With 48 allowed, 44-48 is a clean 40 MHz block: no narrower option needed.
    card = _card("5", {36: set(), 40: set(), 44: set(), 48: set()})
    v = _run(5180, 40, 5190, *busy, phy=card).value
    assert v["narrower_width_option"] is False


def test_narrower_width_when_every_block_is_busy_on_a_secondary_part():
    """80 MHz subject on 36 without card flags: the only 80 MHz block is
    36-48. A foreign 20 MHz BSS on 48 leaves 36, 40 and 44 with a clean
    primary but a busy secondary part - not clean. The 40 MHz block 36-40
    is clean."""
    v = _run(5180, 80, 5210, _net("x", 5240)).value
    assert [tuple(c["score"]) for c in v["candidates"]["eu"]] == [(0, 0, 1), (0, 0, 1), (0, 0, 1)]
    assert v["narrower_width_option"] == {"eu": True, "us": True}


@pytest.mark.parametrize("freq, psc", [(6135, True), (6155, False)])   # ch 37, ch 41
def test_psc_on_6ghz(freq, psc):
    assert _run(freq, 20, None).value["psc"] is psc


# --- plan.channel_24 tie-break ----------------------------------------------------


def _plan(*channels):
    me = _net("me", 2437, ssid="home", signal=-55.0)
    link = Link(connected=True, bssid="me", ssid="home", band="2.4", channel=6, freq_mhz=2437,
                signal_dbm=-55.0)
    others = [_net(f"n{i}", 2407 + 5 * ch) for i, ch in enumerate(channels)]
    return evaluate_scan([me, *others], link).results["plan.channel_24"]


def test_both_plans_fit_and_5_9_13_is_heavier():
    # 10 foreign: 6 on ch 1, 3 on 5/9/13, 1 on 6. {1,6,11}: 7/10, {1,5,9,13}: 9/10.
    r = _plan(1, 1, 1, 1, 1, 1, 5, 9, 13, 6)
    assert r.cls == "1_5_9_13"


def test_both_plans_fit_and_they_tie():
    # 8 foreign: 6 on ch 1, 1 on 5, 1 on 11. Both shares 7/8; {6,11} 1 = {5,9,13} 1.
    r = _plan(1, 1, 1, 1, 1, 1, 5, 11)
    assert r.cls == "1_6_11"
