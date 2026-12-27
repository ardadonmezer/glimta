"""glimta.core.rates: from a link rate to the MCS, streams, guard interval and
width - only when exactly one combination fits.

What is held here:
- the formula gives the published rates of the 802.11n, ac, ax and be rate
  tables, and the rates iw printed in the recorded fixtures;
- the answer rules, with synthetic rates: one candidate, several, none, the
  width and stream limits and their missing-limit rules, the 0.1 Mbps edge,
  the vht combinations the standard marks not valid, dual carrier modulation,
  and a kind whose answers are not given;
- the answers for eht rates measured on a real link;
- a legacy rate gets no answer, and a whole number is read both as it stands
  and as a rate cut to whole Mbps, the combinations of both counted together;
- the module stands alone: it imports nothing from the package, and nothing
  in the package imports it.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import math
import re
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

import pytest

from fixture_files import FIXTURES
from glimta.core import rates
from glimta.core.rates import (
    LEGACY_MBPS,
    MARKS,
    PHY_KINDS,
    STATUSES,
    TOLERANCE_MBPS,
    VERIFIED_PHY,
    Candidate,
    RateAnswer,
    candidates,
    rate,
    resolve,
)
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.station_parser import parse_station_dump

ROOT = Path(__file__).resolve().parents[1]
GLIMTA = ROOT / "glimta"
MODULE = GLIMTA / "core" / "rates.py"
MODULE_NAME = "glimta.core.rates"


def _values(answer: RateAnswer) -> tuple:
    return (answer.mcs, answer.nss, answer.width_mhz, answer.gi_ns, answer.dcm)


def _keys(found: list[Candidate]) -> set[tuple]:
    return {(c.mcs, c.nss, c.width_mhz, c.gi_ns, c.dcm) for c in found}


def _rows(phy: str, max_width: int) -> list[tuple]:
    """Every combination of the kind's tables with at most two streams and a
    width not above the limit."""
    return [row for row in rates._combinations(phy, True) if row[1] <= 2 and row[2] <= max_width]


def _is_legacy(mbps) -> bool:
    return any(abs(mbps - legacy) <= TOLERANCE_MBPS for legacy in LEGACY_MBPS)


# --- the published rates ------------------------------------------------------

#: The rate tables of 802.11n (ht), 802.11ac (vht), 802.11ax (he) and 802.11be
#: (eht) as they are published, rounded to 0.1 Mbps. One row: kind, MCS of one
#: stream, streams, width in MHz, guard interval in ns, Mbps.
PUBLISHED = """
ht 0 1 20 800 6.5
ht 0 1 20 400 7.2
ht 0 1 40 800 13.5
ht 0 1 40 400 15.0
ht 1 1 20 800 13.0
ht 1 1 20 400 14.4
ht 1 1 40 800 27.0
ht 1 1 40 400 30.0
ht 2 1 20 800 19.5
ht 2 1 20 400 21.7
ht 2 1 40 800 40.5
ht 2 1 40 400 45.0
ht 3 1 20 800 26.0
ht 3 1 20 400 28.9
ht 3 1 40 800 54.0
ht 3 1 40 400 60.0
ht 4 1 20 800 39.0
ht 4 1 20 400 43.3
ht 4 1 40 800 81.0
ht 4 1 40 400 90.0
ht 5 1 20 800 52.0
ht 5 1 20 400 57.8
ht 5 1 40 800 108.0
ht 5 1 40 400 120.0
ht 6 1 20 800 58.5
ht 6 1 20 400 65.0
ht 6 1 40 800 121.5
ht 6 1 40 400 135.0
ht 7 1 20 800 65.0
ht 7 1 20 400 72.2
ht 7 1 40 800 135.0
ht 7 1 40 400 150.0
ht 7 2 20 800 130.0
ht 7 2 20 400 144.4
ht 7 2 40 800 270.0
ht 7 2 40 400 300.0
ht 7 3 20 800 195.0
ht 7 3 20 400 216.7
ht 7 3 40 800 405.0
ht 7 3 40 400 450.0
ht 7 4 20 800 260.0
ht 7 4 20 400 288.9
ht 7 4 40 800 540.0
ht 7 4 40 400 600.0
vht 0 1 80 800 29.3
vht 0 1 80 400 32.5
vht 1 1 80 800 58.5
vht 1 1 80 400 65.0
vht 2 1 80 800 87.8
vht 2 1 80 400 97.5
vht 3 1 80 800 117.0
vht 3 1 80 400 130.0
vht 4 1 80 800 175.5
vht 4 1 80 400 195.0
vht 5 1 80 800 234.0
vht 5 1 80 400 260.0
vht 6 1 80 800 263.3
vht 6 1 80 400 292.5
vht 7 1 80 800 292.5
vht 7 1 80 400 325.0
vht 8 1 80 800 351.0
vht 8 1 80 400 390.0
vht 9 1 80 800 390.0
vht 9 1 80 400 433.3
vht 8 1 20 800 78.0
vht 8 1 20 400 86.7
vht 9 1 40 800 180.0
vht 9 1 40 400 200.0
vht 9 2 80 400 866.7
vht 9 1 160 400 866.7
vht 9 2 160 400 1733.3
vht 9 3 80 400 1300.0
he 0 1 20 800 8.6
he 1 1 20 800 17.2
he 2 1 20 800 25.8
he 3 1 20 800 34.4
he 4 1 20 800 51.6
he 5 1 20 800 68.8
he 6 1 20 800 77.4
he 7 1 20 800 86.0
he 8 1 20 800 103.2
he 9 1 20 800 114.7
he 10 1 20 800 129.0
he 11 1 20 800 143.4
he 11 1 20 1600 135.4
he 11 1 20 3200 121.9
he 11 1 40 800 286.8
he 0 1 80 800 36.0
he 7 1 80 800 360.3
he 9 1 80 800 480.4
he 11 1 80 800 600.5
he 11 1 80 3200 510.4
he 11 2 80 800 1201.0
he 11 2 160 800 2402.0
eht 13 1 20 800 172.1
eht 12 1 20 800 154.9
eht 13 1 80 800 720.6
eht 13 1 160 800 1441.2
eht 13 1 320 800 2882.4
eht 13 2 320 800 5764.7
"""


def _published() -> list[tuple]:
    rows = []
    for line in PUBLISHED.split("\n"):
        if line.strip():
            phy, per_stream, nss, width, gi, mbps = line.split()
            rows.append((phy, int(per_stream), int(nss), int(width), int(gi), mbps))
    return rows


def test_the_published_table_is_whole():
    rows = _published()
    per_kind = {phy: sum(1 for row in rows if row[0] == phy) for phy in PHY_KINDS}
    assert per_kind == {"ht": 44, "vht": 28, "he": 22, "eht": 6}
    assert len(set(row[:5] for row in rows)) == len(rows) == 100


@pytest.mark.parametrize(
    "phy, per_stream, nss, width, gi, mbps", _published(),
    ids=[f"{r[0]}-mcs{r[1]}-nss{r[2]}-{r[3]}mhz-gi{r[4]}" for r in _published()])
def test_the_formula_gives_the_published_rate(phy, per_stream, nss, width, gi, mbps):
    mcs = per_stream + 8 * (nss - 1) if phy == "ht" else per_stream
    assert abs(rate(phy, mcs, nss, width, gi) - Fraction(mbps)) <= Fraction(1, 20)


# --- the recorded texts -------------------------------------------------------

def _recorded_files() -> list[Path]:
    """The files fixtures/recorded.list names: a name in fixtures/, or a path
    from the repository root."""
    paths = []
    for line in (FIXTURES / "recorded.list").read_text(encoding="utf-8").splitlines():
        entry = line.strip()
        if entry and not entry.startswith("#"):
            paths.append(ROOT / entry if "/" in entry else FIXTURES / entry)
    return paths


def _recorded_bitrates() -> list:
    """Every rate line the repository's link and station parsers read in a
    recorded file."""
    found = []
    for path in _recorded_files():
        text = path.read_text(encoding="utf-8")
        link = parse_link(text)
        if link.connected:
            found += [link.rx, link.tx]
        for station in parse_station_dump(text):
            found += [station.tx_bitrate, station.rx_bitrate]
    return [bitrate for bitrate in found if bitrate.raw is not None]


_KIND = re.compile(r"\b(EHT|HE|VHT)-MCS\b")
_HE_GI = re.compile(r"\b(?:HE|EHT)-GI (\d)\b")


#: The guard intervals of each kind, in ns.
_GUARD_INTERVALS = {"ht": (800, 400), "vht": (800, 400), "he": (800, 1600, 3200), "eht": (800, 1600, 3200)}


def _stated(bitrate):
    """(kind, mbps, mcs, streams, width, guard interval, dcm) a recorded rate
    text states, or None when it states no MCS, streams or width.

    iw prints a width only above 20 MHz, so a missing width is 20 MHz. For ht
    and vht, "short GI" is the 400 ns guard interval; its absence is not taken
    as the 800 ns one (the link model's own rule), so the guard interval is
    then None: not stated. he and eht print it as an index (0, 1, 2 for 800,
    1600, 3200 ns).
    """
    raw = bitrate.raw
    if bitrate.mcs is None or bitrate.mbps is None or "RU-ALLOC" in raw:
        return None
    kind = _KIND.search(raw)
    phy = kind.group(1).lower() if kind else "ht"
    nss = bitrate.mcs // 8 + 1 if phy == "ht" else bitrate.nss
    if bitrate.width_mhz is not None:
        width = bitrate.width_mhz
    elif "MHz" in raw:
        return None  # a width the parser did not read
    else:
        width = 20
    if phy in ("ht", "vht"):
        gi = 400 if bitrate.short_gi else None
    else:
        index = _HE_GI.search(raw)
        gi = {"0": 800, "1": 1600, "2": 3200}.get(index.group(1)) if index else None
    dcm = (phy == "he" and "HE-DCM 1" in raw) or (phy == "eht" and bitrate.mcs == 15)
    if nss is None:
        return None
    return phy, Fraction(repr(bitrate.mbps)), bitrate.mcs, nss, width, gi, dcm


_RECORDED = [stated for stated in map(_stated, _recorded_bitrates()) if stated is not None]


def test_the_recorded_texts_are_found():
    """Guards the tests below: an empty list would make them pass."""
    assert len(_RECORDED) > 10
    assert {phy for phy, *_ in _RECORDED} >= {"ht", "vht", "he"}
    assert sum(1 for stated in _RECORDED if stated[5] is not None) > 10


#: ht and vht rates as iw prints them are the formula rounded to 0.1 Mbps;
#: he and eht rates can lie up to 0.1 Mbps from it (a recording prints 960.7
#: for 960.78).
_PRINTED_WITHIN = {"ht": Fraction(1, 20), "vht": Fraction(1, 20), "he": TOLERANCE_MBPS, "eht": TOLERANCE_MBPS}


@pytest.mark.parametrize("stated", _RECORDED, ids=[f"text{i:02d}" for i in range(len(_RECORDED))])
def test_the_formula_gives_the_recorded_rate(stated):
    """Where the text states the guard interval, the formula at it gives the
    text's rate; where it does not, the formula at one of the kind's guard
    intervals does."""
    phy, mbps, mcs, nss, width, gi, dcm = stated
    within = _PRINTED_WITHIN[phy]
    if gi is not None:
        assert abs(rate(phy, mcs, nss, width, gi, dcm) - mbps) <= within
    else:
        assert any(abs(rate(phy, mcs, nss, width, g, dcm) - mbps) <= within for g in _GUARD_INTERVALS[phy])


@pytest.mark.parametrize("stated", _RECORDED, ids=[f"text{i:02d}" for i in range(len(_RECORDED))])
def test_a_single_answer_is_the_recorded_one(stated):
    """With the text's own width and streams as the limits, the text's
    combination is a candidate, and a single answer is that combination (the
    guard interval compared where the text states it)."""
    phy, mbps, mcs, nss, width, gi, dcm = stated
    found = _keys(candidates(phy, mbps, width, nss))
    stated_gis = _GUARD_INTERVALS[phy] if gi is None else (gi,)
    assert any((mcs, nss, width, g, dcm) in found for g in stated_gis)
    answer = resolve(phy, mbps, width, nss, nss, unverified_for_measurement=True)
    assert answer.status in ("single", "several")
    if answer.status == "single":
        assert (answer.mcs, answer.nss, answer.width_mhz, answer.dcm) == (mcs, nss, width, dcm)
        assert answer.gi_ns in stated_gis
        assert answer.mark == "approximate"


# --- one, several, none -------------------------------------------------------

def test_one_candidate_is_a_single_answer_with_the_mark():
    answer = resolve("ht", 6.5, None, None, None)
    assert answer == RateAnswer("single", 0, 1, 20, 800, False, "approximate")
    assert answer.mark in MARKS


def test_two_candidates_give_no_value():
    """65.0 Mbps is ht MCS 6 with the short guard interval and MCS 7 with the
    long one."""
    assert _keys(candidates("ht", 65.0, 20, 1)) == {(6, 1, 20, 400, False), (7, 1, 20, 800, False)}
    assert resolve("ht", 65.0, 20, 1, 1) == RateAnswer("several")


def test_no_candidate_gives_no_value():
    assert candidates("ht", 1.0) == []
    assert resolve("ht", 1.0, None, None, None) == RateAnswer("none")


def test_the_mark_list_is_closed_and_only_approximate_is_given():
    assert MARKS == ("measured", "calculated", "approximate")
    for args in (("ht", 6.5, None, None, None), ("vht", 866.7, 80, None, None), ("he", 4.3, 20, 1, 1)):
        answer = resolve(*args)
        assert (answer.status, answer.mark) == ("single", "approximate")


def test_the_status_list_is_closed():
    assert STATUSES == ("single", "several", "none", "unverified")


# --- the limits ---------------------------------------------------------------

#: 866.7 Mbps: vht MCS 9, short guard interval, 2 streams at 80 MHz or one
#: stream at 160 MHz.
_TWO_STREAMS_80 = (9, 2, 80, 400, False)
_ONE_STREAM_160 = (9, 1, 160, 400, False)


def test_the_two_vht_candidates_without_limits():
    assert _keys(candidates("vht", 866.7)) == {_TWO_STREAMS_80, _ONE_STREAM_160}
    assert resolve("vht", 866.7, None, None, None).status == "several"


def test_the_width_limit_removes_a_candidate():
    assert _values(resolve("vht", 866.7, 80, None, None)) == _TWO_STREAMS_80
    assert resolve("vht", 866.7, 160, None, None).status == "several"
    assert resolve("vht", 866.7, 40, None, None).status == "none"


def test_the_stream_limit_removes_a_candidate():
    assert _values(resolve("vht", 866.7, None, 1, 1)) == _ONE_STREAM_160
    assert resolve("vht", 866.7, None, 2, 2).status == "several"


@pytest.mark.parametrize("card_nss, ap_nss, expected", [
    (1, None, _ONE_STREAM_160),    # the access point's count missing: the card's
    (None, 1, _ONE_STREAM_160),    # the card's count missing: the access point's
    (2, 1, _ONE_STREAM_160),       # both: the smaller
    (1, 2, _ONE_STREAM_160),
    (None, None, None),            # both missing: no stream limit
    (4, 2, None),
])
def test_the_stream_limit_is_the_smaller_count(card_nss, ap_nss, expected):
    answer = resolve("vht", 866.7, None, card_nss, ap_nss)
    if expected is None:
        assert answer.status == "several"
    else:
        assert _values(answer) == expected


def test_no_width_is_no_width_limit():
    assert _values(resolve("vht", 866.7, None, 1, None)) == _ONE_STREAM_160
    assert resolve("vht", 866.7, 80, 1, None).status == "none"


# --- the tolerance ------------------------------------------------------------

def test_the_tolerance_is_a_tenth_of_a_megabit():
    assert TOLERANCE_MBPS == Fraction(1, 10)


@pytest.mark.parametrize("mbps, fits", [
    (6.5, True), (6.6, True), (6.4, True), (Fraction(66, 10), True),
    (6.61, False), (6.39, False), (Fraction(661, 100), False),
])
def test_the_tolerance_edge(mbps, fits):
    """ht 6.5 Mbps (MCS 0, 20 MHz, 800 ns) is the only rate near: 0.1 Mbps
    away fits, 0.11 does not."""
    answer = resolve("ht", mbps, 20, 1, 1)
    if fits:
        assert _values(answer) == (0, 1, 20, 800, False)
    else:
        assert answer == RateAnswer("none")


# --- the vht combinations the standard marks not valid ------------------------

_VHT_NOT_VALID = [
    (20, 9, 1), (20, 9, 2), (20, 9, 4), (20, 9, 5), (20, 9, 7), (20, 9, 8),
    (80, 6, 3), (80, 6, 7), (80, 9, 6),
    (160, 9, 3),
]
_VHT_SUBCARRIERS = {20: 52, 80: 234, 160: 468}
_VHT_BITS = {6: 6 * Fraction(3, 4), 9: 8 * Fraction(5, 6)}
_VHT_SYMBOL_US = {800: Fraction(4), 400: Fraction(18, 5)}


@pytest.mark.parametrize("width, mcs, nss", _VHT_NOT_VALID,
                         ids=[f"{w}mhz-mcs{m}-nss{n}" for w, m, n in _VHT_NOT_VALID])
def test_a_vht_combination_marked_not_valid_is_absent(width, mcs, nss):
    for gi, symbol in _VHT_SYMBOL_US.items():
        would_be = _VHT_SUBCARRIERS[width] * _VHT_BITS[mcs] * nss / symbol
        found = candidates("vht", would_be, dcm=False)
        assert not any((c.mcs, c.nss, c.width_mhz) == (mcs, nss, width) for c in found)
        with pytest.raises(ValueError):
            rate("vht", mcs, nss, width, gi)


@pytest.mark.parametrize("width, mcs, nss", [(20, 9, 3), (20, 9, 6), (80, 6, 2), (80, 9, 5), (160, 9, 2)])
def test_a_valid_neighbour_is_present(width, mcs, nss):
    """The control for the test above: the same arithmetic finds a valid one."""
    would_be = _VHT_SUBCARRIERS[width] * _VHT_BITS[mcs] * nss / _VHT_SYMBOL_US[800]
    assert (mcs, nss, width, 800, False) in _keys(candidates("vht", would_be))


# --- dual carrier modulation --------------------------------------------------

def test_dcm_on_finds_the_half_rate():
    """4.3 Mbps is he MCS 0 with dual carrier modulation, 20 MHz, 800 ns."""
    assert _values(resolve("he", 4.3, 20, 1, 1)) == (0, 1, 20, 800, True)
    assert resolve("he", 4.3, 20, 1, 1, dcm=False) == RateAnswer("none")


def test_dcm_on_can_only_add_candidates():
    """8.6 Mbps is he MCS 0, and MCS 1 halved: one answer without dual carrier
    modulation, several with it."""
    assert _values(resolve("he", 8.6, 20, 1, 1, dcm=False)) == (0, 1, 20, 800, False)
    assert resolve("he", 8.6, 20, 1, 1).status == "several"
    assert _keys(candidates("he", 8.6, 20, 1, dcm=False)) < _keys(candidates("he", 8.6, 20, 1))


def test_dcm_is_on_by_default():
    assert _keys(candidates("he", 8.6, 20, 1)) == _keys(candidates("he", 8.6, 20, 1, dcm=True))
    assert resolve("he", 8.6, 20, 1, 1) == resolve("he", 8.6, 20, 1, 1, dcm=True)


def test_he_dcm_rows_are_mcs_0_1_3_4_with_at_most_two_streams():
    rows = set()
    for mcs in range(12):
        for nss in range(1, 9):
            try:
                halved = rate("he", mcs, nss, 20, 800, True)
            except ValueError:
                continue
            assert halved == rate("he", mcs, nss, 20, 800) / 2
            assert (mcs, nss, 20, 800, True) in _keys(candidates("he", halved, 20))
            rows.add((mcs, nss))
    assert rows == {(mcs, nss) for mcs in (0, 1, 3, 4) for nss in (1, 2)}


def test_eht_mcs_15_is_half_of_mcs_0():
    assert rate("eht", 15, 1, 80, 800, True) == rate("eht", 0, 1, 80, 800) / 2
    assert (15, 1, 20, 800, True) in _keys(candidates("eht", 4.3, 20, 1))
    assert (15, 1, 20, 800, True) not in _keys(candidates("eht", 4.3, 20, 1, dcm=False))
    for args in ((15, 1, 20, 800, False), (15, 2, 20, 800, True), (13, 1, 20, 800, True)):
        with pytest.raises(ValueError):
            rate("eht", *args)


def test_no_dcm_for_ht_and_vht():
    for phy in ("ht", "vht"):
        with pytest.raises(ValueError):
            rate(phy, 0, 1, 20, 800, True)


# --- a kind that is not answered ------------------------------------------------

#: Every kind is in the list now, so the tests of a kind outside it take eht out
#: for the length of the test.
_WITHOUT_EHT = tuple(phy for phy in VERIFIED_PHY if phy != "eht")


def test_the_verified_kinds_are_pinned():
    """Opening another kind is a deliberate change of VERIFIED_PHY and of
    this line."""
    assert VERIFIED_PHY == ("ht", "vht", "he", "eht")
    assert PHY_KINDS == ("ht", "vht", "he", "eht")


@pytest.mark.parametrize("mbps, ap_width, nss", [(5764.7, 320, 2), (1.0, None, None), (4.3, 20, 1)])
def test_a_kind_outside_the_list_answers_unverified(monkeypatch, mbps, ap_width, nss):
    monkeypatch.setattr(rates, "VERIFIED_PHY", _WITHOUT_EHT)
    assert resolve("eht", mbps, ap_width, nss, nss) == RateAnswer("unverified")


def test_a_kind_outside_the_list_resolves_for_measurement(monkeypatch):
    """5764.7 Mbps: eht MCS 13, 2 streams, 320 MHz, 800 ns (published). The
    keyword is what lifts the status."""
    monkeypatch.setattr(rates, "VERIFIED_PHY", _WITHOUT_EHT)
    assert resolve("eht", 5764.7, 320, 2, 2) == RateAnswer("unverified")
    answer = resolve("eht", 5764.7, 320, 2, 2, unverified_for_measurement=True)
    assert answer == RateAnswer("single", 13, 2, 320, 800, False, "approximate")
    assert resolve("eht", 1.0, None, None, None, unverified_for_measurement=True) == RateAnswer("none")


def test_the_measurement_switch_is_keyword_only():
    with pytest.raises(TypeError):
        resolve("eht", 5764.7, 320, 2, 2, True, True)


# --- eht rates measured on a real link -------------------------------------------

# The rates below, and the combination each was sent with, were measured on a
# real link. The card has two streams; the access point's count is not given.

@pytest.mark.parametrize("mbps, mcs, nss, gi", [
    (8.6, 0, 1, 800), (25.8, 2, 1, 800), (77.4, 6, 1, 800), (86.0, 7, 1, 800),
    (114.7, 9, 1, 800), (137.6, 5, 2, 800), (116.9, 5, 2, 3200),
])
def test_a_measured_eht_rate_with_one_candidate(mbps, mcs, nss, gi):
    assert resolve("eht", mbps, 20, 2, None) == RateAnswer("single", mcs, nss, 20, gi, False, "approximate")


#: Rate, and the measured (MCS, streams, guard interval) of it: one or two.
_MEASURED_SEVERAL = [
    (17.2, {(0, 2, 800), (1, 1, 800)}),
    (34.4, {(1, 2, 800), (3, 1, 800)}),
    (51.6, {(2, 2, 800), (4, 1, 800)}),
    (68.8, {(3, 2, 800), (5, 1, 800)}),
    (103.2, {(4, 2, 800), (8, 1, 800)}),
    (154.8, {(6, 2, 800)}),
    (172.0, {(7, 2, 800)}),
    (29.2, {(1, 2, 3200)}),
    (58.5, {(3, 2, 3200)}),
]


@pytest.mark.parametrize("mbps, measured", _MEASURED_SEVERAL, ids=[str(mbps) for mbps, _ in _MEASURED_SEVERAL])
def test_a_measured_eht_rate_with_several_candidates(mbps, measured):
    """No value is given, and what was measured is among the candidates."""
    assert resolve("eht", mbps, 20, 2, None) == RateAnswer("several")
    assert {(mcs, nss, 20, gi, False) for mcs, nss, gi in measured} <= _keys(candidates("eht", mbps, 20, 2))


def test_the_measured_eht_rate_at_80_mhz():
    """One answer at the width it was measured with; a wider limit lets a
    second candidate in."""
    assert resolve("eht", 960.7, 80, 2, None) == RateAnswer("single", 9, 2, 80, 800, False, "approximate")
    assert resolve("eht", 960.7, 160, 2, None) == RateAnswer("several")


def test_a_wider_limit_lets_the_dual_carrier_row_in():
    """8.6 Mbps is one answer at 20 MHz (above); eht MCS 15 at 40 MHz gives the
    same rate."""
    assert resolve("eht", 8.6, 320, 2, None) == RateAnswer("several")


@pytest.mark.parametrize("phy, mbps, max_width, measured", [
    ("eht", 116.9, 20, (5, 2, 20, 3200, False)),
    ("he", 122.4, 160, (1, 1, 160, 3200, False)),
    ("vht", 195.1, 80, (2, 2, 80, 400, False)),
    ("vht", 585.1, 80, (6, 2, 80, 400, False)),
], ids=["eht-116.9", "he-122.4", "vht-195.1", "vht-585.1"])
def test_a_measured_rate_on_the_tolerance_edge_is_a_candidate(phy, mbps, max_width, measured):
    """These lie exactly 0.1 Mbps from the formula."""
    assert abs(rate(phy, *measured) - Fraction(repr(mbps))) == TOLERANCE_MBPS
    assert measured in _keys(candidates(phy, mbps, max_width, 2))


# --- legacy rates ---------------------------------------------------------------

@pytest.mark.parametrize("phy", PHY_KINDS)
@pytest.mark.parametrize("mbps", [1, 2, 5.5, 6, 9, 11, 12, 18, 24, 36, 48, 54])
def test_a_legacy_rate_gets_no_answer(mbps, phy):
    answer = resolve(phy, mbps, 80, 2, None)
    assert answer == RateAnswer("none")
    assert _values(answer) == (None, None, None, None, None)


@pytest.mark.parametrize("mbps, phy, max_width", [
    (54, "ht", 40), (54, "vht", 40), (36, "eht", 80), (18, "he", 160), (18, "eht", 160),
])
def test_a_legacy_rate_gets_no_answer_where_a_combination_has_it(mbps, phy, max_width):
    """The tables hold a combination, so it is the legacy rule that says no."""
    assert candidates(phy, mbps, max_width, 2) != []
    assert resolve(phy, mbps, max_width, 2, None) == RateAnswer("none")


@pytest.mark.parametrize("phy, mbps, status, among", [
    ("ht", 6.5, "single", (0, 1, 20, 800, False)),
    ("eht", 58.5, "several", (3, 2, 20, 3200, False)),
    ("ht", 13.0, "several", (1, 1, 20, 800, False)),
])
def test_a_rate_that_is_no_legacy_rate_is_resolved(phy, mbps, status, among):
    answer = resolve(phy, mbps, 20, 2, None)
    assert (answer.status, answer.cut) == (status, False)
    assert among in _keys(candidates(phy, mbps, 20, 2))
    assert _values(answer) == (among if status == "single" else (None, None, None, None, None))


# --- rates cut to whole Mbps -----------------------------------------------------

# eht rates of a card with two streams. The ones above 400 Mbps are as a driver
# that reports whole Mbps gave them; the others were measured with a fraction,
# and with their true combination, and are cut by hand here.

#: Rate, width limit, and the one combination.
_CUT_SINGLE = [
    (1441, 80, (13, 2, 80, 800, False)),
    (25, 20, (2, 1, 20, 800, False)),
    (77, 20, (6, 1, 20, 800, False)),
    (114, 20, (9, 1, 20, 800, False)),
    (137, 20, (5, 2, 20, 800, False)),
]

#: Rate, width limit, and combinations that are among the cut candidates.
_CUT_SEVERAL = [
    (1441, 160, set()),
    (1441, 320, set()),
    (720, 80, {(13, 1, 80, 800, False), (7, 2, 80, 800, False)}),
    (432, 80, {(8, 1, 80, 800, False), (4, 2, 80, 800, False)}),
    (17, 20, {(0, 2, 20, 800, False), (1, 1, 20, 800, False)}),
    (103, 20, {(4, 2, 20, 800, False), (8, 1, 20, 800, False)}),
    (8, 20, {(0, 1, 20, 800, False), (0, 1, 20, 1600, False)}),  # two guard intervals, one whole number
]

#: Rate and width limit. 116: the exact rate is 117.0, and one written a little
#: too low before the cut is lost.
_CUT_NONE = [(1441, 40), (116, 20)]

#: Rate, width limit, and the one combination, which lies within the tolerance.
_TABLE_RATE = [(86.0, 20, (7, 1, 20, 800, False)), (1441.2, 80, (13, 2, 80, 800, False))]


@pytest.mark.parametrize("mbps, max_width, combination", _CUT_SINGLE, ids=[f"{r[0]}-{r[1]}" for r in _CUT_SINGLE])
def test_a_cut_rate_with_one_combination(mbps, max_width, combination):
    assert resolve("eht", mbps, max_width, 2, None) == RateAnswer("single", *combination, "approximate", True)


@pytest.mark.parametrize("mbps, max_width, among", _CUT_SEVERAL, ids=[f"{r[0]}-{r[1]}" for r in _CUT_SEVERAL])
def test_a_cut_rate_with_several_combinations(mbps, max_width, among):
    assert resolve("eht", mbps, max_width, 2, None) == RateAnswer("several")
    assert among <= _keys(candidates("eht", mbps, max_width, 2, cut=True))


@pytest.mark.parametrize("mbps, max_width", _CUT_NONE)
def test_a_cut_rate_with_no_combination(mbps, max_width):
    assert resolve("eht", mbps, max_width, 2, None) == RateAnswer("none")


@pytest.mark.parametrize("mbps, max_width, combination", _TABLE_RATE, ids=[str(r[0]) for r in _TABLE_RATE])
def test_a_table_rate_keeps_its_single_answer(mbps, max_width, combination):
    """86 is a whole number and a rate of the tables: both readings find its
    one combination, and it counts once. 1441.2 is not a whole number, so only
    the plain reading counts."""
    cut = _keys(candidates("eht", mbps, max_width, 2, cut=True))
    assert cut == ({combination} if mbps == 86 else set())
    assert resolve("eht", mbps, max_width, 2, None) == RateAnswer("single", *combination, "approximate", False)


def test_a_cut_rate_beside_another_table_rate_measured():
    """68.8 was measured with two combinations. Cut to 68 it lies within the
    tolerance of 68.056, which others have: the plain reading alone would
    leave both measured ones out."""
    measured = {(1, 2, 40, 800, False), (3, 1, 40, 800, False)}
    plain, cut = _keys(candidates("he", 68, 160, 2)), _keys(candidates("he", 68, 160, 2, cut=True))
    assert plain and not measured & plain
    assert measured | plain <= cut | plain
    assert {round(float(rate("he", *row)), 3) for row in plain} == {68.056}
    assert resolve("he", 68, 160, 2, None) == RateAnswer("several")


@pytest.mark.parametrize("mbps", [17, 34, 108])
def test_a_cut_rate_beside_another_table_rate(mbps):
    """One combination lies within the tolerance, and others are cut to the
    same whole number: with the plain reading alone the one is the answer."""
    alone = resolve("eht", mbps, 80, 2, None, cut_reading=False)
    assert (alone.status, alone.cut) == ("single", False)
    assert _keys(candidates("eht", mbps, 80, 2, cut=True)) > {_values(alone)}
    assert resolve("eht", mbps, 80, 2, None) == RateAnswer("several")


def test_the_cut_reading_can_be_switched_off():
    assert resolve("eht", 1441, 80, 2, None, cut_reading=False) == RateAnswer("none")
    plain = RateAnswer("single", 15, 1, 80, 1600, True, "approximate", False)
    assert resolve("eht", 17, 80, 2, None, cut_reading=False) == plain


def test_a_rate_that_is_not_whole_has_no_cut_candidate():
    assert candidates("eht", 1441.5, 80, 2, cut=True) == []


def test_the_plain_candidates_are_not_cut():
    assert candidates("eht", 1441, 80, 2) == []


@pytest.mark.parametrize("mbps, max_width", [row[:2] for row in _CUT_SINGLE + _CUT_SEVERAL + _CUT_NONE + _TABLE_RATE])
def test_only_a_single_answer_comes_from_the_cut_reading(mbps, max_width):
    answer = resolve("eht", mbps, max_width, 2, None)
    if answer.cut:
        assert answer.status == "single"
    if answer.status != "single":
        assert answer.cut is False


def test_the_cut_reading_hides_no_neighbour():
    """A whole number with exactly one cut combination: the plain reading of
    that combination's exact rate finds it alone too. Only the whole numbers
    some rate of the tables is cut to can have a cut candidate."""
    checked = 0
    for phy in PHY_KINDS:
        for max_width in rates._SUBCARRIERS[phy]:
            whole = {math.floor(rate(phy, *row)) for row in rates._combinations(phy, True)
                     if row[1] <= 2 and row[2] <= max_width}
            for number in sorted(whole):
                found = candidates(phy, number, max_width, 2, cut=True)
                if len(found) == 1:
                    checked += 1
                    assert candidates(phy, found[0].mbps, max_width, 2) == found
    assert checked == 510


def test_no_table_rate_loses_its_single_answer():
    """Every rate of the tables that is a whole number and no legacy rate, and
    that the plain reading alone gives one answer for: the same answer."""
    checked = 0
    for phy in PHY_KINDS:
        for max_width in rates._SUBCARRIERS[phy]:
            exact = {rate(phy, *row) for row in _rows(phy, max_width)}
            for mbps in sorted(value for value in exact if value.denominator == 1 and not _is_legacy(value)):
                alone = resolve(phy, mbps, max_width, 2, None, cut_reading=False)
                if alone.status == "single":
                    checked += 1
                    assert resolve(phy, mbps, max_width, 2, None) == alone
    assert checked == 112


def test_a_cut_rate_is_never_answered_with_another_combination():
    """Every combination, its rate cut to a whole number: the answer is that
    combination or "several", never another one and never "none"."""
    checked = 0
    for phy in PHY_KINDS:
        for max_width in rates._SUBCARRIERS[phy]:
            answers = {}
            for row in _rows(phy, max_width):
                number = math.floor(rate(phy, *row))
                if _is_legacy(number):
                    continue
                if number not in answers:
                    answers[number] = resolve(phy, number, max_width, 2, None)
                checked += 1
                answer = answers[number]
                assert answer.status in ("single", "several"), (phy, max_width, row)
                if answer.status == "single":
                    assert _values(answer) == row, (phy, max_width, number)
    assert checked == 2669


# --- programming errors -------------------------------------------------------

@pytest.mark.parametrize("phy", ["", "HT", "Ht", "legacy", "ofdm", "he ", None, 3],
                         ids=["empty", "upper", "capitalised", "legacy", "ofdm", "trailing-space", "none", "int"])
def test_a_value_outside_the_phy_kinds_raises(phy):
    with pytest.raises(ValueError):
        resolve(phy, 6.5, None, None, None)
    with pytest.raises(ValueError):
        candidates(phy, 6.5)
    with pytest.raises(ValueError):
        rate(phy, 0, 1, 20, 800)


@pytest.mark.parametrize("args, error", [
    (("ht", "6.5", None, None, None), TypeError),
    (("ht", True, None, None, None), TypeError),
    (("ht", float("nan"), None, None, None), ValueError),
    (("ht", -6.5, None, None, None), ValueError),
    (("ht", 6.5, 0, None, None), ValueError),
    (("ht", 6.5, None, True, None), TypeError),
    (("ht", 6.5, None, None, 1.0), TypeError),
])
def test_a_wrong_argument_raises(args, error):
    with pytest.raises(error):
        resolve(*args)


@pytest.mark.parametrize("value", [1, 0, None, "yes"])
def test_a_cut_switch_that_is_not_a_bool_raises(value):
    with pytest.raises(TypeError):
        candidates("eht", 1441, 80, 2, cut=value)
    with pytest.raises(TypeError):
        resolve("eht", 1441, 80, 2, None, cut_reading=value)


@pytest.mark.parametrize("args", [
    ("ht", 8, 1, 20, 800),     # index 8 is two streams
    ("ht", 32, 4, 20, 800),    # left out
    ("ht", 0, 1, 80, 800),     # no such width
    ("vht", 10, 1, 80, 800),   # left out
    ("he", 0, 1, 20, 400),     # no such guard interval
    ("he", 12, 1, 20, 800),
    ("eht", 14, 1, 80, 800),   # left out
    ("eht", 0, 9, 80, 800),
])
def test_a_combination_outside_the_tables_raises(args):
    with pytest.raises(ValueError):
        rate(*args)


# --- no value without a single answer ------------------------------------------

_EVERY_STATUS = {
    "single": ("ht", 6.5, None, None, None),
    "several": ("ht", 65.0, 20, 1, 1),
    "none": ("ht", 1.0, None, None, None),
    "unverified": ("eht", 5764.7, 320, 2, 2),  # with eht taken out of the list
}


def test_every_status_is_reached():
    assert set(_EVERY_STATUS) == set(STATUSES)


@pytest.mark.parametrize("status", [s for s in STATUSES if s != "single"])
def test_an_answer_other_than_single_carries_no_value(monkeypatch, status):
    monkeypatch.setattr(rates, "VERIFIED_PHY", _WITHOUT_EHT)
    answer = resolve(*_EVERY_STATUS[status])
    assert answer.status == status
    assert all(getattr(answer, f.name) is None for f in dataclasses.fields(answer) if f.name not in ("status", "cut"))
    assert answer.cut is False
    with pytest.raises(ValueError):
        RateAnswer(status, mcs=0)


@pytest.mark.parametrize("status", [s for s in STATUSES if s != "single"])
def test_only_a_single_answer_can_be_marked_cut(status):
    with pytest.raises(ValueError):
        RateAnswer(status, cut=True)
    assert RateAnswer("single", 13, 2, 80, 800, False, "approximate", True).cut is True


def test_a_single_answer_carries_every_value():
    answer = resolve(*_EVERY_STATUS["single"])
    assert all(getattr(answer, f.name) is not None for f in dataclasses.fields(answer))
    with pytest.raises(ValueError):
        RateAnswer("single")
    with pytest.raises(ValueError):
        RateAnswer("single", 0, 1, 20, 800, False, "guessed")
    with pytest.raises(ValueError):
        RateAnswer("maybe")


# --- the module stands alone ----------------------------------------------------

def _imports(path: Path) -> list[tuple[str, int]]:
    """(module, relative level) of every import statement in one source."""
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found += [(alias.name, 0) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append((node.module or "", node.level))
    return found


def test_the_module_imports_nothing_from_the_package():
    found = _imports(MODULE)
    assert all(level == 0 for _name, level in found)
    tops = {name.split(".")[0] for name, _level in found}
    assert not any(top == "glimta" for top in tops)
    assert tops <= set(sys.stdlib_module_names) | {"__future__"}
    # No file, process, environment, log or network: only these.
    assert tops == {"__future__", "dataclasses", "fractions", "math"}


def test_the_module_loads_no_other_part_of_the_package():
    """In a fresh interpreter, importing it loads the packages it lives in and
    nothing else of glimta."""
    code = ("import json, sys, glimta.core.rates, glimta; "
            "print(json.dumps([glimta.__file__, sorted(m for m in sys.modules "
            "if m == 'glimta' or m.startswith('glimta.'))]))")
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    where, loaded = json.loads(done.stdout.strip().splitlines()[-1])
    assert Path(where).resolve().parent == GLIMTA
    assert loaded == ["glimta", "glimta.core", MODULE_NAME]


def _absolute(node: ast.ImportFrom, module: str, is_package: bool) -> str:
    """The absolute module an ImportFrom names, relative forms resolved."""
    if not node.level:
        return node.module or ""
    base = module.split(".")
    if not is_package:
        base = base[:-1]
    base = base[: len(base) - (node.level - 1)]
    return ".".join([*base, *([node.module] if node.module else [])])


def _names_of_the_module(source: str, module: str, is_package: bool = False) -> set[str]:
    """Every way one source names glimta.core.rates: an import in any
    spelling, or the dotted name as a string (an import by name)."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = _absolute(node, module, is_package)
            found.add(base)
            found.update(f"{base}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.add(node.value)
    return {name for name in found if name == MODULE_NAME or name.startswith(MODULE_NAME + ".")}


def test_the_importer_sweep_sees_what_it_is_meant_to():
    for source, module in (
        ("from glimta.core import rates\n", "glimta.web.app"),
        ("import glimta.core.rates as r\n", "glimta.cli"),
        ("from glimta.core.rates import resolve\n", "glimta.cli"),
        ("from . import rates\n", "glimta.core.capability"),
        ("from .rates import resolve\n", "glimta.core.capability"),
        ("from ..rates import resolve\n", "glimta.core.models.link"),
        ("import importlib\nimportlib.import_module('glimta.core.rates')\n", "glimta.cli"),
    ):
        assert _names_of_the_module(source, module), source
    for source, module in (
        ("from glimta.core import rules\n", "glimta.web.app"),
        ("from . import rates\n", "glimta.core.models.link"),
        ("import glimta.core.ratesx\n", "glimta.cli"),
        ('"""See glimta.core.rates for the formula."""\n', "glimta.cli"),
    ):
        assert not _names_of_the_module(source, module), source


def test_no_module_of_the_package_imports_it():
    """The module is not wired into the application yet: nothing under glimta/
    imports it, so nothing a user sees can depend on it. The first module that
    imports it removes this test, in the same change that shows that nothing
    a user sees has changed."""
    importers = []
    for path in sorted(GLIMTA.rglob("*.py")):
        if path == MODULE:
            continue
        parts = list(path.relative_to(ROOT).with_suffix("").parts)
        is_package = parts[-1] == "__init__"
        if is_package:
            parts.pop()
        if _names_of_the_module(path.read_text(encoding="utf-8"), ".".join(parts), is_package):
            importers.append(path.relative_to(ROOT).as_posix())
    assert len(list(GLIMTA.rglob("*.py"))) > 50
    assert importers == []


def test_the_module_object_is_the_one_in_this_tree():
    assert Path(rates.__file__).resolve() == MODULE
