"""detection_rate: X/N per AP, derived at report time from last_seen_boottime_s.

The reason this whole thing exists is test_cache_bloat below: consecutive
`iw scan` calls keep the kernel BSS table warm, so a naive row count gives every
AP 10/10 and the metric is worthless. Every test here is built from synthetic
Network lists - one dict entry per (bssid, boottime, signal) - because what is
under test is the arithmetic over boottime, not the parser.
"""

from __future__ import annotations

import pytest

from glimta.core.detection_rate import (
    ApDetection,
    DetectionRate,
    Uncomputable,
    detection_rate,
)
from glimta.core.models import Network


def _net(bssid: str, boottime: float | None, signal: float | None = -70.0) -> Network:
    return Network(bssid=bssid, last_seen_boottime_s=boottime, signal_dbm=signal)


def _one_ap(boottimes: list[float], signals: list[float] | None = None) -> list[list[Network]]:
    """One AP ("ap") across len(boottimes) scans; scan 0 is the reference."""
    if signals is None:
        signals = [-70.0] * len(boottimes)
    return [[_net("ap", bt, sig)] for bt, sig in zip(boottimes, signals)]


def _result(scans: list[list[Network]]) -> DetectionRate:
    out = detection_rate(scans)
    assert isinstance(out, DetectionRate)
    return out


# --- the core arithmetic ---------------------------------------------------


def test_cache_bloat_a_frozen_boottime_counts_once_not_every_scan():
    """An AP absent from the reference, then present in all 10 measurement
    scans with a boottime that never moves: it was heard the first scan it
    appeared in (absent-before clause) and served cold from the table every
    time after. 1/10, NOT 10/10 - the whole point of the metric.

    The reference carries a decoy AP rather than being []: an empty scan now
    means "the capture failed" and makes the snapshot Uncomputable."""
    scans = [[_net("decoy", 1.0)]]  # reference: "ap" is not in the table yet
    scans += [[_net("ap", 500.0)] for _ in range(10)]  # 10 scans, boottime frozen

    result = _result(scans)
    assert result.n == 10
    assert result.per_bssid["ap"].heard == 1


def test_normal_boottime_advancing_every_scan_is_ten_of_ten():
    scans = _one_ap([100.0, 110.0, 120.0, 130.0, 140.0, 150.0, 160.0, 170.0, 180.0, 190.0, 200.0])
    result = _result(scans)
    assert result.n == 10
    assert result.per_bssid["ap"].heard == 10


def test_mixed_three_advances_seven_frozen_is_three_of_ten():
    # 11 boottimes -> 10 transitions. Advances at transitions 1, 4, 8; equal elsewhere.
    boottimes = [10.0, 20.0, 20.0, 20.0, 30.0, 30.0, 30.0, 30.0, 40.0, 40.0, 40.0]
    result = _result([[_net("ap", bt)] for bt in boottimes])
    assert result.n == 10
    assert result.per_bssid["ap"].heard == 3


def test_an_ap_that_appears_partway_through_counts_its_first_scan():
    """Absent from scans 0-4, present from scan 5 on with an advancing boottime.
    The first scan it shows up in is a detection (absent-before clause), so
    scans 5..10 = 6 detections.

    The early scans carry a decoy AP rather than being []: an empty scan now
    means "the capture failed" and makes the snapshot Uncomputable."""
    scans: list[list[Network]] = [[_net("decoy", 1.0)] for _ in range(5)]
    scans += [[_net("ap", 300.0 + 10 * k)] for k in range(6)]  # scans 5..10
    assert len(scans) == 11

    result = _result(scans)
    assert result.n == 10
    assert result.per_bssid["ap"].heard == 6


def test_a_scan_missing_the_field_makes_the_whole_snapshot_uncomputable():
    scans = _one_ap([100.0, 110.0, 120.0])
    scans[1] = [_net("ap", None)]  # one scan, one AP, no boottime

    out = detection_rate(scans)
    assert isinstance(out, Uncomputable)
    assert out.reason == "missing_last_seen_boottime_s"


def test_all_scans_empty_is_uncomputable_not_zero_detections():
    """Seen for real: 11 of 11 `iw scan` calls failed with "resource busy",
    every list empty. detection_rate() used to return DetectionRate(n=10,
    per_bssid={}) - "10 measurements, no AP heard". The honest answer is "no
    measurement happened"."""
    out = detection_rate([[] for _ in range(11)])
    assert isinstance(out, Uncomputable)
    assert out.reason == "all_scans_empty"


def test_one_empty_scan_in_the_middle_makes_the_whole_snapshot_uncomputable():
    """3 of 11 captures failed (empty). The other 8 would still "compute", but
    the three blanks count as "not heard" for every AP and would drag a strong
    AP's X/N down - the same silent-wrong as a missing field. No partial
    result."""
    scans: list[list[Network]] = [[_net("ap", 100.0 + 10 * k)] for k in range(11)]
    scans[2] = []
    scans[5] = []
    scans[8] = []

    out = detection_rate(scans)
    assert isinstance(out, Uncomputable)
    assert out.reason == "empty_scan_in_snapshot"


def test_an_empty_reference_scan_alone_is_uncomputable():
    """The warm-up capture failed; the ten that follow are fine. Still
    Uncomputable - an empty scan anywhere is a failed capture."""
    scans: list[list[Network]] = [[]]
    scans += [[_net("ap", 100.0 + 10 * k)] for k in range(10)]

    out = detection_rate(scans)
    assert isinstance(out, Uncomputable)
    assert out.reason == "empty_scan_in_snapshot"


# --- signal statistics: heard scans only ---------------------------------


def test_signal_stats_come_only_from_the_scans_the_ap_was_heard_in():
    """Heard in exactly 2 of 10 scans. The mean/min/max must be of those two
    samples (-50, -60), untouched by the -90 dBm readings from the eight scans
    the AP was only served from the table."""
    #                ref     1      2      3      4      5      6      7      8      9      10
    boottimes = [10.0,  10.0,  20.0,  20.0,  20.0,  30.0,  30.0,  30.0,  30.0,  30.0,  30.0]
    signals = [-90.0, -90.0, -50.0, -90.0, -90.0, -60.0, -90.0, -90.0, -90.0, -90.0, -90.0]
    result = _result([[_net("ap", bt, sig)] for bt, sig in zip(boottimes, signals)])

    ap = result.per_bssid["ap"]
    assert ap.heard == 2
    assert ap.mean_signal_dbm == -55.0
    assert ap.min_signal_dbm == -60.0
    assert ap.max_signal_dbm == -50.0


def test_an_ap_heard_zero_times_stays_in_the_result_with_undefined_signal():
    """Present in the table for every scan, boottime never advances: 0/10.
    It is NOT dropped - "seen but never heard in the window" is the site-survey
    signal - and its signal statistics are undefined, not 0 or -100, even
    though every scan carried a signal value."""
    result = _result([[_net("ap", 777.0, -42.0)] for _ in range(11)])

    ap = result.per_bssid["ap"]
    assert ap == ApDetection(
        heard=0, scans=10, mean_signal_dbm=None, min_signal_dbm=None, max_signal_dbm=None
    )


# --- edges ---------------------------------------------------------------


def test_fewer_than_two_scans_is_a_caller_error():
    with pytest.raises(ValueError):
        detection_rate([])
    with pytest.raises(ValueError):
        detection_rate([[_net("ap", 1.0)]])


def test_several_aps_are_scored_independently():
    ref = [_net("a", 10.0), _net("b", 10.0), _net("c", 10.0)]
    s1 = [_net("a", 20.0), _net("b", 10.0)]                   # a advances, b frozen, c gone
    s2 = [_net("a", 30.0), _net("b", 10.0), _net("c", 10.0)]  # a advances, b frozen, c reappears
    result = _result([ref, s1, s2])

    assert result.n == 2
    assert result.per_bssid["a"].heard == 2  # advanced at both transitions
    assert result.per_bssid["b"].heard == 0  # in the table throughout, never moved
    # c was absent from s1, so its return in s2 is a fresh detection - it left
    # the table and came back, which the immediately-preceding-scan rule catches.
    assert result.per_bssid["c"].heard == 1


# --- every reason the module can give is in the declared set ------------------
#
# UNCOMPUTABLE_REASONS is the closed set the payload check reads
# (hedy_payload.CLOSED_VALUES["uncomputable"]): a reason missing from it is
# refused there the moment a user names an area after it. Each branch is
# reached from data here, not read off the source.
#
# NEGATIVE CONTROL (made, the first test failed naming the missing reason,
# undone): "missing_last_seen_boottime_s" taken out of UNCOMPUTABLE_REASONS.


def _every_uncomputable_branch() -> dict[str, list[list[Network]]]:
    return {
        "every scan empty": [[], []],
        "one scan empty": [[_net("ap", 1.0)], []],
        "a network without boottime": [[_net("ap", 1.0)], [_net("ap", None)]],
    }


def test_every_reason_detection_rate_can_give_is_declared():
    from glimta.core.detection_rate import UNCOMPUTABLE_REASONS

    given = {}
    for label, scans in _every_uncomputable_branch().items():
        out = detection_rate(scans)
        assert isinstance(out, Uncomputable), label
        given[label] = out.reason
    assert {label: reason for label, reason in given.items() if reason not in UNCOMPUTABLE_REASONS} == {}
    # ... and the set holds nothing the module never gives.
    assert set(given.values()) == set(UNCOMPUTABLE_REASONS)


def test_the_branches_above_are_all_the_module_has():
    """The one fact behaviour cannot show: that no fourth Uncomputable(...)
    exists for a branch the data above does not reach. Counted in the
    source, so a new branch fails here until it is added above."""
    import inspect

    from glimta.core import detection_rate as module

    assert inspect.getsource(module).count("Uncomputable(reason=") == len(_every_uncomputable_branch())
