"""glimta.core.walktest_report: the per-area numbers, on synthetic sample
lists with KNOWN answers - no disk, no runner, no HTTP.

The reliability test is the negative-control target: its 65 is the sum of
two per-step deltas across a re-association, and a plain last-minus-first
would print -80 there.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import dataclasses

import pytest

from glimta.core.models import Network
from glimta.core.walktest_report import (
    SIGNAL_SERIES_MAX_POINTS,
    WEAK_SIGNAL_DBM,
    area_report,
    connected_band,
    connected_channel,
    connection,
    events,
    rate,
    reliability,
    signal,
    signal_series,
    surroundings,
)
from glimta.core.walktests import WalkSample
from glimta.web.history import RssiHistory

_BASE = datetime(2026, 9, 15, 10, 0, 0, tzinfo=timezone.utc)


def _s(i, **overrides) -> WalkSample:
    """One sample at t_s = i (one per second), connected to "aa" at -70 dBm
    unless overridden."""
    base = dict(
        at_utc=(_BASE + timedelta(seconds=i)).isoformat(timespec="seconds"),
        connected=True,
        bssid="aa:aa:aa:aa:aa:aa",
        signal_dbm=-70.0,
        signal_avg_dbm=-70.0,
        tx_bitrate_mbps=100.0,
        rx_bitrate_mbps=200.0,
        tx_retries=0,
        tx_failed=0,
        beacon_loss=0,
        rx_bytes=0,
        tx_bytes=0,
        associated_at_boottime_s=100.0,
        ssid="bvj",
        freq_mhz=2437,
        rx_mcs=7,
        tx_mcs=7,
    )
    base.update(overrides)
    if not base["connected"]:
        for key in ("bssid", "signal_dbm", "signal_avg_dbm", "tx_bitrate_mbps", "rx_bitrate_mbps",
                    "tx_retries", "tx_failed", "beacon_loss", "rx_bytes", "tx_bytes",
                    "associated_at_boottime_s", "ssid", "freq_mhz", "rx_mcs", "tx_mcs"):
            base[key] = None
    return WalkSample(**base)


# --- 2. signal --------------------------------------------------------------


def test_sixty_samples_at_minus_seventy():
    samples = [_s(i) for i in range(60)]
    result = signal(samples)
    assert result["mean_dbm"] == -70.0
    assert result["min_dbm"] == -70.0 and result["max_dbm"] == -70.0
    assert result["below_threshold_s"] == 0.0
    assert result["unknown_count"] == 0
    assert result["threshold_dbm"] == WEAK_SIGNAL_DBM == -80


def test_ten_weak_then_ten_fair_samples():
    samples = [_s(i, signal_dbm=-85.0) for i in range(10)] + [_s(i, signal_dbm=-75.0) for i in range(10, 20)]
    result = signal(samples)
    assert result["below_threshold_s"] == 10.0
    assert result["mean_dbm"] == -80.0
    assert result["min_dbm"] == -85.0 and result["max_dbm"] == -75.0


def test_unknown_signal_is_left_out_and_counted():
    samples = [_s(0), _s(1, signal_dbm=None), _s(2, signal_dbm=-60.0)]
    result = signal(samples)
    assert result["mean_dbm"] == -65.0
    assert result["unknown_count"] == 1


def test_the_time_with_a_signal_is_counted_apart():
    """10 s weak, 30 s connected without a signal, 10 s not connected: half
    of nothing - all of the time that has a signal was below the threshold."""
    samples = ([_s(i, signal_dbm=-85.0) for i in range(10)] + [_s(i, signal_dbm=None) for i in range(10, 40)]
               + [_s(i, connected=False) for i in range(40, 50)])
    result = signal(samples)
    assert (result["below_threshold_s"], result["measured_s"]) == (10.0, 10.0)
    assert result["unknown_count"] == 30
    assert connection(samples)["drops"]["count"] == 1
    assert signal([_s(0, signal_dbm=None)])["measured_s"] == 0.0


# --- 1 + 5. roam: two networks, half and half, one event -------------------


def _roam_samples():
    return (
        [_s(i) for i in range(10)]
        + [_s(i, bssid="bb:bb:bb:bb:bb:bb", ssid="bvj-5", freq_mhz=5180, signal_dbm=-60.0,
              associated_at_boottime_s=200.0) for i in range(10, 20)]
    )


def test_roam_gives_two_networks_with_equal_share_and_one_roam_event():
    samples = _roam_samples()
    conn = connection(samples)
    assert [n["bssid"] for n in conn["networks"]] == ["aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"]
    assert [n["share"] for n in conn["networks"]] == [0.5, 0.5]
    assert conn["networks"][1] == {
        "ssid": "bvj-5", "bssid": "bb:bb:bb:bb:bb:bb", "freq_mhz": 5180, "band": "5",
        "channel": 36, "connected_s": 10.0, "share": 0.5,
    }
    assert conn["connected_ratio"] == 1.0
    assert conn["drops"] == {"count": 0, "disconnected_s": 0.0}

    found = events(samples)
    assert len(found) == 1
    assert found[0] == {
        "t_s": 10.0, "kind": "roam", "from_bssid": "aa:aa:aa:aa:aa:aa",
        "to_bssid": "bb:bb:bb:bb:bb:bb", "from_dbm": -70.0, "to_dbm": -60.0,
    }


# --- 4. reliability: the boundary is skipped, never bridged -----------------
# (the negative-control target)


def test_retries_delta_skips_the_reassociation_boundary():
    """100 -> 150 before the re-association, 5 -> 20 after: 50 + 15 = 65.
    A plain last-minus-first would say 20 - 100 = -80 - a number that
    looks like a measurement and is not one."""
    before = [_s(i, tx_retries=100 + 5 * i) for i in range(11)]           # 100 .. 150
    after = [_s(11 + i, tx_retries=5 + 5 * i, bssid="bb:bb:bb:bb:bb:bb",
                associated_at_boottime_s=200.0) for i in range(4)]        # 5 .. 20
    result = reliability(before + after)
    assert result["tx_retries_delta"] == 65
    assert result["reassociations"] == 1
    assert result["skipped_steps"] == 1
    assert result["tx_failed_delta"] == 0 and result["beacon_loss_delta"] == 0
    # 65 retries over 15 connected seconds (15 samples, all connected)
    assert result["connected_s"] == 15.0
    assert result["tx_retries_per_min"] == round(65 / (15 / 60), 1)


def test_retry_rate_is_per_connected_minute_not_per_area_minute():
    """Half the area disconnected: the same 90 retries over 10 connected
    seconds is twice the rate the whole 20 s would suggest."""
    connected = [_s(i, tx_retries=10 * i) for i in range(10)]           # 0 .. 90 over 10 s
    gone = [_s(i, connected=False) for i in range(10, 20)]
    result = reliability(connected + gone)
    assert result["tx_retries_delta"] == 90
    assert result["connected_s"] == 10.0
    assert result["tx_retries_per_min"] == 540.0   # 90 / (10/60); over 20 s it would be 270
    assert reliability(gone)["tx_retries_per_min"] is None


def test_reliability_on_a_steady_area():
    samples = [_s(i, tx_retries=3 * i, tx_failed=i, beacon_loss=0) for i in range(61)]
    result = reliability(samples)
    assert result["tx_retries_delta"] == 180
    assert result["tx_failed_delta"] == 60
    assert result["tx_retries_per_min"] == round(180 / (61 / 60), 1)  # 61 connected samples
    assert result["reassociations"] == 0 and result["skipped_steps"] == 0



# --- 4. reliability: a counter that falls without a re-association ---------


def _counters(*rows, boottimes=None):
    """One sample per (tx_retries, tx_failed, beacon_loss) row, one second
    apart, all under one association unless `boottimes` says otherwise."""
    boottimes = boottimes or [100.0] * len(rows)
    return [_s(i, tx_retries=r, tx_failed=f, beacon_loss=b, associated_at_boottime_s=bt)
            for i, ((r, f, b), bt) in enumerate(zip(rows, boottimes))]


def _totals(result):
    return (result["tx_retries_delta"], result["tx_failed_delta"], result["beacon_loss_delta"],
            result["skipped_steps"], result["reassociations"])


def test_a_counter_drop_under_one_association_skips_the_whole_step():
    """The measured input: steps (50,2,1), (-145,-12,-6), (15,1,0). The
    middle one is a counter reset - skipped, not entered as -145 - so the
    totals are 65 / 3 / 1 (they were -80 / -9 / -5) and one step is skipped.
    It is not a re-association."""
    result = reliability(_counters((100, 10, 5), (150, 12, 6), (5, 0, 0), (20, 1, 0)))
    assert _totals(result) == (65, 3, 1, 1, 0)


def test_one_counter_falling_is_enough_to_skip_all_three():
    # retries and beacons rise in the middle step, only tx_failed falls
    result = reliability(_counters((100, 10, 5), (150, 12, 6), (160, 3, 7), (170, 4, 7)))
    assert _totals(result) == (50 + 10, 2 + 1, 1 + 0, 1, 0)


def test_counters_that_only_rise_are_unchanged():
    result = reliability(_counters((0, 0, 0), (10, 1, 0), (10, 1, 0), (25, 3, 2)))
    assert _totals(result) == (25, 3, 2, 0, 0)


def test_a_reassociation_step_is_still_a_reassociation():
    """The boottime changes: the existing rule, nothing new - including a
    fall across it, which is the reassociation's, not a counter reset."""
    rows = ((100, 10, 5), (150, 12, 6), (5, 0, 0), (20, 1, 0))
    result = reliability(_counters(*rows, boottimes=[100.0, 100.0, 200.0, 200.0]))
    assert _totals(result) == (65, 3, 1, 1, 1)


def test_a_drop_on_the_first_step():
    result = reliability(_counters((100, 10, 5), (5, 0, 0), (20, 1, 0)))
    assert _totals(result) == (15, 1, 0, 1, 0)


def test_two_drops_in_a_row_each_skip_their_step():
    result = reliability(_counters((100, 10, 5), (50, 5, 2), (10, 1, 0), (30, 4, 1)))
    assert _totals(result) == (20, 3, 1, 2, 0)


def _unknown(result):
    return _totals(result)[:3] == (None, None, None) and result["tx_retries_per_min"] is None


def test_an_area_with_no_association_start_has_unknown_counts_not_zero():
    """The card never said when the association began, so a reset cannot be
    ruled out on any step: nothing was counted, whatever the counters read."""
    result = reliability(_counters((100, 10, 5), (150, 12, 6), (170, 13, 6), boottimes=[None] * 3))
    assert _unknown(result)
    assert (result["skipped_steps"], result["reassociations"], result["connected_s"]) == (2, 0, 3.0)


def test_one_countable_step_gives_numbers():
    rows = ((100, 10, 5), (150, 12, 6), (170, 13, 6))
    result = reliability(_counters(*rows, boottimes=[None, 100.0, 100.0]))
    assert _totals(result) == (20, 1, 0, 1, 0)
    assert result["tx_retries_per_min"] == round(20 / (3 / 60), 1)
    still = reliability(_counters((7, 1, 0), (7, 1, 0)))
    assert _totals(still) == (0, 0, 0, 0, 0) and still["tx_retries_per_min"] == 0.0  # a measured zero


@pytest.mark.parametrize("samples", [
    [_s(i, connected=False) for i in range(3)],
    [_s(0)],
    [_s(i, associated_at_boottime_s=100.0 + i) for i in range(3)],
    [_s(i, tx_retries=9 - i) for i in range(3)],
], ids=["never connected", "one sample", "a new association each step", "every step a counter reset"])
def test_no_countable_step_for_any_reason_is_unknown(samples):
    assert _unknown(reliability(samples))


@pytest.mark.parametrize("missing, sums", [
    ("tx_retries", (None, 4, 8)), ("tx_failed", (12, None, 8)), ("beacon_loss", (12, 4, None)),
])
def test_a_counter_the_card_never_gives_is_unknown_beside_two_that_count(missing, sums):
    samples = [dataclasses.replace(_s(i, tx_retries=3 * i, tx_failed=i, beacon_loss=2 * i), **{missing: None})
               for i in range(5)]
    result = reliability(samples)
    assert _totals(result) == (*sums, 0, 0)
    assert result["tx_retries_per_min"] == (None if missing == "tx_retries" else round(12 / (5 / 60), 1))


def test_a_counter_given_on_some_samples_counts_the_steps_it_has():
    samples = [_s(0, tx_retries=None), _s(1, tx_retries=4), _s(2, tx_retries=9), _s(3, tx_retries=None)]
    assert reliability(samples)["tx_retries_delta"] == 5


def test_an_area_without_a_sample_has_no_count_of_drops():
    assert connection([])["drops"] == {"count": None, "disconnected_s": None}
    assert connection([_s(0)])["drops"] == {"count": 0, "disconnected_s": 0.0}  # watched: a measured zero


# --- 1 + 5. drop ------------------------------------------------------------


def test_five_disconnected_samples_are_one_drop_of_five_seconds():
    samples = [_s(i) for i in range(10)] + [_s(i, connected=False) for i in range(10, 15)] + [_s(i) for i in range(15, 25)]
    conn = connection(samples)
    assert conn["drops"] == {"count": 1, "disconnected_s": 5.0}
    assert conn["duration_s"] == 25.0  # 25 samples last 25 intervals (inclusive)
    assert conn["connected_s"] == 20.0
    assert conn["connected_ratio"] == 0.8
    assert len(conn["networks"]) == 1 and conn["networks"][0]["connected_s"] == 20.0

    found = events(samples)
    # from_dbm: the last connected sample's signal before the drop, -70 in _s.
    # to_bssid: where it landed - the same AP here.
    assert found == [{"t_s": 10.0, "kind": "drop", "duration_s": 5.0,
                      "from_bssid": "aa:aa:aa:aa:aa:aa", "from_dbm": -70.0,
                      "to_bssid": "aa:aa:aa:aa:aa:aa"}]


def test_durations_are_inclusive_so_connected_never_exceeds_the_area():
    """The invariant the area header relies on ("connected X of Y"): all
    three durations are the same inclusive count of samples times the
    interval, so connected_s <= duration_s always, with equality in a
    fully connected area and connected + disconnected == duration in one
    with a drop. (The negative-control target: an exclusive last-minus-
    first duration_s makes a 5-sample area 4 s long with 5 s connected.)"""
    full = connection([_s(i) for i in range(5)])
    assert full["duration_s"] == 5.0
    assert full["connected_s"] == full["duration_s"]
    assert full["connected_ratio"] == 1.0

    dropped = connection([_s(i) for i in range(3)] + [_s(i, connected=False) for i in range(3, 5)])
    assert dropped["duration_s"] == 5.0
    assert dropped["connected_s"] + dropped["drops"]["disconnected_s"] == dropped["duration_s"]
    assert dropped["connected_s"] <= dropped["duration_s"]


def test_a_single_sample_area_lasts_one_interval_not_zero():
    single = connection([_s(0)])
    assert single["duration_s"] == 1.0  # the nominal interval of a lone sample
    assert single["connected_s"] == 1.0 and single["connected_ratio"] == 1.0
    # t_s is untouched by the inclusive rule: still seconds since the first sample
    assert events([_s(0), _s(1, connected=False)])[0]["t_s"] == 1.0


def test_reconnect_is_the_same_bssid_with_a_new_association():
    samples = [_s(i) for i in range(5)] + [_s(i, associated_at_boottime_s=300.0) for i in range(5, 10)]
    found = events(samples)
    assert found == [{"t_s": 5.0, "kind": "reconnect", "bssid": "aa:aa:aa:aa:aa:aa"}]
    assert connection(samples)["drops"]["count"] == 0
    # the counters reset there too - reliability skips that step
    assert reliability(samples)["reassociations"] == 1


# --- 3. rate ----------------------------------------------------------------


def test_rate_means_mcs_range_and_the_tx_minimum_moment():
    samples = [_s(i, tx_bitrate_mbps=100.0 if i != 5 else 12.0, tx_mcs=7 if i != 5 else 1, rx_mcs=9)
               for i in range(10)]
    samples.append(_s(10, rx_bitrate_mbps=None, tx_bitrate_mbps=None, rx_mcs=None, tx_mcs=None))
    result = rate(samples)
    assert result["tx_mbit_min"] == 12.0 and result["tx_mbit_min_at_s"] == 5.0
    assert result["tx_mbit_mean"] == round((9 * 100.0 + 12.0) / 10, 1)
    assert result["rx_mbit_mean"] == 200.0
    assert (result["tx_mcs_min"], result["tx_mcs_max"]) == (1, 7)
    assert (result["rx_mcs_min"], result["rx_mcs_max"]) == (9, 9)


# --- 6. signal series ---------------------------------------------------------


def test_nine_hundred_samples_thin_to_at_most_three_hundred_points_keeping_the_ends():
    samples = [_s(i, signal_dbm=-50.0 - (i % 30)) for i in range(900)]
    result = signal_series(samples)
    assert len(result["points"]) <= SIGNAL_SERIES_MAX_POINTS
    assert result["thinned"] is True
    assert result["step_samples"] == 3 and result["step_s"] == 3.0
    assert result["points"][0] == [0.0, -50.0, True]
    assert result["points"][-1] == [899.0, samples[899].signal_dbm, True]
    # first of each bucket, a real sample - never an average
    assert result["points"][1] == [3.0, samples[3].signal_dbm, True]


def test_short_series_is_not_thinned_and_a_missing_signal_is_null_with_its_reason():
    samples = [_s(0), _s(1, connected=False), _s(2, signal_dbm=-61.0), _s(3, signal_dbm=None)]
    result = signal_series(samples)
    assert result["thinned"] is False and result["step_samples"] == 1
    assert result["points"] == [
        [0.0, -70.0, True], [1.0, None, False], [2.0, -61.0, True], [3.0, None, True]]


def test_a_time_without_samples_is_a_gap_of_the_series_by_the_live_windows_rule():
    whole = signal_series([_s(i) for i in (0, 1, 2, 7, 8)])     # 5 s apart: not more than the limit
    assert "gaps" not in whole
    stamps = (0, 1, 2, 8, 9, 21, 22)
    holed = signal_series([_s(i) for i in stamps])
    assert holed["gaps"] == [[2.0, 8.0], [9.0, 21.0]]
    assert {k: v for k, v in holed.items() if k != "gaps"} == {
        "points": [[float(i), -70.0, True] for i in stamps],
        "thinned": False, "step_samples": 1, "step_s": 1.0, "sample_count": 7}
    history = RssiHistory(window_seconds=60, clock=lambda: 22.0)
    for i in stamps:
        history.add(-70.0, connected=True, at=float(i))
    segments = [[22.0 - s["age_s"] for s in segment] for segment in history.snapshot()["segments"]]
    assert segments == [[0.0, 1.0, 2.0], [8.0, 9.0], [21.0, 22.0]]


def test_the_distance_of_the_kept_points_of_a_long_walk_is_no_gap():
    long = signal_series([_s(i) for i in range(2400)])
    assert long["step_s"] == 8.0 and "gaps" not in long
    # A hole between two samples of which neither is kept is still told.
    holed = signal_series([_s(i) for i in range(2400) if not 1002 <= i <= 1010])
    assert holed["gaps"] == [[1001.0, 1011.0]]
    assert 1001.0 not in [p[0] for p in holed["points"]] and 1011.0 not in [p[0] for p in holed["points"]]


def test_an_area_reports_no_gap_key_without_a_gap_and_nothing_else_changes_with_one():
    samples = [_s(0), _s(1), _s(12), _s(13)]
    report = area_report(samples)
    assert report["signal_series"].pop("gaps") == [[1.0, 12.0]]
    assert report["signal"]["mean_dbm"] == -70.0 and report["events"] == []
    assert "gaps" not in area_report(samples[:2])["signal_series"]


# --- 7. surroundings ----------------------------------------------------------


def _net(bssid, channel, signal_dbm, ssid="x"):
    return Network(bssid=bssid, ssid=ssid, band="2.4", channel=channel, signal_dbm=signal_dbm)


def test_surroundings_counts_the_connected_channel_and_sorts_by_signal():
    scan = [
        _net("01", 6, -70.0, "far"),
        _net("02", 11, -40.0, "loud"),
        _net("03", 6, -55.0, "near"),
        _net("04", 1, None, "silent"),
    ]
    result = surroundings(scan, connected_channel=6, connected_band="2.4")
    assert result["heard"] == 4
    assert result["same_channel_count"] == 2
    assert [n["ssid"] for n in result["networks"]] == ["loud", "near", "far", "silent"]
    assert [n["same_channel"] for n in result["networks"]] == [False, True, True, False]
    assert result["connected_channel"] == 6 and result["connected_band"] == "2.4"


def test_same_channel_number_on_another_band_is_not_the_same_channel():
    """Channel 1 on 6 GHz is not channel 1 on 2.4 GHz (a negative-control
    target). An unknown band never matches."""
    scan = [
        Network(bssid="01", ssid="six", band="6", channel=1, signal_dbm=-50.0),
        Network(bssid="02", ssid="two", band="2.4", channel=1, signal_dbm=-60.0),
        Network(bssid="03", ssid="nob", band=None, channel=1, signal_dbm=-70.0),
    ]
    result = surroundings(scan, connected_channel=1, connected_band="2.4")
    assert [n["same_channel"] for n in result["networks"]] == [False, True, False]
    assert result["same_channel_count"] == 1
    assert surroundings(scan, connected_channel=1, connected_band=None)["same_channel_count"] == 0


def test_connected_channel_is_the_largest_share_network():
    conn = connection(_roam_samples() + [_s(20, bssid="bb:bb:bb:bb:bb:bb", freq_mhz=5180,
                                              associated_at_boottime_s=200.0)])
    assert conn["networks"][0]["bssid"] == "bb:bb:bb:bb:bb:bb"  # 11 s vs 10 s
    assert connected_channel(conn) == 36
    assert connected_band(conn) == "5"
    assert connected_channel({"networks": []}) is None
    assert connected_band({"networks": []}) is None


# --- everything at once -------------------------------------------------------


def test_area_report_has_every_group_and_surroundings_only_with_a_scan():
    samples = [_s(i) for i in range(5)]
    without = area_report(samples)
    assert set(without) == {"connection", "signal", "rate", "reliability", "events", "signal_series"}
    with_scan = area_report(samples, [_net("01", 6, -50.0)])
    assert with_scan["surroundings"]["heard"] == 1
    assert with_scan["surroundings"]["same_channel_count"] == 1  # 2437 MHz is channel 6


def test_empty_samples_do_not_crash():
    report = area_report([])
    assert report["connection"]["connected_ratio"] is None
    assert report["signal"]["mean_dbm"] is None
    assert report["events"] == []
    assert report["signal_series"]["points"] == []


# --- surroundings from a closing snapshot ----------------------------------
# Negative control: temporarily rebuilding the snapshot path as
# presence-counting over the raw scans (the earlier shape) made
# test_walktest_api.py's consistency test fail on scans (11 != 10); restored.


def _scan(*networks):
    from glimta.core.models import ScanResult

    return ScanResult(networks=list(networks), interface="wlp2s0", source="iw:wlp2s0", scanned_at="t")


def test_surroundings_from_snapshot_is_the_snapshot_sides_own_table():
    from glimta.core.models import Network
    from glimta.core.snapshot_report import snapshot_aps
    from glimta.core.walktest_report import surroundings, surroundings_from_snapshot

    def a(bt, sig):
        return Network(bssid="aa:aa:aa:aa:aa:aa", ssid="bvj", band="2.4", channel=6, signal_dbm=sig, last_seen_boottime_s=bt)

    def b(bt):
        return Network(bssid="bb:bb:bb:bb:bb:bb", ssid=None, hidden=True, band="5", channel=36, signal_dbm=-70.0, last_seen_boottime_s=bt)

    # 4 scans -> N = 3. A is fresh on every scan; B is fresh on scan 1 only
    # (served cold from the table after that: same boottime).
    scans = [_scan(a(1, -50.0), b(1)), _scan(a(2, -52.0), b(2)), _scan(a(3, -54.0), b(2)), _scan(a(4, -56.0), b(2))]
    aps = snapshot_aps(scans, "snap")
    result = surroundings_from_snapshot(aps, connected_channel=6, connected_band="2.4")

    assert result["scans"] == 3
    assert result["heard"] == 2
    by_bssid = {row["bssid"]: row for row in result["networks"]}
    assert by_bssid["aa:aa:aa:aa:aa:aa"]["heard_count"] == 3
    assert by_bssid["aa:aa:aa:aa:aa:aa"]["signal_dbm"] == -54.0  # mean over the scans it was heard in (scans 1-3)
    assert by_bssid["aa:aa:aa:aa:aa:aa"]["same_channel"] is True
    assert by_bssid["bb:bb:bb:bb:bb:bb"]["heard_count"] == 1
    assert by_bssid["bb:bb:bb:bb:bb:bb"]["same_channel"] is False
    assert result["same_channel_count"] == 1
    # the numbers ARE the snapshot side's
    by_ap = {ap.bssid: ap for ap in aps}
    for bssid, row in by_bssid.items():
        assert row["heard_count"] == by_ap[bssid].heard
        assert row["signal_dbm"] == by_ap[bssid].mean_signal_dbm  # unrounded
    # same keys as the single-scan shape, which says scans=1
    single = surroundings([a(1, -50.0)], connected_channel=6, connected_band="2.4")
    assert single["scans"] == 1 and single["heard"] == 1
    assert set(single) == set(result)
    assert set(single["networks"][0]) == set(result["networks"][0])


def test_surroundings_from_snapshot_lists_a_never_heard_ap_without_counting_it():
    from glimta.core.models import Network
    from glimta.core.snapshot_report import snapshot_aps
    from glimta.core.walktest_report import surroundings_from_snapshot

    cold = Network(bssid="cc:cc:cc:cc:cc:cc", ssid="c", band="2.4", channel=1, signal_dbm=-80.0, last_seen_boottime_s=5.0)
    fresh = [Network(bssid="aa:aa:aa:aa:aa:aa", ssid="a", band="2.4", channel=6, signal_dbm=-50.0, last_seen_boottime_s=float(i)) for i in range(1, 4)]
    aps = snapshot_aps([_scan(fresh[0], cold), _scan(fresh[1], cold), _scan(fresh[2], cold)], "snap")
    result = surroundings_from_snapshot(aps, connected_channel=6, connected_band="2.4")
    assert result["scans"] == 2
    assert result["heard"] == 1
    cold_row = next(r for r in result["networks"] if r["bssid"] == "cc:cc:cc:cc:cc:cc")
    assert cold_row["heard_count"] == 0 and cold_row["signal_dbm"] is None
    assert result["networks"][-1] is cold_row  # unknown signal sorts last


def test_area_report_refuses_both_a_scan_and_a_snapshot():
    import pytest

    from glimta.core.walktest_report import area_report

    with pytest.raises(ValueError):
        area_report([], scan_networks=[], snapshot_aps=[])


# --- samples taken while a scan ran ---------------------------------------------


def _off(i, scan=False):
    return replace(_s(i, connected=False), during_scan=scan)


def test_a_disconnected_sample_during_a_scan_is_not_a_drop():
    samples = [_s(0), _s(1), _off(2, True), _off(3, True), _s(4), replace(_s(5), during_scan=True)]
    found = connection(samples)
    assert found["drops"]["count"] == 0
    assert events(samples) == []
    # Nothing is thrown away: the time without a connection is still that, and
    # the samples are counted apart.
    assert (found["connected_s"], found["drops"]["disconnected_s"]) == (4.0, 2.0)
    assert found["during_scan"] == {"samples": 3, "not_connected": 2, "disconnected_s": 2.0, "drops": 1}
    assert signal(samples)["mean_dbm"] == -70.0 and len(signal_series(samples)["points"]) == 6


def test_a_marked_sample_counts_in_the_signal_mean():
    samples = [_s(0, signal_dbm=-60.0), replace(_s(1, signal_dbm=-70.0), during_scan=True)]
    assert signal(samples)["mean_dbm"] == -65.0


def test_a_drop_that_outlasts_the_scan_begins_after_it():
    samples = [_s(0, signal_dbm=-66.0), _off(1, True), _off(2, True), _off(3), _off(4), _s(5)]
    assert connection(samples)["drops"]["count"] == 1
    (drop,) = events(samples)
    assert (drop["t_s"], drop["duration_s"], drop["from_dbm"]) == (3.0, 2.0, -66.0)
    assert connection(samples)["during_scan"]["drops"] == 0


def test_a_scan_does_not_split_a_drop_that_was_already_there():
    samples = [_s(0), _off(1), _off(2, True), _off(3), _off(4, True), _s(5)]
    assert connection(samples)["drops"]["count"] == 1
    (drop,) = events(samples)
    assert (drop["t_s"], drop["duration_s"], drop["to_bssid"]) == (1.0, 4.0, "aa:aa:aa:aa:aa:aa")
