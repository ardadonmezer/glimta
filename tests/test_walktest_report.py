"""glimta.core.walktest_report: the per-area numbers, on synthetic sample
lists with KNOWN answers - no disk, no runner, no HTTP.

The reliability test is the negative-control target: its 65 is the sum of
two per-step deltas across a re-association, and a plain last-minus-first
would print -80 there.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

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
    assert result["points"][0] == [0.0, -50.0]
    assert result["points"][-1] == [899.0, samples[899].signal_dbm]
    # first of each bucket, a real sample - never an average
    assert result["points"][1] == [3.0, samples[3].signal_dbm]


def test_short_series_is_not_thinned_and_a_drop_is_null():
    samples = [_s(0), _s(1, connected=False), _s(2, signal_dbm=-61.0)]
    result = signal_series(samples)
    assert result["thinned"] is False and result["step_samples"] == 1
    assert result["points"] == [[0.0, -70.0], [1.0, None], [2.0, -61.0]]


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
