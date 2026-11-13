"""Walk-test timing (W1, 2026-09-30).

The hardware walk test of 2026-09-30 stalled 4-6 s about every 6 s: each
sample listed every card (`iw dev`), and a USB dongle busy re-associating held
that listing. The loop then replayed the missed ticks as a burst of samples
with one whole-second stamp, and the report turned sample COUNTS into seconds.
These tests pin the three fixes: the sampler reads only the resolved card,
the loop skips missed ticks, and durations come from time.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from glimta.core.models.link import Link
from glimta.core.scanner.mock import MockScanner
from glimta.core.walktest_report import area_report, connection, events, signal
from glimta.core.walktests import WalkSample, build_walk_sample
from glimta.web.app import build_walktest_sample_factory
# _areas is the runner tests' autouse fixture (XDG home, site, "salon"); importing
# it here makes it apply to this module too.
from test_walktest_runner import _areas, _controller, _sample  # noqa: F401

T0 = datetime(2026, 9, 30, 11, 0, 0, tzinfo=timezone.utc)


def _at(seconds: float, spec: str = "milliseconds") -> str:
    return (T0 + timedelta(seconds=seconds)).isoformat(timespec=spec)


def _s(t, connected=True, dbm=-60.0, bssid="aa:aa:aa:aa:aa:aa", spec="milliseconds"):
    return WalkSample(
        at_utc=_at(t, spec), connected=connected, bssid=bssid if connected else None,
        signal_dbm=dbm if connected else None, signal_avg_dbm=None, tx_bitrate_mbps=None,
        rx_bitrate_mbps=None, tx_retries=None, tx_failed=None, beacon_loss=None,
        rx_bytes=None, tx_bytes=None, associated_at_boottime_s=1.0,
    )


# --- durations from time ---------------------------------------------------


def _gap_and_burst():
    """Connected at 0, 1, 2 (the sample at 2 at -85 dBm); nothing until 7 (a
    5 s stall); a burst of four disconnected samples all stamped 7; connected
    again at 9 and 10; the area ends at 11."""
    return (
        [_s(0), _s(1), _s(2, dbm=-85.0)]
        + [_s(7, connected=False) for _ in range(4)]
        + [_s(9), _s(10)]
    )


def test_durations_follow_the_timestamps():
    samples = _gap_and_burst()
    conn = connection(samples, ended_at=_at(11, "seconds"))
    # 0->1, 1->2, 2->7 (the stall stays with the sample before it), 7->9 for
    # the burst (three zero-length copies and one 2 s), 9->10, 10->11.
    assert conn["duration_s"] == 11.0
    assert conn["connected_s"] == 9.0
    assert conn["drops"] == {"count": 1, "disconnected_s": 2.0}   # counting would say 4
    assert conn["connected_ratio"] == round(9 / 11, 3)
    drop = [e for e in events(samples, ended_at=_at(11, "seconds")) if e["kind"] == "drop"]
    assert (drop[0]["t_s"], drop[0]["duration_s"]) == (7.0, 2.0)
    # 5 s at -85 (2 -> 7), not one sample's worth.
    assert signal(samples, ended_at=_at(11, "seconds"))["below_threshold_s"] == 5.0


def test_the_ratio_never_exceeds_one_after_rounding():
    """Seconds 2.96 connected of 2.96: a rounded 3.0 over the unrounded total
    would read 1.014 - the ratio comes from the unrounded seconds."""
    samples = [_s(0), _s(0.98), _s(1.97)]
    conn = connection(samples, ended_at=None)
    assert conn["connected_ratio"] == 1.0
    assert conn["networks"][0]["share"] == 1.0


def test_without_an_end_the_last_sample_lasts_one_median_interval():
    samples = [_s(0), _s(1), _s(2), _s(3)]
    assert connection(samples)["duration_s"] == 4.0
    # An end stamp a fraction BEFORE the last millisecond sample (whole-second
    # truncation) falls back to the median gap (1.0 of 1.0, 1.0, 1.4) rather
    # than going negative.
    samples = [_s(0), _s(1), _s(2), _s(3.4)]
    assert connection(samples, ended_at=_at(3, "seconds"))["duration_s"] == 4.4


def test_old_whole_second_stamps_and_new_millisecond_stamps_both_read():
    stamp = build_walk_sample(Link(connected=False), []).at_utc
    assert re.search(r"T\d{2}:\d{2}:\d{2}\.\d{3}\+00:00$", stamp), stamp
    mixed = [_s(0, spec="seconds"), _s(1, spec="seconds"), _s(2.5), _s(3.25)]
    report = area_report(mixed, ended_at=_at(4, "seconds"))
    assert report["connection"]["duration_s"] == 4.0
    assert report["signal_series"]["points"][2][0] == 2.5


# --- the sampler reads only the resolved card --------------------------------


class _BusyListing(MockScanner):
    """A second card busy in the listing: once armed, listing or resolving
    interfaces takes 2 s (the 2026-09-30 dongle took 4-6 s)."""

    armed = False

    def list_interfaces(self):
        if self.armed:
            time.sleep(2.0)
        return super().list_interfaces()

    def resolve_link_interface(self, requested=None):
        if self.armed:
            time.sleep(2.0)
        return super().resolve_link_interface(requested)


def test_a_busy_interface_listing_does_not_delay_the_sampler():
    scanner = _BusyListing()
    resolved, sample = build_walktest_sample_factory(SimpleNamespace(scanner=scanner))
    assert resolved is not None
    scanner.armed = True
    start = time.monotonic()
    reading = sample()
    assert time.monotonic() - start < 0.5
    assert reading.connected is True


# --- the loop skips missed ticks ----------------------------------------------


def test_a_late_sample_does_not_replay_the_missed_ticks():
    """Interval 50 ms; the first reading takes 300 ms (six ticks). Replaying
    would follow it with a burst of back-to-back samples; skipping waits for
    the next tick still in the future."""
    calls: list[float] = []

    def sample():
        calls.append(time.monotonic())
        if len(calls) == 1:
            time.sleep(0.3)
        return _sample()

    controller, _ = _controller(sample, sample_interval_s=0.05, default_ceiling_s=0.7)
    controller.start(area_ids=["salon"], ceiling_s=0.7)
    controller._session.join(timeout=10)
    gaps = [b - a for a, b in zip(calls[1:], calls[2:])]
    assert len(calls) >= 4
    assert min(gaps) > 0.02, gaps   # replayed ticks would be ~0 apart
    assert len(calls) <= 10          # ideal 0.7 s / 50 ms = 14 minus the ~5 skipped ticks


# --- W2: the landing AP -----------------------------------------------------------


def test_a_drop_names_the_ap_it_landed_on():
    samples = [_s(0), _s(1), _s(2, connected=False), _s(3, bssid="bb:bb:bb:bb:bb:bb")]
    drop = [e for e in events(samples) if e["kind"] == "drop"]
    assert (drop[0]["from_bssid"], drop[0]["to_bssid"]) == ("aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb")


def test_a_drop_to_the_end_lands_nowhere():
    samples = [_s(0), _s(1), _s(2, connected=False)]
    drop = [e for e in events(samples) if e["kind"] == "drop"]
    assert drop[0]["to_bssid"] is None


def test_a_drop_back_to_the_same_ap_names_it_and_stays_a_reconnect():
    back = _s(3)
    back = WalkSample(**{**back.__dict__, "associated_at_boottime_s": 2.0})   # re-associated
    samples = [_s(0), _s(1), _s(2, connected=False), back]
    found = events(samples)
    drop = [e for e in found if e["kind"] == "drop"][0]
    assert drop["to_bssid"] == "aa:aa:aa:aa:aa:aa"
    assert [e for e in found if e["kind"] == "reconnect"] == [
        {"t_s": 3.0, "kind": "reconnect", "bssid": "aa:aa:aa:aa:aa:aa"}]
