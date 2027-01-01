"""Turning one walk-test area's raw samples into the numbers a result
screen shows - snapshot_report.py's sibling.

PURE. Every function here takes what it needs as arguments (the samples,
the derived segments, a scan's networks) and returns plain dicts and
lists. Nothing reads a file, nothing knows about HTTP: the web layer
(glimta/web/app.py, _walktest_area_summary) reads samples.jsonl and
scan_00.json off disk and calls in. Same reason the numbers live in core
at all: a Pro report and a site comparison will want the same figures,
and a computation buried in the web layer gets copied by its second
caller.

Two rules inherited from the rest of the walk-test layer:

- Counter deltas are NEVER a plain last-minus-first. ``compute_sample_
  deltas`` (glimta.core.walktests) already refuses to subtract across a
  re-association (the driver's counters reset there), and ``reliability``
  sums only the per-step deltas it computed - the boundary is skipped,
  not bridged. A plain subtraction across that boundary produces a
  small or negative number that looks like a measurement.
- Nothing is interpolated. A signal series point is a real sample (the
  first of its bucket when thinned), never a bucket average; a sample
  without a signal is ``None`` in the series, not a carried-over value, and
  the series says whether it was connected.

Time inside an area is ``t_s``: seconds since the area's FIRST sample.

Durations come from TIME, not from counting samples: a sample's state lasts
until the next sample's ``at_utc``, and the last one until the area's end
(``ended_at``) - or one median interval when the end is not known. Samples are
now stamped to the millisecond. Older recordings carry whole seconds and can
hold catch-up bursts (several samples with one stamp after a stalled read); for
them the durations are approximate - a gap before a burst is credited to the
sample before it.
"""

from __future__ import annotations

from datetime import datetime
from itertools import pairwise
from typing import Sequence

from glimta.core.connections import members_of, unclear_bssids
from glimta.core.holes import GAP_SECONDS, is_hole
from glimta.core.models import Network
from glimta.core.snapshot_report import ApSummary
from glimta.core.models.frequency import band_for_freq, channel_for_freq
from glimta.core.models.vocabulary import RATE_APPROXIMATE
from glimta.core.network_name import hidden_key
from glimta.core.walktests import (
    ConnectionSegment,
    WalkSample,
    compute_sample_deltas,
    derive_connection_segments,
    link_changes,
    multi_link_of,
)

#: A DISPLAY threshold for "time spent on a weak signal" - not a measured
#: limit of anything. -80 dBm is where most clients start struggling to
#: hold a usable rate; the number is here so the screen can say "below
#: -80 dBm for 40 s", not so the code can judge the network.
WEAK_SIGNAL_DBM = -80

#: Ceiling on signal-series points handed to a chart (see ``signal_series``).
SIGNAL_SERIES_MAX_POINTS = 300
#: The closed set of event kinds an area digest carries.
EVENT_ROAM = "roam"
EVENT_DROP = "drop"
EVENT_RECONNECT = "reconnect"
EVENT_LINK_CHANGE = "link_change"
EVENT_KINDS = (EVENT_ROAM, EVENT_DROP, EVENT_RECONNECT, EVENT_LINK_CHANGE)


def _t(sample: WalkSample) -> datetime:
    return datetime.fromisoformat(sample.at_utc)


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 1) if values else None


def _times(samples: Sequence[WalkSample]) -> list[float]:
    """t_s for every sample - seconds since the first one."""
    if not samples:
        return []
    start = _t(samples[0])
    return [round((_t(s) - start).total_seconds(), 1) for s in samples]


def _durations(samples: Sequence[WalkSample], ended_at: str | None = None) -> list[float]:
    """How long each sample's state lasted, in seconds: until the next
    sample's stamp; the last sample until ``ended_at`` when that is known
    and not before it (a whole-second end stamp can fall a fraction before
    a millisecond sample), else one median interval."""
    if not samples:
        return []
    stamps = [_t(s) for s in samples]
    out = [max(0.0, (b - a).total_seconds()) for a, b in zip(stamps, stamps[1:])]
    last = None
    if ended_at:
        try:
            last = (datetime.fromisoformat(ended_at) - stamps[-1]).total_seconds()
        except ValueError:
            last = None
        if last is not None and last < 0:
            last = None
    if last is None:
        last = _sample_interval_s(samples, _times(samples))
    out.append(last)
    return out


def _sample_interval_s(samples: Sequence[WalkSample], times: list[float]) -> float:
    """How long one sample "lasts" - the median gap between consecutive
    samples (1.0 at the runner's 1 Hz), so a count of samples can become
    seconds. A single sample lasts one nominal second."""
    if len(samples) < 2:
        return 1.0
    gaps = sorted(b - a for a, b in zip(times, times[1:]))
    return gaps[len(gaps) // 2] or 1.0


def _drop_runs(samples: Sequence[WalkSample]) -> tuple[list[tuple[int, int]], int]:
    """The drops, as ``(first, after)`` sample indexes, and how many runs of
    disconnected samples are none because a scan ran throughout.

    A run is every disconnected sample from one connected sample to the next.
    A sample taken during a scan is no evidence of a drop - the scan can take
    the radio off the connection - so the drop begins at the run's first
    sample taken without one, and lasts until the device is connected again.
    One rule for the count and for the events."""
    drops: list[tuple[int, int]] = []
    under_scan = 0
    i = 0
    while i < len(samples):
        if samples[i].connected:
            i += 1
            continue
        start = i
        while i < len(samples) and not samples[i].connected:
            i += 1
        first = next((k for k in range(start, i) if not samples[k].during_scan), None)
        if first is None:
            under_scan += 1
        else:
            drops.append((first, i))
    return drops, under_scan


def _changing(samples: Sequence[WalkSample]) -> set[int]:
    """The samples at which a connection was on its way from one set of links
    to another, the first of the new set included."""
    return {i for before, after in link_changes(samples) for i in range(before + 1, after + 1)}


def _bands(sample: WalkSample) -> list[str | None]:
    """The band of each link of `sample`, in the order of its link_bssids
    where it has them; None where it is not known."""
    freqs = sample.link_freqs_mhz or (None,) * len(sample.link_bssids)
    return [band_for_freq(freq) for freq in freqs]


def _multi_link_side(sample: WalkSample | None, side: str) -> dict:
    """What an event about a multi-link connection also says: the address of
    the whole and its links, under keys that begin with `side`."""
    return {f"{side}{key}": value for key, value in sample.multi_link_keys().items()} if sample is not None else {}


# --- 1. connection -----------------------------------------------------------


def connection(
    samples: Sequence[WalkSample],
    segments: Sequence[ConnectionSegment] | None = None,
    ended_at: str | None = None,
) -> dict:
    """``duration_s``, ``connected_s``, ``connected_ratio``, ``drops``
    (``count`` and ``disconnected_s``), and ``networks``: one entry per
    BSSID seen in ``segments`` (derived from the samples when not given),
    with the ssid/freq/band/channel of that network's first sample (and,
    without a name, whether it was hidden: ``network_name.hidden_key``) and
    ``share`` = its connected seconds over ``duration_s``, sorted by share,
    largest first. A BSSID that appears in two separate segments (left and
    came back) is one network with the two spans added up. A multi-link
    connection is one entry, known by the address of the whole: it also has
    ``mld_address`` and ``link_bssids``, and its bssid, freq, band and channel
    are None unless it had one and the same link all the time
    (``walktests.multi_link_of``). ``during_scan``
    counts the samples taken while a scan ran, apart: ``samples`` all of them,
    ``not_connected`` those without a connection, ``disconnected_s`` how long
    those lasted (part of ``drops.disconnected_s``, which is all the time
    without a connection), and ``drops`` the runs that would have been a drop
    and are not counted as one (``_drop_runs``).

    Every duration is time (see the module docstring): ``duration_s`` is
    the sum of the samples' durations - from the first sample to the area's
    end - and ``connected_s`` + ``disconnected_s`` add up to it. At an even
    1 Hz with no end time this is the old count x interval exactly. (``t_s``
    in the series and events is unchanged: seconds since the first sample.)
    Without a sample nothing was watched, so ``drops`` holds None, not 0."""
    if not samples:
        return {
            "duration_s": 0.0, "connected_s": 0.0, "connected_ratio": None,
            "drops": {"count": None, "disconnected_s": None}, "networks": [],
            "during_scan": {"samples": 0, "not_connected": 0, "disconnected_s": 0.0, "drops": 0},
        }
    durations = _durations(samples, ended_at)
    duration_s = sum(durations)
    if segments is None:
        segments = derive_connection_segments(samples)

    # Each connection's time and samples, by its key.
    seconds: dict[str, float] = {}
    of_key: dict[str, list[WalkSample]] = {}
    for sample, lasted in zip(samples, durations):
        if sample.connected and sample.key:
            seconds[sample.key] = seconds.get(sample.key, 0.0) + lasted
            of_key.setdefault(sample.key, []).append(sample)
    connected_s = sum(one_lasted for one, one_lasted in zip(samples, durations) if one.connected)
    per_key: dict[str, dict] = {}
    for segment in segments:
        if segment.key not in per_key:
            own = of_key.get(segment.key)
            first = own[0] if own else None
            multi = multi_link_of(own) if own else {}
            bssid = multi.pop("bssid", segment.bssid)
            freq = multi.pop("freq_mhz", first.freq_mhz if first else None)
            if multi:
                multi["link_bssids"] = list(multi["link_bssids"])
            per_key[segment.key] = {
                "ssid": first.ssid if first else None,
                **(hidden_key(first.ssid, first.hidden) if first else {}),
                "bssid": bssid,
                **multi,
                "freq_mhz": freq,
                "band": band_for_freq(freq),
                "channel": channel_for_freq(freq),
                "connected_s": round(seconds.get(segment.key, 0.0), 1),
            }
    total_span = duration_s  # the whole area - same definition
    # Ratios from the unrounded seconds: a rounded numerator over an
    # unrounded total can read 1.001 (seen with millisecond stamps).
    connected_exact = min(connected_s, total_span)
    connected_s = round(connected_exact, 1)

    networks = []
    for key, entry in per_key.items():
        entry["share"] = round(seconds.get(key, 0.0) / total_span, 3) if total_span else None
        networks.append(entry)
    networks.sort(key=lambda n: n["share"] or 0.0, reverse=True)

    # An area that starts disconnected is a drop too.
    drops, under_scan = _drop_runs(samples)
    disconnected = sum(one_lasted for s, one_lasted in zip(samples, durations) if not s.connected)
    off_during_scan = [one_lasted for s, one_lasted in zip(samples, durations, strict=True) if s.during_scan and not s.connected]

    return {
        "duration_s": round(duration_s, 1),
        "connected_s": connected_s,
        "connected_ratio": round(connected_exact / total_span, 3) if total_span else None,
        "drops": {"count": len(drops), "disconnected_s": round(float(disconnected), 1)},
        "networks": networks,
        "during_scan": {
            "samples": sum(1 for s in samples if s.during_scan),
            "not_connected": len(off_during_scan),
            "disconnected_s": round(float(sum(off_during_scan)), 1),
            "drops": under_scan,
        },
    }


# --- 2. signal ---------------------------------------------------------------


def signal(samples: Sequence[WalkSample], ended_at: str | None = None) -> dict:
    """``mean``/``min``/``max`` of ``signal_dbm`` over CONNECTED samples that
    carry one; ``unknown_count`` is how many connected samples did not
    (station dump missing that field, or no matching station) and were
    left out rather than counted as anything. ``below_threshold_s`` is
    seconds spent under ``WEAK_SIGNAL_DBM`` (strictly below), from time, and
    ``measured_s`` the seconds that have a signal at all - what a share of
    ``below_threshold_s`` is taken of: the time without a signal was neither
    above the threshold nor below it."""
    durations = _durations(samples, ended_at)
    values = [s.signal_dbm for s in samples if s.connected and s.signal_dbm is not None]
    unknown = sum(1 for s in samples if s.connected and s.signal_dbm is None)
    measured = sum(
        lasted for s, lasted in zip(samples, durations, strict=True) if s.connected and s.signal_dbm is not None
    )
    below = sum(
        lasted for s, lasted in zip(samples, durations)
        if s.connected and s.signal_dbm is not None and s.signal_dbm < WEAK_SIGNAL_DBM
    )
    return {
        "mean_dbm": _mean(values),
        "min_dbm": min(values) if values else None,
        "max_dbm": max(values) if values else None,
        "unknown_count": unknown,
        "measured_s": round(measured, 1),
        "below_threshold_s": round(below, 1),
        "threshold_dbm": WEAK_SIGNAL_DBM,
    }


# --- 3. rate -----------------------------------------------------------------


def rate(samples: Sequence[WalkSample]) -> dict:
    """Mean negotiated rx/tx rate (Mbit/s) and the MCS range, over connected
    samples that report each field - a ``None`` is left out, never zero.
    ``tx_mbit_min`` names the lowest tx rate seen and ``tx_mbit_min_at_s``
    when (t_s) - the moment a chart should point at. ``rx_mcs_approximate`` /
    ``tx_mcs_approximate`` are there, and true, only where an MCS of the range
    was worked out from the rate rather than reported."""
    times = _times(samples)
    rx = [s.rx_bitrate_mbps for s in samples if s.connected and s.rx_bitrate_mbps is not None]
    tx = [s.tx_bitrate_mbps for s in samples if s.connected and s.tx_bitrate_mbps is not None]
    rx_mcs = [s.rx_mcs for s in samples if s.connected and s.rx_mcs is not None]
    tx_mcs = [s.tx_mcs for s in samples if s.connected and s.tx_mcs is not None]
    tx_min = None
    tx_min_at = None
    for sample, t in zip(samples, times):
        if sample.connected and sample.tx_bitrate_mbps is not None:
            if tx_min is None or sample.tx_bitrate_mbps < tx_min:
                tx_min, tx_min_at = sample.tx_bitrate_mbps, t
    return {
        "rx_mbit_mean": _mean(rx),
        "tx_mbit_mean": _mean(tx),
        "rx_mcs_min": min(rx_mcs) if rx_mcs else None,
        "rx_mcs_max": max(rx_mcs) if rx_mcs else None,
        "tx_mcs_min": min(tx_mcs) if tx_mcs else None,
        "tx_mcs_max": max(tx_mcs) if tx_mcs else None,
        "tx_mbit_min": tx_min,
        "tx_mbit_min_at_s": tx_min_at,
        **{
            f"{side}_mcs_approximate": True for side in ("rx", "tx")
            if any(s.connected and getattr(s, f"{side}_mcs") is not None and getattr(s, f"{side}_mark") == RATE_APPROXIMATE
                   for s in samples)
        },
    }


# --- 4. reliability: counter deltas ------------------------------------------


def reliability(samples: Sequence[WalkSample], ended_at: str | None = None) -> dict:
    """Retries / failures / beacon loss accrued over the area, as the SUM of
    the per-step deltas ``compute_sample_deltas`` computed.

    A re-association inside the area (``associated_at_boottime_s`` changed)
    resets the driver's counters, and ``compute_sample_deltas`` marks that
    step ``reason="reassociation"`` with no numbers - so the boundary is
    SKIPPED here, never bridged: with retries 100 -> 150 before it and
    5 -> 20 after, the answer is 50 + 15 = 65, not 20 - 100. The same goes
    for steps it could not compute (disconnected on either side, boottime
    unknown): they add nothing rather than something made up.
    A step where ``associated_at_boottime_s`` did NOT change but any of the
    three counters (tx_retries, tx_failed, beacon_loss) is lower than in the
    previous sample is a counter reset too (the driver started again without
    a new association): that step's three deltas are all skipped, never
    entered as negative numbers, and the next step counts from the lower
    sample. It is a skipped step, not a re-association.
    ``tx_retries_per_min`` is over ``connected_s`` (the connected samples'
    durations, from time), not the area's duration - retries only accrue
    while associated - and None when nothing was connected.
    When no step at all could be counted - every one skipped, or a single
    sample and so no step - the three sums and the rate are None: nothing was
    measured, and a 0 would say that nothing was lost. The same for one
    counter alone: a card that never gives it has None there, whatever the
    other two say (and no rate when it is the retries).
    ``skipped_steps`` counts the steps that contributed nothing (including
    the counter resets above), and ``reassociations`` how many of them were
    re-associations. A step inside a change of links (``link_changes``) is
    skipped like any other, and is no re-association.
    """
    deltas = compute_sample_deltas(samples)
    changing = _changing(samples)
    # Retries only accrue while associated, so the rate is per CONNECTED
    # minute - over the whole area, a half-disconnected walk would read as
    # half the retry rate it actually had. None when nothing was connected:
    # no rate, not zero.
    connected_s = sum(
        lasted for s, lasted in zip(samples, _durations(samples, ended_at)) if s.connected
    )
    totals: dict[str, int | None] = {"tx_retries": None, "tx_failed": None, "beacon_loss": None}
    skipped = reassoc = 0
    for i, delta in enumerate(deltas):
        if delta.reason is not None:
            if delta.reason != "no_predecessor":
                skipped += 1
            if delta.reason == "reassociation" and i not in changing:
                reassoc += 1
            continue
        steps = {counter: getattr(delta, counter) for counter in totals}
        if any(d is not None and d < 0 for d in steps.values()):
            # A counter fell under the same association: a reset, not a
            # measurement. The whole step is skipped (see the docstring).
            skipped += 1
            continue
        for name, step in steps.items():
            if step is not None:
                totals[name] = (totals[name] or 0) + step
    retries = totals["tx_retries"]
    return {
        "tx_retries_delta": retries,
        "tx_retries_per_min": round(retries / (connected_s / 60.0), 1) if retries is not None and connected_s else None,
        "connected_s": round(connected_s, 1),
        "tx_failed_delta": totals["tx_failed"],
        "beacon_loss_delta": totals["beacon_loss"],
        "reassociations": reassoc,
        "skipped_steps": skipped,
    }


def card_retries(samples: Sequence[WalkSample]) -> dict | None:
    """The card's own retry counter (``WalkSample.retry_counter``) over the
    area: ``delta`` and ``per_min``, with ``basis`` (what it counts) and
    ``measured_s``, the time the counted steps cover. None when no sample has
    the counter. Beside ``reliability``, never in it: it counts everything the
    card sends on the band, not this connection's retries.

    A step is from one sample with the counter to the next. It counts when
    both are on the same known band - the counter is the band's - and the
    counter did not fall: a lower one began again, and the next step starts
    from it. It is the card's, so an access point in between or a new
    association changes nothing. Without a step that counts, ``delta`` and
    ``per_min`` are None: nothing was measured, not 0."""
    counted = [(s, t) for s, t in zip(samples, _times(samples), strict=True) if s.retry_counter is not None]
    if not counted:
        return None
    delta, measured = None, 0.0
    for (before, then), (here, now) in pairwise(counted):
        band = band_for_freq(before.freq_mhz)
        step = here.retry_counter - before.retry_counter
        if band is None or band != band_for_freq(here.freq_mhz) or step < 0 \
                or before.retry_counter_basis != here.retry_counter_basis:
            continue
        delta = (delta or 0) + step
        measured += now - then
    return {
        "delta": delta,
        "per_min": round(delta / (measured / 60.0), 1) if delta is not None and measured else None,
        "measured_s": round(measured, 1),
        "basis": counted[-1][0].retry_counter_basis,
    }


# --- 5. events ---------------------------------------------------------------


def events(
    samples: Sequence[WalkSample],
    segments: Sequence[ConnectionSegment] | None = None,
    ended_at: str | None = None,
) -> list[dict]:
    """The area's connection events in time order, each ``{"t_s", "kind",
    ...}``:

    - ``roam``: two consecutive segments with DIFFERENT keys and no
      disconnected sample between them - the association moved without
      dropping. Carries ``from_bssid``/``to_bssid`` and the signal on each
      side (``from_dbm`` at the old segment's last sample, ``to_dbm`` at
      the new one's first).
    - ``drop``: a run of disconnected samples - ``duration_s`` (from the
      run's first sample to the next connected one, or to the area's end;
      time, not a count), plus the bssid it dropped from and
      ``from_dbm``, the signal of the last connected sample before the run
      (null when the area starts disconnected or that sample had none), and
      ``to_bssid``: the AP of the first connected sample after the run -
      where the device landed, which may be a different AP - or null
      when the area ends disconnected. Samples taken during a scan neither
      make a drop nor begin one (``_drop_runs``). A drop that comes back to the same AP
      names that AP here and is also a ``reconnect`` below, as before.
    - ``reconnect``: the same key again but a changed
      ``associated_at_boottime_s`` - re-associated to the same AP, whether
      after a drop or silently between two connected samples. Not where the
      links changed on the way: that is the next one, once.
    - ``link_change``: the same multi-link connection over another set of
      links (``walktests.link_changes``), at the first sample that names the
      new set. No roam, no drop and no reconnect. Carries both sets like a
      roam's two sides, and ``from_bands``/``to_bands``: the band of each link
      in the order of ``from_link_bssids``/``to_link_bssids``, null where it
      is not known (a walk test recorded before the frequencies were). A
      side whose links have no address has no BSSIDs, and the bands alone.

    The key is the BSSID, or the address of a multi-link connection as a
    whole. An event about one also carries ``mld_address`` and
    ``link_bssids`` (``from_``/``to_`` in front of both, like the bssid's), and
    its bssid is None unless the connection had one link just then.

    The segment boundaries come from ``derive_connection_segments``; this
    only classifies them (and the gaps between them) - it does not re-walk
    key changes itself.
    """
    if not samples:
        return []
    if segments is None:
        segments = derive_connection_segments(samples)
    times = _times(samples)
    durations = _durations(samples, ended_at)
    by_time = {s.at_utc: (place, s) for place, s in enumerate(samples)}
    out: list[dict] = []

    # roams: consecutive segments, different key, adjacent samples
    for previous, current in zip(segments, segments[1:]):
        if previous.key == current.key:
            continue
        i_prev = by_time[previous.to_utc][0]
        i_cur = by_time[current.from_utc][0]
        if i_cur != i_prev + 1:
            continue  # a disconnected gap sits between them: no roam (a drop, below)
        out.append({
            "t_s": times[i_cur],
            "kind": EVENT_ROAM,
            "from_bssid": samples[i_prev].bssid,
            "to_bssid": samples[i_cur].bssid,
            **_multi_link_side(samples[i_prev], "from_"),
            **_multi_link_side(samples[i_cur], "to_"),
            "from_dbm": samples[i_prev].signal_dbm,
            "to_dbm": samples[i_cur].signal_dbm,
        })

    for first, after in _drop_runs(samples)[0]:
        last = next((s for s in reversed(samples[:first]) if s.connected), None)
        landed = samples[after] if after < len(samples) else None
        out.append({
            "t_s": times[first],
            "kind": EVENT_DROP,
            "duration_s": round(sum(durations[first:after]), 1),
            "from_bssid": last.bssid if last else None,
            "from_dbm": last.signal_dbm if last else None,
            "to_bssid": landed.bssid if landed else None,
            **_multi_link_side(last, "from_"),
            **_multi_link_side(landed, "to_"),
        })

    for before, after in link_changes(samples):
        out.append({
            "t_s": times[after],
            "kind": EVENT_LINK_CHANGE,
            "from_bssid": samples[before].bssid,
            "to_bssid": samples[after].bssid,
            **_multi_link_side(samples[before], "from_"),
            **_multi_link_side(samples[after], "to_"),
            "from_bands": _bands(samples[before]),
            "to_bands": _bands(samples[after]),
        })

    # reconnects: same key, associated_at changed
    changing = _changing(samples)
    previous_connected: WalkSample | None = None
    for i, sample in enumerate(samples):
        if not sample.connected:
            continue
        if (
            previous_connected is not None
            and i not in changing
            and sample.key == previous_connected.key
            and sample.associated_at_boottime_s is not None
            and previous_connected.associated_at_boottime_s is not None
            and sample.associated_at_boottime_s != previous_connected.associated_at_boottime_s
        ):
            out.append({"t_s": times[i], "kind": EVENT_RECONNECT, "bssid": sample.bssid,
                        **sample.multi_link_keys()})
        previous_connected = sample

    out.sort(key=lambda e: e["t_s"])
    return out


# --- 6. signal series --------------------------------------------------------


def signal_series(
    samples: Sequence[WalkSample], max_points: int = SIGNAL_SERIES_MAX_POINTS, gap_seconds: float = GAP_SECONDS
) -> dict:
    """``points``: ``[[t_s, signal_dbm or None, connected], ...]`` for a chart -
    a sample without a signal is ``None``, never a value carried over, and
    ``connected`` tells a connected one from one that was not.

    Thinned to at most ``max_points`` when the area is longer: every
    ``step_samples``-th sample is kept (the FIRST of each bucket - a real
    measurement, not a bucket average), and the last sample is always
    kept so the series ends where the area did. ``thinned`` says whether
    that happened and ``step_s`` how far apart the kept points are.

    ``gaps``: ``[[from_s, to_s], ...]``, the times without samples
    (glimta.core.holes, the Live window's rule), which a chart does not draw a
    line across. Decided on every sample, not on the kept points, whose
    distance is the thinning's. Only there when there is such a time.
    ``gap_seconds`` is another limit than the recorder's own, for samples that
    were planned further apart.
    """
    times = _times(samples)
    n = len(samples)
    step = 1
    if n > max_points:
        step = -(-n // max_points)  # ceil
    kept = list(range(0, n, step))
    if n and kept[-1] != n - 1:
        # Always end where the area did. When the bucket-firsts already fill
        # max_points, the last bucket's first sample gives way to the area's
        # last sample - still a real measurement, and the cap holds.
        if len(kept) >= max_points:
            kept[-1] = n - 1
        else:
            kept.append(n - 1)
    points = [
        [times[i], samples[i].signal_dbm if samples[i].connected else None, samples[i].connected]
        for i in kept
    ]
    interval = _sample_interval_s(samples, times) if n else 1.0
    stamps = [_t(s).timestamp() for s in samples]
    gaps = [[times[i], times[i + 1]] for i in range(n - 1) if is_hole(stamps[i], stamps[i + 1], gap_seconds)]
    return {
        "points": points,
        "thinned": step > 1,
        "step_samples": step,
        "step_s": round(step * interval, 1),
        "sample_count": n,
        **({"gaps": gaps} if gaps else {}),
    }


# --- 7. surroundings: the closing scan(s) --------------------------------------


def _same_channel(network: Network, connected_channel: int | None, connected_band: str | None) -> bool:
    """Its channel AND band equal the connected network's (channel 1 on
    6 GHz is not channel 1 on 2.4 GHz; plain equality within the band for
    now, overlapping widths are a later refinement). With the connected
    channel or band unknown, nothing is on the same channel - a guess would
    be worse than a blank."""
    return (
        connected_channel is not None
        and connected_band is not None
        and network.channel == connected_channel
        and network.band == connected_band
    )


def _surroundings_shape(rows: list[dict], connected_channel, connected_band, scans: int) -> dict:
    rows.sort(key=lambda r: (r["signal_dbm"] is None, -(r["signal_dbm"] or 0)))
    return {
        # Heard at least once: every row for one scan (a row IS a table
        # entry); for a snapshot, the rows detection rate heard at least
        # once - an AP served cold from the kernel's table on every scan
        # is listed (0/N) but not counted here.
        "heard": sum(1 for r in rows if r["heard_count"] > 0),
        "networks": rows,
        "same_channel_count": sum(1 for r in rows if r["same_channel"]),
        "connected_channel": connected_channel,
        "connected_band": connected_band,
        "scans": scans,
    }


def _links_heard(networks: Sequence[Network], connections: Sequence[ConnectionSegment]) -> dict[str, str]:
    """BSSID -> the address of the whole connection, for every scanned network
    that is a link of a multi-link one of `connections` - also one listed more
    than once, whichever of the records is the link."""
    return {bssid: c.mld_address for c in connections if c.mld_address
            for bssid in (*(n.bssid for n in members_of(networks, c)), *unclear_bssids(networks, c))}


def _link_of(bssid: str, links: dict[str, str]) -> dict:
    return {"mld_address": links[bssid]} if bssid in links else {}


def surroundings(
    networks: Sequence[Network],
    connected_channel: int | None,
    connected_band: str | None = None,
    connections: Sequence[ConnectionSegment] = (),
) -> dict:
    """The one closing scan seen from the connected network: ``heard`` (how
    many BSSIDs), ``networks`` sorted by signal (strongest first, unknown
    signal last), each with ``same_channel`` (see ``_same_channel``) and
    ``heard_count`` (always 1 here - one scan), plus ``same_channel_count``
    and ``scans`` (1). A row without a name says whether it was hidden
    (``network_name.hidden_key``). A row that is a link of a multi-link one of
    ``connections`` (what the area was connected to) carries that connection's
    ``mld_address``. Same shape as ``surroundings_from_snapshot`` so a
    result screen reads both the same way."""
    rows = []
    links = _links_heard(networks, connections)
    for network in networks:
        rows.append({
            "ssid": network.ssid,
            **hidden_key(network.ssid, network.hidden),
            "bssid": network.bssid,
            **_link_of(network.bssid, links),
            "band": network.band,
            "channel": network.channel,
            "signal_dbm": network.signal_dbm,
            "heard_count": 1,
            "same_channel": _same_channel(network, connected_channel, connected_band),
        })
    return _surroundings_shape(rows, connected_channel, connected_band, scans=1)


def surroundings_from_snapshot(
    aps: Sequence[ApSummary],
    connected_channel: int | None,
    connected_band: str | None = None,
    connections: Sequence[ConnectionSegment] = (),
) -> dict:
    """The same picture from a closing SNAPSHOT (capture_mode="snapshot"),
    built from the snapshot side's OWN per-AP table
    (``glimta.core.snapshot_report.snapshot_aps``) so the walk-test panel and
    the Snapshots screen give the same numbers for the same snapshot - one row
    per BSSID:

    - ``heard_count`` - detection rate's X: the scans in which the AP's
      entry was updated since the scan before (its boottime rose), not merely
      present in the table;
    - ``signal_dbm`` - the heard-weighted mean the snapshot merge computes;
    - ``ssid``/``band``/``channel`` - the AP's latest appearance;
    - ``heard`` - APs heard at least once; ``scans`` - the snapshot's N
      (meta.scan_count: measurement scans, warmup excluded).

    An empty ``aps`` (a snapshot whose detection rate is Uncomputable is
    not passed here at all - the caller reports the reason instead) gives
    heard 0 and scans 0.
    """
    rows = []
    scans = 0
    networks = [Network(bssid=one_ap.bssid, ssid=one_ap.ssid, band=one_ap.band, channel=one_ap.channel) for one_ap in aps]
    links = _links_heard(networks, connections)
    for ap, network in zip(aps, networks, strict=True):
        scans = ap.scans  # the same N on every row of one snapshot
        rows.append({
            "ssid": ap.ssid,
            **hidden_key(ap.ssid, ap.hidden),
            "bssid": ap.bssid,
            **_link_of(ap.bssid, links),
            "band": ap.band,
            "channel": ap.channel,
            # Unrounded, like the Snapshots area detail's own mean: the page
            # rounds once (to a whole dBm), so both screens show the same
            # number for the same snapshot - a 0.1 step here first made
            # -64.54 read -64 on one screen and -65 on the other.
            "signal_dbm": ap.mean_signal_dbm,
            "heard_count": ap.heard,
            "same_channel": _same_channel(network, connected_channel, connected_band),
        })
    return _surroundings_shape(rows, connected_channel, connected_band, scans=scans)


def connected_channel(connection_summary: dict) -> int | None:
    """The channel the closing scan is judged against: the network with the
    largest share in ``connection()``'s result (its list is already sorted
    that way), or None when nothing was connected."""
    networks = connection_summary.get("networks") or []
    return networks[0]["channel"] if networks else None


def connected_band(connection_summary: dict) -> str | None:
    """The band of the same largest-share network - ``surroundings`` needs
    both, a channel number alone is ambiguous across bands."""
    networks = connection_summary.get("networks") or []
    return networks[0]["band"] if networks else None


# --- everything at once -----------------------------------------------------


def area_report(
    samples: Sequence[WalkSample],
    scan_networks: Sequence[Network] | None = None,
    snapshot_aps: Sequence[ApSummary] | None = None,
    ended_at: str | None = None,
    gap_seconds: float = GAP_SECONDS,
) -> dict:
    """All seven groups for one area, keyed by group name - what the web
    layer merges into an area row - and ``card_retries`` where the card has a
    counter of its own. ``surroundings`` is present only when a
    closing scan exists: ``scan_networks`` (the one scan of a "single"
    area) or ``snapshot_aps`` (a "snapshot" area's closing snapshot, as
    ``snapshot_report.snapshot_aps`` tabulates it) - the caller passes
    whichever the area has, never both. ``ended_at`` is the area's end
    (area-meta.json, stamped when sampling stopped): the last sample lasts
    until then; without it, one median interval. ``gap_seconds`` as in
    ``signal_series``."""
    if scan_networks is not None and snapshot_aps is not None:
        raise ValueError("an area has one closing scan or one closing snapshot, not both")
    segments = derive_connection_segments(samples)
    conn = connection(samples, segments, ended_at)
    report = {
        "connection": conn,
        "signal": signal(samples, ended_at),
        "rate": rate(samples),
        "reliability": reliability(samples, ended_at),
        "events": events(samples, segments, ended_at),
        "signal_series": signal_series(samples, gap_seconds=gap_seconds),
    }
    card = card_retries(samples)
    if card is not None:
        report["card_retries"] = card
    if scan_networks is not None:
        report["surroundings"] = surroundings(
            scan_networks, connected_channel(conn), connected_band(conn), segments
        )
    elif snapshot_aps is not None:
        report["surroundings"] = surroundings_from_snapshot(
            snapshot_aps, connected_channel(conn), connected_band(conn), segments
        )
    return report
