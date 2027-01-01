"""Detection rate: how many of a snapshot's scans each AP counts as heard in.

Derived at REPORT time, never at record time. What gets stored is the raw
``last_seen_boottime_s`` per BSS; X/N is worked out here by comparing that value
across consecutive scans, so a change to the method can be applied to
recordings that already exist.

Why not just count BSS rows: ``iw scan`` returns the kernel's BSS table, not
what was heard on that sweep. Table entries live about 30 s, so back-to-back
scans keep the table warm and a naive count gives every AP 10/10 - the metric
would tell nothing apart, and weak-AP detection (the whole reason a snapshot
exists) collapses. The thresholdless discriminator:

    an AP was heard in scan i  <=>  its ``last_seen_boottime_s`` is greater than
    in scan i-1, or the AP was absent from scan i-1.

"Heard" is this metric's word for exactly that. The value is the platform's
last update of the entry, and a driver may stamp an entry when it reports it:
a risen value is the best sign there is of a frame heard since the scan
before, not a proof of one.

The first scan is the reference: it has no predecessor to compare against, and a
cold first sweep is a measured outlier anyway. 11 scans -> N = 10.

Signal statistics per AP are taken over ONLY the scans that AP was heard in - a
2/10 AP's mean is the mean of two samples - so the three numbers (mean signal,
min/max, X/N) have to be read together. An AP that was in the table but never
updated stays in the result at 0/N with undefined signal stats: "present
but not heard once in the measurement window" is precisely what a site survey
is looking for, most often on 6 GHz, and dropping it would hide the AP's
existence from the user.

One missing ``last_seen_boottime_s`` anywhere, or one empty scan anywhere, makes
the WHOLE snapshot ``Uncomputable`` - the metric is not computed for the scans
or APs that are fine. This looks strict but it is not. The boottime field comes
from the parser and every BSS in one ``iw scan`` output goes through the same
code path, so its absence is in practice a property of the RECORDING (an older
recording made before the field existed, an anon-json record, possibly an
Android snapshot), not of individual APs. An empty scan is a capture that FAILED
(seen for real: 11 of 11 ``iw scan`` calls returning "resource busy", every list
empty) - an empty list carries no distinction between "no AP was heard" and "the
scan did not run", so folding it into "0 heard over N" is the same silent-wrong
the honesty rule exists to prevent. A partial result would also invent a third
state between "heard 0 times" and "cannot be known", a distinction with nothing
behind it. This is a deliberate choice, not a gap - and ``Uncomputable`` is a
typed value rather than an exception because that outcome is common and
expected, not an error.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from glimta.core.models import Network


@dataclass(frozen=True)
class ApDetection:
    """One AP's detection over one snapshot.

    ``heard`` of ``scans`` is X of N. The signal statistics are computed over
    only the scans this AP was heard in, and are ``None`` when it was heard in
    none of them (or only in scans that carried no signal): an undefined
    statistic is reported as undefined, never as ``0`` or ``-100``.
    """

    heard: int
    scans: int
    mean_signal_dbm: float | None
    min_signal_dbm: float | None
    max_signal_dbm: float | None


@dataclass(frozen=True)
class DetectionRate:
    """Per-BSSID detection for one snapshot. ``n`` is N: the counted scans, one
    fewer than the number of scans passed in."""

    n: int
    per_bssid: dict[str, ApDetection]


#: The closed set of Uncomputable.reason codes.
UNCOMPUTABLE_ALL_SCANS_EMPTY = "all_scans_empty"
UNCOMPUTABLE_EMPTY_SCAN = "empty_scan_in_snapshot"
UNCOMPUTABLE_MISSING_BOOTTIME = "missing_last_seen_boottime_s"
UNCOMPUTABLE_REASONS = (UNCOMPUTABLE_ALL_SCANS_EMPTY, UNCOMPUTABLE_EMPTY_SCAN, UNCOMPUTABLE_MISSING_BOOTTIME)


@dataclass(frozen=True)
class Uncomputable:
    """This snapshot has no detection rate; the caller should say so rather than
    show a number.

    Not an error: older recordings made before the field existed, anon-json
    records and possibly Android snapshots have no ``last_seen_boottime_s``,
    and a snapshot whose captures failed has empty scans - both land here as
    a matter of course. ``reason`` is a short code for the caller,
    not a sentence for a user: ``"missing_last_seen_boottime_s"``,
    ``"all_scans_empty"``, ``"empty_scan_in_snapshot"``.
    """

    reason: str


#: What ``detection_rate`` returns: the numbers, or an explicit "cannot".
DetectionResult = DetectionRate | Uncomputable


def detection_rate(scans: Sequence[Sequence[Network]]) -> DetectionResult:
    """Consecutive scans of one snapshot -> per-AP X/N plus signal statistics.

    ``scans`` is ordered oldest first and INCLUDES the reference scan at index
    0. Fewer than two scans raises ``ValueError`` - that is a caller mistake,
    not a state of the data.

    Two data states make the whole snapshot ``Uncomputable`` rather than a
    partial or a misleading result:

    - An empty scan (no networks at all - a capture that failed, e.g. every
      ``iw scan`` returning "resource busy"). An empty list cannot tell "nothing
      was heard" from "the scan did not run"; scoring it as "0 heard over N"
      would report a confident zero for a measurement that never happened.
      ``reason`` is ``"all_scans_empty"`` when every scan is empty (including the
      reference), ``"empty_scan_in_snapshot"`` when only some are.
    - Any network anywhere without ``last_seen_boottime_s`` (``reason``
      ``"missing_last_seen_boottime_s"``): the discriminator needs that value
      for every AP in every scan.
    """
    if len(scans) < 2:
        raise ValueError(
            "detection_rate needs the reference scan plus at least one more"
        )

    empty = [place for place, one_scan in enumerate(scans) if len(one_scan) == 0]
    if len(empty) == len(scans):
        return Uncomputable(reason=UNCOMPUTABLE_ALL_SCANS_EMPTY)
    if empty:
        return Uncomputable(reason=UNCOMPUTABLE_EMPTY_SCAN)

    by_scan: list[dict[str, Network]] = []
    for scan in scans:
        indexed: dict[str, Network] = {}
        for network in scan:
            if network.last_seen_boottime_s is None:
                return Uncomputable(reason=UNCOMPUTABLE_MISSING_BOOTTIME)
            indexed[network.bssid] = network
        by_scan.append(indexed)

    n = len(by_scan) - 1

    bssids: set[str] = set()
    for indexed in by_scan:
        bssids.update(indexed)

    per_bssid: dict[str, ApDetection] = {}
    for bssid in bssids:
        heard = 0
        heard_signals: list[float] = []
        for i in range(1, len(by_scan)):
            here = by_scan[i].get(bssid)
            if here is None:
                continue
            before = by_scan[i - 1].get(bssid)
            if (
                before is None
                or here.last_seen_boottime_s > before.last_seen_boottime_s
            ):
                heard += 1
                if here.signal_dbm is not None:
                    heard_signals.append(here.signal_dbm)

        if heard_signals:
            mean: float | None = sum(heard_signals) / len(heard_signals)
            low: float | None = min(heard_signals)
            high: float | None = max(heard_signals)
        else:
            mean = low = high = None

        per_bssid[bssid] = ApDetection(
            heard=heard,
            scans=n,
            mean_signal_dbm=mean,
            min_signal_dbm=low,
            max_signal_dbm=high,
        )

    return DetectionRate(n=n, per_bssid=per_bssid)
