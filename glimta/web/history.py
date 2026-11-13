"""A short RSSI history: the last 60 seconds of the connected link.

Two design decisions are worth stating, because both are visible on screen.

1. **No background thread.** The history is filled only when /api/link is
   actually called. A poller running behind the user's back would sample even
   with no browser open, and would claim measurements nobody asked for. The
   consequence is that closing the tab leaves a hole in the window - which is
   exactly what the second decision is about.

2. **A hole is a hole.** Two samples further apart than `gap_seconds` are NOT
   joined: they are returned in separate segments and drawn as separate lines.
   Joining them with a straight line would assert that the signal held steady
   over a period nobody measured. A sample with no signal (disconnected, or a
   reading `iw link` did not print) breaks the line for the same reason - it is
   never plotted as some substitute value.

The clock is injectable so the behaviour can be tested without waiting a minute
in real time. The default is `time.monotonic`, not wall clock: a clock
adjustment (NTP step, suspend/resume) must not turn into a fake gap or, worse,
into two samples that appear simultaneous.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable

WINDOW_SECONDS = 60.0

# The page polls every 2 seconds. A gap is called a gap at 5 s - comfortably
# more than one missed poll (jitter, a slow response) and comfortably less than
# the pause a switched-away tab produces. The number is exposed in the API
# response so the page never has to hardcode its own copy.
GAP_SECONDS = 5.0

# An upper bound on stored samples, so a client polling in a tight loop cannot
# grow the buffer without limit. At the intended 2 s cadence a 60 s window holds
# about 30.
MAX_SAMPLES = 600


@dataclass(frozen=True)
class Sample:
    """One reading. signal_dbm=None means "measured, but no signal to report"."""

    t: float
    signal_dbm: float | None


@dataclass
class Scan:
    """A scan attempt: when we asked, and when we stopped.

    A span rather than a moment, and mutable for that reason - the end is not
    known when the start is recorded.

    It was a single timestamp until v1.3, which was accurate while the scan
    began the instant we asked for it. Now the request goes through polkit,
    and between asking and scanning there can be a person deciding whether to
    type a password. A tick drawn at the request would sit minutes away from
    the dip it claims to explain - the exact opposite of what marking scans is
    for. A span says what we actually know: somewhere in this window, we were
    the ones holding the radio.
    """

    started: float
    ended: float | None = None


class RssiHistory:
    """A time-windowed ring buffer of RSSI samples plus the scan moments.

    Scan moments are kept alongside the samples because `iw scan` briefly
    interrupts the connection: the dip it causes is real, and if it were not
    marked the user would read their own scan as a connection problem.
    """

    def __init__(
        self,
        window_seconds: float = WINDOW_SECONDS,
        gap_seconds: float = GAP_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.window_seconds = float(window_seconds)
        self.gap_seconds = float(gap_seconds)
        self._clock = clock
        self._samples: deque[Sample] = deque(maxlen=MAX_SAMPLES)
        self._scans: deque[Scan] = deque(maxlen=MAX_SAMPLES)
        # FastAPI runs synchronous endpoints in a threadpool, so /api/link and
        # /api/scan can touch the buffer at the same time.
        self._lock = threading.Lock()

    # --- writing -----------------------------------------------------------

    def add(self, signal_dbm: float | None, at: float | None = None) -> Sample:
        """Record one reading. A missing signal is stored as None, not skipped.

        Storing it matters: the None is what breaks the line at a disconnect.
        Dropping the sample instead would leave the points on either side within
        `gap_seconds` of each other and they would be joined, drawing straight
        through a period when there was no connection at all.
        """
        sample = Sample(t=self._now(at), signal_dbm=signal_dbm)
        with self._lock:
            self._samples.append(sample)
        return sample

    def mark_scan(self, at: float | None = None) -> Scan:
        """Open a scan span. The caller closes it with `end_scan`.

        Returns the record rather than a timestamp so the caller cannot close
        the wrong one: two scans cannot overlap today, but nothing here should
        depend on that staying true.
        """
        scan = Scan(started=self._now(at))
        with self._lock:
            self._scans.append(scan)
        return scan

    def end_scan(self, scan: Scan, at: float | None = None) -> Scan:
        """Close a scan span. Idempotent: closing twice keeps the first answer.

        Called from a `finally`, so it runs after a scan that failed or timed
        out as well - an attempt that ended badly still held the radio, and the
        dip it caused is still ours to admit.
        """
        with self._lock:
            if scan.ended is None:
                scan.ended = self._now(at)
        return scan

    def _now(self, at: float | None) -> float:
        return self._clock() if at is None else float(at)

    # --- reading -----------------------------------------------------------

    def snapshot(self, now: float | None = None) -> dict:
        """The window as segments and scan marks.

        Times are reported as `age_s`, seconds before now, so the page never has
        to reconcile its own clock with the server's. Points inside a segment run
        oldest first; segments themselves run oldest first too.
        """
        now = self._now(now)
        samples, scans = self._in_window(now)

        segments: list[list[dict]] = []
        current: list[dict] = []
        previous_t: float | None = None

        for sample in samples:
            if sample.signal_dbm is None:
                # A measured "no signal": end the line here, and do not let the
                # next point join across it.
                if current:
                    segments.append(current)
                    current = []
                previous_t = None
                continue
            if current and (previous_t is None or sample.t - previous_t > self.gap_seconds):
                segments.append(current)
                current = []
            current.append(
                {"age_s": _age(now, sample.t), "signal_dbm": sample.signal_dbm}
            )
            previous_t = sample.t
        if current:
            segments.append(current)

        return {
            "window_seconds": self.window_seconds,
            "gap_seconds": self.gap_seconds,
            "sample_count": len(samples),
            # Samples in the window carrying no signal. Reported rather than
            # hidden: "30 samples, 4 of them without a signal" is a different
            # statement from "26 samples".
            "unmeasured_count": sum(1 for s in samples if s.signal_dbm is None),
            # The moments we asked and there was no connection. Deliberately
            # separate from the holes between segments: an outage is a
            # MEASUREMENT ("not connected at 14:02"), while a hole is the absence
            # of one ("nobody was watching"). Drawing them the same way would
            # turn a closed tab into a reported dropout.
            "outages": [{"age_s": _age(now, s.t)} for s in samples if s.signal_dbm is None],
            "segments": segments,
            # Spans, not ticks. `end_age_s` is 0 while a scan is still running,
            # which is the truth: it reaches the right-hand edge because it has
            # not stopped. `ongoing` says which of the two that is, so the page
            # never has to infer it from a zero.
            "scans": [
                {
                    "age_s": _age(now, s.started),
                    "end_age_s": _age(now, s.ended) if s.ended is not None else 0.0,
                    "ongoing": s.ended is None,
                }
                for s in scans
            ],
        }

    def _in_window(self, now: float) -> tuple[list[Sample], list[Scan]]:
        """Everything newer than the window, dropping what fell out of it.

        A scan is kept while any part of it is still inside the window: one that
        started before the left edge and has not finished is the single most
        useful thing on the chart, because it is the one somebody is waiting on.
        """
        cutoff = now - self.window_seconds
        with self._lock:
            while self._samples and self._samples[0].t < cutoff:
                self._samples.popleft()
            while (
                self._scans
                and self._scans[0].ended is not None
                and self._scans[0].ended < cutoff
            ):
                self._scans.popleft()
            # Samples may carry a caller-supplied time, so a clock that has not
            # reached them yet is possible in tests; the future is not shown.
            return (
                [s for s in self._samples if s.t <= now],
                [s for s in self._scans if s.started <= now],
            )


def _age(now: float, t: float) -> float:
    """Seconds before now. 0 is the right-hand edge of the chart."""
    return round(now - t, 3)
