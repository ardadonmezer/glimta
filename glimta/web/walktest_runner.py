"""The walk-test runner: one background thread sampling `iw link` + `station
dump` at ~1 Hz across several areas in sequence, pausing between them for the
user to confirm moving on.

Mirrors SnapshotController/SnapshotSession's STRUCTURAL shape (glimta/web/
snapshot_runner.py) - one controller instance on app.state, at most one
session under a lock, a daemon thread, try/except/finally releasing
ownership on every exit - but the loop itself (``WalkTestSession._loop`` /
``_run_one_area``) is walk-test specific end to end and shares no code with
AutoScanSession's or SnapshotSession's own ``run_turn``, for the same
reason ``run_turn`` is not shared between those two: the three loops fail,
retry and finish in genuinely different ways, and a shared "run one turn"
abstraction would only end up branching on which caller it is. What IS
shared is the mutual-exclusion primitive (``ScanActivity``) and, one layer
below this module, the merge/derive functions in ``glimta.core.walktests``.

The differences from SnapshotController/SnapshotSession, and why:

- Ownership of ``ScanActivity`` is held for the WHOLE walk-test, not
  re-acquired per area (see WalkTestSession's docstring) - a snapshot's
  ownership window IS its one run, but a walk-test's run spans several areas
  with idle gaps between them, and releasing in those gaps would let an
  auto-scan start and hold the radio when the user resumes walking.
- The interface is resolved ONCE at ``start()``, from a caller-supplied
  ``link_factory`` - same idea as SnapshotController's ``scan_factory``, but
  this module cannot reuse that factory's shape unchanged: a walk-test needs
  the SAME resolved interface for both the 1 Hz sampler and the closing scan,
  so ``scan_factory`` here takes the already-resolved interface rather than
  re-resolving it (see WalkTestController's own docstring).
- There is no retry policy for sampling. A snapshot's `iw scan` fails in
  ways worth waiting out (device busy, a timeout); this loop's failure mode
  is narrower and terminal instead - the wireless interface itself is gone
  (the card was unplugged) - so any exception from the sample callable ends
  the WHOLE walk-test rather than being retried. A normal "not connected"
  reading is NOT an exception - the sample callable returns a
  WalkSample(connected=False, ...) for that, same as any other tick's data.

capture_mode decides what the CLOSING of an area records, once
environment_scan is on: ``"single"`` takes one ``iw scan`` and writes it as
the area's own scan_00.json; ``"snapshot"`` takes a full snapshot - the
same 11-scan loop the Snapshots panel runs, ``glimta.core.snapshot_capture.
run_snapshot_capture`` - into the AREA's own ``snapshots/`` tree, and the
walk-test keeps only the snapshot_id: a walk-test's snapshot is the area's
snapshot. That loop is ownership-free on purpose:
this session already holds the activity flag for the whole walk-test, so
it calls the loop directly rather than asking SnapshotController to
acquire a second time and be refused. Neither mode scans DURING an area's
visit; sampling is `iw link`/`station dump` throughout.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from glimta import messages
from glimta.core.models import ScanResult
from glimta.core.scanner.errors import InterfaceGone, NoWirelessHardware, UnknownInterface
from glimta.core.models.frequency import channel_for_freq
from glimta.core.snapshot_capture import run_snapshot_capture
from glimta.core.snapshots import (
    DEFAULT_SITE_ID,
    SnapshotMeta,
    UnknownArea,
    create_snapshot_dir,
    delete_snapshot_dir,
    list_areas,
    sites_root,
    write_snapshot_meta,
)
from glimta.web.snapshot_runner import _safe_connection
from glimta.core.walktests import (
    CAPTURE_MODES,
    SAMPLE_INTERVAL_S,
    WalkSample,
    WalktestAreaMeta,
    WalktestMeta,
    create_walktest_area_dir,
    create_walktest_dir,
    delete_walktest_area_dir,
    derive_connection_segments,
    write_walktest_area_meta,
    write_walktest_meta,
    write_walktest_scan,
)
from glimta.core.walktests import append_walk_sample as _append_walk_sample
from glimta.web.run_errors import StorageFailed, classify, log_run_error, run_error
from glimta.web.scan_activity import ScanActivity

log = logging.getLogger(__name__)
# The closing snapshot is the SAME measurement the Snapshots panel takes:
# the same fixed 11 turns (one warm-up plus 10 measured scans) and,
# by default, the same set of failures worth retrying. Imported, not
# copied - a walk-test snapshot that ran a different N would not be
# comparable with the area's other snapshots, which is the whole point of
# filing it under the area.
from glimta.web.snapshot_runner import (
    PLANNED_SCANS,
    RETRY_DELAY_SECONDS,
    TRANSIENT_SCAN_ERRORS,
    WARMUP_SCANS,
)

#: The duration ceiling is per-AREA, not per whole walk-test - a
#: user who leaves the app open in one room must not have the WHOLE tour cut
#: short, only that one room's sampling.
DEFAULT_AREA_CEILING_S = 30 * 60.0

#: start()'s default capture mode - one closing scan per area. The other
#: value, "snapshot", is what the module docstring describes; the wizard
#: always states one explicitly (glimta/web/app.py's WalktestRunCommand).
CAPTURE_MODE = "single"
CAPTURE_MODE_SNAPSHOT = "snapshot"

ABORT_REASON_USER_STOP = "user_stop"
#: The wireless interface disappeared mid-sample (the card was unplugged) -
#: the one sampling failure this runner treats as fatal to the WHOLE walk-test
#: rather than to one tick.
ABORT_REASON_INTERFACE_LOST = "interface_lost"
#: Anything else unhandled reaching WalkTestSession._loop's own outer guard -
#: a write failing, a bug - same role as snapshot_runner's ABORT_REASON_SCAN_FAILED.
ABORT_REASON_INTERNAL_ERROR = "internal_error"


def _card_gone(exc: BaseException) -> bool:
    """Whether a sampling failure says the card itself is gone. The sampler
    reads the card it resolved at start, so an unplugged card is the
    scanner's InterfaceGone - not an unknown name, which only a fresh
    listing would raise. The scanner decides it; nothing here reads the
    words of a failure."""
    return isinstance(exc, (InterfaceGone, UnknownInterface, NoWirelessHardware))

#: What the live session is doing right now - WalkTestController.status()'s
#: "phase". Stated by the backend rather than derived on the
#: page from area_status[current_area] == "done": that derivation cannot
#: tell "the closing scan is still in flight" (a few seconds during which
#: no button should be offered) from "waiting for Next area / Finish", and
#: the first edge case a screen meets would derive it wrong. None while no
#: area is in progress - before the first area starts and after _finish().
PHASE_SAMPLING = "sampling"
PHASE_CLOSING_SCAN = "closing_scan"
PHASE_AWAITING_NEXT = "awaiting_next"


class WalkTestBusy(Exception):
    """Ownership of the shared scan activity could not be acquired.

    Carries data, not a sentence - same rule as SnapshotBusy/AutoScanBusy.
    """

    fields = ("owner",)

    def __init__(self, owner: str | None) -> None:
        self.owner = owner
        super().__init__()

    def __str__(self) -> str:
        return f"WalkTestBusy(owner={self.owner!r})"


class WalkTestRejected(Exception):
    """A start() call's own arguments do not make sense, before anything on
    disk or the activity flag is touched. Same shape as SnapshotRejected."""

    fields = ("problem",)

    def __init__(self, problem: str) -> None:
        self.problem = problem
        super().__init__()

    def __str__(self) -> str:
        return f"WalkTestRejected(problem={self.problem!r})"


class WalkTestPhaseMismatch(Exception):
    """An action that only makes sense in one phase was asked for in
    another - today only finish(), which is meaningful solely while the
    session waits between two areas (PHASE_AWAITING_NEXT): "finish" while
    sampling has no honest answer (stop() is what discards a half area),
    and while the closing scan runs there is nothing to decide yet.

    Carries the phase the session was actually in (data, not a sentence -
    same rule as WalkTestBusy), so a 409 body can say which.
    """

    fields = ("phase",)

    def __init__(self, phase: str | None) -> None:
        self.phase = phase
        super().__init__()

    def __str__(self) -> str:
        return f"WalkTestPhaseMismatch(phase={self.phase!r})"


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class WalkTestSession:
    """One run of the walk-test loop: a daemon thread visiting several areas
    in the order given, pausing after each one for ``next_area()``.

    ``sample`` is a zero-argument callable returning one WalkSample - the
    interface is already resolved into it by the controller's
    ``link_factory``, same shape as SnapshotSession's ``scan``. ``scan`` is
    likewise zero-argument, for the closing scan an area gets when it
    finishes - called once for capture_mode="single", PLANNED_SCANS times
    (through run_snapshot_capture) for "snapshot".

    Ownership of ``activity`` is acquired by the CONTROLLER before this
    session exists and released by THIS session's own loop, but only once,
    at the very end of the whole walk-test - never between areas. Two areas
    of a `single` walk-test do not compete with each other for the radio (both
    are `iw link`/`station dump`, needing no root, disturbing nothing), so
    there is nothing to release FOR between them; releasing anyway would only
    open a window for auto-scan to grab the radio while the user is mid-walk
    to the next room, and re-acquiring on ``next_area()`` could then fail -
    a walk-test that can be interrupted by an unrelated auto-scan tick is not
    what "one activity at a time" was for.
    """

    def __init__(
        self,
        sample: Callable[[], WalkSample],
        scan: Callable[[], ScanResult],
        walktest_dir: Path,
        meta: WalktestMeta,
        area_names: dict[str, str],
        activity: ScanActivity,
        *,
        ceiling_s: float = DEFAULT_AREA_CEILING_S,
        sample_interval_s: float = SAMPLE_INTERVAL_S,
        root: Path | None = None,
        transient_errors: tuple[type[Exception], ...] = TRANSIENT_SCAN_ERRORS,
        retry_delay_s: float = RETRY_DELAY_SECONDS,
        connection_reader=None,
        block_behind: Callable[[Exception, str | None], str | None] | None = None,
        source_platform: str,
    ) -> None:
        #: The scanner's platform word, asked by the controller when the
        #: walk-test started: what a closing snapshot's meta says.
        self._source_platform = source_platform
        self._sample = sample
        #: The closing snapshot's connection readings (capture_mode="snapshot"):
        #: THE reader the direct snapshot path uses, handed down from the
        #: controller - never derived from self._sample(), so the same two
        #: fields are not produced two different ways. None (older callers,
        #: tests) leaves both fields None: "not recorded", the run unaffected.
        self._connection_reader = connection_reader
        #: (failure, card) -> the sentence for a known block that kept the card
        #: from being read, or None. Asked once per failure.
        self._block_behind = block_behind
        #: What it said for the sampling failure that ended the run, and for
        #: the closing of the current area. In status() alone: the record keeps
        #: its codes and words.
        self._block_error: str | None = None
        self._closing_block_error: str | None = None
        self._scan = scan
        self._walktest_dir = walktest_dir
        self._meta = meta
        self._area_names = area_names
        self._activity = activity
        self._ceiling_s = ceiling_s
        self._sample_interval_s = sample_interval_s
        #: Where the AREA tree lives - a closing snapshot is created under
        #: sites/<site>/areas/<area>/snapshots/, not under this walk-test.
        self._root = root
        #: Which closing-snapshot scan failures are retried - same
        #: injection as SnapshotController's, for the same circular-import
        #: reason (ScanInProgress lives in glimta.web.run_errors).
        self._transient_errors = transient_errors
        self._retry_delay_s = retry_delay_s

        #: Whole-test abort signal (stop(), or a fatal sampling failure).
        self._stop = threading.Event()
        self._last_error_code: str | None = None
        #: "Done with this area" - meaningful only while THIS area is
        #: actively sampling; cleared at the start of every area's loop so a
        #: call that arrives outside that window cannot leak into the next
        #: area (see _run_one_area).
        self._finish_area = threading.Event()
        #: "Move on to the next area" - meaningful only while waiting
        #: between two areas.
        self._advance = threading.Event()
        #: "End the test here, as done" - the other answer to the same
        #: between-areas wait (finish()). Never consulted while
        #: an area is sampling: finish() itself refuses outside that wait.
        self._finish_test = threading.Event()
        self._finished_early = False
        #: Set by finish_area()/next_area()/finish()/stop() in addition to
        #: their own flag, purely to shorten how long a cancellable wait sleeps -
        #: clearing it can race a concurrent set (whoever loses just waits
        #: one more tick), which is harmless because every decision point
        #: re-checks the SPECIFIC flag it cares about, never this one alone.
        self._wake = threading.Event()
        #: The phase and the between-areas flags change together under this:
        #: finish() checks the phase and sets its flag in one
        #: step, and the wait decides and leaves the phase in one step - so a
        #: finish() that answers 200 ends the test HERE, never one area later.
        self._control = threading.Lock()

        self._done = threading.Event()
        self._current_area: str | None = None
        self._current_area_samples = 0
        self._area_started_monotonic: float | None = None
        self._phase: str | None = None
        self._last_closed_area: dict | None = None
        self._latest_sample: dict | None = None
        #: {"done", "total"} while (and after) a "snapshot" area's closing
        #: snapshot runs, None for a "single" area - status()'s
        #: closing_progress. Set to 0/N before the first scan, advanced by
        #: run_snapshot_capture's on_progress, cleared when the NEXT area
        #: starts sampling (like last_closed_area, it stays readable while
        #: the between-areas screen is up).
        self._closing_progress: dict | None = None
        self._abort_reason: str | None = None
        self._last_error: str | None = None
        self._last_error_detail: str | None = None
        self._started_monotonic = time.monotonic()
        self._thread = threading.Thread(
            target=self._loop, name="glimta-walktest", daemon=True
        )

    # --- lifecycle ------------------------------------------------------

    def start(self) -> None:
        self._thread.start()

    def stop(self, timeout: float | None = None) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread.ident is not None:
            self._thread.join(timeout)

    def finish_area(self) -> None:
        self._finish_area.set()
        self._wake.set()

    def next_area(self) -> None:
        """Move on from between two areas. While an area is sampling it is
        not asked for, and does nothing: kept, it would let that area's end
        move on with no one confirming it. From the closing scan
        on it is kept - the area is about to wait for exactly this."""
        with self._control:
            if self._phase == PHASE_SAMPLING:
                return
            self._advance.set()
        self._wake.set()

    def finish(self) -> None:
        """End the walk-test now, as "done", without visiting the remaining
        planned areas - the user's deliberate "that is enough", which is
        not an abort: every area visited so far is complete
        and kept, there is no half area to discard, and the record must not
        sit next to a crash in a list. Only while waiting between two areas
        (PHASE_AWAITING_NEXT); any other phase raises WalkTestPhaseMismatch
        naming the phase - stop() is the call that ends a test mid-area.

        The LAST planned area needs no finish(): _loop ends the test as
        "done" on its own once that area's finish_area() completes.
        """
        with self._control:
            if self._phase != PHASE_AWAITING_NEXT:
                raise WalkTestPhaseMismatch(self._phase)
            self._finish_test.set()
        self._wake.set()

    def join(self, timeout: float | None = None) -> None:
        if self._thread.ident is not None:
            self._thread.join(timeout)

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    @property
    def meta(self) -> WalktestMeta:
        return self._meta

    @property
    def current_area(self) -> str | None:
        return self._current_area

    @property
    def current_area_sample_count(self) -> int:
        return self._current_area_samples

    @property
    def phase(self) -> str | None:
        """One of PHASE_SAMPLING / PHASE_CLOSING_SCAN / PHASE_AWAITING_NEXT,
        or None while no area is in progress (see the constants)."""
        return self._phase

    @property
    def last_closed_area(self) -> dict | None:
        """``{"area_id", "area_name", "scan_error", ...}`` for the most recently
        CLOSED area (its samples written, its closing scan attempted), or
        None before any area has closed. ``scan_error`` is None when the
        closing scan succeeded. NOT cleared when the next area starts
        sampling - it is overwritten only when the next area closes, so it
        is always a true statement about the last closed area rather than a
        message that vanishes on a phase change; a screen that only wants
        it during PHASE_AWAITING_NEXT gates on the phase itself."""
        return self._last_closed_area

    @property
    def closing_progress(self) -> dict | None:
        """``{"done", "total"}`` for a capture_mode="snapshot" area's closing
        snapshot - 0/N the moment it starts, N/N once it is on disk - kept
        through the between-areas wait; None for "single" (there is no
        progress to show for one scan) and before the first closing."""
        return None if self._closing_progress is None else dict(self._closing_progress)

    @property
    def latest_sample(self) -> dict | None:
        """``{"connected", "ssid", "bssid", "signal_dbm", "freq_mhz",
        "channel", "rx_mbit", "tx_mbit"}`` for the most recent sample of
        the current (or, between areas, the just-closed) area - what a
        recording screen shows so 20 minutes of sampling is not only a
        counter ticking. None until the first sample of the walk-test;
        every field but ``connected`` is None on a disconnected sample, and
        a rate iw did not print stays None rather than reading as zero. A
        multi-link connection with several links has no bssid, freq_mhz or
        channel; its sample has ``link_bands`` instead, a key no other has.
        Updated AFTER the sample's line is appended to
        samples.jsonl, so status() never shows a sample that is not yet on
        disk (disk can be ahead of status by one sample for an instant,
        never behind). Not cleared on PHASE_AWAITING_NEXT - same rule as
        last_closed_area: it stays a true statement about the last sample
        taken."""
        return self._latest_sample

    @property
    def elapsed_s(self) -> float:
        return round(time.monotonic() - self._started_monotonic, 1)

    @property
    def current_area_elapsed_s(self) -> float | None:
        """Seconds since the CURRENT area started sampling, or None before
        the first area. Distinct from elapsed_s (the whole walk-test): the
        recording screen's "auto-finishes in" counts against the per-area
        ceiling, which elapsed_s cannot answer. Keeps counting
        through closing_scan/awaiting_next until the next area starts."""
        if self._area_started_monotonic is None:
            return None
        return round(time.monotonic() - self._area_started_monotonic, 1)

    @property
    def last_error(self) -> str | None:
        return self._last_error

    @property
    def last_error_detail(self) -> str | None:
        return self._last_error_detail

    @property
    def last_error_code(self) -> str | None:
        """Which kind of failure ended the run (glimta.web.run_errors), or None."""
        return self._last_error_code

    @property
    def block_error(self) -> str | None:
        """The sentence for what kept the card from being read, where the
        sampling failure that ended the run came from a known block outside
        the application; None otherwise. `last_error` and its code are what
        they are without it."""
        return self._block_error

    def _ask_block(self, exc: Exception) -> str | None:
        return None if self._block_behind is None else self._block_behind(exc, self._meta.interface)

    # --- the loop ---------------------------------------------------------

    def _loop(self) -> None:
        try:
            write_walktest_meta(self._walktest_dir, self._meta)
            completed_all = False
            planned = list(self._meta.planned_areas)
            for idx, area_id in enumerate(planned):
                if self._stop.is_set():
                    self._abort_reason = ABORT_REASON_USER_STOP
                    break
                if self._run_one_area(area_id):
                    break  # _run_one_area already set self._abort_reason
                if idx == len(planned) - 1:
                    completed_all = True
                    break
                if not self._wait_for_advance():
                    break  # stop() or finish() fired while waiting between areas

            if completed_all or self._finished_early:
                self._finish("done")
            else:
                self._finish("aborted", self._abort_reason or ABORT_REASON_USER_STOP)
        except Exception as exc:
            log_run_error(log, f"walk-test {self._meta.walktest_id} failed", exc)
            if self._last_error_code is None:
                err = run_error(exc)
                self._last_error, self._last_error_detail, self._last_error_code = (
                    err.sentence, err.detail, err.code
                )
            # Not re-raised (same reasoning as SnapshotSession._loop: the log
            # has it). The area that was being recorded is closed the way a
            # stop closes it - its unfinished directory discarded and its
            # status "aborted" - so the summary never shows an area still
            # "running" for a run that has ended (measured 2026-09-25).
            current = self._current_area
            if current is not None and self._meta.area_status.get(current) == "running":
                # Its directory may not exist yet (the failure came before
                # it was made); a stop's own _abort_area assumes it does.
                try:
                    area_dir = self._walktest_dir / current
                    if area_dir.is_dir():
                        delete_walktest_area_dir(area_dir)
                except Exception as area_exc:  # noqa: BLE001
                    log_run_error(log, f"walk-test {self._meta.walktest_id}: could not discard the area", area_exc)
                self._meta.area_status[current] = "aborted"
            try:
                self._finish("aborted", self._abort_reason or ABORT_REASON_INTERNAL_ERROR)
            except Exception as end_exc:  # noqa: BLE001 - the end must be logged, not lost
                log_run_error(log, f"walk-test {self._meta.walktest_id}: could not record its end", end_exc)
        finally:
            # The ONE place ownership is released - on every exit this try
            # protects, and only here (see the class docstring on why NOT
            # between areas).
            self._activity.release("walktest")
            self._done.set()

    def _wait_for_advance(self) -> bool:
        """Block until next_area(), finish() or stop(). Returns True only for
        next_area(); False for the two that end the test - finish() sets
        _finished_early so _loop closes as "done", stop() sets the abort
        reason so it closes as "aborted".

        Polls every 0.2s as a safety net against the _wake race described on
        that attribute - a human confirming "next area" is not a latency-
        sensitive path, so a fraction-of-a-second worst case is a fine trade
        for not needing a more elaborate multi-event wait primitive.
        """
        with self._control:
            self._phase = PHASE_AWAITING_NEXT
        while True:
            with self._control:
                if self._stop.is_set():
                    self._abort_reason = ABORT_REASON_USER_STOP
                    return False
                if self._finish_test.is_set():
                    self._finished_early = True
                    return False
                if self._advance.is_set():
                    self._advance.clear()
                    # Out of the wait in the same step: a finish() from now
                    # on is refused with the phase, not kept for later.
                    self._phase = PHASE_SAMPLING
                    return True
            self._wake.wait(0.2)
            self._wake.clear()

    def _run_one_area(self, area_id: str) -> bool:
        """Sample ``area_id`` at ~1 Hz until it finishes (user or ceiling) or
        the walk-test must abort (stop(), or the interface disappearing).

        Returns True if the WHOLE walk-test should now abort - in which case
        this area's own (unfinished) directory has already been discarded
        and self._abort_reason already set (only the unfinished area is
        thrown away, areas already completed before it are untouched).
        """
        self._finish_area.clear()  # a stale flag must not end this NEW area instantly
        self._current_area = area_id
        self._current_area_samples = 0
        self._closing_progress = None
        self._closing_block_error = None
        with self._control:
            # Nor may a stale "next" skip this area's wait.
            self._advance.clear()
            self._phase = PHASE_SAMPLING
        self._meta.area_status[area_id] = "running"
        write_walktest_meta(self._walktest_dir, self._meta)

        area_dir = create_walktest_area_dir(self._walktest_dir, area_id)
        started_at = _utcnow_iso()
        samples: list[WalkSample] = []

        area_start = time.monotonic()
        self._area_started_monotonic = area_start
        next_tick = area_start
        ended_by: str | None = None

        while True:
            if self._stop.is_set():
                self._abort_reason = ABORT_REASON_USER_STOP
                return self._abort_area(area_id, area_dir)
            if self._finish_area.is_set():
                self._finish_area.clear()
                ended_by = "user"
                break
            if time.monotonic() - area_start >= self._ceiling_s:
                ended_by = "ceiling"
                break

            try:
                sample = self._sample()
            except Exception as exc:
                log_run_error(log, f"walk-test {self._meta.walktest_id}: sampling failed", exc)
                err = run_error(exc)
                self._last_error, self._last_error_detail, self._last_error_code = (
                    err.sentence, err.detail, err.code
                )
                # The card gone is interface_lost; any other failure (iw
                # timing out, a parse error, a disk) is named by its own
                # kind - it was all "interface_lost" before.
                self._abort_reason = ABORT_REASON_INTERFACE_LOST if _card_gone(exc) else err.code
                self._block_error = (messages.describe_block(getattr(exc, "reason_id", None))
                                     or self._ask_block(exc))
                return self._abort_area(area_id, area_dir)

            _append_walk_sample(area_dir, sample)
            samples.append(sample)
            self._current_area_samples = len(samples)
            # After the append on purpose - see the latest_sample property.
            # `connected` decides the other four explicitly rather than
            # trusting the sample: a disconnected reading must never carry a
            # stale ssid/bssid into the live view.
            self._latest_sample = {
                "connected": sample.connected,
                "ssid": sample.ssid if sample.connected else None,
                # Without a name: whether it was hidden (WalkSample.hidden).
                "hidden": sample.hidden if sample.connected else None,
                "bssid": sample.bssid if sample.connected else None,
                "signal_dbm": sample.signal_dbm if sample.connected else None,
                "freq_mhz": sample.freq_mhz if sample.connected else None,
                # The channel from the ONE formula (glimta.core.models.frequency),
                # so the page never carries a copy of it.
                "channel": channel_for_freq(sample.freq_mhz) if sample.connected else None,
                "rx_mbit": sample.rx_bitrate_mbps if sample.connected else None,
                "tx_mbit": sample.tx_bitrate_mbps if sample.connected else None,
                # A multi-link connection with several links has no band and
                # channel to show: the bands of its links instead.
                **({"link_bands": list(sample.link_bands)} if sample.connected and sample.link_unknown else {}),
            }

            # Tick-aligned, not a naive sleep(interval): drift from sampling
            # and writing the line is subtracted from the NEXT wait, so the
            # cadence stays close to sample_interval_s over a long walk
            # rather than slowly drifting slower with every tick's own cost.
            next_tick += self._sample_interval_s
            now = time.monotonic()
            if next_tick <= now:
                # A late sample (the reading itself took longer than one or
                # more ticks) does NOT replay the missed ticks: back-to-back
                # catch-up samples all carry the same moment and describe
                # nothing the one late sample did not. Continue at the next
                # tick still in the future; the skipped ticks record nothing
                # (the 2026-09-30 walk test had bursts of up to six).
                missed = int((now - next_tick) // self._sample_interval_s) + 1
                next_tick += missed * self._sample_interval_s
            remaining = next_tick - now
            if remaining > 0:
                self._wake.wait(remaining)
                self._wake.clear()

        # Set BEFORE deriving segments/writing meta/scanning, not only around
        # the scan itself: everything in _finish_area_normally is "this area
        # is closing", and none of it wants a button on screen.
        self._phase = PHASE_CLOSING_SCAN
        if not self._finish_area_normally(area_id, area_dir, started_at, samples, ended_by):
            # stop() landed while the closing SNAPSHOT was running: the
            # snapshot is already deleted (its own abort rule), and the
            # area - half-closed - is discarded like any unfinished area.
            self._abort_reason = ABORT_REASON_USER_STOP
            return self._abort_area(area_id, area_dir)
        self._meta.area_status[area_id] = "done"
        write_walktest_meta(self._walktest_dir, self._meta)
        return False

    def _abort_area(self, area_id: str, area_dir: Path) -> bool:
        """The unfinished-area half of an abort: discard its directory, mark
        it (not the whole test - that happens in _loop) aborted, and say so."""
        delete_walktest_area_dir(area_dir)
        self._meta.area_status[area_id] = "aborted"
        write_walktest_meta(self._walktest_dir, self._meta)
        return True

    def _finish_area_normally(
        self,
        area_id: str,
        area_dir: Path,
        started_at: str,
        samples: list[WalkSample],
        ended_by: str,
    ) -> bool:
        """Close an area on disk: derive segments, write area-meta.json,
        take the closing scan (capture_mode="single") or the closing
        snapshot ("snapshot"). A closing failure does not undo any of this -
        the link/station samples already on disk are the walk-test's real
        measurement; the failure is recorded as a second, corrective write
        of the SAME area-meta.json rather than blocking the first write on
        it.

        Returns False only when stop() interrupted a closing SNAPSHOT -
        the one closing that takes long enough to be interrupted - so the
        caller discards the area; True on every other exit, failure
        included."""
        segments = derive_connection_segments(samples)
        area_meta = WalktestAreaMeta(
            area_id=area_id,
            area_name=self._area_names[area_id],
            site_id=self._meta.site_id,
            started_at=started_at,
            ended_at=_utcnow_iso(),
            sample_count=len(samples),
            ended_by=ended_by,
            connection_segments=segments,
            scan_error=None,
        )
        write_walktest_area_meta(area_dir, area_meta)

        # "Connected network only" (environment_scan=False):
        # no closing scan at all - no scan_00.json, scan_error stays None,
        # and a result screen reads WalktestMeta.environment_scan to know
        # the file is absent by choice. The phase still passed through
        # PHASE_CLOSING_SCAN above for the segment derivation and the meta
        # write - "closing" is more than the scan.
        #
        # NOTE - do NOT release ScanActivity ownership in this mode. It is
        # held from start() to the end of the whole walk-test either way
        # (see the class docstring). Ownership here is not "permission to
        # scan"; it is the guarantee that nothing ELSE scans while we
        # sample: an auto-scan tick's `iw scan` drops the association for a
        # moment, and that drop would be recorded into samples.jsonl as a
        # real disconnection that never happened in the room. A walk-test
        # that scans nothing still needs the card left alone. A Rescan the
        # user presses meanwhile is not refused; the samples read while it
        # runs carry during_scan, and make no drop.
        if not self._meta.environment_scan:
            self._record_closed_area(area_meta)
            return True

        if self._meta.capture_mode == CAPTURE_MODE_SNAPSHOT:
            if not self._take_closing_snapshot(area_id, area_dir, area_meta):
                return False
        else:
            try:
                result = self._scan()
                write_walktest_scan(area_dir, 0, result, ["json"])
            except Exception as exc:
                log_run_error(log, f"walk-test {self._meta.walktest_id}: closing scan failed", exc)
                _record_scan_error(area_meta, exc)
                self._closing_block_error = self._ask_block(exc)
                write_walktest_area_meta(area_dir, area_meta)

        self._record_closed_area(area_meta)
        return True

    def _take_closing_snapshot(
        self, area_id: str, area_dir: Path, area_meta: WalktestAreaMeta
    ) -> bool:
        """capture_mode="snapshot": the area's closing measurement is an
        ordinary snapshot under sites/<site>/areas/<area>/snapshots/ - made
        with the snapshot side's own directory/meta functions, filed where
        the Snapshots screen already looks, with ``origin`` pointing back
        here and area-meta.json's ``snapshot_id`` pointing there. No copy
        of the scans lands in the walk-test directory: a walk-test's
        snapshot is the area's snapshot.

        Three exits:
        - done: snapshot-meta.json status "done", area_meta.snapshot_id set
          (second write of area-meta.json); returns True.
        - stop() mid-capture: the snapshot directory is deleted (a
          snapshot's own abort rule - partial data is not kept) and False
          is returned so the caller discards the half-closed area too.
        - a structural failure or exhausted retries: the snapshot directory
          is deleted for the same reason (a partial snapshot would sit in
          the Snapshots screen looking like a whole one), scan_error is
          recorded, the area stays "done" with no snapshot_id; returns True.
        """
        root = self._root or sites_root()
        total = PLANNED_SCANS
        snapshot_dir = create_snapshot_dir(self._meta.site_id, area_id, datetime.now(), root=root)
        snapshot_meta = SnapshotMeta(
            snapshot_id=snapshot_dir.name,
            site_id=self._meta.site_id,
            area_id=area_id,
            area_name=area_meta.area_name,
            started_at=_utcnow_iso(),
            ended_at=None,
            status="running",
            abort_reason=None,
            planned_scans=PLANNED_SCANS,
            warmup_scans=WARMUP_SCANS,
            scan_count=0,
            formats=["json"],
            interface=self._meta.interface,
            source_platform=self._source_platform,
            device_label=None,
            # Same two readings as a direct snapshot (SnapshotController.start
            # / SnapshotSession._finish), same guard: a failed read is None
            # and never stops the closing. Read on THIS walk-test's interface.
            connection_start=_safe_connection(self._connection_reader, self._meta.interface),
            origin={"kind": "walktest", "walktest_id": self._meta.walktest_id},
        )
        self._closing_progress = {"done": 0, "total": total}

        def on_progress(done: int, _total: int) -> None:
            self._closing_progress = {"done": done, "total": total}

        try:
            # A readable "running" meta from the start, same rule as
            # SnapshotSession._loop - list_snapshots hides it until done.
            write_snapshot_meta(snapshot_dir, snapshot_meta)
            capture = run_snapshot_capture(
                self._scan,
                snapshot_dir,
                ["json"],
                total,
                transient_errors=self._transient_errors,
                retry_delay_s=self._retry_delay_s,
                on_progress=on_progress,
                should_abort=self._stop.is_set,
                wait=self._stop.wait,
            )
        except Exception as exc:
            log_run_error(log, f"walk-test {self._meta.walktest_id}: closing snapshot failed", exc)
            delete_snapshot_dir(snapshot_dir)
            _record_scan_error(area_meta, exc)
            self._closing_block_error = self._ask_block(exc)
            write_walktest_area_meta(area_dir, area_meta)
            return True

        if capture.aborted:
            delete_snapshot_dir(snapshot_dir)
            return False

        snapshot_meta.status = "done"
        snapshot_meta.ended_at = _utcnow_iso()
        snapshot_meta.connection_end = _safe_connection(self._connection_reader, self._meta.interface)
        # Measurement scans only, warmup excluded - SnapshotMeta.scan_count's
        # own contract (it is detection rate's N as-is).
        snapshot_meta.scan_count = capture.written - WARMUP_SCANS
        snapshot_meta.retries = list(capture.retries)
        write_snapshot_meta(snapshot_dir, snapshot_meta)
        area_meta.snapshot_id = snapshot_dir.name
        write_walktest_area_meta(area_dir, area_meta)
        return True

    def _record_closed_area(self, area_meta: WalktestAreaMeta) -> None:
        # Surfaced live through status() so the between-areas screen can say
        # "no environment scan for Mutfak: <reason>" right now, not only on
        # a result screen read back from area-meta.json. Called
        # on BOTH exits of _finish_area_normally - the scan-skipped return
        # and the scan-attempted fall-through - so an environment_scan=False
        # area still counts as closed.
        self._last_closed_area = {
            "area_id": area_meta.area_id,
            "area_name": area_meta.area_name,
            "scan_error": area_meta.scan_error,
            "scan_error_detail": area_meta.scan_error_detail,
            "scan_error_code": area_meta.scan_error_code,
            # Not in area-meta.json (see _closing_block_error); the key is
            # there only when there is something to say.
            **({} if self._closing_block_error is None else {"block_error": self._closing_block_error}),
        }

    def _finish(self, status: str, abort_reason: str | None = None) -> None:
        self._phase = None
        self._meta.status = status
        self._meta.ended_at = _utcnow_iso()
        self._meta.abort_reason = abort_reason
        self._meta.last_error_code = self._last_error_code
        write_walktest_meta(self._walktest_dir, self._meta)


def _record_scan_error(area_meta: WalktestAreaMeta, exc: BaseException) -> None:
    """A closing scan or snapshot failed: the scanner's own sentence and
    detail when it was the radio, nothing but the code otherwise - the
    exception's text is in the log, never in the record."""
    err = run_error(exc)
    area_meta.scan_error = err.sentence
    area_meta.scan_error_detail = err.detail
    area_meta.scan_error_code = err.code


# --- the controller: one walk-test at a time, on app.state ------------------


class WalkTestController:
    """One per server process: create_app() builds it at startup and stores
    it on ``app.state.walktest``, every ``/api/walktests`` route (status,
    run, area/done, area/next, stop, finish, the run list, one run's
    detail, delete) goes through it, and the app's lifespan calls its
    shutdown() on exit. Runs at most one WalkTestSession at a time; each
    start() makes a fresh walk-test directory.

    ``link_factory(requested) -> (resolved, sample)`` resolves the interface
    ONCE, synchronously, before returning - the same "refuse before touching
    anything" shape as SnapshotController's ``scan_factory``, and the same
    reason a caller sees ``AmbiguousLinkInterface`` (via whatever ``link_
    factory`` raises) before ownership or a directory exist.

    ``scan_factory(resolved_interface) -> scan`` is deliberately a DIFFERENT
    shape from SnapshotController's ``scan_factory`` - it takes the interface
    ``link_factory`` already resolved rather than doing its own resolution,
    because a walk-test's closing scan must read the SAME adapter its
    samples came from, never re-ask the ambiguity question a second time.
    """

    def __init__(
        self,
        *,
        link_factory: Callable[[str | None], tuple[str, Callable[[], WalkSample]]],
        scan_factory: Callable[[str], Callable[[], ScanResult]],
        activity: ScanActivity,
        root: Path | None = None,
        default_ceiling_s: float = DEFAULT_AREA_CEILING_S,
        sample_interval_s: float = SAMPLE_INTERVAL_S,
        transient_errors: tuple[type[Exception], ...] = TRANSIENT_SCAN_ERRORS,
        retry_delay_s: float = RETRY_DELAY_SECONDS,
        connection_reader=None,
        block_behind: Callable[[Exception, str | None], str | None] | None = None,
        platform: Callable[[], str],
    ) -> None:
        #: The scanner's platform word (Scanner.platform), asked when a
        #: walk-test starts - before its first scan, so it cannot come from
        #: a result - and handed to the session for a closing snapshot.
        self._platform = platform
        self._link_factory = link_factory
        self._scan_factory = scan_factory
        self._activity = activity
        self._root = root
        self._default_ceiling_s = default_ceiling_s
        self._sample_interval_s = sample_interval_s
        # Same injection as SnapshotController's transient_errors, same
        # reason: create_app() extends the default with ScanInProgress,
        # which this module cannot import (app.py imports from here).
        self._transient_errors = transient_errors
        # The closing snapshot's retry delay - a seam for tests, same as
        # SnapshotController's own retry_delay_s.
        self._retry_delay_s = retry_delay_s
        # The closing snapshot's connection reader - the same callable
        # create_app gives SnapshotController, so a walk-test's snapshot
        # records connection_start/_end exactly as a direct one does.
        self._connection_reader = connection_reader
        # What kept the card from being read, asked after a failure (app.py).
        self._block_behind = block_behind
        self._session: WalkTestSession | None = None
        self._lock = threading.Lock()

    # --- control ----------------------------------------------------------

    def start(
        self,
        *,
        area_ids: list[str],
        ceiling_s: float | None = None,
        interface: str | None = None,
        site_id: str = DEFAULT_SITE_ID,
        environment_scan: bool = True,
        capture_mode: str = CAPTURE_MODE,
    ) -> dict:
        # Pure input-shape checks, before anything is touched - same order
        # as SnapshotController.start(): a malformed request leaves nothing
        # on disk and never competes for the activity flag.
        if capture_mode not in CAPTURE_MODES:
            raise WalkTestRejected(f"unknown capture_mode: {capture_mode!r}")
        if capture_mode == CAPTURE_MODE_SNAPSHOT and not environment_scan:
            # A closing snapshot IS an environment scan; asking for one
            # while asking for no environment scan is a contradiction, not
            # a mode - the wizard hides the row and sends "single".
            raise WalkTestRejected(
                "capture_mode 'snapshot' requires environment_scan=true"
            )
        area_ids = list(area_ids or [])
        if not area_ids:
            raise WalkTestRejected("no areas selected")
        if len(set(area_ids)) != len(area_ids):
            raise WalkTestRejected(f"duplicate area in area_ids: {area_ids}")
        ceiling = self._default_ceiling_s if ceiling_s is None else ceiling_s
        if ceiling <= 0:
            raise WalkTestRejected(f"ceiling_s must be positive: {ceiling!r}")

        with self._lock:
            # Ownership FIRST, directory SECOND - same reasoning as
            # SnapshotController.start(): a request refused here leaves
            # nothing on disk to clean up.
            #
            # Acquired REGARDLESS of environment_scan. A "connected network
            # only" walk-test never calls `iw scan` itself, but it still must
            # keep auto-scan (or a snapshot) from scanning while it samples:
            # their `iw scan` drops the association for a moment, and the
            # 1 Hz sampler would write that moment into samples.jsonl as a
            # disconnection the room never had. Ownership here is "leave the
            # card alone", not "I am about to scan" - do not make it
            # conditional on the mode.
            if not self._activity.acquire("walktest"):
                raise WalkTestBusy(self._activity.current)

            try:
                resolved, sample = self._link_factory(interface)
                scan = self._scan_factory(resolved)
                root = self._root or sites_root()
                # Every planned area must be a real area, checked UP FRONT
                # for ALL of them - so a typo in the third area does not run
                # the walk-test through the first two before failing.
                area_names = {
                    area_id: self._area_name_for(site_id, area_id, root)
                    for area_id in area_ids
                }
                walktest_dir = create_walktest_dir(site_id, datetime.now(), root=root)
                meta = WalktestMeta(
                    walktest_id=walktest_dir.name,
                    site_id=site_id,
                    started_at=_utcnow_iso(),
                    ended_at=None,
                    status="running",
                    interface=resolved,
                    planned_areas=list(area_ids),
                    area_status={},
                    capture_mode=capture_mode,
                    duration_cap_s=ceiling,
                    abort_reason=None,
                    environment_scan=environment_scan,
                )
                self._session = WalkTestSession(
                    sample,
                    scan,
                    walktest_dir,
                    meta,
                    area_names,
                    self._activity,
                    ceiling_s=ceiling,
                    sample_interval_s=self._sample_interval_s,
                    root=self._root,
                    transient_errors=self._transient_errors,
                    retry_delay_s=self._retry_delay_s,
                    connection_reader=self._connection_reader,
                    block_behind=self._block_behind,
                    source_platform=self._platform(),
                )
                self._session.start()
            except OSError as exc:
                # Same as SnapshotController.start: a directory or first
                # record that could not be written is a 503 with a code,
                # and nothing was started, so ownership goes back.
                self._activity.release("walktest")
                log_run_error(log, "walk-test could not be started", exc)
                raise StorageFailed(classify(exc)) from exc
            except Exception:
                # Nothing was started - ownership must not outlive this
                # call. Once _session.start() succeeds, the thread itself
                # owns releasing it (WalkTestSession._loop's finally).
                self._activity.release("walktest")
                raise
        return self.status()

    def finish_area(self) -> dict:
        with self._lock:
            session = self._session
        if session is not None:
            session.finish_area()
        return self.status()

    def next_area(self) -> dict:
        with self._lock:
            session = self._session
        if session is not None:
            session.next_area()
        return self.status()

    def finish(self) -> dict:
        """End the running walk-test as "done" from between two areas - see
        WalkTestSession.finish(), which raises WalkTestPhaseMismatch in any
        other phase. No session at all is a no-op here, same as the other
        three actions: the HTTP layer answers "nothing is running"."""
        with self._lock:
            session = self._session
        if session is not None:
            session.finish()
        return self.status()

    def stop(self, timeout: float | None = 5.0) -> dict:
        with self._lock:
            if self._session is not None:
                self._session.stop(timeout=timeout)
        return self.status()

    def shutdown(self, timeout: float = 5.0) -> None:
        """For the server shutdown hook. Never raises - same contract as
        SnapshotController.shutdown."""
        try:
            with self._lock:
                if self._session is not None:
                    self._session.stop(timeout=timeout)
        except Exception:  # pragma: no cover - shutdown must not fail
            pass

    @staticmethod
    def _area_name_for(site_id: str, area_id: str, root: Path) -> str:
        """The area's own display name. Raises UnknownArea if area_id
        matches nothing create_area ever made - same reasoning as
        SnapshotController._area_name_for."""
        for entry in list_areas(site_id, root=root):
            if not entry.get("broken") and entry.get("area_id") == area_id:
                return entry["area_name"]
        raise UnknownArea(area_id)

    # --- state ------------------------------------------------------------

    @property
    def active(self) -> bool:
        return self._session is not None and self._session.running

    @property
    def live_walktest_id(self) -> str | None:
        """The walk-test directory a running session is writing into, or
        None - same purpose as SnapshotController.live_snapshot_id."""
        session = self._session
        return session.meta.walktest_id if session is not None and session.running else None

    def status(self) -> dict:
        # One read of _session: start() replaces it under the
        # controller's lock, which this does not take - two reads could
        # mix two sessions' fields in one answer.
        session = self._session
        state: dict = {"active": session is not None and session.running}
        if session is None:
            state["walktest"] = None
            return state

        meta = session.meta
        state["walktest"] = {
            "walktest_id": meta.walktest_id,
            "site_id": meta.site_id,
            "status": meta.status,
            "abort_reason": meta.abort_reason,
            "interface": meta.interface,
            "capture_mode": meta.capture_mode,
            "environment_scan": meta.environment_scan,
            "duration_cap_s": meta.duration_cap_s,
            "planned_areas": list(meta.planned_areas),
            "area_status": dict(meta.area_status),
            "current_area": session.current_area,
            "phase": session.phase,
            "last_closed_area": session.last_closed_area,
            "closing_progress": session.closing_progress,
            "latest_sample": session.latest_sample,
            "current_area_sample_count": session.current_area_sample_count,
            "current_area_elapsed_s": session.current_area_elapsed_s,
            "elapsed_s": session.elapsed_s,
            "last_error": session.last_error,
            "last_error_detail": session.last_error_detail,
            "last_error_code": session.last_error_code,
            # Only when a known block was found: no other answer has the key.
            **({} if session.block_error is None else {"block_error": session.block_error}),
        }
        return state
