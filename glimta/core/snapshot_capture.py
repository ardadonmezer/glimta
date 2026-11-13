"""The snapshot capture loop, free of ownership: N scans written to one
directory as ``scan_NN.*``, with the snapshot's retry policy and nothing else.

This is the part of a snapshot that does not care WHO is allowed to scan
right now. glimta/web/snapshot_runner.py used to hold it inside
SnapshotSession, next to the ScanActivity ownership, the meta file and the
status the panel reads - which meant the walk-test (which already HOLDS the
activity flag for its whole run) could not take a snapshot at the end of an
area without asking SnapshotController to acquire ownership a second time
and being refused. The fix is not to hand ownership around: the loop itself
is a plain function. SnapshotController acquires ownership and calls it; a
walk-test, already the owner, calls it directly.

What stays with the caller, on purpose:

- ownership (ScanActivity acquire/release) - this module has never heard of it;
- the meta file - ``on_progress`` fires after every written scan so the
  caller can update and rewrite its own record; nothing here writes
  snapshot-meta.json or knows its schema;
- what to do on failure - a structural failure (ScanNotAuthorised, a write
  error, anything not in ``transient_errors``) propagates as the exception
  it is, with the files written so far left in place; deleting a half-taken
  directory is the caller's decision (not keeping partial data is a
  snapshot-runner rule, not a capture rule);
- the cancel flag - ``should_abort`` is a predicate the caller owns, polled
  before each scan.

``transient_errors`` is a parameter rather than a constant here for the
reason snapshot_runner.TRANSIENT_SCAN_ERRORS explains: the full set the web
app retries includes ScanInProgress from glimta.web.run_errors, which core
cannot import (tests/test_layering.py). The caller hands the tuple in.

``scan_with_retries`` is the one retry loop: the snapshot capture below calls
it by attempt count, the auto-scan turn (glimta/web/app.py,
build_autoscan_turn) by time budget with a stop that ends the waiting. One
loop, two policies - never two loops.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from glimta.core.models import ScanResult
from glimta.core.snapshots import Retry, write_snapshot_scan

#: When a scan locks up: one retry per second, five attempts total, then the
#: capture is abandoned rather than left half-taken. This ceiling only ever
#: applies to `transient_errors` - a structural failure (ScanNotAuthorised,
#: anything else) ends the capture on its first attempt, so the ~5s worst case
#: is bounded by a busy/slow radio, never by a refusal that will not change on
#: retry. Re-exported by glimta/web/snapshot_runner.py, which is where they
#: used to be defined.
MAX_ATTEMPTS = 5
RETRY_DELAY_SECONDS = 1.0


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class CaptureResult:
    """What one call to run_snapshot_capture did.

    ``written`` counts every scan file written, the warmup included - it is
    the loop position, not the measurement count (the caller's meta keeps
    that distinction). ``aborted`` is True only
    when ``should_abort`` stopped the loop; a capture that raised has no
    result at all. ``retries`` mirrors what ``on_retry`` was told, for a
    caller that would rather read them afterwards than be called back.
    """

    written: int
    aborted: bool
    retries: list[Retry] = field(default_factory=list)


def run_snapshot_capture(
    scan: Callable[[], ScanResult],
    snapshot_dir: Path,
    formats: list[str],
    scan_count: int,
    *,
    transient_errors: tuple[type[Exception], ...],
    retry_delay_s: float = RETRY_DELAY_SECONDS,
    max_attempts: int = MAX_ATTEMPTS,
    on_progress: Callable[[int, int], None] | None = None,
    should_abort: Callable[[], bool] | None = None,
    on_retry: Callable[[Retry], None] | None = None,
    on_attempt_failed: Callable[[int, Exception], None] | None = None,
    wait: Callable[[float], object] = time.sleep,
) -> CaptureResult:
    """Scan ``scan_count`` times, writing each result to ``snapshot_dir``.

    ``scan`` is a zero-argument callable that returns a ScanResult or raises
    - the interface is already resolved into it by the caller (the web
    layer's scan factories return exactly this shape), so this function
    neither knows nor needs to know which card it is scanning on.

    Per scan, in order: ``should_abort()`` is polled (True -> return with
    ``aborted=True``; nothing more is written); the scan is attempted, a
    failure that is one of ``transient_errors`` being retried up to
    ``max_attempts`` times ``retry_delay_s`` apart - anything else, or the
    last allowed attempt failing, re-raises the exception as it is; the
    result is written as ``scan_NN.*`` (index = loop position, 0 = warmup);
    ``on_progress(done, total)`` is called.

    ``on_attempt_failed(index, exc)`` fires on EVERY failed attempt, retried or
    not, so a caller can show the most recent failure live. ``on_retry`` fires
    with the Retry record once a scan succeeded after more than one attempt -
    never for a scan that succeeded first time, never for one that was given up
    on (a needed retry is recorded, not hidden). ``wait`` is the sleep between
    attempts; a caller with a stop event passes its ``Event.wait`` so a cancel
    does not sit out the full delay.

    Any exception from ``on_progress`` and the other callbacks propagates
    like a write failure would - the caller wrote the callback.
    """
    result = CaptureResult(written=0, aborted=False)
    for index in range(scan_count):
        if should_abort is not None and should_abort():
            result.aborted = True
            return result
        scan_result = scan_with_retries(
            scan,
            transient_errors=transient_errors,
            retry_delay_s=retry_delay_s,
            max_attempts=max_attempts,
            index=index,
            on_retry=on_retry,
            on_attempt_failed=on_attempt_failed,
            wait=wait,
            retries=result.retries,
        )
        write_snapshot_scan(snapshot_dir, index, scan_result, formats)
        result.written = index + 1
        if on_progress is not None:
            on_progress(result.written, scan_count)
    return result


def scan_with_retries(
    scan,
    *,
    transient_errors,
    retry_delay_s: float,
    max_attempts: int | None = None,
    budget_s: float | None = None,
    give_up_on_stop: bool = False,
    index: int = 0,
    on_retry=None,
    on_attempt_failed=None,
    wait: Callable[[float], object] = time.sleep,
    retries: list[Retry] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> ScanResult:
    """One scan. A failure that is one of ``transient_errors`` is retried
    ``retry_delay_s`` apart; anything else - ScanNotAuthorised above all -
    ends the scan on its FIRST failure, since retrying a refusal only spends
    time to reach the same refusal.

    Two ceilings, either or both: ``max_attempts`` (the snapshot's policy:
    five attempts) and ``budget_s``
    (the auto-scan turn's: no retry may start once the budget, counted from
    the first attempt, would be spent by the time the delay is over). With
    ``give_up_on_stop`` a ``wait`` that returns true - an Event.wait whose
    event was set - ends the retrying too, with the last failure re-raised:
    a stop must not sit out a delay and then scan once more. The snapshot
    capture leaves that off, so a cancel during its delay still lets the
    capture loop's own ``should_abort`` end things the way it always did.

    Returns the ScanResult on success; re-raises the last exception once
    retrying is over. Records a Retry entry (in ``retries``, and through
    ``on_retry``) only when a retry actually happened (attempts > 1) - the
    common case leaves no trace, and a structural failure (attempts always
    1) never gets one. ``index`` is the scan's position for those records
    and for ``on_attempt_failed(index, exc)``.
    """
    attempts = 0
    started = clock()
    while True:
        attempts += 1
        try:
            scan_result = scan()
        except Exception as exc:
            if on_attempt_failed is not None:
                on_attempt_failed(index, exc)
            retryable = isinstance(exc, transient_errors)
            if not retryable:
                raise
            if max_attempts is not None and attempts >= max_attempts:
                raise
            if budget_s is not None and clock() - started + retry_delay_s > budget_s:
                raise
            stopped = wait(retry_delay_s)
            if give_up_on_stop and stopped:
                raise
            continue
        if attempts > 1:
            retry = Retry(
                scan_index=index,
                attempts=attempts,
                delay_s=retry_delay_s,
                at_utc=_utcnow_iso(),
            )
            if retries is not None:
                retries.append(retry)
            if on_retry is not None:
                on_retry(retry)
        return scan_result
