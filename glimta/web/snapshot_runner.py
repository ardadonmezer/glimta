"""The snapshot runner: an 11-turn scan loop with no interval, for one
physical location.

Mirrors AutoScanController's shape (glimta/web/autoscan.py) - a controller
holding at most one session under a lock - but the session's own loop is
snapshot-specific end to end: no interval, a fixed 11 turns (1 warmup + 10
measurement), and its own retry/cancel policy. It is a separate module
rather than an extension of AutoScanController because the two share
`service.scan()` but not `run_turn` (different failure policy) and not
`status()` (different meta schema).

Mutual exclusion with auto-scan (and, later, walk-test mode b) goes through
`glimta.web.scan_activity.ScanActivity`: one scan activity at a time. This
module never imports glimta.web.autoscan or glimta.web.app; it only knows
about the shared ScanActivity instance handed to it.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from glimta import messages
from glimta.core.logline import failure
from glimta.core.recording import FORMATS
from glimta.core.scanner.errors import (
    ScanBusy,
    ScannerError,
    ScanRefused,
    ScanTimedOut,
    ScanUnanswered,
)
from glimta.core.snapshot_capture import (
    MAX_ATTEMPTS,
    RETRY_DELAY_SECONDS,
    run_snapshot_capture,
)
from glimta.core.snapshots import (
    DEFAULT_SITE_ID,
    ConnectionSnapshot,
    SnapshotMeta,
    UnknownArea,
    create_snapshot_dir,
    delete_snapshot_dir,
    list_areas,
    sites_root,
    write_snapshot_meta,
)
from glimta.web.run_errors import StorageFailed, classify, log_run_error, run_error
from glimta.web.scan_activity import ScanActivity

log = logging.getLogger(__name__)


def _safe_connection(reader, interface: str | None) -> ConnectionSnapshot | None:
    """Best-effort: the connection state is a diagnostic capture, not
    something a snapshot's success should ever depend on. `reader` is a
    one-argument callable (the interface to read) the caller (create_app,
    which CAN import LinkService - this module cannot, same reason
    TRANSIENT_SCAN_ERRORS is injected rather than imported) supplies;
    `None` means the caller wired nothing in (tests, or a build
    that predates this feature). `interface` is the snapshot's own RESOLVED
    scan interface, not left to LinkService's own auto-pick - on a machine
    with more than one wireless card, reading "whichever is connected"
    could silently name the WRONG card's link against this snapshot's scans.
    Any exception from the read itself - a genuinely unexpected one, since
    LinkService.link() already turns the expected "cannot tell" case
    (AmbiguousLinkInterface) into a normal disconnected reading - also
    degrades to None rather than aborting the snapshot over a diagnostic."""
    if reader is None:
        return None
    try:
        return reader(interface)
    except Exception as exc:  # noqa: BLE001 - a diagnostic must not abort the snapshot
        # Said in the log: a regression here used to turn every
        # snapshot's connection into "not recorded" without a trace.
        log.warning("the connection could not be read for a snapshot: %s", failure(exc))
        return None

#: 1 warmup turn (index 0, written as scan_00, not counted) + 10 measurement
#: turns (index 1..10, scan_01..scan_10).
#: Fixed, not configurable: a variable N would make snapshots incomparable.
PLANNED_SCANS = 11
WARMUP_SCANS = 1

#: MAX_ATTEMPTS and RETRY_DELAY_SECONDS (the retry policy for a scan that
#: locks up) are defined in glimta/core/snapshot_capture.py with the loop
#: that applies them, and re-imported above so this module's public names
#: are unchanged (a measurement script reads them from here).

#: Transient and structural failures are told apart in a snapshot:
#: the DEFAULT failures run_snapshot_capture retries (a walk test's closing
#: scans too). A busy radio, a timeout or a card that did not answer can clear
#: on their own; everything else - an authorisation refusal above all -
#: cannot be fixed by trying again, so retrying it would only spend MAX_ATTEMPTS * RETRY_DELAY_SECONDS to reach the same outcome.
#: Single source of truth for "is this worth retrying, by default" - see
#: also _classify_scan_failure below for "what abort_reason does it earn",
#: the other half of the same decision.
#:
#: ScanInProgress (glimta/web/run_errors.py - ScanService's own single-scan lock,
#: raised when a manual /api/scan overlaps this turn's call) is ALSO
#: transient in practice (a manual scan stays outside the shared ownership
#: flag) but is deliberately NOT in this tuple: it is the web
#: layer's own lock, raised by ScanService in glimta.web.app, and which
#: failures a snapshot retries is that layer's decision to hand in. SnapshotController/SnapshotSession instead accept a
#: `transient_errors` override (default: this tuple); create_app() passes
#: TRANSIENT_SCAN_ERRORS + (ScanInProgress,) in. This is not the same set
#: as auto-scan's _TRANSIENT_SCANNER_ERRORS (app.py) even after that
#: addition - auto-scan's run_turn catches ScanInProgress SEPARATELY, as
#: its own SKIPPED case, never through that tuple. Both paths end up
#: treating it as recoverable; they just aren't the same mechanism, and
#: that is not something to "fix" into matching - see the two call sites.
TRANSIENT_SCAN_ERRORS = (ScanBusy, ScanTimedOut, ScanUnanswered)

#: The "status: running | done | aborted" vocabulary -
#: see also glimta/core/snapshots.py SNAPSHOT_STATUSES, which this must agree
#: with (both were realigned to "done" in the same commit as this module).
ABORT_REASON_USER_STOP = "user_stop"
ABORT_REASON_SCAN_FAILED = "scan_failed"
#: A refusal an authorisation can end, not a scan failure. Kept apart from
#: scan_failed because the panel needs to branch on it (offer the same
#: "Authorise" flow auto-scan already has) - branching on last_error's free
#: text would be fragile.
ABORT_REASON_NOT_AUTHORISED = "not_authorised"


def _classify_scan_failure(exc: Exception) -> str:
    """Which abort_reason a scan failure earns once it is not going to be
    retried (either it never was retryable, or retries ran out).

    The other half of TRANSIENT_SCAN_ERRORS above: that tuple decides
    whether to retry at all, this decides what to call the result once
    retrying is over. Both read the same small set of exception classes so
    the two questions cannot drift into disagreeing about one exception.

    A refusal whose reason is that location access is off is a failure like
    any other: an authorisation would not end it, so the panel must not offer
    one, and its own sentence (last_error) says what does.
    """
    if isinstance(exc, ScanRefused) and exc.reason_id != "location_off":
        return ABORT_REASON_NOT_AUTHORISED
    return ABORT_REASON_SCAN_FAILED


class SnapshotBusy(Exception):
    """Ownership of the shared scan activity could not be acquired.

    Carries data, not a sentence - same rule as AutoScanError. `owner` is
    whichever OTHER activity currently holds it ("autoscan", "walktest", or
    another "snapshot" run already in progress); there is no session id to
    report the way AutoScanBusy has one, because the blocker may not even be
    a snapshot.
    """

    fields = ("owner",)

    def __init__(self, owner: str | None) -> None:
        self.owner = owner
        super().__init__()

    def __str__(self) -> str:
        return f"SnapshotBusy(owner={self.owner!r})"


class SnapshotRejected(Exception):
    """A `/api/snapshots*` request named an action that is not offered.

    Same shape and same role as AutoScanRejected (glimta/web/autoscan.py) -
    carries data, not a sentence - kept as its own class rather than reused
    across the two APIs because the two are unrelated features that happen
    to share a validation shape, not one feature reusing the other's type.
    """

    fields = ("problem",)

    def __init__(self, problem: str) -> None:
        self.problem = problem
        super().__init__()

    def __str__(self) -> str:
        return f"SnapshotRejected(problem={self.problem!r})"


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class SnapshotSession:
    """One run of the snapshot loop: a daemon thread, 11 turns, no interval.

    `scan()` is a zero-argument callable that returns a ScanResult or raises
    - the interface is already resolved into it by the controller's
    scan_factory, same shape as AutoScanController's run_turn_factory.

    The scan loop itself - N scans, the retry policy, writing scan_NN.* -
    is glimta.core.snapshot_capture.run_snapshot_capture, which knows
    nothing about ownership. This class owns what is left: the ScanActivity
    flag, snapshot-meta.json, the live status the panel reads (turn,
    last_error), the stop flag, and what to do when the capture ends or
    fails. It does not know how to scan.
    """

    def __init__(
        self,
        scan,
        snapshot_dir: Path,
        formats: list[str],
        meta: SnapshotMeta,
        activity: ScanActivity,
        *,
        retry_delay_s: float = RETRY_DELAY_SECONDS,
        max_attempts: int = MAX_ATTEMPTS,
        transient_errors: tuple[type[Exception], ...] = TRANSIENT_SCAN_ERRORS,
        connection_reader=None,
    ) -> None:
        self._scan = scan
        self._snapshot_dir = snapshot_dir
        self._formats = list(formats)
        self._meta = meta
        self._activity = activity
        self._retry_delay_s = retry_delay_s
        self._max_attempts = max_attempts
        self._transient_errors = transient_errors
        #: Read again at _finish (the snapshot's END) - connection_start was
        #: already captured by the controller before this session existed.
        #: Two readings, not one: the connection can change MID-snapshot
        #: (a roam).
        self._connection_reader = connection_reader
        self._stop = threading.Event()
        self._done = threading.Event()
        self._turn = 0
        self._last_error_code: str | None = None
        self._last_error: str | None = None
        self._last_error_detail: str | None = None
        #: True once _finish's own terminal write/delete has SUCCEEDED - not
        #: once _finish has merely been called. See _finish for why the
        #: distinction matters: a failed terminal write must get one more
        #: chance to end the session as aborted instead, not be silently
        #: skipped as "already done".
        self._finished = False
        self._started_monotonic = time.monotonic()
        self._thread = threading.Thread(
            target=self._loop, name="glimta-snapshot", daemon=True
        )

    # --- lifecycle ------------------------------------------------------------

    def start(self) -> None:
        self._thread.start()

    def stop(self, timeout: float | None = None) -> None:
        """Signal the loop to end and wait for the thread. Idempotent, and
        safe to call before `start` - same contract as AutoScanSession.stop."""
        self._stop.set()
        if self._thread.ident is not None:
            self._thread.join(timeout)

    def join(self, timeout: float | None = None) -> None:
        if self._thread.ident is not None:
            self._thread.join(timeout)

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    @property
    def meta(self) -> SnapshotMeta:
        return self._meta

    @property
    def turn(self) -> int:
        """The loop position (0..PLANNED_SCANS-1) most recently started."""
        return self._turn

    @property
    def elapsed_s(self) -> float:
        return round(time.monotonic() - self._started_monotonic, 1)

    @property
    def last_error(self) -> str | None:
        """The panel-facing reason for the most recent failed attempt, if
        any - set even for an attempt that was then retried successfully,
        cleared at the start of each new turn."""
        return self._last_error

    @property
    def last_error_detail(self) -> str | None:
        """The command and iw's words behind ``last_error``, or None."""
        return self._last_error_detail

    @property
    def last_error_code(self) -> str | None:
        """Which kind of failure ``last_error`` is (glimta.web.run_errors):
        ``scan_failed`` when the sentence is the scanner's, a disk or
        internal code when there is no sentence and the page words it."""
        return self._last_error_code

    # --- the loop -----------------------------------------------------------

    def _loop(self) -> None:
        try:
            # A snapshot directory always has a readable meta from the moment
            # the thread runs - same reasoning as AutoScanSession._loop.
            write_snapshot_meta(self._snapshot_dir, self._meta)
            capture = run_snapshot_capture(
                self._scan,
                self._snapshot_dir,
                self._formats,
                PLANNED_SCANS,
                transient_errors=self._transient_errors,
                retry_delay_s=self._retry_delay_s,
                max_attempts=self._max_attempts,
                on_progress=self._on_progress,
                # Polled before every scan - a stop() lands before the next
                # turn, never mid-scan (iw is not interruptible anyway).
                should_abort=self._stop.is_set,
                # Retry records go straight into the meta, so the per-turn
                # meta write in _on_progress carries them - a reader of a
                # RUNNING snapshot sees the same file it always did.
                on_retry=self._meta.retries.append,
                on_attempt_failed=self._on_attempt_failed,
                # Event.wait, not time.sleep: a stop() during the retry
                # delay returns early instead of sitting the delay out.
                wait=self._stop.wait,
            )
            if capture.aborted:
                self._finish("aborted", ABORT_REASON_USER_STOP)
                return
            self._finish("done")
        except Exception as exc:
            # Anything unhandled here - a structural failure that skipped
            # retrying, transient retries exhausted (both raised by
            # run_snapshot_capture), or a write itself failing - ends the
            # session. _classify_scan_failure picks not_authorised for
            # a refusal (ScanRefused) an authorisation can end and scan_failed
            # for everything else - the write-failure case included, since it
            # is not an authorisation problem either. _last_error may already
            # be set (a scan failure sets it before re-raising); keep that
            # more specific message rather than overwrite it with this
            # exception's own.
            log_run_error(log, f"snapshot {self._meta.snapshot_id} failed", exc)
            if self._last_error_code is None:
                err = run_error(exc)
                self._last_error, self._last_error_detail, self._last_error_code = (
                    err.sentence, err.detail, err.code
                )
            # Not re-raised: the exception is in the log with its traceback,
            # and a daemon thread's excepthook would only print a second,
            # unformatted copy. Recording the end can itself fail (the same
            # full disk); that is logged too, and the `finally` below still
            # releases the radio either way.
            try:
                self._finish("aborted", _classify_scan_failure(exc))
            except Exception as end_exc:  # noqa: BLE001 - the end must be logged, not lost
                log_run_error(log, f"snapshot {self._meta.snapshot_id}: could not record its end", end_exc)
        finally:
            # The ONE place ownership is released, on all exits this try
            # protects: done (fell off the end), aborted (returned early
            # above), or an exception (caught just above, then re-raised).
            # Without this, an exception leaves the flag stuck on "snapshot"
            # and the app can never start another scan activity until
            # restarted.
            self._activity.release("snapshot")
            self._done.set()

    def _on_progress(self, done: int, total: int) -> None:
        """run_snapshot_capture just wrote scan number `done` (1-based; the
        warmup is the first). Update the record and rewrite it, then mark
        the next turn as started - the same two steps the loop head used to
        do before this loop moved to core."""
        turn = done - 1
        if turn > 0:  # turn 0 is the warmup - it does not count toward N
            self._meta.scan_count += 1
        write_snapshot_meta(self._snapshot_dir, self._meta)
        if done < total:
            # The next turn starts now. Only when there IS one: after the
            # last scan, `turn` stays at the final loop position and
            # last_error keeps a last-turn retry's message, which _finish
            # then writes into the meta ("a done run whose last turn needed
            # a retry still has something worth keeping").
            self._turn = done
            self._last_error = None
            self._last_error_detail = None
            self._last_error_code = None

    def _on_attempt_failed(self, index: int, exc: Exception) -> None:
        """Every failed attempt, retried or not - so status() shows the
        most recent failure while the run is still going, and so that when
        the capture gives up, _loop's except clause finds the scan's own
        message already here rather than falling back to the exception's
        own text."""
        err = run_error(exc)
        self._last_error, self._last_error_detail, self._last_error_code = err.sentence, err.detail, err.code

    def _finish(self, status: str, abort_reason: str | None = None) -> None:
        """End the session. Guards against being CALLED AGAIN once the
        terminal write/delete has actually SUCCEEDED - not against being
        called again in general. `_finished` is set only after that disk
        operation returns without raising, so a call whose own write or
        delete fails leaves the guard down: _loop's except clause gets
        exactly one more chance to call this again as "aborted" instead.
        Nothing calls _finish a third time, so this cannot loop - the second
        attempt either succeeds (guard now set) or its own exception
        propagates for real, past this method, same as any other unhandled
        exception here.
        """
        if self._finished:
            return
        self._meta.status = status
        self._meta.ended_at = _utcnow_iso()
        if abort_reason is not None:
            self._meta.abort_reason = abort_reason
        # Always set, not just for "aborted": a "done" run whose last turn
        # needed a retry still has something worth keeping. Set on the
        # in-memory meta either way - status() reads this object directly,
        # live or ended, whether or not the directory it describes still
        # exists.
        self._meta.last_error = self._last_error
        self._meta.last_error_detail = self._last_error_detail
        # Always read, not just for "done" - same reasoning as last_error
        # just above. Comparing this against connection_start is how a
        # reader notices a roam mid-snapshot; an aborted run's directory is
        # deleted right after regardless, so the read here costs little and
        # keeps the two fields set by the same rule in every outcome.
        # This snapshot's OWN resolved scan interface (self._meta.interface),
        # not left to LinkService's auto-pick - see _safe_connection's
        # docstring for why that matters on a multi-card machine.
        self._meta.connection_end = _safe_connection(self._connection_reader, self._meta.interface)
        if status == "aborted":
            # Partial data is not kept (the same rule a crashed recording
            # session follows).
            # This also covers a "done" run whose OWN terminal write (the
            # else branch below) failed and got retried here as "aborted":
            # a complete 10-scan snapshot is still deleted, because a meta
            # file that never got its final "done" write leaves the record
            # unreadable - an unreadable record is not a kept one, and
            # list_snapshots already hides status="running" regardless.
            # last_error is deliberately NOT written first: this directory is
            # about to be deleted whole, so writing then deleting the same
            # file would be pointless - the error survives only in memory
            # (status() above) and in the re-raised exception (see _loop).
            delete_snapshot_dir(self._snapshot_dir)
        else:
            write_snapshot_meta(self._snapshot_dir, self._meta)
        self._finished = True


# --- the controller: one snapshot at a time, on app.state --------------------


class SnapshotController:
    """One per server process: create_app() builds it at startup and stores
    it on ``app.state.snapshot``, the snapshot routes go through it, and
    the app's lifespan calls its shutdown() on exit. Runs at most one
    SnapshotSession at a time; each start makes a fresh snapshot directory.

    `scan_factory(interface) -> (resolved, scan)` resolves `interface`
    synchronously before returning, same shape as AutoScanController's
    run_turn_factory - a request that could never succeed is refused before
    ownership or a directory is touched.
    """

    def __init__(
        self,
        *,
        scan_factory,
        root: Path | None = None,
        activity: ScanActivity,
        retry_delay_s: float = RETRY_DELAY_SECONDS,
        transient_errors: tuple[type[Exception], ...] = TRANSIENT_SCAN_ERRORS,
        connection_reader=None,
        platform: Callable[[], str],
    ) -> None:
        #: The scanner's platform word (Scanner.platform), asked when a
        #: snapshot starts: its meta is written before the first scan, so
        #: the word cannot come from a result.
        self._platform = platform
        self._scan_factory = scan_factory
        self._root = root
        self._activity = activity
        self._retry_delay_s = retry_delay_s
        # See TRANSIENT_SCAN_ERRORS's own comment: this is how a caller that
        # CAN import glimta.web.app (create_app) extends the default set
        # with ScanInProgress, without this module importing app.py back.
        self._transient_errors = transient_errors
        # Same injection shape, same reason: this module cannot import
        # LinkService (glimta/web/app.py) without a circular import -
        # create_app() hands in a one-argument callable instead (the
        # interface to read - see _safe_connection's docstring for why
        # that has to be THIS snapshot's own resolved interface, not left
        # to the callable's own auto-pick). None in a test or a build that
        # wires nothing in - _safe_connection treats that
        # as "not recorded", same as a read that raised.
        self._connection_reader = connection_reader
        self._session: SnapshotSession | None = None
        self._formats: list[str] = []
        # Same reasoning as AutoScanController._lock: two POSTs could enter
        # start() at once under FastAPI's threadpool.
        self._lock = threading.Lock()

    # --- control ----------------------------------------------------------

    def start(
        self, *, area_id: str, formats: list[str], interface: str | None = None,
        site_id: str = DEFAULT_SITE_ID,
    ) -> dict:
        # Pure input-shape checks, before anything is touched - same order
        # as AutoScanController.start(): a malformed request is refused
        # without ever competing for the activity flag. Empty formats would
        # otherwise start a session that writes nothing and still reports
        # "done" - a silent false success, exactly what this project's own
        # honesty rule forbids. An unknown format name would instead surface
        # much later, as a bare ValueError from write_snapshot_scan on
        # turn 0, after ownership and a directory already exist.
        formats = list(formats or [])
        if not formats:
            raise SnapshotRejected("no formats selected")
        unknown = [fmt for fmt in formats if fmt not in FORMATS]
        if unknown:
            raise SnapshotRejected(f"unknown format(s): {unknown}")
        # json is what the area report reads back; a snapshot without it is
        # one nothing can open. Refused, not silently added:
        # a client that asked for csv alone gets told, not a file it did not
        # ask for. The page keeps its json chip locked on, so only a hand-
        # made request can arrive here without it.
        if "json" not in formats:
            raise SnapshotRejected("json is required")

        with self._lock:
            # Ownership FIRST, directory SECOND: a request refused here
            # leaves nothing on disk to clean up.
            # This single check also covers "a snapshot is already running"
            # (this controller's own prior acquire has not been released
            # yet) - no separate self.active pre-check is needed.
            if not self._activity.acquire("snapshot"):
                raise SnapshotBusy(self._activity.current)

            try:
                resolved, scan = self._scan_factory(interface)
                root = self._root or sites_root()
                # Raises UnknownArea if area_id names no real area - this is
                # validation, same class of failure as a bad interface just
                # above, and it too must release ownership on the way out
                # (the `except Exception` below does that): a typo in
                # area_id must not leave the app unable to start any scan
                # activity until restarted.
                #
                # site_id defaults to DEFAULT_SITE_ID - the caller
                # (create_app's endpoint) resolves a missing request field
                # the same way before it ever reaches here, so an omitted
                # site_id behaves exactly as it did before sites existed.
                # The server's own startup already calls ensure_default_
                # site() once, so DEFAULT_SITE_ID is guaranteed to exist by
                # the time a request reaches here; any OTHER site_id must
                # already exist too, or this raises UnknownArea below just
                # like a typo'd area_id would (list_areas(site_id, ...) on
                # an unknown site returns [], the same as an empty site).
                area_name = self._area_name_for(site_id, area_id, root)
                snapshot_dir = create_snapshot_dir(site_id, area_id, datetime.now(), root=root)
                meta = SnapshotMeta(
                    snapshot_id=snapshot_dir.name,
                    site_id=site_id,
                    area_id=area_id,
                    area_name=area_name,
                    started_at=_utcnow_iso(),
                    ended_at=None,
                    status="running",
                    abort_reason=None,
                    planned_scans=PLANNED_SCANS,
                    warmup_scans=WARMUP_SCANS,
                    scan_count=0,
                    formats=formats,
                    interface=resolved,
                    source_platform=self._platform(),
                    device_label=None,
                    connection_start=_safe_connection(self._connection_reader, resolved),
                )
                self._formats = formats
                self._session = SnapshotSession(
                    scan,
                    snapshot_dir,
                    formats,
                    meta,
                    self._activity,
                    retry_delay_s=self._retry_delay_s,
                    transient_errors=self._transient_errors,
                    connection_reader=self._connection_reader,
                )
                self._session.start()
            except OSError as exc:
                # The directory or its first record could not be written:
                # 503 with a code (StorageFailed), not a 500 with a
                # traceback. Nothing was started, so ownership goes back.
                self._activity.release("snapshot")
                log_run_error(log, "snapshot could not be started", exc)
                raise StorageFailed(classify(exc)) from exc
            except Exception:
                # Nothing was started - ownership must not outlive this call.
                # Once `_session.start()` succeeds, the thread itself owns
                # releasing it (SnapshotSession._loop's finally).
                self._activity.release("snapshot")
                raise
        return self.status()

    def stop(self, timeout: float | None = 5.0) -> dict:
        with self._lock:
            if self._session is not None:
                self._session.stop(timeout=timeout)
        return self.status()

    def shutdown(self, timeout: float = 5.0) -> None:
        """For the server shutdown hook. Never raises - same contract as
        AutoScanController.shutdown."""
        try:
            with self._lock:
                if self._session is not None:
                    self._session.stop(timeout=timeout)
        except Exception:  # pragma: no cover - shutdown must not fail
            pass

    @staticmethod
    def _area_name_for(site_id: str, area_id: str, root: Path) -> str:
        """The area's own display name. Raises UnknownArea if `area_id`
        matches nothing create_area ever made - area_name is a "copy for the
        record's own sake" field, and inventing
        one by reusing the slug would put a name in snapshot-meta.json that
        the area itself never had."""
        for entry in list_areas(site_id, root=root):
            if not entry.get("broken") and entry.get("area_id") == area_id:
                return entry["area_name"]
        raise UnknownArea(area_id)

    # --- state ----------------------------------------------------------

    @property
    def active(self) -> bool:
        return self._session is not None and self._session.running

    @property
    def live_snapshot_id(self) -> str | None:
        """The snapshot directory a running capture is writing into, or None -
        what the listings get so that one, and only that one, still reads
        as "running" (glimta.core.run_state)."""
        session = self._session
        return session.meta.snapshot_id if session is not None and session.running else None

    def status(self) -> dict:
        # One read of _session: start() replaces it under the
        # controller's lock, which this does not take - two reads could
        # mix two sessions' fields in one answer.
        session = self._session
        state: dict = {"active": session is not None and session.running, "planned_scans": PLANNED_SCANS}
        if session is None:
            state["snapshot"] = None
            return state

        meta = session.meta
        state["snapshot"] = {
            "snapshot_id": meta.snapshot_id,
            "area_id": meta.area_id,
            "area_name": meta.area_name,
            "turn": session.turn,
            "total": meta.planned_scans,
            "elapsed_s": session.elapsed_s,
            "last_error": session.last_error,
            "last_error_detail": session.last_error_detail,
            "last_error_code": session.last_error_code,
            "status": meta.status,
            "abort_reason": meta.abort_reason,
        }
        return state
