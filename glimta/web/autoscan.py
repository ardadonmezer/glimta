"""The auto-scan scheduler: a background thread that runs one scan per interval
until it is stopped or has run its planned number of turns.

This is the first background thread in the codebase. Two rules shape it:

- The wait between turns is ``threading.Event.wait``, never ``time.sleep``. The
  Event is both the sleep and the cancel signal, so a stop takes effect at once
  rather than at the end of a thirty-minute interval.
- The thread is a daemon - a hung ``iw`` cannot wedge process exit - but it is
  still joined explicitly on shutdown, so a clean stop leaves nothing running.

The scheduler does not scan or write files itself. Later commits hand it a
``run_turn`` callable that does one scan, records it, and reports back; the
scheduler owns the loop, the abort policy and the session metadata. Keeping the
scan/record/translate step outside is what lets this module import only the
standard library, ``glimta.core`` and ``glimta.i18n`` - never
``glimta.web.app``, which builds a real application at import time (that would
be circular: app.py imports this module). ``glimta.i18n`` is the one exception,
for a single sentence: which exception classes are transient is decided once in
app.py (``_TRANSIENT_SCANNER_ERRORS``) and reaches ``TurnResult.panel_reason``
already translated - but "three of those in a row end the session" is this
module's own policy, not app.py's, so the sentence for it is written here too.
"""

from __future__ import annotations

import enum
import logging
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from glimta.core.logline import failure
from glimta.core.recording import (
    FORMATS,
    PLANNED_MAX,
    SessionMeta,
    SkippedTurn,
    create_session_dir,
    scans_root,
    write_manual_scan,
    write_session_meta,
)
from glimta.core.run_state import displayed_status
from glimta.i18n import t
from glimta.web.run_errors import StorageFailed, classify, log_run_error
from glimta.web.scan_activity import ScanActivity

log = logging.getLogger(__name__)

#: Intervals a user may choose, in minutes (0.5 = 30 seconds). ONE definition:
#: the API validates against it and the interface labels are built from it.
#: Minutes, not seconds, so the value already on disk in every recorded
#: session-meta.json (SessionMeta.interval_minutes) stays readable without a
#: schema bump.
#: 30 seconds and 1 minute were added once two reasons for excluding them
#: (the polkit auth_admin_keep window, and "sub-minute scanning constantly
#: interrupts the connection") were both measured and refuted; 3 minutes
#: stays out on purpose - 1 to 5 is a reasonable jump, and more options make
#: the choice harder, not easier.
INTERVALS_MINUTES = (0.5, 1, 5, 10, 30, 60)

#: Seconds in a minute, as a seam. Tests set it to 0.0 to drive a session
#: through every turn without waiting; nothing else touches it.
SECONDS_PER_MINUTE = 60.0

#: How many turns a session runs before it stops itself - ``PLANNED_MAX``,
#: imported from ``glimta.core.recording`` so there is ONE definition shared with
#: ``SessionMeta.planned_max``. Read as a module global
#: below rather than bound as an argument default, so a test can shorten it.

#: Consecutive failed turns that end a session early. One transient failure -
#: NetworkManager holding the radio for a moment, a single iw hiccup - is
#: absorbed; a sustained one (device gone, driver dead, a prompt nobody will
#: answer) is not worth filling skipped_turns for hours, and in the timeout
#: case it keeps re-triggering polkit.
MAX_CONSECUTIVE_FAILURES = 3


class TurnOutcome(enum.Enum):
    RECORDED = "recorded"  # a scan happened and was written
    SKIPPED = "skipped"    # a transient failure - log it, try again next turn
    ABORT = "abort"        # stop the session now (e.g. the polkit prompt was cancelled)


@dataclass(frozen=True)
class TurnResult:
    """What one turn did. ``reason``, ``exit_code`` and ``panel_reason`` are
    filled for SKIPPED / ABORT, from the exception the caller translated.

    ``reason`` is the full diagnostic sentence (``messages.describe`` - may
    quote the raw scan command and iw's exit code) and is what
    ``skipped_turns`` on disk keeps; ``panel_reason`` is the short, internal-
    detail-free sentence the *panel* shows (``messages.describe_for_panel``).
    Kept apart on purpose: diagnostic detail belongs in session-meta.json,
    not in the primary view - the panel never shows internal error detail.
    ``code`` is the same reason as one of the runners' codes
    (glimta.web.run_errors.classify); it is stored beside ``reason``.
    """

    outcome: TurnOutcome
    reason: str | None = None
    exit_code: int | None = None
    panel_reason: str | None = None
    code: str | None = None


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


#: The bare codes an on-disk ``abort_reason`` can be, and the sentence each
#: one reads as on the panel. Every other value written there is already a
#: sentence (messages.describe_for_panel, autoscan_error.repeated_failure,
#: autoscan_error.scan_in_progress) and passes through unchanged. ONE table:
#: a code left out of it would reach the screen as the code itself.
ABORT_REASON_SENTENCES = {
    # written by builds before run_errors: a turn that raised, of any kind
    "turn_error": lambda: t("autoscan_error.turn_error"),
    # glimta.web.run_errors codes, the same sentences the other runners' pages use
    "internal_error": lambda: t("web.run_error_internal"),
    "write_denied": lambda: t("web.run_error_write_denied"),
    "disk_full": lambda: t("web.run_error_disk_full"),
    "write_failed": lambda: t("web.run_error_write_failed"),
}

_BARE_CODE = re.compile(r"[a-z0-9_]+")


def abort_reason_sentence(value: str | None) -> str | None:
    """What the panel says for a session's ``abort_reason``: a sentence for a
    known code, the value itself when it already is a sentence, and a
    general sentence for a bare code this build does not know - never the
    code on screen."""
    if value is None:
        return None
    sentence = ABORT_REASON_SENTENCES.get(value)
    if sentence is not None:
        return sentence()
    if _BARE_CODE.fullmatch(value):
        return t("autoscan_error.aborted_unknown")
    return value


def _iso_after(seconds: float) -> str:
    """An absolute UTC timestamp `seconds` from now, for `next_scan_at`. The
    panel counts down from this locally rather than from a remaining-seconds
    figure, so it stays correct between polls and survives a page refresh."""
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(
        timespec="seconds"
    )


class AutoScanSession:
    """One run of the scheduler: a daemon thread that calls ``run_turn`` once
    per interval, up to ``planned_max`` times.

    ``run_turn(scan_index, session_dir, formats, wait) -> TurnResult`` does one
    scan, writes it as ``scan_<scan_index>``, and reports back; the session
    owns the loop, the abort policy and the session metadata. ``wait`` is the
    stop Event's wait - one contract for every turn, the test doubles
    included: no turn is called differently from another. ``scan_index`` is
    ``scan_count + 1`` - the number this scan gets IF it succeeds - so the scan
    files stay contiguous (scan_01, scan_02, ...) even when turns in between
    were skipped. The skipped turns are recorded in the meta by their loop
    position, not by a gap in the files.

    It writes session-meta.json once before the first turn and again after
    every turn, so what is on disk stays true up to the instant the process
    dies.

    Failure policy: a RECORDED turn resets the failure run. A SKIPPED turn is
    logged to ``skipped_turns`` (no file, no ``scan_count`` bump); the session
    ends "aborted" once ``MAX_CONSECUTIVE_FAILURES`` of them happen in a row.
    An ABORT turn ends the session "aborted" immediately - cancelling the
    polkit prompt is an unambiguous stop, and waiting would re-prompt every
    interval. The turn cap counts TOTAL turns, so a session may complete with
    ``scan_count`` below ``planned_max``.
    """

    def __init__(
        self,
        run_turn,
        interval_seconds: float,
        session_dir: Path,
        formats: list[str],
        meta: SessionMeta,
        planned_max: int = PLANNED_MAX,
        activity: ScanActivity | None = None,
        on_finish=None,
    ) -> None:
        self._run_turn = run_turn
        #: Called with the final SessionMeta once the session has ended and
        #: released the radio, from this thread, on every exit path. A Hedy
        #: measurement (glimta.web.hedy_service) learns its end this way.
        #: Its exceptions are logged and go no further.
        self._on_finish = on_finish
        self._interval_seconds = float(interval_seconds)
        self._session_dir = session_dir
        self._formats = list(formats)
        self._meta = meta
        self._planned_max = planned_max
        #: Released in `_finish`, on every exit path (completed / stopped /
        #: aborted / turn_error) - ownership must not outlive the thread that
        #: acquired it. `None` when no ScanActivity was wired in (e.g. a test
        #: that builds AutoScanSession directly; "one scan activity at a
        #: time" is then simply not enforced for it).
        self._activity = activity
        self._stop = threading.Event()
        self._done = threading.Event()
        self._turns_done = 0
        self._consecutive_failures = 0
        #: Read cross-thread by status() without a lock, same as `meta` below -
        #: plain bool/str-or-None attribute assignment is already how every
        #: other piece of live session state (scan_count, status, ...) crosses
        #: from this thread to the request thread, and that read is atomic
        #: under the GIL. Set around each turn and around each interval wait.
        self._scanning = False
        self._next_scan_at: str | None = None
        #: The clean, panel-facing sentence for the most recent SKIPPED turn -
        #: never persisted (session-meta.json's skipped_turns keeps the full
        #: diagnostic `reason` instead). Read the same cross-thread way as
        #: `_scanning` above; status() reports it for a live OR an ended
        #: session, so it is a plain attribute rather than a property scoped
        #: to `running`.
        self._last_skip_reason: str | None = None
        #: Set if a turn raised. The thread ends cleanly rather than dying
        #: through threading.excepthook; a later commit turns this into an
        #: aborted session.
        self._turn_error: BaseException | None = None
        self._thread = threading.Thread(
            target=self._loop, name="glimta-autoscan", daemon=True
        )

    # --- lifecycle ------------------------------------------------------------

    def start(self) -> None:
        self._thread.start()

    def stop(self, timeout: float | None = None) -> None:
        """Signal the loop to end and wait for the thread.

        Idempotent, and safe to call before ``start`` - the Event is simply set
        and there is no thread to join yet.
        """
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
    def turns_done(self) -> int:
        return self._turns_done

    @property
    def meta(self) -> SessionMeta:
        return self._meta

    @property
    def scanning(self) -> bool:
        """True while a turn's `run_turn` call is in flight."""
        return self._scanning

    @property
    def next_scan_at(self) -> str | None:
        """UTC ISO timestamp the next turn is due at, or None while a turn is
        in flight, before the first turn, or once the session has ended."""
        return self._next_scan_at

    @property
    def last_skip_reason(self) -> str | None:
        """The most recent SKIPPED turn's panel-facing sentence, or None if
        none has happened yet this session."""
        return self._last_skip_reason

    # --- the loop -----------------------------------------------------------

    def _loop(self) -> None:
        try:
            # A session directory always has a readable meta from the moment
            # the thread runs, so the listing never sees a bare directory.
            write_session_meta(self._session_dir, self._meta)
            for turn in range(1, self._planned_max + 1):
                # The first scan runs at once: Start with nothing observable
                # for five minutes reads as a dead button. The interval is the
                # gap BETWEEN turns, so it is waited before turn 2 onward. A
                # stop() during turn 1 still ends the session promptly - the
                # wait below turns True the instant the loop reaches it.
                if turn > 1:
                    self._next_scan_at = _iso_after(self._interval_seconds)
                    stopped = self._stop.wait(self._interval_seconds)
                    self._next_scan_at = None
                    if stopped:
                        self._finish("stopped")
                        return
                scan_index = self._meta.scan_count + 1
                self._scanning = True
                try:
                    # `wait` is the stop Event's wait: a retry delay inside
                    # the turn (build_autoscan_turn) ends the instant stop()
                    # is called, and returns True to say so.
                    result = self._run_turn(
                        scan_index, self._session_dir, self._formats, wait=self._stop.wait
                    )
                except Exception as exc:  # noqa: BLE001 - a turn must not kill the thread
                    self._scanning = False
                    self._turn_error = exc
                    # The kind of failure (disk_full, write_denied, ...) is
                    # the abort_reason; status() words it. The exception
                    # itself goes to the log - the sentence says it is there.
                    log_run_error(log, f"auto-scan {self._meta.session_id}: turn {turn} failed", exc)
                    self._finish("aborted", abort_reason=classify(exc))
                    return
                self._scanning = False
                abort_reason = self._apply(turn, result)
                self._turns_done += 1
                write_session_meta(self._session_dir, self._meta)
                if abort_reason is not None:
                    self._finish("aborted", abort_reason=abort_reason)
                    return
            self._finish("completed")
        except Exception as exc:  # noqa: BLE001 - the loop's own writes (session-meta.json) can fail too
            # A write outside a turn - the first meta, the per-turn meta -
            # failing used to escape the thread: no status written, and the
            # radio's ownership never released, so no scan activity of any
            # kind could start again until the server restarted (measured
            # 2026-09-25, a full disk). Logged, ended as aborted with the
            # kind of failure, and _finish's own `finally` releases the flag
            # whether or not its write succeeds.
            log_run_error(log, f"auto-scan {self._meta.session_id} failed", exc)
            self._scanning = False
            self._finish("aborted", abort_reason=classify(exc))
        finally:
            # Defensive: every return path above already clears these, but an
            # unexpected exception escaping the loop (write_session_meta I/O,
            # say) must not leave a dead session reporting itself mid-scan.
            self._scanning = False
            self._next_scan_at = None
            self._done.set()

    def _apply(self, turn: int, result: TurnResult) -> str | None:
        """Fold one turn's result into the session metadata.

        Returns an ``abort_reason`` to end the session now, or ``None`` to
        carry on. ``turn`` is the loop position (1..planned_max), which is what
        a skipped turn is recorded by - the scan files themselves stay
        contiguous.
        """
        if result.outcome is TurnOutcome.RECORDED:
            self._meta.scan_count += 1
            self._consecutive_failures = 0
            return None

        # The raw diagnostic - command, exit code included where the
        # exception carries one - stays here, on disk, unchanged: this is
        # where that detail belongs, because the panel never shows internal
        # error detail. `panel_reason` below is the separate, clean sentence
        # status() reports; it never reaches skipped_turns.
        self._meta.skipped_turns.append(
            SkippedTurn(
                turn=turn,
                at_utc=_utcnow_iso(),
                reason=result.reason or "unknown",
                exit_code=result.exit_code,
                code=result.code,
            )
        )
        panel_reason = result.panel_reason or result.reason or "unknown"
        if result.outcome is TurnOutcome.ABORT:
            return panel_reason

        self._last_skip_reason = panel_reason
        self._consecutive_failures += 1
        if self._consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
            # A dedicated sentence, not `panel_reason` again: that one
            # promises "the scheduler will try again next turn" (true for a
            # single skip), which would be false the moment this return value
            # ends the session instead.
            return t("autoscan_error.repeated_failure")
        return None

    def _finish(self, status: str, abort_reason: str | None = None) -> None:
        self._meta.status = status
        self._meta.ended_at = _utcnow_iso()
        if abort_reason is not None:
            self._meta.abort_reason = abort_reason
        try:
            write_session_meta(self._session_dir, self._meta)
        except OSError as exc:
            # The end could not be recorded (the disk that failed the turn
            # is still full). Logged; a directory left with nothing in it is
            # removed so the history does not list an empty record - and if
            # even that fails, the listing's own record_missing code says so.
            log_run_error(log, f"auto-scan {self._meta.session_id}: could not record its end", exc)
            try:
                if not any(self._session_dir.iterdir()):
                    self._session_dir.rmdir()
            except OSError:
                log.warning("auto-scan %s: empty directory left behind", self._meta.session_id)
        finally:
            # The one exit point of _loop() - every path (completed, stopped,
            # aborted, a failed write) calls this, so this is the one place
            # ownership needs releasing - and it is released whatever the
            # write above did: an owner that cannot write is still an owner
            # nobody else can replace until it lets go.
            if self._activity is not None:
                self._activity.release("autoscan")
            if self._on_finish is not None:
                try:
                    self._on_finish(self._meta)
                except Exception as exc:  # noqa: BLE001 - a listener must not break the session's end
                    log.error("auto-scan %s: the end listener failed: %s", self._meta.session_id, failure(exc))


# --- the controller: one session at a time, on app.state ----------------


class AutoScanError(Exception):
    """Base for auto-scan control failures. Carries data, not a sentence -
    same rule as glimta/core/scanner/errors.py."""

    fields: tuple[str, ...] = ()

    def __str__(self) -> str:
        shown = ", ".join(f"{name}={getattr(self, name)!r}" for name in self.fields)
        return f"{type(self).__name__}({shown})"


class AutoScanBusy(AutoScanError):
    """A session is already active; only one runs at a time."""

    fields = ("session_id",)

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        super().__init__()


class AutoScanRejected(AutoScanError):
    """The start request named an interval, a format or an action that is not
    offered."""

    fields = ("problem",)

    def __init__(self, problem: str) -> None:
        self.problem = problem
        super().__init__()


class AutoScanController:
    """One per server process, attached to ``app.state``. Runs at most one
    ``AutoScanSession`` at a time; each start makes a fresh session directory,
    and a process may run any number of sessions in sequence.

    It never scans or records itself. It is handed ``run_turn_factory`` -
    built by the route layer, which is where a scanner exception becomes a
    ``TurnResult`` - and calls it fresh for every session rather than reusing
    one closure, because the chosen interface can differ from one session to
    the next.

    ``run_turn_factory(interface) -> (resolved, run_turn)`` resolves
    ``interface`` synchronously before returning. A request that could never
    succeed - no interface at all, or several with none chosen - raises
    there, before ``start`` has touched disk; see ``build_autoscan_turn``.
    """

    def __init__(
        self,
        run_turn_factory,
        *,
        root: Path | None = None,
        activity: ScanActivity | None = None,
    ) -> None:
        self._run_turn_factory = run_turn_factory
        self._root = root
        #: Shared cross-controller ownership: one scan activity at a time.
        #: `None` keeps every direct construction in the test suite working
        #: unchanged - mutual exclusion with a snapshot/walk-test controller
        #: is then simply not enforced.
        self._activity = activity
        self._session: AutoScanSession | None = None
        self._formats: list[str] = []
        # FastAPI runs sync endpoints in a threadpool, so two POSTs can enter
        # start() at once. Without this, both pass the "already active?" check
        # before either assigns self._session, and one thread runs orphaned -
        # unreferenced, so it cannot be stopped. start/stop/shutdown take it.
        self._lock = threading.Lock()

    # --- control ----------------------------------------------------------

    def start(
        self, interval_minutes, formats: list[str] | None, interface: str | None,
        planned_max: int | None = None, on_finish=None,
    ) -> dict:
        """Start a session. ``planned_max`` shortens it (a Hedy series of
        ``count`` scans; at most PLANNED_MAX); ``on_finish(meta)`` is called
        when it ends (see AutoScanSession)."""
        if planned_max is not None and not (isinstance(planned_max, int) and 1 <= planned_max <= PLANNED_MAX):
            raise AutoScanRejected(f"planned_max {planned_max!r} not within 1..{PLANNED_MAX}")
        if interval_minutes not in INTERVALS_MINUTES:
            raise AutoScanRejected(
                f"interval_minutes {interval_minutes!r} not one of "
                f"{list(INTERVALS_MINUTES)}"
            )
        # Canonicalise to the exact member of INTERVALS_MINUTES: JSON has no
        # int/float distinction, so a client's `5` and `5.0` both arrive here
        # as 5.0 (`5.0 == 5` passed the check above) and would otherwise write
        # a float where every other session on disk has an int. The tuple's
        # own value is what session-meta.json and the directory name get.
        interval_minutes = next(v for v in INTERVALS_MINUTES if v == interval_minutes)
        formats = list(formats or [])
        if not formats:
            raise AutoScanRejected("no formats selected")
        if "json" not in formats:
            # The Snapshots rule (same code and wording as
            # SnapshotController.start): json is always saved -
            # the history viewer reads nothing else - and csv / anon-json
            # are extra copies. Refused, never added silently.
            raise AutoScanRejected("json is required")
        unknown = [fmt for fmt in formats if fmt not in FORMATS]
        if unknown:
            raise AutoScanRejected(f"unknown format(s): {unknown}")

        with self._lock:
            # The active check and the assignment are one step, so two callers
            # cannot both get past it. A finished session does not block a new
            # one - `active` is "a thread is alive", not "a session exists".
            if self.active:
                raise AutoScanBusy(self._session.meta.session_id)

            # Cross-controller ownership, acquired before anything touches
            # disk - same reasoning as the interface resolution below, and in
            # the same order: a request refused here leaves nothing to clean
            # up. `AutoScanBusy` is reused rather than inventing a second
            # exception type; `session_id` becomes the name of whichever
            # OTHER activity holds it (there is no session id for that case).
            if self._activity is not None and not self._activity.acquire("autoscan"):
                raise AutoScanBusy(self._activity.current)

            try:
                # Resolved before anything touches disk: a request that could
                # never succeed - no interface at all, or several with none
                # chosen - is refused now, as AutoScanRejected, rather than
                # failing turn 1 five minutes into a session that has already
                # created its directory. `resolved` is the concrete name that
                # was actually chosen, which is what session-meta.json records -
                # never the raw, possibly-None request.
                resolved, run_turn = self._run_turn_factory(interface)

                root = self._root or scans_root()
                session_dir = create_session_dir(
                    datetime.now(), interval_minutes, root=root
                )
                meta = SessionMeta(
                    session_id=session_dir.name,
                    started_at=_utcnow_iso(),
                    interval_minutes=interval_minutes,
                    formats=formats,
                    interface=resolved,
                    planned_max=planned_max or PLANNED_MAX,
                )
                self._formats = formats
                self._session = AutoScanSession(
                    run_turn,
                    interval_seconds=interval_minutes * SECONDS_PER_MINUTE,
                    session_dir=session_dir,
                    formats=formats,
                    meta=meta,
                    # Read here, not bound as a default, so the module constant
                    # stays the single source (and a test can shorten it).
                    planned_max=planned_max or PLANNED_MAX,
                    activity=self._activity,
                    on_finish=on_finish,
                )
                self._session.start()
            except OSError as exc:
                # The session directory could not be created: 503 with a
                # code (StorageFailed), not a 500. Nothing was started.
                if self._activity is not None:
                    self._activity.release("autoscan")
                log_run_error(log, "auto-scan could not be started", exc)
                raise StorageFailed(classify(exc)) from exc
            except Exception:
                # Nothing was started - ownership must not outlive this call.
                # Once `_session.start()` above succeeds, the thread itself
                # owns releasing it (AutoScanSession._finish).
                if self._activity is not None:
                    self._activity.release("autoscan")
                raise
        return self.status()

    def stop(self, timeout: float | None = 5.0) -> dict:
        with self._lock:
            if self._session is not None:
                self._session.stop(timeout=timeout)
        return self.status()

    def shutdown(self, timeout: float = 5.0) -> None:
        """For the server shutdown hook. Never raises. A turn stuck in ``iw``
        for up to its 120 s timeout can outlive this - the thread is a daemon
        and the process may exit without it - but a session merely waiting for
        its next interval stops at once."""
        try:
            with self._lock:
                if self._session is not None:
                    self._session.stop(timeout=timeout)
        except Exception:  # pragma: no cover - shutdown must not fail
            pass

    def record_manual_if_active(self, result) -> None:
        """A manual scan taken while a session is running is saved under
        ``manual/`` in the session's formats. It does NOT enter the session and
        does not count toward the 24. When no session is running there is no
        chosen format and nothing is recorded."""
        if not self.active:
            return
        write_manual_scan(
            result, self._formats, datetime.now(), root=self._root or scans_root()
        )

    # --- state ----------------------------------------------------------

    @property
    def active(self) -> bool:
        return self._session is not None and self._session.running

    @property
    def live_session_id(self) -> str | None:
        """The session directory a running auto-scan is writing into, or None.
        What /api/history hands the listing so that one directory - and only
        that one - is still allowed to read as "running"."""
        session = self._session
        return session.meta.session_id if session is not None and session.running else None

    def status(self) -> dict:
        # One read of _session: start() replaces it under the
        # controller's lock, which this does not take - two reads could
        # mix two sessions' fields in one answer.
        session = self._session
        state: dict = {
            "active": session is not None and session.running,
            "intervals_minutes": list(INTERVALS_MINUTES),
            "formats_available": list(FORMATS),
            # Always present, not just inside "session": the panel's own
            # explanation of the feature ("up to N scans") needs it before
            # any session has ever run, and PLANNED_MAX is one constant
            # regardless of whether a session exists yet.
            "planned_max": PLANNED_MAX,
        }
        if session is None:
            state["session"] = None
            return state

        meta = session.meta
        # "running" on disk with no live thread means the server died
        # mid-session; a reader infers "interrupted" without a state ever being
        # written. The rule is recording.displayed_status,
        # shared with the history listing.
        status = displayed_status(meta.status, meta.ended_at, live=session.running)
        # An interrupted session is not mid-scan by definition - nothing is
        # running to be mid-anything - even if the dead thread's last-written
        # values say otherwise.
        live = status == "running"
        state["session"] = {
            "session_id": meta.session_id,
            "status": status,
            "interface": meta.interface,
            "interval_minutes": meta.interval_minutes,
            "formats": list(meta.formats),
            "scan_count": meta.scan_count,
            "planned_max": meta.planned_max,
            "skipped": len(meta.skipped_turns),
            # The panel used to say only "N skipped" - the reason lives in
            # session-meta.json, which the user cannot read. The most recent
            # one is what turns a stalled-looking session into an actionable
            # one; the full list is already on disk for anyone who wants it.
            # From the live session object, not meta.skipped_turns[-1].reason:
            # that field carries the full diagnostic sentence (command, exit
            # code) for the on-disk record, and this is the panel's own
            # clean one - never persisted, because the panel never shows
            # internal error detail.
            "last_skip_reason": session.last_skip_reason,
            "abort_reason": abort_reason_sentence(meta.abort_reason),
            "started_at": meta.started_at,
            "ended_at": meta.ended_at,
            "scanning": live and session.scanning,
            "next_scan_at": session.next_scan_at if live else None,
        }
        return state
