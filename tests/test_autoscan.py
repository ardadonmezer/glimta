"""The auto-scan scheduler thread.

Determinism rules for this file:
  - no test may pass because a sleep was "usually long enough". Turns are
    driven with interval_seconds=0.0, and the test waits on the thread itself
    (join with a generous UPPER-BOUND timeout), never on a fixed sleep.
  - no test may leave a thread running. The _no_thread_leaks fixture fails the
    test if a glimta-autoscan thread is still alive at teardown.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta

import pytest

from glimta import messages
from glimta.core.recording import SESSION_META_NAME, SessionMeta, read_session_meta
from glimta.core.scanner.errors import ScanDeviceBusy, ScanNotAuthorised, ScanTimedOut
from glimta.core.scanner.mock import MockScanner
from glimta.i18n import t
from glimta.web.app import ScanInProgress, ScanService, build_autoscan_turn
from glimta.web.autoscan import (
    PLANNED_MAX,
    AutoScanSession,
    TurnOutcome,
    TurnResult,
)

# A join timeout that is a ceiling, not a guess: 24 no-op turns finish in
# milliseconds, and a machine that cannot manage that in three seconds has
# bigger problems than this test.
JOIN_CEILING = 3.0


@pytest.fixture(autouse=True)
def _no_thread_leaks():
    yield
    alive = [
        t for t in threading.enumerate() if t.name == "glimta-autoscan" and t.is_alive()
    ]
    for thread in alive:
        thread.join(1.0)
    assert not alive, f"auto-scan thread left running: {alive}"


def _meta(session_dir) -> SessionMeta:
    return SessionMeta(
        session_id=session_dir.name,
        started_at="2026-08-31T12:00:00+00:00",
        interval_minutes=5,
        formats=["json"],
        interface="wlp2s0",
    )


# The `wait` a turn called directly is handed: it answers True - "a stop is
# pending" - so a transient failure is not retried for the ten-second budget
# (build_autoscan_turn) and the turn reports its first attempt, the way a
# stopped session's would.
def _NO_RETRY(seconds):
    return True


def _session(tmp_path, run_turn, *, interval_seconds=0.0, planned_max=PLANNED_MAX):
    return AutoScanSession(
        run_turn,
        interval_seconds=interval_seconds,
        session_dir=tmp_path,
        formats=["json"],
        meta=_meta(tmp_path),
        planned_max=planned_max,
    )


def _recorder():
    calls: list[int] = []

    def run(turn, session_dir, formats, wait):
        calls.append(turn)
        return TurnResult(TurnOutcome.RECORDED)

    return calls, run


# --- thread mechanics ----------------------------------------------------


def test_runs_every_planned_turn_then_stops(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run, planned_max=6)
    session.start()
    session.join(JOIN_CEILING)
    assert not session.running
    assert calls == [1, 2, 3, 4, 5, 6]
    assert session.turns_done == 6


def test_planned_max_has_a_single_definition_in_the_recording_layer():
    """PLANNED_MAX used to be defined twice - once as a constant here, once as
    SessionMeta.planned_max's default in glimta.core.recording. The value is
    parametrised by mode, so the two must not be able to drift: the scheduler
    and what session-meta.json records as planned have to be the same number.

    The web scheduler must IMPORT it, never assign it. An `is` check alone would
    not catch a re-added `PLANNED_MAX = 24` (small ints are interned), so the
    source is inspected for an assignment as well.
    """
    import ast
    from pathlib import Path

    from glimta.core.recording import PLANNED_MAX as core_planned_max
    from glimta.web import autoscan

    assert autoscan.PLANNED_MAX is core_planned_max
    assert (
        SessionMeta(
            session_id="s", started_at="t", interval_minutes=5, formats=["json"]
        ).planned_max
        is core_planned_max
    )

    tree = ast.parse(Path(autoscan.__file__).read_text(encoding="utf-8"))
    assigns_planned_max = any(
        isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "PLANNED_MAX"
            for target in node.targets
        )
        for node in ast.walk(tree)
    )
    assert not assigns_planned_max, "glimta/web/autoscan.py must import PLANNED_MAX, not define it"


def test_planned_max_default_is_24(tmp_path):
    assert PLANNED_MAX == 24
    calls, run = _recorder()
    session = _session(tmp_path, run)
    session.start()
    session.join(JOIN_CEILING)
    assert calls == list(range(1, 25))


def test_the_first_turn_does_not_wait_for_the_interval(tmp_path):
    """Turn 1 must not sit behind the interval - Start doing nothing
    observable for the first five minutes reads as a dead button. With an
    interval far longer than the join ceiling, a version that waits first
    would time out here with calls == []; the fix runs turn 1 at once."""
    calls, run = _recorder()
    session = _session(tmp_path, run, interval_seconds=3600.0, planned_max=1)
    session.start()
    session.join(JOIN_CEILING)
    assert not session.running
    assert calls == [1]


def test_stop_interrupts_the_wait_immediately(tmp_path):
    """The whole point of Event.wait over time.sleep: an interval of an hour,
    and stop() still returns within a second - having run only the immediate
    first turn, none of the ones the interval would have gated."""
    calls, run = _recorder()
    session = _session(tmp_path, run, interval_seconds=3600.0, planned_max=2)
    session.start()
    session.stop(timeout=1.0)
    assert not session.running
    assert calls == [1]


def test_stop_is_idempotent(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run, interval_seconds=3600.0)
    session.start()
    session.stop(timeout=1.0)
    session.stop(timeout=1.0)  # no error
    assert not session.running


def test_stop_before_start_does_not_raise(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run)
    session.stop(timeout=1.0)  # never started - must not raise
    assert not session.running
    assert calls == []


def test_join_before_start_does_not_raise(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run)
    session.join(0.1)
    assert not session.running


def test_running_true_while_blocked_then_false_after_stop(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run, interval_seconds=3600.0)
    session.start()
    assert session.running
    session.stop(timeout=1.0)
    assert not session.running


def test_the_thread_is_a_daemon(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run)
    assert session._thread.daemon is True


def _wait_until(predicate, ceiling=JOIN_CEILING) -> bool:
    """Poll a bounded condition. Used only to synchronise on state a thread
    sets - never to time behaviour - so a slow machine still passes and a
    stuck one still fails within the ceiling."""
    deadline = time.monotonic() + ceiling
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


# --- live status: scanning / next_scan_at -------------------------------


def test_scanning_is_true_only_while_a_turn_is_in_flight(tmp_path):
    turn_started = threading.Event()
    release_turn = threading.Event()

    def run(turn, session_dir, formats, wait):
        turn_started.set()
        release_turn.wait(JOIN_CEILING)
        return TurnResult(TurnOutcome.RECORDED)

    session = _session(tmp_path, run, interval_seconds=3600.0, planned_max=1)
    session.start()
    assert turn_started.wait(JOIN_CEILING)
    assert session.scanning is True
    assert session.next_scan_at is None  # no wait to schedule while mid-turn
    release_turn.set()
    session.join(JOIN_CEILING)
    assert session.scanning is False


def test_next_scan_at_is_an_absolute_utc_timestamp_between_turns(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run, interval_seconds=3600.0, planned_max=2)
    session.start()
    # Turn 1 runs at once and finishes fast; the session then parks waiting
    # out the interval before turn 2 - next_scan_at is what that wait is for.
    assert _wait_until(lambda: session.next_scan_at is not None)
    assert calls == [1]
    parsed = datetime.fromisoformat(session.next_scan_at)
    assert parsed.utcoffset() == timedelta(0)  # UTC, absolute - not "seconds left"
    assert parsed > datetime.now(parsed.tzinfo)  # still in the future
    session.stop(timeout=JOIN_CEILING)
    assert session.next_scan_at is None  # cleared once the session has ended


# --- the turn: scan, record, advance meta ------------------------------


def _recording_turn(scan_service):
    from glimta.core.recording import write_scan

    def run(turn, session_dir, formats, wait):
        result = scan_service.scan()
        write_scan(session_dir, turn, result, formats)
        return TurnResult(TurnOutcome.RECORDED)

    return run


def test_a_recorded_turn_writes_a_scan_file_and_bumps_scan_count(tmp_path):
    session = _session(tmp_path, _recording_turn(ScanService(MockScanner())), planned_max=3)
    session.start()
    session.join(JOIN_CEILING)
    assert {p.name for p in tmp_path.glob("scan_*.json")} == {
        "scan_01.json",
        "scan_02.json",
        "scan_03.json",
    }
    assert session.meta.scan_count == 3


def test_session_meta_is_rewritten_after_every_turn(tmp_path):
    """During turn N the on-disk meta already reflects N-1 recorded scans, so
    a crash at any point leaves a true count on disk."""
    seen: list[int] = []

    def run(turn, session_dir, formats, wait):
        seen.append(read_session_meta(session_dir).scan_count)
        return TurnResult(TurnOutcome.RECORDED)

    session = _session(tmp_path, run, planned_max=3)
    session.start()
    session.join(JOIN_CEILING)
    assert seen == [0, 1, 2]
    assert read_session_meta(tmp_path).scan_count == 3


def test_completed_status_and_ended_at_on_natural_finish(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run, planned_max=3)
    session.start()
    session.join(JOIN_CEILING)
    on_disk = read_session_meta(tmp_path)
    assert on_disk.status == "completed"
    assert on_disk.ended_at is not None
    assert session.meta.status == "completed"


def test_stopped_status_when_stop_is_called(tmp_path):
    calls, run = _recorder()
    session = _session(tmp_path, run, interval_seconds=3600.0)
    session.start()
    session.stop(timeout=1.0)
    on_disk = read_session_meta(tmp_path)
    assert on_disk.status == "stopped"
    assert on_disk.ended_at is not None


def test_run_turn_receives_the_session_dir_and_formats(tmp_path):
    seen: dict = {}

    def run(turn, session_dir, formats, wait):
        seen["dir"] = session_dir
        seen["formats"] = formats
        return TurnResult(TurnOutcome.RECORDED)

    session = _session(tmp_path, run, planned_max=1)
    session.start()
    session.join(JOIN_CEILING)
    assert seen["dir"] == tmp_path
    assert seen["formats"] == ["json"]


def test_a_turn_that_raises_aborts_with_the_kind_of_failure(tmp_path):
    error = RuntimeError("turn blew up")

    def boom(turn, session_dir, formats, wait):
        raise error

    session = _session(tmp_path, boom, planned_max=3)
    session.start()
    session.join(JOIN_CEILING)
    assert not session.running
    assert session._turn_error is error
    on_disk = read_session_meta(tmp_path)
    assert on_disk.status == "aborted"
    # the kind of failure (glimta.web.run_errors.classify), not "turn_error":
    # a RuntimeError is internal_error; a full disk would be disk_full
    assert on_disk.abort_reason == "internal_error"
    assert on_disk.scan_count == 0


# --- failure handling ---------------------------------------------------


REC = TurnResult(TurnOutcome.RECORDED)


def _skip(reason="ScanDeviceBusy", code=4):
    return TurnResult(TurnOutcome.SKIPPED, reason, code)


def _abort(reason="polkit-cancelled", code=3):
    return TurnResult(TurnOutcome.ABORT, reason, code)


def _scripted(results):
    steps = iter(results)

    def run(scan_index, session_dir, formats, wait):
        return next(steps)

    return run


def _scripted_recording(results):
    """Like _scripted, but writes scan_<index>.json on a RECORDED step, so the
    files on disk can be inspected."""
    from glimta.core.recording import write_scan

    steps = iter(results)

    def run(scan_index, session_dir, formats, wait):
        step = next(steps)
        if step.outcome is TurnOutcome.RECORDED:
            (session_dir / f"scan_{scan_index:02d}.json").write_text("{}", encoding="utf-8")
        return step

    return run


def test_an_isolated_skip_is_absorbed_and_the_session_completes(tmp_path):
    session = _session(tmp_path, _scripted([REC, _skip(), REC]), planned_max=3)
    session.start()
    session.join(JOIN_CEILING)
    meta = read_session_meta(tmp_path)
    assert meta.status == "completed"
    assert meta.scan_count == 2
    assert [s.turn for s in meta.skipped_turns] == [2]
    assert meta.skipped_turns[0].reason == "ScanDeviceBusy"
    assert meta.skipped_turns[0].exit_code == 4


def test_last_skip_reason_is_the_panel_sentence_not_the_disk_one(tmp_path):
    """panel_reason and reason are independent: skipped_turns on disk keeps
    the diagnostic string a TurnResult carries in `reason`, while the live
    `last_skip_reason` (what status() reports) is the separate, clean
    `panel_reason` - never persisted."""
    skip = TurnResult(
        TurnOutcome.SKIPPED,
        reason="pkexec /usr/libexec/glimta-scan-helper wlp2s0 failed: -16",
        exit_code=4,
        panel_reason="The radio was busy for this turn.",
    )
    session = _session(tmp_path, _scripted([skip, REC]), planned_max=2)
    session.start()
    session.join(JOIN_CEILING)
    meta = read_session_meta(tmp_path)
    assert meta.skipped_turns[0].reason == (
        "pkexec /usr/libexec/glimta-scan-helper wlp2s0 failed: -16"
    )
    assert session.last_skip_reason == "The radio was busy for this turn."
    assert "pkexec" not in session.last_skip_reason


def test_three_consecutive_skips_abort(tmp_path):
    session = _session(
        tmp_path, _scripted([_skip(), _skip(), _skip(), REC, REC]), planned_max=5
    )
    session.start()
    session.join(JOIN_CEILING)
    meta = read_session_meta(tmp_path)
    assert meta.status == "aborted"
    # A dedicated sentence, not the last skip's own reason: that one
    # ("ScanDeviceBusy" here, or any transient panel_reason in production)
    # promises the scheduler will try again next turn, which would be false
    # the moment it is reused as the reason the session just ended.
    assert meta.abort_reason == t("autoscan_error.repeated_failure")
    assert meta.scan_count == 0
    assert len(meta.skipped_turns) == 3
    # The diagnostic detail (here, the bare class-name strings _skip() uses)
    # still lands in skipped_turns on disk - only the abort_reason surfaced
    # to the panel is the dedicated sentence above.
    assert [s.reason for s in meta.skipped_turns] == ["ScanDeviceBusy"] * 3
    assert session.turns_done == 3  # turns 4 and 5 never attempted


def test_a_recorded_turn_resets_the_consecutive_counter(tmp_path):
    session = _session(
        tmp_path, _scripted([_skip(), _skip(), REC, _skip(), _skip()]), planned_max=5
    )
    session.start()
    session.join(JOIN_CEILING)
    meta = read_session_meta(tmp_path)
    assert meta.status == "completed"  # never 3 in a row
    assert meta.scan_count == 1
    assert len(meta.skipped_turns) == 4


def test_abort_outcome_stops_immediately_without_waiting_for_three(tmp_path):
    session = _session(tmp_path, _scripted([_abort(), REC, REC]), planned_max=3)
    session.start()
    session.join(JOIN_CEILING)
    meta = read_session_meta(tmp_path)
    assert meta.status == "aborted"
    assert meta.abort_reason == "polkit-cancelled"
    assert meta.scan_count == 0
    assert len(meta.skipped_turns) == 1
    assert session.turns_done == 1


def test_skipped_turn_records_turn_at_utc_reason_and_exit_code(tmp_path):
    session = _session(tmp_path, _scripted([_skip("ScanTimedOut", 5)]), planned_max=1)
    session.start()
    session.join(JOIN_CEILING)
    row = read_session_meta(tmp_path).skipped_turns[0].to_dict()
    assert row["turn"] == 1
    assert row["reason"] == "ScanTimedOut"
    assert row["exit_code"] == 5
    assert row["at_utc"].startswith("20")  # an ISO timestamp


def test_the_cap_is_total_turns_not_successes(tmp_path):
    session = _session(
        tmp_path, _scripted([REC, _skip(), REC, _skip(), REC]), planned_max=5
    )
    session.start()
    session.join(JOIN_CEILING)
    meta = read_session_meta(tmp_path)
    assert meta.status == "completed"
    assert session.turns_done == 5
    assert meta.scan_count == 3
    assert len(meta.skipped_turns) == 2


def test_scan_files_stay_contiguous_across_a_skip(tmp_path):
    """A skipped turn leaves no gap: the next recorded scan takes the next
    index, and the skip is recorded by loop position in the meta."""
    session = _session(
        tmp_path, _scripted_recording([REC, _skip(), REC]), planned_max=3
    )
    session.start()
    session.join(JOIN_CEILING)
    assert sorted(p.name for p in tmp_path.glob("scan_*.json")) == [
        "scan_01.json",
        "scan_02.json",
    ]
    assert [s.turn for s in read_session_meta(tmp_path).skipped_turns] == [2]


def test_an_initial_running_meta_exists_by_the_first_turn(tmp_path):
    """The meta is written before the loop starts, so turn 1 already sees a
    readable "running" record with scan_count 0 - a session directory is never
    a bare directory while the thread is alive."""
    seen: dict = {}

    def run(turn, session_dir, formats, wait):
        meta = read_session_meta(session_dir)
        seen["status"] = meta.status
        seen["count"] = meta.scan_count
        return TurnResult(TurnOutcome.RECORDED)

    session = _session(tmp_path, run, planned_max=1)
    session.start()
    session.join(JOIN_CEILING)
    assert seen == {"status": "running", "count": 0}
    assert (tmp_path / SESSION_META_NAME).exists()


# --- build_autoscan_turn: scanner failure -> scheduler outcome --------


class _RaisingScanner:
    """A scanner whose only job is to fail in a chosen way - at scan() time,
    not at resolve_interface() time, so build_autoscan_turn's own start-time
    resolution (a separate, earlier failure mode) always succeeds here."""

    scan_via = "pkexec"

    def __init__(self, error: Exception) -> None:
        self._error = error

    def resolve_interface(self, requested=None):
        return requested or "wlan0"

    def scan(self, interface=None):
        raise self._error


def _turn_for(error: Exception):
    _, run_turn = build_autoscan_turn(ScanService(_RaisingScanner(error)))
    return run_turn


def test_turn_success_writes_the_file_and_returns_recorded(tmp_path):
    _, run_turn = build_autoscan_turn(ScanService(MockScanner()))
    result = run_turn(1, tmp_path, ["json"], wait=_NO_RETRY)
    assert result.outcome is TurnOutcome.RECORDED
    assert (tmp_path / "scan_01.json").is_file()


def test_scan_in_progress_becomes_a_skipped_turn(tmp_path):
    """A manual /api/scan holds the lock; the auto-scan turn steps aside with
    no error and writes no file. The reason is the same sentence /api/scan's
    409 would show - not the exception's class name."""
    service = ScanService(MockScanner())
    service._lock.acquire()
    try:
        _, run_turn = build_autoscan_turn(service)
        result = run_turn(1, tmp_path, ["json"], wait=_NO_RETRY)
    finally:
        service._lock.release()
    assert result.outcome is TurnOutcome.SKIPPED
    assert result.reason == t("api.scan_in_progress")
    assert not (tmp_path / "scan_01.json").exists()


def test_polkit_cancellation_becomes_an_abort(tmp_path):
    err = ScanNotAuthorised("iw dev wlan0 scan", "cancelled", refused_by="polkit")
    result = _turn_for(err)(1, tmp_path, ["json"], wait=_NO_RETRY)
    assert result.outcome is TurnOutcome.ABORT
    assert result.reason == messages.describe(err)
    assert result.exit_code == 3


def test_iw_level_refusal_is_structural_too(tmp_path):
    """Not only polkit: an authorisation refused directly by iw or by sudo is
    exactly as unfixable by retrying, so it aborts the same way."""
    for refused_by in ("iw", "sudo"):
        err = ScanNotAuthorised("iw dev wlan0 scan", "not permitted", refused_by=refused_by)
        result = _turn_for(err)(1, tmp_path, ["json"], wait=_NO_RETRY)
        assert result.outcome is TurnOutcome.ABORT, refused_by
        assert result.reason == messages.describe(err)


def test_an_unrecognised_iw_failure_is_structural(tmp_path):
    """IwFailed with no recognised fragment - _classify()'s catch-all. An
    error type nobody has looked at yet defaults to structural, not a silent
    retry loop."""
    from glimta.core.scanner.errors import IwFailed

    err = IwFailed("iw dev wlan0 scan", "some new failure iw has never said before", 1)
    result = _turn_for(err)(1, tmp_path, ["json"], wait=_NO_RETRY)
    assert result.outcome is TurnOutcome.ABORT
    assert result.reason == messages.describe(err)
    assert result.exit_code == 3


def test_device_busy_becomes_a_skip(tmp_path):
    err = ScanDeviceBusy("iw dev wlan0 scan", "Device or resource busy")
    result = _turn_for(err)(1, tmp_path, ["json"], wait=_NO_RETRY)
    assert result.outcome is TurnOutcome.SKIPPED
    assert result.exit_code == 4


def test_timeout_becomes_a_skip(tmp_path):
    err = ScanTimedOut("iw dev wlan0 scan", 120.0)
    result = _turn_for(err)(1, tmp_path, ["json"], wait=_NO_RETRY)
    assert result.outcome is TurnOutcome.SKIPPED
    assert result.reason == messages.describe(err)
    assert result.exit_code == 5


def test_a_skipped_turn_from_the_builder_writes_no_file(tmp_path):
    _turn_for(ScanTimedOut("cmd", 120.0))(3, tmp_path, ["json", "csv"], wait=_NO_RETRY)
    assert list(tmp_path.iterdir()) == []


# --- build_autoscan_turn: interface resolved before any turn runs -------


def test_an_unresolvable_interface_is_rejected_at_build_time_not_at_turn_time():
    """Gap 2: an ambiguity is knowable at Start - build_autoscan_turn raises
    immediately, before returning a run_turn a scheduler could ever call."""
    from glimta.core.scanner.errors import AmbiguousInterface
    from glimta.web.autoscan import AutoScanRejected

    err = AmbiguousInterface(["wlp2s0", "wlx025a563e91c4"])

    class _AmbiguousScanner:
        scan_via = "pkexec"

        def resolve_interface(self, requested=None):
            raise err

        def scan(self, interface=None):
            raise AssertionError("must not be reached - rejected at build time")

    with pytest.raises(AutoScanRejected) as excinfo:
        build_autoscan_turn(ScanService(_AmbiguousScanner()))
    assert excinfo.value.problem == messages.describe(err)


def test_a_resolvable_interface_is_scanned_every_turn_not_re_resolved_to_none():
    """The resolved name, not the raw (possibly None) request, is what every
    turn actually scans - session-meta.json's `interface` must never read
    null just because the request that started the session did not name
    one."""
    calls = []

    class _RecordingScanner:
        scan_via = "pkexec"

        def resolve_interface(self, requested=None):
            return "wlp2s0"

        def scan(self, interface=None):
            calls.append(interface)
            raise ScanTimedOut("iw dev wlp2s0 scan", 120.0)

    resolved, run_turn = build_autoscan_turn(ScanService(_RecordingScanner()))
    assert resolved == "wlp2s0"
    run_turn(1, None, ["json"], wait=_NO_RETRY)
    assert calls == ["wlp2s0"]


# --- abort_reason on the panel: a sentence, never a bare code --------------


def test_abort_reason_codes_read_as_sentences_and_sentences_pass_through():
    """The on-disk abort_reason is either the one code the scheduler writes
    (turn_error) or a sentence it already translated. status() words the
    code; a sentence passes unchanged; a bare code this build does not know
    gets the general sentence - never the code itself on screen. NEGATIVE
    CONTROL 5: drop "turn_error" from ABORT_REASON_SENTENCES and the first
    assertion fails (the general sentence, not the specific one)."""
    from glimta.web.autoscan import ABORT_REASON_SENTENCES, abort_reason_sentence

    assert set(ABORT_REASON_SENTENCES) == {"turn_error", "internal_error", "write_denied", "disk_full", "write_failed"}
    assert abort_reason_sentence("turn_error") == t("autoscan_error.turn_error")  # written by older builds
    assert abort_reason_sentence("disk_full") == t("web.run_error_disk_full")
    assert abort_reason_sentence("write_denied") == t("web.run_error_write_denied")
    assert abort_reason_sentence("some_future_code") == t("autoscan_error.aborted_unknown")
    sentence = t("autoscan_error.repeated_failure")
    assert abort_reason_sentence(sentence) == sentence
    assert abort_reason_sentence("wlx0 is down. Pick another card.") == "wlx0 is down. Pick another card."
    assert abort_reason_sentence(None) is None


def test_status_reports_a_turn_error_as_a_sentence(tmp_path, monkeypatch):
    """The API side of the same rule: a session that ended with turn_error
    shows the sentence in status()["session"]["abort_reason"], while the
    meta on disk keeps the code."""
    from glimta.web.autoscan import AutoScanController

    def factory(interface):
        def run_turn(index, session_dir, formats, wait):
            raise RuntimeError("boom")
        return "wlp2s0", run_turn

    monkeypatch.setattr("glimta.web.autoscan.SECONDS_PER_MINUTE", 0.0)
    controller = AutoScanController(factory, root=tmp_path)
    controller.start(5, ["json"], None)
    controller._session.join(3.0)
    session = controller.status()["session"]
    assert session["status"] == "aborted"
    assert session["abort_reason"] == t("web.run_error_internal")
    assert "internal_error" not in session["abort_reason"]
    assert read_session_meta(tmp_path / session["session_id"]).abort_reason == "internal_error"


# --- the NetworkManager route -----------------------------------------------


def test_an_unusable_nm_route_is_structural(tmp_path):
    """scan_via "nm" and a card NetworkManager cannot scan: retrying the
    next turn finds the same NetworkManager, so the session aborts."""
    from glimta.core.scanner.errors import ScanRouteUnavailable

    for reason in ("no_nm", "unmanaged", "not_local", "refused"):
        err = ScanRouteUnavailable(reason, "wlan0", "Call failed: x")
        result = _turn_for(err)(1, tmp_path, ["json"], wait=_NO_RETRY)
        assert result.outcome is TurnOutcome.ABORT, reason
        assert result.reason == messages.describe(err)
        assert result.exit_code == 3


def test_a_scan_nm_never_finished_stays_a_skip(tmp_path):
    """The same ScanTimedOut class, waiting for the scan rather than for a
    prompt: transient, like every timeout."""
    err = ScanTimedOut("busctl ... RequestScan a{sv} 0", 30.0, waited_for="scan")
    result = _turn_for(err)(1, tmp_path, ["json"], wait=_NO_RETRY)
    assert result.outcome is TurnOutcome.SKIPPED
    assert result.exit_code == 5
