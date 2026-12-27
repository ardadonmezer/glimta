"""The snapshot runner: SnapshotController/SnapshotSession, with a scripted
fake scan callable - no real radio anywhere in this file.

delete_snapshot_dir (glimta/core/snapshots.py) always checks against the
REAL sites_root() - it has no root= override, unlike the writers. So every
test here points sites_root() at tmp_path via XDG_DATA_HOME instead of
passing SnapshotController a custom root - the two must agree on what
"inside" means, or a cancelled/failed snapshot's directory is refused
deletion (ValueError) instead of quietly cleaned up.

The controller itself hardcodes DEFAULT_SITE_ID - this file has no site of
its own to create, only the fixture below's ensure_default_site() call, same
as production's own server-startup call in glimta/web/app.py.
"""

from __future__ import annotations

import threading

import pytest

import glimta.core.snapshot_capture as snapshot_capture
import glimta.web.snapshot_runner as snapshot_runner
from glimta.core.models import Network, ScanResult
from glimta.core.scanner.errors import (
    IwFailed,
    ScanDeviceBusy,
    ScanInterfaceDown,
    ScanNotAuthorised,
    ScanTimedOut,
    ScanUnanswered,
)
from glimta.core.snapshots import (
    AREAS_DIRNAME,
    DEFAULT_SITE_ID,
    SNAPSHOTS_DIRNAME,
    ConnectionSnapshot,
    create_area,
    create_site,
    ensure_default_site,
    read_snapshot_meta,
    sites_root,
    write_snapshot_meta,
    write_snapshot_scan,
)
from glimta.web.app import ScanInProgress
from glimta.web.autoscan import AutoScanBusy, AutoScanController
from glimta.web.scan_activity import ScanActivity
from glimta.web.snapshot_runner import (
    PLANNED_SCANS,
    TRANSIENT_SCAN_ERRORS,
    SnapshotBusy,
    SnapshotController,
    UnknownArea,
)


@pytest.fixture(autouse=True)
def _salon_area(monkeypatch, tmp_path):
    """Every existing test uses area_id="salon" - since start() now requires
    a real area (see test_start_rejects_an_unknown_area_id below), create it
    once here instead of repeating the call in each test. ensure_default_site()
    first - create_area now requires a real SITE too, same reason;
    production gets this for free from create_app()'s own startup call."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    ensure_default_site()
    create_area(DEFAULT_SITE_ID, "Salon")


def _snap_dir(area_id: str, snapshot_id: str):
    return sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / area_id / SNAPSHOTS_DIRNAME / snapshot_id


def _result() -> ScanResult:
    return ScanResult(
        networks=[
            Network(bssid="04:d9:f5:a5:cb:88", ssid="bvj", band="5", channel=36, signal_dbm=-47.0),
        ],
        interface="wlp2s0",
        source="iw:wlp2s0",
        scanned_at="2026-09-11T10:30:00+00:00",
    )


class _ScriptedScan:
    """Pops one outcome per call; a ScanResult is returned, an Exception is
    raised. Once the script runs out, the last outcome repeats - so a test
    can give exactly as many entries as it cares about and let the rest ride
    on "keep succeeding" or "keep failing"."""

    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self._last = None
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if self._outcomes:
            self._last = self._outcomes.pop(0)
        outcome = self._last
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class _BlockingFakeScan:
    """A single scan call that blocks until the test releases it - lets a
    test synchronise a stop() call with a turn that is genuinely in flight."""

    def __init__(self, result):
        self.result = result
        self.started = threading.Event()
        self.release = threading.Event()

    def __call__(self):
        self.started.set()
        self.release.wait(timeout=5)
        return self.result


def _controller(scan, activity=None, retry_delay_s=0.0, transient_errors=None, connection_reader=None):
    activity = activity if activity is not None else ScanActivity()
    controller = SnapshotController(
        scan_factory=lambda interface: ("wlp2s0", scan),
        activity=activity,
        retry_delay_s=retry_delay_s,
        **({"transient_errors": transient_errors} if transient_errors is not None else {}),
        **({"connection_reader": connection_reader} if connection_reader is not None else {}),
        platform=lambda: "linux",
    )
    return controller, activity


def _controller_with_scan_in_progress_transient(scan, activity=None, retry_delay_s=0.0):
    """Mirrors create_app()'s own wiring (a manual scan stays outside the
    ownership flag) - snapshot_runner.TRANSIENT_SCAN_ERRORS on its own does
    NOT include ScanInProgress (it cannot: that class lives in
    glimta.web.app, and this module never imports that back - see
    TRANSIENT_SCAN_ERRORS's own comment). Only a caller that CAN import
    app.py, like create_app() (or this test), can extend the set."""
    return _controller(
        scan, activity=activity, retry_delay_s=retry_delay_s,
        transient_errors=TRANSIENT_SCAN_ERRORS + (ScanInProgress,),
    )


# --- 1. happy path -----------------------------------------------------------


def test_happy_path_runs_all_eleven_turns_and_releases_ownership():
    scan = _ScriptedScan([_result() for _ in range(PLANNED_SCANS)])
    controller, activity = _controller(scan)

    status = controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", status["snapshot"]["snapshot_id"])
    assert (snapshot_dir / "scan_00.json").is_file()
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.scan_count == 10
    assert meta.status == "done"
    assert meta.warmup_scans == 1
    assert meta.planned_scans == PLANNED_SCANS
    assert meta.site_id == DEFAULT_SITE_ID  # start() defaults site_id when not given
    assert activity.current is None


def test_start_with_an_explicit_site_id_writes_it_into_the_meta():
    other_site = create_site("Ofis")
    create_area(other_site.site_id, "Toplanti Odasi")
    scan = _ScriptedScan([_result() for _ in range(PLANNED_SCANS)])
    controller, activity = _controller(scan)

    status = controller.start(site_id=other_site.site_id, area_id="toplanti-odasi", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = (
        sites_root() / other_site.site_id / AREAS_DIRNAME / "toplanti-odasi"
        / SNAPSHOTS_DIRNAME / status["snapshot"]["snapshot_id"]
    )
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.site_id == other_site.site_id
    assert meta.area_id == "toplanti-odasi"
    assert activity.current is None


# --- connection capture -----------------------------------------------------


def test_connection_is_captured_at_start_and_again_at_finish():
    """Two readings, not one - a roam mid-snapshot must be visible as a
    disagreement between connection_start and connection_end."""

    readings = [
        ConnectionSnapshot(connected=True, bssid="aa:bb:cc:dd:ee:01", ssid="Home", band="5", channel=36),
        ConnectionSnapshot(connected=True, bssid="aa:bb:cc:dd:ee:02", ssid="Home", band="2.4", channel=6),
    ]
    reader = iter(readings)
    scan = _ScriptedScan([_result() for _ in range(PLANNED_SCANS)])
    controller, _activity = _controller(scan, connection_reader=lambda interface: next(reader))

    status = controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", status["snapshot"]["snapshot_id"])
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.connection_start == readings[0]
    assert meta.connection_end == readings[1]


def test_connection_capture_reads_the_snapshots_own_resolved_interface():
    """The core claim: on a machine with more than one wireless
    card, the connection recorded must be the SNAPSHOT'S OWN interface's -
    never a different, merely-also-connected one. A naive connection_reader
    that auto-picks "whichever interface is connected" (no argument) would
    silently record interface A's link against a snapshot that scanned on
    B - this is exactly the bug this test exists to catch."""
    connections = {
        "wlan_a": ConnectionSnapshot(connected=True, bssid="aa:aa:aa:aa:aa:aa", ssid="NetA", band="2.4", channel=6),
        "wlan_b": ConnectionSnapshot(connected=True, bssid="bb:bb:bb:bb:bb:bb", ssid="NetB", band="5", channel=36),
    }
    requested = []

    def fake_link_service(interface):
        requested.append(interface)
        return connections[interface]

    scan = _ScriptedScan([_result() for _ in range(PLANNED_SCANS)])
    activity = ScanActivity()
    controller = SnapshotController(
        scan_factory=lambda interface: ("wlan_b", scan),  # the snapshot itself scans on B
        activity=activity,
        retry_delay_s=0.0,
        connection_reader=fake_link_service,
        platform=lambda: "linux",
    )

    status = controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", status["snapshot"]["snapshot_id"])
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.connection_start == connections["wlan_b"]
    assert meta.connection_end == connections["wlan_b"]
    assert requested == ["wlan_b", "wlan_b"]
    assert "wlan_a" not in requested


def test_a_raising_connection_reader_degrades_to_none_not_a_failed_snapshot():
    """The connection capture is a diagnostic, not a precondition - a reader
    that raises must not turn a good snapshot into an aborted one."""
    def _boom(interface):
        raise RuntimeError("iw link exploded")

    scan = _ScriptedScan([_result() for _ in range(PLANNED_SCANS)])
    controller, _activity = _controller(scan, connection_reader=_boom)

    status = controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", status["snapshot"]["snapshot_id"])
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.status == "done"
    assert meta.connection_start is None
    assert meta.connection_end is None


def test_no_connection_reader_leaves_both_fields_none():
    scan = _ScriptedScan([_result() for _ in range(PLANNED_SCANS)])
    controller, _activity = _controller(scan)  # no connection_reader at all

    status = controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", status["snapshot"]["snapshot_id"])
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.connection_start is None
    assert meta.connection_end is None


# --- structural failure: ScanNotAuthorised never retries --------------------
# Negative control: temporarily classifying ScanNotAuthorised as
# transient (adding it to TRANSIENT_SCAN_ERRORS) made this test fail - the
# scan callable was called 5 times, not 1.


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_scan_not_authorised_ends_the_session_on_the_first_attempt():
    refusal = ScanNotAuthorised("iw dev wlp2s0 scan", refused_by="polkit")
    scan = _ScriptedScan([refusal])
    controller, activity = _controller(scan)

    status = controller.start(area_id="salon", formats=["json"])
    snapshot_id = status["snapshot"]["snapshot_id"]
    controller._session.join(timeout=5)

    assert scan.calls == 1  # the whole point of this test: no retrying

    snapshot_dir = _snap_dir("salon", snapshot_id)
    assert not snapshot_dir.exists()
    final = controller.status()
    assert final["snapshot"]["status"] == "aborted"
    assert final["snapshot"]["abort_reason"] == "not_authorised"
    assert activity.current is None


# --- what the screen is told about a failed scan ----------------------------
#
# The runner used to store str(exc) - for a ScannerError that is the developer
# view, IwFailed(command='pkexec ...', ...), and it reached the Snapshots
# screen as "Snapshot failed: IwFailed(...)". Now: the same describe_for_web
# sentence the Live page shows, with the command as a separate detail.

_HELPER_COMMAND = "pkexec /usr/libexec/glimta-scan-helper wlp2s0"


def _status_after_failing_with(exc):
    scan = _ScriptedScan([exc])
    controller, _activity = _controller(scan)
    controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)
    return controller.status()["snapshot"]


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_failed_scan_is_reported_as_a_sentence_with_the_command_as_detail():
    snap = _status_after_failing_with(
        IwFailed(_HELPER_COMMAND, "command failed: No such device (-19)", 3)
    )
    assert snap["status"] == "aborted" and snap["abort_reason"] == "scan_failed"
    for forbidden in ("IwFailed(", "command=", "pkexec", "Traceback"):
        assert forbidden not in snap["last_error"], snap["last_error"]
    assert snap["last_error"] == (
        "The scan could not be completed. Try again. If it keeps failing, the "
        "details shown with this error say why."
    )
    assert snap["last_error_detail"] == (
        "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed: "
        "No such device (-19)"
    )


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_an_interface_that_is_down_is_told_by_name_on_the_snapshot_screen():
    snap = _status_after_failing_with(ScanInterfaceDown(
        _HELPER_COMMAND, "command failed: Network is down (-100)", 3, interface="wlp2s0",
    ))
    assert snap["last_error"] == (
        "wlp2s0 is down. Pick another card, or bring the adapter up and try again."
    )
    assert "Network is down (-100)" in snap["last_error_detail"]


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_refusal_keeps_its_own_sentence_and_the_not_authorised_reason():
    snap = _status_after_failing_with(ScanNotAuthorised(
        _HELPER_COMMAND, "Not authorized", 126, refused_by="polkit",
    ))
    assert snap["abort_reason"] == "not_authorised"
    assert snap["last_error"] == (
        "Scanning was not authorised - the request was denied, or the prompt was "
        "dismissed. Try again and approve it."
    )
    assert "pkexec" not in snap["last_error"] and "pkexec" in snap["last_error_detail"]


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_failure_that_is_not_a_scan_is_a_code_with_no_text_of_its_own():
    """A write failing, a bug: not a scanner failure, so no sentence at all
    on the wire - a code (glimta.web.run_errors) the page words, and the
    exception's own text (which for a write names the path) in the log
    only. It used to be `str(exc)` here."""
    snap = _status_after_failing_with(OSError(28, "No space left on device"))
    assert snap["last_error"] is None
    assert snap["last_error_detail"] is None
    assert snap["last_error_code"] == "disk_full"


# --- 2. retry then recover ---------------------------------------------------


def test_retry_then_recover_at_turn_five_leaves_one_retry_record():
    # ScanDeviceBusy specifically - it is TRANSIENT_SCAN_ERRORS, so this
    # exercises the retry path (a plain RuntimeError would now abort on the
    # first attempt instead, per the transient/structural split).
    busy = ScanDeviceBusy("iw dev wlp2s0 scan", detail="Device or resource busy")
    outcomes = (
        [_result() for _ in range(5)]  # turns 0-4
        + [busy, _result()]  # turn 5: fail (transient), then succeed
        + [_result() for _ in range(5)]  # turns 6-10
    )
    scan = _ScriptedScan(outcomes)
    controller, activity = _controller(scan)

    status = controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", status["snapshot"]["snapshot_id"])
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.status == "done"
    assert meta.scan_count == 10
    assert len(meta.retries) == 1
    assert meta.retries[0].scan_index == 5
    assert meta.retries[0].attempts == 2
    assert activity.current is None


def test_a_request_the_card_did_not_answer_is_asked_again_and_the_snapshot_finishes():
    """The third request; the scans before it are kept."""
    outcomes = [_result(), _result(), ScanUnanswered()] + [_result() for _ in range(9)]
    scan = _ScriptedScan(outcomes)
    controller, activity = _controller(scan)

    status = controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", status["snapshot"]["snapshot_id"])
    meta = read_snapshot_meta(snapshot_dir)
    assert (meta.status, meta.scan_count, scan.calls) == ("done", 10, 12)
    assert [(r.scan_index, r.attempts) for r in meta.retries] == [(2, 2)]
    assert len(list(snapshot_dir.glob("scan_*.json"))) == PLANNED_SCANS
    assert activity.current is None


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_card_that_never_answers_ends_the_snapshot_like_a_timeout():
    scan = _ScriptedScan([_result(), _result(), ScanUnanswered()])
    controller, activity = _controller(scan)

    controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    assert scan.calls == 2 + snapshot_runner.MAX_ATTEMPTS
    assert controller.status()["snapshot"]["abort_reason"] == "scan_failed"
    assert activity.current is None


# --- 1: ScanInProgress is transient when the caller extends the set ---------


def test_scan_in_progress_recovers_like_any_other_transient_failure():
    outcomes = (
        [_result() for _ in range(5)]
        + [ScanInProgress("a manual scan is already running"), _result()]
        + [_result() for _ in range(5)]
    )
    scan = _ScriptedScan(outcomes)
    controller, activity = _controller_with_scan_in_progress_transient(scan)

    status = controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", status["snapshot"]["snapshot_id"])
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.status == "done"
    assert meta.scan_count == 10
    assert len(meta.retries) == 1
    assert meta.retries[0].attempts == 2
    assert activity.current is None


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_scan_in_progress_exhausted_aborts_with_scan_failed_not_not_authorised():
    outcomes = [_result() for _ in range(5)] + [ScanInProgress("still running")]
    scan = _ScriptedScan(outcomes)
    controller, activity = _controller_with_scan_in_progress_transient(scan)

    controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    final = controller.status()
    assert final["snapshot"]["status"] == "aborted"
    # The whole point of this test: exhausting a transient failure's
    # retries still earns scan_failed, never not_authorised - only
    # ScanNotAuthorised itself does that (_classify_scan_failure).
    assert final["snapshot"]["abort_reason"] == "scan_failed"
    # ... and the attempt's own code is the lock's, never internal_error
    assert final["snapshot"]["last_error_code"] == "scan_in_progress"
    assert final["snapshot"]["last_error"] is None
    assert activity.current is None


# --- 3. five failures aborts and deletes the directory -----------------------


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_five_failed_attempts_aborts_with_scan_failed_and_deletes_directory():
    # ScanTimedOut - TRANSIENT_SCAN_ERRORS, so this exhausts all 5 attempts
    # before aborting, unlike ScanNotAuthorised which aborts on the first.
    timeout = ScanTimedOut("iw dev wlp2s0 scan", timeout_s=120.0)
    outcomes = [_result() for _ in range(5)] + [timeout]
    scan = _ScriptedScan(outcomes)
    controller, activity = _controller(scan)

    status = controller.start(area_id="salon", formats=["json"])
    snapshot_id = status["snapshot"]["snapshot_id"]
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", snapshot_id)
    assert not snapshot_dir.exists()
    final = controller.status()
    assert final["snapshot"]["status"] == "aborted"
    assert final["snapshot"]["abort_reason"] == "scan_failed"
    assert activity.current is None


# --- 4. stop() aborts with user_stop -----------------------------------------


def test_stop_aborts_with_user_stop_and_deletes_directory():
    fake = _BlockingFakeScan(_result())
    controller, activity = _controller(fake)

    status = controller.start(area_id="salon", formats=["json"])
    snapshot_id = status["snapshot"]["snapshot_id"]
    assert fake.started.wait(timeout=5)

    controller.stop(timeout=0.1)  # signals _stop; turn 0's scan is still blocked
    fake.release.set()  # let turn 0 finish; the loop aborts at the top of turn 1
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", snapshot_id)
    assert not snapshot_dir.exists()
    final = controller.status()
    assert final["snapshot"]["status"] == "aborted"
    assert final["snapshot"]["abort_reason"] == "user_stop"
    assert activity.current is None


# --- 5 & 6. cross-controller mutual exclusion --------------------------------


def test_snapshot_start_refused_while_autoscan_holds_activity():
    activity = ScanActivity()
    assert activity.acquire("autoscan")  # simulates AutoScanController.start()

    scan = _ScriptedScan([_result()])
    controller, _ = _controller(scan, activity=activity)

    with pytest.raises(SnapshotBusy):
        controller.start(area_id="salon", formats=["json"])
    # The area itself exists (the fixture created it); no snapshot run
    # was ever started under it.
    area_dir = sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon"
    assert [p.name for p in area_dir.iterdir()] == ["area.json"]


def test_autoscan_start_refused_while_snapshot_holds_activity(tmp_path):
    activity = ScanActivity()
    assert activity.acquire("snapshot")  # simulates SnapshotController.start()

    controller = AutoScanController(
        lambda interface: (interface or "wlp2s0", lambda *a, **k: None),
        root=tmp_path,
        activity=activity,
    )
    with pytest.raises(AutoScanBusy):
        controller.start(5, ["json"], "wlp2s0")


# --- 7. ownership released even on an unexpected exception ------------------
# Negative control: temporarily removing the `finally:` in
# SnapshotSession._loop made this test fail with
# `assert 'snapshot' is None` - activity.current stayed "snapshot" forever.


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_ownership_released_even_when_the_scan_callable_keeps_raising():
    # _loop now re-raises after _finish() (item 1) - the exception surfaces
    # only inside the background thread (as a PytestUnhandledThreadException
    # warning), never in this thread, since controller.start() only starts
    # the thread and returns.
    outcomes = [_result() for _ in range(5)] + [RuntimeError("boom")]
    scan = _ScriptedScan(outcomes)
    controller, activity = _controller(scan)

    controller.start(area_id="salon", formats=["json"])
    controller._session.join(timeout=5)

    assert activity.current is None


# --- write failure (not a scan failure) still ends the session -------------
# Negative control: temporarily reverting _loop to only wrap
# _run_with_retries (the original bug) made this test fail - the directory
# survived and status() reported "running" forever.


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_write_failure_mid_turn_still_aborts_and_deletes_the_directory(monkeypatch):
    def flaky_write(snapshot_dir, index, result, formats):
        if index == 3:
            raise OSError("disk full (simulated)")
        return write_snapshot_scan(snapshot_dir, index, result, formats)

    # The scan write lives in glimta.core.snapshot_capture (the loop moved
    # out of SnapshotSession), so that is where it is patched.
    monkeypatch.setattr(snapshot_capture, "write_snapshot_scan", flaky_write)

    scan = _ScriptedScan([_result() for _ in range(PLANNED_SCANS)])
    controller, activity = _controller(scan)

    status = controller.start(area_id="salon", formats=["json"])
    snapshot_id = status["snapshot"]["snapshot_id"]
    controller._session.join(timeout=5)

    snapshot_dir = _snap_dir("salon", snapshot_id)
    assert not snapshot_dir.exists()
    final = controller.status()
    assert final["snapshot"]["status"] == "aborted"
    assert final["snapshot"]["abort_reason"] == "scan_failed"
    assert activity.current is None


# --- a failing TERMINAL write ("done" path) still aborts and deletes -------
# Negative control: temporarily undoing the _finish
# change (moving `self._finished = True` back before the write/delete) made
# this test fail - the second _finish("aborted", ...) call became a no-op.


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_failing_terminal_write_on_the_done_path_still_aborts_and_deletes(monkeypatch):
    # 1 initial write_snapshot_meta (before the loop) + 11 per-turn writes
    # (one per turn, including the warmup) + 1 from _finish("done") = 13
    # calls total on an otherwise fully successful run. Only the LAST one -
    # _finish's own terminal write - fails.
    calls = []

    def flaky_write_meta(snapshot_dir, meta):
        calls.append(1)
        if len(calls) == 13:
            raise OSError("disk full (simulated)")
        return write_snapshot_meta(snapshot_dir, meta)

    monkeypatch.setattr(snapshot_runner, "write_snapshot_meta", flaky_write_meta)

    scan = _ScriptedScan([_result() for _ in range(PLANNED_SCANS)])
    controller, activity = _controller(scan)

    status = controller.start(area_id="salon", formats=["json"])
    snapshot_id = status["snapshot"]["snapshot_id"]
    controller._session.join(timeout=5)

    assert len(calls) == 13  # confirms the failure landed on _finish's own write
    snapshot_dir = _snap_dir("salon", snapshot_id)
    assert not snapshot_dir.exists()
    final = controller.status()
    assert final["snapshot"]["status"] == "aborted"
    assert final["snapshot"]["abort_reason"] == "scan_failed"
    assert activity.current is None


# --- 8. an unknown area_id is rejected, ownership never taken ---------------


def test_start_rejects_an_unknown_area_id():
    scan = _ScriptedScan([_result()])
    controller, activity = _controller(scan)

    with pytest.raises(UnknownArea):
        controller.start(area_id="hic-yok", formats=["json"])

    assert activity.current is None
    assert not (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "hic-yok").exists()


# --- HTTP exception handlers (app.py) ---------------------------------------
# No snapshot route exists yet (step 7's job) - these register a route on a
# throwaway app instance, only inside this test function, purely to exercise
# the two handlers app.py registers alongside AutoScanBusy/AutoScanRejected.
# The route never touches glimta/web/app.py or any file on disk; it vanishes
# with the app object when the test ends.


def test_snapshot_busy_handler_returns_409_with_owner():
    from fastapi.testclient import TestClient

    from glimta.core.scanner.mock import MockScanner
    from glimta.web.app import create_app

    app = create_app(MockScanner())

    @app.get("/__test_only__/snapshot_busy")
    def _raise_snapshot_busy():
        raise SnapshotBusy("autoscan")

    with TestClient(app) as client:
        response = client.get("/__test_only__/snapshot_busy")

    assert response.status_code == 409
    body = response.json()
    assert body["owner"] == "autoscan"
    assert "error" in body


def test_unknown_area_handler_returns_404_with_area_id():
    from fastapi.testclient import TestClient

    from glimta.core.scanner.mock import MockScanner
    from glimta.web.app import create_app

    app = create_app(MockScanner())

    @app.get("/__test_only__/unknown_area")
    def _raise_unknown_area():
        raise UnknownArea("yatak-odasi")

    with TestClient(app) as client:
        response = client.get("/__test_only__/unknown_area")

    assert response.status_code == 404
    body = response.json()
    assert body["area_id"] == "yatak-odasi"
    assert "error" in body
