"""The walk-test runner: WalkTestController/WalkTestSession, with a scripted
fake sampler and a scripted fake scanner - no real radio anywhere in this
file, same rule as tests/test_snapshot_runner.py.

delete_walktest_area_dir/delete_walktest_dir (glimta/core/walktests.py)
always check against the REAL sites_root() - every test here points
sites_root() at tmp_path via XDG_DATA_HOME, same reasoning as
test_snapshot_runner.py's own fixture.
"""

from __future__ import annotations

import json
import threading
import time

import pytest

import glimta.web.walktest_runner as walktest_runner
import multi_link
from glimta.core.models import ScanResult
from glimta.core.scanner.errors import (
    InterfaceGone,
    IwFailed,
    ScanInterfaceGone,
    ScanTimedOut,
    UnknownInterface,
)
from glimta.core.snapshots import (
    DEFAULT_SITE_ID,
    UnknownArea,
    create_area,
    ensure_default_site,
    sites_root,
)
from glimta.core.walktests import (
    SAMPLES_NAME,
    WALKTEST_AREA_META_NAME,
    WALKTEST_META_NAME,
    WALKTESTS_DIRNAME,
    WalkSample,
    build_walk_sample,
    read_walk_samples,
    read_walktest_area_meta,
    read_walktest_meta,
    readable_area_ids,
    write_walktest_meta,
)
from glimta.web.autoscan import AutoScanBusy, AutoScanController
from glimta.web.scan_activity import ScanActivity
from glimta.web.snapshot_runner import SnapshotBusy, SnapshotController
from glimta.web.walktest_runner import (
    ABORT_REASON_INTERFACE_LOST,
    ABORT_REASON_USER_STOP,
    WalkTestBusy,
    WalkTestController,
    WalkTestPhaseMismatch,
    WalkTestRejected,
)


@pytest.fixture(autouse=True)
def _areas(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    ensure_default_site()
    create_area(DEFAULT_SITE_ID, "Salon")   # -> area_id "salon"
    create_area(DEFAULT_SITE_ID, "Mutfak")  # -> area_id "mutfak"


def _wt_dir(walktest_id: str):
    return sites_root() / DEFAULT_SITE_ID / WALKTESTS_DIRNAME / walktest_id


def _sample(**overrides) -> WalkSample:
    base = dict(
        at_utc="t",
        connected=True,
        bssid="04:d9:f5:a5:cb:81",
        signal_dbm=-55.0,
        signal_avg_dbm=-58.0,
        tx_bitrate_mbps=433.3,
        rx_bitrate_mbps=866.7,
        tx_retries=1,
        tx_failed=0,
        beacon_loss=0,
        rx_bytes=100,
        tx_bytes=50,
        associated_at_boottime_s=10.0,
    )
    base.update(overrides)
    return WalkSample(**base)


def _scan_result() -> ScanResult:
    return ScanResult(networks=[], interface="wlp2s0", source="mock:wlp2s0", scanned_at="t")


class _ScriptedSampler:
    """Returns one outcome per call, forever repeating the last one - same
    shape as test_snapshot_runner.py's _ScriptedScan."""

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


class _ScriptedScan:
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


def _controller(
    sample_fn,
    scan_fn=None,
    activity=None,
    sample_interval_s=0.01,
    default_ceiling_s=100.0,
):
    activity = activity if activity is not None else ScanActivity()
    scan_fn = scan_fn if scan_fn is not None else (lambda: _scan_result())
    controller = WalkTestController(
        link_factory=lambda interface: ("wlp2s0", sample_fn),
        scan_factory=lambda resolved: scan_fn,
        activity=activity,
        sample_interval_s=sample_interval_s,
        default_ceiling_s=default_ceiling_s,
        platform=lambda: "linux",
    )
    return controller, activity


def _wait_until(predicate, timeout=5.0, interval=0.005):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("condition never became true within timeout")


# --- 1. happy path: two areas ------------------------------------------


def test_happy_path_two_areas():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scanner = _ScriptedScan([_scan_result() for _ in range(10)])
    controller, activity = _controller(sampler, scanner)

    status = controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    walktest_id = status["walktest"]["walktest_id"]
    session = controller._session

    _wait_until(lambda: session.current_area_sample_count >= 3)
    controller.finish_area()
    _wait_until(lambda: session.meta.area_status.get("salon") == "done")

    controller.next_area()
    _wait_until(lambda: session.current_area == "mutfak" and session.current_area_sample_count >= 3)
    controller.finish_area()
    session.join(timeout=5)

    walktest_dir = _wt_dir(walktest_id)
    meta = read_walktest_meta(walktest_dir)
    assert meta.status == "done"
    assert meta.abort_reason is None
    assert meta.area_status == {"salon": "done", "mutfak": "done"}

    for area_id in ("salon", "mutfak"):
        area_dir = walktest_dir / area_id
        assert (area_dir / WALKTEST_AREA_META_NAME).is_file()
        assert (area_dir / SAMPLES_NAME).is_file()
        assert (area_dir / "scan_00.json").is_file()
        area_meta = read_walktest_area_meta(area_dir)
        assert area_meta.ended_by == "user"
        assert area_meta.sample_count >= 3
        assert area_meta.scan_error is None
        samples = read_walk_samples(area_dir)
        assert samples.truncated is False
        assert len(samples.samples) == area_meta.sample_count

    assert activity.current is None


# --- 2. ownership held for the WHOLE test, not released between areas ---


def test_ownership_held_between_areas():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)

    controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    session = controller._session

    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    _wait_until(lambda: session.meta.area_status.get("salon") == "done")

    # The core claim: ownership is STILL "walktest" while waiting between
    # areas - it was not released just because one area finished.
    assert activity.current == "walktest"

    controller.next_area()
    _wait_until(lambda: session.current_area == "mutfak")
    controller.finish_area()
    session.join(timeout=5)
    assert activity.current is None


# --- 3. connection drop: a finding, not a stop ---------------------------


def test_connection_drop_is_recorded_and_sampling_continues():
    sampler = _ScriptedSampler(
        [_sample(at_utc="t0"), _sample(connected=False, bssid=None, at_utc="t1")]
        + [_sample(at_utc=f"t{i}") for i in range(2, 20)]
    )
    controller, activity = _controller(sampler)

    status = controller.start(area_ids=["salon"], ceiling_s=100.0)
    walktest_id = status["walktest"]["walktest_id"]
    session = controller._session

    _wait_until(lambda: session.current_area_sample_count >= 5)
    controller.finish_area()
    session.join(timeout=5)

    meta = read_walktest_meta(_wt_dir(walktest_id))
    assert meta.status == "done"  # no abort over a disconnection

    area_dir = _wt_dir(walktest_id) / "salon"
    raw = (area_dir / SAMPLES_NAME).read_text(encoding="utf-8")
    lines = [json.loads(line) for line in raw.splitlines()]
    assert any(line["connected"] is False for line in lines)
    assert activity.current is None


# --- 4. duration ceiling ends (and keeps) the area -----------------------


def test_ceiling_ends_the_area_and_it_is_kept():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler, sample_interval_s=0.01, default_ceiling_s=0.05)

    status = controller.start(area_ids=["salon"], ceiling_s=0.05)
    walktest_id = status["walktest"]["walktest_id"]
    controller._session.join(timeout=5)

    walktest_dir = _wt_dir(walktest_id)
    meta = read_walktest_meta(walktest_dir)
    assert meta.status == "done"
    assert meta.area_status == {"salon": "done"}

    area_meta = read_walktest_area_meta(walktest_dir / "salon")
    assert area_meta.ended_by == "ceiling"
    assert area_meta.sample_count >= 1
    assert activity.current is None


# --- 5. stop() mid-second-area: the aborted-area contract, all in one -----
# (the negative control target)


def test_stop_mid_second_area_keeps_the_first_and_discards_the_second():
    """The contract documented on WalktestMeta.area_status: an area's
    directory exists and is readable iff its status is not "aborted".
    All three checks (completed area readable, aborted area's NAME still in
    meta, aborted area's DIRECTORY gone) live in this one test on purpose."""
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)

    status = controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    walktest_id = status["walktest"]["walktest_id"]
    session = controller._session

    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    _wait_until(lambda: session.meta.area_status.get("salon") == "done")
    controller.next_area()
    _wait_until(lambda: session.current_area == "mutfak" and session.current_area_sample_count >= 2)

    controller.stop(timeout=5)

    walktest_dir = _wt_dir(walktest_id)
    meta = read_walktest_meta(walktest_dir)
    assert meta.status == "aborted"
    assert meta.abort_reason == ABORT_REASON_USER_STOP

    # 1. completed area: directory exists AND is actually readable.
    assert meta.area_status["salon"] == "done"
    assert (walktest_dir / "salon" / WALKTEST_AREA_META_NAME).is_file()
    salon_meta = read_walktest_area_meta(walktest_dir / "salon")
    assert salon_meta.sample_count >= 2

    # 2. aborted area: name/status stay in meta ...
    assert meta.area_status["mutfak"] == "aborted"
    # 3. ... but its directory is gone.
    assert not (walktest_dir / "mutfak").exists()

    # readable_area_ids() is what a caller must use instead of area_status
    # directly, so it alone decides which areas get read.
    assert readable_area_ids(meta) == ["salon"]

    assert activity.current is None


# --- 6. end-of-area scan failure: area still done, samples kept ----------


def test_end_of_area_scan_failure_is_a_sentence_with_the_command_as_detail():
    """scan_error is what a person reads (the same describe_for_web
    sentence the Live page shows), scan_error_detail the command - on disk,
    in last_closed_area, and therefore in the summary API's to_dict rows.
    Never the exception's developer view."""
    from glimta.core.scanner.errors import ScanInterfaceDown

    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scanner = _ScriptedScan([ScanInterfaceDown(
        "pkexec /usr/libexec/glimta-scan-helper wlp2s0",
        "command failed: Network is down (-100)", 3, interface="wlp2s0",
    )])
    controller, activity = _controller(sampler, scanner)

    status = controller.start(area_ids=["salon"], ceiling_s=100.0)
    walktest_id = status["walktest"]["walktest_id"]
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 3)
    controller.finish_area()
    session.join(timeout=5)

    sentence = "wlp2s0 is down. Pick another card, or bring the adapter up and try again."
    detail = (
        "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed: "
        "Network is down (-100)"
    )
    area_meta = read_walktest_area_meta(_wt_dir(walktest_id) / "salon")
    assert area_meta.scan_error == sentence
    assert area_meta.scan_error_detail == detail
    assert area_meta.to_dict()["scan_error_detail"] == detail
    closed = controller.status()["walktest"]["last_closed_area"]
    assert closed["scan_error"] == sentence and closed["scan_error_detail"] == detail
    for forbidden in ("IwFailed(", "ScanInterfaceDown(", "command=", "pkexec", "Traceback"):
        assert forbidden not in area_meta.scan_error


def test_end_of_area_scan_failure_still_completes_the_area():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scanner = _ScriptedScan([RuntimeError("scan failed (simulated)")])
    controller, activity = _controller(sampler, scanner)

    status = controller.start(area_ids=["salon"], ceiling_s=100.0)
    walktest_id = status["walktest"]["walktest_id"]
    session = controller._session

    _wait_until(lambda: session.current_area_sample_count >= 3)
    controller.finish_area()
    session.join(timeout=5)

    walktest_dir = _wt_dir(walktest_id)
    meta = read_walktest_meta(walktest_dir)
    assert meta.status == "done"
    assert meta.area_status == {"salon": "done"}

    area_dir = walktest_dir / "salon"
    area_meta = read_walktest_area_meta(area_dir)
    # not a scanner failure: no sentence, the code says which kind (the
    # exception's text is in the log, not in the record)
    assert area_meta.scan_error is None
    assert area_meta.scan_error_code == "internal_error"
    assert not (area_dir / "scan_00.json").exists()
    # The real measurement survives regardless.
    samples = read_walk_samples(area_dir)
    assert len(samples.samples) >= 3
    assert activity.current is None


# --- 7. an unhandled (non-sampling) exception still releases ownership ---


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_unexpected_write_failure_still_releases_ownership(monkeypatch):
    calls = []

    def flaky_write_meta(walktest_dir, meta):
        calls.append(1)
        if len(calls) == 2:
            raise OSError("disk full (simulated)")
        return write_walktest_meta(walktest_dir, meta)

    monkeypatch.setattr(walktest_runner, "write_walktest_meta", flaky_write_meta)

    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)

    status = controller.start(area_ids=["salon"], ceiling_s=100.0)
    walktest_id = status["walktest"]["walktest_id"]
    controller._session.join(timeout=5)

    assert len(calls) >= 2
    final = controller.status()
    assert final["walktest"]["status"] == "aborted"
    assert final["walktest"]["abort_reason"] == walktest_runner.ABORT_REASON_INTERNAL_ERROR
    assert activity.current is None
    # The area never got far enough to create its own directory.
    assert not (_wt_dir(walktest_id) / "salon").exists()


# --- interface disappearing mid-sample: fatal to the whole test ----------


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_interface_lost_mid_sample_aborts_the_whole_test():
    # What the scanner raises once the card is unplugged: iw's ENODEV on
    # `iw dev <card> link`, as a card that is gone.
    sampler = _ScriptedSampler(
        [_sample(), _sample(), ScanInterfaceGone("iw dev wlx0 link", "command failed: No such device (-19)", 237)]
    )
    controller, activity = _controller(sampler)

    status = controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    walktest_id = status["walktest"]["walktest_id"]
    controller._session.join(timeout=5)

    walktest_dir = _wt_dir(walktest_id)
    meta = read_walktest_meta(walktest_dir)
    assert meta.status == "aborted"
    assert meta.abort_reason == ABORT_REASON_INTERFACE_LOST
    assert meta.area_status["salon"] == "aborted"
    assert "mutfak" not in meta.area_status
    assert not (walktest_dir / "salon").exists()
    assert not (walktest_dir / "mutfak").exists()
    assert activity.current is None


# --- 8. mutual exclusion with auto-scan/snapshot -------------------------


def test_running_walktest_blocks_snapshot_start():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)
    controller.start(area_ids=["salon"], ceiling_s=100.0)

    snapshot_controller = SnapshotController(
        scan_factory=lambda interface: ("wlp2s0", lambda: _scan_result()),
        activity=activity,
        platform=lambda: "linux",
    )
    with pytest.raises(SnapshotBusy) as exc_info:
        snapshot_controller.start(area_id="salon", formats=["json"])
    assert exc_info.value.owner == "walktest"

    controller.stop(timeout=5)


def test_running_walktest_blocks_autoscan_start():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)
    controller.start(area_ids=["salon"], ceiling_s=100.0)

    autoscan_controller = AutoScanController(
        lambda interface: ("wlp2s0", lambda turn: (_ for _ in ()).throw(AssertionError("never called"))),
        activity=activity,
    )
    with pytest.raises(AutoScanBusy) as exc_info:
        autoscan_controller.start(5, ["json"], None)
    assert exc_info.value.session_id == "walktest"

    controller.stop(timeout=5)


# --- start() input validation ---------------------------------------------


def test_start_rejects_no_areas():
    controller, _ = _controller(_ScriptedSampler([]))
    with pytest.raises(WalkTestRejected):
        controller.start(area_ids=[])


def test_start_rejects_duplicate_areas():
    controller, _ = _controller(_ScriptedSampler([]))
    with pytest.raises(WalkTestRejected):
        controller.start(area_ids=["salon", "salon"])


def test_start_rejects_non_positive_ceiling():
    controller, _ = _controller(_ScriptedSampler([]))
    with pytest.raises(WalkTestRejected):
        controller.start(area_ids=["salon"], ceiling_s=0)


def test_start_rejects_an_unknown_area_id():
    controller, activity = _controller(_ScriptedSampler([]))
    with pytest.raises(UnknownArea):
        controller.start(area_ids=["salon", "does-not-exist"])
    # Ownership must not be left stuck on a rejected start.
    assert activity.current is None


def test_start_busy_when_activity_already_held():
    activity = ScanActivity()
    activity.acquire("snapshot")
    controller, _ = _controller(_ScriptedSampler([]), activity=activity)
    with pytest.raises(WalkTestBusy) as exc_info:
        controller.start(area_ids=["salon"])
    assert exc_info.value.owner == "snapshot"


# --- sampling cadence: tick-aligned, not naive sleep(interval) -----------


def test_sampling_cadence_is_tick_aligned_not_additive_with_processing_cost():
    """Each fake sample takes ~10ms to "process". If the loop slept a full
    interval AFTER that cost every tick (rather than subtracting the cost
    from the next wait), a 1s ceiling at a 50ms interval would yield roughly
    1000/(50+10) = 16 samples. Tick-aligned scheduling keeps it close to the
    ideal 1000/50 = 20. The bound below only rules out the slower, uncorrected
    behavior - generous enough to tolerate real scheduler jitter."""

    def slow_sample():
        time.sleep(0.01)
        return _sample()

    controller, activity = _controller(slow_sample, sample_interval_s=0.05, default_ceiling_s=1.0)
    status = controller.start(area_ids=["salon"], ceiling_s=1.0)
    walktest_id = status["walktest"]["walktest_id"]
    controller._session.join(timeout=10)

    area_meta = read_walktest_area_meta(_wt_dir(walktest_id) / "salon")
    assert area_meta.ended_by == "ceiling"
    assert area_meta.sample_count >= 18  # ideal ~20; 16 would mean no drift correction


# --- status()["walktest"]["phase"]: stated by the backend, not derived ------
# (a negative-control target)


class _BlockingFirstScan:
    """A closing-scan double whose FIRST call blocks until the test releases
    it - so the test can catch the session genuinely inside the closing
    scan, the way test_snapshot_api.py's _BlockingScanner does one layer
    up. Later calls return at once, so a two-area test only has to steer
    the first area's close."""

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if self.calls == 1:
            self.started.set()
            assert self.release.wait(timeout=5)
        return _scan_result()


def _phase(controller):
    return controller.status()["walktest"]["phase"]


def test_phase_is_sampling_then_closing_scan_then_awaiting_next_then_sampling_again():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scanner = _BlockingFirstScan()
    controller, activity = _controller(sampler, scanner)

    controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 1)
    assert _phase(controller) == "sampling"

    controller.finish_area()
    assert scanner.started.wait(timeout=5)  # the closing scan is in flight
    # The core claim: NOT "sampling" while the closing scan runs, and not
    # yet "awaiting_next" either - nothing on screen should offer a button.
    assert _phase(controller) == "closing_scan"
    assert session.meta.area_status.get("salon") != "done"

    scanner.release.set()
    _wait_until(lambda: _phase(controller) == "awaiting_next")
    assert session.meta.area_status["salon"] == "done"
    assert session.current_area == "salon"  # what the page used to derive from

    controller.next_area()
    _wait_until(lambda: session.current_area == "mutfak" and session.current_area_sample_count >= 1)
    assert _phase(controller) == "sampling"

    controller.finish_area()
    session.join(timeout=5)
    status = controller.status()
    assert status["active"] is False
    assert status["walktest"]["status"] == "done"
    assert status["walktest"]["phase"] is None


def test_phase_is_none_before_any_walktest_and_after_a_stop():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)
    assert controller.status()["walktest"] is None  # no session, so no phase at all

    controller.start(area_ids=["salon"], ceiling_s=100.0)
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 1)
    controller.stop(timeout=5)
    status = controller.status()
    assert status["walktest"]["status"] == "aborted"
    assert status["walktest"]["phase"] is None


# --- finish(): ending early between areas is "done", not "aborted" -------
# (a negative-control target)


def test_finish_between_areas_ends_the_test_as_done_and_leaves_unvisited_areas_unstarted():
    create_area(DEFAULT_SITE_ID, "Banyo")  # -> "banyo", the third planned area
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)

    status = controller.start(area_ids=["salon", "mutfak", "banyo"], ceiling_s=100.0)
    walktest_id = status["walktest"]["walktest_id"]
    session = controller._session

    _wait_until(lambda: session.current_area_sample_count >= 1)
    controller.finish_area()
    _wait_until(lambda: session.phase == "awaiting_next")
    controller.next_area()
    _wait_until(lambda: session.current_area == "mutfak" and session.current_area_sample_count >= 1)
    controller.finish_area()
    _wait_until(lambda: session.phase == "awaiting_next")

    controller.finish()
    session.join(timeout=5)

    walktest_dir = _wt_dir(walktest_id)
    meta = read_walktest_meta(walktest_dir)
    assert meta.status == "done"
    assert meta.abort_reason is None
    assert meta.area_status == {"salon": "done", "mutfak": "done"}
    assert "banyo" not in meta.area_status  # planned, never started
    assert meta.planned_areas == ["salon", "mutfak", "banyo"]
    assert not (walktest_dir / "banyo").exists()
    for area_id in ("salon", "mutfak"):
        assert read_walktest_area_meta(walktest_dir / area_id).ended_by == "user"
    assert controller.status()["walktest"]["last_closed_area"] == {
        "area_id": "mutfak", "area_name": "Mutfak", "scan_error": None, "scan_error_detail": None, "scan_error_code": None,
    }
    assert activity.current is None


def test_finish_while_sampling_is_refused_and_the_test_keeps_going():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)
    controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 1)

    with pytest.raises(WalkTestPhaseMismatch) as exc_info:
        controller.finish()
    assert exc_info.value.phase == "sampling"

    # Still running, still sampling - the refused call changed nothing.
    assert session.running
    before = session.current_area_sample_count
    _wait_until(lambda: session.current_area_sample_count > before)
    assert session.meta.status == "running"
    assert controller.status()["walktest"]["phase"] == "sampling"

    controller.stop(timeout=5)
    assert activity.current is None


# --- status()["walktest"]["last_closed_area"]: the closing scan's outcome --


def test_a_failed_closing_scan_is_visible_in_status_while_awaiting_next_and_kept_into_the_next_area():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scanner = _ScriptedScan([RuntimeError("iw scan: Operation not permitted")])
    controller, activity = _controller(sampler, scanner)
    assert controller.status()["walktest"] is None

    controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    session = controller._session
    assert controller.status()["walktest"]["last_closed_area"] is None  # nothing closed yet

    _wait_until(lambda: session.current_area_sample_count >= 1)
    controller.finish_area()
    _wait_until(lambda: session.phase == "awaiting_next")
    assert controller.status()["walktest"]["last_closed_area"] == {
        "area_id": "salon",
        "area_name": "Salon",
        "scan_error": None,  # a RuntimeError, not a scanner failure: no sentence, no command behind it
        "scan_error_detail": None,
        "scan_error_code": "internal_error",
    }

    # Kept, not cleared, once the next area starts sampling - overwritten
    # only when THAT area closes.
    controller.next_area()
    _wait_until(lambda: session.current_area == "mutfak" and session.current_area_sample_count >= 1)
    assert controller.status()["walktest"]["phase"] == "sampling"
    assert controller.status()["walktest"]["last_closed_area"]["area_id"] == "salon"

    controller.finish_area()
    session.join(timeout=5)
    assert controller.status()["walktest"]["last_closed_area"]["area_id"] == "mutfak"
    assert activity.current is None


# --- environment_scan=False: no closing scan, ownership still held ---------
# (a negative-control target)


class _BlockingFirstCall:
    """Wraps a callable so its FIRST call blocks until released - used to
    hold the session inside its closing phase when there is no scan to
    block on (environment_scan=False), by gating the area-meta write."""

    def __init__(self, wrapped) -> None:
        self._wrapped = wrapped
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.calls == 1:
            self.started.set()
            assert self.release.wait(timeout=5)
        return self._wrapped(*args, **kwargs)


def test_environment_scan_false_skips_the_closing_scan_but_not_the_closing_phase(monkeypatch):
    gate = _BlockingFirstCall(walktest_runner.write_walktest_area_meta)
    monkeypatch.setattr(walktest_runner, "write_walktest_area_meta", gate)
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scanner = _ScriptedScan([_scan_result()])
    controller, activity = _controller(sampler, scanner)

    status = controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0, environment_scan=False)
    walktest_id = status["walktest"]["walktest_id"]
    assert status["walktest"]["environment_scan"] is False
    session = controller._session

    _wait_until(lambda: session.current_area_sample_count >= 1)
    assert _phase(controller) == "sampling"
    controller.finish_area()
    assert gate.started.wait(timeout=5)  # inside the closing phase, at the meta write
    assert _phase(controller) == "closing_scan"  # the phase sequence is unchanged
    gate.release.set()
    _wait_until(lambda: _phase(controller) == "awaiting_next")
    assert controller.status()["walktest"]["last_closed_area"] == {
        "area_id": "salon", "area_name": "Salon", "scan_error": None, "scan_error_detail": None, "scan_error_code": None,
    }

    controller.next_area()
    _wait_until(lambda: session.current_area == "mutfak" and session.current_area_sample_count >= 1)
    assert _phase(controller) == "sampling"
    controller.finish_area()
    session.join(timeout=5)

    walktest_dir = _wt_dir(walktest_id)
    meta = read_walktest_meta(walktest_dir)
    assert meta.status == "done"
    assert meta.environment_scan is False
    for area_id in ("salon", "mutfak"):
        area_dir = walktest_dir / area_id
        assert (area_dir / SAMPLES_NAME).is_file()
        assert read_walktest_area_meta(area_dir).scan_error is None
        assert not (area_dir / "scan_00.json").exists()  # the negative-control claim
    assert scanner.calls == 0  # never asked for a closing scan
    assert activity.current is None


def test_environment_scan_false_still_holds_ownership_so_a_snapshot_is_refused():
    """Ownership is "leave the card alone", not "I am about to scan": a
    walk-test that never scans must still keep a snapshot (or auto-scan)
    from dropping the association mid-walk."""
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, activity = _controller(sampler)
    controller.start(area_ids=["salon"], ceiling_s=100.0, environment_scan=False)
    assert activity.current == "walktest"

    snapshot_controller = SnapshotController(
        scan_factory=lambda interface: ("wlp2s0", lambda: _scan_result()),
        activity=activity,
        platform=lambda: "linux",
    )
    with pytest.raises(SnapshotBusy) as exc_info:
        snapshot_controller.start(area_id="salon", formats=["json"])
    assert exc_info.value.owner == "walktest"

    controller.stop(timeout=5)
    assert activity.current is None


# --- status()["walktest"]["latest_sample"]: the live reading ----------------


def test_latest_sample_tracks_each_sample_and_blanks_on_disconnect():
    first = _sample(bssid="aa:aa:aa:aa:aa:aa", ssid="bvj", freq_mhz=2437, signal_dbm=-55.0)
    second = _sample(bssid="bb:bb:bb:bb:bb:bb", ssid="bvj-5", freq_mhz=5180, signal_dbm=-61.0)
    gate = _BlockingFirstCall(lambda: first)
    outcomes = [second]
    sampler = _ScriptedSampler(outcomes)
    calls = {"n": 0}

    def sample():
        # First sample gated so "null before the first sample" is observable.
        calls["n"] += 1
        return gate() if calls["n"] == 1 else sampler()

    controller, activity = _controller(sample)
    controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    session = controller._session
    assert gate.started.wait(timeout=5)
    assert controller.status()["walktest"]["latest_sample"] is None
    gate.release.set()

    _wait_until(lambda: session.current_area_sample_count >= 2)
    assert controller.status()["walktest"]["latest_sample"] == {
        "connected": True, "ssid": "bvj-5", "hidden": None, "bssid": "bb:bb:bb:bb:bb:bb",
        "signal_dbm": -61.0, "freq_mhz": 5180, "channel": 36,
        "rx_mbit": 866.7, "tx_mbit": 433.3,
    }

    sampler._outcomes.append(_sample(connected=False, bssid=None, signal_dbm=None, ssid="stale", freq_mhz=1))
    _wait_until(lambda: controller.status()["walktest"]["latest_sample"]["connected"] is False)
    assert controller.status()["walktest"]["latest_sample"] == {
        "connected": False, "ssid": None, "hidden": None, "bssid": None, "signal_dbm": None, "freq_mhz": None,
        "channel": None, "rx_mbit": None, "tx_mbit": None,
    }

    controller.finish_area()
    _wait_until(lambda: _phase(controller) == "awaiting_next")
    assert controller.status()["walktest"]["latest_sample"]["connected"] is False  # kept, not cleared

    controller.stop(timeout=5)
    assert activity.current is None


@pytest.mark.parametrize("hidden", [True, False, None])
def test_the_latest_sample_says_whether_a_network_without_a_name_was_hidden(hidden):
    controller, activity = _controller(_ScriptedSampler([_sample(ssid=None, hidden=hidden)]))
    controller.start(area_ids=["salon"], ceiling_s=100.0)
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 1)
    latest = controller.status()["walktest"]["latest_sample"]
    assert (latest["ssid"], latest["hidden"]) == (None, hidden)
    controller.stop(timeout=5)
    assert activity.current is None


@pytest.mark.parametrize("only, shown", [
    (None, {"bssid": None, "freq_mhz": None, "channel": None, "link_bands": ["2.4", "5", "6"]}),
    ([1], {"bssid": multi_link.BSSIDS[1], "freq_mhz": 5500, "channel": 100}),
], ids=["three links", "one link"])
def test_the_latest_sample_of_a_multi_link_connection(only, shown):
    """The bands of its links stand in for the band only when there are
    several; the address of the whole is not part of the live reading."""
    sample = build_walk_sample(multi_link.link(links=multi_link.parts(only=only)), [multi_link.station()])
    controller, activity = _controller(_ScriptedSampler([sample]))
    controller.start(area_ids=["salon"], ceiling_s=100.0)
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 1)
    assert controller.status()["walktest"]["latest_sample"] == {
        "connected": True, "ssid": "example-1", "hidden": None, "signal_dbm": -69.0,
        "rx_mbit": None, "tx_mbit": None, **shown,
    }
    controller.stop(timeout=5)
    assert activity.current is None


def test_latest_sample_channel_comes_from_the_core_formula_at_the_6ghz_edge():
    """5955 MHz is 6 GHz channel 1 - the one place the page's live line gets
    a channel from is channel_for_freq in status (a negative-control
    target: a hard-coded 0 there breaks this)."""
    sampler = _ScriptedSampler([_sample(freq_mhz=5955, rx_bitrate_mbps=None, tx_bitrate_mbps=1200.9)])
    controller, activity = _controller(sampler)
    controller.start(area_ids=["salon"], ceiling_s=100.0)
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 1)
    latest = controller.status()["walktest"]["latest_sample"]
    assert latest["freq_mhz"] == 5955 and latest["channel"] == 1
    assert latest["rx_mbit"] is None and latest["tx_mbit"] == 1200.9  # a missing rate stays None
    controller.stop(timeout=5)
    assert activity.current is None


# --- capture_mode="snapshot" - the closing measurement is a snapshot ---------
# Negative control: temporarily passing `should_abort=lambda:
# False` instead of the stop flag into run_snapshot_capture made
# test_stop_during_the_closing_snapshot_discards_snapshot_and_area fail -
# the capture ran to 11 files and the area closed as "done"; restored.

import glimta.core.snapshot_capture as snapshot_capture  # noqa: E402
from glimta.core.models import Network  # noqa: E402
from glimta.core.scanner.errors import ScanDeviceBusy  # noqa: E402
from glimta.core.snapshot_report import area_report as snapshot_area_report  # noqa: E402
from glimta.core.snapshots import (  # noqa: E402
    AREAS_DIRNAME,
    SNAPSHOTS_DIRNAME,
    list_areas,
    list_snapshots,
    read_snapshot_meta,
)
from glimta.web.snapshot_runner import PLANNED_SCANS  # noqa: E402


def _snapshots_dir(area_id: str):
    return sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / area_id / SNAPSHOTS_DIRNAME


class _BoottimeScan:
    """A scan whose one AP is freshly heard on every call (advancing
    last_seen_boottime_s) - so the snapshot side's detection-rate merge can
    include the snapshot, not only list it."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return ScanResult(
            networks=[
                Network(
                    bssid="04:d9:f5:a5:cb:88", ssid="bvj", band="5", channel=36,
                    signal_dbm=-47.0, last_seen_boottime_s=1000.0 + self.calls,
                ),
            ],
            interface="wlp2s0",
            source="iw:wlp2s0",
            scanned_at="t",
        )


def _snapshot_controller(sample_fn, scan_fn, **kwargs):
    activity = ScanActivity()
    controller = WalkTestController(
        link_factory=lambda interface: ("wlp2s0", sample_fn),
        scan_factory=lambda resolved: scan_fn,
        activity=activity,
        sample_interval_s=0.01,
        default_ceiling_s=100.0,
        retry_delay_s=0.0,
        platform=lambda: "linux",
        **kwargs,
    )
    return controller, activity


def _walk_two_areas(controller):
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    _wait_until(lambda: session.meta.area_status.get("salon") == "done")
    controller.next_area()
    _wait_until(lambda: session.current_area == "mutfak" and session.current_area_sample_count >= 2)
    controller.finish_area()
    session.join(timeout=5)
    return session


def test_snapshot_mode_files_one_closing_snapshot_under_each_area():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scan = _BoottimeScan()
    controller, activity = _snapshot_controller(sampler, scan)

    status = controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0, capture_mode="snapshot")
    assert status["walktest"]["capture_mode"] == "snapshot"
    walktest_id = status["walktest"]["walktest_id"]
    session = _walk_two_areas(controller)

    assert session.meta.status == "done"
    assert scan.calls == 2 * PLANNED_SCANS
    for area_id in ("salon", "mutfak"):
        dirs = [p for p in _snapshots_dir(area_id).iterdir() if p.is_dir()]
        assert len(dirs) == 1, area_id
        snapshot_dir = dirs[0]
        assert sorted(p.name for p in snapshot_dir.glob("scan_*")) == [
            f"scan_{i:02d}.json" for i in range(PLANNED_SCANS)
        ]
        snapshot_meta = read_snapshot_meta(snapshot_dir)
        assert snapshot_meta.status == "done"
        assert snapshot_meta.scan_count == PLANNED_SCANS - 1
        assert snapshot_meta.origin == {"kind": "walktest", "walktest_id": walktest_id}
        assert snapshot_meta.interface == "wlp2s0"
        area_meta = read_walktest_area_meta(_wt_dir(walktest_id) / area_id)
        assert area_meta.snapshot_id == snapshot_dir.name
        assert area_meta.scan_error is None
        # No copy in the walk-test directory - the data lives in the snapshot.
        assert not (_wt_dir(walktest_id) / area_id / "scan_00.json").exists()
    assert activity.current is None


def test_the_closing_snapshot_is_visible_to_the_snapshots_screen_and_grows_the_area():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, _activity = _snapshot_controller(sampler, _BoottimeScan())
    before = next(a for a in list_areas(DEFAULT_SITE_ID) if a["area_id"] == "salon")
    assert (before["snapshot_count"], before["measurement_count"]) == (0, 0)

    status = controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="snapshot")
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    session.join(timeout=5)

    listed = list_snapshots(DEFAULT_SITE_ID, "salon")
    assert len(listed) == 1
    assert listed[0]["status"] == "done"
    assert listed[0]["scan_count"] == PLANNED_SCANS - 1
    assert listed[0]["origin"] == {"kind": "walktest", "walktest_id": status["walktest"]["walktest_id"]}
    after = next(a for a in list_areas(DEFAULT_SITE_ID) if a["area_id"] == "salon")
    assert (after["snapshot_count"], after["measurement_count"]) == (1, PLANNED_SCANS - 1)
    # and the area's merged report includes it as an ordinary snapshot
    report = snapshot_area_report(DEFAULT_SITE_ID, "salon")
    assert report.included_snapshot_count == 1
    assert report.total_scans == PLANNED_SCANS - 1
    assert report.excluded == []


class _ConnectionReader:
    """A stand-in for create_app's _read_connection: answers with the given
    ConnectionSnapshot (or raises), and remembers which interface it was
    asked about, in order."""

    def __init__(self, answers) -> None:
        self.answers = list(answers)
        self.asked: list[str | None] = []

    def __call__(self, interface):
        self.asked.append(interface)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def _connection(bssid="aa:bb:cc:dd:ee:01"):
    from glimta.core.snapshots import ConnectionSnapshot
    return ConnectionSnapshot(connected=True, bssid=bssid, ssid="bvj", band="5", channel=36)


def _walk_one_area(controller):
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    session.join(timeout=5)
    assert not session.running
    return session


def test_the_closing_snapshot_records_the_connection_at_start_and_end():
    """The two readings a direct snapshot makes (SnapshotController.start,
    SnapshotSession._finish), through the SAME injected reader - not
    derived from the walk-test's own samples - on this walk-test's own
    interface: one read as the closing snapshot starts, one as it ends."""
    start, end = _connection("aa:bb:cc:dd:ee:01"), _connection("aa:bb:cc:dd:ee:02")
    reader = _ConnectionReader([start, end])
    controller, _activity = _snapshot_controller(
        _ScriptedSampler([_sample() for _ in range(1000)]), _BoottimeScan(), connection_reader=reader)
    controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="snapshot")
    session = _walk_one_area(controller)

    assert session.meta.status == "done"
    (snapshot_dir,) = [p for p in _snapshots_dir("salon").iterdir() if p.is_dir()]
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.status == "done"
    assert meta.connection_start == start
    assert meta.connection_end == end
    assert reader.asked == ["wlp2s0", "wlp2s0"]  # start, then end - the walk-test's interface both times


def test_a_failing_connection_read_leaves_both_fields_none_and_the_closing_completes():
    """_safe_connection's own rule, reached from here: a read that raises is
    a diagnostic lost, not a snapshot lost. Both fields None ("not
    recorded"), the snapshot done and filed, the area's snapshot_id set."""
    reader = _ConnectionReader([RuntimeError("iw link exploded"), RuntimeError("again")])
    controller, _activity = _snapshot_controller(
        _ScriptedSampler([_sample() for _ in range(1000)]), _BoottimeScan(), connection_reader=reader)
    status = controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="snapshot")
    session = _walk_one_area(controller)

    assert session.meta.status == "done"
    (snapshot_dir,) = [p for p in _snapshots_dir("salon").iterdir() if p.is_dir()]
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.status == "done"
    assert meta.connection_start is None and meta.connection_end is None
    assert reader.asked == ["wlp2s0", "wlp2s0"]  # both reads were attempted
    area_meta = read_walktest_area_meta(_wt_dir(status["walktest"]["walktest_id"]) / "salon")
    assert area_meta.snapshot_id == snapshot_dir.name and area_meta.scan_error is None


def test_a_failing_connection_read_is_said_in_the_log(caplog):
    """The read degrades to None as before, and says what kind of failure and where."""
    from glimta.web.snapshot_runner import _safe_connection

    def broken(interface):
        raise RuntimeError("iw link exploded")

    with caplog.at_level("WARNING", logger="glimta.web.snapshot_runner"):
        assert _safe_connection(broken, "wlp2s0") is None
    [record] = [r for r in caplog.records if r.name == "glimta.web.snapshot_runner"]
    message = record.getMessage()
    assert message.startswith("the connection could not be read for a snapshot: RuntimeError at glimta.web.snapshot_runner:")
    assert "wlp2s0" not in message and "exploded" not in message and not record.exc_info


def test_without_a_reader_the_closing_snapshot_records_nothing_and_runs_as_before():
    controller, _activity = _snapshot_controller(
        _ScriptedSampler([_sample() for _ in range(1000)]), _BoottimeScan())
    controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="snapshot")
    session = _walk_one_area(controller)
    assert session.meta.status == "done"
    (snapshot_dir,) = [p for p in _snapshots_dir("salon").iterdir() if p.is_dir()]
    meta = read_snapshot_meta(snapshot_dir)
    assert meta.status == "done"
    assert meta.connection_start is None and meta.connection_end is None


def test_connection_changed_now_sees_walktest_snapshots_too():
    """Two walk-tests closing the same area on different BSSIDs: the area
    report's connection_changed is True. Before the fix both closing
    snapshots carried connection_start=None and _connection_changed skipped
    them, so the note could never fire for walk-test snapshots."""
    scan = _BoottimeScan()
    for bssid in ("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"):
        reader = _ConnectionReader([_connection(bssid), _connection(bssid)])
        controller, _activity = _snapshot_controller(
            _ScriptedSampler([_sample() for _ in range(1000)]), scan, connection_reader=reader)
        controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="snapshot")
        _walk_one_area(controller)

    report = snapshot_area_report(DEFAULT_SITE_ID, "salon")
    assert report.included_snapshot_count == 2
    assert report.connection_changed is True


class _BlockingNthScan:
    """A scan that blocks on its n-th call until released - to land a stop()
    while the closing snapshot is genuinely mid-capture."""

    def __init__(self, n: int) -> None:
        self.n = n
        self.calls = 0
        self.started = threading.Event()
        self.release = threading.Event()

    def __call__(self):
        self.calls += 1
        if self.calls == self.n:
            self.started.set()
            self.release.wait(timeout=5)
        return _scan_result()


def test_stop_during_the_closing_snapshot_discards_snapshot_and_area():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scan = _BlockingNthScan(3)
    controller, activity = _snapshot_controller(sampler, scan)

    status = controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0, capture_mode="snapshot")
    walktest_id = status["walktest"]["walktest_id"]
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    assert scan.started.wait(timeout=5)  # the third scan is in flight
    assert (_snapshots_dir("salon") / "").is_dir()  # the snapshot directory exists right now

    stopper = threading.Thread(target=lambda: controller.stop(timeout=5))
    stopper.start()
    _wait_until(lambda: session._stop.is_set())
    scan.release.set()
    stopper.join(timeout=5)
    session.join(timeout=5)

    assert scan.calls == 3  # polled before the fourth scan, never taken
    assert [p for p in _snapshots_dir("salon").iterdir() if p.is_dir()] == []
    assert not (_wt_dir(walktest_id) / "salon").exists()
    meta = read_walktest_meta(_wt_dir(walktest_id))
    assert meta.status == "aborted"
    assert meta.abort_reason == ABORT_REASON_USER_STOP
    assert meta.area_status == {"salon": "aborted"}
    assert activity.current is None


def test_exhausted_retries_drop_the_snapshot_but_keep_the_area_done():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    busy = ScanDeviceBusy("iw dev wlp2s0 scan", detail="Device or resource busy")
    scan = _ScriptedScan([_scan_result(), _scan_result(), busy])  # third scan never recovers
    controller, activity = _snapshot_controller(sampler, scan)

    status = controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="snapshot")
    walktest_id = status["walktest"]["walktest_id"]
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    session.join(timeout=5)

    assert scan.calls == 2 + snapshot_capture.MAX_ATTEMPTS
    assert [p for p in _snapshots_dir("salon").iterdir() if p.is_dir()] == []
    meta = read_walktest_meta(_wt_dir(walktest_id))
    assert meta.status == "done"
    assert meta.area_status == {"salon": "done"}
    area_meta = read_walktest_area_meta(_wt_dir(walktest_id) / "salon")
    assert area_meta.snapshot_id is None
    assert area_meta.scan_error is not None and "busy" in area_meta.scan_error.lower()
    assert not (_wt_dir(walktest_id) / "salon" / "scan_00.json").exists()
    assert len(read_walk_samples(_wt_dir(walktest_id) / "salon").samples) >= 2
    assert activity.current is None


def test_closing_progress_goes_from_zero_to_n_and_is_none_in_single_mode():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    scan = _BlockingNthScan(1)
    controller, _activity = _snapshot_controller(sampler, scan)

    controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="snapshot")
    session = controller._session
    assert controller.status()["walktest"]["closing_progress"] is None
    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    assert scan.started.wait(timeout=5)
    assert controller.status()["walktest"]["closing_progress"] == {"done": 0, "total": PLANNED_SCANS}
    assert controller.status()["walktest"]["phase"] == "closing_scan"
    scan.release.set()
    session.join(timeout=5)
    assert controller.status()["walktest"]["closing_progress"] == {
        "done": PLANNED_SCANS, "total": PLANNED_SCANS
    }

    # single mode: never anything to show
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, _activity = _snapshot_controller(sampler, lambda: _scan_result())
    controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="single")
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 2)
    controller.finish_area()
    session.join(timeout=5)
    assert controller.status()["walktest"]["closing_progress"] is None
    assert controller.status()["walktest"]["capture_mode"] == "single"


def test_snapshot_mode_without_environment_scan_is_rejected_before_ownership():
    sampler = _ScriptedSampler([_sample()])
    controller, activity = _snapshot_controller(sampler, lambda: _scan_result())
    with pytest.raises(WalkTestRejected) as info:
        controller.start(area_ids=["salon"], ceiling_s=100.0, environment_scan=False, capture_mode="snapshot")
    assert "environment_scan" in info.value.problem
    with pytest.raises(WalkTestRejected):
        controller.start(area_ids=["salon"], ceiling_s=100.0, capture_mode="periodic")
    assert activity.current is None


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
@pytest.mark.parametrize("failure, reason", [
    (ScanTimedOut(command="iw dev wlx0 link", timeout_s=15.0), "scan_failed"),
    (IwFailed("iw dev wlx0 link", "command failed: Device or resource busy (-16)", 240), "scan_failed"),
    (RuntimeError("a bug"), "internal_error"),
    (UnknownInterface("wlx0", []), ABORT_REASON_INTERFACE_LOST),
], ids=["iw-timeout", "iw-busy", "bug", "unknown-card"])
def test_a_sampling_failure_is_named_by_its_kind_not_always_interface_lost(failure, reason):
    """Only a card that is gone is interface_lost; iw timing out
    with the card in place, or a bug, ends the test under its own kind."""
    controller, activity = _controller(_ScriptedSampler([_sample(), failure]))
    status = controller.start(area_ids=["salon"], ceiling_s=100.0)
    controller._session.join(timeout=5)
    meta = read_walktest_meta(_wt_dir(status["walktest"]["walktest_id"]))
    assert meta.status == "aborted"
    assert meta.abort_reason == reason
    assert activity.current is None


_GONE_COMMAND = "iw dev synthgone1 link"


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
@pytest.mark.parametrize("failure, reason", [
    (InterfaceGone(), ABORT_REASON_INTERFACE_LOST),
    (ScanInterfaceGone(_GONE_COMMAND, "command failed: No such device (-19)", 237), ABORT_REASON_INTERFACE_LOST),
    (IwFailed(_GONE_COMMAND, "command failed: No such device (-19)", 237), "scan_failed"),
    (IwFailed(_GONE_COMMAND, "command failed: No such device or address (-6)", 250), "scan_failed"),
], ids=["neutral-base", "iw-card-gone", "iw-words-only", "iw-enxio"])
def test_only_the_scanners_card_that_is_gone_is_interface_lost(failure, reason):
    """The class decides, not the words: an IwFailed whose detail holds
    ENODEV's words is a failed scan here, because the scanner did not say
    the card is gone. The error's own code stays scan_failed in all four."""
    controller, activity = _controller(_ScriptedSampler([_sample(), failure]))
    status = controller.start(area_ids=["salon"], ceiling_s=100.0)
    controller._session.join(timeout=5)
    meta = read_walktest_meta(_wt_dir(status["walktest"]["walktest_id"]))
    assert meta.status == "aborted"
    assert meta.abort_reason == reason
    assert meta.last_error_code == "scan_failed"
    assert controller.status()["walktest"]["last_error_code"] == "scan_failed"
    assert activity.current is None


# --- the between-areas flags --------------------------------------------------


def test_a_next_pressed_while_sampling_does_not_skip_the_wait_after_the_area():
    """A "next area" while the area still samples used to stay set, and the
    area's end then moved on with no one confirming it."""
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, _activity = _controller(sampler, _ScriptedScan([_scan_result() for _ in range(10)]))
    controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 2)

    controller.next_area()          # too early: salon is still sampling
    controller.finish_area()
    _wait_until(lambda: session.phase == "awaiting_next")
    time.sleep(0.5)                 # the wait polls every 0.2 s: room to move on, if it would

    assert session.phase == "awaiting_next" and session.current_area == "salon"
    controller.finish()
    session.join(timeout=5)
    meta = read_walktest_meta(_wt_dir(session.meta.walktest_id))
    assert meta.status == "done" and "mutfak" not in meta.area_status


def test_finish_after_the_wait_moved_on_is_refused_not_kept_for_later():
    sampler = _ScriptedSampler([_sample() for _ in range(1000)])
    controller, _activity = _controller(sampler, _ScriptedScan([_scan_result() for _ in range(10)]))
    controller.start(area_ids=["salon", "mutfak"], ceiling_s=100.0)
    session = controller._session
    _wait_until(lambda: session.current_area_sample_count >= 1)
    controller.finish_area()
    _wait_until(lambda: session.phase == "awaiting_next")
    controller.next_area()
    _wait_until(lambda: not session._advance.is_set())   # consumed: the wait has moved on

    with pytest.raises(walktest_runner.WalkTestPhaseMismatch):
        controller.finish()
    assert not session._finish_test.is_set()
    controller.stop()
    session.join(timeout=5)
