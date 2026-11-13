"""run_snapshot_capture (glimta/core/snapshot_capture.py) on its own: a
scripted fake scan, a tmp directory, no ScanActivity, no SnapshotController,
no meta file - the loop is meant to work for a caller that already owns the
radio (the walk-test at the end of an area) exactly as it does for
SnapshotController, so nothing here sets up ownership at all.
"""

from __future__ import annotations

import inspect

import pytest

from glimta.core.models import Network, ScanResult
from glimta.core.scanner.errors import ScanDeviceBusy, ScanNotAuthorised
from glimta.core.snapshot_capture import (
    MAX_ATTEMPTS,
    CaptureResult,
    run_snapshot_capture,
)

TRANSIENT = (ScanDeviceBusy,)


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
    """Same shape as test_snapshot_runner.py's: one outcome per call, the
    last one repeating once the script runs out."""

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


def _scan_files(directory):
    return sorted(p.name for p in directory.glob("scan_*"))


# --- N scans, N files, N progress calls -------------------------------------


def test_writes_one_file_per_scan_and_reports_progress_after_each(tmp_path):
    scan = _ScriptedScan([_result()])
    progress = []

    result = run_snapshot_capture(
        scan, tmp_path, ["json"], 4,
        transient_errors=TRANSIENT,
        on_progress=lambda done, total: progress.append((done, total)),
    )

    assert isinstance(result, CaptureResult)
    assert result.written == 4
    assert result.aborted is False
    assert result.retries == []
    assert scan.calls == 4
    assert _scan_files(tmp_path) == ["scan_00.json", "scan_01.json", "scan_02.json", "scan_03.json"]
    assert progress == [(1, 4), (2, 4), (3, 4), (4, 4)]


def test_every_requested_format_is_written_for_every_scan(tmp_path):
    result = run_snapshot_capture(
        _ScriptedScan([_result()]), tmp_path, ["json", "csv"], 2,
        transient_errors=TRANSIENT,
    )

    assert result.written == 2
    assert _scan_files(tmp_path) == ["scan_00.csv", "scan_00.json", "scan_01.csv", "scan_01.json"]


# --- should_abort is polled before each scan --------------------------------
# Negative control (see report): temporarily removing the on_progress call
# from run_snapshot_capture made the progress test above fail
# (`assert [] == [(1, 4), ...]`); restored.


def test_should_abort_on_the_third_scan_leaves_two_files_and_aborted_true(tmp_path):
    scan = _ScriptedScan([_result()])
    polls = []

    def should_abort():
        polls.append(1)
        return len(polls) == 3

    result = run_snapshot_capture(
        scan, tmp_path, ["json"], 11,
        transient_errors=TRANSIENT,
        should_abort=should_abort,
    )

    assert result.aborted is True
    assert result.written == 2
    assert scan.calls == 2
    assert _scan_files(tmp_path) == ["scan_00.json", "scan_01.json"]


# --- transient failure: retried, recorded ----------------------------------


def test_two_transient_failures_then_success_record_one_retry_with_three_attempts(tmp_path):
    busy = ScanDeviceBusy("iw dev wlp2s0 scan", detail="Device or resource busy")
    scan = _ScriptedScan([_result(), busy, busy, _result()])  # scan 1 fails twice
    waits = []
    retries_seen = []
    failures = []

    result = run_snapshot_capture(
        scan, tmp_path, ["json"], 3,
        transient_errors=TRANSIENT,
        retry_delay_s=0.25,
        on_retry=retries_seen.append,
        on_attempt_failed=lambda index, exc: failures.append((index, str(exc))),
        wait=waits.append,
    )

    assert result.written == 3
    assert result.aborted is False
    assert scan.calls == 5  # 1 + (2 failed + 1 ok) + 1
    assert len(result.retries) == 1
    assert result.retries[0].scan_index == 1
    assert result.retries[0].attempts == 3
    assert result.retries[0].delay_s == 0.25
    assert retries_seen == result.retries
    assert waits == [0.25, 0.25]  # one wait per failed attempt, none after success
    assert failures == [(1, str(busy)), (1, str(busy))]
    assert _scan_files(tmp_path) == ["scan_00.json", "scan_01.json", "scan_02.json"]


def test_transient_failures_exhausted_raise_the_last_one_after_max_attempts(tmp_path):
    busy = ScanDeviceBusy("iw dev wlp2s0 scan", detail="Device or resource busy")
    scan = _ScriptedScan([_result(), busy])  # scan 1 never recovers
    waits = []

    with pytest.raises(ScanDeviceBusy):
        run_snapshot_capture(
            scan, tmp_path, ["json"], 3,
            transient_errors=TRANSIENT,
            wait=waits.append,
        )

    assert scan.calls == 1 + MAX_ATTEMPTS
    assert len(waits) == MAX_ATTEMPTS - 1  # no wait after the attempt that gives up
    assert _scan_files(tmp_path) == ["scan_00.json"]


# --- structural failure: no retry, exception up, files left as they are ----


def test_structural_failure_raises_at_once_and_leaves_written_files_in_place(tmp_path):
    refused = ScanNotAuthorised("iw dev wlp2s0 scan")
    scan = _ScriptedScan([_result(), _result(), refused])
    progress = []

    with pytest.raises(ScanNotAuthorised):
        run_snapshot_capture(
            scan, tmp_path, ["json"], 11,
            transient_errors=TRANSIENT,
            on_progress=lambda done, total: progress.append(done),
        )

    assert scan.calls == 3  # the refusal was not retried
    assert progress == [1, 2]
    # Cleanup is the caller's decision - the two scans already taken stay.
    assert _scan_files(tmp_path) == ["scan_00.json", "scan_01.json"]


# --- no ownership anywhere --------------------------------------------------


def test_runs_with_no_scan_activity_or_controller_at_all(tmp_path):
    """The reason this function exists: a caller that already holds the
    radio (the walk-test) calls it with a scan callable and a directory,
    nothing else. Nothing in this test - or this file - imports
    glimta.web, constructs a ScanActivity, or acquires anything - and the
    function has no parameter to hand one in through."""
    assert not any("activity" in name for name in inspect.signature(run_snapshot_capture).parameters)

    result = run_snapshot_capture(
        _ScriptedScan([_result()]), tmp_path, ["json"], 3,
        transient_errors=(),
    )

    assert result.written == 3
    assert result.aborted is False
    assert _scan_files(tmp_path) == ["scan_00.json", "scan_01.json", "scan_02.json"]
