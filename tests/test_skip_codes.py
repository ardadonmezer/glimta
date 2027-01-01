"""Why an auto-scan turn was skipped, as a code beside the sentence.

The code is one of recording.SKIP_CODES, two of the runners' own codes. A
record without one - every record from before it was stored - reads as it did,
and nothing makes a code out of its sentence.
"""

from __future__ import annotations

import json

import pytest

from glimta.core import recording
from glimta.core.recording import SKIP_CODES, SessionMeta, SkippedTurn, read_session_meta, write_session_meta
from glimta.core.scanner.errors import ScanDeviceBusy, ScanNotAuthorised, ScanTimedOut
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import ScanInProgress, ScanService, build_autoscan_turn
from glimta.web.autoscan import AutoScanSession, TurnOutcome, TurnResult
from glimta.web.run_errors import RUN_ERROR_CODES

AT = "2026-01-10T09:05:00+00:00"


def _meta(folder, *turns) -> SessionMeta:
    return SessionMeta(session_id=folder.name, started_at="2026-01-10T09:00:00+00:00", interval_minutes=5,
                       formats=["json"], status="completed", ended_at=AT, skipped_turns=list(turns))


def _stored(folder) -> list:
    return json.loads((folder / recording.SESSION_META_NAME).read_text(encoding="utf-8"))["skipped_turns"]


def test_the_codes_are_the_runners_own():
    assert set(SKIP_CODES) < set(RUN_ERROR_CODES)


class _Raises(MockScanner):
    def __init__(self, error):
        super().__init__()
        self._error = error

    def scan(self, requested=None):
        raise self._error


@pytest.mark.parametrize("error, outcome, code", [
    (ScanTimedOut("cmd", 120.0), TurnOutcome.SKIPPED, "scan_failed"),
    (ScanDeviceBusy("wlp0demo", "busy"), TurnOutcome.SKIPPED, "scan_failed"),
    (ScanNotAuthorised("polkit"), TurnOutcome.ABORT, "scan_failed"),
    (ScanInProgress("a sentence"), TurnOutcome.SKIPPED, "scan_in_progress"),
], ids=["timed-out", "busy", "refused", "another-scan"])
def test_a_turn_that_gives_no_scan_has_a_code(tmp_path, error, outcome, code):
    _, run_turn = build_autoscan_turn(ScanService(_Raises(error)))
    result = run_turn(1, tmp_path, ["json"], wait=lambda _s: True)
    assert (result.outcome, result.code) == (outcome, code)
    assert result.reason


@pytest.mark.parametrize("code, written", [
    ("scan_failed", "scan_failed"), ("scan_in_progress", "scan_in_progress"),
    ("disk_full", None), ("anything else", None), (None, None)])
def test_the_session_stores_the_code_beside_the_sentence(tmp_path, code, written):
    result = TurnResult(TurnOutcome.SKIPPED, "a sentence", 4, code=code)
    session = AutoScanSession(lambda *a, **k: result, interval_seconds=0.0, session_dir=tmp_path,
                              formats=["json"], meta=_meta(tmp_path), planned_max=1)
    session.start()
    session.join(5.0)
    [turn] = _stored(tmp_path)
    assert (turn["reason"], turn["exit_code"], turn.get("code")) == ("a sentence", 4, written)
    assert ("code" in turn) is (written is not None)


def test_a_record_from_before_reads_and_is_written_as_it_was(tmp_path):
    old = {"turn": 2, "at_utc": AT, "reason": "The scan failed. (scan_failed)", "exit_code": 4}
    write_session_meta(tmp_path, _meta(tmp_path, SkippedTurn(**old)))
    assert _stored(tmp_path) == [old]
    [turn] = read_session_meta(tmp_path).skipped_turns
    assert turn.code is None and turn.reason == old["reason"]


@pytest.mark.parametrize("value", [7, ["scan_failed"], {"a": 1}, "SCAN_FAILED", "", True])
def test_a_code_that_is_none_leaves_the_session_readable(tmp_path, value):
    write_session_meta(tmp_path, _meta(tmp_path, SkippedTurn(2, AT, "x", None, "scan_failed")))
    path = tmp_path / recording.SESSION_META_NAME
    data = json.loads(path.read_text(encoding="utf-8"))
    data["skipped_turns"][0]["code"] = value
    path.write_text(json.dumps(data), encoding="utf-8")
    assert read_session_meta(tmp_path).skipped_turns[0].code is None
