"""The runners above the scanner decide on the platform-neutral bases, not on
the iw classes: a scanner that raises ScanBusy itself - with no iw class under
it - is a busy radio to the auto-scan turn, to its in-turn retry and to the
snapshot's retry, exactly as iw's ScanDeviceBusy is; and a scanner that raises
ScanRefused itself is a refusal to the snapshot and to Hedy's measurement,
with `by_user` - not who refused - deciding whether the person said no.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from glimta.core.models import Network, ScanResult
from glimta.core.recording import SessionMeta, read_session_meta
from glimta.core.scanner.errors import (
    ScanBusy,
    ScannerError,
    ScanRefused,
    ScanResultsChanged,
    ScanResultsUnread,
    ScanTimedOut,
    ScanUnanswered,
)
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import DEFAULT_SITE_ID, create_area, ensure_default_site
from glimta.i18n import t
from glimta.web import app as web_app
from glimta.web.app import ScanService, build_autoscan_turn
from glimta.web.autoscan import AutoScanSession, TurnOutcome
from glimta.web.hedy_service import HedyService
from glimta.web.scan_activity import ScanActivity
from glimta.web.snapshot_runner import PLANNED_SCANS, TRANSIENT_SCAN_ERRORS, SnapshotController


def _no_wait(_seconds):
    return False


class _Scripted:
    """A scanner for the auto-scan turn: raises each error given, in turn,
    then scans the mock recording."""

    scan_via = "pkexec"

    def __init__(self, *errors):
        self._errors = list(errors)
        self._mock = MockScanner()
        self.calls = 0

    def resolve_interface(self, requested=None):
        return self._mock.resolve_interface(requested)

    def scan(self, interface=None):
        self.calls += 1
        if self._errors:
            raise self._errors.pop(0)
        return self._mock.scan(interface)


class _Always:
    """A scanner for the auto-scan turn that raises the same error on every call."""

    scan_via = "pkexec"

    def __init__(self, error):
        self._error = error

    def resolve_interface(self, requested=None):
        return requested or "synth0"

    def scan(self, interface=None):
        raise self._error


# --- auto-scan ---------------------------------------------------------------

def test_a_busy_radio_with_no_iw_behind_it_skips_the_turn(tmp_path, monkeypatch):
    monkeypatch.setattr(web_app, "AUTOSCAN_RETRY_BUDGET_S", 0.0)
    error = ScanBusy()
    _, run_turn = build_autoscan_turn(ScanService(_Always(error)))
    result = run_turn(1, tmp_path, ["json"], wait=_no_wait)
    assert result.outcome is TurnOutcome.SKIPPED
    assert result.exit_code == 4
    assert result.panel_reason == t("autoscan_error.scan_device_busy")
    assert list(tmp_path.iterdir()) == []


def test_a_busy_radio_with_no_iw_behind_it_is_retried_within_the_turn(tmp_path):
    scanner = _Scripted(ScanBusy())
    _, run_turn = build_autoscan_turn(ScanService(scanner))
    result = run_turn(1, tmp_path, ["json"], wait=_no_wait)
    assert result.outcome is TurnOutcome.RECORDED
    assert scanner.calls == 2


# --- snapshot ----------------------------------------------------------------

@pytest.fixture()
def _area(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    ensure_default_site()
    return create_area(DEFAULT_SITE_ID, "Synth area").area_id


def _result() -> ScanResult:
    return ScanResult(
        networks=[Network(bssid=":".join(["02", "00", "5e", "00", "00", "01"]), ssid="synth-a", band="5",
                          channel=36, signal_dbm=-47.0)],
        interface="synth0",
        source="textless:synth0",
        scanned_at="2026-01-01T00:00:00+00:00",
    )


class _ScriptedScan:
    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self._last = None
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if self._outcomes:
            self._last = self._outcomes.pop(0)
        if isinstance(self._last, Exception):
            raise self._last
        return self._last


def _snapshot(area_id, scan):
    controller = SnapshotController(scan_factory=lambda interface: ("synth0", scan), activity=ScanActivity(),
                                    retry_delay_s=0.0, platform=lambda: "linux")
    controller.start(area_id=area_id, formats=["json"])
    controller._session.join(timeout=10)
    return controller.status()["snapshot"]


def test_a_busy_radio_with_no_iw_behind_it_is_worth_another_snapshot_attempt():
    assert isinstance(ScanBusy(), TRANSIENT_SCAN_ERRORS)


def test_a_snapshot_retries_a_busy_radio_with_no_iw_behind_it(_area):
    scan = _ScriptedScan([ScanBusy()] + [_result() for _ in range(PLANNED_SCANS)])
    final = _snapshot(_area, scan)
    assert final["status"] == "done"
    assert scan.calls == PLANNED_SCANS + 1


def test_a_busy_radio_that_never_clears_ends_the_snapshot_as_a_scan_failure(_area):
    scan = _ScriptedScan([ScanBusy()])
    final = _snapshot(_area, scan)
    assert final["status"] == "aborted"
    assert final["abort_reason"] == "scan_failed"
    assert scan.calls == 5


# --- results that kept changing while they were read --------------------------

def _changed():
    return ScanResultsChanged("synth-cmd", "synth-detail")


def test_results_that_changed_once_are_read_again_in_the_same_turn(tmp_path, monkeypatch):
    monkeypatch.setattr(web_app, "AUTOSCAN_RETRY_DELAY_S", 0.0)
    scanner = _Scripted(_changed())
    _, run_turn = build_autoscan_turn(ScanService(scanner))
    result = run_turn(1, tmp_path, ["json"], wait=_no_wait)
    assert result.outcome is TurnOutcome.RECORDED
    assert scanner.calls == 2


def test_results_that_keep_changing_skip_the_turn_and_say_so(tmp_path, monkeypatch):
    monkeypatch.setattr(web_app, "AUTOSCAN_RETRY_BUDGET_S", 0.0)
    _, run_turn = build_autoscan_turn(ScanService(_Always(_changed())))
    result = run_turn(1, tmp_path, ["json"], wait=_no_wait)
    assert result.outcome is TurnOutcome.SKIPPED
    assert result.panel_reason == t("autoscan_error.scan_results_changed")


@pytest.mark.parametrize("error, outcome, sentence", [
    (ScanResultsUnread("synth-cmd", "synth-detail"), TurnOutcome.ABORT, "autoscan_error.scan_results_unread"),
    (ScanTimedOut("synth-cmd", 7.0, waited_for="results"), TurnOutcome.SKIPPED, "autoscan_error.scan_results_timed_out"),
    (ScanTimedOut("synth-cmd", 7.0, waited_for="scan"), TurnOutcome.SKIPPED, "autoscan_error.scan_timed_out"),
    (ScanTimedOut("synth-cmd", 7.0), TurnOutcome.SKIPPED, "autoscan_error.scan_timed_out"),
], ids=["the read failed", "the read did not end", "the scan did not end", "a prompt nobody answered"])
def test_the_panel_tells_a_read_that_failed_from_one_that_did_not_end(error, outcome, sentence, tmp_path):
    _, run_turn = build_autoscan_turn(ScanService(_Always(error)))
    result = run_turn(1, tmp_path, ["json"], wait=_no_wait)
    assert result.outcome is outcome
    assert result.panel_reason == t(sentence)


# --- a card that did not answer ------------------------------------------------

def test_a_card_that_does_not_answer_skips_the_turn_and_the_session_goes_on(tmp_path):
    """Not asked again within the turn either: it just did not answer."""
    scanner = _Scripted(ScanUnanswered())
    resolved, run_turn = build_autoscan_turn(ScanService(scanner))
    results = []

    def kept(*args, **kwargs):
        results.append(run_turn(*args, **kwargs))
        return results[-1]

    session = AutoScanSession(
        kept, interval_seconds=0.0, session_dir=tmp_path, formats=["json"], planned_max=2,
        meta=SessionMeta(session_id=tmp_path.name, started_at="2026-01-01T00:00:00+00:00", interval_minutes=5,
                         planned_max=2, formats=["json"], interface=resolved))
    session.start()
    session.join(20)
    meta = read_session_meta(tmp_path)
    assert [r.outcome for r in results] == [TurnOutcome.SKIPPED, TurnOutcome.RECORDED]
    assert results[0].panel_reason == t("autoscan_error.scan_unanswered")
    assert (meta.status, meta.scan_count, len(meta.skipped_turns)) == ("completed", 1, 1)
    assert scanner.calls == 2


def _error_classes(cls=ScannerError):
    return {cls}.union(*(_error_classes(sub) for sub in cls.__subclasses__() if sub.__module__ == cls.__module__))


def test_only_these_failures_cost_a_turn_and_every_other_one_the_session():
    transient = {cls.__name__ for cls in _error_classes() if issubclass(cls, web_app._TRANSIENT_SCANNER_ERRORS)}
    assert transient == {"ScanBusy", "ScanDeviceBusy", "ScanResultsChanged", "ScanTimedOut", "ScanUnanswered"}
    assert not issubclass(ScanUnanswered, web_app.AUTOSCAN_RETRY_ERRORS)  # a turn is skipped, not asked again
    assert issubclass(ScanUnanswered, TRANSIENT_SCAN_ERRORS)  # a snapshot asks again


def test_a_snapshot_reads_results_that_changed_again(_area):
    scan = _ScriptedScan([_changed()] + [_result() for _ in range(PLANNED_SCANS)])
    final = _snapshot(_area, scan)
    assert final["status"] == "done"
    assert scan.calls == PLANNED_SCANS + 1


@pytest.mark.parametrize("by_user", [False, True])
def test_a_refusal_with_no_iw_behind_it_ends_the_snapshot_at_once_as_not_authorised(_area, by_user):
    scan = _ScriptedScan([ScanRefused(by_user=by_user)])
    final = _snapshot(_area, scan)
    assert final["status"] == "aborted"
    assert final["abort_reason"] == "not_authorised"
    assert scan.calls == 1


def test_a_refusal_because_location_is_off_ends_the_snapshot_with_its_own_sentence(_area):
    scan = _ScriptedScan([ScanRefused(reason="location_off")])
    final = _snapshot(_area, scan)
    assert (final["status"], final["abort_reason"], scan.calls) == ("aborted", "scan_failed", 1)
    assert final["last_error"] == t("error.location_off_web")


# --- Hedy's measurement --------------------------------------------------------

def _measurement_result(error):
    """The tool turn's result when the measurement scan raises `error` -
    HedyService's own turn, with the licence server and the AI side left out."""
    def scan(interface):
        raise error

    service = SimpleNamespace(
        _measurements=SimpleNamespace(scan=scan),
        _attach=lambda attach, mapping: ({}, {}),
        _send=lambda conversation, interface, client, token: conversation,
    )
    conversation = SimpleNamespace(turns=[], data_sources={}, mapping=None)
    HedyService._measure_once(service, conversation, "req-1", "synth0", None, None)
    return conversation.turns[-1]["result"]


def test_a_refusal_by_the_user_with_no_iw_behind_it_is_the_user_declining():
    assert _measurement_result(ScanRefused(by_user=True)) == "user_declined"


def test_a_refusal_nobody_was_asked_about_with_no_iw_behind_it_is_a_failed_measurement():
    assert _measurement_result(ScanRefused()) == "failed"
    assert _measurement_result(ScanRefused(by_user=False)) == "failed"


def test_a_busy_radio_with_no_iw_behind_it_is_a_failed_measurement():
    assert _measurement_result(ScanBusy()) == "failed"
