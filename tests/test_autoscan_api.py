"""The /api/autoscan routes, app.state wiring, the shutdown join, and a manual
scan interleaving with a running session.

Determinism: SECONDS_PER_MINUTE is monkeypatched to 0.0 to run a session
through its turns without waiting, or to a huge number to keep a session
parked on its interval (interruptibly) for the "is it running" and shutdown
tests. No fixed sleeps. Every test force-stops the controller at teardown so
a failing assertion cannot leak a thread into the next test.
"""

from __future__ import annotations

import json
import sys
import threading
from datetime import datetime
from pathlib import PureWindowsPath

import pytest
from fastapi.testclient import TestClient

from glimta.core import dirs
from glimta.core.recording import MANUAL_DIRNAME, read_session_meta, scans_root
from glimta.core.scan_schema import read_record
from glimta.core.scanner.errors import AmbiguousInterface
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

WINDOWS = sys.platform == "win32"


class _AmbiguousScanner:
    """Two adapters, neither chosen - resolve_interface(None) can never
    answer. Enough of the Scanner surface for create_app to build an app
    around it; scan() must never be reached once resolution is rejected."""

    scan_via = "pkexec"

    def __init__(self, names):
        self._names = names

    def resolve_interface(self, requested=None):
        if requested is not None:
            return requested
        raise AmbiguousInterface(self._names)

    def interfaces(self):
        return []

    def list_interfaces(self):
        return []

    def scan(self, interface=None):
        raise AssertionError("must not be reached - rejected at start")


@pytest.fixture
def make_app(monkeypatch):
    created = []

    def _make(seconds_per_minute=0.0, planned_max=3, scanner=None, interface=None):
        monkeypatch.setattr("glimta.web.autoscan.SECONDS_PER_MINUTE", seconds_per_minute)
        monkeypatch.setattr("glimta.web.autoscan.PLANNED_MAX", planned_max)
        app = create_app(scanner or MockScanner(), interface=interface)
        created.append(app)
        return app

    yield _make

    for app in created:
        app.state.autoscan.shutdown(timeout=2.0)
    leaked = [
        t for t in threading.enumerate() if t.name == "glimta-autoscan" and t.is_alive()
    ]
    for thread in leaked:
        thread.join(1.0)
    assert not leaked, f"auto-scan thread left running: {leaked}"


def _start(client, **body):
    payload = {"action": "start", "interval_minutes": 5, "formats": ["json"]}
    payload.update(body)
    return client.post("/api/autoscan", json=payload)


# --- status / start / stop --------------------------------------------


def test_status_when_idle(make_app):
    with TestClient(make_app()) as client:
        body = client.get("/api/autoscan").json()
    assert body["active"] is False
    assert body["session"] is None
    assert body["intervals_minutes"] == [0.5, 1, 5, 10, 30, 60]
    assert body["formats_available"] == ["json", "csv", "anon-json"]


# --- where a session is saved (the "Saved to" line) -------------------


@pytest.mark.linux_only(reason="the XDG data home and its ~ spelling: Windows reads no XDG variable "
                                "and shows the full path (glimta/core/dirs.py)")
def test_saved_to_follows_xdg_data_home_and_spells_home_as_tilde(make_app, monkeypatch, fake_home):
    home = fake_home
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "data"))
    with TestClient(make_app()) as client:
        assert client.get("/api/autoscan").json()["saved_to"] == "~/data/glimta/scans/"


def test_on_windows_saved_to_spells_documents_in_full_even_under_home(make_app, windows_dirs, fake_home):
    """The Windows counterpart: Documents\\Glimta under the profile, shown as
    the full native path with a trailing backslash - no ~, no forward slash."""
    with TestClient(make_app()) as client:
        saved_to = client.get("/api/autoscan").json()["saved_to"]
    assert saved_to == str(PureWindowsPath(fake_home / "Documents" / "Glimta" / "scans")) + "\\"
    assert "~" not in saved_to and "/" not in saved_to


@pytest.mark.linux_only(reason="the XDG data home and its ~ spelling: Windows reads no XDG variable "
                                "and shows the full path (glimta/core/dirs.py)")
def test_saved_to_without_xdg_data_home_is_the_spec_default(make_app, monkeypatch, fake_home, default_places_allowed):
    monkeypatch.delenv("XDG_DATA_HOME")
    with TestClient(make_app()) as client:
        assert client.get("/api/autoscan").json()["saved_to"] == "~/.local/share/glimta/scans/"


def test_on_windows_saved_to_follows_documents_wherever_windows_reports_it(
        make_app, windows_dirs, monkeypatch, tmp_path, fake_home):
    """The Windows counterpart: without GLIMTA_RECORDS_DIR, the Documents
    folder Windows reports - here moved out of the profile, as OneDrive does."""
    documents = tmp_path / "OneDrive" / "Documents"
    monkeypatch.setattr(dirs, "_known_folder", {dirs.FOLDERID_DOCUMENTS: documents,
                                                dirs.FOLDERID_LOCAL_APP_DATA: windows_dirs.local_app_data}.get)
    with TestClient(make_app()) as client:
        saved_to = client.get("/api/autoscan").json()["saved_to"]
    assert saved_to == str(PureWindowsPath(documents / "Glimta" / "scans")) + "\\"


def test_saved_to_outside_home_stays_absolute(make_app, monkeypatch, tmp_path, fake_home):
    """A "~" there would name a folder that does not exist."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "elsewhere"))
    if WINDOWS:   # the records folder that mirrors <data home>/glimta (glimta/core/dirs.py)
        monkeypatch.setenv("GLIMTA_RECORDS_DIR", str(tmp_path / "elsewhere" / "glimta"))
    with TestClient(make_app()) as client:
        saved_to = client.get("/api/autoscan").json()["saved_to"]
    if not WINDOWS:
        assert saved_to == f"{tmp_path}/elsewhere/glimta/scans/"
        assert saved_to == f"{scans_root()}/"
    else:   # the full native path, a trailing backslash, one kind of separator
        assert saved_to == f"{tmp_path}\\elsewhere\\glimta\\scans\\"
        assert saved_to == f"{scans_root()}\\"


def test_start_runs_a_session_and_records_it(make_app):
    app = make_app(seconds_per_minute=0.0, planned_max=3)
    with TestClient(app) as client:
        assert _start(client).status_code == 200
        app.state.autoscan._session.join(3.0)
        status = client.get("/api/autoscan").json()["session"]
    assert status["status"] == "completed"
    assert status["scan_count"] == 3
    assert status["scanning"] is False
    assert status["next_scan_at"] is None
    assert status["last_skip_reason"] is None  # nothing was ever skipped
    session_dir = scans_root() / status["session_id"]
    assert sorted(p.name for p in session_dir.glob("scan_*.json")) == [
        "scan_01.json",
        "scan_02.json",
        "scan_03.json",
    ]
    assert read_session_meta(session_dir).scan_count == 3


def test_status_exposes_the_interval_and_the_next_scan_time_while_parked(make_app):
    app = make_app(seconds_per_minute=3600.0, planned_max=2)  # turn 1 then parked
    with TestClient(app) as client:
        _start(client, interval_minutes=5)
        app.state.autoscan._session.join(1.0)  # let the immediate turn 1 land
        session = client.get("/api/autoscan").json()["session"]
        client.post("/api/autoscan", json={"action": "stop"})
    assert session["interval_minutes"] == 5
    assert session["scanning"] is False
    assert session["next_scan_at"] is not None


def test_status_reports_scanning_true_while_a_turn_is_in_flight(make_app, monkeypatch):
    """Exercises the real endpoint, not just the AutoScanSession property:
    the request thread reading /api/autoscan must see True while the
    scheduler thread is inside a scan it has not returned from yet."""
    turn_started = threading.Event()
    release_turn = threading.Event()
    original_scan = MockScanner.scan

    def blocking_scan(self, requested=None):
        turn_started.set()
        release_turn.wait(3.0)
        return original_scan(self, requested)

    monkeypatch.setattr(MockScanner, "scan", blocking_scan)
    app = make_app(seconds_per_minute=3600.0, planned_max=1)
    with TestClient(app) as client:
        _start(client, interval_minutes=5)
        assert turn_started.wait(3.0)
        session = client.get("/api/autoscan").json()["session"]
        release_turn.set()
        app.state.autoscan._session.join(3.0)
    assert session["scanning"] is True
    assert session["next_scan_at"] is None


def test_status_exposes_the_most_recent_skip_reason(make_app):
    """Gap 4: the panel used to say only "N skipped"; the reason lives in
    session-meta.json, unreadable to the user without this.

    The panel's own clean sentence (messages.describe_for_panel), not the
    /api/scan wording (messages.describe) - that one may quote the raw scan
    command and iw's exit code, which is internal detail that stays in
    session-meta.json's skipped_turns and does not belong in the panel's
    primary view."""
    from glimta import messages
    from glimta.core.scanner.errors import ScanTimedOut

    # A timeout, not a busy radio: a busy radio is now retried for ten
    # seconds and this one would simply succeed on its second try
    # (test_a_busy_radio_is_retried...); a scan that ran into its timeout is
    # skipped at once, as before, and is what a skip looks like today.
    err = ScanTimedOut("iw dev wlx025a563e91c4 scan", 120.0)

    class _OnceBusyScanner:
        scan_via = "pkexec"

        def __init__(self):
            self._calls = 0

        def resolve_interface(self, requested=None):
            return "wlx025a563e91c4"  # a real name in the mock dev fixture

        def scan(self, interface=None):
            self._calls += 1
            if self._calls == 1:
                raise err
            return MockScanner().scan(interface)

    app = make_app(seconds_per_minute=0.0, planned_max=2, scanner=_OnceBusyScanner())
    with TestClient(app) as client:
        _start(client)
        app.state.autoscan._session.join(3.0)
        session = client.get("/api/autoscan").json()["session"]
    assert session["skipped"] == 1
    assert session["last_skip_reason"] == messages.describe_for_panel(err, transient=True)
    # Neither the raw pkexec-style command nor a class name reaches the panel.
    assert "iw dev wlx025a563e91c4 scan" not in session["last_skip_reason"]
    assert session["last_skip_reason"] != messages.describe(err)


def test_an_interface_that_is_down_aborts_with_the_cards_name_not_the_command(make_app):
    """The panel's abort reason for ENETDOWN is the Live page's own
    sentence (naming the card, pointing at the picker) - never the raw
    pkexec command, the class name or the vague structural fallback."""
    from glimta.core.scanner.errors import ScanInterfaceDown

    down = ScanInterfaceDown(
        "pkexec /usr/libexec/glimta-scan-helper wlx025a563e91c4",
        "command failed: Network is down (-100)", 3, interface="wlx025a563e91c4",
    )

    class _DownScanner:
        scan_via = "pkexec"

        def resolve_interface(self, requested=None):
            return "wlx025a563e91c4"

        def scan(self, interface=None):
            raise down

    app = make_app(seconds_per_minute=0.0, planned_max=2, scanner=_DownScanner())
    with TestClient(app) as client:
        _start(client)
        app.state.autoscan._session.join(3.0)
        session = client.get("/api/autoscan").json()["session"]
    assert session["status"] == "aborted"
    assert session["abort_reason"] == (
        "wlx025a563e91c4 is down. Pick another card, or bring the adapter up and try again."
    )
    for forbidden in ("IwFailed(", "ScanInterfaceDown(", "command=", "pkexec", "Traceback"):
        assert forbidden not in session["abort_reason"]


def test_start_accepts_thirty_seconds_and_names_the_directory_in_seconds(make_app):
    app = make_app(seconds_per_minute=3600.0, planned_max=1)  # turn 1 then parked
    with TestClient(app) as client:
        response = _start(client, interval_minutes=0.5)
        assert response.status_code == 200
        session = client.get("/api/autoscan").json()["session"]
        client.post("/api/autoscan", json={"action": "stop"})
    assert session["interval_minutes"] == 0.5
    assert session["session_id"].endswith("_30sec")


def test_start_canonicalises_a_whole_number_interval_to_int_on_disk(make_app):
    """The wire has no int/float distinction - a client's 5 arrives here as
    5.0, which passed `5.0 in INTERVALS_MINUTES` but must not silently write
    a float where every other session on disk has an int."""
    app = make_app(seconds_per_minute=3600.0, planned_max=1)
    with TestClient(app) as client:
        _start(client, interval_minutes=5)
        session = client.get("/api/autoscan").json()["session"]
        session_dir = scans_root() / session["session_id"]
        client.post("/api/autoscan", json={"action": "stop"})
    meta = read_session_meta(session_dir)
    assert meta.interval_minutes == 5
    assert isinstance(meta.interval_minutes, int)


def test_start_rejects_a_bad_interval(make_app):
    with TestClient(make_app()) as client:
        response = _start(client, interval_minutes=7)
    assert response.status_code == 400
    assert "7" in response.json()["problem"]


def test_start_rejects_an_unknown_format(make_app):
    with TestClient(make_app()) as client:
        response = _start(client, formats=["anon-csv"])
    assert response.status_code == 400


def test_start_rejects_no_formats(make_app):
    with TestClient(make_app()) as client:
        response = _start(client, formats=[])
    assert response.status_code == 400


def test_start_is_rejected_when_the_interface_is_ambiguous(make_app):
    """Gap 2: a machine with two adapters and no interface chosen must be
    told so at Start, not five minutes and three identical skipped turns
    later. The message is the same one /api/scan would give for the
    identical ambiguity - it names the candidates."""
    from glimta import messages

    err = AmbiguousInterface(["wlp2s0", "wlx025a563e91c4"])
    app = make_app(scanner=_AmbiguousScanner(["wlp2s0", "wlx025a563e91c4"]))
    with TestClient(app) as client:
        response = _start(client)
        assert response.status_code == 400
        assert response.json()["problem"] == messages.describe(err)
        # nothing was created - no orphan session directory, no active session
        status = client.get("/api/autoscan").json()
        assert status["active"] is False
        assert status["session"] is None
    # no orphan session directory: scans_root() was never even created
    assert not scans_root().exists()


def test_the_panels_interface_choice_overrides_the_startup_default(make_app):
    """Gap 3: proven by mismatch, not merely by presence. The startup
    default (wlp7s0) does not match what the mock scan fixture was recorded
    on, so omitting the panel's choice is rejected (FixtureInterfaceMismatch,
    structural per gap 1) while sending the recorded interface succeeds and
    is what lands in session-meta.json - not the startup default."""
    app = make_app(interface="wlp7s0")
    with TestClient(app) as client:
        omitted = _start(client)
        assert omitted.status_code == 400

        response = _start(client, interface="wlx025a563e91c4")
        assert response.status_code == 200
        session = client.get("/api/autoscan").json()["session"]
    assert session["interface"] == "wlx025a563e91c4"


def test_start_while_active_is_409(make_app):
    with TestClient(make_app(seconds_per_minute=3600.0)) as client:
        assert _start(client).status_code == 200
        conflict = _start(client)
        assert conflict.status_code == 409
        assert conflict.json()["session_id"]
        client.post("/api/autoscan", json={"action": "stop"})


def test_stop_ends_a_running_session(make_app):
    with TestClient(make_app(seconds_per_minute=3600.0)) as client:
        _start(client)
        assert client.get("/api/autoscan").json()["active"] is True
        stopped = client.post("/api/autoscan", json={"action": "stop"}).json()
    assert stopped["active"] is False
    assert stopped["session"]["status"] == "stopped"


def test_unknown_action_is_400(make_app):
    with TestClient(make_app()) as client:
        response = client.post("/api/autoscan", json={"action": "wobble"})
    assert response.status_code == 400


# --- shutdown join ---------------------------------------------------


def test_shutdown_hook_joins_a_running_session(make_app):
    app = make_app(seconds_per_minute=3600.0)  # parked on a ~5-hour interval
    with TestClient(app) as client:
        _start(client)
        session = app.state.autoscan._session
        assert session.running
    # The `with` block exiting fired the lifespan shutdown.
    assert not session.running


# --- manual scan interleaving --------------------------------------


def test_manual_scan_during_a_session_lands_in_manual_only(make_app):
    app = make_app(seconds_per_minute=3600.0)  # turn 1 then parked, not scanning
    with TestClient(app) as client:
        _start(client, formats=["json"])
        session_id = client.get("/api/autoscan").json()["session"]["session_id"]
        app.state.autoscan._session.join(1.0)  # let the immediate turn 1 land
        assert client.get("/api/autoscan").json()["session"]["scan_count"] == 1
        assert client.get("/api/scan").status_code == 200
        status = client.get("/api/autoscan").json()["session"]
        client.post("/api/autoscan", json={"action": "stop"})

    manual = list((scans_root() / MANUAL_DIRNAME).glob("*.json"))
    assert len(manual) == 1

    session_dir = scans_root() / session_id
    # only turn 1's file - the manual scan did not land in the session
    assert sorted(p.name for p in session_dir.glob("scan_*.json")) == ["scan_01.json"]
    assert status["scan_count"] == 1  # unchanged by the manual scan


def test_a_manual_copy_the_disk_refuses_does_not_cost_the_scan(make_app, monkeypatch, caplog):
    """The scan ran; manual/ refusing its copy (a full disk) used
    to turn the answer into a 500. Now the result comes back, the log says it."""
    app = make_app(seconds_per_minute=3600.0)
    with TestClient(app) as client:
        _start(client, formats=["json"])
        app.state.autoscan._session.join(1.0)

        def full(_result):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(app.state.autoscan, "record_manual_if_active", full)
        with caplog.at_level("WARNING", logger="glimta.web.app"):
            response = client.get("/api/scan")
        client.post("/api/autoscan", json={"action": "stop"})
    assert response.status_code == 200 and response.json()["networks"]
    assert any("could not be saved" in r.getMessage() for r in caplog.records)


def test_a_start_without_json_is_refused_like_a_snapshots(make_app):
    """As with Snapshots, json is always saved; a start
    whose formats lack it is a 400 with the same problem wording
    SnapshotController.start uses, and nothing is written."""
    with TestClient(make_app()) as client:
        response = _start(client, formats=["csv"])
        assert response.status_code == 400
        assert response.json()["problem"] == "json is required"
        assert client.get("/api/autoscan").json()["session"] is None
        assert _start(client, formats=["anon-json", "json"]).status_code == 200
        client.post("/api/autoscan", json={"action": "stop"})


def test_manual_scan_when_idle_is_not_recorded(make_app):
    with TestClient(make_app()) as client:
        assert client.get("/api/scan").status_code == 200
    assert not (scans_root() / MANUAL_DIRNAME).exists()


# --- one active session at a time, many in sequence ------------------


def test_a_finished_session_does_not_block_a_new_one(make_app):
    app = make_app(seconds_per_minute=0.0, planned_max=2)
    controller = app.state.autoscan
    with TestClient(app):
        first = controller.start(5, ["json"], None)["session"]["session_id"]
        controller._session.join(3.0)
        assert not controller.active
        second = controller.start(10, ["json"], None)["session"]["session_id"]
        controller._session.join(3.0)
    assert first != second
    for session_id in (first, second):
        assert (scans_root() / session_id).is_dir()
        assert read_session_meta(scans_root() / session_id).status == "completed"


def test_each_start_makes_a_distinct_directory(make_app):
    app = make_app(seconds_per_minute=0.0, planned_max=1)
    controller = app.state.autoscan
    ids = []
    with TestClient(app):
        for interval in (5, 10, 30):
            ids.append(controller.start(interval, ["json"], None)["session"]["session_id"])
            controller._session.join(3.0)
    assert len(set(ids)) == 3
    assert all((scans_root() / session_id).is_dir() for session_id in ids)


def test_start_while_running_is_refused_at_the_controller(make_app):
    app = make_app(seconds_per_minute=3600.0)  # parked
    controller = app.state.autoscan
    with TestClient(app):
        controller.start(5, ["json"], None)
        with pytest.raises(Exception) as caught:
            controller.start(5, ["json"], None)
        assert type(caught.value).__name__ == "AutoScanBusy"
        controller.stop()


def test_the_controller_serialises_concurrent_starts(make_app):
    """Two threads racing into start(): exactly one wins, the other is turned
    away, and only one auto-scan thread exists."""
    app = make_app(seconds_per_minute=3600.0)  # parked, so the winner stays alive
    controller = app.state.autoscan
    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    guard = threading.Lock()

    def racer():
        barrier.wait()
        try:
            controller.start(5, ["json"], None)
            with guard:
                outcomes.append("started")
        except Exception as exc:  # noqa: BLE001
            with guard:
                outcomes.append(type(exc).__name__)

    with TestClient(app):
        threads = [threading.Thread(target=racer) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(3.0)
        live = [
            t
            for t in threading.enumerate()
            if t.name == "glimta-autoscan" and t.is_alive()
        ]
        controller.stop()

    assert sorted(outcomes) == ["AutoScanBusy", "started"]
    assert len(live) == 1


# --- the whole flow, no hardware ------------------------------------


def test_a_full_24_scan_session_runs_in_mock_mode(make_app):
    """MockScanner re-reads its fixture 24 times; every recorded scan reads
    back as a valid ScanResult, in every selected format. This is what lets
    auto-scan be built and tested without a radio."""
    app = make_app(seconds_per_minute=0.0, planned_max=24)  # the real cap
    with TestClient(app) as client:
        _start(client, interval_minutes=5, formats=["json", "csv", "anon-json"])
        app.state.autoscan._session.join(5.0)
        status = client.get("/api/autoscan").json()["session"]

    assert status["status"] == "completed"
    assert status["scan_count"] == 24
    assert status["skipped"] == 0

    session_dir = scans_root() / status["session_id"]
    plain = sorted(
        p for p in session_dir.glob("scan_*.json") if not p.name.endswith(".anon.json")
    )
    assert [p.name for p in plain] == [f"scan_{i:02d}.json" for i in range(1, 25)]
    assert len(list(session_dir.glob("scan_*.csv"))) == 24
    assert len(list(session_dir.glob("scan_*.anon.json"))) == 24

    for path in plain:
        loaded = read_record(json.loads(path.read_text(encoding="utf-8")))
        assert len(loaded.result.networks) == 20
        # A recorded mock session stays identifiable as mock data.
        assert loaded.result.source.startswith("mock:")

    assert read_session_meta(session_dir).scan_count == 24


# --- a turn retries a busy radio / a held lock -----------------------------
#
# Measured on the real machine (2026-09-25 19:47): turn 1 lost to a scan the
# kernel was already running (iw: "Device or resource busy"), the session
# said "0 / 24 · 1 skipped" and the first measurement came a whole interval
# late. A turn now retries ScanInProgress (our own single-scan lock, held by
# a manual scan) and ScanDeviceBusy once a second for ten seconds from its
# start; ScanTimedOut is still skipped at once (retrying re-prompts polkit).
# Real seconds here, on purpose: the budget and the stop latency are the
# things under test.


class _GatedScanner(MockScanner):
    """The first scan blocks until `release` is set - a manual scan in flight
    with the lock held - and every later scan answers at once."""

    def __init__(self):
        super().__init__()
        self.first_started = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def scan(self, interface=None):
        self.calls += 1
        if self.calls == 1:
            self.first_started.set()
            assert self.release.wait(15), "the gate was never released"
        return super().scan(interface)


class _BusyThenFine:
    """ScanDeviceBusy for the first `busy` calls, then a real result."""

    scan_via = "pkexec"

    def __init__(self, busy, error=None):
        from glimta.core.scanner.errors import ScanDeviceBusy
        self.busy = busy
        self.error = error or ScanDeviceBusy("iw dev wlx025a563e91c4 scan", "Device or resource busy")
        self.calls = 0
        self.call_times = []

    def resolve_interface(self, requested=None):
        return "wlx025a563e91c4"

    def scan(self, interface=None):
        import time as _time
        self.calls += 1
        self.call_times.append(_time.monotonic())
        if self.calls <= self.busy:
            raise self.error
        return MockScanner().scan(interface)


def _manual_scan_in_flight(app, client, scanner):
    """GET /api/scan on its own thread, blocked inside the scanner with
    ScanService's lock held; returns the thread."""
    thread = threading.Thread(target=lambda: client.get("/api/scan"), daemon=True)
    thread.start()
    assert scanner.first_started.wait(5), "the manual scan never reached the scanner"
    assert app.state.service.busy
    return thread


def test_a_turn_that_finds_the_lock_held_waits_for_it_and_records(make_app):
    """The lock is held for 2 s by a manual scan when the session starts;
    turn 1 retries and records - no skip. NEGATIVE CONTROL N1: with the
    retry off (budget 0) the turn is skipped and scan_count stays 0."""
    import time as _time
    scanner = _GatedScanner()
    app = make_app(seconds_per_minute=3600.0, planned_max=2, scanner=scanner)  # turn 1, then parked
    with TestClient(app) as client:
        thread = _manual_scan_in_flight(app, client, scanner)
        _start(client, formats=["json"])
        _time.sleep(2.0)
        scanner.release.set()
        thread.join(5)
        deadline = _time.monotonic() + 5
        while _time.monotonic() < deadline:
            session = client.get("/api/autoscan").json()["session"]
            if session["scan_count"] >= 1:
                break
            _time.sleep(0.1)
        client.post("/api/autoscan", json={"action": "stop"})
    assert session["scan_count"] == 1, session
    assert session["skipped"] == 0, session
    assert session["last_skip_reason"] is None


def test_a_busy_radio_is_retried_and_the_turn_records(make_app):
    """ScanDeviceBusy three times, then a result: the turn records,
    nothing is skipped, and the retries took about a second each."""
    scanner = _BusyThenFine(busy=3)
    app = make_app(seconds_per_minute=0.0, planned_max=1, scanner=scanner)
    with TestClient(app) as client:
        _start(client, formats=["json"])
        app.state.autoscan._session.join(15.0)
        session = client.get("/api/autoscan").json()["session"]
    assert scanner.calls == 4
    assert session["status"] == "completed" and session["scan_count"] == 1 and session["skipped"] == 0
    assert 2.5 <= scanner.call_times[-1] - scanner.call_times[0] <= 4.5


def test_a_timed_out_scan_is_skipped_without_a_retry(make_app):
    """ScanTimedOut is not retried (a prompt nobody answered would be
    re-asked): one attempt, skipped at once, the timeout sentence as the
    reason. NEGATIVE CONTROL N2: add ScanTimedOut to AUTOSCAN_RETRY_ERRORS
    and the call count is 2+ (and the turn takes ten seconds)."""
    import time as _time
    from glimta import messages
    from glimta.core.scanner.errors import ScanTimedOut

    err = ScanTimedOut("iw dev wlx025a563e91c4 scan", 120.0)
    scanner = _BusyThenFine(busy=99, error=err)
    app = make_app(seconds_per_minute=0.0, planned_max=1, scanner=scanner)
    started = _time.monotonic()
    with TestClient(app) as client:
        _start(client, formats=["json"])
        app.state.autoscan._session.join(15.0)
        elapsed = _time.monotonic() - started
        session = client.get("/api/autoscan").json()["session"]
    assert scanner.calls == 1
    assert elapsed < 1.5, elapsed
    assert session["skipped"] == 1 and session["scan_count"] == 0
    assert session["last_skip_reason"] == messages.describe_for_panel(err, transient=True)


def test_a_radio_busy_for_longer_than_the_budget_is_skipped_as_before(make_app):
    """Busy on every attempt: the turn gives up once the ten-second
    budget is spent and records the skip exactly as it did before - the
    busy-radio sentence, the retries never on the wire."""
    import time as _time
    from glimta import messages

    scanner = _BusyThenFine(busy=10_000)
    app = make_app(seconds_per_minute=0.0, planned_max=1, scanner=scanner)
    started = _time.monotonic()
    with TestClient(app) as client:
        _start(client, formats=["json"])
        app.state.autoscan._session.join(20.0)
        elapsed = _time.monotonic() - started
        session = client.get("/api/autoscan").json()["session"]
    assert 9.0 <= elapsed <= 11.0, elapsed
    assert 9 <= scanner.calls <= 11, scanner.calls
    assert session["status"] == "completed" and session["scan_count"] == 0 and session["skipped"] == 1
    assert session["last_skip_reason"] == messages.describe_for_panel(scanner.error, transient=True)
    meta = read_session_meta(scans_root() / session["session_id"])
    assert len(meta.skipped_turns) == 1 and meta.skipped_turns[0].turn == 1
    assert app.state.scan_activity.current is None


def test_stop_during_a_retry_ends_the_session_at_once_and_frees_the_radio(make_app):
    """stop() while a turn is between two attempts: the session ends
    within 1.5 s (not after the budget), stopped, with the flag released."""
    import time as _time

    scanner = _BusyThenFine(busy=10_000)
    app = make_app(seconds_per_minute=3600.0, planned_max=3, scanner=scanner)
    with TestClient(app) as client:
        _start(client, formats=["json"])
        _time.sleep(1.5)  # inside the retrying
        assert client.get("/api/autoscan").json()["session"]["scanning"] is True
        t0 = _time.monotonic()
        client.post("/api/autoscan", json={"action": "stop"})
        app.state.autoscan._session.join(5.0)
        stop_took = _time.monotonic() - t0
        session = client.get("/api/autoscan").json()["session"]
    assert stop_took <= 1.5, stop_took
    assert session["status"] == "stopped", session
    assert app.state.scan_activity.current is None
    assert scanner.calls <= 3


def test_a_scan_asked_for_before_the_session_is_not_a_manual_record(make_app):
    """Whether a scan is saved under manual/ is decided when it is
    ASKED for. A scan in flight when the session starts is not saved; a
    rescan asked for while the session is parked is, as before. NEGATIVE
    CONTROL N3: decide at the end again and the first assertion fails."""
    import time as _time
    scanner = _GatedScanner()
    app = make_app(seconds_per_minute=3600.0, planned_max=2, scanner=scanner)
    with TestClient(app) as client:
        thread = _manual_scan_in_flight(app, client, scanner)
        _start(client, formats=["json"])
        scanner.release.set()
        thread.join(5)
        deadline = _time.monotonic() + 5
        while _time.monotonic() < deadline and client.get("/api/autoscan").json()["session"]["scan_count"] < 1:
            _time.sleep(0.1)
        assert not (scans_root() / MANUAL_DIRNAME).exists()  # the in-flight scan: no record
        assert client.get("/api/scan").status_code == 200  # asked for during the session
        client.post("/api/autoscan", json={"action": "stop"})
    manual = list((scans_root() / MANUAL_DIRNAME).glob("*.json"))
    assert len(manual) == 1


def test_a_manual_scan_with_the_anonymised_copy_lists_one_healthy_record(make_app, caplog):
    """A rescan during a session recording json + anon-json writes
    <stamp>.json and <stamp>.anon.json; the history lists the record once,
    not the share copy as a broken record, and logs no warning."""
    app = make_app(seconds_per_minute=3600.0)
    with TestClient(app) as client:
        _start(client, formats=["json", "anon-json"])
        app.state.autoscan._session.join(1.0)
        assert client.get("/api/scan").status_code == 200
        client.post("/api/autoscan", json={"action": "stop"})
        with caplog.at_level("WARNING"):
            manual = client.get("/api/history").json()["manual"]
    assert len(manual) == 1 and manual[0]["broken"] is False
    assert manual[0]["filename"].endswith(".json") and not manual[0]["filename"].endswith(".anon.json")
    assert not [r for r in caplog.records if r.levelname == "WARNING"]
