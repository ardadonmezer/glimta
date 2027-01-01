"""The runners' own failures (glimta.web.run_errors): a code on the wire,
the exception in the log, and - the invariant every case below ends on -
the scan activity flag released, so the next start of any kind is a 200.

Measured before this module existed (2026-09-25): a full disk during an
auto-scan's session-meta write left the flag held forever (every start a
409 until the server restarted), a snapshot's failed write put
"[Errno 28] No space left on device: '/home/.../scan_00.json'" on the
screen, and a directory that could not be created was a 500.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.errors import ScanDeviceBusy
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import AREAS_DIRNAME, DEFAULT_SITE_ID, SNAPSHOTS_DIRNAME, sites_root
from glimta.core.walktests import WALKTEST_AREA_META_NAME, WalktestAreaMeta, read_walktest_meta, walktests_dir
from glimta.web import autoscan as autoscan_mod
from glimta.web import snapshot_runner as snapshot_mod
from glimta.web import walktest_runner as walktest_mod
from glimta.web.app import create_app
from glimta.web.run_errors import RUN_ERROR_CODES, RunError, ScanInProgress, StorageFailed, classify, run_error
from glimta.core.snapshot_report import EXCLUDED_CODES

FORBIDDEN = ("Errno", "Error(", "\\")
KNOWN = set(RUN_ERROR_CODES) | set(EXCLUDED_CODES) | {"snapshot_missing"}


# --- classify ----------------------------------------------------------------


@pytest.mark.parametrize("exc, code", [
    (PermissionError(errno.EACCES, "Permission denied", "/x"), "write_denied"),
    (PermissionError(errno.EPERM, "Operation not permitted", "/x"), "write_denied"),
    (OSError(errno.EROFS, "Read-only file system", "/x"), "write_denied"),
    (OSError(errno.ENOSPC, "No space left on device", "/x"), "disk_full"),
    (OSError(errno.EDQUOT, "Disk quota exceeded", "/x"), "disk_full"),
    (OSError(errno.EIO, "Input/output error", "/x"), "write_failed"),
    (FileNotFoundError(errno.ENOENT, "No such file or directory", "/x"), "write_failed"),
    (RuntimeError("boom"), "internal_error"),
    (KeyError("x"), "internal_error"),
    (ScanDeviceBusy("iw dev wlp2s0 scan", "command failed: Device or resource busy (-16)"), "scan_failed"),
    (ScanInProgress("A scan is already running; wait for it to finish.", 0.4), "scan_in_progress"),
])
def test_classify_sorts_every_kind_of_failure(exc, code):
    """NEGATIVE CONTROL 2: drop the ENOSPC branch and the disk_full rows fail."""
    assert classify(exc) == code
    assert code in RUN_ERROR_CODES


def test_run_error_keeps_the_scanners_sentence_and_nothing_for_the_rest():
    busy = run_error(ScanDeviceBusy("iw dev wlp2s0 scan", "command failed: Device or resource busy (-16)"))
    assert busy.code == "scan_failed" and busy.sentence and "iw" not in busy.sentence
    assert busy.detail and "iw dev wlp2s0 scan" in busy.detail
    full = run_error(OSError(errno.ENOSPC, "No space left on device", "/home/x/scan_00.json"))
    assert full == RunError("disk_full", None, None)  # the path is nowhere in it
    assert "run_error_legacy" in RUN_ERROR_CODES and classify(RuntimeError()) != "run_error_legacy"


def test_a_scan_in_progress_is_its_own_code_on_the_snapshot_and_walktest_paths():
    """Our own single-scan lock held by a manual scan used to reach the
    snapshot run screen and a walk-test's closing scan as internal_error
    ("something went wrong inside Glimta" - measured 2026-09-26); it is
    scan_in_progress, with no sentence of its own here (the page words the
    code), and ScanInProgress is importable from this module so the runners
    need not import app.py."""
    from glimta.core.walktests import WalktestAreaMeta
    from glimta.web import app as app_mod
    from glimta.web.walktest_runner import _record_scan_error

    exc = ScanInProgress("A scan is already running; wait for it to finish.", 1.2)
    assert app_mod.ScanInProgress is ScanInProgress
    assert run_error(exc) == RunError("scan_in_progress", None, None)
    area = WalktestAreaMeta(area_id="salon", area_name="Salon", site_id="default",
                            started_at="2026-09-26T05:00:00+00:00", ended_at="2026-09-26T05:02:00+00:00",
                            sample_count=12, ended_by="user", connection_segments=[])
    _record_scan_error(area, exc)
    assert (area.scan_error, area.scan_error_detail, area.scan_error_code) == (None, None, "scan_in_progress")


# --- the harness --------------------------------------------------------------


class _Fails:
    """Replace a writer so that its `nth` call raises `exc` (1-based; None =
    every call). Counts calls so a test can prove the injection happened."""

    def __init__(self, exc, nth=None):
        self.exc, self.nth, self.calls = exc, nth, 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.nth is None or self.calls == self.nth:
            raise self.exc
        return self.original(*args, **kwargs)


def _inject(monkeypatch, module, name, exc, nth=None):
    fails = _Fails(exc, nth)
    fails.original = getattr(module, name)
    monkeypatch.setattr(module, name, fails)
    return fails


class _BoomScanner(MockScanner):
    def scan(self, interface=None):
        raise RuntimeError("scanner blew up")


def _app(monkeypatch, scanner=None):
    monkeypatch.setattr(autoscan_mod, "SECONDS_PER_MINUTE", 0.0)
    monkeypatch.setattr(autoscan_mod, "PLANNED_MAX", 3)
    return create_app(scanner or MockScanner())


def _wait(predicate, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting")


def _run_snapshot(client, app):
    client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
    r = client.post("/api/snapshots/run", json={"action": "start", "area_id": "salon", "formats": ["json"]})
    if r.status_code == 200:
        _wait(lambda: not client.get("/api/snapshots/run").json()["active"])
    return r, client.get("/api/snapshots/run").json()


def _run_walktest(client, app, mode="single"):
    salon = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"}).json()["area_id"]
    r = client.post("/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0,
                                                "environment_scan": True, "capture_mode": mode})
    last = r.json().get("walktest") if r.status_code == 200 else None
    if r.status_code == 200:
        def step():
            nonlocal last
            st = client.get("/api/walktests/status").json()
            if st.get("walktest"):
                last = st["walktest"]
            return not st["active"] or (st["walktest"].get("current_area_sample_count") or 0) >= 2
        _wait(step)
        if client.get("/api/walktests/status").json()["active"]:
            client.post("/api/walktests/area/done")
        def ended():
            nonlocal last
            st = client.get("/api/walktests/status").json()
            if st.get("walktest"):
                last = st["walktest"]
            return not st["active"]
        _wait(ended)
    return r, last


def _run_autoscan(client, app):
    r = client.post("/api/autoscan", json={"action": "start", "interval_minutes": 5, "formats": ["json"]})
    if r.status_code == 200:
        _wait(lambda: not client.get("/api/autoscan").json()["active"])
    return r, client.get("/api/autoscan").json()


def _next_start_is_200(client):
    """The invariant: after any failure, a start of another kind is a 200
    (a snapshot on a fresh area, stopped again right away)."""
    area = client.post("/api/snapshots", json={"action": "create_area", "name": "After"}).json()["area_id"]
    r = client.post("/api/snapshots/run", json={"action": "start", "area_id": area, "formats": ["json"]})
    if r.status_code == 200:
        client.post("/api/snapshots/run", json={"action": "stop"})
        _wait(lambda: not client.get("/api/snapshots/run").json()["active"])
    return r


def _clean(text: str) -> list[str]:
    """Which forbidden things `text` (a JSON response) carries: an errno, an
    exception repr, a backslash, the home directory or the test's data
    directory. `saved_to` is the one field allowed to name a directory."""
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    if isinstance(body, dict) and "saved_to" in body:
        text = json.dumps({k: v for k, v in body.items() if k != "saved_to"})
    found = [n for n in FORBIDDEN if n in text]
    if str(Path.home()) in text:
        found.append("home")
    if os.environ["XDG_DATA_HOME"] in text:
        found.append("xdg")
    return found


ENOSPC = OSError(errno.ENOSPC, "No space left on device", "/would/be/a/path/scan_00.json")
EACCES = PermissionError(errno.EACCES, "Permission denied", "/would/be/a/path")


# --- the ownership invariant, one injection per write point -------------------

# (module, writer, exception, which call fails (1-based, None = every), expected start status, scanner raises?)
SNAPSHOT_CASES = {
    "snapshot: directory": (snapshot_mod, "create_snapshot_dir", EACCES, None, 503, False),
    "snapshot: first meta": (snapshot_mod, "write_snapshot_meta", ENOSPC, 1, 200, False),
    "snapshot: scan file": ("glimta.core.snapshot_capture", "write_snapshot_scan", ENOSPC, None, 200, False),
    # 1 at the start + 11 after each scan + the "done" write = the 13th
    "snapshot: final meta": (snapshot_mod, "write_snapshot_meta", ENOSPC, 13, 200, False),
    "snapshot: delete on abort": (snapshot_mod, "delete_snapshot_dir", EACCES, None, 200, True),
    "snapshot: scanner raises": (None, None, None, None, 200, True),
}
WALKTEST_CASES = {
    "walk-test: directory": (walktest_mod, "create_walktest_dir", EACCES, None, 503, False),
    "walk-test: first meta": (walktest_mod, "write_walktest_meta", ENOSPC, 1, 200, False),
    "walk-test: samples.jsonl": (walktest_mod, "_append_walk_sample", ENOSPC, None, 200, False),
    "walk-test: closing scan file": (walktest_mod, "write_walktest_scan", ENOSPC, None, 200, False),
    "walk-test: area meta": (walktest_mod, "write_walktest_area_meta", ENOSPC, None, 200, False),
    # start, area running, area done, then the end = the 4th
    "walk-test: final meta": (walktest_mod, "write_walktest_meta", ENOSPC, 4, 200, False),
    "walk-test: scanner raises": (None, None, None, None, 200, True),
}
AUTOSCAN_CASES = {
    "auto-scan: directory": (autoscan_mod, "create_session_dir", EACCES, None, 503, False),
    "auto-scan: first meta": (autoscan_mod, "write_session_meta", ENOSPC, 1, 200, False),
    "auto-scan: scan file": ("glimta.web.app", "write_scan", ENOSPC, None, 200, False),
    "auto-scan: every meta": (autoscan_mod, "write_session_meta", ENOSPC, None, 200, False),
    # start, three turns, then the end = the 5th (PLANNED_MAX is 3 here)
    "auto-scan: final meta": (autoscan_mod, "write_session_meta", ENOSPC, 5, 200, False),
}


def _module(ref):
    if isinstance(ref, str):
        import importlib
        return importlib.import_module(ref)
    return ref


def _run_case(monkeypatch, name, spec, runner):
    module, attr, exc, nth, expected, boom = spec
    app = _app(monkeypatch, _BoomScanner() if boom else None)
    injected = None
    if module is not None:
        injected = _inject(monkeypatch, _module(module), attr, exc, nth)
    with TestClient(app, raise_server_exceptions=False) as client:
        response, final = runner(client, app)
        assert response.status_code == expected, (name, response.status_code, response.text[:300])
        if expected == 503:
            assert response.json() == {"error": response.json()["error"], "code": classify(exc)}
        if injected is not None:
            assert injected.calls >= (nth or 1), (name, injected.calls)
            # the disk is "fixed" again before the next start is tried
            setattr(_module(module), attr, injected.original)
        # the invariant: nothing holds the radio, and the next start is a 200
        assert app.state.scan_activity.current is None, name
        after = _next_start_is_200(client)
        assert after.status_code == 200, (name, after.status_code, after.text[:200])
        # nothing on the wire names a path or an errno
        for body in (response.text, json.dumps(final), client.get("/api/history").text,
                     client.get("/api/snapshots").text, client.get("/api/walktests").text):
            assert _clean(body) == [], (name, body[:400])
        return final


@pytest.mark.parametrize("name", list(SNAPSHOT_CASES))
def test_a_failed_snapshot_never_keeps_the_radio(monkeypatch, name):
    final = _run_case(monkeypatch, name, SNAPSHOT_CASES[name], _run_snapshot)
    snap = final.get("snapshot")
    if SNAPSHOT_CASES[name][4] == 200:
        assert snap["status"] == "aborted", (name, snap)
        assert snap["last_error_code"] in RUN_ERROR_CODES, (name, snap)
        assert (snap["last_error"] or "") == "" or snap["last_error_code"] == "scan_failed"


@pytest.mark.parametrize("name", list(WALKTEST_CASES))
def test_a_failed_walktest_never_keeps_the_radio(monkeypatch, name):
    final = _run_case(monkeypatch, name, WALKTEST_CASES[name], _run_walktest)
    if WALKTEST_CASES[name][4] == 200:
        assert final is not None, name
        assert final["status"] in ("aborted", "done"), (name, final)


@pytest.mark.parametrize("name", list(AUTOSCAN_CASES))
def test_a_failed_autoscan_never_keeps_the_radio(monkeypatch, name):
    """NEGATIVE CONTROL 1: drop the `finally` around the release in
    AutoScanSession._finish and "every meta" fails: the next start is 409."""
    final = _run_case(monkeypatch, name, AUTOSCAN_CASES[name], _run_autoscan)
    if AUTOSCAN_CASES[name][4] == 200:
        session = final["session"]
        # "completed" when only the closing record's write failed: the
        # session did run; what matters here is the flag it let go of
        assert session["status"] in ("aborted", "interrupted", "completed"), (name, session)


# --- what the wire carries, and what the log carries (rule + caplog) ----------


def test_a_full_disk_during_a_snapshot_is_a_code_on_the_wire_and_its_kind_and_place_in_the_log(monkeypatch, caplog):
    """NEGATIVE CONTROL 3: put str(exc) back into last_error and the wire
    carries the path and the errno."""
    app = _app(monkeypatch)
    _inject(monkeypatch, _module("glimta.core.snapshot_capture"), "write_snapshot_scan", ENOSPC)
    with caplog.at_level(logging.WARNING, logger="glimta"):
        with TestClient(app, raise_server_exceptions=False) as client:
            _, final = _run_snapshot(client, app)
    snap = final["snapshot"]
    assert snap["status"] == "aborted" and snap["abort_reason"] == "scan_failed"
    assert snap["last_error"] is None and snap["last_error_detail"] is None
    assert snap["last_error_code"] == "disk_full"
    assert _clean(json.dumps(final)) == []
    logged = "\n".join(f"{r.levelname} {r.name}: {r.getMessage()}" for r in caplog.records)
    assert "ERROR glimta.web.snapshot_runner: snapshot " in logged
    # which kind, and where in the program - no path, no words of the exception
    assert " failed: OSError (ENOSPC) at glimta." in logged
    assert "/would/be/a/path" not in caplog.text and "No space left" not in caplog.text
    assert not any(r.exc_info for r in caplog.records)


def test_a_walktests_closing_scan_failure_is_a_code_and_its_area_still_completes(monkeypatch, caplog):
    app = _app(monkeypatch)
    _inject(monkeypatch, walktest_mod, "write_walktest_scan", EACCES)
    with caplog.at_level(logging.WARNING, logger="glimta"):
        with TestClient(app, raise_server_exceptions=False) as client:
            _, last = _run_walktest(client, app)
            summary = client.get(f"/api/walktests/{last['walktest_id']}").json()
    assert summary["status"] == "done"
    area = summary["areas"][0]
    assert area["status"] == "done"
    assert area["scan_error"] is None and area["scan_error_code"] == "write_denied"
    assert area["report"].get("surroundings_error") is None
    assert _clean(json.dumps(summary)) == []
    assert "closing scan failed: PermissionError (EACCES) at glimta." in caplog.text
    assert "/would/be/a/path" not in caplog.text and "salon" not in caplog.text


def test_a_walktest_that_dies_mid_area_marks_that_area_aborted_and_says_why(monkeypatch):
    """The run is aborted with internal_error / disk_full and the area
    that was being recorded is "aborted", not left "running" forever.
    NEGATIVE CONTROL 4: drop the area marking in WalkTestSession._loop's
    except and the area's status stays "running"."""
    app = _app(monkeypatch)
    _inject(monkeypatch, walktest_mod, "_append_walk_sample", ENOSPC)
    with TestClient(app, raise_server_exceptions=False) as client:
        _, last = _run_walktest(client, app)
        summary = client.get(f"/api/walktests/{last['walktest_id']}").json()
        listing = client.get("/api/walktests").json()["walktests"]
    assert last["status"] == "aborted" and last["abort_reason"] == "internal_error"
    assert last["last_error"] is None and last["last_error_code"] == "disk_full"
    assert summary["status"] == "aborted" and summary["last_error_code"] == "disk_full"
    assert summary["areas"][0]["status"] == "aborted"
    assert [w["status"] for w in listing] == ["aborted"]
    # the unfinished area's directory is gone, as a stop would leave it
    walktest_dir = walktests_dir(DEFAULT_SITE_ID) / last["walktest_id"]
    assert not (walktest_dir / "salon").exists()
    assert read_walktest_meta(walktest_dir).area_status == {"salon": "aborted"}


def test_an_autoscan_whose_every_write_fails_ends_aborted_and_leaves_no_empty_directory(monkeypatch, caplog):
    app = _app(monkeypatch)
    _inject(monkeypatch, autoscan_mod, "write_session_meta", ENOSPC)
    with caplog.at_level(logging.WARNING, logger="glimta"):
        with TestClient(app, raise_server_exceptions=False) as client:
            _, final = _run_autoscan(client, app)
            history = client.get("/api/history").json()["sessions"]
            assert app.state.scan_activity.current is None
            again = client.post("/api/autoscan", json={"action": "start", "interval_minutes": 5, "formats": ["json"]})
            assert again.status_code == 200
            _wait(lambda: not client.get("/api/autoscan").json()["active"])
    session = final["session"]
    assert session["status"] == "aborted"
    assert session["abort_reason"] == autoscan_mod.abort_reason_sentence("disk_full")
    assert "disk_full" not in session["abort_reason"] and "Errno" not in session["abort_reason"]
    # the directory that never got a record was removed, so History lists nothing broken
    assert [s for s in history if s["broken"]] == []
    assert "could not record its end" in caplog.text and "OSError (ENOSPC)" in caplog.text


def test_an_autoscan_write_failure_reads_as_the_disk_sentence_on_the_panel(monkeypatch):
    app = _app(monkeypatch)
    _inject(monkeypatch, _module("glimta.web.app"), "write_scan", EACCES)
    with TestClient(app, raise_server_exceptions=False) as client:
        _, final = _run_autoscan(client, app)
        history = client.get("/api/history").json()["sessions"]
    session = final["session"]
    assert session["status"] == "aborted"
    assert session["abort_reason"] == autoscan_mod.abort_reason_sentence("write_denied")
    assert history[0]["status"] == "aborted" and history[0]["abort_reason"] == "write_denied"


# --- a start that cannot write: 503 with a code (the server half) -------------


@pytest.mark.parametrize("runner, module, attr", [
    (_run_snapshot, snapshot_mod, "create_snapshot_dir"),
    (_run_walktest, walktest_mod, "create_walktest_dir"),
    (_run_autoscan, autoscan_mod, "create_session_dir"),
])
def test_a_start_that_cannot_create_its_directory_is_503_with_a_code(monkeypatch, runner, module, attr):
    app = _app(monkeypatch)
    with TestClient(app, raise_server_exceptions=False) as client:
        # The failure lives in a context of its own: leaving it makes the
        # folder writable again and undoes nothing else. monkeypatch.undo()
        # here once undid conftest's XDG isolation as well, and the start
        # below then ran in the developer's real data directory.
        with monkeypatch.context() as broken:
            _inject(broken, module, attr, PermissionError(errno.EACCES, "Permission denied", "/data/glimta"))
            response, _ = runner(client, app)
            assert response.status_code == 503
            assert response.json() == {"error": response.json()["error"], "code": "write_denied"}
            assert "/data/glimta" not in response.text and "Errno" not in response.text
            assert app.state.scan_activity.current is None
        assert _next_start_is_200(client).status_code == 200


# --- a legacy area meta's free text stays out of the response -----------------


def test_a_legacy_area_metas_scan_error_text_is_replaced_by_the_legacy_code(monkeypatch, caplog):
    """NEGATIVE CONTROL 5: drop the legacy rule in _walktest_area_summary
    and the old free text (with its path) is on the wire again."""
    app = _app(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="glimta"):
        with TestClient(app, raise_server_exceptions=False) as client:
            _, last = _run_walktest(client, app)
            walktest_dir = walktests_dir(DEFAULT_SITE_ID) / last["walktest_id"]
            area_dir = walktest_dir / "salon"
            data = json.loads((area_dir / WALKTEST_AREA_META_NAME).read_text(encoding="utf-8"))
            data.pop("scan_error_code", None)  # the pre-code shape
            data["scan_error"] = "[Errno 28] No space left on device: '/home/someone/.local/share/glimta/scan_00.json'"
            (area_dir / WALKTEST_AREA_META_NAME).write_text(json.dumps(data), encoding="utf-8")
            summary = client.get(f"/api/walktests/{last['walktest_id']}").json()
    area = summary["areas"][0]
    assert area["scan_error"] is None and area["scan_error_detail"] is None
    assert area["scan_error_code"] == "run_error_legacy"
    assert _clean(json.dumps(summary)) == []
    assert "legacy scan_error" in caplog.text
    assert "/home/someone" not in caplog.text and "salon" not in caplog.text
