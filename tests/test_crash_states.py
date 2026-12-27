"""The invariant for what a crash leaves on disk: no half-written state
makes a listing or a summary answer 500, and a half-written record is
shown honestly - "interrupted" (glimta.core.run_state) for a run whose
process died, a code for a file that cannot be read - never hidden, never
deleted, and never a reason the next start is refused.

The states below are the shapes real SIGKILLs left behind (measured with a
child-process server and kill -9 at every phase) plus the hand-made ones a
crash mid-write can produce: a truncated or empty samples.jsonl, a broken
line in it, a truncated or empty scan_NN.json, `.tmp` files, "running"
records with no process behind them. One real kill -9 closes the module.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from child_procs import alive, end

from glimta.core.record_codes import RECORD_CODES
from glimta.core.recording import MANUAL_DIRNAME, SessionMeta, scans_root, write_scan, write_session_meta
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshot_report import EXCLUDED_CODES
from glimta.core.snapshots import (
    AREAS_DIRNAME,
    DEFAULT_SITE_ID,
    SNAPSHOTS_DIRNAME,
    SnapshotMeta,
    create_snapshot_dir,
    ensure_default_site,
    sites_root,
    write_snapshot_meta,
    write_snapshot_scan,
)
from glimta.core.walktests import WALKTEST_AREA_META_NAME, walktests_dir
from glimta.core.models import Network, ScanResult
from glimta.web import autoscan as autoscan_mod
from glimta.web.app import create_app

KNOWN = set(RECORD_CODES) | set(EXCLUDED_CODES) | {"snapshot_missing", "interrupted"}
FORBIDDEN = ("Errno", "Error(", "\\")


def _clean(text: str) -> list[str]:
    try:
        body = json.loads(text)
    except ValueError:
        return ["not json"]
    if isinstance(body, dict) and "saved_to" in body:
        text = json.dumps({k: v for k, v in body.items() if k != "saved_to"})
    found = [n for n in FORBIDDEN if n in text]
    if str(Path.home()) in text:
        found.append("home")
    if os.environ["XDG_DATA_HOME"] in text:
        found.append("xdg")
    return found


def _codes(obj) -> list:
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("code", "surroundings_error") and isinstance(v, str):
                out.append(v)
            out.extend(_codes(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_codes(item))
    return out


def _ok(client, path):
    """GET `path`: 200, clean wire, known codes. Returns the body."""
    r = client.get(path)
    assert r.status_code == 200, (path, r.status_code, r.text[:300])
    assert _clean(r.text) == [], (path, r.text[:300])
    body = r.json()
    assert set(_codes(body)) <= KNOWN, (path, sorted(set(_codes(body)) - KNOWN))
    return body


def _next_start_is_200(client):
    area = client.post("/api/snapshots", json={"action": "create_area", "name": "After"}).json()["area_id"]
    r = client.post("/api/snapshots/run", json={"action": "start", "area_id": area, "formats": ["json"]})
    assert r.status_code == 200, r.text
    client.post("/api/snapshots/run", json={"action": "stop"})
    _wait(lambda: not client.get("/api/snapshots/run").json()["active"])


def _wait(fn, timeout=10.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if fn():
            return
        time.sleep(0.02)
    raise AssertionError("timed out")


def _app(monkeypatch):
    monkeypatch.setattr(autoscan_mod, "SECONDS_PER_MINUTE", 0.0)
    monkeypatch.setattr(autoscan_mod, "PLANNED_MAX", 3)
    return create_app(MockScanner())


def _scan(i=0):
    return ScanResult(networks=[Network(bssid="aa:aa:aa:aa:aa:aa", ssid="T", band="5", channel=36,
                                        signal_dbm=-50.0, last_seen_boottime_s=100.0 + i)],
                      interface="wlp2s0", source="iw:wlp2s0", scanned_at=f"2026-09-11T10:00:{i:02d}+00:00")


def _snapshot_meta(snapshot_id, area_id, **over):
    base = dict(snapshot_id=snapshot_id, site_id=DEFAULT_SITE_ID, area_id=area_id, area_name="Salon",
                started_at="2026-09-11T10:00:00+00:00", ended_at="2026-09-11T10:00:25+00:00", status="done",
                abort_reason=None, planned_scans=11, warmup_scans=1, scan_count=10, formats=["json"],
                interface="wlp2s0", source_platform="linux", device_label=None)
    base.update(over)
    return SnapshotMeta(**base)


def _crashed_snapshot(area_id, when, scans_written):
    """What kill -9 leaves mid-capture: meta "running", N scan files."""
    from datetime import datetime
    d = create_snapshot_dir(DEFAULT_SITE_ID, area_id, when)
    for i in range(scans_written):
        write_snapshot_scan(d, i, _scan(i), ["json"])
    write_snapshot_meta(d, _snapshot_meta(d.name, area_id, status="running", ended_at=None, scan_count=max(0, scans_written - 1)))
    return d


def _run_walktest(client, mode="single", areas=("Salon",)):
    ids = [client.post("/api/snapshots", json={"action": "create_area", "name": n}).json()["area_id"] for n in areas]
    r = client.post("/api/walktests/run", json={"area_ids": ids, "ceiling_s": 100.0, "environment_scan": True, "capture_mode": mode})
    wid = r.json()["walktest"]["walktest_id"]
    for _ in ids:
        _wait(lambda: (client.get("/api/walktests/status").json()["walktest"] or {}).get("current_area_sample_count", 0) >= 2, 15)
        client.post("/api/walktests/area/done")
        _wait(lambda: (client.get("/api/walktests/status").json()["walktest"] or {}).get("phase") in (None, "awaiting_next"), 15)
        st = client.get("/api/walktests/status").json()
        if st["active"] and st["walktest"]["phase"] == "awaiting_next":
            if _ is ids[-1]:
                client.post("/api/walktests/finish")
            else:
                client.post("/api/walktests/area/next")
    _wait(lambda: not client.get("/api/walktests/status").json()["active"], 15)
    return wid, ids


# --- what kill -9 leaves of a snapshot ----------------------------------------


@pytest.mark.parametrize("scans_written", [0, 1, 4, 8])
def test_a_snapshot_left_running_by_a_crash_is_interrupted_not_invisible(monkeypatch, scans_written):
    """NEGATIVE CONTROL 4: hide "running" snapshots again (the old
    list_snapshots) and interrupted_count is 0 and the summary has no
    "interrupted" entry."""
    from datetime import datetime
    ensure_default_site()
    with TestClient(_app(monkeypatch)) as client:
        salon = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"}).json()["area_id"]
        d = _crashed_snapshot(salon, datetime(2026, 9, 11, 10, 0, 0), scans_written)
        good = create_snapshot_dir(DEFAULT_SITE_ID, salon, datetime(2026, 9, 11, 11, 0, 0))
        for i in range(11):
            write_snapshot_scan(good, i, _scan(i), ["json"])
        write_snapshot_meta(good, _snapshot_meta(good.name, salon, started_at="2026-09-11T11:00:00+00:00"))
        [area] = _ok(client, "/api/snapshots")["areas"]
        assert (area["snapshot_count"], area["measurement_count"], area["unreadable_count"], area["interrupted_count"]) == (1, 10, 0, 1)
        report = _ok(client, f"/api/snapshots/area?area_id={salon}")
        assert report["included_snapshot_count"] == 1
        assert report["excluded"] == [{"snapshot_id": d.name, "code": "interrupted", "file": None}]
        assert d.is_dir()  # kept, not deleted
        _next_start_is_200(client)


def test_a_live_snapshot_is_neither_counted_nor_interrupted(monkeypatch):
    """The controller's own running capture reads "running" (left out of
    every count while it runs); only a "running" record with no process
    behind it is "interrupted". NEGATIVE CONTROL 3 (snapshot half): with
    live_snapshot_id always None the live one would read "interrupted"."""
    from datetime import datetime
    ensure_default_site()
    with TestClient(_app(monkeypatch)) as client:
        salon = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"}).json()["area_id"]
        d = _crashed_snapshot(salon, datetime(2026, 9, 11, 10, 0, 0), 3)
        monkeypatch.setattr(type(client.app.state.snapshot), "live_snapshot_id", property(lambda self: d.name))
        [area] = _ok(client, "/api/snapshots")["areas"]
        assert area["interrupted_count"] == 0 and area["snapshot_count"] == 0
        assert _ok(client, f"/api/snapshots/area?area_id={salon}")["excluded"] == []
        monkeypatch.setattr(type(client.app.state.snapshot), "live_snapshot_id", property(lambda self: None))
        [area] = _ok(client, "/api/snapshots")["areas"]
        assert area["interrupted_count"] == 1


# --- what kill -9 (and a damaged file) leaves of a walk-test ------------------


def test_a_walktest_left_running_by_a_crash_is_interrupted_in_the_list_and_the_summary(monkeypatch):
    """NEGATIVE CONTROL 3: live_walktest_id always None -> a genuinely
    running walk-test reads "interrupted" (see the live test below)."""
    with TestClient(_app(monkeypatch)) as client:
        wid, (salon,) = _run_walktest(client)
        meta_path = walktests_dir(DEFAULT_SITE_ID) / wid / "walktest-meta.json"
        meta = json.loads(meta_path.read_text()); meta["status"] = "running"; meta["ended_at"] = None
        meta["area_status"][salon] = "running"
        meta_path.write_text(json.dumps(meta))
        [run] = _ok(client, "/api/walktests")["walktests"]
        assert run["status"] == "interrupted"
        summary = _ok(client, f"/api/walktests/{wid}")
        assert summary["status"] == "interrupted"
        [area] = summary["areas"]
        assert area["status"] == "interrupted" and area["incomplete"] is True and area["missing"] is False
        assert area["sample_count"] >= 2
        _next_start_is_200(client)


def test_a_live_walktest_still_reads_running(monkeypatch):
    with TestClient(_app(monkeypatch)) as client:
        salon = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"}).json()["area_id"]
        r = client.post("/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": False, "capture_mode": "single"})
        wid = r.json()["walktest"]["walktest_id"]
        _wait(lambda: (client.get("/api/walktests/status").json()["walktest"] or {}).get("current_area_sample_count", 0) >= 1, 15)
        [run] = _ok(client, "/api/walktests")["walktests"]
        summary = _ok(client, f"/api/walktests/{wid}")
        assert run["status"] == "running" and summary["status"] == "running"
        assert summary["areas"][0]["status"] == "running"
        client.post("/api/walktests/stop")
        _wait(lambda: not client.get("/api/walktests/status").json()["active"], 15)


def test_a_running_area_whose_directory_is_gone_is_a_row_not_a_500(monkeypatch):
    """NEGATIVE CONTROL 2: drop the directory guard in
    _walktest_area_summary and this is a 500 again."""
    with TestClient(_app(monkeypatch)) as client:
        wid, (salon,) = _run_walktest(client)
        wdir = walktests_dir(DEFAULT_SITE_ID) / wid
        meta = json.loads((wdir / "walktest-meta.json").read_text()); meta["status"] = "running"; meta["ended_at"] = None
        meta["area_status"][salon] = "running"
        (wdir / "walktest-meta.json").write_text(json.dumps(meta))
        shutil.rmtree(wdir / salon)
        summary = _ok(client, f"/api/walktests/{wid}")
        [area] = summary["areas"]
        assert area == {"area_id": salon, "status": "interrupted", "sample_count": 0, "truncated": False,
                        "bad_line_count": 0, "incomplete": True, "missing": True}
        _next_start_is_200(client)


def test_samples_jsonl_damage_is_reported_not_a_500(monkeypatch):
    """A cut last line (truncated), an empty file, a broken line in the
    middle (NEGATIVE CONTROL 1: raise on it again -> 500). sample_count is
    what the file holds, not what the meta remembers."""
    with TestClient(_app(monkeypatch)) as client:
        wid, (salon,) = _run_walktest(client)
        samples = walktests_dir(DEFAULT_SITE_ID) / wid / salon / "samples.jsonl"
        original = samples.read_text()
        n = len(original.splitlines())
        samples.write_text(original + '{"connected": true, "at_utc":')
        [area] = _ok(client, f"/api/walktests/{wid}")["areas"]
        assert (area["sample_count"], area["truncated"], area["bad_line_count"]) == (n, True, 0)
        samples.write_text("")
        [area] = _ok(client, f"/api/walktests/{wid}")["areas"]
        assert (area["sample_count"], area["truncated"], area["bad_line_count"]) == (0, False, 0)
        lines = original.splitlines(); lines.insert(1, "{not json"); samples.write_text("\n".join(lines) + "\n")
        [area] = _ok(client, f"/api/walktests/{wid}")["areas"]
        assert (area["sample_count"], area["truncated"], area["bad_line_count"]) == (n, False, 1)
        assert area["status"] == "done" and area["report"]


def test_a_walktests_closing_snapshot_left_running_reads_interrupted(monkeypatch):
    with TestClient(_app(monkeypatch)) as client:
        wid, (salon,) = _run_walktest(client, mode="snapshot")
        area = _ok(client, f"/api/walktests/{wid}")["areas"][0]
        snap = sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / salon / SNAPSHOTS_DIRNAME / area["snapshot_id"]
        meta = json.loads((snap / "snapshot-meta.json").read_text()); meta["status"] = "running"; meta["ended_at"] = None
        (snap / "snapshot-meta.json").write_text(json.dumps(meta))
        area = _ok(client, f"/api/walktests/{wid}")["areas"][0]
        assert area["report"]["surroundings_error"] == "interrupted"
        [row] = _ok(client, "/api/snapshots")["areas"]
        assert row["interrupted_count"] == 1


# --- scan files and sessions --------------------------------------------------


def test_a_truncated_or_empty_scan_file_is_a_code_everywhere(monkeypatch):
    from datetime import datetime
    ensure_default_site()
    with TestClient(_app(monkeypatch)) as client:
        salon = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"}).json()["area_id"]
        d = create_snapshot_dir(DEFAULT_SITE_ID, salon, datetime(2026, 9, 11, 10, 0, 0))
        for i in range(11):
            write_snapshot_scan(d, i, _scan(i), ["json"])
        write_snapshot_meta(d, _snapshot_meta(d.name, salon))
        text = (d / "scan_05.json").read_text(); (d / "scan_05.json").write_text(text[: len(text) // 2])
        report = _ok(client, f"/api/snapshots/area?area_id={salon}")
        assert report["excluded"] == [{"snapshot_id": d.name, "code": "file_not_json", "file": "scan_05.json"}]
        (d / "scan_05.json").write_text("")
        assert _ok(client, f"/api/snapshots/area?area_id={salon}")["excluded"][0]["code"] == "file_not_json"
        # an auto-scan session with one file cut short
        session = scans_root() / "2026-08-31_14-00-00_5min"; session.mkdir(parents=True)
        for i in (1, 2, 3):
            write_scan(session, i, _scan(i), ["json"])
        write_session_meta(session, SessionMeta(session_id=session.name, started_at="2026-08-31T12:00:00+00:00",
                                                interval_minutes=5, formats=["json"], scan_count=3, status="completed",
                                                ended_at="2026-08-31T12:15:00+00:00"))
        text = (session / "scan_02.json").read_text(); (session / "scan_02.json").write_text(text[: len(text) // 2])
        [entry] = _ok(client, "/api/history")["sessions"]
        assert entry["status"] == "completed" and entry["scan_count"] == 3
        bad = client.get("/api/history/scan", params={"ref": f"local:{session.name}/2"})
        assert bad.status_code == 400 and _clean(bad.text) == []
        assert client.get("/api/history/scan", params={"ref": f"local:{session.name}/3"}).status_code == 200


def test_a_session_left_running_by_a_crash_still_reads_interrupted(monkeypatch):
    """Unchanged since a98bf61: the auto-scan reading moved to
    run_state and behaves the same."""
    with TestClient(_app(monkeypatch)) as client:
        session = scans_root() / "2026-08-31_14-00-00_5min"; session.mkdir(parents=True)
        write_scan(session, 1, _scan(1), ["json"])
        write_session_meta(session, SessionMeta(session_id=session.name, started_at="2026-08-31T12:00:00+00:00",
                                                interval_minutes=5, formats=["json"], scan_count=1, status="running"))
        [entry] = _ok(client, "/api/history")["sessions"]
        assert entry["status"] == "interrupted" and entry["scan_count"] == 1
        assert client.get("/api/history/scan", params={"ref": f"local:{session.name}/1"}).status_code == 200
        assert client.get("/api/history/scan", params={"ref": f"local:{session.name}/2"}).status_code == 404
        _next_start_is_200(client)


# --- .tmp leftovers -----------------------------------------------------------


def test_tmp_leftovers_are_ignored_by_every_listing(monkeypatch):
    from datetime import datetime
    ensure_default_site()
    with TestClient(_app(monkeypatch)) as client:
        wid, (salon,) = _run_walktest(client)
        d = create_snapshot_dir(DEFAULT_SITE_ID, salon, datetime(2026, 9, 11, 10, 0, 0))
        for i in range(11):
            write_snapshot_scan(d, i, _scan(i), ["json"])
        write_snapshot_meta(d, _snapshot_meta(d.name, salon))
        session = scans_root() / "2026-08-31_14-00-00_5min"; session.mkdir(parents=True)
        write_scan(session, 1, _scan(1), ["json"])
        write_session_meta(session, SessionMeta(session_id=session.name, started_at="2026-08-31T12:00:00+00:00",
                                                interval_minutes=5, formats=["json"], scan_count=1, status="completed"))
        (scans_root() / MANUAL_DIRNAME).mkdir(exist_ok=True)
        for p in (session / "session-meta.json.tmp", session / "scan_02.json.tmp", d / "snapshot-meta.json.tmp",
                  d / "scan_03.json.tmp", walktests_dir(DEFAULT_SITE_ID) / wid / "walktest-meta.json.tmp",
                  walktests_dir(DEFAULT_SITE_ID) / wid / salon / "area-meta.json.tmp",
                  scans_root() / MANUAL_DIRNAME / "2026-01-01_00-00-00.json.tmp",
                  sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / salon / "area.json.tmp"):
            p.write_text("{")
        history = _ok(client, "/api/history")
        assert [s["status"] for s in history["sessions"]] == ["completed"] and history["manual"] == []
        [area] = _ok(client, "/api/snapshots")["areas"]
        assert (area["snapshot_count"], area["broken"]) == (1, False)
        assert _ok(client, f"/api/snapshots/area?area_id={salon}")["excluded"] == []
        assert [w["status"] for w in _ok(client, "/api/walktests")["walktests"]] == ["done"]
        assert _ok(client, f"/api/walktests/{wid}")["areas"][0]["status"] == "done"


# --- scan files are written atomically -----------------------------------------


def test_a_scan_file_write_that_dies_leaves_no_half_file_and_the_listing_ignores_the_tmp(monkeypatch):
    import glimta.core.recording as recording
    from datetime import datetime
    ensure_default_site()
    real_replace = os.replace
    def dying_replace(src, dst):
        if str(dst).endswith("scan_02.json"):
            raise OSError(5, "Input/output error", str(dst))
        return real_replace(src, dst)
    monkeypatch.setattr(recording.os, "replace", dying_replace)
    with TestClient(_app(monkeypatch)) as client:
        session = scans_root() / "2026-08-31_14-00-00_5min"; session.mkdir(parents=True)
        write_scan(session, 1, _scan(1), ["json"])
        with pytest.raises(OSError):
            write_scan(session, 2, _scan(2), ["json"])
        assert not (session / "scan_02.json").exists()
        assert (session / "scan_02.json.tmp").exists()  # the crash's leftover
        write_session_meta(session, SessionMeta(session_id=session.name, started_at="2026-08-31T12:00:00+00:00",
                                                interval_minutes=5, formats=["json"], scan_count=1, status="completed"))
        [entry] = _ok(client, "/api/history")["sessions"]
        assert entry["scan_count"] == 1
        assert client.get("/api/history/scan", params={"ref": f"local:{session.name}/1"}).status_code == 200
        assert client.get("/api/history/scan", params={"ref": f"local:{session.name}/2"}).status_code == 404


# --- one real kill -9 --------------------------------------------------------

#: Windows has no SIGKILL, SIGSTOP or process sessions. The counterparts:
#: TerminateProcess for kill -9 (the process gets no say and no cleanup,
#: which is what this module is about), every thread suspended for SIGSTOP,
#: a new process group for the session, and CTRL_BREAK_EVENT - the console
#: interrupt one process group can be sent - for the polite stop.
_WINDOWS = sys.platform == "win32"


def _freeze(pid: int) -> None:
    """Leave the process unable to act on anything, its stop included."""
    if not _WINDOWS:
        os.kill(pid, signal.SIGSTOP)
        return
    import ctypes
    kernel32, ntdll = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll")
    kernel32.OpenProcess.restype = ctypes.c_void_p
    handle = kernel32.OpenProcess(0x0800, False, pid)   # PROCESS_SUSPEND_RESUME
    assert handle, ctypes.get_last_error()
    try:
        assert ntdll.NtSuspendProcess(ctypes.c_void_p(handle)) == 0
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))


class _ChildServer:
    def __init__(self):
        self.proc = None
        self.port = None

    def start(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close()
        root = Path(__file__).resolve().parents[1]
        if _WINDOWS:
            group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        else:
            group = {
                "preexec_fn": lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
                # Its own process group: stop() ends the server and anything it
                # started, whatever state it is in.
                "start_new_session": True,
            }
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "glimta.web.serve", "--mock", "--no-browser", "--host", "127.0.0.1", "--port", str(self.port)],
            cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **group,
        )
        try:
            _wait(lambda: self.get("/api/interfaces")[0] == 200, 20)
        except BaseException:
            self.stop()   # a server that never answered is not left behind
            raise
        return self

    def req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
                                     headers={"Content-Type": "application/json"} if data else {})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
        except OSError as e:
            return 0, str(e)

    def get(self, path):
        return self.req("GET", path)

    def kill9(self):
        if _WINDOWS:
            self.proc.kill(); self.proc.wait(timeout=10)
            return
        os.kill(self.proc.pid, signal.SIGKILL); self.proc.wait(timeout=10)

    def stop(self, grace: float = 15.0):
        """Ctrl-C, as a person would stop it; past `grace`, SIGKILL to the
        group. A SIGINT that went unanswered used to raise out of the
        wait and leave the server running - for days (2026-10-02)."""
        if self.proc:
            end(self.proc, signal.CTRL_BREAK_EVENT if _WINDOWS else signal.SIGINT, grace)


def test_a_child_server_that_does_not_answer_its_stop_is_still_ended():
    """A server that cannot act on SIGINT (stopped here with SIGSTOP) is
    killed with its group once the grace has run out: the PID is gone."""
    server = _ChildServer().start()
    pid = server.proc.pid
    try:
        _freeze(pid)
        server.stop(grace=1.0)
        assert not alive(pid)
    finally:
        if alive(pid):
            if _WINDOWS:
                server.proc.kill()
            else:
                os.kill(pid, signal.SIGKILL)


def test_a_real_kill_9_mid_walktest_leaves_an_interrupted_run_and_a_working_server():
    """The one genuine crash: a child server, a walk-test sampling, kill -9,
    a fresh server on the same data directory. Every endpoint answers 200,
    the run reads "interrupted", and a new start is a 200."""
    server = _ChildServer().start()
    try:
        st, body = server.req("POST", "/api/snapshots", {"action": "create_area", "name": "Salon"})
        salon = json.loads(body)["area_id"]
        st, body = server.req("POST", "/api/walktests/run", {"area_ids": [salon], "ceiling_s": 100.0,
                                                              "environment_scan": True, "capture_mode": "single"})
        assert st == 200, body
        wid = json.loads(body)["walktest"]["walktest_id"]
        _wait(lambda: (json.loads(server.get("/api/walktests/status")[1])["walktest"] or {}).get("current_area_sample_count", 0) >= 2, 15)
        server.kill9()
        server = _ChildServer().start()
        st, body = server.get("/api/walktests")
        assert st == 200 and _clean(body) == []
        [run] = json.loads(body)["walktests"]
        assert run["walktest_id"] == wid and run["status"] == "interrupted"
        st, body = server.get(f"/api/walktests/{wid}")
        assert st == 200 and _clean(body) == []
        summary = json.loads(body)
        assert summary["status"] == "interrupted"
        assert summary["areas"][0]["status"] == "interrupted" and summary["areas"][0]["sample_count"] >= 2
        st, body = server.req("POST", "/api/walktests/run", {"area_ids": [salon], "ceiling_s": 100.0,
                                                              "environment_scan": False, "capture_mode": "single"})
        assert st == 200, body
        server.req("POST", "/api/walktests/stop", {})
        _wait(lambda: not json.loads(server.get("/api/walktests/status")[1])["active"], 15)
    finally:
        server.stop()
