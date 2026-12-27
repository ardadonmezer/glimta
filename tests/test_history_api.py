"""GET /api/history and GET /api/history/scan - the read path over HTTP.

The scan block a history scan returns is the same shape /api/scan returns, so
the viewer can draw a recorded scan with the live components.
"""

from __future__ import annotations

import json
import os
import sys
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

from glimta.core.models import Network, ScanResult
from glimta.core.recording import (
    SessionMeta,
    scans_root,
    write_scan,
    write_session_meta,
)
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as c:
        yield c


def _result() -> ScanResult:
    return ScanResult(
        networks=[Network(bssid="04:d9:f5:a5:cb:88", ssid="bvj", band="5", channel=36)],
        interface="wlp2s0",
        source="iw:wlp2s0",
        scanned_at="2026-08-31T12:00:00+00:00",
    )


def _record_session(name="2026-08-31_14-00-00_5min", scans=1, scan_count=None):
    root = scans_root()
    session_dir = root / name
    session_dir.mkdir(parents=True)
    for index in range(1, scans + 1):
        write_scan(session_dir, index, _result(), ["json"])
    write_session_meta(
        session_dir,
        SessionMeta(
            session_id=name,
            started_at="2026-08-31T12:00:00+00:00",
            interval_minutes=5,
            formats=["json"],
            scan_count=scans if scan_count is None else scan_count,
        ),
    )
    return session_dir


# --- GET /api/history -------------------------------------------------


def _empty_listing() -> dict:
    """What /api/history says with nothing recorded: three empty lists and
    the scans folder, spelled as the page shows it (absolute here - the
    test's XDG_DATA_HOME is outside $HOME, so no `~`; on Windows the full
    native path with a trailing backslash, glimta/core/dirs.py)."""
    shown = f"{scans_root()}/" if sys.platform != "win32" else f"{scans_root()}\\"
    return {"sessions": [], "manual": [], "imported": [], "saved_to": shown}


def test_history_is_empty_with_no_recordings(client):
    assert client.get("/api/history").json() == _empty_listing()


def test_history_names_the_scans_folder_for_the_page(client):
    body = client.get("/api/history").json()
    if sys.platform != "win32":
        assert body["saved_to"].endswith("/glimta/scans/")
        assert body["saved_to"] == f"{scans_root()}/"
    else:   # the full native path, one kind of separator (glimta/core/dirs.py display_dir)
        assert body["saved_to"].endswith("\\scans\\") and "/" not in body["saved_to"]
        assert body["saved_to"] == f"{scans_root()}\\"


def test_a_session_still_running_on_disk_with_no_live_one_is_interrupted(client):
    """The server died mid-session: status "running" on disk, no ended_at,
    and no auto-scan running now. The listing says "interrupted" - the same
    reading the auto-scan panel gives - and writes nothing back."""
    session_dir = _record_session("2026-08-31_14-00-00_5min", scans=2)
    write_session_meta(session_dir, SessionMeta(
        session_id=session_dir.name, started_at="2026-08-31T12:00:00+00:00",
        interval_minutes=5, formats=["json"], scan_count=2, status="running", ended_at=None,
    ))
    [entry] = client.get("/api/history").json()["sessions"]
    assert entry["status"] == "interrupted"
    assert entry["ended_at"] is None
    # nothing was written back to disk
    assert json.loads((session_dir / "session-meta.json").read_text())["status"] == "running"


def test_the_live_auto_scan_session_stays_running_in_the_listing(client, monkeypatch):
    """The one directory the running auto-scan is writing into is the one
    that may honestly read "running": /api/history hands its id to the
    listing. Every other "running" directory is a dead one."""
    from glimta.web.autoscan import AutoScanController

    live = _record_session("2026-08-31_14-00-00_5min", scans=1)
    dead = _record_session("2026-08-30_09-00-00_5min", scans=1)
    for session_dir in (live, dead):
        write_session_meta(session_dir, SessionMeta(
            session_id=session_dir.name, started_at=f"2026-08-3{'1' if session_dir is live else '0'}T09:00:00+00:00",
            interval_minutes=5, formats=["json"], scan_count=1, status="running",
        ))
    monkeypatch.setattr(AutoScanController, "live_session_id", property(lambda self: live.name))
    by_id = {e["session_id"]: e["status"] for e in client.get("/api/history").json()["sessions"]}
    assert by_id == {live.name: "running", dead.name: "interrupted"}


def test_history_lists_recorded_sessions(client):
    _record_session("2026-08-31_14-00-00_5min", scans=3)
    body = client.get("/api/history").json()
    assert len(body["sessions"]) == 1
    entry = body["sessions"][0]
    assert entry["session_id"] == "2026-08-31_14-00-00_5min"
    assert entry["scan_count"] == 3
    assert entry["broken"] is False


def test_history_lists_a_broken_session_as_broken(client):
    (scans_root() / "orphan").mkdir(parents=True)
    [entry] = client.get("/api/history").json()["sessions"]
    assert entry == {"session_id": "orphan", "broken": True, "code": "record_missing"}


# --- GET /api/history/scan?ref=... --------------------------------


def test_history_scan_returns_the_live_scan_shape(client):
    _record_session("s", scans=1)
    live = client.get("/api/scan").json()

    body = client.get("/api/history/scan", params={"ref": "local:s/1"}).json()
    assert set(body) == {"scan", "original_schema_version"}
    assert set(body["scan"]) == set(live)  # same top-level keys as /api/scan
    assert "spectrum" in body["scan"]
    assert body["scan"]["networks"][0]["bssid"] == "04:d9:f5:a5:cb:88"


def test_original_schema_version_is_in_the_envelope_not_the_scan(client):
    _record_session("s", scans=1)
    body = client.get("/api/history/scan", params={"ref": "local:s/1"}).json()
    assert body["original_schema_version"] == 3
    assert "original_schema_version" not in body["scan"]


def test_history_scan_bad_ref_is_400(client):
    r = client.get("/api/history/scan", params={"ref": "not-a-ref"})
    assert r.status_code == 400
    assert r.json()["error"]


def test_history_scan_traversal_ref_is_400(client):
    r = client.get("/api/history/scan", params={"ref": "local:../../etc/1"})
    assert r.status_code == 400


def test_history_scan_unknown_ref_is_404(client):
    _record_session("s", scans=1)
    r = client.get("/api/history/scan", params={"ref": "local:s/9"})
    assert r.status_code == 404
    assert r.json()["ref"] == "local:s/9"


def test_history_scan_corrupt_file_is_400(client):
    root = scans_root()
    (root / "s").mkdir(parents=True)
    (root / "s" / "scan_01.json").write_text("{ not json", encoding="utf-8")
    r = client.get("/api/history/scan", params={"ref": "local:s/1"})
    assert r.status_code == 400
    assert r.json()["error"]


def test_history_scan_reads_a_view_only_upload(client):
    """The registry wires the uploads source even before the POST route
    exists: put bytes directly and read them back by ref."""
    token = client.app.state.uploads.put(json.dumps(_result().to_dict()).encode())
    body = client.get("/api/history/scan", params={"ref": f"upload:{token}"}).json()
    assert body["scan"]["networks"][0]["bssid"] == "04:d9:f5:a5:cb:88"


# --- POST /api/history/import ------------------------------------


from glimta.core.anonymise import anonymise  # noqa: E402


def _good_bytes() -> bytes:
    return json.dumps(_result().to_dict()).encode()


def test_import_default_mode_copies_into_imported(client):
    r = client.post("/api/history/import", content=_good_bytes())
    assert r.status_code == 200
    ref = r.json()["ref"]
    assert ref.startswith("imported:")
    name = ref.split(":", 1)[1]
    assert (scans_root() / "imported" / name).is_file()
    back = client.get("/api/history/scan", params={"ref": ref}).json()
    assert back["scan"]["networks"][0]["bssid"] == "04:d9:f5:a5:cb:88"


def test_imported_file_is_a_verbatim_copy(client):
    payload = _good_bytes()
    ref = client.post("/api/history/import", content=payload).json()["ref"]
    name = ref.split(":", 1)[1]
    assert (scans_root() / "imported" / name).read_bytes() == payload


def test_import_view_mode_stays_in_memory(client):
    r = client.post("/api/history/import", params={"mode": "view"}, content=_good_bytes())
    assert r.status_code == 200
    ref = r.json()["ref"]
    assert ref.startswith("upload:")
    assert not (scans_root() / "imported").exists()
    back = client.get("/api/history/scan", params={"ref": ref})
    assert back.status_code == 200


def test_a_view_only_upload_is_not_listed(client):
    client.post("/api/history/import", params={"mode": "view"}, content=_good_bytes())
    assert client.get("/api/history").json() == _empty_listing()


def test_csv_import_is_rejected_with_the_reason(client):
    r = client.post("/api/history/import", content=b"ssid,bssid\nbvj,04:d9:f5:a5:cb:88")
    assert r.status_code == 400
    reason = r.json()["reason"].lower()
    assert "json" in reason and "csv" in reason


def test_anon_json_import_is_rejected_as_anonymised(client):
    payload, _ = anonymise([Network(bssid="04:d9:f5:a5:cb:88")], source="iw:wlp2s0")
    r = client.post("/api/history/import", content=json.dumps(payload).encode())
    assert r.status_code == 400
    assert "anonymised" in r.json()["reason"].lower()


def test_a_newer_schema_is_rejected(client):
    data = _result().to_dict()
    data["schema_version"] = 99
    r = client.post("/api/history/import", content=json.dumps(data).encode())
    assert r.status_code == 400
    assert "newer" in r.json()["reason"].lower()


def test_a_pre_release_schema_is_rejected(client):
    data = _result().to_dict()
    data["schema_version"] = 2
    r = client.post("/api/history/import", content=json.dumps(data).encode())
    assert r.status_code == 400
    assert "never" in r.json()["reason"].lower()


def test_a_file_that_is_not_a_scan_is_rejected(client):
    r = client.post("/api/history/import", content=b'{"hello": "world"}')
    assert r.status_code == 400
    assert "scan record" in r.json()["reason"].lower()


def test_an_unknown_mode_is_rejected(client):
    r = client.post(
        "/api/history/import", params={"mode": "wobble"}, content=_good_bytes()
    )
    assert r.status_code == 400


# --- flat manual / imported records -------------------------------


from glimta.core.history_source import LocalFilesystemSource  # noqa: E402
from glimta.core.recording import (  # noqa: E402
    IMPORTED_DIRNAME,
    MANUAL_DIRNAME,
    write_manual_scan,
)
from datetime import datetime  # noqa: E402


def test_list_flat_is_empty_when_the_subdir_is_missing(client):
    assert LocalFilesystemSource(scans_root()).list_flat(MANUAL_DIRNAME) == []


def test_list_flat_returns_one_record_per_file(tmp_path):
    root = scans_root()
    write_manual_scan(_result(), ["json"], datetime(2026, 8, 31, 15, 0, 0), root=root)
    write_manual_scan(_result(), ["json"], datetime(2026, 8, 31, 16, 0, 0), root=root)
    records = LocalFilesystemSource(root).list_flat(MANUAL_DIRNAME)
    assert len(records) == 2
    assert all(r["broken"] is False for r in records)
    assert records[0]["ref"].startswith("manual:")
    assert records[0]["scanned_at"] == "2026-08-31T12:00:00+00:00"
    assert records[0]["network_count"] == 1
    # newest first, by filename
    assert records[0]["filename"] > records[1]["filename"]


def test_an_anonymised_copy_is_not_listed_as_a_record(caplog):
    """The .anon.json share copy is no scan record: neither beside a manual
    record nor on its own under imported/ does it appear, as sound or as
    broken, and the listing logs nothing about it."""
    root = scans_root()
    written = write_manual_scan(
        _result(), ["json", "anon-json"], datetime(2026, 8, 31, 15, 0, 0), root=root)
    [record_file] = [p for p in written if not p.name.endswith(".anon.json")]
    [copy] = [p for p in written if p.name.endswith(".anon.json")]
    (root / IMPORTED_DIRNAME).mkdir()
    (root / IMPORTED_DIRNAME / copy.name).write_bytes(copy.read_bytes())

    source = LocalFilesystemSource(root)
    with caplog.at_level("WARNING"):
        manual = source.list_flat(MANUAL_DIRNAME)
        imported = source.list_flat(IMPORTED_DIRNAME)
    assert [(r["filename"], r["broken"]) for r in manual] == [(record_file.name, False)]
    assert imported == []
    assert not [r for r in caplog.records if r.levelname == "WARNING"]


def test_list_flat_marks_a_broken_file_as_broken():
    root = scans_root()
    (root / MANUAL_DIRNAME).mkdir(parents=True)
    (root / MANUAL_DIRNAME / "2026-08-31_15-00-00.json").write_text("{bad", encoding="utf-8")
    [record] = LocalFilesystemSource(root).list_flat(MANUAL_DIRNAME)
    assert record["broken"] is True
    assert record["code"] == "record_not_json"
    assert "reason" not in record
    assert record["ref"] == "manual:2026-08-31_15-00-00.json"


def test_list_flat_codes_every_kind_of_broken_file():
    root = scans_root()
    (root / MANUAL_DIRNAME).mkdir(parents=True)
    (root / MANUAL_DIRNAME / "a-notascan.json").write_text('{"hello": "world"}', encoding="utf-8")
    (root / MANUAL_DIRNAME / "b-newer.json").write_text(json.dumps({"schema_version": 999}), encoding="utf-8")
    (root / MANUAL_DIRNAME / "c-utf8.json").write_bytes(b'{"a": "\xff\xfe"}')
    codes = {r["filename"]: r["code"] for r in LocalFilesystemSource(root).list_flat(MANUAL_DIRNAME)}
    assert codes == {"a-notascan.json": "record_invalid", "b-newer.json": "record_schema",
                     "c-utf8.json": "record_not_json"}


@contextmanager
def _unreadable(path):
    """`path` cannot be opened for reading while inside. Linux: mode 0.
    Windows has no such mode bit (chmod only sets read-only), so there the
    file is held open with no sharing allowed, and every other open of it
    fails with PermissionError - an OSError, as mode 0 gives on Linux."""
    if sys.platform != "win32":
        path.chmod(0)
        try:
            yield
        finally:
            path.chmod(0o644)
        return
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                     wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    generic_read, no_sharing, open_existing = 0x80000000, 0, 3
    handle = kernel32.CreateFileW(str(path), generic_read, no_sharing, None, open_existing, 0, None)
    assert handle != wintypes.HANDLE(-1).value, ctypes.get_last_error()
    try:
        yield
    finally:
        kernel32.CloseHandle(handle)


# Root reads everything. Windows has no geteuid; there the file is made
# unreadable another way (_unreadable).
@pytest.mark.skipif(getattr(os, "geteuid", lambda: None)() == 0, reason="root reads everything")
def test_an_unreadable_flat_file_is_listed_as_broken_not_a_500(client):
    """Measured 2026-09-25: a manual/*.json without read permission escaped
    list_flat as an OSError and took the whole /api/history down with a
    500. NEGATIVE CONTROL 1: drop the OSError kind from _flat_record_code
    and this fails."""
    manual = scans_root() / MANUAL_DIRNAME
    manual.mkdir(parents=True)
    locked = manual / "2026-08-31_15-00-00.json"
    locked.write_text("{}", encoding="utf-8")
    with _unreadable(locked):
        response = client.get("/api/history")
    assert response.status_code == 200
    [record] = response.json()["manual"]
    assert record == {"ref": "manual:2026-08-31_15-00-00.json", "filename": "2026-08-31_15-00-00.json",
                      "broken": True, "code": "record_unreadable"}


def test_history_route_carries_manual_and_imported(client):
    write_manual_scan(_result(), ["json"], datetime(2026, 8, 31, 15, 0, 0), root=scans_root())
    ref = client.post("/api/history/import", content=_good_bytes()).json()["ref"]

    body = client.get("/api/history").json()
    assert set(body) == {"sessions", "manual", "imported", "saved_to"}
    assert len(body["manual"]) == 1
    assert len(body["imported"]) == 1
    assert body["imported"][0]["ref"] == ref
    # and it opens through the same ref
    assert client.get("/api/history/scan", params={"ref": ref}).status_code == 200


def test_an_imported_scan_is_a_flat_record_not_a_session(client):
    ref = client.post("/api/history/import", content=_good_bytes()).json()["ref"]
    body = client.get("/api/history").json()
    assert body["sessions"] == []  # not wrapped as a session
    [record] = body["imported"]
    assert record["ref"] == ref
    assert "interval_minutes" not in record  # a flat record has no interval
    assert "planned_max" not in record
    assert record["network_count"] == 1


# --- the body limit --------------------------------------------------------


@pytest.mark.parametrize("mode", ["import", "view"])
def test_a_body_over_the_limit_is_refused_and_nothing_is_kept(client, monkeypatch, mode):
    import glimta.web.app as web_app
    payload = _good_bytes()
    monkeypatch.setattr(web_app, "IMPORT_MAX_BYTES", len(payload) - 1)
    r = client.post("/api/history/import", params={"mode": mode}, content=payload)
    assert r.status_code == 400
    assert r.json() == {"error": "That file could not be opened as a scan.", "reason": None}
    assert not (scans_root() / "imported").exists()
    assert client.app.state.uploads._items == {}


def test_a_chunked_body_is_counted_while_it_is_read(client, monkeypatch):
    """No Content-Length to go by: the limit holds on what arrives."""
    import glimta.web.app as web_app
    payload = _good_bytes()
    monkeypatch.setattr(web_app, "IMPORT_MAX_BYTES", len(payload) - 1)
    r = client.post("/api/history/import", content=iter([payload[:10], payload[10:]]))
    assert r.status_code == 400 and r.json()["reason"] is None
    monkeypatch.setattr(web_app, "IMPORT_MAX_BYTES", len(payload))
    r = client.post("/api/history/import", content=iter([payload[:10], payload[10:]]))
    assert r.status_code == 200


def test_the_import_limit_is_twenty_megabytes():
    from glimta.web.app import IMPORT_MAX_BYTES
    assert IMPORT_MAX_BYTES == 20 * 1024 * 1024
