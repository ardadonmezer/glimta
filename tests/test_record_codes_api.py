"""The rule every listing shares (2026-09-25, "ham gerekce turu"): a broken
record on disk reaches the page as a CODE from glimta.core.record_codes, never
as the exception's words - no path, no errno, no repr. The full account goes
to the server log. Checked across every screen's GET in one place, with the
same damaged tree.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from glimta.core.record_codes import RECORD_CODES
from glimta.core.recording import MANUAL_DIRNAME, scans_root
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshot_report import EXCLUDED_CODES
from glimta.core.snapshots import (
    AREAS_DIRNAME,
    DEFAULT_SITE_ID,
    SNAPSHOTS_DIRNAME,
    create_area,
    ensure_default_site,
    sites_root,
)
from glimta.core.walktests import walktests_dir
from glimta.web.app import create_app

KNOWN_CODES = set(RECORD_CODES) | set(EXCLUDED_CODES) | {"snapshot_missing"}
FORBIDDEN = ("Errno", "Error(", "\\")
WINDOWS = sys.platform == "win32"


def _damage_everything() -> dict:
    """One broken record of each kind the screens list. Returns the ids."""
    scans = scans_root()
    (scans / "s-orphan").mkdir(parents=True)                       # session: no meta
    (scans / "s-badjson").mkdir()
    (scans / "s-badjson" / "session-meta.json").write_text("{not json", encoding="utf-8")
    (scans / MANUAL_DIRNAME).mkdir()
    (scans / MANUAL_DIRNAME / "bad.json").write_text("{not json", encoding="utf-8")
    (scans / MANUAL_DIRNAME / "newer.json").write_text(json.dumps({"schema_version": 999}), encoding="utf-8")

    ensure_default_site()
    (sites_root() / "site-orphan").mkdir()                         # site: no site.json
    area = create_area(DEFAULT_SITE_ID, "Salon")
    areas = sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME
    (areas / "a-orphan").mkdir()                                   # area: no area.json
    (areas / "a-badjson").mkdir()
    (areas / "a-badjson" / "area.json").write_text("{not json", encoding="utf-8")
    snap = areas / area.area_id / SNAPSHOTS_DIRNAME / "2026-09-11_10-00-00"
    snap.mkdir(parents=True)                                       # snapshot: no meta
    snap2 = areas / area.area_id / SNAPSHOTS_DIRNAME / "2026-09-11_11-00-00"
    snap2.mkdir()
    (snap2 / "snapshot-meta.json").write_text('{"schema_version": 77}', encoding="utf-8")

    runs = walktests_dir(DEFAULT_SITE_ID)
    (runs / "w-orphan").mkdir(parents=True)                        # walk-test: no meta
    (runs / "w-badjson").mkdir()
    (runs / "w-badjson" / "walktest-meta.json").write_text("{not json", encoding="utf-8")
    return {"area_id": area.area_id}


def _codes_in(obj) -> list:
    """Every "code" value anywhere in a JSON document."""
    found = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "code" and isinstance(value, str):
                found.append(value)
            found.extend(_codes_in(value))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_codes_in(item))
    return found


def test_no_screen_listing_carries_a_path_an_errno_or_an_exception_text(tmp_path):
    """NEGATIVE CONTROL 2: put the raw `reason` back on a broken session
    entry (history_source.list_sessions) and this fails on the errno and
    the temporary directory's path."""
    ids = _damage_everything()
    with TestClient(create_app(MockScanner())) as client:
        responses = {
            "GET /api/history": client.get("/api/history"),
            "GET /api/snapshots": client.get("/api/snapshots"),
            "GET /api/snapshots/area": client.get("/api/snapshots/area", params={"area_id": ids["area_id"]}),
            "GET /api/sites": client.get("/api/sites"),
            "GET /api/walktests": client.get("/api/walktests"),
            "GET /api/walktests/w-orphan": client.get("/api/walktests/w-orphan"),
            "GET /api/walktests/w-badjson": client.get("/api/walktests/w-badjson"),
            "GET /api/history/scan (bad ref)": client.get("/api/history/scan", params={"ref": "local:../../etc/1"}),
        }
    expected_status = {"GET /api/walktests/w-orphan": 404, "GET /api/walktests/w-badjson": 404,
                       "GET /api/history/scan (bad ref)": 400}
    home = str(Path.home())
    xdg = os.environ["XDG_DATA_HOME"] if not WINDOWS else os.environ["GLIMTA_RECORDS_DIR"]
    for name, response in responses.items():
        assert response.status_code == expected_status.get(name, 200), (name, response.text)
        body = response.json()
        text = json.dumps(body)
        if WINDOWS:
            # saved_to is the full native path there (glimta/core/dirs.py
            # display_dir): the one field whose backslashes are legitimate.
            # Checked below; every other field still carries none.
            text = json.dumps({k: v for k, v in body.items() if k != "saved_to"})
        for needle in FORBIDDEN:
            assert needle not in text, (name, needle, text[:300])
        # saved_to is the one legitimate path on the page ("Recordings live
        # in ..."), spelled by the server with home as ~; here the test's
        # XDG_DATA_HOME is outside home, so it is absolute. Every other
        # field is free of the data directory and of home.
        without_saved_to = json.dumps({k: v for k, v in body.items() if k != "saved_to"})
        assert xdg not in without_saved_to and str(tmp_path) not in without_saved_to, (name, without_saved_to[:300])
        assert home not in without_saved_to, (name, without_saved_to[:300])
        if "saved_to" in body and not WINDOWS:
            assert body["saved_to"].endswith("/glimta/scans/") or body["saved_to"].endswith("/glimta/sites/" + DEFAULT_SITE_ID + "/")
        elif "saved_to" in body:
            assert body["saved_to"] in (f"{scans_root()}\\", f"{sites_root() / DEFAULT_SITE_ID}\\"), body["saved_to"]
            assert "/" not in body["saved_to"] and "Errno" not in body["saved_to"]
        codes = _codes_in(body)
        assert set(codes) <= KNOWN_CODES, (name, sorted(set(codes) - KNOWN_CODES))

    # and each screen did list its broken records, as codes
    history = responses["GET /api/history"].json()
    assert {s["session_id"]: s["code"] for s in history["sessions"] if s["broken"]} == {
        "s-orphan": "record_missing", "s-badjson": "record_not_json"}
    assert {r["filename"]: r["code"] for r in history["manual"]} == {
        "bad.json": "record_not_json", "newer.json": "record_schema"}
    areas = {a["area_id"]: a for a in responses["GET /api/snapshots"].json()["areas"]}
    assert areas["a-orphan"]["code"] == "record_missing" and areas["a-badjson"]["code"] == "record_not_json"
    assert {e["snapshot_id"]: e["code"] for e in responses["GET /api/snapshots/area"].json()["excluded"]} == {
        "2026-09-11_10-00-00": "record_missing", "2026-09-11_11-00-00": "record_schema"}
    sites = {s["site_id"]: s for s in responses["GET /api/sites"].json()["sites"]}
    assert sites["site-orphan"]["code"] == "record_missing"
    runs = {w["walktest_id"]: w for w in responses["GET /api/walktests"].json()["walktests"]}
    assert runs["w-orphan"]["code"] == "record_missing" and runs["w-badjson"]["code"] == "record_not_json"
    orphan = responses["GET /api/walktests/w-orphan"].json()
    assert set(orphan) == {"error", "code"} and orphan["code"] == "record_missing"
    assert "detail" not in responses["GET /api/history/scan (bad ref)"].json()


def test_the_log_says_which_kind_of_record_is_broken_and_how(caplog):
    _damage_everything()
    with caplog.at_level(logging.WARNING, logger="glimta"):
        with TestClient(create_app(MockScanner())) as client:
            client.get("/api/history")
            client.get("/api/snapshots")
    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert "session (name left out) broken: record_missing" in logged
    assert "an area is broken: record_not_json" in logged
    # a folder's name can be the user's own word, and a path holds their name
    assert "s-orphan" not in logged and "a-badjson" not in logged and "/" not in logged.replace("manual/(", "")
