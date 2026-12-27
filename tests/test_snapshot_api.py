"""The /api/snapshots* routes: area creation, area-name policy, and the
end-to-end run -> disk -> report pipeline. TestClient, MockScanner - no real
radio anywhere in this file.
"""

from __future__ import annotations

import threading
from pathlib import PureWindowsPath

import pytest
from fastapi.testclient import TestClient

from glimta.core.models import Network, ScanResult
from fixture_files import fixture
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import (
    AREAS_DIRNAME,
    DEFAULT_SITE_ID,
    SNAPSHOTS_DIRNAME,
    SnapshotMeta,
    create_snapshot_dir,
    read_snapshot_meta,
    sites_root,
    write_snapshot_meta,
    write_snapshot_scan,
)
from glimta.web.app import create_app


@pytest.fixture(autouse=True)
def _xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))


def _app(scanner=None):
    return create_app(scanner or MockScanner())


class _BoottimeScanner:
    """A minimal fake Scanner (same minimal shape as test_autoscan_api.py's
    own _AmbiguousScanner) whose scan() carries a REAL, advancing
    last_seen_boottime_s - unlike MockScanner, which replays the same
    static fixture file (no boottime field at all) on every call and so can
    never produce a computable detection_rate(). One AP, freshly heard on
    every turn: a clean, fully deterministic 10/10.
    """

    scan_via = "pkexec"
    #: The word a snapshot's meta asks the scanner for (Scanner.platform).
    platform = "linux"

    def __init__(self) -> None:
        self._boottime = 1000.0

    def resolve_interface(self, requested: str | None = None) -> str:
        return requested or "wlp2s0"

    def interfaces(self):
        return []

    def list_interfaces(self):
        return []

    def scan(self, interface: str | None = None) -> ScanResult:
        self._boottime += 1.0
        return ScanResult(
            networks=[
                Network(
                    bssid="aa:aa:aa:aa:aa:aa",
                    ssid="TestNet",
                    band="5",
                    channel=36,
                    signal_dbm=-50.0,
                    last_seen_boottime_s=self._boottime,
                )
            ],
            interface="wlp2s0",
            source="iw:wlp2s0",
        )


# --- 1. empty system ---------------------------------------------------


def test_get_snapshots_on_an_empty_system():
    with TestClient(_app()) as client:
        response = client.get("/api/snapshots")
    assert response.status_code == 200
    body = response.json()
    assert body["areas"] == []
    assert body["activity"] is None
    assert "json" in body["formats_available"]
    assert body["planned_scans"] == 11
    assert body["warmup_scans"] == 1


@pytest.mark.linux_only(reason="the XDG data home and its ~ spelling: Windows reads no XDG variable "
                                "and shows the full path (glimta/core/dirs.py)")
def test_saved_to_names_the_selected_sites_own_folder(monkeypatch, fake_home):
    """The "Saved to" line follows the site picker: each /api/snapshots
    answer names the folder of the site it was asked about, home as ~."""
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_home / "data"))
    with TestClient(_app()) as client:
        created = client.post("/api/sites", json={"action": "create_site", "name": "Kafe"}).json()
        default = client.get("/api/snapshots").json()["saved_to"]
        kafe = client.get("/api/snapshots", params={"site_id": created["site_id"]}).json()["saved_to"]
    assert default == f"~/data/glimta/sites/{DEFAULT_SITE_ID}/"
    assert kafe == "~/data/glimta/sites/kafe/"
    assert (sites_root() / created["site_id"]).is_dir()


def test_on_windows_saved_to_names_the_selected_sites_own_folder_in_full(windows_dirs, fake_home):
    """The Windows counterpart: the same per-site folder, under Documents\\Glimta,
    as the full native path with a trailing backslash - no ~."""
    with TestClient(_app()) as client:
        created = client.post("/api/sites", json={"action": "create_site", "name": "Kafe"}).json()
        default = client.get("/api/snapshots").json()["saved_to"]
        kafe = client.get("/api/snapshots", params={"site_id": created["site_id"]}).json()["saved_to"]
    sites = PureWindowsPath(fake_home / "Documents" / "Glimta" / "sites")
    assert default == f"{sites / DEFAULT_SITE_ID}\\"
    assert kafe == f"{sites / 'kafe'}\\"
    assert (sites_root() / created["site_id"]).is_dir()


# --- 2. create_area, then visible in GET --------------------------------


def test_create_area_then_visible_in_get():
    with TestClient(_app()) as client:
        created = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        assert created.status_code == 200
        assert created.json()["area_id"] == "salon"

        listed = client.get("/api/snapshots")
    areas = listed.json()["areas"]
    assert len(areas) == 1
    assert areas[0]["area_id"] == "salon"
    assert areas[0]["area_name"] == "Salon"
    assert areas[0]["snapshot_count"] == 0


# --- 3. same name twice: 409, no second directory -----------------------
# Negative control: temporarily removed the collision check in
# _validate_new_area_name - the test failed (second directory existed).


def test_create_area_twice_is_rejected_and_creates_no_second_directory():
    with TestClient(_app()) as client:
        first = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        assert first.status_code == 200

        second = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})

    assert second.status_code == 409
    assert second.json()["area_id"] == "salon"
    # The whole point of this test: no "salon-2" directory exists.
    assert [p.name for p in (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME).iterdir()] == ["salon"]


# --- 4. case-insensitive collision, Turkish-aware -----------------------


def test_area_name_collision_is_case_insensitive():
    with TestClient(_app()) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "salon"})
        response = client.post("/api/snapshots", json={"action": "create_area", "name": "SALON"})
    assert response.status_code == 409


def test_area_name_collision_is_turkish_aware():
    with TestClient(_app()) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Isik"})
        # The all-caps Turkish spelling below folds through
        # slugify_name's Turkish map to the same slug as "Isik" above -
        # a naive str.lower() would not agree on this.
        response = client.post("/api/snapshots", json={"action": "create_area", "name": "IŞIK"})
    assert response.status_code == 409


# --- 5. length limit: 81 rejected, 80 accepted --------------------------


def test_area_name_over_eighty_characters_is_rejected():
    with TestClient(_app()) as client:
        response = client.post(
            "/api/snapshots", json={"action": "create_area", "name": "a" * 81}
        )
    assert response.status_code == 400
    assert response.json()["problem"] == "too_long"


def test_area_name_of_exactly_eighty_characters_is_accepted():
    with TestClient(_app()) as client:
        response = client.post(
            "/api/snapshots", json={"action": "create_area", "name": "a" * 80}
        )
    assert response.status_code == 200


# --- 6. punctuation-only name is rejected -------------------------------


def test_punctuation_only_area_name_is_rejected():
    with TestClient(_app()) as client:
        response = client.post("/api/snapshots", json={"action": "create_area", "name": "..."})
    assert response.status_code == 400
    assert response.json()["problem"] == "invalid"


# --- 7. end to end: start -> run status -> area report ------------------


def test_snapshot_run_end_to_end_produces_an_area_report():
    app = _app()
    with TestClient(app) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})

        started = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": ["json"]},
        )
        assert started.status_code == 200

        status = client.get("/api/snapshots/run")
        assert status.status_code == 200
        assert status.json()["active"] in (True, False)  # may have already finished

        # Deterministic wait for the background thread - no sleep/poll loop.
        session = app.state.snapshot._session
        assert session is not None
        session.join(timeout=5)

        area = client.get("/api/snapshots/area", params={"area_id": "salon"})
    assert area.status_code == 200
    body = area.json()
    assert body["area_id"] == "salon"
    # The mock's default scan recording now carries a boottime line per
    # BSS and MockScanner ticks it per call (glimta/core/scanner/mock.py), so
    # a mock snapshot has a real detection rate - 20 APs, each freshly heard
    # on all 10 counted scans. Before that, this same test asserted the
    # honest "missing_last_seen_boottime_s" exclusion.
    assert body["included_snapshot_count"] == 1
    assert body["excluded"] == []
    assert body["total_scans"] == 10
    assert len(body["aps"]) == 20
    assert all(ap["heard"] == 10 and ap["scans"] == 10 for ap in body["aps"])


def test_snapshot_run_end_to_end_computes_a_real_detection_rate():
    app = create_app(_BoottimeScanner())
    with TestClient(app) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})

        started = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": ["json"]},
        )
        assert started.status_code == 200

        session = app.state.snapshot._session
        assert session is not None
        session.join(timeout=5)

        area = client.get("/api/snapshots/area", params={"area_id": "salon"})
    assert area.status_code == 200
    body = area.json()
    assert body["included_snapshot_count"] == 1
    assert body["total_scans"] == 10  # warmup (scan_00) excluded, not 11
    assert body["excluded"] == []
    assert len(body["aps"]) == 1
    ap = body["aps"][0]
    assert ap["bssid"] == "aa:aa:aa:aa:aa:aa"
    assert ap["heard"] == 10
    assert ap["scans"] == 10


def test_snapshot_run_captures_connection_state_via_the_real_app_wiring():
    """create_app()'s own connection_reader closure (LinkService -> a
    ConnectionSnapshot), not the injected-callable path test_snapshot_
    runner.py exercises directly - this is what actually runs in
    production.

    ax56-link-ht-2.4ghz.txt is recorded on the SAME interface the scan itself
    resolves to (it has been MockScanner's default since the mock became one
    card; named here so the test does not depend on that default), so this
    test can exercise a real, successful connection read end to end.
    """
    app = _app(MockScanner(link_fixture=fixture("ax56-link-ht-2.4ghz.txt")))
    with TestClient(app) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": ["json"]},
        )
        session = app.state.snapshot._session
        assert session is not None
        session.join(timeout=5)

    snapshot_id = session.meta.snapshot_id
    meta = read_snapshot_meta(sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon" / SNAPSHOTS_DIRNAME / snapshot_id)
    assert meta.connection_start is not None
    assert meta.connection_end is not None
    assert meta.connection_start.connected is True
    assert meta.connection_start.bssid == "04:d9:f5:83:7a:50"


# --- 8. auto-scan holds the activity flag: snapshot start refused -------


def test_snapshot_start_refused_while_autoscan_is_running():
    app = _app()
    with TestClient(app) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        autoscan_started = client.post(
            "/api/autoscan", json={"action": "start", "interval_minutes": 60, "formats": ["json"]}
        )
        assert autoscan_started.status_code == 200

        response = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": ["json"]},
        )
    assert response.status_code == 409
    assert response.json()["error"]
    assert "owner" in response.json()
    # No snapshot directory was created under the area.
    assert [p.name for p in (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon").iterdir()] == ["area.json"]


# --- 9. unknown area_id -------------------------------------------------


def test_snapshot_start_with_unknown_area_id_is_404():
    with TestClient(_app()) as client:
        response = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "hic-yok", "formats": ["json"]},
        )
    assert response.status_code == 404
    assert response.json()["area_id"] == "hic-yok"


# --- missing area_id: 400, not 404 ------------------------------------------


def test_snapshot_start_with_no_area_id_is_400_not_404():
    with TestClient(_app()) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        response = client.post(
            "/api/snapshots/run", json={"action": "start", "formats": ["json"]}
        )
    assert response.status_code == 400


# --- empty/missing formats: 400, no directory created ----------------------
# Negative control: temporarily removed the formats check in
# SnapshotController.start() - the new test below failed (200 instead of
# 400, a "done" session with zero scan files written).


def test_snapshot_start_with_empty_formats_is_400_and_creates_no_directory():
    with TestClient(_app()) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        response = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": []},
        )
    assert response.status_code == 400
    assert [p.name for p in (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon").iterdir()] == ["area.json"]


def test_snapshot_start_with_no_formats_field_is_400_and_creates_no_directory():
    with TestClient(_app()) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        response = client.post(
            "/api/snapshots/run", json={"action": "start", "area_id": "salon"}
        )
    assert response.status_code == 400
    assert [p.name for p in (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon").iterdir()] == ["area.json"]


def test_snapshot_start_without_json_is_400_and_creates_no_directory():
    """The area report reads scan_NN.json and nothing else, so a snapshot
    recorded without json is one nothing can open. Refused up front, not
    silently given a json copy it did not ask for. NEGATIVE CONTROL 2: drop
    the json check in SnapshotController.start and this fails."""
    with TestClient(_app()) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        response = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": ["csv", "anon-json"]},
        )
    assert response.status_code == 400
    assert response.json()["problem"] == "json is required"
    assert [p.name for p in (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon").iterdir()] == ["area.json"]


# --- 9b. what a damaged snapshot looks like over HTTP ----------------------


def _seed_snapshot(client, area_id, started_local, formats=("json",), damage=None):
    """One completed 11-turn snapshot written straight to disk (no scanner
    involved), then `damage(snapshot_dir)` if given. Returns the directory."""
    from datetime import timezone

    snapshot_dir = create_snapshot_dir(DEFAULT_SITE_ID, area_id, started_local)
    for turn in range(11):
        write_snapshot_scan(snapshot_dir, turn, ScanResult(
            networks=[Network(bssid="aa:aa:aa:aa:aa:aa", ssid="net", band="5", channel=36,
                              signal_dbm=-50.0, last_seen_boottime_s=100.0 + turn)],
            interface="wlp2s0", source="iw:wlp2s0",
            scanned_at=f"2026-09-11T10:00:{turn:02d}+00:00",
        ), list(formats))
    write_snapshot_meta(snapshot_dir, SnapshotMeta(
        snapshot_id=snapshot_dir.name, site_id=DEFAULT_SITE_ID, area_id=area_id, area_name="Salon",
        started_at=started_local.replace(tzinfo=timezone.utc).isoformat(timespec="seconds"),
        ended_at=None, status="done", abort_reason=None, planned_scans=11, warmup_scans=1,
        scan_count=10, formats=list(formats), interface="wlp2s0", source_platform="linux",
        device_label=None,
    ))
    if damage:
        damage(snapshot_dir)
    return snapshot_dir


def _seed_every_kind_of_damage(client):
    """no json, a missing scan file, corrupt JSON, invalid UTF-8, another
    schema, broken meta - one snapshot each, plus one good one. Returns
    {kind: snapshot_id}. The missing file is the case whose old reason
    carried the errno and the full path."""
    from datetime import datetime

    client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
    def newer_schema(d):
        import json as _json
        data = _json.loads((d / "scan_02.json").read_text(encoding="utf-8"))
        data["schema_version"] = 999
        (d / "scan_02.json").write_text(_json.dumps(data), encoding="utf-8")
    seeds = {
        "no_json": dict(formats=("csv",)),
        "file_missing": dict(damage=lambda d: (d / "scan_03.json").unlink()),
        "file_not_json": dict(damage=lambda d: (d / "scan_05.json").write_text("{not json", encoding="utf-8")),
        "file_not_json_utf8": dict(damage=lambda d: (d / "scan_04.json").write_bytes(b'{"a": "\xff\xfe"}')),
        "schema_unsupported": dict(damage=newer_schema),
        "record_not_json": dict(damage=lambda d: (d / "snapshot-meta.json").write_text("{not json", encoding="utf-8")),
        "good": dict(),
    }
    ids = {}
    for hour, (name, kwargs) in enumerate(seeds.items(), start=1):
        ids[name] = _seed_snapshot(client, "salon", datetime(2026, 9, 11, hour, 0, 0), **kwargs).name
    return ids


def _forbidden_fragments(text):
    return [needle for needle in ("/", "Errno", "\\", "Error(") if needle in text]


def test_no_snapshot_response_carries_a_path_an_errno_or_an_exception_text():
    """The rule: what reaches the page for a damaged snapshot is a
    code and a file NAME; the exception's words, the path and the errno
    stay in the server log. NEGATIVE CONTROL 3: put str(exc) back into
    ExcludedSnapshot and this fails."""
    import json as _json

    with TestClient(_app()) as client:
        ids = _seed_every_kind_of_damage(client)
        areas = client.get("/api/snapshots").json()["areas"]
        report = client.get("/api/snapshots/area", params={"area_id": "salon"}).json()
    assert _forbidden_fragments(_json.dumps(areas)) == []
    assert _forbidden_fragments(_json.dumps(report)) == [], report["excluded"]
    by_id = {item["snapshot_id"]: item for item in report["excluded"]}
    assert {sid: by_id[sid]["code"] for sid in by_id} == {
        ids["no_json"]: "no_json",
        ids["file_missing"]: "file_missing",
        ids["file_not_json"]: "file_not_json",
        ids["file_not_json_utf8"]: "file_not_json",
        ids["schema_unsupported"]: "schema_unsupported",
        ids["record_not_json"]: "record_not_json",
    }
    assert by_id[ids["file_not_json"]]["file"] == "scan_05.json"
    assert by_id[ids["file_missing"]]["file"] == "scan_03.json"
    assert by_id[ids["no_json"]]["file"] is None
    assert "reason" not in by_id[ids["file_not_json"]]
    assert report["included_snapshot_count"] == 1
    # the area row counts by the meta alone (zero file access): the four
    # snapshots whose meta says json are counted, damaged files and all -
    # the summary is where they are found out; only the no-json one is
    # known unreadable up front
    [area] = areas
    assert (area["snapshot_count"], area["measurement_count"]) == (5, 50)
    assert area["unreadable_count"] == 1
    assert area["last_at"] == "2026-09-11T07:00:00+00:00"


def test_area_rows_carry_unreadable_count_and_last_at_from_one_pass():
    from datetime import datetime

    with TestClient(_app()) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        [before] = client.get("/api/snapshots").json()["areas"]
        assert (before["snapshot_count"], before["unreadable_count"], before["last_at"]) == (0, 0, None)
        _seed_snapshot(client, "salon", datetime(2026, 9, 11, 10, 0, 0), formats=("csv",))
        _seed_snapshot(client, "salon", datetime(2026, 9, 11, 9, 0, 0))
        [area] = client.get("/api/snapshots").json()["areas"]
    assert (area["snapshot_count"], area["measurement_count"], area["unreadable_count"]) == (1, 10, 1)
    assert area["last_at"] == "2026-09-11T10:00:00+00:00"


# --- 10. unknown action --------------------------------------------------


def test_snapshots_run_unknown_action_is_400():
    with TestClient(_app()) as client:
        response = client.post("/api/snapshots/run", json={"action": "teleport"})
    assert response.status_code == 400
    assert response.json()["problem"] == "unknown action 'teleport'"


def test_snapshots_unknown_action_is_400():
    with TestClient(_app()) as client:
        response = client.post("/api/snapshots", json={"action": "teleport"})
    assert response.status_code == 400


# --- delete_area ------------------------------------------------------------


class _BlockingScanner:
    """A fake Scanner whose scan() blocks until the test releases it - lets
    an API-level test catch a snapshot genuinely IN FLIGHT, the same
    pattern test_snapshot_runner.py's own _BlockingFakeScan uses one layer
    down."""

    scan_via = "pkexec"
    #: The word a snapshot's meta asks the scanner for (Scanner.platform).
    platform = "linux"

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()

    def resolve_interface(self, requested: str | None = None) -> str:
        return requested or "wlp2s0"

    def interfaces(self):
        return []

    def list_interfaces(self):
        return []

    def scan(self, interface: str | None = None) -> ScanResult:
        self.started.set()
        self.release.wait(timeout=5)
        return ScanResult(networks=[], interface="wlp2s0", source="iw:wlp2s0")


def test_delete_area_removes_it_and_a_sibling_area_stays_untouched():
    app = _app()
    with TestClient(app) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        client.post("/api/snapshots", json={"action": "create_area", "name": "Mutfak"})
        response = client.post("/api/snapshots", json={"action": "delete_area", "area_id": "salon"})
    assert response.status_code == 200
    ids = [area["area_id"] for area in response.json()["areas"]]
    assert "salon" not in ids
    assert "mutfak" in ids
    assert not (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon").exists()
    assert (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "mutfak").is_dir()


def test_delete_area_unknown_area_is_404():
    with TestClient(_app()) as client:
        response = client.post("/api/snapshots", json={"action": "delete_area", "area_id": "hic-yok"})
    assert response.status_code == 404
    assert response.json()["area_id"] == "hic-yok"


def test_delete_area_with_no_area_id_is_400():
    with TestClient(_app()) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        response = client.post("/api/snapshots", json={"action": "delete_area"})
    assert response.status_code == 400
    assert (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon").is_dir()


def test_delete_area_while_a_snapshot_is_running_is_409_and_the_directory_stays():
    """The core claim: a running snapshot's directory must survive a
    delete_area call made while it is genuinely in flight, not just one
    made a moment before start()."""
    scanner = _BlockingScanner()
    app = _app(scanner)
    with TestClient(app) as client:
        client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"})
        started = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": "salon", "formats": ["json"]},
        )
        assert started.status_code == 200
        assert scanner.started.wait(timeout=5)  # turn 0's scan is genuinely in flight

        response = client.post("/api/snapshots", json={"action": "delete_area", "area_id": "salon"})

        scanner.release.set()  # let the turn finish so the app shuts down cleanly
        session = app.state.snapshot._session
        assert session is not None
        session.join(timeout=5)

    assert response.status_code == 409
    assert response.json()["error"]
    assert "owner" in response.json()
    assert (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / "salon").is_dir()


# --- 9c. the area id on the READ path -----------------------------------------
#
# Writing and deleting already took every id through safe_child; GET
# /api/snapshots/area still joined area_id onto the path as given, and an
# absolute area_id read a snapshot-shaped directory anywhere on the disk (200,
# its APs listed). An unknown id came back 200 with itself as the area name.
# Both are 404 now, and the decoys below are never opened.

DECOY_SSID = "DECOY-NOT-FOR-READING"


def _decoy_snapshot(where):
    """A snapshot-shaped directory where no area is: <where>/snapshots/<id>
    with three scans and a meta, exactly what area_report reads."""
    from datetime import timezone  # noqa: F401 - the meta below is UTC-stamped

    snapshot_dir = where / SNAPSHOTS_DIRNAME / "2026-01-01_00-00-00"
    snapshot_dir.mkdir(parents=True)
    for turn in range(3):
        write_snapshot_scan(snapshot_dir, turn, ScanResult(
            networks=[Network(bssid="aa:aa:aa:aa:aa:aa", ssid=DECOY_SSID, band="5", channel=36,
                              signal_dbm=-50.0, last_seen_boottime_s=100.0 + turn)],
            interface="wlp2s0", source="iw:wlp2s0", scanned_at=f"2026-01-01T00:00:{turn:02d}+00:00",
        ), ["json"])
    write_snapshot_meta(snapshot_dir, SnapshotMeta(
        snapshot_id=snapshot_dir.name, site_id="decoy", area_id="decoy", area_name="SECRET",
        started_at="2026-01-01T00:00:00+00:00", ended_at=None, status="done", abort_reason=None,
        planned_scans=3, warmup_scans=1, scan_count=2, formats=["json"], interface="wlp2s0",
        source_platform="linux", device_label=None,
    ))
    return where


def test_an_area_id_that_names_no_area_is_404_and_reads_nothing(tmp_path):
    root = sites_root()
    outside = _decoy_snapshot(tmp_path / "outside-the-data-home")   # an absolute path
    _decoy_snapshot(root / "x")                                      # "../../x" from <root>/default/areas/
    client = TestClient(_app())
    with client:
        # after the lifespan made the default site: ".." from <root>/default/areas/
        _decoy_snapshot(root / DEFAULT_SITE_ID)
        assert client.post("/api/snapshots", json={"action": "create_area", "name": "Salon"}).status_code == 200
        for area_id in (str(outside), "..", "../../x", "no-such-area", "salon/../salon", "/", ""):
            response = client.get("/api/snapshots/area", params={"area_id": area_id})
            assert response.status_code == 404, (area_id, response.text)
            assert response.json() == {"error": "No area matches that id.", "area_id": area_id}
            assert DECOY_SSID not in response.text and "SECRET" not in response.text
        # the area that exists still answers, with ITS name and nothing of the decoys
        report = client.get("/api/snapshots/area", params={"area_id": "salon"})
        assert report.status_code == 200
        assert report.json()["area_name"] == "Salon" and report.json()["aps"] == []
        assert DECOY_SSID not in report.text


def test_a_decoy_under_a_real_site_is_not_an_area_either(tmp_path):
    """<root>/default/snapshots/<id> is a snapshot where no area is; the
    default site's own ``..``-shaped reading of it used to list its APs."""
    with TestClient(_app()) as client:
        _decoy_snapshot(sites_root() / DEFAULT_SITE_ID)
        listing = client.get("/api/snapshots").json()
        assert all(a["area_id"] != ".." for a in listing["areas"])
        assert client.get("/api/snapshots/area", params={"area_id": ".."}).status_code == 404
