"""The /api/walktests* routes: HTTP surface only, on top of the already
tested glimta.core.walktests storage layer and glimta.web.walktest_runner
controller. No wizard, no template, no JS.

TestClient, MockScanner - no real radio anywhere in this file, same rule as
test_snapshot_api.py.
"""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import AREAS_DIRNAME, DEFAULT_SITE_ID, sites_root
from glimta.core.walktests import WALKTEST_AREA_META_NAME, walktests_dir
from glimta.web.app import create_app


@pytest.fixture(autouse=True)
def _xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))


def _app(scanner=None):
    return create_app(scanner or MockScanner())


def _wait_until(predicate, timeout=5.0, interval=0.005):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("condition never became true within timeout")


def _create_areas(client, *names):
    ids = []
    for name in names:
        response = client.post("/api/snapshots", json={"action": "create_area", "name": name})
        assert response.status_code == 200
        ids.append(response.json()["area_id"])
    return ids


# --- GET /api/walktests/status: idle is 200, not an error ------------------


def test_status_when_idle_is_200_with_no_active_walktest():
    with TestClient(_app()) as client:
        response = client.get("/api/walktests/status")
    assert response.status_code == 200
    body = response.json()
    assert body["active"] is False
    assert body["walktest"] is None


# --- POST /api/walktests/run: happy path ------------------------------------


def test_run_starts_a_walktest_and_status_reflects_it():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")

        started = client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
        )
        assert started.status_code == 200
        assert started.json()["active"] is True

        session = app.state.walktest._session
        assert session is not None
        _wait_until(lambda: session.current_area_sample_count >= 1)

        status = client.get("/api/walktests/status")
        assert status.status_code == 200
        assert status.json()["active"] is True
        assert status.json()["walktest"]["current_area"] == salon

        stopped = client.post("/api/walktests/stop")
        assert stopped.status_code == 200
        session.join(timeout=5)


# --- POST /api/walktests/area/done, /area/next: happy path -----------------


def test_done_then_next_progresses_through_two_areas_then_finishes():
    app = _app()
    with TestClient(app) as client:
        salon, mutfak = _create_areas(client, "Salon", "Mutfak")

        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon, mutfak], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)

        done = client.post("/api/walktests/area/done")
        assert done.status_code == 200
        _wait_until(lambda: session.meta.area_status.get(salon) == "done")

        nxt = client.post("/api/walktests/area/next")
        assert nxt.status_code == 200
        _wait_until(lambda: session.current_area == mutfak and session.current_area_sample_count >= 1)

        client.post("/api/walktests/area/done")
        session.join(timeout=5)

    meta_path = walktests_dir(DEFAULT_SITE_ID) / session.meta.walktest_id
    from glimta.core.walktests import read_walktest_meta

    meta = read_walktest_meta(meta_path)
    assert meta.status == "done"
    assert meta.area_status == {salon: "done", mutfak: "done"}


# --- rule 1: validation, all before the controller is touched --------------


def test_run_with_unknown_site_id_is_404():
    with TestClient(_app()) as client:
        response = client.post(
            "/api/walktests/run",
            json={"site_id": "hic-yok", "area_ids": ["salon"], "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"},
        )
    assert response.status_code == 404
    assert response.json()["site_id"] == "hic-yok"


def test_run_with_no_areas_is_400():
    with TestClient(_app()) as client:
        response = client.post("/api/walktests/run", json={"area_ids": [], "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"})
    assert response.status_code == 400


def test_run_with_too_many_areas_is_400():
    with TestClient(_app()) as client:
        ids = _create_areas(client, *[f"Oda{i}" for i in range(11)])
        response = client.post(
            "/api/walktests/run", json={"area_ids": ids, "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"}
        )
    assert response.status_code == 400


def test_run_with_duplicate_area_is_400():
    with TestClient(_app()) as client:
        (salon,) = _create_areas(client, "Salon")
        response = client.post(
            "/api/walktests/run",
            json={"area_ids": [salon, salon], "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"},
        )
    assert response.status_code == 400


def test_run_with_an_unknown_area_id_is_400_and_names_it():
    """The task's own rule: "invalid area" alone is not enough - the
    response must name WHICH area_id does not exist."""
    with TestClient(_app()) as client:
        (salon,) = _create_areas(client, "Salon")
        response = client.post(
            "/api/walktests/run",
            json={"area_ids": [salon, "hic-yok"], "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"},
        )
    assert response.status_code == 400
    assert response.json()["area_ids"] == ["hic-yok"]


def test_run_with_missing_ceiling_s_is_400():
    with TestClient(_app()) as client:
        (salon,) = _create_areas(client, "Salon")
        response = client.post("/api/walktests/run", json={"area_ids": [salon], "environment_scan": True, "capture_mode": "single"})
    assert response.status_code == 400


def test_run_with_non_positive_ceiling_s_is_400():
    with TestClient(_app()) as client:
        (salon,) = _create_areas(client, "Salon")
        response = client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 0, "environment_scan": True, "capture_mode": "single"}
        )
    assert response.status_code == 400


def test_run_without_environment_scan_is_400():
    """The wizard always states the mode; the server never guesses it -
    omission is a 400 with a reason, not a silent default."""
    with TestClient(_app()) as client:
        (salon,) = _create_areas(client, "Salon")
        response = client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 60.0}
        )
    assert response.status_code == 400
    assert "environment_scan" in response.json()["problem"]


def test_run_with_environment_scan_false_is_recorded_and_reported():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        started = client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": False, "capture_mode": "single"},
        )
        assert started.status_code == 200
        assert started.json()["walktest"]["environment_scan"] is False
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id
        summary = client.get(f"/api/walktests/{walktest_id}")
        listed = client.get("/api/walktests")
    assert summary.json()["environment_scan"] is False
    assert summary.json()["areas"][0]["scan_error"] is None
    assert not (walktests_dir(DEFAULT_SITE_ID) / walktest_id / salon / "scan_00.json").exists()
    assert listed.json()["walktests"][0]["environment_scan"] is False


def test_run_places_no_upper_bound_on_a_large_ceiling_s():
    """"Ust sinir koyma; kullanici ne isterse" - a huge ceiling_s is
    accepted, not silently clamped."""
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        response = client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 1_000_000.0, "environment_scan": True, "capture_mode": "single"},
        )
        assert response.status_code == 200
        session = app.state.walktest._session
        assert session is not None
        client.post("/api/walktests/stop")
        session.join(timeout=5)


# --- rules 2 and 3: ownership conflicts -------------------------------------


def test_run_is_409_while_a_snapshot_is_running():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        started = client.post(
            "/api/snapshots/run",
            json={"action": "start", "area_id": salon, "formats": ["json"]},
        )
        assert started.status_code == 200

        response = client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"}
        )
        assert response.status_code == 409
        assert response.json()["owner"] == "snapshot"

        session = app.state.snapshot._session
        assert session is not None
        session.join(timeout=5)


def test_run_is_409_while_autoscan_is_running():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        started = client.post(
            "/api/autoscan", json={"action": "start", "interval_minutes": 60, "formats": ["json"]}
        )
        assert started.status_code == 200

        response = client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"}
        )
        assert response.status_code == 409
        assert response.json()["owner"] == "autoscan"


def test_run_is_409_while_a_walktest_is_already_running():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        first = client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"}
        )
        assert first.status_code == 200

        second = client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"}
        )
        assert second.status_code == 409
        assert second.json()["owner"] == "walktest"

        session = app.state.walktest._session
        client.post("/api/walktests/stop")
        session.join(timeout=5)


# --- rule 4: no active walk-test ---------------------------------------


def test_area_done_while_idle_is_409():
    with TestClient(_app()) as client:
        response = client.post("/api/walktests/area/done")
    assert response.status_code == 409


def test_area_next_while_idle_is_409():
    with TestClient(_app()) as client:
        response = client.post("/api/walktests/area/next")
    assert response.status_code == 409


def test_stop_while_idle_is_409():
    with TestClient(_app()) as client:
        response = client.post("/api/walktests/stop")
    assert response.status_code == 409


# --- the result table's derived columns ------------------------------------


def test_duration_s_helper():
    from glimta.web.app import _duration_s

    assert _duration_s("2026-09-15T10:00:00+00:00", "2026-09-15T10:02:30+00:00") == 150.0
    assert _duration_s("2026-09-15T10:00:00+00:00", None) is None
    # area-meta.json checks no timestamp's form: a hand-edited one is an
    # unknown duration, not a 500 for the whole walk-test.
    assert _duration_s("yesterday", "2026-09-15T10:02:30+00:00") is None
    assert _duration_s("2026-09-15T10:00:00+00:00", 1757930550) is None


def test_a_done_area_row_carries_the_report_groups():
    """The numbers come from glimta.core.walktest_report, nested under
    `report`; the result table's own three keys (networks / events /
    duration_s) stay as thin views of it."""
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 3)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        summary = client.get(f"/api/walktests/{session.meta.walktest_id}")
    row = summary.json()["areas"][0]
    assert row["truncated"] is False
    report = row["report"]
    assert set(report) >= {"connection", "signal", "rate", "reliability", "events", "signal_series"}
    assert report["connection"]["connected_ratio"] == 1.0
    assert len(report["connection"]["networks"]) == 1
    assert report["connection"]["networks"][0]["bssid"] == "04:d9:f5:83:7a:50"  # ax56-link-ht-2.4ghz.txt
    assert report["connection"]["networks"][0]["channel"] == 6                  # 2437 MHz
    assert report["events"] == []
    assert report["signal_series"]["sample_count"] == row["sample_count"]
    assert report["reliability"]["reassociations"] == 0
    # the closing scan is on the same card as the link, so the group is there
    assert report["surroundings"]["heard"] > 0
    # the table's own keys, now views of the report
    assert row["networks"] == ["bvj"]
    assert row["events"] == {"drops": 0, "roams": 0, "reconnects": 0, "link_changes": 0}


def test_a_mock_walktest_runs_end_to_end_like_a_real_card():
    """One consistent mock world: the link, station dump and scan defaults
    are the same dongle, so a --mock walk-test produces everything a real
    one does - a closing scan on disk, no scan_error, a signal mean, the
    station's rates and retries, and neighbours on the connected channel."""
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id
        summary = client.get(f"/api/walktests/{walktest_id}").json()
    row = summary["areas"][0]
    assert (walktests_dir(DEFAULT_SITE_ID) / walktest_id / salon / "scan_00.json").exists()
    assert row["scan_error"] is None
    report = row["report"]
    assert report["signal"]["mean_dbm"] is not None
    assert report["signal"]["min_dbm"] == report["signal"]["max_dbm"]  # one recording, no jitter
    # the station dump's rates, not the link's: 48.7 tx / 144.1 rx MBit/s
    assert (report["rate"]["tx_mbit_mean"], report["rate"]["rx_mbit_mean"]) == (48.7, 144.1)
    assert (report["rate"]["tx_mcs_max"], report["rate"]["rx_mcs_max"]) == (4, 0)
    sur = report["surroundings"]
    assert sur["heard"] > 0 and sur["same_channel_count"] >= 1
    assert sur["connected_channel"] == 6
    assert any(n["ssid"] is None for n in sur["networks"])                  # a hidden neighbour
    assert any(n["bssid"] == "04:d9:f5:83:7a:50" for n in sur["networks"])  # the AP itself


def test_a_done_area_row_carries_duration_networks_and_events():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        status = client.get("/api/walktests/status").json()["walktest"]
        assert status["duration_cap_s"] == 100.0
        assert status["current_area_elapsed_s"] is not None
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        summary = client.get(f"/api/walktests/{session.meta.walktest_id}")
    row = summary.json()["areas"][0]
    assert row["status"] == "done"  # the result screen branches on it for every row
    assert row["duration_s"] is not None and row["duration_s"] >= 0
    assert row["events"] == {"drops": 0, "roams": 0, "reconnects": 0, "link_changes": 0}
    # MockScanner's link fixture is one association the whole way through.
    assert len(row["networks"]) == 1


# --- delete, rename, counts, and area deletion vs walk-test data -----------


def _finished_walktest(client, app, area_ids, env=False):
    client.post(
        "/api/walktests/run",
        json={"area_ids": area_ids, "ceiling_s": 100.0, "environment_scan": env, "capture_mode": "single"},
    )
    session = app.state.walktest._session
    for area_id in area_ids:
        # BOTH: after /area/next the counter still holds the previous area's
        # count until the thread wakes and resets it (_run_one_area), so a
        # wait on the count alone can pass early and send /area/done before
        # the new area has begun - where the thread's own stale-flag clear
        # drops it, and the area then runs to its ceiling. Seen as an
        # order-dependent failure in the full suite (2026-09-17, -19).
        _wait_until(lambda: session.current_area == area_id and session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        _wait_until(lambda: session.phase == "awaiting_next" or not session.running)
        if session.running:
            client.post("/api/walktests/area/next")
    session.join(timeout=5)
    # A join that timed out would let the test go on with a live thread and
    # fail somewhere unrelated later; say it here instead.
    assert not session.running, "the walk-test did not finish within 5 s"
    return session.meta.walktest_id


def test_delete_walktest_removes_its_directory_then_404s():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        walktest_id = _finished_walktest(client, app, [salon])
        walktest_dir = walktests_dir(DEFAULT_SITE_ID) / walktest_id
        assert walktest_dir.is_dir()

        deleted = client.delete(f"/api/walktests/{walktest_id}")
        assert deleted.status_code == 200
        assert deleted.json() == {"deleted": walktest_id, "site_id": DEFAULT_SITE_ID}
        assert not walktest_dir.exists()

        again = client.delete(f"/api/walktests/{walktest_id}")
        assert again.status_code == 404
        assert again.json()["walktest_id"] == walktest_id
        assert client.get("/api/walktests").json()["walktests"] == []


def test_delete_the_running_walktest_is_409_and_keeps_it():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        started = client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": False, "capture_mode": "single"}
        )
        walktest_id = started.json()["walktest"]["walktest_id"]
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)

        response = client.delete(f"/api/walktests/{walktest_id}")

        client.post("/api/walktests/stop")
        session.join(timeout=5)
    assert response.status_code == 409
    assert response.json()["walktest_id"] == walktest_id
    assert (walktests_dir(DEFAULT_SITE_ID) / walktest_id).is_dir()


def test_walktest_list_without_site_id_spans_every_site_and_names_areas():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        first = _finished_walktest(client, app, [salon])
        client.post("/api/sites", json={"action": "create_site", "name": "Ofis"})
        client.post("/api/snapshots", json={"action": "create_area", "name": "Toplanti", "site_id": "ofis"})
        client.post(
            "/api/walktests/run",
            json={"site_id": "ofis", "area_ids": ["toplanti"], "ceiling_s": 100.0, "environment_scan": False, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        second = session.meta.walktest_id

        everything = client.get("/api/walktests").json()["walktests"]
        only_ofis = client.get("/api/walktests", params={"site_id": "ofis"}).json()["walktests"]
    # Keyed by (site, id): a walktest_id is the local start second, unique
    # only WITHIN a site - two sites can hold a run with the same id.
    by_key = {(w["site_id"], w["walktest_id"]): w for w in everything}
    assert set(by_key) == {(DEFAULT_SITE_ID, first), ("ofis", second)}
    assert by_key[(DEFAULT_SITE_ID, first)]["site_name"] == "Default"
    assert by_key[("ofis", second)]["site_name"] == "Ofis"
    assert by_key[(DEFAULT_SITE_ID, first)]["area_names"] == {salon: "Salon"}
    assert by_key[("ofis", second)]["area_names"] == {"toplanti": "Toplanti"}
    assert [(w["site_id"], w["walktest_id"]) for w in only_ofis] == [("ofis", second)]


def test_deleting_an_area_keeps_the_walktest_that_visited_it_readable():
    """The negative-control target: an area's snapshot folder goes, the
    walk-test's recording of it stays - by id, unnamed."""
    app = _app()
    with TestClient(app) as client:
        salon, mutfak = _create_areas(client, "Salon", "Mutfak")
        walktest_id = _finished_walktest(client, app, [salon, mutfak])

        gone = client.post("/api/snapshots", json={"action": "delete_area", "area_id": mutfak})
        assert gone.status_code == 200

        summary = client.get(f"/api/walktests/{walktest_id}")
        listed = client.get("/api/walktests").json()["walktests"]
    assert summary.status_code == 200
    rows = {a["area_id"]: a for a in summary.json()["areas"]}
    assert rows[mutfak]["status"] == "done" and rows[mutfak]["report"]["connection"]["duration_s"] >= 0
    assert (walktests_dir(DEFAULT_SITE_ID) / walktest_id / mutfak / "samples.jsonl").is_file()
    # the name is no longer resolvable: the list's map simply lacks the id
    assert listed[0]["area_names"] == {salon: "Salon"}
    assert mutfak in listed[0]["planned_areas"]


# --- shutdown join ---------------------------------------------------------


def test_shutdown_hook_stops_a_running_walktest():
    """The lifespan's shutdown stops a walk-test the way it stops an auto-scan
    or a snapshot: leaving the `with` block joins the thread. Without it the
    daemon thread would keep sampling into the next test - or, on a real
    server, die with the process and leave the record saying "running"."""
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": False, "capture_mode": "single"}
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        assert session.running
    # The `with` block exiting fired the lifespan shutdown.
    assert not session.running


def test_shutdown_leaves_an_aborted_record_not_a_running_one():
    """What the record says after a shutdown mid-area: the walk-test is
    "aborted" (reason user_stop - stop() has no other word for it), the
    unfinished area is marked aborted and its directory discarded - the
    same outcome as the user pressing Stop, and unlike a crash, which would
    leave "running" on disk with a half-written samples.jsonl."""
    from glimta.core.walktests import read_walktest_meta

    app = _app()
    with TestClient(app) as client:
        salon, mutfak = _create_areas(client, "Salon", "Mutfak")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon, mutfak], "ceiling_s": 100.0, "environment_scan": False, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        walktest_id = session.meta.walktest_id
    assert not session.running
    walktest_dir = walktests_dir(DEFAULT_SITE_ID) / walktest_id
    meta = read_walktest_meta(walktest_dir)
    assert meta.status == "aborted"
    assert meta.abort_reason == "user_stop"
    assert meta.area_status == {salon: "aborted"}
    assert not (walktest_dir / salon).exists()  # the unfinished area is not kept
    assert not (walktest_dir / mutfak).exists()  # never started


def test_deleting_a_site_removes_its_walktests_too():
    app = _app()
    with TestClient(app) as client:
        client.post("/api/sites", json={"action": "create_site", "name": "Ofis"})
        client.post("/api/snapshots", json={"action": "create_area", "name": "Toplanti", "site_id": "ofis"})
        client.post(
            "/api/walktests/run",
            json={"site_id": "ofis", "area_ids": ["toplanti"], "ceiling_s": 100.0, "environment_scan": False, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        assert walktests_dir("ofis").is_dir()

        before = client.get("/api/sites").json()["sites"]
        gone = client.post("/api/sites", json={"action": "delete_site", "site_id": "ofis"})
        assert gone.status_code == 200
    ofis = next(s for s in before if s["site_id"] == "ofis")
    assert (ofis["area_count"], ofis["snapshot_count"], ofis["walktest_count"]) == (1, 0, 1)
    assert not walktests_dir("ofis").exists()


def test_rename_site_and_area_change_the_name_not_the_id():
    with TestClient(_app()) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post("/api/sites", json={"action": "create_site", "name": "Ofis"})

        site = client.post("/api/sites/rename", json={"site_id": "ofis", "name": "Merkez Ofis"})
        assert site.status_code == 200
        assert (site.json()["site_id"], site.json()["site_name"]) == ("ofis", "Merkez Ofis")
        sites = {s["site_id"]: s for s in client.get("/api/sites").json()["sites"]}
        assert sites["ofis"]["site_name"] == "Merkez Ofis"

        area = client.post("/api/snapshots/area/rename", json={"area_id": salon, "name": "Oturma Odasi"})
        assert area.status_code == 200
        assert (area.json()["area_id"], area.json()["area_name"]) == (salon, "Oturma Odasi")
        areas = {a["area_id"]: a for a in client.get("/api/snapshots").json()["areas"]}
        assert areas[salon]["area_name"] == "Oturma Odasi"

        # a name that slugs to its own id is not a collision with itself
        assert client.post("/api/snapshots/area/rename", json={"area_id": salon, "name": "Salon"}).status_code == 200
        assert client.post("/api/sites/rename", json={"site_id": "ofis", "name": "Ofis"}).status_code == 200


def test_rename_rejections_mirror_create():
    with TestClient(_app()) as client:
        salon, mutfak = _create_areas(client, "Salon", "Mutfak")
        client.post("/api/sites", json={"action": "create_site", "name": "Ofis"})
        assert client.post("/api/sites/rename", json={"site_id": "ofis", "name": "..."}).status_code == 400
        assert client.post("/api/sites/rename", json={"site_id": "ofis", "name": "a" * 81}).status_code == 400
        assert client.post("/api/sites/rename", json={"site_id": "ofis", "name": "Default"}).status_code == 409
        assert client.post("/api/sites/rename", json={"name": "X"}).status_code == 400  # no site_id
        assert client.post("/api/sites/rename", json={"site_id": "hic-yok", "name": "X"}).status_code == 404
        assert client.post("/api/snapshots/area/rename", json={"area_id": salon, "name": ""}).status_code == 400
        assert client.post("/api/snapshots/area/rename", json={"area_id": salon, "name": "Mutfak"}).status_code == 409
        assert client.post("/api/snapshots/area/rename", json={"area_id": "hic-yok", "name": "X"}).status_code == 404
        assert client.post("/api/snapshots/area/rename", json={"name": "X"}).status_code == 400  # no area_id


# --- POST /api/walktests/finish: early finish is "done", not "aborted" -----


def test_finish_while_idle_is_409():
    with TestClient(_app()) as client:
        response = client.post("/api/walktests/finish")
    assert response.status_code == 409


def test_finish_while_sampling_is_409_and_names_the_phase():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post("/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"})
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)

        response = client.post("/api/walktests/finish")

        client.post("/api/walktests/stop")
        session.join(timeout=5)
    assert response.status_code == 409
    assert response.json()["phase"] == "sampling"


def test_finish_between_areas_ends_the_walktest_as_done():
    app = _app()
    with TestClient(app) as client:
        salon, mutfak = _create_areas(client, "Salon", "Mutfak")
        client.post(
            "/api/walktests/run", json={"area_ids": [salon, mutfak], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"}
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        _wait_until(lambda: session.phase == "awaiting_next")

        finished = client.post("/api/walktests/finish")
        assert finished.status_code == 200
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id

        summary = client.get(f"/api/walktests/{walktest_id}")
        status = client.get("/api/walktests/status")
    assert summary.status_code == 200
    body = summary.json()
    assert body["status"] == "done"
    assert body["abort_reason"] is None
    by_id = {a["area_id"]: a for a in body["areas"]}
    assert by_id[salon]["incomplete"] is False
    assert by_id[mutfak] == {"area_id": mutfak, "status": None}  # planned, never started
    assert status.json()["active"] is False
    assert status.json()["walktest"]["last_closed_area"]["area_id"] == salon


# --- GET /api/walktests and /api/walktests/<id> -----------------------------


def test_unknown_walktest_id_is_404():
    with TestClient(_app()) as client:
        response = client.get("/api/walktests/hic-yok")
    assert response.status_code == 404


def test_get_a_walktest_with_a_corrupt_area_meta_is_404():
    """Bulgu 4: the BrokenWalktestAreaMeta -> 404 handler had no test - a
    "done" area whose area-meta.json is not valid JSON must not 500."""
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post("/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"})
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id

        area_meta_path = (
            walktests_dir(DEFAULT_SITE_ID) / walktest_id / salon / WALKTEST_AREA_META_NAME
        )
        area_meta_path.write_text("not json", encoding="utf-8")

        response = client.get(f"/api/walktests/{walktest_id}")
    assert response.status_code == 404


def test_list_is_empty_on_a_fresh_site():
    with TestClient(_app()) as client:
        response = client.get("/api/walktests")
    assert response.status_code == 200
    assert response.json()["walktests"] == []


def test_get_a_completed_walktest_shows_done_areas_read_in_full():
    app = _app()
    with TestClient(app) as client:
        salon, mutfak = _create_areas(client, "Salon", "Mutfak")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon, mutfak], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        _wait_until(lambda: session.meta.area_status.get(salon) == "done")
        client.post("/api/walktests/area/next")
        _wait_until(lambda: session.current_area == mutfak and session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id

        response = client.get(f"/api/walktests/{walktest_id}")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "done"
    by_id = {a["area_id"]: a for a in body["areas"]}
    assert by_id[salon]["incomplete"] is False
    assert by_id[salon]["sample_count"] >= 1
    assert by_id[mutfak]["incomplete"] is False

    listed = client.get("/api/walktests")
    assert listed.status_code == 200
    assert any(w["walktest_id"] == walktest_id for w in listed.json()["walktests"])


def test_get_an_aborted_walktest_does_not_crash_and_hides_aborted_area_data():
    """The task's own required test: a walk-test stopped mid-second-area
    must still be readable through GET, the aborted area shown only by
    status, never a crash trying to read a directory that is gone."""
    app = _app()
    with TestClient(app) as client:
        salon, mutfak = _create_areas(client, "Salon", "Mutfak")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon, mutfak], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        client.post("/api/walktests/area/done")
        _wait_until(lambda: session.meta.area_status.get(salon) == "done")
        client.post("/api/walktests/area/next")
        _wait_until(lambda: session.current_area == mutfak and session.current_area_sample_count >= 1)

        client.post("/api/walktests/stop")
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id

        response = client.get(f"/api/walktests/{walktest_id}")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "aborted"
    by_id = {a["area_id"]: a for a in body["areas"]}
    assert by_id[salon]["incomplete"] is False
    assert by_id[mutfak] == {"area_id": mutfak, "status": "aborted"}


def test_get_a_running_walktest_marks_the_current_area_incomplete():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run", json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"}
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)
        walktest_id = session.meta.walktest_id

        response = client.get(f"/api/walktests/{walktest_id}")

        client.post("/api/walktests/stop")
        session.join(timeout=5)

    assert response.status_code == 200
    areas = {a["area_id"]: a for a in response.json()["areas"]}
    assert areas[salon]["incomplete"] is True
    assert areas[salon]["sample_count"] >= 1


# --- capture_mode -----------------------------------------------------------


def test_run_without_capture_mode_is_400():
    with TestClient(_app()) as client:
        (salon,) = _create_areas(client, "Salon")
        response = client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 60.0, "environment_scan": True},
        )
    assert response.status_code == 400
    assert "capture_mode" in response.json()["problem"]


def test_run_snapshot_mode_without_environment_scan_is_400():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        response = client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 60.0, "environment_scan": False, "capture_mode": "snapshot"},
        )
        assert response.status_code == 400
        assert "environment_scan" in response.json()["problem"]
        assert client.get("/api/walktests/status").json()["active"] is False
        assert app.state.scan_activity.current is None


def test_snapshot_mode_walktest_reports_surroundings_from_the_closing_snapshot():
    """Mock world end to end: the area's closing snapshot is filed under
    the area (the Snapshots screen's own list sees it, with origin), the
    row carries snapshot_id, and surroundings is the snapshot side's own
    table of its N counted scans (the mock ticks boottime per scan, so
    every AP is freshly heard on all 10)."""
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        started = client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "snapshot"},
        )
        assert started.status_code == 200
        assert started.json()["walktest"]["capture_mode"] == "snapshot"
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id
        status = client.get("/api/walktests/status").json()["walktest"]
        summary = client.get(f"/api/walktests/{walktest_id}").json()
        areas = client.get("/api/snapshots").json()["areas"]
    from glimta.core.snapshots import list_snapshots
    from glimta.web.snapshot_runner import PLANNED_SCANS

    assert status["closing_progress"] == {"done": PLANNED_SCANS, "total": PLANNED_SCANS}
    row = summary["areas"][0]
    assert row["snapshot_id"] is not None
    assert row["scan_error"] is None
    assert not (walktests_dir(DEFAULT_SITE_ID) / walktest_id / salon / "scan_00.json").exists()
    sur = row["report"]["surroundings"]
    assert sur["scans"] == PLANNED_SCANS - 1  # counted scans, warmup excluded - meta.scan_count
    assert sur["heard"] == 20
    assert all(n["heard_count"] == PLANNED_SCANS - 1 for n in sur["networks"])
    assert sur["connected_channel"] == 6 and sur["same_channel_count"] >= 1
    assert "surroundings_error" not in row["report"]
    # the Snapshots screen's own view of the area: one more snapshot, N more measurements
    area_entry = next(a for a in areas if a["area_id"] == salon)
    assert (area_entry["snapshot_count"], area_entry["measurement_count"]) == (1, PLANNED_SCANS - 1)
    listed = list_snapshots(DEFAULT_SITE_ID, salon)
    assert [s["snapshot_id"] for s in listed] == [row["snapshot_id"]]
    assert listed[0]["origin"] == {"kind": "walktest", "walktest_id": walktest_id}


def test_the_closing_snapshot_carries_the_connection_through_create_app():
    """The wiring, not the mechanism: create_app hands WalkTestController the
    same _read_connection it gives SnapshotController, so in the mock world
    a snapshot-mode walk-test's closing snapshot records connection_start
    and connection_end - the mock's link recording is an associated card."""
    from glimta.core.snapshots import AREAS_DIRNAME, SNAPSHOTS_DIRNAME, read_snapshot_meta, sites_root

    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "snapshot"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        assert not session.running
        summary = client.get(f"/api/walktests/{session.meta.walktest_id}").json()
        # the direct path's reading of the same mock, for comparison
        direct = client.get("/api/link", params={"interface": session.meta.interface}).json()
    snapshot_id = summary["areas"][0]["snapshot_id"]
    meta = read_snapshot_meta(sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / salon / SNAPSHOTS_DIRNAME / snapshot_id)
    assert meta.connection_start is not None and meta.connection_end is not None
    assert meta.connection_start.connected is True
    assert meta.connection_start.bssid == direct["bssid"]
    assert meta.connection_end.to_dict() == meta.connection_start.to_dict()  # a recording does not roam


def test_single_mode_surroundings_says_one_scan():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        summary = client.get(f"/api/walktests/{session.meta.walktest_id}").json()
    row = summary["areas"][0]
    assert row["snapshot_id"] is None
    sur = row["report"]["surroundings"]
    assert sur["scans"] == 1
    assert sur["heard"] == len(sur["networks"]) > 0
    assert all(n["heard_count"] == 1 for n in sur["networks"])


def test_a_deleted_closing_snapshot_reads_as_a_surroundings_error_not_a_crash():
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "snapshot"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id
        snapshot_id = client.get(f"/api/walktests/{walktest_id}").json()["areas"][0]["snapshot_id"]
        # Deleted from the area's tree (no HTTP delete for a single snapshot
        # exists; the storage function is what one would call) - the
        # walk-test kept no copy, by decision.
        from glimta.core.snapshots import AREAS_DIRNAME, SNAPSHOTS_DIRNAME, delete_snapshot_dir, sites_root

        delete_snapshot_dir(
            sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / salon / SNAPSHOTS_DIRNAME / snapshot_id
        )
        summary = client.get(f"/api/walktests/{walktest_id}")
    assert summary.status_code == 200
    row = summary.json()["areas"][0]
    assert "surroundings" not in row["report"]
    # a code the page words, not a sentence with the id in it
    assert row["report"]["surroundings_error"] == "snapshot_missing"


def test_a_closing_snapshot_with_an_unreadable_scan_file_is_a_coded_surroundings_error_not_a_500():
    """Commit 2906121 took `reason` off SnapshotUnreadable and this path kept
    reading it - an AttributeError, a 500, for a walk-test whose closing
    snapshot had one bad scan file. NEGATIVE CONTROL 4: put `scans.reason`
    back in _closing_snapshot_aps and this fails."""
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "snapshot"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        walktest_id = session.meta.walktest_id
        snapshot_id = client.get(f"/api/walktests/{walktest_id}").json()["areas"][0]["snapshot_id"]
        from glimta.core.snapshots import AREAS_DIRNAME, SNAPSHOTS_DIRNAME, sites_root

        snapshot_dir = sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / salon / SNAPSHOTS_DIRNAME / snapshot_id
        (snapshot_dir / "scan_01.json").write_text("{not json", encoding="utf-8")
        summary = client.get(f"/api/walktests/{walktest_id}")
    assert summary.status_code == 200
    row = summary.json()["areas"][0]
    assert "surroundings" not in row["report"]
    assert row["report"]["surroundings_error"] == "file_not_json"
    assert str(snapshot_dir) not in summary.text and "Errno" not in summary.text


def test_walktest_surroundings_and_the_snapshots_screen_count_the_same_snapshot_the_same_way():
    """Consistency: the walk-test panel's numbers for a closing snapshot
    ARE the Snapshots screen's numbers for that snapshot - heard, scans,
    and every AP's heard_count / signal - because both come from
    snapshot_report's one merge."""
    app = _app()
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        client.post(
            "/api/walktests/run",
            json={"area_ids": [salon], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "snapshot"},
        )
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        client.post("/api/walktests/area/done")
        session.join(timeout=5)
        row = client.get(f"/api/walktests/{session.meta.walktest_id}").json()["areas"][0]
        area = client.get("/api/snapshots/area", params={"area_id": salon}).json()
    from glimta.core.snapshots import list_snapshots

    (listed,) = list_snapshots(DEFAULT_SITE_ID, salon)
    assert listed["snapshot_id"] == row["snapshot_id"]
    sur = row["report"]["surroundings"]
    assert area["included_snapshot_count"] == 1 and area["sources"][0]["snapshot_id"] == row["snapshot_id"]
    assert sur["scans"] == listed["scan_count"] == area["total_scans"]
    assert sur["heard"] == sum(1 for ap in area["aps"] if ap["heard"] > 0)
    assert len(sur["networks"]) == len(area["aps"])
    by_bssid = {ap["bssid"]: ap for ap in area["aps"]}
    for network in sur["networks"]:
        ap = by_bssid[network["bssid"]]
        assert network["heard_count"] == ap["heard"]
        assert network["signal_dbm"] == (None if ap["mean_signal_dbm"] is None else round(ap["mean_signal_dbm"], 1))


def test_a_dotdot_walktest_id_over_http_is_404_and_deletes_nothing():
    """``..`` as the id: never read as ``<site>/walktests/..`` (the site
    directory), never deleted.

    Measured (httpx 0.28, 2026-10-07): the client itself collapses a literal
    ``/api/walktests/..`` to ``/api`` before sending, so that spelling never
    reaches the route; ``%2E%2E`` is sent as written, and Starlette decodes
    it to ``..`` for the path parameter - that is the request the server
    has to refuse, and the one asserted here."""
    app = _app()
    with TestClient(app) as client:
        site_dir = walktests_dir(DEFAULT_SITE_ID).parent
        assert site_dir.is_dir()
        before = sorted(str(p) for p in site_dir.rglob("*"))

        deleted = client.delete("/api/walktests/%2E%2E")
        assert deleted.request.url.raw_path == b"/api/walktests/%2E%2E"  # not collapsed by the client
        assert deleted.status_code == 404, deleted.text
        assert deleted.json()["walktest_id"] == ".."
        assert client.get("/api/walktests/%2E%2E").status_code == 404

        collapsed = client.delete("/api/walktests/..")
        # The client, not the server. Starlette 0.31.1's TestClient (Ubuntu
        # 24.04) joins the path onto base_url, whose dot-segment removal
        # keeps the slash: b"/api/". Later ones send b"/api".
        assert collapsed.request.url.raw_path in (b"/api", b"/api/")

        assert site_dir.is_dir()
        assert sorted(str(p) for p in site_dir.rglob("*")) == before


# --- a running walk-test owns the radio and its site --------------------------


class _CountingScanner(MockScanner):
    """A MockScanner that counts the scans it was asked for."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.scans = 0

    def raw_scan(self, interface):
        self.scans += 1
        return super().raw_scan(interface)


def _running_walktest(client, app, area_id):
    started = client.post(
        "/api/walktests/run",
        json={"area_ids": [area_id], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"},
    )
    assert started.status_code == 200
    session = app.state.walktest._session
    _wait_until(lambda: session.current_area_sample_count >= 1)
    return session


def test_opening_the_page_during_a_walktest_does_not_scan():
    """GET /api/scan?on_open=1 while a walk-test samples answers with the last
    result, without a scan: one `iw scan` drops the association, and the
    walk-test would record that as a real disconnect."""
    scanner = _CountingScanner()
    app = _app(scanner)
    with TestClient(app) as client:
        assert client.get("/api/scan").status_code == 200  # the result the page had
        (salon,) = _create_areas(client, "Salon")
        session = _running_walktest(client, app, salon)
        before = scanner.scans

        response = client.get("/api/scan", params={"on_open": 1})

        assert scanner.scans == before
        assert response.status_code == 200
        assert response.json()["networks"]
        client.post("/api/walktests/stop")
        session.join(timeout=5)


def test_opening_the_page_during_a_walktest_with_no_result_yet_is_202():
    scanner = _CountingScanner()
    app = _app(scanner)
    with TestClient(app) as client:
        (salon,) = _create_areas(client, "Salon")
        session = _running_walktest(client, app, salon)

        response = client.get("/api/scan", params={"on_open": 1})

        assert scanner.scans == 0
        assert response.status_code == 202 and response.json()["pending"] is True
        # what holds the radio, by name - the Live panel's own sentence
        assert response.json()["activity"] == "walktest"
        assert response.json()["error"] == "A walk-test is running. Start auto-scan after it finishes."
        client.post("/api/walktests/stop")
        session.join(timeout=5)


def test_opening_the_page_during_a_snapshot_with_no_result_yet_names_the_snapshot():
    scanner = _CountingScanner()
    app = _app(scanner)
    with TestClient(app) as client:
        assert app.state.scan_activity.acquire("snapshot")
        try:
            response = client.get("/api/scan", params={"on_open": 1})
        finally:
            app.state.scan_activity.release("snapshot")
    assert scanner.scans == 0
    assert response.status_code == 202
    assert response.json() == {"pending": True, "activity": "snapshot",
                               "error": "A snapshot is running. Start auto-scan after it finishes."}


def test_the_page_asks_again_once_the_radio_is_free():
    """The 202 under a snapshot or walk-test is re-asked by the auto-scan
    poll (always running on the Live page) once no activity holds the
    radio - before, only a running auto-scan session ever re-asked. The
    real page and its real renderAutoscan; load() is stubbed to count."""
    from test_web_api import _full_page_js
    setup = (
        "const asked = [];\n"
        "load = (opts) => { asked.push(opts); };\n"
        "const idle = (activity) => ({ active: false, activity, session: null, saved_to: null,"
        " intervals_minutes: [0.5, 1], formats_available: ['json'], planned_max: 24 });\n"
        "scanInFlight = false;\n"
        "pendingAutoscanScan = true;\n"
        "renderAutoscan(idle('walktest'));\n"
        "const whileHeld = asked.length;\n"
        "renderAutoscan(idle(null));\n"
        "const once = asked.slice();\n"
        "renderAutoscan(idle(null));\n"
    )
    out = _full_page_js(setup, "{ whileHeld, once, after: asked.length, pending: pendingAutoscanScan }", 1100)
    assert out == {"whileHeld": 0, "once": [{"onOpen": True}], "after": 1, "pending": False}


def test_the_site_of_a_running_walktest_cannot_be_deleted():
    app = _app()
    with TestClient(app) as client:
        client.post("/api/sites", json={"action": "create_site", "name": "Ev"})
        area = client.post("/api/snapshots", json={"action": "create_area", "name": "Salon", "site_id": "ev"})
        salon = area.json()["area_id"]
        started = client.post(
            "/api/walktests/run",
            json={"site_id": "ev", "area_ids": [salon], "ceiling_s": 100.0,
                  "environment_scan": True, "capture_mode": "single"},
        )
        assert started.status_code == 200, started.json()
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 1)

        response = client.post("/api/sites", json={"action": "delete_site", "site_id": "ev"})

        assert response.status_code == 409
        assert response.json()["owner"] == "walktest"
        assert (sites_root() / "ev").is_dir()
        assert walktests_dir("ev").is_dir()
        client.post("/api/walktests/stop")
        session.join(timeout=5)


def test_an_area_cannot_be_deleted_while_a_walktest_runs():
    app = _app()
    with TestClient(app) as client:
        salon, mutfak = _create_areas(client, "Salon", "Mutfak")
        session = _running_walktest(client, app, salon)

        response = client.post("/api/snapshots", json={"action": "delete_area", "area_id": mutfak})

        assert response.status_code == 409
        assert response.json()["owner"] == "walktest"
        assert (sites_root() / DEFAULT_SITE_ID / AREAS_DIRNAME / mutfak).is_dir()
        client.post("/api/walktests/stop")
        session.join(timeout=5)
