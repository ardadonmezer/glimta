"""GET /api/history/package, /api/snapshots/package and /api/walktests/package:
a package as a download, by the rules of the record downloads beside them."""

from __future__ import annotations

import inspect
import json
import os
import shutil
import time

import pytest
from fastapi.testclient import TestClient

import package_records as records
from package_check import check
from glimta.core import package
from glimta.core.package import session_package, snapshot_package, walktest_package
from glimta.core.scanner.mock import MockScanner
from glimta.i18n import t
from glimta.web import app as web_app
from glimta.web import kept_package
from glimta.web.app import create_app

SESSION = "/api/history/package"
SNAPSHOT = "/api/snapshots/package"
WALKTEST = "/api/walktests/package"


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as c:
        yield c


def _asked(folder) -> dict:
    return dict(zip(("site_id", "area_id", "snapshot_id"), records.ids(folder), strict=True))


def _walked(folder) -> dict:
    return dict(zip(("site_id", "walktest_id"), records.walktest_ids(folder), strict=True))


@pytest.fixture
def every():
    """(path, params, the package) of a session, a snapshot and a walk-test."""
    records.session()
    folder = records.snapshot(measured=2)
    walked = records.walktest("Other Site")
    return [(SESSION, {"session_id": records.SESSION}, session_package(records.SESSION)),
            (SNAPSHOT, _asked(folder), snapshot_package(*records.ids(folder))),
            (WALKTEST, _walked(walked), walktest_package(*records.walktest_ids(walked)))]


def test_a_download(client, every):
    for path, params, made in every:
        answer = client.get(path, params=params)
        assert answer.status_code == 200
        assert answer.content == made.data and check(answer.content, writer=True)
        assert answer.headers["content-type"] == "application/zip"
        assert answer.headers["content-disposition"] == f'attachment; filename="{made.filename}"'
        assert answer.headers["cache-control"] == "no-store"
        assert answer.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_another_website_gets_none(client, every, site):
    for path, params, _made in every:
        answer = client.get(path, params=params, headers={"Sec-Fetch-Site": site})
        assert answer.status_code == 403 and answer.json() == {"error": t("api.cross_site_refused")}


def test_from_the_network_it_is_as_the_records_beside_it(every):
    """With --host another device may look at every record; a package holds
    nothing those answers do not."""
    with TestClient(create_app(MockScanner()), client=("192.168.1.20", 5000)) as lan:
        lan.get("/api/scan")
        beside = [lan.get("/api/export.json"),
                  lan.get("/api/history/scan", params={"ref": f"local:{records.SESSION}/1"})]
        assert {answer.status_code for answer in beside} == {200}
        assert {lan.get(path, params=params).status_code for path, params, _made in every} == {200}


@pytest.mark.parametrize("path, params, error", [
    (SESSION, {"session_id": "nothing"}, "api.history_not_found"),
    (SESSION, {"session_id": "../sites"}, "api.history_not_found"),
    (SESSION, {"session_id": "manual"}, "api.history_not_found"),
    (SNAPSHOT, {"area_id": "nothing", "snapshot_id": "x"}, "api.unknown_area"),
    (SNAPSHOT, {"site_id": "nothing", "area_id": "a", "snapshot_id": "x"}, "api.unknown_site"),
    (WALKTEST, {"walktest_id": "nothing"}, "api.unknown_walktest"),
    (WALKTEST, {"walktest_id": "../areas"}, "api.unknown_walktest"),
    (WALKTEST, {"site_id": "nothing", "walktest_id": "x"}, "api.unknown_site")])
def test_an_unknown_id(client, path, params, error):
    answer = client.get(path, params=params)
    assert answer.status_code == 404 and answer.json()["error"] == t(error)


def test_an_unknown_snapshot_of_a_known_area(client):
    asked = _asked(records.snapshot(measured=2))
    for wrong in ("nothing", "..", "../../area.json"):
        answer = client.get(SNAPSHOT, params={**asked, "snapshot_id": wrong})
        assert answer.status_code == 404 and answer.json()["error"] == t("api.history_not_found")


def test_a_record_that_cannot_be_read(client):
    folder = records.session()
    (folder / "session-meta.json").write_text("{", encoding="utf-8")
    answer = client.get(SESSION, params={"session_id": records.SESSION})
    assert (answer.status_code, answer.json()) == (
        400, {"error": t("web.record_not_json"), "code": "record_not_json"})
    snapshot = records.snapshot(measured=2)
    (snapshot / "scan_01.json").unlink()
    answer = client.get(SNAPSHOT, params=_asked(snapshot))
    assert (answer.status_code, answer.json()) == (
        400, {"error": t("web.snapshots_excluded_file_missing"), "code": "file_missing"})


def test_a_walktest_that_cannot_be_read_or_has_nothing(client):
    folder = records.walktest(done=0, status="aborted", abort_reason="user_stop")
    answer = client.get(WALKTEST, params=_walked(folder))
    assert (answer.status_code, answer.json()) == (
        400, {"error": t("web.package_no_readable_scan"), "code": "no_readable_scan"})
    (folder / "walktest-meta.json").write_text("{", encoding="utf-8")
    assert _sentence(client, WALKTEST, _walked(folder)) == ("record_not_json", t("web.record_not_json"))


def test_a_walktest_that_is_recording(client):
    area = client.post("/api/snapshots", json={"action": "create_area", "name": "Sample Area A"}).json()["area_id"]
    started = client.post("/api/walktests/run", json={
        "area_ids": [area], "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"})
    asked = {key: started.json()["walktest"][key] for key in ("site_id", "walktest_id")}
    answer = client.get(WALKTEST, params=asked)
    session = client.app.state.walktest._session
    client.post("/api/walktests/stop")
    session.join(timeout=5)
    assert (answer.status_code, answer.json()["code"]) == (409, "record_running")


def test_a_package_that_is_too_large(client, monkeypatch):
    records.session()
    monkeypatch.setattr(package, "MAX_PACKAGE_BYTES", 1000)
    answer = client.get(SESSION, params={"session_id": records.SESSION})
    assert (answer.status_code, answer.json()) == (
        400, {"error": t("web.package_too_large"), "code": "package_too_large"})
    assert answer.headers["cache-control"] == "no-store"


def test_a_session_that_is_recording(client):
    started = client.post("/api/autoscan", json={"action": "start", "minutes": 60, "interval_minutes": 60,
                                                 "formats": ["json"]})
    assert started.status_code == 200, started.text
    name = started.json()["session"]["session_id"]
    answer = client.get(SESSION, params={"session_id": name})
    assert (answer.status_code, answer.json()["code"]) == (409, "record_running")
    client.post("/api/autoscan", json={"action": "stop"})
    answer = client.get(SESSION, params={"session_id": name})
    assert answer.status_code == 200
    assert check(answer.content, writer=True)["manifest"]["meta"]["state"] == "stopped"


def test_a_snapshot_a_walk_test_is_taking_is_not_called_interrupted(client):
    asked = _asked(records.snapshot(measured=2, status="running", ended_at=None))
    assert client.get(SNAPSHOT, params=asked).json()["code"] == "interrupted"
    activity = client.app.state.scan_activity
    assert activity.acquire("walktest")
    try:
        answer = client.get(SNAPSHOT, params=asked)
    finally:
        activity.release("walktest")
    assert (answer.status_code, answer.json()["code"]) == (409, "record_running")


def test_a_package_is_built_in_a_worker_thread(client):
    """A route that is no coroutine runs in one, as those beside it do."""
    routes = {route.path: route.endpoint for route in client.app.routes if hasattr(route, "endpoint")}
    for path in (SESSION, SNAPSHOT, WALKTEST, "/api/history/scan"):
        assert not inspect.iscoroutinefunction(routes[path])


def _sentence(client, path, params) -> tuple[str, str]:
    answer = client.get(path, params=params).json()
    return answer["code"], answer["error"]


def test_the_same_code_has_the_sentence_of_its_own_page(client):
    """A record that contradicts itself: a session's record, a snapshot's
    scan file. A session saved as CSV alone has no sentence of its own - the
    one there is speaks of a snapshot."""
    session, snapshot = records.session(scan_count=99), records.snapshot(measured=2)
    (snapshot / "scan_01.json").write_text("{}", encoding="utf-8")
    asked = {"session_id": records.SESSION}
    records.session("other", formats=["csv"])
    meta = session / "session-meta.json"
    meta.write_text(meta.read_text(encoding="utf-8").replace('"interval_minutes": 5', '"interval_minutes": 0'),
                    encoding="utf-8")
    assert _sentence(client, SESSION, asked) == ("record_invalid", t("web.record_invalid"))
    assert _sentence(client, SNAPSHOT, _asked(snapshot)) == (
        "record_invalid", t("web.snapshots_excluded_record_invalid"))
    assert _sentence(client, SESSION, {"session_id": "other"}) == ("no_json", t("web.record_unknown"))


def test_every_code_with_a_sentence_is_one_a_package_can_be_refused_with():
    from glimta.core.record_codes import RECORD_CODES
    from glimta.core.snapshot_report import EXCLUDED_CODES
    own = {package.TOO_LARGE, package.RUNNING, package.NO_SCAN}
    assert own <= set(web_app._SESSION_PACKAGE_REFUSALS) <= {*RECORD_CODES, *own}
    assert own <= set(web_app._SNAPSHOT_PACKAGE_REFUSALS) <= {*RECORD_CODES, *EXCLUDED_CODES, *own}


# --- the package kept between the question and the download ------------------------


@pytest.fixture
def built(monkeypatch):
    """How often a package is built, by its kind."""
    count = {"session": 0, "snapshot": 0, "walktest": 0}
    for kind, build in (("session", session_package), ("snapshot", snapshot_package), ("walktest", walktest_package)):
        def counted(*args, _kind=kind, _build=build, **kwargs):
            count[_kind] += 1
            return _build(*args, **kwargs)
        monkeypatch.setattr(web_app, f"{kind}_package", counted)
    return count


def test_the_question_and_the_download_build_it_once(client, every, built):
    for path, params, made in every:
        for _ in range(2):
            answer = client.get(path, params=params)
            assert answer.status_code == 200 and answer.content == made.data
            assert answer.headers["content-disposition"] == f'attachment; filename="{made.filename}"'
        assert client.app.state.kept_package._kept is None   # given out once, and let go
    assert built == {"session": 1, "snapshot": 1, "walktest": 1}


def _another_scan(folder):
    """The names have the same length: the size of the file is what it was.
    Its time is said to be a second later, for a clock that ticks slowly."""
    scan = folder / "scan_01.json"
    written = scan.stat().st_mtime_ns
    scan.write_text(scan.read_text(encoding="utf-8").replace("example-home", "example-away"), encoding="utf-8")
    os.utime(scan, ns=(written + 10**9, written + 10**9))


def _gone(folder):
    shutil.rmtree(folder)


def _site_renamed(folder):
    site = folder.parents[3] / "site.json"
    site.write_text(site.read_text(encoding="utf-8").replace("Sample Site", "Another Site"), encoding="utf-8")


@pytest.mark.parametrize("kind, change", [("session", _another_scan), ("snapshot", _another_scan),
                                          ("snapshot", _site_renamed), ("session", _gone), ("snapshot", _gone)])
def test_a_record_that_changed_is_built_anew(client, kind, change, built):
    if kind == "session":
        folder, path = records.session(), SESSION
        params = {"session_id": records.SESSION}
    else:
        folder, path = records.snapshot(measured=2), SNAPSHOT
        params = _asked(folder)
    first = client.get(path, params=params)
    assert first.status_code == 200
    change(folder)
    second = client.get(path, params=params)
    if change is _gone:
        assert second.status_code == 404
    else:
        assert second.status_code == 200 and second.content != first.content and built[kind] == 2


def _first_sample_gone(folder, areas, _snapshots):
    path = folder / areas[0] / "samples.jsonl"
    path.write_text(path.read_text(encoding="utf-8").split("\n", 1)[1], encoding="utf-8")


def _area_renamed(folder, areas, _snapshots):
    path = folder.parents[1] / "areas" / areas[2] / "area.json"
    path.write_text(path.read_text(encoding="utf-8").replace("Sample Area C", "Another Area"), encoding="utf-8")


def _closing_scan_changed(_folder, _areas, snapshots):
    _another_scan(snapshots)


def _closing_snapshot_gone(_folder, _areas, snapshots):
    shutil.rmtree(snapshots)


@pytest.mark.parametrize("change", [_first_sample_gone, _area_renamed, _closing_scan_changed, _closing_snapshot_gone])
def test_a_walktest_that_changed_anywhere_is_built_anew(client, change, built):
    folder = records.walktest(capture_mode="snapshot")
    areas = json.loads((folder / "walktest-meta.json").read_text(encoding="utf-8"))["planned_areas"]
    first = client.get(WALKTEST, params=_walked(folder))
    change(folder, areas, next((folder.parents[1] / "areas" / areas[0] / "snapshots").iterdir()))
    second = client.get(WALKTEST, params=_walked(folder))
    assert first.status_code == second.status_code == 200
    assert second.content != first.content and built["walktest"] == 2


def test_one_package_is_kept_and_not_for_long(client, every, built, monkeypatch):
    (session_path, session, _), (snapshot_path, snapshot, made), _walktest = every
    client.get(session_path, params=session)
    client.get(snapshot_path, params=snapshot)   # takes its place
    assert client.app.state.kept_package._kept.package.data == made.data
    monkeypatch.setattr(kept_package, "KEEP_S", 0.05)
    client.app.state.kept_package._kept = None
    client.get(session_path, params=session)
    deadline = time.monotonic() + 10
    while client.app.state.kept_package._kept is not None:   # nobody asks, and it is let go
        assert time.monotonic() < deadline
        time.sleep(0.01)
    client.get(session_path, params=session)
    assert built == {"session": 3, "snapshot": 1, "walktest": 0}


def test_a_refusal_is_not_kept(client, monkeypatch):
    records.session()
    with monkeypatch.context() as small:
        small.setattr(package, "MAX_PACKAGE_BYTES", 1000)
        assert client.get(SESSION, params={"session_id": records.SESSION}).status_code == 400
        assert client.app.state.kept_package._kept is None
    assert client.get(SESSION, params={"session_id": records.SESSION}).status_code == 200


@pytest.mark.parametrize("networks, code", [
    (lambda index, found: [], "all_scans_empty"),
    (lambda index, found: [] if index == 1 else found, "empty_scan_in_snapshot"),
    (lambda index, found: [{k: v for k, v in n.items() if k != "last_seen_boottime_s"} for n in found],
     "missing_last_seen_boottime_s")])
def test_a_finished_snapshot_the_report_leaves_out_has_a_package(client, networks, code):
    """The three codes the page gives a link for (excludedHasPackage)."""
    folder = records.snapshot(measured=2)
    for index in range(3):
        path = folder / f"scan_{index:02d}.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["networks"] = networks(index, [n for n in data["networks"] if "last_seen_boottime_s" in n])
        path.write_text(json.dumps(data), encoding="utf-8")
    asked = _asked(folder)
    report = client.get("/api/snapshots/area", params={key: asked[key] for key in ("site_id", "area_id")}).json()
    assert [item["code"] for item in report["excluded"]] == [code] and report["sources"] == []
    answer = client.get(SNAPSHOT, params=asked)
    assert answer.status_code == 200 and check(answer.content, writer=True)
