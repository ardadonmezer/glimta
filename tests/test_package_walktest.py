"""The package of a walk-test: what is in it, what is not, and what gives none.
tests/package_check.py reads each one by the format's rules."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

import package_records as records
from package_check import check, unpack
from glimta.core import package, package_samples, snapshots, walktests
from glimta.core.package import FIELDS, PackageRefused, walktest_package
from glimta.core.scan_schema import fits_import
from glimta.core.platform import PLATFORM
from glimta.core.scanner.mock import MockScanner
from glimta.web.run_errors import RUN_ERROR_CODES
from test_package import MARK, _mark_scan, _nothing_marked, change, change_scan, refused


def made(folder: Path, **kwargs) -> bytes:
    return walktest_package(*records.walktest_ids(folder), **kwargs).data


def read(folder: Path, **kwargs) -> dict:
    return check(made(folder, **kwargs), writer=True)


def meta_of(folder: Path) -> dict:
    return read(folder)["manifest"]["meta"]


def areas_of(folder: Path) -> list[Path]:
    planned = json.loads((folder / walktests.WALKTEST_META_NAME).read_text(encoding="utf-8"))["planned_areas"]
    return [folder / area for area in planned]


# --- what is in it -----------------------------------------------------------


def test_a_walktest():
    folder = records.walktest()
    whole = walktest_package(*records.walktest_ids(folder))
    assert whole.filename == "glimta-walktest-20260110T090000Z.zip"
    got = check(whole.data, writer=True)
    manifest = got["manifest"]
    assert list(manifest) == ["kind", "bundle_version", "source_platform", "producer", "meta", "files"]
    assert (manifest["kind"], manifest["bundle_version"], manifest["source_platform"]) == ("walktest", 1, "linux")
    meta = manifest["meta"]
    first, second, third = meta.pop("areas")
    assert meta == {
        "site": {"id": "site-1", "name": "Sample Site"}, "started_at": "2026-01-10T09:00:00+00:00",
        "ended_at": "2026-01-10T09:01:00+00:00", "state": "completed", "end_code": None, "area_cap_s": 1200.0,
        "sample_interval_s": 1.0, "last_heard_basis": "heard"}
    assert first == {
        "area": {"id": "area-1", "name": "Sample Area A"}, "state": "completed", "capture_mode": "single",
        "started_at": "2026-01-10T09:00:00+00:00", "ended_at": "2026-01-10T09:00:10+00:00", "ended_by": "user",
        "samples_file": "area1-samples.json", "unread_samples": 0,
        "closing_scan_file": "area1-scan-00-20260110T090010Z.json", "closing_snapshot": None, "closing_code": None}
    assert (second["area"]["name"], second["ended_by"]) == ("Sample Area B", "ceiling")
    assert third == {"area": {"id": "area-3", "name": "Sample Area C"}, "state": "not_started"}
    assert [len(samples) for samples in got["samples"].values()] == [10, 8] and len(got["scans"]) == 2
    assert all(fits_import(scan) for scan in got["scans"].values())


def test_the_samples_are_in_order_with_the_time_of_each():
    first, second = read(records.walktest())["samples"].values()
    assert [sample["at"] for sample in first][:2] == ["2026-01-10T09:00:00.000+00:00", "2026-01-10T09:00:01.000+00:00"]
    assert [sample["association"] for sample in first] == [1, 1, 1, 1, None, 2, 2, 2, 2, 2]
    assert [sample["association"] for sample in second] == [1, 1, 1, 2, 2, None, 3, 3]
    assert first[0] == {
        "at": "2026-01-10T09:00:00.000+00:00", "connected": True, "association": 1, "bssid": records.address(0x11),
        "ssid": "example-home", "freq_mhz": 5180, "signal_dbm": -55.0, "signal_avg_dbm": -56.0,
        "tx_bitrate_mbps": 1200.9, "rx_bitrate_mbps": 960.7, "tx_mcs": 11, "rx_mcs": 9, "tx_retries": 0,
        "tx_failed": 0, "beacon_loss": 0}
    assert (first[-1]["signal_dbm"], first[-1]["rx_mark"], first[-1]["retry_counter"]) == (None, "approximate", 41)
    assert second[3]["ssid"] is None and second[3]["hidden"] is True
    assert second[5] == {**dict.fromkeys(first[0]), "at": "2026-01-10T09:00:35.000+00:00", "connected": False,
                         "during_scan": True}
    assert second[6]["bssid"] is None and second[6]["mld_address"] == records.address(0x20)
    assert second[6]["link_freqs_mhz"] == [6135, None]


def test_closed_with_a_snapshot():
    got = read(records.walktest(capture_mode="snapshot"))
    first = got["manifest"]["meta"]["areas"][0]
    assert (first["closing_scan_file"], first["closing_code"]) == (None, None)
    assert first["closing_snapshot"] == {
        "started_at": "2026-01-10T09:00:10+00:00", "ended_at": "2026-01-10T09:00:15+00:00", "warmup_scans": 1,
        "scan_files": [f"area1-scan-0{n}-20260110T0900{10 + 2 * n}Z.json" for n in range(3)]}
    assert len(got["scans"]) == 6


def test_the_first_hearing_is_zero_and_one_zero_serves_every_scan():
    heard = [network["last_seen_boottime_s"] for scan in read(records.walktest())["scans"].values()
             for network in scan["networks"] if "last_seen_boottime_s" in network]
    assert min(heard) == 0 and max(heard) == pytest.approx(records.WALKED[1] + records.PAUSE + 0.6)


def test_without_the_surroundings_nothing_is_missing():
    got = read(records.walktest(environment_scan=False))
    first, meta = got["manifest"]["meta"]["areas"][0], got["manifest"]["meta"]
    assert (first["closing_scan_file"], first["closing_snapshot"], first["closing_code"]) == (None, None, None)
    assert got["scans"] == {} and "last_heard_basis" not in meta
    assert got["manifest"]["source_platform"] == PLATFORM  # no scan says another


def test_the_same_record_gives_the_same_bytes_and_nothing_on_disk_changes():
    folder = records.walktest(capture_mode="snapshot")

    def state():
        return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in snapshots.sites_root().rglob("*") if p.is_file()}

    before = state()
    assert made(folder) == made(folder)
    assert state() == before


def test_one_the_mock_scanner_walked():
    """Through the runner itself, from the first sample to the package."""
    from fastapi.testclient import TestClient

    from glimta.web.app import create_app

    app = create_app(MockScanner())
    with TestClient(app) as client:
        ids = [client.post("/api/snapshots", json={"action": "create_area", "name": name}).json()["area_id"]
               for name in ("Sample Area A", "Sample Area B")]
        assert client.post("/api/walktests/run", json={
            "area_ids": ids, "ceiling_s": 60.0, "environment_scan": True, "capture_mode": "single"}).status_code == 200
        run = app.state.walktest._session
        _until(lambda: run.current_area_sample_count >= 2)
        client.post("/api/walktests/area/done")
        _until(lambda: run.phase == "awaiting_next")
        assert client.post("/api/walktests/finish").status_code == 200
        run.join(10)
    got = check(walktest_package(run.meta.site_id, run.meta.walktest_id).data, writer=True)
    first, second = got["manifest"]["meta"]["areas"]
    assert (first["state"], first["ended_by"], second["state"]) == ("completed", "user", "not_started")
    assert len(got["samples"]["area1-samples.json"]) >= 2 and len(got["scans"]) == 1
    assert got["manifest"]["meta"]["state"] == "completed"


def _until(true, seconds: float = 20) -> None:
    end = time.monotonic() + seconds
    while not true():
        assert time.monotonic() < end
        time.sleep(0.02)


# --- how it ended --------------------------------------------------------------


@pytest.mark.parametrize("said, state, code", [
    (dict(status="done"), "completed", None),
    (dict(status="aborted", abort_reason="user_stop"), "stopped", None),
    (dict(status="aborted", abort_reason="interface_lost", last_error_code="scan_failed"), "aborted",
     "interface_lost"),
    (dict(status="aborted", abort_reason="disk_full", last_error_code="disk_full"), "aborted", "disk_full"),
    (dict(status="aborted", abort_reason="internal_error", last_error_code="write_denied"), "aborted", "write_denied"),
    (dict(status="aborted", abort_reason="internal_error"), "aborted", "internal_error"),
    (dict(status="aborted", abort_reason="/home/somebody: no such file"), "aborted", "unknown"),
    (dict(status="aborted"), "aborted", "unknown"),
    (dict(status="running", ended_at=None), "interrupted", None)])
def test_how_a_walktest_ended(said, state, code):
    meta = meta_of(records.walktest(**said))
    assert (meta["state"], meta["end_code"]) == (state, code)
    assert (meta["ended_at"] is None) == (state == "interrupted")


def test_an_area_that_was_left_has_only_its_name():
    folder = records.walktest()
    planned = [area.name for area in areas_of(folder)]
    for left in ("aborted", "running"):
        status = {"status": "aborted", "abort_reason": "user_stop"} if left == "aborted" else {
            "status": "running", "ended_at": None}
        change(folder / walktests.WALKTEST_META_NAME, area_status={planned[0]: "done", planned[1]: left}, **status)
        got = read(folder)
        assert got["manifest"]["meta"]["areas"][1] == {
            "area": {"id": "area-2", "name": "Sample Area B"}, "state": "aborted"}
        assert len(got["samples"]) == 1


def test_the_name_of_an_area_that_is_gone_is_not_known():
    folder = records.walktest()
    site, _ = records.walktest_ids(folder)
    snapshots.delete_area(site, areas_of(folder)[2].name)
    assert meta_of(folder)["areas"][2]["area"] == {"id": "area-3", "name": None}


def test_the_codes_of_an_end_are_the_runners_own():
    assert set(RUN_ERROR_CODES) - {"run_error_legacy"} < set(package.WALKTEST_END_CODES)


@pytest.mark.parametrize("said, code", [
    (dict(scan_error_code="scan_in_progress"), "scan_in_progress"),
    (dict(scan_error=f"{MARK} /home/somebody", scan_error_detail=f"iw {MARK}", scan_error_code="scan_failed"),
     "scan_failed"),
    (dict(scan_error=f"{MARK} /home/somebody/scan_00.json"), "unknown")])
def test_why_an_area_has_no_closing_scan(said, code):
    folder = records.walktest()
    change(areas_of(folder)[0] / walktests.WALKTEST_AREA_META_NAME, **said)
    (areas_of(folder)[0] / "scan_00.json").unlink()
    raw = made(folder)
    first = check(raw, writer=True)["manifest"]["meta"]["areas"][0]
    assert (first["closing_scan_file"], first["closing_code"]) == (None, code)
    assert MARK.encode() not in b"".join(unpack(raw).values())


@pytest.mark.parametrize("damage, code", [
    (lambda path: path.unlink(), "record_missing"), (lambda path: path.write_bytes(b"\xff{"), "record_invalid"),
    (lambda path: change(path, schema_version=99), "record_schema"),
    (lambda path: change(path, networks=7), "record_invalid"),
    (lambda path: change(path, scanned_at="2026-01-10T09:00:00"), "record_invalid")],
    ids=["missing", "not-json", "other-version", "no-scan", "time-without-offset"])
@pytest.mark.parametrize("mode", ["single", "snapshot"])
def test_a_closing_scan_that_cannot_be_read_is_said(mode, damage, code):
    folder = records.walktest(capture_mode=mode)
    where = areas_of(folder)[0]
    if mode == "snapshot":
        where = next((folder.parents[1] / "areas" / where.name / "snapshots").iterdir())
    damage(where / "scan_00.json")
    got = read(folder)
    first, second, _ = got["manifest"]["meta"]["areas"]
    assert (first["closing_scan_file"], first["closing_snapshot"], first["closing_code"]) == (None, None, code)
    assert second["closing_code"] is None and len(got["samples"]) == 2


def test_a_closing_snapshot_that_was_deleted_is_missing():
    folder = records.walktest(capture_mode="snapshot")
    site, _ = records.walktest_ids(folder)
    held = folder.parents[1] / "areas" / areas_of(folder)[0].name / "snapshots"
    snapshots.delete_snapshot_dir(next(held.iterdir()))
    assert meta_of(folder)["areas"][0]["closing_code"] == "record_missing"
    snapshots.delete_area(site, areas_of(folder)[1].name)
    assert [area.get("closing_code") for area in meta_of(folder)["areas"]] == ["record_missing", "record_missing", None]


def test_samples_that_cannot_be_read_are_counted():
    folder = records.walktest()
    path = areas_of(folder)[0] / walktests.SAMPLES_NAME
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[2] = "{"
    lines[3] = json.dumps({**json.loads(lines[3]), "at_utc": "then"})
    lines[5] = json.dumps({**json.loads(lines[5]), "bssid": "nowhere"})
    path.write_text("\n".join(lines) + '\n{"at_utc"', encoding="utf-8")
    got = read(folder)
    assert got["manifest"]["meta"]["areas"][0]["unread_samples"] == 4
    assert len(got["samples"]["area1-samples.json"]) == 7


# --- what never is -----------------------------------------------------------


#: What a package carries of the records' own files, by the key it is stored under.
CARRIED = {
    walktests.WALKTEST_META_NAME: {"schema_version", "started_at", "ended_at", "status", "planned_areas", "area_status",
                                   "capture_mode", "duration_cap_s", "environment_scan"},
    walktests.WALKTEST_AREA_META_NAME: {"schema_version", "area_name", "started_at", "ended_at", "ended_by",
                                        "snapshot_id"},
}


def test_no_other_field_leaves():
    folder = records.walktest("Quiet House", ("Long Corridor", "Back Room", "Attic Stairs"))
    connection = {"bssid": MARK, "from_utc": MARK, "to_utc": MARK}
    for path in (folder / walktests.WALKTEST_META_NAME,
                 *(area / walktests.WALKTEST_AREA_META_NAME for area in areas_of(folder)[:2])):
        data = json.loads(path.read_text(encoding="utf-8"))
        shaped = {"connection_segments": [connection], "sample_count": 987654321}
        others = data.keys() - CARRIED[path.name] - {"scan_error", "scan_error_code"}
        change(path, **{key: shaped.get(key, f"{MARK}-{key}") for key in others}, user=f"{MARK}-user")
    for area in areas_of(folder)[:2]:
        change_scan(area / "scan_00.json", _mark_scan)
        path = area / walktests.SAMPLES_NAME
        lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        path.write_text("".join(json.dumps({**line, "rx_bytes": 987654321, "tx_bytes": 987654321,
                                            "later": f"{MARK}-later"}) + "\n" for line in lines), encoding="utf-8")
    site, walktest = records.walktest_ids(folder)
    raw = made(folder)
    _nothing_marked(raw, site, walktest, *(area.name for area in areas_of(folder)), str(folder.parents[2]))
    # How long the machine had been running, whole or as each connection's own time.
    for text in unpack(raw).values():
        for begun in (0, 5, 33, 36):
            assert str(int(records.UP) + begun).encode() not in text
    assert check(raw, writer=True)["manifest"]["meta"]["areas"][0]["area"]["name"] == "Long Corridor"


def test_the_marks_would_be_found(monkeypatch):
    monkeypatch.setitem(package.FIELDS, "scan", (*FIELDS["scan"], "interface"))
    with pytest.raises(AssertionError):
        _nothing_marked(made(records.walktest()))


def test_every_object_is_in_the_table():
    single, snapshot = records.walktest(), records.walktest("Other Site", capture_mode="snapshot")
    for folder in (single, snapshot):
        got = read(folder)
        manifest, meta = got["manifest"], got["manifest"]["meta"]
        pairs = [("walktest", manifest), ("walktest meta", meta), ("place", meta["site"]),
                 *(("walked area", area) for area in meta["areas"]), *(("place", a["area"]) for a in meta["areas"]),
                 *(("closing snapshot", a["closing_snapshot"]) for a in meta["areas"] if a.get("closing_snapshot")),
                 *(("sample", sample) for held in got["samples"].values() for sample in held),
                 *(("scan", scan) for scan in got["scans"].values())]
        for kind, held in pairs:
            assert held.keys() <= set(FIELDS[kind]), kind
    assert not {"at_utc", "associated_at_boottime_s", "rx_bytes", "tx_bytes"} & set(FIELDS["sample"])


# --- what gives none ---------------------------------------------------------


@pytest.mark.parametrize("field, value, code", [
    ("started_at", "soon", "record_invalid"), ("ended_at", None, "record_invalid"), ("status", "?", "record_invalid"),
    ("capture_mode", "other", "record_invalid"), ("duration_cap_s", 0, "record_invalid"),
    ("duration_cap_s", 1e12, "record_invalid"), ("planned_areas", 7, "record_missing_field"),
    ("planned_areas", ["a"] * 101, "package_too_large"), ("schema_version", 9, "record_schema"),
    ("planned_areas", [], "no_readable_scan")])
def test_a_walktest_that_says_something_impossible(field, value, code):
    folder = records.walktest()
    change(folder / walktests.WALKTEST_META_NAME, **{field: value})
    assert refused(lambda: made(folder)) == code


def test_an_area_id_is_no_path():
    folder = records.walktest()
    change(folder / walktests.WALKTEST_META_NAME, planned_areas=["../../areas"], area_status={"../../areas": "done"})
    assert refused(lambda: made(folder)) == "record_invalid"


def test_an_area_or_a_site_that_cannot_be_read():
    folder = records.walktest()
    (areas_of(folder)[0] / walktests.WALKTEST_AREA_META_NAME).write_text("{", encoding="utf-8")
    assert refused(lambda: made(folder)) == "record_not_json"
    other = records.walktest("Other Site")
    (other.parents[1] / snapshots.SITE_META_NAME).unlink()
    assert refused(lambda: made(other)) == "record_missing"


def test_nothing_recorded_gives_no_package():
    folder = records.walktest(done=0, status="aborted", abort_reason="user_stop")
    assert refused(lambda: made(folder)) == "no_readable_scan"


def test_one_that_is_still_recorded():
    folder = records.walktest(status="running", ended_at=None)
    assert refused(lambda: made(folder, live_walktest_id=folder.name)) == "record_running"


@pytest.mark.parametrize("name", ["", ".", "..", "../walktests", "a/b", "/etc", "nothing-there"])
def test_an_id_that_names_no_record(name):
    folder = records.walktest()
    with pytest.raises(walktests.UnknownWalktest):
        walktest_package(records.walktest_ids(folder)[0], name)
    with pytest.raises(snapshots.UnknownSite):
        walktest_package("../sites", folder.name)


# --- the limits --------------------------------------------------------------


def _many(count: int, **said) -> list[walktests.WalkSample]:
    return [records.sample(second, **said) for second in range(count)]


def test_the_most_samples_an_area_may_have(monkeypatch):
    monkeypatch.setattr(package, "MAX_SAMPLES", 10)
    assert len(read(records.walktest())["samples"]["area1-samples.json"]) == 10
    monkeypatch.setattr(package, "MAX_SAMPLES", 9)
    assert refused(lambda: made(records.walktest("Other Site"))) == "package_too_large"


@pytest.mark.parametrize("limit, value", [
    ("MAX_FILES", 4), ("MAX_FILE_BYTES", 900), ("MAX_TOTAL_BYTES", 9000), ("MAX_RECORDS", 7),
    ("MAX_PACKAGE_BYTES", 2000), ("MAX_ALL_SAMPLES", 17), ("MAX_AREAS", 2)])
def test_beyond_a_limit_there_is_no_package(monkeypatch, limit, value):
    folder = records.walktest()
    assert len(read(folder)["samples"]) == 2
    monkeypatch.setattr(package, limit, value)
    assert refused(lambda: made(folder)) == "package_too_large"


def test_the_largest_walktest_the_page_allows_fits():
    """Ten areas of an hour, each over several links, closed with a snapshot."""
    names = tuple(f"Area {number}" for number in range(10))
    folder = records.walktest(areas=names, samples=[_many(3600, **records.LINKS)] * 10, done=10,
                              capture_mode="snapshot", duration_cap_s=3600.0)
    got = read(folder)
    assert sum(len(samples) for samples in got["samples"].values()) == 36_000


def test_the_limits_are_those_of_the_format():
    assert (package_samples.MAX_SAMPLES, package.MAX_ALL_SAMPLES, package.MAX_AREAS) == (20_000, 50_000, 100)
