"""A record file that is JSON of another shape than its record is a broken
entry like any unreadable one: the listing keeps every other entry and no
request answers 500 (glimta.core.record_codes, glimta.core.walktests)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from glimta.core import hedy_store, recording, snapshots, walktests
from glimta.core.models.link import Link
from glimta.core.record_codes import wrong_field
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

AT = "2026-08-31T12:00:00+00:00"


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as c:
        yield c


# --- samples.jsonl -----------------------------------------------------------


def _area(tmp_path):
    area = walktests.create_walktest_area_dir(tmp_path / "run", "kitchen")
    for _ in range(2):
        walktests.append_walk_sample(area, walktests.build_walk_sample(Link(connected=False), [], at_utc=AT))
    return area, area / walktests.SAMPLES_NAME


@pytest.mark.parametrize("line", [
    b"[]", b"[1, 2]", b"7", b'"text"', b"null", b"true", b"{}", b"{bad", b"", b'{"at_utc": "\xff"}',
    b"[" * 5000, b'{"at_utc": 7, "connected": false}'])
def test_a_line_that_is_no_sample_is_skipped_and_counted(tmp_path, line):
    area, path = _area(tmp_path)
    good = path.read_bytes()
    path.write_bytes(good + line + b"\n" + good)
    read = walktests.read_walk_samples(area)
    assert (len(read.samples), read.bad_line_count, read.truncated) == (4, 1, False)


@pytest.mark.parametrize("field_name, value", [
    ("signal_dbm", "loud"), ("signal_dbm", [1]), ("connected", {"a": 1}), ("link_bssids", 7), ("ssid", ["x"])])
def test_a_sample_with_a_value_of_another_kind_is_a_bad_line(tmp_path, field_name, value):
    area, path = _area(tmp_path)
    first = json.loads(path.read_text(encoding="utf-8").split("\n")[0])
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({**first, field_name: value}) + "\n")
    read = walktests.read_walk_samples(area)
    assert (len(read.samples), read.bad_line_count) == (2, 1)


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\x85"])
def test_a_line_separator_in_a_name_does_not_end_the_line(tmp_path, separator):
    area, path = _area(tmp_path)
    sample = walktests.build_walk_sample(
        Link(connected=True, bssid="02:00:00:00:00:01", ssid=f"a{separator}b"), [], at_utc=AT)
    walktests.append_walk_sample(area, sample)
    read = walktests.read_walk_samples(area)
    assert (read.samples[-1].ssid, len(read.samples), read.bad_line_count) == (f"a{separator}b", 3, 0)


# --- the record files ----------------------------------------------------------


def _session(name: str) -> None:
    folder = recording.scans_root() / name
    folder.mkdir(parents=True)
    recording.write_session_meta(folder, recording.SessionMeta(
        session_id=name, started_at=AT, interval_minutes=5, formats=["json"], status="completed",
        skipped_turns=[recording.SkippedTurn(turn=1, at_utc=AT, reason="x")]))


def _change(path, key: str, value) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    assert key in data
    path.write_text(json.dumps({**data, key: value}), encoding="utf-8")


@pytest.mark.parametrize("key, value", [
    ("skipped_turns", [7]), ("skipped_turns", [[1]]), ("skipped_turns", 7), ("formats", 7), ("formats", [7]),
    ("formats", None), ("scan_count", "many"), ("scan_count", [1]), ("started_at", {"a": 1})])
def test_a_session_of_another_shape_is_broken_and_the_others_are_listed(client, key, value):
    _session("2026-08-31_14-00-00_5min")
    _session("2026-08-31_15-00-00_5min")
    _change(recording.scans_root() / "2026-08-31_14-00-00_5min" / recording.SESSION_META_NAME, key, value)
    listed = {s["session_id"]: s for s in client.get("/api/history").json()["sessions"]}
    assert listed["2026-08-31_15-00-00_5min"]["broken"] is False
    bad = listed["2026-08-31_14-00-00_5min"]
    assert bad["broken"] is True and bad["code"] in ("record_invalid", "record_missing_field")
    assert client.get("/api/hedy/attachables", params={"what": "session"}).status_code == 200


def _site_with_records() -> dict:
    """A site with an area, its snapshot and a walk-test: name -> its file."""
    site = snapshots.create_site("Home")
    area = snapshots.create_area(site.site_id, "Kitchen")
    when = datetime(2026, 8, 31, 14, 0, 0)
    snapshot = snapshots.create_snapshot_dir(site.site_id, area.area_id, when)
    snapshots.write_snapshot_meta(snapshot, snapshots.SnapshotMeta(
        snapshot_id=snapshot.name, site_id=site.site_id, area_id=area.area_id, area_name="Kitchen",
        started_at=AT, ended_at=AT, status="done", abort_reason=None, planned_scans=1, warmup_scans=1,
        scan_count=1, formats=["json"], interface=None, source_platform="linux", device_label=None,
        connection_start=snapshots.ConnectionSnapshot(
            connected=False, bssid=None, ssid=None, band=None, channel=None),
        retries=[snapshots.Retry(1, 1, 1.0, AT)]))
    walk = walktests.create_walktest_dir(site.site_id, when)
    walktests.write_walktest_meta(walk, walktests.WalktestMeta(
        walktest_id=walk.name, site_id=site.site_id, started_at=AT, ended_at=AT, status="completed",
        interface=None, planned_areas=[area.area_id], area_status={}, capture_mode="single", duration_cap_s=60.0))
    home = snapshots.sites_root() / site.site_id
    return {"site": home / snapshots.SITE_META_NAME,
            "area": home / "areas" / area.area_id / snapshots.AREA_META_NAME,
            "snapshot": snapshot / snapshots.SNAPSHOT_META_NAME,
            "walktest": walk / walktests.WALKTEST_META_NAME}


@pytest.mark.parametrize("which, key, value", [
    ("site", "site_id", 7), ("site", "site_id", None), ("site", "site_name", [1]), ("area", "area_id", 7),
    ("snapshot", "retries", [7]), ("snapshot", "connection_start", [1]), ("snapshot", "connection_start", "x"),
    ("snapshot", "connection_start", {"connected": True, "bssid": [1]}), ("snapshot", "warmup_scans", "x"),
    ("snapshot", "snapshot_id", None), ("snapshot", "origin", "x"), ("snapshot", "formats", 7),
    ("walktest", "planned_areas", [[1]]), ("walktest", "planned_areas", 7), ("walktest", "area_status", ["x"])])
def test_a_record_of_another_shape_answers_no_500(client, which, key, value):
    files = _site_with_records()
    _change(files[which], key, value)
    walk = files["walktest"].parent.name
    for path in ("/api/sites", "/api/snapshots?site_id=home", "/api/snapshots/area?site_id=home&area_id=kitchen",
                 "/api/walktests?site_id=home", f"/api/walktests/{walk}?site_id=home",
                 "/api/hedy/attachables?what=snapshot", "/api/hedy/attachables?what=walktest"):
        assert client.get(path).status_code < 500, path
    assert "default" in [s.get("site_id") for s in client.get("/api/sites").json()["sites"]]


@pytest.mark.parametrize("measurement", [{"q": 1}, {"session_id": 7, "count": 2, "interval_s": 60}, [1], 7])
def test_a_conversation_of_another_shape_is_broken_and_the_others_are_listed(client, measurement):
    good, bad = hedy_store.new("good"), hedy_store.new("bad")
    hedy_store.save(good)
    path = hedy_store.save(bad)
    _change(path, "measurement", measurement)
    listed = {c["id"]: c for c in client.get("/api/hedy/conversations").json()["conversations"]}
    assert listed[good.id]["broken"] is False
    assert (listed[bad.id]["broken"], listed[bad.id]["code"]) == (True, "record_invalid")
    assert client.get(f"/api/hedy/conversations/{bad.id}").status_code < 500


# --- the look at a record's fields -----------------------------------------------


@dataclass
class _Record:
    name: str
    count: int | None
    seconds: float
    words: list[str] = field(default_factory=list)
    later: str = "x"
    states: dict[str, str] = field(default_factory=dict)


@pytest.mark.parametrize("change, wrong", [
    ({}, None), ({"count": None}, None), ({"seconds": 3}, None), ({"later": None}, None),
    ({"name": None}, "name"), ({"name": 7}, "name"), ({"count": "3"}, "count"), ({"seconds": "3"}, "seconds"),
    ({"words": "abc"}, "words"), ({"words": ["a", 7]}, "words"), ({"later": 7}, "later"),
    ({"states": {"a": 7}}, "states")])
def test_the_first_field_of_another_kind_is_named(change, wrong):
    assert wrong_field(_Record(**{"name": "n", "count": 1, "seconds": 1.5, **change})) == wrong
