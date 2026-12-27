"""Whether a network without a name hid it, in what a walk test and a snapshot
write: only for a connection without a name, and an older file, which has no
such key, does not say."""

from __future__ import annotations

import json

import pytest

from glimta.core import walktest_report
from glimta.core.models import Network, ScanResult
from glimta.core.models.link import Link
from glimta.core.models.station import Station
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshot_report import snapshot_aps
from glimta.core.snapshots import ConnectionSnapshot, SnapshotMeta, read_snapshot_meta, write_snapshot_meta
from glimta.core.walktests import SAMPLES_NAME, WalkSample, append_walk_sample, build_walk_sample, read_walk_samples
from glimta.web.app import create_app
from scanner_seam import bssid

OFF = Link(connected=False)
CASES = [pytest.param(None, True, True, id="hidden"), pytest.param(None, False, False, id="no name"),
         pytest.param("example", False, None, id="named"), pytest.param("caf\\xe9", False, None, id="not UTF-8")]


def link(ssid, hidden) -> Link:
    return Link(connected=True, bssid=bssid(1), ssid=ssid, hidden=hidden, freq_mhz=2412, band="2.4", channel=1)


def meta(connection) -> SnapshotMeta:
    return SnapshotMeta(
        snapshot_id="s", site_id="home", area_id="room", area_name="Room", started_at="2026-01-01T10:00:00+00:00",
        ended_at=None, status="done", abort_reason=None, planned_scans=1, warmup_scans=0, scan_count=1,
        formats=["json"], interface="wlan0", source_platform="linux", device_label=None, connection_start=connection)


@pytest.mark.parametrize("ssid, hidden, kept", CASES)
@pytest.mark.parametrize("stations", [[], [Station(mac=bssid(1), signal_dbm=-60.0)]], ids=["no station", "station"])
def test_a_sample_says_it_only_without_a_name(tmp_path, ssid, hidden, kept, stations):
    sample = build_walk_sample(link(ssid, hidden), stations)
    append_walk_sample(tmp_path, sample)
    append_walk_sample(tmp_path, build_walk_sample(OFF, stations))
    lines = [json.loads(line) for line in (tmp_path / SAMPLES_NAME).read_text(encoding="utf-8").splitlines()]
    assert [line.get("hidden", "no key") for line in lines] == ["no key" if kept is None else kept, "no key"]
    read = read_walk_samples(tmp_path).samples
    assert read[0] == sample and [s.hidden for s in read] == [kept, None]


def test_a_sample_line_of_an_older_file_does_not_say_it(tmp_path):
    line = build_walk_sample(link(None, True), []).to_dict()
    del line["hidden"]
    (tmp_path / SAMPLES_NAME).write_text(json.dumps(line) + "\n", encoding="utf-8")
    (read,) = read_walk_samples(tmp_path).samples
    assert (read.ssid, read.hidden) == (None, None) and read.to_dict() == line


@pytest.mark.parametrize("ssid, hidden, kept", CASES)
def test_the_connection_of_a_snapshot_says_it_only_without_a_name(tmp_path, ssid, hidden, kept):
    class Scanner(MockScanner):
        def link(self, interface=None):
            return link(ssid, hidden)

    connection = create_app(Scanner()).state.snapshot._connection_reader(None)
    assert connection == ConnectionSnapshot(True, bssid(1), ssid, "2.4", 1, hidden=kept)
    write_snapshot_meta(tmp_path, meta(connection))
    (path,) = tmp_path.glob("*.json")
    assert json.loads(path.read_text(encoding="utf-8"))["connection_start"].get("hidden") is kept
    assert ("hidden" in connection.to_dict()) == (kept is not None)
    assert read_snapshot_meta(tmp_path).connection_start == connection


def test_a_snapshot_without_a_connection_has_no_such_key():
    class Scanner(MockScanner):
        def link(self, interface=None):
            return OFF

    connection = create_app(Scanner()).state.snapshot._connection_reader(None)
    assert connection.connected is False and "hidden" not in connection.to_dict()


def test_the_connection_of_an_older_snapshot_does_not_say_it():
    stored = {"connected": True, "bssid": bssid(1), "ssid": None, "band": "2.4", "channel": 1}
    read = ConnectionSnapshot.from_dict(stored)
    assert read.hidden is None and read.to_dict() == stored


@pytest.mark.parametrize("ssid, hidden, kept", CASES)
def test_the_rows_of_a_walk_report_say_it_only_without_a_name(ssid, hidden, kept):
    networks = [Network(bssid=bssid(1), ssid=ssid, hidden=hidden, band="2.4", channel=1, last_seen_boottime_s=9.0)]
    scans = [ScanResult(networks=networks, scanned_at=f"2026-01-01T10:00:0{i}+00:00") for i in range(2)]
    samples = [build_walk_sample(link(ssid, hidden), [], at_utc="2026-01-01T10:00:00+00:00")]
    one = walktest_report.area_report(samples, scan_networks=networks)
    several = walktest_report.area_report(samples, snapshot_aps=snapshot_aps(scans, "s"))
    for row in (one["connection"]["networks"][0], one["surroundings"]["networks"][0],
                several["surroundings"]["networks"][0]):
        assert row.get("hidden", "no key") == ("no key" if kept is None else kept)


def test_the_row_of_an_older_walk_does_not_say_it():
    sample = WalkSample.from_dict({**build_walk_sample(link(None, True), [], at_utc="2026-01-01T10:00:00+00:00").to_dict(),
                                   "hidden": None})
    assert "hidden" not in walktest_report.area_report([sample])["connection"]["networks"][0]
