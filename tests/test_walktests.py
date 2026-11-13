"""Walk-test storage layer: the tree, samples.jsonl, and the two derived
views (counter deltas, connection segments) that are read back FROM the raw
samples rather than stored separately.

No runner, no HTTP endpoint, no screen reads any of this yet - these tests
exercise the storage functions directly, the same way tests/test_snapshots.py
exercises snapshots.py without glimta.web in the picture.
"""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from glimta.core.models.link import Bitrate, Link
from glimta.core.models.station import Station
from glimta.core.snapshots import UnknownSite, create_area, create_site, sites_root
from glimta.core.walktests import (
    CAPTURE_MODES,
    ENDED_BY_VALUES,
    SAMPLES_NAME,
    WALKTEST_AREA_META_NAME,
    WALKTEST_META_NAME,
    WALKTEST_STATUSES,
    WALKTESTS_DIRNAME,
    BrokenWalktestAreaMeta,
    BrokenWalktestMeta,
    ConnectionSegment,
    UnknownWalktest,
    SamplesRead,
    WalkSample,
    WalktestAreaMeta,
    WalktestMeta,
    append_walk_sample,
    build_walk_sample,
    compute_sample_deltas,
    create_walktest_area_dir,
    create_walktest_dir,
    delete_walktest,
    delete_walktest_area_dir,
    delete_walktest_dir,
    derive_connection_segments,
    list_walktests,
    read_walk_samples,
    read_walktest_area_meta,
    read_walktest_meta,
    readable_area_ids,
    walktest_path,
    write_walktest_area_meta,
    write_walktest_meta,
)


def _sample(**overrides) -> WalkSample:
    base = dict(
        at_utc="2026-09-15T10:00:00+00:00",
        connected=True,
        bssid="04:d9:f5:a5:cb:81",
        signal_dbm=-55.0,
        signal_avg_dbm=-58.0,
        tx_bitrate_mbps=433.3,
        rx_bitrate_mbps=866.7,
        tx_retries=10,
        tx_failed=1,
        beacon_loss=0,
        rx_bytes=1000,
        tx_bytes=500,
        associated_at_boottime_s=100.0,
    )
    base.update(overrides)
    return WalkSample(**base)


def _walktest_meta(**overrides) -> WalktestMeta:
    base = dict(
        walktest_id="2026-09-15_10-00-00",
        site_id="ev",
        started_at="2026-09-15T10:00:00+00:00",
        ended_at=None,
        status="running",
        interface="wlp2s0",
        planned_areas=["salon", "mutfak"],
        area_status={},
        capture_mode="single",
        duration_cap_s=600.0,
    )
    base.update(overrides)
    return WalktestMeta(**base)


def _area_meta(**overrides) -> WalktestAreaMeta:
    base = dict(
        area_id="salon",
        area_name="Salon",
        site_id="ev",
        started_at="2026-09-15T10:00:00+00:00",
        ended_at=None,
        sample_count=0,
        ended_by=None,
        connection_segments=[],
    )
    base.update(overrides)
    return WalktestAreaMeta(**base)


# --- directory tree ----------------------------------------------------


def test_create_walktest_dir_layout(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    assert walktest_dir == tmp_path / "ev" / WALKTESTS_DIRNAME / "2026-09-15_10-00-00"
    assert walktest_dir.is_dir()


def test_create_walktest_dir_collision_gets_a_suffix(tmp_path):
    create_site("Ev", root=tmp_path)
    started = datetime(2026, 9, 15, 10, 0, 0)
    first = create_walktest_dir("ev", started, root=tmp_path)
    second = create_walktest_dir("ev", started, root=tmp_path)
    assert first != second
    assert second.name == first.name + "-2"


def test_create_walktest_area_dir(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")
    assert area_dir == walktest_dir / "salon"
    assert area_dir.is_dir()


def test_create_walktest_area_dir_raises_on_revisit(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    create_walktest_area_dir(walktest_dir, "salon")
    with pytest.raises(FileExistsError):
        create_walktest_area_dir(walktest_dir, "salon")


# --- walktest-meta.json / area-meta.json round trip -------------------


def test_walktest_meta_round_trip(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    meta = _walktest_meta()
    write_walktest_meta(walktest_dir, meta)
    assert (walktest_dir / WALKTEST_META_NAME).is_file()
    back = read_walktest_meta(walktest_dir)
    assert back == meta


def test_walktest_area_meta_round_trip(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")
    meta = _area_meta(
        connection_segments=[
            ConnectionSegment(
                bssid="04:d9:f5:a5:cb:81",
                from_utc="2026-09-15T10:00:00+00:00",
                to_utc="2026-09-15T10:02:00+00:00",
            )
        ]
    )
    write_walktest_area_meta(area_dir, meta)
    assert (area_dir / WALKTEST_AREA_META_NAME).is_file()
    back = read_walktest_area_meta(area_dir)
    assert back == meta
    assert back.connection_segments[0].bssid == "04:d9:f5:a5:cb:81"


def test_walktest_meta_write_is_atomic_temp_file_is_gone(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    write_walktest_meta(walktest_dir, _walktest_meta())
    assert not (walktest_dir / (WALKTEST_META_NAME + ".tmp")).exists()


def test_broken_walktest_meta_reports_reason(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    (walktest_dir / WALKTEST_META_NAME).write_text("not json", encoding="utf-8")
    with pytest.raises(BrokenWalktestMeta) as exc_info:
        read_walktest_meta(walktest_dir)
    assert "not valid JSON" in exc_info.value.reason


def test_broken_walktest_area_meta_wrong_schema(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")
    (area_dir / WALKTEST_AREA_META_NAME).write_text(
        json.dumps({"schema_version": 99}), encoding="utf-8"
    )
    with pytest.raises(BrokenWalktestAreaMeta) as exc_info:
        read_walktest_area_meta(area_dir)
    assert "schema_version" in exc_info.value.reason


def test_old_walktest_meta_without_abort_reason_key_reads_as_none(tmp_path):
    """abort_reason was added additively, no schema_version bump - a file
    written before it has no "abort_reason" key AT ALL (not a null
    value). Hand-built here rather than via _walktest_meta()/to_dict() so
    the fixture cannot accidentally include the key."""
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    old_style = {
        "schema_version": 1,
        "walktest_id": "2026-09-15_10-00-00",
        "site_id": "ev",
        "started_at": "2026-09-15T10:00:00+00:00",
        "ended_at": "2026-09-15T10:05:00+00:00",
        "status": "aborted",
        "interface": "wlp2s0",
        "planned_areas": ["salon"],
        "area_status": {"salon": "aborted"},
        "capture_mode": "single",
        "duration_cap_s": 600.0,
        # no "abort_reason" key - this is the pre-runner-turn shape.
    }
    assert "abort_reason" not in old_style
    (walktest_dir / WALKTEST_META_NAME).write_text(json.dumps(old_style), encoding="utf-8")

    meta = read_walktest_meta(walktest_dir)
    assert meta.abort_reason is None
    assert meta.status == "aborted"  # the rest of the old record still reads fine


def test_old_walktest_meta_without_environment_scan_key_reads_as_true(tmp_path):
    """environment_scan is additive, no schema_version bump - and a file
    written before it existed reads back as True, because every walk-test
    before then DID take the closing scan: True is what those files actually
    recorded, not a guess. Key absent, not null."""
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    old_style = {
        "schema_version": 1,
        "walktest_id": "2026-09-15_10-00-00",
        "site_id": "ev",
        "started_at": "2026-09-15T10:00:00+00:00",
        "ended_at": "2026-09-15T10:05:00+00:00",
        "status": "done",
        "interface": "wlp2s0",
        "planned_areas": ["salon"],
        "area_status": {"salon": "done"},
        "capture_mode": "single",
        "duration_cap_s": 600.0,
        "abort_reason": None,
        # no "environment_scan" key - the older shape.
    }
    assert "environment_scan" not in old_style
    (walktest_dir / WALKTEST_META_NAME).write_text(json.dumps(old_style), encoding="utf-8")

    meta = read_walktest_meta(walktest_dir)
    assert meta.environment_scan is True


def test_walktest_meta_environment_scan_false_round_trips(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    write_walktest_meta(walktest_dir, _walktest_meta(environment_scan=False))
    assert read_walktest_meta(walktest_dir).environment_scan is False
    assert json.loads((walktest_dir / WALKTEST_META_NAME).read_text())["environment_scan"] is False


def test_old_walktest_area_meta_without_scan_error_key_reads_as_none(tmp_path):
    """scan_error was added additively, no schema_version bump - same
    "key absent, not null" shape as abort_reason above."""
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")
    old_style = {
        "schema_version": 1,
        "area_id": "salon",
        "area_name": "Salon",
        "site_id": "ev",
        "started_at": "2026-09-15T10:00:00+00:00",
        "ended_at": "2026-09-15T10:02:00+00:00",
        "sample_count": 3,
        "ended_by": "user",
        "connection_segments": [],
        # no "scan_error" key - this is the pre-runner-turn shape.
    }
    assert "scan_error" not in old_style
    (area_dir / WALKTEST_AREA_META_NAME).write_text(json.dumps(old_style), encoding="utf-8")

    area_meta = read_walktest_area_meta(area_dir)
    assert area_meta.scan_error is None
    assert area_meta.sample_count == 3  # the rest of the old record still reads fine


def test_status_and_capture_mode_vocabulary_is_not_new():
    """The task's own instruction: reuse SnapshotMeta's status words, don't
    invent new ones. WALKTEST_STATUSES must be the exact same tuple."""
    from glimta.core.snapshots import SNAPSHOT_STATUSES

    assert WALKTEST_STATUSES == SNAPSHOT_STATUSES == ("running", "done", "aborted")
    assert CAPTURE_MODES == ("single", "snapshot")
    assert ENDED_BY_VALUES == ("user", "ceiling")


# --- end to end: area, samples, meta, read back ------------------------


def test_end_to_end_write_and_read_back(tmp_path):
    create_site("Ev", root=tmp_path)
    create_area("ev", "Salon", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")

    write_walktest_meta(walktest_dir, _walktest_meta(status="running"))

    for i in range(3):
        append_walk_sample(area_dir, _sample(at_utc=f"2026-09-15T10:00:0{i}+00:00"))

    write_walktest_area_meta(
        area_dir, _area_meta(sample_count=3, ended_at="2026-09-15T10:00:03+00:00", ended_by="user")
    )
    write_walktest_meta(
        walktest_dir,
        _walktest_meta(status="done", ended_at="2026-09-15T10:00:03+00:00", area_status={"salon": "done"}),
    )

    read_back = read_walk_samples(area_dir)
    assert read_back.truncated is False
    assert len(read_back.samples) == 3
    assert [s.at_utc for s in read_back.samples] == [
        "2026-09-15T10:00:00+00:00",
        "2026-09-15T10:00:01+00:00",
        "2026-09-15T10:00:02+00:00",
    ]

    area_meta = read_walktest_area_meta(area_dir)
    assert area_meta.sample_count == 3
    assert area_meta.ended_by == "user"

    walktest_meta = read_walktest_meta(walktest_dir)
    assert walktest_meta.status == "done"
    assert walktest_meta.area_status == {"salon": "done"}


# --- JSONL: append-only ------------------------------------------------


def test_jsonl_is_append_only_three_writes_three_lines(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")

    for i in range(3):
        append_walk_sample(area_dir, _sample(at_utc=f"t{i}"))

    raw = (area_dir / SAMPLES_NAME).read_text(encoding="utf-8")
    lines = raw.splitlines()
    assert len(lines) == 3
    assert raw.endswith("\n")
    for line in lines:
        json.loads(line)  # each line is its own complete JSON object


def test_read_walk_samples_missing_file_is_an_empty_result(tmp_path):
    """The area directory itself EXISTS (created below); only samples.jsonl
    has never been written yet - append_walk_sample only creates it on its
    first call. A normal, honest empty result, not an error."""
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")
    result = read_walk_samples(area_dir)
    assert result == SamplesRead(samples=[], truncated=False)


def test_read_walk_samples_existing_but_empty_file_is_an_empty_result(tmp_path):
    """Same "no error" outcome as the missing-file case above, but for a
    samples.jsonl that DOES exist on disk and is genuinely zero bytes -
    the two are different causes reaching the same honest answer."""
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")
    (area_dir / SAMPLES_NAME).write_text("", encoding="utf-8")
    result = read_walk_samples(area_dir)
    assert result == SamplesRead(samples=[], truncated=False)


def test_read_walk_samples_missing_area_directory_raises(tmp_path):
    """The bug fixed here: a walk-test area whose DIRECTORY does not
    exist at all (never created, or deleted at abort time - see
    WalktestMeta's "aborted has no directory" contract) must fail loudly,
    not read back as "0 samples" - those are different facts, and a
    reader that skips readable_area_ids() must not be told the aborted
    area was visited and simply measured nothing."""
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    never_created = walktest_dir / "mutfak"
    with pytest.raises(FileNotFoundError):
        read_walk_samples(never_created)


# --- crash simulation: a half-written last line -------------------------


def test_half_written_last_line_is_dropped_and_reported(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")

    append_walk_sample(area_dir, _sample(at_utc="t0"))
    append_walk_sample(area_dir, _sample(at_utc="t1"))
    # Simulate a crash mid-write: append a fragment with no trailing newline.
    with open(area_dir / SAMPLES_NAME, "a", encoding="utf-8") as fh:
        fh.write('{"at_utc": "t2", "connected": true, "bssid": "04:d9')  # cut off

    result = read_walk_samples(area_dir)
    assert result.truncated is True
    assert len(result.samples) == 2
    assert [s.at_utc for s in result.samples] == ["t0", "t1"]


def test_entirely_truncated_file_yields_no_samples(tmp_path):
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")
    (area_dir / SAMPLES_NAME).write_text('{"at_utc": "t0", "connected"', encoding="utf-8")

    result = read_walk_samples(area_dir)
    assert result == SamplesRead(samples=[], truncated=True)


def test_a_broken_line_that_is_not_the_last_one_is_skipped_and_counted(tmp_path):
    """A broken line in the MIDDLE is a different kind of corruption from a
    crash mid-write (that is `truncated`); it used to raise and take the
    whole summary down with a 500 (measured 2026-09-25). Now the line is
    skipped and counted - not hidden, and not a reason to lose the good
    lines around it. NEGATIVE CONTROL 1: raise again and the API test
    fails."""
    create_site("Ev", root=tmp_path)
    walktest_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(walktest_dir, "salon")
    (area_dir / SAMPLES_NAME).write_text(
        "not json at all\n" + json.dumps(_sample().to_dict()) + "\n" + '{"json": "but not a sample"}\n',
        encoding="utf-8",
    )

    result = read_walk_samples(area_dir)
    assert len(result.samples) == 1
    assert result.bad_line_count == 2
    assert result.truncated is False


# --- build_walk_sample: merging link + station --------------------------


def _link(connected=True, bssid="04:d9:f5:a5:cb:81") -> Link:
    return Link(connected=connected, bssid=bssid if connected else None)


def _station(mac="04:d9:f5:a5:cb:81", **overrides) -> Station:
    base = dict(
        mac=mac,
        signal_dbm=-50.0,
        signal_avg_dbm=-52.0,
        tx_bitrate=Bitrate(mbps=433.3),
        rx_bitrate=Bitrate(mbps=866.7),
        tx_retries=5,
        tx_failed=1,
        beacon_loss=0,
        rx_bytes=100,
        tx_bytes=200,
        associated_at_boottime_s=50.0,
    )
    base.update(overrides)
    return Station(**base)


def test_build_walk_sample_carries_ssid_and_freq_from_the_link():
    """ssid/freq_mhz come from `iw link` (station dump never prints them) -
    filled on both connected shapes (station matched or not), None when
    disconnected. An old samples.jsonl line without the keys reads back
    with None (defaulted fields)."""
    link = Link(connected=True, bssid="aa:bb:cc:dd:ee:ff", ssid="bvj", freq_mhz=2437)
    matched = build_walk_sample(link, [_station(mac="aa:bb:cc:dd:ee:ff")], at_utc="t0")
    unmatched = build_walk_sample(link, [], at_utc="t0")
    assert (matched.ssid, matched.freq_mhz) == ("bvj", 2437)
    assert (unmatched.ssid, unmatched.freq_mhz) == ("bvj", 2437)
    disconnected = build_walk_sample(_link(connected=False), [], at_utc="t0")
    assert (disconnected.ssid, disconnected.freq_mhz) == (None, None)
    old_line = {k: v for k, v in matched.to_dict().items() if k not in ("ssid", "freq_mhz")}
    assert WalkSample.from_dict(old_line).ssid is None
    assert WalkSample.from_dict(old_line).freq_mhz is None


def test_build_walk_sample_matches_station_by_bssid():
    link = _link(bssid="aa:bb:cc:dd:ee:ff")
    stations = [_station(mac="11:22:33:44:55:66"), _station(mac="aa:bb:cc:dd:ee:ff", signal_dbm=-61.0)]
    sample = build_walk_sample(link, stations, at_utc="t0")
    assert sample.connected is True
    assert sample.bssid == "aa:bb:cc:dd:ee:ff"
    assert sample.signal_dbm == -61.0  # the MATCHING station, not the first one


def test_build_walk_sample_not_a_single_station_assumption():
    """station dump can list more than one station; the wrong one must
    never be picked just because it came first."""
    link = _link(bssid="22:22:22:22:22:22")
    stations = [_station(mac="11:11:11:11:11:11"), _station(mac="22:22:22:22:22:22", tx_retries=99)]
    sample = build_walk_sample(link, stations, at_utc="t0")
    assert sample.tx_retries == 99


def test_build_walk_sample_disconnected_is_all_none_but_marked():
    link = _link(connected=False)
    sample = build_walk_sample(link, [_station()], at_utc="t0")
    assert sample.connected is False
    assert sample.bssid is None
    assert sample.signal_dbm is None
    assert sample.tx_retries is None


def test_build_walk_sample_no_matching_station_is_honestly_unknown():
    link = _link(bssid="ff:ff:ff:ff:ff:ff")
    sample = build_walk_sample(link, [_station(mac="aa:aa:aa:aa:aa:aa")], at_utc="t0")
    assert sample.connected is True
    assert sample.bssid == "ff:ff:ff:ff:ff:ff"
    assert sample.signal_dbm is None
    assert sample.tx_retries is None


# --- compute_sample_deltas: normal sequence ------------------------------


def test_deltas_normal_sequence():
    samples = [
        _sample(at_utc="t0", tx_retries=10, tx_failed=1, beacon_loss=0, rx_bytes=1000, tx_bytes=500),
        _sample(at_utc="t1", tx_retries=12, tx_failed=1, beacon_loss=1, rx_bytes=1500, tx_bytes=600),
        _sample(at_utc="t2", tx_retries=20, tx_failed=3, beacon_loss=1, rx_bytes=2500, tx_bytes=900),
    ]
    deltas = compute_sample_deltas(samples)
    assert len(deltas) == 3
    assert deltas[0].reason == "no_predecessor"
    assert deltas[1] == deltas[1].__class__(
        tx_retries=2, tx_failed=0, beacon_loss=1, rx_bytes=500, tx_bytes=100, reason=None
    )
    assert deltas[2] == deltas[2].__class__(
        tx_retries=8, tx_failed=2, beacon_loss=0, rx_bytes=1000, tx_bytes=300, reason=None
    )


def test_deltas_missing_single_counter_stays_none_others_still_computed():
    samples = [
        _sample(at_utc="t0", tx_retries=10, beacon_loss=None),
        _sample(at_utc="t1", tx_retries=15, beacon_loss=3),
    ]
    deltas = compute_sample_deltas(samples)
    assert deltas[1].tx_retries == 5
    assert deltas[1].beacon_loss is None
    assert deltas[1].reason is None


# --- compute_sample_deltas: reset boundary (the negative-control target) --


def test_deltas_reassociation_boundary_is_not_computed():
    """The task's central claim: associated_at_boottime_s changing means the
    counters reset. Post-reset values are small (10, 0) versus pre-reset
    (500, 20) on purpose - naive subtraction would read NEGATIVE here."""
    samples = [
        _sample(at_utc="t0", associated_at_boottime_s=900.0, tx_retries=500, beacon_loss=20),
        _sample(at_utc="t1", associated_at_boottime_s=5.0, tx_retries=10, beacon_loss=0),
    ]
    deltas = compute_sample_deltas(samples)
    assert deltas[1].reason == "reassociation"
    assert deltas[1].tx_retries is None
    assert deltas[1].beacon_loss is None
    assert deltas[1].rx_bytes is None
    assert deltas[1].tx_bytes is None
    assert deltas[1].tx_failed is None


def test_deltas_missing_boottime_on_either_side_is_not_computed():
    """Cannot rule out a reset without the boottime reading on both sides -
    conservatively no delta, not an assumed-safe one."""
    samples = [
        _sample(at_utc="t0", associated_at_boottime_s=None, tx_retries=500),
        _sample(at_utc="t1", associated_at_boottime_s=5.0, tx_retries=10),
    ]
    deltas = compute_sample_deltas(samples)
    assert deltas[1].reason == "missing_boottime"
    assert deltas[1].tx_retries is None


def test_deltas_disconnected_sample_is_not_computed():
    samples = [
        _sample(at_utc="t0", connected=True, tx_retries=10),
        _sample(at_utc="t1", connected=False),
        _sample(at_utc="t2", connected=True, tx_retries=20),
    ]
    deltas = compute_sample_deltas(samples)
    assert deltas[1].reason == "disconnected"
    # t2 follows a disconnected sample, so it is ALSO not computed - there
    # is no valid "before" to compare it against.
    assert deltas[2].reason == "disconnected"


# --- derive_connection_segments ------------------------------------------


def test_two_bssids_produce_two_segments_with_correct_ranges():
    samples = [
        _sample(at_utc="t0", bssid="aa:aa:aa:aa:aa:aa"),
        _sample(at_utc="t1", bssid="aa:aa:aa:aa:aa:aa"),
        _sample(at_utc="t2", bssid="bb:bb:bb:bb:bb:bb"),
        _sample(at_utc="t3", bssid="bb:bb:bb:bb:bb:bb"),
        _sample(at_utc="t4", bssid="bb:bb:bb:bb:bb:bb"),
    ]
    segments = derive_connection_segments(samples)
    assert segments == [
        ConnectionSegment(bssid="aa:aa:aa:aa:aa:aa", from_utc="t0", to_utc="t1"),
        ConnectionSegment(bssid="bb:bb:bb:bb:bb:bb", from_utc="t2", to_utc="t4"),
    ]


def test_disconnected_gap_does_not_merge_two_segments_of_the_same_bssid():
    samples = [
        _sample(at_utc="t0", connected=True, bssid="aa:aa:aa:aa:aa:aa"),
        _sample(at_utc="t1", connected=False, bssid=None),
        _sample(at_utc="t2", connected=True, bssid="aa:aa:aa:aa:aa:aa"),
    ]
    segments = derive_connection_segments(samples)
    assert segments == [
        ConnectionSegment(bssid="aa:aa:aa:aa:aa:aa", from_utc="t0", to_utc="t0"),
        ConnectionSegment(bssid="aa:aa:aa:aa:aa:aa", from_utc="t2", to_utc="t2"),
    ]


def test_all_disconnected_yields_no_segments():
    samples = [_sample(at_utc="t0", connected=False, bssid=None)]
    assert derive_connection_segments(samples) == []


def test_single_sample_one_segment():
    samples = [_sample(at_utc="t0", bssid="aa:aa:aa:aa:aa:aa")]
    assert derive_connection_segments(samples) == [
        ConnectionSegment(bssid="aa:aa:aa:aa:aa:aa", from_utc="t0", to_utc="t0")
    ]


# --- readable_area_ids: aborted areas are never handed back ---------------


def test_readable_area_ids_skips_aborted_and_not_started():
    meta = _walktest_meta(
        planned_areas=["salon", "mutfak", "banyo"],
        area_status={"salon": "done", "mutfak": "aborted"},
        # "banyo" absent from area_status entirely - not started yet.
    )
    assert readable_area_ids(meta) == ["salon"]


def test_readable_area_ids_keeps_planned_order():
    meta = _walktest_meta(
        planned_areas=["mutfak", "salon"],
        area_status={"salon": "done", "mutfak": "done"},
    )
    assert readable_area_ids(meta) == ["mutfak", "salon"]


def test_readable_area_ids_empty_when_everything_aborted():
    meta = _walktest_meta(
        planned_areas=["salon"], area_status={"salon": "aborted"}
    )
    assert readable_area_ids(meta) == []


# --- list_walktests: on-disk listing, newest first, running excluded -----


def test_list_walktests_on_an_empty_site_is_empty(tmp_path):
    create_site("Ev", root=tmp_path)
    assert list_walktests("ev", root=tmp_path) == []


def test_list_walktests_includes_done_aborted_and_running(tmp_path):
    """Unlike list_snapshots, a "running" entry is NOT excluded (a bulgu
    fix): a walk-test can legitimately run for tens of minutes, so
    "running" is not proof of a crash the way it is for a snapshot, and a
    genuinely crashed one must stay visible somewhere rather than
    disappearing from every endpoint at once."""
    create_site("Ev", root=tmp_path)
    done_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    write_walktest_meta(done_dir, _walktest_meta(walktest_id=done_dir.name, status="done"))
    aborted_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 11, 0, 0), root=tmp_path)
    write_walktest_meta(
        aborted_dir, _walktest_meta(walktest_id=aborted_dir.name, status="aborted")
    )
    running_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 12, 0, 0), root=tmp_path)
    write_walktest_meta(
        running_dir, _walktest_meta(walktest_id=running_dir.name, status="running")
    )

    entries = list_walktests("ev", root=tmp_path)
    by_id = {e["walktest_id"]: e for e in entries}
    assert by_id[done_dir.name]["status"] == "done"
    assert by_id[aborted_dir.name]["status"] == "aborted"
    # "running" on disk with no live run behind it reads "interrupted"
    # (glimta.core.run_state); the live one, named, stays "running"
    assert by_id[running_dir.name]["status"] == "interrupted"
    live = {e["walktest_id"]: e for e in list_walktests("ev", root=tmp_path, live_walktest_id=running_dir.name)}
    assert live[running_dir.name]["status"] == "running"
    # newest first
    ids = [e["walktest_id"] for e in entries]
    assert ids == sorted(ids, reverse=True)


def test_list_walktests_reports_broken_meta_without_hiding_others(tmp_path):
    create_site("Ev", root=tmp_path)
    good_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    write_walktest_meta(good_dir, _walktest_meta(walktest_id=good_dir.name, status="done"))
    broken_dir = create_walktest_dir("ev", datetime(2026, 9, 15, 11, 0, 0), root=tmp_path)
    (broken_dir / WALKTEST_META_NAME).write_text("not json", encoding="utf-8")

    entries = list_walktests("ev", root=tmp_path)
    by_id = {e["walktest_id"]: e for e in entries}
    assert by_id[good_dir.name]["broken"] is False
    assert by_id[broken_dir.name]["broken"] is True
    assert by_id[broken_dir.name]["code"] == "record_not_json"
    assert "reason" not in by_id[broken_dir.name]


# --- delete_walktest: one run whole, by id, checked against its own root --


def test_delete_walktest_removes_the_run_and_only_that_run(tmp_path):
    create_site("Ev", root=tmp_path)
    first = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    second = create_walktest_dir("ev", datetime(2026, 9, 15, 11, 0, 0), root=tmp_path)
    area_dir = create_walktest_area_dir(first, "salon")
    append_walk_sample(area_dir, _sample())

    delete_walktest("ev", first.name, root=tmp_path)
    assert not first.exists()
    assert second.is_dir()
    with pytest.raises(UnknownWalktest) as exc_info:
        delete_walktest("ev", first.name, root=tmp_path)
    assert exc_info.value.walktest_id == first.name


def test_delete_walktest_refuses_a_path_outside_its_root(tmp_path):
    create_site("Ev", root=tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / "keepme.txt").write_text("do not delete", encoding="utf-8")
    with pytest.raises((ValueError, UnknownWalktest)):
        delete_walktest("ev", f"../../{outside.name}", root=tmp_path)
    assert (outside / "keepme.txt").is_file()


# --- delete_walktest_dir: refuses outside sites_root() -------------------


def test_delete_walktest_dir_refuses_a_path_outside_sites_root(monkeypatch, tmp_path):
    xdg_home = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_home))

    outside = tmp_path / "elsewhere" / "some-dir"
    outside.mkdir(parents=True)
    (outside / "keepme.txt").write_text("do not delete", encoding="utf-8")

    with pytest.raises(ValueError):
        delete_walktest_dir(outside)

    assert outside.is_dir()
    assert (outside / "keepme.txt").is_file()


def test_delete_walktest_dir_removes_a_path_inside_sites_root(monkeypatch, tmp_path):
    xdg_home = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_home))

    inside = sites_root() / "ev" / WALKTESTS_DIRNAME / "2026-09-15_10-00-00"
    inside.mkdir(parents=True)
    (inside / "walktest-meta.json").write_text("{}", encoding="utf-8")

    delete_walktest_dir(inside)
    assert not inside.exists()


def test_old_walktest_area_meta_without_snapshot_id_key_reads_as_none(tmp_path):
    """snapshot_id was added additively - a file written before it has no
    key and reads back as None (a "single" area, or one from before)."""
    import json

    from glimta.core.walktests import WALKTEST_AREA_META_NAME, read_walktest_area_meta

    area_dir = tmp_path / "salon"
    area_dir.mkdir()
    data = {
        "schema_version": 1, "area_id": "salon", "area_name": "Salon", "site_id": "default",
        "started_at": "t", "ended_at": "t", "sample_count": 3, "ended_by": "user",
        "connection_segments": [], "scan_error": None,
    }
    (area_dir / WALKTEST_AREA_META_NAME).write_text(json.dumps(data), encoding="utf-8")
    meta = read_walktest_area_meta(area_dir)
    assert meta.snapshot_id is None
    assert meta.to_dict()["snapshot_id"] is None


# --- an id from outside names a direct child or nothing (safe_child) ------

BAD_IDS = ["..", "../..", ".", "", "a/b"]


def _tree(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


@pytest.mark.parametrize("walktest_id", BAD_IDS)
def test_delete_walktest_with_a_bad_id_deletes_nothing(tmp_path, walktest_id):
    """``delete_walktest("ev", "..")`` resolves to ``<root>/ev`` - under the
    root, so the old check let it delete the whole site."""
    create_site("Ev", root=tmp_path)
    run = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    append_walk_sample(create_walktest_area_dir(run, "salon"), _sample())
    before = _tree(tmp_path)
    with pytest.raises(UnknownWalktest):
        delete_walktest("ev", walktest_id, root=tmp_path)
    assert _tree(tmp_path) == before


def test_delete_walktest_with_a_bad_site_id_deletes_nothing(tmp_path):
    create_site("Ev", root=tmp_path)
    run = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    before = _tree(tmp_path)
    with pytest.raises(UnknownSite):
        delete_walktest("..", run.name, root=tmp_path)
    assert _tree(tmp_path) == before


def test_walktest_path_is_the_direct_child_or_unknown(tmp_path):
    assert walktest_path("ev", "2026-09-15_10-00-00", root=tmp_path) == (
        tmp_path.resolve() / "ev" / WALKTESTS_DIRNAME / "2026-09-15_10-00-00"
    )
    with pytest.raises(UnknownWalktest):
        walktest_path("ev", "..", root=tmp_path)
    with pytest.raises(UnknownSite):
        walktest_path("../ev", "2026-09-15_10-00-00", root=tmp_path)


def test_delete_walktest_dir_refuses_a_dotdot_last_segment(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    run = sites_root() / "ev" / WALKTESTS_DIRNAME / "2026-09-15_10-00-00"
    run.mkdir(parents=True)
    before = _tree(tmp_path)
    with pytest.raises(ValueError):
        delete_walktest_dir(run / "..")
    assert _tree(tmp_path) == before


def test_delete_walktest_area_dir_refuses_a_dotdot_last_segment(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    area = sites_root() / "ev" / WALKTESTS_DIRNAME / "2026-09-15_10-00-00" / "salon"
    area.mkdir(parents=True)
    before = _tree(tmp_path)
    with pytest.raises(ValueError):
        delete_walktest_area_dir(area / "..")
    assert _tree(tmp_path) == before


# --- a symlinked id names nothing -------------------------------------------


def test_delete_walktest_through_a_symlink_keeps_the_sibling(tmp_path):
    create_site("Ev", root=tmp_path)
    run = create_walktest_dir("ev", datetime(2026, 9, 15, 10, 0, 0), root=tmp_path)
    append_walk_sample(create_walktest_area_dir(run, "salon"), _sample())
    (run.parent / "link").symlink_to(run)
    before = _tree(tmp_path)
    with pytest.raises(UnknownWalktest):
        delete_walktest("ev", "link", root=tmp_path)
    assert _tree(tmp_path) == before
    assert (run / "salon" / SAMPLES_NAME).is_file()


def test_delete_walktest_dir_through_a_symlink_keeps_the_sibling(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    run = sites_root() / "ev" / WALKTESTS_DIRNAME / "2026-09-15_10-00-00"
    run.mkdir(parents=True)
    (run / "walktest-meta.json").write_text("{}", encoding="utf-8")
    (run.parent / "link").symlink_to(run)
    before = _tree(tmp_path)
    with pytest.raises(ValueError):
        delete_walktest_dir(run.parent / "link")
    assert _tree(tmp_path) == before
    assert (run / "walktest-meta.json").is_file()


def test_delete_walktest_area_dir_through_a_symlink_keeps_the_sibling(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    area = sites_root() / "ev" / WALKTESTS_DIRNAME / "2026-09-15_10-00-00" / "salon"
    area.mkdir(parents=True)
    (area / SAMPLES_NAME).write_text("", encoding="utf-8")
    (area.parent / "link").symlink_to(area)
    before = _tree(tmp_path)
    with pytest.raises(ValueError):
        delete_walktest_area_dir(area.parent / "link")
    assert _tree(tmp_path) == before
    assert (area / SAMPLES_NAME).is_file()
