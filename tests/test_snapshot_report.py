"""glimta.core.snapshot_report: reading a snapshot's scans back off disk and
merging several snapshots of one area into a single AP table.

Every fixture is written with the REAL writers from glimta.core.snapshots
(create_area, create_snapshot_dir, write_snapshot_scan, write_snapshot_meta)
- no hand-built JSON - and read back with the module under test. No real
radio anywhere in this file.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from glimta.core.models import Network, ScanResult
from glimta.core.snapshots import (
    ConnectionSnapshot,
    SnapshotMeta,
    UnknownArea,
    create_area,
    create_site,
    create_snapshot_dir,
    write_snapshot_meta,
    write_snapshot_scan,
)
from glimta.core.snapshot_report import (
    EXCLUDED_CODES,
    ExcludedSnapshot,
    SnapshotUnreadable,
    area_report,
    read_snapshot_scans,
)


#: This file only ever needs one site - the site/area distinction is not
#: what any test here is about (that is tests/test_snapshots.py's job).
SITE_ID = "ev"


@pytest.fixture(autouse=True)
def _xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    create_site("Ev")


def _network(bssid, *, ssid="net", band="5", channel=36, signal_dbm=-50.0,
             last_seen=0.0, hidden=False):
    return Network(
        bssid=bssid,
        ssid=None if hidden else ssid,
        hidden=hidden,
        band=band,
        channel=channel,
        signal_dbm=signal_dbm,
        last_seen_boottime_s=last_seen,
    )


def _scan(networks, scanned_at="2026-09-11T10:00:00+00:00"):
    return ScanResult(networks=networks, interface="wlp2s0", source="iw:wlp2s0", scanned_at=scanned_at)


def _meta(**overrides):
    base = dict(
        snapshot_id="2026-09-11_10-00-00",
        site_id=SITE_ID,
        area_id="salon",
        area_name="Salon",
        started_at="2026-09-11T10:00:00+00:00",
        ended_at="2026-09-11T10:00:25+00:00",
        status="done",
        abort_reason=None,
        planned_scans=11,
        warmup_scans=1,
        scan_count=10,
        formats=["json"],
        interface="wlp2s0",
        source_platform="linux",
        device_label=None,
    )
    base.update(overrides)
    return SnapshotMeta(**base)


def _write_snapshot(site_id, area_id, started_local, ap_frames, scan_count=10, **meta_overrides):
    """ap_frames: dict[bssid, list of (boottime, signal_dbm) | None], one
    entry per turn (length warmup + scan_count = 11). None means the AP is
    absent from that scan entirely.

    started_at defaults to started_local (as UTC) unless overridden - it
    must vary with the snapshot's real start time, not share _meta()'s
    hardcoded default, or a test cannot tell "sorted by started_at" apart
    from "sorted by directory name".
    """
    snapshot_dir = create_snapshot_dir(site_id, area_id, started_local)
    total = 1 + scan_count
    for turn in range(total):
        networks = []
        for bssid, frames in ap_frames.items():
            frame = frames[turn]
            if frame is None:
                continue
            boottime, signal = frame
            networks.append(_network(bssid, last_seen=boottime, signal_dbm=signal))
        write_snapshot_scan(snapshot_dir, turn, _scan(networks), ["json"])
    meta_overrides.setdefault(
        "started_at", started_local.replace(tzinfo=timezone.utc).isoformat(timespec="seconds")
    )
    meta = _meta(
        snapshot_id=snapshot_dir.name,
        area_id=area_id,
        scan_count=scan_count,
        **meta_overrides,
    )
    write_snapshot_meta(snapshot_dir, meta)
    return snapshot_dir, meta


def _steady(boottime_start=100.0, signal=-50.0, turns=11):
    """A single AP present and unchanging in every turn (never freshly
    heard after the reference frame): heard=0 for the whole snapshot."""
    return [(boottime_start, signal)] * turns


# --- 1. single snapshot, warmup excluded -------------------------------


def test_single_snapshot_detection_rate_excludes_the_warmup():
    create_area(SITE_ID, "Salon")
    frames = [
        (100.0, -50.0),  # turn 0: reference, not counted
        (101.0, -50.0),  # 1: heard
        (101.0, -50.0),  # 2: not heard
        (102.0, -50.0),  # 3: heard
        (102.0, -50.0),  # 4: not heard
        (103.0, -50.0),  # 5: heard
        (103.0, -50.0),  # 6: not heard
        (104.0, -50.0),  # 7: heard
        (104.0, -50.0),  # 8: not heard
        (105.0, -50.0),  # 9: heard
        (105.0, -50.0),  # 10: not heard
    ]
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {"aa:aa:aa:aa:aa:aa": frames})

    report = area_report(SITE_ID, "salon")
    assert report.included_snapshot_count == 1
    assert report.total_scans == 10
    assert len(report.aps) == 1
    ap = report.aps[0]
    assert ap.heard == 5
    assert ap.scans == 10


# --- 2. file order is by index, not filename sort -----------------------


def test_read_snapshot_scans_orders_by_index_not_filename_sort():
    # The exact failure mode this reader avoids: naive lexicographic sort of
    # filenames puts "scan_10.json" before "scan_2.json" (string comparison:
    # "1" < "2"), which is backwards from the true scan order.
    assert sorted(["scan_2.json", "scan_10.json"]) == ["scan_10.json", "scan_2.json"]

    create_area(SITE_ID, "Salon")
    snapshot_dir = create_snapshot_dir(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0))
    for turn in range(11):
        # Each scan is tagged with a unique, ordered SSID so read order is
        # directly observable.
        write_snapshot_scan(
            snapshot_dir, turn,
            _scan([_network("aa:aa:aa:aa:aa:aa", ssid=f"seq-{turn}", last_seen=float(turn))]),
            ["json"],
        )
    meta = _meta(snapshot_id=snapshot_dir.name)
    write_snapshot_meta(snapshot_dir, meta)

    scans = read_snapshot_scans(snapshot_dir, meta.warmup_scans, meta.scan_count)
    assert not isinstance(scans, SnapshotUnreadable)
    assert [s.networks[0].ssid for s in scans] == [f"seq-{i}" for i in range(11)]


# --- 3. two snapshots merge: N sums, warmups don't double-count ---------


def test_two_snapshots_merge_scans_to_twenty_not_twenty_two():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()})
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), {bssid: _steady()})

    report = area_report(SITE_ID, "salon")
    assert report.included_snapshot_count == 2
    assert report.total_scans == 20
    ap = report.aps[0]
    assert ap.scans == 20


# --- 4. weighted mean, not a plain average of per-snapshot means --------


def test_mean_signal_is_weighted_by_heard_count_not_a_plain_average():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"

    # Snapshot A: heard once at -40 dBm.
    frames_a = [(100.0, -40.0)] + [(101.0, -40.0)] + [(101.0, -40.0)] * 9
    # Snapshot B: heard nine times at -80 dBm (boottime advances turns 1-9,
    # holds steady on turn 10 - one un-heard turn keeps N=10, heard=9).
    frames_b = [(200.0, -80.0)]
    boottime = 200.0
    for turn in range(1, 11):
        if turn <= 9:
            boottime += 1.0
        frames_b.append((boottime, -80.0))

    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: frames_a})
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), {bssid: frames_b})

    report = area_report(SITE_ID, "salon")
    ap = report.aps[0]
    assert ap.heard == 10  # 1 + 9
    assert ap.scans == 20
    # Plain average of (-40, -80) would be -60. Weighted: (1*-40 + 9*-80)/10.
    assert ap.mean_signal_dbm == pytest.approx(-76.0)
    assert ap.mean_signal_dbm != pytest.approx(-60.0)


# --- 5. an AP absent from one snapshot entirely still divides by the area's N ---


def test_ap_missing_from_one_snapshot_is_zero_of_that_snapshots_n():
    create_area(SITE_ID, "Salon")
    only_in_second = "bb:bb:bb:bb:bb:bb"
    always_present = "aa:aa:aa:aa:aa:aa"

    frames_a = {always_present: _steady()}  # only_in_second never appears
    frames_b_present = [(300.0, -70.0)]
    boottime = 300.0
    heard = 0
    frames_b_only = [frames_b_present[0]]
    for turn in range(1, 11):
        if turn in (1, 2, 3):  # heard exactly 3 times
            boottime += 1.0
            heard += 1
        frames_b_only.append((boottime, -70.0))
    frames_b = {always_present: _steady(boottime_start=400.0), only_in_second: frames_b_only}

    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), frames_a)
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), frames_b)

    report = area_report(SITE_ID, "salon")
    by_bssid = {ap.bssid: ap for ap in report.aps}
    # DECISION: an AP absent from a snapshot's raw scans
    # entirely still divides by the AREA's total N, not just the snapshots it
    # appeared in - the area's measurement count does not change because one
    # AP happened not to be heard in part of it.
    assert by_bssid[only_in_second].heard == 3
    assert by_bssid[only_in_second].scans == 20  # 3/20, not 3/10


# --- 5b. per-snapshot breakdown: the merged X/N alone cannot tell -------
# --- 5/10 + 5/10 apart from 10/10 + 0/10, so ApSummary carries both. -----


def test_per_snapshot_breakdown_shows_5_plus_5_not_10_plus_0():
    """The 2026-09-11 field shape: an AP heard on the odd turns of one
    snapshot and the even turns of the other, 5/10 each, 10/20 total -
    exactly the case a single merged number would make indistinguishable
    from one snapshot hearing it every time and the other never."""
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"

    # Heard at turns 1, 3, 5, 7, 9 (fresh boottime on odd turns only).
    frames_a = [(0.0, -50.0)]
    boot = 0.0
    for turn in range(1, 11):
        if turn % 2 == 1:
            boot += 1.0
        frames_a.append((boot, -50.0))

    # Heard at turns 2, 4, 6, 8, 10 (the other phase).
    frames_b = [(0.0, -50.0)]
    boot = 0.0
    for turn in range(1, 11):
        if turn % 2 == 0:
            boot += 1.0
        frames_b.append((boot, -50.0))

    dir_a, meta_a = _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: frames_a})
    dir_b, meta_b = _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), {bssid: frames_b})

    report = area_report(SITE_ID, "salon")
    ap = report.aps[0]
    assert ap.heard == 10
    assert ap.scans == 20
    assert ap.per_snapshot == (
        (meta_a.snapshot_id, 5, 10),
        (meta_b.snapshot_id, 5, 10),
    )
    # Same order to_dict() exposes it in - the shape a JS renderer reads.
    assert ap.to_dict()["per_snapshot"] == [
        {"snapshot_id": meta_a.snapshot_id, "heard": 5, "scans": 10},
        {"snapshot_id": meta_b.snapshot_id, "heard": 5, "scans": 10},
    ]


def test_per_snapshot_breakdown_for_an_ap_absent_from_one_snapshot():
    """Same fixture as test_ap_missing_from_one_snapshot_is_zero_of_that_
    snapshots_n above, checking the breakdown this time: 0/10 then 3/10,
    not simply a single 3/20 with no way to tell which snapshot it came
    from."""
    create_area(SITE_ID, "Salon")
    only_in_second = "bb:bb:bb:bb:bb:bb"
    always_present = "aa:aa:aa:aa:aa:aa"

    frames_a = {always_present: _steady()}
    boottime = 300.0
    frames_b_only = [(boottime, -70.0)]
    for turn in range(1, 11):
        if turn in (1, 2, 3):
            boottime += 1.0
        frames_b_only.append((boottime, -70.0))
    frames_b = {always_present: _steady(boottime_start=400.0), only_in_second: frames_b_only}

    dir_a, meta_a = _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), frames_a)
    dir_b, meta_b = _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), frames_b)

    report = area_report(SITE_ID, "salon")
    by_bssid = {ap.bssid: ap for ap in report.aps}
    assert by_bssid[only_in_second].per_snapshot == (
        (meta_a.snapshot_id, 0, 10),
        (meta_b.snapshot_id, 3, 10),
    )


# --- 5c. new_in_last_snapshot (screen 3's growth indicator) -------------


def _fresh_once(boottime_start, turns_heard=(1,), start=1000.0):
    """One AP heard on exactly the given measurement turns (1-indexed),
    steady (never freshly heard) on every other turn."""
    boottime = boottime_start
    frames = [(boottime, -60.0)]  # reference turn (0), never counted
    for turn in range(1, 11):
        if turn in turns_heard:
            boottime += 1.0
        frames.append((boottime, -60.0))
    return frames


def test_new_in_last_snapshot_counts_only_the_ap_absent_before_and_heard_now():
    create_area(SITE_ID, "Salon")
    first_seen_last = "aa:aa:aa:aa:aa:aa"  # 0/10 then 3/10 - counts
    always_quiet = "bb:bb:bb:bb:bb:bb"  # 0/10 then 0/10 - never heard at all
    always_present = "cc:cc:cc:cc:cc:cc"  # heard in both - not new

    frames_a = {always_quiet: _steady(), always_present: _fresh_once(500.0, (1, 2))}
    frames_b = {
        first_seen_last: _fresh_once(300.0, (1, 2, 3)),
        always_quiet: _steady(boottime_start=600.0),
        always_present: _fresh_once(700.0, (1,)),
    }
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), frames_a)
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), frames_b)

    report = area_report(SITE_ID, "salon")
    by_bssid = {ap.bssid: ap for ap in report.aps}
    assert by_bssid[first_seen_last].per_snapshot[0][1] == 0  # 0/10 in the first
    assert by_bssid[first_seen_last].per_snapshot[1][1] == 3  # 3/10 in the last
    assert report.new_in_last_snapshot == 1


def test_new_in_last_snapshot_requires_absence_in_every_earlier_snapshot():
    """Heard in the FIRST of three snapshots, quiet in the second, heard
    again in the third - "0 in every earlier one" excludes this, an AP that
    already appeared once before is not newly discovered by the last
    snapshot even though the immediately preceding one missed it."""
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"

    frames_1 = {bssid: _fresh_once(100.0, (1, 2))}
    frames_2 = {bssid: _steady(boottime_start=200.0)}
    frames_3 = {bssid: _fresh_once(300.0, (1,))}
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 9, 0, 0), frames_1)
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), frames_2)
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), frames_3)

    report = area_report(SITE_ID, "salon")
    assert report.included_snapshot_count == 3
    assert report.new_in_last_snapshot == 0


def test_new_in_last_snapshot_is_zero_with_only_one_snapshot():
    """No "earlier" snapshot to compare against - never counted, whatever
    the AP's own X/N is."""
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _fresh_once(100.0, (1, 2, 3))})

    report = area_report(SITE_ID, "salon")
    assert report.included_snapshot_count == 1
    assert report.new_in_last_snapshot == 0


# --- 6. an Uncomputable snapshot is excluded, named, and N stays correct ---


def test_uncomputable_snapshot_is_excluded_with_its_reason():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"

    good_dir, _ = _write_snapshot(
        SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()}
    )

    # A snapshot with one network missing last_seen_boottime_s anywhere -
    # detection_rate() returns Uncomputable for the whole snapshot.
    bad_dir = create_snapshot_dir(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0))
    for turn in range(11):
        write_snapshot_scan(
            bad_dir, turn,
            _scan([Network(bssid=bssid, ssid="net", band="5", channel=36, signal_dbm=-50.0)]),
            ["json"],
        )
    bad_meta = _meta(snapshot_id=bad_dir.name)
    write_snapshot_meta(bad_dir, bad_meta)

    report = area_report(SITE_ID, "salon")
    assert report.included_snapshot_count == 1
    assert report.total_scans == 10
    assert report.excluded == [
        ExcludedSnapshot(bad_dir.name, "missing_last_seen_boottime_s")
    ]


# --- 7. a missing/corrupt scan file excludes that snapshot, names the file ---


def test_a_corrupt_scan_file_excludes_its_snapshot_and_names_the_file():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"
    good_dir, _ = _write_snapshot(
        SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()}
    )
    bad_dir, bad_meta = _write_snapshot(
        SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), {bssid: _steady(boottime_start=200.0)}
    )
    (bad_dir / "scan_05.json").write_text("{not json", encoding="utf-8")

    report = area_report(SITE_ID, "salon")
    assert report.included_snapshot_count == 1
    assert len(report.excluded) == 1
    assert report.excluded[0] == ExcludedSnapshot(bad_dir.name, "file_not_json", "scan_05.json")
    # the response carries the code and the file name - never the parser's
    # words or the path (those go to the log)
    assert report.excluded[0].to_dict() == {
        "snapshot_id": bad_dir.name, "code": "file_not_json", "file": "scan_05.json"}


# --- 7b. every other way a snapshot's files fail, as a code ---------------


def _one_good_and_one(started_local, break_it, **meta_overrides):
    """A good snapshot plus a second one that `break_it(snapshot_dir)` then
    damages; returns the report and the damaged directory."""
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()})
    bad_dir, _ = _write_snapshot(
        SITE_ID, "salon", started_local, {bssid: _steady(boottime_start=200.0)}, **meta_overrides
    )
    break_it(bad_dir)
    return area_report(SITE_ID, "salon"), bad_dir


def test_a_snapshot_recorded_without_json_is_excluded_as_no_json_without_reading_a_file():
    """csv / anon-json only (before json became mandatory): the meta says
    so, and no scan file is opened to find out - a snapshot whose scan
    files were all deleted would say file_missing instead."""
    def strip_json(d):
        for path in d.glob("scan_*.json"):
            path.unlink()
    report, bad_dir = _one_good_and_one(datetime(2026, 9, 11, 11, 0, 0), strip_json, formats=["csv"])
    assert report.included_snapshot_count == 1
    assert report.excluded == [ExcludedSnapshot(bad_dir.name, "no_json")]


def test_a_missing_scan_file_is_file_missing_and_names_the_file():
    report, bad_dir = _one_good_and_one(
        datetime(2026, 9, 11, 11, 0, 0), lambda d: (d / "scan_03.json").unlink())
    assert report.excluded == [ExcludedSnapshot(bad_dir.name, "file_missing", "scan_03.json")]


def test_a_scan_file_that_is_not_utf8_is_file_not_json_not_a_crash():
    """json.loads raises UnicodeDecodeError for these bytes - a ValueError,
    not a JSONDecodeError - and it used to escape all the way to a 500
    (measured 2026-09-25)."""
    report, bad_dir = _one_good_and_one(
        datetime(2026, 9, 11, 11, 0, 0),
        lambda d: (d / "scan_04.json").write_bytes(b'{"a": "\xff\xfe"}'))
    assert report.excluded == [ExcludedSnapshot(bad_dir.name, "file_not_json", "scan_04.json")]


def test_a_scan_file_from_another_schema_is_schema_unsupported():
    def newer(d):
        data = json.loads((d / "scan_02.json").read_text(encoding="utf-8"))
        data["schema_version"] = 999
        (d / "scan_02.json").write_text(json.dumps(data), encoding="utf-8")
    report, bad_dir = _one_good_and_one(datetime(2026, 9, 11, 11, 0, 0), newer)
    assert report.excluded == [ExcludedSnapshot(bad_dir.name, "schema_unsupported", "scan_02.json")]


def test_a_scan_file_that_is_json_but_not_a_scan_is_record_invalid():
    report, bad_dir = _one_good_and_one(
        datetime(2026, 9, 11, 11, 0, 0),
        lambda d: (d / "scan_06.json").write_text('{"hello": "world"}', encoding="utf-8"))
    assert report.excluded == [ExcludedSnapshot(bad_dir.name, "record_invalid", "scan_06.json")]


def test_a_broken_meta_is_excluded_under_its_meta_code():
    report, bad_dir = _one_good_and_one(
        datetime(2026, 9, 11, 11, 0, 0),
        lambda d: (d / "snapshot-meta.json").write_text("{not json", encoding="utf-8"))
    assert report.excluded == [ExcludedSnapshot(bad_dir.name, "record_not_json")]


def test_every_code_a_report_can_emit_is_a_known_one():
    """The page has one sentence per code; a code outside this list would
    fall to its general sentence. Uncomputable's three and BrokenSnapshotMeta's
    four are part of the list, not a separate vocabulary."""
    from glimta.core.record_codes import RECORD_CODES
    for code in ("all_scans_empty", "empty_scan_in_snapshot", "missing_last_seen_boottime_s"):
        assert code in EXCLUDED_CODES
    for code in RECORD_CODES:
        assert code in EXCLUDED_CODES
    assert len(set(EXCLUDED_CODES)) == len(EXCLUDED_CODES)


# --- 8. one BSSID, two different SSIDs across snapshots: not hidden -----


def _write_snapshot_with_ssid(site_id, area_id, started_local, bssid, ssid, boottime_start):
    snapshot_dir = create_snapshot_dir(site_id, area_id, started_local)
    for turn in range(11):
        write_snapshot_scan(
            snapshot_dir, turn,
            _scan([_network(bssid, ssid=ssid, last_seen=boottime_start + turn)]),
            ["json"],
        )
    meta = _meta(
        snapshot_id=snapshot_dir.name,
        started_at=started_local.replace(tzinfo=timezone.utc).isoformat(timespec="seconds"),
    )
    write_snapshot_meta(snapshot_dir, meta)
    return snapshot_dir


def test_same_bssid_two_ssids_is_visible_not_hidden():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"

    _write_snapshot_with_ssid(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), bssid, "OldName", 100.0)
    _write_snapshot_with_ssid(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), bssid, "NewName", 200.0)

    report = area_report(SITE_ID, "salon")
    ap = report.aps[0]
    assert ap.ssid == "NewName"  # most recent (by started_at) snapshot wins
    assert set(ap.ssids_seen) == {"OldName", "NewName"}
    assert set(ap.ssids_seen) == {"OldName", "NewName"}


# --- connection_changed -----------------------------------------------------


def _conn(connected=True, bssid="aa:bb:cc:dd:ee:01", band="5", channel=36):
    return ConnectionSnapshot(connected=connected, bssid=bssid, ssid="Home", band=band, channel=channel)


def test_connection_changed_true_when_bssid_differs_across_snapshots():
    create_area(SITE_ID, "Salon")
    bssid = "11:11:11:11:11:11"
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()},
                     connection_start=_conn(bssid="aa:bb:cc:dd:ee:01"), connection_end=_conn(bssid="aa:bb:cc:dd:ee:01"))
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 13, 0, 0), {bssid: _steady()},
                     connection_start=_conn(bssid="aa:bb:cc:dd:ee:02"), connection_end=_conn(bssid="aa:bb:cc:dd:ee:02"))

    report = area_report(SITE_ID, "salon")
    assert report.connection_changed is True


def test_connection_changed_true_when_one_snapshot_was_not_connected():
    """Being "not connected" is a real, recorded reading (connected=False) -
    distinct from "not recorded at all" (connection_start=None, see the
    test right below). A recorded disconnection disagreeing with a
    recorded connection is a genuine difference and must count as one."""
    create_area(SITE_ID, "Salon")
    bssid = "11:11:11:11:11:11"
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()},
                     connection_start=_conn(connected=True), connection_end=_conn(connected=True))
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 13, 0, 0), {bssid: _steady()},
                     connection_start=_conn(connected=False, bssid=None, band=None, channel=None),
                     connection_end=_conn(connected=False, bssid=None, band=None, channel=None))

    report = area_report(SITE_ID, "salon")
    assert report.connection_changed is True


def test_connection_changed_false_when_the_same_bssid_throughout():
    create_area(SITE_ID, "Salon")
    bssid = "11:11:11:11:11:11"
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()},
                     connection_start=_conn(), connection_end=_conn())
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 13, 0, 0), {bssid: _steady()},
                     connection_start=_conn(), connection_end=_conn())

    report = area_report(SITE_ID, "salon")
    assert report.connection_changed is False


def test_connection_changed_false_when_one_snapshot_has_no_connection_data():
    """Missing data (an old snapshot, connection_start=None) is skipped from
    the comparison entirely - it must never be counted as a change on its
    own. NEGATIVE CONTROL target: see this file's own report."""
    create_area(SITE_ID, "Salon")
    bssid = "11:11:11:11:11:11"
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()},
                     connection_start=None, connection_end=None)
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 13, 0, 0), {bssid: _steady()},
                     connection_start=_conn(bssid="aa:bb:cc:dd:ee:02"), connection_end=_conn(bssid="aa:bb:cc:dd:ee:02"))

    report = area_report(SITE_ID, "salon")
    assert report.connection_changed is False


# --- 9. an empty area is distinguishable from "everything excluded" -----


def test_area_with_no_snapshots_is_empty_not_an_error():
    create_area(SITE_ID, "Salon")
    report = area_report(SITE_ID, "salon")
    assert report.included_snapshot_count == 0
    assert report.aps == []
    assert report.sources == []
    assert report.excluded == []  # nothing existed to exclude


def test_area_where_every_snapshot_was_excluded_is_distinguishable():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"
    bad_dir = create_snapshot_dir(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0))
    for turn in range(11):
        write_snapshot_scan(
            bad_dir, turn,
            _scan([Network(bssid=bssid, ssid="net", band="5", channel=36, signal_dbm=-50.0)]),
            ["json"],
        )
    write_snapshot_meta(bad_dir, _meta(snapshot_id=bad_dir.name))

    report = area_report(SITE_ID, "salon")
    assert report.included_snapshot_count == 0
    assert report.aps == []
    assert report.excluded != []  # distinct from the "nothing ever existed" case above


# --- 1(a). merge order follows started_at (data), not the directory name ---


def test_identity_resolution_follows_started_at_not_directory_name():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"

    # Directory names suggest A is older than B (9am dir vs 10am dir), but
    # their real started_at values say the OPPOSITE - B is actually earliest,
    # A is actually latest. If the merge sorted by directory/snapshot_id, B's
    # SSID would incorrectly win as "most recent".
    dir_a = create_snapshot_dir(SITE_ID, "salon", datetime(2026, 9, 11, 9, 0, 0))
    for turn in range(11):
        write_snapshot_scan(
            dir_a, turn, _scan([_network(bssid, ssid="ActuallyLatest", last_seen=100.0 + turn)]), ["json"]
        )
    write_snapshot_meta(
        dir_a, _meta(snapshot_id=dir_a.name, started_at="2026-09-11T12:00:00+00:00")
    )

    dir_b = create_snapshot_dir(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0))
    for turn in range(11):
        write_snapshot_scan(
            dir_b, turn, _scan([_network(bssid, ssid="ActuallyEarliest", last_seen=200.0 + turn)]), ["json"]
        )
    write_snapshot_meta(
        dir_b, _meta(snapshot_id=dir_b.name, started_at="2026-09-11T08:00:00+00:00")
    )

    report = area_report(SITE_ID, "salon")
    ap = report.aps[0]
    assert ap.ssid == "ActuallyLatest"


# --- 1(b). hidden_in_some flags a genuine mix, not a consistent state ------


def test_hidden_in_some_is_true_when_an_ap_is_hidden_in_one_snapshot_and_named_in_another():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"

    dir1 = create_snapshot_dir(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0))
    for turn in range(11):
        write_snapshot_scan(
            dir1, turn, _scan([_network(bssid, hidden=True, last_seen=100.0 + turn)]), ["json"]
        )
    write_snapshot_meta(dir1, _meta(snapshot_id=dir1.name, started_at="2026-09-11T10:00:00+00:00"))

    dir2 = create_snapshot_dir(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0))
    for turn in range(11):
        write_snapshot_scan(
            dir2, turn, _scan([_network(bssid, ssid="RevealedName", last_seen=200.0 + turn)]), ["json"]
        )
    write_snapshot_meta(dir2, _meta(snapshot_id=dir2.name, started_at="2026-09-11T11:00:00+00:00"))

    report = area_report(SITE_ID, "salon")
    ap = report.aps[0]
    assert ap.hidden_in_some is True


def test_hidden_in_some_is_false_when_consistently_named():
    create_area(SITE_ID, "Salon")
    bssid = "aa:aa:aa:aa:aa:aa"
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {bssid: _steady()})
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 11, 0, 0), {bssid: _steady(boottime_start=200.0)})

    report = area_report(SITE_ID, "salon")
    ap = report.aps[0]
    assert ap.hidden_in_some is False


# --- the area id is validated, and unknown is unknown ---------------------------


def test_area_report_refuses_an_id_that_names_no_area(tmp_path):
    _write_snapshot(SITE_ID, "salon", datetime(2026, 9, 11, 10, 0, 0), {"aa:aa:aa:aa:aa:aa": _steady()})
    for area_id in ("no-such-area", "..", "../../x", str(tmp_path), "salon/../salon", ""):
        with pytest.raises(UnknownArea):
            area_report(SITE_ID, area_id)
    assert area_report(SITE_ID, "salon").area_name == "salon"  # the directory, no area.json: the id stands in
