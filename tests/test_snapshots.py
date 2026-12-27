"""The snapshot recorder's on-disk contract: sites, areas, snapshot runs, and
the warmup + 10 measurement scans inside each one.

sites_root() follows the XDG Base Directory spec, same rule as
recording.scans_root() - see tests there for the XDG edge cases; not
re-tested here.

Tree:
``<root>/<site_id>/areas/<area_id>/snapshots/<started>/``. Every test below
passes ``root=tmp_path`` and treats it as the SITES root (the top of the
whole tree) - the meaning every function's own ``root=`` parameter agrees
on, so a path a test builds by hand (``tmp_path / site_id / AREAS_DIRNAME /
...``) always matches what the function under test actually wrote.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import PureWindowsPath

import pytest

from glimta.core.models import Network, ScanResult
from glimta.core.recording import scans_root
from glimta.core.record_codes import RECORD_CODES
from glimta.core.snapshots import (
    AREA_META_NAME,
    AREAS_DIRNAME,
    DEFAULT_SITE_ID,
    DEFAULT_SITE_NAME,
    SITE_META_NAME,
    SNAPSHOT_META_NAME,
    SNAPSHOT_META_SCHEMA,
    SNAPSHOT_STATUSES,
    SNAPSHOTS_DIRNAME,
    AreaMeta,
    BrokenAreaMeta,
    BrokenSiteMeta,
    BrokenSnapshotMeta,
    ConnectionSnapshot,
    Retry,
    SiteMeta,
    SnapshotMeta,
    UnknownArea,
    UnknownSite,
    _read_area_meta,
    _read_site_meta,
    create_area,
    create_site,
    create_snapshot_dir,
    delete_area,
    delete_site,
    delete_snapshot_dir,
    ensure_default_site,
    rename_area,
    rename_site,
    safe_child,
    list_areas,
    list_sites,
    list_snapshots,
    place_names,
    read_snapshot_meta,
    slugify_name,
    sites_root,
    write_snapshot_meta,
    write_snapshot_scan,
)


def _result() -> ScanResult:
    return ScanResult(
        networks=[
            Network(bssid="04:d9:f5:a5:cb:88", ssid="bvj", band="5", channel=36, signal_dbm=-47.0),
        ],
        interface="wlp2s0",
        source="iw:wlp2s0",
        scanned_at="2026-09-11T10:30:00+00:00",
    )


def _snapshot_meta(**overrides) -> SnapshotMeta:
    base = dict(
        snapshot_id="2026-09-11_10-30-00",
        site_id="ev",  # matches _site()'s default name "Ev" -> slug "ev"
        area_id="salon",
        area_name="Salon",
        started_at="2026-09-11T10:30:00+00:00",
        ended_at="2026-09-11T10:30:25+00:00",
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


def _site(root, name="Ev") -> SiteMeta:
    return create_site(name, root=root)


# --- sites_root ---------------------------------------------------------


@pytest.mark.linux_only(reason="the XDG data home: Windows reads no XDG variable (glimta/core/dirs.py)")
def test_sites_root_follows_xdg_data_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert sites_root() == tmp_path / "glimta" / "sites"


def test_on_windows_sites_root_follows_glimta_records_dir(windows_dirs, monkeypatch):
    """The Windows counterpart: the records folder, and Documents\\Glimta
    without it."""
    assert PureWindowsPath(sites_root()) == PureWindowsPath(windows_dirs.documents / "Glimta" / "sites")
    monkeypatch.setenv("GLIMTA_RECORDS_DIR", r"D:\Glimta records")
    assert PureWindowsPath(sites_root()) == PureWindowsPath(r"D:\Glimta records\sites")


def test_sites_root_is_not_scans_root(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert sites_root() != scans_root()
    assert sites_root().parent == scans_root().parent


# --- (a) slug: Turkish characters, shared by sites and areas -----------


def test_slug_folds_turkish_characters_and_spaces():
    assert slugify_name("Calisma Odasi") == "calisma-odasi"
    assert slugify_name("Çalışma Ofisi Işığı") == "calisma-ofisi-isigi"
    assert slugify_name("Öğrenci Yatak Odası") == "ogrenci-yatak-odasi"


def test_slug_collapses_repeated_separators_and_strips_edges():
    assert slugify_name("  Mutfak -- Köşesi!!  ") == "mutfak-kosesi"


# --- (c) empty / punctuation-only name --------------------------------------


def test_slug_of_empty_name_raises():
    with pytest.raises(ValueError):
        slugify_name("")


def test_slug_of_punctuation_only_name_raises():
    with pytest.raises(ValueError):
        slugify_name("!!! --- ...")


# --- sites: create/list/delete -------------------------------------------


def test_create_site_suffixes_on_slug_collision(tmp_path):
    first = create_site("Ev", root=tmp_path)
    second = create_site("Ev", root=tmp_path)
    assert first.site_id == "ev"
    assert second.site_id == "ev-2"
    assert (tmp_path / "ev" / SITE_META_NAME).is_file()
    assert (tmp_path / "ev-2" / SITE_META_NAME).is_file()


def test_create_site_with_unusable_name_raises_and_creates_nothing(tmp_path):
    with pytest.raises(ValueError):
        create_site("...", root=tmp_path)
    assert not any(tmp_path.iterdir())


def test_create_site_and_list_sites_round_trip(tmp_path):
    created = create_site("Ev", description="Aile evi", root=tmp_path)
    sites = list_sites(root=tmp_path)
    assert len(sites) == 1
    assert sites[0]["site_id"] == created.site_id
    assert sites[0]["broken"] is False
    assert sites[0]["site_name"] == "Ev"
    assert sites[0]["description"] == "Aile evi"
    assert sites[0]["area_count"] == 0


def test_list_sites_on_missing_root_is_empty(tmp_path):
    assert list_sites(root=tmp_path / "does-not-exist") == []


def test_list_sites_counts_areas(tmp_path):
    site = create_site("Ev", root=tmp_path)
    create_area(site.site_id, "Salon", root=tmp_path)
    create_area(site.site_id, "Mutfak", root=tmp_path)
    sites = list_sites(root=tmp_path)
    assert sites[0]["area_count"] == 2


def test_broken_site_json_is_reported_not_hidden(tmp_path):
    broken_dir = tmp_path / "yazlik"
    broken_dir.mkdir(parents=True)
    (broken_dir / SITE_META_NAME).write_text("{not json", encoding="utf-8")

    sites = list_sites(root=tmp_path)
    assert len(sites) == 1
    assert sites[0]["site_id"] == "yazlik"
    assert sites[0]["broken"] is True
    assert sites[0]["code"] == "record_not_json"
    assert "reason" not in sites[0]


def test_missing_site_json_is_broken(tmp_path):
    empty_dir = tmp_path / "bos"
    empty_dir.mkdir(parents=True)
    with pytest.raises(BrokenSiteMeta):
        _read_site_meta(empty_dir)


def test_site_meta_roundtrips():
    meta = SiteMeta(
        site_id="ev", site_name="Ev", description="Aile evi",
        created_at="2026-09-11T10:00:00+00:00",
    )
    assert SiteMeta.from_dict(meta.to_dict()).to_dict() == meta.to_dict()


def test_site_meta_description_can_be_none():
    meta = SiteMeta(site_id="ev", site_name="Ev", description=None, created_at="2026-09-11T10:00:00+00:00")
    assert SiteMeta.from_dict(meta.to_dict()).description is None


def test_delete_site_removes_it_whole_and_leaves_a_sibling_site_untouched(tmp_path):
    """The core claim of the negative control: deleting one SITE
    must not touch a sibling site's own directory, areas or snapshots."""
    site_a = create_site("Ev", root=tmp_path)
    site_b = create_site("Ofis", root=tmp_path)
    area_a = create_area(site_a.site_id, "Salon", root=tmp_path)
    area_b = create_area(site_b.site_id, "Toplanti Odasi", root=tmp_path)
    snap_a = create_snapshot_dir(site_a.site_id, area_a.area_id, datetime(2026, 9, 11, 10, 0, 0), root=tmp_path)
    write_snapshot_meta(
        snap_a, _snapshot_meta(snapshot_id=snap_a.name, site_id=site_a.site_id, area_id=area_a.area_id)
    )
    snap_b = create_snapshot_dir(site_b.site_id, area_b.area_id, datetime(2026, 9, 11, 11, 0, 0), root=tmp_path)
    write_snapshot_meta(
        snap_b, _snapshot_meta(snapshot_id=snap_b.name, site_id=site_b.site_id, area_id=area_b.area_id)
    )

    delete_site(site_a.site_id, root=tmp_path)

    assert not (tmp_path / site_a.site_id).exists()
    ids = [entry["site_id"] for entry in list_sites(root=tmp_path)]
    assert site_a.site_id not in ids
    # the sibling site, its area, its snapshot: all untouched.
    assert site_b.site_id in ids
    assert (tmp_path / site_b.site_id).is_dir()
    assert (tmp_path / site_b.site_id / AREAS_DIRNAME / area_b.area_id).is_dir()
    assert snap_b.is_dir()
    assert (snap_b / SNAPSHOT_META_NAME).is_file()


def test_delete_site_unknown_site_raises(tmp_path):
    with pytest.raises(UnknownSite):
        delete_site("no-such-site", root=tmp_path)


def test_delete_site_refuses_a_path_outside_the_sites_root(tmp_path):
    sites_root_ = tmp_path / "sites"
    sites_root_.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keepme.txt").write_text("do not delete", encoding="utf-8")

    with pytest.raises(UnknownSite):
        delete_site("../outside", root=sites_root_)

    assert outside.is_dir()
    assert (outside / "keepme.txt").is_file()


# --- ensure_default_site -------------------------------------------------


def test_ensure_default_site_creates_it_once(tmp_path):
    assert list_sites(root=tmp_path) == []
    meta = ensure_default_site(root=tmp_path)
    assert meta.site_id == DEFAULT_SITE_ID
    assert meta.site_name == DEFAULT_SITE_NAME
    assert [s["site_id"] for s in list_sites(root=tmp_path)] == [DEFAULT_SITE_ID]


def test_ensure_default_site_is_idempotent(tmp_path):
    first = ensure_default_site(root=tmp_path)
    second = ensure_default_site(root=tmp_path)
    assert first.to_dict() == second.to_dict()
    assert len(list_sites(root=tmp_path)) == 1


def test_ensure_default_site_does_not_use_up_the_dash_two_suffix(tmp_path):
    """ensure_default_site is called before the directory exists, so the
    slug it gets is always the bare "default" - no collision, no -2."""
    meta = ensure_default_site(root=tmp_path)
    assert meta.site_id == "default"


# --- (b) area create/list within a site, slug collision --------------------


def test_create_area_requires_a_real_site(tmp_path):
    with pytest.raises(UnknownSite):
        create_area("no-such-site", "Salon", root=tmp_path)


def test_create_area_suffixes_on_slug_collision(tmp_path):
    site = _site(tmp_path)
    first = create_area(site.site_id, "Salon", root=tmp_path)
    second = create_area(site.site_id, "Salon", root=tmp_path)
    assert first.area_id == "salon"
    assert second.area_id == "salon-2"
    assert (tmp_path / site.site_id / AREAS_DIRNAME / "salon" / AREA_META_NAME).is_file()
    assert (tmp_path / site.site_id / AREAS_DIRNAME / "salon-2" / AREA_META_NAME).is_file()


def test_create_area_keeps_counting_past_two(tmp_path):
    site = _site(tmp_path)
    ids = {create_area(site.site_id, "Mutfak", root=tmp_path).area_id for _ in range(4)}
    assert ids == {"mutfak", "mutfak-2", "mutfak-3", "mutfak-4"}


def test_same_area_name_in_two_different_sites_are_two_separate_areas(tmp_path):
    """The core claim of "an area name is unique within its site": the SAME
    name in two different sites is not a collision at all - each gets the
    bare slug, no -2 suffix, because each site's areas/ directory is checked
    separately."""
    site_a = create_site("Ev", root=tmp_path)
    site_b = create_site("Ofis", root=tmp_path)
    area_a = create_area(site_a.site_id, "Salon", root=tmp_path)
    area_b = create_area(site_b.site_id, "Salon", root=tmp_path)
    assert area_a.area_id == "salon"
    assert area_b.area_id == "salon"  # no -2: different site, not a collision
    assert (tmp_path / site_a.site_id / AREAS_DIRNAME / "salon").is_dir()
    assert (tmp_path / site_b.site_id / AREAS_DIRNAME / "salon").is_dir()


# --- (c) create_area with an unusable name ----------------------------------


def test_create_area_with_unusable_name_raises_and_creates_nothing(tmp_path):
    site = _site(tmp_path)
    with pytest.raises(ValueError):
        create_area(site.site_id, "...", root=tmp_path)
    # slugify_name raises before any directory is touched - not even an
    # empty areas/ is created.
    assert not (tmp_path / site.site_id / AREAS_DIRNAME).exists()


# --- (d) create_area + list_areas round-trip --------------------------------


def test_create_area_and_list_areas_round_trip(tmp_path):
    site = _site(tmp_path)
    created = create_area(site.site_id, "Salon", description="Ana oturma alani", root=tmp_path)
    areas = list_areas(site.site_id, root=tmp_path)
    assert len(areas) == 1
    assert areas[0]["area_id"] == created.area_id
    assert areas[0]["broken"] is False
    assert areas[0]["area_name"] == "Salon"
    assert areas[0]["description"] == "Ana oturma alani"
    assert areas[0]["snapshot_count"] == 0
    assert areas[0]["measurement_count"] == 0


def test_list_areas_on_missing_site_is_empty(tmp_path):
    assert list_areas("no-such-site", root=tmp_path) == []


def test_list_areas_counts_completed_snapshots_and_measurements(tmp_path):
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    snap_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 10, 30, 0), root=tmp_path)
    write_snapshot_meta(snap_dir, _snapshot_meta(snapshot_id=snap_dir.name))

    areas = list_areas(site.site_id, root=tmp_path)
    assert areas[0]["snapshot_count"] == 1
    assert areas[0]["measurement_count"] == 10


def test_running_snapshot_does_not_count_toward_area_totals(tmp_path):
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    running_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 10, 30, 0), root=tmp_path)
    write_snapshot_meta(
        running_dir, _snapshot_meta(snapshot_id=running_dir.name, status="running", ended_at=None)
    )
    done_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 11, 0, 0), root=tmp_path)
    write_snapshot_meta(done_dir, _snapshot_meta(snapshot_id=done_dir.name))

    areas = list_areas(site.site_id, root=tmp_path)
    assert areas[0]["snapshot_count"] == 1
    assert areas[0]["measurement_count"] == 10


def test_a_snapshot_without_json_is_unreadable_not_counted(tmp_path):
    """A snapshot saved as csv / anon-json only. The counts say what the
    report can use (nothing from it); unreadable_count says it is there.
    Decided from the meta's formats alone. NEGATIVE CONTROL 4: count without
    looking at formats and the first assertion fails."""
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    csv_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 10, 0, 0), root=tmp_path)
    write_snapshot_meta(csv_dir, _snapshot_meta(
        snapshot_id=csv_dir.name, formats=["csv"], started_at="2026-09-11T10:00:00+00:00"))

    [entry] = list_areas(site.site_id, root=tmp_path)
    assert entry["snapshot_count"] == 0
    assert entry["measurement_count"] == 0
    assert entry["unreadable_count"] == 1
    assert entry["last_at"] == "2026-09-11T10:00:00+00:00"  # it was still taken

    json_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 11, 0, 0), root=tmp_path)
    write_snapshot_meta(json_dir, _snapshot_meta(
        snapshot_id=json_dir.name, formats=["json", "csv"], started_at="2026-09-11T11:00:00+00:00"))
    [entry] = list_areas(site.site_id, root=tmp_path)
    assert (entry["snapshot_count"], entry["measurement_count"], entry["unreadable_count"]) == (1, 10, 1)
    assert entry["last_at"] == "2026-09-11T11:00:00+00:00"


def test_list_areas_carries_last_at_from_the_same_pass_as_the_counts(tmp_path):
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    [empty] = list_areas(site.site_id, root=tmp_path)
    assert empty["last_at"] is None and empty["unreadable_count"] == 0
    for hour in (9, 11, 10):
        d = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, hour, 0, 0), root=tmp_path)
        write_snapshot_meta(d, _snapshot_meta(snapshot_id=d.name, started_at=f"2026-09-11T{hour:02d}:00:00+00:00"))
    [entry] = list_areas(site.site_id, root=tmp_path)
    assert entry["last_at"] == "2026-09-11T11:00:00+00:00"
    assert entry["snapshot_count"] == 3


def test_a_broken_meta_carries_a_code_the_screen_can_name(tmp_path):
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    cases = {
        "record_not_json": lambda d: (d / SNAPSHOT_META_NAME).write_text("{not json", encoding="utf-8"),
        "record_unreadable": lambda d: (d / SNAPSHOT_META_NAME).write_bytes(b"\xff\xfe"),
        "record_schema": lambda d: (d / SNAPSHOT_META_NAME).write_text('{"schema_version": 99}', encoding="utf-8"),
        "record_missing_field": lambda d: (d / SNAPSHOT_META_NAME).write_text('{"schema_version": 1}', encoding="utf-8"),
        "record_missing": lambda d: None,
    }
    for hour, (code, damage) in enumerate(cases.items(), start=1):
        d = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, hour, 0, 0), root=tmp_path)
        damage(d)
        with pytest.raises(BrokenSnapshotMeta) as exc:
            read_snapshot_meta(d)
        assert exc.value.code == code, code
        assert code in RECORD_CODES
    by_id = {s["snapshot_id"]: s for s in list_snapshots(site.site_id, area.area_id, root=tmp_path)}
    assert sorted(s["code"] for s in by_id.values()) == sorted(cases)
    assert all(s["broken"] for s in by_id.values())


def test_a_broken_snapshot_is_excluded_from_both_counts_the_same_way(tmp_path):
    """snapshot_count and measurement_count used to disagree on this: the
    former counted every entry list_snapshots() returns, broken included;
    the latter already excluded broken ones. A screen showing both side by
    side ("2 snapshot - 20 measurements") cannot afford two different
    answers to "how many snapshots" in the same response."""
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    good_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 10, 0, 0), root=tmp_path)
    write_snapshot_meta(good_dir, _snapshot_meta(snapshot_id=good_dir.name))

    broken_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 11, 0, 0), root=tmp_path)
    (broken_dir / SNAPSHOT_META_NAME).write_text("{not json", encoding="utf-8")

    areas = list_areas(site.site_id, root=tmp_path)
    assert areas[0]["snapshot_count"] == 1
    assert areas[0]["measurement_count"] == 10


# --- (e) broken area.json ----------------------------------------------------


def test_broken_area_json_is_reported_not_hidden(tmp_path):
    site = _site(tmp_path)
    broken_dir = tmp_path / site.site_id / AREAS_DIRNAME / "mutfak"
    broken_dir.mkdir(parents=True)
    (broken_dir / AREA_META_NAME).write_text("{not json", encoding="utf-8")

    areas = list_areas(site.site_id, root=tmp_path)
    assert len(areas) == 1
    assert areas[0]["area_id"] == "mutfak"
    assert areas[0]["broken"] is True
    assert areas[0]["code"] == "record_not_json"
    assert "reason" not in areas[0]


def test_missing_area_json_is_broken(tmp_path):
    empty_dir = tmp_path / "bos"
    empty_dir.mkdir(parents=True)
    with pytest.raises(BrokenAreaMeta):
        _read_area_meta(empty_dir)


def test_area_meta_roundtrips():
    meta = AreaMeta(
        site_id="ev", area_id="salon", area_name="Salon", description=None,
        created_at="2026-09-11T10:00:00+00:00",
    )
    roundtripped = AreaMeta.from_dict(meta.to_dict())
    assert roundtripped.to_dict() == meta.to_dict()
    assert roundtripped.site_id == "ev"


def test_area_meta_description_roundtrips():
    meta = AreaMeta(
        site_id="ev", area_id="salon", area_name="Salon", description="Pencereli, guneye bakan",
        created_at="2026-09-11T10:00:00+00:00",
    )
    assert AreaMeta.from_dict(meta.to_dict()).description == "Pencereli, guneye bakan"


# --- (f) SnapshotMeta round-trip, all fields --------------------------------


def test_snapshot_statuses_constant():
    assert SNAPSHOT_STATUSES == ("running", "done", "aborted")


def test_snapshot_meta_roundtrips_with_retries():
    meta = _snapshot_meta(
        device_label="Desk PC",
        retries=[
            Retry(scan_index=4, attempts=2, delay_s=1.5, at_utc="2026-09-11T10:30:12+00:00"),
            Retry(scan_index=7, attempts=1, delay_s=0.5, at_utc="2026-09-11T10:30:18+00:00"),
        ],
        last_error="radio busy on turn 5",
    )
    roundtripped = SnapshotMeta.from_dict(meta.to_dict())
    assert roundtripped.to_dict() == meta.to_dict()
    assert roundtripped.site_id == "ev"
    d = meta.to_dict()
    for key in (
        "snapshot_id",
        "site_id",
        "area_id",
        "area_name",
        "started_at",
        "ended_at",
        "status",
        "abort_reason",
        "planned_scans",
        "warmup_scans",
        "scan_count",
        "formats",
        "interface",
        "source_platform",
        "device_label",
        "retries",
        "last_error",
        "connection_start",
        "connection_end",
        "schema_version",
    ):
        assert key in d


def test_snapshot_meta_roundtrips_with_connection_state():
    meta = _snapshot_meta(
        connection_start=ConnectionSnapshot(
            connected=True, bssid="aa:bb:cc:dd:ee:01", ssid="HomeNet", band="5", channel=36,
        ),
        connection_end=ConnectionSnapshot(
            connected=False, bssid=None, ssid=None, band=None, channel=None,
        ),
    )
    assert SnapshotMeta.from_dict(meta.to_dict()).to_dict() == meta.to_dict()
    roundtripped = SnapshotMeta.from_dict(meta.to_dict())
    assert roundtripped.connection_start == meta.connection_start
    assert roundtripped.connection_end == meta.connection_end


def test_read_snapshot_meta_without_connection_fields_returns_unknown(tmp_path):
    """An old snapshot-meta.json, written before connection capture existed,
    has no connection_start/connection_end keys at all - it must still be
    readable (no schema_version bump - see SnapshotMeta's own comment), and
    the missing fields must come back as None ("not recorded"), never as a
    guessed ConnectionSnapshot value."""
    meta = _snapshot_meta()
    d = meta.to_dict()
    del d["connection_start"]
    del d["connection_end"]
    (tmp_path / SNAPSHOT_META_NAME).write_text(json.dumps(d), encoding="utf-8")

    loaded = read_snapshot_meta(tmp_path)
    assert loaded.connection_start is None
    assert loaded.connection_end is None


def test_snapshot_meta_schema_version_independent():
    from glimta.core.recording import SESSION_META_SCHEMA

    assert SNAPSHOT_META_SCHEMA == 1
    # Independence is about the two being defined separately, not that they
    # must differ numerically - both happen to start at 1.
    assert isinstance(SESSION_META_SCHEMA, int)


# --- (g) write_snapshot_meta atomic -----------------------------------------


def test_write_snapshot_meta_leaves_no_tmp_file(tmp_path):
    write_snapshot_meta(tmp_path, _snapshot_meta())
    assert not (tmp_path / (SNAPSHOT_META_NAME + ".tmp")).exists()
    assert (tmp_path / SNAPSHOT_META_NAME).is_file()


def test_write_snapshot_meta_atomic_keeps_old_on_torn_write(tmp_path, monkeypatch):
    good = _snapshot_meta(scan_count=5)
    write_snapshot_meta(tmp_path, good)

    def boom(*_args, **_kwargs):
        raise RuntimeError("crash before replace")

    monkeypatch.setattr("glimta.core.snapshots.os.replace", boom)
    newer = _snapshot_meta(scan_count=9)
    with pytest.raises(RuntimeError):
        write_snapshot_meta(tmp_path, newer)

    assert read_snapshot_meta(tmp_path).scan_count == 5


def test_read_snapshot_meta_missing_is_broken(tmp_path):
    with pytest.raises(BrokenSnapshotMeta) as exc:
        read_snapshot_meta(tmp_path)
    assert "unreadable" in exc.value.reason


def test_read_snapshot_meta_bad_json_is_broken(tmp_path):
    (tmp_path / SNAPSHOT_META_NAME).write_text("{not json", encoding="utf-8")
    with pytest.raises(BrokenSnapshotMeta) as exc:
        read_snapshot_meta(tmp_path)
    assert "JSON" in exc.value.reason


def test_read_snapshot_meta_wrong_schema_version_is_broken(tmp_path):
    payload = _snapshot_meta().to_dict()
    payload["schema_version"] = 2
    (tmp_path / SNAPSHOT_META_NAME).write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BrokenSnapshotMeta):
        read_snapshot_meta(tmp_path)


def test_read_snapshot_meta_missing_required_field_is_broken(tmp_path):
    payload = _snapshot_meta().to_dict()
    del payload["snapshot_id"]
    (tmp_path / SNAPSHOT_META_NAME).write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BrokenSnapshotMeta):
        read_snapshot_meta(tmp_path)


# --- (h) status="running" is invisible to list_snapshots -------------------


def test_a_running_snapshot_with_no_process_behind_it_is_listed_as_interrupted(tmp_path):
    """It used to be left out of the listing entirely - a crashed snapshot
    invisible everywhere at once (measured 2026-09-25). Now it is listed
    with the status a reader can act on (glimta.core.run_state): the live
    one, named by the controller, still reads "running"; any other
    "running" record is "interrupted". NEGATIVE CONTROL 4: hide "running"
    again and a count test fails."""
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    snap_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 10, 30, 0), root=tmp_path)
    write_snapshot_meta(
        snap_dir, _snapshot_meta(snapshot_id=snap_dir.name, status="running", ended_at=None)
    )

    [entry] = list_snapshots(site.site_id, area.area_id, root=tmp_path)
    assert entry["status"] == "interrupted"
    [live] = list_snapshots(site.site_id, area.area_id, root=tmp_path, live_snapshot_id=snap_dir.name)
    assert live["status"] == "running"
    # the area's counts: not counted, but said
    [row] = list_areas(site.site_id, root=tmp_path)
    assert (row["snapshot_count"], row["measurement_count"], row["interrupted_count"]) == (0, 0, 1)
    [row] = list_areas(site.site_id, root=tmp_path, live_snapshot_id=snap_dir.name)
    assert (row["snapshot_count"], row["interrupted_count"]) == (0, 0)  # the live one is neither


def test_list_snapshots_shows_completed_and_aborted(tmp_path):
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    completed_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 10, 0, 0), root=tmp_path)
    write_snapshot_meta(completed_dir, _snapshot_meta(snapshot_id=completed_dir.name, status="done"))
    aborted_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 11, 0, 0), root=tmp_path)
    write_snapshot_meta(
        aborted_dir,
        _snapshot_meta(
            snapshot_id=aborted_dir.name, status="aborted", abort_reason="user_stop", scan_count=4
        ),
    )

    snaps = list_snapshots(site.site_id, area.area_id, root=tmp_path)
    statuses = {item["status"] for item in snaps}
    assert statuses == {"done", "aborted"}


def test_list_snapshots_on_missing_area_is_empty(tmp_path):
    site = _site(tmp_path)
    assert list_snapshots(site.site_id, "hic-yok", root=tmp_path) == []


def test_list_snapshots_on_missing_site_is_empty(tmp_path):
    assert list_snapshots("hic-yok", "hic-yok", root=tmp_path) == []


def test_broken_snapshot_meta_is_reported_not_hidden(tmp_path):
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    broken_dir = (
        tmp_path / site.site_id / AREAS_DIRNAME / area.area_id / SNAPSHOTS_DIRNAME / "2026-09-11_12-00-00"
    )
    broken_dir.mkdir(parents=True)
    (broken_dir / SNAPSHOT_META_NAME).write_text("{not json", encoding="utf-8")

    snaps = list_snapshots(site.site_id, area.area_id, root=tmp_path)
    assert len(snaps) == 1
    assert snaps[0]["broken"] is True


# --- (i) delete_snapshot_dir rejects paths outside sites_root() ------------


def test_delete_snapshot_dir_refuses_a_path_outside_sites_root(monkeypatch, tmp_path):
    xdg_home = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_home))

    outside = tmp_path / "elsewhere" / "some-dir"
    outside.mkdir(parents=True)
    (outside / "keepme.txt").write_text("do not delete", encoding="utf-8")

    with pytest.raises(ValueError):
        delete_snapshot_dir(outside)

    assert outside.is_dir()
    assert (outside / "keepme.txt").is_file()


def test_delete_snapshot_dir_removes_a_path_inside_sites_root(monkeypatch, tmp_path):
    xdg_home = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_home))

    inside = sites_root() / "ev" / AREAS_DIRNAME / "salon" / SNAPSHOTS_DIRNAME / "2026-09-11_10-30-00"
    inside.mkdir(parents=True)
    (inside / "scan_00.json").write_text("{}", encoding="utf-8")

    delete_snapshot_dir(inside)
    assert not inside.exists()


# --- delete_area ------------------------------------------------------------


def test_delete_area_removes_it_whole_and_leaves_a_sibling_area_untouched(tmp_path):
    """The core claim: deleting one area must not touch anything else
    under the same site - a sibling area's own directory and data stay
    exactly as they were."""
    site = _site(tmp_path)
    area_a = create_area(site.site_id, "Salon", root=tmp_path)
    area_b = create_area(site.site_id, "Mutfak", root=tmp_path)
    snap_dir = create_snapshot_dir(site.site_id, area_a.area_id, datetime(2026, 9, 11, 10, 0, 0), root=tmp_path)
    write_snapshot_meta(snap_dir, _snapshot_meta(snapshot_id=snap_dir.name, area_id=area_a.area_id))
    sibling_snap_dir = create_snapshot_dir(
        site.site_id, area_b.area_id, datetime(2026, 9, 11, 11, 0, 0), root=tmp_path
    )
    write_snapshot_meta(sibling_snap_dir, _snapshot_meta(snapshot_id=sibling_snap_dir.name, area_id=area_b.area_id))

    delete_area(site.site_id, area_a.area_id, root=tmp_path)

    assert not (tmp_path / site.site_id / AREAS_DIRNAME / area_a.area_id).exists()
    ids = [entry["area_id"] for entry in list_areas(site.site_id, root=tmp_path)]
    assert area_a.area_id not in ids
    # the sibling area, its directory and its own snapshot: all untouched.
    assert area_b.area_id in ids
    assert (tmp_path / site.site_id / AREAS_DIRNAME / area_b.area_id).is_dir()
    assert sibling_snap_dir.is_dir()
    assert (sibling_snap_dir / SNAPSHOT_META_NAME).is_file()


def test_delete_area_unknown_area_raises(tmp_path):
    site = _site(tmp_path)
    with pytest.raises(UnknownArea):
        delete_area(site.site_id, "no-such-area", root=tmp_path)


def test_delete_area_refuses_a_path_outside_the_sites_root(tmp_path):
    sites_root_ = tmp_path / "sites"
    (sites_root_ / DEFAULT_SITE_ID / AREAS_DIRNAME).mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keepme.txt").write_text("do not delete", encoding="utf-8")

    with pytest.raises(UnknownArea):
        delete_area(DEFAULT_SITE_ID, "../../../outside", root=sites_root_)

    assert outside.is_dir()
    assert (outside / "keepme.txt").is_file()


# --- (j) write_snapshot_scan writes the requested formats -------------------


def test_write_snapshot_scan_writes_requested_formats(tmp_path):
    written = write_snapshot_scan(tmp_path, 1, _result(), ["json", "csv", "anon-json"])
    assert [p.name for p in written] == ["scan_01.json", "scan_01.csv", "scan_01.anon.json"]
    assert all(p.is_file() for p in written)


def test_write_snapshot_scan_json_only(tmp_path):
    written = write_snapshot_scan(tmp_path, 3, _result(), ["json"])
    assert written == [tmp_path / "scan_03.json"]


# --- (k) warmup scan (index 0) is written and excluded from scan_count -----


def test_full_snapshot_writes_warmup_plus_ten_and_meta_scan_count_is_ten(tmp_path):
    site = _site(tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    snap_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 10, 30, 0), root=tmp_path)

    # Warmup (index 0) plus ten measurement scans (index 1..10).
    for index in range(0, 11):
        write_snapshot_scan(snap_dir, index, _result(), ["json"])

    write_snapshot_meta(
        snap_dir,
        _snapshot_meta(snapshot_id=snap_dir.name, planned_scans=11, warmup_scans=1, scan_count=10),
    )

    assert (snap_dir / "scan_00.json").is_file()  # warmup, explicitly checked
    scan_files = sorted(p.name for p in snap_dir.glob("scan_*.json"))
    assert scan_files == [f"scan_{i:02d}.json" for i in range(0, 11)]

    meta = read_snapshot_meta(snap_dir)
    assert meta.scan_count == 10
    assert meta.warmup_scans == 1
    assert meta.planned_scans == 11


# --- end-to-end: site -> area -> snapshot -> read back ----------------------


def test_end_to_end_site_area_snapshot_round_trip(tmp_path):
    """Create a site, create an area in it, write a snapshot, read
    everything back through the listing functions - the whole tree working
    together, not just each function in isolation."""
    site = create_site("Ev", description="Aile evi", root=tmp_path)
    area = create_area(site.site_id, "Salon", description="Ana oturma alani", root=tmp_path)
    snap_dir = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 10, 30, 0), root=tmp_path)
    for index in range(0, 11):
        write_snapshot_scan(snap_dir, index, _result(), ["json"])
    write_snapshot_meta(
        snap_dir,
        _snapshot_meta(
            snapshot_id=snap_dir.name, area_id=area.area_id, area_name=area.area_name,
            planned_scans=11, warmup_scans=1, scan_count=10,
        ),
    )

    assert snap_dir == (
        tmp_path / site.site_id / AREAS_DIRNAME / area.area_id / SNAPSHOTS_DIRNAME / snap_dir.name
    )

    sites = list_sites(root=tmp_path)
    assert [s["site_id"] for s in sites] == [site.site_id]
    assert sites[0]["area_count"] == 1

    areas = list_areas(site.site_id, root=tmp_path)
    assert [a["area_id"] for a in areas] == [area.area_id]
    assert areas[0]["snapshot_count"] == 1
    assert areas[0]["measurement_count"] == 10

    snaps = list_snapshots(site.site_id, area.area_id, root=tmp_path)
    assert [s["snapshot_id"] for s in snaps] == [snap_dir.name]
    assert snaps[0]["scan_count"] == 10

    meta = read_snapshot_meta(snap_dir)
    assert meta.area_id == area.area_id
    assert meta.scan_count == 10


def test_old_snapshot_meta_without_origin_key_reads_as_none(tmp_path):
    """`origin` was added additively - a snapshot-meta.json written before
    it has no key and reads back as None ("taken directly")."""
    import json

    from glimta.core.snapshots import SNAPSHOT_META_NAME, read_snapshot_meta

    data = {
        "schema_version": 1, "snapshot_id": "2026-09-11_10-30-00", "site_id": "default",
        "area_id": "salon", "area_name": "Salon", "started_at": "t", "ended_at": "t",
        "status": "done", "abort_reason": None, "planned_scans": 11, "warmup_scans": 1,
        "scan_count": 10, "formats": ["json"], "interface": "wlp2s0",
        "source_platform": "linux", "device_label": None, "retries": [],
    }
    (tmp_path / SNAPSHOT_META_NAME).write_text(json.dumps(data), encoding="utf-8")
    meta = read_snapshot_meta(tmp_path)
    assert meta.origin is None
    assert meta.to_dict()["origin"] is None


def test_snapshot_meta_origin_round_trips(tmp_path):
    from glimta.core.snapshots import SnapshotMeta, read_snapshot_meta, write_snapshot_meta

    meta = SnapshotMeta(
        snapshot_id="2026-09-11_10-30-00", site_id="default", area_id="salon", area_name="Salon",
        started_at="t", ended_at="t", status="done", abort_reason=None, planned_scans=11,
        warmup_scans=1, scan_count=10, formats=["json"], interface="wlp2s0",
        source_platform="linux", device_label=None,
        origin={"kind": "walktest", "walktest_id": "2026-09-17_09-00-00"},
    )
    write_snapshot_meta(tmp_path, meta)
    assert read_snapshot_meta(tmp_path).origin == {"kind": "walktest", "walktest_id": "2026-09-17_09-00-00"}


# --- safe_child: an id from outside names a direct child or nothing --------

BAD_IDS = ["..", "../..", ".", "", "a/b", "a\\b", "a\0b"]


def _tree(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


@pytest.mark.parametrize("name", BAD_IDS)
def test_safe_child_refuses_names_that_are_not_a_plain_child(tmp_path, name):
    with pytest.raises(ValueError):
        safe_child(tmp_path, name)


def test_safe_child_returns_the_resolved_direct_child(tmp_path):
    assert safe_child(tmp_path, "ev") == tmp_path.resolve() / "ev"


def test_safe_child_refuses_a_symlink_pointing_out(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "sites"
    root.mkdir()
    (root / "link").symlink_to(outside)
    with pytest.raises(ValueError):
        safe_child(root, "link")


@pytest.mark.parametrize("site_id", BAD_IDS)
def test_delete_site_with_a_bad_id_deletes_nothing(tmp_path, site_id):
    """``delete_site("..")`` used to pass the old "under the sites root"
    check when the root's parent was the root's own ancestor - and every
    id in BAD_IDS names something other than a site."""
    root = tmp_path / "sites"
    create_site("Ev", root=root)
    (tmp_path / "keepme.txt").write_text("do not delete", encoding="utf-8")
    before = _tree(tmp_path)
    with pytest.raises(UnknownSite):
        delete_site(site_id, root=root)
    assert _tree(tmp_path) == before


@pytest.mark.parametrize("area_id", BAD_IDS)
def test_delete_area_with_a_bad_id_deletes_nothing(tmp_path, area_id):
    site = create_site("Ev", root=tmp_path)
    create_area(site.site_id, "Salon", root=tmp_path)
    before = _tree(tmp_path)
    with pytest.raises(UnknownArea):
        delete_area(site.site_id, area_id, root=tmp_path)
    assert _tree(tmp_path) == before


def test_delete_area_with_a_bad_site_id_deletes_nothing(tmp_path):
    site = create_site("Ev", root=tmp_path)
    create_area(site.site_id, "Salon", root=tmp_path)
    before = _tree(tmp_path)
    with pytest.raises(UnknownSite):
        delete_area("..", "salon", root=tmp_path)
    assert _tree(tmp_path) == before


def test_delete_snapshot_dir_refuses_a_dotdot_last_segment(monkeypatch, tmp_path):
    """``<area>/snapshots/..`` resolves to the area directory, which IS
    under sites_root(): the old check let it through."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    snapshot = sites_root() / "ev" / AREAS_DIRNAME / "salon" / SNAPSHOTS_DIRNAME / "2026-09-11_10-30-00"
    snapshot.mkdir(parents=True)
    before = _tree(tmp_path)
    with pytest.raises(ValueError):
        delete_snapshot_dir(snapshot / "..")
    assert _tree(tmp_path) == before


@pytest.mark.parametrize("site_id", ["..", "a/b"])
def test_rename_site_with_a_bad_id_writes_nothing(tmp_path, site_id):
    create_site("Ev", root=tmp_path / "sites")
    before = _tree(tmp_path)
    with pytest.raises(UnknownSite):
        rename_site(site_id, "Yeni", root=tmp_path / "sites")
    assert _tree(tmp_path) == before


@pytest.mark.parametrize("area_id", ["..", "a/b"])
def test_rename_area_with_a_bad_id_writes_nothing(tmp_path, area_id):
    site = create_site("Ev", root=tmp_path)
    create_area(site.site_id, "Salon", root=tmp_path)
    before = _tree(tmp_path)
    with pytest.raises(UnknownArea):
        rename_area(site.site_id, area_id, "Yeni", root=tmp_path)
    assert _tree(tmp_path) == before


# --- a symlinked id names nothing: a link to a sibling would otherwise
# pass the direct-child rule and rmtree would delete the sibling ------------


def test_safe_child_refuses_a_symlink_to_a_sibling(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(ValueError):
        safe_child(tmp_path, "link")


def test_delete_site_through_a_symlink_keeps_the_sibling(tmp_path):
    real = create_site("Ev", root=tmp_path)
    (tmp_path / "link").symlink_to(tmp_path / real.site_id)
    before = _tree(tmp_path)
    with pytest.raises(UnknownSite):
        delete_site("link", root=tmp_path)
    assert _tree(tmp_path) == before
    assert (tmp_path / real.site_id / SITE_META_NAME).is_file()


def test_delete_area_through_a_symlink_keeps_the_sibling(tmp_path):
    site = create_site("Ev", root=tmp_path)
    area = create_area(site.site_id, "Salon", root=tmp_path)
    areas = tmp_path / site.site_id / AREAS_DIRNAME
    (areas / "link").symlink_to(areas / area.area_id)
    before = _tree(tmp_path)
    with pytest.raises(UnknownArea):
        delete_area(site.site_id, "link", root=tmp_path)
    assert _tree(tmp_path) == before
    assert (areas / area.area_id / AREA_META_NAME).is_file()


def test_delete_snapshot_dir_through_a_symlink_keeps_the_sibling(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    snapshots = sites_root() / "ev" / AREAS_DIRNAME / "salon" / SNAPSHOTS_DIRNAME
    real = snapshots / "2026-09-11_10-30-00"
    real.mkdir(parents=True)
    (real / "scan_00.json").write_text("{}", encoding="utf-8")
    (snapshots / "link").symlink_to(real)
    before = _tree(tmp_path)
    with pytest.raises(ValueError):
        delete_snapshot_dir(snapshots / "link")
    assert _tree(tmp_path) == before
    assert (real / "scan_00.json").is_file()


# --- ids on the read path go through safe_child too ----------------------------


def test_list_snapshots_and_list_areas_answer_nothing_for_an_id_that_names_no_child(tmp_path):
    root = tmp_path / "sites"
    create_site("Ev", root=root)
    site = next(s for s in list_sites(root=root) if s["site_name"] == "Ev")["site_id"]
    create_area(site, "Salon", root=root)
    outside = tmp_path / "outside" / SNAPSHOTS_DIRNAME / "2026-01-01_00-00-00"
    outside.mkdir(parents=True)
    (root / "x" / SNAPSHOTS_DIRNAME / "2026-01-01_00-00-00").mkdir(parents=True)
    for area_id in (str(tmp_path / "outside"), "..", "../../x", "salon/../salon", "", "/"):
        assert list_snapshots(site, area_id, root=root) == [], area_id
    for site_id in (str(tmp_path / "outside"), "..", "", "/", "ev/../ev"):
        assert list_areas(site_id, root=root) == [], site_id
    assert [a["area_id"] for a in list_areas(site, root=root)] == ["salon"]


def test_create_snapshot_dir_makes_nothing_for_an_id_that_names_no_child(tmp_path):
    root = tmp_path / "sites"
    create_site("Ev", root=root)
    site = next(s for s in list_sites(root=root) if s["site_name"] == "Ev")["site_id"]
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    for area_id in ("..", "../../x", str(tmp_path / "outside"), "a/b"):
        with pytest.raises(UnknownArea):
            create_snapshot_dir(site, area_id, datetime(2026, 1, 1), root=root)
    with pytest.raises(UnknownSite):
        create_snapshot_dir("..", "salon", datetime(2026, 1, 1), root=root)
    assert sorted(str(p) for p in tmp_path.rglob("*")) == before


def test_place_names_reads_the_names_only_and_skips_what_is_broken(tmp_path, monkeypatch):
    """What a Hedy turn reads every time: site.json and area.json, in id
    order, areas before their site; never a snapshot's meta (one is made
    unreadable and nothing notices). A broken area and a site without its
    meta are left out, the stock default site lends its areas and no name,
    and a renamed default site is a named place."""
    import glimta.core.snapshots as snapshots

    home = create_site("Home", root=tmp_path)
    create_area(home.site_id, "Kitchen", root=tmp_path)
    create_area(home.site_id, "Attic", root=tmp_path)
    cabin = create_site("Cabin", root=tmp_path)
    create_area(cabin.site_id, "Porch", root=tmp_path)
    ensure_default_site(root=tmp_path)
    create_area(DEFAULT_SITE_ID, "Hall", root=tmp_path)
    (tmp_path / "ruin").mkdir()                                             # a site dir without site.json
    (tmp_path / home.site_id / AREAS_DIRNAME / "attic" / AREA_META_NAME).write_text("{", encoding="utf-8")
    folder = create_snapshot_dir(home.site_id, "kitchen", datetime(2026, 9, 29, 11, 0, 0), root=tmp_path)
    (folder / SNAPSHOT_META_NAME).write_text("not json", encoding="utf-8")
    for name in ("read_snapshot_meta", "list_snapshots", "list_areas", "list_sites"):
        monkeypatch.setattr(snapshots, name, lambda *a, _name=name, **k: pytest.fail(f"{_name} was called"))

    assert place_names(root=tmp_path) == [("Cabin", ["Porch"]), (None, ["Hall"]), ("Home", ["Kitchen"])]
    rename_site(DEFAULT_SITE_ID, "Flat", root=tmp_path)
    assert place_names(root=tmp_path)[1] == ("Flat", ["Hall"])
    assert place_names(root=tmp_path / "nowhere") == []
