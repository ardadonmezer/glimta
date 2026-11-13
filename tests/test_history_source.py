"""The source abstraction: ScanRef, UploadedBytesSource, the registry, and the
one read path load_record() shares across every source.
"""

from __future__ import annotations

import json

import pytest

from glimta.core.history_source import (
    UPLOAD_TTL_SECONDS,
    InvalidScanRef,
    ScanNotFound,
    ScanRef,
    SourceRegistry,
    UploadedBytesSource,
    load_record,
)
from glimta.core.scan_schema import CURRENT_SCHEMA, InvalidScanRecord, LoadedRecord


def _scan_dict() -> dict:
    return {
        "schema_version": CURRENT_SCHEMA,
        "scanned_at": "2026-08-31T12:00:00+00:00",
        "interface": "wlp2s0",
        "source": "iw:wlp2s0",
        "source_platform": "linux",
        "networks": [{"bssid": "04:d9:f5:a5:cb:88", "hidden": False}],
    }


def _scan_bytes() -> bytes:
    return json.dumps(_scan_dict()).encode()


# --- ScanRef ------------------------------------------------------------


def test_scanref_parses_every_scheme():
    for ref, scheme, rest in [
        ("local:2026-08-31_14-00-00_5min/3", "local", "2026-08-31_14-00-00_5min/3"),
        ("imported:foo.json", "imported", "foo.json"),
        ("manual:2026-08-31_15-22-10.json", "manual", "2026-08-31_15-22-10.json"),
        ("upload:abc123", "upload", "abc123"),
    ]:
        parsed = ScanRef.parse(ref)
        assert (parsed.scheme, parsed.rest) == (scheme, rest)
        assert str(parsed) == ref


def test_scanref_rejects_a_ref_with_no_colon():
    with pytest.raises(InvalidScanRef):
        ScanRef.parse("localsessions")


def test_scanref_rejects_an_unknown_scheme():
    with pytest.raises(InvalidScanRef):
        ScanRef.parse("s3:bucket/key")


def test_scanref_rejects_an_empty_rest():
    with pytest.raises(InvalidScanRef):
        ScanRef.parse("local:")


def test_scanref_keeps_extra_colons_in_the_rest():
    parsed = ScanRef.parse("upload:a:b:c")
    assert parsed.rest == "a:b:c"


# --- UploadedBytesSource ---------------------------------------------


def test_upload_ttl_is_fifteen_minutes():
    assert UPLOAD_TTL_SECONDS == 15 * 60


def test_put_then_read_returns_the_same_bytes():
    source = UploadedBytesSource()
    token = source.put(b"hello")
    assert source.read_bytes(ScanRef("upload", token)) == b"hello"


def test_put_returns_distinct_unguessable_ids():
    source = UploadedBytesSource()
    tokens = {source.put(b"x") for _ in range(5)}
    assert len(tokens) == 5
    assert all(len(t) > 16 for t in tokens)


def test_an_unknown_id_is_not_found():
    with pytest.raises(ScanNotFound):
        UploadedBytesSource().read_bytes(ScanRef("upload", "nope"))


def test_an_upload_lapses_after_the_ttl():
    now = [1000.0]
    source = UploadedBytesSource(ttl_seconds=900.0, clock=lambda: now[0])
    token = source.put(b"data")
    now[0] += 899.0
    assert source.read_bytes(ScanRef("upload", token)) == b"data"
    now[0] += 2.0  # now past 900
    with pytest.raises(ScanNotFound):
        source.read_bytes(ScanRef("upload", token))


def test_a_lapsed_upload_is_evicted_on_the_read_that_finds_it_gone():
    now = [0.0]
    source = UploadedBytesSource(ttl_seconds=10.0, clock=lambda: now[0])
    token = source.put(b"data")
    now[0] = 20.0
    with pytest.raises(ScanNotFound):
        source.read_bytes(ScanRef("upload", token))
    assert token not in source._items


# --- registry + load_record ----------------------------------------


def _registry() -> tuple[SourceRegistry, UploadedBytesSource]:
    uploads = UploadedBytesSource()
    return SourceRegistry([uploads]), uploads


def test_registry_routes_to_the_source_that_owns_the_scheme():
    registry, uploads = _registry()
    token = uploads.put(b"payload")
    assert registry.read_bytes(ScanRef("upload", token)) == b"payload"


def test_registry_rejects_a_scheme_no_source_owns():
    registry, _ = _registry()
    with pytest.raises(InvalidScanRef):
        registry.read_bytes(ScanRef("local", "whatever"))


def test_load_record_returns_a_loaded_record_from_an_upload():
    registry, uploads = _registry()
    token = uploads.put(_scan_bytes())
    loaded = load_record(f"upload:{token}", registry)
    assert isinstance(loaded, LoadedRecord)
    assert loaded.original_schema_version == CURRENT_SCHEMA
    assert loaded.result.networks[0].bssid == "04:d9:f5:a5:cb:88"


def test_load_record_rejects_a_bad_ref():
    registry, _ = _registry()
    with pytest.raises(InvalidScanRef):
        load_record("nonsense", registry)


def test_load_record_propagates_not_found():
    registry, _ = _registry()
    with pytest.raises(ScanNotFound):
        load_record("upload:missing", registry)


def test_load_record_turns_corrupt_json_into_invalid_scan_record():
    registry, uploads = _registry()
    token = uploads.put(b"{not json")
    with pytest.raises(InvalidScanRecord):
        load_record(f"upload:{token}", registry)


# --- LocalFilesystemSource: the path-traversal defence -------------

from pathlib import Path  # noqa: E402

from glimta.core.history_source import InvalidScanPath, LocalFilesystemSource  # noqa: E402


def _local_root(tmp_path) -> Path:
    root = tmp_path / "glimta" / "scans"
    root.mkdir(parents=True)
    return root


def test_local_reads_a_recorded_scan(tmp_path):
    root = _local_root(tmp_path)
    session = root / "2026-08-31_14-00-00_5min"
    session.mkdir()
    (session / "scan_03.json").write_bytes(_scan_bytes())
    source = LocalFilesystemSource(root)
    assert source.read_bytes(ScanRef("local", "2026-08-31_14-00-00_5min/3")) == _scan_bytes()


def test_local_zero_pads_the_index(tmp_path):
    root = _local_root(tmp_path)
    session = root / "s"
    session.mkdir()
    (session / "scan_07.json").write_bytes(_scan_bytes())
    assert LocalFilesystemSource(root).read_bytes(ScanRef("local", "s/07")) == _scan_bytes()


def test_local_reads_imported_and_manual(tmp_path):
    root = _local_root(tmp_path)
    (root / "imported").mkdir()
    (root / "manual").mkdir()
    (root / "imported" / "a.json").write_bytes(b"IMP")
    (root / "manual" / "b.json").write_bytes(b"MAN")
    source = LocalFilesystemSource(root)
    assert source.read_bytes(ScanRef("imported", "a.json")) == b"IMP"
    assert source.read_bytes(ScanRef("manual", "b.json")) == b"MAN"


def test_a_missing_file_is_not_found(tmp_path):
    with pytest.raises(ScanNotFound):
        LocalFilesystemSource(_local_root(tmp_path)).read_bytes(ScanRef("local", "s/1"))


def test_dotdot_in_a_session_name_is_rejected(tmp_path):
    root = _local_root(tmp_path)
    (tmp_path / "secret.txt").write_bytes(b"top secret")
    with pytest.raises(InvalidScanPath):
        LocalFilesystemSource(root).read_bytes(
            ScanRef("local", "../../secret.txt/1")
        )


def test_dotdot_in_an_imported_filename_is_rejected(tmp_path):
    root = _local_root(tmp_path)
    with pytest.raises(InvalidScanPath):
        LocalFilesystemSource(root).read_bytes(ScanRef("imported", "../evil.json"))


def test_a_symlink_pointing_out_of_the_root_is_rejected(tmp_path):
    root = _local_root(tmp_path)
    (root / "imported").mkdir()
    outside = tmp_path / "outside.json"
    outside.write_bytes(b"not yours")
    (root / "imported" / "link.json").symlink_to(outside)
    with pytest.raises(InvalidScanPath):
        LocalFilesystemSource(root).read_bytes(ScanRef("imported", "link.json"))


def test_a_malformed_local_ref_is_rejected(tmp_path):
    source = LocalFilesystemSource(_local_root(tmp_path))
    for rest in ("noslash", "s/notanumber", "/3", "s/"):
        with pytest.raises(InvalidScanPath):
            source.read_bytes(ScanRef("local", rest))


def test_local_source_owns_three_schemes():
    assert set(LocalFilesystemSource.schemes) == {"local", "imported", "manual"}


def test_load_record_through_a_registry_with_both_sources(tmp_path):
    root = _local_root(tmp_path)
    session = root / "sess"
    session.mkdir()
    (session / "scan_01.json").write_bytes(_scan_bytes())
    registry = SourceRegistry([LocalFilesystemSource(root), UploadedBytesSource()])
    loaded = load_record("local:sess/1", registry)
    assert loaded.result.networks[0].bssid == "04:d9:f5:a5:cb:88"


# --- session listing (from meta, broken listed as broken) ---------

from glimta.core.recording import (  # noqa: E402
    SESSION_META_NAME,
    SessionMeta,
    create_session_dir,
    write_session_meta,
)


def _write_session(root, name, *, scan_count=0, status="completed", interval=5,
                   started_at="2026-08-31T12:00:00+00:00", ended_at=None):
    session_dir = root / name
    session_dir.mkdir()
    meta = SessionMeta(
        session_id=name,
        started_at=started_at,
        interval_minutes=interval,
        formats=["json"],
        scan_count=scan_count,
        status=status,
        ended_at=ended_at,
    )
    write_session_meta(session_dir, meta)
    return session_dir


def test_list_sessions_is_empty_when_the_root_does_not_exist(tmp_path):
    assert LocalFilesystemSource(tmp_path / "nope").list_sessions() == []


def test_list_sessions_describes_each_from_its_meta(tmp_path):
    root = _local_root(tmp_path)
    _write_session(root, "2026-08-31_14-00-00_5min", scan_count=12, interval=10)
    [entry] = LocalFilesystemSource(root).list_sessions()
    assert entry["broken"] is False
    assert entry["session_id"] == "2026-08-31_14-00-00_5min"
    assert entry["scan_count"] == 12
    assert entry["interval_minutes"] == 10  # only the meta carries this
    assert entry["status"] == "completed"


def test_list_sessions_reads_the_id_from_the_meta_not_the_directory(tmp_path):
    root = _local_root(tmp_path)
    session_dir = root / "on-disk-name"
    session_dir.mkdir()
    write_session_meta(
        session_dir,
        SessionMeta(
            session_id="from-the-meta",
            started_at="2026-08-31T12:00:00+00:00",
            interval_minutes=5,
            formats=["json"],
        ),
    )
    [entry] = LocalFilesystemSource(root).list_sessions()
    assert entry["session_id"] == "from-the-meta"


def test_a_session_with_no_meta_is_listed_as_broken(tmp_path):
    root = _local_root(tmp_path)
    (root / "orphan").mkdir()
    [entry] = LocalFilesystemSource(root).list_sessions()
    # a code, never the exception's words (the path, the errno) - those go
    # to the log; glimta.core.record_codes
    assert entry == {"session_id": "orphan", "broken": True, "code": "record_missing"}


def test_a_session_with_corrupt_meta_is_listed_as_broken(tmp_path):
    root = _local_root(tmp_path)
    bad = root / "corrupt"
    bad.mkdir()
    (bad / SESSION_META_NAME).write_text("{ not json", encoding="utf-8")
    [entry] = LocalFilesystemSource(root).list_sessions()
    assert entry["broken"] is True
    assert entry["code"] == "record_not_json"
    assert "reason" not in entry


def test_a_broken_session_does_not_hide_the_good_ones(tmp_path):
    root = _local_root(tmp_path)
    _write_session(root, "2026-01-02_00-00-00_5min")
    (root / "2026-01-01_00-00-00_5min").mkdir()  # broken: no meta
    listing = LocalFilesystemSource(root).list_sessions()
    assert {e["session_id"] for e in listing} == {
        "2026-01-02_00-00-00_5min",
        "2026-01-01_00-00-00_5min",
    }
    assert sum(1 for e in listing if e["broken"]) == 1


def test_list_sessions_skips_manual_and_imported_and_stray_files(tmp_path):
    root = _local_root(tmp_path)
    (root / "manual").mkdir()
    (root / "imported").mkdir()
    (root / "notes.txt").write_text("hi", encoding="utf-8")
    _write_session(root, "2026-08-31_14-00-00_5min")
    listing = LocalFilesystemSource(root).list_sessions()
    assert [e["session_id"] for e in listing] == ["2026-08-31_14-00-00_5min"]


def test_list_sessions_is_newest_first_by_started_at_not_by_name(tmp_path):
    """Newest first by the meta's UTC start. The directory name is local
    wall-clock time: across a DST fold two names can sort the other way
    round, so the name is not what the order comes from - here the names
    are deliberately in the opposite order to the starts."""
    root = _local_root(tmp_path)
    _write_session(root, "b-second-by-name", started_at="2026-10-25T00:30:00+00:00")
    _write_session(root, "c-third-by-name", started_at="2026-10-25T01:30:00+00:00")
    _write_session(root, "a-first-by-name", started_at="2026-10-25T00:00:00+00:00")
    ids = [e["session_id"] for e in LocalFilesystemSource(root).list_sessions()]
    assert ids == ["c-third-by-name", "b-second-by-name", "a-first-by-name"]


def test_a_broken_session_sorts_after_the_good_ones(tmp_path):
    root = _local_root(tmp_path)
    (root / "zzz-orphan").mkdir()  # no meta, no start
    _write_session(root, "good", started_at="2026-01-01T00:00:00+00:00")
    ids = [e["session_id"] for e in LocalFilesystemSource(root).list_sessions()]
    assert ids == ["good", "zzz-orphan"]


def test_a_dead_running_session_is_listed_as_interrupted(tmp_path):
    """"running" on disk, no end, and nothing live behind it: interrupted -
    recording.displayed_status, the same rule the auto-scan panel applies."""
    root = _local_root(tmp_path)
    _write_session(root, "dead", status="running", ended_at=None)
    [entry] = LocalFilesystemSource(root).list_sessions()
    assert entry["status"] == "interrupted"


def test_the_live_session_keeps_running_and_the_others_do_not(tmp_path):
    root = _local_root(tmp_path)
    _write_session(root, "live", status="running", started_at="2026-08-31T13:00:00+00:00")
    _write_session(root, "dead", status="running", started_at="2026-08-31T12:00:00+00:00")
    listing = LocalFilesystemSource(root).list_sessions(live_session_id="live")
    assert [(e["session_id"], e["status"]) for e in listing] == [("live", "running"), ("dead", "interrupted")]


def test_a_finished_session_is_listed_as_written(tmp_path):
    root = _local_root(tmp_path)
    for name, status in (("s1", "completed"), ("s2", "stopped"), ("s3", "aborted")):
        _write_session(root, name, status=status, ended_at="2026-08-31T12:30:00+00:00",
                       started_at=f"2026-08-31T12:0{name[1]}:00+00:00")
    statuses = {e["session_id"]: e["status"] for e in LocalFilesystemSource(root).list_sessions()}
    assert statuses == {"s1": "completed", "s2": "stopped", "s3": "aborted"}


def test_a_real_recorded_session_lists_cleanly(tmp_path):
    root = _local_root(tmp_path)
    session_dir = create_session_dir(
        __import__("datetime").datetime(2026, 8, 31, 14, 0, 0), 5, root=root
    )
    write_session_meta(
        session_dir,
        SessionMeta(
            session_id=session_dir.name,
            started_at="2026-08-31T12:00:00+00:00",
            interval_minutes=5,
            formats=["json", "csv"],
            scan_count=3,
        ),
    )
    [entry] = LocalFilesystemSource(root).list_sessions()
    assert entry["broken"] is False
    assert entry["formats"] == ["json", "csv"]


def test_a_new_upload_sweeps_the_lapsed_ones_nobody_read():
    """An upload never read again used to stay for the life of the
    process; put() now sweeps every lapsed one."""
    now = [0.0]
    source = UploadedBytesSource(ttl_seconds=10.0, clock=lambda: now[0])
    for _ in range(100):
        source.put(b"x" * 10)
    now[0] += 1000.0
    fresh = source.put(b"new")
    assert list(source._items) == [fresh]


def test_uploads_are_capped_by_count_and_bytes_oldest_first():
    source = UploadedBytesSource(max_items=3, max_bytes=100)
    first = [source.put(b"a" * 10) for _ in range(3)]
    newest = source.put(b"b" * 10)                    # a fourth: the oldest goes
    assert list(source._items) == first[1:] + [newest]
    big = source.put(b"c" * 85)                       # 115 bytes held: the oldest go until 100 fit
    assert list(source._items) == [newest, big]
    with pytest.raises(ScanNotFound):
        source.read_bytes(ScanRef("upload", first[0]))
    assert source.read_bytes(ScanRef("upload", big)) == b"c" * 85


def test_one_upload_larger_than_the_byte_cap_is_still_held():
    """The body limit is the import route's; the store keeps the newest."""
    source = UploadedBytesSource(max_bytes=10)
    token = source.put(b"z" * 50)
    assert source.read_bytes(ScanRef("upload", token)) == b"z" * 50
