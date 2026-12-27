"""The recorder's on-disk contract: where scans go, and how they are named.

scans_root() follows the XDG Base Directory spec and never a hardcoded path;
on Windows it is the records folder (glimta/core/dirs.py), and each XDG test
below has its Windows counterpart beside it.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import PureWindowsPath

import pytest

from glimta.core.models import Network, ScanResult
from glimta.core.scan_schema import read_record
from glimta.core.recording import (
    FORMATS,
    IMPORTED_DIRNAME,
    MANUAL_DIRNAME,
    SESSION_META_NAME,
    SESSION_META_SCHEMA,
    BrokenSessionMeta,
    SessionMeta,
    SkippedTurn,
    create_session_dir,
    read_session_meta,
    scans_root,
    session_dir_name,
    write_imported_scan,
    write_manual_scan,
    write_scan,
    write_session_meta,
)


def _result() -> ScanResult:
    return ScanResult(
        networks=[
            Network(
                bssid="04:d9:f5:a5:cb:88",
                ssid="bvj",
                band="5",
                channel=36,
                signal_dbm=-47.0,
                station_count=0,
            ),
            Network(bssid="be:dd:c2:6f:78:6a", hidden=True),
        ],
        interface="wlp2s0",
        source="iw:wlp2s0",
        scanned_at="2026-08-31T12:00:00+00:00",
    )


WINDOWS = sys.platform == "win32"

@pytest.mark.linux_only(reason="the XDG data home: Windows reads no XDG variable (glimta/core/dirs.py)")
def test_scans_root_follows_xdg_data_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert scans_root() == tmp_path / "glimta" / "scans"


def test_on_windows_scans_root_follows_glimta_records_dir(windows_dirs, monkeypatch):
    monkeypatch.setenv("GLIMTA_RECORDS_DIR", r"D:\Glimta records")
    assert PureWindowsPath(scans_root()) == PureWindowsPath(r"D:\Glimta records\scans")


@pytest.mark.linux_only(reason="the XDG data home: Windows reads no XDG variable (glimta/core/dirs.py)")
def test_scans_root_falls_back_to_dot_local_share_when_unset(monkeypatch, fake_home):
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    assert scans_root() == fake_home / ".local" / "share" / "glimta" / "scans"


def test_on_windows_scans_root_falls_back_to_documents_when_unset(windows_dirs):
    assert PureWindowsPath(scans_root()) == PureWindowsPath(windows_dirs.documents / "Glimta" / "scans")


@pytest.mark.linux_only(reason="the XDG data home: Windows reads no XDG variable (glimta/core/dirs.py)")
def test_scans_root_ignores_an_empty_xdg_data_home(monkeypatch, fake_home):
    monkeypatch.setenv("XDG_DATA_HOME", "")
    assert scans_root() == fake_home / ".local" / "share" / "glimta" / "scans"


def test_on_windows_scans_root_ignores_an_empty_glimta_records_dir(windows_dirs, monkeypatch):
    monkeypatch.setenv("GLIMTA_RECORDS_DIR", "")
    assert PureWindowsPath(scans_root()) == PureWindowsPath(windows_dirs.documents / "Glimta" / "scans")


@pytest.mark.linux_only(reason="the XDG data home: Windows reads no XDG variable (glimta/core/dirs.py)")
def test_scans_root_ignores_a_relative_xdg_data_home(monkeypatch, fake_home):
    """XDG spec: a relative path in one of these variables is invalid and must
    be ignored, not joined to the cwd."""
    monkeypatch.setenv("XDG_DATA_HOME", "relative/data")
    assert scans_root() == fake_home / ".local" / "share" / "glimta" / "scans"


def test_on_windows_scans_root_ignores_a_relative_glimta_records_dir(windows_dirs, monkeypatch):
    """The same rule for the override: never joined to the cwd."""
    monkeypatch.setenv("GLIMTA_RECORDS_DIR", r"relative\records")
    assert PureWindowsPath(scans_root()) == PureWindowsPath(windows_dirs.documents / "Glimta" / "scans")


def test_scans_root_creates_nothing(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert not scans_root().exists()


# --- session directory naming ------------------------------------------------


def test_session_dir_name_formats_naive_datetime_verbatim():
    assert (
        session_dir_name(datetime(2026, 1, 5, 9, 3, 7), 60)
        == "2026-01-05_09-03-07_60min"
    )


def test_session_dir_name_uses_local_wall_clock_not_utc():
    """14:00 at UTC+2 is named "14", not "12". The directory name is a
    presentation surface; it is never converted to UTC."""
    local = datetime(2026, 8, 31, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    assert session_dir_name(local, 5) == "2026-08-31_14-00-00_5min"


def test_session_dir_name_renders_a_sub_minute_interval_in_seconds():
    """The stored unit is minutes (0.5), but a directory named "_0.5min"
    reads as a bug in a file manager. The name says what a human would."""
    assert (
        session_dir_name(datetime(2026, 9, 5, 14, 0, 0), 0.5)
        == "2026-09-05_14-00-00_30sec"
    )


def test_create_session_dir_makes_the_directory(tmp_path):
    created = create_session_dir(datetime(2026, 8, 31, 14, 0, 0), 5, root=tmp_path)
    assert created == tmp_path / "2026-08-31_14-00-00_5min"
    assert created.is_dir()


def test_create_session_dir_suffixes_on_collision(tmp_path):
    started = datetime(2026, 8, 31, 14, 0, 0)
    first = create_session_dir(started, 5, root=tmp_path)
    second = create_session_dir(started, 5, root=tmp_path)
    assert first.name == "2026-08-31_14-00-00_5min"
    assert second.name == "2026-08-31_14-00-00_5min-2"
    assert first.is_dir() and second.is_dir()


def test_create_session_dir_keeps_counting_past_two(tmp_path):
    started = datetime(2026, 8, 31, 14, 0, 0)
    names = {create_session_dir(started, 5, root=tmp_path).name for _ in range(4)}
    assert names == {
        "2026-08-31_14-00-00_5min",
        "2026-08-31_14-00-00_5min-2",
        "2026-08-31_14-00-00_5min-3",
        "2026-08-31_14-00-00_5min-4",
    }


def test_create_session_dir_defaults_to_scans_root(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    if WINDOWS:   # the records folder that mirrors <data home>/glimta
        monkeypatch.setenv("GLIMTA_RECORDS_DIR", str(tmp_path / "glimta"))
    created = create_session_dir(datetime(2026, 8, 31, 14, 0, 0), 10)
    assert created == tmp_path / "glimta" / "scans" / "2026-08-31_14-00-00_10min"
    assert created.is_dir()


# --- writing one scan in the selected formats ------------------------------


def test_formats_constant_is_the_three_agreed():
    assert FORMATS == ("json", "csv", "anon-json")


def test_write_scan_json_only(tmp_path):
    written = write_scan(tmp_path, 1, _result(), ["json"])
    assert written == [tmp_path / "scan_01.json"]
    assert written[0].is_file()


def test_write_scan_all_three_formats(tmp_path):
    written = write_scan(tmp_path, 3, _result(), ["json", "csv", "anon-json"])
    assert [p.name for p in written] == [
        "scan_03.json",
        "scan_03.csv",
        "scan_03.anon.json",
    ]
    assert all(p.is_file() for p in written)


def test_anon_marker_precedes_the_extension(tmp_path):
    written = write_scan(tmp_path, 7, _result(), ["anon-json"])
    assert written == [tmp_path / "scan_07.anon.json"]
    assert written[0].suffix == ".json"
    assert written[0].suffixes == [".anon", ".json"]


def test_write_scan_index_is_zero_padded(tmp_path):
    write_scan(tmp_path, 1, _result(), ["json"])
    write_scan(tmp_path, 24, _result(), ["json"])
    assert {p.name for p in tmp_path.iterdir()} == {"scan_01.json", "scan_24.json"}


def test_write_scan_canonical_order_regardless_of_input(tmp_path):
    written = write_scan(tmp_path, 1, _result(), ["anon-json", "csv", "json"])
    assert [p.name for p in written] == [
        "scan_01.json",
        "scan_01.csv",
        "scan_01.anon.json",
    ]


def test_written_json_reads_back_as_the_same_scan(tmp_path):
    write_scan(tmp_path, 1, _result(), ["json"])
    data = json.loads((tmp_path / "scan_01.json").read_text(encoding="utf-8"))
    loaded = read_record(data)
    assert [n.bssid for n in loaded.result.networks] == [
        "04:d9:f5:a5:cb:88",
        "be:dd:c2:6f:78:6a",
    ]
    assert loaded.result.networks[0].station_count == 0  # 0, not None, preserved


def test_anon_json_has_no_bssid_but_carries_bss_load(tmp_path):
    result = _result()
    write_scan(tmp_path, 1, result, ["anon-json"])
    text = (tmp_path / "scan_01.anon.json").read_text(encoding="utf-8")
    anon = json.loads(text)
    assert "payload_version" in anon
    assert "schema_version" not in anon
    for network in result.networks:
        assert network.bssid.lower() not in text.lower()
        assert network.bssid.replace(":", "").lower() not in text.lower()
    for entry in anon["networks"]:
        assert "bssid" not in entry
        assert entry["ap"].startswith("ap_")
        assert "station_count" in entry
        assert "channel_utilisation_pct" in entry
        assert "channel_utilisation" not in entry


def test_write_scan_rejects_an_unknown_format(tmp_path):
    with pytest.raises(ValueError):
        write_scan(tmp_path, 1, _result(), ["anon-csv"])


def test_write_scan_overwrites_a_torn_retry(tmp_path):
    (tmp_path / "scan_02.json").write_text("half-written{", encoding="utf-8")
    write_scan(tmp_path, 2, _result(), ["json"])
    data = json.loads((tmp_path / "scan_02.json").read_text(encoding="utf-8"))
    assert data["schema_version"]


# --- session-meta.json ----------------------------------------------------


def _meta() -> SessionMeta:
    return SessionMeta(
        session_id="2026-08-31_14-00-00_5min",
        started_at="2026-08-31T12:00:00+00:00",
        interval_minutes=5,
        formats=["json", "csv"],
        interface="wlp2s0",
    )


def test_session_meta_version_is_independent_of_the_scan_schema():
    from glimta.core.models.network import SCHEMA_VERSION

    assert SESSION_META_SCHEMA == 1
    assert SESSION_META_SCHEMA != SCHEMA_VERSION


def test_session_meta_roundtrips():
    meta = _meta()
    meta.scan_count = 3
    meta.skipped_turns.append(
        SkippedTurn(turn=4, at_utc="2026-08-31T12:20:00+00:00", reason="ScanDeviceBusy", exit_code=4)
    )
    assert SessionMeta.from_dict(meta.to_dict()).to_dict() == meta.to_dict()


def test_session_meta_carries_no_band_filter():
    assert "band_filter" not in _meta().to_dict()
    assert "bant" not in json.dumps(_meta().to_dict())


def test_session_meta_defaults():
    meta = _meta()
    d = meta.to_dict()
    assert d["status"] == "running"
    assert d["ended_at"] is None
    assert d["scan_count"] == 0
    assert d["planned_max"] == 24
    assert d["abort_reason"] is None
    assert d["skipped_turns"] == []


def test_write_session_meta_lands_the_file(tmp_path):
    written = write_session_meta(tmp_path, _meta())
    assert written == tmp_path / SESSION_META_NAME
    assert json.loads(written.read_text(encoding="utf-8"))["session_id"] == (
        "2026-08-31_14-00-00_5min"
    )


def test_write_session_meta_leaves_no_tmp_file_behind(tmp_path):
    write_session_meta(tmp_path, _meta())
    assert not (tmp_path / (SESSION_META_NAME + ".tmp")).exists()


def test_write_session_meta_replaces_atomically_keeping_the_old_on_a_torn_write(
    tmp_path, monkeypatch
):
    """Simulate a crash between the temp write and os.replace(): the previous
    good meta must still be readable, not a truncated file."""
    good = _meta()
    good.scan_count = 5
    write_session_meta(tmp_path, good)

    def boom(*_args, **_kwargs):
        raise RuntimeError("crash before replace")

    monkeypatch.setattr("glimta.core.recording.os.replace", boom)
    newer = _meta()
    newer.scan_count = 6
    with pytest.raises(RuntimeError):
        write_session_meta(tmp_path, newer)

    assert read_session_meta(tmp_path).scan_count == 5  # old meta intact


def test_read_session_meta_roundtrips_through_disk(tmp_path):
    meta = _meta()
    meta.status = "stopped"
    meta.ended_at = "2026-08-31T12:25:00+00:00"
    write_session_meta(tmp_path, meta)
    back = read_session_meta(tmp_path)
    assert back.status == "stopped"
    assert back.ended_at == "2026-08-31T12:25:00+00:00"
    assert back.formats == ["json", "csv"]


def test_read_session_meta_missing_file_is_broken(tmp_path):
    with pytest.raises(BrokenSessionMeta) as exc:
        read_session_meta(tmp_path)
    assert "unreadable" in exc.value.reason


def test_read_session_meta_bad_json_is_broken(tmp_path):
    (tmp_path / SESSION_META_NAME).write_text("{not json", encoding="utf-8")
    with pytest.raises(BrokenSessionMeta) as exc:
        read_session_meta(tmp_path)
    assert "JSON" in exc.value.reason


def test_read_session_meta_wrong_version_is_broken(tmp_path):
    (tmp_path / SESSION_META_NAME).write_text(
        json.dumps({**_meta().to_dict(), "schema_version": 2}), encoding="utf-8"
    )
    with pytest.raises(BrokenSessionMeta):
        read_session_meta(tmp_path)


def test_read_session_meta_missing_required_field_is_broken(tmp_path):
    payload = _meta().to_dict()
    del payload["session_id"]
    (tmp_path / SESSION_META_NAME).write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(BrokenSessionMeta):
        read_session_meta(tmp_path)


# --- manual scan recording (flat, under manual/) --------------------------


def test_write_manual_scan_lands_under_manual(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    if WINDOWS:   # the records folder that mirrors <data home>/glimta
        monkeypatch.setenv("GLIMTA_RECORDS_DIR", str(tmp_path / "glimta"))
    written = write_manual_scan(_result(), ["json"], datetime(2026, 8, 31, 15, 22, 10))
    assert written == [
        tmp_path / "glimta" / "scans" / "manual" / "2026-08-31_15-22-10.json"
    ]
    assert written[0].is_file()


def test_write_manual_scan_uses_the_session_formats(tmp_path):
    written = write_manual_scan(
        _result(),
        ["json", "csv", "anon-json"],
        datetime(2026, 8, 31, 15, 22, 10),
        root=tmp_path,
    )
    assert [p.name for p in written] == [
        "2026-08-31_15-22-10.json",
        "2026-08-31_15-22-10.csv",
        "2026-08-31_15-22-10.anon.json",
    ]


def test_write_manual_scan_name_is_local_time(tmp_path):
    local = datetime(2026, 8, 31, 15, 22, 10, tzinfo=timezone(timedelta(hours=2)))
    written = write_manual_scan(_result(), ["json"], local, root=tmp_path)
    assert written[0].name == "2026-08-31_15-22-10.json"


def test_write_manual_scan_creates_the_manual_dir(tmp_path):
    assert not (tmp_path / MANUAL_DIRNAME).exists()
    write_manual_scan(_result(), ["json"], datetime(2026, 8, 31, 15, 22, 10), root=tmp_path)
    assert (tmp_path / MANUAL_DIRNAME).is_dir()


def test_write_manual_scan_is_flat_not_a_session(tmp_path):
    """No session-meta, no scan_NN numbering - "session" is an auto-scan
    concept."""
    write_manual_scan(_result(), ["json"], datetime(2026, 8, 31, 15, 22, 10), root=tmp_path)
    manual = tmp_path / MANUAL_DIRNAME
    assert not (manual / SESSION_META_NAME).exists()
    assert [p.name for p in manual.iterdir()] == ["2026-08-31_15-22-10.json"]


def test_write_manual_scan_reads_back(tmp_path):
    write_manual_scan(_result(), ["json"], datetime(2026, 8, 31, 15, 22, 10), root=tmp_path)
    path = tmp_path / MANUAL_DIRNAME / "2026-08-31_15-22-10.json"
    loaded = read_record(json.loads(path.read_text(encoding="utf-8")))
    assert loaded.result.networks[0].station_count == 0


def test_write_manual_scan_rejects_an_unknown_format(tmp_path):
    with pytest.raises(ValueError):
        write_manual_scan(
            _result(), ["anon-csv"], datetime(2026, 8, 31, 15, 22, 10), root=tmp_path
        )


def test_write_scan_still_writes_scan_nn_after_the_refactor(tmp_path):
    """The shared _write_formats did not change write_scan's filenames."""
    written = write_scan(tmp_path, 5, _result(), ["json", "anon-json"])
    assert [p.name for p in written] == ["scan_05.json", "scan_05.anon.json"]


# --- write_imported_scan (verbatim copy, under imported/) ----------------


def test_write_imported_scan_lands_under_imported(tmp_path):
    path = write_imported_scan(b'{"x": 1}', datetime(2026, 8, 31, 15, 22, 10), root=tmp_path)
    assert path == tmp_path / IMPORTED_DIRNAME / "2026-08-31_15-22-10.json"
    assert path.read_bytes() == b'{"x": 1}'


def test_write_imported_scan_is_a_verbatim_copy(tmp_path):
    raw = b'{"schema_version": 3, "trailing": "whitespace and \\n newlines"}   \n'
    path = write_imported_scan(raw, datetime(2026, 8, 31, 15, 22, 10), root=tmp_path)
    assert path.read_bytes() == raw


def test_write_imported_scan_suffixes_on_a_same_second_collision(tmp_path):
    when = datetime(2026, 8, 31, 15, 22, 10)
    first = write_imported_scan(b"a", when, root=tmp_path)
    second = write_imported_scan(b"b", when, root=tmp_path)
    third = write_imported_scan(b"c", when, root=tmp_path)
    assert [p.name for p in (first, second, third)] == [
        "2026-08-31_15-22-10.json",
        "2026-08-31_15-22-10-2.json",
        "2026-08-31_15-22-10-3.json",
    ]
    assert third.read_bytes() == b"c"
