"""Records and settings are the owner's alone: every directory the program
makes is 0700 and every file 0600 whatever the umask says, and what is
there already gets the same modes when the server starts
(glimta.core.securefile)."""

from __future__ import annotations

import logging
import os
import stat
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core import dirs, intro, recording, securefile, snapshots, walktests, xdg
from glimta.core.models import Network, ScanResult
from glimta.core.models.link import Link
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

posix_only = pytest.mark.linux_only(reason="POSIX permission bits: Windows decides who may open a file by its ACL")
WHEN = datetime(2026, 8, 31, 14, 0, 0)


@contextmanager
def _umask(value: int):
    before = os.umask(value)
    try:
        yield
    finally:
        os.umask(before)


def _result() -> ScanResult:
    return ScanResult(networks=[Network(bssid="02:00:00:00:00:01", ssid="n")], interface="wlp2s0",
                      source="iw:wlp2s0", scanned_at="2026-08-31T12:00:00+00:00")


def _write_everything() -> None:
    """One of every kind of record, and the settings file."""
    every = ["json", "csv", "anon-json"]
    session = recording.create_session_dir(WHEN, 5)
    recording.write_scan(session, 1, _result(), every)
    recording.write_session_meta(session, recording.SessionMeta(
        session_id=session.name, started_at="2026-08-31T12:00:00+00:00", interval_minutes=5, formats=every))
    recording.write_manual_scan(_result(), every, WHEN)
    recording.write_imported_scan(b"{}", WHEN)
    recording.write_imported_scan(b"{}", WHEN)
    site = snapshots.create_site("Home")
    area = snapshots.create_area(site.site_id, "Kitchen")
    snapshots.write_snapshot_scan(snapshots.create_snapshot_dir(site.site_id, area.area_id, WHEN),
                                  0, _result(), every)
    walk = walktests.create_walktest_dir(site.site_id, WHEN)
    walktests.append_walk_sample(walktests.create_walktest_area_dir(walk, area.area_id),
                                 walktests.build_walk_sample(Link(connected=False), []))
    assert intro.mark_seen("1.0")


def _tree(root: Path):
    yield root
    for directory, folders, files in os.walk(root):
        for name in (*folders, *files):
            yield Path(directory, name)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def _open_ones(root: Path) -> list[str]:
    return [f"{_mode(p):o} {p.relative_to(root)}" for p in _tree(root) if not p.is_symlink() and _mode(p) & 0o077]


@posix_only
@pytest.mark.parametrize("umask", [0o000, 0o022, 0o027, 0o077, 0o177])
def test_what_is_made_is_the_owner_s_alone_whatever_the_umask(umask):
    with _umask(umask):
        _write_everything()
    seen = [p for root in (dirs.records_root(), dirs.private_root()) for p in _tree(root)]
    assert len(seen) > 25
    assert {(p.is_dir(), _mode(p)) for p in seen} == {(True, 0o700), (False, 0o600)}


@posix_only
def test_the_missing_directories_above_are_closed_too(tmp_path):
    with _umask(0o022):
        securefile.make_dir(tmp_path / "a" / "b" / "c")
    assert [_mode(tmp_path / p) for p in ("a", "a/b", "a/b/c")] == [0o700] * 3


def test_every_record_is_written_and_read_back_on_every_platform():
    _write_everything()
    assert intro.seen_version() == "1.0"
    assert len(list((dirs.scans_dir() / "imported").iterdir())) == 2
    with pytest.raises(FileExistsError):
        securefile.make_dir(dirs.scans_dir(), exist_ok=False)
    securefile.make_dir(dirs.scans_dir())


def test_a_file_in_the_way_of_a_directory_is_an_error(tmp_path):
    (tmp_path / "x").write_text("", encoding="utf-8")
    with pytest.raises(OSError):
        securefile.make_dir(tmp_path / "x")


# --- at start ------------------------------------------------------------


def _old_installation() -> None:
    """The records as an earlier version left them under umask 022."""
    _write_everything()
    for root in (dirs.records_root(), dirs.private_root()):
        for path in _tree(root):
            path.chmod(0o755 if path.is_dir() else 0o644)


@posix_only
def test_starting_closes_what_is_there(caplog):
    _old_installation()
    above = {p: _mode(p) for p in (xdg.data_home(), xdg.config_home())}
    with TestClient(create_app(MockScanner())):
        pass
    for root in (dirs.records_root(), dirs.private_root()):
        assert _open_ones(root) == []
    assert {p: _mode(p) for p in above} == above, "never a directory above its own"
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


@posix_only
def test_links_are_left_alone_and_not_followed(tmp_path):
    _old_installation()
    outside = tmp_path / "outside"
    (outside / "folder").mkdir(parents=True)
    kept = [outside / "file", outside / "folder" / "file", outside / "twin"]
    for path in kept:
        path.write_text("x", encoding="utf-8")
    for path in (outside, outside / "folder", *kept):
        path.chmod(0o755 if path.is_dir() else 0o644)
    scans = dirs.scans_dir()
    (scans / "link.json").symlink_to(outside / "file")
    (scans / "folder").symlink_to(outside / "folder")
    os.link(outside / "twin", scans / "twin.json")
    securefile.close_existing()
    assert [_mode(p) for p in (outside, outside / "folder", *kept)] == [0o755, 0o755, 0o644, 0o644, 0o644]
    assert _open_ones(dirs.records_root()) == ["644 scans/twin.json"]


@posix_only
@pytest.mark.parametrize("which", ["root", "scans"])
def test_a_records_folder_that_is_a_link_is_not_followed(tmp_path, which):
    _old_installation()
    own = dirs.records_root() if which == "root" else dirs.scans_dir()
    moved = tmp_path / "moved"
    own.rename(moved)
    own.symlink_to(moved)
    before = {p: _mode(p) for p in _tree(moved)}
    securefile.close_existing()
    assert {p: _mode(p) for p in _tree(moved)} == before


@posix_only
def test_a_mode_is_only_narrowed():
    _write_everything()
    script = dirs.scans_dir() / "own-script"
    script.write_text("x", encoding="utf-8")
    script.chmod(0o554)
    securefile.close_existing()
    assert _mode(script) == 0o500


@posix_only
def test_a_failure_is_counted_in_the_log_and_stops_nothing(monkeypatch, caplog):
    _old_installation()

    def refused(_fd, _mode):
        raise PermissionError(1, "not permitted", "/a/path")

    monkeypatch.setattr(securefile.os, "fchmod", refused)
    with caplog.at_level(logging.WARNING):
        securefile.close_existing()
    [line] = [r.getMessage() for r in caplog.records]
    assert line.endswith("of Glimta's own files and folders stay open to other accounts: PermissionError (EPERM)")
    assert int(line.split()[0]) > 20 and str(dirs.records_root()) not in line


def test_nothing_there_is_nothing_to_do(caplog):
    securefile.close_existing()
    assert not dirs.records_root().exists() and not dirs.private_root().exists()
    assert caplog.records == []
