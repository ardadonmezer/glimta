"""The private writer (glimta.core.securefile) and the one data home
(glimta.core.xdg.data_home)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from glimta.core import recording, securefile, snapshots, xdg
from glimta.core.securefile import write_private


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_a_new_file_is_0600_in_a_new_0700_directory(tmp_path):
    target = tmp_path / "a" / "b.json"
    assert write_private(target, "héllo") == target
    assert target.read_bytes() == "héllo".encode("utf-8")
    assert _mode(target) == 0o600
    assert _mode(target.parent) == 0o700
    assert not target.with_name("b.json.tmp").exists()


def test_bytes_are_written_as_they_are(tmp_path):
    target = tmp_path / "x.bin"
    write_private(target, b"\x00\xff")
    assert target.read_bytes() == b"\x00\xff"


def test_an_existing_wider_file_is_replaced_by_a_0600_one(tmp_path):
    target = tmp_path / "x.json"
    target.write_text("old")
    target.chmod(0o644)
    write_private(target, "new")
    assert target.read_text() == "new" and _mode(target) == 0o600


def test_an_existing_directory_keeps_its_mode(tmp_path):
    folder = tmp_path / "shared"
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    write_private(folder / "x", "y")
    assert _mode(folder) == 0o755


def test_a_leftover_temporary_file_is_not_reused(tmp_path):
    target = tmp_path / "x.json"
    leftover = target.with_name("x.json.tmp")
    leftover.write_text("stale and wide")
    leftover.chmod(0o666)
    write_private(target, "fresh")
    assert target.read_text() == "fresh" and _mode(target) == 0o600
    assert not leftover.exists()


def test_a_wide_umask_does_not_widen_the_file(tmp_path):
    old = os.umask(0)
    try:
        write_private(tmp_path / "d" / "x", "y")
    finally:
        os.umask(old)
    assert _mode(tmp_path / "d" / "x") == 0o600
    assert _mode(tmp_path / "d") == 0o700


def test_a_narrowing_umask_is_pinned_back_to_0600(tmp_path):
    # 0277 would leave the file read-only to its owner: the next save could
    # not reopen it. The mode is pinned, not left to the umask.
    old = os.umask(0o277)
    try:
        write_private(tmp_path / "x", "y")
    finally:
        os.umask(old)
    assert _mode(tmp_path / "x") == 0o600


def test_a_leftover_symlink_is_not_written_through(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    target = tmp_path / "x.json"
    target.with_name("x.json.tmp").symlink_to(victim)
    write_private(target, "fresh")
    assert victim.read_text() == "untouched"
    assert target.read_text() == "fresh" and not target.is_symlink()


def test_it_fsyncs_before_the_rename(tmp_path, monkeypatch):
    calls = []
    real_fsync, real_replace = os.fsync, os.replace
    monkeypatch.setattr(securefile.os, "fsync", lambda fd: calls.append("fsync") or real_fsync(fd))
    monkeypatch.setattr(securefile.os, "replace", lambda a, b: calls.append("replace") or real_replace(a, b))
    write_private(tmp_path / "x", "y")
    assert calls == ["fsync", "replace"]


def test_a_failed_rename_leaves_the_old_file(tmp_path, monkeypatch):
    target = tmp_path / "x"
    write_private(target, "old")

    def boom(a, b):
        raise OSError("disk full")

    monkeypatch.setattr(securefile.os, "replace", boom)
    with pytest.raises(OSError):
        write_private(target, "new")
    assert target.read_text() == "old"


# --- the data home: one place -------------------------------------------------


def test_data_home_follows_an_absolute_xdg_data_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert xdg.data_home() == tmp_path


@pytest.mark.parametrize("value", ["", "relative/path"])
def test_data_home_ignores_an_empty_or_relative_value(monkeypatch, tmp_path, value):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", value)
    assert xdg.data_home() == tmp_path / ".local" / "share"


def test_recordings_and_sites_hang_off_the_one_data_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    assert recording.scans_root() == tmp_path / "glimta" / "scans"
    assert snapshots.sites_root() == tmp_path / "glimta" / "sites"
    root = Path(__file__).resolve().parents[1] / "glimta"
    copies = [p.relative_to(root).as_posix() for p in root.rglob("*.py")
              if '"XDG_DATA_HOME"' in p.read_text(encoding="utf-8") and p.name != "xdg.py"]
    assert copies == []
