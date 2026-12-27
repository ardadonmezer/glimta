"""The private writer (glimta.core.securefile) and the one data home
(glimta.core.xdg.data_home).

On Windows "private" is not a mode: it is who the file's ACL names. The
POSIX mode tests are linux_only, and each guarantee about privacy has a
counterpart here that runs on both platforms - mode bits on Linux, the ACL
read through tests/winacl.py on Windows."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

import winacl
from glimta.core import recording, securefile, snapshots, xdg
from glimta.core.securefile import write_private

WINDOWS = sys.platform == "win32"



def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.linux_only(reason="POSIX permission bits: Windows decides who may open a file by its ACL "
                               "(the ACL counterpart is named in the test's docstring)")
def test_a_new_file_is_0600_in_a_new_0700_directory(tmp_path):
    """Counterpart: test_a_new_file_in_a_new_directory_is_private_even_under_a_wider_folder."""
    target = tmp_path / "a" / "b.json"
    assert write_private(target, "héllo") == target
    assert target.read_bytes() == "héllo".encode("utf-8")
    assert _mode(target) == 0o600
    assert _mode(target.parent) == 0o700
    assert not target.with_name("b.json.tmp").exists()


def test_a_new_file_in_a_new_directory_is_private_even_under_a_wider_folder(tmp_path, acl_grant):
    """The directory write_private creates is private, and so is the file in
    it - also when the folder above lets others in. Windows: the new folder
    does not inherit (protected ACL) and neither it nor the file names
    anyone else, though the folder above gives Users read on everything
    below it. Linux: 0700 and 0600 under a 0755 folder."""
    wide = tmp_path / "wide"
    wide.mkdir()
    if WINDOWS:
        acl_grant(wide, winacl.USERS, "(OI)(CI)(RX)")
        assert winacl.USERS in winacl.read_dacl(wide).sids()  # the folder above IS wider
    else:
        wide.chmod(0o755)
    target = wide / "a" / "b.json"
    assert write_private(target, "héllo") == target
    assert target.read_bytes() == "héllo".encode("utf-8")
    assert not target.with_name("b.json.tmp").exists()
    if WINDOWS:
        winacl.assert_private_dir(target.parent)
        winacl.assert_private_file(target)
    else:
        assert _mode(target) == 0o600 and _mode(target.parent) == 0o700


#: Newlines in every form, alone and mixed: none may be translated.
PAYLOADS = [b"\x00\xff", b"a\nb\n", b"a\r\nb\r\n", b"a\rb\r", b"\n\r\n\r\x00", b"{\n  \"k\": 1\n}\n"]


@pytest.mark.parametrize("payload", PAYLOADS, ids=["nul-ff", "lf", "crlf", "cr", "mixed", "json"])
def test_bytes_are_written_as_they_are(tmp_path, payload):
    """The bytes on disk are the bytes given, newlines included. Windows
    opens files in text mode unless told otherwise, and "\\n" became
    "\\r\\n" there before O_BINARY."""
    target = tmp_path / "x.bin"
    write_private(target, payload)
    assert target.read_bytes() == payload


@pytest.mark.parametrize("text", ["a\nb\n", "a\r\nb\r\n", "a\rb\r", "héllo\n\r\n\r", '{\n  "k": 1\n}\n'],
                         ids=["lf", "crlf", "cr", "mixed", "json"])
def test_a_str_is_its_utf8_bytes_newlines_untouched(tmp_path, text):
    """The text entry point: a str is encoded as UTF-8 and nothing else - a
    "\\n" stays one byte on every platform, so license.json and a Hedy file
    are the same bytes on Windows as on Linux (JSON readers take either)."""
    target = tmp_path / "x.json"
    write_private(target, text)
    assert target.read_bytes() == text.encode("utf-8")


def test_a_write_succeeds_where_os_has_no_fchmod(tmp_path, monkeypatch):
    """Windows before Python 3.13 has no os.fchmod. The write must not
    depend on it: the bytes land and the temporary file is gone."""
    monkeypatch.delattr(securefile.os, "fchmod", raising=False)
    target = tmp_path / "d" / "x.json"
    write_private(target, b"a\nb")
    assert target.read_bytes() == b"a\nb"
    assert not target.with_name("x.json.tmp").exists()


@pytest.mark.linux_only(reason="POSIX permission bits: Windows decides who may open a file by its ACL "
                               "(the ACL counterpart is named in the test's docstring)")
def test_an_existing_wider_file_is_replaced_by_a_0600_one(tmp_path):
    """Counterpart: test_an_existing_wider_file_is_replaced_not_rewritten_in_place."""
    target = tmp_path / "x.json"
    target.write_text("old")
    target.chmod(0o644)
    write_private(target, "new")
    assert target.read_text() == "new" and _mode(target) == 0o600


def test_an_existing_wider_file_is_replaced_not_rewritten_in_place(tmp_path, acl_grant):
    """Whatever let others read the old file does not survive the next
    write: a new file is renamed over it. Windows: the old license.json
    carries an explicit read entry for Everyone; the new one names nobody
    outside the owner set and inherits everything from its private folder.
    Linux: 0644 becomes 0600."""
    target = tmp_path / "private" / "x.json"
    write_private(target, "old")
    if WINDOWS:
        acl_grant(target, winacl.EVERYONE, "(R)")
        assert winacl.EVERYONE in winacl.read_dacl(target).sids()
    else:
        target.chmod(0o644)
    write_private(target, "new")
    assert target.read_text() == "new"
    if WINDOWS:
        winacl.assert_private_file(target)
    else:
        assert _mode(target) == 0o600


@pytest.mark.linux_only(reason="POSIX permission bits: Windows decides who may open a file by its ACL "
                               "(the ACL counterpart is named in the test's docstring)")
def test_an_existing_directory_keeps_its_mode(tmp_path):
    """Counterpart: test_documented_limit_not_a_guarantee_a_file_in_an_existing_wider_folder_inherits_it_on_windows
    (the existing folder's ACL is left as it was)."""
    folder = tmp_path / "shared"
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    write_private(folder / "x", "y")
    assert _mode(folder) == 0o755


def test_documented_limit_not_a_guarantee_a_file_in_an_existing_wider_folder_inherits_it_on_windows(tmp_path, acl_grant):
    """NOT A GUARANTEE - the limit glimta/core/securefile.py states. write_private
    leaves a folder it did not create as it is. On Windows a file takes its
    ACL from its folder, so a file written into an existing folder that lets
    others in lets them in too: here Users (given read on the folder and
    everything below it) can read the "private" file. Glimta's own folders
    are created by it or live under the user's profile; a private folder
    moved elsewhere is as private as that folder. On Linux the file's own
    mode protects it, so the limit does not exist there: 0600 in a 0755
    folder that keeps its 0755."""
    folder = tmp_path / "shared"
    folder.mkdir()
    if WINDOWS:
        acl_grant(folder, winacl.USERS, "(OI)(CI)(RX)")
        before = winacl.read_dacl(folder)
        wider = {entry.sid for entry in winacl.outsiders(folder)}
        assert winacl.USERS in wider, before
    else:
        folder.chmod(0o755)
    write_private(folder / "x", "y")
    if WINDOWS:
        assert winacl.read_dacl(folder) == before  # the folder is left as it was
        inherited = {entry.sid for entry in winacl.outsiders(folder / "x") if entry.inherited}
        assert inherited == wider, winacl.read_dacl(folder / "x")
    else:
        assert _mode(folder) == 0o755 and _mode(folder / "x") == 0o600


@pytest.mark.linux_only(reason="POSIX permission bits: Windows decides who may open a file by its ACL "
                               "(the ACL counterpart is named in the test's docstring)")
def test_a_leftover_temporary_file_is_not_reused(tmp_path):
    """Counterpart: test_a_leftover_temporary_file_does_not_lend_its_access."""
    target = tmp_path / "x.json"
    leftover = target.with_name("x.json.tmp")
    leftover.write_text("stale and wide")
    leftover.chmod(0o666)
    write_private(target, "fresh")
    assert target.read_text() == "fresh" and _mode(target) == 0o600
    assert not leftover.exists()


def test_a_leftover_temporary_file_does_not_lend_its_access(tmp_path, acl_grant):
    """The temporary file of a write that crashed is removed, not written
    into: whoever it let in is not let into the new file. Windows: the
    leftover carries an explicit read entry for Everyone, the new file does
    not. Linux: a 0666 leftover, a 0600 file."""
    target = tmp_path / "private" / "x.json"
    write_private(target, "old")
    leftover = target.with_name("x.json.tmp")
    leftover.write_text("stale and wide")
    if WINDOWS:
        acl_grant(leftover, winacl.EVERYONE, "(R)")
        assert winacl.EVERYONE in winacl.read_dacl(leftover).sids()
    else:
        leftover.chmod(0o666)
    write_private(target, "fresh")
    assert target.read_text() == "fresh" and not leftover.exists()
    if WINDOWS:
        winacl.assert_private_file(target)
    else:
        assert _mode(target) == 0o600


@pytest.mark.linux_only(reason="the POSIX umask: Windows has no umask for access, its files take their ACL from the folder")
def test_a_wide_umask_does_not_widen_the_file(tmp_path):
    old = os.umask(0)
    try:
        write_private(tmp_path / "d" / "x", "y")
    finally:
        os.umask(old)
    assert _mode(tmp_path / "d" / "x") == 0o600
    assert _mode(tmp_path / "d") == 0o700


@pytest.mark.linux_only(reason="the POSIX umask: Windows has no umask for access, its files take their ACL from the folder")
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
def test_data_home_ignores_an_empty_or_relative_value(monkeypatch, fake_home, value):
    monkeypatch.setenv("XDG_DATA_HOME", value)
    assert xdg.data_home() == fake_home / ".local" / "share"


def test_recordings_and_sites_hang_off_the_one_data_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    if sys.platform == "win32":
        # Windows reads no XDG variable: the one records folder instead
        # (glimta/core/dirs.py), which mirrors <data home>/glimta.
        monkeypatch.setenv("GLIMTA_RECORDS_DIR", str(tmp_path / "glimta"))
    assert recording.scans_root() == tmp_path / "glimta" / "scans"
    assert snapshots.sites_root() == tmp_path / "glimta" / "sites"
    root = Path(__file__).resolve().parents[1] / "glimta"
    copies = [p.relative_to(root).as_posix() for p in root.rglob("*.py")
              if '"XDG_DATA_HOME"' in p.read_text(encoding="utf-8") and p.name != "xdg.py"]
    assert copies == []
