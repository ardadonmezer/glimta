"""One way to write a file, and to make a directory, only this user may use.

``write_private`` is for the files that hold something a share format never
may: the licence state (a device token) and a Hedy conversation (the token
map back to real network names). The records - scans, snapshots, walk-tests,
sites - and the settings are written through ``create`` and ``make_dir``:
closed the same way whatever the umask says, without the fsync.

The temporary sibling is created with mode 0600 (O_EXCL, after removing any
leftover of a crashed write, whose mode nobody can vouch for), so the content
is never on disk under a wider mode, not even for the moment between write
and rename. fsync before the rename, so a crash leaves the old file or the new
one, not an empty one. A directory it has to create is created 0700.

The bytes on disk are the bytes given, on every platform: the file is opened
in binary mode (O_BINARY where the platform has one), so Windows does not turn
"\\n" into "\\r\\n". A str is encoded as UTF-8 and its newlines are kept as
they are, so a file written on Windows is the same file Linux writes.

``close_existing`` is the other half, run when the server starts: it gives
what is there already the same modes.

On Windows the mode bits above are not what keeps a file private: Windows
decides who may open a file by its access control list (ACL), and this module
sets no ACL itself. What it relies on:

- A directory it creates is created with mode 0700, which Python 3.13 and
  later turn into an ACL that does not inherit from the folder above and
  names only the file's owner (OWNER RIGHTS), SYSTEM and Administrators. A
  file written into it inherits that list.
- A file written into a directory that already exists inherits that
  directory's ACL, whatever it is, and this module does not change it. Under
  the user's profile (where Glimta keeps these files by default: LocalAppData,
  glimta/core/dirs.py) that is the profile's own list, which on a usual
  installation names only the user, SYSTEM and Administrators. A private
  folder moved somewhere else - GLIMTA_PRIVATE_DIR set to a directory that
  already exists outside the profile - is exactly as private as that
  directory is, and no more.
- Python 3.11 and 3.12 on Windows have no os.fchmod, and a 0700 mkdir there
  inherits the folder above like any other; the write still succeeds, but
  nothing above is promised. Windows is supported on Python 3.14.
- ``make_dir`` - the records' folders, under Documents by default - makes an
  ordinary folder there, which inherits the list of the folder above, and
  ``close_existing`` does nothing: there is no mode to take away, and
  ``os.chmod`` on Windows only sets the read-only mark.
"""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path

from glimta.core import dirs
from glimta.core.inplace import put_in_place
from glimta.core.logline import kind_of

log = logging.getLogger(__name__)

FILE_MODE = 0o600
DIR_MODE = 0o700

#: Binary mode where the platform has a text mode (Windows); 0 elsewhere.
_BINARY = getattr(os, "O_BINARY", 0)


def _make_one(path: Path, exist_ok: bool) -> None:
    try:
        os.mkdir(path, DIR_MODE)
    except FileExistsError:
        if not exist_ok or not path.is_dir():
            raise
        return
    os.chmod(path, DIR_MODE)  # the umask may have narrowed it; pin it


def make_dir(path: Path, *, exist_ok: bool = True) -> None:
    """``path.mkdir(parents=True, exist_ok=exist_ok)``, every directory it has
    to create mode 0700 - the missing ones above ``path`` too (the XDG base
    directory specification asks for the same). A directory that is there
    keeps its mode."""
    if dirs.is_windows():
        path.mkdir(parents=True, exist_ok=exist_ok)
        return
    missing = []
    above = path.parent
    while not above.exists():
        missing.append(above)
        above = above.parent
    for directory in reversed(missing):
        _make_one(directory, exist_ok=True)
    _make_one(path, exist_ok)


def create(path: Path, data: bytes | str, *, sync: bool = False) -> None:
    """A new file ``path`` with ``data``, mode 0600 from its first byte. Its
    directory exists; FileExistsError when the file does."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, FILE_MODE)
    try:
        # The umask may only have narrowed the mode; pin it. Windows before
        # Python 3.13 has no os.fchmod - and no mode worth pinning there.
        fchmod = getattr(os, "fchmod", None)
        if fchmod is not None:
            fchmod(fd, FILE_MODE)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        if sync:
            os.fsync(fd)
    finally:
        os.close(fd)


def write_tmp(path: Path, data: bytes | str, *, sync: bool = False) -> Path:
    """The temporary sibling ``<name>.tmp`` of ``path``, written with
    ``create``; what a crashed write left under that name goes first. The
    caller renames it into place (inplace.put_in_place)."""
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    create(tmp, data, sync=sync)
    return tmp


def private_opener(path, flags: int) -> int:
    """For ``open(..., opener=)``: a file it creates has mode 0600."""
    return os.open(path, flags, FILE_MODE)


def write_private(path: Path, data: bytes | str) -> Path:
    """Write ``data`` to ``path`` atomically, mode 0600. A str is UTF-8.

    The bytes on disk are exactly ``data`` (or its UTF-8 encoding): no
    newline is translated, on any platform."""
    if dirs.is_windows():
        path.parent.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    else:
        make_dir(path.parent)
    put_in_place(write_tmp(path, data, sync=True), path)
    return path


# --- closing what is there already ------------------------------------------

#: What group and others may do; taken away, nothing is ever added.
_OTHERS = 0o077


def close_existing() -> None:
    """Take away what group and others may do on Glimta's own directories and
    the files in them: the records' folder with its scans, sites and
    conversations, and the settings' folder with its two files.

    Only what is this user's and lies in those directories itself: a symbolic
    link is left alone and not followed (a root that is one included), and so
    is a file with a second name somewhere (a hard link). Never raises: what
    could not be closed is counted in the log, by reason."""
    if dirs.is_windows():
        return
    failed: dict[str, int] = {}
    records, private = dirs.records_root(), dirs.private_root()
    for root in dict.fromkeys((records, private)):
        _close(root, failed, directory=True)
    for tree in (dirs.scans_dir(), dirs.sites_dir(), dirs.hedy_dir()):
        if not (tree.parent.is_symlink() or tree.is_symlink()):
            _close_tree(tree, failed)
    if not private.is_symlink():
        for path in (dirs.license_file(), dirs.intro_file()):
            _close(path, failed, directory=False)
    for reason, count in failed.items():
        log.warning("%d of Glimta's own files and folders stay open to other accounts: %s", count, reason)


def _count(failed: dict[str, int], exc: BaseException) -> None:
    reason = kind_of(exc)
    failed[reason] = failed.get(reason, 0) + 1


def _close_tree(root: Path, failed: dict[str, int]) -> None:
    try:
        for _path, _folders, files, fd in os.fwalk(root, onerror=lambda exc: (
                None if isinstance(exc, FileNotFoundError) else _count(failed, exc))):
            _close(".", failed, directory=True, dir_fd=fd)
            for name in files:
                _close(name, failed, directory=False, dir_fd=fd)
    except FileNotFoundError:
        pass
    except OSError as exc:
        _count(failed, exc)


def _close(path, failed: dict[str, int], *, directory: bool, dir_fd: int | None = None) -> None:
    try:
        seen = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
        if not _ours_and_open(seen, directory):
            return
        # Changed through a descriptor, so that it is the object looked at.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        try:
            seen = os.fstat(fd)
            if _ours_and_open(seen, directory):
                os.fchmod(fd, stat.S_IMODE(seen.st_mode) & ~_OTHERS)
        finally:
            os.close(fd)
    except FileNotFoundError:
        pass
    except OSError as exc:
        _count(failed, exc)


def _ours_and_open(seen: os.stat_result, directory: bool) -> bool:
    kind = stat.S_ISDIR(seen.st_mode) if directory else stat.S_ISREG(seen.st_mode) and seen.st_nlink == 1
    return kind and seen.st_uid == os.geteuid() and bool(seen.st_mode & _OTHERS)
