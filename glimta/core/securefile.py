"""One way to write a file only this user may read.

For the files that hold something a share format never may: the licence
state (a device token) and a Hedy conversation (the token map back to real
network names).

The temporary sibling is created with mode 0600 (O_EXCL, after removing any
leftover of a crashed write, whose mode nobody can vouch for), so the content
is never on disk under a wider mode, not even for the moment between write
and rename. fsync before the rename, so a crash leaves the old file or the new
one, not an empty one. A directory it has to create is created 0700.

The bytes on disk are the bytes given, on every platform: the file is opened
in binary mode (O_BINARY where the platform has one), so Windows does not turn
"\\n" into "\\r\\n". A str is encoded as UTF-8 and its newlines are kept as
they are, so a file written on Windows is the same file Linux writes.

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
"""

from __future__ import annotations

import os
from pathlib import Path

from glimta.core.inplace import put_in_place

FILE_MODE = 0o600
DIR_MODE = 0o700

#: Binary mode where the platform has a text mode (Windows); 0 elsewhere.
_BINARY = getattr(os, "O_BINARY", 0)


def write_private(path: Path, data: bytes | str) -> Path:
    """Write ``data`` to ``path`` atomically, mode 0600. A str is UTF-8.

    The bytes on disk are exactly ``data`` (or its UTF-8 encoding): no
    newline is translated, on any platform."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    path.parent.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, FILE_MODE)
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
        os.fsync(fd)
    finally:
        os.close(fd)
    put_in_place(tmp, path)
    return path
