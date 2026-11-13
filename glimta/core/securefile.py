"""One way to write a file only this user may read.

For the files that hold something a share format never may: the licence
state (a device token) and a Hedy conversation (the token map back to real
network names).

The temporary sibling is created with mode 0600 (O_EXCL, after removing any
leftover of a crashed write, whose mode nobody can vouch for), so the content
is never on disk under a wider mode, not even for the moment between write
and rename. fsync before the rename, so a crash leaves the old file or the new
one, not an empty one. A directory it has to create is created 0700.
"""

from __future__ import annotations

import os
from pathlib import Path

FILE_MODE = 0o600
DIR_MODE = 0o700


def write_private(path: Path, data: bytes | str) -> Path:
    """Write ``data`` to ``path`` atomically, mode 0600. A str is UTF-8."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    path.parent.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        os.fchmod(fd, FILE_MODE)  # the umask may only have narrowed it; pin it
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    return path
