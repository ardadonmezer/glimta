"""Is the running server older than the code on disk?

The page (index.html) is read from disk on every request; the routes, the
payload shapes and the locale (glimta/i18n.py loads locales/<lang>.json once,
when the module is imported) are fixed when the process starts. So a server
left running through an edit - or through a package upgrade - serves a new
page against old Python and old text, and the two disagree in ways that look
like bugs in the page: a picker that will not hold its value, a field that is
suddenly missing, an endpoint that 404s, a timestamp in the new shape next to
a sentence from the old release. That happened three times during
development, and once more with a .deb, before anyone suspected the process
rather than the code.

The check is deliberately coarse: the newest CHANGE time (st_ctime) among the
files this process read once and keeps in memory, against the moment the
process started. Change time, not modification time, because a package
install cannot be seen through mtime: dpkg and rpm write every file with the
mtime the package recorded at build time, so an upgrade of a running glimta
leaves every .py "older" than the process. Measured 2026-09-23, glimta
running while the aabdc65 .deb was installed:

    stat -c '%y' .../dist-packages/glimta/web/app.py -> 2026-08-22 18:41:45
    stat -c '%z' .../dist-packages/glimta/web/app.py -> 2026-09-23 10:48:31

The mtime is the build; the ctime is the install. ctime is set by the kernel
when the inode changes (a write, a rename into place, a chmod) and nothing in
userspace can set it back - so it is exactly the "this file is not what I
loaded" signal, and it cannot be faked by a package that preserves mtimes. It
still cannot tell an edit from a `touch` (that changes the ctime too), and it
does not try: the answer it gives - "there is something on disk newer than
me" - is the condition that causes the confusion, and a false positive costs
one unnecessary restart.

What is watched is what is read once: the Python sources, the locale files
and the vendor table (glimta/core/vendor.py caches oui.tsv on first use).
Not index.html or favicon.ico - those are served from disk on every request,
so a newer copy is simply what the next request gets. Not __pycache__: the
interpreter writes .pyc files there while running, and a file the process
writes itself would be "newer than the process" forever.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from pathlib import Path

import glimta

STARTED_AT = time.time()

#: Relative to the package root. Every file matched here is read once, at
#: import or first use, and held for the life of the process. Nothing here may
#: match a file the process writes itself (see the module docstring).
WATCHED = (
    "**/*.py",
    "locales/*.json",
    "core/data/*.tsv",
    "core/data/*.json",
)


def change_time(st, windows: bool) -> float:
    """The change time of a file from its stat result. Everywhere but
    Windows the st_ctime (see the module docstring). On Windows st_ctime
    is the CREATION time: an edit in place leaves it as it was, and so
    does a delete and re-create of the same name within 15 seconds (the
    file system keeps the old creation time). There the newer of the
    mtime and the ctime: an edit moves the mtime, a new file the ctime."""
    if windows:
        return max(st.st_mtime, st.st_ctime)
    return st.st_ctime


def _ctime(path: Path) -> float:
    return change_time(path.stat(), sys.platform == "win32")


def newest_change_time(
    root: Path | None = None, ctime: Callable[[Path], float] = _ctime
) -> float | None:
    """The most recent st_ctime among the watched files under ``root``.

    ``ctime`` is the stat function, injectable because a test cannot set a
    real file's ctime: the kernel owns it and os.utime only moves the mtime
    (and, as a side effect, sets the ctime to now).
    """
    root = root or Path(glimta.__file__).resolve().parent
    try:
        times = [ctime(p) for pattern in WATCHED for p in root.glob(pattern)]
    except OSError:
        return None
    return max(times) if times else None


def status(
    started_at: float | None = None,
    root: Path | None = None,
    ctime: Callable[[Path], float] = _ctime,
) -> dict:
    """What the page needs to say "restart the server".

    Reported as data rather than acted on: the server does not restart itself
    unless it was explicitly asked to (see --reload). ``newest_source_at`` keeps
    its name from the mtime days - the page reads only ``stale``.
    """
    started_at = STARTED_AT if started_at is None else started_at
    newest = newest_change_time(root, ctime)
    return {
        "started_at": started_at,
        "newest_source_at": newest,
        "stale": bool(newest is not None and newest > started_at),
    }
