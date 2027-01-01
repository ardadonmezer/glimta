"""The package that was built for a question, kept for the download after it.

The page asks for a package before it follows the link, so that a refusal is
read on the page and not saved as a file. Whether there is a package is known
only when it has been built: the second request takes what the first one made.

One package at most, for KEEP_S at most, given out once, and only while the
files it was made of are as they were: their names, sizes and times are read
before it is built and again before it is given. A refusal is not kept.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from glimta.core.package import Package

KEEP_S = 30.0


def files_as_they_are(paths: Iterable[Path]) -> tuple | None:
    """What tells a changed record from an unchanged one: each path, and each
    entry of a folder, with its size and times. None when that cannot be read."""
    found = []
    try:
        for path in paths:
            entries = sorted(os.scandir(path), key=lambda entry: entry.name) if path.is_dir() else [path]
            for entry in entries:
                stat = os.stat(entry)
                found.append((os.fspath(entry), stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_ino))
    except OSError:
        return None
    return tuple(found)


@dataclass(frozen=True)
class _Kept:
    of: tuple
    package: Package
    until: float


class KeptPackage:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kept: _Kept | None = None

    def get(self, paths: Iterable[Path] | None, build: Callable[[], Package]) -> Package:
        """The package made of the files at `paths`: the kept one, or a new
        one from `build`, which is then kept. `paths` None: not known, so
        nothing is kept. What `build` raises is the caller's."""
        of = None if paths is None else files_as_they_are(paths)
        if not of:
            return build()
        with self._lock:
            kept = self._kept
            if kept is not None and kept.of == of:
                self._kept = None
                if time.monotonic() < kept.until:
                    return kept.package
        package = build()
        new = _Kept(of, package, time.monotonic() + KEEP_S)
        with self._lock:
            self._kept = new
        # Its memory is given back whether or not anybody asks again.
        timer = threading.Timer(KEEP_S, self._drop, (new,))
        timer.daemon = True
        timer.start()
        return package

    def _drop(self, kept: _Kept) -> None:
        with self._lock:
            if self._kept is kept:
                self._kept = None
