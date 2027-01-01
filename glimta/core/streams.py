"""Standard output and standard error, where a process may have neither.

A program without a console - pythonw, a windowed build, a process whose
streams were closed before it started - has None for sys.stdout and
sys.stderr. A write to None raises, and print(..., file=None) is worse: it
writes to standard output, so a warning would land in the JSON there when
only standard error is missing. What is written to out() or err() then goes
nowhere, which is where it would have been read.

Asked at each use and never kept: a stream can be replaced at any time.
"""

from __future__ import annotations

import io
import sys


class _Nowhere(io.TextIOBase):
    """Takes every write and keeps nothing. Not a terminal."""

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        return len(text)


_NOWHERE = _Nowhere()


def out():
    return _NOWHERE if sys.stdout is None else sys.stdout


def err():
    return _NOWHERE if sys.stderr is None else sys.stderr
