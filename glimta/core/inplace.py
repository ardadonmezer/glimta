"""Put a finished temporary file in place of its target, read a record, and
remove a record directory or file - the same on every platform, except that
Windows may say "in use".

Every record writer writes a temporary sibling and then renames it onto the
real name, so a reader sees either the old complete file or the new complete
one (recording.write_session_meta says why). On Linux the rename always goes
through: an open handle on the old file does not stop it. On Windows it does
not, for as long as anything has the target open: MoveFileExW then fails with
ERROR_ACCESS_DENIED (WinError 5), and deleting such a file fails with
ERROR_SHARING_VIOLATION (WinError 32). Python's own open() does not let
others delete or replace the file while it is open, so one of Glimta's own
readers is enough - and the first open of a file whose content just changed
takes several milliseconds on Windows (measured 5 to 21 ms with on-access
virus scanning on), which is exactly long enough for the next write to land
in it. tests/test_walktest_api.py::test_run_is_409_while_a_snapshot_is_running
is where that showed: a listing read the snapshot's meta while the snapshot
rewrote it, the rewrite failed, and the snapshot ended.

So on Windows a replace or delete that fails with one of those two errors is
tried again, a little later each time, until RETRY_BUDGET_S has passed; then
the first error is raised as it was. Any other error is raised at once. On
every other platform each function makes exactly the one call it always made.

Readers meet the same thing from the other side: a reader that opens a
record while a writer puts the new one in its place is refused at open on
Windows (ERROR_SHARING_VIOLATION). read_text and read_bytes try such an open
again the same way, for READ_RETRY_BUDGET_S; elsewhere they make the one
open and the one read a Path's own read_text and read_bytes make.
"""

from __future__ import annotations

import errno
import logging
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Callable, TypeVar

from glimta.core.logline import own_name

log = logging.getLogger(__name__)

T = TypeVar("T")

#: The Windows errors that mean "something has the file open right now":
#: ERROR_ACCESS_DENIED (5) is what a rename onto an open file returns,
#: ERROR_SHARING_VIOLATION (32) what a delete of one returns. Both arrive as
#: PermissionError. A real lack of permission is also WinError 5; it is tried
#: again for the budget below and then raised exactly as before.
IN_USE_WINERRORS = frozenset({5, 32})

#: How long a replace or delete keeps trying, in total, before it gives up.
#: The holders measured on Windows let go within 21 ms (2 to 9 ms after the
#: first failed attempt inside the walk-test test above; at most 20.8 ms for
#: the first open of a just-changed file outside Glimta). One second is about
#: fifty times that, and still short enough that a file which really cannot
#: be replaced fails a request quickly.
RETRY_BUDGET_S = 1.0

#: How long a read keeps trying, in total, before it gives up. A reader is
#: refused only while a writer's replace is under way: the longest hold
#: measured on Windows is about 21 ms (the same 20.8 ms as above), and a
#: quarter of a second is about twelve times that. Shorter than the
#: writers' budget because a read that really cannot happen - a file this
#: user may not open looks the same to Python - is reported only after it,
#: once for every such file in a listing.
READ_RETRY_BUDGET_S = 0.25

#: The first wait, doubled after each failed attempt up to _MAX_DELAY_S.
_FIRST_DELAY_S = 0.001
_MAX_DELAY_S = 0.05


def _in_use(exc: BaseException) -> bool:
    return isinstance(exc, PermissionError) and getattr(exc, "winerror", None) in IN_USE_WINERRORS


def _read_refused(exc: BaseException) -> bool:
    """An open for reading refused because a writer is replacing the file.
    Windows refuses it with ERROR_SHARING_VIOLATION, which Python's open()
    reports through the C runtime as PermissionError errno 13 (EACCES) with
    no winerror - every one measured was exactly that. Should the winerror
    come through, the two codes the writers wait for (IN_USE_WINERRORS) mean
    the same here. Any other PermissionError, FileNotFoundError and every
    other error are not this."""
    if not isinstance(exc, PermissionError):
        return False
    winerror = getattr(exc, "winerror", None)
    if winerror is None:
        return exc.errno == errno.EACCES
    return winerror in IN_USE_WINERRORS


def _retry_while_in_use(
    op: Callable[[], object],
    what: str,
    *,
    windows: bool,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    budget_s: float | None = None,
) -> None:
    """Run ``op``; on Windows, run it again while it fails because the file is
    in use, for at most ``budget_s`` seconds of waiting. The seam the tests
    drive (tests/test_inplace.py): ``windows``, ``sleep`` and ``clock`` are
    injected so both branches run on both platforms."""
    if not windows:
        op()
        return
    try:
        op()
        return
    except PermissionError as exc:
        if not _in_use(exc):
            raise
        first = exc
    _retry_after(first, op, what, sleep=sleep, clock=clock, budget_s=budget_s)


def _retry_after(
    first: PermissionError,
    op: Callable[[], T],
    what: str,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    budget_s: float | None = None,
    again: Callable[[BaseException], bool] = _in_use,
) -> T:
    """``op`` has just failed with ``first`` because the file was in use: wait
    and try again until it works - returning what it returns - or raise
    ``first`` itself once waiting longer would pass ``budget_s``. A later
    attempt that fails in a way ``again`` does not accept is raised at once.
    ``budget_s`` None means RETRY_BUDGET_S as it is at the time of the
    call."""
    if budget_s is None:
        budget_s = RETRY_BUDGET_S
    start = clock()
    delay = _FIRST_DELAY_S
    retries = 0
    while True:
        waited = clock() - start
        if waited + delay > budget_s:
            break
        sleep(delay)
        retries += 1
        try:
            result = op()
        except PermissionError as exc:
            if not again(exc):
                raise
            delay = min(delay * 2, _MAX_DELAY_S)
            continue
        if retries > 1:
            log.warning(
                "%s needed %d retries (%.0f ms): the file was in use",
                what, retries, (clock() - start) * 1000,
            )
        return result
    raise first


def _open_retrying(
    op: Callable[[], T],
    what: str,
    *,
    windows: bool,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    budget_s: float | None = None,
) -> T:
    """Run ``op`` - an open for reading - and return what it returns; on
    Windows, run it again while it is refused because the file is being
    replaced (_read_refused), for at most ``budget_s`` seconds of waiting.
    ``budget_s`` None means READ_RETRY_BUDGET_S as it is at the time of the
    call. The seam the tests drive (tests/test_inplace.py), as
    _retry_while_in_use is for the writers."""
    if not windows:
        return op()
    try:
        return op()
    except PermissionError as exc:
        if not _read_refused(exc):
            raise
        first = exc
    if budget_s is None:
        budget_s = READ_RETRY_BUDGET_S
    return _retry_after(first, op, what, sleep=sleep, clock=clock, budget_s=budget_s, again=_read_refused)


def put_in_place(tmp: Path | str, target: Path | str) -> None:
    """``os.replace(tmp, target)``: the finished temporary file becomes the
    target. On Windows, retried while the target or the temporary file is in
    use (see the module docstring); elsewhere exactly one os.replace call."""
    _retry_while_in_use(
        lambda: os.replace(tmp, target),
        f"replacing {own_name(Path(target).name)}",
        windows=sys.platform == "win32",
    )


def read_text(path: Path | str, encoding: str = "utf-8") -> str:
    """``Path(path).read_text(encoding=encoding)``: one open, one read. On
    Windows an open refused while a writer replaces the file is tried again
    (see the module docstring) for at most READ_RETRY_BUDGET_S, then the
    first error is raised as it was; elsewhere exactly the one open, and its
    error, if any, is the caller's as it always was."""
    with _open_retrying(
        lambda: open(path, encoding=encoding),
        f"reading {own_name(Path(path).name)}",
        windows=sys.platform == "win32",
    ) as fh:
        return fh.read()


def read_bytes(path: Path | str) -> bytes:
    """``Path(path).read_bytes()`` - one unbuffered open, one read - with
    the same retry as read_text on Windows only."""
    with _open_retrying(
        lambda: open(path, "rb", buffering=0),
        f"reading {own_name(Path(path).name)}",
        windows=sys.platform == "win32",
    ) as fh:
        return fh.read()


def remove_tree(path: Path | str) -> None:
    """``shutil.rmtree(path)``. On Windows a file in it that cannot be deleted
    because it is in use is tried again the same way as put_in_place;
    elsewhere exactly the one rmtree call."""
    if sys.platform != "win32":
        shutil.rmtree(path)
        return

    def again(func, name, exc):
        if getattr(func, "__name__", "") not in ("unlink", "remove") or not _in_use(exc):
            raise exc
        _retry_after(exc, lambda: func(name), f"deleting {own_name(Path(name).name)}")

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=again)
    else:  # pragma: no cover - Windows is supported on 3.14; kept for 3.11
        shutil.rmtree(path, onerror=lambda func, name, info: again(func, name, info[1]))


def remove_file(path: Path) -> None:
    """``path.unlink()``. On Windows a file that cannot be deleted because it
    is in use is tried again the same way as put_in_place; elsewhere exactly
    the one unlink call. A missing file raises FileNotFoundError at once on
    every platform, as unlink does - the callers that expect one catch it."""
    _retry_while_in_use(path.unlink, f"deleting {own_name(Path(path).name)}", windows=sys.platform == "win32")
