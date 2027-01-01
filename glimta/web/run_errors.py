"""What a runner (auto-scan, snapshot, walk-test) says when a run fails
for a reason that is not the radio's: a code, never the exception's text.

A scan that fails is already worded (messages.describe_for_web, with the
command as its detail) and keeps that wording under the code ``scan_failed``.
Everything else a runner can hit - the data folder refusing a write, the
disk full, a bug - used to reach the page as ``str(exc)``: "[Errno 28] No
space left on device: '/home/.../scan_00.json'", path and all (measured
2026-09-25). Now it is one of ``RUN_ERROR_CODES``, the page has a sentence
per code, and the kind of failure and its place in the program go to the
server log through ``log_run_error``. Same rule, same shape as glimta.core.record_codes
for a record that cannot be read.
"""

from __future__ import annotations

import errno
import logging
from dataclasses import dataclass

from glimta import messages
from glimta.core.logline import failure, kind_of
from glimta.core.scanner.errors import ScannerError

class ScanInProgress(Exception):
    """A scan was requested while the previous one was still running.

    `iw scan` takes seconds; overlapping scans keep the hardware busy for nothing
    and the second request usually fails anyway. Rather than queueing and
    waiting, the state is reported plainly and the client retries.

    It carries how long the running scan has been going, because since v1.3 a
    scan can be waiting for a person: pkexec only runs the helper once the polkit
    prompt is answered. Ten seconds is a scan; ninety is a prompt nobody has
    looked at. Without the number those two are the same sentence on screen.

    Raised by ScanService (glimta/web/app.py); defined here, where the code
    for it is (``scan_in_progress``), so the runners can name it without
    importing app.py back.
    """

    def __init__(self, message: str, elapsed_s: float | None = None) -> None:
        super().__init__(message)
        self.elapsed_s = elapsed_s


#: Every code a runner can report. ``run_error_legacy`` is not produced by a
#: runner: it is what the API says for a walk-test area recorded before
#: codes existed, whose ``scan_error`` text is kept out of the response.
RUN_ERROR_CODES = (
    "scan_failed",       # a ScannerError: the sentence and detail come with it
    "scan_in_progress",  # ScanInProgress: our own single-scan lock was held at that moment
    "write_denied",      # EACCES / EPERM / EROFS: the data folder refused the write
    "disk_full",         # ENOSPC / EDQUOT
    "write_failed",      # any other OSError
    "internal_error",    # anything else: a bug, not the disk and not the radio
    "run_error_legacy",  # an old record's free-text failure, worded generally
)

_DENIED = (errno.EACCES, errno.EPERM, errno.EROFS)
_FULL = (errno.ENOSPC, errno.EDQUOT)


def classify(exc: BaseException) -> str:
    """The code for one exception - one of RUN_ERROR_CODES, never legacy."""
    if isinstance(exc, ScannerError):
        return "scan_failed"
    if isinstance(exc, ScanInProgress):
        # Transient and ours: the page words it as such - it used to fall
        # through to internal_error, which told a
        # person something had gone wrong inside Glimta when a manual scan
        # had merely overlapped a snapshot's turn (measured 2026-09-26).
        return "scan_in_progress"
    if isinstance(exc, OSError):
        if isinstance(exc, PermissionError) or exc.errno in _DENIED:
            return "write_denied"
        if exc.errno in _FULL:
            return "disk_full"
        return "write_failed"
    return "internal_error"


@dataclass(frozen=True)
class RunError:
    """``sentence`` and ``detail`` are set for ``scan_failed`` only - the
    scanner's own wording (describe_for_web) and the command behind it
    (diagnostic_for_web). For every other code both are None: the page
    words the code, and the exception's text is in the log, not here."""

    code: str
    sentence: str | None
    detail: str | None


def run_error(exc: BaseException) -> RunError:
    code = classify(exc)
    if code == "scan_failed":
        return RunError(code, messages.describe_for_web(exc), messages.diagnostic_for_web(exc))
    return RunError(code, None, None)


def log_run_error(log: logging.Logger, what: str, exc: BaseException) -> None:
    """The failure, to the log, in codes and never in its own words, which can
    hold a path or a network's name (glimta.core.logline). A scan failure is
    a warning with its class and reason (it is expected, and worded for the
    page anyway); anything else - a disk or a bug - is an error that also
    says where in the program it happened, since the page will only say
    which kind it was."""
    if classify(exc) == "scan_failed":
        log.warning("%s: %s", what, kind_of(exc))
    else:
        log.error("%s: %s", what, failure(exc))


class StorageFailed(Exception):
    """A run could not START because its directory or first record could not
    be written. Raised by the three controllers' start() in place of the raw
    OSError (which used to be a 500); the route answers 503 with the code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)
