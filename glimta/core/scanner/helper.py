"""The privileged half of a scan: run `iw dev <interface> scan`, print the output.

This is the only Glimta code that ever runs as root, so the design rule is that
it should be boring. It takes one argument, runs one command, forwards what that
command said, and exits. It parses nothing, decides nothing about what the
output means, and holds no sentences.

**Why it does not parse.** `iw scan` prints what the neighbours broadcast - SSIDs
and information elements that anyone within range controls. Running Glimta's
parser over that as root would put several hundred lines of regular expressions
between a stranger's beacon frame and a privileged process, for no gain: the
parser works just as well one pipe later, unprivileged. So the helper returns the
raw text and `iw_parser` reads it on the other side of the boundary.

**Why it holds no sentences.** It lives under `glimta.core`, which
`tests/test_layering.py` forbids from importing `glimta.i18n`, `glimta.messages`,
`glimta.web` and `glimta.cli`. That rule was written for translation, but it
lands here as a security property nobody had to add: the root-running program
cannot look up a locale, cannot format a message and cannot grow a user
interface. Its whole vocabulary is an exit code.

**Why it re-checks the interface.** The name arrives from an unprivileged
caller. There is no shell, so nothing can be injected, but a name is still an
argument to a command running as root - it could be a flag, or another machine's
adapter. The helper asks `iw dev` itself and accepts the name only if it is
there and is a managed interface. That check has to happen HERE: whatever the
caller checked, it checked as somebody who is not allowed to scan.

`iw` is located by absolute path and never through PATH. pkexec replaces the
environment, so PATH here is not the one anybody tested, and trusting it while
running as root would be a poor habit even if it worked.
"""

from __future__ import annotations

import functools
import os
import subprocess
import sys

from glimta.core.scanner.iface import parse_iw_dev, scannable

#: Exit codes. The caller maps these back to errors; they are the entire
#: protocol between the two halves, so they are numbered from 2 to leave 1 free
#: for whatever sudo or pkexec says when it refuses before we ever run.
EXIT_OK = 0
EXIT_BAD_INTERFACE = 2
EXIT_IW_FAILED = 3
EXIT_NO_IW = 4

#: Where `iw` actually lives, in the order worth trying. No PATH lookup.
IW_CANDIDATES = ("/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw")

#: `iw dev` is immediate and `iw scan` takes seconds. The helper keeps its own
#: limits: it is a separate process and cannot rely on the caller's.
DEV_TIMEOUT_S = 15.0
SCAN_TIMEOUT_S = 90.0


def _say(stream, text: str) -> None:
    """Write to a stream the process may not have. Here and not from
    glimta.core.streams: this program loads no module it can do without."""
    if stream is not None:
        stream.write(text)


def find_iw(candidates=IW_CANDIDATES, exists=os.path.exists) -> str | None:
    """The first candidate that is actually there, or None."""
    for path in candidates:
        if exists(path):
            return path
    return None


def is_scannable(name: str, dev_text: str) -> bool:
    """Is `name` a managed wireless interface on this machine?

    Read from `iw dev` rather than trusted from the argument. The same parser
    the unprivileged side uses, so the two cannot disagree about what an
    interface is.
    """
    return any(i.name == name for i in scannable(parse_iw_dev(dev_text)))


def main(argv: list[str] | None = None, runner=None, iw_path: str | None = None) -> int:
    """Run one scan. Everything user-visible is an exit code and iw's own output.

    stdout carries iw's stdout and nothing else, so the caller can hand it
    straight to the parser. stderr carries iw's stderr, unchanged, which is what
    lets the caller recognise "Operation not permitted" and "Device or resource
    busy" exactly as it did before this program existed.
    """
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 1:
        # No usage text: this is not a command anybody types. The argument count
        # is the whole calling convention.
        return EXIT_BAD_INTERFACE
    interface = args[0]

    run = runner or _run
    iw = iw_path or find_iw()
    if iw is None:
        _say(sys.stderr, " ".join(IW_CANDIDATES) + "\n")
        return EXIT_NO_IW

    code, out, err = run([iw, "dev"], DEV_TIMEOUT_S)
    if code != 0:
        _say(sys.stderr, err or out)
        return EXIT_IW_FAILED
    if not is_scannable(interface, out):
        _say(sys.stderr, interface + "\n")
        return EXIT_BAD_INTERFACE

    run = runner or functools.partial(_run, keep_cr=True)
    code, out, err = run([iw, "dev", interface, "scan"], SCAN_TIMEOUT_S)
    if code != 0:
        _say(sys.stderr, err or out)
        return EXIT_IW_FAILED
    _say(sys.stdout, out)
    return EXIT_OK


def decoded(proc: subprocess.CompletedProcess) -> tuple[int, str, str]:
    """(exit code, stdout, stderr) of a finished scan command that was read as
    bytes: the decoding of text mode, without its translation of a carriage
    return into a line end in stdout. iw ends its lines with "\\n" alone; a
    carriage return there came out of somebody's beacon."""
    out, err = (raw.decode("utf-8", errors="backslashreplace") for raw in (proc.stdout, proc.stderr))
    return proc.returncode, out, err.replace("\r\n", "\n").replace("\r", "\n")


def _run(argv: list[str], timeout: float, *, keep_cr: bool = False) -> tuple[int, str, str]:
    """The helper's own subprocess seam, kept separate from the caller's.

    A timeout here as well as in the caller: if the caller is killed, this
    process is still running as root and must not outlive its work.
    """
    try:
        # Not `text=True` (strict UTF-8): iw prints the WPS device fields
        # unescaped, and a neighbour's non-UTF-8 device name must not kill the
        # scan here either - this side decodes only, it never parses. Same
        # setting as the caller's seam (glimta.core.scanner.real._run_command).
        # A scan is read as bytes, and decoded() does the same to them.
        text = {} if keep_cr else {"encoding": "utf-8", "errors": "backslashreplace"}
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, **text)
    except subprocess.TimeoutExpired:
        return EXIT_IW_FAILED, "", f"timed out after {timeout:g}s\n"
    return decoded(proc) if keep_cr else (proc.returncode, proc.stdout, proc.stderr)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
