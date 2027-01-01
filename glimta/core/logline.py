"""A failure's text as one short log line.

A log line that breaks in two is read as two lines - the second without a
time, a level or a logger name - and a stranger's text (iw's stderr, a
parser's exception over a beacon) can carry line breaks and run long. So a
text that goes into a log record from such a source is folded to one line
first and bounded after that: the bound then counts what is printed.
"""

from __future__ import annotations

import errno
import re
import traceback

#: How much of the folded text one_line() keeps.
ONE_LINE_MAX = 200

#: Control characters that would reach the terminal or the file the log is
#: shown in (the escape character above all); a tab is kept.
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def one_line(value: object) -> str:
    """``str(value)`` on one line: each line break (str.splitlines) becomes
    one space and every other control character is taken out, then the result
    is cut at ONE_LINE_MAX characters, with
    "..." added when it was cut.

    A ScannerError's str() is its class and its fields, each repr'd - it
    holds no raw line break, so for it this is the cut alone."""
    text = _CONTROL.sub("", " ".join(str(value).splitlines()))
    if len(text) > ONE_LINE_MAX:
        text = text[:ONE_LINE_MAX] + "..."
    return text


# --- a failure without its values ------------------------------------------------
#
# A package may write this log to a file. An exception's own text can quote what
# it failed on - a network name out of a beacon or an opened file, a path under
# the user's home, a card's name - and so can a traceback, whose last line is
# that text. So a line at WARNING or above says what kind of thing went wrong
# and where in the program: kind_of() where the kind is expected, failure()
# where the place is needed as well. tests/test_log_values.py holds it.

#: How many of the program's own calls failure() names, the innermost first.
_PLACES_MAX = 6

#: The names this program gives to files and folders of a recording. Any other
#: name - a site, an area, an imported file - can be the user's own words.
_OWN_NAME = re.compile(
    r"(?:\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_\d+(?:min|sec))?(?:-\d+)?|scan_\d{2,4})"
    r"(?:\.anon)?(?:\.json|\.csv)?"
    r"|(?:(?:session|snapshot|walktest|area)-meta|site|area)\.json|samples\.jsonl")


def own_name(name: object) -> str:
    """A file's or folder's name for a log line: the name when this program
    chose it, else words that say one was left out."""
    return str(name) if _OWN_NAME.fullmatch(str(name)) else "(name left out)"


def locale_file(name: str) -> str:
    """The name of a file among the locale files, for a log line: the name
    when it is a language's two-letter code, else as own_name() has it."""
    return name if re.fullmatch(r"[a-z]{2}\.json", name) else own_name("")


def kind_of(exc: BaseException) -> str:
    """What kind of failure this is, in codes and counts: the class, with a
    scanner failure's reason id and the command's exit code, an unusable
    record's code, the number of faults found in it, or an OSError's errno
    name. Nothing of the exception's text."""
    from glimta.core.record_codes import RECORD_CODES  # here: it is above this module

    # Some failures say their own facts (ScannerError.log_facts and others).
    facts = list(getattr(exc, "log_facts", ()))
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code in RECORD_CODES:
        facts.append(code)
    problems = getattr(exc, "problems", None)
    if isinstance(problems, list):
        facts.append(f"problems: {len(problems)}")
    if isinstance(exc, OSError) and isinstance(exc.errno, int):
        facts.append(errno.errorcode.get(exc.errno, f"errno {exc.errno:d}"))
    name = type(exc).__name__
    return f"{name} ({', '.join(facts)})" if facts else name


def failure(exc: BaseException) -> str:
    """kind_of(exc) and where it happened, on one line: the calls of this
    program it went through, "module:line", the innermost first. The failures
    it was raised from follow, each by its kind alone."""
    places = []
    for frame, line in traceback.walk_tb(exc.__traceback__):
        module = str(frame.f_globals.get("__name__", ""))
        if module.partition(".")[0].startswith("glimta"):
            places.append(f"{module}:{line}")
    text = kind_of(exc)
    if places:
        text += " at " + " < ".join(places[:-_PLACES_MAX - 1:-1])
    seen, cause = {id(exc)}, exc.__cause__
    while cause is not None and id(cause) not in seen:
        text += f"; from {kind_of(cause)}"
        seen.add(id(cause))
        cause = cause.__cause__
    return text
