"""A failure's text as one short log line.

A log line that breaks in two is read as two lines - the second without a
time, a level or a logger name - and a stranger's text (iw's stderr, a
parser's exception over a beacon) can carry line breaks and run long. So a
text that goes into a log record from such a source is folded to one line
first and bounded after that: the bound then counts what is printed.
"""

from __future__ import annotations

#: How much of the folded text one_line() keeps.
ONE_LINE_MAX = 200


def one_line(value: object) -> str:
    """``str(value)`` on one line: each line break (str.splitlines) becomes
    one space, then the result is cut at ONE_LINE_MAX characters, with
    "..." added when it was cut.

    A ScannerError's str() is its class and its fields, each repr'd - it
    holds no raw line break, so for it this is the cut alone."""
    text = " ".join(str(value).splitlines())
    if len(text) > ONE_LINE_MAX:
        text = text[:ONE_LINE_MAX] + "..."
    return text
