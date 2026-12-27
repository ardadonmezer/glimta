"""glimta.core.logline.one_line: a failure's text as one short log line.

It folds line breaks first and cuts after that. The capability gathering's
WARNING passes it a scanner error, whose str() is the class and its fields
each repr'd - no raw line break in it - so for a scanner error the line is
str() cut at 200 characters with "..." added, as the gathering wrote it
before the helper took the fold.
"""

from __future__ import annotations

import pytest

from glimta.core.logline import ONE_LINE_MAX, one_line
from glimta.core.scanner.errors import (
    AmbiguousInterface,
    FixtureUnreadable,
    IwFailed,
    IwOutputUnreadable,
    NoWirelessHardware,
    ScanTimedOut,
    UnknownInterface,
)


def _cut_only(value) -> str:
    """str() cut at 200 characters, "..." added when cut - with no fold."""
    text = str(value)
    if len(text) > 200:
        text = text[:200] + "..."
    return text


SCANNER_ERRORS = {
    "iw-two-lines": IwFailed(command="iw dev", detail="first line\nsecond line", exit_code_from_iw=1),
    "iw-crlf-long": IwFailed(command="iw dev", detail="first line\r\n" + "next line\n" * 40, exit_code_from_iw=1),
    "iw-long": IwFailed(command="iw dev", detail="x" * 500, exit_code_from_iw=1),
    "unreadable-line-separator": IwOutputUnreadable("iw phy", "ValueError: first second"),
    "no-hardware": NoWirelessHardware("nl80211 not found.\nsecond line"),
    "timeout": ScanTimedOut(command="iw phy", timeout_s=15.0),
    "unknown": UnknownInterface("synth9", ["synth0", "synth1"]),
    "ambiguous": AmbiguousInterface(["synth0", "synth1"]),
    "fixture": FixtureUnreadable("/synthetic/rec\nording.txt", "reason\vwith a break"),
}


@pytest.mark.parametrize("exc", SCANNER_ERRORS.values(), ids=SCANNER_ERRORS.keys())
def test_a_scanner_error_comes_out_as_its_str_cut_at_200(exc):
    assert one_line(exc) == _cut_only(exc)
    assert len(one_line(exc).splitlines()) == 1


def test_the_bound_is_200_characters_then_an_ellipsis():
    assert ONE_LINE_MAX == 200
    assert one_line("a" * 200) == "a" * 200
    assert one_line("a" * 201) == "a" * 200 + "..."


@pytest.mark.parametrize("text, expected", [
    ("first\nsecond", "first second"),
    ("first\r\nsecond", "first second"),
    ("first\rsecond", "first second"),
    ("first second", "first second"),
    ("one\n\ntwo", "one  two"),
    ("last\n", "last"),
    ("plain", "plain"),
    ("", ""),
], ids=["lf", "crlf", "cr", "line-separator", "empty-line", "trailing", "none", "empty"])
def test_each_line_break_becomes_one_space(text, expected):
    assert one_line(text) == expected


def test_it_folds_before_it_cuts():
    text = "ab\r\n" * 100
    assert one_line(text) == " ".join(text.splitlines())[:200] + "..."
    assert one_line(text) != _cut_only(text).replace("\r\n", " ")
