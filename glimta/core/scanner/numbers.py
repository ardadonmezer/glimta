"""Reading a number out of `iw` text, the one way every parser does it.

Numbers are bounded in length (fuzzing found the cases): at most ten integer
and six fractional digits, and nothing but ASCII digits. iw prints these
fields with %d/%u, so a real value never comes near the bound; a 310-digit
one (a hand-edited recording, a corrupted file) used to overflow
int(float()), and 4300 digits trip Python's own int() limit. The lookarounds
matter: without them a bounded pattern would read the FIRST ten digits of a
long run as a number, and a wrong value is worse than none. For the same
reason a number glued to a letter or a sign ("9e99") is none: iw prints no
exponent, and its first digits are not its value.

What is read here is a number, not yet a value: the caller passes it through
glimta.core.bounds.
"""

from __future__ import annotations

import re

_NUMBER = re.compile(r"(?<![\w.+-])-?[0-9]{1,10}(?:\.[0-9]{1,6})?(?![\w.])")
_INTEGER = re.compile(r"(?<![\w.+-])-?[0-9]{1,10}(?![\w.])")
#: "12465.015s": the only unit iw glues to a number read here.
_SECONDS = re.compile(r"(?<![\w.+-])-?[0-9]{1,10}(?:\.[0-9]{1,6})?(?=s(?!\w))")


def _find(pattern: re.Pattern, text: str | None, kind):
    m = pattern.search(text) if text is not None else None
    return kind(m.group()) if m else None


def number(text: str | None) -> float | None:
    """The first number in `text`: "-55.00 dBm" -> -55.0."""
    return _find(_NUMBER, text, float)


def integer(text: str | None) -> int | None:
    """The first whole number in `text`, for a field iw prints with %d."""
    return _find(_INTEGER, text, int)


def seconds(text: str | None) -> float | None:
    """The first number with a glued "s": "12465.015s [boottime]"."""
    return _find(_SECONDS, text, float)
