"""Network names as `iw` prints them.

`iw` prints an SSID byte by byte: printable ASCII as itself, and every other
byte - anything outside 0x21-0x7e, a backslash, a space at either end - as
``\\xNN``. The bytes a beacon carries are almost always UTF-8, so a name such
as "Çay" reaches the parsers as ``\\xc3\\x87ay``. This module turns that text
back into the name when it can do so honestly, and leaves the escaped text
exactly as iw printed it when it cannot.

A scanner that has the bytes themselves calls ssid_of(): the same rule over
the same escaped text, so one name reads the same whichever way it came.
Nothing here belongs to one platform.
"""
from __future__ import annotations

import re
import unicodedata

_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
_BACKSLASH = re.compile(r"\\(?!x[0-9a-fA-F]{2})")

#: How iw prints an SSID element longer than the 32 octets a name may have:
#: the length, then every byte as two lower-case hex digits.
_OVERLONG = re.compile(r"^<invalid: ([0-9]{1,10}) bytes:((?: [0-9a-f]{2})+)>$")
SSID_MAX_OCTETS = 32

#: Characters that steer the text around them: the bidirectional marks,
#: embeddings, overrides and isolates, and the line and paragraph separators.
#: A name holding one can display reversed, swallow what is printed after it
#: or break its line, so such a name keeps its escaped text - like one
#: holding a control character (category Cc).
_STEERING = frozenset(
    chr(code) for code in (0x061C, 0x200E, 0x200F, *range(0x2028, 0x202F), *range(0x2066, 0x206A))
)


def _unsafe(ch: str) -> bool:
    return ch in _STEERING or unicodedata.category(ch) == "Cc"


def escaped(text: str) -> str:
    """`text` as iw prints a name: every character outside printable ASCII
    becomes the ``\\xNN`` of each of its UTF-8 bytes, and so do a space at
    either end and a backslash that starts no escape. Text iw escaped
    already comes back unchanged, so the same bytes give the same text
    whether they arrived escaped or raw."""
    text = _BACKSLASH.sub(r"\\x5c", text)
    last = len(text) - 1
    return "".join(
        ch if " " < ch <= "~" or ch == " " and 0 < at < last
        else "".join(f"\\x{byte:02x}" for byte in ch.encode("utf-8", "surrogatepass"))
        for at, ch in enumerate(text)
    )


def ssid_bytes(text: str) -> bytes | None:
    """The bytes behind iw's escaped SSID text: ``\\xNN`` is that byte, every
    other character is its own byte.

    None when a character has no single byte of its own (a code point above
    0xff). iw never prints one; the text is then not iw's escaping and is
    left alone by the callers.
    """
    out = bytearray()
    pos = 0
    try:
        for m in _ESCAPE.finditer(text):
            out += text[pos:m.start()].encode("latin-1")
            out.append(int(m.group(1), 16))
            pos = m.end()
        out += text[pos:].encode("latin-1")
    except UnicodeEncodeError:
        return None
    return bytes(out)


def decode_ssid(text: str) -> str:
    """iw's escaped SSID text as the network name, when the bytes are valid
    UTF-8 and the name is safe to print; otherwise the text exactly as iw
    printed it.

    Strict UTF-8 only - no other encoding is guessed, because a wrong guess
    would show a name nobody broadcast. A decoded name is written to the
    terminal by glimta-scan and into CSV files as it is, so a name holding a
    control character (an ESC byte in a hostile network name would start a
    terminal escape sequence) or a character that steers the text around it
    (a bidirectional control, a line separator) stays escaped - and is
    escaped here when the text carried it raw.
    """
    text = escaped(text)
    raw = ssid_bytes(text)
    if raw is None:
        return text
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        return text
    if any(_unsafe(ch) for ch in name):
        return text
    return name


def _is_overlong(text: str) -> bool:
    """True for iw's text for an SSID element longer than 32 octets. Only
    the exact shape counts: a length of 33 or more and exactly that many
    hex groups. A real name is at most 32 octets, so iw never prints 33
    groups for one; anything else is a name and is left to the decoder."""
    m = _OVERLONG.fullmatch(text)
    if m is None:
        return False
    length = int(m.group(1))
    return length > SSID_MAX_OCTETS and len(m.group(2)) // 3 == length


def parse_ssid(text: str) -> tuple[str | None, bool]:
    """(ssid, hidden) for an SSID value iw printed.

    Hidden - a name of length zero, or made only of NUL bytes - is decided on
    the bytes, before any decoding. Data contract: ssid=None plus hidden=True;
    the string "hidden" is never written into the raw data.

    An element too long to be a name (iw's ``<invalid: N bytes: ...>``) is
    no name at all: ssid=None, and not hidden either, since the AP did not
    send the empty or all-NUL name that hiding is. iw's placeholder text is
    never stored as the network's name.
    """
    raw = ssid_bytes(escaped(text))
    if raw is not None and not raw.strip(b"\x00"):
        return None, True
    if _is_overlong(text):
        return None, False
    return decode_ssid(text), False


def as_printed(octets: bytes) -> str:
    """The octets of a name the way iw prints them: printable ASCII as
    itself, a space at either end, a backslash and every other octet as
    ``\\xNN``."""
    last = len(octets) - 1
    return "".join(
        chr(octet) if 0x21 <= octet <= 0x7E and octet != 0x5C or octet == 0x20 and 0 < at < last
        else f"\\x{octet:02x}"
        for at, octet in enumerate(octets)
    )


def ssid_of(octets: bytes | None) -> tuple[str | None, bool]:
    """(ssid, hidden) for the body of an SSID element, None when a BSS sent
    no such element: what parse_ssid() answers for the text iw prints for
    it. No element at all reads as hidden, and one longer than a name may be
    is no name and not hidden."""
    if octets is None:
        return None, True
    if len(octets) > SSID_MAX_OCTETS:
        return None, False
    return parse_ssid(as_printed(octets))
