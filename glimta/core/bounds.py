"""The physical range of every number Glimta takes in.

One place for the bounds, and one rule: every number that comes from a
driver, a tool's text or a file passes through a function of this module
before it enters the model. Each takes a value and returns it unchanged, or
None - unknown, the model's word for "not measured" - when it is not a finite
number inside its range. Both ends are inside. Nothing is clipped to the
nearest bound: a wrong value is worse than none.

Plain arithmetic and no platform-specific import, so a live scanner of any
platform and the reader of a stored scan (glimta.core.scan_schema) use the
same functions.
"""

from __future__ import annotations

#: dBm, wider than any receiver reports at either end.
SIGNAL_DBM = (-130, 30)
#: MHz: a BSS frequency, a centre frequency, anything derived from a segment.
FREQUENCY_MHZ = (100, 100_000)
#: A value an element carries in one octet: a channel number, a segment
#: index, channel utilisation, a suite number, an MCS index, a DTIM period.
OCTET = (0, 255)
#: A value an element carries in two octets: a station count, a beacon interval.
TWO_OCTETS = (0, 65_535)
#: The link of a multi-link access point: four bits, 15 meaning none.
MLO_LINK_ID = (0, 14)
#: Seconds on a clock that starts at boot, and an age on it: 300 years, the
#: ten digits the text parsers read at most.
SECONDS = (0, 9_999_999_999)
#: MBit/s: twice what the fastest rate of 802.11be comes to.
RATE_MBPS = (0, 100_000)
#: A driver's 64-bit counter.
COUNTER = (0, 2**64 - 1)
#: MHz: the channel widths the model knows. A closed set, not a range.
CHANNEL_WIDTHS_MHZ = (20, 40, 80, 160, 320)


def bounded(value, limits: tuple[int, int]):
    """`value` when it is a number inside `limits`, both ends included, else
    None. A bool is not a number here, and neither is a string of digits;
    NaN and the infinities are inside no range."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    low, high = limits
    return value if low <= value <= high else None


def signal_dbm(value):
    return bounded(value, SIGNAL_DBM)


def frequency_mhz(value):
    return bounded(value, FREQUENCY_MHZ)


def octet(value):
    return bounded(value, OCTET)


def two_octets(value):
    return bounded(value, TWO_OCTETS)


def mlo_link_id(value):
    return bounded(value, MLO_LINK_ID)


def seconds(value):
    return bounded(value, SECONDS)


def rate_mbps(value):
    return bounded(value, RATE_MBPS)


def counter(value):
    return bounded(value, COUNTER)


def channel_width_mhz(value):
    known = bounded(value, (CHANNEL_WIDTHS_MHZ[0], CHANNEL_WIDTHS_MHZ[-1]))
    return known if known in CHANNEL_WIDTHS_MHZ else None
