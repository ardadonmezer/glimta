"""Spectrum geometry for the rules.

The occupied ranges are spectrum.span_for's - the same ones the chart draws -
so the rules and the picture cannot disagree about where a network sits. A
network whose width is unknown has no range: it is left out of any overlap
count and counted as such, never assumed to be 20 MHz wide.

Every intersection here is strict. Two ranges that only touch at an edge
(5170-5190 and 5190-5210, adjacent 20 MHz channels) do not overlap.
"""

from __future__ import annotations

from glimta.core.models import Network
from glimta.core.spectrum import span_for

Range = tuple[float, float]


def primary20(network: Network) -> Range | None:
    """The primary 20 MHz channel: the primary frequency +- 10 MHz."""
    if network.freq_mhz is None:
        return None
    return (network.freq_mhz - 10, network.freq_mhz + 10)


def occupied(network: Network) -> list[Range]:
    """The occupied range(s), or [] when the width cannot be derived. Two
    ranges for 80+80."""
    return [(r["low_mhz"], r["high_mhz"]) for r in span_for(network)["ranges"]]


def intersects(a: Range, b: Range) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def any_intersects(ranges: list[Range], other: Range) -> bool:
    return any(intersects(r, other) for r in ranges)


def parts20(rng: Range) -> list[float]:
    """Centres of the 20 MHz parts of a range: low+10, low+30, ... < high."""
    low, high = rng
    centres = []
    centre = low + 10
    while centre < high:
        centres.append(centre)
        centre += 20
    return centres
