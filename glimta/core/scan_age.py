"""How old the entries of a scan are, and when that is worth saying.

A network's `age_s` is how long before the scan was read the platform last
updated its entry for it from a received frame. "Last heard", here and in the
texts, means that; it does not say that this scan heard the network.
This module is the one place that decides how an age is counted for a reader,
which entry is old, and when most of a scan is. The page and the command line
both ask it. It reads networks and changes nothing: no record, export or
payload carries what it answers.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import NamedTuple

from glimta.core.models.network import Network

#: An entry last updated longer ago than this, in seconds, is old.
OLD_AFTER_S = 15

#: A scan with fewer entries to judge than this is never called mostly old.
MOSTLY_OLD_MIN_ENTRIES = 3

SECONDS = "seconds"
MINUTES = "minutes"


class Age(NamedTuple):
    """An age as it is written: whole `seconds` below a minute, whole
    `minutes` from there on, both rounded down."""

    unit: str
    count: int


def written_age(age_s: float | None) -> Age | None:
    """How an age is written; None for an unknown one."""
    if age_s is None:
        return None
    return Age(SECONDS, int(age_s)) if age_s < 60 else Age(MINUTES, int(age_s // 60))


def _is_judged(network: Network) -> bool:
    """An unknown age says nothing. The connected network's entry is left out
    too: the card hears its access point without scanning, or stops updating
    the entry while it is connected, and neither is about the scan."""
    return network.age_s is not None and network.associated is not True


def is_old(network: Network) -> bool:
    """Whether the network's entry was last updated more than OLD_AFTER_S
    before the scan was read. Never for an unknown age or the connected network."""
    return _is_judged(network) and network.age_s > OLD_AFTER_S


def is_mostly_old(networks: Iterable[Network]) -> bool:
    """Whether more than half of a scan's entries are old, of at least
    MOSTLY_OLD_MIN_ENTRIES with a known age that are not the connected one:
    the card may not have scanned."""
    judged = [is_old(network) for network in networks if _is_judged(network)]
    return len(judged) >= MOSTLY_OLD_MIN_ENTRIES and 2 * sum(judged) > len(judged)
