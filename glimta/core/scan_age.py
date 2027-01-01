"""How old the entries of a scan are, and when that is worth saying.

A network's `age_s` is how long before the scan was read the platform last
updated its entry for it from a received frame. "Last heard", here and in the
texts, means that; it does not say that this scan heard the network.
This module is the one place that decides how an age is counted for a reader,
which entry is old, and when most of a scan is. The page and the command line
both ask it, and what is sent for an analysis carries its verdict on the scan
(freshness). It reads networks and changes nothing: no record and no export
has what it answers.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import NamedTuple

from glimta.core.models.network import Network
from glimta.core.models.vocabulary import (
    HEARD_TIME_KINDS,
    SCAN_FRESH,
    SCAN_FRESHNESS_UNKNOWN,
    SCAN_STALE,
)

#: An entry last updated longer ago than this, in seconds, is old.
OLD_AFTER_S = 15

#: A scan with fewer entries to judge than this is never called mostly old.
MOSTLY_OLD_MIN_ENTRIES = 3

#: Networks whose "last heard" times are all this close together, in seconds,
#: got them from one delivery of a list: a card hears its networks over seconds.
ONE_DELIVERY_S = 0.010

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
    judged = _verdicts(networks)
    return len(judged) >= MOSTLY_OLD_MIN_ENTRIES and 2 * sum(judged) > len(judged)


def _verdicts(networks: Iterable[Network]) -> list[bool]:
    """Of every entry that is judged, whether it is old."""
    return [is_old(network) for network in networks if _is_judged(network)]


def is_delivery(networks: Iterable[Network], kind: str | None, basis: str | None) -> bool:
    """Whether the "last heard" times of a record from outside are of the
    moment the system handed the list over, so that its ages say nothing of
    the hearing.

    `basis` is what the record says of itself ("heard", "delivered"), and it
    settles it. Without one: the times of two networks or more, all within
    ONE_DELIVERY_S - unless the scan is of a scanner whose times are of the
    hearing (`kind`, one of HEARD_TIME_KINDS), where two networks of one
    access point can be that close. A single time cannot be told."""
    if basis is not None:
        return basis == "delivered"
    if kind in HEARD_TIME_KINDS:
        return False
    times = [network.last_seen_boottime_s for network in networks if network.last_seen_boottime_s is not None]
    # Rounded as a package rounds them: the difference of two floats is not exact.
    return len(times) >= 2 and round(max(times) - min(times), 6) <= ONE_DELIVERY_S


def freshness(networks: Iterable[Network], kind: str | None) -> str:
    """The verdict on a whole scan, one of vocabulary.SCAN_FRESHNESS. `kind`
    is the kind of scanner it came from (anonymise.source_kind).

    "stale" is is_mostly_old, whatever the kind: the page warns then, and an
    entry handed over long ago was heard no later. "fresh" takes as many
    known ages as that verdict does, and a scanner whose ages are of the
    hearing (HEARD_TIME_KINDS); everything else is "unknown"."""
    networks = list(networks)
    if is_mostly_old(networks):
        return SCAN_STALE
    if kind not in HEARD_TIME_KINDS or len(_verdicts(networks)) < MOSTLY_OLD_MIN_ENTRIES:
        return SCAN_FRESHNESS_UNKNOWN
    return SCAN_FRESH
