"""When two samples of a signal are too far apart to be joined by a line.

A straight line between them would say that the signal held over a time nobody
measured. The Live window and the walk-test charts decide it here, by the same
rule. PURE."""

from __future__ import annotations

# Both sample at least every 2 seconds (the Live page's polls, the walk test's
# one a second). A gap is called a gap at 5 s - comfortably more than one
# missed poll (jitter, a slow response) and comfortably less than the pause a
# switched-away tab produces.
GAP_SECONDS = 5.0
#: Another program may sample less often. For the two seconds above, this many
#: planned distances are those 5 s.
GAP_INTERVALS = 2.5


def gap_seconds_for(interval_s: float) -> float:
    """From where on a time without samples is a gap when they were to come
    every `interval_s` seconds: never below GAP_SECONDS."""
    return max(GAP_SECONDS, GAP_INTERVALS * interval_s)


def is_hole(earlier: float, later: float, gap_seconds: float = GAP_SECONDS) -> bool:
    """Whether nothing was measured between two neighbouring samples, taken at
    `earlier` and `later` (seconds): they are more than `gap_seconds` apart."""
    return later - earlier > gap_seconds
