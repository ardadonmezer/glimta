"""What a reader shows for a run's on-disk status - ONE rule for all three
kinds of run (auto-scan session, snapshot, walk-test).

"running" is written at the start and replaced at the end. A record still
saying "running" with no end and no live run behind it is one whose process
died mid-run (a crash, a kill, a power cut). No state is ever written for
that - not writing what was never observed is the same honesty rule as
unknown-vs-zero - so the reader infers it: "interrupted". Whether a run is
live is the controller's knowledge (its `live_*_id`), never the meta's.

First written for auto-scan; moved here when
snapshots and walk-tests were measured to leave "running" on disk after a
crash with nothing telling it apart from a run in progress (2026-09-25).
"""

from __future__ import annotations

INTERRUPTED = "interrupted"


def displayed_status(status: str, ended_at: str | None, live: bool) -> str:
    """The status a reader shows: the on-disk one, except that "running"
    with no end and no live run behind it is "interrupted"."""
    if status == "running" and ended_at is None and not live:
        return INTERRUPTED
    return status
