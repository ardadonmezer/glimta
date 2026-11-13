"""Shared mutual exclusion for the scan activities that must never overlap.

One scan activity at a time: auto-scan, snapshot and
walk-test mode (b) all drive the same radio, and running two at once is not
just wasteful - it measures something incoherent (auto-scan wants the device
still, snapshot wants a single point-in-time reading) and it has reproduced a
real `Device or resource busy` lockup. The fix is not a queue: nothing waits,
a second attempt is refused outright, so this holds nothing more than "who,
if anyone, holds it right now".

One instance lives on `app.state`. It knows nothing about AutoScanController
or a future SnapshotController - it is a name and a lock, not a scheduler.
"""

from __future__ import annotations

import threading

#: The scan activities that can hold ownership. Enforced by acquire() below -
#: a typo here (a caller passing "autscan") would otherwise silently succeed
#: as its own, never-conflicting owner name instead of failing loudly.
ACTIVITIES = ("autoscan", "snapshot", "walktest")


class ScanActivity:
    """At most one named owner at a time. No queue, no waiting, no reentrancy."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._owner: str | None = None

    def acquire(self, name: str) -> bool:
        """Try to become the owner. Returns whether it worked - never blocks.

        Raises ValueError for a name outside ACTIVITIES - a programming
        error (a typo, a not-yet-added activity), not a busy/free question.
        """
        if name not in ACTIVITIES:
            raise ValueError(f"unknown scan activity: {name!r}")
        with self._lock:
            if self._owner is not None:
                return False
            self._owner = name
            return True

    def release(self, name: str) -> None:
        """Give up ownership, but only if `name` is the current owner.

        A caller that never held it (lost a race, already released, or is
        simply confused about its own state) must not be able to drop
        someone else's ownership - silently doing nothing is correct here.
        """
        with self._lock:
            if self._owner == name:
                self._owner = None

    @property
    def current(self) -> str | None:
        return self._owner
