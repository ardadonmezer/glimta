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

It is also the one place held for the whole length of an activity, so it is
where the beginning and the end of one can be heard: add_listener(). The
server registers the scanner's own listener (Scanner.activity_listener,
glimta.core.scanner.base, where the promise to it is written down).
"""

from __future__ import annotations

import logging
import threading
from collections import deque
from collections.abc import Callable

log = logging.getLogger(__name__)

#: The scan activities that can hold ownership. Enforced by acquire() below -
#: a typo here (a caller passing "autscan") would otherwise silently succeed
#: as its own, never-conflicting owner name instead of failing loudly.
ACTIVITIES = ("autoscan", "snapshot", "walktest")


class ScanActivity:
    """At most one named owner at a time. No queue, no waiting, no reentrancy."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._owner: str | None = None
        self._listeners: tuple[Callable[[str, bool], None], ...] = ()
        #: What the listeners have not been told yet, in the order it
        #: happened: written under _lock, together with the owner.
        self._untold: deque[tuple[str, bool]] = deque()
        #: Held while the listeners are told, by one thread at a time, so
        #: that the end of one activity is never heard after the beginning of
        #: the next. Not _lock: a listener that is slow must not make a
        #: second attempt wait for its refusal.
        self._telling = threading.Lock()
        self._teller: int | None = None

    def add_listener(self, listener: Callable[[str, bool], None]) -> None:
        """Call `listener(kind, running)` at the beginning (True) and at the
        end (False) of every activity from now on; `kind` is one of
        ACTIVITIES. Several listeners are called in the order they were
        added. Register before the first activity: one that is running
        already is not announced.

        The two calls come in pairs, once each, whatever ended the activity:
        both are made here, where the owner changes, and nowhere else. Every
        controller gives ownership back in a `finally`, and close() tells the
        end of what the server's shutdown could not wait for."""
        with self._lock:
            self._listeners = (*self._listeners, listener)

    def _tell(self) -> None:
        """Tell the listeners what they have not been told yet. An error of
        a listener is logged by its class - its text is the listener's own
        and may hold anything - and stops neither the activity nor the
        listeners after it."""
        if not self._listeners or self._teller == threading.get_ident():
            return  # nobody listens, or a listener's own call: the loop below goes on with it
        with self._telling:
            self._teller = threading.get_ident()
            try:
                while self._untold:
                    kind, running = self._untold.popleft()
                    for listener in self._listeners:
                        try:
                            listener(kind, running)
                        except Exception as exc:  # noqa: BLE001 - a listener must not break the activity
                            log.warning("a listener failed at the %s of the activity %s: %s",
                                        "beginning" if running else "end", kind, type(exc).__name__)
            finally:
                self._teller = None

    def _changed(self, kind: str, running: bool) -> None:
        """Under _lock: note the change, if anybody listens."""
        if self._listeners:
            self._untold.append((kind, running))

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
            self._changed(name, True)
        self._tell()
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
                self._changed(name, False)
        self._tell()

    def close(self) -> None:
        """The server is shutting down and has asked every activity to stop.
        One that has not let go by now (a scan command can outlive the few
        seconds it is waited for) ends with the process: its end is told
        here, and its own late release() finds nothing to give back."""
        owner = self._owner
        if owner is not None:
            self.release(owner)

    @property
    def current(self) -> str | None:
        return self._owner
