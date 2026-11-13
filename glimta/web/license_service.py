"""The licence as the running server holds it: one state, one lock, one thread.

``glimta.core.license_state`` knows how to activate, refresh and store; this
module decides when, and keeps the answer in memory for the page. It has two
sources:

- ``activation`` - the normal case. The tier comes from the stored state
  through ``ActivatedLicense``, and changes the moment an activation, a
  refresh or a deactivation changes the state - no restart.
- ``dev_override`` - ``--edition`` / ``GLIMTA_EDITION`` was given. The tier is
  that checker's, fixed, and nothing here touches the network: not at start,
  not in the background, not on request.

**One lock, held across load -> network -> save.** Every operation that talks
to the server holds it from reading the state to storing the result, so a
background refresh that was in flight cannot write back a token a
deactivation has just removed. Reading is not locked: ``snapshot()`` returns
the last stored state object, which is replaced whole, never edited - so
opening the page never waits for a request that is still out.

**The refresh thread.** Started when there is a token (at startup, or after an
activation): one refresh at once if it is startup, then a check every
``CHECK_EVERY_S``, refreshing only when the stored licence is older than
``REFRESH_AFTER``. A failed refresh leaves ``fetched_at`` where it was, so the
next attempt is the next hourly check - never a loop. A daemon, joined with a
short timeout on shutdown: a request still out at exit is abandoned, not
waited for.

No sentence is written here; the web layer (glimta.web.license_api) words
the errors kept in ``last_error``.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from glimta.core import license_state
from glimta.core.license import LicenseChecker
from glimta.core.license_client import (
    Activation,
    Activations,
    Accepted,
    ContractError,
    LicenseClient,
    LicenseError,
)
from glimta.core.license_state import ActivatedLicense, LicenseState

log = logging.getLogger(__name__)

SOURCE_ACTIVATION = "activation"
SOURCE_DEV_OVERRIDE = "dev_override"

#: How often the background thread looks at the age of the stored licence.
CHECK_EVERY_S = 3600

#: How long shutdown waits for the thread. A refresh can be up to the
#: client's timeout into a request; the process does not wait for it.
JOIN_TIMEOUT_S = 1.0


class LicenseUnavailable(Exception):
    """A licence operation that cannot run here at all: ``kind`` is
    ``"dev_override"`` (no network by design) or ``"not_activated"`` (a
    Bearer call with no token)."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


class DeactivateOffline(Exception):
    """This device could not be removed on the server because the server
    could not be reached (either non-contract class). Nothing local changed."""

    def __init__(self, error: LicenseError) -> None:
        super().__init__(error.kind)
        self.error = error


class ReleasedButNotActivated(Exception):
    """5.2 freed a slot, then the activation with the same key failed. The
    slot is gone either way, so the caller must say so: retrying the release
    would only meet ``device_not_found``."""

    def __init__(self, error: LicenseError, activations: list[Activation] | None) -> None:
        super().__init__(error.kind)
        self.error = error
        self.activations = activations


@dataclass(frozen=True)
class Snapshot:
    """What GET /api/license reads, taken without the lock."""

    source: str
    checker: LicenseChecker
    state: LicenseState
    last_error: LicenseError | None
    state_problem: str | None
    now: datetime


class CurrentLicense(LicenseChecker):
    """``app.state.license``: always the service's checker of the moment, so
    /api/interfaces follows an activation without a restart."""

    def __init__(self, service: "LicenseService") -> None:
        self._service = service

    def tier(self) -> int:
        return self._service.checker().tier()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class LicenseService:
    def __init__(
        self,
        override: LicenseChecker | None = None,
        client: LicenseClient | None = None,
        clock: Callable[[], datetime] = _utcnow,
        path: Path | None = None,
    ) -> None:
        self.override = override
        self.source = SOURCE_DEV_OVERRIDE if override is not None else SOURCE_ACTIVATION
        # Resolved once: the file this service read is the file it writes,
        # even if the environment changes under a long-lived process (or a
        # refresh finishes after a test has restored its XDG_CONFIG_HOME).
        self._path = path or license_state.state_path()
        self._clock = clock
        # No client at all for the override: there is nothing it may call.
        self._client = None if override is not None else (client or LicenseClient())
        self._lock = threading.Lock()
        loaded = license_state.load(path)
        self._state = loaded.state
        self._state_problem = loaded.problem
        self._last_error: LicenseError | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- reading, without the lock --

    def checker(self) -> LicenseChecker:
        return self.override if self.override is not None else ActivatedLicense(self._state)

    def snapshot(self) -> Snapshot:
        return Snapshot(
            source=self.source,
            checker=self.checker(),
            state=self._state,
            last_error=self._last_error,
            state_problem=self._state_problem,
            now=self._clock(),
        )

    # -- lifecycle --

    def start(self) -> None:
        """At server start: a refresh in the background if there is a token.
        Never blocks, never raises."""
        if self.override is None and self._state.device_token:
            self._ensure_thread(refresh_first=True)

    def shutdown(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(JOIN_TIMEOUT_S)

    def _ensure_thread(self, refresh_first: bool) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, args=(refresh_first,), name="glimta-license-refresh", daemon=True
        )
        self._thread.start()

    def _run(self, refresh_first: bool) -> None:
        due = refresh_first
        while not self._stop.is_set():
            if due:
                try:
                    self.refresh()
                except Exception:  # a thread that dies here stops refreshing for good
                    log.exception("licence refresh crashed")
            if self._stop.wait(CHECK_EVERY_S):
                return
            due = self._is_due()

    def _is_due(self) -> bool:
        state = self._state
        if not state.device_token:
            return False
        return ActivatedLicense(state).cache_state(self._clock()) != license_state.CACHE_FRESH

    # -- operations, each under the lock --

    def _require_network(self) -> LicenseClient:
        if self._client is None:
            raise LicenseUnavailable("dev_override")
        return self._client

    def _require_token(self) -> str:
        token = self._state.device_token
        if not token:
            raise LicenseUnavailable("not_activated")
        return token

    def _store(self, state: LicenseState) -> None:
        license_state.save(state, self._path)
        self._state = state
        self._state_problem = None

    def _record(self, error: LicenseError | None) -> None:
        self._last_error = error
        if error is not None:
            detail = getattr(error, "code", None) or getattr(error, "reason", "")
            log.warning("licence server: %s (%s)", error.kind, detail)

    def _forget_if_unauthorized(self, error: ContractError) -> None:
        """Any Bearer call answered ``unauthorized``: the token is dead
        (device removed, or activated again elsewhere - contract 2, 5.3)."""
        if error.code == "unauthorized":
            self._store(self._state.forget_activation())
            self._record(error)

    def bearer(self) -> tuple[LicenseClient, str]:
        """The client and the device token for a Bearer call made outside
        this service (a Hedy turn, glimta.web.hedy_service). Read without the
        lock: a Hedy turn can take minutes, and holding the lock that long
        would stall every licence operation behind it. Raises
        LicenseUnavailable like the service's own calls."""
        return self._require_network(), self._require_token()

    def forget_if_unauthorized(self, error: ContractError, token: str) -> None:
        """A Bearer call made with ``token`` outside this service was answered
        ``unauthorized``: forget the activation - unless the token has changed
        meanwhile (a new activation), which the answer says nothing about."""
        with self._lock:
            if self._state.device_token == token:
                self._forget_if_unauthorized(error)

    def refresh(self) -> None:
        """Refresh now. A no-op for the override and without a token; a
        failure is recorded in ``last_error``, never raised."""
        if self.override is not None:
            return
        with self._lock:
            if not self._state.device_token:
                return
            outcome = license_state.refresh(self._state, self._client, self._clock(), self._path)
            self._state = outcome.state
            if outcome.error is None:
                self._state_problem = None
            self._record(outcome.error)

    def activate(self, key: str, label: str | None) -> None:
        """Raises the LicenseError; ``device_limit_reached`` carries its
        activations on the error itself."""
        client = self._require_network()
        with self._lock:
            self._activate_locked(client, key, label)
        self._ensure_thread(refresh_first=False)

    def _activate_locked(self, client: LicenseClient, key: str, label: str | None) -> None:
        outcome = license_state.activate(
            self._state, client, key, label, self._clock(), self._path
        )
        self._state = outcome.state
        if outcome.error is not None:
            raise outcome.error
        self._state_problem = None
        self._record(None)

    def release_and_activate(self, key: str, device_id: str, label: str | None) -> None:
        """5.2 then 5.1 with the same key, which lives only in this call."""
        client = self._require_network()
        with self._lock:
            client.release(key, device_id)
            try:
                self._activate_locked(client, key, label)
            except ContractError as error:
                raise ReleasedButNotActivated(error, error.activations) from None
            except LicenseError as error:
                raise ReleasedButNotActivated(error, None) from None
        self._ensure_thread(refresh_first=False)

    def list_activations(self) -> Activations:
        client = self._require_network()
        with self._lock:
            token = self._require_token()
            try:
                return client.list_activations(token)
            except ContractError as error:
                self._forget_if_unauthorized(error)
                raise

    def rename_activation(self, device_id: str, label: str) -> Activation:
        client = self._require_network()
        with self._lock:
            token = self._require_token()
            try:
                record = client.rename_activation(token, device_id, label)
            except ContractError as error:
                self._forget_if_unauthorized(error)
                raise
            if device_id == self._state.device_id:
                self._store(replace(self._state, device_label=record.device_label or label))
            return record

    def remove_activation(self, device_id: str) -> Activations | None:
        """Another device. This device's own id goes to deactivate() - the
        generic path would leave its dead token stored here."""
        if device_id == self._state.device_id:
            self.deactivate()
            return None
        client = self._require_network()
        with self._lock:
            token = self._require_token()
            try:
                return client.remove_activation(token, device_id)
            except ContractError as error:
                self._forget_if_unauthorized(error)
                raise

    def deactivate(self) -> None:
        """This device: removed on the server, then forgotten here. If the
        server cannot be reached, nothing local changes (DeactivateOffline).
        ``unauthorized`` / ``device_not_found`` for our own id mean the server
        already has no such activation, so it is forgotten here as well."""
        client = self._require_network()
        with self._lock:
            token = self._require_token()
            try:
                client.remove_activation(token, self._state.device_id)
            except ContractError as error:
                if error.code not in ("unauthorized", "device_not_found"):
                    raise
            except LicenseError as error:
                raise DeactivateOffline(error) from None
            self._store(self._state.forget_activation())
            self._record(None)

    def resend_key(self, email: str) -> Accepted:
        client = self._require_network()
        return client.resend_key(email)
