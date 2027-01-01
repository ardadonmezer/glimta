"""What this machine remembers about its licence, and the tier that follows.

``license.py`` is the seam and stays keyless (tests/test_license.py pins it).
This module is the third implementation it was written to receive: a checker
whose answer comes from the last licence the server confirmed, plus the local
state that answer is read from and the two steps that change it - activating
with a key, and refreshing with the device token.

**The file.** ``$XDG_CONFIG_HOME/glimta/license.json``, mode 0600 from the
moment it exists: written to a sibling opened with 0o600, fsynced, then
``os.replace``d over the old one. It holds the device id (created once and
kept even when an activation fails, so a retry is the same device to the
server), the device token, the device label, the last successful <License>
body and when it was fetched. The licence KEY is never written: it is needed
once, to activate, and the token does everything after that.

A file that cannot be read or does not make sense is "no state", with a
reason code saying which - never a crash, and never a half-trusted guess at
what the file meant.

**Tier and cache are two questions.** ``tier()`` follows the stored status
alone: ``active`` and ``past_due`` are tier 2, everything else tier 1. How
old that status is does not lower the tier - the server is where Hedy is
actually refused, and a client that downgraded itself after 15 days offline
would be blaming the user for our outage.
``cache_state()`` answers the age question separately, for the messages.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from glimta.core import dirs, jsontext
from glimta.core.inplace import read_bytes, remove_file
from glimta.core.license import TIER_AI, TIER_COMMUNITY, LicenseChecker
from glimta.core.license_client import (
    LICENSE_STATUSES,
    PLATFORM,
    Activation,
    ContractError,
    LicenseClient,
    LicenseError,
)
from glimta.core.securefile import write_private

SCHEMA_VERSION = 1

#: Contract section 8: for this many days without reaching the server the
#: last status stands and the message is "Hedy is unreachable"; after it,
#: "we cannot reach our server".
CACHE_DAYS = 15

#: How old a confirmed status may be and still count as fresh, i.e. not due
#: for a refresh.
REFRESH_AFTER = timedelta(hours=24)

#: Statuses that include Hedy (contract section 3).
AI_STATUSES = frozenset({"active", "past_due"})

#: Contract section 2: the client's default label is the platform name,
#: never the hostname - one per platform value (glimta.core.platform).
DEVICE_LABELS = {"linux": "Linux device", "windows": "Windows device"}
DEFAULT_DEVICE_LABEL = DEVICE_LABELS[PLATFORM]

#: Why a state file was not used. None of them is raised; each comes back
#: next to an empty state.
STATE_UNREADABLE = "state_unreadable"
STATE_CORRUPT = "state_corrupt"
STATE_SCHEMA_UNKNOWN = "state_schema_unknown"

#: cache_state() answers.
CACHE_FRESH = "fresh"
CACHE_OFFLINE_OK = "offline_ok"
CACHE_EXPIRED = "expired"
CACHE_NONE = "none"


def state_path() -> Path:
    """``<config home>/glimta/license.json`` on Linux,
    ``<private>\\license.json`` on Windows (``glimta.core.dirs.license_file``),
    derived on every call."""
    return dirs.license_file()


@dataclass(frozen=True)
class LicenseState:
    """The file's content. All None is "never activated on this machine"."""

    device_id: str | None = None
    device_token: str | None = None
    device_label: str | None = None
    license: dict | None = None
    fetched_at: str | None = None

    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "device_id": self.device_id,
            "device_token": self.device_token,
            "device_label": self.device_label,
            "license": self.license,
            "fetched_at": self.fetched_at,
        }

    def forget_activation(self) -> "LicenseState":
        """The token and everything it vouched for gone; the device id and
        label kept - the device is still the same device."""
        return replace(self, device_token=None, license=None, fetched_at=None)


@dataclass(frozen=True)
class LoadedState:
    """``load()``'s answer: the state, and why it is empty when a file was
    there but could not be used (None otherwise, including no file)."""

    state: LicenseState
    problem: str | None = None


def _parse_time(value: str) -> datetime:
    """An ISO 8601 time with a zone, or ValueError."""
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("time without a zone")
    return parsed


def _stamp(now: datetime) -> str:
    if now.tzinfo is None:
        raise ValueError("now must carry a time zone")
    return now.astimezone(timezone.utc).isoformat(timespec="seconds")


def _from_dict(data: object) -> LicenseState:
    """The state in ``data``, or ValueError naming what is wrong. Strict on
    purpose: a field of the wrong type is a file this code did not write."""
    if not isinstance(data, dict):
        raise ValueError("not an object")
    optional_str = ("device_id", "device_token", "device_label", "fetched_at")
    for key in optional_str:
        if data.get(key) is not None and not isinstance(data[key], str):
            raise ValueError(f"{key} is not a string")
    if data.get("device_id") is not None:
        uuid.UUID(data["device_id"])
    licence = data.get("license")
    if licence is not None and (
        not isinstance(licence, dict) or licence.get("status") not in LICENSE_STATUSES
    ):
        raise ValueError("license has no known status")
    fetched_at = data.get("fetched_at")
    if (licence is None) != (fetched_at is None):
        raise ValueError("license and fetched_at must come together")
    if fetched_at is not None:
        _parse_time(fetched_at)
    if licence is not None and not data.get("device_token"):
        raise ValueError("a license without a device token")
    return LicenseState(
        device_id=data.get("device_id"),
        device_token=data.get("device_token") or None,
        device_label=data.get("device_label"),
        license=licence,
        fetched_at=fetched_at,
    )


def load(path: Path | None = None) -> LoadedState:
    """The stored state. No file is an empty state with no problem; a file
    that cannot be used is an empty state with the reason."""
    path = path or state_path()
    try:
        # inplace.read_bytes: on Windows waits briefly for a save in progress.
        raw = read_bytes(path)
    except FileNotFoundError:
        return LoadedState(LicenseState())
    except OSError:
        return LoadedState(LicenseState(), STATE_UNREADABLE)
    try:
        data = jsontext.loads(raw.decode("utf-8"))
    except ValueError:  # UnicodeDecodeError and UnusableJson included
        return LoadedState(LicenseState(), STATE_CORRUPT)
    if isinstance(data, dict) and data.get("schema_version") != SCHEMA_VERSION:
        return LoadedState(LicenseState(), STATE_SCHEMA_UNKNOWN)
    try:
        return LoadedState(_from_dict(data))
    except ValueError:
        return LoadedState(LicenseState(), STATE_CORRUPT)


def save(state: LicenseState, path: Path | None = None) -> Path:
    """Write ``state`` atomically, readable by this user only
    (glimta.core.securefile.write_private: a 0600 temporary sibling, fsync,
    rename - the token is never on disk under a wider mode)."""
    path = path or state_path()
    data = json.dumps(state.to_dict(), indent=2, ensure_ascii=False) + "\n"
    return write_private(path, data)


def clear(path: Path | None = None) -> None:
    """Remove the state file - this machine forgets it was ever activated,
    device id included. Not what an ``unauthorized`` does (see refresh())."""
    path = path or state_path()
    for target in (path, path.with_name(path.name + ".tmp")):
        try:
            remove_file(target)
        except FileNotFoundError:
            pass


def ensure_device_id(state: LicenseState, path: Path | None = None) -> LicenseState:
    """``state`` with a device id - the stored one, or a new UUID v4 that is
    saved at once, before any request uses it."""
    if state.device_id is not None:
        return state
    state = replace(state, device_id=str(uuid.uuid4()))
    save(state, path)
    return state


class ActivatedLicense(LicenseChecker):
    """The tier from the last licence the server confirmed."""

    def __init__(self, state: LicenseState) -> None:
        self.state = state

    def tier(self) -> int:
        licence = self.state.license
        if licence is not None and licence.get("status") in AI_STATUSES:
            return TIER_AI
        return TIER_COMMUNITY

    def cache_state(self, now: datetime) -> str:
        """How old the confirmed status is: ``fresh`` (within REFRESH_AFTER),
        ``offline_ok`` (up to and including CACHE_DAYS), ``expired`` (older),
        ``none`` (never confirmed).

        A confirmation stamped in the future (the clock moved back) is not
        called fresh: its age is unknown, so it is due for a refresh, and it
        is not expired either, since nothing says it is old."""
        if self.state.fetched_at is None:
            return CACHE_NONE
        age = now - _parse_time(self.state.fetched_at)
        if age < timedelta(0):
            return CACHE_OFFLINE_OK
        if age < REFRESH_AFTER:
            return CACHE_FRESH
        if age <= timedelta(days=CACHE_DAYS):
            return CACHE_OFFLINE_OK
        return CACHE_EXPIRED


def _stored_body(body: dict) -> dict:
    """The <License> as stored: ``server_version`` belongs to the response,
    not to the licence (5.1 already nests the licence without it)."""
    return {key: value for key, value in body.items() if key != "server_version"}


@dataclass(frozen=True)
class Refreshed:
    """refresh()'s answer: the state now in force, and the failure if any."""

    state: LicenseState
    error: LicenseError | None = None


@dataclass(frozen=True)
class ActivationOutcome:
    """activate()'s answer. ``activations`` is set for device_limit_reached:
    the licence's devices (5.4 shape, no ``this_device``), for the caller to
    offer a slot release."""

    state: LicenseState
    error: LicenseError | None = None
    activations: list[Activation] | None = None


def refresh(
    state: LicenseState, client: LicenseClient, now: datetime, path: Path | None = None
) -> Refreshed:
    """Ask the server for the licence with the stored token.

    - success: the new body and ``fetched_at = now`` are saved;
    - ``unauthorized``: this device was removed, or activated again elsewhere
      with a new token (contract 2, 5.3) - token and licence are forgotten
      and saved that way, the device id kept;
    - anything else: the state stays exactly as it was, and the failure is
      returned for the caller to word.
    """
    if not state.device_token:
        raise ValueError("refresh() needs an activated state (no device token)")
    try:
        licence = client.get_license(state.device_token)
    except ContractError as error:
        if error.code == "unauthorized":
            state = state.forget_activation()
            save(state, path)
        return Refreshed(state, error)
    except LicenseError as error:
        return Refreshed(state, error)
    state = replace(state, license=_stored_body(licence.body), fetched_at=_stamp(now))
    save(state, path)
    return Refreshed(state)


def activate(
    state: LicenseState,
    client: LicenseClient,
    key: str,
    label: str | None,
    now: datetime,
    path: Path | None = None,
) -> ActivationOutcome:
    """Activate this device with a licence key.

    The device id is made (and saved) first, so a failed attempt and its
    retry are one device to the server. On success the token, licence,
    label and ``fetched_at`` are saved; the key is not kept anywhere."""
    state = ensure_device_id(state, path)
    label = label or state.device_label or DEFAULT_DEVICE_LABEL
    try:
        activated = client.activate(key, state.device_id, label, PLATFORM)
    except ContractError as error:
        if error.code == "device_limit_reached":
            return ActivationOutcome(state, error, error.activations or [])
        return ActivationOutcome(state, error)
    except LicenseError as error:
        return ActivationOutcome(state, error)
    state = replace(
        state,
        device_token=activated.device_token,
        device_label=label,
        license=_stored_body(activated.license.body),
        fetched_at=_stamp(now),
    )
    save(state, path)
    return ActivationOutcome(state)
