"""Where snapshot recordings live on disk.

A snapshot is not an auto-scan session: it has its own schema (area name,
fixed scan count, no interval) and a directory root of its own -
``$XDG_DATA_HOME/glimta/sites/`` next to, not inside, ``scans/``. Putting it
inside ``scans/`` would make ``history_source.list_sessions()`` mistake every
snapshot directory for a broken auto-scan session - it excludes only the two
literal names ``manual`` and ``imported``.

This module is deliberately not an addition to ``recording.py``: that module
owns auto-scan sessions (``SessionMeta``, ``session-meta.json``); this one owns
sites, areas and snapshots (``SiteMeta``, ``AreaMeta``, ``SnapshotMeta``,
``site.json``, ``area.json``, ``snapshot-meta.json``). Two unrelated schemas
sharing one file would make a change to one risk the other. Where the on-disk
*shape* is identical - writing ``scan_NN.<ext>`` in a chosen set of formats, an
atomic meta write - this module calls into recording.py's existing functions
instead of re-implementing them (see ``write_snapshot_scan``, later in this
module).

Site/area/snapshot tree:

    sites/<site_id>/site.json
    sites/<site_id>/areas/<area_id>/area.json
    sites/<site_id>/areas/<area_id>/snapshots/<started>/snapshot-meta.json
    sites/<site_id>/areas/<area_id>/snapshots/<started>/scan_NN.json

A snapshot belongs to an AREA (an independent point measurement); a
walk-test (``sites/<site_id>/walktests/``, not written by this module yet -
the tree only leaves room for it) belongs to a SITE (one session
that walks through several areas). Nesting snapshots one level under areas
one level under sites says that directly: an area cannot exist without a
site, and its snapshots cannot exist without their area - exactly the
containment the two concepts have in real life (a room is part of a house,
a point measurement is taken in one room), where the OLD flat
``snapshots/<area_id>/`` tree had no way to group areas into the site they
actually belong to at all.

No migration from the old ``snapshots/`` root. The product has not shipped, so
the few snapshots on disk from development are disposable - the old root is
left untouched (this module never reads or deletes it; a human clears it by
hand) but nothing here reads its layout any more, and no compatibility shim
bridges the two shapes.
"""

from __future__ import annotations

import json
import logging
# Not called here any more (glimta.core.inplace makes the call), but kept:
# tests patch glimta.core.snapshots.os.replace - the os module's own attribute,
# which inplace.put_in_place calls.
import os  # noqa: F401
import re
import unicodedata
from dataclasses import dataclass, field, fields
from datetime import datetime
from pathlib import Path

from glimta.core import dirs
from glimta.core.card_label import without_card_names, wrote
from glimta.core.inplace import put_in_place, remove_tree
from glimta.core.logline import own_name
from glimta.core.models import ScanResult
from glimta.core.models.link import ConnectionIdentity
from glimta.core.network_name import hidden_key
from glimta.core.recording import write_scan as _write_recording_scan
from glimta.core.record_codes import load_meta
from glimta.core.recording import atomic_write_text
from glimta.core.run_state import INTERRUPTED, displayed_status
from glimta.core.securefile import make_dir, write_tmp

log = logging.getLogger(__name__)

SITE_META_NAME = "site.json"
SITE_META_SCHEMA = 1

AREA_META_NAME = "area.json"
AREA_META_SCHEMA = 1

SNAPSHOT_META_NAME = "snapshot-meta.json"

#: snapshot-meta.json's own version, independent of SITE_META_SCHEMA,
#: AREA_META_SCHEMA and of recording.py's SESSION_META_SCHEMA - separate
#: documents that evolve separately.
SNAPSHOT_META_SCHEMA = 1

SNAPSHOT_STATUSES = ("running", "done", "aborted")

#: The fixed directory names one level under a site (its areas) and one
#: level under an area (its snapshots) - named constants rather than a
#: literal repeated at every join, same reasoning as *_META_NAME above.
AREAS_DIRNAME = "areas"
SNAPSHOTS_DIRNAME = "snapshots"

#: The site a caller gets when it has not created one of its own: a user
#: must not have to create a site before taking a first snapshot. See
#: ensure_default_site() below, the function that actually vivifies it.
DEFAULT_SITE_ID = "default"
DEFAULT_SITE_NAME = "Default"

_JSON_DUMP = dict(indent=2, ensure_ascii=False)

# Turkish letters that unicodedata's NFKD decomposition does not fold to
# their ASCII base letter (dotless/dotted I is not a diacritic in Unicode's
# eyes, it is a distinct letter) - or that would fold to the wrong thing.
# Everything else (c/s/g/o/u with a cedilla, breve, umlaut) decomposes
# cleanly under NFKD + ascii-encode-ignore, so only these need a manual map.
_TR_MAP = str.maketrans(
    {
        "ı": "i",
        "İ": "i",
        "ş": "s",
        "Ş": "s",
        "ğ": "g",
        "Ğ": "g",
        "ç": "c",
        "Ç": "c",
        "ö": "o",
        "Ö": "o",
        "ü": "u",
        "Ü": "u",
    }
)

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def sites_root() -> Path:
    """The directory sites (and, under each, its areas and snapshots) are
    written under: ``<data home>/glimta/sites`` on Linux, ``<records>\\sites``
    on Windows. Snapshots are records, like the scans: the same root as
    ``recording.scans_root``, its own leaf directory (``glimta.core.dirs``).

    Derived on every call, never cached - same reasoning as ``recording.scans_root``.
    Every function below that takes a ``root=`` parameter means THIS root -
    the top of the whole site/area/snapshot tree - not any one level under
    it, so a caller checking "did this stay under my root" always compares
    against the same thing regardless of how deep the path it is checking is.
    """
    return dirs.sites_dir()


def safe_child(parent: Path, name: str) -> Path:
    """``parent / name``, resolved, when ``name`` is a plain directory name
    and the result is a DIRECT child of ``parent`` - the one check every
    function that turns an id from outside (an HTTP path or JSON field) into
    a path under the sites tree goes through before reading, writing or
    deleting there.

    Refused with ``ValueError``: an empty name, ``.`` and ``..``, a name
    with a path separator or a NUL in it, a name that IS a symlink (one
    pointing at a sibling resolves to a direct child too, and ``rmtree`` on
    the resolved path would then delete the sibling), and a name that
    resolves anywhere but straight under ``parent``. The
    old rule, "resolves somewhere under the sites root", let
    ``delete_walktest("default", "..")`` delete the whole default site:
    ``<root>/default/walktests/..`` IS under the root. Callers that have an
    "unknown" exception of their own (``UnknownSite``, ``UnknownArea``,
    ``walktests.UnknownWalktest``) turn the ``ValueError`` into that: an id
    that cannot name a child names nothing.
    """
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\0" in name:
        raise ValueError(f"not a plain directory name: {name!r}")
    parent_resolved = Path(parent).resolve()
    if (parent_resolved / name).is_symlink():
        raise ValueError(f"{name!r} is a symlink, not a directory of its own")
    child = (parent_resolved / name).resolve()
    if child.parent != parent_resolved:
        raise ValueError(f"{name!r} does not name a direct child of {parent_resolved}")
    return child


def slugify_name(name: str) -> str:
    """A directory-safe slug for a site or area name: ``"Calisma Odasi"`` ->
    ``"calisma-odasi"``. Shared by both concepts - a name is a name, the
    folding rule does not change depending on what it names.

    Turkish letters are folded to ASCII first (``_TR_MAP`` for the two that
    NFKD cannot fold, then NFKD + ascii-ignore for the rest), then lowercased,
    then any run of non ``[a-z0-9]`` characters becomes one hyphen, and
    leading/trailing hyphens are stripped.

    Raises ``ValueError`` if nothing alphanumeric survives - a name that is
    empty, all whitespace, or pure punctuation. Producing a silently empty
    directory name would be exactly the kind of made-up data this project
    refuses to write.

    A slug that is a Windows device name (WINDOWS_DEVICE_NAMES) is taken
    from the start: ``"NUL"`` -> ``"nul-2"``, the suffix a taken slug gets.
    This is the id such a name gets, and the endpoints compare a new name
    with the existing ids through this function, so a second "NUL" is the
    same name as the first.
    """
    slug = _folded_slug(name)
    return f"{slug}-2" if slug in WINDOWS_DEVICE_NAMES else slug


#: The names Windows keeps for devices. A directory of one of these names
#: cannot be made there ("nul" seems to be made and is not; a write into it
#: fails), so a slug that is one is treated as already taken - on every
#: platform, so that a record's id is the same wherever it was made. A slug
#: is lowercase ASCII and NFKD has already turned a superscript digit into
#: its plain one ("COM" + superscript one -> "com1"), so this list is the
#: whole of it.
WINDOWS_DEVICE_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{n}" for n in range(10)}
    | {f"lpt{n}" for n in range(10)}
)


def _folded_slug(name: str) -> str:
    """slugify_name's fold, before the device-name rule."""
    folded = name.translate(_TR_MAP)
    folded = unicodedata.normalize("NFKD", folded).encode("ascii", "ignore").decode("ascii")
    slug = _NON_ALNUM.sub("-", folded.lower()).strip("-")
    if not slug:
        raise ValueError(f"name has no usable characters for a slug: {name!r}")
    return slug


def _create_slugged_dir(parent: Path, name: str) -> tuple[Path, str]:
    """Make ``parent/<slug of name>`` (parents included), retrying with a
    ``-2``, ``-3`` ... suffix on a collision. Shared by ``create_site`` and
    ``create_area`` - both need exactly this "mkdir is exclusive, so two
    callers racing for one name cannot both think they won" pattern, and
    used to be two copies of the same loop with only the base directory
    differing. Returns ``(directory, slug)``.

    For a Windows device name slugify_name already gave the "-2": "NUL"
    becomes "nul-2", or "nul-3" when that exists. The name shown stays
    the one given.
    """
    base_slug = _folded_slug(name)
    candidate_slug = slugify_name(name)
    counter = 2 if candidate_slug == base_slug else 3
    while True:
        candidate = parent / candidate_slug
        try:
            make_dir(candidate, exist_ok=False)
            return candidate, candidate_slug
        except FileExistsError:
            candidate_slug = f"{base_slug}-{counter}"
            counter += 1


class BrokenSiteMeta(Exception):
    """site.json is missing, unreadable, or not a site record.

    Data, not a sentence - same rule as BrokenAreaMeta/BrokenSnapshotMeta
    below: the site listing turns this into "broken" rather than hiding
    the directory.
    """

    fields = ("site_dir", "reason", "code")

    def __init__(self, site_dir: object, reason: str, code: str = "record_unreadable") -> None:
        self.site_dir = str(site_dir)
        self.reason = reason
        self.code = code
        super().__init__()

    def __str__(self) -> str:
        return f"BrokenSiteMeta(site_dir={self.site_dir!r}, reason={self.reason!r})"


@dataclass
class SiteMeta:
    """The record that identifies one site: the upper set an area belongs to
    ("a house is a site, a living room is an area")."""

    site_id: str
    site_name: str
    description: str | None
    created_at: str  # local time with its UTC offset, ISO 8601, to the second
    schema_version: int = SITE_META_SCHEMA

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "site_id": self.site_id,
            "site_name": self.site_name,
            "description": self.description,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SiteMeta":
        known = {f.name for f in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})


def _read_site_meta(site_dir: Path) -> SiteMeta:
    return load_meta(
        site_dir / SITE_META_NAME, SITE_META_SCHEMA, SiteMeta.from_dict,
        lambda reason, code: BrokenSiteMeta(site_dir, reason, code),
    )


class UnknownSite(Exception):
    """``site_id`` matches no site directory under the sites root at all.

    Carries data, not a sentence - same rule as UnknownArea below. Raised by
    ``create_area`` (an area cannot be created under a site that does not
    exist) and by ``delete_site``/``list_areas`` callers that need to tell
    "no such site" apart from "site exists, has no areas yet".
    """

    fields = ("site_id",)

    def __init__(self, site_id: str) -> None:
        self.site_id = site_id
        super().__init__()

    def __str__(self) -> str:
        return f"UnknownSite(site_id={self.site_id!r})"


class BrokenAreaMeta(Exception):
    """area.json is missing, unreadable, or not an area record.

    Data, not a sentence - the same rule as recording.BrokenSessionMeta: the
    area listing turns this into "broken" rather than hiding the directory.
    """

    fields = ("area_dir", "reason", "code")

    def __init__(self, area_dir: object, reason: str, code: str = "record_unreadable") -> None:
        self.area_dir = str(area_dir)
        self.reason = reason
        self.code = code
        super().__init__()

    def __str__(self) -> str:
        return f"BrokenAreaMeta(area_dir={self.area_dir!r}, reason={self.reason!r})"


@dataclass
class AreaMeta:
    """The record that identifies one snapshot area.

    Carries ``site_id`` so the record is self-describing even read out
    of its directory context - the same reason ``SnapshotMeta`` carries a
    copy of its own ``area_id``/``area_name`` rather than making a reader
    walk back up the tree to find out. A multi-device merge (planned) could
    otherwise attribute a directory to the wrong site silently if the only
    place site_id lived was the path it happened to be found at.

    An OLD area.json (written before this field existed) is not required
    to keep reading - "Site ve alan agaci" already decided no migration
    for the tree this sits in, so a missing ``site_id`` key surfaces as
    ``BrokenAreaMeta("missing a required field: ...")``, the same path any
    other missing required field takes, not a silent default.
    """

    site_id: str
    area_id: str
    area_name: str
    description: str | None
    created_at: str  # local time with its UTC offset, ISO 8601, to the second
    schema_version: int = AREA_META_SCHEMA

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "site_id": self.site_id,
            "area_id": self.area_id,
            "area_name": self.area_name,
            "description": self.description,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AreaMeta":
        known = {f.name for f in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})


def _read_area_meta(area_dir: Path) -> AreaMeta:
    return load_meta(
        area_dir / AREA_META_NAME, AREA_META_SCHEMA, AreaMeta.from_dict,
        lambda reason, code: BrokenAreaMeta(area_dir, reason, code),
    )


class BrokenSnapshotMeta(Exception):
    """snapshot-meta.json is missing, unreadable, or not a snapshot record.

    ``reason`` is the full account (the exception's own words, the path) for
    a log; ``code`` is the short kind a screen translates - one of
    ``record_codes.RECORD_CODES`` - and the only one of the two that leaves
    the server (glimta.core.snapshot_report.ExcludedSnapshot).
    """

    fields = ("snapshot_dir", "reason", "code")

    def __init__(self, snapshot_dir: object, reason: str, code: str = "record_unreadable") -> None:
        self.snapshot_dir = str(snapshot_dir)
        self.reason = reason
        self.code = code
        super().__init__()

    def __str__(self) -> str:
        return f"BrokenSnapshotMeta(snapshot_dir={self.snapshot_dir!r}, reason={self.reason!r})"


def known_fields(cls, data: dict) -> dict:
    """The fields of `cls` a stored connection row has; `link_bssids` and
    `link_freqs_mhz`, lists in the file, as the tuples they are in memory."""
    known = {f.name for f in fields(cls)}
    kwargs = {known_key: value for known_key, value in data.items() if known_key in known}
    for key in ("link_bssids", "link_freqs_mhz"):
        if key in kwargs:
            kwargs[key] = tuple(kwargs[key] or ())
    return kwargs


@dataclass(frozen=True)
class ConnectionSnapshot(ConnectionIdentity):
    """What the device was connected to at one instant - captured at a
    snapshot's start and again at its end. Two readings, not one: the
    connection can change MID-snapshot (a roam), and a single reading would
    hide that - two readings make a mid-run change visible as a disagreement
    between them.

    A missing ``SnapshotMeta.connection_start``/``connection_end`` (``None``)
    means "not recorded" - an OLD snapshot, taken before this field existed.
    That is a different thing from a ``ConnectionSnapshot`` that says
    ``connected=False``: the second is a positive reading (this device was
    not associated with anything at that instant); the first is silence.
    Never conflate the two into one "unknown-or-disconnected" value - the
    whole reason for the distinction is honesty about what was and was not
    measured.

    ``hidden`` says whether the network of a connection without a name hid
    it. None: the name is known, there is no connection, or nobody recorded
    it (a file written before the field existed). Written only for a
    connection without a name (network_name.hidden_key).

    ``mld_address`` and ``link_bssids``: a multi-link connection only
    (ConnectionIdentity), and written only for one. With several links its
    bssid, band and channel are None.
    """

    connected: bool
    bssid: str | None
    ssid: str | None
    band: str | None
    channel: int | None
    hidden: bool | None = None
    mld_address: str | None = None
    link_bssids: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "connected": self.connected,
            "bssid": self.bssid,
            "ssid": self.ssid,
            "band": self.band,
            "channel": self.channel,
            **(hidden_key(self.ssid, self.hidden) if self.connected else {}),
            **self.multi_link_keys(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ConnectionSnapshot":
        return cls(**known_fields(cls, data))


@dataclass
class Retry:
    """One scan-recovery event during a snapshot run.

    A scan that locked up and was retried is recorded, not hidden - a
    snapshot that needed retries is not silently reported as clean.
    """

    scan_index: int
    attempts: int
    delay_s: float
    at_utc: str

    def to_dict(self) -> dict:
        return {
            "scan_index": self.scan_index,
            "attempts": self.attempts,
            "delay_s": self.delay_s,
            "at_utc": self.at_utc,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Retry":
        known = {f.name for f in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})


@dataclass
class SnapshotMeta:
    """The record that describes one snapshot run.

    ``scan_count`` counts MEASUREMENT scans only, warmup excluded - it is
    meant to be used directly as detection rate's N, with no "11 minus 1"
    arithmetic at the call site. That arithmetic, done in two places, would
    be the same duplication PLANNED_MAX once had, fixed by keeping one
    definition.

    ``site_id`` joins ``area_id``/``area_name`` as a self-description
    copy, same reasoning as those two - see ``AreaMeta``'s own docstring.
    """

    snapshot_id: str
    site_id: str
    area_id: str
    area_name: str
    started_at: str  # UTC ISO 8601
    ended_at: str | None
    status: str
    abort_reason: str | None
    planned_scans: int
    warmup_scans: int
    scan_count: int
    formats: list[str]
    interface: str | None
    source_platform: str
    device_label: str | None
    retries: list[Retry] = field(default_factory=list)
    #: The most recent failed attempt's message, if any - see
    #: glimta/web/snapshot_runner.py's SnapshotSession._finish for why this is
    #: usually NOT on disk for an aborted run: the whole directory is deleted
    #: right after, so writing it first would only be "write it, then delete
    #: it". It survives on disk for a "done" run whose last turn needed (and
    #: got) a retry, and it always survives in memory for status() to expose
    #: to whoever is watching the live session.
    last_error: str | None = None
    #: The raw diagnostic behind ``last_error`` - the command that ran and
    #: what iw said (glimta.messages.diagnostic_for_web) - or None when the
    #: failure had no command behind it. ``last_error`` itself is the
    #: sentence a person reads (what happened, what to do); this is the
    #: evidence for a bug report, shown dim under it, the Live page's own
    #: split. Additive, no schema_version bump: an older file simply
    #: lacks the key and reads back as None.
    last_error_detail: str | None = None
    #: What the device was connected to at the start/end of this snapshot -
    #: None means "not recorded" (an old snapshot, or the read failed and
    #: was not allowed to abort taking the snapshot over it), never a
    #: guessed value (see ConnectionSnapshot's own docstring). Additive:
    #: no schema_version bump, since an old snapshot-meta.json simply lacks
    #: these two keys and both fields default to None - read_snapshot_meta's
    #: exact schema_version match still accepts it unchanged.
    connection_start: ConnectionSnapshot | None = None
    connection_end: ConnectionSnapshot | None = None
    #: Who took this snapshot, when it was not the Snapshots panel itself:
    #: ``{"kind": "walktest", "walktest_id": "<id>"}`` for the closing
    #: snapshot a capture_mode="snapshot" walk-test takes at the end of an
    #: area - the walk-test keeps NO copy of the scans, only this
    #: back-reference and, on its side, the snapshot_id. None means "taken
    #: directly", and is also what every meta written before this field
    #: existed reads back as: additive, no schema_version bump, same rule
    #: as connection_start/_end above.
    origin: dict | None = None
    schema_version: int = SNAPSHOT_META_SCHEMA

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "site_id": self.site_id,
            "area_id": self.area_id,
            "area_name": self.area_name,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "status": self.status,
            "abort_reason": self.abort_reason,
            "planned_scans": self.planned_scans,
            "warmup_scans": self.warmup_scans,
            "scan_count": self.scan_count,
            "formats": list(self.formats),
            "interface": self.interface,
            "source_platform": self.source_platform,
            "device_label": self.device_label,
            "retries": [retry.to_dict() for retry in self.retries],
            "last_error": self.last_error,
            "last_error_detail": self.last_error_detail,
            "connection_start": self.connection_start.to_dict() if self.connection_start else None,
            "connection_end": self.connection_end.to_dict() if self.connection_end else None,
            "origin": dict(self.origin) if self.origin else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SnapshotMeta":
        known = {f.name for f in fields(cls)}
        kwargs = {known_key: value for known_key, value in data.items() if known_key in known}
        if "retries" in kwargs:
            kwargs["retries"] = [Retry.from_dict(item) for item in kwargs["retries"]]
        for key in ("connection_start", "connection_end"):
            if kwargs.get(key) is not None:
                kwargs[key] = ConnectionSnapshot.from_dict(kwargs[key])
        return cls(**kwargs)


def create_snapshot_dir(
    site_id: str, area_id: str, started_local: datetime, root: Path | None = None
) -> Path:
    """Make and return the directory for a new snapshot run under
    ``<site_id>/areas/<area_id>/snapshots/``.

    Named by local wall-clock time (``2026-09-11_10-30-00``), same presentation
    convention as ``recording.session_dir_name``. On a same-second collision a
    ``-2``, ``-3`` ... suffix is appended, same exclusive-``mkdir`` pattern as
    ``recording.create_session_dir``.

    Does not check that ``site_id``/``area_id`` name an EXISTING area - the
    caller (``glimta.web.snapshot_runner.SnapshotController.start``) already
    resolves the area's display name through ``list_areas`` first and raises
    ``UnknownArea`` before this is ever called. The ids are still taken
    through ``_area_dir`` (``safe_child``): an id that cannot name a direct
    child of ``<site>/areas/`` creates nothing anywhere.
    """
    snapshots_dir = _area_dir(root or sites_root(), site_id, area_id) / SNAPSHOTS_DIRNAME
    base = snapshots_dir / f"{started_local:%Y-%m-%d_%H-%M-%S}"
    candidate = base
    counter = 2
    while True:
        try:
            make_dir(candidate, exist_ok=False)
            return candidate
        except FileExistsError:
            candidate = base.with_name(f"{base.name}-{counter}")
            counter += 1


def write_snapshot_scan(
    snapshot_dir: Path, index: int, result: ScanResult, formats: list[str]
) -> list[Path]:
    """Write one snapshot scan as ``scan_NN.<ext>``, ``index`` 0 for the warmup.

    Delegates straight to ``recording.write_scan`` - identical file-naming and
    format-writing rules apply to a snapshot scan as to an auto-scan one, so
    the format -> filename mapping (``recording._write_formats``) is defined
    in exactly one place. The warmup scan (index 0) is written the same way as
    any other: detection rate is computed at report time by comparing
    consecutive scans' ``last_seen_boottime_s``, and without the warmup frame
    on disk, scan_01 would have nothing
    to compare against and would always read as "freshly heard" - silently
    wrong. No new naming rule is invented for it. Site/area-agnostic on
    purpose: it writes into whatever directory it is handed, the same reason
    write_snapshot_meta/read_snapshot_meta below never take a site_id/area_id
    either.
    """
    return _write_recording_scan(snapshot_dir, index, result, formats)


def write_snapshot_meta(snapshot_dir: Path, meta: SnapshotMeta) -> Path:
    """Write snapshot-meta.json atomically: temp file + ``os.replace``.

    Same reasoning as ``recording.write_session_meta`` - a reader must see
    either the old complete meta or the new complete one, never a
    half-written file from a crash mid-write.
    """
    target = snapshot_dir / SNAPSHOT_META_NAME
    put_in_place(write_tmp(target, json.dumps(without_card_names(meta.to_dict()), **_JSON_DUMP) + "\n"), target)
    wrote(target, meta.interface)
    return target


def read_snapshot_meta(snapshot_dir: Path) -> SnapshotMeta:
    """Load snapshot-meta.json, or raise ``BrokenSnapshotMeta`` with the reason
    (for the log) and a code (for the screen) - glimta.core.record_codes."""
    return load_meta(
        snapshot_dir / SNAPSHOT_META_NAME, SNAPSHOT_META_SCHEMA, SnapshotMeta.from_dict,
        lambda reason, code: BrokenSnapshotMeta(snapshot_dir, reason, code),
    )


def list_snapshots(
    site_id: str, area_id: str, root: Path | None = None, live_snapshot_id: str | None = None
) -> list[dict]:
    """Every snapshot under ``<site_id>/areas/<area_id>/snapshots/``, newest first.

    A snapshot whose status is still "running" is listed with the status a
    reader can act on (glimta.core.run_state.displayed_status): "running"
    when it is the one ``live_snapshot_id`` names - the controller's own,
    still going - and "interrupted" otherwise, meaning the process behind it
    died. It used to be left out of the listing
    altogether, which made a crashed snapshot invisible everywhere at once
    (measured 2026-09-25): the directory stayed, nothing said so. A
    snapshot whose meta is missing or unreadable is listed as ``broken``
    instead, the same rule as ``list_areas``.

    A missing site or area is not an error here, same as before the site
    layer existed: it simply has no snapshots yet, ``[]`` - and so is an id
    that cannot name a direct child of its parent (``_area_dir``,
    ``safe_child``): ``..`` or an absolute path names no area, and used to
    be joined onto the root as given (an absolute ``area_id`` read a
    snapshot-shaped directory outside the sites tree).
    """
    try:
        area_dir = _area_dir(root or sites_root(), site_id, area_id)
    except (UnknownSite, UnknownArea):
        return []
    snapshots_dir = area_dir / SNAPSHOTS_DIRNAME
    if not snapshots_dir.is_dir():
        return []

    snapshots: list[dict] = []
    for entry in snapshots_dir.iterdir():
        if not entry.is_dir():
            continue
        try:
            meta = read_snapshot_meta(entry)
        except BrokenSnapshotMeta as exc:
            log.warning("snapshot %s broken: %s", own_name(entry.name), exc.code)
            snapshots.append({"snapshot_id": entry.name, "broken": True, "code": exc.code})
            continue
        snapshots.append(
            {
                "snapshot_id": meta.snapshot_id,
                "broken": False,
                "status": displayed_status(
                    meta.status, meta.ended_at, live=meta.snapshot_id == live_snapshot_id
                ),
                "started_at": meta.started_at,
                "ended_at": meta.ended_at,
                "scan_count": meta.scan_count,
                "planned_scans": meta.planned_scans,
                "warmup_scans": meta.warmup_scans,
                "formats": list(meta.formats),
                "interface": meta.interface,
                "source_platform": meta.source_platform,
                "device_label": meta.device_label,
                "abort_reason": meta.abort_reason,
                "retries": len(meta.retries),
                "connection_start": meta.connection_start.to_dict() if meta.connection_start else None,
                "connection_end": meta.connection_end.to_dict() if meta.connection_end else None,
                "origin": dict(meta.origin) if meta.origin else None,
            }
        )
    snapshots.sort(key=lambda item: item["snapshot_id"], reverse=True)
    return snapshots


def delete_snapshot_dir(snapshot_dir: Path) -> None:
    """Delete a snapshot directory - a cancelled snapshot leaves no directory
    behind.

    Refuses anything that is not a direct child of its own parent
    (``safe_child``: a symlink pointing out, a ``..`` as the last segment)
    or that resolves outside ``sites_root()``: this deletes recursively, and
    a caller passing an unvalidated path must not be able to make it delete
    something else on disk.
    No ``root=`` override (unlike the writers): this is always checked
    against the REAL sites_root(), so a test points sites_root() itself at
    tmp_path via XDG_DATA_HOME rather than passing a custom root the check
    would not agree with.
    """
    root = sites_root().resolve()
    given = Path(snapshot_dir)
    resolved = safe_child(given.parent, given.name)
    if not resolved.is_relative_to(root):
        raise ValueError(
            f"refusing to delete outside sites_root(): {resolved} not under {root}"
        )
    remove_tree(resolved)


class UnknownArea(Exception):
    """``area_id`` matches no area directory under ``<site_id>/areas/`` at all.

    Carries data, not a sentence - the same rule as BrokenAreaMeta/
    BrokenSnapshotMeta. Moved here from glimta/web/snapshot_runner.py -
    delete_area (a core, storage-layer function) needed to raise it too, and
    core cannot import from web; the web layer now imports this one definition
    instead of keeping its own.
    """

    fields = ("area_id",)

    def __init__(self, area_id: str) -> None:
        self.area_id = area_id
        super().__init__()

    def __str__(self) -> str:
        return f"UnknownArea(area_id={self.area_id!r})"


def create_site(name: str, description: str | None = None, root: Path | None = None) -> SiteMeta:
    """Create a new site directory (with ``site.json``) and return its meta.

    The directory name is the slug of ``name`` (``slugify_name`` - shared
    with ``create_area``). On a slug collision - a second site whose name
    slugifies the same - a ``-2``, ``-3`` ... suffix is appended: a site name
    is global-unique by construction (unlike an area name, which only has
    to be unique WITHIN its site, see ``create_area``).
    """
    site_dir, slug = _create_slugged_dir(root or sites_root(), name)
    meta = SiteMeta(
        site_id=slug,
        site_name=name,
        description=description,
        created_at=datetime.now().astimezone().isoformat(timespec="seconds"),
    )
    atomic_write_text(site_dir / SITE_META_NAME, json.dumps(meta.to_dict(), **_JSON_DUMP) + "\n")
    return meta


def ensure_default_site(root: Path | None = None) -> SiteMeta:
    """Return the default site's meta, creating it (named ``DEFAULT_SITE_NAME``,
    slugging to ``DEFAULT_SITE_ID``) the first time this is called against a
    given root: a user must not have to create a site before taking their first
    snapshot. Idempotent: a later call just reads the site.json the first
    call wrote.

    A ``BrokenSiteMeta`` from a corrupt ``site.json`` at that path is NOT
    caught here - silently recreating over it would overwrite whatever a
    human is trying to recover, which this project's honesty rule forbids.
    That is a real failure a caller must see.
    """
    root_ = root or sites_root()
    site_dir = root_ / DEFAULT_SITE_ID
    if site_dir.is_dir():
        return _read_site_meta(site_dir)
    return create_site(DEFAULT_SITE_NAME, root=root_)


def list_sites(root: Path | None = None) -> list[dict]:
    """Every site, newest-created first (ties by site id), each with its area count.

    Same shape and the same reasoning as ``list_areas`` below (which this
    calls, per site, to compute ``area_count``): a site whose ``site.json``
    is missing or unreadable is listed as ``broken`` with the reason, not
    hidden.
    """
    root_ = root or sites_root()
    if not root_.is_dir():
        return []

    sites: list[dict] = []
    for entry in root_.iterdir():
        if not entry.is_dir():
            continue
        try:
            meta = _read_site_meta(entry)
        except BrokenSiteMeta as exc:
            log.warning("a site is broken: %s", exc.code)
            sites.append({"site_id": entry.name, "broken": True, "code": exc.code})
            continue
        areas = list_areas(meta.site_id, root=root_)
        usable = [item for item in areas if not item["broken"]]
        # What a delete confirmation must say: areas, snapshots and
        # walk-tests inside. snapshot_count is the areas' own (already
        # computed) total; walk-tests are a plain directory count - a
        # confirmation does not need each run's meta read.
        walktests_dir = entry / "walktests"
        walktest_count = (
            sum(1 for child in walktests_dir.iterdir() if child.is_dir())
            if walktests_dir.is_dir() else 0
        )
        sites.append(
            {
                "site_id": meta.site_id,
                "broken": False,
                "site_name": meta.site_name,
                "description": meta.description,
                "created_at": meta.created_at,
                "area_count": len(usable),
                "snapshot_count": sum(item["snapshot_count"] for item in usable),
                "walktest_count": walktest_count,
            }
        )
    # Newest first; sites made in the same second (an equal created_at,
    # which is to the second) by site id, ascending, whatever order the
    # directory listing came in. Two stable sorts: the second decides, the
    # first breaks its ties.
    sites.sort(key=lambda item: str(item["site_id"]))
    sites.sort(key=lambda item: item.get("created_at", ""), reverse=True)
    return sites


def place_names(root: Path | None = None) -> list[tuple[str | None, list[str]]]:
    """The names a person gave their places, and nothing else read: one entry
    per site in site-id order, its areas' names in area-id order and then
    the site's own name. The site name is ``None`` for the stock default
    site nobody renamed (``DEFAULT_SITE_ID`` still named
    ``DEFAULT_SITE_NAME``): that is not a name anyone chose, and the word
    would be matched wherever a sentence uses it. A renamed default site is
    a named place like any other.

    Reads ``site.json`` and ``area.json`` only, never a snapshot's meta: a
    Hedy turn reads this every time (glimta.web.hedy_service), so the cost
    is one small file per site and per area, not a walk of every recording
    (``list_sites`` / ``list_areas`` do that and count what is inside). A
    broken site or area is skipped here, not reported - the listings do
    that; a reader of names has nothing to say about it. A missing root is
    no places.
    """
    root_ = root or sites_root()
    if not root_.is_dir():
        return []
    places: list[tuple[str | None, list[str]]] = []
    for site_dir in sorted(root_.iterdir()):
        if not site_dir.is_dir():
            continue
        try:
            site = _read_site_meta(site_dir)
        except BrokenSiteMeta:
            continue
        names: list[str] = []
        areas_dir = site_dir / AREAS_DIRNAME
        for area_dir in sorted(areas_dir.iterdir()) if areas_dir.is_dir() else []:
            if not area_dir.is_dir():
                continue
            try:
                names.append(_read_area_meta(area_dir).area_name)
            except BrokenAreaMeta:
                continue
        stock = site_dir.name == DEFAULT_SITE_ID and site.site_name == DEFAULT_SITE_NAME
        places.append((None if stock else site.site_name, names))
    return places


def _site_dir(root: Path, site_id: str) -> Path:
    """``<root>/<site_id>`` through ``safe_child``; an id that cannot name a
    child of the root raises ``UnknownSite`` - it names no site."""
    try:
        return safe_child(root, site_id)
    except ValueError:
        raise UnknownSite(site_id) from None


def _area_dir(root: Path, site_id: str, area_id: str) -> Path:
    """``<root>/<site_id>/areas/<area_id>`` through ``safe_child`` at both
    levels: a bad ``site_id`` raises ``UnknownSite``, a bad ``area_id``
    ``UnknownArea``."""
    try:
        return safe_child(_site_dir(root, site_id) / AREAS_DIRNAME, area_id)
    except ValueError:
        raise UnknownArea(area_id) from None


def read_site(site_id: str, root: Path | None = None) -> SiteMeta:
    """One site's record. ``UnknownSite`` when no directory has that id,
    ``BrokenSiteMeta`` when its site.json cannot be used."""
    site_dir = _site_dir(root or sites_root(), site_id)
    if not site_dir.is_dir():
        raise UnknownSite(site_id)
    return _read_site_meta(site_dir)


def read_area(site_id: str, area_id: str, root: Path | None = None) -> AreaMeta:
    """One area's record. ``UnknownSite`` and ``UnknownArea`` when no
    directory has that id, ``BrokenAreaMeta`` when its area.json cannot be used."""
    area_dir = _area_dir(root or sites_root(), site_id, area_id)
    if not area_dir.is_dir():
        raise UnknownArea(area_id)
    return _read_area_meta(area_dir)


def snapshot_path(site_id: str, area_id: str, snapshot_id: str, root: Path | None = None) -> Path | None:
    """The directory of one snapshot, or None when the area has none of that
    id. The three ids come from outside: each is taken through
    ``safe_child``. ``UnknownSite`` and ``UnknownArea`` as elsewhere."""
    area_dir = _area_dir(root or sites_root(), site_id, area_id)
    if not area_dir.is_dir():
        raise UnknownArea(area_id)
    try:
        found = safe_child(area_dir / SNAPSHOTS_DIRNAME, snapshot_id)
    except ValueError:
        return None
    return found if found.is_dir() else None


def delete_site(site_id: str, root: Path | None = None) -> None:
    """Delete a site whole: every area (and every snapshot inside each),
    and site.json itself - irreversible, no partial deletion, no
    confirmation of its own (the caller owns that, same rule as
    ``delete_area``).

    ``site_id`` is untrusted input, and Path's own "/" operator does not
    sanitise a "../" segment: the directory is reached through
    ``safe_child`` (a direct child of the root, or ``UnknownSite``).

    Raises ``UnknownSite`` if ``site_id`` names no directory at all under
    the sites root. A BROKEN site (a directory whose site.json could not be
    read) still deletes fine - removing a leftover broken directory is
    exactly the kind of cleanup this exists for, not a reason to refuse.
    """
    site_dir = _site_dir(root or sites_root(), site_id)
    if not site_dir.is_dir():
        raise UnknownSite(site_id)
    remove_tree(site_dir)


def create_area(
    site_id: str, name: str, description: str | None = None, root: Path | None = None
) -> AreaMeta:
    """Create a new area directory (with ``area.json``) under
    ``<site_id>/areas/`` and return its meta.

    Raises ``UnknownSite`` if ``site_id`` names no site - an area cannot
    exist without its site, the same containment ``create_snapshot_dir``
    already enforces one level down (indirectly, through the caller's own
    ``UnknownArea`` check - see that function's docstring).

    The directory name is the slug of ``name`` (``slugify_name``). On a
    slug collision a ``-2``, ``-3`` ... suffix is appended - scoped to THIS
    site's own ``areas/`` directory, so the same name in two different
    sites each get the bare slug with no suffix (an area name is unique
    within its site, not globally).
    """
    site_dir = _site_dir(root or sites_root(), site_id)
    if not site_dir.is_dir():
        raise UnknownSite(site_id)
    area_dir, slug = _create_slugged_dir(site_dir / AREAS_DIRNAME, name)
    meta = AreaMeta(
        site_id=site_id,
        area_id=slug,
        area_name=name,
        description=description,
        created_at=datetime.now().astimezone().isoformat(timespec="seconds"),
    )
    atomic_write_text(area_dir / AREA_META_NAME, json.dumps(meta.to_dict(), **_JSON_DUMP) + "\n")
    return meta


def snapshot_is_readable(formats: list[str]) -> bool:
    """Whether a snapshot's scans can be read back: the report reads
    ``scan_NN.json`` and nothing else, so a snapshot recorded without
    ``json`` has nothing it can open. Decided from the meta's own
    ``formats`` - zero file access."""
    return "json" in formats


def list_areas(site_id: str, root: Path | None = None, live_snapshot_id: str | None = None) -> list[dict]:
    """Every area of ``site_id``, newest-created first (ties by area id), each with its
    snapshot and measurement counts.

    An area whose ``area.json`` is missing or unreadable is listed as
    ``broken`` with the reason, not hidden - the same rule
    ``history_source.list_sessions`` applies to a session with no readable
    meta.

    The counts come from ``list_snapshots``, so a snapshot with
    status="running" (a crashed run) is excluded from both here too - it
    already excludes such a snapshot from its own listing, and an area total
    must not disagree with the listing it is a total of.

    ``snapshot_count`` and ``measurement_count`` both exclude a BROKEN
    snapshot (unreadable snapshot-meta.json) - they used to disagree on
    this (``snapshot_count`` counted broken entries, ``measurement_count``
    already did not), which is exactly the kind of two-numbers-that-should-
    match-but-dont a screen showing both side by side cannot afford. A
    broken snapshot has no computable scan_count to add to either number
    anyway; it is still visible, just through ``list_snapshots``'s own
    ``broken`` entries, not folded into a count here.

    Both counts also leave out a snapshot that recorded no ``json`` (its
    ``formats`` says so - no file is opened to find out): the report reads
    JSON only, so such a snapshot contributes nothing to the merged table
    and must not be counted as if it did. It is reported separately as
    ``unreadable_count`` so the screen can say it is there and cannot be
    read, rather than pretending it is not there. ``last_at`` is the newest
    start among every non-broken snapshot, readable or not - it says when
    the area was last measured, which the unreadable one still was.

    A missing site is not an error here, same as a missing area is for
    ``list_snapshots``: it simply has no areas yet, ``[]`` - a caller that
    needs to tell "no such site" apart from "site exists, empty" uses
    ``list_sites`` or catches ``UnknownSite`` from ``create_area`` instead.

    A snapshot left "running" by a crash (status "interrupted", see
    ``list_snapshots``) counts toward neither number and is reported as
    ``interrupted_count`` - the folder holds it, the screen says so, and
    nothing deletes it (partial data is not thrown away behind the
    person's back). The live one, if any, is left out of every
    count while it runs.
    """
    root_ = root or sites_root()
    try:
        areas_dir = _site_dir(root_, site_id) / AREAS_DIRNAME
    except UnknownSite:
        return []  # an id that names no child of the root names no site
    if not areas_dir.is_dir():
        return []

    areas: list[dict] = []
    for entry in areas_dir.iterdir():
        if not entry.is_dir():
            continue
        try:
            meta = _read_area_meta(entry)
        except BrokenAreaMeta as exc:
            log.warning("an area is broken: %s", exc.code)
            areas.append({"area_id": entry.name, "broken": True, "code": exc.code})
            continue
        snapshots = list_snapshots(site_id, meta.area_id, root=root_, live_snapshot_id=live_snapshot_id)
        usable = [item for item in snapshots if not item["broken"] and item["status"] not in ("running", INTERRUPTED)]
        readable = [item for item in usable if snapshot_is_readable(item["formats"])]
        areas.append(
            {
                "area_id": meta.area_id,
                "broken": False,
                "area_name": meta.area_name,
                "description": meta.description,
                "created_at": meta.created_at,
                "snapshot_count": len(readable),
                "measurement_count": sum(item["scan_count"] for item in readable),
                "unreadable_count": len(usable) - len(readable),
                "interrupted_count": sum(
                    1 for item in snapshots if not item["broken"] and item["status"] == INTERRUPTED
                ),
                "last_at": max((item["started_at"] for item in usable), default=None),
            }
        )
    # Newest first, ties by area id ascending - the same rule as list_sites.
    areas.sort(key=lambda item: str(item["area_id"]))
    areas.sort(key=lambda item: item.get("created_at", ""), reverse=True)
    return areas


def delete_area(site_id: str, area_id: str, root: Path | None = None) -> None:
    """Delete an area whole: every snapshot directory inside it, and
    area.json itself - irreversible, no
    partial deletion, no confirmation of its own (the caller - the
    endpoint, then the UI - owns that).

    ``area_id`` is untrusted input (a JSON field over HTTP), and Path's own
    "/" operator does not sanitise a "../" segment: the directory is reached
    through ``safe_child`` (a direct child of ``<site>/areas/``, or
    ``UnknownArea``). Checked against ``root or sites_root()`` (the same
    value the path is built from), so a caller testing with
    ``root=tmp_path`` is checked against ``tmp_path``, not production.

    Raises ``UnknownArea`` if ``area_id`` names no directory at all under
    ``<site_id>/areas/``. A BROKEN area (a directory whose area.json could
    not be read) still deletes fine - removing a leftover broken directory
    is exactly the kind of cleanup this exists for, not a reason to refuse.

    WALK-TEST DATA IS NOT TOUCHED. A walk-test's recordings live
    under ``<site_id>/walktests/<run>/<area_id>/`` (glimta.core.walktests),
    not inside the area directory, and they are a site's record of a
    measurement that happened - deleting the area's snapshot folder must
    not erase the day someone walked it. A walk-test keeps referring to
    the area by id; once the area is gone its name is no longer
    resolvable, and a screen shows the id instead. Deleting the SITE does
    remove everything, walk-tests included (``delete_site``).
    """
    area_dir = _area_dir(root or sites_root(), site_id, area_id)
    if not area_dir.is_dir():
        raise UnknownArea(area_id)
    remove_tree(area_dir)


def rename_site(site_id: str, name: str, root: Path | None = None) -> SiteMeta:
    """Change a site's DISPLAY name only. ``site_id`` - the slug, the
    directory name, what every area.json, snapshot and walk-test under it
    refers to - never changes: no directory move, no reference to fix.
    The new name is not slugged, not checked for collisions here; that is
    the endpoint's policy (the same one create has). Raises ``UnknownSite``
    for a missing directory; a broken site.json raises ``BrokenSiteMeta``
    rather than being overwritten with a guess."""
    site_dir = _site_dir(root or sites_root(), site_id)
    if not site_dir.is_dir():
        raise UnknownSite(site_id)
    meta = _read_site_meta(site_dir)
    meta.site_name = name
    atomic_write_text(site_dir / SITE_META_NAME, json.dumps(meta.to_dict(), **_JSON_DUMP) + "\n")
    return meta


def rename_area(site_id: str, area_id: str, name: str, root: Path | None = None) -> AreaMeta:
    """Change an area's DISPLAY name only - same rule as ``rename_site``:
    ``area_id`` stays, every snapshot-meta.json and walk-test under it
    keeps pointing at the same directory. Raises ``UnknownArea``."""
    area_dir = _area_dir(root or sites_root(), site_id, area_id)
    if not area_dir.is_dir():
        raise UnknownArea(area_id)
    meta = _read_area_meta(area_dir)
    meta.area_name = name
    atomic_write_text(area_dir / AREA_META_NAME, json.dumps(meta.to_dict(), **_JSON_DUMP) + "\n")
    return meta
