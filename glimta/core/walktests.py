"""Where walk-test recordings live on disk.

A walk-test belongs to a SITE, not an area: one session that tours several
areas, unlike a snapshot, which is one independent point measurement inside a
single area. The tree this
module writes:

    sites/<site_id>/walktests/<started>/walktest-meta.json
    sites/<site_id>/walktests/<started>/<area_id>/area-meta.json
    sites/<site_id>/walktests/<started>/<area_id>/samples.jsonl
    sites/<site_id>/walktests/<started>/<area_id>/scan_00.json   (capture_mode="single": the one closing scan)

A ``capture_mode="snapshot"`` walk-test writes NO scan files of its own: the
closing snapshot it takes at the end of each area is an ordinary snapshot
under ``sites/<site_id>/areas/<area_id>/snapshots/<started>/`` (glimta.core.
snapshots), referenced from ``area-meta.json`` by ``snapshot_id`` and
pointing back through the snapshot's own ``origin``.

``<area_id>`` names an area already created under
``sites/<site_id>/areas/<area_id>/`` (glimta.core.snapshots) - a walk-test
visits existing areas, it does not create new ones. ``sites_root()`` is
reused from ``glimta.core.snapshots`` rather than re-derived: one XDG root
for the whole site/area/walktest/snapshot tree.

This module is storage only. Deciding WHEN an area starts or ends, how long
the duration cap is, and which capture mode is used belongs to the walk-test
runner (``glimta/web/walktest_runner.py``), which writes every run through
the functions here; the ``/api/walktests`` routes in ``glimta/web/app.py``
and Hedy's attachments read runs back through them too. This module only
makes what the runner decides representable on disk and readable back
correctly. Where a decision here mirrors one already made for snapshots
(atomic meta writes, a delete that refuses to leave the tree, the exact
three-word status vocabulary) it is reused rather than re-invented - see
``glimta.core.snapshots``.

Three decisions worth stating:

- ``samples.jsonl`` is append-only JSON Lines, not one JSON document per
  scan - the first use of that shape in this repo.
- The cumulative counters (``tx_retries``, ``tx_failed``, ``beacon_loss``,
  and the two byte counters) are stored RAW, never as a delta - deltas are
  derived at read time, same principle as detection rate's boottime
  comparison (``glimta.core.detection_rate``).
- Connection segments (which BSSID, from when to when) are DERIVED from the
  sample sequence, not written as their own event log.

A multi-link (WiFi 7) connection has several links and says of none that the
sample's signal is its own: ``bssid`` is null, and ``mld_address`` (the address
of the whole connection, which is no BSSID) and ``link_bssids`` say which
connection it is. Both keys are written only for such a connection, and with
them ``link_freqs_mhz``, the frequencies of those links (kept also when the
address of a link is not known, and ``link_bssids`` is empty). What tells one
connection from another is ``key`` (glimta.core.models.link), so a change of
its links is no roam but an event of its own (``link_changes``).
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from glimta.core import jsontext
from glimta.core.card_label import without_card_names, wrote
from glimta.core.inplace import put_in_place, remove_tree
from glimta.core.logline import kind_of, own_name
from glimta.core.models import ScanResult
from glimta.core.models.frequency import band_for_freq
from glimta.core.models.link import ConnectionIdentity, Link
from glimta.core.models.station import Station
from glimta.core.network_name import hidden_key
from glimta.core.recording import write_scan as _write_recording_scan
from glimta.core.snapshots import SNAPSHOT_STATUSES, UnknownSite, known_fields, safe_child, sites_root
from glimta.core.record_codes import load_meta, wrong_field
from glimta.core.run_state import displayed_status
from glimta.core.securefile import make_dir, private_opener, write_tmp

log = logging.getLogger(__name__)

WALKTESTS_DIRNAME = "walktests"

WALKTEST_META_NAME = "walktest-meta.json"
WALKTEST_META_SCHEMA = 1

WALKTEST_AREA_META_NAME = "area-meta.json"
WALKTEST_AREA_META_SCHEMA = 1

SAMPLES_NAME = "samples.jsonl"

#: Same three words as glimta.core.snapshots.SNAPSHOT_STATUSES - re-exported
#: under this module's own name so a caller of walktests.py need not reach
#: into snapshots.py for a value that is, on purpose, identical.
WALKTEST_STATUSES = SNAPSHOT_STATUSES

#: How one area's participation in a walk-test ended.
ENDED_BY_VALUES = ("user", "ceiling")

#: The two capture modes: (a) link + station dump only, or (b) that plus
#: periodic full scans. "snapshot" because a periodic full scan is written the
#: same way a Snapshot's is: scan_NN.json, warmup at 00.
CAPTURE_MODES = ("single", "snapshot")

#: How often an area is sampled. No record says it: it has never been another.
SAMPLE_INTERVAL_S = 1.0

_JSON_DUMP = dict(indent=2, ensure_ascii=False)


def _utcnow_iso_ms() -> str:
    """A walk SAMPLE's stamp: milliseconds, so two samples a fraction of a
    second apart are not the same instant. Samples written before this
    carry whole seconds; every reader goes through fromisoformat, which
    takes both."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


# --- directory tree ----------------------------------------------------


def walktests_dir(site_id: str, root: Path | None = None) -> Path:
    """``<root>/<site_id>/walktests`` - the parent of every walk-test run."""
    return (root or sites_root()) / site_id / WALKTESTS_DIRNAME


def create_walktest_dir(
    site_id: str, started_local: datetime, root: Path | None = None
) -> Path:
    """Make and return the directory for a new walk-test run.

    Named by local wall-clock time, same presentation convention as
    ``recording.session_dir_name`` / ``snapshots.create_snapshot_dir``; a
    same-second collision gets a ``-2``, ``-3`` ... suffix via exclusive
    ``mkdir``, same pattern as both.

    Does not check that ``site_id`` names a real site - same choice
    ``create_snapshot_dir`` made, for the same reason: the runner resolves it
    (through ``snapshots.list_sites``/``list_areas``) before ever calling
    this.
    """
    parent = walktests_dir(site_id, root=root)
    base = parent / f"{started_local:%Y-%m-%d_%H-%M-%S}"
    candidate = base
    counter = 2
    while True:
        try:
            make_dir(candidate, exist_ok=False)
            return candidate
        except FileExistsError:
            candidate = base.with_name(f"{base.name}-{counter}")
            counter += 1


def create_walktest_area_dir(walktest_dir: Path, area_id: str) -> Path:
    """Make and return ``<walktest_dir>/<area_id>``.

    ``area_id`` already names a real area (``glimta.core.snapshots``
    ``create_area``) - this does not slug a name or resolve a collision the
    way ``create_snapshot_dir`` does, because one walk-test is assumed to
    visit a given area at most once (the planned area order is a plan, not a
    multiset). A second call with the same ``area_id`` raises
    ``FileExistsError`` rather than silently merging into the first visit's
    samples - a revisit is a real runner question, not one this storage layer
    answers by guessing.
    """
    area_dir = Path(walktest_dir) / area_id
    make_dir(area_dir, exist_ok=False)
    return area_dir


def delete_walktest_dir(walktest_dir: Path) -> None:
    """Delete a walk-test run directory whole.

    Refuses anything that is not a direct child of its own parent
    (``snapshots.safe_child``) or resolves outside ``sites_root()`` - the
    identical safety check ``snapshots.delete_snapshot_dir`` makes, for the
    identical reason: this deletes recursively, and the path may be
    untrusted input.
    """
    root = sites_root().resolve()
    given = Path(walktest_dir)
    resolved = safe_child(given.parent, given.name)
    if not resolved.is_relative_to(root):
        raise ValueError(
            f"refusing to delete outside sites_root(): {resolved} not under {root}"
        )
    remove_tree(resolved)


class UnknownWalktest(Exception):
    """``walktest_id`` names no walk-test directory under
    ``<site_id>/walktests/`` - data, not a sentence, same rule as
    ``snapshots.UnknownArea``."""

    fields = ("walktest_id",)

    def __init__(self, walktest_id: str) -> None:
        self.walktest_id = walktest_id
        super().__init__()

    def __str__(self) -> str:
        return f"UnknownWalktest(walktest_id={self.walktest_id!r})"


def walktest_path(site_id: str, walktest_id: str, root: Path | None = None) -> Path:
    """``<root>/<site_id>/walktests/<walktest_id>`` through
    ``snapshots.safe_child`` at both levels - the one way an id that came
    over HTTP becomes a path: a ``site_id`` that cannot name a child of the
    root raises ``UnknownSite``, a ``walktest_id`` that cannot name a child
    of ``<site>/walktests/`` raises ``UnknownWalktest``. Does not check that
    the directory exists; the caller does, with the same exceptions."""
    root_ = root or sites_root()
    try:
        site_dir = safe_child(root_, site_id)
    except ValueError:
        raise UnknownSite(site_id) from None
    try:
        return safe_child(site_dir / WALKTESTS_DIRNAME, walktest_id)
    except ValueError:
        raise UnknownWalktest(walktest_id) from None


def delete_walktest(site_id: str, walktest_id: str, root: Path | None = None) -> None:
    """Delete one walk-test run whole - every area's samples, meta and
    closing scan, and walktest-meta.json itself. Irreversible, no
    confirmation of its own: the caller (the endpoint, then the UI) owns
    that, the same rule as ``snapshots.delete_area``.

    Same safety rule as ``delete_area``: ``walktest_id`` is untrusted input
    over HTTP, and Path's "/" does not sanitise a "../" segment, so the
    directory is reached through ``walktest_path`` (``snapshots.safe_child``
    at both levels: a direct child of ``<site>/walktests/``, or
    ``UnknownWalktest``). Checked against the same root the path is built
    from, so a test with ``root=tmp_path`` is checked against tmp_path.

    Raises ``UnknownWalktest`` if there is no such directory. Whether the
    run is currently BEING RECORDED is not this function's knowledge - the
    web layer, which owns the running session, refuses that case before
    calling here.
    """
    walktest_dir = walktest_path(site_id, walktest_id, root=root)
    if not walktest_dir.is_dir():
        raise UnknownWalktest(walktest_id)
    remove_tree(walktest_dir)


def delete_walktest_area_dir(area_dir: Path) -> None:
    """Delete one area's directory inside a walk-test - not the whole run.

    Added for the runner (glimta/web/walktest_runner.py): a walk-test
    cancelled or aborted mid-area discards only that UNFINISHED area, keeping
    every area already completed before it - each one is an independent
    measurement, unlike a snapshot's 10 scans, which represent one whole and
    are all-or-nothing.

    Same safety checks as ``delete_walktest_dir`` - this also deletes
    recursively, on a path that may be untrusted input.
    """
    root = sites_root().resolve()
    given = Path(area_dir)
    resolved = safe_child(given.parent, given.name)
    if not resolved.is_relative_to(root):
        raise ValueError(
            f"refusing to delete outside sites_root(): {resolved} not under {root}"
        )
    remove_tree(resolved)


# --- walktest-meta.json --------------------------------------------------


class BrokenWalktestMeta(Exception):
    """walktest-meta.json is missing, unreadable, or not a walktest record.

    Data, not a sentence - same rule as snapshots.BrokenSnapshotMeta."""

    fields = ("walktest_dir", "reason", "code")

    def __init__(self, walktest_dir: object, reason: str, code: str = "record_unreadable") -> None:
        self.walktest_dir = str(walktest_dir)
        self.reason = reason
        self.code = code
        super().__init__()

    def __str__(self) -> str:
        return f"BrokenWalktestMeta(walktest_dir={self.walktest_dir!r}, reason={self.reason!r})"


@dataclass
class WalktestMeta:
    """The record that describes one walk-test run.

    ``area_status`` holds an entry ONLY for an area that has been started at
    least once; an area_id present in ``planned_areas`` but absent from
    ``area_status`` means "not started yet". This is deliberate rather than
    a "pending" fourth status word: the task that asked for this module said
    to follow SnapshotMeta's exact status vocabulary and not invent a new
    one, and "absent from the dict" already says "not started" without
    needing a word for it. Present entries use the same three words as
    ``WALKTEST_STATUSES`` (``"running"``, ``"done"``, ``"aborted"``) -
    one area cut short when the whole walk-test aborts is itself
    ``"aborted"``, not a fourth thing. A walk-test finished early on
    purpose (the user's "that is enough" between two areas -
    ``WalkTestController.finish()``) is ``"done"``, not ``"aborted"``:
    the areas never visited stay in ``planned_areas`` and are absent from
    ``area_status``, which already says "5 planned, 3 walked" without a
    field of its own.

    An area with status "aborted" has NO directory on disk. Its samples
    and area-meta.json were deleted at abort time (see
    ``delete_walktest_area_dir`` and ``WalkTestSession._abort_area`` in
    glimta/web/walktest_runner.py). Readers must skip such areas - never
    attempt to read samples or area-meta.json for an area whose status is
    "aborted" in ``area_status``. ``readable_area_ids`` below returns
    exactly the area_ids that are safe to read.

    ``interface`` is resolved once, at the start of the run, and fixed for
    its duration - same reasoning as SnapshotMeta.interface: a walk-test
    that silently switched adapters mid-walk would mix two radios' readings
    into one timeline.

    ``abort_reason`` was not in this module's first version - added
    additively (no schema_version bump, same rule
    SnapshotMeta.connection_start/_end followed) once the runner needed
    somewhere to record WHY a ``"aborted"`` run ended
    (glimta/web/walktest_runner.py).

    ``environment_scan`` (added later, additive the same way) records whether
    each area's closing environment scan was taken at all - "Connected network
    only" (False: no scan_NN.json is ever written, and its absence is a
    choice, not a failure) versus "Connected network + surroundings" (True). A
    file written before the field existed has no key and reads back as True:
    every walk-test before the field existed took the closing scan, so True is
    what those files actually did, not a guess.
    """

    walktest_id: str
    site_id: str
    started_at: str  # UTC ISO 8601
    ended_at: str | None
    status: str  # "running" | "done" | "aborted"
    interface: str | None
    planned_areas: list[str]  # area_id, in visit order
    area_status: dict[str, str]  # area_id -> "running" | "done" | "aborted"
    capture_mode: str  # "single" | "snapshot"
    duration_cap_s: float
    abort_reason: str | None = None
    environment_scan: bool = True
    #: Why the run stopped when it was not the person and not the radio: a
    #: glimta.web.run_errors code (disk_full, write_denied, ...), or None.
    #: Additive, no schema_version bump - an old record simply has none.
    last_error_code: str | None = None
    schema_version: int = WALKTEST_META_SCHEMA

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "walktest_id": self.walktest_id,
            "site_id": self.site_id,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "status": self.status,
            "interface": self.interface,
            "planned_areas": list(self.planned_areas),
            "area_status": dict(self.area_status),
            "capture_mode": self.capture_mode,
            "duration_cap_s": self.duration_cap_s,
            "abort_reason": self.abort_reason,
            "environment_scan": self.environment_scan,
            "last_error_code": self.last_error_code,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "WalktestMeta":
        known = {f.name for f in fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in known}
        if "planned_areas" in kwargs:
            kwargs["planned_areas"] = list(kwargs["planned_areas"])
        if "area_status" in kwargs:
            kwargs["area_status"] = dict(kwargs["area_status"])
        return cls(**kwargs)


def write_walktest_meta(walktest_dir: Path, meta: WalktestMeta) -> Path:
    """Write walktest-meta.json atomically: temp file + ``os.replace`` - same
    reasoning as ``snapshots.write_snapshot_meta``."""
    target = Path(walktest_dir) / WALKTEST_META_NAME
    put_in_place(write_tmp(target, json.dumps(without_card_names(meta.to_dict()), **_JSON_DUMP) + "\n"), target)
    wrote(target, meta.interface)
    return target


def read_walktest_meta(walktest_dir: Path) -> WalktestMeta:
    """Load walktest-meta.json, or raise ``BrokenWalktestMeta`` with the reason
    (for the log) and a code (for the screen) - glimta.core.record_codes."""
    return load_meta(
        Path(walktest_dir) / WALKTEST_META_NAME, WALKTEST_META_SCHEMA, WalktestMeta.from_dict,
        lambda reason, code: BrokenWalktestMeta(walktest_dir, reason, code),
    )


def readable_area_ids(meta: WalktestMeta) -> list[str]:
    """Which of ``meta``'s started areas can safely be read off disk.

    Excludes every area_id whose ``area_status`` entry is "aborted" - see
    the WalktestMeta docstring's contract: an aborted area's directory was
    deleted, so reading it fails loudly rather than returning data -
    ``read_walktest_area_meta`` raises ``BrokenWalktestAreaMeta`` (its
    ``reason`` names the missing directory), and ``read_walk_samples``
    raises a bare ``FileNotFoundError`` (see that function's own
    docstring for why a missing DIRECTORY must raise while a missing
    samples.jsonl inside an existing one does not). Also excludes an
    area_id absent from ``area_status`` entirely (not started yet - same
    "absent means not started" rule the docstring already uses).

    Order follows ``meta.planned_areas`` - callers building a report table
    get areas in visit order, not dict-iteration order.
    """
    return [
        area_id
        for area_id in meta.planned_areas
        if meta.area_status.get(area_id) not in (None, "aborted")
    ]


def list_walktests(
    site_id: str, root: Path | None = None, live_walktest_id: str | None = None
) -> list[dict]:
    """Every walk-test run under ``<site_id>/walktests/``, newest first.

    Added for ``GET /api/walktests`` (glimta/web/app.py) - a
    walktest-meta.json that is missing or unreadable is listed as
    ``broken`` rather than raising, so one bad run does not hide every
    other one.

    Unlike ``glimta.core.snapshots.list_snapshots``, a status of "running"
    is NOT excluded here - a follow-up fix; the first version of this
    function copied ``list_snapshots``' filter, which does not hold here.
    ``list_snapshots``' own inference (a persisted
    "running" can only mean the process behind it crashed) does not carry
    over: a snapshot's own run is on the order of seconds, but one
    walk-test area's ceiling defaults to 30 minutes and a walk-test tours
    several of them, so "running" is this listing's normal state for the
    ENTIRE time a real walk-test is genuinely in progress, not only the
    brief instant list_snapshots' reasoning was written for. Excluding it
    would make a crashed walk-test invisible everywhere at once (`/status`
    correctly reports no live session; hiding it here too would leave its
    samples.jsonl orphaned on disk with nothing pointing back at it) - so
    every entry's own ``status`` is returned instead, and the caller (the
    walk-test screen) tells "still going" from "crashed mid-run" by
    whatever else it already knows (whether ITS OWN session is the one
    reporting active, via ``WalkTestController.status()``). A missing site
    is not an error here, same as ``list_snapshots``: it simply has no
    walk-tests yet, ``[]``.
    """
    parent = walktests_dir(site_id, root=root)
    if not parent.is_dir():
        return []

    entries: list[dict] = []
    for entry in parent.iterdir():
        if not entry.is_dir():
            continue
        try:
            meta = read_walktest_meta(entry)
        except BrokenWalktestMeta as exc:
            log.warning("walk-test %s broken: %s", own_name(entry.name), exc.code)
            entries.append({"walktest_id": entry.name, "broken": True, "code": exc.code})
            continue
        entries.append(
            {
                "walktest_id": meta.walktest_id,
                "broken": False,
                # "running" only for the controller's own live run; a record
                # left "running" by a crash reads "interrupted" (run_state)
                "status": displayed_status(
                    meta.status, meta.ended_at, live=meta.walktest_id == live_walktest_id
                ),
                "started_at": meta.started_at,
                "ended_at": meta.ended_at,
                "abort_reason": meta.abort_reason,
                "interface": meta.interface,
                "capture_mode": meta.capture_mode,
                "environment_scan": meta.environment_scan,
                "planned_areas": list(meta.planned_areas),
                "area_status": dict(meta.area_status),
            }
        )
    entries.sort(key=lambda item: item["walktest_id"], reverse=True)
    return entries


# --- area-meta.json --------------------------------------------------------


class BrokenWalktestAreaMeta(Exception):
    """area-meta.json (walk-test area) is missing, unreadable, or not an
    area record."""

    fields = ("area_dir", "reason", "code")

    def __init__(self, area_dir: object, reason: str, code: str = "record_unreadable") -> None:
        self.area_dir = str(area_dir)
        self.reason = reason
        self.code = code
        super().__init__()

    def __str__(self) -> str:
        return f"BrokenWalktestAreaMeta(area_dir={self.area_dir!r}, reason={self.reason!r})"


@dataclass(frozen=True)
class ConnectionSegment(ConnectionIdentity):
    """One unbroken stretch of the walk during which the device kept one
    connection (a change of it is a roam).

    ``key`` is never None here - a disconnected stretch is a gap between
    segments, not a segment of its own (see ``derive_connection_segments``).
    ``bssid`` is None for a multi-link connection, unless it had the same one
    link throughout; ``link_bssids`` is every link it had in the stretch.
    """

    bssid: str | None
    from_utc: str
    to_utc: str
    mld_address: str | None = None
    link_bssids: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"bssid": self.bssid, "from_utc": self.from_utc, "to_utc": self.to_utc, **self.multi_link_keys()}

    @classmethod
    def from_dict(cls, data: dict) -> "ConnectionSegment":
        return cls(**known_fields(cls, data))


@dataclass
class WalktestAreaMeta:
    """One area's participation in a walk-test.

    ``connection_segments`` is a derived summary, computed once (by
    ``derive_connection_segments``) when the area finishes and stored here -
    not a live event log appended to while sampling. Roam does not enter the
    signal averages a caller might compute over ``samples.jsonl``; it is
    reported alongside them, never folded in.

    ``connection_segments`` is a CACHE derived from ``samples.jsonl`` when
    the area is finalised. ``samples.jsonl`` is the source of truth.
    Nothing recomputes the cache: if ``derive_connection_segments`` changes,
    area-meta.json files written before that change keep the OLD segments
    and will silently serve stale data until someone regenerates them
    explicitly.

    ``scan_error`` (added with the runner, glimta/web/walktest_runner.py
    - additive, no schema_version bump, same rule as WalktestMeta.abort_reason)
    is the end-of-area environmental scan's failure, if it had one. The area
    is still "done" and its samples are still kept either way - the link/
    station readings are the walk-test's real measurement; the closing scan is
    a bonus that can fail without invalidating anything already recorded.

    ``snapshot_id`` (additive the same way) names the closing
    SNAPSHOT a ``capture_mode="snapshot"`` walk-test took for this area -
    a directory under the AREA's own ``snapshots/``, not under this
    walk-test. None for a "single" area, for an area whose closing
    snapshot failed (``scan_error`` then says why; a partial snapshot is
    never kept), and for every file written before the field existed.
    """

    area_id: str
    area_name: str
    site_id: str
    started_at: str  # UTC ISO 8601
    ended_at: str | None
    sample_count: int
    ended_by: str | None  # "user" | "ceiling"; None while still running
    connection_segments: list[ConnectionSegment]
    scan_error: str | None = None
    #: The raw diagnostic behind ``scan_error`` (the command that ran and
    #: what iw said), or None - same split as SnapshotMeta.last_error /
    #: last_error_detail: ``scan_error`` is the sentence a person reads,
    #: this is the evidence under it. Additive, no schema_version bump.
    scan_error_detail: str | None = None
    #: The kind of failure behind ``scan_error`` (glimta.web.run_errors): for
    #: ``scan_failed`` the sentence above is set as well; for a disk failure
    #: or a bug only this is, and the page words it. An old record has
    #: neither this nor (usually) a scan_error; one with a scan_error but no
    #: code is a "legacy" record to the API. Additive, no schema bump.
    scan_error_code: str | None = None
    snapshot_id: str | None = None
    schema_version: int = WALKTEST_AREA_META_SCHEMA

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "area_id": self.area_id,
            "area_name": self.area_name,
            "site_id": self.site_id,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "sample_count": self.sample_count,
            "ended_by": self.ended_by,
            "connection_segments": [s.to_dict() for s in self.connection_segments],
            "scan_error": self.scan_error,
            "scan_error_detail": self.scan_error_detail,
            "scan_error_code": self.scan_error_code,
            "snapshot_id": self.snapshot_id,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "WalktestAreaMeta":
        known = {f.name for f in fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in known}
        if "connection_segments" in kwargs:
            kwargs["connection_segments"] = [
                ConnectionSegment.from_dict(item) for item in kwargs["connection_segments"]
            ]
        return cls(**kwargs)


def write_walktest_area_meta(area_dir: Path, meta: WalktestAreaMeta) -> Path:
    """Write area-meta.json atomically - same reasoning as
    ``write_walktest_meta``/``snapshots.write_snapshot_meta``."""
    target = Path(area_dir) / WALKTEST_AREA_META_NAME
    put_in_place(write_tmp(target, json.dumps(without_card_names(meta.to_dict()), **_JSON_DUMP) + "\n"), target)
    return target


def read_walktest_area_meta(area_dir: Path) -> WalktestAreaMeta:
    """Load area-meta.json, or raise ``BrokenWalktestAreaMeta`` with the reason
    (for the log) and a code (for the screen) - glimta.core.record_codes."""
    return load_meta(
        Path(area_dir) / WALKTEST_AREA_META_NAME, WALKTEST_AREA_META_SCHEMA,
        WalktestAreaMeta.from_dict,
        lambda reason, code: BrokenWalktestAreaMeta(area_dir, reason, code),
    )


# --- samples.jsonl -----------------------------------------------------


@dataclass(frozen=True)
class WalkSample(ConnectionIdentity):
    """One instant's reading, `iw link` and `station dump` merged (link
    picked the connection, the matching station supplied the rest - see
    ``build_walk_sample``).

    Every counter below (``tx_retries``, ``tx_failed``, ``beacon_loss``,
    ``rx_bytes``, ``tx_bytes``) is RAW and CUMULATIVE, exactly as the driver
    reports it - never a delta against the previous sample. See
    ``compute_sample_deltas``.

    ``ssid`` and ``freq_mhz`` (added later, additive - defaulted, so a
    samples.jsonl line written before they existed reads back with None)
    come from `iw link`, the only one of the two commands that prints
    them. They are here for the live "latest sample" a recording screen
    shows (WalkTestController.status()), and because a roam that changes
    band is visible in ``freq_mhz`` where ``bssid`` alone only says "a
    different AP".
    """

    at_utc: str
    connected: bool
    bssid: str | None
    signal_dbm: float | None
    signal_avg_dbm: float | None
    tx_bitrate_mbps: float | None
    rx_bitrate_mbps: float | None
    tx_retries: int | None
    tx_failed: int | None
    beacon_loss: int | None
    rx_bytes: int | None
    tx_bytes: int | None
    associated_at_boottime_s: float | None
    ssid: str | None = None
    freq_mhz: int | None = None
    #: The negotiated MCS index per direction (additive like ssid/freq_mhz) -
    #: from station dump's bitrate line, for the report's MCS range; None when
    #: iw printed a legacy rate with no MCS.
    rx_mcs: int | None = None
    tx_mcs: int | None = None
    #: How firm each of the two is, one of glimta.core.rates.MARKS
    #: (Bitrate.mark). Written only beside an MCS that has one: a sample
    #: without it, and every older one, holds an MCS as the system said it.
    rx_mark: str | None = None
    tx_mark: str | None = None
    #: A scan of this process ran while the sample was read (Scanner.
    #: scan_window). The scan can take the radio off the connection, so a
    #: marked sample that is not connected is no drop (walktest_report).
    #: False also when the scanner cannot tell. Written only when true: a line
    #: without the key says nothing about a scan.
    during_scan: bool = False
    #: Whether the network of a connection without a name hid it (Link.hidden).
    #: None: the name is known, there is no connection, or nobody recorded it.
    #: Written only for a connection without a name (network_name.hidden_key).
    hidden: bool | None = None
    #: A multi-link connection only: the address of the whole and the BSSIDs
    #: of its links (Link.mld_address, Link.link_bssids). Written only for one.
    mld_address: str | None = None
    link_bssids: tuple[str, ...] = ()
    #: The frequencies of those links, in the same order; None where the
    #: system did not say. Kept also where link_bssids is () because the
    #: address of a link is not known: they are then of the links in the
    #: system's order, and no BSSID goes with them. () in a sample recorded
    #: before it was: not known.
    link_freqs_mhz: tuple[int | None, ...] = ()
    #: The card's own retry counter and what it counts (Link.retry_counter):
    #: RAW and CUMULATIVE like the others, and not this connection's, so
    #: nothing reads it as tx_retries. Written only where the card gives one.
    retry_counter: int | None = None
    retry_counter_basis: str | None = None
    #: The bands of those links, for the live row of a recording screen.
    #: Never written: a sample read back has none.
    link_bands: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        data = {
            "at_utc": self.at_utc,
            "connected": self.connected,
            "bssid": self.bssid,
            "ssid": self.ssid,
            "freq_mhz": self.freq_mhz,
            "rx_mcs": self.rx_mcs,
            "tx_mcs": self.tx_mcs,
            "signal_dbm": self.signal_dbm,
            "signal_avg_dbm": self.signal_avg_dbm,
            "tx_bitrate_mbps": self.tx_bitrate_mbps,
            "rx_bitrate_mbps": self.rx_bitrate_mbps,
            "tx_retries": self.tx_retries,
            "tx_failed": self.tx_failed,
            "beacon_loss": self.beacon_loss,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "associated_at_boottime_s": self.associated_at_boottime_s,
        }
        for side in ("rx", "tx"):
            mark = getattr(self, f"{side}_mark")
            if mark is not None and data[f"{side}_mcs"] is not None:
                data[f"{side}_mark"] = mark
        if self.retry_counter is not None:
            data["retry_counter"] = self.retry_counter
            data["retry_counter_basis"] = self.retry_counter_basis
        if self.during_scan:
            data["during_scan"] = True
        if self.connected:
            data.update(hidden_key(self.ssid, self.hidden))
            data.update(self.multi_link_keys())
            if self.link_freqs_mhz:
                data["link_freqs_mhz"] = list(self.link_freqs_mhz)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "WalkSample":
        return cls(**known_fields(cls, data))


def multi_link_of(samples: Sequence[WalkSample]) -> dict:
    """What `samples`, all of one multi-link connection, say together; empty
    for an ordinary one. ``link_bssids``: every link any of them had, in the
    order first seen. ``bssid`` and ``freq_mhz``: the one link's, when all of
    them were on that one link and it kept its frequency; else None."""
    first = samples[0]
    if first.mld_address is None:
        return {}
    return {
        "bssid": first.bssid if all(s.bssid == first.bssid for s in samples) else None,
        "freq_mhz": first.freq_mhz if all((s.bssid, s.freq_mhz) == (first.bssid, first.freq_mhz) for s in samples)
        else None,
        "mld_address": first.mld_address,
        "link_bssids": tuple(dict.fromkeys(bssid for s in samples for bssid in s.link_bssids)),
    }


def build_walk_sample(
    link: Link, stations: Sequence[Station], at_utc: str | None = None
) -> WalkSample:
    """Merge one `iw link` reading with one `station dump` reading into a
    WalkSample.

    ``link`` decides identity (``connected``, ``bssid``); the station whose
    ``mac`` matches ``link.key`` (the BSSID, or the address of a multi-link
    connection as a whole, which is what its station entry carries) supplies every performance field - `iw
    link` does not print retransmissions, beacon loss or an averaged signal
    at all. ``stations`` is the WHOLE list the scanner's ``stations()``
    returned for the interface (glimta.core.scanner.base.Scanner.stations,
    Station models) - matched here by address rather than assumed to hold
    one entry, because an AP interface's ``station dump`` can legitimately
    list more than one.

    Disconnected (``link.connected`` is False) or no station matches
    ``link.key`` (the two commands ran a moment apart; the association can
    have dropped in between) both leave every performance field ``None`` -
    an honest "not known this tick", never a stale or guessed value.
    """
    resolved_at = at_utc if at_utc is not None else _utcnow_iso_ms()

    if not link.connected:
        return WalkSample(
            at_utc=resolved_at,
            connected=False,
            bssid=None,
            signal_dbm=None,
            signal_avg_dbm=None,
            tx_bitrate_mbps=None,
            rx_bitrate_mbps=None,
            tx_retries=None,
            tx_failed=None,
            beacon_loss=None,
            rx_bytes=None,
            tx_bytes=None,
            associated_at_boottime_s=None,
        )

    station = next(
        (s for s in stations if link.key is not None and s.mac == link.key), None
    )
    extra = {} if link.mld_address is None else {
        "mld_address": link.mld_address,
        "link_bssids": link.link_bssids,
        "link_freqs_mhz": tuple(part.freq_mhz for part in link.links),
        "link_bands": tuple(dict.fromkeys(band for part in link.links if (band := band_for_freq(part.freq_mhz)))),
    }
    # Of the reading, not of the station entry: it is the card's.
    extra.update(link.retry_counter_keys())
    if station is None:
        return WalkSample(
            at_utc=resolved_at,
            connected=True,
            bssid=link.bssid,
            signal_dbm=None,
            signal_avg_dbm=None,
            tx_bitrate_mbps=None,
            rx_bitrate_mbps=None,
            tx_retries=None,
            tx_failed=None,
            beacon_loss=None,
            rx_bytes=None,
            tx_bytes=None,
            associated_at_boottime_s=None,
            ssid=link.ssid,
            freq_mhz=link.freq_mhz,
            **extra,
            **hidden_key(link.ssid, link.hidden),
        )

    return WalkSample(
        at_utc=resolved_at,
        connected=True,
        bssid=link.bssid,
        signal_dbm=station.signal_dbm,
        signal_avg_dbm=station.signal_avg_dbm,
        tx_bitrate_mbps=station.tx_bitrate.mbps,
        rx_bitrate_mbps=station.rx_bitrate.mbps,
        tx_retries=station.tx_retries,
        tx_failed=station.tx_failed,
        beacon_loss=station.beacon_loss,
        rx_bytes=station.rx_bytes,
        tx_bytes=station.tx_bytes,
        associated_at_boottime_s=station.associated_at_boottime_s,
        ssid=link.ssid,
        freq_mhz=link.freq_mhz,
        rx_mcs=station.rx_bitrate.mcs,
        tx_mcs=station.tx_bitrate.mcs,
        rx_mark=station.rx_bitrate.mark,
        tx_mark=station.tx_bitrate.mark,
        **extra,
        **hidden_key(link.ssid, link.hidden),
    )


def append_walk_sample(area_dir: Path, sample: WalkSample) -> None:
    """Append one line to samples.jsonl and flush immediately.

    Opened, written and closed on every call rather than kept open across
    the whole walk-test: this module has no long-lived session object to
    hold a handle in, and a crash between calls must never lose a buffered
    line that was never flushed. See the module docstring's note on JSON
    Lines for why one line per sample rather than one file per sample (the
    auto-scan/snapshot shape) was chosen at all.
    """
    path = Path(area_dir) / SAMPLES_NAME
    # newline="\n": one "\n" per line on every platform, as Linux writes it
    # (text mode on Windows would write "\r\n").
    with open(path, "a", encoding="utf-8", newline="\n", opener=private_opener) as fh:
        fh.write(json.dumps(sample.to_dict(), ensure_ascii=False) + "\n")
        fh.flush()


@dataclass(frozen=True)
class SamplesRead:
    """The result of reading samples.jsonl back.

    ``truncated`` is True when the file's last line was incomplete (a crash
    mid-write) and was dropped rather than raising - see ``read_walk_samples``.
    """

    samples: list[WalkSample]
    truncated: bool
    #: Lines that were not a sample (not JSON, or not a sample record) and
    #: were skipped - a kind of corruption a crash mid-write does not
    #: produce (that is `truncated`), so it is counted and shown, not hidden,
    #: and not a reason to lose every good line around it either.
    bad_line_count: int = 0


def read_walk_samples(area_dir: Path) -> SamplesRead:
    """Read every complete line of samples.jsonl back into WalkSample.

    A missing area DIRECTORY raises ``FileNotFoundError`` - it means the
    area was never created, or (see the WalktestMeta docstring's contract)
    was aborted and deleted, and either way there is nothing honest to
    report; a caller that skips ``readable_area_ids()`` and reads an
    aborted area anyway must see a loud failure, not a quiet "0 samples"
    that reads as "this area was visited and nothing was measured" - those
    are different facts. A missing samples.jsonl INSIDE an existing
    directory is different: ``append_walk_sample`` only creates the file on
    its first write, so an area that exists but has not sampled yet (or
    genuinely has an empty file) is a normal, honest empty result, not an
    error.

    Detection of a crash mid-write is structural, not try/except-per-line:
    every COMPLETE line was written by ``append_walk_sample`` as ``json +
    "\\n"`` and flushed before the next write started, so the file's raw
    text ends with a newline unless the process died mid-write. When it
    does not, what follows the last newline is that unterminated fragment -
    dropped before parsing, never handed to the JSON reader, and reported
    back via ``SamplesRead.truncated`` rather than silently. A line ANYWHERE
    ELSE in the file that is not a sample - no JSON, no JSON object, not
    UTF-8 - is a different, unusual kind of corruption: it is skipped, logged
    and counted in ``bad_line_count``.
    """
    area_dir = Path(area_dir)
    if not area_dir.is_dir():
        raise FileNotFoundError(f"no such walk-test area directory: {area_dir}")
    path = area_dir / SAMPLES_NAME
    try:
        # Bytes that are not UTF-8 come through as marks that no line passes
        # with (jsontext.loads): the line is a bad one, not the whole file.
        raw = path.read_text(encoding="utf-8", errors="surrogateescape")
    except FileNotFoundError:
        return SamplesRead(samples=[], truncated=False)
    if not raw:
        return SamplesRead(samples=[], truncated=False)

    # "\n" alone ends a line: str.splitlines would also cut at a line
    # separator (U+2028) inside a network's name, which JSON leaves as it is.
    # What follows the last one is empty, or the fragment.
    *lines, rest = raw.split("\n")
    truncated = rest != ""

    samples: list[WalkSample] = []
    bad = 0
    for number, line in enumerate(lines, start=1):
        try:
            data = jsontext.loads(line)
            if not isinstance(data, dict):
                raise ValueError("not a JSON object")
            sample = WalkSample.from_dict(data)
            wrong = wrong_field(sample)
            if wrong is not None:
                raise ValueError(f"the value of {wrong}")
            samples.append(sample)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            # A malformed line in the MIDDLE used to raise here and take the
            # whole summary down with a 500 (measured 2026-09-25). The line is
            # skipped and counted; the good lines around it are the walk.
            bad += 1
            log.warning("%s: skipped an unreadable sample, line %d: %s", SAMPLES_NAME, number, kind_of(exc))
    return SamplesRead(samples=samples, truncated=truncated, bad_line_count=bad)


def write_walktest_scan(
    area_dir: Path, index: int, result: ScanResult, formats: list[str]
) -> list[Path]:
    """Write one full scan as ``scan_NN.<ext>`` under an area's walk-test
    directory - ``index=0`` for the single closing scan a
    ``capture_mode="single"`` area gets when it finishes
    (glimta/web/walktest_runner.py). A ``"snapshot"`` area never calls
    this: its closing scans are a snapshot under the area's own tree (see
    the module docstring), so no further index is ever written here.

    Delegates straight to ``recording.write_scan`` - identical naming to
    Snapshots' own ``write_snapshot_scan``, which does the same delegation
    for the same reason: one format -> filename mapping, defined once.
    """
    return _write_recording_scan(area_dir, index, result, formats)


# --- derived: counter deltas ---------------------------------------------


@dataclass(frozen=True)
class SampleDelta:
    """Difference between one sample and the one immediately before it.

    All five fields are None together whenever ``reason`` is not None - see
    ``compute_sample_deltas`` for what each reason means. A single counter
    can ALSO be None on its own even when ``reason`` is None: if the driver
    did not report that one field on either sample making up the pair, that
    field's delta is unknown while the others are still computed - the same
    per-field honesty ``Station`` itself already applies (nothing here
    reconstructs a missing driver field by assuming zero).

    ``reason`` None means both samples were connected under the same
    association, and each delta is "this sample minus the one before" as
    read - not a promise that it is a real difference. A driver can reset
    a counter without a new association; the delta is then NEGATIVE with
    ``reason`` still None, and nothing here marks it. Its reader decides:
    ``walktest_report.reliability`` skips a whole step in which tx_retries,
    tx_failed or beacon_loss went down, and counts it as a skipped step.
    """

    tx_retries: int | None
    tx_failed: int | None
    beacon_loss: int | None
    rx_bytes: int | None
    tx_bytes: int | None
    #: None when the deltas above were computed - same association on both
    #: sides; a delta may still be negative (see the class docstring).
    #: Otherwise, why none were:
    #: "no_predecessor" (first sample), "disconnected" (this or the previous
    #: sample was not connected), "missing_boottime" (associated_at_boottime_s
    #: unknown on one side, so a reset cannot be ruled out), "reassociation"
    #: (associated_at_boottime_s changed - the counters reset, see the
    #: module docstring).
    reason: str | None


def _counter_delta(before: int | None, here: int | None) -> int | None:
    if before is None or here is None:
        return None
    return here - before


def compute_sample_deltas(samples: Sequence[WalkSample]) -> list[SampleDelta]:
    """One SampleDelta per sample, same length and order as ``samples``.

    ``samples[0]`` always gets ``reason="no_predecessor"`` - there is
    nothing before it to compare against, the same role the reference scan
    plays in ``detection_rate.detection_rate``.

    The critical rule (this module's docstring): when
    ``associated_at_boottime_s`` differs between one sample and the one before
    it, the device re-associated and the driver's cumulative counters reset to
    (near) zero. Computing "here minus before" across that boundary produces a
    small or NEGATIVE number that looks like a real, if odd, measurement -
    exactly the "confidently wrong" shape this project's honesty rule exists
    to catch (the same class of mistake the boottime-based detection-rate
    discriminator was written to avoid, see ``glimta.core.detection_rate``).
    So that boundary computes no delta at all; ``reason="reassociation"``
    marks it rather than hiding it.
    """
    out: list[SampleDelta] = []
    previous: WalkSample | None = None
    for sample in samples:
        if previous is None:
            out.append(
                SampleDelta(None, None, None, None, None, reason="no_predecessor")
            )
        elif not sample.connected or not previous.connected:
            out.append(
                SampleDelta(None, None, None, None, None, reason="disconnected")
            )
        elif (
            previous.associated_at_boottime_s is None
            or sample.associated_at_boottime_s is None
        ):
            out.append(
                SampleDelta(None, None, None, None, None, reason="missing_boottime")
            )
        elif previous.associated_at_boottime_s != sample.associated_at_boottime_s:
            out.append(
                SampleDelta(None, None, None, None, None, reason="reassociation")
            )
        else:
            out.append(
                SampleDelta(
                    tx_retries=_counter_delta(previous.tx_retries, sample.tx_retries),
                    tx_failed=_counter_delta(previous.tx_failed, sample.tx_failed),
                    beacon_loss=_counter_delta(previous.beacon_loss, sample.beacon_loss),
                    rx_bytes=_counter_delta(previous.rx_bytes, sample.rx_bytes),
                    tx_bytes=_counter_delta(previous.tx_bytes, sample.tx_bytes),
                    reason=None,
                )
            )
        previous = sample
    return out


# --- derived: connection segments -----------------------------------------


def derive_connection_segments(samples: Sequence[WalkSample]) -> list[ConnectionSegment]:
    """Which connection the device had, from when to when, over one
    area's samples (a change of its ``key`` - the BSSID, or the address of a
    multi-link connection as a whole - is an AP change/roam; this function only
    reports the spans, the boundary between two neighbouring segments already
    IS that event).

    A disconnected sample is a gap, not a segment of its own - only
    connected stretches produce a ConnectionSegment, so ``key`` on the
    result is never None. Meant to be called ONCE, when an area finishes,
    and the result stored in ``WalktestAreaMeta.connection_segments`` - not
    recomputed on every read (see the module and WalktestAreaMeta
    docstrings: this is a derived summary, not a live event stream).
    """
    segments: list[ConnectionSegment] = []
    stretch: list[WalkSample] = []

    def close() -> None:
        if stretch:
            multi = multi_link_of(stretch)
            segments.append(ConnectionSegment(
                bssid=multi.pop("bssid", stretch[0].bssid), from_utc=stretch[0].at_utc, to_utc=stretch[-1].at_utc,
                mld_address=multi.get("mld_address"), link_bssids=multi.get("link_bssids", ())))
            stretch.clear()

    for sample in samples:
        key = sample.key if sample.connected else None
        if stretch and key != stretch[0].key:
            close()
        if key is not None:
            stretch.append(sample)
    close()
    return segments


# --- derived: changes of the links of one connection -----------------------


def _other_links(before: WalkSample, after: WalkSample) -> bool:
    """Whether two samples of one connection are certainly over different
    links. By the addresses where both samples have them. Else by what a
    sample keeps of links whose address is not known: how many there are and
    the band of each - not the frequency, since an access point can move a
    link to another channel, and a sample does not keep the link ids that
    would tell that from another link. A band that is not known can be any."""
    if before.link_bssids and after.link_bssids:
        return set(before.link_bssids) != set(after.link_bssids)
    counts = [len(s.link_bssids or s.link_freqs_mhz) for s in (before, after)]
    if 0 in counts:
        return False
    if counts[0] != counts[1]:
        return True
    known = [Counter(band for freq in s.link_freqs_mhz if (band := band_for_freq(freq))) for s in (before, after)]
    return (known[0] - known[1]).total() > counts[1] - known[1].total()


def link_changes(samples: Sequence[WalkSample]) -> list[tuple[int, int]]:
    """Where one multi-link connection went on over another set of links, as
    ``(before, after)`` sample indexes: the last sample that named the old set
    and the first that names the new one.

    Between the two any number of samples may name no link - that is what a
    system says while it changes them - as long as the connection stays the
    same one (``key``). Another connection, or a drop, ends the comparison:
    what is different after it is the roam's or the drop's. A connection that
    is off only while a scan runs is no drop (walktest_report) and does not.
    The order of the links says nothing, so it is no change.

    A sample may name its links without all of their addresses (``_other_links``).
    One that differs from the last only in how much it says is no change; the
    last addresses are kept beside it, so that a later sample that has them
    again is still compared with those."""
    changes: list[tuple[int, int]] = []
    named: int | None = None
    addressed: int | None = None
    for i, sample in enumerate(samples):
        if not sample.connected:
            if not sample.during_scan:
                named = addressed = None
            continue
        if named is not None and sample.key != samples[named].key:
            named = addressed = None
        if sample.mld_address is None or not (sample.link_bssids or sample.link_freqs_mhz):
            continue
        before = next((k for k in (named, addressed) if k is not None and _other_links(samples[k], sample)), None)
        if before is not None:
            changes.append((before, i))
            addressed = None
        named = i
        if sample.link_bssids:
            addressed = i
    return changes
