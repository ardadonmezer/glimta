"""Where recordings live on disk.

The auto-scan recorder writes scan sessions here and the history viewer
reads them back. The location is decided in glimta.core.dirs, with every
other kind of file: on Linux it follows the XDG Base Directory spec (honour
``$XDG_DATA_HOME``, fall back to ``~/.local/share`` when it is unset, empty, or
not an absolute path - the spec says a relative value is invalid and must be
ignored), on Windows it is the records folder (``<Documents>\\Glimta``).

Nothing here creates the directory - that is the writer's job, at the moment
it has something to write.
"""

from __future__ import annotations

import json
# Not called here any more (glimta.core.inplace makes the call), but kept:
# tests patch glimta.core.recording.os.replace - the os module's own attribute,
# which inplace.put_in_place calls.
import os  # noqa: F401
from dataclasses import dataclass, field, fields
from datetime import datetime
from pathlib import Path

from glimta.core import dirs, export
from glimta.core.anonymise import anonymise
from glimta.core.card_label import without_card_names, wrote
from glimta.core.inplace import put_in_place
from glimta.core.models import ScanResult
from glimta.core.record_codes import load_meta
from glimta.core.run_state import displayed_status as _displayed_status
from glimta.core.securefile import create, make_dir, write_tmp

#: The recording formats a user may select. No anon-csv: anonymisation is for
#: sharing, CSV is for a user's own analysis of their own data, and the two do
#: not meet.
FORMATS = ("json", "csv", "anon-json")

_JSON_DUMP = dict(indent=2, ensure_ascii=False)


def scans_root() -> Path:
    """The directory recordings are written under: ``<data home>/glimta/scans``
    on Linux, ``<records>\\scans`` on Windows (``glimta.core.dirs.scans_dir``).

    Derived on every call, never cached: the environment is the source of
    truth and a long-lived process has no reason to hold a stale copy.
    """
    return dirs.scans_dir()


def _interval_label(interval_minutes: int | float) -> str:
    """``5min``, or ``30sec`` below a minute.

    ``interval_minutes`` is the stored unit - minutes stay minutes on disk so
    session-meta.json's contract and its schema version do not move. But a
    directory literally named ``_0.5min`` reads as a bug to anyone who opens it
    in a file manager, so the name (a presentation surface, never parsed back -
    see ``session_dir_name``) says what a human would: seconds below a minute,
    minutes at or above it.
    """
    if interval_minutes < 1:
        return f"{round(interval_minutes * 60)}sec"
    return f"{int(interval_minutes)}min"


def session_dir_name(started_local: datetime, interval_minutes: int | float) -> str:
    """The directory name for an auto-scan session: ``2026-08-31_14-00-00_5min``
    (or ``..._30sec`` for a sub-minute interval).

    ``started_local`` is formatted verbatim - it is LOCAL wall-clock time, the
    surface a user reads in a file manager, and it is never converted to UTC.
    The UTC ``started_at`` inside session-meta.json is what disambiguates two
    sessions a DST fold would give the same name.
    """
    return f"{started_local:%Y-%m-%d_%H-%M-%S}_{_interval_label(interval_minutes)}"


def create_session_dir(
    started_local: datetime, interval_minutes: int | float, root: Path | None = None
) -> Path:
    """Make and return the directory for a new session.

    On the rare name collision - a second session started in the repeated hour
    of a DST fold, or twice in the same wall-clock second - a ``-2``, ``-3`` ...
    suffix is appended until a free name is found. ``mkdir`` is exclusive
    (``exist_ok=False``), so two callers racing for one name cannot both think
    they won.
    """
    base = (root or scans_root()) / session_dir_name(started_local, interval_minutes)
    candidate = base
    counter = 2
    while True:
        try:
            make_dir(candidate, exist_ok=False)
            return candidate
        except FileExistsError:
            candidate = base.with_name(f"{base.name}-{counter}")
            counter += 1


#: The name ending of the anonymised share copy (``<stem>.anon.json``). Not a
#: scan record (no schema_version): every listing of records skips it.
ANON_SUFFIX = ".anon.json"

#: Flat manual recordings live here, one directory below the sessions.
MANUAL_DIRNAME = "manual"

#: Where files imported from elsewhere (Android, a backup) are copied. Defined
#: here with the rest of the scans-directory layout; the writer is in a later
#: commit, the history listing already needs to skip it.
IMPORTED_DIRNAME = "imported"


def _write_formats(
    target_dir: Path, stem: str, result: ScanResult, formats: list[str]
) -> list[Path]:
    """Write ``result`` into ``target_dir`` as ``<stem>.<ext>``, once per format.

    The one place the format -> filename mapping lives, so ``write_scan`` and
    ``write_manual_scan`` cannot drift apart. Files come out in the canonical
    order (json, csv, anon-json) whatever order the caller passed; the ``.anon``
    marker goes BEFORE the extension so an anon file still opens as JSON in
    anything that keys off the suffix.
    """
    unknown = [asked for asked in formats if asked not in FORMATS]
    if unknown:
        raise ValueError(f"unknown recording format(s): {unknown}")

    written: list[Path] = []
    for fmt in FORMATS:
        if fmt not in formats:
            continue
        if fmt == "json":
            name, text = f"{stem}.json", export.scan_to_json(result.to_record())
        elif fmt == "csv":
            name, text = f"{stem}.csv", export.scan_to_csv(result.to_dict())
        else:  # anon-json
            # Plain anonymise, no rule findings: this file is a share format,
            # not Hedy input (the Hedy payload is glimta.core.hedy_payload).
            anon_payload, _ = anonymise(result.networks, source=result.source)
            name = f"{stem}{ANON_SUFFIX}"
            text = json.dumps(anon_payload, **_JSON_DUMP) + "\n"
        path = target_dir / name
        atomic_write_text(path, text)
        if fmt == "json":
            wrote(path, result.interface)
        written.append(path)
    return written


def write_scan(
    session_dir: Path, index: int, result: ScanResult, formats: list[str]
) -> list[Path]:
    """Write one auto-scan into ``session_dir`` as ``scan_NN.<ext>``.

    Plain writes, not atomic: a scan file is written once and never revisited,
    so a torn write from a crash is only a missing frame - the session meta,
    updated after this returns, still reports how many good scans exist.
    session-meta.json is the file that needs the atomic write, and gets one
    (see ``write_session_meta``).
    """
    return _write_formats(session_dir, f"scan_{index:02d}", result, formats)


def write_manual_scan(
    result: ScanResult,
    formats: list[str],
    when_local: datetime,
    root: Path | None = None,
) -> list[Path]:
    """Save one manually-triggered scan as a flat file under ``scans/manual/``.

    A manual scan that happens while an auto-scan session is running does NOT
    go into that session and does not count toward its 24 - it is a separate
    thing, recorded on its own. What was rejected was a manual Save *button*,
    not the recording of manual scans, so when recording is on this is
    automatic, in the same formats the session selected. There is no separate
    manual format setting, and there is no session-meta: "session" is an
    auto-scan concept.

    The filename is a local-time stamp (``2026-08-31_15-22-10``), the same kind
    of surface as a session directory name; the file contents stay UTC.
    """
    manual_dir = (root or scans_root()) / MANUAL_DIRNAME
    make_dir(manual_dir)
    stem = f"{when_local:%Y-%m-%d_%H-%M-%S}"
    return _write_formats(manual_dir, stem, result, formats)


def write_imported_scan(
    raw: bytes, when_local: datetime, root: Path | None = None
) -> Path:
    """Copy an imported scan file, verbatim, into ``scans/imported/``.

    The bytes are written unchanged - the caller has already validated them -
    so a re-import round-trips exactly. Named by the local time of the import
    (the same surface as a session directory), with a ``-2`` suffix on the
    rare same-second collision. Returns the path written.
    """
    imported_dir = (root or scans_root()) / IMPORTED_DIRNAME
    make_dir(imported_dir)
    base = imported_dir / f"{when_local:%Y-%m-%d_%H-%M-%S}.json"
    target = base
    counter = 2
    while target.exists():
        target = base.with_name(f"{base.stem}-{counter}.json")
        counter += 1
    create(target, raw)
    return target


# --- session-meta.json ----------------------------------------------------

SESSION_META_NAME = "session-meta.json"

#: session-meta.json's own version, independent of the scan ``SCHEMA_VERSION``.
#: It is a separate document that evolves separately - walk-tests may add
#: marker / area fields - and one shared number would drag one document every
#: time the other changed.
SESSION_META_SCHEMA = 1

#: On-disk session states. "interrupted" is deliberately NOT here: it is never
#: written. A reader that finds status "running" with no live session behind it
#: infers "interrupted" - not writing a state that was never observed is the
#: same honesty rule as unknown-vs-zero.
SESSION_STATUSES = ("running", "completed", "stopped", "aborted")

#: The reading rule for a "running" record with no process behind it lives
#: in glimta.core.run_state now (one rule for sessions, snapshots and
#: walk-tests); re-exported here for the callers that learned it from this
#: module first.
displayed_status = _displayed_status


def atomic_write_text(path: Path, text: str) -> Path:
    """Write ``text`` to ``path`` through a ``.tmp`` sibling and ``os.replace``,
    so a reader sees either the old complete file or the new complete one -
    never a half-written one after a crash mid-write. The ``.tmp`` a crash
    leaves behind is ignored by every listing (they read by exact name or by
    ``.json`` suffix). The same pattern the meta writers already use; now
    also for scan files and site/area records (measured 2026-09-25: a
    truncated scan_NN.json read as a broken record, which is honest but
    avoidable)."""
    path = Path(path)
    # The bytes are the text as it is, on every platform (securefile writes in
    # binary mode). Text mode on Windows would turn each "\n" into "\r\n" - a
    # JSON record would differ from the one Linux writes, and a CSV, whose rows
    # already end in "\r\n" (glimta.core.export._LINE_ENDING), would get
    # "\r\r\n".
    put_in_place(write_tmp(path, text), path)
    return path

#: Most turns an auto-scan session runs before it stops itself. This counts
#: TOTAL turns (recorded + skipped), not successes: a session that ends with
#: fewer scan files than this is an honest outcome - the hardware did not
#: produce them. ONE definition: it is the default for ``SessionMeta.planned_max``
#: below and ``glimta.web.autoscan`` imports it from here. It lives in core, not
#: in the web scheduler, because ``SessionMeta`` - which records what was
#: planned - is here, and this value may come to be parametrised by mode: a
#: second definition would let session-meta.json record a planned_max the
#: scheduler never used.
PLANNED_MAX = 24


class BrokenSessionMeta(Exception):
    """session-meta.json is missing, unreadable, or not a session record.

    Data, not a sentence: the history listing turns this into "this session is
    broken" rather than hiding the directory.
    """

    fields = ("session_dir", "reason", "code")

    def __init__(self, session_dir: object, reason: str, code: str = "record_unreadable") -> None:
        self.session_dir = str(session_dir)
        self.reason = reason  # the full account, for the log
        self.code = code  # one of record_codes.RECORD_CODES, for the screen
        super().__init__()

    def __str__(self) -> str:
        return f"BrokenSessionMeta(session_dir={self.session_dir!r}, reason={self.reason!r})"


#: Why a turn gave no scan, as a code: the two of the runners' codes
#: (glimta.web.run_errors.RUN_ERROR_CODES) that skip a turn. Every other one
#: ends the session.
SKIP_CODES = ("scan_failed", "scan_in_progress")


@dataclass
class SkippedTurn:
    """A turn the scheduler could not record: when, and why.

    No scan file is written for it and it does not advance ``scan_count``; it
    exists here so the session timeline stays complete.

    ``reason`` is a sentence, for a person; ``code`` is one of SKIP_CODES, for
    a program. None: not known - a record from before the code was stored, or
    a value outside the list, which is neither written nor read. It is never
    worked out from the sentence. The key is left out then, so such a record
    is written as it always was.
    """

    turn: int
    at_utc: str
    reason: str
    exit_code: int | None = None
    code: str | None = None

    def to_dict(self) -> dict:
        return {
            "turn": self.turn,
            "at_utc": self.at_utc,
            "reason": self.reason,
            "exit_code": self.exit_code,
            **({"code": self.code} if self.code in SKIP_CODES else {}),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SkippedTurn":
        known = {f.name for f in fields(cls)}
        read = {key: value for key, value in data.items() if key in known}
        if read.get("code") not in SKIP_CODES:
            read["code"] = None
        return cls(**read)


@dataclass
class SessionMeta:
    """The record that describes one auto-scan session.

    Mutated over the session's life - ``scan_count`` climbs, ``status`` and
    ``ended_at`` change, ``skipped_turns`` grows - and rewritten atomically
    after every turn (see ``write_session_meta``), so what is on disk stays
    true up to the instant the process dies.

    ``ended_at`` null on a session whose ``status`` is still "running", with no
    process behind it, is how a reader recognises a server that died
    mid-session: it shows that as an incomplete session and invents no ending.
    """

    session_id: str
    started_at: str  # UTC ISO 8601
    interval_minutes: int | float
    formats: list[str]
    interface: str | None = None
    planned_max: int = PLANNED_MAX
    scan_count: int = 0
    status: str = "running"
    ended_at: str | None = None  # UTC ISO 8601, or None while running
    abort_reason: str | None = None
    skipped_turns: list[SkippedTurn] = field(default_factory=list)
    schema_version: int = SESSION_META_SCHEMA

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "session_id": self.session_id,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "interval_minutes": self.interval_minutes,
            "interface": self.interface,
            "formats": list(self.formats),
            "scan_count": self.scan_count,
            "planned_max": self.planned_max,
            "status": self.status,
            "skipped_turns": [turn.to_dict() for turn in self.skipped_turns],
            "abort_reason": self.abort_reason,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SessionMeta":
        known = {f.name for f in fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in known}
        if "skipped_turns" in kwargs:
            kwargs["skipped_turns"] = [
                SkippedTurn.from_dict(turn) for turn in kwargs["skipped_turns"]
            ]
        return cls(**kwargs)


def write_session_meta(session_dir: Path, meta: SessionMeta) -> Path:
    """Write session-meta.json atomically.

    A temp file in the same directory, then ``os.replace()`` onto the real
    name - atomic on POSIX, so a reader sees either the old complete meta or
    the new complete one, never a half-written file. Without this a crash
    mid-write would truncate the meta, and the listing (which reports a
    session with no readable meta as broken) would report a session that was
    fine a moment earlier as broken - the failure landing exactly where the
    listing was meant to make failures visible.
    """
    target = session_dir / SESSION_META_NAME
    put_in_place(write_tmp(target, json.dumps(without_card_names(meta.to_dict()), **_JSON_DUMP) + "\n"), target)
    wrote(target, meta.interface)
    return target


def read_session_meta(session_dir: Path) -> SessionMeta:
    """Load session-meta.json, or raise ``BrokenSessionMeta`` with the reason
    (for the log) and a code (for the screen) - glimta.core.record_codes."""
    return load_meta(
        session_dir / SESSION_META_NAME,
        SESSION_META_SCHEMA,
        SessionMeta.from_dict,
        lambda reason, code: BrokenSessionMeta(session_dir, reason, code),
    )
