"""One saved snapshot, session or walk-test as a package: a zip with a
``manifest.json`` and one file for each scan - and one for the samples of each
area of a walk-test - for another program to read.

What leaves is what FIELDS names, and nothing else: every object of a package
goes through it, so a field the program begins to store stays here until it is
named there. Free text of a record (why a scan failed), the card, the ids, the
paths and the byte counters are not in it.

A package claims no more than was read. A scan of a session that cannot be
read is listed as such, and counted, as are the samples of a walk-test, and why
an area of one has no scan is said; a snapshot has no place to say that, so
it gives no package. A record that contradicts itself gives none either. The
refusals are codes (PackageRefused), never sentences.

The records are read through the functions the history page and the snapshot
report use, and nothing on disk changes: the zip is built in memory. The same
record gives the same bytes - the order of the files, their dates and the
compression are fixed. (The compressed bytes are zlib's: another build of it
may give others, with the same content.)
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from glimta.core import jsontext, snapshots, walktests
from glimta.core.anonymise import source_kind
from glimta.core.history_source import ScanNotFound
from glimta.core.models import ScanResult
from glimta.core.models.network import NOT_APPLICABLE_KEY, NOT_AVAILABLE_KEY
from glimta.core.models.vocabulary import HEARD_TIME_KINDS, SOURCE_KIND_ANDROID
from glimta.core.package_samples import KEYS as SAMPLE_KEYS
from glimta.core.package_samples import MAX_SAMPLES, samples_file
from glimta.core.platform import PLATFORM
from glimta.core.recording import (
    IMPORTED_DIRNAME,
    MANUAL_DIRNAME,
    BrokenSessionMeta,
    SessionMeta,
    read_session_meta,
    scans_root,
)
from glimta.core.run_state import INTERRUPTED, displayed_status
from glimta.core.scan_schema import (
    IMPORT_MAX_NETWORKS,
    IMPORT_MAX_TEXT,
    SUPPORTED_PLATFORMS,
    ScanRecordError,
    SchemaFromNewerGlimta,
    UnsupportedSchemaVersion,
    fits_import,
    read_record,
    without_long_texts,
)
from glimta.core.session_summary import MISSING_UNREADABLE, load_session
from glimta.core.snapshot_report import SnapshotUnreadable, read_snapshot_scans
from glimta.version import version

BUNDLE_VERSION = 1

#: Everything a package may carry, by the object it stands in.
FIELDS = {
    "snapshot": ("kind", "bundle_version", "source_platform", "meta", "scan_files"),
    "snapshot meta": ("site", "area", "started_at", "ended_at", "warmup_scans"),
    "place": ("id", "name"),
    "session": ("kind", "bundle_version", "source_platform", "producer", "meta", "scan_files", "files"),
    "session meta": ("started_at", "ended_at", "interval_s", "state", "end_code", "planned_turns",
                     "recorded_scans", "skipped_turns", "unread_scans", "last_heard_basis"),
    "walktest": ("kind", "bundle_version", "source_platform", "producer", "meta", "files"),
    "walktest meta": ("site", "started_at", "ended_at", "state", "end_code", "area_cap_s", "sample_interval_s",
                      "last_heard_basis", "areas"),
    "walked area": ("area", "state", "capture_mode", "started_at", "ended_at", "ended_by", "samples_file",
                    "unread_samples", "closing_scan_file", "closing_snapshot", "closing_code"),
    "closing snapshot": ("started_at", "ended_at", "warmup_scans", "scan_files"),
    "samples": ("samples_version", "counters", "samples"),
    "sample": SAMPLE_KEYS,
    "skipped turn": ("turn", "at", "code"),
    "unread scan": ("scan", "code"),
    "file": ("name", "size", "sha256"),
    "scan": ("schema_version", "scanned_at", "source", "source_platform", "networks",
             NOT_APPLICABLE_KEY, NOT_AVAILABLE_KEY),
    "network": ("bssid", "ssid", "ssid_hex", "hidden", "freq_mhz", "band", "channel", "channel_source",
                "width_mhz", "center_freq_mhz", "center_freq2_mhz", "center_source", "signal_dbm",
                "last_seen_boottime_s", "age_s", "encrypted", "security", "generation", "generation_basis",
                "associated", "vendor", "vendor_basis", "station_count", "channel_utilisation", "mfp",
                "group_cipher", "pairwise_ciphers", "akm_suites", "wps", "rm_neighbor_report",
                "bss_transition", "ft", "mld_address", "mlo_link_id", NOT_APPLICABLE_KEY),
    "generation basis": ("ie", "ignored"),
}

UNKNOWN = "unknown"
#: A walk-test's as well.
SESSION_STATES = ("completed", "stopped", "aborted", INTERRUPTED)
#: Why a session was aborted; any other code is UNKNOWN.
END_CODES = ("scan_failed", "scan_in_progress", "write_denied", "disk_full", "write_failed", "internal_error")

#: Why a walk-test ended, and why an area of it has no closing scan: these, or
#: one of END_CODES; of the scan also one of UNREAD_CODES.
WALKTEST_END_CODES = (*END_CODES, "not_authorised", "interface_lost")
UNREAD_CODES = ("record_missing", "record_unreadable", "record_schema", "record_invalid")

# The limits of a package this program makes. Another program reads more.
MIB = 1024 * 1024
MAX_PACKAGE_BYTES = 20 * MIB
MAX_FILES = 400            # the manifest included
MAX_FILE_BYTES = 8 * MIB   # unpacked
MAX_TOTAL_BYTES = 64 * MIB
MAX_RECORDS = 50_000       # networks, over all scans
MAX_ALL_SAMPLES = 50_000   # over all areas; in one file: package_samples.MAX_SAMPLES
MAX_AREAS = 100
MAX_TIME_TEXT = 64
MAX_INTERVAL_S = 86_400
MAX_TURNS = 100_000
MAX_AREA_CAP_S = 1_000_000_000

# The codes of a refusal that no reader of records had: the others are those
# of record_codes.RECORD_CODES and snapshot_report.EXCLUDED_CODES.
TOO_LARGE = "package_too_large"
RUNNING = "record_running"
NO_SCAN = "no_readable_scan"
INVALID = "record_invalid"
NO_JSON = "no_json"

#: The earliest date a zip can hold. It says nothing about the package.
_ZIP_DATE = (1980, 1, 1, 0, 0, 0)


class PackageRefused(Exception):
    """No package can be made of this record. Data, not a sentence: ``code``."""

    fields = ("code",)

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class Package:
    filename: str
    data: bytes


def snapshot_package(
    site_id: str, area_id: str, snapshot_id: str, *, live: bool = False, root: Path | None = None
) -> Package:
    """A finished snapshot, its warm-up scan first. ``live``: it is being
    taken now. Raises UnknownSite, UnknownArea, ScanNotFound, PackageRefused."""
    folder = snapshots.snapshot_path(site_id, area_id, snapshot_id, root)
    if folder is None:
        raise ScanNotFound(snapshot_id)
    try:
        meta = snapshots.read_snapshot_meta(folder)
        site_name = snapshots.read_site(site_id, root).site_name
    except (snapshots.BrokenSnapshotMeta, snapshots.BrokenSiteMeta) as exc:
        raise PackageRefused(exc.code) from exc
    if meta.status == "running" and live:
        raise PackageRefused(RUNNING)
    if meta.status in ("running", "aborted"):
        raise PackageRefused("interrupted")
    _require(meta.status == "done" and meta.source_platform in SUPPORTED_PLATFORMS)
    if not snapshots.snapshot_is_readable(meta.formats):
        raise PackageRefused(NO_JSON)
    _require(_count(meta.warmup_scans) and _count(meta.scan_count))
    total = meta.warmup_scans + meta.scan_count
    _check_scan_count(total)
    scans = read_snapshot_scans(folder, meta.warmup_scans, meta.scan_count)
    if isinstance(scans, SnapshotUnreadable):
        raise PackageRefused(scans.code)
    if not scans:
        raise PackageRefused(NO_SCAN)
    records = [_scan_record(scan) for scan in scans]
    _require(None not in records)
    started = _time(meta.started_at)
    files = _scan_files(records, _labels(range(total)))
    return _package("snapshot", started, files, {
        "kind": "snapshot",
        "bundle_version": BUNDLE_VERSION,
        "source_platform": meta.source_platform,
        "meta": _only("snapshot meta", {
            "site": _place("site-1", site_name),
            "area": _place("area-1", meta.area_name),
            "started_at": started,
            "ended_at": _time(meta.ended_at),
            "warmup_scans": meta.warmup_scans,
        }),
        "scan_files": [name for name, _raw in files],
    })


def session_package(session_id: str, *, live_session_id: str | None = None, root: Path | None = None) -> Package:
    """A session that has ended, or whose program did. ``live_session_id`` is
    the one that is recording now. Raises ScanNotFound, PackageRefused."""
    root = Path(root) if root is not None else scans_root()
    try:
        folder = snapshots.safe_child(root, session_id)
    except ValueError:
        raise ScanNotFound(session_id) from None
    if session_id in (MANUAL_DIRNAME, IMPORTED_DIRNAME) or not folder.is_dir():
        raise ScanNotFound(session_id)
    try:
        meta = read_session_meta(folder)
    except BrokenSessionMeta as exc:
        raise PackageRefused(exc.code) from exc
    state = displayed_status(meta.status, meta.ended_at, live=session_id == live_session_id)
    if state == "running":
        raise PackageRefused(RUNNING if meta.ended_at is None else INVALID)
    _require(state in SESSION_STATES and _count(meta.scan_count))
    if "json" not in meta.formats:
        raise PackageRefused(NO_JSON)
    _check_scan_count(meta.scan_count)

    records, numbers, unread = _session_scans(session_id, meta.scan_count, root)
    if not records:
        raise PackageRefused(NO_SCAN)
    platforms = {record["source_platform"] for record in records}
    _require(len(platforms) == 1)
    basis = _heard_basis(records)
    started = _time(meta.started_at)
    files = _scan_files(records, _labels(numbers))
    return _package("session", started, files, {
        "kind": "session",
        "bundle_version": BUNDLE_VERSION,
        "source_platform": platforms.pop(),
        "producer": f"glimta/{version()}",
        "meta": _only("session meta", {
            "started_at": started,
            "ended_at": None if state == INTERRUPTED else _time(meta.ended_at),
            "interval_s": _interval(meta.interval_minutes),
            "state": state,
            "end_code": _end_code(meta) if state == "aborted" else None,
            "planned_turns": _planned(meta),
            "recorded_scans": meta.scan_count,
            "skipped_turns": _skipped(meta),
            "unread_scans": unread,
            **({} if basis is None else {"last_heard_basis": basis}),
        }),
        "scan_files": [name for name, _raw in files],
        "files": _stated(files),
    })


def walktest_package(
    site_id: str, walktest_id: str, *, live_walktest_id: str | None = None, root: Path | None = None
) -> Package:
    """A walk-test that has ended, or whose program did. ``live_walktest_id``
    is the one that is recording now. Raises UnknownSite, UnknownWalktest,
    PackageRefused."""
    folder = walktests.walktest_path(site_id, walktest_id, root)
    if not folder.is_dir():
        raise walktests.UnknownWalktest(walktest_id)
    try:
        meta = walktests.read_walktest_meta(folder)
        site_name = snapshots.read_site(site_id, root).site_name
    except (walktests.BrokenWalktestMeta, snapshots.BrokenSiteMeta) as exc:
        raise PackageRefused(exc.code) from exc
    status = displayed_status(meta.status, meta.ended_at, live=walktest_id == live_walktest_id)
    if status == "running":
        raise PackageRefused(RUNNING if meta.ended_at is None else INVALID)
    state, end_code = _walktest_end(meta, status)
    _require(meta.capture_mode in walktests.CAPTURE_MODES and _positive(meta.duration_cap_s, MAX_AREA_CAP_S))
    if len(meta.planned_areas) > MAX_AREAS:
        raise PackageRefused(TOO_LARGE)

    areas = [_Area(number, meta, folder, site_id, area_id, root) for number, area_id in enumerate(meta.planned_areas, 1)]
    scans = [(label, record) for walked in areas for label, record in zip(walked.labels, walked.scans, strict=True)]
    if not scans and not any(walked.samples for walked in areas):
        raise PackageRefused(NO_SCAN)
    if sum(len(walked.samples) for walked in areas) > MAX_ALL_SAMPLES:
        raise PackageRefused(TOO_LARGE)
    platforms = {record["source_platform"] for _label, record in scans} or {PLATFORM}
    _require(len(platforms) == 1)
    basis = _heard_basis([record for _label, record in scans])
    started = _time(meta.started_at)
    made = iter(_scan_files([record for _label, record in scans], [label for label, _record in scans]))
    files, lines = [], []
    for area in areas:
        held = [next(made) for _scan in area.scans]
        if area.file is not None:
            files.append((area.samples_name, _json(area.file)))
        files += held
        lines.append(area.line([name for name, _raw in held]))
    return _package("walktest", started, files, {
        "kind": "walktest",
        "bundle_version": BUNDLE_VERSION,
        "source_platform": platforms.pop(),
        "producer": f"glimta/{version()}",
        "meta": _only("walktest meta", {
            "site": _place("site-1", site_name),
            "started_at": started,
            "ended_at": None if state == INTERRUPTED else _time(meta.ended_at),
            "state": state,
            "end_code": end_code,
            "area_cap_s": meta.duration_cap_s,
            "sample_interval_s": walktests.SAMPLE_INTERVAL_S,
            **({} if basis is None else {"last_heard_basis": basis}),
            "areas": lines,
        }),
        "files": _stated(files),
    })


# --- what a record says ------------------------------------------------------


def _require(true: bool) -> None:
    """A record that says something impossible, or two things at once, is not
    corrected: no package."""
    if not true:
        raise PackageRefused(INVALID)


def _only(kind: str, value: dict) -> dict:
    """The fields of an object that FIELDS names, in their order."""
    return {key: held for key, held in value.items() if key in FIELDS[kind]}


def _count(value: object) -> bool:
    return type(value) is int and value >= 0


def _utc(text: object) -> str | None:
    """A stored time in UTC, or None when it is no time with an offset."""
    if not isinstance(text, str) or len(text) > MAX_TIME_TEXT:
        return None
    try:
        moment = datetime.fromisoformat(text)
        return moment.astimezone(timezone.utc).isoformat() if moment.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _time(text: object) -> str:
    moment = _utc(text)
    _require(moment is not None)
    return moment


def _place(new_id: str, name: str) -> dict:
    """A site or an area: its name, and an id made for this package - the
    stored one is made of a name the user typed."""
    _require(0 < len(name) <= IMPORT_MAX_TEXT)
    return _only("place", {"id": new_id, "name": name})


def _interval(minutes: int | float) -> int | float:
    seconds = minutes * 60
    _require(not isinstance(minutes, bool) and 0 < seconds <= MAX_INTERVAL_S)
    return int(seconds) if seconds == int(seconds) else seconds


def _planned(meta: SessionMeta) -> int | None:
    planned = meta.planned_max
    if planned is None:
        return None
    _require(type(planned) is int and meta.scan_count + len(meta.skipped_turns) <= planned <= MAX_TURNS)
    return planned


def _skipped(meta: SessionMeta) -> list[dict]:
    turns = [turn.turn for turn in meta.skipped_turns]
    last = meta.scan_count + len(turns)
    _require(all(type(turn) is int and 1 <= turn <= last for turn in turns) and len(set(turns)) == len(turns))
    return [_only("skipped turn", {"turn": turn.turn, "at": _time(turn.at_utc), "code": turn.code or UNKNOWN})
            for turn in meta.skipped_turns]


def _end_code(meta: SessionMeta) -> str:
    """Why a session was aborted. The record has a code when the program could
    not go on, and a sentence when a turn without a scan ended it: the code is
    then that turn's own, the last of the session. Nothing is read out of the
    sentence."""
    if meta.abort_reason in END_CODES:
        return meta.abort_reason
    if meta.abort_reason is None or re.fullmatch(r"[a-z0-9_]+", meta.abort_reason) or not meta.skipped_turns:
        return UNKNOWN
    last = meta.skipped_turns[-1]
    ended_it = last.turn == meta.scan_count + len(meta.skipped_turns)
    return (last.code if ended_it else None) or UNKNOWN


def _session_scans(session_id: str, count: int, root: Path) -> tuple[list[dict], list[int], list[dict]]:
    """The scans of a session that can be carried, their numbers, and those
    that cannot, each with its code."""
    loaded = load_session(session_id, root)
    read = dict(zip(loaded.indices, loaded.scans, strict=True))
    codes = iter([item["code"] for item in loaded.missing if item["kind"] == MISSING_UNREADABLE])
    records, numbers, unread = [], [], []
    for number in range(1, count + 1):
        record = _scan_record(read[number]) if number in read else None
        if record is None:
            code = INVALID if number in read else next(codes, UNKNOWN)
            unread.append(_only("unread scan", {"scan": number, "code": code}))
        else:
            records.append(record)
            numbers.append(number)
    return records, numbers, unread


# --- a walk-test -------------------------------------------------------------


def _positive(value: object, most: float) -> bool:
    return type(value) in (int, float) and 0 < value <= most


def _walktest_end(meta: walktests.WalktestMeta, status: str) -> tuple[str, str | None]:
    """How it ended, in a session's words, and the code of an abort. One that
    was finished before its last area is completed: the areas say which."""
    if status == INTERRUPTED:
        return INTERRUPTED, None
    if status == "done":
        return "completed", None
    _require(status == "aborted")
    if meta.abort_reason == "user_stop":
        return "stopped", None
    codes = [meta.abort_reason]
    if meta.abort_reason == "internal_error":  # anything the run did not expect; what it was stands beside it
        codes.insert(0, meta.last_error_code)
    return "aborted", next((code for code in codes if code in WALKTEST_END_CODES), UNKNOWN)


class _Area:
    """One area of a walk-test as it is on the disk: ``file`` is the object of
    its samples file, None where there is nothing of it - it was not reached,
    or it was left before it was done."""

    def __init__(self, number: int, meta: walktests.WalktestMeta, folder: Path, site_id: str, area_id: str,
                 root: Path | None) -> None:
        self.number = number
        self.samples_name = f"area{number}-samples.json"
        self.file: dict | None = None
        self.scans: list[dict] = []
        self.labels: list[str] = []
        self._closing: dict = {}
        self._snapshot: dict | None = None
        status = meta.area_status.get(area_id)
        _require(status in (None, *walktests.WALKTEST_STATUSES))
        if status != "done":
            self._head = {"area": self._named(site_id, area_id, root),
                          "state": "not_started" if status is None else "aborted"}
            return
        try:
            area_dir = snapshots.safe_child(folder, area_id)
            area = walktests.read_walktest_area_meta(area_dir)
            read = walktests.read_walk_samples(area_dir)
        except ValueError:
            raise PackageRefused(INVALID) from None
        except walktests.BrokenWalktestAreaMeta as exc:
            raise PackageRefused(exc.code) from exc
        except OSError:
            raise PackageRefused("record_unreadable") from None
        if len(read.samples) > MAX_SAMPLES:
            raise PackageRefused(TOO_LARGE)
        held, no_samples = samples_file(read.samples)
        self.file = _only("samples", {**held, "samples": [_only("sample", sample) for sample in held["samples"]]})
        _require(area.ended_by in (None, *walktests.ENDED_BY_VALUES))
        self._head = {
            "area": _place(f"area-{number}", area.area_name),
            "state": "completed",
            "capture_mode": meta.capture_mode,
            "started_at": _time(area.started_at),
            "ended_at": _time(area.ended_at),
            "ended_by": area.ended_by,
            "samples_file": self.samples_name,
            "unread_samples": read.bad_line_count + read.truncated + no_samples,
        }
        code = None
        if meta.environment_scan:
            code = self._read_closing(meta, area, area_dir, (site_id, area_id), root)
        self._closing["closing_code"] = code

    @property
    def samples(self) -> list[dict]:
        return [] if self.file is None else self.file["samples"]

    def _named(self, site_id: str, area_id: str, root: Path | None) -> dict:
        """An area nothing was recorded in: its name is in its own record, and
        not known when that is gone."""
        try:
            name = snapshots.read_area(site_id, area_id, root).area_name
        except (snapshots.UnknownSite, snapshots.UnknownArea, snapshots.BrokenAreaMeta):
            return _only("place", {"id": f"area-{self.number}", "name": None})
        return _place(f"area-{self.number}", name)

    def _read_closing(self, meta: walktests.WalktestMeta, area: walktests.WalktestAreaMeta, area_dir: Path,
                      ids: tuple[str, str], root: Path | None) -> str | None:
        """The scans made when the area was done, or the code of why there are none."""
        if area.scan_error_code is not None or area.scan_error is not None:
            return area.scan_error_code if area.scan_error_code in WALKTEST_END_CODES else UNKNOWN
        if meta.capture_mode == "single":
            record = _scan_file(area_dir / "scan_00.json")
            if isinstance(record, str):
                return record
            self._hold([record])
            return None
        if area.snapshot_id is None:
            return UNKNOWN
        found = _closing_snapshot(*ids, area.snapshot_id, root)
        if isinstance(found, str):
            return found
        self._snapshot, records = found
        self._hold(records)
        return None

    def _hold(self, records: list[dict]) -> None:
        self.scans = records
        self.labels = [f"area{self.number}-{label}" for label in _labels(range(len(records)))]

    def line(self, names: list[str]) -> dict:
        """What the manifest says of it; ``names``: the files of its scans."""
        if self.file is None:
            return _only("walked area", self._head)
        snapshot = self._snapshot
        return _only("walked area", {
            **self._head,
            "closing_scan_file": names[0] if names and snapshot is None else None,
            "closing_snapshot": None if snapshot is None else _only(
                "closing snapshot", {**snapshot, "scan_files": names}),
            **self._closing})


def _scan_file(path: Path) -> dict | str:
    """The one closing scan of an area, or the code of why it cannot be carried."""
    try:
        record = _scan_record(read_record(jsontext.loads(path.read_text(encoding="utf-8"))).result)
    except FileNotFoundError:
        return "record_missing"
    except OSError:
        return "record_unreadable"
    except (UnsupportedSchemaVersion, SchemaFromNewerGlimta):
        return "record_schema"
    except (ScanRecordError, ValueError):  # ValueError: not JSON, or not UTF-8
        return INVALID
    return INVALID if record is None else record


def _closing_snapshot(site_id: str, area_id: str, snapshot_id: str, root: Path | None) -> tuple[dict, list[dict]] | str:
    """What a closing snapshot says of itself and its scans, or the code of why
    it cannot be carried: like a snapshot's own package, it is whole or not there."""
    try:
        folder = snapshots.snapshot_path(site_id, area_id, snapshot_id, root)
    except (snapshots.UnknownSite, snapshots.UnknownArea):
        folder = None
    if folder is None:
        return "record_missing"
    try:
        meta = snapshots.read_snapshot_meta(folder)
    except snapshots.BrokenSnapshotMeta as exc:
        return exc.code if exc.code in UNREAD_CODES else INVALID
    times = _utc(meta.started_at), _utc(meta.ended_at)
    if (meta.status != "done" or None in times or not snapshots.snapshot_is_readable(meta.formats)
            or not _count(meta.warmup_scans) or not _count(meta.scan_count)):
        return INVALID
    _check_scan_count(meta.warmup_scans + meta.scan_count)
    scans = read_snapshot_scans(folder, meta.warmup_scans, meta.scan_count)
    if isinstance(scans, SnapshotUnreadable):
        return {"file_missing": "record_missing", "file_unreadable": "record_unreadable",
                "schema_unsupported": "record_schema"}.get(scans.code, INVALID)
    records = [_scan_record(scan) for scan in scans]
    if not records or None in records:
        return INVALID
    return {"started_at": times[0], "ended_at": times[1], "warmup_scans": meta.warmup_scans}, records


# --- a scan ------------------------------------------------------------------


def _scan_record(scan: ScanResult) -> dict | None:
    """A stored scan as a package carries it, but for the times since the
    machine started (_rebase). None: its own time is no time, so it is not a
    scan another program can read. An optional text beyond its bound is not
    known."""
    if len(scan.networks) > IMPORT_MAX_NETWORKS:
        raise PackageRefused(TOO_LARGE)
    scanned_at = _utc(scan.scanned_at)
    if scanned_at is None:
        return None
    record = scan.to_record()
    if not fits_import(record):
        try:
            record = read_record(without_long_texts(record)).result.to_record()
        except ScanRecordError:
            return None
    record["scanned_at"] = scanned_at
    if "source" in record:
        record["source"] = source_kind(record["source"])
    record["networks"] = [_network(network) for network in record["networks"]]
    return _only("scan", record)


def _network(network: dict) -> dict:
    carried = _only("network", network)
    if carried.get("generation_basis") is not None:
        carried["generation_basis"] = _only("generation basis", carried["generation_basis"])
    return carried


def _rebase(records: list[dict]) -> None:
    """Count last_seen_boottime_s from the earliest hearing in the package,
    one zero for all its scans: the order and the differences stay, and how
    long the machine had been running goes."""
    heard = [bss for record in records for bss in record["networks"] if "last_seen_boottime_s" in bss]
    zero = min((bss["last_seen_boottime_s"] for bss in heard), default=0)
    for network in heard:
        network["last_seen_boottime_s"] = round(network["last_seen_boottime_s"] - zero, 6)


def _heard_basis(records: list[dict]) -> str | None:
    """Whether last_seen_boottime_s is of the hearing or of the delivery, for
    all scans alike; None: not known, or there is none."""
    if not any("last_seen_boottime_s" in network for record in records for network in record["networks"]):
        return None
    kinds = {record.get("source") for record in records}
    if kinds <= set(HEARD_TIME_KINDS):
        return "heard"
    return "delivered" if kinds == {SOURCE_KIND_ANDROID} else None


# --- the files ---------------------------------------------------------------


def _check_scan_count(count: int) -> None:
    """Asked before a file is opened: a damaged record can promise any number."""
    if count + 1 > MAX_FILES:
        raise PackageRefused(TOO_LARGE)


def _json(value: dict) -> bytes:
    raw = (json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    if len(raw) > MAX_FILE_BYTES:
        raise PackageRefused(TOO_LARGE)
    return raw


def _stamp(moment: str) -> str:
    return f"{datetime.fromisoformat(moment):%Y%m%dT%H%M%SZ}"


def _labels(numbers) -> list[str]:
    return [f"scan-{number:02d}" for number in numbers]


def _stated(files: list[tuple[str, bytes]]) -> list[dict]:
    return [_only("file", {"name": name, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
            for name, raw in files]


def _scan_files(records: list[dict], labels: list[str]) -> list[tuple[str, bytes]]:
    """Each scan's file: named by its label and its time, in the order given."""
    if sum(len(scanned["networks"]) for scanned in records) > MAX_RECORDS:
        raise PackageRefused(TOO_LARGE)
    _rebase(records)
    files, total = [], 0
    for label, record in zip(labels, records, strict=True):
        raw = _json(record)
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            raise PackageRefused(TOO_LARGE)
        files.append((f"{label}-{_stamp(record['scanned_at'])}.json", raw))
    return files


def _package(kind: str, started: str, files: list[tuple[str, bytes]], manifest: dict) -> Package:
    if len(files) + 1 > MAX_FILES:
        raise PackageRefused(TOO_LARGE)
    head = _json(_only(kind, manifest))
    if len(head) + sum(len(raw) for _name, raw in files) > MAX_TOTAL_BYTES:
        raise PackageRefused(TOO_LARGE)
    return Package(f"glimta-{kind}-{_stamp(started)}.zip", _zip([("manifest.json", head), *files]))


def _zip(files: list[tuple[str, bytes]]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as package:
        for name, raw in files:
            entry = zipfile.ZipInfo(name, _ZIP_DATE)
            # Both differ between systems when they are not said.
            entry.create_system = 3
            entry.external_attr = 0o644 << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            package.writestr(entry, raw, compresslevel=6)
            if out.tell() > MAX_PACKAGE_BYTES:
                raise PackageRefused(TOO_LARGE)
    data = out.getvalue()
    if len(data) > MAX_PACKAGE_BYTES:
        raise PackageRefused(TOO_LARGE)
    return data
