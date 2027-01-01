"""A package - or the single JSON file of a snapshot - read and checked, with
nothing stored.

The bytes are somebody else's, so nothing in them is believed before it was
checked, and the limits hold while the bytes are read: what a file unpacks to
is counted as it comes out, whatever the zip's own headers say. The zip's
directory is read here, not by ``zipfile``, which would build all of it before
anything could be asked. Everything stays in memory, and a name from a package
is only ever compared with other names of it.

``read_package`` returns a ``ReadPackage`` or raises ``PackageUnreadable`` with
one code of ``REFUSALS``. What a package holds beside what could be read - a
broken scan, an item of a kind from a later version, a key nobody here knows -
is left out and named, never guessed. Each scan goes through the checks of the
history import (glimta.core.scan_import).

glimta.core.package is the writer.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import zlib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime

from glimta.core import jsontext
from glimta.core.models import ScanResult
from glimta.core.package_samples import MAX_SAMPLES, ReadSamples, is_samples_file, read_samples
from glimta.core.scan_import import check_scan
from glimta.core.scan_schema import (
    IMPORT_MAX_NETWORKS,
    IMPORT_MAX_TEXT,
    SUPPORTED_PLATFORMS,
    ScanRecordError,
    SchemaFromNewerGlimta,
    UnsupportedSchemaVersion,
    unknown_fields,
)
from glimta.core.walktests import CAPTURE_MODES, ENDED_BY_VALUES, WalkSample

BUNDLE_VERSION = 1

# The limits of what is read. The writer's are narrower.
MIB = 1024 * 1024
MAX_PACKAGE_BYTES = 25 * MIB
MAX_FILES = 512            # the manifest included
MAX_FILE_BYTES = 8 * MIB   # unpacked
MAX_TOTAL_BYTES = 64 * MIB
MAX_SCANS = 512
MAX_RECORDS = 50_000       # networks, over all scans
MAX_AREAS = 100
MAX_ALL_SAMPLES = 50_000   # over all areas; in one file: package_samples.MAX_SAMPLES
MAX_TIME_TEXT = 64
MAX_INTERVAL_S = 86_400
MAX_TURNS = 100_000
MAX_AREA_CAP_S = 1_000_000_000
#: How many different unknown keys are named; more are ignored without a name.
MAX_NAMED_KEYS = 100

FILE_TOO_LARGE = "package_file_too_large"      # more than MAX_PACKAGE_BYTES; a single JSON file: MAX_FILE_BYTES
NOT_JSON = "package_not_json"                  # no zip, and not JSON either
NOT_A_PACKAGE = "package_not_a_package"        # JSON, but nothing that says what kind of package it is
DAMAGED = "package_damaged"                    # the zip cannot be read, or holds other bytes than it says
OVER_LIMIT = "package_over_limit"              # more files, bytes, scans or networks than a package may have
ENCRYPTED = "package_encrypted"
NOT_ALLOWED = "package_entry_not_allowed"      # a file name, a name twice, a compression, a zip in the zip
MANIFEST = "package_manifest_invalid"          # missing, not JSON, or not what its kind has to say
KIND_UNKNOWN = "package_kind_unknown"
NEWER = "package_from_newer_version"
FILES_DIFFER = "package_files_differ"          # other files, sizes or hashes than the manifest says
NO_SCAN = "package_no_readable_scan"

#: Every code a package is refused with.
REFUSALS = (FILE_TOO_LARGE, NOT_JSON, NOT_A_PACKAGE, DAMAGED, OVER_LIMIT, ENCRYPTED, NOT_ALLOWED, MANIFEST,
            KIND_UNKNOWN, NEWER, FILES_DIFFER, NO_SCAN)
#: Why an item of a collection is left out while the others are read.
ITEM_LEFT_OUT = (MANIFEST, KIND_UNKNOWN, NEWER, NO_SCAN)
#: Why a scan is left out: words of record_codes.RECORD_CODES, and one more.
SCAN_NOT_JSON = "record_not_json"
SCAN_SCHEMA = "record_schema"
SCAN_INVALID = "record_invalid"
SCAN_TOO_LARGE = "record_too_large"
SCAN_LEFT_OUT = (SCAN_NOT_JSON, SCAN_SCHEMA, SCAN_INVALID, SCAN_TOO_LARGE)

UNKNOWN = "unknown"
_STATES = ("completed", "stopped", "aborted", "interrupted")
_END_CODES = ("scan_failed", "scan_in_progress", "write_denied", "disk_full", "write_failed", "internal_error")
_SKIP_CODES = ("scan_in_progress", "scan_failed")
_UNREAD_CODES = ("record_missing", "record_unreadable", "record_schema", "record_invalid")
_HEARD = ("heard", "delivered")
_WALKTEST_END_CODES = (*_END_CODES, "not_authorised", "interface_lost")
#: An area of the last has nothing but its name; an aborted one may have more.
_AREA_STATES = ("completed", "aborted", "not_started")
_NOT_WALKED = "not_started"
#: What an area that was completed need not say: then it is not known.
_AREA_MAY_SAY = {"ended_by", "samples_file"}
#: The same for a walk-test.
_WALKTEST_MAY_SAY = {"last_heard_basis", "area_cap_s", "sample_interval_s"}

#: The kinds that stand alone and in a collection.
_ITEMS = ("snapshot", "session", "walktest")
#: The keys each object of a manifest is known to have.
_KNOWN = {
    "snapshot": {"kind", "bundle_version", "source_platform", "meta", "scan_files", "scans"},
    "session": {"kind", "bundle_version", "source_platform", "meta", "scan_files"},
    "walktest": {"kind", "bundle_version", "source_platform", "meta"},
    "collection": {"kind", "bundle_version", "items"},
    "top": {"files", "producer", "masked"},
    "snapshot meta": {"site", "area", "started_at", "ended_at", "warmup_scans", "last_heard_basis"},
    "session meta": {"started_at", "ended_at", "interval_s", "state", "end_code", "planned_turns", "recorded_scans",
                     "skipped_turns", "unread_scans", "last_heard_basis"},
    "walktest meta": {"site", "started_at", "ended_at", "state", "end_code", "area_cap_s", "sample_interval_s",
                      "last_heard_basis", "areas"},
    "walked area": {"area", "state", "capture_mode", "started_at", "ended_at", "ended_by", "samples_file",
                    "unread_samples", "closing_scan_file", "closing_snapshot", "closing_code"},
    "closing snapshot": {"started_at", "ended_at", "warmup_scans", "scan_files"},
    "place": {"id", "name"},
    "skipped turn": {"turn", "at", "code"},
    "unread scan": {"scan", "code"},
    "file": {"name", "size", "sha256"},
}

_ZIP_FILE, _ZIP_EMPTY = b"PK\x03\x04", b"PK\x05\x06"
_END = struct.Struct("<4s4H2LH")
_ENTRY = struct.Struct("<4s6H3L5H2L")
_LOCAL = struct.Struct("<4s5H3L2H")
_SIZES = struct.Struct("<3L")
_SIZES_MARK = b"PK\x07\x08"
#: Encrypted, strongly encrypted, a directory with masked values.
_ENCRYPTED_FLAGS = 0x0001 | 0x0040 | 0x2000
_SIZES_FOLLOW = 0x0008
_NAME = re.compile(rb"(?!\.)[\x20-\x2e\x30-\x5b\x5d-\x7e]{1,95}\.json")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MADE_UP = "02:4d:4b:"


class PackageUnreadable(Exception):
    """This is no package that can be read. Data, not a sentence: ``code``."""

    fields = ("code",)

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class LeftOutScan:
    number: int  # as PackagedItem.numbers
    code: str


@dataclass(frozen=True)
class LeftOutItem:
    position: int  # in the collection, from 0
    kind: str | None  # as the package calls it; None when that is no usable word
    code: str


@dataclass(frozen=True)
class Place:
    id: str
    name: str


@dataclass(frozen=True)
class SnapshotFacts:
    site: Place
    area: Place | None
    started_at: str
    ended_at: str
    warmup_scans: int
    last_heard_basis: str | None


@dataclass(frozen=True)
class PackagedSkip:
    turn: int
    at: str
    code: str


@dataclass(frozen=True)
class SessionFacts:
    started_at: str
    ended_at: str | None
    interval_s: int | float
    state: str
    end_code: str | None
    planned_turns: int | None
    recorded_scans: int
    skipped_turns: tuple[PackagedSkip, ...]
    #: What the writer could not read itself.
    unread_scans: tuple[LeftOutScan, ...]
    last_heard_basis: str | None


@dataclass(frozen=True)
class AreaFacts:
    """One area of a walk-test. ``name`` and ``state`` alone where nothing was
    recorded. Where the area was not completed any of it may be None, not
    known. ``samples_code`` is a word of SCAN_LEFT_OUT: why this reader has no
    samples of it although the package names them. ``sampled``: they were read,
    also when there are none. ``unread_samples``: those the writer could not
    read and those this reader left out."""

    name: str | None
    state: str
    capture_mode: str | None = None
    started_at: str | None = None
    ended_at: str | None = None
    ended_by: str | None = None
    samples: tuple[WalkSample, ...] = ()
    samples_code: str | None = None
    sampled: bool = False
    unread_samples: int = 0
    #: Its closing scans, as PackagedItem.numbers, those left out included.
    closing: tuple[int, ...] = ()
    warmup_scans: int = 0
    closing_code: str | None = None


@dataclass(frozen=True)
class WalktestFacts:
    site: Place
    started_at: str
    ended_at: str | None
    state: str
    end_code: str | None
    area_cap_s: int | float | None
    sample_interval_s: int | float | None
    areas: tuple[AreaFacts, ...]
    last_heard_basis: str | None


@dataclass(frozen=True)
class PackagedItem:
    """One snapshot, session or walk-test. ``numbers`` goes with ``scans``: in a
    session the number of the recorded scan, from 1; in a snapshot the place in
    the list as written, from 0, so that one below ``warmup_scans`` is a warm-up
    scan although another was left out; in a walk-test the place among the
    closing scans of all its areas, from 1.

    ``digest`` tells the same item from another one: a SHA-256 over what the
    file says of it, as values - its kind, version, platform and ``meta``, and
    every scan and samples file, read or not. How it was packed is not in it (the names of the
    files, their compression, the other items, the program that wrote it), nor
    anything this build adds, so a later build finds the same digest."""

    kind: str
    source_platform: str
    facts: SnapshotFacts | SessionFacts | WalktestFacts
    scans: tuple[ScanResult, ...]
    numbers: tuple[int, ...]
    left_out: tuple[LeftOutScan, ...]
    digest: str


@dataclass(frozen=True)
class ReadPackage:
    """``says_masked``: the package says that names and addresses were
    replaced. ``masked``: it says so, and every address has the form that made
    up ones have. ``unknown_keys`` are the writer's own words, bounded in
    length and number."""

    kind: str
    items: tuple[PackagedItem, ...]
    left_out: tuple[LeftOutItem, ...]
    says_masked: bool
    masked: bool
    producer: str | None
    unknown_keys: tuple[str, ...]


def _need(true: object, code: str) -> None:
    if not true:
        raise PackageUnreadable(code)


def is_zip(start: bytes) -> bool:
    """Whether a file is a zip, by its first four bytes."""
    return start[:4] in (_ZIP_FILE, _ZIP_EMPTY)


def read_package(raw: bytes) -> ReadPackage:
    """Raises PackageUnreadable, and nothing else."""
    _need(len(raw) <= MAX_PACKAGE_BYTES, FILE_TOO_LARGE)
    if is_zip(raw):
        return _read_zip(raw)
    # One JSON file, bounded as any file of a zip is.
    _need(len(raw) <= MAX_FILE_BYTES, FILE_TOO_LARGE)
    try:
        manifest = _json(raw)
    except ValueError:
        raise PackageUnreadable(NOT_JSON) from None
    _need(isinstance(manifest, dict) and "kind" in manifest, NOT_A_PACKAGE)
    return _Reading(manifest, None).result()


def _canonical(value: object) -> bytes:
    """A parsed value as the same bytes, however it was written."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _json(raw: bytes) -> object:
    """ValueError when it is not JSON in UTF-8, or JSON nothing can be done
    with (jsontext). Another encoding is not guessed, as jsontext would."""
    return jsontext.loads(raw.decode("utf-8"))


# --- the zip -------------------------------------------------------------------


@dataclass(frozen=True)
class _Entry:
    name: str
    deflated: bool
    data: memoryview  # as it stands in the zip
    size: int
    crc: int

    def unpack(self, limit: int) -> bytes:
        """The file, or a refusal as soon as more than `limit` bytes came out."""
        if not self.deflated:
            _need(len(self.data) <= limit, OVER_LIMIT)
            data = bytes(self.data)
        else:
            inflate = zlib.decompressobj(-zlib.MAX_WBITS)
            try:
                data = inflate.decompress(self.data, limit + 1)
            except zlib.error:
                raise PackageUnreadable(DAMAGED) from None
            _need(len(data) <= limit, OVER_LIMIT)
            _need(inflate.eof and not inflate.unused_data, DAMAGED)
        _need(len(data) == self.size and zlib.crc32(data) == self.crc, DAMAGED)
        return data


def _read_zip(raw: bytes) -> ReadPackage:
    entries = _entries(raw)
    # Everything is unpacked once, and dropped again, before a scan is looked
    # at: a damaged package is refused early, and never held as a whole.
    stated: dict[str, tuple[int, str]] = {}
    total = 0
    for name, entry in entries.items():
        data = entry.unpack(min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total))
        _need(not is_zip(data), NOT_ALLOWED)
        total += len(data)
        stated[name] = (len(data), hashlib.sha256(data).hexdigest())
        del data  # not beside the next one
    head = entries.pop("manifest.json", None)
    _need(head is not None, MANIFEST)
    try:
        manifest = _json(head.unpack(MAX_FILE_BYTES))
    except ValueError:
        raise PackageUnreadable(MANIFEST) from None
    _need(isinstance(manifest, dict), MANIFEST)
    del stated["manifest.json"]
    return _Reading(manifest, _Files(entries, stated)).result()


def _entries(raw: bytes) -> dict[str, _Entry]:
    """The files of the zip by name, nothing unpacked yet."""
    view = memoryview(raw)
    end = _end_record(raw)
    _, disk, first_disk, on_disk, count, size, start, _ = _END.unpack_from(raw, end)
    _need(disk == first_disk == 0 and on_disk == count and start + size == end, DAMAGED)
    _need(count <= MAX_FILES, OVER_LIMIT)
    entries: dict[str, _Entry] = {}
    seen: set[str] = set()
    at = start
    for _ in range(count):
        _need(at + _ENTRY.size <= end, DAMAGED)
        (mark, _made_by, _needs, flags, method, _t, _d, crc, packed, unpacked, name_length, extra, comment, _disk,
         _attributes, _more_attributes, local) = _ENTRY.unpack_from(raw, at)
        _need(mark == b"PK\x01\x02", DAMAGED)
        name_at = at + _ENTRY.size
        at = name_at + name_length + extra + comment
        _need(at <= end, DAMAGED)
        name = raw[name_at:name_at + name_length]
        _need(not flags & _ENCRYPTED_FLAGS, ENCRYPTED)
        _need(method in (0, zlib.DEFLATED) and _NAME.fullmatch(name), NOT_ALLOWED)
        _need(name.lower() not in seen, NOT_ALLOWED)
        seen.add(name.lower())
        data = _data_at(raw, local, name, flags, method, (crc, packed, unpacked), start)
        entries[name.decode("ascii")] = _Entry(
            name.decode("ascii"), method != 0, view[data:data + packed], unpacked, crc)
    _need(at == end, DAMAGED)
    return entries


def _end_record(raw: bytes) -> int:
    """Where the zip's end record stands: the last one whose comment ends with
    the file."""
    lowest = max(0, len(raw) - _END.size - 0xFFFF)
    at = raw.rfind(_ZIP_EMPTY, lowest)
    while at >= 0:
        if at + _END.size <= len(raw) and at + _END.size + _END.unpack_from(raw, at)[-1] == len(raw):
            return at
        at = raw.rfind(_ZIP_EMPTY, lowest, at + 3)
    raise PackageUnreadable(DAMAGED)


def _data_at(raw: bytes, local: int, name: bytes, flags: int, method: int, sizes: tuple, directory: int) -> int:
    """Where an entry's bytes begin. Its own header has to say what the
    directory says: two readers would else see two packages. A writer that
    could not go back (_SIZES_FOLLOW; java.util.zip always) left zeros there
    and said the checksum and the sizes after the bytes: then that is asked."""
    _need(local + _LOCAL.size <= directory, DAMAGED)
    mark, _needs, own_flags, own_method, _t, _d, crc, packed, unpacked, name_length, extra = _LOCAL.unpack_from(
        raw, local)
    _need(mark == _ZIP_FILE, DAMAGED)
    _need(not own_flags & _ENCRYPTED_FLAGS, ENCRYPTED)
    name_at = local + _LOCAL.size
    data = name_at + name_length + extra
    _need(own_method == method and (own_flags ^ flags) & _SIZES_FOLLOW == 0
          and raw[name_at:name_at + name_length] == name and data + sizes[1] <= directory, DAMAGED)
    if flags & _SIZES_FOLLOW:
        _need(all(said in (0, known) for said, known in zip((crc, packed, unpacked), sizes, strict=True)), DAMAGED)
        # Its mark is optional, and a checksum may look like one.
        after, right = raw[data + sizes[1]:min(data + sizes[1] + 16, directory)], _SIZES.pack(*sizes)
        _need(after == _SIZES_MARK + right or after[:_SIZES.size] == right, DAMAGED)
    else:
        _need((crc, packed, unpacked) == sizes, DAMAGED)
    return data


@dataclass(frozen=True)
class _Files:
    """The files beside the manifest, with the size and the hash each has."""

    entries: dict[str, _Entry]
    found: dict[str, tuple[int, str]]


# --- the manifest --------------------------------------------------------------


class _ItemLeftOut(Exception):
    """This item cannot be read. In a collection the others still can."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _have(true: object) -> None:
    if not true:
        raise _ItemLeftOut(MANIFEST)


def _whole(value: object, low: int, high: float = float("inf")) -> bool:
    return type(value) is int and low <= value <= high


def is_time(value: object) -> bool:
    if not isinstance(value, str) or len(value) > MAX_TIME_TEXT:
        return False
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def _time(value: object) -> str:
    _have(is_time(value))
    return value


def _word(value: object, words: tuple[str, ...]) -> str:
    """A value of a closed list; another word is "unknown"."""
    _have(isinstance(value, str))
    return value if value in words else UNKNOWN


def _version_code(manifest: dict, kinds: tuple[str, ...]) -> str | None:
    kind, number = manifest.get("kind"), manifest.get("bundle_version")
    if not isinstance(kind, str):
        return MANIFEST
    if kind not in kinds:
        return KIND_UNKNOWN
    if not _whole(number, 1):
        return MANIFEST
    return NEWER if number > BUNDLE_VERSION else None


@dataclass(frozen=True)
class _Shape:
    """An item whose manifest is in order; its scans are not read yet."""

    kind: str
    source_platform: str
    facts: SnapshotFacts | SessionFacts | WalktestFacts
    listed: list  # file names, or in a single file the scans themselves
    numbers: tuple[int, ...]
    said: hashlib._Hash  # of what the manifest says; the scans follow (PackagedItem.digest)
    #: Of a walk-test: the samples file of each area, None where there is none.
    samples: tuple[str | None, ...] = ()

    @property
    def files(self) -> list:
        return [*self.listed, *(name for name in self.samples if name is not None)]


class _Reading:
    """One package being read: what was named and counted on the way."""

    def __init__(self, manifest: dict, files: _Files | None) -> None:
        self.manifest = manifest
        self.files = files
        self.records = 0
        self.samples = 0
        self.all_made_up = True
        self.unknown: dict[str, None] = {}

    def result(self) -> ReadPackage:
        manifest = self.manifest
        code = _version_code(manifest, (*_ITEMS, "collection"))
        _need(code is None, code or MANIFEST)
        kind = manifest["kind"]
        self._name_unknown(manifest, kind, "", also="top")
        shapes, left_out = self._shapes(kind)
        self._check_files(shapes, optional=kind == "snapshot")
        _need(sum(len(formed.listed) for _, formed in shapes) <= MAX_SCANS, OVER_LIMIT)
        items = []
        for position, shape in shapes:
            item = self._read_item(shape)
            if item.scans or shape.samples and any(area.samples for area in item.facts.areas):
                items.append(item)
            else:
                left_out.append(LeftOutItem(position, shape.kind, NO_SCAN))
        left_out.sort(key=lambda item: item.position)
        if not items:
            raise PackageUnreadable(left_out[0].code)
        says_masked = manifest.get("masked") is True
        producer = manifest.get("producer")
        return ReadPackage(
            kind=kind, items=tuple(items), left_out=tuple(left_out),
            says_masked=says_masked, masked=says_masked and self.all_made_up,
            producer=producer if isinstance(producer, str) and len(producer) <= IMPORT_MAX_TEXT else None,
            unknown_keys=tuple(self.unknown))

    def _shapes(self, kind: str) -> tuple[list[tuple[int, _Shape]], list[LeftOutItem]]:
        if kind != "collection":
            try:
                return [(0, self._shape(self.manifest))], []
            except _ItemLeftOut as exc:
                raise PackageUnreadable(exc.code) from None
        items = self.manifest.get("items")
        _need(self.files is not None and isinstance(items, list) and items
              and all(isinstance(one_item, dict) for one_item in items), MANIFEST)
        # Each item needs a file of its own, so more of them cannot be a package.
        _need(len(items) <= MAX_SCANS, OVER_LIMIT)
        _need(not any(one_item.get("kind") == "collection" for one_item in items), MANIFEST)
        shapes, left_out = [], []
        for position, item in enumerate(items):
            code = _version_code(item, _ITEMS)
            if code is None:
                self._name_unknown(item, item["kind"], "items.")
                try:
                    shapes.append((position, self._shape(item)))
                    continue
                except _ItemLeftOut as exc:
                    code = exc.code
            called = item.get("kind")
            usable = isinstance(called, str) and len(called) <= IMPORT_MAX_TEXT
            left_out.append(LeftOutItem(position, called if usable else None, code))
        return shapes, left_out

    def _shape(self, item: dict) -> _Shape:
        kind, meta, platform = item["kind"], item.get("meta"), item.get("source_platform")
        _have(isinstance(meta, dict) and platform in SUPPORTED_PLATFORMS)
        if kind == "walktest":
            return self._walktest_shape(item, meta)
        if self.files is None:
            _have(kind == "snapshot" and "scan_files" not in item and "files" not in item)
            listed = item.get("scans")
            _have(isinstance(listed, list) and listed)
        else:
            _have("scans" not in item)
            listed = item.get("scan_files")
            _have(isinstance(listed, list) and listed and all(isinstance(name, str) for name in listed))
        self._name_unknown(meta, f"{kind} meta", "meta.")
        if kind == "snapshot":
            facts = self._snapshot(meta, len(listed))
            numbers = tuple(range(len(listed)))
        else:
            facts = self._session(meta, len(listed))
            unread = {scan.number for scan in facts.unread_scans}
            numbers = tuple(n for n in range(1, facts.recorded_scans + 1) if n not in unread)
        said = hashlib.sha256(_canonical([kind, item["bundle_version"], platform, meta]))
        return _Shape(kind, platform, facts, listed, numbers, said)

    def _snapshot(self, meta: dict, listed: int) -> SnapshotFacts:
        _have(_whole(meta.get("warmup_scans"), 0, listed))
        return SnapshotFacts(
            site=self._place(meta.get("site")),
            area=self._place(meta["area"]) if "area" in meta else None,
            started_at=_time(meta.get("started_at")), ended_at=_time(meta.get("ended_at")),
            warmup_scans=meta["warmup_scans"], last_heard_basis=_basis(meta))

    def _session(self, meta: dict, listed: int) -> SessionFacts:
        _have(_KNOWN["session meta"] - {"last_heard_basis"} <= meta.keys())
        state, end_code, ended_at = _end(meta, _END_CODES)
        interval = meta["interval_s"]
        _have(is_seconds(interval, MAX_INTERVAL_S))
        recorded, planned = meta["recorded_scans"], meta["planned_turns"]
        skipped, unread = meta["skipped_turns"], meta["unread_scans"]
        _have(isinstance(skipped, list) and isinstance(unread, list)
              and _whole(recorded, 0) and recorded == listed + len(unread))
        _have(planned is None or _whole(planned, 1, MAX_TURNS) and recorded + len(skipped) <= planned)
        turns = tuple(self._skip(turn) for turn in skipped)
        scans = tuple(self._unread(scan) for scan in unread)
        _numbered((turn.turn for turn in turns), recorded + len(turns))
        _numbered((scan.number for scan in scans), recorded)
        return SessionFacts(
            started_at=_time(meta["started_at"]), ended_at=ended_at, interval_s=interval, state=state,
            end_code=end_code, planned_turns=planned, recorded_scans=recorded,
            skipped_turns=turns, unread_scans=scans, last_heard_basis=_basis(meta))

    def _walktest_shape(self, item: dict, meta: dict) -> _Shape:
        """Its scans and its samples files are named in its areas."""
        _have(self.files is not None and not item.keys() & {"scans", "scan_files"})
        self._name_unknown(meta, "walktest meta", "meta.")
        _have(_KNOWN["walktest meta"] - _WALKTEST_MAY_SAY <= meta.keys())
        state, end_code, ended_at = _end(meta, _WALKTEST_END_CODES)
        cap, interval, walked = meta.get("area_cap_s"), meta.get("sample_interval_s"), meta["areas"]
        _have(cap is None or is_seconds(cap, MAX_AREA_CAP_S))
        _have(isinstance(walked, list) and walked and all(isinstance(area, dict) for area in walked))
        _need(len(walked) <= MAX_AREAS, OVER_LIMIT)
        listed: list[str] = []
        areas, samples = zip(*(self._area(area, listed) for area in walked), strict=True)
        facts = WalktestFacts(
            site=self._place(meta["site"]), started_at=_time(meta["started_at"]), ended_at=ended_at, state=state,
            end_code=end_code, area_cap_s=cap,
            # Only what the times of the samples are looked at with: they say the rest.
            sample_interval_s=interval if is_seconds(interval, MAX_INTERVAL_S) else None,
            areas=areas, last_heard_basis=_basis(meta))
        # The names of the files are no part of what it says; what is in them follows.
        said = hashlib.sha256(_canonical([item["kind"], item["bundle_version"], item["source_platform"],
                                          {**meta, "areas": [_unnamed(area) for area in walked]}]))
        return _Shape("walktest", item["source_platform"], facts, listed, tuple(range(1, len(listed) + 1)), said,
                      samples)

    def _area(self, area: dict, listed: list[str]) -> tuple[AreaFacts, str | None]:
        """An area, its samples not read yet, and the name of their file. The
        names of its scans go to the end of ``listed``."""
        self._name_unknown(area, "walked area", "meta.areas.")
        state = _word(area.get("state"), _AREA_STATES)
        whole = state == "completed"
        place = area.get("area")
        if not whole and isinstance(place, dict) and place.get("name", "") is None:
            _have(isinstance(place.get("id"), str))
            name = None
        else:
            name = self._place(place).name
        sampled, one, many = (area.get(key) for key in ("samples_file", "closing_scan_file", "closing_snapshot"))
        if state == _NOT_WALKED or not whole and sampled is one is many is None:
            return AreaFacts(name, state), None
        _have(not whole or _KNOWN["walked area"] - _AREA_MAY_SAY <= area.keys())
        # An area without samples is one for what was heard at its end.
        _have(isinstance(sampled, str) or sampled is None and (one is not None or many is not None))
        _have(one is None or many is None and isinstance(one, str))
        mode, by, code, unread = (area.get(key) for key in ("capture_mode", "ended_by", "closing_code", "unread_samples"))
        closed_with = "single" if one is not None else "snapshot" if many is not None else None
        if mode is not None or whole:
            mode = _word(mode, CAPTURE_MODES)
        # A word nobody here knows: what is there says how it was closed.
        mode = closed_with if mode in (None, UNKNOWN) else mode
        _have(closed_with in (None, mode))
        _have(_whole(unread, 0, 2**53) or unread is None and not whole)
        names, warmup = [] if one is None else [one], 0
        if many is not None:
            _have(isinstance(many, dict))
            self._name_unknown(many, "closing snapshot", "meta.areas.closing_snapshot.")
            names, warmup = many.get("scan_files"), many.get("warmup_scans")
            _have(isinstance(names, list) and names and all(isinstance(one_name, str) for one_name in names))
            _have(_whole(warmup, 0, len(names)) and is_time(many.get("started_at")) and is_time(many.get("ended_at")))
        if code is not None:
            _have(not names)
            code = _word(code, (*_WALKTEST_END_CODES, *_UNREAD_CODES))
        began, ended = (None if area.get(key) is None and not whole else _time(area.get(key))
                        for key in ("started_at", "ended_at"))
        first = len(listed) + 1
        listed += names
        return AreaFacts(
            name, state, capture_mode=mode, started_at=began, ended_at=ended,
            ended_by=None if by is None else _word(by, ENDED_BY_VALUES), unread_samples=unread or 0,
            closing=tuple(range(first, first + len(names))), warmup_scans=warmup, closing_code=code,
        ), sampled

    def _place(self, value: object) -> Place:
        _have(isinstance(value, dict) and all(
            isinstance(value.get(key), str) and 0 < len(value[key]) <= IMPORT_MAX_TEXT for key in ("id", "name")))
        self._name_unknown(value, "place", "meta.place.")
        return Place(value["id"], value["name"])

    def _skip(self, value: object) -> PackagedSkip:
        _have(isinstance(value, dict))
        self._name_unknown(value, "skipped turn", "meta.skipped_turns.")
        return PackagedSkip(value.get("turn"), _time(value.get("at")), _word(value.get("code"), _SKIP_CODES))

    def _unread(self, value: object) -> LeftOutScan:
        _have(isinstance(value, dict))
        self._name_unknown(value, "unread scan", "meta.unread_scans.")
        return LeftOutScan(value.get("scan"), _word(value.get("code"), _UNREAD_CODES))

    def _name_unknown(self, holder: dict, what: str, where: str, also: str | None = None) -> None:
        self._name(where + key for key in holder if key not in _KNOWN[what] and (not also or key not in _KNOWN[also]))

    def _name(self, keys: Iterable[str]) -> None:
        for key in keys:
            if len(self.unknown) >= MAX_NAMED_KEYS:
                return
            if len(key) <= IMPORT_MAX_TEXT:
                self.unknown[key] = None

    # --- the files ---

    def _check_files(self, shapes: list[tuple[int, _Shape]], *, optional: bool) -> None:
        """The zip holds exactly the files the manifest names, each used once,
        and each is what the manifest says of it."""
        if self.files is None:
            return
        found = self.files.found
        used = [one_name for _, shape in shapes for one_name in shape.files]
        _need(len(used) == len(set(used)), FILES_DIFFER)
        if "files" not in self.manifest:
            _need(optional, MANIFEST)
            _need(set(used) == found.keys(), FILES_DIFFER)
            return
        stated = self.manifest["files"]
        _need(isinstance(stated, list) and all(isinstance(one_file, dict) for one_file in stated), MANIFEST)
        _need(len(stated) == len(found), FILES_DIFFER)
        named = set()
        for file in stated:
            name, size, digest = file.get("name"), file.get("size"), file.get("sha256")
            _need(isinstance(name, str) and _whole(size, 0) and isinstance(digest, str)
                  and _SHA256.fullmatch(digest), MANIFEST)
            _need(found.get(name) == (size, digest), FILES_DIFFER)
            named.add(name)
            self._name_unknown(file, "file", "files.")
        _need(named == found.keys() and named.issuperset(used), FILES_DIFFER)

    # --- the scans ---

    def _parsed(self, listed: object, said: hashlib._Hash) -> object:
        """What an entry of the list holds: a file of the zip, or itself. It
        goes into ``said`` as well: as bytes when it is no JSON."""
        if self.files is None:
            data = listed
        else:
            raw = self.files.entries[listed].unpack(MAX_FILE_BYTES)
            try:
                data = _json(raw)
            except ValueError:
                said.update(b"\nnot JSON " + hashlib.sha256(raw).digest())
                raise
        said.update(b"\n" + _canonical(data))
        return data

    def _read_item(self, shape: _Shape) -> PackagedItem:
        scans, numbers, left_out = [], [], []
        for number, listed in zip(shape.numbers, shape.listed, strict=True):
            try:
                data = self._parsed(listed, shape.said)
            except ValueError:
                left_out.append(LeftOutScan(number, SCAN_NOT_JSON))
                continue
            result = self._scan(data)
            if isinstance(result, str):
                left_out.append(LeftOutScan(number, result))
            else:
                scans.append(result)
                numbers.append(number)
        facts = shape.facts
        if shape.samples:
            facts = replace(facts, areas=tuple(
                area if name is None else self._walked(area, name, shape.said)
                for area, name in zip(facts.areas, shape.samples, strict=True)))
        return PackagedItem(shape.kind, shape.source_platform, facts, tuple(scans), tuple(numbers),
                            tuple(left_out), shape.said.hexdigest())

    def _walked(self, area: AreaFacts, name: str, said: hashlib._Hash) -> AreaFacts:
        """The area with its samples, or with the code of why there are none."""
        try:
            read = self._samples(self._parsed(name, said))
        except ValueError:
            read = SCAN_NOT_JSON
        if isinstance(read, str):
            return replace(area, samples_code=read)
        return replace(area, samples=read.samples, sampled=True, unread_samples=area.unread_samples + read.left_out)

    def _samples(self, data: object) -> ReadSamples | str:
        if not is_samples_file(data):
            return SCAN_INVALID
        count = len(data["samples"])
        self.samples += count
        _need(count <= MAX_SAMPLES and self.samples <= MAX_ALL_SAMPLES, OVER_LIMIT)
        read = read_samples(data)
        self._name(f"sample.{key}" for key in read.unknown_keys)
        self._made_up(address for sample in read.samples
                      for address in (sample.bssid, sample.mld_address, *sample.link_bssids))
        return read

    def _scan(self, data: object) -> ScanResult | str:
        """A scan, or the code of why it is left out."""
        networks = data.get("networks") if isinstance(data, dict) else None
        if isinstance(networks, list):
            # Both are asked before the networks are looked at one by one.
            if len(networks) > IMPORT_MAX_NETWORKS:
                return SCAN_TOO_LARGE
            self.records += len(networks)
            _need(self.records <= MAX_RECORDS, OVER_LIMIT)
        try:
            result = check_scan(data, kept=False).loaded.result
        except (UnsupportedSchemaVersion, SchemaFromNewerGlimta):
            return SCAN_SCHEMA
        except ScanRecordError:
            return SCAN_INVALID
        if not is_time(result.scanned_at):
            return SCAN_INVALID
        self._name(f"scan.{key}" for key in sorted(unknown_fields(data)))
        self._made_up(address for network in result.networks for address in (network.bssid, network.mld_address))
        return result

    def _made_up(self, addresses: Iterable[str | None]) -> None:
        self.all_made_up = self.all_made_up and all(
            address.startswith(_MADE_UP) for address in addresses if address is not None)


def _end(meta: dict, codes: tuple[str, ...]) -> tuple[str, str | None, str | None]:
    """How a session or a walk-test ended: its state, the code of an abort,
    and when, which one that was interrupted need not say."""
    state, code, ended_at = meta["state"], meta["end_code"], meta["ended_at"]
    _have(isinstance(state, str) and state in _STATES)
    if state == "aborted":
        code = _word(code, codes)
    _have(state == "aborted" or code is None)
    return state, code, None if ended_at is None and state == "interrupted" else _time(ended_at)


def is_seconds(value: object, most: float) -> bool:
    return type(value) in (int, float) and 0 < value <= most


def _unnamed(area: dict) -> dict:
    """What an area says, with whether it names a file in the place of the name."""
    many = area.get("closing_snapshot")
    return {**area, "samples_file": area.get("samples_file") is not None,
            "closing_scan_file": area.get("closing_scan_file") is not None,
            "closing_snapshot": {**many, "scan_files": len(many["scan_files"])}
            if isinstance(many, dict) and isinstance(many.get("scan_files"), list) else many}


def _basis(meta: dict) -> str | None:
    """Optional: a word nobody here knows is "not known"."""
    basis = meta.get("last_heard_basis")
    return basis if isinstance(basis, str) and basis in _HEARD else None


def _numbered(numbers: Iterable[object], highest: int) -> None:
    held = list(numbers)
    _have(all(_whole(number, 1, highest) for number in held) and len(set(held)) == len(held))
