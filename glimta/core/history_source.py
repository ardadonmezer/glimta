"""Reading a saved scan back, by reference, from wherever it lives.

The history viewer opens recordings the recorder wrote, files a user
imported, and files a user pointed at once without keeping. Those are three
storage backings, not three code paths: each is a ``Source`` that turns a
``ScanRef`` into bytes, and one read path (``load_record``) turns the bytes
into a ``ScanResult`` the same way for all of them.

The point of the abstraction is what is NOT here. There is no cloud
storage; adding one means adding a ``Source``, not touching ``load_record``, the
routes, or the viewer. And the path-traversal defence lives on the ONE source
that has paths (``LocalFilesystemSource``, next commit) - an uploaded blob has
no path, and neither will a cloud object.

A ``ScanRef`` is ``<scheme>:<rest>``::

    local:<session>/<nn>    imported:<filename>    manual:<filename>    upload:<id>
    upload:package/<id>/<item>/<number>     a scan of a package that is looked at
    package:<record>/<number>               one of a record stored from a package

``<rest>`` is opaque to everything except the source that owns the scheme.
"""

from __future__ import annotations

import logging
import secrets
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from glimta.core import jsontext
from glimta.core.logline import kind_of, own_name
from glimta.core.package_items import OpenedPackage
from glimta.core.recording import (
    ANON_SUFFIX,
    IMPORTED_DIRNAME,
    MANUAL_DIRNAME,
    BrokenSessionMeta,
    read_session_meta,
)
from glimta.core.run_state import displayed_status
from glimta.core.scan_schema import (
    InvalidScanRecord,
    LoadedRecord,
    SchemaFromNewerGlimta,
    ScanRecordError,
    UnsupportedSchemaVersion,
    read_record,
)

log = logging.getLogger(__name__)

#: How long a view-only upload stays reachable. In memory only - gone on
#: restart - and swept when it is read after it lapses, and by every new
#: upload (one never read again used to stay for the process's life).
UPLOAD_TTL_SECONDS = 15 * 60
#: How many view-only uploads, and how many bytes in all, are held at once.
#: Past either, the oldest go first: a view link older than the newest
#: dozens answers "not found", as an expired one does.
UPLOAD_MAX_ITEMS = 32
UPLOAD_MAX_BYTES = 64 * 1024 * 1024

_SCHEMES = ("local", "imported", "manual", "upload", "package")


class HistoryError(Exception):
    """Base for read-path failures. Carries data, not a sentence - the same
    rule as glimta/core/scanner/errors.py."""

    fields: tuple[str, ...] = ()

    def __str__(self) -> str:
        shown = ", ".join(f"{name}={getattr(self, name)!r}" for name in self.fields)
        return f"{type(self).__name__}({shown})"


class InvalidScanRef(HistoryError):
    """The ref is not ``<known scheme>:<non-empty rest>``."""

    fields = ("ref",)

    def __init__(self, ref: str) -> None:
        self.ref = ref
        super().__init__()


class ScanNotFound(HistoryError):
    """The ref is well formed but nothing is there - a missing file, or an
    upload id that has lapsed or never existed."""

    fields = ("ref",)

    def __init__(self, ref: str) -> None:
        self.ref = ref
        super().__init__()


class InvalidScanPath(HistoryError):
    """A local ref resolves to a path outside the scans root - through ``..``,
    a symlink, or a session name that is really a traversal. Raised by the one
    source that has paths, never by the read path in general."""

    fields = ("ref", "resolved")

    def __init__(self, ref: str, resolved: str) -> None:
        self.ref = ref
        self.resolved = resolved
        super().__init__()


@dataclass(frozen=True)
class ScanRef:
    scheme: str
    rest: str  # opaque; only the source that owns the scheme interprets it

    def __str__(self) -> str:
        return f"{self.scheme}:{self.rest}"

    @classmethod
    def parse(cls, ref: str) -> "ScanRef":
        scheme, sep, rest = ref.partition(":")
        if not sep or scheme not in _SCHEMES or not rest:
            raise InvalidScanRef(ref)
        return cls(scheme, rest)


class Source(ABC):
    """One storage backing. ``schemes`` are the ScanRef schemes it answers for."""

    schemes: tuple[str, ...] = ()

    @abstractmethod
    def read_bytes(self, ref: ScanRef) -> bytes:
        """The raw file for this ref, or raise ``ScanNotFound`` (and, for a
        source with a filesystem, ``InvalidScanPath``)."""

    def path_of(self, ref: ScanRef) -> Path | None:
        """The file behind this ref; None for a source that has no paths."""
        return None


class UploadedBytesSource(Source):
    """View-only uploads: bytes held in memory under an unguessable id for at
    most ``ttl_seconds``. Not listed anywhere; gone when the process ends.

    A package that is looked at is one of them, whatever it holds: its id
    stands behind ``package/``, and a ref of one of its scans goes on with the
    item's place and the scan's number."""

    schemes = ("upload",)

    def __init__(
        self,
        *,
        ttl_seconds: float = UPLOAD_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        max_items: int = UPLOAD_MAX_ITEMS,
        max_bytes: int = UPLOAD_MAX_BYTES,
    ) -> None:
        self._ttl = ttl_seconds
        self._clock = clock
        self._max_items = max_items
        self._max_bytes = max_bytes
        #: Oldest first: a dict keeps insertion order, and eviction pops
        #: from the front.
        self._items: dict[str, tuple[bytes | OpenedPackage, float]] = {}
        self._lock = threading.Lock()

    def put(self, raw: bytes | OpenedPackage) -> str:
        token = ("package/" if isinstance(raw, OpenedPackage) else "") + secrets.token_urlsafe(16)
        with self._lock:
            now = self._clock()
            for key in [k for k, (_raw, expires_at) in self._items.items() if now >= expires_at]:
                del self._items[key]
            self._items[token] = (raw, now + self._ttl)
            total = sum(len(held) for held, _expires_at in self._items.values())
            while len(self._items) > 1 and (len(self._items) > self._max_items or total > self._max_bytes):
                oldest = next(iter(self._items))
                total -= len(self._items.pop(oldest)[0])
        return token

    def _held(self, key: str, ref: ScanRef) -> bytes | OpenedPackage:
        with self._lock:
            entry = self._items.get(key)
            if entry is None:
                raise ScanNotFound(str(ref))
            raw, expires_at = entry
            if self._clock() >= expires_at:
                del self._items[key]
                raise ScanNotFound(str(ref))
            return raw

    def package(self, ref: ScanRef) -> tuple[OpenedPackage, int | None]:
        """The package behind ``upload:package/<id>``, or behind one of its
        items (``.../<item>``): then the item's place too."""
        parts = ref.rest.split("/")
        if parts[0] != "package" or len(parts) not in (2, 3):
            raise ScanNotFound(str(ref))
        held = self._held("/".join(parts[:2]), ref)
        place = _number(parts[2], ref) if len(parts) == 3 else None
        if place is not None and place >= len(held.items):
            raise ScanNotFound(str(ref))
        return held, place

    def read_bytes(self, ref: ScanRef) -> bytes:
        item, _, number = ref.rest.rpartition("/")
        if not item.startswith("package/"):
            held = self._held(ref.rest, ref)
            if isinstance(held, bytes):
                return held
            raise ScanNotFound(str(ref))
        held, place = self.package(ScanRef(ref.scheme, item))
        raw = None if place is None else held.items[place].scan(_number(number, ref))
        if raw is None:
            raise ScanNotFound(str(ref))
        return raw


def _number(text: str, ref: ScanRef) -> int:
    """A place or a number in a ref: a few plain digits, or nothing is there."""
    if not (text.isascii() and text.isdigit() and len(text) <= 6):
        raise ScanNotFound(str(ref))
    return int(text)


class LocalFilesystemSource(Source):
    """Recordings, manual scans and imported files under the scans root.

    Every ref is resolved to an absolute path and checked to be under the
    resolved root before it is opened. ``Path.resolve`` follows symlinks and
    collapses ``..``, so this one check catches a symlink pointing out, a
    ``..`` in a filename, and a session name that is really a traversal -
    without an allowlist someone has to remember to keep current.
    """

    schemes = ("local", "imported", "manual")

    def __init__(self, root: Path) -> None:
        self._root = Path(root).resolve()

    def path_of(self, ref: ScanRef) -> Path:
        """The resolved path, checked to be under the root."""
        resolved = self._candidate(ref).resolve()
        if not resolved.is_relative_to(self._root):
            raise InvalidScanPath(str(ref), str(resolved))
        return resolved

    def read_bytes(self, ref: ScanRef) -> bytes:
        resolved = self.path_of(ref)
        if not resolved.is_file():
            raise ScanNotFound(str(ref))
        return resolved.read_bytes()

    def list_sessions(self, live_session_id: str | None = None) -> list[dict]:
        """Every auto-scan session directory, newest first, each described from
        its ``session-meta.json`` - never from the directory name.

        Newest first by ``started_at`` (UTC, from the meta), not by the
        directory name: the name is local wall-clock time, and two sessions
        either side of a DST fold would sort by name in the wrong order.
        Broken entries have no start and go last.

        ``status`` is what ``recording.displayed_status`` says: a session
        still "running" on disk is "interrupted" unless it is the one
        ``live_session_id`` names - the caller's live auto-scan session, the
        only one that can honestly still be running.

        A session whose meta is missing or unreadable is listed as ``broken``
        with the reason, not hidden: a directory that stopped being a valid
        session is exactly what someone needs to see.
        """
        if not self._root.is_dir():
            return []

        sessions: list[dict] = []
        for entry in self._root.iterdir():
            if not entry.is_dir() or entry.name in (MANUAL_DIRNAME, IMPORTED_DIRNAME):
                continue
            try:
                meta = read_session_meta(entry)
            except BrokenSessionMeta as exc:
                log.warning("session %s broken: %s", own_name(entry.name), exc.code)
                sessions.append({"session_id": entry.name, "broken": True, "code": exc.code})
                continue
            sessions.append(
                {
                    "session_id": meta.session_id,
                    "broken": False,
                    "status": displayed_status(
                        meta.status, meta.ended_at, live=meta.session_id == live_session_id
                    ),
                    "interval_minutes": meta.interval_minutes,
                    "formats": list(meta.formats),
                    "scan_count": meta.scan_count,
                    "planned_max": meta.planned_max,
                    "skipped": len(meta.skipped_turns),
                    "abort_reason": meta.abort_reason,
                    "started_at": meta.started_at,
                    "ended_at": meta.ended_at,
                }
            )
        sessions.sort(key=lambda item: item.get("started_at") or "", reverse=True)
        return sessions

    def list_flat(self, subdir: str) -> list[dict]:
        """The individual records under ``manual/`` or ``imported/``, newest
        first.

        Each is its own record, not a session: a single imported scan has no
        interval and no planned count, and wrapping it as a one-scan session
        would be inventing structure. ``subdir`` doubles as the ref scheme
        (``manual`` / ``imported``). A file that will not parse - or cannot
        be read at all - is listed as ``broken`` with a ``record_codes`` code,
        like a session with no meta; the exception's words go to the log. (An
        unreadable file used to escape as a 500 that took the whole listing
        with it - measured 2026-09-25.)
        """
        directory = self._root / subdir
        if not directory.is_dir():
            return []

        records: list[dict] = []
        for path in directory.iterdir():
            if path.suffix != ".json" or not path.is_file():
                continue
            if path.name.endswith(ANON_SUFFIX):
                # The anonymised share copy written beside a record: not a
                # scan record, and not broken - the record is its .json twin.
                continue
            entry = {"ref": f"{subdir}:{path.name}", "filename": path.name}
            try:
                loaded = read_record(jsontext.loads(path.read_bytes()))
            except Exception as exc:  # noqa: BLE001 - re-raised unless it is a listed kind
                code = _flat_record_code(exc)
                if code is None:
                    raise
                log.warning("%s/%s broken: %s, %s", subdir, own_name(path.name), code, kind_of(exc))
                records.append({**entry, "broken": True, "code": code})
                continue
            result = loaded.result
            records.append(
                {
                    **entry,
                    "broken": False,
                    "scanned_at": result.scanned_at,
                    "source_platform": result.source_platform,
                    "network_count": len(result.networks),
                }
            )
        records.sort(key=lambda item: item["filename"], reverse=True)
        return records

    def _candidate(self, ref: ScanRef) -> Path:
        if ref.scheme == "local":
            session, sep, index = ref.rest.rpartition("/")
            if not sep or not session or not index:
                raise InvalidScanPath(str(ref), "")
            try:
                number = int(index)
            except ValueError:
                raise InvalidScanPath(str(ref), "") from None
            return self._root / session / f"scan_{number:02d}.json"

        # imported / manual: a flat filename, never a path. The resolved-prefix
        # check below would catch an escape anyway; this rejects it earlier and
        # more clearly.
        subdir = ref.scheme  # "imported" or "manual"
        if Path(ref.rest).name != ref.rest:
            raise InvalidScanPath(str(ref), "")
        return self._root / subdir / ref.rest


def _flat_record_code(exc: BaseException) -> str | None:
    """The record_codes code for what went wrong reading a flat saved scan,
    or None for an exception that is not one of those kinds (re-raised)."""
    if isinstance(exc, FileNotFoundError):
        return "record_missing"
    if isinstance(exc, OSError):
        return "record_unreadable"
    if isinstance(exc, (UnsupportedSchemaVersion, SchemaFromNewerGlimta)):
        return "record_schema"
    if isinstance(exc, ScanRecordError):
        return "record_invalid"
    if isinstance(exc, ValueError):  # not JSON, not UTF-8, or not usable (jsontext)
        return "record_not_json"
    return None


class SourceRegistry:
    """Routes a ScanRef to the source that owns its scheme."""

    def __init__(self, sources: list[Source]) -> None:
        self._by_scheme: dict[str, Source] = {}
        for source in sources:
            for scheme in source.schemes:
                self._by_scheme[scheme] = source

    def read_bytes(self, ref: ScanRef) -> bytes:
        source = self._by_scheme.get(ref.scheme)
        if source is None:
            raise InvalidScanRef(str(ref))
        return source.read_bytes(ref)

    def path_of(self, ref: ScanRef) -> Path | None:
        """The file behind a ref, or None when it is no file."""
        source = self._by_scheme.get(ref.scheme)
        return source.path_of(ref) if source is not None else None


def load_record(ref: str, registry: SourceRegistry) -> LoadedRecord:
    """``ref`` -> bytes (via the registry) -> a validated, upgraded ScanResult.

    Parse, fetch, decode, validate: only the fetch differs between sources, and
    that is the whole reason the abstraction exists.
    """
    scan_ref = ScanRef.parse(ref)
    raw = registry.read_bytes(scan_ref)
    try:
        data = jsontext.loads(raw)
    except ValueError as exc:  # includes json.JSONDecodeError
        raise InvalidScanRecord([f"not valid JSON: {exc}"]) from exc
    return read_record(data)
