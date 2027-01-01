"""The records of packages somebody imported, on disk.

Each snapshot, session or walk-test of a package is a record of its own, in a folder of
its own beside the single scans that were imported::

    scans/imported/package-<16 hex digits>/
        scan-001.json ...     its scans, as this program writes a scan
        samples-001.json ...  of a walk-test: the samples of its areas, by
                              the area's place (package_samples)
        package-meta.json     what the package said of the whole (StoredMeta)

The id is made here. No name, id or file name of the package is part of a
path, and neither the package's bytes nor the keys nobody here knows are kept.
Nothing is ever written below ``sites/``: a snapshot or a walk-test from a
package belongs to no area of this computer.

``store()`` writes a record in ``<id>.tmp`` and renames the folder when all of
it is on the disk, so what stands under a record's name is whole. A folder a
crash left under the other name is never read; the next store removes it.
``remove()`` goes the same way back: the folder gets the other name first, in
one step, and is emptied then.

What is stored is bounded (MAX_RECORDS, MAX_BYTES). No total is written down:
what counts is the folders that are there, asked when something is stored, and
the size of each is measured once and remembered while its folder does not
change (_held). So a crash, or a folder removed by hand, leaves nothing to
put right.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from glimta.core import inplace, securefile
from glimta.core.history_source import InvalidScanPath, ScanNotFound, ScanRef, Source
from glimta.core.logline import kind_of
from glimta.core.package_items import AREA_STATES, LeftOut, OpenedItem, PackageItem, ScanLine, Skipped, Walked, WalkedArea
from glimta.core.package_reader import MAX_INTERVAL_S, is_seconds, is_time
from glimta.core.record_codes import load_meta
from glimta.core.recording import IMPORTED_DIRNAME, scans_root

log = logging.getLogger(__name__)

SCHEME = "package"
PACKAGE_META_NAME = "package-meta.json"
PACKAGE_META_SCHEMA = 1
#: A walk-test's: a version that knows only the other kinds says of it that it
#: is another version's record, and leaves it as it is.
WALKTEST_META_SCHEMA = 2
_ID = re.compile(r"package-[0-9a-f]{16}", re.ASCII)
_NUMBER = re.compile(r"[0-9]{1,6}", re.ASCII)
_TMP = ".tmp"
#: A folder this old that never got its name is a crash's, not a writer's.
_ABANDONED_S = 3600

#: How many records are kept, and how many bytes their files have together.
MAX_RECORDS = 500
MAX_BYTES = 2 * 1024 * 1024 * 1024

#: One store at a time, so that the same package sent twice at once is still
#: written once.
_storing = threading.Lock()
#: Of each record's folder, when it was last changed and the bytes of its
#: files. Only read and written while _storing is held.
_sizes: dict[Path, tuple[int, int]] = {}


class PackageStoreFull(Exception):
    """What was to be stored would pass MAX_RECORDS or MAX_BYTES. Nothing of it
    was written."""


class BrokenPackagedRecord(Exception):
    """package-meta.json is missing, unreadable, or no such record. ``reason``
    is for the log, ``code`` (record_codes.RECORD_CODES) for the screen."""

    def __init__(self, record_id: str, reason: str, code: str) -> None:
        self.record_id, self.reason, self.code = record_id, reason, code
        super().__init__(f"{record_id}: {reason}")


@dataclass(frozen=True)
class StoredMeta:
    """package-meta.json. ``digest`` is PackagedItem.digest: what tells
    whether a package holds this record again. ``imported_at`` is UTC."""

    record_id: str
    imported_at: str
    digest: str
    item: PackageItem


def _from_dict(data: dict) -> StoredMeta:
    item = dict(data["item"]) if isinstance(data.get("item"), dict) else {}
    for name, made in (("scans", ScanLine), ("left_out", LeftOut), ("skipped_turns", Skipped)):
        item[name] = [made(**line) for line in item.get(name) or []]
    if item.get("walktest") is not None:
        walked = dict(item["walktest"])
        areas = [WalkedArea(**area) for area in walked.pop("areas", None)]
        if any(area.state not in AREA_STATES for area in areas):
            raise ValueError("an area in no state there is")
        # The report counts with these (package_walktest).
        interval, times = walked["sample_interval_s"], [at for area in areas for at in (area.started_at, area.ended_at)]
        if not (interval is None or is_seconds(interval, MAX_INTERVAL_S)) or not all(
                at is None or is_time(at) for at in times):
            raise ValueError("an interval or a time that is none")
        item["walktest"] = Walked(**walked, areas=areas)
    meta = StoredMeta(data.get("record_id"), data.get("imported_at"), data.get("digest"), PackageItem(**item))
    walktest = data["schema_version"] == WALKTEST_META_SCHEMA
    if meta.item.kind not in (("walktest",) if walktest else ("session", "snapshot")):
        raise ValueError("no such record")
    if walktest != (meta.item.walktest is not None) or not meta.item.scans and not meta.item.sampled:
        raise ValueError("no such record")
    if walktest and meta.item.state is None:
        raise ValueError("a walk-test without its end")
    if meta.item.kind == "session" and (meta.item.interval_s is None or meta.item.state is None):
        raise ValueError("a session without its interval or its end")
    return meta


def _scan_name(number: int) -> str:
    """Not a recording's own ``scan_01.json``: no ref of a session's scan
    names one of these."""
    return f"scan-{number:03d}.json"


def _samples_name(place: int) -> str:
    return f"samples-{place:03d}.json"


def _data_names(item: PackageItem) -> list[str]:
    """The files of a record beside its meta file."""
    return [_scan_name(scan.number) for scan in item.scans] + [_samples_name(place) for place in item.sampled]


class PackageStore(Source):
    """``package:<id>/<number>`` is a scan of a stored record."""

    schemes = (SCHEME,)

    def __init__(self, root: Path | None = None) -> None:
        self._dir = Path(root if root is not None else scans_root()).resolve() / IMPORTED_DIRNAME

    # --- reading ---------------------------------------------------------

    def _folder(self, record_id: str, ref: object) -> Path:
        if not _ID.fullmatch(record_id):
            raise ScanNotFound(str(ref))
        folder = self._dir / record_id
        if folder.is_symlink():
            raise InvalidScanPath(str(ref), "")
        if not folder.is_dir():
            raise ScanNotFound(str(ref))
        return folder

    def path_of(self, ref: ScanRef) -> Path:
        record_id, _, number = ref.rest.partition("/")
        folder = self._folder(record_id, ref)
        if not _NUMBER.fullmatch(number):
            raise ScanNotFound(str(ref))
        path = folder / _scan_name(int(number))
        if path.is_symlink():
            raise InvalidScanPath(str(ref), "")
        return path

    def read_bytes(self, ref: ScanRef) -> bytes:
        path = self.path_of(ref)
        if not path.is_file():
            raise ScanNotFound(str(ref))
        return path.read_bytes()

    def record(self, ref: ScanRef) -> StoredMeta:
        """The record ``package:<id>`` names."""
        return self._meta(self._folder(ref.rest, ref))

    def area_samples(self, ref: ScanRef, place: int) -> bytes | None:
        """The samples of an area of the walk-test ``package:<id>`` names, by
        the area's place from 1; None when they cannot be read."""
        path = self._folder(ref.rest, ref) / _samples_name(place)
        try:
            return None if path.is_symlink() else path.read_bytes()
        except OSError as exc:
            log.warning("samples %d of a package record unreadable: %s", place, kind_of(exc))
            return None

    def scan_bytes(self, ref: ScanRef, number: int) -> bytes | None:
        """A scan of the record ``package:<id>`` names; None when it cannot be read."""
        try:
            return self.read_bytes(ScanRef(SCHEME, f"{ref.rest}/{number}"))
        except (ScanNotFound, InvalidScanPath, OSError) as exc:
            log.warning("scan %d of a package record unreadable: %s", number, kind_of(exc))
            return None

    def _meta(self, folder: Path) -> StoredMeta:
        def broken(reason: str, code: str) -> BrokenPackagedRecord:
            return BrokenPackagedRecord(folder.name, reason, code)
        meta = load_meta(folder / PACKAGE_META_NAME, (PACKAGE_META_SCHEMA, WALKTEST_META_SCHEMA), _from_dict, broken)
        if meta.record_id != folder.name:
            raise broken("another record's id", "record_invalid")
        return meta

    def _folders(self) -> list[Path]:
        if not self._dir.is_dir():
            return []
        return [entry for entry in self._dir.iterdir()
                if _ID.fullmatch(entry.name) and not entry.is_symlink() and entry.is_dir()]

    def records(self) -> list[dict]:
        """Every stored record, the one started last first; one that cannot be
        read is ``broken`` with its code, like every other listing's."""
        records = []
        for folder in self._folders():
            ref = f"{SCHEME}:{folder.name}"
            try:
                meta = self._meta(folder)
            except BrokenPackagedRecord as exc:
                log.warning("package record %s broken: %s", folder.name, exc.code)
                records.append({"ref": ref, "broken": True, "code": exc.code})
                continue
            records.append({"ref": ref, "broken": False, "imported_at": meta.imported_at, **meta.item.summary()})
        records.sort(key=lambda record: (_instant(record.get("started_at")), record["ref"]), reverse=True)
        return records

    # --- writing ---------------------------------------------------------

    def store(self, items: tuple[OpenedItem, ...], now: datetime | None = None) -> list[tuple[str, bool]]:
        """Each item's ``package:<id>``, and whether it was written now: one
        whose digest a whole record already has is that record. All of them or
        none - what was written goes again when a later one fails (OSError),
        and nothing is written when there is no room (PackageStoreFull)."""
        imported_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")
        with _storing:
            self._sweep()
            held = self._whole_records({one.digest for one in items})
            self._need_room({one.digest: one for one in items if one.digest not in held}.values(), imported_at)
            stored, written = [], []
            try:
                for item in items:
                    record_id = held.get(item.digest)
                    if record_id is None:
                        record_id = held[item.digest] = self._write(item, imported_at)
                        written.append(record_id)
                        stored.append((f"{SCHEME}:{record_id}", True))
                    else:
                        stored.append((f"{SCHEME}:{record_id}", False))
            except BaseException:
                for record_id in written:
                    self._discard(self._dir / record_id)
                raise
        return stored

    # --- removing --------------------------------------------------------

    def remove(self, ref: ScanRef) -> None:
        """Remove the record ``package:<id>`` names, and nothing else: its
        folder has to be the one the id gives, reached through no link, with a
        meta file that says this id and no entry this store does not write.
        Anything else is refused and stays as it is (ScanNotFound,
        InvalidScanPath, BrokenPackagedRecord). An OSError before the folder
        has its other name leaves the record whole; after that it is no
        record any more, and the next store takes what is left of it."""
        with _storing:
            self._sweep()
            folder = self._folder(ref.rest, ref)
            if folder.resolve() != folder:  # a link on the way here: self._dir's own, or a junction
                raise InvalidScanPath(str(ref), "")
            written = {PACKAGE_META_NAME, *_data_names(self._meta(folder).item)}
            for entry in folder.iterdir():
                if entry.name not in written or entry.is_symlink() or not entry.is_file():
                    raise BrokenPackagedRecord(folder.name, "an entry that is not the store's", "record_invalid")
            going = folder.with_name(folder.name + _TMP)
            inplace.put_in_place(folder, going)
            try:
                inplace.remove_tree(going)
            except FileNotFoundError:  # another Glimta's sweep was there first
                pass

    def _whole_records(self, digests: set[str]) -> dict[str, str]:
        found = {}
        for folder in self._folders():
            try:
                meta = self._meta(folder)
            except BrokenPackagedRecord:
                continue
            if meta.digest in digests and all((folder / name).is_file() for name in _data_names(meta.item)):
                found[meta.digest] = folder.name
        return found

    def _need_room(self, new: Collection[OpenedItem], imported_at: str) -> None:
        if not new:
            return
        records, size = self._held()
        if records + len(new) > MAX_RECORDS:
            raise PackageStoreFull
        for item in new:
            size += sum(len(data) for _name, data in _files(item, _new_id(), imported_at))
            if size > MAX_BYTES:
                raise PackageStoreFull

    def _held(self) -> tuple[int, int]:
        """How many records there are, one that cannot be read included, and
        the bytes of their files. A folder is looked into only when it is new
        here or was changed since."""
        known = {}
        for folder in self._folders():
            try:
                changed = folder.stat().st_mtime_ns
                size = _sizes.get(folder)
                if size is None or size[0] != changed:
                    size = changed, sum(entry.lstat().st_size for entry in folder.iterdir())
            except FileNotFoundError:  # removed at this moment, by hand or by another Glimta
                continue
            known[folder] = size
        _sizes.clear()
        _sizes.update(known)
        return len(known), sum(one_size for _changed, one_size in known.values())

    def _write(self, item: OpenedItem, imported_at: str) -> str:
        record_id = _new_id()
        folder = self._dir / record_id
        making = folder.with_name(record_id + _TMP)
        try:
            securefile.make_dir(making, exist_ok=False)
            for name, data in _files(item, record_id, imported_at):
                securefile.create(making / name, data, sync=True)
            inplace.put_in_place(making, folder)
        except BaseException:
            self._discard(making)
            raise
        return record_id

    def _sweep(self) -> None:
        """What a crash left half written, once it is old enough to be sure."""
        if not self._dir.is_dir():
            return
        for entry in self._dir.iterdir():
            if not (entry.name.endswith(_TMP) and _ID.fullmatch(entry.name[:-len(_TMP)])):
                continue
            try:
                if not entry.is_symlink() and entry.is_dir() and time.time() - entry.stat().st_mtime > _ABANDONED_S:
                    self._discard(entry)
            except OSError:
                continue

    @staticmethod
    def _discard(folder: Path) -> None:
        try:
            inplace.remove_tree(folder)
        except FileNotFoundError:
            pass
        except OSError as exc:
            log.warning("%s could not be removed: %s", folder.name, kind_of(exc))


def _new_id() -> str:
    return f"package-{secrets.token_hex(8)}"


def _files(item: OpenedItem, record_id: str, imported_at: str) -> Iterator[tuple[str, bytes]]:
    """The files of a record, by name, one at a time; its meta file is last."""
    for scan in item.item.scans:
        yield _scan_name(scan.number), item.scan(scan.number)
    for place in item.item.sampled:
        yield _samples_name(place), item.area_samples(place)
    schema = PACKAGE_META_SCHEMA if item.item.walktest is None else WALKTEST_META_SCHEMA
    meta = {"schema_version": schema, "record_id": record_id, "imported_at": imported_at,
            "digest": item.digest, "item": item.item.to_dict()}
    yield PACKAGE_META_NAME, (json.dumps(meta, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _instant(stamp: str | None) -> float:
    try:
        return datetime.fromisoformat(stamp).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return float("-inf")
