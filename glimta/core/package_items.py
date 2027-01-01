"""What Glimta keeps of a package somebody opened: each snapshot, session or
walk-test of it as a description and its scans, one by one, and of a walk-test
the samples of each area.

``opened()`` makes that of a package that was read (glimta.core.package_reader):
the scans and the samples as this program writes them, and beside them what the package said
of the whole - when, how it ended, what was skipped, what could not be read,
the names of the places as text. The bytes of the package, its file names, its
ids and the keys nobody here knows are not in it.

``OpenedPackage`` is the form it has while it is only looked at. It is held in
memory (history_source.UploadedBytesSource), so the scans are compressed. On
disk a PackageItem is part of a stored record's file (package_store).
"""

from __future__ import annotations

import json
import zlib
from dataclasses import asdict, dataclass, field

from glimta.core import export
from glimta.core.models import ScanResult
from glimta.core.package_reader import AreaFacts, PackagedItem, ReadPackage, SnapshotFacts, WalktestFacts
from glimta.core.package_samples import samples_file

#: Who could not read a scan: the program that wrote the package, or this one.
BY_WRITER, BY_READER = "writer", "reader"
#: What became of an area of a walk-test. One that was not started has nothing
#: recorded; "unknown" is a word nobody here knows.
AREA_STATES = ("completed", "aborted", "not_started", "unknown")


@dataclass(frozen=True)
class ScanLine:
    number: int
    scanned_at: str
    network_count: int


@dataclass(frozen=True)
class LeftOut:
    """``by``: BY_WRITER or BY_READER."""

    number: int
    code: str
    by: str


@dataclass(frozen=True)
class Skipped:
    turn: int
    at: str | None
    code: str | None


@dataclass(frozen=True)
class WalkedArea:
    """An area of a walk-test (package_reader.AreaFacts), the samples counted:
    their file is there where ``sample_count`` is not None. Without it and
    without a ``samples_code`` the package had no samples of the area."""

    name: str | None
    state: str
    capture_mode: str | None = None
    started_at: str | None = None
    ended_at: str | None = None
    ended_by: str | None = None
    sample_count: int | None = None
    samples_code: str | None = None
    unread_samples: int = 0
    closing: list[int] = field(default_factory=list)
    warmup_scans: int = 0
    closing_code: str | None = None

    @property
    def recorded(self) -> bool:
        """Whether there is anything of it but its name and its state."""
        return (self.state == "completed" or self.sample_count is not None or self.samples_code is not None
                or bool(self.closing))


@dataclass(frozen=True)
class Walked:
    """``area_cap_s`` and ``sample_interval_s`` are None where the package did
    not say them."""

    area_cap_s: int | float | None
    sample_interval_s: int | float | None
    areas: list[WalkedArea]


@dataclass(frozen=True)
class PackageItem:
    """One snapshot, session or walk-test of a package: ``scans`` has a line
    for each scan there is, ``left_out`` one for each there is not. The numbers
    are PackagedItem.numbers: from 1 in a session and a walk-test, from 0 in a
    snapshot, whose first ``warmup_scans`` are warm-up scans. What the other
    kinds have is None or empty."""

    kind: str
    source_platform: str
    started_at: str
    ended_at: str | None
    last_heard_basis: str | None
    scans: list[ScanLine]
    left_out: list[LeftOut]
    # a snapshot's
    site_name: str | None = None
    area_name: str | None = None
    warmup_scans: int = 0
    # a session's
    interval_s: int | float | None = None
    state: str | None = None
    end_code: str | None = None
    planned_turns: int | None = None
    skipped_turns: list[Skipped] = field(default_factory=list)
    # a walk-test's, beside its site, state and end_code
    walktest: Walked | None = None

    @property
    def total(self) -> int:
        """The scans that were made, those left out included."""
        return len(self.scans) + len(self.left_out)

    def summary(self) -> dict:
        """What a list says of it."""
        return {
            "kind": self.kind, "started_at": self.started_at, "ended_at": self.ended_at, "state": self.state,
            "interval_s": self.interval_s, "site_name": self.site_name, "area_name": self.area_name,
            "warmup_scans": self.warmup_scans, "total": self.total, "left_out_count": len(self.left_out),
        }

    @property
    def sampled(self) -> list[int]:
        """The areas of a walk-test whose samples there are, by place from 1."""
        areas = [] if self.walktest is None else self.walktest.areas
        return [place for place, area in enumerate(areas, 1) if area.sample_count is not None]

    def to_dict(self) -> dict:
        """``walktest`` is a key of a walk-test alone: a program that knows
        only the other kinds reads those as before."""
        said = asdict(self)
        if self.walktest is None:
            del said["walktest"]
        return said


def described(item: PackagedItem) -> PackageItem:
    facts = item.facts
    scans = [ScanLine(number, scan.scanned_at, len(scan.networks))
             for number, scan in zip(item.numbers, item.scans, strict=True)]
    left_out = [LeftOut(scan.number, scan.code, BY_READER) for scan in item.left_out]
    common = dict(kind=item.kind, source_platform=item.source_platform, started_at=facts.started_at,
                  ended_at=facts.ended_at, last_heard_basis=facts.last_heard_basis, scans=scans)
    if isinstance(facts, SnapshotFacts):
        return PackageItem(**common, left_out=left_out, site_name=facts.site.name,
                           area_name=facts.area.name if facts.area is not None else None,
                           warmup_scans=facts.warmup_scans)
    if isinstance(facts, WalktestFacts):
        return PackageItem(
            **common, left_out=left_out, site_name=facts.site.name, state=facts.state, end_code=facts.end_code,
            walktest=Walked(facts.area_cap_s, facts.sample_interval_s, [_area(area) for area in facts.areas]))
    left_out += [LeftOut(scan.number, scan.code, BY_WRITER) for scan in facts.unread_scans]
    return PackageItem(
        **common, left_out=sorted(left_out, key=lambda scan: scan.number), interval_s=facts.interval_s,
        state=facts.state, end_code=facts.end_code, planned_turns=facts.planned_turns,
        skipped_turns=[Skipped(turn.turn, turn.at, turn.code) for turn in facts.skipped_turns])


def _area(area: AreaFacts) -> WalkedArea:
    said = {name: getattr(area, name) for name in (
        "name", "state", "capture_mode", "started_at", "ended_at", "ended_by", "samples_code", "unread_samples",
        "warmup_scans", "closing_code")}
    return WalkedArea(**said, sample_count=len(area.samples) if area.sampled else None, closing=list(area.closing))


def samples_bytes(area: AreaFacts) -> bytes:
    """The samples of an area as a file of this program holds them."""
    return (json.dumps(samples_file(area.samples)[0], ensure_ascii=False) + "\n").encode("utf-8")


def scan_bytes(scan: ScanResult) -> bytes:
    """A scan as a file of this program holds it."""
    return export.scan_to_json(scan.to_record()).encode("utf-8")


@dataclass(frozen=True)
class OpenedItem:
    item: PackageItem
    digest: str  # PackagedItem.digest
    scans: dict[int, bytes]  # by number, compressed
    samples: dict[int, bytes] = field(default_factory=dict)  # by the area's place from 1 (PackageItem.sampled), too

    def area_samples(self, place: int) -> bytes | None:
        held = self.samples.get(place)
        return None if held is None else zlib.decompress(held)

    def scan(self, number: int) -> bytes | None:
        held = self.scans.get(number)
        return None if held is None else zlib.decompress(held)


@dataclass(frozen=True)
class OpenedPackage:
    """``says_masked`` and ``masked`` as in ReadPackage; ``left_out`` holds the
    code of each item that could not be read."""

    items: tuple[OpenedItem, ...]
    left_out: tuple[str, ...]
    says_masked: bool
    masked: bool

    def __len__(self) -> int:
        """The bytes it takes, near enough for a bound."""
        return sum(200 + len(held) for one in self.items
                   for held in (*one.scans.values(), *one.samples.values())) + sum(
            100 * (len(one.item.skipped_turns) + len(one.item.left_out)) for one in self.items)


def _opened(item: PackagedItem) -> OpenedItem:
    said = described(item)
    return OpenedItem(
        said, item.digest,
        {number: zlib.compress(scan_bytes(scan)) for number, scan in zip(item.numbers, item.scans, strict=True)},
        {place: zlib.compress(samples_bytes(item.facts.areas[place - 1])) for place in said.sampled})


def opened(package: ReadPackage) -> OpenedPackage:
    return OpenedPackage(
        items=tuple(_opened(item) for item in package.items),
        left_out=tuple(item.code for item in package.left_out),
        says_masked=package.says_masked, masked=package.masked)
