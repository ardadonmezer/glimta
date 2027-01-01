"""Reading a snapshot's scans back off disk and rolling several snapshots of
one area into a single AP table.

Separate from glimta/core/snapshots.py on purpose: that module is STORAGE
(writers, listing); this one is READING plus AGGREGATION. Nothing here
writes anything. Pure, no I/O side effects beyond reading files that already
exist, and no dependency on glimta.web - tests/test_layering.py enforces
that for every module under glimta/core/.

Two layers:

- ``read_snapshot_scans`` turns one snapshot directory's scan_00.json ..
  scan_NN.json into an ordered list of ``ScanResult`` (layer a).
- ``area_report`` reads every completed snapshot of one area and merges
  their AP tables into one (layer b).

``detection_rate()`` (glimta/core/detection_rate.py) is called ONCE PER
SNAPSHOT, never once across a concatenated list of every snapshot's scans.
Three reasons, all of them about what a single call to it assumes:

- Its scans[0] is a REFERENCE frame, not counted toward N. Concatenating
  snapshots would make the second snapshot's warmup scan count toward N,
  and would compare its first real measurement against the END of the
  PREVIOUS snapshot - two captures that can be minutes, days, or a
  different device apart.
- last_seen_boottime_s resets whenever the recording machine reboots, and
  has no shared meaning across two different machines at all. Comparing it
  across a snapshot boundary is comparing two different clocks.
- (Restated from detection_rate's own docstring) the whole method depends
  on consecutive scans being genuinely consecutive - seconds apart, same
  boot, same radio.

So detection_rate() runs once per snapshot, and the per-AP RESULTS -
already reduced to counts and signal stats - are what gets combined here.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field, replace
from pathlib import Path

from glimta.core import jsontext
from glimta.core.detection_rate import ApDetection, DetectionRate, Uncomputable, detection_rate
from glimta.core.logline import own_name
from glimta.core.models import Network, ScanResult
from glimta.core.record_codes import RECORD_CODES
from glimta.core.run_state import INTERRUPTED
from glimta.core.scan_schema import (
    SchemaFromNewerGlimta,
    ScanRecordError,
    UnsupportedSchemaVersion,
    read_record,
)
from glimta.core.snapshots import (
    SNAPSHOTS_DIRNAME,
    UnknownArea,
    _area_dir,
    list_areas,
    list_snapshots,
    sites_root,
    snapshot_is_readable,
)

log = logging.getLogger(__name__)

#: Every code an ExcludedSnapshot can carry. A screen names each one in its
#: own words; the server's full account (path, errno, parser message) goes
#: to the log and never into the response.
EXCLUDED_CODES = (
    "no_json",            # recorded without json: nothing to read, no file touched
    "file_missing",       # a scan_NN.json the meta promises is not there
    "file_unreadable",    # it is there and could not be read (permissions, I/O)
    "file_not_json",      # not valid JSON, or not UTF-8 at all
    "schema_unsupported", # a scan record of a version this build does not read
    "all_scans_empty",    # detection_rate.Uncomputable
    "empty_scan_in_snapshot",
    "missing_last_seen_boottime_s",
    "interrupted",        # left "running" by a crash: no complete measurement in it
    #: a broken snapshot-meta.json: the record codes every listing shares
    #: (record_invalid doubles as "a scan file that is JSON but not a scan")
    *RECORD_CODES,
)


@dataclass(frozen=True)
class SnapshotUnreadable:
    """One snapshot's scan files could not be turned into ScanResults.

    Distinct from detection_rate's own ``Uncomputable``: this is a disk
    problem (a missing or corrupt scan_NN.json), not a data problem in an
    otherwise-readable snapshot. ``code`` is one of ``EXCLUDED_CODES``;
    ``file`` names the file, because "some scan in this snapshot is bad" is
    not actionable and "scan_07.json" is; ``detail`` is the full account
    (the exception's own words, with the path) for the server log only.
    """

    code: str
    file: str
    detail: str


def read_snapshot_scans(
    snapshot_dir: Path, warmup_scans: int, scan_count: int
) -> list[ScanResult] | SnapshotUnreadable:
    """``scan_00.json`` .. ``scan_NN.json`` under ``snapshot_dir``, in INDEX
    order - never by sorting filenames, which puts ``scan_10.json`` before
    ``scan_2.json`` (string comparison: ``"1" < "2"``). ``warmup_scans +
    scan_count`` says how many files there should be; each name is built
    from its index (``scan_{i:02d}.json``, matching
    ``glimta.core.snapshots.write_snapshot_scan``), never discovered by
    listing the directory.

    Takes the two counts rather than a whole ``SnapshotMeta`` - they are all
    this needs, and ``list_snapshots()``'s own per-entry dict already carries
    both, so a caller iterating that list never has to read the meta file a
    second time just to call this.

    A missing or unreadable file makes the WHOLE snapshot unreadable rather
    than skipping one frame and continuing - dropping a single scan would
    silently shrink N, the same silent-wrong detection_rate's own
    ``Uncomputable`` exists to prevent for a different failure mode.

    A file that is not UTF-8 is "not JSON" like any other unparsable file:
    ``json.loads`` raises ``UnicodeDecodeError`` for it, a ``ValueError``
    that used to escape as a 500 (measured 2026-09-25).
    """
    total = warmup_scans + scan_count
    scans: list[ScanResult] = []
    for index in range(total):
        name = f"scan_{index:02d}.json"
        path = snapshot_dir / name
        try:
            raw = path.read_bytes()
        except FileNotFoundError as exc:
            return SnapshotUnreadable("file_missing", name, f"{name}: missing ({exc})")
        except OSError as exc:
            return SnapshotUnreadable("file_unreadable", name, f"{name}: unreadable ({exc})")
        try:
            data = jsontext.loads(raw)
        except ValueError as exc:  # JSONDecodeError, or UnicodeDecodeError for non-UTF-8 bytes
            return SnapshotUnreadable("file_not_json", name, f"{name}: not valid JSON ({exc})")
        try:
            loaded = read_record(data)
        except (UnsupportedSchemaVersion, SchemaFromNewerGlimta) as exc:
            return SnapshotUnreadable("schema_unsupported", name, f"{name}: {exc}")
        except (ValueError, ScanRecordError) as exc:
            return SnapshotUnreadable("record_invalid", name, f"{name}: {exc}")
        scans.append(loaded.result)
    return scans


@dataclass(frozen=True)
class ApSummary:
    """One AP, merged across every included snapshot. Keyed by BSSID, never
    SSID - an SSID can move to a new BSSID and a BSSID can carry more than
    one SSID (multi-BSSID APs); the identity that stays stable is the BSSID.

    ``ssid``/``hidden``/``band``/``channel`` are the values from the most
    recently STARTED included snapshot the AP appeared in - "what it looks
    like now". ``ssids_seen``/``bands_seen``/``channels_seen`` are the full
    set observed across all included snapshots, sorted for determinism, so a
    BSSID that changed SSID or moved channel between snapshots is visible
    rather than silently collapsed to whichever one happened to be last.

    ``hidden_in_some`` is a separate flag rather than something inferred
    from ``ssids_seen``: a BSSID hidden in every included snapshot has
    ``ssids_seen == ()`` same as one hidden in none of them (never hidden
    but also never carrying a resolvable SSID is not a real case in
    practice, but the SET ALONE cannot tell "always hidden" from "hidden
    sometimes" apart) - only an explicit flag can say "this single label
    (hidden or not) would be a small lie for part of the history".

    ``per_snapshot`` is the same ``heard``/``scans`` split by INCLUDED
    snapshot, same order as ``AreaReport.sources`` (chronological, oldest
    first). Why this exists: the 2026-09-11 field measurement found seven
    APs at 9-10/20 that were 5/10 in one snapshot and 4-5/10 in the other -
    a completely different story from 10/10 + 0/10, and the single merged
    X/N cannot tell the two apart. A snapshot never observing this BSSID at
    all still gets an entry here (heard=0, scans=that snapshot's own N) -
    "not heard in this particular snapshot" is exactly the information
    ``_ApAccumulator.add_zero`` already keeps for the merged total, so
    dropping it here would make the breakdown's own scans stop summing to
    ``scans`` above.
    """

    bssid: str
    ssid: str | None
    hidden: bool
    hidden_in_some: bool
    band: str | None
    channel: int | None
    ssids_seen: tuple[str, ...]
    bands_seen: tuple[str, ...]
    channels_seen: tuple[int, ...]
    heard: int
    scans: int
    mean_signal_dbm: float | None
    min_signal_dbm: float | None
    max_signal_dbm: float | None
    per_snapshot: tuple[tuple[str, int, int], ...]

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "hidden": self.hidden,
            "hidden_in_some": self.hidden_in_some,
            "band": self.band,
            "channel": self.channel,
            "ssids_seen": list(self.ssids_seen),
            "bands_seen": list(self.bands_seen),
            "channels_seen": list(self.channels_seen),
            "heard": self.heard,
            "scans": self.scans,
            "mean_signal_dbm": self.mean_signal_dbm,
            "min_signal_dbm": self.min_signal_dbm,
            "max_signal_dbm": self.max_signal_dbm,
            "per_snapshot": [
                {"snapshot_id": snapshot_id, "heard": heard, "scans": scans}
                for snapshot_id, heard, scans in self.per_snapshot
            ],
        }


@dataclass(frozen=True)
class IncludedSnapshot:
    """One snapshot that contributed to the merged table - the "kaynaklar"
    (sources) list, so a viewer can see which device/platform/interface each
    slice of the data came from.

    ``connection_start``/``connection_end`` are the raw ConnectionSnapshot
    dicts (glimta/core/snapshots.py) or None - None means "not recorded" (an
    old snapshot), never a guessed value. Carried through here, not just on
    disk, because the sources panel needs to SHOW it and area_report's
    connection_changed (below) needs to COMPARE it across snapshots.
    """

    snapshot_id: str
    started_at: str
    source_platform: str
    device_label: str | None
    interface: str | None
    scan_count: int
    connection_start: dict | None = None
    connection_end: dict | None = None
    #: SnapshotMeta.origin as recorded - ``{"kind": "walktest", ...}`` for
    #: a walk-test's closing snapshot, None for one taken directly - so the
    #: sources panel can label it. Carried, never interpreted here.
    origin: dict | None = None

    def to_dict(self) -> dict:
        return {
            "snapshot_id": self.snapshot_id,
            "started_at": self.started_at,
            "source_platform": self.source_platform,
            "device_label": self.device_label,
            "interface": self.interface,
            "scan_count": self.scan_count,
            "connection_start": self.connection_start,
            "connection_end": self.connection_end,
            "origin": self.origin,
        }


@dataclass(frozen=True)
class ExcludedSnapshot:
    """One snapshot that did NOT contribute, and why - never dropped
    silently. ``code`` is one of ``EXCLUDED_CODES`` - a kind, which the
    screen puts into its own words; ``file`` is the scan file it is about,
    when there is one. What is deliberately NOT here: the exception's own
    text, the path, the errno. Those describe the server's disk, go to the
    server's log (area_report), and a page in a browser has no use for
    them beyond copying them onto the screen."""

    snapshot_id: str
    code: str
    file: str | None = None

    def to_dict(self) -> dict:
        return {"snapshot_id": self.snapshot_id, "code": self.code, "file": self.file}


@dataclass(frozen=True)
class AreaReport:
    """One area's merged AP table.

    ``included_snapshot_count`` and ``total_scans`` describe only what is IN
    ``aps`` - an excluded snapshot contributes to neither, so the two
    numbers always agree with what a reader can verify by counting
    ``sources`` and summing ``scans`` fields.

    ``connection_changed``: true when two or more included snapshots recorded a
    DIFFERING connection (different bssid/band/channel, or one connected and
    another not). A snapshot whose connection was never recorded
    (``connection_start is None`` - an old snapshot) takes no part in this
    comparison at all, in either direction: missing data is never counted as
    "changed", and it is never enough on its own to make it false either - it
    is simply excluded from the comparison, same rule ``per_snapshot`` applies
    to a BSSID absent from a snapshot's raw scans. This is a recorded fact, not
    a measured threshold - no numeric cutoff is invented for how much of a
    change "counts".

    ``new_in_last_snapshot`` is how many APs first appeared in the most
    recently included snapshot: absent (``heard == 0``) from every earlier
    included snapshot, heard at least once in the last one. It feeds the
    area report screen's growth indicator, which replaced the old sample-size
    confidence mark that used to sit here - the mark measured N, this
    measures whether the picture is still changing, which is the question
    "take one more snapshot?" actually asks. Always 0 with fewer than two
    included snapshots (there is no "earlier" to compare against), never
    ``None`` - a plain count a caller can compare without a null check.
    """

    area_id: str
    area_name: str
    included_snapshot_count: int
    total_scans: int
    aps: list[ApSummary]
    sources: list[IncludedSnapshot]
    excluded: list[ExcludedSnapshot]
    connection_changed: bool
    new_in_last_snapshot: int

    def to_dict(self) -> dict:
        return {
            "area_id": self.area_id,
            "area_name": self.area_name,
            "included_snapshot_count": self.included_snapshot_count,
            "total_scans": self.total_scans,
            "aps": [ap.to_dict() for ap in self.aps],
            "sources": [source.to_dict() for source in self.sources],
            "excluded": [item.to_dict() for item in self.excluded],
            "connection_changed": self.connection_changed,
            "new_in_last_snapshot": self.new_in_last_snapshot,
        }


@dataclass
class _ApAccumulator:
    """Mutable working state while merging one BSSID across snapshots - never
    exposed outside this module. Not frozen/JSON-able on purpose: it is
    scratch space, ``ApSummary`` is the result."""

    heard: int = 0
    scans: int = 0
    weighted_sum: float = 0.0
    weight: int = 0
    min_signal_dbm: float | None = None
    max_signal_dbm: float | None = None
    ssid: str | None = None
    hidden: bool = False
    band: str | None = None
    channel: int | None = None
    ssids_seen: set[str] = field(default_factory=set)
    bands_seen: set[str] = field(default_factory=set)
    channels_seen: set[int] = field(default_factory=set)
    saw_hidden: bool = False
    saw_named: bool = False
    #: One (snapshot_id, heard, scans) per call to add_detection/add_zero,
    #: in call order - area_report() calls both in the same chronological
    #: order sources/identity resolution already rely on, so this needs no
    #: separate ordering of its own.
    per_snapshot: list[tuple[str, int, int]] = field(default_factory=list)

    def add_detection(self, snapshot_id: str, detection: ApDetection) -> None:
        """Fold one snapshot's X/N and signal stats in. Called for EVERY
        included snapshot for a BSSID that appears in the area's merged set
        - even a snapshot detection_rate() never mentioned this BSSID in
        (see ``_zero`` below), so N always reflects every included snapshot,
        not just the ones that happened to hear this AP."""
        self.heard += detection.heard
        self.scans += detection.scans
        self.per_snapshot.append((snapshot_id, detection.heard, detection.scans))
        # The weight is THIS snapshot's heard count, not its N: a snapshot
        # that heard an AP once contributes one sample to the mean, not ten -
        # a plain average of ten means would let a 1/10 snapshot outvote a
        # 10/10 one.
        if detection.heard > 0 and detection.mean_signal_dbm is not None:
            self.weighted_sum += detection.mean_signal_dbm * detection.heard
            self.weight += detection.heard
            self.min_signal_dbm = (
                detection.min_signal_dbm
                if self.min_signal_dbm is None
                else min(self.min_signal_dbm, detection.min_signal_dbm)
            )
            self.max_signal_dbm = (
                detection.max_signal_dbm
                if self.max_signal_dbm is None
                else max(self.max_signal_dbm, detection.max_signal_dbm)
            )

    def add_zero(self, snapshot_id: str, n: int) -> None:
        """A BSSID absent from this snapshot's detection_rate result
        entirely - not merely heard 0 times while present in the table, but
        never observed in this snapshot's raw scans at all. Still counts
        toward N: the area's denominator is "how many measurements were
        taken", and this snapshot took `n` of them regardless of what it
        heard. Same area, same measurement count - an AP not being heard in
        part of it is itself information, not a reason to shrink its N.
        """
        self.scans += n
        self.per_snapshot.append((snapshot_id, 0, n))

    def add_identity(self, network: Network) -> None:
        """Record one snapshot's view of this BSSID's SSID/band/channel.
        Called once per included snapshot the BSSID physically appeared in,
        in chronological (oldest-first) order - the LAST call's values win
        as "current", every call's values join the *_seen sets."""
        if network.ssid is not None:
            self.ssids_seen.add(network.ssid)
        if network.band is not None:
            self.bands_seen.add(network.band)
        if network.channel is not None:
            self.channels_seen.add(network.channel)
        if network.hidden:
            self.saw_hidden = True
        else:
            self.saw_named = True
        self.ssid = network.ssid
        self.hidden = network.hidden
        self.band = network.band
        self.channel = network.channel

    def finish(self, bssid: str) -> ApSummary:
        mean = self.weighted_sum / self.weight if self.weight else None
        return ApSummary(
            bssid=bssid,
            ssid=self.ssid,
            hidden=self.hidden,
            # True only for a genuine MIX (hidden in some included snapshots,
            # named in others) - consistently hidden (or consistently named)
            # needs no extra flag, `hidden` alone already says so honestly.
            hidden_in_some=self.saw_hidden and self.saw_named,
            band=self.band,
            channel=self.channel,
            ssids_seen=tuple(sorted(self.ssids_seen)),
            bands_seen=tuple(sorted(self.bands_seen)),
            channels_seen=tuple(sorted(self.channels_seen)),
            heard=self.heard,
            scans=self.scans,
            mean_signal_dbm=mean,
            min_signal_dbm=self.min_signal_dbm,
            max_signal_dbm=self.max_signal_dbm,
            per_snapshot=tuple(self.per_snapshot),
        )


#: One included snapshot as area_report feeds it to the merge: its detection
#: result, its {bssid: latest Network} identities, and its snapshot_id.
IncludedDetection = tuple[DetectionRate, dict[str, Network], str]


def merge_snapshots(included: list[IncludedDetection]) -> list[ApSummary]:
    """The AP table for one or more included snapshots, oldest first - the
    merge area_report applies to a whole area, callable for a single
    snapshot too (the walk-test's closing snapshot, glimta.core.
    walktest_report.surroundings_from_snapshot), so both screens count the
    same snapshot the same way."""
    all_bssids: set[str] = set()
    for result, _identities, _snapshot_id in included:
        all_bssids.update(result.per_bssid)

    accumulators: dict[str, _ApAccumulator] = {address: _ApAccumulator() for address in all_bssids}
    for result, identities, snapshot_id in included:
        for bssid, acc in accumulators.items():
            detection = result.per_bssid.get(bssid)
            if detection is None:
                # This snapshot never saw the BSSID at all - still counts
                # toward N (see _ApAccumulator.add_zero's docstring).
                acc.add_zero(snapshot_id, result.n)
            else:
                acc.add_detection(snapshot_id, detection)
            network = identities.get(bssid)
            if network is not None:
                acc.add_identity(network)

    aps = [gathered.finish(address) for address, gathered in accumulators.items()]
    # Descending mean signal, strongest first - the same default
    # ScanService.scan() already applies for the live view and the CLI
    # (glimta/web/app.py: "Same default order as the CLI: descending by
    # signal strength"), so a snapshot report reads the same way a live
    # table does rather than inventing a second convention. An AP with no
    # signal stats (never heard) sorts last, not first - it still needs to
    # be visible, just not ahead of AP rows that have real numbers. BSSID
    # breaks ties so the order is fully deterministic.
    aps.sort(
        key=lambda ap: (
            -(ap.mean_signal_dbm if ap.mean_signal_dbm is not None else float("-inf")),
            ap.bssid,
        )
    )
    return aps


def snapshot_aps(scans: list[ScanResult], snapshot_id: str) -> list[ApSummary] | Uncomputable:
    """One snapshot's own AP table - exactly what area_report would fold in
    for it: detection rate over its scans (Uncomputable passed through as
    is, never turned into zeros), identities from each BSSID's latest
    appearance, merged and sorted by ``merge_snapshots``. Every
    ApSummary.scans equals the snapshot's N (detection_rate's n)."""
    result = detection_rate([scan.networks for scan in scans])
    if isinstance(result, Uncomputable):
        return result
    return merge_snapshots([(result, _latest_network_per_bssid(scans), snapshot_id)])


def merged_networks(scans: list[ScanResult], aps: list[ApSummary]) -> list[Network]:
    """The table ``snapshot_aps`` made of ``scans``, as the networks the rules
    and the payload read: one per row of ``aps``, in its order.

    Everything that describes a network - width, security, generation, load,
    the connected mark - is of the BSSID's latest appearance, the one the row
    has its name, band and channel from, so the two never disagree. The signal
    is the row's own: the mean over the scans the access point was heard in,
    None for one that was listed and not heard once."""
    latest = _latest_network_per_bssid(scans)
    return [replace(latest[ap.bssid], signal_dbm=ap.mean_signal_dbm) for ap in aps]


def _new_in_last_snapshot(aps: list[ApSummary]) -> int:
    """How many of ``aps`` first appeared in the most recently included
    snapshot - see ``AreaReport.new_in_last_snapshot``.

    ``per_snapshot`` is oldest-first (same order as ``AreaReport.sources``,
    see ``_ApAccumulator.per_snapshot``'s own docstring), so the last entry
    is always the most recent included snapshot regardless of how many
    there are. An AP with fewer than two entries has no "earlier" to
    compare against and is never counted - this is what makes the
    function return 0, not require a separate guard, when only one
    snapshot (or none) is included."""
    count = 0
    for ap in aps:
        if len(ap.per_snapshot) < 2:
            continue
        *earlier, last = ap.per_snapshot
        if last[1] > 0 and all(heard == 0 for _snapshot_id, heard, _scans in earlier):
            count += 1
    return count


def _latest_network_per_bssid(scans: list[ScanResult]) -> dict[str, Network]:
    """The last (highest-index) appearance of each BSSID within one
    snapshot. ``scans`` is already in index order, so a later scan simply
    overwrites an earlier one in the dict - no sorting or comparison needed.
    """
    latest: dict[str, Network] = {}
    for scan in scans:
        for network in scan.networks:
            latest[network.bssid] = network
    return latest


def _area_name_for(site_id: str, area_id: str, root: Path) -> str:
    """The area's display name from its area.json. An area whose directory
    exists but whose area.json is unreadable (listed ``broken``) keeps its id
    as the name - it is there, and the report says what it can. An id that
    matches no directory at all is UnknownArea, never a name: an unknown id
    used to come back as a 200 with itself as the area name, and "no such area"
    was indistinguishable from "empty"."""
    for entry in list_areas(site_id, root=root):
        if entry.get("area_id") == area_id:
            return area_id if entry.get("broken") else entry["area_name"]
    raise UnknownArea(area_id)


def _connection_key(connection: dict) -> tuple:
    """What counts as "the same connection" for connection_changed below -
    identity (bssid) plus band/channel, not signal or anything measured.
    connected=False collapses every field to the same key regardless of
    what a stale reading happened to carry, so two "not connected" readings
    never look different. A multi-link connection is the address of the
    whole alone: which of its links are up is no other connection."""
    if not connection["connected"]:
        return (False,)
    if connection.get("mld_address"):
        return (True, connection["mld_address"])
    return (True, connection["bssid"], connection["band"], connection["channel"])


def _connection_changed(sources: list[IncludedSnapshot]) -> bool:
    """True when two or more included snapshots recorded a DIFFERING
    connection. Snapshots with no recorded connection (None - an old
    snapshot) are skipped entirely; comparing connection_start values,
    since that is what every included snapshot always has an answer for
    the moment it began (connection_end is more likely to be missing only
    for a run that was itself excluded already, but the same None-skip
    rule would apply to it too - the choice here is which single reading
    represents "this snapshot's connection", not a preference for start
    over end for any other reason)."""
    known = [s.connection_start for s in sources if s.connection_start is not None]
    keys = {_connection_key(c) for c in known}
    return len(keys) > 1


def area_report(
    site_id: str, area_id: str, root: Path | None = None, live_snapshot_id: str | None = None,
    only_snapshot_id: str | None = None,
) -> AreaReport:
    """Every completed snapshot of ``area_id`` (under ``site_id``), merged
    into one AP table - or, with ``only_snapshot_id``, that one snapshot
    alone, computed the same way (a Hedy data card shows one snapshot).

    An area with no completed snapshots (never taken, or all excluded) gets
    an empty ``aps``/``sources`` list - not an error. ``excluded`` is what
    tells the two cases apart: empty too means "nothing to report because
    nothing exists yet"; non-empty with an empty ``aps`` means "every
    snapshot that exists failed to compute".
    """
    root = root or sites_root()
    # The ids come straight from the query string of GET /api/snapshots/area.
    # Through safe_child (_area_dir) like every other id -> path join: an id
    # that cannot name a direct child of <site>/areas/ - "..", an absolute
    # path - is UnknownArea (404), and so is one that names no directory.
    # Before this, the raw join let an absolute area_id read a
    # snapshot-shaped directory anywhere on the disk.
    area_dir = _area_dir(root, site_id, area_id)
    if not area_dir.is_dir():
        raise UnknownArea(area_id)
    area_name = _area_name_for(site_id, area_id, root)
    snapshots_dir = area_dir / SNAPSHOTS_DIRNAME

    # (snapshot detection result, {bssid: latest Network}, snapshot_id) per
    # INCLUDED snapshot, oldest first - identity resolution
    # (ApAccumulator.add_identity) depends on this order to let the most
    # recent snapshot's view win, and per_snapshot below depends on it for
    # the same "oldest first, same order as sources" reason.
    included: list[tuple[DetectionRate, dict[str, Network], str]] = []
    sources: list[IncludedSnapshot] = []
    excluded: list[ExcludedSnapshot] = []

    # Sorted by started_at - the DATA - not by snapshot_id (the directory
    # name): every "most recent wins" decision below (identity resolution in
    # particular) has to be anchored to when a snapshot was actually taken,
    # not to a storage detail that merely usually agrees with it. A broken
    # entry has no started_at; it gets "" (sorts first, arbitrarily) and is
    # excluded on the very next line regardless, so its position never
    # matters.
    entries = sorted(
        list_snapshots(site_id, area_id, root=root, live_snapshot_id=live_snapshot_id),
        key=lambda item: item.get("started_at", ""),
    )
    if only_snapshot_id is not None:
        entries = [kept for kept in entries if kept["snapshot_id"] == only_snapshot_id]
    for entry in entries:
        snapshot_id = entry["snapshot_id"]
        if not entry["broken"] and entry["status"] == "running":
            continue  # the live one: not a result yet, and not a failure
        if not entry["broken"] and entry["status"] == INTERRUPTED:
            # Left "running" by a crash: whatever scans it holds are not a
            # complete measurement. Said in the report, kept on disk.
            excluded.append(ExcludedSnapshot(snapshot_id, "interrupted"))
            continue
        if entry["broken"]:
            # list_snapshots already logged the reason; the entry carries the code
            excluded.append(ExcludedSnapshot(snapshot_id, entry["code"]))
            continue
        if not snapshot_is_readable(entry["formats"]):
            # Recorded without json (a csv / anon-json only snapshot from
            # before json became mandatory): there is nothing this reader
            # could open, and no file is touched to find that out.
            excluded.append(ExcludedSnapshot(snapshot_id, "no_json"))
            continue

        snapshot_dir = snapshots_dir / snapshot_id
        # entry already carries everything read_snapshot_scans and
        # IncludedSnapshot need - no second read_snapshot_meta() call (see
        # this commit's report, item 8).
        scans = read_snapshot_scans(snapshot_dir, entry["warmup_scans"], entry["scan_count"])
        if isinstance(scans, SnapshotUnreadable):
            log.warning("snapshot %s excluded: %s in %s", own_name(snapshot_id), scans.code, scans.file)
            excluded.append(ExcludedSnapshot(snapshot_id, scans.code, scans.file))
            continue

        result = detection_rate([scan.networks for scan in scans])
        if isinstance(result, Uncomputable):
            excluded.append(ExcludedSnapshot(snapshot_id, result.reason))
            continue

        included.append((result, _latest_network_per_bssid(scans), snapshot_id))
        sources.append(
            IncludedSnapshot(
                snapshot_id=entry["snapshot_id"],
                started_at=entry["started_at"],
                source_platform=entry["source_platform"],
                device_label=entry["device_label"],
                interface=entry["interface"],
                scan_count=entry["scan_count"],
                connection_start=entry.get("connection_start"),
                connection_end=entry.get("connection_end"),
                origin=entry.get("origin"),
            )
        )

    aps = merge_snapshots(included)

    return AreaReport(
        area_id=area_id,
        area_name=area_name,
        included_snapshot_count=len(sources),
        # Sum of each included snapshot's own N (detection_rate's n, not
        # meta.scan_count - the two agree whenever warmup_scans is 1, which
        # is always today, but this is the number the merge itself actually
        # used). Every ApSummary.scans equals this same total, since every
        # BSSID gets a contribution - present or zero - from every included
        # snapshot; a mismatch there would mean a bug in the merge above.
        total_scans=sum(detected.n for detected, _identities, _snapshot_id in included),
        aps=aps,
        sources=sources,
        excluded=excluded,
        connection_changed=_connection_changed(sources),
        new_in_last_snapshot=_new_in_last_snapshot(aps),
    )
