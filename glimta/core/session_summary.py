"""Session summaries for Hedy.

Three summaries, one per kind of recording:

- Auto-scan session: its OWN structure, built here. "Seen" means LISTED
  in a scan (seen_basis "listed"), with time fields.
- Snapshot: the existing ApSummary rows, unchanged. There "heard" means
  FRESH - the platform updated the BSS's entry between two scans, so its
  last_seen rose (seen_basis "fresh").
- Walk-test: a digest of walktest_report.area_report per area.

The two "seen" meanings never share a field: the auto-scan rows say `seen`,
the snapshot rows keep ApSummary's `heard`.

BSSIDs and SSIDs here are raw; tokenising them for the payload is
glimta.core.hedy_payload's job.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from pathlib import Path

from glimta.core import scan_age
from glimta.core.anonymise import source_kind
from glimta.core.connections import connections_of
from glimta.core.detection_rate import Uncomputable
from glimta.core.history_source import (
    HistoryError,
    LocalFilesystemSource,
    ScanNotFound,
    SourceRegistry,
    load_record,
)
from glimta.core.models import ScanResult
from glimta.core.models.vocabulary import SCAN_FRESHNESS_UNKNOWN
from glimta.core.recording import read_session_meta, scans_root
from glimta.core.scan_schema import (
    ScanRecordError,
    SchemaFromNewerGlimta,
    UnsupportedSchemaVersion,
)
from glimta.core.snapshot_report import ApSummary, snapshot_aps

#: Auto-scan: a BSS counts as seen in a scan when the scan LISTS it. The kernel
#: lists what this card heard within roughly the last 30 s before the scan
#: finished; background scans between two of ours may feed that list, and the
#: AP the card is connected to stays listed for as long as it is connected -
#: so the connected AP's presence is no evidence of anything.
SEEN_BASIS_LISTED = "listed"
#: Snapshot: FRESH - the platform updated the BSS's entry between two scans
#: (detection_rate).
SEEN_BASIS_FRESH = "fresh"
#: Which BSS a scan was connected to: the scan's own "associated" marks, read
#: by glimta.core.connections. A scan is connected, not connected or unknown;
#: connected_bssid is null unless there is exactly one connection.
CONNECTION_BASIS = "associated_flag"
#: The closed sets a session block carries: seen_basis values, the kinds of a
#: missing entry and the record codes of an unreadable one.
SEEN_BASES = (SEEN_BASIS_LISTED, SEEN_BASIS_FRESH)
MISSING_UNREADABLE = "unreadable"
MISSING_SKIPPED_TURN = "skipped_turn"
MISSING_KINDS = (MISSING_UNREADABLE, MISSING_SKIPPED_TURN)
RECORD_MISSING = "record_missing"
RECORD_SCHEMA = "record_schema"
RECORD_INVALID = "record_invalid"
RECORD_UNREADABLE = "record_unreadable"
RECORD_CODES = (RECORD_MISSING, RECORD_SCHEMA, RECORD_INVALID, RECORD_UNREADABLE)

#: An AP missing in fewer consecutive scans than this is not an absence: one
#: missed listing is within what a scan's timing can explain.
MIN_ABSENCE_SCANS = 2


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _round1(value: float | None) -> float | None:
    return None if value is None else round(value, 1)


@dataclass(frozen=True)
class ScanEntry:
    index: int
    t_s: float
    local_hhmm: str
    #: The representative BSSID of the one connection; None when there is none
    #: or more than one.
    connected_bssid: str | None
    count: int
    #: One of connections.CONNECTION_STATES.
    connection: str
    #: Every BSSID marked as connected: the links of one multi-link
    #: connection, or two connections.
    connected_bssids: tuple[str, ...] = ()
    #: What the one connection is recognised by from scan to scan. Not in
    #: to_dict: it can be an MLD address.
    connection_key: str | None = None
    #: The connected BSSIDs that say which network is the user's own.
    own_bssids: tuple[str, ...] = ()
    #: The listed BSSIDs whose own mark is unknown.
    unknown_bssids: tuple[str, ...] = ()
    #: How old the scan is as a whole (scan_age.freshness). Not in to_dict.
    freshness: str = SCAN_FRESHNESS_UNKNOWN

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "t_s": self.t_s,
            "local_hhmm": self.local_hhmm,
            "connected_bssid": self.connected_bssid,
            "count": self.count,
            "connection": self.connection,
            "connected_bssids": list(self.connected_bssids),
        }


@dataclass(frozen=True)
class Absence:
    """Missing in `missed` consecutive scans, from the scan at `from_t_s` to
    the scan at `to_t_s` (both the missing ones), listed before and after."""

    from_t_s: float
    to_t_s: float
    missed: int

    def to_dict(self) -> dict:
        return {"from_t_s": self.from_t_s, "to_t_s": self.to_t_s, "missed": self.missed}


@dataclass(frozen=True)
class ChannelChange:
    t_s: float
    from_channel: int
    to_channel: int

    def to_dict(self) -> dict:
        return {"t_s": self.t_s, "from": self.from_channel, "to": self.to_channel}


@dataclass(frozen=True)
class SessionAp:
    bssid: str
    ssid: str | None
    hidden: bool
    bands_seen: tuple[str, ...]
    channels_seen: tuple[int, ...]
    seen: int
    scans: int
    first_seen_t_s: float
    last_seen_t_s: float
    absences: tuple[Absence, ...]
    channel_changes: tuple[ChannelChange, ...]
    signal_min_dbm: float | None
    signal_max_dbm: float | None
    signal_mean_dbm: float | None
    #: In how many scans this BSS was marked as connected, and in how many its
    #: mark was unknown.
    connected_in: int
    connection_unknown_in: int = 0

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "hidden": self.hidden,
            "bands_seen": list(self.bands_seen),
            "channels_seen": list(self.channels_seen),
            "seen": self.seen,
            "scans": self.scans,
            "first_seen_t_s": self.first_seen_t_s,
            "last_seen_t_s": self.last_seen_t_s,
            "absences": [a.to_dict() for a in self.absences],
            "channel_changes": [c.to_dict() for c in self.channel_changes],
            "signal_min_dbm": self.signal_min_dbm,
            "signal_max_dbm": self.signal_max_dbm,
            "signal_mean_dbm": self.signal_mean_dbm,
            "connected_in": self.connected_in,
            "connection_unknown_in": self.connection_unknown_in,
        }


@dataclass(frozen=True)
class SessionSummary:
    scan_count: int
    duration_s: float
    interval_s_median: float | None
    scans: tuple[ScanEntry, ...]
    aps: tuple[SessionAp, ...]
    #: Turns and files that did not yield a scan (from the loader); never
    #: filled in by guessing.
    missing: tuple[dict, ...] = ()
    seen_basis: str = SEEN_BASIS_LISTED
    connection_basis: str = CONNECTION_BASIS

    def to_dict(self) -> dict:
        return {
            "seen_basis": self.seen_basis,
            "connection_basis": self.connection_basis,
            "scan_count": self.scan_count,
            "duration_s": self.duration_s,
            "interval_s_median": self.interval_s_median,
            "scans": [s.to_dict() for s in self.scans],
            "aps": [a.to_dict() for a in self.aps],
            "missing": list(self.missing),
        }


def _entry(scan: ScanResult, index: int, t_s: float, local_hhmm: str) -> ScanEntry:
    found = connections_of(scan.networks)
    return ScanEntry(
        index=index,
        t_s=t_s,
        local_hhmm=local_hhmm,
        connected_bssid=found.only.bssids[0] if found.only else None,
        count=len(scan.networks),
        connection=found.state,
        connected_bssids=tuple(b for c in found.connections for b in c.bssids),
        connection_key=found.only.key if found.only else None,
        own_bssids=tuple(b for c in found.own for b in c.bssids),
        unknown_bssids=found.unknown_bssids,
        freshness=scan_age.freshness(scan.networks, source_kind(scan.source)),
    )


def _absences(present: list[bool], times: list[float]) -> list[Absence]:
    out = []
    i = 0
    while i < len(present):
        if present[i]:
            i += 1
            continue
        start = i
        while i < len(present) and not present[i]:
            i += 1
        # [start, i) is a run of missing scans.
        listed_before = any(present[:start])
        listed_after = i < len(present)
        missed = i - start
        if listed_before and listed_after and missed >= MIN_ABSENCE_SCANS:
            out.append(Absence(times[start], times[i - 1], missed))
    return out


def summarize_session(
    scans: list[ScanResult],
    tz: tzinfo | None = None,
    indices: list[int] | None = None,
    missing: list[dict] | None = None,
) -> SessionSummary:
    """The auto-scan summary of a session's scans, in recording order.

    t_s is measured from the first scan's scanned_at - the real clock, not
    index x interval, because turns drift and some are skipped. local_hhmm is
    the wall-clock time in `tz` (by default the machine's own zone, each
    instant with its own offset, so a summer scan keeps summer time), with
    no date and no offset in it.
    """
    scans = list(scans)
    if indices is None:
        indices = list(range(1, len(scans) + 1))
    if not scans:
        return SessionSummary(0, 0.0, None, (), (), tuple(missing or ()))

    stamps = [_parse_time(s.scanned_at) for s in scans]
    times = [_round1((t - stamps[0]).total_seconds()) for t in stamps]
    entries = tuple(
        _entry(scans[place], indices[place], times[place], stamps[place].astimezone(tz).strftime("%H:%M"))
        for place in range(len(scans))
    )
    gaps = [b - a for a, b in zip(times, times[1:])]

    by_scan: list[dict] = []
    for scan in scans:
        here = {}
        for n in scan.networks:
            here.setdefault(n.bssid, n)
        by_scan.append(here)
    # Every BSSID listed at least once, in order of first appearance.
    order = list(dict.fromkeys(address for heard in by_scan for address in heard))

    aps = []
    for bssid in order:
        present = [bssid in heard for heard in by_scan]
        listed = [(place, by_scan[place][bssid]) for place in range(len(scans)) if present[place]]
        latest = listed[-1][1]
        signals = [net.signal_dbm for _, net in listed if net.signal_dbm is not None]
        changes = []
        previous = None
        for i, n in listed:
            if n.channel is None:
                continue
            if previous is not None and n.channel != previous:
                changes.append(ChannelChange(times[i], previous, n.channel))
            previous = n.channel
        aps.append(SessionAp(
            bssid=bssid,
            ssid=latest.ssid,
            hidden=latest.hidden,
            bands_seen=tuple(sorted({net.band for _, net in listed if net.band is not None})),
            channels_seen=tuple(sorted({net.channel for _, net in listed if net.channel is not None})),
            seen=len(listed),
            scans=len(scans),
            first_seen_t_s=times[listed[0][0]],
            last_seen_t_s=times[listed[-1][0]],
            absences=tuple(_absences(present, times)),
            channel_changes=tuple(changes),
            signal_min_dbm=min(signals) if signals else None,
            signal_max_dbm=max(signals) if signals else None,
            signal_mean_dbm=_round1(statistics.fmean(signals)) if signals else None,
            connected_in=sum(1 for e in entries if bssid in e.connected_bssids),
            connection_unknown_in=sum(1 for e in entries if bssid in e.unknown_bssids),
        ))

    return SessionSummary(
        scan_count=len(scans),
        duration_s=times[-1],
        interval_s_median=_round1(statistics.median(gaps)) if gaps else None,
        scans=entries,
        aps=tuple(aps),
        missing=tuple(missing or ()),
    )


# --- loading an auto-scan session -----------------------------------------------


@dataclass
class LoadedSession:
    session_id: str
    scans: list[ScanResult] = field(default_factory=list)
    indices: list[int] = field(default_factory=list)
    missing: list[dict] = field(default_factory=list)


def _record_code(exc: Exception) -> str:
    if isinstance(exc, ScanNotFound):
        return RECORD_MISSING
    if isinstance(exc, (UnsupportedSchemaVersion, SchemaFromNewerGlimta)):
        return RECORD_SCHEMA
    if isinstance(exc, ScanRecordError):
        return RECORD_INVALID
    return RECORD_UNREADABLE


def load_session(session_id: str, root: Path | None = None) -> LoadedSession:
    """A session's scans through the history source (refs local:<id>/1 ..
    local:<id>/<scan_count>). A skipped turn wrote no file and used no
    number; it is listed in `missing` from the session meta. A numbered file
    that cannot be read is listed too, with its record code. Nothing missing
    is filled in. A broken session meta raises BrokenSessionMeta."""
    root = Path(root) if root is not None else scans_root()
    meta = read_session_meta(root / session_id)
    registry = SourceRegistry([LocalFilesystemSource(root)])
    loaded = LoadedSession(session_id)
    for number in range(1, meta.scan_count + 1):
        ref = f"local:{session_id}/{number}"
        try:
            record = load_record(ref, registry)
        except (HistoryError, ScanRecordError, OSError, ValueError) as exc:
            loaded.missing.append({"kind": MISSING_UNREADABLE, "ref": ref, "code": _record_code(exc)})
            continue
        loaded.scans.append(record.result)
        loaded.indices.append(number)
    for turn in meta.skipped_turns:
        loaded.missing.append({"kind": MISSING_SKIPPED_TURN, "turn": turn.turn,
                               "at_utc": turn.at_utc, "reason": turn.reason})
    return loaded


def summarize_loaded(loaded: LoadedSession, tz: tzinfo | None = None) -> SessionSummary:
    return summarize_session(loaded.scans, tz, loaded.indices, loaded.missing)


# --- snapshot ------------------------------------------------------------------------


@dataclass(frozen=True)
class SnapshotSummary:
    """The snapshot's existing AP table, passed through: nothing recomputed,
    ApSummary's fields keep their meaning ("heard" = fresh)."""

    n: int | None
    aps: tuple[ApSummary, ...]
    connection_start: dict | None
    connection_end: dict | None
    seen_basis: str = SEEN_BASIS_FRESH

    def to_dict(self) -> dict:
        return {
            "seen_basis": self.seen_basis,
            "n": self.n,
            "aps": [a.to_dict() for a in self.aps],
            "connection_start": self.connection_start,
            "connection_end": self.connection_end,
        }


def _as_dict(connection) -> dict | None:
    if connection is None or isinstance(connection, dict):
        return connection
    return connection.to_dict()


def snapshot_summary(
    scans: list[ScanResult], snapshot_id: str, connection_start=None, connection_end=None
) -> SnapshotSummary | Uncomputable:
    """snapshot_report.snapshot_aps, wrapped. Uncomputable passes through as
    is. n is detection_rate's N, which every ApSummary.scans carries."""
    aps = snapshot_aps(scans, snapshot_id)
    if isinstance(aps, Uncomputable):
        return aps
    return SnapshotSummary(
        n=aps[0].scans if aps else None,
        aps=tuple(aps),
        connection_start=_as_dict(connection_start),
        connection_end=_as_dict(connection_end),
    )


# --- walk-test -----------------------------------------------------------------------


def walktest_summary(area_report: dict) -> dict:
    """One area of walktest_report.area_report, reduced to what Hedy reads."""
    conn = area_report.get("connection", {})
    sig = area_report.get("signal", {})
    return {
        "connection": {"ratio": conn.get("connected_ratio"), "drops": conn.get("drops")},
        "signal": {"min_dbm": sig.get("min_dbm"), "mean_dbm": sig.get("mean_dbm"),
                   "max_dbm": sig.get("max_dbm"),
                   # The connected samples these three say nothing about.
                   "unknown_count": sig.get("unknown_count")},
        "events": [dict(e) for e in area_report.get("events", [])],
        "surroundings": area_report.get("surroundings"),
    }
