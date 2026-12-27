"""Session summaries: recorded sessions, the snapshot adapter, and the
walk-test digest.

The recorded session is built in tmp_path from a recorded fixture: its five
BSSes (intel-scan-2.4ghz.txt) get synthetic BSSIDs, and seven scans are
written with controlled scanned_at values and associated marks. No real
session recording is added to the repository - they carry neighbours' names.

The plan of the seven scans (t_s from scanned_at; the gap between 4 and 5 is
45 s, the rest 35 s, so index x interval would be wrong):

    scan     1    2    3    4    5    6    7
    t_s      0   35   70  105  150  185  220
    A        C    C    C    +    +    +    +     C = present and associated
    B        +    +    -    C    C    C    +     missing once: no absence
    X        +    +    -    -    +    +    +     missing twice between: absence
    D        +    +    +    +    +    -    -     missing at the end: no absence
    E        6    6    6    6   11   11   11     channel change at t=150
    scan 7 carries no associated mark: connected_bssid null.
A is never the strongest BSS (X is louder), so "connected" cannot come from signal.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from glimta.core.models import Network, ScanResult
from glimta.core.recording import SessionMeta, SkippedTurn, write_scan, write_session_meta
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.session_summary import (
    load_session,
    snapshot_summary,
    summarize_loaded,
    summarize_session,
    walktest_summary,
)
from glimta.core.snapshot_report import snapshot_aps
from glimta.core.walktest_report import area_report, events
from glimta.core.walktests import WalkSample

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
T0 = datetime(2026, 9, 29, 8, 0, 0, tzinfo=timezone.utc)   # 10:00 in Stockholm (CEST)
OFFSETS = [0, 35, 70, 105, 150, 185, 220]

A, B, X, D, E = (f"02:00:00:00:00:0{i}" for i in range(1, 6))


def _base() -> dict[str, Network]:
    nets = parse_scan((FIXTURES / "intel-scan-2.4ghz.txt").read_text(encoding="utf-8"))
    names = {A: -70.0, B: -65.0, X: -40.0, D: -80.0, E: -75.0}
    return {bssid: replace(n, bssid=bssid, ssid=f"net-{bssid[-1]}", hidden=False,
                           associated=False, signal_dbm=signal, channel=6)
            for n, (bssid, signal) in zip(nets, names.items())}


def _session_scans() -> list[ScanResult]:
    base = _base()
    present = {
        A: {1, 2, 3, 4, 5, 6, 7},
        B: {1, 2, 4, 5, 6, 7},
        X: {1, 2, 5, 6, 7},
        D: {1, 2, 3, 4, 5},
        E: {1, 2, 3, 4, 5, 6, 7},
    }
    connected = {1: A, 2: A, 3: A, 4: B, 5: B, 6: B}
    scans = []
    for index, offset in enumerate(OFFSETS, start=1):
        nets = []
        for bssid, when in present.items():
            if index not in when:
                continue
            n = replace(base[bssid], associated=connected.get(index) == bssid)
            if bssid == E and index >= 5:
                n = replace(n, channel=11)
            nets.append(n)
        scans.append(ScanResult(networks=nets, interface="wlan0", source="iw:wlan0",
                                scanned_at=(T0 + timedelta(seconds=offset)).isoformat()))
    return scans


def _aps(summary):
    return {ap.bssid: ap for ap in summary.aps}


def test_times_come_from_scanned_at():
    s = summarize_session(_session_scans(), tz=ZoneInfo("Europe/Stockholm"))
    assert [e.t_s for e in s.scans] == [0.0, 35.0, 70.0, 105.0, 150.0, 185.0, 220.0]
    assert (s.scan_count, s.duration_s, s.interval_s_median) == (7, 220.0, 35.0)
    assert s.seen_basis == "listed" and s.connection_basis == "associated_flag"


def test_local_clock_time_has_no_date_and_no_offset():
    s = summarize_session(_session_scans(), tz=ZoneInfo("Europe/Stockholm"))
    assert [e.local_hhmm for e in s.scans] == ["10:00", "10:00", "10:01", "10:01", "10:02", "10:03", "10:03"]
    assert all(len(e.local_hhmm) == 5 and ":" in e.local_hhmm for e in s.scans)
    assert "2026" not in str(s.to_dict()["scans"]) and "+02" not in str(s.to_dict()["scans"])


def test_the_connected_ap_comes_from_the_associated_mark():
    s = summarize_session(_session_scans(), tz=timezone.utc)
    assert [e.connected_bssid for e in s.scans] == [A, A, A, B, B, B, None]
    aps = _aps(s)
    assert (aps[A].connected_in, aps[B].connected_in, aps[X].connected_in) == (3, 3, 0)


def test_one_missed_scan_is_not_an_absence():
    ap = _aps(summarize_session(_session_scans(), tz=timezone.utc))[B]
    assert (ap.seen, ap.scans, ap.absences) == (6, 7, ())


def test_two_missed_scans_between_presences_are_an_absence():
    ap = _aps(summarize_session(_session_scans(), tz=timezone.utc))[X]
    assert [a.to_dict() for a in ap.absences] == [{"from_t_s": 70.0, "to_t_s": 105.0, "missed": 2}]
    assert (ap.first_seen_t_s, ap.last_seen_t_s) == (0.0, 220.0)


def test_missing_at_the_end_is_not_an_absence():
    ap = _aps(summarize_session(_session_scans(), tz=timezone.utc))[D]
    assert (ap.absences, ap.last_seen_t_s, ap.seen) == ((), 150.0, 5)


def test_a_channel_change():
    ap = _aps(summarize_session(_session_scans(), tz=timezone.utc))[E]
    assert [c.to_dict() for c in ap.channel_changes] == [{"t_s": 150.0, "from": 6, "to": 11}]
    assert ap.channels_seen == (6, 11)


def test_signal_statistics_over_the_listed_scans():
    ap = _aps(summarize_session(_session_scans(), tz=timezone.utc))[A]
    assert (ap.signal_min_dbm, ap.signal_max_dbm, ap.signal_mean_dbm) == (-70.0, -70.0, -70.0)
    assert ap.to_dict()["bands_seen"] == ["2.4"]


# --- the loader ------------------------------------------------------------------------


def _write_session(root: Path, session_id: str, skipped: bool = True) -> None:
    session_dir = root / session_id
    session_dir.mkdir(parents=True)
    scans = _session_scans()
    for index, scan in enumerate(scans, start=1):
        write_scan(session_dir, index, scan, ["json"])
    turns = [SkippedTurn(turn=5, at_utc="2026-09-29T08:02:10+00:00", reason="busy")] if skipped else []
    write_session_meta(session_dir, SessionMeta(
        session_id=session_id, started_at=T0.isoformat(), interval_minutes=0.5,
        formats=["json"], scan_count=len(scans), status="done", skipped_turns=turns))


def test_the_loader_lists_a_skipped_turn_and_a_missing_file(tmp_path):
    _write_session(tmp_path, "s1")
    (tmp_path / "s1" / "scan_03.json").unlink()
    loaded = load_session("s1", root=tmp_path)
    assert loaded.indices == [1, 2, 4, 5, 6, 7]
    assert loaded.missing == [
        {"kind": "unreadable", "ref": "local:s1/3", "code": "record_missing"},
        {"kind": "skipped_turn", "turn": 5, "at_utc": "2026-09-29T08:02:10+00:00", "reason": "busy"},
    ]
    s = summarize_loaded(loaded, tz=timezone.utc)
    # Scan 3 is not invented: six entries, their own indices, and scan 3's
    # time is simply not there.
    assert [(e.index, e.t_s) for e in s.scans] == [(1, 0.0), (2, 35.0), (4, 105.0), (5, 150.0),
                                                   (6, 185.0), (7, 220.0)]
    assert len(s.to_dict()["missing"]) == 2


def test_a_complete_session_round_trips_through_the_files(tmp_path):
    _write_session(tmp_path, "s2", skipped=False)
    from_files = summarize_loaded(load_session("s2", root=tmp_path), tz=timezone.utc)
    in_memory = summarize_session(_session_scans(), tz=timezone.utc)
    assert from_files.to_dict() == in_memory.to_dict()


# --- snapshot adapter ---------------------------------------------------------------------


def _snapshot_scans():
    """Three scans: the reference and two counted. AP 1's last_seen moves
    every time (heard 2/2), AP 2's never (0/2)."""
    scans = []
    for i in range(3):
        nets = [Network(bssid="02:00:00:00:01:01", ssid="a", band="5", channel=36,
                        signal_dbm=-50.0, last_seen_boottime_s=100.0 + i),
                Network(bssid="02:00:00:00:01:02", ssid="b", band="5", channel=40,
                        signal_dbm=-60.0, last_seen_boottime_s=100.0)]
        scans.append(ScanResult(networks=nets, scanned_at=(T0 + timedelta(seconds=i)).isoformat()))
    return scans


def test_the_snapshot_adapter_passes_the_ap_table_through():
    scans = _snapshot_scans()
    start = {"connected": True, "bssid": "02:00:00:00:01:01"}
    summary = snapshot_summary(scans, "snap-1", connection_start=start, connection_end=None)
    assert summary.seen_basis == "fresh" and summary.n == 2
    assert list(summary.aps) == snapshot_aps(scans, "snap-1")
    d = summary.to_dict()
    assert d["connection_start"] == start and d["connection_end"] is None
    assert {a["bssid"]: a["heard"] for a in d["aps"]} == {"02:00:00:00:01:01": 2, "02:00:00:00:01:02": 0}
    assert "seen" not in d["aps"][0]   # the fresh count keeps ApSummary's own name


# --- walk-test ---------------------------------------------------------------------------


_WT0 = datetime(2026, 9, 29, 8, 0, 0, tzinfo=timezone.utc)


def _sample(i, connected=True, signal=-70.0, bssid="aa:aa:aa:aa:aa:aa"):
    return WalkSample(
        at_utc=(_WT0 + timedelta(seconds=i)).isoformat(timespec="seconds"),
        connected=connected, bssid=bssid if connected else None,
        signal_dbm=signal if connected else None, signal_avg_dbm=None,
        tx_bitrate_mbps=None, rx_bitrate_mbps=None, tx_retries=None, tx_failed=None,
        beacon_loss=None, rx_bytes=None, tx_bytes=None, associated_at_boottime_s=1.0,
    )


def test_a_drop_carries_the_last_connected_signal():
    samples = [_sample(0, signal=-60.0), _sample(1, signal=-78.0),
               _sample(2, connected=False), _sample(3, connected=False), _sample(4, signal=-65.0)]
    drops = [e for e in events(samples) if e["kind"] == "drop"]
    assert drops == [{"t_s": 2.0, "kind": "drop", "duration_s": 2.0,
                      "from_bssid": "aa:aa:aa:aa:aa:aa", "from_dbm": -78.0,
                      "to_bssid": "aa:aa:aa:aa:aa:aa"}]


def test_a_drop_at_the_very_start_has_no_signal_before_it():
    samples = [_sample(0, connected=False), _sample(1, connected=False), _sample(2, signal=-60.0)]
    drops = [e for e in events(samples) if e["kind"] == "drop"]
    assert drops[0]["from_dbm"] is None and drops[0]["from_bssid"] is None


def test_the_report_keeps_every_existing_key():
    """Key sets of area_report before from_dbm (read from the code at
    54447a1): the top level, and each event kind. The summary work only
    added from_dbm to drop."""
    samples = [_sample(0), _sample(1, connected=False), _sample(2, bssid="bb:bb:bb:bb:bb:bb"),
               _sample(3, bssid="aa:aa:aa:aa:aa:aa")]
    report = area_report(samples)
    assert set(report) == {"connection", "signal", "rate", "reliability", "events", "signal_series"}
    kinds = {e["kind"]: set(e) for e in report["events"]}
    # to_bssid was added to the drop later; nothing else changed.
    assert kinds["drop"] == {"t_s", "kind", "duration_s", "from_bssid", "from_dbm", "to_bssid"}
    assert kinds["roam"] == {"t_s", "kind", "from_bssid", "to_bssid", "from_dbm", "to_dbm"}


def test_the_walktest_digest():
    samples = [_sample(0, signal=-60.0), _sample(1, signal=-78.0),
               _sample(2, connected=False), _sample(3, signal=-65.0)]
    digest = walktest_summary(area_report(samples))
    assert set(digest) == {"connection", "signal", "events", "surroundings"}
    assert digest["connection"]["drops"]["count"] == 1
    assert (digest["signal"]["min_dbm"], digest["signal"]["max_dbm"]) == (-78.0, -60.0)
    assert digest["signal"]["unknown_count"] == 0
    assert walktest_summary(area_report([*samples, _sample(4, signal=None)]))["signal"]["unknown_count"] == 1
    assert digest["events"][0]["from_dbm"] == -78.0
    assert digest["surroundings"] is None
