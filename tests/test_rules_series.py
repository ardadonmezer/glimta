"""Series rules over a session summary.

Sessions are synthetic, built in memory and summarised with the session
summary builder (session_summary.summarize_session), as
tests/test_session_summary.py does. Scans are 30 s apart from 2026-09-29
08:00 UTC unless a test says otherwise.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from glimta.core.models import Network, ScanResult
from glimta.core.rules import CATALOG_SERIES, evaluate_series
from glimta.core.session_summary import summarize_session

T0 = datetime(2026, 9, 29, 8, 0, 0, tzinfo=timezone.utc)


def _n(bssid, ssid="home", channel=36, dbm=-60.0, assoc=False):
    return Network(bssid=bssid, ssid=ssid, hidden=ssid is None, band="5", channel=channel,
                   freq_mhz=5000 + 5 * channel, signal_dbm=dbm, associated=assoc)


def _summary(*scans, step=30):
    results = [ScanResult(networks=list(nets), scanned_at=(T0 + timedelta(seconds=i * step)).isoformat())
               for i, nets in enumerate(scans)]
    return summarize_session(results, tz=timezone.utc)


def _run(*scans, picked_ssid=None, **kw):
    return evaluate_series(_summary(*scans, **kw), picked_ssid=picked_ssid).results


def test_every_series_rule_is_always_present():
    r = _run([_n("a1", assoc=True)], [_n("a1", assoc=True)])
    assert tuple(r) == CATALOG_SERIES
    single = _run([_n("a1", assoc=True)])
    assert all((x.status, x.reason) == ("unknown", "single_scan") for x in single.values())


def test_interval():
    r = _run([_n("a1", assoc=True)], [_n("a1", assoc=True)], [_n("a1", assoc=True)])
    assert r["series.interval"].value == {"interval_s_median": 30.0, "scan_count": 3,
                                          "duration_s": 60.0, "seen_basis": "listed"}


def test_an_own_channel_change():
    """Own a2 moves from 36 to 40 at the third scan (t=60, 08:01 UTC). The
    neighbour's change is not the own network's."""
    scans = [
        [_n("a1", assoc=True), _n("a2", channel=36), _n("z", ssid="other", channel=1)],
        [_n("a1", assoc=True), _n("a2", channel=36), _n("z", ssid="other", channel=6)],
        [_n("a1", assoc=True), _n("a2", channel=40), _n("z", ssid="other", channel=6)],
    ]
    assert _run(*scans)["series.own_channel_change"].value == {"changes": [
        {"ap": "a2", "t_s": 60.0, "local_hhmm": "08:01", "from_channel": 36, "to_channel": 40},
    ]}


def _absence_session():
    """a1 is connected in scans 1-2, then missing in 3-4 (not connected),
    then listed again: a real gap, and evidence even though a1 had been the
    connected AP. a2 misses scan 2 only; a3 misses scans 3 and 4."""
    return [
        [_n("a1", assoc=True), _n("a2"), _n("a3")],
        [_n("a1", assoc=True), _n("a3")],
        [_n("a2")],
        [_n("a2")],
        [_n("a1"), _n("a2"), _n("a3")],
    ]


def test_own_absence_and_a_single_miss():
    r = _run(*_absence_session())["series.own_absent"]
    # a1 is listed too (an earlier version excluded it as connected_excluded).
    assert r.value["absences"] == [
        {"ap": "a1", "from_t_s": 60.0, "to_t_s": 90.0, "from_hhmm": "08:01", "to_hhmm": "08:01",
         "missed": 2, "was_connected_before": True},
        {"ap": "a3", "from_t_s": 60.0, "to_t_s": 90.0, "from_hhmm": "08:01", "to_hhmm": "08:01",
         "missed": 2, "was_connected_before": False},
    ]
    assert "connected_excluded" not in r.value
    # a2 is present in scans 3-4 while a1 and a3 are gone: not all at once.
    assert r.flags == ()


def test_the_connected_ap_drops_goes_missing_and_comes_back():
    """Scan 1: a1 connected. Scans 2-3: no connection, a1 not listed. Scan 4:
    a1 listed again. The absence counts, and it follows the connection."""
    scans = [
        [_n("a1", assoc=True), _n("a2")],
        [_n("a2")],
        [_n("a2")],
        [_n("a1"), _n("a2")],
    ]
    rows = _run(*scans)["series.own_absent"].value["absences"]
    assert [(r["ap"], r["missed"], r["was_connected_before"]) for r in rows] == [("a1", 2, True)]


def test_all_own_absent_together():
    """Both own APs gone in scans 3 and 4 (the connected one too - the
    question is whether the whole network was gone)."""
    scans = [
        [_n("a1", assoc=True), _n("a2"), _n("z", ssid="other")],
        [_n("a1", assoc=True), _n("a2"), _n("z", ssid="other")],
        [_n("z", ssid="other")],
        [_n("z", ssid="other")],
        [_n("a1", assoc=True), _n("a2"), _n("z", ssid="other")],
    ]
    r = _run(*scans)["series.own_absent"]
    assert r.flags == ("all_own_absent_together",)
    assert r.value["all_own_absent"] == [{"from_t_s": 60.0, "to_t_s": 90.0, "missed": 2}]
    # a2 back in scan 4: only one scan with every own AP gone - no flag.
    scans[3] = [_n("a2"), _n("z", ssid="other")]
    assert _run(*scans)["series.own_absent"].flags == ()


def test_signal_range_boundary():
    unstable = _run([_n("a1", dbm=-60.0, assoc=True)], [_n("a1", dbm=-75.0, assoc=True)])
    assert unstable["series.own_signal_range"].cls == "unstable"
    assert unstable["series.own_signal_range"].value["per_ap"][0]["range_db"] == 15.0
    stable = _run([_n("a1", dbm=-60.0, assoc=True)], [_n("a1", dbm=-74.0, assoc=True)])
    assert stable["series.own_signal_range"].cls == "stable"


def test_back_and_forth():
    seq = ["A", "B", "A", "B", "A"]
    r = _run(*[[_n("A", assoc=c == "A"), _n("B", assoc=c == "B")] for c in seq])["series.connection"]
    assert r.flags == ("back_and_forth",) and r.value["back_and_forth_count"] == 3
    assert [s["to_ap"] for s in r.value["switches"]] == ["B", "A", "B", "A"]
    once = _run(*[[_n("A", assoc=c == "A"), _n("B", assoc=c == "B")] for c in ["A", "B", "A"]])
    assert once["series.connection"].flags == ()


def test_a_scan_without_a_connection():
    r = _run([_n("a1", assoc=True)], [_n("a1")], [_n("a1", assoc=True)])["series.connection"]
    assert r.value["not_connected"] == [{"t_s": 30.0, "local_hhmm": "08:00"}]
    assert r.value["switches"] == []
    assert [s["ap"] for s in r.value["per_scan"]] == ["a1", None, "a1"]


def test_a_hidden_own_network():
    r = _run([_n("h1", ssid=None, assoc=True)], [_n("h1", ssid=None, assoc=True)])
    for rule in ("series.own_channel_change", "series.own_absent", "series.own_signal_range"):
        assert (r[rule].status, r[rule].reason) == ("unknown", "own_network_hidden")
    assert r["series.connection"].status == "computed"


def test_a_picked_ssid_and_no_own_network():
    scans = [[_n("a1", dbm=-60.0), _n("z", ssid="other")], [_n("a1", dbm=-80.0), _n("z", ssid="other")]]
    picked = evaluate_series(_summary(*scans), picked_ssid="home")
    assert picked.subject.to_dict()["own_basis"] == "user_pick"
    assert picked.results["series.own_signal_range"].cls == "unstable"
    none = _run(*scans)
    assert none["series.own_absent"].reason == "no_own_network"
    assert none["series.connection"].value["not_connected"][0]["t_s"] == 0.0
