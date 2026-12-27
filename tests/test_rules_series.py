"""Series rules over a session summary.

Sessions are synthetic, built in memory and summarised with the session
summary builder (session_summary.summarize_session), as
tests/test_session_summary.py does. Scans are 30 s apart from 2026-09-29
08:00 UTC unless a test says otherwise.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from glimta.core.models import Network, ScanResult
from glimta.core.rules import CATALOG_SERIES, evaluate_series
from glimta.core.session_summary import summarize_session

T0 = datetime(2026, 9, 29, 8, 0, 0, tzinfo=timezone.utc)


def _n(bssid, ssid="home", channel=36, dbm=-60.0, assoc=False, mld=None, link=None, hidden=None):
    return Network(bssid=bssid, ssid=ssid, hidden=ssid is None if hidden is None else hidden, band="5", channel=channel,
                   freq_mhz=5000 + 5 * channel, signal_dbm=dbm, associated=assoc, mld_address=mld, mlo_link_id=link)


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
    assert r.value["connection_unknown"] == []
    assert [s["ap"] for s in r.value["per_scan"]] == ["a1", None, "a1"]


def test_a_scan_that_does_not_say_is_not_a_scan_without_a_connection():
    """Unknown marks, and a scan with no record at all, are listed apart."""
    r = _run([_n("a1", assoc=None)], [_n("a1", assoc=False)], [], [_n("a1", assoc=True)])["series.connection"]
    assert [s["t_s"] for s in r.value["not_connected"]] == [30.0]
    assert [s["t_s"] for s in r.value["connection_unknown"]] == [0.0, 60.0]


def _links(one, two):
    """The two links of one multi-link connection, each marked or not."""
    return [_n("a1", assoc=one, mld="m1", link=1), _n("a2", assoc=two, mld="m1", link=0)]


def test_a_multi_link_connection_is_one_connection():
    summary = _summary(_links(True, True), _links(True, True))
    assert [(s.connection, s.connected_bssid, s.connected_bssids) for s in summary.scans] == [
        ("connected", "a2", ("a2", "a1"))] * 2
    assert {ap.bssid: ap.connected_in for ap in summary.aps} == {"a1": 2, "a2": 2}
    found = evaluate_series(summary)
    assert (found.subject.ssid, found.subject.basis) == ("home", "link")
    value = found.results["series.connection"].value
    assert (value["not_connected"], value["connection_unknown"], value["switches"]) == ([], [], [])
    assert "m1" not in str(summary.to_dict())


def test_a_roam_is_a_change_of_connection_not_of_its_links():
    same = _run(_links(True, True), _links(True, False), _links(False, True), _links(True, True))
    assert same["series.connection"].value["switches"] == []
    other = [*_links(False, False), _n("b1", assoc=True, mld="m2", link=0)]
    away = _run(_links(True, True), _links(True, False), other)["series.connection"]
    assert [(s["from_ap"], s["to_ap"]) for s in away.value["switches"]] == [("a1", "b1")]


def test_two_connections_choose_the_own_network_only_under_one_name():
    def subject(second, **kw):
        scan = [_n("a1", assoc=True), _n("a2", ssid=second, assoc=True)]
        return evaluate_series(_summary(scan, scan), **kw).subject

    assert (subject("home").ssid, subject("home").basis) == ("home", "link")
    assert (subject("other").ssid, subject("other").basis) == (None, "none")
    assert (subject("other", picked_ssid="other").ssid, subject("other", picked_ssid="other").basis) == (
        "other", "user_pick")
    # Scans that do choose one still do, and the two-connection scan is neither
    # "not connected" nor a switch.
    two = [_n("a1", assoc=True), _n("z", ssid="other", assoc=True)]
    mixed = evaluate_series(_summary([_n("a1", assoc=True), _n("z", ssid="other")], two))
    assert mixed.subject.ssid == "home"
    value = mixed.results["series.connection"].value
    assert (value["not_connected"], value["connection_unknown"], value["switches"]) == ([], [], [])


def test_whether_the_ap_was_connected_before_it_went_can_be_unknown():
    for mark in (True, False, None):
        gone = _run([_n("a1", assoc=mark), _n("a2", assoc=mark is not True)], [_n("a2", assoc=True)],
                    [_n("a2", assoc=True)], [_n("a1"), _n("a2", assoc=True)])
        (row,) = gone["series.own_absent"].value["absences"]
        assert (row["ap"], row["was_connected_before"]) == ("a1", mark)


@pytest.mark.parametrize("hidden, reason", [(True, "own_network_hidden"), (False, "own_network_unnamed")])
def test_an_own_network_without_a_name(hidden, reason):
    scan = [_n("h1", ssid=None, assoc=True, hidden=hidden)]
    found = evaluate_series(_summary(scan, scan))
    assert (found.subject.nameless, found.subject.bssids) == (reason, ("h1",))
    r = found.results
    for rule in ("series.own_channel_change", "series.own_absent", "series.own_signal_range"):
        assert (r[rule].status, r[rule].reason) == ("unknown", reason)
    assert r["series.connection"].status == "computed"


def test_a_picked_ssid_and_no_own_network():
    scans = [[_n("a1", dbm=-60.0), _n("z", ssid="other")], [_n("a1", dbm=-80.0), _n("z", ssid="other")]]
    picked = evaluate_series(_summary(*scans), picked_ssid="home")
    assert picked.subject.to_dict()["own_basis"] == "user_pick"
    assert picked.results["series.own_signal_range"].cls == "unstable"
    none = _run(*scans)
    assert none["series.own_absent"].reason == "no_own_network"
    assert none["series.connection"].value["not_connected"][0]["t_s"] == 0.0
