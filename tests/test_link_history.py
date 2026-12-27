"""RSSI history and the /api/link contract (the chart is drawn by the page).

The clock is injected everywhere, so nothing here waits in real time.

The rule these tests exist for: a hole in the history is drawn as a hole. The
history fills only while /api/link is being called, so closing the tab leaves an
unmeasured period; joining the two sides of it with a straight line would claim
the signal held steady over a stretch nobody measured.
"""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from fixture_files import FIXTURES
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from glimta.web.history import RssiHistory


def history_at(*, window=60.0, gap=5.0):
    """A history driven by a hand-cranked clock."""
    clock = {"t": 0.0}
    hist = RssiHistory(window_seconds=window, gap_seconds=gap, clock=lambda: clock["t"])
    return hist, clock


# --- the window ------------------------------------------------------------


def test_samples_older_than_the_window_fall_out():
    hist, clock = history_at()
    hist.add(-60.0, connected=True)
    clock["t"] = 30.0
    hist.add(-61.0, connected=True)
    clock["t"] = 61.0  # the first sample is now 61 s old
    snapshot = hist.snapshot()
    assert snapshot["sample_count"] == 1
    assert [p["signal_dbm"] for seg in snapshot["segments"] for p in seg] == [-61.0]


def test_age_is_measured_from_now_and_points_run_oldest_first():
    hist, clock = history_at()
    hist.add(-60.0, connected=True)
    clock["t"] = 2.0
    hist.add(-62.0, connected=True)
    clock["t"] = 4.0
    hist.add(-64.0, connected=True)
    points = hist.snapshot()["segments"][0]
    assert [p["age_s"] for p in points] == [4.0, 2.0, 0.0]
    assert [p["signal_dbm"] for p in points] == [-60.0, -62.0, -64.0]


# --- gaps are gaps ---------------------------------------------------------


def test_regular_polling_is_one_segment():
    hist, clock = history_at()
    for i in range(6):
        clock["t"] = i * 2.0
        hist.add(-63.0, connected=True)
    segments = hist.snapshot()["segments"]
    assert len(segments) == 1
    assert len(segments[0]) == 6


def test_a_hole_in_the_history_is_not_joined():
    """The pinned rule: the tab was closed for 36 s, so nothing is drawn there."""
    hist, clock = history_at()
    for i in range(3):
        clock["t"] = i * 2.0
        hist.add(-63.0, connected=True)
    clock["t"] = 40.0  # back after 36 seconds
    hist.add(-70.0, connected=True)
    clock["t"] = 42.0
    hist.add(-71.0, connected=True)

    segments = hist.snapshot()["segments"]
    assert len(segments) == 2
    assert [len(s) for s in segments] == [3, 2]
    # No segment may contain a reading from both sides of the hole.
    for segment in segments:
        signals = {p["signal_dbm"] for p in segment}
        assert not (signals & {-63.0} and signals & {-70.0, -71.0})


def test_gap_boundary():
    """At exactly gap_seconds the points still join; just past it they do not."""
    for step, expected in ((5.0, 1), (5.001, 2)):
        hist, clock = history_at(gap=5.0)
        hist.add(-63.0, connected=True)
        clock["t"] = step
        hist.add(-64.0, connected=True)
        assert len(hist.snapshot()["segments"]) == expected


def test_a_sample_without_a_signal_breaks_the_line():
    """A disconnect is not a low reading, and not a missing sample either.

    The neighbours are 2 s apart here - within gap_seconds - so dropping the
    disconnected sample would let the line run straight through the outage.
    """
    hist, clock = history_at()
    hist.add(-63.0, connected=True)
    clock["t"] = 2.0
    hist.add(None, connected=False)  # not connected
    clock["t"] = 4.0
    hist.add(-65.0, connected=True)

    snapshot = hist.snapshot()
    assert len(snapshot["segments"]) == 2
    assert snapshot["sample_count"] == 3
    assert snapshot["unmeasured_count"] == 1
    # The None itself is never plotted as a value.
    assert None not in [p["signal_dbm"] for seg in snapshot["segments"] for p in seg]


def test_a_measured_dropout_is_reported_separately_from_a_hole():
    """"Not connected at t=2" is a measurement; a closed tab is not.

    Both end a line, but only one of them is a fact about the network, so they
    are reported as different things and the page draws them differently.
    """
    hist, clock = history_at()
    hist.add(-63.0, connected=True)
    clock["t"] = 2.0
    hist.add(None, connected=False)  # asked, and there was no connection
    clock["t"] = 50.0  # nobody was watching in between
    hist.add(-65.0, connected=True)

    snapshot = hist.snapshot()
    assert [o["age_s"] for o in snapshot["outages"]] == [48.0]
    assert len(snapshot["segments"]) == 2  # the hole is still a hole


def test_a_connected_sample_without_a_signal_breaks_the_line_and_is_no_outage():
    hist, clock = history_at()
    hist.add(-63.0, connected=True)
    clock["t"] = 2.0
    hist.add(None, connected=True)
    clock["t"] = 4.0
    hist.add(None, connected=False)
    clock["t"] = 6.0
    hist.add(-65.0, connected=True)

    snapshot = hist.snapshot()
    assert [len(s) for s in snapshot["segments"]] == [1, 1]
    assert snapshot["no_signal"] == [{"age_s": 4.0}]
    assert snapshot["outages"] == [{"age_s": 2.0}]
    assert snapshot["unmeasured_count"] == 2


def test_the_history_before_a_dropout_survives_it():
    """The panel keeps the chart when the link goes down - that data still counts."""
    hist, clock = history_at()
    for i in range(3):
        clock["t"] = i * 2.0
        hist.add(-63.0, connected=True)
    clock["t"] = 6.0
    hist.add(None, connected=False)

    snap = hist.snapshot()
    assert [len(s) for s in snap["segments"]] == [3]
    assert len(snap["outages"]) == 1


def test_a_window_of_nothing_but_outages_is_stated_not_drawn():
    """Found on real hardware: a permanently disconnected interface filled the
    chart with thirty identical red bars. Correct, and useless to look at. The
    snapshot carries the outages and no segment; the page turns that into a
    sentence (timeStripFacts.outageOnly, tests/test_web_api.py)."""
    hist, clock = history_at()
    for i in range(30):
        clock["t"] = i * 2.0
        hist.add(None, connected=False)

    snap = hist.snapshot()
    assert snap["segments"] == []
    assert len(snap["outages"]) == 30
    # The span is what was actually watched - 58 s, not the full window.
    assert max(o["age_s"] for o in snap["outages"]) == 58.0


def test_a_single_reading_keeps_the_chart():
    """Partial outage is unchanged: one measurement is enough to draw around."""
    hist, clock = history_at()
    hist.add(-63.0, connected=True)
    for i in (2.0, 4.0, 6.0):
        clock["t"] = i
        hist.add(None, connected=False)
    snap = hist.snapshot()
    assert [len(s) for s in snap["segments"]] == [1]
    assert len(snap["outages"]) == 3


def test_an_empty_window_is_not_an_outage():
    """No samples at all is "nothing measured", not "no connection"."""
    hist, _ = history_at()
    snap = hist.snapshot()
    assert snap["segments"] == [] and snap["outages"] == []
    assert snap["sample_count"] == 0


def test_consecutive_disconnected_samples_do_not_create_empty_segments():
    hist, clock = history_at()
    hist.add(-63.0, connected=True)
    for i in (2.0, 4.0, 6.0):
        clock["t"] = i
        hist.add(None, connected=False)
    assert [len(s) for s in hist.snapshot()["segments"]] == [1]


def test_an_empty_history_has_no_segments():
    hist, _ = history_at()
    snapshot = hist.snapshot()
    assert snapshot["segments"] == []
    assert snapshot["sample_count"] == 0


# --- scan marks ------------------------------------------------------------


def test_scan_moments_are_recorded_on_the_same_timeline():
    """An unmarked dip caused by our own scan reads as a connection fault."""
    hist, clock = history_at()
    hist.add(-63.0, connected=True)
    clock["t"] = 2.0
    hist.mark_scan()
    hist.add(-80.0, connected=True)  # the dip the scan caused
    clock["t"] = 4.0
    hist.add(-63.0, connected=True)

    snapshot = hist.snapshot()
    assert [s["age_s"] for s in snapshot["scans"]] == [2.0]
    assert len(snapshot["segments"]) == 1  # the dip does not break the line


def test_scan_marks_fall_out_of_the_window_too():
    hist, clock = history_at()
    hist.end_scan(hist.mark_scan())
    clock["t"] = 61.0
    hist.add(-63.0, connected=True)
    assert hist.snapshot()["scans"] == []


# --- a scan is a span, not a moment (v1.3) ----------------------------------
#
# It was a single timestamp while a scan began the instant we asked for it.
# Through polkit there can be a person deciding whether to type a password
# between the two, and a tick drawn at the request would point confidently at
# the wrong second - marking scans exists to do the opposite.


def test_a_finished_scan_reports_both_ends():
    hist, clock = history_at()
    scan = hist.mark_scan()
    clock["t"] = 4.0
    hist.end_scan(scan)
    clock["t"] = 10.0

    mark = hist.snapshot()["scans"][0]
    assert (mark["age_s"], mark["end_age_s"]) == (10.0, 6.0)
    assert mark["ongoing"] is False


def test_a_running_scan_reaches_the_right_hand_edge():
    """end_age_s is 0 because it has not stopped - the truth, not a placeholder.
    `ongoing` says which of the two a zero is, so the page never infers it."""
    hist, clock = history_at()
    hist.mark_scan()
    clock["t"] = 30.0

    mark = hist.snapshot()["scans"][0]
    assert (mark["age_s"], mark["end_age_s"]) == (30.0, 0.0)
    assert mark["ongoing"] is True


def test_a_scan_still_running_is_kept_however_old_it_is():
    """The one somebody is waiting on. A polkit prompt left open outlives the
    60 s window easily, and dropping the band would erase the only sign that
    the radio is spoken for."""
    hist, clock = history_at()
    hist.mark_scan()
    clock["t"] = 300.0
    hist.add(-63.0, connected=True)

    mark = hist.snapshot()["scans"][0]
    assert mark["ongoing"] is True
    assert mark["age_s"] == 300.0


def test_closing_a_scan_twice_keeps_the_first_answer():
    """end_scan runs from a finally, and a caller that also closes it on the
    happy path must not be able to move the end."""
    hist, clock = history_at()
    scan = hist.mark_scan()
    clock["t"] = 3.0
    hist.end_scan(scan)
    clock["t"] = 50.0
    hist.end_scan(scan)
    assert scan.ended == 3.0


def test_a_scan_that_failed_still_marks_the_radio_it_held():
    """The span is about the hardware, not about success. An attempt that ended
    in a timeout caused whatever dip it caused."""
    hist, clock = history_at()
    scan = hist.mark_scan()
    clock["t"] = 5.0
    hist.end_scan(scan)  # as the finally does, whatever the scanner raised
    assert hist.snapshot()["scans"][0]["ongoing"] is False


# --- the segments the page draws from --------------------------------------


def test_each_segment_becomes_its_own_polyline():
    """Two segments in the snapshot, never concatenated: the page draws one
    polyline per segment (drawTimeStrip)."""
    hist, clock = history_at()
    for i in range(3):
        clock["t"] = i * 2.0
        hist.add(-63.0, connected=True)
    clock["t"] = 40.0
    hist.add(-70.0, connected=True)
    clock["t"] = 42.0
    hist.add(-71.0, connected=True)

    snap = hist.snapshot()
    assert [len(s) for s in snap["segments"]] == [3, 2]


def test_a_single_measurement_is_a_segment_of_one_point():
    """One point is not a line; the page draws a dot (drawTimeStrip)."""
    hist, _ = history_at()
    hist.add(-63.0, connected=True)
    assert [len(s) for s in hist.snapshot()["segments"]] == [1]


# --- /api/link -------------------------------------------------------------


@pytest.fixture()
def client():
    with TestClient(create_app(MockScanner())) as c:
        yield c


def test_api_link_returns_the_reading(client):
    data = client.get("/api/link").json()
    assert data["connected"] is True
    assert data["ssid"] == "bvj"
    assert data["signal_dbm"] == -71.0
    assert data["rx"]["mcs"] == 4
    assert data["source"].endswith("ax56-link-ht-2.4ghz.txt")


def test_api_link_default_mock_is_one_card(client):
    """The default recordings (link, scan, `iw dev`) are the same dongle,
    so the panel has nothing to warn about and the associated card is the
    one the reading is from."""
    interfaces = client.get("/api/link").json()["interfaces"]
    assert [i["name"] for i in interfaces.pop("all")] == ["wlx025a563e91c4", "wlp7s0"]
    assert interfaces == {
        "link": "wlx025a563e91c4",
        "scan": "wlx025a563e91c4",
        "differ": False,
        "choice": "auto",
        "connected": ["wlx025a563e91c4"],
    }


def test_api_link_reports_the_interface_mismatch():
    """Recordings from two adapters (--link-fixture pointing at the Intel
    link capture, with the real `iw dev` listing that has that card
    associated): the panel says so."""
    scanner = MockScanner(
        link_fixture=FIXTURES / "intel-link-legacy-tx.txt",
        dev_fixture=FIXTURES / "intel-ax56-iw-dev.txt",
    )
    with TestClient(create_app(scanner)) as c:
        interfaces = c.get("/api/link").json()["interfaces"]
    assert [i["name"] for i in interfaces.pop("all")] == ["wlx025a563e91c4", "wlp7s0"]
    assert interfaces == {
        "link": "wlp7s0",
        "scan": "wlx025a563e91c4",
        "differ": True,
        # Two adapters, one of them associated: the panel chose it by itself.
        "choice": "auto",
        "connected": ["wlp7s0"],
    }


def test_a_scan_leaves_a_mark_in_the_history(client):
    """Was test_a_scan_leaves_a_mark_on_the_rssi_chart (d5ed0ca): the scan
    mark rides in the history snapshot now, the page draws the band."""
    client.get("/api/link")
    assert client.get("/api/scan").status_code == 200
    scans = client.get("/api/link").json()["rssi"]["history"]["scans"]
    assert len(scans) == 1
    assert scans[0]["ongoing"] is False and scans[0]["age_s"] >= scans[0]["end_age_s"] >= 0.0


class _Reports(MockScanner):
    """A scanner that tells of a scan another program asked for, on `card`,
    `began` seconds ago and `ended` seconds ago (None: still running)."""

    def __init__(self, card, began, ended):
        super().__init__()
        now = time.monotonic()
        self.card = card
        self.other = (now - began, None if ended is None else now - ended)

    def scan_window(self, interface=None):
        own = super().scan_window(interface)
        return own if own is not None else self.other if interface in (None, self.card) else None


def _watched_card():
    with TestClient(create_app(MockScanner())) as c:
        return c.get("/api/link").json()["interface"]


def test_a_scan_the_scanner_tells_of_rides_beside_the_history():
    with TestClient(create_app(_Reports(_watched_card(), 9.0, 5.0))) as c:
        rssi = c.get("/api/link").json()["rssi"]
    assert rssi["history"]["scans"] == []  # the history is what an AI analysis is made from
    (scan,) = rssi["reported_scans"]
    assert scan["ongoing"] is False
    assert scan["age_s"] == pytest.approx(9.0, abs=2.0) and scan["end_age_s"] == pytest.approx(5.0, abs=2.0)


def test_a_scan_on_a_card_that_is_not_watched_is_not_told():
    with TestClient(create_app(_Reports("wlan-other", 9.0, 5.0))) as c:
        assert c.get("/api/link").json()["rssi"]["reported_scans"] == []


def test_the_programs_own_scan_is_told_once(client):
    client.get("/api/link")
    card = client.get("/api/link").json()["interface"]
    assert client.get("/api/scan", params={"interface": card}).status_code == 200
    rssi = client.get("/api/link").json()["rssi"]
    assert len(rssi["history"]["scans"]) == 1 and rssi["reported_scans"] == []


def test_an_override_that_cannot_name_the_card_tells_of_no_scan():
    class Older(MockScanner):
        def scan_window(self):
            return (time.monotonic() - 5.0, None)

    with TestClient(create_app(Older())) as c:
        assert c.get("/api/link").json()["rssi"]["reported_scans"] == []


def test_a_told_scan_is_kept_until_it_leaves_the_window():
    """The scanner tells of its last scan only; the chart shows a minute."""
    hist, _ = history_at()
    spans = lambda window, now: [(s["age_s"], s["end_age_s"], s["ongoing"]) for s in hist.reported_scans("card", window, now)]
    assert spans((8.0, None), 10.0) == [(2.0, 0.0, True)]
    assert spans((8.0, 11.0), 12.0) == [(4.0, 1.0, False)]
    assert spans((20.0, 22.0), 24.0) == [(16.0, 13.0, False), (4.0, 2.0, False)]
    assert spans(None, 30.0) == [(22.0, 19.0, False), (10.0, 8.0, False)]
    assert spans(None, 71.5) == [(51.5, 49.5, False)]
    assert hist.reported_scans("other", None, 30.0) == []
    assert hist.snapshot(now=30.0)["scans"] == []


def test_a_told_scan_another_one_followed_ends_where_it_was_last_told():
    hist, _ = history_at()
    hist.reported_scans("card", (8.0, None), 10.0)
    told = hist.reported_scans("card", (15.0, None), 16.0)
    assert [(s["age_s"], s["end_age_s"], s["ongoing"]) for s in told] == [(8.0, 6.0, False), (1.0, 0.0, True)]


def test_a_told_scan_inside_a_marked_one_is_not_told_again():
    hist, _ = history_at()
    mark = hist.mark_scan(at=10.0)
    assert hist.reported_scans("card", (10.1, None), 11.0) == []
    hist.end_scan(mark, at=13.0)
    assert hist.reported_scans("card", (10.1, 12.9), 14.0) == []
    assert len(hist.reported_scans("card", (20.0, 21.0), 22.0)) == 1


def test_history_fills_only_as_the_endpoint_is_called(client):
    """No background thread: one sample per request, no more and no fewer."""
    before = client.get("/api/link").json()["rssi"]["history"]["sample_count"]
    after = client.get("/api/link").json()["rssi"]["history"]["sample_count"]
    assert after == before + 1


def test_mock_mode_draws_a_flat_line():
    """The fixture is one snapshot, so every sample is the same value.

    No jitter is synthesised and there is no flag to switch some on: a made-up
    wobble in a screenshot is indistinguishable from a real measurement. The
    page labels the line for what it is.
    """
    with TestClient(create_app(MockScanner())) as c:
        for _ in range(3):
            c.get("/api/link")
        history = c.get("/api/link").json()["rssi"]["history"]
    signals = {p["signal_dbm"] for s in history["segments"] for p in s}
    assert signals == {-71.0}


class _DisconnectedScanner(MockScanner):
    def raw_link(self, interface):
        return "Not connected.\n"


def test_api_link_when_not_connected():
    """The panel must keep working offline: 200, no line, no invented value."""
    with TestClient(create_app(_DisconnectedScanner())) as c:
        data = c.get("/api/link").json()
    assert data["connected"] is False
    assert data["signal_dbm"] is None
    assert data["rssi"]["history"]["segments"] == []  # no line...
    assert len(data["rssi"]["history"]["outages"]) == 1  # ...but the dropout is marked
    assert data["rssi"]["history"]["unmeasured_count"] == 1


class _NoSignalScanner(MockScanner):
    """Connected, and the reading has no signal line."""

    def raw_link(self, interface):
        lines = super().raw_link(interface).splitlines(keepends=True)
        return "".join(line for line in lines if not line.strip().startswith("signal"))


def test_api_link_when_connected_without_a_signal():
    with TestClient(create_app(_NoSignalScanner())) as c:
        c.get("/api/scan")
        data = c.get("/api/link").json()
        sent = c.get("/api/anonymised").json()["rssi"]
    assert (data["connected"], data["signal_dbm"]) == (True, None)
    history = data["rssi"]["history"]
    assert (len(history["no_signal"]), history["outages"], history["segments"]) == (1, [], [])
    assert (sent["samples"], sent["outages"], sent["no_signal"]) == (0, 0, 1)


# --- the fields the page reads ---------------------------------------------
#
# As with /api/scan: the page's JavaScript cannot be run here, so the contract
# it depends on is pinned instead.

_FIELDS_THE_PAGE_READS = [
    ("link", ["connected", "sampled_at", "source", "interface", "bssid", "ssid",
              "hidden", "freq_mhz", "band", "channel", "signal_dbm", "signal_avg_dbm",
              "rx", "tx", "rx_bytes", "rx_packets", "tx_bytes", "tx_packets",
              "bss_flags", "dtim_period", "beacon_int_tu", "rssi", "interfaces"]),
    ("rssi.history", ["window_seconds", "gap_seconds", "sample_count",
                      "unmeasured_count", "outages", "no_signal", "segments", "scans"]),
    ("rssi.history.segments[][]", ["age_s", "signal_dbm"]),
    ("rssi.history.outages[]", ["age_s"]),
    ("rssi.history.no_signal[]", ["age_s"]),
    ("rssi.history.scans[]", ["age_s", "end_age_s", "ongoing"]),
    ("interfaces", ["link", "scan", "differ", "choice", "connected", "all"]),
]


def test_the_page_finds_every_link_field_it_reads(client):
    """scans[], outages[] and no_signal[] are empty on a healthy fixture, so
    those are pinned against a hand-built history."""
    data = client.get("/api/link").json()
    hist, clock = history_at()
    hist.mark_scan()
    clock["t"] = 2.0
    hist.add(None, connected=False)
    hist.add(None, connected=True)
    marks = hist.snapshot()
    samples = {
        "link": data,
        "rssi.history": data["rssi"]["history"],
        "rssi.history.segments[][]": data["rssi"]["history"]["segments"][0][0],
        "rssi.history.outages[]": marks["outages"][0],
        "rssi.history.no_signal[]": marks["no_signal"][0],
        "rssi.history.scans[]": marks["scans"][0],
        "interfaces": data["interfaces"],
    }
    for path, fields in _FIELDS_THE_PAGE_READS:
        missing = [f for f in fields if f not in samples[path]]
        assert not missing, f"missing fields in {path}: {missing}"
    assert "chart" not in data["rssi"]  # the drawing is the page's (drawTimeStrip)


