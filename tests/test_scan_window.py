"""Scanner.scan_window(): when the last scan request began and ended, and the
mark a walk-test sample gets when it was read inside that window."""

from __future__ import annotations

import json
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner import errors
from glimta.core.scanner.base import Scanner
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import SCAN_VIA_DIRECT, RealScanner
from glimta.core.walktests import SAMPLES_NAME, append_walk_sample, read_walk_samples
from glimta.web.app import _overlaps, build_walktest_sample_factory, create_app


# --- the scanners -------------------------------------------------------------


def test_a_scanner_cannot_tell_by_default():
    assert Scanner.scan_window(SimpleNamespace()) is None


class _Watched(MockScanner):
    """A mock whose scan notes the window while it runs, and can fail."""

    during = None
    failure = None

    def raw_scan(self, interface):
        self.during = self.scan_window()
        if self.failure is not None:
            raise self.failure
        return super().raw_scan(interface)


def test_the_window_is_open_while_the_scan_runs_and_closed_after_it():
    scanner = _Watched()
    assert scanner.scan_window() is None
    before = time.monotonic()
    scanner.scan()
    after = time.monotonic()
    start, end = scanner.scan_window()
    assert scanner.during == (start, None)
    assert before <= start <= end <= after


def test_the_window_closes_when_the_scan_fails():
    scanner = _Watched()
    scanner.failure = errors.NoScanInterface()
    with pytest.raises(errors.NoScanInterface):
        scanner.scan()
    start, end = scanner.scan_window()
    assert scanner.during == (start, None) and end is not None


def test_a_request_that_ends_late_leaves_the_newer_window_alone():
    scanner = MockScanner()
    first, second = scanner._scan_request("wlan0"), scanner._scan_request("wlan0")
    first.__enter__()
    second.__enter__()
    running = scanner.scan_window()
    first.__exit__(None, None, None)
    assert scanner.scan_window() == scanner.scan_window("wlan0") == running and running[1] is None
    second.__exit__(None, None, None)
    assert scanner.scan_window()[1] is not None and scanner.scan_window("wlan0")[1] is not None


def test_each_card_has_a_window_of_its_own():
    scanner = MockScanner()
    with scanner._scan_request("wlan0"):
        with scanner._scan_request("wlan1"):
            assert scanner.scan_window("wlan0")[1] is None and scanner.scan_window("wlan1")[1] is None
            assert scanner.scan_window() == scanner.scan_window("wlan1")    # the last one, on any card
        assert scanner.scan_window("wlan0")[1] is None and scanner.scan_window("wlan1")[1] is not None
    first, second = scanner.scan_window("wlan0"), scanner.scan_window("wlan1")
    assert first[0] <= second[0] <= second[1] <= first[1]
    assert scanner.scan_window() == second
    assert scanner.scan_window("wlan2") is None


def test_a_scan_of_a_card_without_a_name_is_no_cards():
    scanner = MockScanner()
    with scanner._scan_request(None):
        pass
    assert scanner.scan_window() is not None and scanner.scan_window("wlan0") is None


@pytest.mark.parametrize("code, stderr", [(0, ""), (240, "command failed: Device or resource busy (-16)")])
def test_the_linux_scanner_records_its_own_request(code, stderr):
    seen = []

    def runner(argv, timeout=None):
        seen.append(scanner.scan_window())
        return code, "", stderr

    scanner = RealScanner(runner=runner, exists=lambda _path: True, iw_path="iw", scan_via=SCAN_VIA_DIRECT,
                          sysfs_net="/nonexistent/glimta-sysfs")
    assert scanner.scan_window() is None
    if code:
        with pytest.raises(errors.ScanDeviceBusy):
            scanner.raw_scan("wlan0")
    else:
        scanner.raw_scan("wlan0")
    start, end = scanner.scan_window()
    assert seen == [(start, None)] and end >= start
    assert scanner.scan_window("wlan0") == (start, end) and scanner.scan_window("wlan1") is None


def test_nothing_was_asked_of_no_card():
    scanner = RealScanner(runner=lambda argv, timeout=None: (0, "", ""), exists=lambda _path: True,
                          sysfs_net="/nonexistent/glimta-sysfs")
    with pytest.raises(errors.NoScanInterface):
        scanner.raw_scan(None)
    assert scanner.scan_window() is None


# --- the sample ---------------------------------------------------------------


@pytest.mark.parametrize("window, marked", [
    (None, False),
    ((1.0, 9.9), False),        # over before the reading began
    ((1.0, 10.0), True),
    ((1.0, None), True),        # still running
    ((10.2, 10.4), True),       # inside the reading
    ((10.5, None), True),
    ((11.1, None), False),      # after it
])
def test_a_reading_overlaps_a_scan_that_shares_a_moment_with_it(window, marked):
    assert _overlaps(window, 10.0, 11.0) is marked


def _taken(scanner):
    return build_walktest_sample_factory(SimpleNamespace(scanner=scanner))[1]()


def _windows(*answers):
    """A mock that gives these answers, relative to now, one per question."""
    scanner = MockScanner()
    left = list(answers)

    def scan_window():
        window = left.pop(0)
        now = time.monotonic()
        return window and tuple(None if t is None else now + t for t in window)

    scanner.scan_window = scan_window
    return scanner


def test_a_sample_read_while_a_scan_runs_is_marked():
    assert _taken(_windows((-1.0, None), (-1.0, None))).during_scan is True


def test_a_scan_that_began_or_ended_during_the_reading_marks_the_sample():
    assert _taken(_windows(None, (0.0, 0.0))).during_scan is True
    # It ran when the reading began; by its end the scanner tells of another,
    # and of one that is over.
    assert _taken(_windows((-1.0, None), (-9.0, -8.0))).during_scan is True


def test_a_rescan_during_a_walk_test_marks_the_samples_read_meanwhile():
    """The page's Rescan and the walk test share one scanner."""
    started, finish = threading.Event(), threading.Event()

    class Slow(MockScanner):
        def raw_scan(self, interface):
            started.set()
            assert finish.wait(20)
            return super().raw_scan(interface)

    app = create_app(Slow())
    sample = build_walktest_sample_factory(app.state.service)[1]
    client = TestClient(app)
    rescan = threading.Thread(target=client.get, args=("/api/scan",))
    marks = [sample().during_scan]
    rescan.start()
    try:
        assert started.wait(20)
        marks.append(sample().during_scan)
    finally:
        finish.set()
        rescan.join(20)
    marks.append(sample().during_scan)
    assert marks == [False, True, False]


@pytest.mark.parametrize("same_card", [True, False], ids=["the same card", "another card"])
def test_only_a_scan_on_the_sampled_card_marks_a_sample(same_card):
    scanner = MockScanner()
    card = scanner.resolve_link_interface()
    with scanner._scan_request(card if same_card else "wlan9"):
        assert _taken(scanner).during_scan is same_card


def test_an_override_that_does_not_take_the_card_is_asked_without_it():
    """An older scanner of another package: it tells of any card's scan, and
    a sample is marked with it."""
    class Older(MockScanner):
        window = (0.0, None)

        def scan_window(self):
            return self.window

    scanner = Older()
    assert _taken(scanner).during_scan is True
    scanner.window = None
    assert _taken(scanner).during_scan is False


def test_an_error_inside_an_override_is_not_taken_for_an_older_one():
    class Broken(MockScanner):
        def scan_window(self, interface=None):
            raise TypeError("synthetic")

    with pytest.raises(TypeError, match="synthetic"):
        _taken(Broken())


def test_a_scan_that_was_over_does_not_mark_the_next_sample():
    """The scan at the end of an area, and the first sample of the next."""
    scanner = MockScanner()
    scanner.scan()
    assert scanner.scan_window() is not None
    assert _taken(scanner).during_scan is False


def test_a_scanner_that_cannot_tell_marks_nothing():
    assert _taken(_windows(None, None)).during_scan is False
    inner = MockScanner()
    without = SimpleNamespace(resolve_link_interface=inner.resolve_link_interface,
                              read_link=inner.read_link, stations=inner.stations)
    sample = _taken(without)
    assert (sample.connected, sample.during_scan) == (True, False)


def test_the_mark_is_written_only_when_it_is_true(tmp_path):
    plain, marked = _taken(MockScanner()), _taken(_windows((-1.0, None), None))
    for sample in (plain, marked):
        append_walk_sample(tmp_path, sample)
    first, second = map(json.loads, (tmp_path / SAMPLES_NAME).read_text(encoding="utf-8").splitlines())
    assert "during_scan" not in first
    assert second["during_scan"] is True and list(second)[:-1] == list(first)
    assert read_walk_samples(tmp_path).samples == [plain, marked]
