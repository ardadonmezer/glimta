"""ScanActivity's listeners: who is told that a scan activity begins and ends.

A platform's scanner may name one (Scanner.activity_listener), to keep the
system awake while Glimta measures. The promise under test: one call with
True and one with False per activity, in order, whatever ended it - and an
activity that nothing a listener does can break.
"""

from __future__ import annotations

import errno
import logging
import threading
import time

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.base import Scanner
from glimta.core.scanner.mock import MockScanner
from glimta.web import autoscan
from glimta.web.app import create_app
from glimta.web.scan_activity import ACTIVITIES, ScanActivity


def _until(predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "it never became true"
        time.sleep(0.005)


def _pair(kind):
    return [(kind, True), (kind, False)]


# --- the object itself ------------------------------------------------------


@pytest.mark.parametrize("kind", ACTIVITIES)
def test_an_activity_is_told_once_at_each_end(kind):
    heard, activity = [], ScanActivity()
    activity.add_listener(lambda *call: heard.append(call))
    assert activity.acquire(kind)
    assert heard == [(kind, True)]
    for other in ACTIVITIES:
        assert not activity.acquire(other)  # a refused attempt is no activity
        if other != kind:
            activity.release(other)  # nor is the release of somebody who never held it
    assert heard == [(kind, True)]
    activity.release(kind)
    activity.release(kind)
    assert heard == _pair(kind)


def test_several_listeners_are_told_in_the_order_they_were_added():
    heard, activity = [], ScanActivity()
    for name in "abc":
        activity.add_listener(lambda kind, running, name=name: heard.append((name, running)))
    activity.acquire("snapshot")
    activity.release("snapshot")
    assert heard == [("a", True), ("b", True), ("c", True), ("a", False), ("b", False), ("c", False)]


def test_a_listener_that_raises_breaks_neither_the_activity_nor_the_next_listener(caplog):
    heard, activity = [], ScanActivity()

    def broken(kind, running):
        raise RuntimeError("MARKER-text")

    activity.add_listener(broken)
    activity.add_listener(lambda *call: heard.append(call))
    with caplog.at_level(logging.DEBUG):
        assert activity.acquire("walktest")
        assert activity.current == "walktest"
        activity.release("walktest")
    assert activity.current is None and heard == _pair("walktest")
    assert [r.levelname for r in caplog.records] == ["WARNING", "WARNING"]
    assert "RuntimeError" in caplog.text and "walktest" in caplog.text
    assert "MARKER" not in caplog.text


def test_with_no_listener_nothing_is_kept():
    activity = ScanActivity()
    for _ in range(3):
        assert activity.acquire("autoscan")
        activity.release("autoscan")
    assert not activity._untold


def test_the_end_of_one_activity_is_told_before_the_beginning_of_the_next():
    """The listener is still busy with the end of the first when the second
    begins on another thread."""
    heard, activity = [], ScanActivity()
    ending, go_on = threading.Event(), threading.Event()

    def slow(kind, running):
        if (kind, running) == ("autoscan", False):
            ending.set()
            assert go_on.wait(5)
        heard.append((kind, running))

    activity.add_listener(slow)
    activity.acquire("autoscan")
    first = threading.Thread(target=activity.release, args=("autoscan",))
    first.start()
    assert ending.wait(5)
    second = threading.Thread(target=activity.acquire, args=("snapshot",))
    second.start()
    _until(lambda: activity.current == "snapshot")
    assert not activity.acquire("walktest")  # a refusal does not wait for the listener
    third = threading.Thread(target=activity.release, args=("snapshot",))
    third.start()
    _until(lambda: activity.current is None)
    assert heard == [("autoscan", True)]
    go_on.set()
    for thread in (first, second, third):
        thread.join(5)
    assert heard == [*_pair("autoscan"), *_pair("snapshot")]


def test_a_listener_may_end_the_activity_it_is_told_of():
    heard, activity = [], ScanActivity()

    def refuses(kind, running):
        heard.append((kind, running))
        if running:
            activity.release(kind)

    activity.add_listener(refuses)
    activity.add_listener(lambda *call: heard.append(call))
    activity.acquire("snapshot")
    assert heard == [("snapshot", True)] * 2 + [("snapshot", False)] * 2


def test_close_tells_the_end_once_of_what_is_still_held():
    heard, activity = [], ScanActivity()
    activity.add_listener(lambda *call: heard.append(call))
    activity.close()
    assert heard == []
    activity.acquire("walktest")
    activity.close()
    activity.release("walktest")  # the thread that outlived the shutdown lets go
    assert heard == _pair("walktest")


# --- through the server: every kind, every way it can end -------------------


class _Listening(MockScanner):
    def __init__(self):
        super().__init__()
        self.heard = []
        self.fail = None
        self.hold = None

    def activity_listener(self, kind, running):
        self.heard.append((kind, running))

    def scan(self, requested=None):
        if self.hold is not None:
            self.hold.wait(20)
        if self.fail is not None:
            raise self.fail
        return super().scan(requested)


def _area(client):
    answer = client.post("/api/snapshots", json={"action": "create_area", "name": "Room"})
    assert answer.status_code == 200, answer.text
    return answer.json()["area_id"]


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 0.01)
    scanner = _Listening()
    app = create_app(scanner)
    with TestClient(app) as client:
        area = _area(client)
        yield scanner, app, client, area


def _start(client, kind, area):
    route, body = {
        "autoscan": ("/api/autoscan", {"action": "start", "interval_minutes": 5, "formats": ["json"]}),
        "snapshot": ("/api/snapshots/run", {"action": "start", "area_id": area, "formats": ["json"]}),
        "walktest": ("/api/walktests/run", {"area_ids": [area], "ceiling_s": 60.0,
                                            "environment_scan": False, "capture_mode": "single"}),
    }[kind]
    return client.post(route, json=body)


def _stop(client, kind):
    if kind == "walktest":
        return client.post("/api/walktests/stop")
    return client.post("/api/snapshots/run" if kind == "snapshot" else "/api/autoscan", json={"action": "stop"})


@pytest.mark.parametrize("kind", ACTIVITIES)
def test_an_activity_that_is_stopped_is_a_pair(server, kind):
    scanner, app, client, area = server
    scanner.hold = threading.Event() if kind != "walktest" else None
    answer = _start(client, kind, area)
    assert answer.status_code == 200, answer.text
    assert scanner.heard == [(kind, True)]
    if scanner.hold is not None:
        scanner.hold.set()
    assert _stop(client, kind).status_code == 200
    _until(lambda: app.state.scan_activity.current is None)
    _until(lambda: len(scanner.heard) == 2)
    assert scanner.heard == _pair(kind)


@pytest.mark.parametrize("kind", ["autoscan", "snapshot"])
def test_an_activity_whose_scan_fails_is_a_pair(server, kind):
    scanner, _app, client, area = server
    scanner.fail = RuntimeError("a bug")
    assert _start(client, kind, area).status_code == 200
    _until(lambda: len(scanner.heard) == 2)
    assert scanner.heard == _pair(kind)


def test_a_walk_test_whose_reading_fails_is_a_pair(server, monkeypatch):
    scanner, _app, client, area = server
    monkeypatch.setattr("glimta.web.walktest_runner.WalkTestSession._run_one_area",
                        lambda self, area_id: 1 / 0)
    assert _start(client, "walktest", area).status_code == 200
    _until(lambda: len(scanner.heard) == 2)
    assert scanner.heard == _pair("walktest")


@pytest.mark.parametrize(("kind", "maker"), [
    ("autoscan", "glimta.web.autoscan.create_session_dir"),
    ("snapshot", "glimta.web.snapshot_runner.create_snapshot_dir"),
    ("walktest", "glimta.web.walktest_runner.create_walktest_dir"),
])
def test_an_activity_that_could_not_start_is_a_pair(server, monkeypatch, kind, maker):
    scanner, _app, client, area = server

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "no space")

    monkeypatch.setattr(maker, full)
    assert _start(client, kind, area).status_code == 503
    assert scanner.heard == _pair(kind)


@pytest.mark.parametrize("kind", ACTIVITIES)
def test_an_activity_the_shutdown_ends_is_a_pair(monkeypatch, kind):
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 60)
    scanner = _Listening()
    with TestClient(create_app(scanner)) as client:
        area = _area(client)
        assert _start(client, kind, area).status_code == 200
    assert scanner.heard == _pair(kind)


def test_an_activity_that_outlives_the_shutdown_is_a_pair(monkeypatch):
    """A scan that does not come back: the shutdown stops waiting for its
    thread, and the listener is told that it is over all the same."""
    monkeypatch.setattr("glimta.web.snapshot_runner.SnapshotController.shutdown", lambda self: None)
    scanner = _Listening()
    scanner.hold = threading.Event()
    app = create_app(scanner)
    with TestClient(app) as client:
        area = _area(client)
        assert _start(client, "snapshot", area).status_code == 200
        session = app.state.snapshot._session
    assert scanner.heard == _pair("snapshot")
    session._stop.set()
    scanner.hold.set()
    assert session._done.wait(20)
    assert scanner.heard == _pair("snapshot")


def test_the_scanners_of_this_package_name_no_listener():
    from glimta.core.scanner.real import RealScanner

    assert Scanner.activity_listener is None
    for scanner in (MockScanner(), RealScanner()):
        assert scanner.activity_listener is None
        assert create_app(scanner).state.scan_activity._listeners == ()
