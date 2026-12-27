"""A scan recording that does not say which interface heard it: the mock
answers with a fixed name of its own, so that everything that starts from a
card name still runs."""

from __future__ import annotations

import re
import time

import pytest
from fastapi.testclient import TestClient

from fixture_files import fixture
from glimta.core.scanner.errors import FixtureInterfaceMismatch, UnknownInterface
from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.mock import DEFAULT_SCAN_FIXTURE, UNNAMED_INTERFACE, MockScanner
from glimta.web.app import ScanService, build_autoscan_turn, build_snapshot_scan, create_app
from glimta.web.autoscan import TurnOutcome

RECORDING = fixture(DEFAULT_SCAN_FIXTURE).read_text(encoding="utf-8")
ON = re.compile(r"(?m)^(BSS [0-9a-f:]{17})\(on [^)]*\)")


def _scanner(tmp_path, text):
    path = tmp_path / "recording.txt"
    path.write_text(text, encoding="utf-8")
    return MockScanner(scan_fixture=path)


@pytest.fixture
def unnamed(tmp_path):
    text = ON.sub(r"\1", RECORDING)
    assert "(on " not in text and text != RECORDING
    return _scanner(tmp_path, text)


def _wait_until(done, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not done():
        assert time.monotonic() < deadline, "it did not finish in time"
        time.sleep(0.01)


def test_the_word_is_no_card_of_the_mock_world():
    assert UNNAMED_INTERFACE not in [card.name for card in MockScanner().list_interfaces()]


def test_the_word_resolves_to_itself_and_changes_no_network(unnamed):
    assert unnamed.resolve_interface() == unnamed.resolve_interface(UNNAMED_INTERFACE) == UNNAMED_INTERFACE
    named = MockScanner().scan()
    result = unnamed.scan(UNNAMED_INTERFACE)
    assert result.interface == UNNAMED_INTERFACE
    assert [n.to_dict() for n in result.networks] == [n.to_dict() for n in named.networks]


def test_a_listed_card_can_still_be_asked_for_and_another_name_is_unknown(unnamed):
    card = unnamed.list_interfaces()[0].name
    assert unnamed.resolve_interface(card) == card
    with pytest.raises(UnknownInterface):
        unnamed.resolve_interface("synth0")


def test_a_recording_that_names_its_interface_does_not_answer_to_the_word():
    named = MockScanner()
    assert named.resolve_interface() != UNNAMED_INTERFACE
    for resolve in (named.resolve_interface, named.resolve_link_interface):
        with pytest.raises((UnknownInterface, FixtureInterfaceMismatch)):
            resolve(UNNAMED_INTERFACE)


def test_a_recording_of_several_interfaces_is_still_not_guessed(tmp_path):
    several = _scanner(tmp_path, ON.sub(r"\1(on synth1)", RECORDING, count=1))
    assert several.resolve_interface() is None


def test_the_link_of_the_word_is_the_link_recordings_own(unnamed):
    assert unnamed.resolve_link_interface(UNNAMED_INTERFACE) == unnamed.resolve_link_interface()
    assert unnamed.link(UNNAMED_INTERFACE).connected


def test_an_auto_scan_turn_and_a_snapshot_scan_run(unnamed, tmp_path):
    service = ScanService(unnamed)
    resolved, turn = build_autoscan_turn(service)
    assert resolved == UNNAMED_INTERFACE
    assert turn(1, tmp_path, ["json"], lambda _s: False).outcome is TurnOutcome.RECORDED
    resolved, scan = build_snapshot_scan(service)
    assert resolved == UNNAMED_INTERFACE and scan().networks


def test_the_page_can_start_both_and_they_finish_their_scans(unnamed):
    app = create_app(unnamed)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        chosen = client.get("/api/interfaces").json()["scan_interface"]
        assert chosen == UNNAMED_INTERFACE
        auto = client.post("/api/autoscan", json={"action": "start", "interval_minutes": 60, "formats": ["json"],
                                                  "interface": chosen})
        assert auto.status_code == 200, auto.text
        _wait_until(lambda: client.get("/api/autoscan").json()["session"]["scan_count"] >= 1)
        client.post("/api/autoscan", json={"action": "stop"})
        _wait_until(lambda: not client.get("/api/autoscan").json()["active"])
        area = client.post("/api/snapshots", json={"action": "create_area", "name": "Room"}).json()
        snap = client.post("/api/snapshots/run", json={"action": "start", "area_id": area["area_id"],
                                                       "formats": ["json"]})
        assert snap.status_code == 200, snap.text
        session = app.state.snapshot._session
        session.join(timeout=10)
        assert session._meta.status == "done"
        assert session._meta.connection_end is not None
