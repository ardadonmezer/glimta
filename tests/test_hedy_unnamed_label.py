"""The AI analysis page's words for a network without a name: hidden only
where the conversation's data says so."""

from __future__ import annotations

import json
from datetime import timezone

import pytest
from fastapi.testclient import TestClient

from glimta.core import hedy_store
from glimta.core.anonymise import Mapping
from glimta.core.hedy_payload import (
    build_scan_payload,
    build_session_payload,
    build_snapshot_payload,
    build_walktest_payload,
)
from glimta.core.models import ScanResult
from glimta.core.models.link import Link
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.mock import MockScanner
from glimta.core.walktest_report import area_report
from glimta.core.walktests import build_walk_sample
from glimta.web.app import create_app
from glimta.web.hedy_labels import nameless_labels
from glimta.web.hedy_service import display
from scanner_seam import bssid, entry
from test_hedy_api import activated, hedy_calls, ok, post, server  # noqa: F401
from test_hedy_attach import _no_proxy_from_the_environment, licence_server  # noqa: F401

HIDDEN, UNNAMED = "hidden network", "network without a name"
NAMES = {"hidden": b"", "no name element": None, "not UTF-8": b"caf\xe9"}
WORDS = {"hidden": HIDDEN, "no name element": UNNAMED, "not UTF-8": "caf\\xe9"}
KINDS = ("scan", "session", "snapshot", "walktest")


def network(name):
    (heard,) = networks_of([entry(1, NAMES[name], status=1)])
    return heard


def payload(kind, heard, mapping):
    link = Link(connected=True, bssid=heard.bssid, ssid=heard.ssid, hidden=heard.hidden, band=heard.band,
                channel=heard.channel, freq_mhz=heard.freq_mhz)
    scans = [ScanResult(networks=[heard], source="iw:x", scanned_at=f"2026-01-01T10:0{i}:00+00:00") for i in range(2)]
    if kind == "scan":
        return build_scan_payload([heard], link=link, mapping=mapping)[0]
    if kind == "session":
        return build_session_payload(scans, tz=timezone.utc, mapping=mapping)[0]
    if kind == "snapshot":
        connection = {"connected": True, "bssid": heard.bssid, "ssid": heard.ssid, "hidden": heard.hidden}
        return build_snapshot_payload(scans, "s", connection_end=connection, mapping=mapping)[0]
    samples = [build_walk_sample(link, [], at_utc="2026-01-01T10:00:00+00:00")]
    return build_walktest_payload({"a": area_report(samples, scan_networks=[heard])}, mapping=mapping)[0]


def shown(data, mapping, text):
    conversation = hedy_store.Conversation(id="c", title="", created_at="", updated_at="")
    conversation.mapping = mapping
    conversation.turns = [{"role": "user", "text": text, "data": data},
                          {"role": "hedy", "answer": {"summary": [{"text": text}]}}]
    return display(conversation, HIDDEN, UNNAMED)["items"]


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("kind", KINDS)
def test_the_word_for_the_own_network_in_every_kind_of_record(kind, name):
    mapping = Mapping()
    data = payload(kind, network(name), mapping)
    question, reply = shown(data, mapping, "network_1 and ap_1")
    segments = reply["summary"][0]["segments"]
    assert question["text"].startswith(f"{WORDS[name]} and ")
    assert segments[0]["text"] == f"{WORDS[name]} and " and segments[1]["ap"].startswith(WORDS[name])
    if kind == "scan":
        assert question["data"]["connected"] == WORDS[name]


def test_the_newest_block_that_says_it_decides():
    mapping = Mapping()
    hidden, unnamed = (payload("scan", network(name), mapping) for name in ("hidden", "no name element"))
    silent = {"networks": [{"token": "network_1", "ap": "ap_1"}]}
    turns = lambda *blocks: [{"role": "user", "data": block} for block in blocks]  # noqa: E731
    labels = lambda *blocks: nameless_labels(turns(*blocks), mapping, HIDDEN, UNNAMED)  # noqa: E731
    assert labels(hidden, unnamed, silent) == {"network_1": UNNAMED}
    assert labels(unnamed, hidden, silent) == {"network_1": HIDDEN}
    assert labels(silent) == labels() == {"network_1": HIDDEN}


def around_a_walk_test(name, mapping):
    """The network is known from the surroundings alone."""
    samples = [build_walk_sample(Link(connected=False), [], at_utc="2026-01-01T10:00:00+00:00")]
    return build_walktest_payload({"a": area_report(samples, scan_networks=[network(name)])}, mapping=mapping)[0]


#: Two scans that heard nothing.
EMPTY = [ScanResult(networks=[], source="iw:x", scanned_at=f"2026-01-01T10:0{i}:00+00:00") for i in range(2)]


def connection_of_a_snapshot(name, mapping):
    """The network is known from the connection alone: no scan heard it."""
    heard = network(name)
    connection = {"connected": True, "bssid": heard.bssid, "ssid": heard.ssid, "hidden": heard.hidden}
    return build_snapshot_payload(EMPTY, "s", connection_end=connection, mapping=mapping)[0]


UNFLAGGED = [around_a_walk_test, connection_of_a_snapshot]


def without_findings(data):
    """A block whose findings do not say what the own network is, and whose
    walk test is as one sent before its networks had the flag."""
    data = {key: value for key, value in data.items() if key != "findings"}
    for area in data.get("walktest", {}).get("areas", []):
        for row in area["surroundings"]["networks"]:
            del row["hidden"]
    return data


@pytest.mark.parametrize("name", ["hidden", "no name element"])
@pytest.mark.parametrize("build", UNFLAGGED)
def test_a_network_that_travels_without_a_flag_is_named_from_the_map(build, name):
    mapping = Mapping()
    data = without_findings(build(name, mapping))
    assert '"hidden"' not in json.dumps(data) and "nameless" not in json.dumps(data)
    loaded = Mapping.from_dict(json.loads(json.dumps(mapping.to_dict())))
    assert loaded == mapping and loaded.nameless == {"network_1": name == "hidden"}
    question, _reply = shown(data, loaded, "network_1")
    assert question["text"] == WORDS[name]


@pytest.mark.parametrize("build", UNFLAGGED)
def test_a_conversation_file_without_the_table_keeps_the_word_for_hidden(build):
    mapping = Mapping()
    data = without_findings(build("no name element", mapping))
    old = mapping.to_dict()
    del old["nameless"]
    loaded = Mapping.from_dict(old)
    assert loaded.nameless == {} and loaded.to_dict() == old
    assert shown(data, loaded, "network_1")[0]["text"] == HIDDEN


def test_a_record_that_does_not_say_leaves_the_table_as_it_is():
    mapping = Mapping()
    connection_of_a_snapshot("no name element", mapping)
    heard = network("no name element")
    build_snapshot_payload(EMPTY, "s", connection_end={"connected": True, "bssid": heard.bssid, "ssid": None},
                           mapping=mapping)
    assert mapping.nameless == {"network_1": False}
    fresh = Mapping()
    build_snapshot_payload(EMPTY, "s", connection_end={"connected": True, "bssid": heard.bssid, "ssid": None},
                           mapping=fresh)
    assert fresh.nameless == {} and "nameless" not in fresh.to_dict()


def test_what_a_data_block_says_comes_before_the_table():
    mapping = Mapping()
    around = around_a_walk_test("hidden", mapping)
    scan = payload("scan", network("no name element"), mapping)
    turns = [{"role": "user", "data": block} for block in (around, scan)]
    assert nameless_labels(turns, mapping, HIDDEN, UNNAMED) == {"network_1": UNNAMED}


@pytest.mark.parametrize("bad", [None, [], {"network_1": None}, {"network_1": "hidden"}, {"network_1": 1}])
def test_a_table_of_another_shape_is_refused(bad):
    with pytest.raises(ValueError):
        Mapping.from_dict({**Mapping().to_dict(), "nameless": bad})


def test_the_page_answer_and_what_is_sent_and_stored(server):
    class Scanner(MockScanner):
        def scan(self, requested=None):
            return ScanResult(networks=networks_of([entry(1, None), entry(2, b"")]), interface="wlan0",
                              source="iw:wlan0", scanned_at="2026-01-01T10:00:00+00:00")

        def link(self, interface=None):
            return Link(connected=False)

    activated()
    api = TestClient(create_app(Scanner()))
    assert api.get("/api/scan").status_code == 200
    server.answer("POST", "/v1/hedy", 200, ok({"answer": {
        "summary": [{"text": "network_1, network_2", "label": "observed", "sources": []}]}}))
    view = post(api, "/api/hedy/turn", {"text": "", "attach": {"kind": "live"}}).json()
    assert view["items"][-1]["summary"][0]["text"] == f"{UNNAMED}, {HIDDEN}"
    sent = json.dumps(hedy_calls(server)[-1]["json"])
    assert UNNAMED not in sent and bssid(1) not in sent and bssid(2) not in sent
    # The stored map is as before: no name for either, and no other table.
    stored = hedy_store.load(view["id"]).mapping.to_dict()
    assert stored["ssids"] == {"network_1": None, "network_2": None}
    assert set(stored) == {"schema", "ssids", "aps", "hidden", "areas", "area_counter"}
