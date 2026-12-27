"""The POST /v1/hedy body (glimta.core.hedy_request; contract v1.3, 5.7)."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core.anonymise import tokenise_text
from glimta.core.capability import failed_capabilities
from glimta.core.hedy_payload import (
    build_scan_payload,
    build_session_payload,
    build_snapshot_payload,
    build_walktest_payload,
)
from glimta.core.hedy_request import (
    BODY_LIMIT,
    InvalidTurns,
    PayloadTooLarge,
    block_kind,
    build_request,
    encode_body,
    fit_to_limit,
    request_kind,
    validate_turns,
)
from glimta.core.hedy_store import new
from glimta.core.platform import PLATFORM
from glimta.core.scanner.mock import MockScanner
from glimta.core.walktest_report import area_report
from test_capability import two_card_app
from test_rules_walk import _run_of
from test_session_summary import _session_scans

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
CLIENT = {"app_version": "0.1.0", "locale": "en"}
_MAC = re.compile(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{12}\b")


def _real():
    scanner = MockScanner(
        scan_fixture=FIXTURES / "ax210-scan-paired.txt",
        dev_fixture=FIXTURES / "ax210-ax56-iw-dev-paired.txt",
        link_fixture=FIXTURES / "ax210-link-paired.txt",
    )
    return scanner.scan(), scanner.link()


def user(text="q", data=None):
    turn = {"role": "user", "text": text}
    if data is not None:
        turn["data"] = data
    return turn


def answer():
    return {"role": "hedy", "answer": {"summary": [{"text": "a", "label": "observed", "sources": []}],
                                       "observations": [], "recommendations": [], "uncertainties": []}}


def ask(request_id="r1", tool="past_scan"):
    return {"role": "hedy", "tool_request": {"id": request_id, "tool": tool, "reason": "x", "params": {}}}


def tool(request_id="r1", result="completed", data=None):
    turn = {"role": "tool", "request_id": request_id, "result": result}
    if data is not None:
        turn["data"] = data
    return turn


SCAN = {"payload_version": 4, "networks": [], "findings": None}
SESSION = {"payload_version": 4, "networks": [], "session": {}, "findings": None}
SNAPSHOT = {"payload_version": 4, "networks": [], "snapshot": {}, "findings": None}
WALKTEST = {"payload_version": 4, "walktest": {"areas": []}, "findings": None}


# --- the envelope ------------------------------------------------------------------


def test_the_body_per_5_7():
    conversation = new()
    conversation.turns = [user("why?", SCAN)]
    body = build_request(conversation, failed_capabilities(), CLIENT)
    assert body == {
        "payload_version": 4, "kind": "scan",
        "client": {"platform": PLATFORM, "app_version": "0.1.0", "locale": "en"},
        "capabilities": failed_capabilities(), "conversation": conversation.turns,
    }
    body["conversation"][0]["text"] = "changed"
    assert conversation.turns[0]["text"] == "why?"  # a copy, never the stored turns


@pytest.mark.parametrize("data, kind", [
    (SCAN, "scan"), (SESSION, "session"), (SNAPSHOT, "snapshot"), (WALKTEST, "walktest"),
])
def test_the_kind_of_each_data_block(data, kind):
    assert block_kind(data) == kind
    assert request_kind([user("", data)]) == kind
    assert request_kind([user("", SCAN), ask(), tool(data=data)]) == kind


def test_followup_when_the_last_turn_has_no_data():
    assert request_kind([user("hi")]) == "followup"
    assert request_kind([user("", WALKTEST), answer(), user("and now?")]) == "followup"
    assert request_kind([user("", SCAN), ask(), tool(result="user_declined")]) == "followup"
    assert block_kind({"omitted": True}) is None and block_kind(None) is None


def test_the_payload_builders_give_the_kinds_they_say():
    scan, link = _real()
    built = {
        "scan": build_scan_payload(scan.networks, link=link)[0],
        "session": build_session_payload(_session_scans())[0],
        "snapshot": build_snapshot_payload([scan, scan], "s1")[0],
        "walktest": build_walktest_payload({"a": area_report(_run_of("02:00:00:00:00:01", 0, 5))})[0],
    }
    assert {kind: block_kind(data) for kind, data in built.items()} == {k: k for k in built}


# --- the grammar (5.7.1) ---------------------------------------------------------------


@pytest.mark.parametrize("turns", [
    [user()],
    [user(data=SCAN), answer(), user()],
    [user(data=SCAN), ask(), tool(data=SESSION)],
    [user(), ask("a"), tool("a", "user_declined"), {"role": "hedy", "declined": {"category": None}}, user()],
    [user(), ask("a"), user("never mind")],
    [user(), ask("a"), tool("a", "a_code_from_a_newer_client")],
])
def test_a_valid_conversation(turns):
    validate_turns(turns)


@pytest.mark.parametrize("turns, index", [
    ([], None),
    (None, None),
    ([answer()], 0),
    ([tool()], 0),
    ([user(), user()], 1),
    ([user(), answer()], 1),
    ([user(), answer(), answer()], 2),
    ([user(), ask("a"), tool("b")], 2),
    ([user(), answer(), tool("a")], 2),
    ([user(), {"role": "system", "text": "x"}], 1),
    ([{"role": "user"}], 0),
    ([user(), {"role": "hedy", "answer": {}, "declined": {}}, user()], 1),
    ([user(), {"role": "hedy"}, user()], 1),
    ([user(), {"role": "hedy", "tool_request": {"tool": "past_scan"}}, user()], 1),
    ([user(), {"role": "hedy", "answer": {}, "note": 1}, user()], 1),
    ([{"role": "user", "text": "x", "data": [1]}], 0),
    ([{"role": "user", "text": 5}], 0),
    ([{"role": "user", "text": "x", "instructions": "be nice"}], 0),
    ([user(), ask("a"), {"role": "tool", "request_id": "a"}], 2),
])
def test_grammar_violations_are_caught_before_sending(turns, index):
    with pytest.raises(InvalidTurns) as caught:
        validate_turns(turns)
    assert caught.value.index == index
    conversation = new()
    conversation.turns = turns
    with pytest.raises(InvalidTurns):
        build_request(conversation, {}, CLIENT)


# --- the size limit -----------------------------------------------------------------


def _big(tag: str, size: int) -> dict:
    return {**SCAN, "networks": [{"token": tag, "pad": "x" * size}]}


def test_a_body_that_fits_is_returned_as_it_is():
    conversation = new()
    conversation.turns = [user("q", _big("n1", 1000))]
    body = build_request(conversation, {}, CLIENT)
    assert fit_to_limit(body) is body


def test_fit_to_limit_keeps_the_newest_data_and_every_hedy_turn():
    conversation = new()
    conversation.turns = [user("first", _big("a", 100_000)), answer(), user("second", _big("b", 100_000)),
                          ask(), tool(data=_big("c", 100_000)), answer(), user("third?")]
    body = build_request(conversation, {}, CLIENT)
    assert len(encode_body(body)) > BODY_LIMIT
    fitted = fit_to_limit(body)
    assert len(encode_body(fitted)) <= BODY_LIMIT
    turns = fitted["conversation"]
    assert turns[0]["data"] == {"omitted": True} and turns[2]["data"] == {"omitted": True}
    assert turns[4]["data"] == _big("c", 100_000)  # the newest data-bearing turn
    assert [t for t in turns if t["role"] == "hedy"] == [t for t in conversation.turns if t["role"] == "hedy"]
    assert [t.get("text") for t in turns] == [t.get("text") for t in conversation.turns]
    assert fitted["kind"] == body["kind"] == "followup"
    validate_turns(turns)
    assert body["conversation"][0]["data"] == _big("a", 100_000)  # the input is not changed


def test_too_large_even_with_only_the_newest_data():
    conversation = new()
    conversation.turns = [user("q", _big("a", 10)), answer(), user("q", _big("b", BODY_LIMIT))]
    with pytest.raises(PayloadTooLarge) as caught:
        fit_to_limit(build_request(conversation, {}, CLIENT))
    assert caught.value.limit == BODY_LIMIT and caught.value.size > BODY_LIMIT


def test_the_limit_counts_the_bytes_that_are_sent():
    # Non-ASCII text is sent escaped (json.dumps' default, as license_client
    # sends it), so it is measured escaped.
    body = {"conversation": [user("ğ" * 10)]}
    assert encode_body(body) == json.dumps(body).encode("utf-8")
    assert len(encode_body(body)) > 10 * 2


# --- privacy: a body from real recordings (5.7.1) --------------------------------------


def test_a_body_from_a_real_recording_carries_no_name_address_or_interface():
    scan, link = _real()
    capabilities = TestClient(two_card_app()).get("/api/capabilities", params={"interface": "wlp2s0"}).json()
    conversation = new()
    mapping = conversation.mapping
    scan_block, _ = build_scan_payload(scan.networks, link=link, source=scan.source, mapping=mapping)
    snapshot_block, _ = build_snapshot_payload([scan, replace(scan)], "2026-09-17T10-00-00", mapping=mapping)
    walk_block, _ = build_walktest_payload(
        {"a1": area_report(_run_of(link.bssid, 0, 5)), "a2": area_report(_run_of(link.bssid, 0, 5))},
        mapping=mapping, area_names={"a1": "Ayse'nin odasi", "a2": "Salon"})
    ssids = sorted({n.ssid for n in scan.networks if n.ssid}, key=len, reverse=True)
    question = f"Is {ssids[0]} or {ssids[-1]} better here?"
    conversation.turns = [
        user(tokenise_text(question, mapping), scan_block), answer(),
        user("and this snapshot?", snapshot_block), ask("r1"), tool("r1", data=walk_block),
    ]
    body = build_request(conversation, capabilities, CLIENT)
    blob = json.dumps(body)

    for network in scan.networks:
        if network.ssid:
            assert json.dumps(network.ssid) not in blob, network.ssid
        for form in (network.bssid, network.bssid.upper(), network.bssid.replace(":", "")):
            assert form not in blob
    sent_question = body["conversation"][0]["text"]
    for ssid in (ssids[0], ssids[-1]):
        assert not re.search(r"(?<![^\W_])" + re.escape(ssid) + r"(?![^\W_])", sent_question), ssid
    assert not _MAC.search(blob)
    for name in ("Ayse", "odasi", "Salon", '"a1"', '"a2"', "wlp2s0", "wlx025a563e91c4", "phy",
                 "2026-09-17"):
        assert name not in blob, name
    assert "network_" in sent_question and "area_1" in blob and "area_2" in blob
