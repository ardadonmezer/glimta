"""The Hedy service and its local API (glimta.web.hedy_service,
glimta.web.hedy_api; contract v1.3, 5.7), end to end: TestClient in front,
the fake licence server answering /v1/hedy behind, the conversation store in
the per-test XDG_DATA_HOME."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import winacl
from glimta.core import hedy_store
from glimta.core.anonymise import Mapping
from glimta.core.hedy_payload import build_scan_payload
from glimta.core.hedy_request import PayloadTooLarge
from glimta.core.license import HedyLicense
from glimta.core.license_state import LicenseState, load as load_state, save as save_state
from glimta.core.platform import PLATFORM
from glimta.core.recording import write_manual_scan
from glimta.core.scanner.mock import MockScanner
from glimta.web import hedy_service
from glimta.web.app import create_app
from glimta.web.hedy_service import _title

from test_license_client import (  # noqa: F401  (fixtures used by name)
    DEVICE,
    LICENSE,
    TOKEN,
    _no_proxy_from_the_environment,
    body,
    closed_port,
    error,
    licence_server,
)

JSON = {"Content-Type": "application/json"}
SSID = "bvj"            # the mock's connected network
OTHER_SSID = "HauMfqt"
IFACES = ("wlx025a563e91c4", "wlp7s0")
_MAC = re.compile(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{12}\b")
CREDIT = {"remaining_usd": "4.200000", "remaining_pct": 84, "period_resets_at": "2026-10-28T00:00:00Z"}
DAILY = {"used": 3, "limit": 50, "resets_at": "2026-10-02T00:00:00Z"}


#: Tokens of the mock scan as the server holds it (filled by the api fixture:
#: the token order follows the scan service's own network order).
TOK: dict = {}


def answer(text="{own} is on a crowded channel.", sources=("wfa-1",)):
    return {"answer": {
        "summary": [{"text": text.format(**TOK), "label": "observed", "sources": []}],
        "observations": [{"text": "{other} is stronger on 5 GHz; {ap} is yours.".format(**TOK),
                          "label": "observed", "sources": []}],
        "recommendations": [{"text": "Move closer.", "label": "general", "sources": list(sources)}],
        "uncertainties": [],
    }}


def ok(turn, **extra):
    return body(turn=turn,
                sources={"wfa-1": {"title": "Wi-Fi 6", "publisher": "Wi-Fi Alliance", "url": "https://example.org/w6"}},
                prompt_version="0123456789ab", usage={"cost_usd": "0.010000"},
                credit=CREDIT, daily=DAILY, **extra)


def tool_request():
    return {"tool_request": {"id": "r1", "tool": "new_measurement",
                             "reason": "To see {own} over time.".format(**TOK),
                             "params": {"mode": "series", "count": 6, "interval_s": 60,
                                        "instruction": "Stay near {own}'s router.".format(**TOK)}}}


def activated():
    fetched = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
    save_state(LicenseState(DEVICE, TOKEN, "Linux device", dict(LICENSE), fetched))


@pytest.fixture()
def server(monkeypatch, licence_server):
    monkeypatch.setenv("GLIMTA_SERVER_URL", licence_server.url)
    return licence_server


@pytest.fixture()
def api(server):
    """Activated, scanned and with a link reading - the page after it loads.
    No lifespan: no background licence refresh talks to the fake server."""
    activated()
    client = TestClient(create_app(MockScanner()))
    assert client.get("/api/scan").status_code == 200
    assert client.get("/api/link").status_code == 200
    state = client.app.state
    _, mapping = build_scan_payload(state.service.last_result.networks, link=state.link_service.last_link)
    TOK.clear()
    TOK.update(own=mapping.token_for_ssid(SSID), other=mapping.token_for_ssid(OTHER_SSID),
               ap=mapping.token_for_bssid(state.link_service.last_link.bssid),
               hidden=[t for t, ssid in mapping.ssids.items() if ssid is None])
    return client


def post(client, path, payload=None):
    return client.post(path, content=json.dumps(payload if payload is not None else {}), headers=JSON)


def hedy_calls(server):
    return [r for r in server.requests if r["path"] == "/v1/hedy"]


def store_file(conversation_id):
    return hedy_store.hedy_root() / f"{conversation_id}.json"


def first_turn(api, server, text=f"Why is {SSID} slow?"):
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    response = post(api, "/api/hedy/turn", {"text": text, "attach": {"kind": "live"}})
    assert response.status_code == 200, response.text
    return response.json()


# --- the whole flow -----------------------------------------------------------------


def test_the_full_flow(api, server):
    first = first_turn(api, server)
    cid = first["id"]
    sent = hedy_calls(server)[-1]
    assert sent["headers"]["authorization"] == f"Bearer {TOKEN}"
    request = sent["json"]
    assert request["payload_version"] == 4 and request["kind"] == "scan"
    assert request["client"]["platform"] == PLATFORM and request["client"]["locale"] == "en"
    assert request["capabilities"]["capability_version"] == 1
    assert request["conversation"][0]["text"] == "Why is {own} slow?".format(**TOK)
    assert first["title"] == f"Why is {SSID} slow?"
    assert [i["type"] for i in first["items"]] == ["user", "answer"]
    user, said = first["items"]
    assert user["text"] == f"Why is {SSID} slow?"
    card = user["data"]
    assert card["kind"] == "scan" and card["ref"] == "live" and card["connected"] == SSID
    assert card["network_count"] == 20 and card["captured_at"]
    assert {h["rule"] for h in card["highlights"]} <= set(hedy_service.HIGHLIGHT_RULES)
    assert {"rule": "signal.connected", "class": "usable"} in card["highlights"]
    assert said["summary"][0] == {"text": f"{SSID} is on a crowded channel.", "label": "observed", "sources": [],
                                  "segments": [{"text": f"{SSID} is on a crowded channel."}]}
    # an access point is a short label, its full BSSID beside it
    label = f"{SSID} · 2.4 GHz/6 (\u20267a:50)"
    assert said["observations"][0]["text"] == f"{OTHER_SSID} is stronger on 5 GHz; {label} is yours."
    assert said["observations"][0]["segments"] == [
        {"text": f"{OTHER_SSID} is stronger on 5 GHz; "}, {"ap": label, "bssid": "04:d9:f5:83:7a:50"},
        {"text": " is yours."}]
    assert said["recommendations"][0]["sources"] == [
        {"id": "wfa-1", "title": "Wi-Fi 6", "publisher": "Wi-Fi Alliance", "url": "https://example.org/w6"}]
    assert first["credit_pct"] == 84 and first["credit_resets_at"] == "2026-10-28T00:00:00Z"
    assert first["daily"] == DAILY and first["pending_request"] is None
    assert "remaining_usd" not in json.dumps(first)

    # a follow-up: Hedy asks for a measurement
    server.answer("POST", "/v1/hedy", 200, ok(tool_request()))
    second = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "And over time?"}).json()
    assert hedy_calls(server)[-1]["json"]["kind"] == "followup"
    request_item = second["items"][-1]
    assert request_item == {"type": "tool_request", "id": "r1", "tool": "new_measurement",
                            "reason": f"To see {SSID} over time.",
                            "reason_segments": [{"text": f"To see {SSID} over time."}],
                            "params": {"mode": "series", "count": 6, "interval_s": 60,
                                       "instruction": f"Stay near {SSID}'s router."},
                            "instruction_segments": [{"text": f"Stay near {SSID}'s router."}],
                            "state": "pending",
                            # the series as it would be measured (an offered interval: as asked)
                            "plan": {"count": 6, "interval_s": 60}}
    assert second["pending_request"]["id"] == "r1"
    sent_turns = hedy_calls(server)[-1]["json"]["conversation"]
    assert sent_turns[1] == {"role": "hedy", **answer()}  # sent back exactly

    # declined: a tool turn, then Hedy answers
    server.answer("POST", "/v1/hedy", 200, ok(answer("Fine, {own} then.")))
    third = post(api, "/api/hedy/decline", {"conversation_id": cid, "request_id": "r1"}).json()
    last = hedy_calls(server)[-1]["json"]
    assert last["conversation"][-1] == {"role": "tool", "request_id": "r1", "result": "user_declined"}
    assert last["kind"] == "followup"
    assert [i["type"] for i in third["items"]] == ["user", "answer", "user", "tool_request", "tool_result", "answer"]
    assert third["items"][3]["state"] == "declined"
    assert third["items"][4] == {"type": "tool_result", "turn": 4, "request_id": "r1", "result": "user_declined",
                                 "data": None}
    assert third["items"][0]["turn"] == 0 and third["items"][2]["turn"] == 2  # a card's turn, for its charts
    assert third["pending_request"] is None

    # from disk: the same display
    assert api.get(f"/api/hedy/conversations/{cid}").json() == third
    listed = api.get("/api/hedy/conversations").json()["conversations"]
    assert listed == [{"id": cid, "broken": False, "title": f"Why is {SSID} slow?",
                       "updated_at": third["updated_at"], "turn_count": 6}]
    stored = hedy_store.load(cid)
    assert stored.prompt_versions == ["0123456789ab"] and "wfa-1" in stored.sources
    source = stored.data_sources[0]
    assert {k: source[k] for k in ("kind", "ref", "captured_at")} == {
        "kind": "scan", "ref": "live", "captured_at": card["captured_at"]}
    # the live scan itself is kept with the conversation (its card draws it later)
    assert source["record"]["scanned_at"] == card["captured_at"] and len(source["record"]["networks"]) == 20


def test_a_declined_turn_shows_as_declined(api, server):
    cid = first_turn(api, server)["id"]
    server.answer("POST", "/v1/hedy", 200, ok({"declined": {"category": "cyber"}}))
    view = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "hack my neighbour"}).json()
    assert view["items"][-1] == {"type": "declined", "category": "cyber"}


# --- privacy ------------------------------------------------------------------------


def test_the_body_carries_no_name_address_interface_or_area(api, server):
    cid = first_turn(api, server, text=f"{SSID} vs {OTHER_SSID} on wlx025a563e91c4, 04:d9:f5:83:7a:50?")
    cid = cid["id"]
    # An earlier walk-test of this conversation named its areas (attaching it
    # does that; here the map is given them directly).
    conversation = hedy_store.load(cid)
    conversation.mapping.new_area_token("Ayse'nin odasi")
    hedy_store.save(conversation)
    server.answer("POST", "/v1/hedy", 200, ok(answer("area_1 is where {own} drops.")))
    view = post(api, "/api/hedy/turn", {"conversation_id": cid, "attach": {"kind": "live"},
                                        "text": f"Is {SSID} worse in Ayse'nin odasi?"}).json()
    for call in hedy_calls(server):
        blob = json.dumps(call["json"])
        sent_text = " ".join(t.get("text", "") for t in call["json"]["conversation"])
        for name in (SSID, OTHER_SSID, "JnlqeItwt-786A", "#Eephi-58E9D0"):
            assert json.dumps(name) not in blob
            assert not re.search(r"(?<![^\W_])" + re.escape(name) + r"(?![^\W_])", sent_text), name
        for leak in ("Ayse", "odasi", *IFACES, "phy"):
            assert leak not in blob.replace("network_", ""), leak
    # The address the user typed is the connected AP's token; the interface
    # name is the card the capability object calls it.
    first_text = hedy_calls(server)[0]["json"]["conversation"][0]["text"]
    cards = {a["card"] for a in hedy_calls(server)[0]["json"]["capabilities"]["adapters"]}
    match = re.fullmatch(r"(\S+) vs (\S+) on (card_\d), (ap_\d+)\?", first_text)
    assert match and match.groups()[:2] == (TOK["own"], TOK["other"]), first_text
    assert match.group(3) in cards and match.group(4) == TOK["ap"]
    for call in hedy_calls(server):
        assert not _MAC.search(json.dumps(call["json"]))
    assert "area_1" in json.dumps(hedy_calls(server)[-1]["json"]["conversation"][2:])
    assert view["items"][-1]["summary"][0]["text"] == f"Ayse'nin odasi is where {SSID} drops."
    assert view["items"][-2]["text"] == f"Is {SSID} worse in Ayse'nin odasi?"


def test_the_store_file_is_private_and_holds_the_map(api, server):
    cid = first_turn(api, server)["id"]
    path = store_file(cid)
    if sys.platform == "win32":  # who may open them is the ACL there, not a mode
        winacl.assert_private_file(path)
        winacl.assert_private_dir(path.parent)
    else:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    data = json.loads(path.read_text())
    mapping = Mapping.from_dict(data["mapping"])
    assert mapping.ssids[TOK["own"]] == SSID
    # the map is the conversation's and nowhere else: not in any response
    for response in (api.get(f"/api/hedy/conversations/{cid}"), api.get("/api/hedy/conversations")):
        assert "area_counter" not in response.text and "mapping" not in response.text


def test_hidden_networks_get_the_page_label(api, server):
    server.answer("POST", "/v1/hedy", 200, ok(answer("{} and {} are hidden.".format(*TOK["hidden"][:2]))))
    view = post(api, "/api/hedy/turn", {"text": "", "attach": {"kind": "live"}}).json()
    assert view["items"][-1]["summary"][0]["text"] == "hidden network and hidden network are hidden."


# --- failures save nothing -------------------------------------------------------------


@pytest.mark.parametrize("status, code, extra, http, key, params", [
    (402, "credit_exhausted", {"credit": {"remaining_usd": "0.000000", "remaining_pct": 0,
                                          "period_resets_at": "2026-10-28T00:00:00Z"}},
     402, "web.hedy_error_credit_exhausted", {"date": "2026-10-28T00:00:00Z"}),
    (429, "daily_limit_reached", {}, 429, "web.hedy_error_daily_limit",
     {"count": 50, "time": "2026-10-02T00:00:00Z"}),
    (413, "payload_too_large", {}, 413, "web.hedy_error_too_large", {}),
    (503, "upstream_unavailable", {}, 503, "web.hedy_error_unavailable", {}),
    (400, "invalid_request", {}, 502, "web.hedy_error_our_side", {}),
    (500, "server_error", {}, 502, "web.hedy_error_our_side", {}),
    (403, "license_inactive", {}, 502, "license.inactive", {}),
    (426, "unsupported_client", {}, 502, "license.unsupported_client", {}),
    (418, "a_code_from_the_future", {}, 502, "web.hedy_error_our_side", {}),
])
def test_a_contract_error_saves_nothing(api, server, status, code, extra, http, key, params):
    cid = first_turn(api, server)["id"]
    before = store_file(cid).read_bytes()
    server.answer("POST", "/v1/hedy", status, error(code, **extra))
    response = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "again?", "attach": {"kind": "live"}})
    assert response.status_code == http
    assert response.json() == {"error": {"kind": "contract", "code": code, "message_key": key, "params": params}}
    assert store_file(cid).read_bytes() == before
    # and a new conversation that failed leaves no file at all
    files = sorted(hedy_store.hedy_root().iterdir())
    assert post(api, "/api/hedy/turn", {"text": "new"}).status_code == http
    assert sorted(hedy_store.hedy_root().iterdir()) == files


def test_a_trial_that_ended_is_said_in_the_chat(api, server):
    """Contract v1.6: Hedy answers 403 promo_ended once the promotion is over.
    The chat says the trial ended - with the date the stored licence has -
    and nothing is saved or forgotten; the page adds the way to the Licence
    page for this code."""
    cid = first_turn(api, server)["id"]
    before = store_file(cid).read_bytes()
    server.answer("POST", "/v1/hedy", 403, error("promo_ended"))
    turn = {"conversation_id": cid, "text": "again?"}
    # The stored licence is a subscription's (no promo_ends_at): the short sentence.
    response = post(api, "/api/hedy/turn", turn)
    assert response.status_code == 502
    assert response.json() == {"error": {"kind": "contract", "code": "promo_ended",
                                         "message_key": "license.trial_over", "params": {}}}
    # With a promo licence stored: the sentence of the Licence page, with its date.
    stored = load_state().state
    save_state(LicenseState(stored.device_id, stored.device_token, stored.device_label,
                            {**LICENSE, "kind": "promo", "plan": "promo", "promo_ends_at": "2026-10-01T09:30:00Z"},
                            stored.fetched_at))
    api.app.state.license_service._state = load_state().state
    response = post(api, "/api/hedy/turn", turn)
    assert response.status_code == 502
    assert response.json() == {"error": {"kind": "contract", "code": "promo_ended",
                                         "message_key": "license.trial_ended",
                                         "params": {"date": "2026-10-01T09:30:00Z"}}}
    assert store_file(cid).read_bytes() == before                 # the turn that failed left nothing
    assert load_state().state.device_token == stored.device_token  # and the activation is kept
    # license_inactive on this promo licence is the suspended trial's sentence.
    server.answer("POST", "/v1/hedy", 403, error("license_inactive"))
    assert post(api, "/api/hedy/turn", turn).json()["error"]["message_key"] == "license.trial_not_active"


def test_an_inactive_licence_is_said_by_its_kind(api, server):
    """license_inactive for a subscription is the subscription sentence; for
    a promo licence it is the suspended trial's, as on the Licence page."""
    cid = first_turn(api, server)["id"]
    server.answer("POST", "/v1/hedy", 403, error("license_inactive"))
    turn = {"conversation_id": cid, "text": "again?"}
    response = post(api, "/api/hedy/turn", turn)
    assert response.status_code == 502
    assert response.json()["error"]["message_key"] == "license.inactive"
    stored = load_state().state
    save_state(LicenseState(stored.device_id, stored.device_token, stored.device_label,
                            {**LICENSE, "kind": "promo", "plan": "promo", "status": "inactive",
                             "promo_ends_at": "2026-11-03T09:30:00Z"}, stored.fetched_at))
    api.app.state.license_service._state = load_state().state
    response = post(api, "/api/hedy/turn", turn)
    assert response.status_code == 502
    assert response.json()["error"] == {"kind": "contract", "code": "license_inactive",
                                        "message_key": "license.trial_not_active", "params": {}}


def test_unauthorized_forgets_the_activation_and_saves_nothing(api, server):
    cid = first_turn(api, server)["id"]
    before = store_file(cid).read_bytes()
    server.answer("POST", "/v1/hedy", 401, error("unauthorized"))
    response = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "x"})
    assert response.status_code == 502
    assert response.json()["error"]["message_key"] == "license.unauthorized"
    assert store_file(cid).read_bytes() == before
    assert load_state().state.device_token is None
    calls = len(hedy_calls(server))
    again = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "x"})
    assert again.status_code == 409 and again.json()["error"]["kind"] == "not_activated"
    assert len(hedy_calls(server)) == calls


def test_a_network_failure_saves_nothing(server, monkeypatch):
    activated()
    monkeypatch.setenv("GLIMTA_SERVER_URL", f"http://127.0.0.1:{closed_port()}")
    client = TestClient(create_app(MockScanner()))
    client.get("/api/scan")
    response = post(client, "/api/hedy/turn", {"text": "hello", "attach": {"kind": "live"}})
    assert response.status_code == 503
    assert response.json()["error"] == {"kind": "server_unreachable", "reason": "refused",
                                         "message_key": "license.server_unreachable", "params": {}}
    assert not hedy_store.hedy_root().exists()


def test_a_body_too_large_locally_saves_nothing(api, server, monkeypatch):
    cid = first_turn(api, server)["id"]
    before = store_file(cid).read_bytes()

    def too_large(body):
        raise PayloadTooLarge(300_000, 262144)

    monkeypatch.setattr(hedy_service, "fit_to_limit", too_large)
    response = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "x"})
    assert response.status_code == 413
    assert response.json()["error"]["message_key"] == "web.hedy_error_too_large"
    assert store_file(cid).read_bytes() == before
    assert len(hedy_calls(server)) == 1


# --- one turn at a time ------------------------------------------------------------------


def test_a_second_turn_while_one_is_in_flight_is_busy(api, server):
    cid = first_turn(api, server)["id"]
    server.answer("POST", "/v1/hedy", 200, ok(answer("slow")), delay=1.0)
    results = {}

    def slow():
        results["first"] = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "one"})

    thread = threading.Thread(target=slow)
    thread.start()
    deadline = time.monotonic() + 5
    while len(hedy_calls(server)) < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    second = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "two"})
    thread.join(10)
    assert second.status_code == 409
    assert second.json()["error"] == {"kind": "busy", "message_key": "web.hedy_error_busy", "params": {}}
    assert results["first"].status_code == 200
    assert len(hedy_calls(server)) == 2
    assert [t.get("text") for t in hedy_store.load(cid).turns if t["role"] == "user"][-1] == "one"
    # free again afterwards
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    assert post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "three"}).status_code == 200


# --- not activated -------------------------------------------------------------------------


def test_not_activated_is_409_without_a_network_call(server):
    client = TestClient(create_app(MockScanner()))
    client.get("/api/scan")
    response = post(client, "/api/hedy/turn", {"text": "hi", "attach": {"kind": "live"}})
    assert response.status_code == 409
    assert response.json()["error"] == {"kind": "not_activated", "message_key": "web.hedy_error_not_activated",
                                        "params": {}}
    assert server.requests == []


def test_the_developer_override_is_409_without_a_network_call(server):
    activated()
    client = TestClient(create_app(MockScanner(), license=HedyLicense()))
    response = post(client, "/api/hedy/turn", {"text": "hi"})
    assert response.status_code == 409 and response.json()["error"]["kind"] == "not_activated"
    assert server.requests == []


# --- preview --------------------------------------------------------------------------------


def test_preview_is_the_body_sent_next(api, server):
    cid = first_turn(api, server)["id"]
    before = store_file(cid).read_bytes()
    turn = {"conversation_id": cid, "text": f"And {OTHER_SSID}?", "attach": {"kind": "live"},
            "interface": "wlp7s0"}
    preview = post(api, "/api/hedy/preview", turn)
    assert preview.status_code == 200
    assert store_file(cid).read_bytes() == before and len(hedy_calls(server)) == 1
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    assert post(api, "/api/hedy/turn", turn).status_code == 200
    assert hedy_calls(server)[-1]["json"] == preview.json()["body"]
    assert preview.json()["body"]["conversation"][-1]["text"] == "And {other}?".format(**TOK)
    in_use = [a["in_use"] for a in preview.json()["body"]["capabilities"]["adapters"]]
    assert in_use.count(True) == 1


def test_preview_is_fitted_like_the_body_that_is_sent(api, server, monkeypatch):
    """Over the limit, the omitted data is part of what is sent - so it is
    part of the preview too (marked here instead of built 256 KiB large)."""
    cid = first_turn(api, server)["id"]
    real_fit = hedy_service.fit_to_limit
    monkeypatch.setattr(hedy_service, "fit_to_limit", lambda body: {**real_fit(body), "fitted": True})
    turn = {"conversation_id": cid, "text": "and now?"}
    preview = post(api, "/api/hedy/preview", turn).json()["body"]
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    assert post(api, "/api/hedy/turn", turn).status_code == 200
    assert preview["fitted"] is True and hedy_calls(server)[-1]["json"] == preview


def test_preview_of_a_new_conversation_needs_no_licence_and_saves_nothing(server):
    client = TestClient(create_app(MockScanner()))
    client.get("/api/scan")
    response = post(client, "/api/hedy/preview", {"text": f"why {SSID}?", "attach": {"kind": "live"}})
    assert response.status_code == 200
    assert re.fullmatch(r"why network_\d+\?", response.json()["body"]["conversation"][0]["text"])
    assert not hedy_store.hedy_root().exists() and server.requests == []


# --- titles, pending requests ---------------------------------------------------------------


@pytest.mark.parametrize("text, title", [
    ("Why is my wifi slow?", "Why is my wifi slow?"),
    ("  many   spaces\nand lines  ", "many spaces and lines"),
    ("word " * 20, ("word " * 12).strip()),       # 59 characters, the next word would pass 60
    ("x" * 70, "x" * 60),                         # one long word is cut where it reaches 60
    ("a" * 58 + " bb", "a" * 58),
    ("a" * 57 + " bb", "a" * 57 + " bb"),         # exactly 60 fits
])
def test_the_title_rule(text, title):
    assert _title(text, datetime(2026, 10, 1)) == title
    assert len(title) <= 60


def test_an_empty_first_text_gives_a_dated_title(api, server):
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    view = post(api, "/api/hedy/turn", {"text": "   ", "attach": {"kind": "live"}}).json()
    assert re.fullmatch(r"Conversation of \d{4}-\d{2}-\d{2}", view["title"])
    assert _title("", datetime(2026, 10, 1)) == "Conversation of 2026-10-01"


def test_a_new_user_turn_clears_a_pending_request(api, server):
    cid = first_turn(api, server)["id"]
    server.answer("POST", "/v1/hedy", 200, ok(tool_request()))
    assert post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "and?"}).json()["pending_request"]
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    view = post(api, "/api/hedy/turn", {"conversation_id": cid, "text": "never mind, just answer"}).json()
    assert view["pending_request"] is None and hedy_store.load(cid).pending_request is None
    assert view["items"][3]["type"] == "tool_request" and view["items"][3]["state"] == "unanswered"
    assert hedy_calls(server)[-1]["json"]["conversation"][4] == {"role": "user", "text": "never mind, just answer"}
    # a decline for a request no longer open
    refused = post(api, "/api/hedy/decline", {"conversation_id": cid, "request_id": "r1"})
    assert refused.status_code == 409 and refused.json()["error"]["kind"] == "request_not_pending"


# --- attachments --------------------------------------------------------------------------------


def test_nothing_to_attach_before_a_scan(server):
    activated()
    client = TestClient(create_app(MockScanner()))
    response = post(client, "/api/hedy/turn", {"text": "hi", "attach": {"kind": "live"}})
    assert response.status_code == 400
    assert response.json()["error"]["message_key"] == "web.hedy_error_nothing_to_attach"
    assert server.requests == []


@pytest.mark.parametrize("attach, kind", [
    ({"kind": "session", "ref": "x"}, "attach_not_found"),
    ({"kind": "walktest"}, "attach_not_found"),
    ({}, "attach_unsupported"),
    ({"kind": "podcast"}, "attach_unsupported"),
    ({"kind": "scan", "ref": "upload:abc"}, "attach_unsupported"),
    ({"kind": "scan", "ref": "nonsense"}, "attach_invalid"),
    ({"kind": "scan", "ref": "local:../../etc/01"}, "attach_invalid"),
    ({"kind": "scan"}, "attach_invalid"),
    ({"kind": "scan", "ref": "manual:2000-01-01_00-00-00.json"}, "attach_not_found"),
])
def test_attach_errors_are_400(api, server, attach, kind):
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": attach})
    assert response.status_code == 400 and response.json()["error"]["kind"] == kind
    assert hedy_calls(server) == []


def test_a_recorded_scan_can_be_attached(api, server):
    scan = MockScanner().scan()
    written = write_manual_scan(scan, ["json"], datetime(2026, 9, 30, 12, 0, 0))
    ref = "manual:" + written[0].name
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    view = post(api, "/api/hedy/turn", {"text": f"what about {SSID} then?",
                                        "attach": {"kind": "scan", "ref": ref}}).json()
    card = view["items"][0]["data"]
    assert card["ref"] == ref and card["captured_at"] == scan.scanned_at and card["kind"] == "scan"
    assert card["connected"] is None  # a recorded scan carries no link
    sent = hedy_calls(server)[-1]["json"]
    assert re.fullmatch(r"what about network_\d+ then\?", sent["conversation"][0]["text"])
    assert sent["kind"] == "scan"


def test_an_unknown_card_is_400(api, server):
    response = post(api, "/api/hedy/turn", {"text": "x", "interface": "wlan9"})
    assert response.status_code == 400 and response.json()["error"]["kind"] == "interface_unknown"
    assert "wlan9" not in response.text and hedy_calls(server) == []


# --- the stored side: list, rename, delete, protections ---------------------------------------


def test_rename_and_delete(api, server):
    cid = first_turn(api, server)["id"]
    renamed = api.patch(f"/api/hedy/conversations/{cid}", content=json.dumps({"title": "  Kitchen  wifi "}),
                        headers=JSON)
    assert renamed.json() == {"id": cid, "title": "Kitchen wifi"}
    assert api.get(f"/api/hedy/conversations/{cid}").json()["title"] == "Kitchen wifi"
    bad = api.patch(f"/api/hedy/conversations/{cid}", content=json.dumps({"title": "x\x00"}), headers=JSON)
    assert bad.status_code == 400
    assert api.request("DELETE", f"/api/hedy/conversations/{cid}", content="{}", headers=JSON).json() == {
        "deleted": True}
    assert api.get(f"/api/hedy/conversations/{cid}").status_code == 404
    assert api.request("DELETE", f"/api/hedy/conversations/{cid}", content="{}", headers=JSON).status_code == 404


@pytest.mark.parametrize("bad_id", ["../etc", "a" * 31, "A" * 32, "x"])
def test_bad_ids_are_404(api, bad_id):
    assert api.get(f"/api/hedy/conversations/{bad_id}").status_code == 404
    response = post(api, "/api/hedy/turn", {"conversation_id": bad_id, "text": "x"})
    assert response.status_code == 404


def test_an_unreadable_conversation_is_409(api):
    hedy_store.hedy_root().mkdir(parents=True)
    store_file("f" * 32).write_text("{")
    response = api.get(f"/api/hedy/conversations/{'f' * 32}")
    assert response.status_code == 409
    assert response.json()["error"] == {"kind": "conversation_unreadable", "reason": "record_not_json",
                                        "message_key": "web.hedy_error_conversation_unreadable", "params": {}}
    assert api.get("/api/hedy/conversations").json()["conversations"] == [
        {"id": "f" * 32, "broken": True, "code": "record_not_json"}]


@pytest.mark.parametrize("method, path", [
    ("POST", "/api/hedy/turn"), ("POST", "/api/hedy/decline"), ("POST", "/api/hedy/preview"),
    ("PATCH", "/api/hedy/conversations/" + "a" * 32), ("DELETE", "/api/hedy/conversations/" + "a" * 32),
])
def test_writes_need_json_and_the_same_origin(api, server, method, path):
    plain = api.request(method, path, content="text=hi", headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert plain.status_code == 415
    foreign = api.request(method, path, content="{}", headers={**JSON, "Origin": "https://evil.example"})
    assert foreign.status_code == 403
    assert hedy_calls(server) == []


def test_bad_turn_fields_are_400_and_not_echoed(api, server):
    for payload in ({"text": 5}, {"text": "x" * 4001}, {"text": "x", "attach": "live"},
                    {"text": "x", "conversation_id": 7}):
        response = post(api, "/api/hedy/turn", payload)
        assert response.status_code == 400 and response.json()["error"]["kind"] == "bad_request"
        assert "xxxx" not in response.text
    assert hedy_calls(server) == []


# --- a server that is not ours never reads as "Hedy unavailable" ---------------------------


@pytest.mark.parametrize("status, payload", [
    (503, b"<html><body>Cloudflare error page</body></html>"),
    (503, {"error": {"code": "upstream_unavailable", "message": "x"}}),
    (401, b"<html>Unauthorized</html>"),
    (401, {"error": {"code": "unauthorized"}}),
])
def test_a_foreign_answer_is_the_licence_texts_and_keeps_the_activation(api, server, status, payload):
    server.answer("POST", "/v1/hedy", status, payload)
    response = post(api, "/api/hedy/turn", {"text": "hi"})
    error_body = response.json()["error"]
    assert error_body["message_key"] in ("license.server_unreachable", "license.unexpected_response",
                                         "license.expired_offline")
    assert error_body["message_key"] != "web.hedy_error_unavailable" and "code" not in error_body
    assert load_state().state.device_token == TOKEN  # never forgotten on such an answer


def test_a_daily_limit_with_no_known_cap_is_said_without_a_number(api, server):
    """Neither the conversation nor the stored licence knows the cap or the
    reset time (a server that sent no daily object): the short sentence,
    never "null" or "unknown" in a sentence."""
    stored = load_state().state
    save_state(LicenseState(stored.device_id, stored.device_token, stored.device_label,
                            {k: v for k, v in LICENSE.items() if k != "daily"}, stored.fetched_at))
    api.app.state.license_service._state = load_state().state
    server.answer("POST", "/v1/hedy", 429, error("daily_limit_reached"))
    response = post(api, "/api/hedy/turn", {"text": "first", "attach": {"kind": "live"}})
    assert response.status_code == 429
    assert response.json()["error"] == {"kind": "contract", "code": "daily_limit_reached",
                                        "message_key": "web.hedy_error_daily_limit_unknown", "params": {}}


def test_credit_exhausted_without_a_renewal_date_loses_the_clause(api, server):
    """A credit object with no period_resets_at (and none remembered from
    the conversation): the sentence without its date, never "null"."""
    from glimta import i18n

    server.answer("POST", "/v1/hedy", 402, error("credit_exhausted", credit={"remaining_usd": "0.000000",
                                                                            "remaining_pct": 0}))
    response = post(api, "/api/hedy/turn", {"text": "first", "attach": {"kind": "live"}})
    assert response.status_code == 402
    assert response.json()["error"] == {"kind": "contract", "code": "credit_exhausted",
                                        "message_key": "web.hedy_error_credit_exhausted_unknown", "params": {}}
    text = i18n.t("web.hedy_error_credit_exhausted_unknown")
    assert "{" not in text and "unknown" not in text and "null" not in text


def test_rate_limited_in_the_chat_is_worded_with_or_without_the_wait(api, server):
    cid = first_turn(api, server)["id"]
    turn = {"conversation_id": cid, "text": "again?"}
    server.answer("POST", "/v1/hedy", 429, error("rate_limited", retry_after_s=90))
    assert post(api, "/api/hedy/turn", turn).json()["error"]["message_key"] == "license.rate_limited"
    server.answer("POST", "/v1/hedy", 429, error("rate_limited"))
    assert post(api, "/api/hedy/turn", turn).json()["error"] == {
        "kind": "contract", "code": "rate_limited", "message_key": "license.rate_limited_unknown", "params": {}}


# --- the last look before the request goes (fail closed) -----------------------


@pytest.mark.parametrize("leak, what", [
    ({"ssid": SSID}, "a name"),
    ({"note": "aa:bb:cc:dd:ee:ff"}, "an address"),
], ids=["ssid", "mac"])
def test_a_payload_that_still_carries_a_real_name_or_address_is_not_sent(api, server, monkeypatch, caplog, leak, what):
    """A future rule puts the real SSID, or a MAC, under a key the tokeniser
    does not know: the request never leaves, the page sees the "our side"
    sentence, the log names the path and not the value - nor the key, which is
    no word of this program's."""
    real = hedy_service.build_scan_payload

    def leaking(*args, **kwargs):
        payload, mapping = real(*args, **kwargs)
        payload["findings"]["results"]["leak"] = dict(leak)
        return payload, mapping

    monkeypatch.setattr(hedy_service, "build_scan_payload", leaking)
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    with caplog.at_level(logging.ERROR, logger="glimta.web.hedy_service"):
        response = post(api, "/api/hedy/turn", {"text": "Why?", "attach": {"kind": "live"}})
    assert response.status_code == 500
    error = response.json()["error"]
    assert error["kind"] == "payload_refused" and error["message_key"] == "web.hedy_error_our_side"
    assert hedy_calls(server) == []
    assert api.get("/api/hedy/conversations").json()["conversations"] == []
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert f"{what} at conversation[0].data.findings.results.(key left out)" in logged
    assert "aa:bb:cc:dd:ee:ff" not in logged and SSID not in logged
