"""Readable access-point labels in Hedy's answers.

An AP token in what Hedy wrote is shown as "<network> · <band>/<channel>
(…<last two octets>)", the full BSSID in the label's tooltip - display only:
the body sent and the preview still carry tokens."""

from __future__ import annotations

import json

import pytest

from glimta.core.anonymise import Mapping
from glimta.core import card_label, hedy_store
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from glimta.web.hedy_labels import Labeller, ap_label, ap_table, card_segment

from test_hedy_api import (  # noqa: F401  (fixtures used by name)
    SSID,
    TOK,
    activated,
    answer,
    api,
    first_turn,
    hedy_calls,
    ok,
    post,
)
from test_hedy_attach import _no_proxy_from_the_environment, licence_server, server  # noqa: F401
from test_hedy_page import READY, hedy_app
from test_page_pins import render

BSSID = "04:d9:f5:a5:cb:84"
HIDDEN = "(hidden network)"


def mapping_with(ssid="zpd"):
    m = Mapping()
    token = m.token_for_ssid(ssid) if ssid is not None else m.hidden_token(BSSID)
    ap = m.token_for_bssid(BSSID)
    return m, token, ap


def block(token, ap, band="5", channel=52):
    return {"role": "user", "text": "", "data": {
        "networks": [{"token": token, "ap": ap, "band": band, "channel": channel}]}}


# --- the label --------------------------------------------------------------------------


@pytest.mark.parametrize("info, ssid, label", [
    ({"band": "5", "channel": 52}, "zpd", "zpd · 5 GHz/52 (…cb:84)"),
    ({"band": "2.4", "channel": 6}, "zpd", "zpd · 2.4 GHz/6 (…cb:84)"),
    ({"band": None, "channel": None}, "zpd", "zpd (…cb:84)"),
    ({"band": "5", "channel": None}, "zpd", "zpd (…cb:84)"),
    ({"band": "6", "channel": 37}, None, f"{HIDDEN} · 6 GHz/37 (…cb:84)"),
])
def test_label_forms(info, ssid, label):
    m, token, _ap = mapping_with(ssid)
    assert ap_label(BSSID, {"token": token, **info}, m, {token: HIDDEN}) == label


def test_without_a_network_the_label_is_the_tail():
    m = Mapping()
    assert ap_label(BSSID, None, m, {}) == "…cb:84"
    assert ap_label(BSSID, {"token": None, "band": None, "channel": None}, m, {}) == "…cb:84"
    # band and channel known, no network: the place and the tail
    assert ap_label(BSSID, {"token": None, "band": "5", "channel": 52}, m, {}) == "5 GHz/52 (…cb:84)"


def test_the_most_recent_data_block_wins():
    m, token, ap = mapping_with()
    turns = [block(token, ap, "5", 36), {"role": "hedy", "answer": {}}, block(token, ap, "5", 52)]
    assert ap_table(turns)[ap] == {"token": token, "band": "5", "channel": 52}
    labeller = Labeller(turns, m, {})
    assert labeller.aps[ap]["ap"] == "zpd · 5 GHz/52 (…cb:84)"
    # an older block alone gives the older channel
    assert Labeller(turns[:1], m, {}).aps[ap]["ap"] == "zpd · 5 GHz/36 (…cb:84)"


def test_walk_test_surroundings_feed_the_table():
    m, token, ap = mapping_with()
    turn = {"role": "user", "text": "", "data": {"walktest": {"areas": [
        {"area": "area_1", "surroundings": {"networks": [{"token": token, "ap": ap, "band": "2.4", "channel": 11}]},
         "events": [{"kind": "roam", "from_ap": ap, "to_ap": ap}]}]}}}
    assert Labeller([turn], m, {}).aps[ap]["ap"] == "zpd · 2.4 GHz/11 (…cb:84)"


# --- segments ----------------------------------------------------------------------------


def test_segments_round_trip_and_names():
    m, token, ap = mapping_with()
    area = m.new_area_token("Mutfak")
    labeller = Labeller([block(token, ap)], m, {})
    text = f"{token} via {ap} in {area}; ap_99 and map_1 stay, {ap}."
    segments = labeller.segments(text)
    label = "zpd · 5 GHz/52 (…cb:84)"
    assert segments == [
        {"text": "zpd via "}, {"ap": label, "bssid": BSSID},
        {"text": " in Mutfak; ap_99 and map_1 stay, "}, {"ap": label, "bssid": BSSID}, {"text": "."}]
    assert labeller.joined(segments) == labeller.text(text) == f"zpd via {label} in Mutfak; ap_99 and map_1 stay, {label}."
    assert labeller.segments("") == [] and labeller.joined([]) == ""
    assert Labeller([], Mapping(), {}).segments("no tokens") == [{"text": "no tokens"}]


# --- card tokens --------------------------------------------------------------------------

CARDS = {"card_1": {"interface": "wlp2s0", "bands": ["2.4", "5", "6"]},
         "card_2": {"interface": "wlx025a563e91c4", "bands": ["2.4", "5"]},
         "card_3": {"interface": "wlan7", "bands": None}}


def test_a_card_token_becomes_the_adapters_name_and_bands():
    assert card_segment(CARDS["card_1"]) == {"card": "wlp2s0 (2.4/5/6 GHz)", "bands": "2.4/5/6 GHz"}
    # A long name stands alone; the bands are then the tooltip only.
    assert card_segment(CARDS["card_2"]) == {"card": "wlx025a563e91c4", "bands": "2.4/5 GHz"}
    assert card_segment(CARDS["card_3"]) == {"card": "wlan7", "bands": ""}       # bands not known: none said
    m, token, ap = mapping_with()
    labeller = Labeller([{"role": "user", "text": "", "data": block(token, ap)}], m, {})
    text = f"card_2 ran this scan of {token}; card_1 was not used. card_9 and mycard_1 stay, as does card_10."
    segments = labeller.segments(text, CARDS)
    assert segments == [
        {"card": "wlx025a563e91c4", "bands": "2.4/5 GHz"}, {"text": " ran this scan of zpd; "},
        {"card": "wlp2s0 (2.4/5/6 GHz)", "bands": "2.4/5/6 GHz"},
        {"text": " was not used. card_9 and mycard_1 stay, as does card_10."}]
    assert labeller.text(text, CARDS) == labeller.joined(segments) == (
        "wlx025a563e91c4 ran this scan of zpd; wlp2s0 (2.4/5/6 GHz) was not used. "
        "card_9 and mycard_1 stay, as does card_10.")
    # No map for the turn (an older conversation): every card token stays as written.
    assert labeller.segments("card_2 ran this scan.") == [{"text": "card_2 ran this scan."}]
    assert labeller.text("card_2 ran this scan.", {}) == "card_2 ran this scan."


def _iface(name, ifindex, bands):
    from glimta.core.models.interface import WirelessInterface

    return WirelessInterface(name=name, phy=f"phy#{ifindex}", ifindex=ifindex, bands=bands)


def test_an_answer_keeps_the_card_names_of_its_own_request(api, server):
    """The numbering moves when a dongle is plugged in: card_1 is the
    built-in card in the first request and the dongle in the second. Each
    answer is shown with the map of the request it answered - and nothing
    of this is in what is sent, previewed, or stored as turns."""
    scanner = api.app.state.service.scanner
    builtin, dongle = _iface("wlp9s0", 5, ["2.4", "5", "6"]), _iface("wlxdongle0", 2, ["2.4", "5"])

    def say(text):
        return ok({"answer": {"summary": [{"text": text, "label": "observed", "sources": []}],
                              "observations": [], "recommendations": [], "uncertainties": []}})

    scanner.interfaces = lambda: [builtin]
    server.answer("POST", "/v1/hedy", 200, say("card_1 took this scan and can hear 6 GHz."))
    first = post(api, "/api/hedy/turn", {"text": "Which adapter was it?"}).json()
    cid = first["id"]
    scanner.interfaces = lambda: [dongle, builtin]          # the dongle gets the lower index: it is card_1 now
    turn = {"conversation_id": cid, "text": "And now?"}
    preview = post(api, "/api/hedy/preview", turn).json()["body"]
    server.answer("POST", "/v1/hedy", 200, say("Now card_1 is in use; card_2 is the one with 6 GHz. card_7 is unknown."))
    view = post(api, "/api/hedy/turn", turn).json()

    answers = [item for item in view["items"] if item["type"] == "answer"]
    old, new = answers[0]["summary"][0], answers[1]["summary"][0]
    assert old["segments"] == [{"card": "wlp9s0 (2.4/5/6 GHz)", "bands": "2.4/5/6 GHz"},
                               {"text": " took this scan and can hear 6 GHz."}]
    assert old["text"] == "wlp9s0 (2.4/5/6 GHz) took this scan and can hear 6 GHz."
    assert new["segments"] == [
        {"text": "Now "}, {"card": "wlxdongle0 (2.4/5 GHz)", "bands": "2.4/5 GHz"}, {"text": " is in use; "},
        {"card": "wlp9s0 (2.4/5/6 GHz)", "bands": "2.4/5/6 GHz"},
        {"text": " is the one with 6 GHz. card_7 is unknown."}]
    # Loaded again (GET), the same.
    again = api.get(f"/api/hedy/conversations/{cid}").json()
    assert [i["summary"][0]["text"] for i in again["items"] if i["type"] == "answer"] == [old["text"], new["text"]]

    # What went out, what the preview showed and what is stored as turns: tokens, no name, no label.
    sent = hedy_calls(server)[-1]["json"]
    assert sent == preview
    assert sent["conversation"][1]["answer"]["summary"][0]["text"] == "card_1 took this scan and can hear 6 GHz."
    for body in hedy_calls(server):
        blob = json.dumps(body["json"])
        assert "wlp9s0" not in blob and "wlxdongle0" not in blob and "card_maps" not in blob and "segments" not in blob
    stored = hedy_store.load(cid)
    assert [t["answer"]["summary"][0]["text"] for t in stored.turns if "answer" in t] == [
        "card_1 took this scan and can hear 6 GHz.",
        "Now card_1 is in use; card_2 is the one with 6 GHz. card_7 is unknown."]
    # The maps are in the local file only, one per answered request.
    assert stored.card_maps == {
        1: {"card_1": {"interface": "wlp9s0", "bands": ["2.4", "5", "6"]}},
        3: {"card_1": {"interface": "wlxdongle0", "bands": ["2.4", "5"]},
            "card_2": {"interface": "wlp9s0", "bands": ["2.4", "5", "6"]}}}


def test_a_tool_requests_card_tokens_are_labels_too(api, server):
    scanner = api.app.state.service.scanner
    scanner.interfaces = lambda: [_iface("wlp9s0", 5, ["2.4", "5", "6"])]
    server.answer("POST", "/v1/hedy", 200, ok({"tool_request": {
        "id": "r1", "tool": "new_measurement", "reason": "card_1 can hear 6 GHz; one more scan with it helps.",
        "params": {"mode": "single", "instruction": "Stay where you are; card_1 will scan."}}}))
    view = post(api, "/api/hedy/turn", {"text": "Can you look again?"}).json()
    request = [item for item in view["items"] if item["type"] == "tool_request"][0]
    assert request["reason"] == "wlp9s0 (2.4/5/6 GHz) can hear 6 GHz; one more scan with it helps."
    assert request["reason_segments"][0] == {"card": "wlp9s0 (2.4/5/6 GHz)", "bands": "2.4/5/6 GHz"}
    assert request["instruction_segments"][1] == {"card": "wlp9s0 (2.4/5/6 GHz)", "bands": "2.4/5/6 GHz"}
    assert view["pending_request"]["reason"] == request["reason"]


def test_a_conversation_without_card_maps_shows_the_tokens_as_written(api, server):
    server.answer("POST", "/v1/hedy", 200, ok({"answer": {
        "summary": [{"text": "card_1 took this scan.", "label": "observed", "sources": []}],
        "observations": [], "recommendations": [], "uncertainties": []}}))
    cid = post(api, "/api/hedy/turn", {"text": "Which adapter?"}).json()["id"]
    conversation = hedy_store.load(cid)
    conversation.card_maps = {}                      # as stored before card maps existed
    hedy_store.save(conversation)
    item = api.get(f"/api/hedy/conversations/{cid}").json()["items"][-1]["summary"][0]
    assert item["text"] == "card_1 took this scan." and item["segments"] == [{"text": "card_1 took this scan."}]


# --- the API and what is sent -------------------------------------------------------------


def test_the_body_sent_and_the_preview_keep_tokens(api, server):
    first = first_turn(api, server)
    said = first["items"][-1]
    observation = said["observations"][0]
    ap_segment = [s for s in observation["segments"] if "ap" in s][0]
    assert ap_segment["bssid"] == "04:d9:f5:83:7a:50" and ap_segment["ap"].startswith(f"{SSID} · ")
    cid = first["id"]
    turn = {"conversation_id": cid, "text": "And now?"}
    preview = post(api, "/api/hedy/preview", turn).json()["body"]
    server.answer("POST", "/v1/hedy", 200, ok(answer()))
    post(api, "/api/hedy/turn", turn)
    sent = hedy_calls(server)[-1]["json"]
    assert sent == preview
    hedy_turn = sent["conversation"][1]
    assert hedy_turn == {"role": "hedy", **answer()}  # sent back exactly, tokens and all
    assert TOK["ap"] in hedy_turn["answer"]["observations"][0]["text"]
    for body in (sent, preview):
        text = str(body)
        assert "segments" not in text and "…7a:50" not in text and "04:d9:f5:83:7a:50" not in text


# --- the page -----------------------------------------------------------------------------


def test_the_page_shows_the_label_with_the_bssid_in_its_tooltip(server):
    activated()
    app, tok = hedy_app()
    server.answer("POST", "/v1/hedy", 200, ok({"answer": {
        "summary": [{"text": "Move closer to {ap}.".format(**tok), "label": "observed", "sources": []}],
        "observations": [], "recommendations": [], "uncertainties": []}}))
    out = render("/hedy", READY + """
    d.getElementById("hedy-text").value = "Why?";
    d.getElementById("hedy-attach-button").click();
    d.querySelector('#hedy-attach-menu button[data-kind="live"]').click();
    d.getElementById("hedy-send").click();
    await wait(() => d.querySelector("#hedy-items .hedy-answer .hedy-ap"));
    const label = d.querySelector("#hedy-items .hedy-answer .hedy-ap");
    out.label = label.textContent;
    out.title = label.getAttribute("title");
    out.text = d.querySelector("#hedy-items .hedy-answer").innerText;
""", app=app, budget=30000)
    assert out["label"] == "bvj · 2.4 GHz/6 (…7a:50)"
    assert out["title"] == "04:d9:f5:83:7a:50"
    assert "Move closer to bvj · 2.4 GHz/6 (…7a:50)." in out["text"]
    assert "04:d9:f5:83:7a:50" not in out["text"]  # the full BSSID only in the tooltip


def test_the_page_shows_a_card_as_its_adapter_name(server):
    activated()
    app, tok = hedy_app()
    names = {token: name for name, token in app.state.hedy._cards().items()}
    server.answer("POST", "/v1/hedy", 200, ok({"answer": {
        "summary": [{"text": "card_1 took this scan.", "label": "observed", "sources": []}],
        "observations": [], "recommendations": [], "uncertainties": []}}))
    out = render("/hedy", READY + """
    d.getElementById("hedy-text").value = "Which adapter?";
    d.getElementById("hedy-send").click();
    await wait(() => d.querySelector("#hedy-items .hedy-answer .hedy-card"));
    const label = d.querySelector("#hedy-items .hedy-answer .hedy-card");
    out.label = label.textContent;
    out.title = label.getAttribute("title");
    out.text = d.querySelector("#hedy-items .hedy-answer").innerText;
""", app=app, budget=30000)
    assert out["label"].startswith(names["card_1"]) and "card_1" not in out["text"]
    assert out["title"].endswith(" GHz") or out["title"] == ""
    assert out["label"] + " took this scan." in out["text"]


# --- the label of a card in a saved file ----------------------------------------------------

LABEL_NOTE = "A name Glimta gives a USB card in saved files, in place of the name built from its hardware address."


def label_in_a_file() -> str:
    """What a file calls a card whose name is built from an address."""
    return card_label.without_card_names({"interface": "wlx" + "02" * 6})["interface"]


def test_the_page_says_what_a_label_of_a_saved_file_is_and_nothing_of_a_card_name():
    segments = [card_segment({"interface": name, "bands": bands}) for name, bands in (
        (label_in_a_file(), ["2.4", "5"]), (label_in_a_file(), None), ("wlan0", ["2.4", "5"]), ("wlan0", None),
        ("card reader 1", None))]
    out = render("/hedy", f"""
    const box = d.createElement("div"); d.body.appendChild(box);
    w.hedyText(box, {json.dumps(segments)}, "");
    out.titles = [...box.querySelectorAll(".hedy-card")].map((label) => label.title);
""", app=create_app(MockScanner()))
    assert out["titles"] == ["2.4/5 GHz\n" + LABEL_NOTE, LABEL_NOTE, "2.4/5 GHz", "", ""]
