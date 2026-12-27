"""Hedy's new_measurement requests (contract 5.7.3, 5.7.4): one scan,
a series as an auto-scan session, progress, cancel, resend, a server restart
in the middle. The auto-scan's minute is a seam (autoscan.SECONDS_PER_MINUTE):
no test waits for a real interval."""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta import i18n
from glimta.core import hedy_store
from glimta.core.capability import MAX_SERIES_S
from glimta.core.scanner.errors import ScanDeviceBusy, ScanNotAuthorised
from glimta.core.scanner.mock import MockScanner
from glimta.web import autoscan
from glimta.web.app import create_app
from glimta.core.recording import PLANNED_MAX, scans_root
from glimta.web.hedy_service import planned_series, series_plan

from test_hedy_api import activated, error, hedy_calls, ok, post
from test_hedy_attach import (  # noqa: F401  (fixtures used by name)
    _no_proxy_from_the_environment,
    api,
    licence_server,
    said,
    server,
    turn,
)

MOCK_SSIDS = ("bvj", "HauMfqt", "JnlqeItwt-786A", "#Eephi-58E9D0")
IFACES = ("wlx025a563e91c4", "wlp7s0")
_MAC = re.compile(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{12}\b")
INTERVALS_S = (30, 60, 300, 600, 1800, 3600)


def wait_until(predicate, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("condition never became true")


def measurement_request(mode="single", request_id="m1", **params):
    params = {"mode": mode, "instruction": None, **params}
    return {"tool_request": {"id": request_id, "tool": "new_measurement", "reason": "To see bvj now.",
                             "params": params}}


def asked(api, server, **params):
    view, _ = turn(api, server, None, text="is bvj stable?", reply=measurement_request(**params))
    return view["id"]


def approve(api, cid, request_id="m1", **extra):
    return post(api, "/api/hedy/approve", {"conversation_id": cid, "request_id": request_id, **extra})


def view(api, cid):
    return api.get(f"/api/hedy/conversations/{cid}").json()


def request_item(display, request_id="m1"):
    return next(i for i in display["items"] if i["type"] == "tool_request" and i["id"] == request_id)


def sweep(server):
    """No body sent in this test names a network, an address or a card."""
    for call in hedy_calls(server):
        blob = json.dumps(call["json"])
        for name in MOCK_SSIDS:
            assert json.dumps(name) not in blob, name
        for name in IFACES:
            assert name not in blob, name
        assert not _MAC.search(blob)


def finish(api, server, cid):
    """End a series inside the test (cancel, answered), so no background
    step outlives the test's own data folder and fake server."""
    server.answer("POST", "/v1/hedy", 200, ok(said("stopped")))
    assert post(api, "/api/hedy/cancel", {"conversation_id": cid}).status_code == 200
    assert not api.app.state.autoscan.active


def test_the_store_folder_is_fixed_when_the_service_is_built(api, monkeypatch, tmp_path):
    hedy = api.app.state.hedy
    built = hedy_store.hedy_root()
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "elsewhere"))
    if sys.platform == "win32":   # where the store lives there (glimta/core/dirs.py)
        monkeypatch.setenv("GLIMTA_PRIVATE_DIR", str(tmp_path / "elsewhere"))
    assert hedy._root == built != hedy_store.hedy_root()


@pytest.fixture()
def slow(monkeypatch):
    """A minute of 1000 s: a session runs its first turn and then waits."""
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 1000.0)


@pytest.fixture()
def fast(monkeypatch):
    """No wait between turns: a session runs through at once."""
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 0.0)


# --- single ---------------------------------------------------------------------------------


def test_a_single_measurement_is_scanned_and_sent(api, server):
    cid = asked(api, server)
    server.answer("POST", "/v1/hedy", 200, ok(said("network_2 looks fine now.")))
    response = approve(api, cid)
    assert response.status_code == 200, response.text
    sent = hedy_calls(server)[-1]["json"]
    tool = sent["conversation"][-1]
    assert (tool["role"], tool["request_id"], tool["result"]) == ("tool", "m1", "completed")
    assert {"networks", "link", "findings"} <= set(tool["data"]) and sent["kind"] == "scan"
    display = response.json()
    assert request_item(display)["state"] == "answered"
    result = display["items"][-2]
    assert result["type"] == "tool_result" and result["data"]["kind"] == "scan" and result["data"]["ref"] == "live"
    assert display["pending_request"] is None
    sweep(server)


def test_polkit_dismissed_is_the_user_declining(api, server, monkeypatch):
    cid = asked(api, server)

    def dismissed(interface=None):
        raise ScanNotAuthorised("iw dev wlp7s0 scan", "dismissed", refused_by="polkit")

    monkeypatch.setattr(api.app.state.service.scanner, "scan", dismissed)
    server.answer("POST", "/v1/hedy", 200, ok(said("No problem.")))
    assert approve(api, cid).status_code == 200
    assert hedy_calls(server)[-1]["json"]["conversation"][-1] == {
        "role": "tool", "request_id": "m1", "result": "user_declined"}
    sweep(server)


@pytest.mark.parametrize("error", [
    ScanNotAuthorised("iw dev wlp7s0 scan", "Operation not permitted", refused_by="iw"),
    ScanDeviceBusy("iw dev wlp7s0 scan", "Device or resource busy"),
    RuntimeError("something else"),
])
def test_any_other_scan_error_is_failed(api, server, monkeypatch, error):
    cid = asked(api, server)

    def broken(interface=None):
        raise error

    monkeypatch.setattr(api.app.state.service.scanner, "scan", broken)
    server.answer("POST", "/v1/hedy", 200, ok(said("The scan failed.")))
    assert approve(api, cid).status_code == 200
    assert hedy_calls(server)[-1]["json"]["conversation"][-1] == {
        "role": "tool", "request_id": "m1", "result": "failed"}


# --- unavailable ------------------------------------------------------------------------------


@pytest.mark.parametrize("reason, key", [
    ("wifi_off", "web.hedy_measurement_unavailable.wifi_off"),
    ("no_adapter", "web.hedy_measurement_unavailable.no_adapter"),
    ("permission_insufficient", "web.hedy_measurement_unavailable.permission_insufficient"),
    ("location_off", "web.hedy_measurement_unavailable.location_off"),
    ("throttled", "web.hedy_measurement_unavailable.failed"),   # no sentence of its own
])
def test_unavailable_keeps_the_request_pending(api, server, monkeypatch, reason, key):
    cid = asked(api, server)
    path = hedy_store.hedy_root() / f"{cid}.json"
    before = path.read_bytes()
    hedy = api.app.state.hedy
    real = hedy._capabilities

    def off(interface=None):
        obj = real(interface)
        obj["tools"]["new_measurement"].update(available=False, reason=reason, series=False)
        return obj

    monkeypatch.setattr(hedy, "_capabilities", off)
    calls = len(hedy_calls(server))
    response = approve(api, cid)
    assert response.status_code == 409
    assert response.json()["error"] == {"kind": "measurement_unavailable", "reason": reason,
                                        "message_key": key, "params": {}}
    assert path.read_bytes() == before and len(hedy_calls(server)) == calls
    assert request_item(view(api, cid))["state"] == "pending"
    # fixed: approve again
    monkeypatch.setattr(hedy, "_capabilities", real)
    server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
    assert approve(api, cid).status_code == 200


WIFI_OFF = "web.hedy_measurement_unavailable.wifi_off"
CARD_OFF = {
    "en": "WiFi is turned off for this card. Turn it on, then approve again.",
    "de": "WiFi ist für diese Karte ausgeschaltet. Schalten Sie es ein und genehmigen Sie dann erneut.",
    "sv": "WiFi är avstängt för det här kortet. Slå på det och godkänn sedan igen.",
    "tr": "Bu kart için WiFi kapalı. Açın, sonra yeniden onaylayın.",
}
ALL_OFF = {
    "en": "WiFi is turned off on this computer. Turn it on, then approve again.",
    "de": "WiFi ist auf diesem Computer ausgeschaltet. Schalten Sie es ein und genehmigen Sie dann erneut.",
    "sv": "WiFi är avstängt på den här datorn. Slå på det och godkänn sedan igen.",
    "tr": "Bu bilgisayarda WiFi kapalı. Açın, sonra yeniden onaylayın.",
}


def switched_off(api, monkeypatch, *cards, default=None):
    """The radios of `cards` are off, the others on; `default` is the card the
    server takes when the page names none (None: two cards, nothing picked)."""
    service = api.app.state.service
    monkeypatch.setattr(service.scanner, "radio_state", lambda name: "off_soft" if name in cards else "on")
    monkeypatch.setattr(service, "default_interface", lambda: default)
    assert service.last_result is None
    assert {i.name for i in service.scanner.interfaces()} == set(IFACES)


def refused_as_off(response) -> str:
    """The key of the sentence; the reason code is the same in every case."""
    assert response.status_code == 409, response.text
    failure = response.json()["error"]
    assert (failure["kind"], failure["reason"], failure["params"]) == ("measurement_unavailable", "wifi_off", {})
    return failure["message_key"]


@pytest.mark.parametrize("language", CARD_OFF)
@pytest.mark.parametrize("off", [IFACES[:1], IFACES], ids=["the other card is on", "both are off"])
def test_a_selected_card_that_is_off_is_spoken_of_as_the_card(api, server, monkeypatch, off, language):
    cid = asked(api, server)
    switched_off(api, monkeypatch, *off)
    key = refused_as_off(approve(api, cid, interface=IFACES[0]))
    assert i18n.load(language)[key] == CARD_OFF[language]
    assert request_item(view(api, cid))["state"] == "pending"


@pytest.mark.parametrize("language", ALL_OFF)
def test_with_no_card_selected_and_every_card_off_it_is_the_computer(api, server, monkeypatch, language):
    cid = asked(api, server)
    switched_off(api, monkeypatch, *IFACES)
    key = refused_as_off(approve(api, cid))
    assert key == WIFI_OFF and i18n.load(language)[key] == ALL_OFF[language]


def test_a_card_the_page_did_not_name_keeps_the_sentence_of_the_computer(api, server, monkeypatch):
    cid = asked(api, server)
    switched_off(api, monkeypatch, IFACES[0], default=IFACES[0])
    assert refused_as_off(approve(api, cid)) == WIFI_OFF


@pytest.mark.parametrize("off, extra", [
    (IFACES[:1], {}),                          # nothing selected, the other card is on
    (IFACES[1:], {"interface": IFACES[0]}),    # the selected card is on
], ids=["none selected", "the selected one is on"])
def test_one_card_off_that_was_not_selected_says_neither(api, server, monkeypatch, off, extra):
    cid = asked(api, server)
    switched_off(api, monkeypatch, *off)
    server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
    response = approve(api, cid, **extra)
    assert response.status_code == 200 and WIFI_OFF not in response.text


@pytest.mark.parametrize("path", sorted(Path(i18n.__file__).parent.glob("locales/*.json")), ids=lambda p: p.stem)
def test_every_locale_file_has_both_sentences_itself(path):
    texts = json.loads(path.read_text(encoding="utf-8"))   # the file: a lookup would fall back to English
    assert texts[WIFI_OFF] == ALL_OFF[path.stem] and texts[WIFI_OFF + "_card"] == CARD_OFF[path.stem]


def test_a_busy_radio_is_device_busy(api, server):
    cid = asked(api, server)
    assert api.app.state.scan_activity.acquire("snapshot")
    response = approve(api, cid)
    assert response.status_code == 409
    assert response.json()["error"]["message_key"] == "web.hedy_measurement_unavailable.device_busy"
    assert request_item(view(api, cid))["state"] == "pending"


# --- series -----------------------------------------------------------------------------------


def test_series_plan_keeps_the_asked_duration():
    """The interval moves up to one the app offers; the count follows the
    asked LENGTH. 20 every 120 s used to become 12 every 300 s: an
    hour for a 40-minute request."""
    assert MAX_SERIES_S == 3600 and PLANNED_MAX == 24
    assert series_plan(20, 120, INTERVALS_S) == (8, 300)      # 40 minutes stay 40 minutes
    assert series_plan(12, 300, INTERVALS_S) == (12, 300)     # an offered interval: unchanged
    assert series_plan(6, 30, INTERVALS_S) == (6, 30)
    assert series_plan(2, 100, INTERVALS_S) == (2, 300)       # 200 s hold no 300 s scan pair: at least 2
    assert series_plan(1, 30, INTERVALS_S) == (2, 30)         # one scan is no series
    assert series_plan(30, 30, INTERVALS_S) == (24, 30)       # an auto-scan session's cap, 24 scans
    assert series_plan(24, 45, INTERVALS_S) == (18, 60)       # 18 minutes
    assert series_plan(11, 301, INTERVALS_S) == (5, 600)      # 3311 s -> 3000 s
    assert series_plan(13, 240, INTERVALS_S) == (10, 300)     # 3120 s -> 3000 s
    assert series_plan(1, 3600, INTERVALS_S) == (1, 3600)     # the hour allows one: the caps win over "at least 2"
    for count in range(1, 31):
        for asked_s in range(30, 601, 7):
            if count * asked_s > MAX_SERIES_S:
                continue
            used_count, used_s = series_plan(count, asked_s, INTERVALS_S)
            assert used_s >= asked_s and used_s in INTERVALS_S
            assert used_count * used_s <= MAX_SERIES_S and 2 <= used_count <= PLANNED_MAX
            # never longer than asked, unless the two-scan floor made it so
            assert used_count * used_s <= count * asked_s or used_count == 2


def test_the_plan_a_request_is_shown_with():
    assert planned_series({"mode": "series", "count": 20, "interval_s": 120}, INTERVALS_S) == {
        "count": 8, "interval_s": 300}
    assert planned_series({"mode": "single"}, INTERVALS_S) is None
    assert planned_series({"mode": "series", "count": 20, "interval_s": 120}, ()) is None      # nothing to measure with
    assert planned_series({"mode": "series", "count": 30, "interval_s": 600}, INTERVALS_S) is None  # over the hour
    assert planned_series({"mode": "series", "count": "20", "interval_s": 120}, INTERVALS_S) is None
    assert planned_series({"mode": "series", "count": True, "interval_s": 120}, INTERVALS_S) is None


def test_a_pending_series_request_carries_its_plan(api, server):
    cid = asked(api, server, mode="series", count=20, interval_s=120)
    item = request_item(view(api, cid))
    assert item["state"] == "pending" and item["plan"] == {"count": 8, "interval_s": 300}
    assert (item["params"]["count"], item["params"]["interval_s"]) == (20, 120)   # what Hedy asked stays as asked
    single = asked(api, server, mode="single")
    assert "plan" not in request_item(view(api, single))


def test_a_series_measures_reports_progress_and_is_sent_when_done(api, server, monkeypatch):
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 0.4)   # 30 s -> 0.2 s
    cid = asked(api, server, mode="series", count=4, interval_s=30)
    response = approve(api, cid)
    assert response.status_code == 200
    item = request_item(response.json())
    assert item["state"] == "measuring"
    assert item["interval"] == {"asked_s": 30, "used_s": 30} and item["count"] == {"asked": 4, "used": 4}
    assert item["progress"]["total"] == 4 and item["progress"]["eta"]
    wait_until(lambda: (request_item(view(api, cid)).get("progress") or {}).get("done", 0) >= 1)
    calls = len(hedy_calls(server))
    server.answer("POST", "/v1/hedy", 200, ok(said("network_2 held steady.")))
    wait_until(lambda: len(hedy_calls(server)) == calls + 1)
    wait_until(lambda: request_item(view(api, cid))["state"] == "answered")
    sent = hedy_calls(server)[-1]["json"]
    tool = sent["conversation"][-1]
    assert (tool["request_id"], tool["result"]) == ("m1", "completed")
    assert tool["data"]["session"]["scan_count"] == 4 and sent["kind"] == "session"
    final = view(api, cid)
    name = hedy_store.load(cid).mapping.ssids["network_2"] or "hidden network"
    assert final["items"][-1]["summary"][0]["text"] == f"{name} held steady."
    assert final["items"][-2]["data"]["kind"] == "session" and final["items"][-2]["data"]["scan_count"] == 4
    assert hedy_store.load(cid).measurement is None
    sweep(server)


def test_the_interval_is_adjusted_and_the_count_follows_the_asked_length(api, server, slow):
    cid = asked(api, server, mode="series", count=11, interval_s=301)
    assert request_item(view(api, cid))["plan"] == {"count": 5, "interval_s": 600}   # said before approving
    item = request_item(approve(api, cid).json())
    assert item["interval"] == {"asked_s": 301, "used_s": 600}
    assert item["count"] == {"asked": 11, "used": 5}   # 3311 s asked: 5 x 600 s, not the 6 the hour allows
    session = api.app.state.autoscan.status()["session"]
    assert session["interval_minutes"] == 10 and session["planned_max"] == 5
    assert item["count"]["used"] * item["interval"]["used_s"] <= MAX_SERIES_S
    finish(api, server, cid)


def test_a_series_longer_than_the_limit_is_refused(api, server):
    cid = asked(api, server, mode="series", count=24, interval_s=600)
    response = approve(api, cid)
    assert response.status_code == 409
    assert response.json()["error"]["message_key"] == "web.hedy_error_series_too_long"
    assert not api.app.state.autoscan.active and request_item(view(api, cid))["state"] == "pending"


def test_nothing_else_answers_the_request_while_measuring(api, server, slow):
    cid = asked(api, server, mode="series", count=4, interval_s=30)
    assert approve(api, cid).status_code == 200
    for path, body in (("/api/hedy/turn", {"conversation_id": cid, "text": "and?"}),
                       ("/api/hedy/decline", {"conversation_id": cid, "request_id": "m1"}),
                       ("/api/hedy/approve", {"conversation_id": cid, "request_id": "m1"})):
        response = post(api, path, body)
        assert response.status_code == 409 and response.json()["error"]["kind"] == "measuring", path
    finish(api, server, cid)


def named_by_address(root) -> list[tuple[str, str]]:
    """Every card name built from an address in the files under `root`: the
    file's name and the text just before it."""
    return [(path.name, text[max(0, found.start() - 14):found.start()])
            for path in sorted(root.rglob("*.*")) if path.is_file()
            for text in [path.read_text(encoding="utf-8")] for found in re.finditer(r"wlx[0-9a-f]{12}", text)]


def asked_for(app, monkeypatch) -> list:
    """The card every request from now on is built for, as they are built."""
    cards, gather = [], app.state.hedy._capabilities

    def spy(interface):
        cards.append(interface)
        return gather(interface)

    monkeypatch.setattr(app.state.hedy, "_capabilities", spy)
    return cards


def test_no_file_has_the_name_of_the_card_also_while_a_series_is_measured(api, server, slow, monkeypatch):
    """A conversation, its live scan and its series are written with the
    label; the request that sends the result is still for that card."""
    api.get("/api/scan")
    first, _ = turn(api, server, {"kind": "live"}, reply=measurement_request(mode="series", count=4, interval_s=30))
    cid, root = first["id"], hedy_store.hedy_root().parent
    assert named_by_address(root) == []
    assert approve(api, cid, interface=IFACES[0]).status_code == 200
    wait_until(lambda: list(scans_root().glob("*/scan_01.json")))
    assert hedy_store.load(cid).measurement["interface"] == "card 1"
    assert named_by_address(root) == []
    cards = asked_for(api.app, monkeypatch)
    finish(api, server, cid)
    assert cards == [IFACES[0]]
    assert api.app.state.hedy._measured_on == {}
    assert named_by_address(root) == []
    assert '"interface": "card 1"' in next(scans_root().glob("*/session-meta.json")).read_text(encoding="utf-8")


def test_a_result_that_could_not_be_sent_keeps_its_card_until_it_is(api, server, slow, monkeypatch):
    cid = asked(api, server, mode="series", count=4, interval_s=30)
    assert approve(api, cid, interface=IFACES[0]).status_code == 200
    wait_until(lambda: list(scans_root().glob("*/scan_01.json")))
    cards = asked_for(api.app, monkeypatch)
    server.answer("POST", "/v1/hedy", 503, error("upstream_unavailable"))
    assert post(api, "/api/hedy/cancel", {"conversation_id": cid}).status_code == 503
    server.answer("POST", "/v1/hedy", 200, ok(said("Got it.")))
    assert post(api, "/api/hedy/resend", {"conversation_id": cid}).status_code == 200
    assert cards == [IFACES[0]] * 2 and api.app.state.hedy._measured_on == {}


def test_a_deleted_conversation_leaves_no_card_behind(api, server, slow, monkeypatch):
    cid = asked(api, server, mode="series", count=4, interval_s=30)
    assert approve(api, cid, interface=IFACES[0]).status_code == 200
    wait_until(lambda: list(scans_root().glob("*/scan_01.json")))
    server.answer("POST", "/v1/hedy", 503, error("upstream_unavailable"))
    assert post(api, "/api/hedy/cancel", {"conversation_id": cid}).status_code == 503
    api.app.state.hedy.delete(cid)
    assert api.app.state.hedy._measured_on == {}


@pytest.mark.parametrize("in_the_file, sent_for", [
    ("card 1", None),                  # as this version writes it: which card that was is not known
    (IFACES[0], IFACES[0]),            # an older version wrote the name, and the card is here
    ("wlx" + "0a" * 6, None),          # ... or it is not
    (IFACES[1], IFACES[1]),            # a name that is no address is in the file as it is
    (None, None),
], ids=["a label", "a card that is here", "a card that is gone", "a plain name", "no card"])
def test_after_a_restart_the_card_of_a_series_is_what_the_file_can_say(
        server, slow, monkeypatch, in_the_file, sent_for):
    activated()
    first = create_app(MockScanner())
    with TestClient(first) as client:
        cid = asked(client, server, mode="series", count=4, interval_s=30)
        assert approve(client, cid, interface=IFACES[0]).status_code == 200
        wait_until(lambda: first.state.autoscan.status()["session"]["scan_count"] == 1)
    stored = hedy_store.load(cid)
    assert stored.measurement["interface"] == "card 1" and stored.pending_result is not None
    stored.measurement["interface"] = in_the_file
    hedy_store.save(stored)
    app = create_app(MockScanner())
    with TestClient(app) as client:
        cards = asked_for(app, monkeypatch)
        server.answer("POST", "/v1/hedy", 200, ok(said("Thanks.")))
        assert post(client, "/api/hedy/resend", {"conversation_id": cid}).status_code == 200
    assert cards == [sent_for]
    sweep(server)


# --- cancel ----------------------------------------------------------------------------------


def test_cancel_with_no_scan_is_failed(api, server, slow, monkeypatch):
    def busy(interface=None):
        raise ScanDeviceBusy("iw dev wlp7s0 scan", "Device or resource busy")

    monkeypatch.setattr(api.app.state.service.scanner, "scan", busy)
    cid = asked(api, server, mode="series", count=4, interval_s=30)
    assert approve(api, cid).status_code == 200
    server.answer("POST", "/v1/hedy", 200, ok(said("Nothing was measured.")))
    response = post(api, "/api/hedy/cancel", {"conversation_id": cid})
    assert response.status_code == 200, response.text
    assert hedy_calls(server)[-1]["json"]["conversation"][-1] == {
        "role": "tool", "request_id": "m1", "result": "failed"}
    assert request_item(response.json())["state"] == "answered"
    assert not api.app.state.autoscan.active


def test_cancel_with_one_scan_is_partial_with_that_scan(api, server, slow):
    cid = asked(api, server, mode="series", count=4, interval_s=30)
    assert approve(api, cid).status_code == 200
    wait_until(lambda: api.app.state.autoscan.status()["session"]["scan_count"] == 1)
    server.answer("POST", "/v1/hedy", 200, ok(said("One scan only.")))
    response = post(api, "/api/hedy/cancel", {"conversation_id": cid})
    tool = hedy_calls(server)[-1]["json"]["conversation"][-1]
    assert (tool["result"], hedy_calls(server)[-1]["json"]["kind"]) == ("partial", "scan")
    assert "session" not in tool["data"] and "networks" in tool["data"]
    card = response.json()["items"][-2]["data"]
    assert card["kind"] == "scan" and card["ref"].endswith("/1")
    sweep(server)


def test_cancel_with_several_scans_is_partial_with_the_session(api, server, monkeypatch):
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 0.3)   # 30 s -> 0.15 s
    cid = asked(api, server, mode="series", count=24, interval_s=30)
    assert approve(api, cid).status_code == 200
    wait_until(lambda: api.app.state.autoscan.status()["session"]["scan_count"] >= 3)
    server.answer("POST", "/v1/hedy", 200, ok(said("Some scans.")))
    response = post(api, "/api/hedy/cancel", {"conversation_id": cid})
    assert response.status_code == 200
    sent = hedy_calls(server)[-1]["json"]
    assert sent["conversation"][-1]["result"] == "partial" and sent["kind"] == "session"
    assert sent["conversation"][-1]["data"]["session"]["scan_count"] >= 3
    assert len([c for c in hedy_calls(server) if c["json"]["conversation"][-1].get("role") == "tool"]) == 1
    sweep(server)


def test_cancel_without_a_measurement_is_409(api, server):
    cid = asked(api, server)
    response = post(api, "/api/hedy/cancel", {"conversation_id": cid})
    assert response.status_code == 409 and response.json()["error"]["kind"] == "not_measuring"


# --- a send that fails, and resend ---------------------------------------------------------


def test_a_failed_send_keeps_the_result_ready_and_resend_sends_it(api, server, fast):
    cid = asked(api, server, mode="series", count=3, interval_s=30)
    server.answer("POST", "/v1/hedy", 503, error("upstream_unavailable"))
    calls = len(hedy_calls(server))
    assert approve(api, cid).status_code == 200
    wait_until(lambda: request_item(view(api, cid))["state"] == "result_ready")
    item = request_item(view(api, cid))
    assert item["result"] == "completed"
    assert item["error"]["code"] == "upstream_unavailable"
    assert item["error"]["message_key"] == "web.hedy_error_unavailable"
    stored = hedy_store.load(cid)
    assert stored.turns[-1]["role"] == "hedy" and "tool_request" in stored.turns[-1]  # nothing appended
    assert len(hedy_calls(server)) == calls + 1
    # resend, failing again: still ready, the new error kept
    server.answer("POST", "/v1/hedy", 500, error("server_error"))
    assert post(api, "/api/hedy/resend", {"conversation_id": cid}).status_code == 502
    assert request_item(view(api, cid))["error"]["code"] == "server_error"
    # and succeeding
    server.answer("POST", "/v1/hedy", 200, ok(said("Got it.")))
    response = post(api, "/api/hedy/resend", {"conversation_id": cid})
    assert response.status_code == 200
    assert request_item(response.json())["state"] == "answered"
    sent = hedy_calls(server)[-1]["json"]["conversation"][-1]
    assert sent["result"] == "completed" and sent["data"]["session"]["scan_count"] == 3
    assert hedy_store.load(cid).pending_result is None
    assert post(api, "/api/hedy/resend", {"conversation_id": cid}).status_code == 409
    sweep(server)


# --- a server restart in the middle -----------------------------------------------------------


def test_a_server_stopping_while_measuring_keeps_the_result_unsent(server, slow):
    activated()
    first = create_app(MockScanner())
    with TestClient(first) as client:
        cid = asked(client, server, mode="series", count=4, interval_s=30)
        assert approve(client, cid).status_code == 200
        wait_until(lambda: first.state.autoscan.status()["session"]["scan_count"] == 1)
        calls = len(hedy_calls(server))
    # the lifespan stopped the session: kept, not sent
    assert len(hedy_calls(server)) == calls
    stored = hedy_store.load(cid)
    assert stored.pending_result["result"] == "partial" and stored.pending_result["attach"]["kind"] == "scan"
    with TestClient(create_app(MockScanner())) as client:
        item = request_item(view(client, cid))
        assert item["state"] == "result_ready" and item["error"]["kind"] == "interrupted"
        assert len(hedy_calls(server)) == calls
        server.answer("POST", "/v1/hedy", 200, ok(said("Thanks.")))
        assert post(client, "/api/hedy/resend", {"conversation_id": cid}).status_code == 200
    assert hedy_calls(server)[-1]["json"]["conversation"][-1]["result"] == "partial"
    sweep(server)


def test_a_crash_while_measuring_is_recovered_at_start_and_not_sent(server, slow):
    activated()
    first = create_app(MockScanner())
    client = TestClient(first)
    cid = asked(client, server, mode="series", count=4, interval_s=30)
    assert approve(client, cid).status_code == 200
    wait_until(lambda: first.state.autoscan.status()["session"]["scan_count"] == 1)
    # A crash: the session's end is never heard by Hedy.
    first.state.hedy._on_series_end = lambda *args: None
    first.state.autoscan.stop()
    assert hedy_store.load(cid).measurement is not None and hedy_store.load(cid).pending_result is None
    calls = len(hedy_calls(server))
    with TestClient(create_app(MockScanner())) as again:
        item = request_item(view(again, cid))
        assert item["state"] == "result_ready" and item["result"] == "partial"
    assert len(hedy_calls(server)) == calls


# --- the runner's two additions --------------------------------------------------------------


def test_the_auto_scan_takes_a_count_and_tells_its_end(api, fast):
    ended = []
    controller = api.app.state.autoscan
    with pytest.raises(autoscan.AutoScanRejected):
        controller.start(0.5, ["json"], None, planned_max=autoscan.PLANNED_MAX + 1)

    def listener(meta):
        ended.append((meta.status, meta.scan_count, meta.planned_max))
        raise RuntimeError("a listener that breaks must not break the session's end")

    controller.start(0.5, ["json"], None, planned_max=3, on_finish=listener)
    wait_until(lambda: not controller.active and ended)
    assert ended == [("completed", 3, 3)]
    assert api.app.state.scan_activity.current is None


def test_an_unknown_tool_is_400_with_a_sentence(api, server):
    view, _ = turn(api, server, None, text="x", reply={"tool_request": {
        "id": "t1", "tool": "a_tool_from_the_future", "reason": "r", "params": {}}})
    response = approve(api, view["id"], request_id="t1")
    assert response.status_code == 400
    assert response.json()["error"] == {"kind": "tool_unsupported", "message_key": "web.hedy_error_our_side",
                                        "params": {}}


# --- the lock table, a series no one could record, a plan of one --------------------


class _NoLicence:
    def bearer(self):
        raise AssertionError("not needed")

    def snapshot(self):
        raise AssertionError("not needed")


def _service(tmp_path):
    from glimta.web.hedy_service import HedyService
    return HedyService(_NoLicence(), lambda interface: {}, lambda: None, lambda: None, root=tmp_path)


def test_ids_that_are_no_conversation_leave_no_lock_behind(tmp_path):
    """A bad id, or a well-formed one nobody has, gets a 404 and no
    lock; a deleted conversation's lock goes with it."""
    from glimta.web.hedy_service import HedyFailure
    service = _service(tmp_path)
    for i in range(50):
        for call in (lambda: service.rename(f"bogus-{i}", "x"), lambda: service.delete(f"bogus-{i}"),
                     lambda: service.cancel(f"{i:032x}"), lambda: service.resend(f"{i:032x}"),
                     lambda: service.delete(f"{i + 100:032x}")):
            with pytest.raises(HedyFailure) as info:
                call()
            assert info.value.kind == "conversation_not_found" and info.value.status == 404
    assert service._locks == {}
    conversation = hedy_store.new()
    hedy_store.save(conversation, root=tmp_path)
    service.rename(conversation.id, "kept")
    assert conversation.id in service._locks       # a conversation that is there keeps its lock
    service.delete(conversation.id)
    assert service._locks == {}


def test_a_finished_series_nobody_could_record_is_said_in_the_log(tmp_path, monkeypatch, caplog):
    """The conversation's lock stayed busy past the wait - _complete
    never ran, so nothing was kept. That used to pass in silence."""
    from glimta.web import hedy_service
    service = _service(tmp_path)
    conversation = hedy_store.new()
    hedy_store.save(conversation, root=tmp_path)
    monkeypatch.setattr(hedy_service, "LOCK_WAIT_S", 0.01)
    lock = service._lock_for(conversation.id)
    lock.acquire()
    try:
        with caplog.at_level("WARNING", logger="glimta.web.hedy_service"):
            service._finish_series(conversation.id, "m1", "s1", ("completed", None), send=True)
    finally:
        lock.release()
    assert any("could not be recorded" in r.getMessage() and "busy" in r.getMessage() for r in caplog.records)


def test_a_plan_of_one_scan_that_recorded_it_is_completed():
    """The hour allows one scan at 3600 s (series_plan); recording it
    completes the plan. One scan of a longer plan stays partial."""
    from types import SimpleNamespace
    from glimta.web.hedy_service import HedyService
    meta = SimpleNamespace(scan_count=1, session_id="s", status="completed", planned_max=1)
    assert HedyService._series_outcome(meta) == ("completed", {"kind": "scan", "ref": "local:s/1"})
    for status, planned in (("completed", 2), ("stopped", 1), ("aborted", 1)):
        meta = SimpleNamespace(scan_count=1, session_id="s", status=status, planned_max=planned)
        assert HedyService._series_outcome(meta)[0] == "partial", (status, planned)
