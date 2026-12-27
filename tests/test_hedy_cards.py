"""The data a Hedy card's charts draw: GET /api/hedy/conversations/{id}/cards/{turn}
- rebuilt from the record on disk, in the shapes the pages use, real names,
no tokens."""

from __future__ import annotations

import json
import re
import shutil

import pytest

from glimta.core import hedy_store
from glimta.core.recording import scans_root
from glimta.core.snapshots import sites_root

from test_hedy_api import hedy_calls, ok, post
from test_hedy_attach import (  # noqa: F401  (fixtures used by name)
    HOME_AP,
    _no_proxy_from_the_environment,
    api,
    licence_server,
    said,
    server,
    site,
    turn,
    write_session,
    write_snapshot,
    write_walktest,
)

TOKEN = re.compile(r"\b(network|ap|area|card)_\d+\b")


def card(api, cid, index=0):
    return api.get(f"/api/hedy/conversations/{cid}/cards/{index}")


def assert_no_tokens(response):
    assert not TOKEN.search(response.text), TOKEN.search(response.text)


def test_a_live_scan_card(api, server):
    api.get("/api/scan")
    api.get("/api/link")
    view, _ = turn(api, server, {"kind": "live"})
    response = card(api, view["id"])
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"kind", "ref", "captured_at", "scan"}
    assert (body["kind"], body["ref"]) == ("scan", "live")
    assert set(body["scan"]) >= {"networks", "spectrum", "scanned_at", "interface"}
    assert set(body["scan"]["spectrum"]) == {"spans", "axes", "dbm_axis", "unplaced", "panels"}
    assert body["scan"]["scanned_at"] == body["captured_at"] and len(body["scan"]["networks"]) == 20
    assert "bvj" in {n["ssid"] for n in body["scan"]["networks"]}
    assert_no_tokens(response)


def test_a_recorded_scan_card(api, server):
    session_id = write_session(scans=2)
    view, _ = turn(api, server, {"kind": "scan", "ref": f"local:{session_id}/2"})
    response = card(api, view["id"])
    body = response.json()
    assert body["ref"] == f"local:{session_id}/2"
    assert body["scan"] == api.get("/api/history/scan", params={"ref": f"local:{session_id}/2"}).json()["scan"]
    assert {n["ssid"] for n in body["scan"]["networks"]} == {"Ev Agi", "Komsu 5G"}
    assert_no_tokens(response)


def test_a_session_card(api, server):
    session_id = write_session(scans=3)
    view, _ = turn(api, server, {"kind": "session", "ref": f"local:{session_id}"})
    response = card(api, view["id"])
    body = response.json()
    assert set(body) == {"kind", "ref", "captured_at", "session", "aps", "last_scan"}
    assert body["session"]["scan_count"] == 3 and body["session"]["duration_s"] == 600.0
    home = next(a for a in body["aps"] if a["bssid"] == HOME_AP)
    assert (home["ssid"], home["seen"], home["scans"]) == ("Ev Agi", 3, 3)
    assert {"signal_min_dbm", "signal_mean_dbm", "signal_max_dbm", "bands_seen", "channels_seen", "own"} <= set(home)
    assert body["last_scan"]["scanned_at"] == body["captured_at"]
    assert_no_tokens(response)


def test_a_session_card_marks_the_own_network_the_way_the_rules_choose_it(api, server):
    """Two connections at once to two different networks choose none; two
    under one name choose it."""
    session_id = write_session(scans=2)
    view, _ = turn(api, server, {"kind": "session", "ref": f"local:{session_id}"})

    def mark(all_of_them):
        for path in sorted((scans_root() / session_id).glob("scan_*.json")):
            record = json.loads(path.read_text(encoding="utf-8"))
            for n in record["networks"]:
                n["associated"] = all_of_them or n["bssid"] == HOME_AP
            path.write_text(json.dumps(record), encoding="utf-8")
        return {a["bssid"]: a["own"] for a in card(api, view["id"]).json()["aps"]}

    one = mark(False)
    assert one[HOME_AP] and not all(one.values())
    assert not any(mark(True).values())


def test_a_snapshot_card_is_the_snapshots_pages_report_for_that_snapshot(api, server, site):
    site_id, salon, _ = site
    first = write_snapshot(site_id, salon, scans=3)
    from datetime import datetime
    write_snapshot(site_id, salon, scans=3, started=datetime(2026, 9, 30, 9, 0))  # another one of the area
    view, _ = turn(api, server, {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": first})
    response = card(api, view["id"])
    body = response.json()
    report = body["report"]
    assert set(report) == {"area_id", "area_name", "included_snapshot_count", "total_scans", "aps", "sources",
                           "excluded", "connection_changed", "new_in_last_snapshot"}
    assert report["included_snapshot_count"] == 1 and report["sources"][0]["snapshot_id"] == first
    assert report["total_scans"] == 3                     # N = scan_count: the warm-up is the reference
    assert report["area_name"] == "Ayse'nin odasi"
    assert {a["ssid"] for a in report["aps"]} >= {"Ev Agi", "Komsu 5G"}
    assert_no_tokens(response)


def test_a_walktest_card(api, server, site):
    site_id, salon, mutfak = site
    walktest_id = write_walktest(site_id, [salon, mutfak])
    view, _ = turn(api, server, {"kind": "walktest", "site_id": site_id, "walktest_id": walktest_id})
    response = card(api, view["id"])
    body = response.json()
    assert set(body) == {"kind", "ref", "captured_at", "summary", "area_names"}
    assert body["summary"] == api.get(f"/api/walktests/{walktest_id}", params={"site_id": site_id}).json()
    assert body["area_names"][salon] == "Ayse'nin odasi" and body["area_names"][mutfak] == "Mutfak"
    assert_no_tokens(response)


def test_a_tool_result_card(api, server):
    session_id = write_session(scans=3)
    view, _ = turn(api, server, None, text="why?", reply={"tool_request": {
        "id": "r1", "tool": "past_scan", "reason": "x", "params": {"what": "session", "looking_for": "y"}}})
    server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
    done = post(api, "/api/hedy/approve", {"conversation_id": view["id"], "request_id": "r1",
                                           "pick": {"kind": "session", "ref": f"local:{session_id}"}}).json()
    index = len(hedy_store.load(done["id"]).turns) - 2
    response = card(api, done["id"], index)
    assert response.status_code == 200 and response.json()["kind"] == "session"


def test_a_record_that_is_gone_is_404(api, server, site):
    site_id, salon, _ = site
    session_id = write_session(scans=3)
    view, _ = turn(api, server, {"kind": "session", "ref": f"local:{session_id}"})
    shutil.rmtree(scans_root() / session_id)
    response = card(api, view["id"])
    assert response.status_code == 404
    assert response.json()["error"]["kind"] == "attach_not_found"
    # the conversation itself still works
    assert api.get(f"/api/hedy/conversations/{view['id']}").status_code == 200

    snapshot_id = write_snapshot(site_id, salon)
    view, _ = turn(api, server, {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": snapshot_id})
    shutil.rmtree(sites_root() / site_id / "areas" / salon / "snapshots" / snapshot_id)
    assert card(api, view["id"]).status_code == 404


def test_a_live_card_from_before_live_scans_were_kept_is_404(api, server):
    api.get("/api/scan")
    view, _ = turn(api, server, {"kind": "live"})
    conversation = hedy_store.load(view["id"])
    del conversation.data_sources[0]["record"]
    hedy_store.save(conversation)
    assert card(api, view["id"]).status_code == 404


@pytest.mark.parametrize("index", ["1", "7", "-1", "x", "0x1"])
def test_a_turn_without_data_is_400(api, server, index):
    api.get("/api/scan")
    view, _ = turn(api, server, {"kind": "live"})
    response = card(api, view["id"], index)
    assert response.status_code == 400
    assert response.json()["error"] == {"kind": "no_card", "message_key": "web.hedy_error_no_card", "params": {}}


def test_an_unknown_conversation_is_404(api):
    assert card(api, "f" * 32).status_code == 404
