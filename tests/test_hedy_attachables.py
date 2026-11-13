"""What a Hedy conversation can attach (GET /api/hedy/attachables) and
answering a past_scan request with a picked record (POST /api/hedy/approve)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from glimta.core import hedy_store
from glimta.core.recording import write_imported_scan, write_manual_scan
from glimta.core.snapshots import create_area, create_site
from glimta.web import hedy_service

from test_hedy_api import error, hedy_calls, ok, post
from test_hedy_attach import (  # noqa: F401  (fixtures used by name)
    T0,
    _net,
    _no_proxy_from_the_environment,
    _scan,
    api,
    assert_private,
    licence_server,
    said,
    server,
    site,
    turn,
    write_session,
    write_snapshot,
    write_walktest,
)


def attachables(api, what):
    response = api.get("/api/hedy/attachables", params={"what": what})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["what"] == what and len(body["items"]) <= 200
    return body


# --- scans ------------------------------------------------------------------------------


def test_scans_live_manual_imported_and_session_scans_newest_first(api):
    write_manual_scan(_scan(datetime(2026, 9, 28, 9, 0, tzinfo=timezone.utc), [_net("02:00:00:00:00:01", "a")]),
                      ["json"], datetime(2026, 9, 28, 11, 0))
    imported = _scan(datetime(2026, 9, 30, 9, 0, tzinfo=timezone.utc), [_net("02:00:00:00:00:02", "b")])
    write_imported_scan(json.dumps(imported.to_dict()).encode(), datetime(2026, 9, 30, 12, 0))
    session_id = write_session(scans=3)  # started 2026-09-29 08:00 UTC
    write_session("2026-09-29_12-00-00_5min", scans=2, formats=("csv",))  # nothing a reader can open
    api.get("/api/scan")
    items = attachables(api, "scan")["items"]
    assert [i["source"] for i in items] == ["live", "imported", "session", "session", "session", "manual"]
    assert items[0]["attach"] == {"kind": "live"} and items[0]["network_count"] == 20
    assert items[1]["attach"] == {"kind": "scan", "ref": "imported:2026-09-30_12-00-00.json"}
    assert items[1]["at"] == "2026-09-30T09:00:00+00:00"
    assert [i["attach"]["ref"] for i in items[2:5]] == [f"local:{session_id}/{n}" for n in (3, 2, 1)]
    assert items[2]["at"] is None and items[2]["session_started_at"] == T0.isoformat()
    assert items[5]["attach"] == {"kind": "scan", "ref": "manual:2026-09-28_11-00-00.json"}


def test_scans_without_a_live_scan(api):
    assert attachables(api, "scan") == {"what": "scan", "items": [], "truncated": False}


def test_the_list_stops_at_the_limit_newest_first(api, monkeypatch):
    assert hedy_service.ATTACHABLES_MAX == 200
    monkeypatch.setattr(hedy_service, "ATTACHABLES_MAX", 4)
    session_id = write_session(scans=6)
    body = attachables(api, "scan")
    assert body["truncated"] is True
    assert [i["attach"]["ref"] for i in body["items"]] == [f"local:{session_id}/{n}" for n in (6, 5, 4, 3)]


def test_two_hundred_and_more(api):
    write_session(scans=205)
    body = attachables(api, "scan")
    assert len(body["items"]) == 200 and body["truncated"] is True
    assert body["items"][0]["number"] == 205 and body["items"][-1]["number"] == 6


# --- sessions ---------------------------------------------------------------------------


def test_sessions_completed_stopped_or_interrupted_with_two_scans(api):
    day = timedelta(days=1)
    write_session("s-completed", scans=3, status="completed", started=T0)
    write_session("s-interrupted", scans=2, status="running", started=T0 + day)  # running on disk, no live one
    write_session("s-newest-completed", scans=2, status="completed", started=T0 + 3 * day)
    write_session("s-stopped", scans=3, status="stopped", started=T0 + 2 * day)
    write_session("s-aborted", scans=3, status="aborted", started=T0 + 2 * day)
    write_session("s-one-scan", scans=1, status="completed", started=T0 + 2 * day)
    write_session("s-csv", scans=3, status="completed", formats=("csv",), started=T0 + 2 * day)
    write_session("s-broken", scans=3, started=T0 + 2 * day)
    from glimta.core.recording import scans_root
    (scans_root() / "s-broken" / "session-meta.json").write_text("{")
    items = attachables(api, "session")["items"]
    assert [i["attach"] for i in items] == [{"kind": "session", "ref": f"local:{s}"} for s in
                                            ("s-newest-completed", "s-stopped", "s-interrupted", "s-completed")]
    assert [i["status"] for i in items] == ["completed", "stopped", "interrupted", "completed"]
    assert items[0]["scan_count"] == 2 and items[0]["interval_minutes"] == 5
    assert items[0]["started_at"] == (T0 + 3 * day).isoformat()


# --- snapshots ----------------------------------------------------------------------------


def test_snapshots_per_site_and_area_newest_first_by_their_start(api, site):
    site_id, salon, mutfak = site
    other = create_site("Ofis").site_id
    masa = create_area(other, "Masa").area_id
    # directory names (local start) in one order, started_at in another
    late = write_snapshot(site_id, salon, started=datetime(2026, 9, 1, 9, 0), started_at="2026-09-29T15:00:00+00:00")
    early = write_snapshot(site_id, mutfak, started=datetime(2026, 9, 29, 9, 0), started_at="2026-09-02T09:00:00+00:00")
    middle = write_snapshot(other, masa, started=datetime(2026, 9, 10, 9, 0), started_at="2026-09-10T09:00:00+00:00")
    write_snapshot(site_id, salon, started=datetime(2026, 9, 30, 9, 0), status="aborted")
    write_snapshot(site_id, salon, started=datetime(2026, 9, 30, 10, 0), status="running")  # interrupted
    items = attachables(api, "snapshot")["items"]
    assert [i["attach"] for i in items] == [
        {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": late},
        {"kind": "snapshot", "site_id": other, "area_id": masa, "snapshot_id": middle},
        {"kind": "snapshot", "site_id": site_id, "area_id": mutfak, "snapshot_id": early},
    ]
    assert (items[0]["site_name"], items[0]["area_name"], items[0]["scan_count"]) == ("Ev", "Ayse'nin odasi", 3)
    assert items[0]["started_at"] == "2026-09-29T15:00:00+00:00"


# --- walk tests ----------------------------------------------------------------------------


def test_walktests_done_newest_first_with_area_names(api, site):
    site_id, salon, mutfak = site
    other = create_site("Ofis").site_id
    masa = create_area(other, "Masa").area_id
    older = write_walktest(site_id, [salon, mutfak], started=datetime(2026, 9, 30, 9, 0),
                           started_at="2026-09-03T09:00:00+00:00")
    newer = write_walktest(other, [masa], started=datetime(2026, 9, 1, 9, 0),
                           started_at="2026-09-20T09:00:00+00:00")
    write_walktest(site_id, [salon], started=datetime(2026, 9, 25, 9, 0), status="aborted")
    items = attachables(api, "walktest")["items"]
    assert [i["attach"] for i in items] == [
        {"kind": "walktest", "site_id": other, "walktest_id": newer},
        {"kind": "walktest", "site_id": site_id, "walktest_id": older},
    ]
    assert items[1]["area_names"] == ["Ayse'nin odasi", "Mutfak"] and items[1]["site_name"] == "Ev"
    assert items[1]["capture_mode"] == "single" and items[1]["started_at"] == "2026-09-03T09:00:00+00:00"


@pytest.mark.parametrize("what", ["", "podcast", "live"])
def test_an_unknown_kind_is_400(api, what):
    response = api.get("/api/hedy/attachables", params={"what": what})
    assert response.status_code == 400
    assert response.json()["error"]["message_key"] == "web.hedy_error_attach_unsupported"


# --- approving a past_scan request ------------------------------------------------------------


def past_scan(what, request_id="r1"):
    return {"tool_request": {"id": request_id, "tool": "past_scan", "reason": "To compare.",
                             "params": {"what": what, "looking_for": "the evening drops"}}}


def asked(api, server, what):
    """A conversation whose open request is a past_scan for ``what``."""
    view, _ = turn(api, server, None, text="why does it drop in the evening?", reply=past_scan(what))
    assert view["pending_request"]["tool"] == "past_scan"
    return view["id"]


def test_approving_a_past_scan_request(api, server, site):
    session_id = write_session(scans=3)
    cid = asked(api, server, "session")
    server.answer("POST", "/v1/hedy", 200, ok(said("In the session network_1 is steady.")))
    response = post(api, "/api/hedy/approve", {"conversation_id": cid, "request_id": "r1",
                                               "pick": {"kind": "session", "ref": f"local:{session_id}"}})
    assert response.status_code == 200, response.text
    view = response.json()
    body = hedy_calls(server)[-1]["json"]
    tool_turn = body["conversation"][-1]
    assert (tool_turn["role"], tool_turn["request_id"], tool_turn["result"]) == ("tool", "r1", "completed")
    assert "session" in tool_turn["data"] and body["kind"] == "session"
    assert_private(body, extra=(session_id,))
    request, result, reply = view["items"][-3:]
    assert request["type"] == "tool_request" and request["state"] == "answered"
    assert result["type"] == "tool_result" and result["result"] == "completed"
    assert result["data"]["kind"] == "session" and result["data"]["scan_count"] == 3
    assert reply["summary"][0]["text"] == "In the session Ev Agi is steady."
    assert view["pending_request"] is None
    stored = hedy_store.load(cid)
    assert stored.data_sources[len(stored.turns) - 2]["ref"] == f"local:{session_id}"


@pytest.mark.parametrize("pick", [{"kind": "live"}, {"kind": "scan", "ref": "manual:2026-09-28_11-00-00.json"}])
def test_a_scan_request_takes_a_live_or_a_recorded_scan(api, server, pick):
    write_manual_scan(_scan(datetime(2026, 9, 28, 9, 0, tzinfo=timezone.utc), [_net("02:00:00:00:00:01", "a")]),
                      ["json"], datetime(2026, 9, 28, 11, 0))
    api.get("/api/scan")
    cid = asked(api, server, "scan")
    server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
    response = post(api, "/api/hedy/approve", {"conversation_id": cid, "request_id": "r1", "pick": pick})
    assert response.status_code == 200 and hedy_calls(server)[-1]["json"]["kind"] == "scan"


@pytest.mark.parametrize("what, pick", [
    ("scan", {"kind": "session", "ref": "local:x"}),
    ("session", {"kind": "scan", "ref": "manual:x"}),
    ("snapshot", {"kind": "walktest", "site_id": "a", "walktest_id": "b"}),
    ("walktest", {"kind": "live"}),
    ("a_kind_from_the_future", {"kind": "live"}),
    ("session", None),
])
def test_a_pick_of_the_wrong_kind_is_400_and_saves_nothing(api, server, what, pick):
    cid = asked(api, server, what)
    before = hedy_store.hedy_root().joinpath(f"{cid}.json").read_bytes()
    calls = len(hedy_calls(server))
    response = post(api, "/api/hedy/approve", {"conversation_id": cid, "request_id": "r1", "pick": pick})
    assert response.status_code == 400
    assert response.json()["error"] == {"kind": "pick_mismatch", "message_key": "web.hedy_error_pick_mismatch",
                                        "params": {}}
    assert hedy_store.hedy_root().joinpath(f"{cid}.json").read_bytes() == before
    assert len(hedy_calls(server)) == calls


def test_approve_on_a_request_that_is_not_pending_is_409(api, server):
    cid = asked(api, server, "session")
    for request_id in ("r2", ""):
        response = post(api, "/api/hedy/approve", {"conversation_id": cid, "request_id": request_id or "x",
                                                   "pick": {"kind": "session", "ref": "local:x"}})
        assert response.status_code == 409 and response.json()["error"]["kind"] == "request_not_pending"
    # answered by a decline: no longer pending either
    server.answer("POST", "/v1/hedy", 200, ok(said("fine")))
    assert post(api, "/api/hedy/decline", {"conversation_id": cid, "request_id": "r1"}).status_code == 200
    response = post(api, "/api/hedy/approve", {"conversation_id": cid, "request_id": "r1",
                                               "pick": {"kind": "session", "ref": "local:x"}})
    assert response.status_code == 409


def test_a_failed_approval_saves_nothing(api, server):
    session_id = write_session(scans=3)
    cid = asked(api, server, "session")
    before = hedy_store.hedy_root().joinpath(f"{cid}.json").read_bytes()
    server.answer("POST", "/v1/hedy", 503, error("upstream_unavailable"))
    response = post(api, "/api/hedy/approve", {"conversation_id": cid, "request_id": "r1",
                                               "pick": {"kind": "session", "ref": f"local:{session_id}"}})
    assert response.status_code == 503
    assert hedy_store.hedy_root().joinpath(f"{cid}.json").read_bytes() == before
    assert hedy_store.load(cid).pending_request["id"] == "r1"
