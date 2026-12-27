"""The licence service and its local API, end to end: TestClient in front,
the real local fake licence server from tests/test_license_client.py behind
(GLIMTA_SERVER_URL points at it), the state file in the per-test
XDG_CONFIG_HOME."""

from __future__ import annotations

import json
import logging
import os
import stat
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import winacl
from glimta.core import license_state
from glimta.core.license import HedyLicense
from glimta.core.license_client import ContractError, NetworkUnavailable, ServerUnreachable
from glimta.core.license_state import LicenseState, load, save, state_path
from glimta.core.scanner.mock import MockScanner
from glimta.web import license_service
from glimta.web.app import create_app
from glimta.web.license_api import LICENSE_MESSAGE_KEYS, _notice, error_view
from glimta.core import license_client
from glimta.core.license_client import parse_license

from test_license_client import (  # noqa: F401  (fixtures used by name)
    DEVICE,
    KEY,
    LICENSE,
    RECORD,
    TOKEN,
    _no_proxy_from_the_environment,
    body,
    closed_port,
    error,
    licence_server,
)

JSON = {"Content-Type": "application/json"}
OTHER = "a07e69dc-17b0-44ed-b43f-61bb3f0229a9"


def stored(status="active", age=timedelta(days=3)) -> LicenseState:
    fetched = datetime.now(timezone.utc) - age
    return LicenseState(DEVICE, TOKEN, "Linux device", {**LICENSE, "status": status},
                        fetched.isoformat(timespec="seconds"))


@pytest.fixture()
def server_url(monkeypatch, licence_server):
    monkeypatch.setenv("GLIMTA_SERVER_URL", licence_server.url)
    return licence_server


@pytest.fixture()
def api(server_url):
    """A client whose app talks to the fake server. No lifespan: nothing
    starts in the background unless a test enters it."""
    return TestClient(create_app(MockScanner()))


def post(client, path, payload=None):
    return client.post(path, content=json.dumps(payload or {}), headers=JSON)


# --- activation ------------------------------------------------------------------


def test_activation_with_an_empty_device_name_sends_the_platform_default(api, licence_server):
    """The page leaves ``label`` out when the field is empty: the server is
    sent this platform's default label - "Windows device" on Windows, "Linux
    device" elsewhere - and the view says which platform that is."""
    licence_server.answer("POST", "/v1/activations", 200, body(device_token=TOKEN, license=LICENSE))
    response = post(api, "/api/license/activate", {"key": KEY})
    assert response.status_code == 200
    windows = sys.platform == "win32"
    assert response.json()["platform"] == ("windows" if windows else "linux")
    assert response.json()["device_label"] == ("Windows device" if windows else "Linux device")
    sent = licence_server.last()["json"]
    assert sent["device_label"] == ("Windows device" if windows else "Linux device")
    assert sent["platform"] == ("windows" if windows else "linux")


def test_activation_happy_path(api, licence_server):
    licence_server.answer("POST", "/v1/activations", 200, body(device_token=TOKEN, license=LICENSE))
    before = api.get("/api/interfaces").json()["license"]
    assert before == {"tier": 1, "ai": False}

    response = post(api, "/api/license/activate", {"key": KEY, "label": "Desk"})

    assert response.status_code == 200
    view = response.json()
    assert view["source"] == "activation" and view["activated"] is True
    assert (view["tier"], view["ai"], view["status"]) == (2, True, "active")
    assert view["device_label"] == "Desk" and view["cache_state"] == "fresh"
    # the percentage only: no amount leaves for the page (contract v1.2)
    assert view["credit"] == {"remaining_pct": 96, "period_resets_at": "2026-10-28T00:00:00Z"}
    assert "remaining_usd" not in response.text and "3.87" not in response.text and "$" not in response.text
    assert view["slots"] == {"used": 2, "limit": 3} and view["last_error"] is None
    # the tier follows without a restart
    assert api.get("/api/interfaces").json()["license"] == {"tier": 2, "ai": True}
    path = state_path()
    if sys.platform == "win32":  # who may read it is the ACL there, not a mode
        winacl.assert_private_file(path)
    else:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert KEY.encode() not in path.read_bytes()
    sent = licence_server.last()["json"]
    assert sent["license_key"] == KEY and sent["device_label"] == "Desk"


def test_limit_then_release_then_activate(api, licence_server):
    three = [RECORD, {**RECORD, "device_id": OTHER}, {**RECORD, "device_id": "c" * 8}]
    licence_server.answer("POST", "/v1/activations", 409, error("device_limit_reached", activations=three))
    refused = post(api, "/api/license/activate", {"key": KEY})
    assert refused.status_code == 409
    assert refused.json()["error"] == {"kind": "contract", "code": "device_limit_reached",
                                       "message_key": "license.device_limit", "params": {"count": 3}}
    assert [a["device_id"] for a in refused.json()["activations"]] == [DEVICE, OTHER, "c" * 8]

    licence_server.answer("POST", "/v1/activations/release", 200, body(activations=three[:2]))
    licence_server.answer("POST", "/v1/activations", 200, body(device_token=TOKEN, license=LICENSE))
    done = post(api, "/api/license/release", {"key": KEY, "device_id": OTHER})
    assert done.status_code == 200 and done.json()["activated"] is True
    calls = [(r["method"], r["path"]) for r in licence_server.requests]
    assert calls[-2:] == [("POST", "/v1/activations/release"), ("POST", "/v1/activations")]
    assert licence_server.requests[-2]["json"] == {"license_key": KEY, "device_id": OTHER}
    # the retry is the same device as the refused attempt
    assert licence_server.requests[-1]["json"]["device_id"] == licence_server.requests[0]["json"]["device_id"]


def test_release_then_failed_activation_says_the_slot_was_freed(api, licence_server):
    licence_server.answer("POST", "/v1/activations/release", 200, body(activations=[]))
    licence_server.answer("POST", "/v1/activations", 403, error("license_inactive"))
    response = post(api, "/api/license/release", {"key": KEY, "device_id": OTHER})
    assert response.status_code == 409
    assert response.json()["released"] is True
    assert response.json()["error"]["message_key"] == "license.inactive"


# --- refresh -----------------------------------------------------------------------


def test_refresh_on_demand(api, licence_server):
    save(stored("active"))
    api = TestClient(create_app(MockScanner()))
    licence_server.answer("GET", "/v1/license", 200,
                          body(**{**LICENSE, "status": "past_due", "grace_ends_at": "2026-10-07T00:00:00Z"}))
    view = post(api, "/api/license/refresh").json()
    assert licence_server.last()["headers"]["authorization"] == f"Bearer {TOKEN}"
    assert view["status"] == "past_due" and view["tier"] == 2 and view["cache_state"] == "fresh"
    assert view["notice"] == {"message_key": "license.past_due", "params": {"date": "2026-10-07T00:00:00Z"}}


def test_unauthorized_forgets_the_activation(server_url):
    save(stored())
    api = TestClient(create_app(MockScanner()))
    server_url.answer("GET", "/v1/license", 401, error("unauthorized"))
    view = post(api, "/api/license/refresh").json()
    assert view["activated"] is False and view["tier"] == 1
    assert view["last_error"]["message_key"] == "license.unauthorized"
    kept = load().state
    assert kept.device_token is None and kept.license is None and kept.device_id == DEVICE


def test_unauthorized_on_any_bearer_call_forgets_too(server_url):
    save(stored())
    api = TestClient(create_app(MockScanner()))
    server_url.answer("GET", "/v1/activations", 401, error("unauthorized"))
    response = api.get("/api/license/activations")
    assert response.status_code == 409 and response.json()["license"]["activated"] is False
    assert load().state.device_token is None


@pytest.mark.parametrize("answer, key", [
    ((200, b"<html>Sign in to Cafe WiFi</html>"), "license.unexpected_response"),
    ((502, b"<html>Bad gateway</html>"), "license.server_unreachable"),
    ((500, error("server_error")), "license.server_error"),
])
def test_refresh_failures_are_worded_by_class(server_url, answer, key):
    save(stored())
    api = TestClient(create_app(MockScanner()))
    server_url.answer("GET", "/v1/license", *answer)
    view = post(api, "/api/license/refresh").json()
    assert view["last_error"]["message_key"] == key
    assert view["activated"] is True and view["tier"] == 2  # kept


def test_captive_portal_keeps_its_wording_even_when_expired(server_url):
    save(stored(age=timedelta(days=20)))
    api = TestClient(create_app(MockScanner()))
    server_url.answer("GET", "/v1/license", 200, b"<html>Sign in</html>")
    view = post(api, "/api/license/refresh").json()
    assert view["cache_state"] == "expired"
    assert view["last_error"]["message_key"] == "license.unexpected_response"


def test_expired_and_unreachable_is_our_side(monkeypatch):
    monkeypatch.setenv("GLIMTA_SERVER_URL", f"http://127.0.0.1:{closed_port()}")
    save(stored(age=timedelta(days=20)))
    api = TestClient(create_app(MockScanner()))
    view = post(api, "/api/license/refresh").json()
    assert view["last_error"]["message_key"] == "license.expired_offline"
    assert view["last_error"]["reason"] == "refused"


# --- deactivate, list, rename, remove ----------------------------------------------


def test_deactivate_when_the_server_is_reachable(server_url):
    save(stored())
    api = TestClient(create_app(MockScanner()))
    server_url.answer("DELETE", f"/v1/activations/{DEVICE}", 200, body(activations=[]))
    view = post(api, "/api/license/deactivate").json()
    assert view["activated"] is False and view["tier"] == 1
    assert server_url.last()["headers"]["authorization"] == f"Bearer {TOKEN}"
    assert load().state.device_id == DEVICE and load().state.device_token is None


@pytest.mark.parametrize("where", ["closed", "portal"])
def test_deactivate_when_the_server_cannot_be_reached_changes_nothing(monkeypatch, licence_server, where):
    if where == "closed":
        monkeypatch.setenv("GLIMTA_SERVER_URL", f"http://127.0.0.1:{closed_port()}")
    else:
        monkeypatch.setenv("GLIMTA_SERVER_URL", licence_server.url)
        licence_server.answer("DELETE", f"/v1/activations/{DEVICE}", 200, b"<html>Sign in</html>")
    save(stored())
    before = state_path().read_bytes()
    api = TestClient(create_app(MockScanner()))
    response = post(api, "/api/license/deactivate")
    assert response.status_code == 503
    assert response.json()["error"]["message_key"] == "license.deactivate_offline"
    assert response.json()["license"]["activated"] is True
    assert state_path().read_bytes() == before


def test_list_rename_and_remove_another_device(server_url):
    save(stored())
    api = TestClient(create_app(MockScanner()))
    mine = {**RECORD, "this_device": True}
    other = {**RECORD, "device_id": OTHER, "this_device": False}
    server_url.answer("GET", "/v1/activations", 200, body(activations=[mine, other]))
    listed = api.get("/api/license/activations").json()["activations"]
    assert [(a["device_id"], a["this_device"]) for a in listed] == [(DEVICE, True), (OTHER, False)]

    server_url.answer("PATCH", f"/v1/activations/{DEVICE}", 200, body(**{**mine, "device_label": "Desk"}))
    renamed = api.patch(f"/api/license/activations/{DEVICE}", content=json.dumps({"label": "Desk"}), headers=JSON)
    assert renamed.json()["activation"]["device_label"] == "Desk"
    assert renamed.json()["license"]["device_label"] == "Desk" and load().state.device_label == "Desk"

    server_url.answer("DELETE", f"/v1/activations/{OTHER}", 200, body(activations=[mine]))
    removed = api.request("DELETE", f"/api/license/activations/{OTHER}", content="{}", headers=JSON)
    assert [a["device_id"] for a in removed.json()["activations"]] == [DEVICE]
    assert removed.json()["license"]["activated"] is True


def test_removing_this_device_by_id_is_a_deactivation(server_url):
    save(stored())
    api = TestClient(create_app(MockScanner()))
    server_url.answer("DELETE", f"/v1/activations/{DEVICE}", 200, body(activations=[]))
    removed = api.request("DELETE", f"/api/license/activations/{DEVICE}", content="{}", headers=JSON)
    assert removed.status_code == 200 and removed.json()["license"]["activated"] is False
    assert load().state.device_token is None


def test_bearer_routes_without_an_activation(api, licence_server):
    response = api.get("/api/license/activations")
    assert response.status_code == 409 and response.json()["error"]["kind"] == "not_activated"
    assert licence_server.requests == []


# --- resend --------------------------------------------------------------------------


def test_resend(api, licence_server):
    licence_server.answer("POST", "/v1/key/resend", 202, body())
    response = post(api, "/api/license/resend", {"email": "user@example.com"})
    assert response.json() == {"message_key": "license.resend_sent", "params": {}}
    assert licence_server.last()["json"] == {"email": "user@example.com"}


# --- local request checks ---------------------------------------------------------------


def test_a_non_json_request_is_refused(api, licence_server):
    response = api.post("/api/license/deactivate", content="", headers={"Content-Type": "text/plain"})
    assert response.status_code == 415
    response = api.post("/api/license/activate", data={"key": KEY})  # a form post
    assert response.status_code == 415 and KEY not in response.text
    assert licence_server.requests == []


@pytest.mark.parametrize("path, payload, field", [
    ("/api/license/activate", {"label": "x"}, "key"),
    ("/api/license/activate", {"key": 123}, "key"),
    ("/api/license/activate", {"key": KEY, "label": "a" * 65}, "label"),
    ("/api/license/activate", {"key": KEY, "label": "tab\there"}, "label"),
    ("/api/license/release", {"key": KEY}, "device_id"),
    ("/api/license/release", {"key": KEY, "device_id": 7}, "device_id"),
    ("/api/license/resend", {"email": "no-at-sign"}, "email"),
])
def test_a_bad_field_is_named_and_never_echoed(api, licence_server, path, payload, field):
    response = post(api, path, payload)
    assert response.status_code == 400
    assert response.json()["error"]["field"] == field
    assert KEY not in response.text
    assert licence_server.requests == []


# --- dev_override, startup, background ----------------------------------------------------


def test_dev_override_makes_no_network_call(server_url):
    save(stored("inactive", age=timedelta(days=5)))
    app = create_app(MockScanner(), license=HedyLicense())
    with TestClient(app) as api:
        view = post(api, "/api/license/refresh").json()
        assert view["source"] == "dev_override" and view["tier"] == 2
        assert post(api, "/api/license/activate", {"key": KEY}).json()["error"]["kind"] == "dev_override"
        assert post(api, "/api/license/deactivate").status_code == 409
    assert server_url.requests == []


def test_startup_never_waits_for_the_server(server_url):
    save(stored(age=timedelta(days=2)))
    server_url.answer("GET", "/v1/license", 200, body(**LICENSE), delay=1.5)
    app = create_app(MockScanner())
    started = time.monotonic()
    with TestClient(app) as api:
        entered = time.monotonic() - started
        view = api.get("/api/license").json()
        answered = time.monotonic() - started
    assert entered < 0.8 and answered < 0.8
    assert view["activated"] is True


def test_the_background_refresh_runs_once_and_does_not_storm(server_url, monkeypatch):
    monkeypatch.setattr(license_service, "CHECK_EVERY_S", 0.05)
    save(stored(age=timedelta(days=2)))
    server_url.answer("GET", "/v1/license", 200, body(**LICENSE))
    with TestClient(create_app(MockScanner())) as api:
        deadline = time.monotonic() + 3
        while not server_url.requests and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.4)  # eight more checks; the licence is fresh now
        assert api.get("/api/license").json()["cache_state"] == "fresh"
    assert len(server_url.requests) == 1


def test_a_stale_licence_is_refreshed_by_the_hourly_check(server_url, monkeypatch):
    monkeypatch.setattr(license_service, "CHECK_EVERY_S", 0.05)
    service = license_service.LicenseService()
    # activated in this run, so no startup refresh: only the check can call
    service._state = stored(age=timedelta(hours=25))
    save(service._state)
    server_url.answer("GET", "/v1/license", 200, body(**LICENSE))
    service._ensure_thread(refresh_first=False)
    try:
        deadline = time.monotonic() + 3
        while not server_url.requests and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        service.shutdown()
    assert [(r["method"], r["path"]) for r in server_url.requests] == [("GET", "/v1/license")]


# --- the words -------------------------------------------------------------------------------


def test_every_message_key_is_reachable():
    produced = {
        error_view(NetworkUnavailable("name_resolution"))["message_key"],
        error_view(ServerUnreachable("timeout"))["message_key"],
        error_view(ServerUnreachable("unexpected_response"))["message_key"],
        error_view(ServerUnreachable("timeout"), "expired")["message_key"],
        _notice(parse_license({**LICENSE, "status": "past_due", "grace_ends_at": "2026-10-20T00:00:00Z"}))["message_key"],
        _notice(parse_license({**LICENSE, "status": "past_due", "grace_ends_at": None}))["message_key"],
        _notice(parse_license({**LICENSE, "status": "inactive"}))["message_key"],
        "license.resend_sent",       # the resend route's answer (test_resend)
        "license.deactivate_offline",  # the deactivate route's (test above)
        _notice(parse_license(promo()), NOW)["message_key"],
        _notice(parse_license(promo(promo_ends_at="2026-10-05T09:00:00Z")), NOW)["message_key"],
        _notice(parse_license(promo(status="inactive", promo_ends_at="2026-10-01T09:00:00Z")), NOW)["message_key"],
        _notice(parse_license(promo(status="inactive")), NOW)["message_key"],
    }
    for code in ("invalid_license_key", "device_limit_reached", "license_inactive", "rate_limited",
                 "unsupported_client", "unauthorized", "server_error", "promo_ended", "key_expired"):
        produced.add(error_view(ContractError(code, 400))["message_key"])
    # device_limit_reached with its activation list: the counted sentence
    produced.add(error_view(ContractError("device_limit_reached", 403, activations=[]))["message_key"])
    # rate_limited with its Retry-After: the sentence with the wait
    produced.add(error_view(ContractError("rate_limited", 429, retry_after_s=90))["message_key"])
    assert produced == set(LICENSE_MESSAGE_KEYS)


@pytest.mark.parametrize("code", ["credit_exhausted", "invalid_request", "device_not_found", "brand_new_code"])
def test_any_other_code_is_server_error_with_the_code_kept(code):
    view = error_view(ContractError(code, 400))
    assert view["message_key"] == "license.server_error" and view["code"] == code


@pytest.mark.parametrize("seconds, minutes", [(1, 1), (60, 1), (61, 2), (3600, 60)])
def test_rate_limited_minutes_round_up(seconds, minutes):
    assert error_view(ContractError("rate_limited", 429, retry_after_s=seconds))["params"] == {"minutes": minutes}


@pytest.mark.parametrize("error, cache, key", [
    # the user's own network is never our side, whatever the cache age
    (NetworkUnavailable("no_route"), "expired", "license.network_unavailable"),
    (NetworkUnavailable("name_resolution"), "expired", "license.network_unavailable"),
    (NetworkUnavailable("no_route"), "offline_ok", "license.network_unavailable"),
    # our server, long enough to have outlived the cache
    (ServerUnreachable("timeout"), "expired", "license.expired_offline"),
    (ServerUnreachable("unexpected_response", http_status=502), "expired", "license.expired_offline"),
    (ServerUnreachable("unexpected_response", http_status=503), "offline_ok", "license.server_unreachable"),
    (ServerUnreachable("timeout"), "offline_ok", "license.server_unreachable"),
    # a sign-in page keeps its own wording
    (ServerUnreachable("unexpected_response"), "expired", "license.unexpected_response"),
])
def test_who_is_at_fault_decides_the_offline_wording(error, cache, key):
    assert error_view(error, cache)["message_key"] == key


def test_expired_and_no_network_through_the_api(monkeypatch):
    def no_route(*args, **kwargs):
        import errno

        raise OSError(errno.ENETUNREACH, "Network is unreachable")

    save(stored(age=timedelta(days=20)))
    api = TestClient(create_app(MockScanner()))
    import socket

    monkeypatch.setattr(socket, "create_connection", no_route)
    view = post(api, "/api/license/refresh").json()
    assert view["cache_state"] == "expired"
    assert view["last_error"]["message_key"] == "license.network_unavailable"


# --- nothing secret leaves -------------------------------------------------------------------


def test_no_key_or_token_in_any_response_or_log(server_url, caplog):
    caplog.set_level(logging.DEBUG)
    texts = []
    api = TestClient(create_app(MockScanner()))
    server_url.answer("POST", "/v1/activations", 404, error("invalid_license_key"))
    texts.append(post(api, "/api/license/activate", {"key": KEY}).text)
    server_url.answer("POST", "/v1/activations", 409, error("device_limit_reached", activations=[RECORD]))
    texts.append(post(api, "/api/license/activate", {"key": KEY}).text)
    texts.append(post(api, "/api/license/release", {"key": KEY}).text)
    texts.append(post(api, "/api/license/activate", {"key": [KEY]}).text)
    server_url.answer("POST", "/v1/activations/release", 200, body(activations=[]))
    server_url.answer("POST", "/v1/activations", 200, body(device_token=TOKEN, license=LICENSE))
    texts.append(post(api, "/api/license/release", {"key": KEY, "device_id": OTHER}).text)
    texts.append(api.get("/api/license").text)
    texts.append(api.get("/api/interfaces").text)
    server_url.answer("GET", "/v1/license", 500, error("server_error"))
    texts.append(post(api, "/api/license/refresh").text)
    server_url.answer("GET", "/v1/license", 401, error("unauthorized"))
    texts.append(post(api, "/api/license/refresh").text)
    for text in texts:
        assert KEY not in text and TOKEN not in text
    assert KEY not in caplog.text and TOKEN not in caplog.text
    assert "licence server" in caplog.text  # the failures were logged, just not the secrets


def test_the_service_writes_where_it_read(server_url, monkeypatch, tmp_path):
    """A refresh that finishes after the environment changed (a test that has
    ended, or a long-lived process) must not write the state somewhere else -
    measured: a startup refresh outliving its test wrote the test's token
    into the real ~/.config."""
    save(stored())
    first = state_path()
    service = license_service.LicenseService()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "elsewhere"))
    server_url.answer("GET", "/v1/license", 200, body(**{**LICENSE, "status": "past_due"}))
    service.refresh()
    assert json.loads(first.read_text())["license"]["status"] == "past_due"
    assert not (tmp_path / "elsewhere").exists()


def test_the_server_unreachable_text_names_glimtas_server():
    """The licence server's failure is Glimta's server, not Hedy - the
    sentence used to read like Hedy's own error without its last part."""
    import json as _json
    from pathlib import Path

    en = _json.loads((Path(__file__).resolve().parents[1] / "glimta" / "locales" / "en.json").read_text())
    assert en["license.server_unreachable"] == (
        "Glimta's server can't be reached right now. Your scans are not affected. "
        "Check your internet connection and try again in a moment.")
    assert "Hedy" not in en["license.server_unreachable"]


# --- promo licences (contract v1.6) --------------------------------------------------------

NOW = datetime(2026, 10, 4, 12, 0, tzinfo=timezone.utc)


def promo(**changes) -> dict:
    """A promo licence as a v1.6 server sends it: no Paddle fields."""
    return {**LICENSE, "kind": "promo", "plan": "promo", "period_end": None, "cancels_at": None,
            "grace_ends_at": None, "promo_ends_at": "2026-11-03T09:30:00Z", **changes}


def test_the_licence_kind_is_subscription_unless_the_server_says_promo():
    old = parse_license(dict(LICENSE))                       # a server before v1.6: no kind at all
    assert (old.kind, old.promo_ends_at) == ("subscription", None)
    assert parse_license({**LICENSE, "kind": "subscription"}).kind == "subscription"
    trial = parse_license(promo())
    assert (trial.kind, trial.plan, trial.promo_ends_at, trial.period_end) == (
        "promo", "promo", "2026-11-03T09:30:00Z", None)
    assert parse_license({**LICENSE, "kind": None}).kind == "subscription"
    assert parse_license({**LICENSE, "kind": "gift"}).kind == "gift"   # a kind from a newer server: kept, not renamed
    assert {"promo_ended", "key_expired"} <= license_client.ERROR_CODES


def test_the_notice_of_a_promo_licence():
    """Active: the trial and its end - the day, or day and time within 48
    hours. Ended: that it ended and when. Otherwise what any licence says."""
    def notice(**changes):
        return _notice(parse_license(promo(**changes)), NOW)

    assert notice() == {"message_key": "license.trial_active", "params": {"date": "2026-11-03T09:30:00Z"}}
    assert notice(promo_ends_at="2026-10-06T12:00:01Z")["message_key"] == "license.trial_active"       # 48 h + 1 s
    assert notice(promo_ends_at="2026-10-06T12:00:00Z") == {
        "message_key": "license.trial_active_soon", "params": {"datetime": "2026-10-06T12:00:00Z"}}    # 48 h exactly
    assert notice(promo_ends_at="2026-10-04T13:00:00Z")["message_key"] == "license.trial_active_soon"
    assert notice(status="inactive", promo_ends_at="2026-10-01T09:00:00Z") == {
        "message_key": "license.trial_ended", "params": {"date": "2026-10-01T09:00:00Z"}}
    # Inactive before its end (suspended by us) is not "ended", and not the subscription's sentence either.
    assert notice(status="inactive") == {"message_key": "license.trial_not_active", "params": {}}
    assert notice(status="inactive", promo_ends_at=None)["message_key"] == "license.trial_not_active"
    # A promo without an end date says nothing invented.
    assert notice(promo_ends_at=None) is None
    assert notice(promo_ends_at="soon") is None
    # A subscription is untouched by any of this, promo_ends_at or not.
    assert _notice(parse_license(dict(LICENSE)), NOW) is None
    assert _notice(parse_license({**LICENSE, "promo_ends_at": "2026-10-01T09:00:00Z", "status": "inactive"}),
                   NOW)["message_key"] == "license.inactive"


def test_the_view_of_a_promo_licence_and_the_unchanged_badge(server_url):
    save(LicenseState(DEVICE, TOKEN, "Desk", promo(), "2026-10-04T11:00:00+00:00"))
    client = TestClient(create_app(MockScanner()))
    view = client.get("/api/license").json()
    assert (view["kind"], view["promo_ends_at"], view["plan"], view["period_end"]) == (
        "promo", "2026-11-03T09:30:00Z", "promo", None)
    # The edition is the status's, as for a subscription: the same badge.
    assert (view["ai"], view["tier"], view["status"]) == (True, 2, "active")
    assert view["notice"]["message_key"] in ("license.trial_active", "license.trial_active_soon")
    subscription = dict(LICENSE)
    save(LicenseState(DEVICE, TOKEN, "Desk", subscription, "2026-10-04T11:00:00+00:00"))
    plain = TestClient(create_app(MockScanner())).get("/api/license").json()
    assert (plain["kind"], plain["promo_ends_at"]) == ("subscription", None)
    assert (plain["ai"], plain["tier"]) == (view["ai"], view["tier"])
    # After the end: like any inactive licence - Community Edition - and the trial's own sentence.
    save(LicenseState(DEVICE, TOKEN, "Desk", promo(status="inactive", promo_ends_at="2026-10-01T09:00:00Z"),
                            "2026-10-04T11:00:00+00:00"))
    ended = TestClient(create_app(MockScanner())).get("/api/license").json()
    assert (ended["ai"], ended["tier"]) == (False, 1)
    assert ended["notice"] == {"message_key": "license.trial_ended", "params": {"date": "2026-10-01T09:00:00Z"}}


@pytest.mark.parametrize("code, key", [("key_expired", "license.key_expired"), ("promo_ended", "license.trial_over")])
def test_activating_an_expired_or_ended_promo_key(api, licence_server, code, key):
    licence_server.answer("POST", "/v1/activations", 403, error(code))
    response = post(api, "/api/license/activate", {"key": KEY})
    assert response.status_code == 409
    body_ = response.json()
    assert body_["error"] == {"kind": "contract", "code": code, "message_key": key, "params": {}}
    assert body_["license"]["activated"] is False          # nothing stored: another key can be entered
    assert KEY not in response.text


# --- a new key on a licence that gives no AI --------------------------------------------------


def test_a_new_key_replaces_an_ended_trials_activation(server_url, licence_server):
    ended = promo(status="inactive", promo_ends_at="2026-10-01T09:00:00Z")
    save(LicenseState(DEVICE, TOKEN, "Desk", ended, "2026-10-05T09:00:00+00:00"))
    api = TestClient(create_app(MockScanner()))  # started on the stored (ended) activation
    assert api.get("/api/license").json()["ai"] is False
    licence_server.answer("POST", "/v1/activations", 200, body(device_token="n" * 64, license=LICENSE))

    response = post(api, "/api/license/activate", {"key": KEY})

    assert response.status_code == 200
    view = response.json()
    assert (view["ai"], view["status"], view["kind"]) == (True, "active", "subscription")
    stored = load().state
    assert stored.device_token == "n" * 64 and stored.device_id == DEVICE  # the same device, a new token
    assert stored.license["status"] == "active" and stored.device_label == "Desk"
    assert licence_server.last()["json"]["device_id"] == DEVICE  # contract 5.1: the same id, no extra slot


def test_a_failed_new_key_leaves_the_stored_licence_byte_for_byte(server_url, licence_server):
    ended = promo(status="inactive", promo_ends_at="2026-10-01T09:00:00Z")
    save(LicenseState(DEVICE, TOKEN, "Desk", ended, "2026-10-05T09:00:00+00:00"))
    api = TestClient(create_app(MockScanner()))
    before = state_path().read_bytes()
    licence_server.answer("POST", "/v1/activations", 403, error("invalid_license_key"))

    response = post(api, "/api/license/activate", {"key": KEY})

    assert response.status_code == 409  # the server said no (the contract error's status here)
    assert response.json()["error"]["message_key"] == "license.invalid_key"
    assert state_path().read_bytes() == before
    assert api.get("/api/license").json()["ai"] is False


# --- a sentence never shows a missing number -------------------------------------------------


def test_the_device_limit_sentence_without_a_list_has_no_number():
    from glimta.core.license_client import Activation

    with_list = error_view(ContractError("device_limit_reached", 403, activations=[
        Activation("d1", "Desk", "linux", "2026-10-01T00:00:00Z", "2026-10-05T00:00:00Z", False)]))
    assert (with_list["message_key"], with_list["params"]) == ("license.device_limit", {"count": 1})
    without = error_view(ContractError("device_limit_reached", 403))
    assert (without["message_key"], without["params"]) == ("license.device_limit_unknown", {})
    from glimta import i18n

    assert "{" not in i18n.t("license.device_limit_unknown") and "unknown" not in i18n.t("license.device_limit_unknown")


def test_rate_limited_and_past_due_without_their_value_lose_the_clause():
    from glimta import i18n

    with_wait = error_view(ContractError("rate_limited", 429, retry_after_s=90))
    assert (with_wait["message_key"], with_wait["params"]) == ("license.rate_limited", {"minutes": 2})
    without = error_view(ContractError("rate_limited", 429))
    assert (without["message_key"], without["params"]) == ("license.rate_limited_unknown", {})
    dated = _notice(parse_license({**LICENSE, "status": "past_due", "grace_ends_at": "2026-10-20T00:00:00Z"}))
    assert dated == {"message_key": "license.past_due", "params": {"date": "2026-10-20T00:00:00Z"}}
    undated = _notice(parse_license({**LICENSE, "status": "past_due", "grace_ends_at": None}))
    assert undated == {"message_key": "license.past_due_unknown", "params": {}}
    for key in ("license.rate_limited_unknown", "license.past_due_unknown"):
        text = i18n.t(key)
        assert "{" not in text and "unknown" not in text and "null" not in text, key
