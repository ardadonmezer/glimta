"""What the local API reads of a request (glimta.web.request_body): no body
over the limit, no JSON nested without end, no 500 - each route's own answer
to a body it cannot read. And the lengths of the texts that are stored."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.web import app as web_app
from glimta.web import license_api, request_body
from glimta.web.app import create_app
from glimta.web.hedy_service import TEXT_MAX

JSON = {"Content-Type": "application/json"}
HALF = "\\ud8" + "00"
NESTED = b'{"action":' + b"[" * 900 + b"]" * 900 + b"}"
OPEN = b"[" * 100_000
#: method, path, a readable body the route understands.
ROUTES = [
    ("POST", "/api/autoscan", {"action": "x"}), ("POST", "/api/sites", {"action": "x"}),
    ("POST", "/api/sites/rename", {}), ("POST", "/api/snapshots", {"action": "x"}),
    ("POST", "/api/snapshots/area/rename", {}), ("POST", "/api/snapshots/run", {"action": "x"}),
    ("POST", "/api/walktests/run", {}), ("POST", "/api/authorize", {"action": "x"}),
    ("POST", "/api/license/activate", {}), ("POST", "/api/license/release", {}),
    ("POST", "/api/license/resend", {}), ("PATCH", "/api/license/activations/x", {}),
    ("POST", "/api/hedy/turn", {}), ("POST", "/api/hedy/preview", {}), ("POST", "/api/hedy/approve", {}),
    ("POST", "/api/hedy/decline", {}), ("POST", "/api/hedy/cancel", {}), ("POST", "/api/hedy/resend", {}),
    ("PATCH", "/api/hedy/conversations/x", {}), ("DELETE", "/api/hedy/conversations/x", {}),
]
IDS = [f"{method} {path}" for method, path, _ in ROUTES]


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as c:
        yield c


def _said(response) -> tuple:
    """The status and the answer without what quotes the request."""
    body = response.json()
    if isinstance(body.get("detail"), list):
        body = [entry["type"] for entry in body["detail"]]
    return response.status_code, json.dumps(body)


@pytest.mark.parametrize("method, path, _good", ROUTES, ids=IDS)
def test_a_body_that_cannot_be_used_gets_the_answer_to_one_that_is_not_json(client, method, path, _good):
    expected = _said(client.request(method, path, content=b"{", headers=JSON))
    assert 400 <= expected[0] < 500
    for body in (OPEN, NESTED, b'{"action": "%s"}' % HALF.encode(),
                 b'{"action": "%s"}' % (b"x" * request_body.BODY_MAX_BYTES)):
        assert _said(client.request(method, path, content=body, headers=JSON)) == expected


def test_a_chunked_body_is_counted_while_it_is_read(client):
    given = []

    def chunks():
        for _ in range(100):
            given.append(1)
            yield b" " * 65536

    response = client.post("/api/sites", content=chunks(), headers=JSON)
    assert response.status_code == 422


def test_a_body_is_not_read_past_the_limit():
    """The middleware alone: how much of an endless body it asks for."""
    import asyncio
    asked, seen = [], []

    async def app(_scope, receive, _send):
        seen.append(await receive())

    async def receive():
        asked.append(1)
        return {"type": "http.request", "body": b" " * 65536, "more_body": True}

    scope = {"type": "http", "method": "POST", "path": "/api/sites", "headers": []}
    asyncio.run(request_body.RequestBodies(app)(scope, receive, None))
    assert len(asked) == request_body.BODY_MAX_BYTES // 65536 + 1
    assert seen == [{"type": "http.request", "body": request_body.UNREADABLE, "more_body": False}]
    asked.clear()
    scope["headers"] = [(b"content-length", b"99999999")]
    asyncio.run(request_body.RequestBodies(app)(scope, receive, None))
    assert asked == []


def test_an_ordinary_body_reaches_the_route_as_it_was(client):
    name = "Küche " + "x" * 60
    created = client.post("/api/sites", json={"action": "create_site", "name": name, "description": "d" * 1000})
    assert created.status_code == 200
    assert (created.json()["site_name"], len(created.json()["description"])) == (name, 1000)


def test_a_command_without_a_body_is_not_concerned(client):
    for body in (b"", b"[" * 5000, b"x" * (request_body.BODY_MAX_BYTES + 1)):
        assert client.post("/api/walktests/stop", content=body).status_code == \
            client.post("/api/walktests/stop").status_code


def test_the_import_keeps_its_own_limit(client):
    scan = json.dumps(MockScanner().scan().to_dict()).encode()
    big = scan + b" " * (2 * request_body.BODY_MAX_BYTES)
    assert client.post("/api/history/import", content=big).status_code == 200


@pytest.mark.parametrize("extra", ['"x": "%s"' % HALF, '"x": ' + "[" * 900 + "]" * 900], ids=["half", "nested"])
def test_another_device_s_deletion_is_not_carried_past_the_check(extra):
    """The local-only rule and the route read the same bytes: a body one of
    them could read and the other not would be a way around the rule."""
    app = create_app(MockScanner())
    with TestClient(app) as here:
        site = here.post("/api/sites", json={"action": "create_site", "name": "Kept"}).json()["site_id"]
        body = '{"action": "delete_site", "site_id": "%s", %s}' % (site, extra)
        there = TestClient(app, client=("192.168.1.10", 5000))
        assert there.post("/api/sites", content=body, headers=JSON).status_code in (403, 422)
        assert site in [s["site_id"] for s in here.get("/api/sites").json()["sites"]]


# --- the lengths of what is stored ------------------------------------------


def test_a_description_over_the_limit_is_refused_and_nothing_is_made(client):
    body = {"action": "create_site", "name": "Attic", "description": "d" * (web_app.MAX_DESCRIPTION_LENGTH + 1)}
    answer = client.post("/api/sites", json=body)
    assert (answer.status_code, answer.json()["error"]) == (400, "That site request could not be completed.")
    assert "Attic" not in client.get("/api/sites").text


def test_the_fields_of_the_page_stop_at_the_limits_of_the_api():
    page = Path(web_app.__file__).with_name("static").joinpath("index.html").read_text(encoding="utf-8")
    limits = {found.group(1): int(found.group(2)) for found in
              re.finditer(r'<(?:input|textarea)[^>]*\bid="([^"]+)"[^>]*\bmaxlength="(\d+)"', page)}
    typed = {found.group(1) for found in
             re.finditer(r'<(?:input type="(?:text|email)"|textarea)[^>]*\bid="([^"]+)"', page)}
    assert limits["hedy-text"] == TEXT_MAX
    # The key is picked out of whatever is pasted (licenseKeyChanged): cutting
    # the text could cut the key.
    assert typed - set(limits) == {"license-key"}
    assert limits["license-email"] == license_api._FIELD_MAX["email"]
    assert limits["license-device-name"] == license_api._FIELD_MAX["label"]
    assert {limits[name] for name in limits if name.endswith(("-site-name", "-area-name"))} == {
        web_app.MAX_NAME_LENGTH}
