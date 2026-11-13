"""Requests addressed to anything but this machine are refused (421).

The DNS-rebinding case: a page on evil.example re-points its own name at
127.0.0.1 and calls the local API. The browser sends ``Host: evil.example``;
the server must not answer - pages or API, reading or changing."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from glimta.web.host_check import LocalHostOnly, allowed_names, host_name

JSON = {"Content-Type": "application/json"}


@pytest.fixture()
def api():
    return TestClient(create_app(MockScanner()))


# L10: names are refused (DNS rebinding needs one), IP literals are not.
REFUSED = ["evil.example", "evil.example:8765", "127.0.0.1.evil.example", "localhost.evil.example:80",
           "localhost.", "localhost.:8765", "1.2.3.4.nip.io", "evil1", "printer-2:8765", "rebind.evil.example.9",
           "localhost:", "localhost:80:80", "[::1", "::1", "[evil.example]", "192.168.1.300", "01.2.3.4", ""]
ALLOWED = ["127.0.0.1", "127.0.0.1:8765", "localhost", "LOCALHOST:8765", "[::1]", "[::1]:8765",
           "192.168.1.10:8765", "10.0.0.2", "0.0.0.0:8765", "127.0.0.2", "[fe80::1]", "[fe80::1]:8765", "[::2]:8765"]


@pytest.mark.parametrize("host", REFUSED)
@pytest.mark.parametrize("method, path", [
    ("GET", "/"), ("GET", "/license"), ("GET", "/hedy"), ("GET", "/api/license"), ("GET", "/api/interfaces"),
    ("POST", "/api/license/refresh"), ("POST", "/api/license/activate"), ("POST", "/api/license/deactivate"),
])
def test_another_host_is_refused(api, host, method, path):
    response = api.request(method, path, content="{}", headers={**JSON, "Host": host})
    assert response.status_code == 421
    assert response.json() == {"error": "This server only answers requests addressed to this computer."}


@pytest.mark.parametrize("host", ALLOWED)
def test_this_machine_is_answered(api, host):
    assert api.get("/", headers={"Host": host}).status_code == 200
    assert api.get("/api/license", headers={"Host": host}).status_code == 200
    assert api.post("/api/license/refresh", content="{}", headers={**JSON, "Host": host}).status_code == 200


def test_localhost_with_a_trailing_dot_is_a_different_name():
    """The fully qualified spelling is refused: names match exactly, and
    nothing legitimate sends it."""
    assert host_name("localhost.") == "localhost."
    assert "localhost." not in allowed_names()


def test_the_default_test_client_speaks_as_this_machine(api):
    """tests/conftest.py swaps TestClient's "testserver" for 127.0.0.1; the
    product does not learn a test-only name."""
    assert "testserver" not in allowed_names()
    assert api.get("/").status_code == 200


def test_the_host_the_server_was_told_to_use_is_answered_too():
    exposed = TestClient(create_app(MockScanner(), host="192.168.1.10"))
    assert exposed.get("/", headers={"Host": "192.168.1.10:8765"}).status_code == 200
    assert exposed.get("/", headers={"Host": "evil.example"}).status_code == 421
    named = TestClient(create_app(MockScanner(), host="glimta-box.lan"))
    assert named.get("/", headers={"Host": "glimta-box.lan:8765"}).status_code == 200
    assert named.get("/", headers={"Host": "other-box.lan:8765"}).status_code == 421
    v6 = TestClient(create_app(MockScanner(), host="fd00::10"))
    assert v6.get("/", headers={"Host": "[fd00::10]:8765"}).status_code == 200


def test_a_request_without_a_host_is_refused():
    import asyncio

    sent = []

    async def app(scope, receive, send):
        raise AssertionError("reached the app")

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b""}

    scope = {"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b""}
    asyncio.run(LocalHostOnly(app)(scope, receive, send))
    assert sent[0]["status"] == 421


@pytest.mark.parametrize("value, name", [
    ("127.0.0.1:8765", "127.0.0.1"), ("[::1]:1", "[::1]"), ("Localhost", "localhost"),
    ("a:b", None), ("[::1]x", None), ("", None),
])
def test_host_name(value, name):
    assert host_name(value) == name


def test_no_cors_headers_anywhere(api):
    response = api.get("/api/license", headers={"Origin": "https://evil.example"})
    assert not any(k.lower().startswith("access-control-") for k in response.headers)
