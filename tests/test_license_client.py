"""The licence server client, against a real local HTTP server.

Real rather than a patched urlopen, for the reason tests/test_serve.py gives:
what is being tested is what goes over the socket - method, path, headers,
body - and how each way of failing is classified, and a stubbed opener would
prove only that the stub was called. The server answers with the shapes of
docs/client-server-contract.md v1.2; the `licence_server` fixture is shared with
tests/test_license_state.py.
"""

from __future__ import annotations

import json
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from glimta.core import license_client
from glimta.core.platform import PLATFORM
from glimta.core.license_client import (
    DEFAULT_SERVER_URL,
    Accepted,
    Activated,
    Activation,
    Activations,
    ContractError,
    HedyTurn,
    InsecureServerURL,
    License,
    LicenseClient,
    NetworkUnavailable,
    ServerUnreachable,
)

KEY = "GLM-ABCDE-FGHJK-MNPQR-STVWX"
TOKEN = "t" * 64
DEVICE = "037ff189-d343-4c76-9691-ca8809c0c34d"

LICENSE = {
    "status": "active",
    "plan": "monthly",
    "period_end": "2026-10-28T00:00:00Z",
    "cancels_at": None,
    "grace_ends_at": None,
    "credit": {"remaining_usd": "3.87", "remaining_pct": 96, "period_resets_at": "2026-10-28T00:00:00Z"},
    "daily": {"used": 3, "limit": 20, "resets_at": "2026-10-01T00:00:00Z"},
    "activations": {"used": 2, "limit": 3},
}

RECORD = {
    "device_id": DEVICE,
    "device_label": "Linux device",
    "platform": "linux",
    "activated_at": "2026-09-30",
    "last_seen_at": "2026-09-30",
}


def body(**fields) -> dict:
    return {**fields, "server_version": "abc1234"}


def error(code: str, **extra) -> dict:
    return body(error={"code": code, "message": f"{code} (for humans)"}, **extra)


@pytest.fixture(autouse=True)
def _no_proxy_from_the_environment(monkeypatch):
    """A proxy in the developer's environment would carry the suite's
    requests to 127.0.0.1 somewhere else. The proxy test sets its own."""
    for name in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)


class FakeServer:
    """What the fixture hands a test: the URL, the routes it answers and the
    requests it saw."""

    def __init__(self) -> None:
        # (method, path) -> (status, body, delay_s). A dict/list body is sent
        # as JSON; bytes as they are (text/html).
        self.routes: dict[tuple[str, str], tuple] = {}
        # (method, path) -> the Location header its answer carries (a redirect).
        self.locations: dict[tuple[str, str], str] = {}
        self.requests: list[dict] = []
        self.url = ""

    def answer(self, method: str, path: str, status: int, payload, delay: float = 0.0) -> None:
        self.routes[(method, path)] = (status, payload, delay)

    def answer_in_turn(self, method: str, path: str, *answers: tuple) -> None:
        """(status, payload) answers given one per request, in order; the
        last one repeats."""
        self.routes[(method, path)] = [(status, payload, 0.0) for status, payload in answers]

    def last(self) -> dict:
        return self.requests[-1]


@pytest.fixture()
def licence_server():
    fake = FakeServer()

    class Handler(BaseHTTPRequestHandler):
        def _serve(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            fake.requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "raw": raw,
                    "json": json.loads(raw) if raw else None,
                }
            )
            route = fake.routes.get((self.command, self.path), (404, error("invalid_request"), 0.0))
            if isinstance(route, list):
                route = route.pop(0) if len(route) > 1 else route[0]
            status, payload, delay = route
            if delay:
                time.sleep(delay)
            if isinstance(payload, (bytes, bytearray)):
                data, kind = bytes(payload), "text/html"
            else:
                data, kind = json.dumps(payload).encode(), "application/json"
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            if (self.command, self.path) in fake.locations:
                self.send_header("Location", fake.locations[(self.command, self.path)])
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PATCH = do_DELETE = _serve

        def do_CONNECT(self):
            # Only a proxy is asked this: record it and refuse the tunnel.
            fake.requests.append(
                {"method": "CONNECT", "path": self.path, "headers": dict(self.headers)}
            )
            self.send_response(502)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    # Not daemons, so that server_close() waits for them: a late answer to a
    # client that has given up ends in a traceback on stderr, and a thread
    # that writes one while the interpreter shuts down aborts it.
    server.daemon_threads = False
    accepting = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    accepting.start()
    fake.url = f"http://127.0.0.1:{server.server_address[1]}"
    yield fake
    server.shutdown()
    accepting.join()
    server.server_close()


@pytest.fixture()
def client(licence_server):
    return LicenseClient(base_url=licence_server.url, timeout=2)


def closed_port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


# --- requests: method, path, body, headers -----------------------------------

HEDY_BODY = {
    "payload_version": 4, "kind": "followup",
    "client": {"platform": "linux", "app_version": "0.1.0", "locale": "en"},
    "capabilities": {"capability_version": 1, "adapters": [], "tools": {}},
    "conversation": [{"role": "user", "text": "Why is network_1 slow?"}],
}
HEDY_ANSWER = {"summary": [{"text": "network_1 shares channel 6.", "label": "observed", "sources": []}],
               "observations": [], "recommendations": [],
               "uncertainties": [{"text": "x", "label": "general", "sources": ["wfa-1"]}]}
HEDY_OK = body(
    turn={"answer": HEDY_ANSWER},
    sources={"wfa-1": {"title": "Wi-Fi 6", "publisher": "Wi-Fi Alliance", "url": "https://example.org"}},
    prompt_version="0123456789ab",
    usage={"cost_usd": "0.012345"},
    credit={"remaining_usd": "4.987655", "remaining_pct": 99, "period_resets_at": "2026-10-28T00:00:00Z"},
    daily={"used": 1, "limit": 50, "resets_at": "2026-10-02T00:00:00Z"},
)

ENDPOINTS = [
    # (call, method, path, expected JSON body, bearer?)
    (lambda c: c.activate(KEY, DEVICE, "Linux device"), "POST", "/v1/activations",
     {"license_key": KEY, "device_id": DEVICE, "device_label": "Linux device", "platform": PLATFORM}, False),
    (lambda c: c.release(KEY, DEVICE), "POST", "/v1/activations/release",
     {"license_key": KEY, "device_id": DEVICE}, False),
    (lambda c: c.get_license(TOKEN), "GET", "/v1/license", None, True),
    (lambda c: c.list_activations(TOKEN), "GET", "/v1/activations", None, True),
    (lambda c: c.remove_activation(TOKEN, DEVICE), "DELETE", f"/v1/activations/{DEVICE}", None, True),
    (lambda c: c.rename_activation(TOKEN, DEVICE, "Desk"), "PATCH", f"/v1/activations/{DEVICE}",
     {"device_label": "Desk"}, True),
    (lambda c: c.resend_key("user@example.com"), "POST", "/v1/key/resend",
     {"email": "user@example.com"}, False),
    (lambda c: c.hedy_turn(TOKEN, HEDY_BODY), "POST", "/v1/hedy", HEDY_BODY, True),
]

ANSWERS = {
    "/v1/activations": body(device_token=TOKEN, license=LICENSE),
    "/v1/activations/release": body(activations=[RECORD]),
    "/v1/license": body(**LICENSE),
    f"/v1/activations/{DEVICE}": body(activations=[{**RECORD, "this_device": True}]),
    "/v1/key/resend": body(),
    "/v1/hedy": HEDY_OK,
}


@pytest.mark.parametrize("call, method, path, sent, bearer", ENDPOINTS,
                         ids=[e[2] + " " + e[1] for e in ENDPOINTS])
def test_each_endpoint_sends_what_the_contract_says(licence_server, client, call, method, path, sent, bearer):
    answer = ANSWERS[path]
    if (method, path) == ("GET", "/v1/activations"):
        answer = body(activations=[{**RECORD, "this_device": True}])
    if method == "PATCH":
        answer = body(**{**RECORD, "device_label": "Desk", "this_device": True})
    licence_server.answer(method, path, 202 if path == "/v1/key/resend" else 200, answer)

    call(client)

    seen = licence_server.last()
    assert (seen["method"], seen["path"]) == (method, path)
    assert seen["json"] == sent
    if sent is not None:
        assert seen["headers"]["content-type"] == "application/json"
    if bearer:
        assert seen["headers"]["authorization"] == f"Bearer {TOKEN}"
        # A Bearer call has no business carrying the key, in any part.
        assert KEY not in json.dumps(seen["headers"]) + seen["path"] + seen["raw"].decode()
    else:
        assert "authorization" not in seen["headers"]
    assert re.fullmatch(rf"glimta/\S+ \({PLATFORM}\)", seen["headers"]["user-agent"])
    assert seen["headers"]["user-agent"] == license_client.default_user_agent()


def test_results_are_dataclasses_with_the_contract_fields(licence_server, client):
    licence_server.answer("POST", "/v1/activations", 200, body(device_token=TOKEN, license=LICENSE))
    activated = client.activate(KEY, DEVICE, "Linux device")
    assert isinstance(activated, Activated)
    assert activated.device_token == TOKEN and activated.server_version == "abc1234"
    assert activated.license.status == "active" and activated.license.server_version is None
    assert activated.license.credit.remaining_usd == "3.87"
    assert activated.license.daily.limit == 20 and activated.license.activations.used == 2

    licence_server.answer("GET", "/v1/license", 200, body(**{**LICENSE, "plan": None, "period_end": None}))
    licence = client.get_license(TOKEN)
    assert isinstance(licence, License)
    # null stays unknown (5.3), never filled in
    assert licence.plan is None and licence.period_end is None
    assert licence.server_version == "abc1234"

    licence_server.answer("POST", "/v1/activations/release", 200, body(activations=[RECORD]))
    released = client.release(KEY, DEVICE)
    assert isinstance(released, Activations)
    assert released.activations == [Activation(DEVICE, "Linux device", "linux", "2026-09-30", "2026-09-30", None)]

    licence_server.answer("POST", "/v1/key/resend", 202, body())
    assert client.resend_key("user@example.com") == Accepted("abc1234")


@pytest.mark.parametrize("value, pct", [
    (96, 96), (0, 0), (100, 100), (None, None), (True, None), (96.5, None), ("96", None), (-1, None), (101, None),
])
def test_remaining_pct_is_an_integer_percentage_or_none(value, pct):
    """Contract v1.2: an integer 0..100, or null. Anything else is not a
    percentage to show."""
    from glimta.core.license_client import parse_license

    credit = {"remaining_usd": "3.87", "period_resets_at": "2026-10-28T00:00:00Z"}
    if value is not None:
        credit["remaining_pct"] = value
    assert parse_license({**LICENSE, "credit": credit}).credit.remaining_pct == pct


def test_a_device_id_cannot_add_a_path_segment(licence_server, client):
    licence_server.answer("DELETE", "/v1/activations/..%2Flicense", 200, body(activations=[]))
    client.remove_activation(TOKEN, "../license")
    assert licence_server.last()["path"] == "/v1/activations/..%2Flicense"


# --- User-Agent and base URL ---------------------------------------------------


def test_user_agent_with_an_uninstalled_version_says_unknown(monkeypatch, licence_server):
    """A source tree that was never installed reports "unknown"
    (glimta/version.py); the header says so rather than inventing a number."""
    monkeypatch.setattr(license_client, "version", lambda: "unknown")
    licence_server.answer("GET", "/v1/license", 200, body(**LICENSE))
    LicenseClient(base_url=licence_server.url).get_license(TOKEN)
    assert licence_server.last()["headers"]["user-agent"] == f"glimta/unknown ({PLATFORM})"


def test_base_url_comes_from_the_environment_else_the_default(monkeypatch):
    monkeypatch.delenv("GLIMTA_SERVER_URL", raising=False)
    assert LicenseClient().base_url == DEFAULT_SERVER_URL == "https://api.glimta.net"
    monkeypatch.setenv("GLIMTA_SERVER_URL", "https://staging.example.workers.dev/")
    assert LicenseClient().base_url == "https://staging.example.workers.dev"
    monkeypatch.setenv("GLIMTA_SERVER_URL", "")
    assert LicenseClient().base_url == DEFAULT_SERVER_URL


@pytest.mark.parametrize("url", [
    "http://api.glimta.net", "http://192.168.1.10:8787", "ftp://api.glimta.net", "api.glimta.net",
])
def test_plain_http_to_another_host_is_refused_before_any_connection(monkeypatch, url):
    def no_connection(*args, **kwargs):
        raise AssertionError("a connection was attempted")

    monkeypatch.setattr(socket, "create_connection", no_connection)
    with pytest.raises(InsecureServerURL):
        LicenseClient(base_url=url)
    monkeypatch.setenv("GLIMTA_SERVER_URL", url)
    with pytest.raises(InsecureServerURL):
        LicenseClient()


@pytest.mark.parametrize("url", ["http://127.0.0.1:8787", "http://localhost:1", "http://[::1]:8787", "https://x.example"])
def test_https_and_this_machine_over_http_are_accepted(url):
    LicenseClient(base_url=url)


# --- contract errors -----------------------------------------------------------


def test_device_limit_reached_carries_the_activations(licence_server, client):
    licence_server.answer("POST", "/v1/activations", 409,
                          error("device_limit_reached", activations=[RECORD, {**RECORD, "device_id": "x"}]))
    with pytest.raises(ContractError) as caught:
        client.activate(KEY, DEVICE, "Linux device")
    assert caught.value.code == "device_limit_reached" and caught.value.http_status == 409
    assert [a.device_id for a in caught.value.activations] == [DEVICE, "x"]
    assert caught.value.activations[0].this_device is None


def test_rate_limited_carries_retry_after(licence_server, client):
    licence_server.answer("POST", "/v1/activations", 429, error("rate_limited", retry_after_s=42))
    with pytest.raises(ContractError) as caught:
        client.activate(KEY, DEVICE, "Linux device")
    assert (caught.value.code, caught.value.retry_after_s) == ("rate_limited", 42)


@pytest.mark.parametrize("status, code, call", [
    (404, "invalid_license_key", lambda c: c.activate(KEY, DEVICE, "Linux device")),
    (401, "unauthorized", lambda c: c.get_license(TOKEN)),
    (426, "unsupported_client", lambda c: c.get_license(TOKEN)),
    (500, "server_error", lambda c: c.get_license(TOKEN)),
])
def test_contract_errors_come_back_with_their_code(licence_server, client, status, code, call):
    path = "/v1/activations" if code == "invalid_license_key" else "/v1/license"
    method = "POST" if code == "invalid_license_key" else "GET"
    licence_server.answer(method, path, status, error(code))
    with pytest.raises(ContractError) as caught:
        call(client)
    assert (caught.value.code, caught.value.http_status) == (code, status)
    assert caught.value.server_version == "abc1234"
    assert caught.value.retry_after_s is None and caught.value.activations is None


# --- L7: the three failure classes -----------------------------------------------


def test_a_name_that_does_not_exist_is_our_side():
    """.invalid never exists: the resolver answers "no such name" (EAI_NONAME
    here), so the user's network works and the name is ours to fix."""
    client = LicenseClient(base_url="https://licence.glimta.invalid", timeout=5)
    with pytest.raises(ServerUnreachable) as caught:
        client.get_license(TOKEN)
    assert caught.value.kind == "server_unreachable"
    assert caught.value.reason == "name_not_found"


def fake_resolver(monkeypatch, code: int) -> None:
    def resolve(*args, **kwargs):
        raise socket.gaierror(code, f"fake resolver says {code}")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)


@pytest.mark.parametrize("code, kind, reason", [
    (socket.EAI_AGAIN, "network_unavailable", "name_resolution"),  # no resolver reachable: offline
    (socket.EAI_FAIL, "network_unavailable", "name_resolution"),
    (socket.EAI_NONAME, "server_unreachable", "name_not_found"),
    (getattr(socket, "EAI_NODATA", socket.EAI_NONAME), "server_unreachable", "name_not_found"),
    (-99, "network_unavailable", "name_resolution"),  # unknown: the conservative reading
])
def test_who_is_at_fault_for_a_name_resolution_failure(monkeypatch, code, kind, reason):
    fake_resolver(monkeypatch, code)
    with pytest.raises((NetworkUnavailable, ServerUnreachable)) as caught:
        LicenseClient(base_url="https://api.glimta.net", timeout=5).get_license(TOKEN)
    assert (caught.value.kind, caught.value.reason) == (kind, reason)
    assert f"gaierror {code}" in caught.value.detail  # the code, for diagnosis


def test_no_route_is_the_network(monkeypatch):
    import errno

    def unreachable(*args, **kwargs):
        raise OSError(errno.ENETUNREACH, "Network is unreachable")

    monkeypatch.setattr(socket, "create_connection", unreachable)
    with pytest.raises(NetworkUnavailable) as caught:
        LicenseClient(base_url="http://127.0.0.1:1").get_license(TOKEN)
    assert caught.value.reason == "no_route"


def test_a_closed_port_is_the_server():
    client = LicenseClient(base_url=f"http://127.0.0.1:{closed_port()}", timeout=2)
    with pytest.raises(ServerUnreachable) as caught:
        client.get_license(TOKEN)
    if sys.platform == "win32":
        # Windows retries a refused loopback connect for about two seconds
        # before it reports the refusal, so with this timeout the client
        # sees "timeout" there. Either way it is the server's side.
        assert caught.value.kind == "server_unreachable" and caught.value.reason in ("refused", "timeout")
    else:
        assert caught.value.kind == "server_unreachable" and caught.value.reason == "refused"


def test_a_server_slower_than_the_timeout_is_the_server(licence_server):
    licence_server.answer("GET", "/v1/license", 200, body(**LICENSE), delay=1.0)
    client = LicenseClient(base_url=licence_server.url, timeout=0.2)
    started = time.monotonic()
    with pytest.raises(ServerUnreachable) as caught:
        client.get_license(TOKEN)
    assert caught.value.reason == "timeout"
    assert time.monotonic() - started < 0.9


def test_a_502_html_page_is_the_server(licence_server, client):
    licence_server.answer("GET", "/v1/license", 502, b"<html><body>Bad gateway</body></html>")
    with pytest.raises(ServerUnreachable) as caught:
        client.get_license(TOKEN)
    assert (caught.value.reason, caught.value.http_status) == ("unexpected_response", 502)


def test_a_200_that_is_not_the_contract_is_the_server(licence_server, client):
    """A captive portal answers 200 with its own page."""
    licence_server.answer("GET", "/v1/license", 200, b"<html>Log in to Hotel WiFi</html>")
    with pytest.raises(ServerUnreachable) as caught:
        client.get_license(TOKEN)
    assert caught.value.reason == "unexpected_response"


def test_a_redirect_is_not_followed(licence_server, client):
    """Following it would send the Authorization header to its target."""
    licence_server.answer("GET", "/v1/license", 302, b"")
    with pytest.raises(ServerUnreachable) as caught:
        client.get_license(TOKEN)
    assert (caught.value.reason, caught.value.http_status) == ("unexpected_response", 302)
    assert len(licence_server.requests) == 1


@pytest.fixture()
def other_host():
    """A second server, on another host name and port: where a redirect
    points. It answers 200 with a licence-shaped body, so a client that
    followed would look as if it had succeeded - and records what it saw."""
    seen: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def _serve(self):
            length = int(self.headers.get("Content-Length") or 0)
            seen.append({"method": self.command, "path": self.path,
                         "headers": {k.lower(): v for k, v in self.headers.items()},
                         "raw": self.rfile.read(length) if length else b""})
            data = json.dumps(body(**LICENSE)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PATCH = do_DELETE = _serve

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    # "localhost", not 127.0.0.1: another host name as well as another port.
    yield f"http://localhost:{server.server_address[1]}", seen
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_with_a_location_is_refused_and_its_target_hears_nothing(licence_server, client, other_host,
                                                                         status):
    """The redirect as a real server sends it, with a Location: urllib asks
    _NoRedirect.redirect_request, which says no. (The test above sends no
    Location, so urllib never asks.) Nothing reaches the other host - no
    request at all, so no token and no key - and the failure is the one for
    an answer that is not our server's: unexpected_response, with the code."""
    target, seen = other_host
    licence_server.answer("GET", "/v1/license", status, b"")
    licence_server.locations[("GET", "/v1/license")] = target + "/v1/license"
    with pytest.raises(ServerUnreachable) as caught:
        client.get_license(TOKEN)
    assert (caught.value.reason, caught.value.http_status) == ("unexpected_response", status)
    assert seen == []
    assert len(licence_server.requests) == 1

    # and a request that carries the licence key in its body
    licence_server.answer("POST", "/v1/activations", status, b"")
    licence_server.locations[("POST", "/v1/activations")] = target + "/v1/activations"
    with pytest.raises(ServerUnreachable) as caught:
        client.activate(KEY, DEVICE, "Desk")
    assert (caught.value.reason, caught.value.http_status) == ("unexpected_response", status)
    assert seen == []
    assert len(licence_server.requests) == 2


# --- proxy ---------------------------------------------------------------------


def test_the_environment_proxy_is_used(monkeypatch, licence_server):
    """With https_proxy pointing at the fixture, a request to a host that does
    not even resolve reaches the fixture as a CONNECT: the client went through
    the proxy rather than to the host. Without the proxy this would be a
    NetworkUnavailable and the fixture would see nothing."""
    monkeypatch.setenv("https_proxy", licence_server.url)
    monkeypatch.setenv("HTTPS_PROXY", licence_server.url)
    client = LicenseClient(base_url="https://licence.glimta.invalid", timeout=2)
    with pytest.raises(ServerUnreachable):
        client.get_license(TOKEN)
    assert [(r["method"], r["path"]) for r in licence_server.requests] == [
        ("CONNECT", "licence.glimta.invalid:443")
    ]


# --- 5.7 POST /v1/hedy ---------------------------------------------------------------


def test_a_hedy_turn_is_parsed(licence_server, client):
    licence_server.answer("POST", "/v1/hedy", 200, HEDY_OK)
    result = client.hedy_turn(TOKEN, HEDY_BODY)
    assert result == HedyTurn(
        turn={"answer": HEDY_ANSWER},
        sources=HEDY_OK["sources"],
        prompt_version="0123456789ab",
        cost_usd="0.012345",
        credit=HEDY_OK["credit"],
        daily=HEDY_OK["daily"],
        server_version="abc1234",
    )
    seen = licence_server.last()
    assert seen["raw"] == json.dumps(HEDY_BODY).encode("utf-8")  # sent as it is


@pytest.mark.parametrize("turn", [
    {"tool_request": {"id": "r1", "tool": "new_measurement", "reason": "x",
                      "params": {"mode": "single", "instruction": None}}},
    {"declined": {"category": None}},
])
def test_tool_requests_and_declines_are_turns_too(licence_server, client, turn):
    licence_server.answer("POST", "/v1/hedy", 200, body(turn=turn, sources={}, prompt_version="0123456789ab",
                                                        usage={"cost_usd": "0.000000"}))
    result = client.hedy_turn(TOKEN, HEDY_BODY)
    assert result.turn == turn and result.credit is None and result.daily is None


@pytest.mark.parametrize("bad", [
    body(),
    body(turn=None),
    body(turn={}),
    body(turn={"answer": HEDY_ANSWER, "declined": {"category": None}}),
    body(turn={"monologue": {}}),
    body(turn={"answer": "free text"}),
])
def test_a_200_without_one_hedy_turn_is_unexpected(licence_server, client, bad):
    licence_server.answer("POST", "/v1/hedy", 200, bad)
    with pytest.raises(ServerUnreachable) as caught:
        client.hedy_turn(TOKEN, HEDY_BODY)
    assert caught.value.reason == "unexpected_response"


def test_odd_extras_are_unknown_not_guessed(licence_server, client):
    licence_server.answer("POST", "/v1/hedy", 200, body(
        turn={"answer": HEDY_ANSWER}, sources={"a": {"title": "A"}, "b": "not an object"},
        prompt_version=7, usage={"cost_usd": 0.01}, credit="lots", daily=[1]))
    result = client.hedy_turn(TOKEN, HEDY_BODY)
    assert result.sources == {"a": {"title": "A"}}
    assert (result.prompt_version, result.cost_usd, result.credit, result.daily) == (None, None, None, None)


CREDIT = {"remaining_usd": "0.000000", "remaining_pct": 0, "period_resets_at": "2026-10-28T00:00:00Z"}


@pytest.mark.parametrize("status, code, extra", [
    (402, "credit_exhausted", {"credit": CREDIT}),
    (429, "daily_limit_reached", {}),
    (413, "payload_too_large", {}),
    (503, "upstream_unavailable", {}),
    (400, "invalid_request", {}),
    (500, "server_error", {}),
    (401, "unauthorized", {}),
    (403, "license_inactive", {}),
])
def test_hedy_errors_are_contract_errors(licence_server, client, status, code, extra):
    licence_server.answer("POST", "/v1/hedy", status, error(code, **extra))
    with pytest.raises(ContractError) as caught:
        client.hedy_turn(TOKEN, HEDY_BODY)
    assert (caught.value.code, caught.value.http_status) == (code, status)
    assert caught.value.credit == (CREDIT if code == "credit_exhausted" else None)
    assert caught.value.server_version == "abc1234"


def test_a_slow_answer_within_the_hedy_timeout(licence_server):
    """The long timeout is this call's own: the same client, the same delay,
    a licence call times out and the Hedy turn does not."""
    client = LicenseClient(base_url=licence_server.url, timeout=0.3)
    licence_server.answer("POST", "/v1/hedy", 200, HEDY_OK, delay=0.8)
    licence_server.answer("GET", "/v1/license", 200, body(**LICENSE), delay=0.8)
    assert client.hedy_turn(TOKEN, HEDY_BODY, timeout=5).prompt_version == "0123456789ab"
    with pytest.raises(ServerUnreachable) as caught:
        client.get_license(TOKEN)
    assert caught.value.reason == "timeout"
    assert client.timeout == 0.3


def test_the_hedy_timeout_still_ends(licence_server):
    client = LicenseClient(base_url=licence_server.url, timeout=5)
    licence_server.answer("POST", "/v1/hedy", 200, HEDY_OK, delay=0.8)
    with pytest.raises(ServerUnreachable) as caught:
        client.hedy_turn(TOKEN, HEDY_BODY, timeout=0.2)
    assert caught.value.reason == "timeout"


def test_the_default_hedy_timeout_is_150_seconds():
    import inspect

    assert license_client.HEDY_TIMEOUT_S == 150
    assert inspect.signature(LicenseClient.hedy_turn).parameters["timeout"].default == 150


# --- B5e: only our server's JSON errors are contract errors -------------------------------


@pytest.mark.parametrize("path, method, status, payload", [
    ("/v1/hedy", "POST", 503, b"<html><body>Error 1016: Origin DNS error</body></html>"),
    ("/v1/hedy", "POST", 503, {"error": {"code": "upstream_unavailable", "message": "x"}}),  # no server_version
    ("/v1/hedy", "POST", 401, b"<html>Unauthorized</html>"),
    ("/v1/hedy", "POST", 401, {"error": {"code": "unauthorized"}}),  # no server_version
    ("/v1/hedy", "POST", 502, b""),
    ("/v1/license", "GET", 503, {"error": "upstream down"}),  # error is not an object
    ("/v1/license", "GET", 302, b""),
])
def test_anything_but_our_json_error_is_an_unexpected_response(licence_server, client, path, method, status, payload):
    licence_server.answer(method, path, status, payload)
    with pytest.raises(ServerUnreachable) as caught:
        if path == "/v1/hedy":
            client.hedy_turn(TOKEN, HEDY_BODY)
        else:
            client.get_license(TOKEN)
    assert (caught.value.reason, caught.value.http_status) == ("unexpected_response", status)


def test_our_json_error_with_its_server_version_is_a_contract_error(licence_server, client):
    licence_server.answer("POST", "/v1/hedy", 503, error("upstream_unavailable"))
    with pytest.raises(ContractError) as caught:
        client.hedy_turn(TOKEN, HEDY_BODY)
    assert caught.value.code == "upstream_unavailable" and caught.value.server_version == "abc1234"
