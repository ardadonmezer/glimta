"""API and state-changing requests from other websites are refused (403, L11).

The Host check cannot see these: a cross-site form POST to 127.0.0.1 carries
the right Host. What the browser adds - Sec-Fetch-Site, Origin - says where
the request came from. Since the audit (2026-10-07) a GET under /api/ is
checked too: an image tag on any site could start a root scan."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from glimta.web.cross_site import cross_site

REFUSED_TEXT = "This request came from another website and was refused."
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
JSON = {"Content-Type": "application/json"}
OWN = "http://127.0.0.1"  # TestClient speaks as Host: 127.0.0.1 (tests/conftest.py)


@pytest.fixture()
def api():
    return TestClient(create_app(MockScanner()))


@pytest.mark.parametrize("path", ["/api/walktests/stop", "/api/license/deactivate"])
@pytest.mark.parametrize("headers", [
    {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "same-site"},
    {"Origin": "http://evil.example"},
    {"Origin": "null"},
    {"Origin": "http://127.0.0.1:9999"},  # another port is another application
    {"Origin": "https://127.0.0.1"},
    {"Sec-Fetch-Site": "same-origin", "Origin": "http://evil.example"},
], ids=["sfs-cross-site", "sfs-same-site", "origin-evil", "origin-null", "origin-other-port",
        "origin-https", "sfs-same-origin-but-origin-evil"])
def test_a_cross_site_form_post_is_refused(api, path, headers):
    response = api.post(path, content="x=1", headers={**FORM, **headers})
    assert response.status_code == 403
    assert response.json() == {"error": REFUSED_TEXT}


@pytest.mark.parametrize("headers", [
    {},  # curl, the desktop's and serve's own probes
    {"Sec-Fetch-Site": "same-origin", "Origin": OWN},  # the page's own fetch
    {"Origin": OWN},  # a browser without Sec-Fetch-*
    {"Sec-Fetch-Site": "none"},  # typed into the address bar
    {"Sec-Fetch-Site": "same-origin"},
], ids=["no-headers", "same-origin", "origin-only", "sfs-none", "sfs-only"])
def test_the_page_itself_and_non_browsers_pass(api, headers):
    response = api.post("/api/license/deactivate", content="{}", headers={**JSON, **headers})
    assert response.status_code != 403
    assert response.json()["error"]["kind"] == "not_activated"  # it reached the route


def test_the_origin_is_compared_with_the_request_s_own_host(api):
    response = api.post("/api/license/refresh", content="{}",
                        headers={**JSON, "Host": "127.0.0.1:8765", "Origin": "http://127.0.0.1:8765"})
    assert response.status_code == 200
    response = api.post("/api/license/refresh", content="{}",
                        headers={**JSON, "Host": "127.0.0.1:8765", "Origin": "http://localhost:8765"})
    assert response.status_code == 403


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_every_state_changing_method_is_checked(api, method):
    response = api.request(method, "/api/license/activations/x", content="{}",
                           headers={**JSON, "Sec-Fetch-Site": "cross-site"})
    assert response.status_code == 403


@pytest.mark.parametrize("path", ["/", "/license", "/hedy", "/history"])
def test_a_page_is_never_refused(api, path):
    """A link to Glimta on another site (a navigation) has to work."""
    response = api.get(path, headers={"Sec-Fetch-Site": "cross-site", "Origin": "http://evil.example"})
    assert response.status_code == 200
    assert api.head(path, headers={"Sec-Fetch-Site": "cross-site"}).status_code != 403


@pytest.mark.parametrize("fetch_site", ["cross-site", "same-site"])
@pytest.mark.parametrize("path", ["/api/scan", "/api/license", "/api/interfaces"])
def test_an_api_get_from_another_site_is_refused(api, path, fetch_site):
    """<img src="http://127.0.0.1:8765/api/scan"> on any site: the browser
    sends Sec-Fetch-Site: cross-site and no Origin. Refused before the
    route - /api/scan would otherwise run a scan."""
    response = api.get(path, headers={"Sec-Fetch-Site": fetch_site})
    assert response.status_code == 403
    assert response.json() == {"error": REFUSED_TEXT}
    assert api.head(path, headers={"Sec-Fetch-Site": fetch_site}).status_code == 403


@pytest.mark.parametrize("headers", [
    {},  # curl, the desktop's and serve's own probes, a test client
    {"Sec-Fetch-Site": "same-origin"},  # the page's own fetch
    {"Sec-Fetch-Site": "none"},  # typed into the address bar
], ids=["no-headers", "same-origin", "sfs-none"])
def test_an_api_get_from_the_page_itself_or_no_browser_passes(api, headers):
    response = api.get("/api/scan", headers=headers)
    assert response.status_code == 200
    assert "networks" in response.json()


def test_the_rule_itself():
    assert cross_site("POST", "/api/x", {b"origin": b"http://evil.example", b"host": b"127.0.0.1"})
    assert cross_site("POST", "/", {b"origin": b"http://evil.example", b"host": b"127.0.0.1"})
    assert not cross_site("POST", "/api/x", {b"host": b"127.0.0.1"})
    assert cross_site("GET", "/api/scan", {b"sec-fetch-site": b"cross-site"})
    assert cross_site("HEAD", "/api/scan", {b"sec-fetch-site": b"same-site"})
    assert not cross_site("GET", "/api/scan", {b"sec-fetch-site": b"same-origin"})
    assert not cross_site("GET", "/api/scan", {})
    # A GET does not carry Origin in a browser; one that does is not refused on it.
    assert not cross_site("GET", "/api/scan", {b"origin": b"http://evil.example", b"host": b"127.0.0.1"})
    assert not cross_site("GET", "/", {b"sec-fetch-site": b"cross-site"})
    assert not cross_site("GET", "/history", {b"sec-fetch-site": b"cross-site"})
    assert not cross_site("OPTIONS", "/", {b"sec-fetch-site": b"cross-site"})
