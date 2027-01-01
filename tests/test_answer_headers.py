"""What every answer of the local server carries (glimta.web.answer_headers),
and a Live page that another website opened: it waits for its Rescan button."""

from __future__ import annotations

import html
import http.server
import re
import threading
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient

from browser_run import launch
from glimta import i18n
from glimta.core.scanner.mock import MockScanner
from glimta.web import app as app_module
from glimta.web.answer_headers import HEADERS
from glimta.web.app import create_app
from glimta.web.cross_site import opened_by_another_site
from test_license_page import serving


def _headers(response) -> dict:
    return {name: response.headers.get(name) for name in HEADERS}


PAGES = ("/", "/?client=desktop", "/history", "/snapshots", "/walktests", "/hedy", "/license")


@pytest.mark.parametrize("path", [*PAGES, "/favicon.ico", "/openapi.json", "/api/interfaces", "/api/history",
                                  "/api/scan", "/no-such-page"])
def test_every_answer_carries_the_headers(path):
    with TestClient(create_app(MockScanner())) as client:
        assert _headers(client.get(path)) == HEADERS
        assert _headers(client.head(path)) == HEADERS


def test_a_refusal_carries_them_too():
    with TestClient(create_app(MockScanner())) as client:
        host = client.get("/", headers={"Host": "somewhere.example"})
        site = client.get("/api/scan", headers={"Sec-Fetch-Site": "cross-site"})
        body = client.post("/api/sites", content="{bad", headers={"Content-Type": "application/json"})
    assert (host.status_code, site.status_code, body.status_code) == (421, 403, 422)
    assert [_headers(answer) for answer in (host, site, body)] == [HEADERS] * 3


def test_an_exception_nothing_handles_carries_them_too():
    app = create_app(MockScanner())

    @app.get("/api/fails")
    def fails():
        raise RuntimeError("for this test")

    with TestClient(app, raise_server_exceptions=False) as client:
        answer = client.get("/api/fails")
    assert (answer.status_code, answer.text) == (500, "Internal Server Error")
    assert _headers(answer) == HEADERS


def test_the_policy_says_nothing_about_what_the_page_loads():
    """One directive only: a default-src or script-src would stop the page's
    own inline script."""
    assert HEADERS["Content-Security-Policy"] == "frame-ancestors 'none'"


# --- opened by another website ------------------------------------------


@pytest.mark.parametrize("value, other", [(None, False), ("none", False), ("same-origin", False),
                                          ("cross-site", True), ("same-site", True), ("", True)])
def test_what_the_header_says_about_a_page_load(value, other):
    assert opened_by_another_site(value) is other


@pytest.mark.parametrize("path", PAGES)
def test_the_page_is_told_only_when_another_site_opened_it(path):
    with TestClient(create_app(MockScanner())) as client:
        assert '"scan_on_open": false' in client.get(path, headers={"Sec-Fetch-Site": "cross-site"}).text
        for site in ({}, {"Sec-Fetch-Site": "none"}, {"Sec-Fetch-Site": "same-origin"}):
            assert '"scan_on_open": false' not in client.get(path, headers=site).text


class _Seen:
    """The paths a served app was asked for."""

    def __init__(self, app) -> None:
        self.app, self.paths = app, []

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            self.paths.append(scope["path"])
        await self.app(scope, receive, send)


@contextmanager
def _other_site(page: str):
    """A page on another site: `localhost`, where the app is 127.0.0.1."""

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(page.encode())

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://localhost:{server.server_port}/"
    finally:
        server.shutdown()
        server.server_close()


def _rescan_button(dom: str) -> str:
    return re.search(r'<button[^>]*id="rescan"[^>]*>[^<]*', dom).group(0)


def test_a_page_on_another_site_cannot_show_the_app_in_a_frame():
    seen = _Seen(create_app(MockScanner()))
    with serving(seen) as base, _other_site(f'<iframe src="{base}/"></iframe>') as other:
        launch(other)
    assert "/" in seen.paths                          # asked for,
    assert "/api/interfaces" not in seen.paths        # and never run


@pytest.mark.parametrize("path", ["/", "/?client=desktop"])
def test_live_scans_when_opened_directly_and_waits_when_another_site_opened_it(path):
    seen = _Seen(create_app(MockScanner()))
    with serving(seen) as base:
        direct = launch(base + path).stdout
        assert "/api/scan" in seen.paths and "<tr" in direct
        seen.paths.clear()
        with _other_site(f'<script>location.href = "{base}{path}"</script>') as other:
            linked = launch(other).stdout
    assert "/api/interfaces" in seen.paths and "/api/scan" not in seen.paths
    button = _rescan_button(linked)
    assert "disabled" not in button and button.endswith(">Rescan")
    assert re.search(r'id="error"[^>]*hidden', linked) and "Loading" not in re.search(
        r'id="meta"[^>]*>(.*?)</', linked, re.S).group(1)


#: Appended to the page: what the status line says before Rescan is pressed,
#: once the button waits for it. Then the button is pressed.
_PRESS_RESCAN = """<script>
const pressing = setInterval(() => {
  const button = document.getElementById("rescan");
  if (!INTERFACES.length || button.disabled || scanInFlight) return;
  clearInterval(pressing);
  document.body.dataset.before = document.getElementById("meta").textContent;
  button.click();
}, 50);
</script></body>"""


def _status_line(dom: str) -> str:
    return html.unescape(re.search(r'id="meta"[^>]*>(.*?)</', dom, re.S).group(1))


@pytest.mark.parametrize("lang", ["en", "tr", "sv", "de"])
def test_live_says_why_it_waits_until_its_first_scan(lang, monkeypatch, tmp_path):
    messages = i18n.load(lang)
    sentence = messages["web.opened_by_another_site"]
    assert messages["web.rescan"] in sentence           # the button by its own name
    monkeypatch.setattr(i18n, "_current", i18n.Translator(lang))
    with serving(create_app(MockScanner())) as base:
        assert sentence not in _status_line(launch(base + "/").stdout)
        with _other_site(f'<script>location.href = "{base}/"</script>') as other:
            assert _status_line(launch(other).stdout) == sentence
        page = tmp_path / "index.html"
        page.write_text(app_module.INDEX_HTML.read_text(encoding="utf-8").replace("</body>", _PRESS_RESCAN),
                        encoding="utf-8")
        monkeypatch.setattr(app_module, "INDEX_HTML", page)
        with _other_site(f'<script>location.href = "{base}/"</script>') as other:
            pressed = launch(other).stdout
    assert html.unescape(re.search(r'data-before="([^"]*)"', pressed).group(1)) == sentence
    assert "<tr" in pressed and _status_line(pressed) not in ("", sentence)
