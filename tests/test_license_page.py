"""The License page (/license), its badge link and footer link.

Two kinds of test. Markup and wiring through TestClient, like the rest of the
page tests. And the page as a headless browser renders it, against the real
app served in-process (uvicorn in a thread) with GLIMTA_SERVER_URL pointing at
the fake licence server of tests/test_license_client.py:

- each state is a plain --dump-dom of /license, as elsewhere in the suite;
- what needs a click (activate, the device-limit list, the release) uses a
  same-origin harness page added to THIS test's app only: it loads /license in
  an iframe, drives it, and writes what it saw into a <pre> the dump reads.
  A new pattern here - dump-dom cannot click, and the lifted-function harness
  has no server behind it.
"""

from __future__ import annotations

import html as _html
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.responses import HTMLResponse
from fastapi.testclient import TestClient

from glimta.core.license import HedyLicense
from glimta.core.license_state import DEFAULT_DEVICE_LABEL, DEVICE_LABELS, LicenseState, save
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import INDEX_HTML, create_app

from browser_run import page_clock
from test_license_client import (  # noqa: F401  (fixtures used by name)
    DEVICE,
    KEY,
    LICENSE,
    RECORD,
    TOKEN,
    _no_proxy_from_the_environment,
    body,
    error,
    licence_server,
)
from test_web_api import _browser, _function_body, _launch


def _day(iso: str) -> str:
    """The date localTime() shows for `iso` in the zone the page reports."""
    return page_clock(iso).strftime("%Y-%m-%d")


EN = json.loads((Path(__file__).resolve().parents[1] / "glimta" / "locales" / "en.json").read_text(encoding="utf-8"))
OTHER = "a07e69dc-17b0-44ed-b43f-61bb3f0229a9"
SRC = INDEX_HTML.read_text(encoding="utf-8")


def stored(status="active") -> LicenseState:
    fetched = datetime.now(timezone.utc) - timedelta(days=3)
    return LicenseState(DEVICE, TOKEN, "Desk", {**LICENSE, "status": status},
                        fetched.isoformat(timespec="seconds"))


@pytest.fixture()
def server_url(monkeypatch, licence_server):
    monkeypatch.setenv("GLIMTA_SERVER_URL", licence_server.url)
    return licence_server


# --- markup and wiring (no browser) ---------------------------------------------


def test_the_license_route_serves_the_page():
    client = TestClient(create_app(MockScanner()))
    response = client.get("/license")
    assert response.status_code == 200
    assert '<section id="license" hidden>' in response.text


def test_the_badge_is_a_link_to_the_license_page_around_the_same_span():
    assert ('<a class="edition-link" id="license-link" href="/license" hidden>'
            '<span class="edition" id="license-note" lang="en" hidden></span></a>') in SRC
    body_ = _function_body(SRC, "renderLicense")
    assert 'el("license-link").hidden = !license;' in body_


def test_the_nav_keeps_its_five_views():
    # /license stays out of the nav (badge and footer); /hedy joined later
    nav = SRC[SRC.index('<nav id="nav">') : SRC.index("</nav>")]
    assert re.findall(r'href="([^"]+)"', nav) == ["/", "/history", "/snapshots", "/walktests", "/hedy"]


def test_the_footer_link_is_worded_by_tier():
    assert '<a id="footer-license-page" href="/license" hidden></a>' in SRC
    assert ('footerLink.textContent = license.ai ? t("web.license_footer_license") : '
            't("web.license_footer_upgrade");') in _function_body(SRC, "renderLicense")
    assert EN["web.license_footer_upgrade"] == "Upgrade" and EN["web.license_footer_license"] == "Licence"


def test_every_web_license_key_is_used_by_the_page():
    keys = sorted(k for k in EN if k.startswith("web.license_"))
    assert len(keys) >= 30
    assert [k for k in keys if f't("{k}"' not in SRC] == []


def test_every_licence_endpoint_the_page_calls_exists():
    """fetch() goes through licenseFetch here, so the page's route audit
    (test_the_page_only_fetches_endpoints_that_exist) cannot see the URLs;
    they are checked here instead. A path parameter is concatenated."""
    urls = set(re.findall(r'"(/api/license[^"]*)"', SRC[SRC.index("function licenseFetch"):]))
    routes = {route.path for route in create_app(MockScanner()).routes}
    assert urls >= {"/api/license/refresh", "/api/license/activate", "/api/license/release",
                    "/api/license/activations", "/api/license/activations/", "/api/license/deactivate",
                    "/api/license/resend"}
    for url in urls:
        assert url in routes or (url.endswith("/") and url + "{device_id}" in routes), url


def test_opening_the_page_refreshes_with_json():
    assert "await licenseRefresh();" in _function_body(SRC, "bootLicense")
    assert 'licenseFetch("/api/license/refresh", "POST")' in _function_body(SRC, "licenseRefresh")
    fetcher = _function_body(SRC, "licenseFetch")
    assert 'options.headers = { "Content-Type": "application/json" };' in fetcher
    assert "options.body = JSON.stringify(payload || {});" in fetcher


def test_the_key_field_is_not_remembered():
    field = re.search(r'<input type="text" class="txt" id="license-key"[^>]*>', SRC).group(0)
    assert 'autocomplete="off"' in field and 'spellcheck="false"' in field
    code = SRC[SRC.index("// ---- The License page"):SRC.index("async function bootLicense")]
    assert "localStorage" not in code and "sessionStorage" not in code
    assert 'input.value = "";' in _function_body(SRC, "licenseActivate")


def test_the_device_name_placeholder_is_the_linux_default():
    """The sentence is the label an empty field sends on Linux - the one
    platform the page shows it on (next test)."""
    assert EN["web.license_device_placeholder"] == DEVICE_LABELS["linux"]


def test_the_placeholder_is_shown_only_on_linux():
    """The licence view says which platform this client is, and the page
    shows the placeholder only for "linux": on Windows an empty field sends
    "Windows device", which the sentence does not say, so the field shows
    no placeholder. (In a browser: test_not_activated below.)"""
    body_ = _function_body(SRC, "renderLicensePage")
    assert ('el("license-device-name").placeholder = view.platform === "linux" '
            '? t("web.license_device_placeholder") : "";') in body_
    view = TestClient(create_app(MockScanner())).get("/api/license").json()
    assert view["platform"] == ("windows" if sys.platform == "win32" else "linux")


def test_no_purchase_link_on_the_page():
    section = SRC[SRC.index('<section id="license" hidden>') : SRC.index("</section>", SRC.index('<section id="license" hidden>'))]
    assert "http" not in section and "href" not in section
    texts = " ".join(v for k, v in EN.items() if k.startswith("web.license_"))
    for word in ("Buy", "buy", "Purchase", "purchase", "price"):
        assert word not in texts, word


def test_no_amount_of_money_anywhere():
    """Contract v1.2: the credit is shown as a percentage, never an amount -
    not in any text, not read by the page."""
    values = [v for value in EN.values() for v in (value.values() if isinstance(value, dict) else [value])]
    assert [v for v in values if "$" in v] == []
    assert "remaining_usd" not in SRC and "licenseMoney" not in SRC
    assert EN["web.license_credit"] == "Hedy credit left this month: {pct}%, renewed on {date}."


# --- the page in a browser ------------------------------------------------------


@contextmanager
def serving(app):
    """The app on a real socket, in this process, so a test can seed its
    state and point it at the fake licence server."""
    import uvicorn

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)
        sock.close()


def dump(url: str, budget: int = 5000) -> str:
    return _launch(url, budget=budget, timeout=90).stdout


def render(app, path="/license") -> str:
    with serving(app) as base:
        return dump(base + path)


def _block(dom: str, element_id: str) -> str:
    start = dom.index(f'id="{element_id}"')
    return dom[dom.rindex("<", 0, start) : dom.index(">", start) + 1]


def _shown(dom: str, element_id: str) -> bool:
    return "hidden" not in _block(dom, element_id)


def _text(dom: str, element_id: str) -> str:
    start = dom.index(">", dom.index(f'id="{element_id}"')) + 1
    return _html.unescape(re.sub(r"<[^>]+>", "", dom[start : dom.index("</", start)]))


def _section_text(dom: str) -> str:
    start = dom.index('<section id="license"')
    return _html.unescape(re.sub(r"<[^>]+>", " ", dom[start : dom.index("</section>", start)]))


def test_not_activated(server_url):
    dom = render(create_app(MockScanner()))
    assert _shown(dom, "license") and _shown(dom, "license-activate") and _shown(dom, "license-resend")
    assert not _shown(dom, "license-devices") and not _shown(dom, "license-facts")
    assert _text(dom, "license-edition") == "Community Edition"
    assert _shown(dom, "license-link") and 'href="/license"' in _block(dom, "license-link")
    assert _shown(dom, "footer-license-page") and _text(dom, "footer-license-page") == "Upgrade"
    placeholder = "Linux device" if sys.platform != "win32" else ""
    assert f'placeholder="{placeholder}"' in _block(dom, "license-device-name")
    # one field: the name is behind a link, Activate waits for a whole key
    assert not _shown(dom, "license-device-row") and _shown(dom, "license-device-toggle")
    assert _text(dom, "license-device-toggle") == "Change device name"
    assert "disabled" in _block(dom, "license-activate-button")
    assert EN["web.license_intro"] in _section_text(dom)
    assert server_url.requests == []  # no token, nothing to ask


def test_activated_and_active(server_url):
    save(stored())
    server_url.answer("GET", "/v1/license", 200, body(**LICENSE))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[
        {**RECORD, "device_label": "Desk", "this_device": True},
        {**RECORD, "device_id": OTHER, "device_label": "Laptop", "this_device": False},
    ]))
    dom = render(create_app(MockScanner()))
    # opening the page refreshed - a non-JSON POST would have stopped at 415
    assert ("GET", "/v1/license") in [(r["method"], r["path"]) for r in server_url.requests]
    assert _text(dom, "license-edition") == "AI Edition (Hedy)"
    assert _text(dom, "license-status-line") == f"Active until {_day(LICENSE['period_end'])}."
    facts = _section_text(dom)
    assert f"Hedy credit left this month: 96%, renewed on {_day(LICENSE['credit']['period_resets_at'])}." in facts
    # the reset as local HH:MM in the zone the page reports (midnight UTC
    # is 02:00 in Stockholm in October)
    restarts = page_clock(LICENSE["daily"]["resets_at"]).strftime("%H:%M")
    assert f"Hedy requests today: 3 of 20. The count restarts at {restarts}." in facts
    assert "$" not in facts and "3.87" not in facts
    assert "Devices in use: 2 of 3." in facts
    assert "Last checked " in _text(dom, "license-checked")
    assert not _shown(dom, "license-activate") and _shown(dom, "license-devices")
    devices = _section_text(dom)
    assert "Desk" in devices and "this device" in devices and "Laptop" in devices
    assert "Deactivate this device" in devices and "Remove" in devices
    assert _text(dom, "footer-license-page") == "Licence"


def test_past_due_notice(server_url):
    save(stored())
    server_url.answer("GET", "/v1/license", 200,
                      body(**{**LICENSE, "status": "past_due", "grace_ends_at": "2026-10-07T00:00:00Z"}))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[]))
    dom = render(create_app(MockScanner()))
    assert _text(dom, "license-status-line") == EN["license.past_due"].replace("{date}", _day("2026-10-07T00:00:00Z"))


def test_inactive_notice(server_url):
    save(stored())
    server_url.answer("GET", "/v1/license", 200, body(**{**LICENSE, "status": "inactive"}))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[]))
    dom = render(create_app(MockScanner()))
    assert _text(dom, "license-status-line") == EN["license.inactive"]
    assert _text(dom, "license-edition") == "Community Edition"
    assert _text(dom, "footer-license-page") == "Upgrade"


def test_an_inactive_licence_shows_no_hedy_use_and_keeps_its_devices(server_url):
    save(stored())
    server_url.answer("GET", "/v1/license", 200, body(**{**LICENSE, "status": "inactive"}))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[{**RECORD, "device_label": "Desk", "this_device": True}]))
    dom = render(create_app(MockScanner()))
    facts = _text(dom, "license-facts")
    assert "Hedy credit" not in facts and "Hedy requests today" not in facts
    assert facts == "Devices in use: 2 of 3."
    assert _shown(dom, "license-devices") and "Desk" in _section_text(dom)


def test_unknown_values_are_said_to_be_unknown(server_url):
    save(stored())
    server_url.answer("GET", "/v1/license", 200, body(status="active", plan=None, period_end=None,
                                                         cancels_at=None, grace_ends_at=None))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[]))
    dom = render(create_app(MockScanner()))
    text = _section_text(dom)
    assert _text(dom, "license-status-line") == "Active."
    assert "Hedy credit" not in text  # no percentage: no credit line, not a guessed one
    assert "null" not in text and "undefined" not in text and "NaN" not in text


def test_dev_override(server_url):
    save(stored("inactive"))
    dom = render(create_app(MockScanner(), license=HedyLicense()))
    assert _shown(dom, "license-dev") and _text(dom, "license-dev") == EN["web.license_dev_override"]
    for box in ("license-activate", "license-devices", "license-resend"):
        assert not _shown(dom, box), box
    assert not _shown(dom, "license-check-now")
    assert _text(dom, "license-edition") == "AI Edition (Hedy)"
    assert server_url.requests == []


# --- driving the page: a same-origin harness ------------------------------------

HARNESS = """<!doctype html><body><pre id="o"></pre>
<iframe id="f" src="%(src)s" style="width:1000px;height:900px"></iframe>
<script>
const KEY = %(key)s;
const out = {};
const frame = document.getElementById("f");
const wait = (cond, ms) => new Promise((resolve, reject) => {
  const t0 = Date.now();
  (function tick() {
    let v; try { v = cond(); } catch (e) { v = null; }
    if (v) return resolve(v);
    if (Date.now() - t0 > (ms || 4000)) return reject(new Error("timeout"));
    setTimeout(tick, 20);
  })();
});
const settle = () => new Promise((resolve) => setTimeout(resolve, 300));
function type(d, text, paste) {
  const input = d.getElementById("license-key");
  input.value = text;
  input.dispatchEvent(new InputEvent("input", { inputType: paste ? "insertFromPaste" : "insertText", bubbles: true }));
}
frame.addEventListener("load", async () => {
  const d = frame.contentDocument, w = frame.contentWindow;
  try {
    await wait(() => d.getElementById("license-edition").textContent && !d.querySelector("#license-edition .loading"));
%(steps)s
  } catch (e) { out.err = String(e); }
  document.getElementById("o").textContent = JSON.stringify(out);
}, { once: true });
</script>"""


def drive(app, steps: str, src: str = "/license", budget: int = 8000) -> dict:
    @app.get("/harness", response_class=HTMLResponse)
    def harness() -> HTMLResponse:
        return HTMLResponse(HARNESS % {"key": json.dumps(KEY), "src": src, "steps": steps})

    with serving(app) as base:
        dom = dump(base + "/harness", budget=budget)
    m = re.search(r'<pre id="o">(.*?)</pre>', dom, re.S)
    assert m, dom[:500]
    out = json.loads(_html.unescape(m.group(1)))
    assert "err" not in out, out
    return out


def test_activate_at_the_limit_then_free_a_device(server_url):
    three = [RECORD, {**RECORD, "device_id": OTHER, "device_label": "Old laptop", "last_seen_at": "2026-08-01"},
             {**RECORD, "device_id": "c" * 8, "device_label": "Desk"}]
    server_url.answer_in_turn("POST", "/v1/activations",
                              (409, error("device_limit_reached", activations=three)),
                              (200, body(device_token=TOKEN, license=LICENSE)))
    server_url.answer("POST", "/v1/activations/release", 200, body(activations=[RECORD]))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[{**RECORD, "this_device": True}]))
    out = drive(create_app(MockScanner()), """
    type(d, "Your licence key: " + KEY.toLowerCase() + " (keep it safe)", true);
    out.grouped = d.getElementById("license-key").value;
    d.getElementById("license-device-toggle").click();
    out.row_shown = !d.getElementById("license-device-row").hidden;
    d.getElementById("license-device-name").value = "Work laptop";
    d.getElementById("license-activate-button").click();
    await wait(() => !d.getElementById("license-limit-list").hidden);
    out.input_after = d.getElementById("license-key").value;
    out.button_after = d.getElementById("license-activate-button").disabled;
    out.key_in_dom = d.documentElement.outerHTML.includes(KEY);
    out.storage = Object.keys(w.localStorage).map((k) => w.localStorage.getItem(k) || "");
    out.session = Object.keys(w.sessionStorage).length;
    out.error = d.getElementById("license-activate-error").textContent;
    out.rows = [...d.querySelectorAll("#license-limit-list li")].map((li) => li.textContent);
    d.querySelectorAll("#license-limit-list li button")[1].click();
    await wait(() => !d.getElementById("license-devices").hidden);
    out.edition = d.getElementById("license-edition").textContent;
    out.footer = d.getElementById("footer-license-page").textContent;
    out.limit_hidden = d.getElementById("license-limit-list").hidden;
    out.key_in_dom_after = d.documentElement.outerHTML.includes(KEY);
""")
    assert out["grouped"] == KEY  # found in the pasted line, upper-cased, grouped
    assert out["row_shown"] is True
    assert out["input_after"] == "" and out["button_after"] is True
    assert out["key_in_dom"] is False and out["key_in_dom_after"] is False
    assert not any(KEY in value for value in out["storage"]) and out["session"] == 0
    assert out["error"] == EN["license.device_limit"]["other"].replace("{count}", "3")
    assert len(out["rows"]) == 3 and "Old laptop" in out["rows"][1] and "last seen 2026-08-01" in out["rows"][1]
    assert out["edition"] == "AI Edition (Hedy)" and out["footer"] == "Licence"
    assert out["limit_hidden"] is True
    calls_seen = [(r["method"], r["path"]) for r in server_url.requests]
    assert calls_seen[:3] == [("POST", "/v1/activations"), ("POST", "/v1/activations/release"), ("POST", "/v1/activations")]
    # only the key was sent - not the rest of the pasted line
    assert server_url.requests[0]["json"]["license_key"] == KEY
    release = next(r for r in server_url.requests if r["path"] == "/v1/activations/release")
    assert release["json"] == {"license_key": KEY, "device_id": OTHER}
    assert server_url.requests[2]["json"]["device_label"] == "Work laptop"


def test_without_the_device_name_link_the_default_label_is_sent(server_url):
    server_url.answer("POST", "/v1/activations", 200, body(device_token=TOKEN, license=LICENSE))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[]))
    drive(create_app(MockScanner()), """
    type(d, KEY, true);
    d.getElementById("license-activate-button").click();
    await wait(() => !d.getElementById("license-devices").hidden);
""")
    assert server_url.requests[0]["json"]["device_label"] == DEFAULT_DEVICE_LABEL


PASTES = [
    # (what was pasted, the field afterwards, Activate enabled, hint shown)
    ("Your licence key: GLM-ABCDE-FGHJK-MNPQR-STVWX\\nThanks for subscribing", "GLM-ABCDE-FGHJK-MNPQR-STVWX", True, False),
    ("glm-abcde-fghjk-mnpqr-stvwx", "GLM-ABCDE-FGHJK-MNPQR-STVWX", True, False),
    ("  GLM ABCDE FGHJK MNPQR STVWX  ", "GLM-ABCDE-FGHJK-MNPQR-STVWX", True, False),
    ("GLMABCDEFGHJKMNPQRSTVWX", "GLM-ABCDE-FGHJK-MNPQR-STVWX", True, False),
    ("GLM--ABCDE--FGHJK-MNPQRSTVWX", "GLM-ABCDE-FGHJK-MNPQR-STVWX", True, False),
    ("GLM-ABCDE-FGHJK-MNPQR-STVWX or GLM-22222-33333-44444-55555", "GLM-ABCDE-FGHJK-MNPQR-STVWX", True, False),
    ("GLM-ABCDE-FGHJK-MNPQR-STVW", "GLM-ABCDE-FGHJK-MNPQR-STVW", False, True),
    ("GLM-ABCDE-FGHJK-MNPQR-STVWXY", "GLM-ABCDE-FGHJK-MNPQR-STVWXY", False, True),
    ("GLM-UBCDE-FGHJK-MNPQR-STVWX", "GLM-UBCDE-FGHJK-MNPQR-STVWX", False, True),
    ("Hello, thanks for your order!", "Hello, thanks for your order!", False, True),
    ("GLM-ABIDE-FGHJK-MNPQR-STVLO", "GLM-AB1DE-FGHJK-MNPQR-STV10", True, False),
]


def test_what_is_pasted_is_reduced_to_the_key(server_url):
    cases = json.dumps([p[0] for p in PASTES])
    out = drive(create_app(MockScanner()), """
    out.cases = [];
    for (const text of %s) {
      type(d, text, true);
      out.cases.push([d.getElementById("license-key").value,
                      !d.getElementById("license-activate-button").disabled,
                      !d.getElementById("license-key-hint").hidden]);
    }
    type(d, "GLM-ABC", false);
    out.typing_hint = !d.getElementById("license-key-hint").hidden;
    out.hint = (type(d, "no key here", true), d.getElementById("license-key-hint").textContent);
""" % cases)
    assert out["cases"] == [[field, enabled, hint] for _, field, enabled, hint in PASTES]
    assert out["typing_hint"] is False  # typing is not pasting: no hint mid-key
    assert out["hint"] == "No licence key found in what you pasted."
    assert [r for r in server_url.requests if r["method"] == "POST"] == []


def test_a_key_link_fills_the_field_clears_the_address_and_does_nothing_else(server_url):
    link = "/license#key=" + "Your%20key%3A%20glm-abcde-fghjk-mnpqr-stvwx"
    out = drive(create_app(MockScanner()), """
    await settle();
    out.field = d.getElementById("license-key").value;
    out.hash = w.location.hash;
    out.href = w.location.href;
    out.focused = d.activeElement && d.activeElement.id;
    out.enabled = !d.getElementById("license-activate-button").disabled;
    out.storage = Object.keys(w.localStorage).map((k) => w.localStorage.getItem(k) || "");
""", src=link)
    assert out["field"] == KEY
    assert out["hash"] == "" and "#" not in out["href"] and "key" not in out["href"]
    assert out["focused"] == "license-activate-button" and out["enabled"] is True
    assert not any(KEY.lower() in v.lower() for v in out["storage"])
    assert [r for r in server_url.requests if r["path"] == "/v1/activations"] == []  # never by itself


def test_a_key_link_on_an_activated_computer_is_not_used(server_url):
    save(stored())
    server_url.answer("GET", "/v1/license", 200, body(**LICENSE))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[]))
    out = drive(create_app(MockScanner()), """
    await settle();
    out.field = d.getElementById("license-key").value;
    out.hash = w.location.hash;
    const note = d.getElementById("license-link-note");
    out.note = note.offsetParent === null ? null : note.textContent;  // really on screen, not only unhidden
""", src="/license#key=" + KEY)
    assert out["field"] == "" and out["hash"] == ""
    assert out["note"] == "This computer is already activated. The key from the link was not used."
    assert [r for r in server_url.requests if r["method"] == "POST"] == []


# --- promo licences (contract v1.6, section 9) -----------------------------------------------


def promo(**changes) -> dict:
    return {**LICENSE, "kind": "promo", "plan": "promo", "period_end": None, "cancels_at": None,
            "grace_ends_at": None, "promo_ends_at": "2027-01-15T09:30:00Z", **changes}


def _promo_page(server_url, licence: dict) -> str:
    save(LicenseState(DEVICE, TOKEN, "Desk", licence, datetime.now(timezone.utc).isoformat(timespec="seconds")))
    server_url.answer("GET", "/v1/license", 200, body(**licence))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[{**RECORD, "this_device": True}]))
    return render(create_app(MockScanner()))


def test_an_active_promo_is_a_trial_with_its_end_date(server_url):
    dom = _promo_page(server_url, promo())
    # The badge is the edition's, as for a subscription.
    assert _text(dom, "license-edition") == "AI Edition (Hedy)" and _text(dom, "license-note") == "AI Edition (Hedy)"
    assert _text(dom, "footer-license-page") == "Licence"
    assert _text(dom, "license-status-line") == f"Trial \u2014 ends {_day('2027-01-15T09:30:00Z')}."
    section = _section_text(dom)
    # What a subscription has and a trial does not is not there - and not as "unknown" either.
    assert "Active until" not in section and "Active." not in section and "unknown" not in section
    assert "subscription" not in _text(dom, "license-status-line")
    # What does apply still shows: credit, today's requests, devices.
    assert "Hedy credit left this month: 96%" in section and "Devices in use: 2 of 3." in section


def test_a_promo_ending_within_two_days_says_the_time_too(server_url):
    ends = (datetime.now(timezone.utc) + timedelta(hours=20)).replace(microsecond=0)
    dom = _promo_page(server_url, promo(promo_ends_at=ends.isoformat().replace("+00:00", "Z")))
    # The page says it in the browser's zone, not this process's.
    local = page_clock(ends)
    assert _text(dom, "license-status-line") == f"Trial \u2014 ends {local.strftime('%Y-%m-%d %H:%M')}."


def test_an_ended_promo_says_so_and_is_community_again(server_url):
    dom = _promo_page(server_url, promo(status="inactive", promo_ends_at="2026-10-01T09:30:00Z"))
    assert _text(dom, "license-status-line") == EN["license.trial_ended"].replace("{date}", _day("2026-10-01T09:30:00Z"))
    assert _text(dom, "license-status-line") == (
        f"Your trial ended on {_day('2026-10-01T09:30:00Z')}. Subscribe to keep using AI Edition (Hedy).")
    assert _text(dom, "license-edition") == "Community Edition"
    assert _text(dom, "footer-license-page") == "Upgrade"
    assert "unknown" not in _text(dom, "license-status-line")
    # Nothing of Hedy's use is counted for an ended trial; the devices stay.
    assert _text(dom, "license-facts") == "Devices in use: 2 of 3."


def test_a_promo_suspended_before_its_end_is_a_trial_that_is_not_active(server_url):
    dom = _promo_page(server_url, promo(status="inactive"))  # promo_ends_at is still ahead
    assert _text(dom, "license-status-line") == "This trial is not active." == EN["license.trial_not_active"]
    section = _section_text(dom)
    assert "subscription" not in section.lower() and "Renew" not in section and "ended" not in section
    assert "Hedy credit" not in section and "Hedy requests today" not in section
    assert "Devices in use: 2 of 3." in section and _shown(dom, "license-devices")
    assert _text(dom, "license-edition") == "Community Edition"


@pytest.mark.parametrize("code, sentence", [
    ("key_expired", "This trial key has expired."),
    ("promo_ended", "This trial has ended."),
])
def test_a_promo_key_that_cannot_be_activated_keeps_the_key_field(server_url, code, sentence):
    server_url.answer("POST", "/v1/activations", 403, error(code))
    out = drive(create_app(MockScanner()), """
    type(d, KEY, true);
    d.getElementById("license-activate-button").click();
    await wait(() => !d.getElementById("license-activate-error").hidden);
    out.error = d.getElementById("license-activate-error").textContent;
    out.formShown = !d.getElementById("license-activate").hidden;
    out.field = d.getElementById("license-key").value;
    out.fieldUsable = !d.getElementById("license-key").disabled;
    out.edition = d.getElementById("license-edition").textContent;
""")
    assert out["error"] == sentence == EN["license.key_expired" if code == "key_expired" else "license.trial_over"]
    # The form stays, with its field, so another key can be entered. (The key
    # that was tried is not kept in the field - no key ever is.)
    assert out["formShown"] and out["fieldUsable"] and out["field"] == ""
    assert out["edition"] == "Community Edition"


# --- the purchase path ----------------------------------------------------------------------


def _href(dom: str, element_id: str) -> str:
    return re.search(r'href="([^"]*)"', _block(dom, element_id)).group(1)


def _licence_page(server_url, licence: dict | None, activated: bool = True, app=None) -> str:
    """The page for one licence state: the stored state (or none) and the
    server's answer to the refresh the page triggers."""
    if activated:
        save(LicenseState(DEVICE, TOKEN, "Desk", licence, datetime.now(timezone.utc).isoformat(timespec="seconds")))
        server_url.answer("GET", "/v1/license", 200, body(**licence))
        server_url.answer("GET", "/v1/activations", 200, body(activations=[{**RECORD, "device_label": "Desk",
                                                                                "this_device": True}]))
    return render(app or create_app(MockScanner()))


PURCHASE_STATES = {
    # name: (licence, activated, subscribe shown, manage shown, new-key field shown)
    "not activated": (None, False, True, False, False),
    "active subscription": (LICENSE, True, False, True, False),
    "past_due subscription": ({**LICENSE, "status": "past_due", "grace_ends_at": "2026-10-20T00:00:00Z"},
                              True, False, True, False),
    "inactive subscription": ({**LICENSE, "status": "inactive"}, True, True, False, True),
    "active trial": (None, True, True, False, False),       # promo(), filled below
    "ended trial": (None, True, True, False, True),
    "suspended trial": (None, True, True, False, True),
}


@pytest.mark.parametrize("state", sorted(PURCHASE_STATES))
def test_subscribe_manage_and_the_new_key_field_per_licence_state(server_url, state):
    licence, activated, subscribe, manage, new_key = PURCHASE_STATES[state]
    if state == "active trial":
        licence = promo()
    elif state == "ended trial":
        licence = promo(status="inactive", promo_ends_at="2026-10-01T09:30:00Z")
    elif state == "suspended trial":
        licence = promo(status="inactive")
    dom = _licence_page(server_url, licence, activated)
    assert _shown(dom, "license-subscribe") is subscribe, state
    assert _shown(dom, "license-manage") is manage, state
    assert _shown(dom, "license-activate") is (new_key or not activated), state
    if subscribe:
        assert _text(dom, "license-subscribe-link") == "Subscribe to AI Edition" == EN["web.license_subscribe"]
        assert _text(dom, "license-subscribe-note") == EN["web.license_subscribe_note"]
    if manage:
        assert _text(dom, "license-manage-link") == "Manage subscription" == EN["web.license_manage"]
    if new_key:
        assert _text(dom, "license-activate-title") == "Have a new key?" == EN["web.license_new_key_title"]
        assert _text(dom, "license-activate-note") == EN["web.license_new_key_note"]
        assert _text(dom, "license-activate-button") == EN["web.license_activate"]
    elif not activated:
        assert _text(dom, "license-activate-title") == EN["web.license_activate_title"]


def test_the_purchase_links_carry_the_servers_addresses_and_open_outside(server_url):
    from glimta.web.license_api import BUY_URL, MANAGE_URL

    assert (BUY_URL, MANAGE_URL) == ("https://glimta.app/buy", "https://glimta.app/manage")
    assert "glimta.app/buy" not in SRC and "glimta.app/manage" not in SRC  # the page holds no address
    dom = _licence_page(server_url, promo())  # a trial: Subscribe
    assert _href(dom, "license-subscribe-link") == BUY_URL
    dom = _licence_page(server_url, LICENSE)  # a live subscription: Manage
    assert _href(dom, "license-manage-link") == MANAGE_URL
    # the same way out as every external link: a new view, which the desktop
    # window hands to the system browser (glimta.desktop.main.open_in_system_browser)
    for element in ("license-subscribe-link", "license-manage-link"):
        assert 'target="_blank"' in _block(dom, element) and 'rel="noopener"' in _block(dom, element), element


def test_no_purchase_link_and_no_key_field_under_the_dev_override(server_url):
    save(stored("inactive"))
    dom = render(create_app(MockScanner(), license=HedyLicense()))
    for element in ("license-subscribe", "license-manage", "license-activate"):
        assert not _shown(dom, element), element


def test_a_bad_new_key_on_an_ended_trial_is_said_in_the_box(server_url):
    from glimta.core.license_state import load

    ended = promo(status="inactive", promo_ends_at="2026-10-01T09:30:00Z")
    save(LicenseState(DEVICE, TOKEN, "Desk", ended, datetime.now(timezone.utc).isoformat(timespec="seconds")))
    server_url.answer("GET", "/v1/license", 200, body(**ended))
    server_url.answer("GET", "/v1/activations", 200, body(activations=[{**RECORD, "this_device": True}]))
    server_url.answer("POST", "/v1/activations", 403, error("invalid_license_key"))
    out = drive(create_app(MockScanner()), """
    await wait(() => !d.getElementById("license-activate").hidden);
    out.title = d.getElementById("license-activate-title").textContent;
    type(d, KEY, true);
    d.getElementById("license-activate-button").click();
    await wait(() => !d.getElementById("license-activate-error").hidden);
    out.error = d.getElementById("license-activate-error").textContent;
    out.formShown = !d.getElementById("license-activate").hidden;
    out.status = d.getElementById("license-status-line").textContent;
""")
    assert out["title"] == EN["web.license_new_key_title"]
    assert out["error"] == EN["license.invalid_key"] and out["formShown"]
    assert out["status"].startswith(f"Your trial ended on {_day('2026-10-01T09:30:00Z')}.")
    # the activation is as it was (the page's own refresh re-stamps the file,
    # so the byte-for-byte check is the API test's)
    stored = load().state
    assert stored.device_token == TOKEN and stored.license["status"] == "inactive" and stored.license["kind"] == "promo"
