"""Web API contract tests.

The shape returned here is consumed by the drawing layer; if it changes, the
page breaks silently. Field names and status codes are therefore pinned.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses

import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.iwtext import IwTextScanner
from glimta.core.scanner.errors import (
    AmbiguousInterface, IwFailed, ScanFailed, ScanInterfaceDown,
)
from glimta.core.scanner.mock import MockScanner
from glimta.core.recording import MANUAL_DIRNAME, scans_root
from glimta.core.walktest_report import area_report
from glimta.core.walktests import WalkSample
from glimta.web.app import INDEX_HTML, ScanService, create_app

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
#: sys.platform -> the source_platform of a mock scan on that machine: the
#: mock says the platform it runs on. Spelled here, not taken from the code.
MOCK_WORD = {"linux": "linux", "win32": "windows"}


@pytest.fixture(scope="module")
def client():
    with TestClient(create_app(MockScanner())) as c:
        yield c


@pytest.fixture(scope="module")
def payload(client):
    response = client.get("/api/scan")
    assert response.status_code == 200
    return response.json()


# --- raw data: identical to the CLI ----------------------------------------


def test_networks_match_the_cli(payload):
    """The networks field of /api/scan must equal glimta-scan --json exactly."""
    # 3: added vendor/vendor_basis and station_count/channel_utilisation.
    assert payload["schema_version"] == 3
    # Export contract: the platform the scan came from travels with every
    # JSON scan payload. The mock says the platform it runs on.
    assert payload["source_platform"] == MOCK_WORD[sys.platform]
    assert len(payload["networks"]) == 20
    assert sum(1 for n in payload["networks"] if n["hidden"]) == 7


def test_hidden_networks_stay_null_in_raw_data(payload):
    """Data contract: the string "hidden" is never written into the raw data."""
    hidden = [n for n in payload["networks"] if n["hidden"]]
    assert hidden and all(n["ssid"] is None for n in hidden)


def test_default_order_is_descending_by_signal(payload):
    signals = [n["signal_dbm"] for n in payload["networks"]]
    assert signals == sorted(signals, reverse=True)


# --- the mock badge --------------------------------------------------------


def test_source_field_says_the_data_is_mock(payload):
    """Anyone who saves the response must be able to see it was mock data."""
    assert payload["source"].startswith("mock:")
    # the mock's default scan recording: the AX56 capture with a boottime
    # line per BSS - still a named fixture file, still visibly mock
    assert "ax56-scan-2.4-5ghz-boottime.txt" in payload["source"]


def test_real_scan_reports_an_iw_source():
    class FakeReal(MockScanner):
        def source_label(self, interface):
            return f"iw:{interface}"

    with TestClient(create_app(FakeReal())) as c:
        assert c.get("/api/scan").json()["source"] == "iw:wlx025a563e91c4"


# --- spectrum geometry -----------------------------------------------------


def test_spectrum_keys(payload):
    spectrum = payload["spectrum"]
    assert set(spectrum) == {"spans", "axes", "dbm_axis", "panels", "unplaced"}
    assert len(spectrum["spans"]) == len(payload["networks"])
    assert set(spectrum["axes"]) == {"2.4", "5", "6"}


def test_span_list_is_one_to_one_with_bssids(payload):
    """No network produces more than one span, 80+80 included."""
    bssids = [n["bssid"] for n in payload["networks"]]
    assert [s["bssid"] for s in payload["spectrum"]["spans"]] == bssids


def test_160mhz_range_in_the_api_response(payload):
    span = next(
        s for s in payload["spectrum"]["spans"] if s["bssid"] == "a2:d9:f5:a5:cb:8d"
    )
    rng = span["ranges"][0]
    assert (rng["low_mhz"], rng["high_mhz"], rng["width_mhz"]) == (5490, 5650, 160)


def test_unknown_width_in_the_api_response(payload):
    unknown = [s for s in payload["spectrum"]["spans"] if not s["known"]]
    assert len(unknown) == 3
    assert all(s["ranges"] == [] for s in unknown)
    assert all(s["primary_mhz"] is not None for s in unknown)


def test_axes(payload):
    axes = payload["spectrum"]["axes"]
    assert (axes["2.4"]["low_mhz"], axes["2.4"]["high_mhz"]) == (2400, 2500)
    assert (axes["5"]["low_mhz"], axes["5"]["high_mhz"]) == (5150, 5895)
    assert (axes["6"]["low_mhz"], axes["6"]["high_mhz"]) == (5945, 6425)
    assert payload["spectrum"]["dbm_axis"]["floor_dbm"] == -100.0


# --- the fields the page reads ---------------------------------------------
#
# The JavaScript in index.html cannot be executed without a browser (there is no
# JS engine on this machine). The likeliest way it breaks is a server-side field
# being renamed while the page silently draws nothing; the list below pins that
# contract.

_FIELDS_THE_PAGE_READS = [
    ("networks[]", ["bssid", "ssid", "hidden", "band", "channel", "channel_source",
                    "width_mhz", "center_freq_mhz", "center_freq2_mhz", "center_source",
                    "signal_dbm", "encrypted", "security", "generation", "generation_basis",
                    "vendor", "vendor_basis", "station_count", "channel_utilisation"]),
    ("panels[]", ["panel", "title", "axis", "view", "dbm_grid", "channel_ticks",
                  "bells", "stems", "count"]),
    ("panels[].bells[]", ["bssid", "ssid", "hidden", "signal_dbm", "channel", "width_mhz",
                          "low_mhz", "high_mhz", "center_mhz", "hue", "x_low", "x_high",
                          "points", "dash", "overlap"]),
    ("panels[].stems[]", ["bssid", "ssid", "hidden", "signal_dbm", "channel", "primary_mhz",
                          "hue", "x", "y_top", "y_base", "signal_known"]),
    ("panels[].channel_ticks[]", ["mhz", "channel", "x", "label"]),
    ("panels[].dbm_grid[]", ["dbm", "y", "label"]),
]


def test_the_page_finds_every_field_it_reads(payload):
    panels = payload["spectrum"]["panels"]
    samples = {
        "networks[]": payload["networks"][0],
        "panels[]": panels[0],
        "panels[].bells[]": panels[1]["bells"][0],
        "panels[].stems[]": panels[1]["stems"][0],
        "panels[].channel_ticks[]": panels[0]["channel_ticks"][0],
        "panels[].dbm_grid[]": panels[0]["dbm_grid"][0],
    }
    for path, fields in _FIELDS_THE_PAGE_READS:
        missing = [f for f in fields if f not in samples[path]]
        assert not missing, f"missing fields in {path}: {missing}"

    plot = panels[0]["view"]["plot"]
    assert set(plot) == {"x", "y", "width", "height"}
    assert set(panels[0]["axis"]) == {"low_mhz", "high_mhz", "extended"}


# --- the vendor table ---------------------------------------------------
#
# One row per BSSID, below the scan table. The JS cannot be run here, so its
# structure and the fields it reads are pinned from the source.


def test_the_vendor_table_has_its_place_in_the_markup():
    html = INDEX_HTML.read_text(encoding="utf-8")
    # Directly below the scan table, before the i18n injection point.
    assert html.index('id="table"') < html.index('id="vendor-table"')
    assert html.index('id="vendor-table"') < html.index("<!--i18n-->")


def test_render_and_the_band_filter_both_rebuild_the_vendor_table():
    script = INDEX_HTML.read_text(encoding="utf-8")
    # It is part of a normal render, via the shared renderScan() that history
    # mode also calls...
    assert "renderVendorTable();" in _function_body(script, "renderScan")
    assert "renderScan();" in _function_body(script, "render")
    # ...and it follows the band filter, like the scan table it sits under.
    filter_wiring = script[script.index('querySelectorAll(".filter")'):]
    assert "renderTable();" in filter_wiring[:400]
    assert "renderVendorTable();" in filter_wiring[:400]


def test_the_vendor_table_groups_by_bssid_rather_than_assuming_one_per_row():
    body = _function_body(
        INDEX_HTML.read_text(encoding="utf-8"), "groupByBssid"
    )
    assert "new Map()" in body
    assert "groups.get(n.bssid)" in body
    assert "g.ssids.push(" in body  # more than one SSID can land on a row


def test_the_vendor_table_has_no_hover_cross_highlight():
    """The scan table lights up its curve on row hover; the vendor table does
    not. It carries neither the listeners nor the data-bssid hook highlight()
    reads, so hovering it - or a curve, or a scan-table row - never reaches in."""
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "renderVendorTable")
    assert "mouseenter" not in body and "mouseleave" not in body
    assert "highlight(" not in body
    assert "dataset.bssid" not in body
    # the scan table still has it, so this is a real difference, not a global removal
    # (the scan table's rows are drawn by renderNetworksTable)
    scan = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "renderNetworksTable")
    assert "highlight(network.bssid, state.view)" in scan


def test_the_vendor_table_keeps_the_none_versus_zero_distinction():
    body = _function_body(
        INDEX_HTML.read_text(encoding="utf-8"), "vendorNumCell"
    )
    # null/undefined -> the unknown placeholder; anything else (0 included) ->
    # its own string. A `!value` test here would collapse 0 into "-".
    assert "value === null || value === undefined" in body
    assert 't("cell.unknown")' in body
    assert "String(value)" in body


# --- family grouping (commit A) ----------------------------------------
#
# siblingKey mirrors glimta/core/mac.py; vendorFamilyTints clusters the shown
# rows. Structural checks here plus a headless-browser data check further down.


def test_siblingkey_mirrors_mac_py_exactly():
    from glimta.core import mac

    script = INDEX_HTML.read_text(encoding="utf-8")
    assert "SIBLING_OCTET6_MASK = 0xF0" in script
    assert hex(mac._SIBLING_OCTET6_MASK) == "0xf0"  # the two must agree
    body = _function_body(script, "siblingKey")
    assert 'String(bssid).split(":")' in body
    assert "parseInt(o[3], 16)" in body and "parseInt(o[4], 16)" in body
    assert "b6 & SIBLING_OCTET6_MASK" in body  # high nibble only
    assert "glimta/core/mac.py" in script  # the "keep in step" reference


def test_family_grouping_needs_two_members_and_agreeing_vendors():
    body = _function_body(
        INDEX_HTML.read_text(encoding="utf-8"), "vendorFamilyTints"
    )
    assert "members.length < 2" in body          # singletons get no tint
    assert "if (disagree) continue;" in body     # cross-vendor -> not a family
    # the disagreement is measured against the other members' vendors, using
    # the same "equal, or one is null" rule as sameVendorFamily
    assert "sameVendorFamily(v, vendors[0])" in body
    # families adjacent in render order are an edge; each takes the lowest
    # tint no coloured neighbour uses, so no two touching families collide
    assert "neighbours[a].add(b)" in body
    assert "while (c <= TINT_PALETTE && taken.has(c)) c++;" in body


def test_same_vendor_family_allows_a_null_but_not_a_disagreement():
    body = _function_body(
        INDEX_HTML.read_text(encoding="utf-8"), "sameVendorFamily"
    )
    assert "a == null || b == null || a === b" in body


# The grouping is a pure function; run it for real in a headless browser (there
# is no JS engine in pytest). Skipped where no headless browser is found, like the
# packaging build test.
def _whole_function(script: str, name: str) -> str:
    """The full `function name(...) { ... }` - _function_body drops the header,
    which is fine for grepping but not for running.

    Includes a leading `async ` if the function is declared that way - an
    async function's body can (and usually does) use `await`, which is a
    SYNTAX ERROR outside an async function; dropping the modifier would
    silently break the whole script this gets spliced into, not just this
    one function."""
    start = script.index(f"function {name}(")
    prefix = "async "
    if script[max(0, start - len(prefix)) : start] == prefix:
        start -= len(prefix)
    depth = 0
    seen = False
    for i in range(script.index("{", start), len(script)):
        if script[i] == "{":
            depth, seen = depth + 1, True
        elif script[i] == "}":
            depth -= 1
        if seen and depth == 0:
            return script[start : i + 1]
    raise AssertionError(name)


# The browser, its zone and every launch: tests/browser_run.py. The
# old names stay here - other test files import them from this module.
from browser_run import BROWSERS as _BROWSERS  # noqa: E402,F401
from browser_run import BROWSER_TZ as _BROWSER_TZ  # noqa: E402,F401
from browser_run import browser as _browser  # noqa: E402
from browser_run import launch as _launch  # noqa: E402
from browser_run import page_clock as _page_clock  # noqa: E402
from browser_run import page_zone as _page_zone  # noqa: E402


def _shown_at(iso: str, env=None) -> str:
    """`iso` as localTime() shows it in the zone the page reports."""
    return _page_clock(iso, env).strftime("%Y-%m-%d %H:%M:%S")


def _render_page_dom(*serve_args, path="/", env=None, args=(), lang=None):
    """Serve the real page from a throwaway mock server and return the DOM as
    a headless browser renders it (JS run, /api/* fetched). `path` is appended to the
    origin, so "/?client=desktop" exercises the query-string branches. `lang`,
    when given, is the server's --lang. Skipped without a headless browser,
    like the packaging build test."""
    if lang is not None:
        serve_args = (*serve_args, "--lang", lang)
    browser = _browser()
    if not browser:
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    with _mock_server(*serve_args) as origin:
        return _launch(f"{origin}{path}", args=args, budget=5000, timeout=60, env=env).stdout


@contextlib.contextmanager
def _mock_server(*serve_args):
    """A throwaway `glimta --mock` server on a free port, for as long as the
    block runs; yields its origin. Its data and config homes are the test
    session's (conftest.py points XDG_* away from the real ones).

    A server that exits before it answers fails the test at once, with the
    end of its stderr: one that died at import was polled 80 times, about
    100 s a test on Windows and 808 s of a full run there. Its
    stderr goes to an unnamed temporary file, not a pipe nobody reads while
    it runs."""
    root = Path(__file__).resolve().parents[1]
    py = sys.executable  # the interpreter running the suite, whichever venv or checkout
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    stderr = tempfile.TemporaryFile()
    proc = subprocess.Popen(
        [py, "-m", "glimta.web.serve", "--mock", "--no-browser",
         "--host", "127.0.0.1", "--port", str(port), *serve_args],
        cwd=root, stdout=subprocess.DEVNULL, stderr=stderr,
    )
    try:
        for _ in range(80):
            if proc.poll() is not None:
                stderr.seek(0)
                tail = stderr.read()[-2000:].decode("utf-8", "replace")
                pytest.fail(f"the mock server exited with code {proc.returncode} before it answered; "
                            f"the end of its stderr:\n{tail}", pytrace=False)
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        yield f"http://127.0.0.1:{port}"
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        stderr.close()


def _measure_served_page(expr: str, width: int, *, ready: str, path="/", lang=None):
    """Lay out the real page, served by a throwaway mock server, in a window
    `width` px wide, and return `expr` evaluated in it (as JSON) once
    `ready` - a condition on the page - holds. The page runs its own script
    against its own server: what is measured is what a user's window would
    show, header layout and all. The probe reaches the page through a
    pass-through proxy (_probe_proxy) that appends it to the HTML and changes
    nothing else - a frame across origins cannot be read, not even with web
    security off (measured, Edge 2026-10-08)."""
    import html as _html

    probe = (
        "<script>(() => { let tries = 0; const poll = setInterval(() => {\n"
        "  const out = document.getElementById('probe-out') || document.body.appendChild(Object.assign(document.createElement('pre'), { id: 'probe-out' }));\n"
        f"  let ok = false; try {{ ok = !!({ready}); }} catch (e) {{}}\n"
        f"  if (!ok) {{ if (++tries > 200) {{ clearInterval(poll); out.textContent = 'ERR not ready: ' + {json.dumps(ready)}; }} return; }}\n"
        "  clearInterval(poll);\n"
        f"  setTimeout(() => {{ try {{ out.textContent = JSON.stringify({expr}); }} catch (e) {{ out.textContent = 'ERR ' + (e && e.stack || e); }} }}, 300);\n"
        "}, 50); })();</script>"
    )
    serve_args = () if lang is None else ("--lang", lang)
    with _mock_server(*serve_args) as origin, _probe_proxy(origin, probe) as proxied:
        run = _launch(f"{proxied}{path}", args=(f"--window-size={width},900",), budget=15000, timeout=90)
    m = re.search(r'<pre id="probe-out">(.*?)</pre>', run.stdout, re.S)
    assert m, run.stdout[-500:]
    text = _html.unescape(m.group(1))
    assert text and not text.startswith("ERR"), text
    return json.loads(text)


@contextlib.contextmanager
def _probe_proxy(origin: str, script: str = "", pages: dict[str, str] | None = None):
    """An HTTP pass-through to `origin` on a free local port that appends
    `script` before </body> of every HTML answer; every other request and
    answer goes through as is. `pages` are the test's own pages by path,
    answered here and not passed on: a page that holds the application in
    frames must be of the frames' origin to read them. Yields the proxy's
    origin."""
    import http.server

    class Handler(http.server.BaseHTTPRequestHandler):
        def _pass(self):
            if pages and self.path in pages:
                self._answer(200, "text/html; charset=utf-8", pages[self.path].encode("utf-8"))
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            headers = {k: v for k, v in self.headers.items() if k.lower() in ("content-type", "accept")}
            request = urllib.request.Request(origin + self.path, data=body, method=self.command, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=30) as answer:
                    status, data, ctype = answer.status, answer.read(), answer.headers.get("Content-Type", "")
            except urllib.error.HTTPError as error:
                status, data, ctype = error.code, error.read(), error.headers.get("Content-Type", "")
            if ctype.startswith("text/html"):
                data = data.replace(b"</body>", script.encode("utf-8") + b"</body>", 1)
            self._answer(status, ctype, data)

        def _answer(self, status, ctype, data):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = _pass

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _page_console_errors(path="/"):
    """Serve the real page from a throwaway mock server, load `path` in
    a headless browser and return the console messages that are errors -
    an uncaught exception, a failed fetch, anything the browser logs as an
    error. The lifted-function harness below never loads the page WHOLE,
    so a boot-time ReferenceError leaves every one of its tests green
    (one such error once kept /walktests from opening at all). Skipped
    without a headless browser, like the packaging build test."""
    browser = _browser()
    if not browser:
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    root = Path(__file__).resolve().parents[1]
    py = sys.executable  # the interpreter running the suite, whichever venv or checkout
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    proc = subprocess.Popen(
        [py, "-m", "glimta.web.serve", "--mock", "--no-browser",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(80):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        run = _launch(f"http://127.0.0.1:{port}{path}", args=("--enable-logging=stderr", "--v=0"),
                      budget=5000, timeout=60)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    console = [line for line in run.stderr.splitlines() if "CONSOLE" in line]
    # a Chromium-family browser logs every console message at INFO; what makes one an error
    # is its text - an uncaught exception or an "Error:" of any kind.
    return [line for line in console if "Uncaught" in line or "Error" in line or "error" in line]


@pytest.mark.parametrize("path", ["/", "/history", "/snapshots", "/walktests", "/license", "/hedy"])
def test_every_route_boots_with_no_console_error(path):
    """The smoke test: each route, loaded as the real page, boots with ZERO
    error-level console messages."""
    assert _page_console_errors(path) == []


def _eval_index_js(func_names, exprs, prelude="", env=None, args=()):
    """Run functions lifted from index.html in a headless browser and return the
    String() of each expression in `exprs` (one browser launch for the batch).
    Skipped where no headless browser is found, like the packaging build test."""
    browser = _browser()
    if not browser:
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    if isinstance(exprs, str):
        exprs = [exprs]
    src = INDEX_HTML.read_text(encoding="utf-8")
    js = prelude + "\n" + "".join(
        _whole_function(src, name) + "\n" for name in func_names
    )
    js += (
        "try { document.getElementById('o').textContent = JSON.stringify(["
        + ",".join(f"String({e})" for e in exprs)
        + "]); } catch (e) { document.getElementById('o').textContent = 'ERR ' + e; }"
    )
    # The page and a private profile in a plain-named folder in $HOME (a snap
    # chromium cannot read /tmp), TMPDIR under pytest's temp: browser_run.
    out = _launch(page_html=f"<!doctype html><meta charset=utf-8><body><pre id=o></pre><script>{js}</script>",
                  args=args, budget=2000, timeout=60, env=env).stdout
    m = re.search(r'<pre id="o">(.*?)</pre>', out, re.S)
    assert m, out[:500]
    assert not m.group(1).startswith("ERR"), m.group(1)
    # The dump writes the text node with entities (a U+00A0 as &nbsp;):
    # read back the characters the page holds.
    import html as _html
    return json.loads(_html.unescape(m.group(1)))


def _js(bssid, vendor):
    return {"bssid": bssid, "vendor": vendor}


def test_vendor_family_grouping_runs_correctly_in_a_browser():
    """One headless-browser launch, three cases:
    - a real VAP family (04:42:1a:ba:aa:21/d4/d8 + the inferred local
      92:42:1a:ba:aa:2d) is one family; a lone Smart Innovation is not;
    - two BSSIDs with the same siblingKey but different non-null vendors are
      NOT a family - the case the cross-check guard exists for;
    - a null vendor still joins a family of one known vendor.
    """
    family = json.dumps([
        _js("04:42:1a:ba:aa:21", "ASUSTek COMPUTER INC."),
        _js("04:42:1a:ba:aa:24", "ASUSTek COMPUTER INC."),
        _js("04:42:1a:ba:aa:28", "ASUSTek COMPUTER INC."),
        _js("92:42:1a:ba:aa:2d", "ASUSTek COMPUTER INC."),
        _js("8c:85:80:81:25:cc", "Smart Innovation LLC"),
    ])
    disagree = json.dumps([_js("aa:bb:cc:11:22:30", "A"), _js("de:ad:be:11:22:3f", "B")])
    with_null = json.dumps([_js("aa:bb:cc:11:22:30", "A"), _js("de:ad:be:11:22:3f", None)])

    out = _eval_index_js(
        ("siblingKey", "sameVendorFamily", "vendorFamilyTints"),
        [
            f"JSON.stringify(vendorFamilyTints({family}))",
            f"JSON.stringify(vendorFamilyTints({disagree}))",
            f"JSON.stringify(vendorFamilyTints({with_null}))",
        ],
        prelude="const SIBLING_OCTET6_MASK = 0xF0; const TINT_PALETTE = 4;",
    )
    fam, dis, nul = (json.loads(x) for x in out)
    assert fam == [1, 1, 1, 1, 0]
    assert dis == [0, 0]
    assert nul == [1, 1]


def test_count_pieces_pluralise_inside_the_sentences_in_a_browser():
    """The page's own t() (Intl.PluralRules) run for real on the real
    en.json, for the two sentences that used to read "1 snapshots" and
    "1 of 1 areas". The sentence keys take the pluralised piece, so the noun
    follows its own count and not the sentence's."""
    prelude = (
        "const LOCALE = { lang: 'en', messages: "
        + json.dumps(_EN, ensure_ascii=False)
        + " };\nconst MESSAGES = LOCALE.messages;\n"
    )

    def site_counts(areas, snapshots, walktests):
        return (
            't("web.sites_site_counts", {'
            f' areas: t("web.count_areas", {{ count: {areas} }}),'
            f' snapshots: t("web.count_snapshots", {{ count: {snapshots} }}),'
            f' walktests: t("web.count_walktests", {{ count: {walktests} }}) }})'
        )

    def finished_early(done, planned):
        return (
            't("web.walktest_finished_early", {'
            f' done: {done}, planned: t("web.count_areas", {{ count: {planned} }}) }})'
        )

    out = _eval_index_js(
        ("t", "fmt"),
        [
            site_counts(1, 1, 1),
            site_counts(3, 3, 3),
            finished_early(1, 1),
            finished_early(2, 3),
            # a non-number count ("?" when no area has a surroundings block)
            # falls to the "other" form rather than throwing
            't("web.count_scans", { count: "?" })',
        ],
        prelude=prelude,
    )
    # the space after a count, and the one before a dot, are U+00A0
    assert out == [
        "1\u00a0area\u00a0· 1\u00a0snapshot\u00a0· 1\u00a0walk-test",
        "3\u00a0areas\u00a0· 3\u00a0snapshots\u00a0· 3\u00a0walk-tests",
        "Finished after 1 of 1\u00a0area",
        "Finished after 2 of 3\u00a0areas",
        "?\u00a0scans",
    ]


def test_a_router_that_derives_bssids_by_first_octet_lands_in_one_family():
    """Accepted coarseness, pinned. A WiFi 7 router seen on live hardware:
    30:c5:99:e1:4a:a4/85 is the global pair (2.4 + 5 GHz), and it derives the
    BSSIDs for two more SSIDs by mutating only the FIRST octet - 36:.. and
    3a:.. - leaving octets 2-6 identical. siblingKey ignores octets 1-3, so all
    six share a key and land in one family. That is one physical device, so it
    is not wrong; it is here to document that the mask cannot tell this apart
    from a radio's own VAPs, or from a 20-bit collision.
    """
    rows = json.dumps([
        _js("30:c5:99:e1:4a:a4", "ASUSTek COMPUTER INC."),
        _js("30:c5:99:e1:4a:a5", "ASUSTek COMPUTER INC."),
        _js("36:c5:99:e1:4a:a4", "ASUSTek COMPUTER INC."),
        _js("36:c5:99:e1:4a:a5", "ASUSTek COMPUTER INC."),
        _js("3a:c5:99:e1:4a:a4", "ASUSTek COMPUTER INC."),
        _js("3a:c5:99:e1:4a:a5", "ASUSTek COMPUTER INC."),
    ])
    out = _eval_index_js(
        ("siblingKey", "sameVendorFamily", "vendorFamilyTints"),
        [f"JSON.stringify(vendorFamilyTints({rows}))"],
        prelude="const SIBLING_OCTET6_MASK = 0xF0; const TINT_PALETTE = 4;",
    )
    tints = json.loads(out[0])
    assert tints == [1, 1, 1, 1, 1, 1]  # all one family, one tint


def test_adjacent_families_never_share_a_tint():
    """The graph-colouring pass, run for real in a headless browser.

    Five families A..E laid out so each touches the next in render order and
    E also wraps back onto a scattered member of A:
        A A | B B | C C | D D | E E | A
    A blind round-robin over the 4-tint palette would give A and E the same
    tint (1 and (4 % 4) + 1), and they are adjacent - the exact coincidence
    this pass exists to remove. First-fit colouring gives E tint 3 instead.
    """
    def r(prefix, o4, o5, lo, vendor):
        return _js(f"{prefix}:{o4}:{o5}:{lo}", vendor)

    rows = json.dumps([
        r("0a:0a:0a", "a1", "b1", "10", "AA"), r("0a:0a:0a", "a1", "b1", "11", "AA"),
        r("1b:1b:1b", "b2", "c2", "20", "BB"), r("1b:1b:1b", "b2", "c2", "21", "BB"),
        r("2c:2c:2c", "c3", "d3", "30", "CC"), r("2c:2c:2c", "c3", "d3", "31", "CC"),
        r("3d:3d:3d", "d4", "e4", "40", "DD"), r("3d:3d:3d", "d4", "e4", "41", "DD"),
        r("4e:4e:4e", "e5", "f5", "50", "EE"), r("4e:4e:4e", "e5", "f5", "51", "EE"),
        r("5a:0a:0a", "a1", "b1", "1f", "AA"),   # scattered third member of A
    ])
    out = _eval_index_js(
        ("siblingKey", "sameVendorFamily", "vendorFamilyTints"),
        [f"JSON.stringify(vendorFamilyTints({rows}))"],
        prelude="const SIBLING_OCTET6_MASK = 0xF0; const TINT_PALETTE = 4;",
    )
    tints = json.loads(out[0])
    assert tints == [1, 1, 2, 2, 1, 1, 2, 2, 3, 3, 1]
    # no two directly-adjacent rows from different families end up equal
    families = ["A", "A", "B", "B", "C", "C", "D", "D", "E", "E", "A"]
    for i in range(1, len(tints)):
        if families[i] != families[i - 1]:
            assert tints[i] != tints[i - 1], (i, tints)


def _vendor_tips(history: bool) -> list[str]:
    """The vendor cell's tooltip for the same six rows, live or in an opened file."""
    universal, local = (":".join([first, *["00"] * 5]) for first in ("00", "02"))
    rows = [
        {"bssid": universal, "vendor": None, "vendor_basis": "unknown"},
        {"bssid": universal, "vendor": None, "vendor_basis": None},
        {"bssid": local, "vendor": None, "vendor_basis": "unknown"},
        {"bssid": local, "vendor": "Synth", "vendor_basis": "inferred-from-bssid"},
        {"bssid": universal, "vendor": "Synth", "vendor_basis": "oui"},
        {"bssid": local, "vendor": None, "vendor_basis": None},
    ]
    return _eval_index_js(("describeVendorBasis", "hasOui"),
                          [f"describeVendorBasis({json.dumps(row)})" for row in rows],
                          prelude=f"const HISTORY_MODE = {json.dumps(history)}; const t = (key) => key;")


@pytest.mark.parametrize("history, nobody", [(False, "web.vendor_unlisted"), (True, "web.vendor_not_recorded")],
                         ids=["a scan made here", "an opened file"])
def test_the_vendor_tooltip_says_why_nobody_is_named(history, nobody):
    """An address with an OUI is not "no OUI to read"; a locally administered
    one, and every row with a vendor, keep their sentence."""
    assert _vendor_tips(history) == [
        nobody, nobody, "web.vendor_basis.unknown", "web.vendor_basis.inferred-from-bssid", "web.vendor_basis.oui",
        "null"]


# --- vendor table usability (commit B) --------------------------------


def test_the_numeric_cells_render_correctly_in_a_browser():
    """vendorNumCell: utilisation as a percentage of 255, station count as a
    plain integer, and None as the unknown dash in either mode - not 0%."""
    out = _eval_index_js(
        ("vendorNumCell",),
        [
            "vendorNumCell(35, true).textContent",    # 35/255 -> 14%
            "vendorNumCell(255, true).textContent",   # -> 100%
            "vendorNumCell(0, true).textContent",     # a real 0 -> 0%, not "-"
            "vendorNumCell(null, true).textContent",  # absent -> "-"
            "vendorNumCell(3, false).textContent",    # station count, plain
            "vendorNumCell(0, false).textContent",
            "vendorNumCell(null, false).textContent",
        ],
        prelude="const t = (k) => (k === 'cell.unknown' ? '-' : k);",
    )
    assert out == ["14%", "100%", "0%", "-", "3", "0", "-"]


def test_the_scan_table_numeric_headers_align_with_their_cells():
    """channel/width/centre/signal cells get .num (right-aligned); their <th>
    must too, or every numeric header sits left of the numbers under it. The
    vendor table already does this; renderTable did not."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    head = _function_body(html, "renderNetworksTable")  # renderTable's drawing
    # both the header <th> and the body <td> pick up .num from the same flag
    assert 'if (column.num) th.classList.add("num");' in head
    assert 'if (column.num) td.classList.add("num");' in head
    # and the columns that carry the flag are the numeric ones
    columns = html[html.index("const COLUMNS = ["): html.index("];", html.index("const COLUMNS = ["))]
    for key in ('"channel"', '"width_mhz"', '"center_freq_mhz"', '"signal_dbm"'):
        seg = columns[columns.index(key): columns.index(key) + 120]
        assert "num: true" in seg, key


def test_the_numeric_columns_align_header_with_cells_and_carry_a_tooltip():
    html = INDEX_HTML.read_text(encoding="utf-8")
    # .num right-aligns anything now, not just <td> - so a <th> can use it.
    assert ".num { text-align: right; }" in html
    assert "td.num { text-align: right; }" not in html
    header_loop = _function_body(html, "renderVendorTable")
    assert 'if (col.num) th.classList.add("num");' in header_loop
    assert "if (col.tip) th.title = t(col.tip);" in header_loop
    # the two numeric headers declare both num and a tip key
    assert 'num: true, tip: "web.stations_tip"' in html
    assert 'num: true, tip: "web.utilisation_tip"' in html
    body = _function_body(html, "vendorNumCell")
    assert "Math.round(value / 255 * 100)" in body


# --- provenance, exit code, and the chart notes (no more disclosure) --------
#
# The Advanced disclosure is gone. Interface + source is one always-on dim
# line; the exit code is one dim line under the error; the three "how this was
# produced" notes render directly under the RSSI chart.

_EN = json.loads(
    (Path(__file__).resolve().parents[1] / "glimta" / "locales" / "en.json")
    .read_text(encoding="utf-8")
)


def test_the_advanced_disclosure_is_gone():
    html = INDEX_HTML.read_text(encoding="utf-8")
    for gone in (
        'id="advanced-toggle"', 'id="advanced"', "setAdvancedOpen", "advancedOpen",
        "web.advanced_show", "web.advanced_hide",
    ):
        assert gone not in html, gone
    for gone in ("web.advanced_show", "web.advanced_hide", "web.advanced_source",
                 "web.advanced_exit_code"):
        assert gone not in _EN, gone


def test_the_scan_via_line_is_removed_from_the_ui():
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "web.scan_via" not in html and "renderScanVia" not in html
    assert "web.scan_via" not in _EN
    # The /api/interfaces field stays (backend provenance) - only the line goes.
    assert 'scanVia' not in _function_body(html, "loadInterfaces")


def test_provenance_is_the_status_lines_title_not_a_line_of_its_own():
    """The interface and the source went from a dim line under
    the header into the status line's title, with the exact stamp - still
    out of the headline, still reachable, one line fewer."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert 'id="provenance"' not in html and "web.provenance" not in html
    assert "web.provenance" not in _EN
    meta = _function_body(html, "renderMeta")
    assert 'el("meta").title = [DATA.scanned_at, DATA.interface, DATA.source]' in meta
    # still kept out of the headline summary
    assert "interface" not in _EN["web.summary"] and "source" not in _EN["web.summary"]
    assert _EN["web.summary"] == "{total} · {hidden} hidden · {time}"


def test_the_exit_code_is_a_dim_line_under_the_error():
    html = INDEX_HTML.read_text(encoding="utf-8")
    # Still out of the sentence - the `));` right after the fallback is load-bearing.
    load = _function_body(html, "load")
    assert ': (body.error || t("web.error_scan_failed_fallback")), body.blocked);' in load
    assert "scanExitCode = response.status === 409 ? null : (body.exit_code ?? null);" in load
    # Its own <p>, right after #error, filled by renderScanExitCode and cleared
    # by a clean scan.
    assert html.index('<div id="error"') < html.index('id="scan-exit-code"') < html.index('id="stale"')
    assert "renderScanExitCode()" in _function_body(html, "hideError")
    sec = _function_body(html, "renderScanExitCode")
    assert 'el("scan-exit-code")' in sec and "scanExitCode === null" in sec
    assert 't("web.scan_exit_code"' in sec


def test_the_making_of_notes_render_under_the_rssi_chart():
    """The interface-split, mock-flat and scan-dip notes explain what is drawn
    in the RSSI chart, so they render in a #rssi-notes box directly under it -
    each only while its mark is in the window. renderLinkNotes keeps only the
    notes that point at a mark on the chart (gap, outage, ambiguous/none)."""
    html = INDEX_HTML.read_text(encoding="utf-8")

    assert html.index('id="rssi"') < html.index('id="rssi-notes"') < html.index('id="link-notes"')

    notes = _function_body(html, "renderLinkNotes")
    assert 't("web.note_gap")' in notes and 't("web.note_outage")' in notes
    for moved in ("web.note_mock_flat", "web.note_scan", "web.note_interfaces"):
        assert moved not in notes, moved
    assert "renderRssiNotes(" in _function_body(html, "renderLink")

    box = _function_body(html, "renderRssiNotes")
    assert 'el("rssi-notes")' in box
    assert 'if (ifaces.differ) {' in box and 't("web.note_interfaces"' in box
    assert "if (isMock) lines.push(t(\"web.note_mock_flat\"));" in box
    assert "if (drawn.scans.length) lines.push(t(\"web.note_scan\"));" in box
    assert _EN["web.note_scan"].startswith("Shaded band:")  # the mark is a band, and the note says so
    # the shortened wording, and the mock variant retired
    assert _EN["web.note_interfaces"] == "This panel follows {link}; the scan ran on {scan}."
    assert "web.note_interfaces_mock" not in _EN and "web.note_interfaces_mock" not in html

    # A link error clears them - the chart they annotate is gone.
    assert 'el("rssi-notes").textContent = "";' in _function_body(html, "showLinkError")


def test_the_ambiguous_link_note_points_at_the_dropdown_not_a_restart():
    """The "Follow:" menu (commit 6) is the remedy, so the old "restart with
    --link-interface" instruction is stale: the note points at the control -
    by what it does, not by where it sits (no layout words)."""
    note = _EN["web.note_link_ambiguous"]
    assert note == (
        "Both {connected} are connected, so this panel can't tell which one to "
        "show. Pick one to follow."
    )
    assert "restart" not in note.lower() and "--link-interface" not in note
    assert "{connected}" in note
    # renderLinkNotes still feeds it the joined interface list, joined in the
    # page's language, not with an English " and "
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "renderLinkNotes")
    assert "connected: formatListWords(ifaces.connected || [])" in body
    assert '" and "' not in body


#: Two connected adapters, the "ambiguous" link state, read in each language
#: the page speaks: the list inside the note is joined by the browser's
#: Intl.ListFormat for <html lang>, so a German page says "und", not "and".
_LIST_JOINER = {"en": "and", "tr": "ve", "sv": "och", "de": "und"}


@pytest.mark.parametrize("lang", sorted(_LIST_JOINER))
def test_the_connected_interfaces_are_joined_in_the_pages_language(lang):
    messages = _EN if lang == "en" else _locale(lang)
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', '<div id=\"link-notes\"></div>');\n"
        "const el = (id) => document.getElementById(id);\n"
        f"const LOCALE = {{ lang: {json.dumps(lang)} }};\n"
        f"const MESSAGES = {json.dumps({'web.note_link_ambiguous': messages['web.note_link_ambiguous']}, ensure_ascii=False)};\n"
        "function t(key, params) { return MESSAGES[key].replace(/\\{(\\w+)\\}/g, (m, n) => params[n]); }\n"
        "const LINK = { interfaces: { choice: 'ambiguous', connected: ['wlp2s0', 'wlx025a563e91c4'] } };\n"
    )
    (note,) = _eval_index_js(["formatListWords", "renderLinkNotes"],
                             "(renderLinkNotes({ gapCount: 0, outages: [], noSignal: [] }), el('link-notes').textContent)",
                             prelude=prelude)
    joined = f"wlp2s0 {_LIST_JOINER[lang]} wlx025a563e91c4"
    assert joined in note, note
    assert note == messages["web.note_link_ambiguous"].replace("{connected}", joined)
    if lang != "en":
        assert " and " not in note


def test_what_each_download_holds_is_the_links_own_title():
    """The one-line note under the download row is gone (it moved
    the buttons about and read as a justification); each link says what
    its file holds in its title, one sentence each, no "since"."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert 'id="export-note"' not in html and "web.export_note" not in html
    assert "web.export_note" not in _EN
    assert 'el("export-json").title = t("web.export_json_title");' in html
    assert 'el("export-csv").title = t("web.export_csv_title");' in html
    assert _EN["web.export_json_title"] == "The complete record of this scan."
    assert _EN["web.export_csv_title"] == "A table of the networks. Occupied frequency ranges are not included."


def test_a_single_band_adapter_leaves_the_upper_panels_empty():
    """Confirmed on hardware: the adapter has no 5 GHz radio, so that panel is
    empty - and since 5 and 6 GHz were split apart, so is the 6 GHz one. Both
    must still be drawn with their full axes: a panel that vanished, or one that
    shrank to fit no data, would suggest the band was not looked at."""
    scanner = MockScanner(
        scan_fixture=FIXTURES / "intel-scan-single-band.txt",
        dev_fixture=FIXTURES / "intel-ax56-iw-dev.txt",
        link_fixture=FIXTURES / "intel-link-mcs-both.txt",
    )
    with TestClient(create_app(scanner)) as c:
        panels = c.get("/api/scan").json()["spectrum"]["panels"]

    assert [p["panel"] for p in panels] == ["2.4", "5", "6"]
    assert [p["count"] for p in panels] == [2, 0, 0]
    for empty, base in ((panels[1], (5150, 5895)), (panels[2], (5945, 6425))):
        assert empty["bells"] == [] and empty["stems"] == []
        assert (empty["axis"]["low_mhz"], empty["axis"]["high_mhz"]) == base
        assert empty["channel_ticks"] and empty["dbm_grid"]


def test_a_single_band_mock_agrees_with_itself():
    """All three recordings come from the same machine, so nothing disagrees."""
    scanner = MockScanner(
        scan_fixture=FIXTURES / "intel-scan-single-band.txt",
        dev_fixture=FIXTURES / "intel-ax56-iw-dev.txt",
        link_fixture=FIXTURES / "intel-link-mcs-both.txt",
    )
    assert scanner.fixture_interfaces_differ() is False
    with TestClient(create_app(scanner)) as c:
        interfaces = c.get("/api/link").json()["interfaces"]
    assert [i["name"] for i in interfaces.pop("all")] == ["wlx025a563e91c4", "wlp7s0"]
    assert interfaces == {
        "link": "wlp7s0",
        "scan": "wlp7s0",
        "differ": False,
        "choice": "auto",
        "connected": ["wlp7s0"],
    }


def test_three_panels_in_the_right_order(payload):
    panels = payload["spectrum"]["panels"]
    assert [p["panel"] for p in panels] == ["2.4", "5", "6"]
    assert [p["count"] for p in panels] == [7, 13, 0]


# --- the interfaces endpoint -----------------------------------------------


def test_api_interfaces(client):
    data = client.get("/api/interfaces").json()
    assert [i["name"] for i in data["interfaces"]] == ["wlx025a563e91c4", "wlp7s0"]


# --- error mapping ---------------------------------------------------------


class _FailingScanner(IwTextScanner):
    def __init__(self, error):
        self.error = error

    def list_interfaces(self):
        raise self.error

    def resolve_interface(self, requested=None):
        raise self.error

    def raw_scan(self, interface):
        raise self.error

    def raw_link(self, interface):
        raise self.error

    def source_label(self, interface):
        return "test"


@pytest.mark.parametrize(
    "error, exit_code",
    [
        (AmbiguousInterface(["wlan0", "wlan1"]), 2),
        (ScanFailed("could not run iw"), 3),
    ],
)
def test_scanner_error_maps_to_503_with_the_exit_code(error, exit_code):
    """The server is up but cannot scan: 503 plus the CLI's own exit code."""
    with TestClient(create_app(_FailingScanner(error)), raise_server_exceptions=False) as c:
        response = c.get("/api/scan")
    assert response.status_code == 503
    body = response.json()
    assert body["exit_code"] == exit_code
    assert body["error"]


_HELPER_COMMAND = "pkexec /usr/libexec/glimta-scan-helper wlp2s0"


def test_a_failed_scan_keeps_the_command_out_of_the_sentence_and_in_detail():
    """Measured 2026-09-17 (AX210 firmware crash): the page used to show
    "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed:
    Network is down (-100)" as THE message. `error` is now a sentence that
    says what to do; the command and iw's words travel as `detail`, for the
    page's dim line underneath."""
    error = IwFailed(_HELPER_COMMAND, "command failed: No such device (-19)", 3)
    with TestClient(create_app(_FailingScanner(error)), raise_server_exceptions=False) as c:
        body = c.get("/api/scan").json()
    assert "pkexec" not in body["error"] and "exit code" not in body["error"]
    assert body["detail"] == (
        "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed: "
        "No such device (-19)"
    )
    assert body["exit_code"] == 3


def test_an_interface_that_is_down_is_told_by_name_with_the_picker_as_remedy():
    error = ScanInterfaceDown(
        _HELPER_COMMAND, "command failed: Network is down (-100)", 3, interface="wlp2s0"
    )
    with TestClient(create_app(_FailingScanner(error)), raise_server_exceptions=False) as c:
        body = c.get("/api/scan").json()
    assert body["error"] == (
        "wlp2s0 is down. Pick another card, or bring the adapter up and try again."
    )
    assert "Network is down (-100)" in body["detail"]
    assert body["exit_code"] == 3


def test_a_failure_with_no_command_behind_it_sends_no_detail():
    with TestClient(
        create_app(_FailingScanner(AmbiguousInterface(["wlan0", "wlan1"]))),
        raise_server_exceptions=False,
    ) as c:
        body = c.get("/api/scan").json()
    assert "detail" not in body


def test_the_command_is_a_dim_line_between_the_sentence_and_the_exit_code():
    """Neither the command nor the exit code is the primary text: two dim
    <p class="meta"> lines under #error, filled from body.detail and
    body.exit_code, cleared by a clean scan and by the pick-a-card state."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert html.index('<div id="error"') < html.index('id="scan-diagnostic"') \
        < html.index('id="scan-exit-code"') < html.index('id="stale"')
    assert '<p class="meta" id="scan-diagnostic" hidden></p>' in html
    load = _function_body(html, "load")
    assert "scanDiagnostic = response.status === 409 ? null : (body.detail ?? null);" in load
    # still the sentence, still nothing else joined onto it
    assert ': (body.error || t("web.error_scan_failed_fallback")), body.blocked);' in load
    assert "renderScanDiagnostic()" in _function_body(html, "hideError")
    diag = _function_body(html, "renderScanDiagnostic")
    assert 'el("scan-diagnostic")' in diag and "scanDiagnostic === null" in diag
    # the pick-a-card branch clears it alongside the exit code
    branch = load[load.index("if (body.ambiguous_interface)"):load.index("return;", load.index("if (body.ambiguous_interface)"))]
    assert "showPickNeededState();" in branch
    assert "scanDiagnostic = null;" in _function_body(html, "showPickNeededState")


# --- one scan at a time ----------------------------------------------------


class _SlowScanner(MockScanner):
    """A scanner whose scan blocks, so overlapping requests can be observed."""

    def __init__(self):
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def raw_scan(self, interface):
        self.started.set()
        self.release.wait(timeout=5)
        return super().raw_scan(interface)


def test_second_request_during_a_scan_gets_409():
    """`iw scan` takes seconds; an overlapping scan is not queued."""
    scanner = _SlowScanner()
    app = create_app(scanner)
    with TestClient(app) as client:
        outcome = {}

        def first():
            outcome["status"] = client.get("/api/scan").status_code

        thread = threading.Thread(target=first)
        thread.start()
        assert scanner.started.wait(timeout=5)

        second = client.get("/api/scan")
        assert second.status_code == 409
        assert second.json()["busy"] is True

        scanner.release.set()
        thread.join(timeout=5)
    assert outcome["status"] == 200


def test_lock_is_released_after_a_scan(client):
    """The lock must free up afterwards, so a second request returns 200."""
    assert client.get("/api/scan").status_code == 200
    assert client.get("/api/scan").status_code == 200


def test_lock_is_released_after_a_failure():
    """On error the lock must open too, or the server sticks at 409 forever."""
    app = create_app(_FailingScanner(ScanFailed("broken")))
    with TestClient(app, raise_server_exceptions=False) as c:
        assert c.get("/api/scan").status_code == 503
        assert c.get("/api/scan").status_code == 503  # not 409
    assert app.state.service.busy is False


# --- the page --------------------------------------------------------------


def test_the_page_only_fetches_endpoints_that_exist():
    """The other half of the contract: the page must not ask for a path that is
    not served. The JavaScript cannot be run here, so the URLs are read out of
    the file and checked against the route table.

    This is a REGEX, not a JS parser - it captures whatever sits between
    `fetch("` and the next `"`, nothing more. It sees straight through
    `fetch("/api/x" + query)` (captures the exact route path `/api/x`, which
    is what gets checked below) but is fooled by a query string written
    INSIDE that first literal - `fetch("/api/x?id=" + id)` captures
    `/api/x?id=` (the literal up to its own closing quote), which is not a
    registered route and fails this test even though the real request is
    fine. When a new fetch() call needs a query string, keep the base path
    as its own literal and concatenate the `?...` part separately, the way
    every existing call in this file already does - do not fold `?` into
    the first string."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    fetched = set(re.findall(r'fetch\("([^"]+)"', html))
    paths = {route.path for route in create_app(MockScanner()).routes}
    assert fetched, "no fetch() calls found - has the page changed shape?"
    assert fetched <= paths, f"the page fetches paths that are not served: {fetched - paths}"


def test_the_favicon_is_served_as_an_image(client):
    """The page carries no <link rel="icon">: browsers ask for /favicon.ico on
    their own. That is the decision, and it has a cost worth a test - nothing
    in index.html refers to this route, so removing it breaks nothing that any
    other test looks at. The tab quietly loses its icon.

    The content type is checked, not just the status. Starlette guesses a type
    from the suffix through `mimetypes`, which reads the system MIME database;
    where that database is absent - a minimal build root, which is where the
    suite runs during an rpm build - the guess fails and the fallback is
    text/plain. The route names the type explicitly, and this is what notices
    if it stops doing so.

    And the bytes, because a route can serve the wrong file with the right
    header: 00 00 01 00 is the ICO signature.
    """
    response = client.get("/favicon.ico")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/"), (
        response.headers["content-type"]
    )
    assert response.content[:4] == b"\x00\x00\x01\x00"


# --- the page's own wiring -------------------------------------------------
#
# The JavaScript cannot be executed here, so the invariants that matter are
# checked against its source. Crude, but it is the difference between a rule
# nobody can break by accident and a comment nobody reads.


def _function_body(script: str, name: str) -> str:
    """The text of one function declaration, by brace matching."""
    start = script.index(f"function {name}(")
    opening = script.index("{", start)
    depth = 0
    for i in range(opening, len(script)):
        if script[i] == "{":
            depth += 1
        elif script[i] == "}":
            depth -= 1
            if depth == 0:
                return script[opening : i + 1]
    raise AssertionError(f"unbalanced braces in {name}")


def _arrow_listener_body(script: str, anchor: str) -> str:
    """The body of an anonymous arrow-function event listener, found by its
    exact `el(...).addEventListener("event", ... => {` prefix - unlike
    `_function_body` above, there is no `function NAME(` to anchor on."""
    start = script.index(anchor)
    opening = script.index("{", start)
    depth = 0
    for i in range(opening, len(script)):
        if script[i] == "{":
            depth += 1
        elif script[i] == "}":
            depth -= 1
            if depth == 0:
                return script[opening : i + 1]
    raise AssertionError(f"unbalanced braces after {anchor!r}")


# Everything the two-second link poll can reach. None of it may touch the
# interface picker.
_POLLING_FUNCTIONS = [
    "pollLink",
    "renderLink",
    "renderLinkFields",
    "renderRssi",
    "rssiStripSpec",
    "timeStripFacts",
    "drawTimeStrip",
    "chartMount",
    "renderRssiTitle",
    "renderLinkNotes",
    "renderRssiNotes",
    "renderLinkPicker",
    "disconnectedStatus",
    "showLinkError",
]


def test_link_polling_never_rebuilds_the_interface_picker():
    """The picker is a user's choice, and a background poll must not move it.

    Rebuilding the <select> every two seconds would reset the selection to
    whatever the last response implied, so a choice made between two ticks
    would be silently undone. The poll DOES feed the list now - but only
    through syncLiveInterfaces, which redraws nothing unless the list of
    cards itself changed (its own tests below).
    """
    script = INDEX_HTML.read_text(encoding="utf-8")
    for name in _POLLING_FUNCTIONS:
        body = _function_body(script, name)
        assert "renderPicker" not in body, f"{name} rebuilds the picker"
        assert "chosenInterface" not in body, f"{name} touches the user's choice"
        assert "scanInterface" not in body, f"{name} touches the scan interface"
    poll = _function_body(script, "pollLink")
    assert "syncLiveInterfaces((body.interfaces || {}).all);" in poll
    sync = _function_body(script, "syncLiveInterfaces")
    # the change gate comes before anything is touched
    assert sync.index("if (interfaceListKey(list) === interfaceListKey(INTERFACES)) return;") \
        < sync.index("INTERFACES = list;") < sync.index("renderPicker();")


def test_the_link_panel_has_its_own_interface_menu_when_ambiguous():
    """A per-request pick for which connection the panel follows, from the page
    itself. The menu lives in the link panel, shows only when two or more
    adapters are associated, and its choice rides on every poll - the server
    keeps none."""
    html = INDEX_HTML.read_text(encoding="utf-8")

    link_section = html[html.index('<section id="link"'):
                        html.index("</section>", html.index('<section id="link"'))]
    assert 'id="link-iface-picker"' in link_section and 'id="link-iface"' in link_section

    picker = _function_body(html, "renderLinkPicker")
    assert "offered.length < 2" in picker          # shown only for a real choice
    assert "linkInterface = " not in picker        # the pick is the user's: only the menu changes it
    assert "name === linkInterface" in picker      # selection from the var, not the response

    poll = _function_body(html, "pollLink")
    assert 'linkInterface ? "?interface=" + encodeURIComponent(linkInterface)' in poll
    assert "renderLinkPicker((LINK.interfaces || {}).connected || []);" in _function_body(html, "renderLink")
    assert 'el("link-iface").addEventListener("change"' in html
    assert 'linkInterface = el("link-iface").value || null;' in html
    # no rescan - the panel just follows the other connection from the next poll
    change = html[html.index('el("link-iface").addEventListener'):]
    assert "load()" not in change[:change.index("});")]


def test_an_explicit_choice_is_not_overwritten_by_the_response():
    """The page keeps "what the user asked for" and "what the scan used" apart.

    Assigning the response's interface straight back into the selection is how
    a server that ignores the request silently moves the picker instead of the
    page reporting that it was ignored.
    """
    script = INDEX_HTML.read_text(encoding="utf-8")
    load = _function_body(script, "load")
    assert "chosenInterface = null" in load  # cleared, not fed back in
    assert "web.notice_interface_ignored" in load  # and the difference is announced
    assert "scanInterface = chosen" not in script


def test_root_returns_html(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "Glimta" in response.text


def test_the_header_is_the_wordmark_and_still_says_its_name(client):
    """The title is a logo now, and a logo has no text for a screen reader.

    Three things are asserted together because dropping any one of them looks
    fine on screen. The plain <h1>Glimta</h1> must be gone, or the page shows
    the word twice. The <svg> must carry role="img" and aria-label, or the
    heading has no accessible name at all - the name used to come free from
    the text node, and nothing else on the page supplies one: there is no
    sr-only class here. And the drawing must actually be in the markup, since
    an empty <svg> with the right attributes passes the first two.
    """
    body = client.get("/").text
    assert "<h1>Glimta</h1>" not in body

    heading = body[body.index("<h1>") : body.index("</h1>")]
    assert 'role="img"' in heading
    assert 'aria-label="Glimta"' in heading
    assert "<path " in heading  # the wordmark itself, not just its label


def test_the_header_splits_into_a_left_brand_and_right_controls(client):
    """The wordmark and edition name sit together on the left; the scan count,
    the interface picker and Rescan are grouped on the right. Two flex groups,
    not one wrapping row - so the split survives a narrow window."""
    html = client.get("/").text
    header = html[html.index("<header>") : html.index("</header>")]

    brand = header[header.index('<div class="brand">') : header.index('<div class="controls-right">')]
    right = header[header.index('<div class="controls-right">') :]
    assert "<h1>" in brand and 'id="license-note"' in brand and 'id="mock-badge"' in brand
    assert 'id="meta"' in right and 'id="iface-picker"' in right and 'id="rescan"' in right
    assert 'id="meta"' not in brand and 'id="rescan"' not in brand

    css = html[html.index("<style>") : html.index("</style>")]
    assert "header .controls-right {" in css
    assert "margin-left: auto;" in css  # the right group stays hard right, even wrapped
    assert "justify-content: flex-end;" in css


# --- the footer ----------------------------------------------------------------


def test_the_footer_carries_copyright_licence_version_and_the_home_link(client):
    html = client.get("/").text
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert src.index('id="vendor-table"') < src.index("<footer") < src.index("<!--i18n-->")
    footer = html[html.index("<footer") : html.index("</footer>") + len("</footer>")]

    assert 'id="footer-copyright"' in footer
    assert 'id="footer-license"' in footer
    assert 'id="footer-version" hidden' in footer  # filled once /api/interfaces answers
    assert '<a id="footer-home" href="https://glimta.app" target="_blank" rel="noopener">' in footer

    # No FAQ/Help link: that one waits for the glimta.app site.
    assert "faq" not in footer.lower() and "help" not in footer.lower()

    # Static text is set at init, the version through renderFooterVersion.
    assert 'el("footer-copyright").textContent = t("web.footer_copyright");' in html
    assert 'el("footer-license").textContent = t("web.footer_license");' in html
    assert 'el("footer-home").textContent = t("web.footer_home");' in html
    assert "renderFooterVersion(version);" in _function_body(html, "loadInterfaces")
    assert "version = body.version || null;" in _function_body(html, "loadInterfaces")

    fv = _function_body(html, "renderFooterVersion")
    assert "span.hidden = !version;" in fv
    assert 't("web.footer_version", { version }' in fv

    # Centred, not left-aligned with the rest of the page.
    css = html[html.index("  footer {") : html.index("}", html.index("  footer {"))]
    assert "justify-content: center;" in css


def test_the_footer_values_are_repo_backed(client):
    """Nothing invented: the licence is what LICENSE / pyproject declare, the
    home link is pyproject's Homepage, the copyright is the project name (no
    person's name), and the version placeholder defers to
    glimta.version.version()."""
    en = _EN
    assert en["web.footer_license"] == "Apache-2.0"        # pyproject license, LICENSE
    assert en["web.footer_home"] == "glimta.app"           # pyproject [project.urls] Homepage
    assert en["web.footer_copyright"] == "© 2026 Glimta"   # pyproject `name`, repo's own year
    assert en["web.footer_version"] == "v{version}"        # the number itself is not written here
    # and the endpoint that feeds it defers to the one source
    from glimta.version import version

    body = client.get("/api/interfaces").json()
    assert body["version"] == version()


def test_the_footer_renders_with_real_values_in_a_browser():
    """Full page in a headless browser: the static parts show, and the version span is
    filled from /api/interfaces (mock server, so version() is the installed
    0.1.0)."""
    dom = _render_page_dom()
    footer = dom[dom.index("<footer") : dom.index("</footer>") + len("</footer>")]

    assert "© 2026 Glimta" in footer
    assert "Apache-2.0" in footer
    assert ">glimta.app<" in footer and 'href="https://glimta.app"' in footer
    # version span no longer hidden, and carrying the installed number
    from glimta.version import version

    assert f"v{version()}" in footer
    assert 'id="footer-version" hidden' not in footer


# --- the page in each translated language --------------------------------------
#
# Three representative screens served with --lang <lang> by the real mock
# server and rendered in a headless browser: the words on screen come from
# that language's file, and the document says which language it is in. One
# test per screen, parametrised over the languages, not a copy per language.
# A translation may equal English ("Live", "Signal", "Band" are right in
# German), so no label is required to differ; that the language was loaded
# at all is shown by <html lang> and by a label that does differ in every
# translated language (web.rescan, checked below).

_LOCALES_DIR = Path(__file__).resolve().parents[1] / "glimta" / "locales"
_TRANSLATED = ("tr", "sv", "de")


def _locale(lang: str) -> dict:
    return json.loads((_LOCALES_DIR / f"{lang}.json").read_text(encoding="utf-8"))


def _messages(lang: str) -> dict:
    """The catalogue a page in `lang` is served with: en.json itself for
    English, the translation otherwise."""
    return _EN if lang == "en" else _locale(lang)


def _with_german(widths) -> list:
    """(width, lang) for a layout test: every width in English, and the two
    ends of the range again in German - the longest of the translations
    (all of them were measured) - so a translation that no longer fits
    fails here rather than on a user's screen."""
    return [(w, "en") for w in widths] + [(w, "de") for w in (600, 1400)]


@pytest.mark.parametrize("lang", _TRANSLATED)
def test_the_main_page_speaks_the_language_asked_for(lang):
    messages = _locale(lang)
    dom = _render_page_dom("--lang", lang)
    assert f'<html lang="{lang}">' in dom
    for key in ("web.nav_live", "web.nav_history", "web.nav_snapshots", "web.table_title", "web.rescan"):
        assert messages[key] in dom, key
    # the language was really loaded: a label every translation words
    # differently from English is on screen, and the English one is not
    assert messages["web.rescan"] != _EN["web.rescan"]
    assert f">{_EN['web.rescan']}<" not in dom


@pytest.mark.parametrize("lang", _TRANSLATED)
def test_the_licence_page_speaks_the_language_asked_for(lang):
    messages = _locale(lang)
    dom = _render_page_dom("--lang", lang, path="/license")
    assert f'<html lang="{lang}">' in dom
    for key in ("web.license_title", "web.license_activate_title", "web.license_key_label", "web.license_activate"):
        assert messages[key] in dom, key
    assert "Activate this computer" not in dom


@pytest.mark.parametrize("lang", _TRANSLATED)
def test_the_signal_chart_legend_speaks_the_language_asked_for(lang):
    messages = _locale(lang)
    dom = _render_page_dom("--lang", lang)
    for key in ("web.legend_bell", "web.legend_stem", "web.legend_overlap"):
        assert messages[key] in dom, key
    assert messages["web.note_gap"][:40] in dom and messages["web.note_outage"][:30] in dom
    assert "filled area with an outline" not in dom


# --- the desktop-only "Open in web browser" link -------------------------------


def test_the_open_in_browser_link_is_markup_gated_on_client_desktop(client):
    html = client.get("/").text
    # The last item of the footer, hidden by default, target=_blank so the
    # desktop window can intercept the activation as a new-view request.
    footer = html[html.index("<footer") : html.index("</footer>")]
    items = re.findall(r'<(?:a|span|button) id="([^"]+)"', footer)
    assert items[-2:] == ["footer-home", "open-in-browser"]
    assert '<a id="open-in-browser" target="_blank" rel="noopener" hidden>' in footer

    # Shown only for ?client=desktop; href is the same server without the mark.
    assert 'IN_DESKTOP_WINDOW = _closeMark.get("client") === "desktop";' in html
    init = html[html.index('if (IN_DESKTOP_WINDOW) {\n  const link') :][:400]
    assert 'link.href = location.origin + "/";' in init
    assert 'link.textContent = t("web.open_in_browser");' in init
    assert "link.hidden = false;" in init
    assert _EN["web.open_in_browser"] == "Open in web browser"


def test_the_open_in_browser_link_appears_for_client_desktop_in_a_browser():
    """Full page in a headless browser with ?client=desktop: the link is un-hidden, its
    text is set, and the href points back at the same origin with no mark."""
    dom = _render_page_dom(path="/?client=desktop")
    m = re.search(r'<a id="open-in-browser"([^>]*)>([^<]*)</a>', dom[dom.index("<footer") : dom.index("</footer>")])
    assert m and "hidden" not in m.group(1) and m.group(2) == "Open in web browser"
    href = re.search(r'href="([^"]*)"', m.group(1)).group(1)
    assert href.endswith("/") and "client=desktop" not in href


def _footers_served(lang: str) -> dict:
    """The footer of the served page in `lang`, laid out in the desktop
    window's mode and in an ordinary tab, 1100 and 390 px wide: per
    "<mode> <width>", what the row holds. Each page is in a frame of that
    width - a headless window does not get as narrow as 390 px. `with_revoke`
    is the same row with the longest item that can join it on show.

    The frames stand in a page of the test's own. They used to stand in the
    served page itself, emptied by a script while it was still loading; now
    and then the browser's virtual time then stood still, with no request
    open, and the browser never ended."""
    import html as _html

    frames = """<!doctype html><html><head><meta charset="utf-8"></head><body><script>
const read = (d, w) => {
  const footer = d.getElementById('footer'), box = footer.getBoundingClientRect();
  const shown = [...footer.children].filter((n) => n.getClientRects().length);
  return { ids: shown.map((n) => n.id), texts: shown.map((n) => n.textContent),
    tops: shown.map((n) => Math.round(n.getBoundingClientRect().top)),
    out: shown.filter((n) => { const r = n.getBoundingClientRect(); return r.left < box.left - 0.5 || r.right > box.right + 0.5; }).map((n) => n.id),
    overflow: footer.scrollWidth - footer.clientWidth,
    styles: shown.map((n) => { const s = w.getComputedStyle(n), b = w.getComputedStyle(n, '::before');
      return [s.color, s.fontSize, s.textDecorationLine, s.marginLeft, b.content, b.color].join(' | '); }) }; };
const one = (mode, width) => new Promise((done) => {
  const f = document.createElement('iframe'); f.style.cssText = 'border:0;height:900px;width:' + width + 'px';
  f.src = mode === 'desktop' ? '/?client=desktop' : '/'; document.body.appendChild(f);
  let tries = 0; const poll = setInterval(() => {
    const d = f.contentDocument, v = d && d.getElementById('footer-version');
    if (!(v && !v.hidden) && ++tries < 200) return;
    clearInterval(poll);
    const got = { width: f.contentWindow.innerWidth, ...read(d, f.contentWindow) };
    const link = d.getElementById('open-in-browser'); link.focus();
    got.focused = d.activeElement === link; got.tabIndex = link.tabIndex;
    d.getElementById('footer-authorize-revoke').hidden = false;
    got.with_revoke = read(d, f.contentWindow);
    done([mode + ' ' + width, got]); }, 50); });
Promise.all([one('desktop', 1100), one('desktop', 390), one('tab', 1100), one('tab', 390)]).then((all) => {
  const o = document.createElement('pre'); o.id = 'footers'; o.textContent = JSON.stringify(Object.fromEntries(all)); document.body.appendChild(o); });</script></body></html>"""
    with _mock_server("--lang", lang) as origin, _probe_proxy(origin, pages={"/the-frames": frames}) as proxied:
        run = _launch(f"{proxied}/the-frames", args=("--window-size=1200,900",), budget=15000, timeout=90)
    m = re.search(r'<pre id="footers">(.*?)</pre>', run.stdout, re.S)
    assert m, run.stdout[-500:]
    return json.loads(_html.unescape(m.group(1)))


@pytest.mark.parametrize("lang", ["en", "tr", "sv", "de"])
def test_the_open_in_browser_link_is_the_last_item_of_the_footer_row(lang):
    """In the desktop window the link ends the footer row, in the form of
    the item before it and within reach of the keyboard; an ordinary tab does
    not have it. At 390 px the row wraps and no item leaves it, also with
    the authorisation button on show."""
    if not _browser():
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    got = _footers_served(lang)
    text = _locale(lang)["web.open_in_browser"]
    for width in (1100, 390):
        desktop, tab = got[f"desktop {width}"], got[f"tab {width}"]
        assert desktop["width"] == tab["width"] == width
        assert desktop["ids"][-2:] == ["footer-home", "open-in-browser"], (lang, width)
        assert desktop["texts"][-1] == text
        assert desktop["styles"][-1] == desktop["styles"][-2], (lang, width)
        assert desktop["focused"] and desktop["tabIndex"] == 0
        assert tab["ids"] == desktop["ids"][:-1] and not tab["focused"], (lang, width)
        for row in (desktop, desktop["with_revoke"], tab, tab["with_revoke"]):
            assert row["overflow"] <= 0 and row["out"] == [], (lang, width, row)
        assert "footer-authorize-revoke" in desktop["with_revoke"]["ids"]
    assert len(set(got["desktop 1100"]["tops"])) == 1, (lang, "the row is one line in a wide window")
    assert len(set(got["desktop 390"]["tops"])) > 1, (lang, "390 px is narrow enough to wrap the row")


# --- the CLI's own entry point ---------------------------------------------
#
# Added while splitting out glimta.core: the move left `sort_networks`
# unimported in cli.py and every one of the 305 tests still passed, because
# nothing ran `glimta-scan`'s scan path from end to end. The link path was
# covered; the main one was not.


@pytest.mark.parametrize("argv", [
    ["--mock"],
    ["--mock", "--json"],
    ["--mock", "--sort", "channel"],
    ["--mock", "--list-interfaces"],
    ["--mock", "--link"],
])
def test_the_cli_runs(argv, capsys):
    from glimta import cli

    assert cli.main(argv) == 0
    assert capsys.readouterr().out.strip()


def test_the_cli_sorts_by_signal_by_default(capsys):
    """The default order is part of the output, not an implementation detail."""
    from glimta import cli

    assert cli.main(["--mock", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    signals = [n["signal_dbm"] for n in payload["networks"]]
    assert signals == sorted(signals, reverse=True)


# --- v1.3: the door a scan goes through, and the wait it may involve ---------
#
# The failure these guard against is one the two-card round made concrete:
# 409 "a scan is already running" works correctly, which means a server whose
# scan will NEVER finish shows the browser exactly what a busy one shows. The
# only difference the screen can have is time, so the server has to report it -
# and the lock has to come back whatever the scanner did.


class _TimingOutIw:
    """Answers `iw dev`, then never returns from the scan."""

    def __init__(self) -> None:
        self.dev_text = (
            FIXTURES / "ax210-ax56-iw-dev-dongle-connected.txt"
        ).read_text(encoding="utf-8")
        self.scans = 0

    def __call__(self, argv, timeout=None):
        if argv[1:] == ["dev"]:
            return 0, self.dev_text, ""
        if argv[1:] == ["phy"]:
            return 1, "", "no such command"
        if len(argv) > 3 and argv[3] == "link":
            return 0, "Not connected.\n", ""
        self.scans += 1
        raise subprocess.TimeoutExpired(argv, timeout)


def _real_client(runner, **kwargs):
    from glimta.core.scanner.real import RealScanner
    from glimta.web.app import create_app

    kwargs.setdefault("exists", lambda _path: True)
    kwargs.setdefault("sysfs_net", "/nonexistent/glimta-sysfs")  # never this machine's cards
    return TestClient(create_app(RealScanner(runner=runner, **kwargs)))


def test_the_api_says_which_door_a_scan_goes_through():
    """Not inferred from what failed. There is no fallback between mechanisms,
    so this is the setting itself - and a build using sudo can never be mistaken
    for one that has actually exercised polkit."""
    from glimta.core.scanner.real import SCAN_VIA_SUDO

    with _real_client(_TimingOutIw()) as client:
        assert client.get("/api/interfaces").json()["scan_via"] == "auto"
    with _real_client(_TimingOutIw(), scan_via=SCAN_VIA_SUDO) as client:
        assert client.get("/api/interfaces").json()["scan_via"] == "sudo"


def test_a_scan_that_never_returns_ends_as_an_error_not_as_a_wait():
    runner = _TimingOutIw()
    with _real_client(runner, scan_timeout=0.05, scan_via="pkexec") as client:
        response = client.get("/api/scan?interface=wlp2s0")
    assert response.status_code == 503
    assert response.json()["exit_code"] == 5
    assert runner.scans == 1


def test_a_timed_out_scan_does_not_leave_the_server_permanently_busy():
    """The regression that matters. The lock is released in a finally, so a scan
    that ended in a timeout must not make every later scan answer 409 - which on
    screen is indistinguishable from a server that is merely working."""
    runner = _TimingOutIw()
    with _real_client(runner, scan_timeout=0.05, scan_via="pkexec") as client:
        first = client.get("/api/scan?interface=wlp2s0")
        second = client.get("/api/scan?interface=wlp2s0")

    assert first.status_code == second.status_code == 503
    # 409 would mean the first attempt is still considered to be running.
    assert second.json()["exit_code"] == 5
    assert runner.scans == 2

    body = second.json()
    assert "busy" not in body


def test_a_busy_scan_reports_how_long_it_has_been_going():
    """What separates "still scanning" from "waiting for a person": ten seconds
    is a scan, ninety is a prompt nobody has looked at."""
    from glimta.web.app import ScanInProgress, ScanService

    service = ScanService(MockScanner())
    service._lock.acquire()
    service._started_at = time.monotonic() - 42.0
    try:
        with pytest.raises(ScanInProgress) as caught:
            service.scan()
    finally:
        service._lock.release()

    assert caught.value.elapsed_s == pytest.approx(42.0, abs=1.0)


def test_nothing_is_running_when_nothing_is_running():
    service = ScanService(MockScanner())
    assert service.busy is False
    assert service.busy_for is None


def test_the_page_warns_when_a_scan_takes_longer_than_a_scan_should():
    """The page's own timer, not a server field: only the client knows how long
    ITS request has been in flight, and the 409 body is only seen by whoever
    asks second."""
    script = INDEX_HTML.read_text(encoding="utf-8")
    assert "SLOW_SCAN_S" in script
    assert 't("web.scanning_slow")' in script
    # Cleared on the way out, or the warning outlives the scan it describes.
    assert "clearTimeout(slow)" in script


# --- the /history page (read-only viewer) -----------------------------------


def test_history_route_serves_the_page(client):
    response = client.get("/history")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "window.__GLIMTA_I18N__" in response.text  # locale injected


def test_history_and_root_serve_the_same_document(client):
    client.get("/")  # the first page of a process carries its opening, no later one does
    assert client.get("/history").text == client.get("/").text


def test_the_page_branches_into_history_mode_on_the_path():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'const HISTORY_MODE = location.pathname === "/history";' in src
    # The bootstrap does one or the other, never both.
    tail = src[src.index("if (HISTORY_MODE) {") :]
    assert "bootHistory();" in tail[:120]
    # the live boot opens with onOpen (no scan while auto-scan runs)
    assert "load({ onOpen: true });" in tail and "startLinkPolling();" in tail
    assert tail.index("bootHistory();") < tail.index("load({ onOpen: true });")


def test_history_mode_never_polls_on_visibilitychange():
    """The guard grew to every non-Live route; History is still one of
    them."""
    handler = _g4_visibility_handler()
    assert "if (HISTORY_MODE || SNAPSHOTS_MODE || WALKTESTS_MODE) return;" in handler
    assert "HISTORY_MODE" in handler[: handler.index("stopLinkPolling")]


def test_history_mode_hides_the_live_view_in_a_browser():
    dom = _render_page_dom(path="/history")
    # The history shell is shown, list open (nothing selected yet, item 1)...
    section = dom[dom.index('id="history"') : dom.index("</section>", dom.index('id="history"'))]
    assert "hidden" not in section[: section.index(">")]
    assert 'id="history-import"' in section  # the file box belongs to the list state
    body_block = dom[dom.index('id="history-body"') : dom.index(">", dom.index('id="history-body"')) + 1]
    assert "hidden" not in body_block
    # ...the name+playback block is nowhere to be seen (nothing is open)...
    selected_block = dom[dom.index('id="history-selected"') : dom.index(">", dom.index('id="history-selected"')) + 1]
    assert "hidden" in selected_block
    # ...and the live-only chrome is hidden.
    for marker in ('id="rescan"', 'id="link"', 'id="panels"', 'id="table"'):
        block = dom[dom.index(marker) : dom.index(">", dom.index(marker)) + 1]
        assert "hidden" in block, marker


# --- the /snapshots page (area list + snapshot-taking) ---------------------


def test_snapshots_route_serves_the_page(client):
    response = client.get("/snapshots")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "window.__GLIMTA_I18N__" in response.text  # locale injected


def test_snapshots_and_root_serve_the_same_document(client):
    assert client.get("/snapshots").text == client.get("/").text


def test_root_and_history_still_work_alongside_the_new_route(client):
    """Adding /snapshots must not disturb the two routes it sits next to."""
    assert client.get("/").status_code == 200
    assert client.get("/history").status_code == 200


def test_the_page_branches_into_snapshots_mode_on_the_path():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'const SNAPSHOTS_MODE = location.pathname === "/snapshots";' in src
    tail = src[src.index("if (HISTORY_MODE) {") :][:400]
    assert "bootSnapshots();" in tail
    assert "} else if (SNAPSHOTS_MODE) {" in tail
    assert tail.index("} else if (SNAPSHOTS_MODE) {") < tail.index("bootSnapshots();")


def test_snapshots_mode_hides_the_live_view_in_a_browser():
    dom = _render_page_dom(path="/snapshots")
    section = dom[dom.index('id="snapshots"') : dom.index("</section>", dom.index('id="snapshots"'))]
    assert "hidden" not in section[: section.index(">")]
    for marker in ('id="rescan"', 'id="link"', 'id="panels"', 'id="table"', 'id="autoscan"'):
        block = dom[dom.index(marker) : dom.index(">", dom.index(marker)) + 1]
        assert "hidden" in block, marker


def test_snapshots_page_renders_the_empty_area_list_from_the_real_api():
    """No area exists yet on this machine (see test setup) - a real fetch to
    /api/snapshots, run for real in a headless browser, must fall through to
    the empty-state note rather than an error."""
    dom = _render_page_dom(path="/snapshots")
    section = dom[dom.index('id="snapshots"') : dom.index("</section>", dom.index('id="snapshots"'))]
    assert 'class="empty"' in section
    assert _EN["web.snapshots_empty"] in section


def test_the_header_nav_marks_the_current_page():
    for path, current_id in (("/", "nav-live"), ("/history", "nav-history"), ("/snapshots", "nav-snapshots"),
                             ("/hedy", "nav-hedy")):
        dom = _render_page_dom(path=path)
        block = dom[dom.index(f'id="{current_id}"') : dom.index(">", dom.index(f'id="{current_id}"')) + 1]
        assert 'aria-current="page"' in block, (path, block)


def test_the_nav_has_exactly_the_routes_that_exist():
    """No dead button, no missing one: the nav lists exactly the routes the
    server serves the page on. /walktests joined later (it used to be the
    one deliberately absent entry - a link to nowhere is worse than no
    link), and so did /hedy, the AI analysis page."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    nav = src[src.index("<nav ") : src.index("</nav>")]
    hrefs = re.findall(r'href="([^"]+)"', nav)
    assert hrefs == ["/", "/history", "/snapshots", "/walktests", "/hedy"]


def test_the_lab_note_text_was_removed_not_just_hidden():
    """The two rationale paragraphs and the spread line were lab notes
    defending a design decision, not something a user needed on screen -
    taken out of the page, not left in en.json or the page unused
    (test_i18n.py's two-way check would already fail if either still
    referenced the other, but this says so directly)."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    removed = (
        "web.snapshots_confidence_rationale_1",
        "web.snapshots_confidence_rationale_2",
        "web.snapshots_confidence_spread",
    )
    for key in removed:
        assert key not in src
        assert key not in _EN


def test_the_snapshot_area_name_field_uses_the_new_input_class():
    src = INDEX_HTML.read_text(encoding="utf-8")
    field = src[src.index('id="snapshots-new-area-name"') - 40 : src.index('id="snapshots-new-area-name"') + 80]
    assert 'class="txt"' in field
    assert "input.txt {" in src


def test_the_details_button_opens_the_area_summary_screen():
    src = INDEX_HTML.read_text(encoding="utf-8")
    row_body = _function_body(src, "_snapshotAreaRow")
    assert "showSnapshotSummaryScreen(area.area_id)" in row_body


def test_export_links_and_their_titles_are_hidden_wherever_their_controls_are():
    """.controls' export links only ever export the LIVE scan service's
    last result (History prompt 2, 2026-09-11), so the row is hidden on
    every other page; the links' titles ride inside it and go with it.
    Only on / is the row shown - and there each link carries its title."""
    for path, expect_hidden in (("/", False), ("/history", True), ("/snapshots", True)):
        dom = _render_page_dom(path=path)
        idx = dom.index('class="controls"')
        controls_block = dom[idx : dom.index(">", idx) + 1]
        assert (' hidden' in controls_block) == expect_hidden, (path, controls_block)
        controls_html = dom[idx : dom.index("</div>", idx)]
        assert f'title="{_EN["web.export_json_title"]}"' in controls_html, path
        assert f'title="{_EN["web.export_csv_title"]}"' in controls_html, path
        assert 'id="export-note"' not in dom


def test_snapshot_polling_interval_is_1000ms_not_the_autoscan_5000ms():
    """Deliberately different from AUTOSCAN_POLL_MS: a snapshot is far
    shorter-lived, so the progress bar needs a faster tick to look live."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "const SNAPSHOT_POLL_MS = 1000;" in src
    assert "const AUTOSCAN_POLL_MS = 5000;" in src


def test_snapshot_polling_only_starts_while_active_and_stops_at_an_end_state():
    src = INDEX_HTML.read_text(encoding="utf-8")
    render_body = _function_body(src, "renderSnapshotRun")
    assert "stopSnapshotPolling();" in render_body
    # Never polls when nothing is running.
    boot_body = _function_body(src, "loadSnapshotsAreas")
    assert "setInterval" not in boot_body


def test_snapshots_not_authorised_reuses_the_authorize_command_function():
    """Item 3: the SAME /api/authorize grant mechanism auto-scan's panel
    uses at Start (authorizeCommand()), not a second, invented flow."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert src.count("async function authorizeCommand(") == 1
    grant_handler = src[src.index('el("snapshots-authorize-grant").addEventListener') :][:300]
    assert 'authorizeCommand("grant", "snapshots-run-error")' in grant_handler


# --- renderSnapshotRun's four end states, run for real in a headless browser (7b-1b) -
#
# renderSnapshotRun is a pure-ish function of one `status` object (its only
# side effects are DOM writes and calling a few named functions), so it can
# be lifted into the same sandboxed page _eval_index_js already uses for
# sameVendorFamily/vendorFamilyTints. t(), showNotice() and
# loadSnapshotsAreas() are replaced with small recording stubs - this test
# is about which BRANCH fires and what it puts on screen (the right key,
# the right hidden flags), not about en.json's actual English wording
# (test_i18n.py and a plain grep already cover that the key's value is a
# real sentence). stopSnapshotPolling() is the REAL function, lifted from
# the page, closing over a real `snapshotPollTimer` - so "the timer was
# actually cleared" is a real observation, not a stub reporting itself.

_SNAPSHOT_RUN_IDS = (
    "snapshots-run-area", "snapshots-run-progress", "snapshots-run-elapsed",
    "snapshots-run-last-error", "snapshots-run-stop", "snapshots-run-end",
    "snapshots-run-crumb-root", "snapshots-run-crumb-site",
    "snapshots-authorize-offer-text", "snapshots-authorize-offer",
    "snapshots-run-last-error-detail", "snapshots-run-end-detail",
)

#: Mirrors the static markup's own `hidden` attributes (index.html) - the
#: three end-state elements and the authorize offer start hidden, area /
#: progress / elapsed / stop do not. Without this a fresh <div> defaults to
#: hidden=false and a branch that never touches an element (e.g. "done"
#: never touches snapshots-run-end) would look like it left the element
#: SHOWN, when the real page would have had it hidden already.
_SNAPSHOT_RUN_HIDDEN_BY_DEFAULT = (
    "snapshots-run-last-error", "snapshots-run-end",
    "snapshots-authorize-offer", "snapshots-run-last-error-detail", "snapshots-run-end-detail",
)

_SNAPSHOT_RUN_PRELUDE = (
    "for (const id of " + json.dumps(list(_SNAPSHOT_RUN_IDS)) + ") "
    "{ const n = document.createElement('div'); n.id = id; document.body.appendChild(n); }\n"
    # The progress bar needs one child element - renderSnapshotRun
    # sets firstElementChild.style.width, same shape as the real markup's
    # <span id="snapshots-run-bar"><span></span></span>.
    "{ const bar = document.createElement('span'); bar.id = 'snapshots-run-bar';"
    " bar.appendChild(document.createElement('span')); document.body.appendChild(bar); }\n"
    "for (const id of " + json.dumps(list(_SNAPSHOT_RUN_HIDDEN_BY_DEFAULT)) + ") "
    "{ document.getElementById(id).hidden = true; }\n"
    "const el = (id) => document.getElementById(id);\n"
    "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
    "let __notice = null; function showNotice(msg) { __notice = msg; }\n"
    "let __loadCalled = false; function loadSnapshotsAreas() { __loadCalled = true; }\n"
    "let __summaryAreaId = null; function showSnapshotSummaryScreen(areaId, result) { __summaryAreaId = areaId; __notice = result; }\n"
    "let snapshotPollTimer = null;\n"
)


def _run_snapshot_status(status: dict, extra: str = "") -> dict:
    """Run renderSnapshotRun(status) for real in a headless browser (a fresh timer is
    armed first, so clearing it is an observable fact) and return the
    resulting DOM/stub state as a dict."""
    expr = (
        "(function() {"
        "  snapshotPollTimer = setInterval(function(){}, 999999);"
        f"  renderSnapshotRun({json.dumps(status)});"
        "  return JSON.stringify({"
        "    area: el('snapshots-run-area').textContent,"
        "    end: el('snapshots-run-end').textContent,"
        "    endHidden: el('snapshots-run-end').hidden,"
        "    crumbsInert: [el('snapshots-run-crumb-root').classList.contains('inert'),"
        "                  el('snapshots-run-crumb-site').classList.contains('inert')],"
        "    stopHidden: el('snapshots-run-stop').hidden,"
        "    offerHidden: el('snapshots-authorize-offer').hidden,"
        "    offerText: el('snapshots-authorize-offer-text').textContent,"
        "    progress: el('snapshots-run-progress').textContent,"
        "    lastErrorHidden: el('snapshots-run-last-error').hidden,"
        "    lastError: el('snapshots-run-last-error').textContent,"
        "    lastErrorDetail: [el('snapshots-run-last-error-detail').hidden, el('snapshots-run-last-error-detail').textContent],"
        "    endDetail: [el('snapshots-run-end-detail').hidden, el('snapshots-run-end-detail').textContent],"
        "    timerCleared: snapshotPollTimer === null,"
        "    notice: __notice,"
        "    loadCalled: __loadCalled,"
        "    summaryAreaId: __summaryAreaId,"
        "    barWidth: el('snapshots-run-bar').firstElementChild.style.width,"
        "  });"
        "})()"
    )
    out = _eval_index_js(
        ("renderSnapshotRun", "stopSnapshotPolling", "renderScanDiagnosticLine", "setSnapshotRunCrumbs", "runErrorText"),
        [expr],
        prelude=_SNAPSHOT_RUN_PRELUDE + extra,
    )
    return json.loads(out[0])


def test_the_run_screens_crumbs_are_plain_text_while_running_and_links_once_ended():
    """No "Back to areas" button. The heading's "Snapshots / site" crumb
    is inert (no href, a click does nothing) while the run is on - Stop is
    the one control - and becomes the way back once it has ended."""
    expr = (
        "(function() {"
        "  bindSnapshotRunCrumbs();"
        "  renderSnapshotRun({ snapshot: { area_name: 'Salon', status: 'running', abort_reason: null,"
        "    turn: 1, total: 11, elapsed_s: 3.0, last_error: null } });"
        "  const root = el('snapshots-run-crumb-root'), site = el('snapshots-run-crumb-site');"
        "  const whileRunning = [root.classList.contains('inert'), site.classList.contains('inert'),"
        "                        root.getAttribute('href'), root.getAttribute('aria-disabled')];"
        "  root.click(); site.click();"
        "  const clickedWhileRunning = __loadCalled;"
        "  snapshotPollTimer = setInterval(function(){}, 999999);"
        "  renderSnapshotRun({ snapshot: { area_name: 'Salon', status: 'aborted', abort_reason: 'user_stop',"
        "    turn: 3, total: 11, elapsed_s: 8.1, last_error: null } });"
        "  const afterEnd = [root.classList.contains('inert'), site.classList.contains('inert'),"
        "                    root.getAttribute('href'), root.getAttribute('aria-disabled')];"
        "  root.click();"
        "  return JSON.stringify({ whileRunning, clickedWhileRunning, afterEnd, clickedAfterEnd: __loadCalled });"
        "})()"
    )
    out = _eval_index_js(
        ("renderSnapshotRun", "stopSnapshotPolling", "renderScanDiagnosticLine",
         "setSnapshotRunCrumbs", "bindSnapshotRunCrumbs", "runErrorText"),
        [expr], prelude=_SNAPSHOT_RUN_PRELUDE,
    )
    result = json.loads(out[0])
    assert result["whileRunning"] == [True, True, None, "true"]
    assert result["clickedWhileRunning"] is False
    assert result["afterEnd"] == [False, False, "#", None]
    assert result["clickedAfterEnd"] is True


def test_renderSnapshotRun_done_shows_a_notice_and_opens_the_area_summary():
    """Done goes to the AREA's summary screen, not back to the
    area list - the merged table the new snapshot just changed."""
    result = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "area_id": "salon", "status": "done",
                     "abort_reason": None, "turn": 10, "total": 11,
                     "elapsed_s": 24.3, "last_error": None},
    })
    assert "web.snapshots_done_notice" in result["notice"]
    assert "Salon" in result["notice"]
    assert result["summaryAreaId"] == "salon"
    assert result["loadCalled"] is False
    assert result["stopHidden"] is True
    assert result["timerCleared"] is True
    # No end-state box and no authorize offer for "done" - it never reaches
    # that screen again (showSnapshotSummaryScreen takes over).
    assert result["endHidden"] is True
    assert result["offerHidden"] is True


def test_renderSnapshotRun_user_stop_says_cancelled_and_offers_no_authorize():
    result = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "aborted", "abort_reason": "user_stop",
                     "turn": 3, "total": 11, "elapsed_s": 8.1, "last_error": None},
    })
    assert result["end"] == "web.snapshots_aborted_user_stop"
    assert result["endHidden"] is False
    assert result["crumbsInert"] == [False, False]  # the crumb is the way back now
    assert result["stopHidden"] is True
    assert result["timerCleared"] is True
    # The wrong branch must not also fire.
    assert result["offerHidden"] is True


def test_renderSnapshotRun_scan_failed_shows_the_error_text():
    result = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "aborted", "abort_reason": "scan_failed",
                     "turn": 5, "total": 11, "elapsed_s": 12.0, "last_error": "boom"},
    })
    assert "web.snapshots_aborted_scan_failed" in result["end"]
    assert "boom" in result["end"]
    assert result["endHidden"] is False
    assert result["offerHidden"] is True
    assert result["timerCleared"] is True


_DIAG = "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed: Network is down (-100)"
_DOWN = "wlp2s0 is down. Pick another card, or bring the adapter up and try again."


def test_renderSnapshotRun_scan_failed_puts_the_command_on_a_dim_line_under_the_sentence():
    """last_error is the sentence (the same describe_for_web the Live
    page shows), last_error_detail the command - the Live page's
    #scan-diagnostic pattern, never the primary text."""
    result = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "aborted", "abort_reason": "scan_failed",
                     "turn": 5, "total": 11, "elapsed_s": 12.0,
                     "last_error": _DOWN, "last_error_detail": _DIAG},
    })
    assert _DOWN in result["end"] and "pkexec" not in result["end"]
    assert result["endDetail"] == [False, _DIAG]
    assert result["lastErrorDetail"][0] is True  # the running-state line stays down at the end


def test_renderSnapshotRun_scan_failed_without_a_command_shows_no_detail_line():
    result = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "aborted", "abort_reason": "scan_failed",
                     "turn": 5, "total": 11, "elapsed_s": 12.0, "last_error": "boom"},
    })
    assert result["endDetail"][0] is True and result["endDetail"][1] == ""


def test_renderSnapshotRun_retrying_shows_the_detail_under_the_retry_note():
    result = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "running", "abort_reason": None,
                     "turn": 5, "total": 11, "elapsed_s": 12.0,
                     "last_error": "The radio was busy - another program may be scanning. Trying again usually works.",
                     "last_error_detail": "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed: Device or resource busy (-16)"},
    })
    assert result["lastErrorHidden"] is False and "pkexec" not in result["lastError"]
    assert result["lastErrorDetail"] == [False, "`pkexec /usr/libexec/glimta-scan-helper wlp2s0` failed: command failed: Device or resource busy (-16)"]
    assert result["endDetail"][0] is True


def test_renderSnapshotRun_not_authorised_shows_the_authorize_offer():
    result = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "aborted", "abort_reason": "not_authorised",
                     "turn": 2, "total": 11, "elapsed_s": 5.0, "last_error": None},
    })
    assert result["end"] == "web.snapshots_aborted_not_authorised"
    assert result["offerHidden"] is False
    assert result["offerText"] == "web.snapshots_authorize_offer_text"
    assert result["timerCleared"] is True


@pytest.mark.parametrize("refusal, end, offered", [
    ({}, "web.snapshots_aborted_not_authorised", True),
    ({"by_user": True}, "web.snapshots_aborted_not_authorised", True),
    ({"reason": "location_off"}, "web.snapshots_aborted_scan_failed", False),
], ids=["no reason", "by the user", "location off"])
def test_renderSnapshotRun_offers_the_authorisation_only_where_it_would_help(refusal, end, offered):
    from glimta.core.scanner.errors import ScanRefused
    from glimta.messages import describe_for_web
    from glimta.web.snapshot_runner import _classify_scan_failure

    error = ScanRefused(**refusal)
    sentence = describe_for_web(error)
    result = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "aborted", "abort_reason": _classify_scan_failure(error),
                     "turn": 0, "total": 11, "elapsed_s": 1.0, "last_error": sentence},
    })
    assert result["end"].split(" ")[0] == end
    assert result["offerHidden"] is not offered
    assert (sentence in result["end"]) is not offered


def test_renderSnapshotRun_running_never_confuses_warmup_with_a_measurement():
    warmup = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "running", "abort_reason": None,
                     "turn": 0, "total": 11, "elapsed_s": 1.2, "last_error": None},
    })
    measurement = _run_snapshot_status({
        "snapshot": {"area_name": "Salon", "status": "running", "abort_reason": None,
                     "turn": 1, "total": 11, "elapsed_s": 3.4, "last_error": None},
    })
    assert "web.snapshots_turn_warmup" in warmup["progress"]
    assert "web.snapshots_turn_measurement" not in warmup["progress"]
    assert "web.snapshots_turn_measurement" in measurement["progress"]
    assert "web.snapshots_turn_warmup" not in measurement["progress"]
    # Running never touches the end-state box - only an end state does.
    assert warmup["endHidden"] is True
    assert measurement["endHidden"] is True
    # The bar fills on (turn + 1) / total - the warm-up turn (turn 0) is
    # real elapsed work and moves the bar, even though the text right next
    # to it says "not counted". Percentages compared as
    # floats: the browser's CSSOM normalises the string it stores (e.g.
    # "9.09091%" rather than the exact float repr).
    assert float(warmup["barWidth"].rstrip("%")) == pytest.approx(100 * 1 / 11, rel=1e-4)
    assert float(measurement["barWidth"].rstrip("%")) == pytest.approx(100 * 2 / 11, rel=1e-4)


# --- screen 1: site picker, shown only with more than one site -------------

_SITE_PICKER_FUNCS = ("renderSnapshotSitePicker", "siteDisplayName", "t", "fmt")

_SITE_PICKER_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<div id=\"snapshots-site-picker\" hidden>"
    "<label id=\"snapshots-site-label\"></label>"
    "<select id=\"snapshots-site-select\"></select></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    # the default site's name is shown through t()
    "const MESSAGES = " + json.dumps(_EN) + ";\nconst LOCALE = { lang: 'en' };\n"
    # settled by loadSites() before the picker is drawn - here, by hand
    "let currentSiteId = 'default';\n"
)


def _run_site_picker(sites):
    expr = (
        "(function() {"
        f"  renderSnapshotSitePicker({json.dumps(sites)});"
        "  return JSON.stringify({"
        "    pickerHidden: el('snapshots-site-picker').hidden,"
        "    options: [...document.querySelectorAll('#snapshots-site-select option')]"
        "      .map((o) => [o.value, o.textContent]),"
        "    selected: el('snapshots-site-select').value,"
        "  });"
        "})()"
    )
    out = _eval_index_js(_SITE_PICKER_FUNCS, [expr], prelude=_SITE_PICKER_PRELUDE)
    return json.loads(out[0])


def test_site_picker_not_rendered_with_a_single_site():
    result = _run_site_picker([{"site_id": "default", "site_name": "Default", "area_count": 0}])
    assert result["pickerHidden"] is True
    assert result["options"] == []


def test_site_picker_not_rendered_with_zero_sites():
    result = _run_site_picker([])
    assert result["pickerHidden"] is True


def test_site_picker_rendered_with_two_sites():
    result = _run_site_picker([
        {"site_id": "default", "site_name": "Default", "area_count": 1},
        {"site_id": "ev", "site_name": "Ev", "area_count": 2},
    ])
    assert result["pickerHidden"] is False
    assert result["options"] == [["default", "Default"], ["ev", "Ev"]]
    assert result["selected"] == "default"  # currentSiteId, not the first option


# --- screen 1: area delete, two-step inline confirm - run for real in a ---
# --- headless browser -------------------------------------------------------

_AREA_DELETE_FUNCS = (
    "_cell", "_th", "_whenCell", "localTime", "_snapshotAreaRow", "renderSnapshotsAreas", "fitTables", "_limitedTable", "_scrollable",
    "buildSnapshotFormatControls", "chosenSnapshotFormats", "formatChip",
    "renderSavedTo", "_folderIcon", "selectedInterface", "scanPickNeeded",
    "_lockIcon",
)

_AREA_DELETE_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<p id=\"snapshots-busy-note\" hidden></p>"
    "<span id=\"snapshots-formats-label\"></span>"
    "<div id=\"snapshots-formats\" class=\"chip-group\"></div>"
    "<p id=\"snapshots-saved-to\" hidden></p>"
    "<p id=\"snapshots-pick-note\" hidden></p>"
    "<div id=\"snapshots-list\"></div>"
    "<button id=\"snapshots-new-area-create\"></button>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
    # one card, nothing picked: the interface pick rule stays out of these tests
    "let INTERFACES = [{ name: 'wlp7s0' }];\nlet chosenInterface = null;\nlet scanInterface = null;\n"
    # deleteArea is only referenced (never called) by the confirm step's own
    # Delete button in this test - it is not clicked, so a stub that would
    # fail loudly if it WERE called is the real assertion that step 1 never
    # deletes anything.
    "function deleteArea() { throw new Error('deleteArea must not run on step 1'); }\n"
    "function startSnapshot() {}\n"
    "function showSnapshotSummaryScreen() {}\n"
    "let confirmingDeleteAreaId = null;\n"
    "let lastAreasData = null;\n"
    "const LIST_ROWS = 12; let snapshotAreasExpanded = false;\n"
    "let snapshotFormatsBuilt = false;\n"
    "function _rerenderAreas() { if (lastAreasData) renderSnapshotsAreas(lastAreasData); }\n"
)

_AREA_DATA = {
    "activity": None,
    "formats_available": ["json", "csv", "anon-json"],
    "areas": [
        {"area_id": "salon", "broken": False, "area_name": "Salon",
         "snapshot_count": 2, "measurement_count": 20, "last_at": "2026-09-11T10:00:00+00:00"},
    ],
}


def _run_area_delete(expr):
    out = _eval_index_js(_AREA_DELETE_FUNCS, [expr], prelude=_AREA_DELETE_PRELUDE)
    return json.loads(out[0])


def test_clicking_delete_shows_the_confirm_step_and_does_not_delete_yet():
    result = _run_area_delete(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
        "  const buttons = [...document.querySelectorAll('#snapshots-list button')];"
        "  buttons.find((b) => b.textContent === 'web.snapshots_delete').click();"
        "  const row = document.querySelector('#snapshots-list tbody tr');"
        "  return JSON.stringify({"
        "    rowClass: row.className,"
        "    rowText: row.textContent,"
        "  });"
        "})()"
    )
    assert result["rowClass"] == "confirm-delete"
    assert "web.snapshots_delete_confirm_with_data" in result["rowText"]
    # each count arrives as its pluralised piece, not as a number
    assert '"snapshots":"web.count_snapshots {\\"count\\":2}"' in result["rowText"]
    assert '"measurements":"web.count_measurements {\\"count\\":20}"' in result["rowText"]


def test_cancel_restores_the_row_without_deleting():
    result = _run_area_delete(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
        "  const clickByText = (text) => [...document.querySelectorAll('#snapshots-list button')]"
        "    .find((b) => b.textContent === text).click();"
        "  clickByText('web.snapshots_delete');"
        "  clickByText('web.snapshots_cancel');"
        "  const row = document.querySelector('#snapshots-list tbody tr');"
        "  return JSON.stringify({"
        "    rowClass: row.className,"
        "    cellCount: row.children.length,"
        "  });"
        "})()"
    )
    assert result["rowClass"] == ""
    assert result["cellCount"] == 5  # name, snapshots, measurements, last, actions


def test_an_empty_area_gets_the_short_confirm_text():
    empty_area_data = {
        "activity": None,
        "formats_available": ["json", "csv", "anon-json"],
        "areas": [
            {"area_id": "bos-oda", "broken": False, "area_name": "Bos Oda",
             "snapshot_count": 0, "measurement_count": 0, "last_at": None},
        ],
    }
    result = _run_area_delete(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(empty_area_data)});"
        "  [...document.querySelectorAll('#snapshots-list button')]"
        "    .find((b) => b.textContent === 'web.snapshots_delete').click();"
        "  return JSON.stringify({ rowText: document.querySelector('#snapshots-list tbody tr').textContent });"
        "})()"
    )
    assert "web.snapshots_delete_confirm_empty" in result["rowText"]
    assert "web.snapshots_delete_confirm_with_data" not in result["rowText"]


def test_delete_button_is_disabled_while_autoscan_is_busy():
    busy_data = {**_AREA_DATA, "activity": "autoscan"}
    result = _run_area_delete(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(busy_data)});"
        "  const buttons = [...document.querySelectorAll('#snapshots-list button')];"
        "  return JSON.stringify({"
        "    disabled: buttons.map((b) => [b.textContent, b.disabled]),"
        "  });"
        "})()"
    )
    by_text = dict(result["disabled"])
    assert by_text["web.snapshots_delete"] is True
    assert by_text["web.snapshots_take"] is True


def test_take_is_disabled_while_a_walktest_is_busy_and_the_note_says_which():
    """Busy used to mean autoscan only, so a running walk-test left
    Take enabled and the click died with a 409 - a button that exists, does
    nothing, and says why not. The note must name the walk-test sentence,
    not auto-scan's ("stop it" is not something a walk-test asks for)."""
    busy_data = {**_AREA_DATA, "activity": "walktest"}
    result = _run_area_delete(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(busy_data)});"
        "  const buttons = [...document.querySelectorAll('#snapshots-list button')];"
        "  return JSON.stringify({"
        "    disabled: buttons.map((b) => [b.textContent, b.disabled]),"
        "    noteHidden: el('snapshots-busy-note').hidden,"
        "    noteText: el('snapshots-busy-note').textContent,"
        "    createDisabled: el('snapshots-new-area-create').disabled,"
        "  });"
        "})()"
    )
    by_text = dict(result["disabled"])
    assert by_text["web.snapshots_take"] is True
    assert by_text["web.snapshots_delete"] is True
    assert result["noteHidden"] is False
    assert result["noteText"] == "web.snapshots_busy_walktest"
    assert result["createDisabled"] is True


def test_the_busy_note_stays_autoscan_wording_for_autoscan():
    """The other half of the same fix: adding the walk-test sentence must not
    have changed what auto-scan shows."""
    busy_data = {**_AREA_DATA, "activity": "autoscan"}
    result = _run_area_delete(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(busy_data)});"
        "  return JSON.stringify({ noteText: el('snapshots-busy-note').textContent });"
        "})()"
    )
    assert result["noteText"] == "web.snapshots_busy_autoscan"


# --- walk-test wizard, run for real in a headless browser -------------------

_WALKTEST_T = "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
_WALKTEST_AREAS = (
    "let walktestAreas = [{area_id: 'salon', area_name: 'Salon'},"
    " {area_id: 'mutfak', area_name: 'Mutfak'}, {area_id: 'banyo', area_name: 'Banyo'}];\n"
)


def test_walktest_event_labels_stay_inside_the_plot_in_every_language():
    """The last event label of an area ran past the plot's right
    edge (Turkish "kopma" read "kop"). Every kind of event, at the left
    edge, in the middle and at the right edge, with each language's own
    labels - the longest of each among them - stays inside the plot: a label
    that does not fit to the right of its mark ends at the mark instead."""
    funcs = ("walktestDrawEvents", "walktestEventLabel", "svgEl", "walktestShortBssid", "walktestNum")
    plot = {"x": 44, "y": 24, "w": 300, "h": 150}
    duration = 100
    events = []
    for t_s in (0, 50, duration):
        events += [
            {"kind": "roam", "t_s": t_s, "from_bssid": "aa:bb:cc:dd:12:34", "to_bssid": "aa:bb:cc:dd:56:78"},
            {"kind": "reconnect", "t_s": t_s, "bssid": "aa:bb:cc:dd:12:34"},
            {"kind": "drop", "t_s": min(t_s, duration - 3), "duration_s": 12.5},
        ]
    exprs = []
    for lang in ("en", "tr", "sv", "de"):
        exprs.append(
            "(() => {"
            f" LOCALE = {json.dumps(_locale(lang))};"
            " const svg = svgEl('svg', { width: 400, height: 200 }, document.body);"
            f" const plot = {json.dumps(plot)};"
            f" const xOf = (tv) => plot.x + plot.w * Math.min(tv, {duration}) / {duration};"
            f" walktestDrawEvents(svg, {json.dumps(events)}, xOf, plot, true);"
            " const out = [...svg.querySelectorAll('text')].map((n) => {"
            "   const b = n.getBBox(); return [n.textContent, b.x, b.x + b.width]; });"
            " svg.remove(); return JSON.stringify(out); })()"
        )
    prelude = (
        "const SVG = 'http://www.w3.org/2000/svg';\n"
        "let LOCALE = {};\n"
        "function t(key, params) { let s = LOCALE[key];"
        " for (const [k, v] of Object.entries(params || {})) s = s.split('{' + k + '}').join(v); return s; }\n"
    )
    out = _eval_index_js(funcs, exprs, prelude=prelude)
    left, right = plot["x"], plot["x"] + plot["w"]
    for lang, labels in zip(("en", "tr", "sv", "de"), out):
        labels = json.loads(labels)
        assert len(labels) == 9, (lang, labels)
        for text, x0, x1 in labels:
            assert x0 >= left - 0.5 and x1 <= right + 0.5, (lang, text, x0, x1)
    tr = [text for text, _, _ in json.loads(out[1])]
    assert "kopma 12.5 s" in tr and "yeniden bağlanma" in tr  # the labels themselves, whole


def test_walktest_mcs_range_stays_on_one_line_in_every_language():
    """At 1100px the walk-test Rate column broke "MCS 0–3"
    after "MCS" (de, tr). With the page's own stylesheet, at every column
    width from 100 to 400 px, "MCS a–b" is one line in en/tr/sv/de; without
    its class the same text breaks at some of those widths, so the sweep
    does reach the widths where it would."""
    funcs = ("walktestField", "walktestMcs", "nameMarker")
    exprs = []
    for lang in ("en", "tr", "sv", "de"):
        exprs.append(
            "(() => {"
            f" LOCALE = {json.dumps(_locale(lang), ensure_ascii=False)};"
            " const lines = (n) => new Set([...n.getClientRects()].map((r) => Math.round(r.top))).size;"
            " const kept = new Set(), broken = new Set(); let text = null, whole = null;"
            " for (let w = 100; w <= 400; w += 5) {"
            "   const dl = document.createElement('dl'); dl.className = 'fields'; dl.style.width = w + 'px';"
            "   document.body.appendChild(dl);"
            "   walktestField(dl, 'RX', '171.3 Mbit/s', walktestMcs(0, 11));"
            "   const span = dl.querySelector('.mcs-range');"
            "   text = span.textContent; whole = dl.querySelector('dd').textContent;"
            "   kept.add(lines(span));"
            "   span.className = ''; broken.add(lines(span));"
            "   dl.remove(); }"
            " return JSON.stringify([text, whole, [...kept], Math.max(...broken)]); })()"
        )
    prelude = (
        _page_style_prelude()
        + "let LOCALE = {};\n"
        "function t(key, params) { let s = LOCALE[key];"
        " for (const [k, v] of Object.entries(params || {})) s = s.split('{' + k + '}').join(v); return s; }\n"
    )
    out = _eval_index_js(funcs, exprs, prelude=prelude)
    for lang, row in zip(("en", "tr", "sv", "de"), out):
        text, whole, kept, broken = json.loads(row)
        assert text == "MCS 0\u201311", (lang, text)
        assert whole == "171.3 Mbit/s " + _locale(lang)["web.walktest_f_mcs"].format(a=0, b=11), (lang, whole)
        assert kept == [1], (lang, kept)
        assert broken > 1, (lang, "no width in the sweep broke the range without its class")


def test_band_values_stay_on_one_line_in_every_band_cell():
    """At 1100px in German the walk-test result table's Network
    cell broke "6 GHz" after the 6, and the area's Surroundings table broke
    "2.4 GHz" after 2.4. With the page's own stylesheet, in the boxes the
    tables really sit in (.table-scroll, whose 73rem and 48rem container
    rules let those cells wrap), at every box width from 100 to 400 px,
    every band value is one line in en/tr/sv/de: the Network cell
    ("{ssid} · {band}", each language's own template), a band column's
    cell (Surroundings, Snapshots area) and a list of bands (Hedy's session
    table). Without the class the same values break at some of those
    widths, so the sweep does reach the widths where they would."""
    funcs = ("walktestNetworkCell", "appendWithName", "nameMarker", "bandMarker", "bandNode", "bandCell",
             "bandLabel", "networkNameNodes", "hiddenWordNode", "_cell")
    exprs = []
    for lang in ("en", "tr", "sv", "de"):
        exprs.append(
            "(() => {"
            f" LOCALE = {json.dumps(_locale(lang), ensure_ascii=False)};"
            " const lines = (n) => new Set([...n.getClientRects()].map((r) => Math.round(r.top))).size;"
            " const cells = {"
            "   net: () => walktestNetworkCell({ connection: { networks: [{ ssid: 'bvj', bssid: 'aa:bb', band: '6', channel: 37 }] } }),"
            "   one: () => bandCell(['2.4']),"
            "   list: () => bandCell(['2.4', '5', '6']) };"
            " const out = {};"
            " for (const [name, make] of Object.entries(cells)) {"
            "   const kept = new Set(), broken = new Set(); let text = null;"
            "   for (let w = 100; w <= 400; w += 5) {"
            "     const box = document.createElement('div'); box.className = 'table-scroll'; box.style.width = w + 'px';"
            "     const table = document.createElement('table'); table.className = 'list';"
            "     if (name === 'net') table.id = 'walktests-end-table';"
            "     const tr = table.insertRow(); const td = make();"
            "     tr.append(_cell('Wohnzimmer', 'main'), td, _cell('-60', 'num'));"
            "     box.appendChild(table); document.body.appendChild(box);"
            "     const spans = [...td.querySelectorAll('.band-value')];"
            "     text = td.textContent;"
            "     for (const s of spans) kept.add(lines(s));"
            "     for (const s of spans) s.className = '';"
            "     for (const s of spans) broken.add(lines(s));"
            "     box.remove(); }"
            "   out[name] = [text, [...kept], Math.max(...broken)]; }"
            " return JSON.stringify(out); })()"
        )
    prelude = (
        _page_style_prelude()
        + "let LOCALE = {};\n"
        "function t(key, params) { let s = LOCALE[key];"
        " for (const [k, v] of Object.entries(params || {})) s = s.split('{' + k + '}').join(v); return s; }\n"
    )
    out = _eval_index_js(funcs, exprs, prelude=prelude)
    for lang, row in zip(("en", "tr", "sv", "de"), out):
        result = json.loads(row)
        loc = _locale(lang)
        net = loc["web.walktest_net_cell"].format(ssid="bvj", band="6 GHz") + " " + loc["web.walktest_net_ch"].format(ch=37)
        assert result["net"][0] == net, (lang, result["net"][0])  # the band where the translation puts it
        assert result["one"][0] == "2.4 GHz", (lang, result["one"][0])
        assert result["list"][0] == "2.4 GHz, 5 GHz, 6 GHz", (lang, result["list"][0])
        for name, (_text, kept, broken) in result.items():
            assert kept == [1], (lang, name, kept)
            assert broken > 1, (lang, name, "no width in the sweep broke a band without its class")


def test_walktest_tx_retries_per_minute_stays_on_one_line_at_narrow_widths():
    """In German the walk-test's TX retries broke "20.9 / min" before
    "/ min" at narrow widths. With the page's own stylesheet, at every
    column width from 100 to 400 px, the number and its unit are one line in
    every language; without their class the same text breaks at some of
    those widths, so the sweep does reach the widths where it would."""
    funcs = ("walktestField", "walktestPerMin", "nameMarker")
    exprs = []
    for lang in ("en", "tr", "sv", "de"):
        exprs.append(
            "(() => {"
            f" LOCALE = {json.dumps(_locale(lang), ensure_ascii=False)};"
            " const lines = (n) => new Set([...n.getClientRects()].map((r) => Math.round(r.top))).size;"
            " const kept = new Set(), broken = new Set(); let text = null, whole = null;"
            " for (let w = 100; w <= 400; w += 5) {"
            "   const dl = document.createElement('dl'); dl.className = 'fields'; dl.style.width = w + 'px';"
            "   document.body.appendChild(dl);"
            "   walktestField(dl, t('web.walktest_f_retries'), t('web.walktest_v_plus', { d: 40 }), walktestPerMin(20.9));"
            "   const span = dl.querySelector('.per-min');"
            "   text = span.textContent; whole = dl.querySelector('dd').textContent;"
            "   kept.add(lines(span));"
            "   span.className = ''; broken.add(lines(span));"
            "   dl.remove(); }"
            " return JSON.stringify([text, whole, [...kept], Math.max(...broken)]); })()"
        )
    prelude = (
        _page_style_prelude()
        + "let LOCALE = {};\n"
        "function t(key, params) { let s = LOCALE[key];"
        " for (const [k, v] of Object.entries(params || {})) s = s.split('{' + k + '}').join(v); return s; }\n"
    )
    out = _eval_index_js(funcs, exprs, prelude=prelude)
    for lang, row in zip(("en", "tr", "sv", "de"), out):
        text, whole, kept, broken = json.loads(row)
        locale = _locale(lang)
        assert text == locale["web.walktest_f_per_min"].format(n=20.9).removeprefix("\u00b7 "), (lang, text)
        assert whole == locale["web.walktest_v_plus"].format(d=40) + " " + locale["web.walktest_f_per_min"].format(n=20.9), (lang, whole)
        assert kept == [1], (lang, kept)
        assert broken > 1, (lang, "no width in the sweep broke the value without its class")


def _walktest_js(func_names, expr, prelude):
    out = _eval_index_js(func_names, [expr], prelude=prelude)
    return json.loads(out[0])


def test_walktest_area_taps_number_in_order_and_a_second_tap_removes_and_renumbers():
    """Step 2's whole contract: tap order is visit order; tapping a chosen
    area again removes it and everything after it closes the gap."""
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<div id=\"walktests-area-list\"></div><p id=\"walktests-selection\"></p><button id=\"walktests-areas-next\"></button>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _WALKTEST_T
        + "const WALKTEST_MAX_AREAS = 10;\nlet walktestOrder = [];\n"
        + _WALKTEST_AREAS
    )
    result = _walktest_js(
        ("walktestToggleArea", "renderWalktestAreas", "walktestAreaName"),
        "(function() {"
        "  const numbers = () => Object.fromEntries([...document.querySelectorAll('#walktests-area-list button')]"
        "    .map((b) => [b.dataset.areaId, (b.querySelector('.order') || {textContent: ''}).textContent]));"
        "  const summary = () => el('walktests-selection').textContent;"
        "  renderWalktestAreas();"
        "  const before = { nextDisabled: el('walktests-areas-next').disabled, summary: summary() };"
        "  walktestToggleArea('salon');"
        "  const oneSummary = summary();"
        "  walktestToggleArea('mutfak'); walktestToggleArea('banyo');"
        "  const three = numbers();"
        "  const threeNext = el('walktests-areas-next').disabled;"
        "  walktestToggleArea('mutfak');"
        "  const two = numbers();"
        "  return JSON.stringify({ before, oneSummary, three, threeNext, two, twoSummary: summary(), order: walktestOrder });"
        "})()",
        prelude,
    )
    assert result["before"]["nextDisabled"] is True  # nothing chosen yet
    assert result["before"]["summary"] == "web.walktest_none_selected"
    assert result["oneSummary"] == 'web.walktest_selected {"count":1,"n":1,"list":"1 Salon"}'
    assert result["three"] == {"salon": "1", "mutfak": "2", "banyo": "3"}
    assert result["threeNext"] is False
    assert result["two"] == {"salon": "1", "mutfak": "", "banyo": "2"}  # renumbered, no gap
    assert result["twoSummary"] == 'web.walktest_selected {"count":2,"n":2,"list":"1 Salon · 2 Banyo"}'
    assert result["order"] == ["salon", "banyo"]


def test_walktest_awaiting_locks_both_buttons_on_the_first_click():
    """Next area / Finish test here: the first click of either disables
    both - the server would let finish() win a race, a person must not be
    able to make one. fetch never resolves here, so the lock is what the
    click itself did."""
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<p id=\"walktests-area-done\"></p><p id=\"walktests-env-scan-failed\" hidden></p>"
        "<p id=\"walktests-env-scan-failed-detail\" hidden></p>"
        "<button id=\"walktests-next-area\"></button><button id=\"walktests-finish-here\"></button>"
        "<p id=\"walktests-skips\"></p><div id=\"walktests-run-error\" hidden></div>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _WALKTEST_T
        + "let walktestAwaitingLocked = false;\n"
        + _WALKTEST_AREAS
        + "window.fetch = () => new Promise(() => {});\n"
        "function renderWalktestRun() {}\n"
    )
    status = {
        "walktest_id": "2026-09-16_12-00-00", "site_id": "default",
        "planned_areas": ["salon", "mutfak", "banyo"], "area_status": {"salon": "done"},
        "current_area": "salon", "current_area_sample_count": 12,
        "last_closed_area": {"area_id": "salon", "area_name": "Salon", "scan_error": None},
    }
    result = _walktest_js(
        ("renderWalktestAwaiting", "walktestAdvance", "walktestAreaName", "walktestClock",
         "walktestNextPlanned", "walktestFetchJson", "walktestShowError", "walktestErrorText",
         "renderScanDiagnosticLine", "runErrorText"),
        "(function() {"
        f"  renderWalktestAwaiting({json.dumps(status)}, {{ duration_s: 65 }});"
        "  const before = [el('walktests-next-area').disabled, el('walktests-finish-here').disabled];"
        "  const texts = { done: el('walktests-area-done').textContent,"
        "    next: el('walktests-next-area').textContent, skips: el('walktests-skips').textContent,"
        "    failedHidden: el('walktests-env-scan-failed').hidden };"
        "  el('walktests-next-area').click();"
        "  const after = [el('walktests-next-area').disabled, el('walktests-finish-here').disabled];"
        "  return JSON.stringify({ before, after, texts, locked: walktestAwaitingLocked });"
        "})()",
        prelude,
    )
    assert result["before"] == [False, False]
    assert result["after"] == [True, True]
    assert result["locked"] is True
    assert "web.walktest_area_done" in result["texts"]["done"]
    assert '"duration":"01:05"' in result["texts"]["done"]
    assert '"area":"Mutfak"' in result["texts"]["next"]
    assert '"n":2' in result["texts"]["skips"]  # mutfak and banyo would be skipped
    assert result["texts"]["failedHidden"] is True


def test_walktest_entry_start_button_follows_the_activity_flag():
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<p id=\"walktests-busy-note\" hidden></p><button id=\"walktests-start\"></button>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _WALKTEST_T
    )
    result = _walktest_js(
        ("renderWalktestEntryBusy",),
        "(function() {"
        "  const state = () => [el('walktests-start').disabled, el('walktests-busy-note').hidden, el('walktests-busy-note').textContent];"
        "  const out = {};"
        "  renderWalktestEntryBusy('snapshot'); out.snapshot = state();"
        "  renderWalktestEntryBusy('autoscan'); out.autoscan = state();"
        "  renderWalktestEntryBusy(null); out.idle = state();"
        "  return JSON.stringify(out);"
        "})()",
        prelude,
    )
    assert result["snapshot"] == [True, False, "web.walktest_busy_snapshot"]
    assert result["autoscan"] == [True, False, "web.walktest_busy_autoscan"]
    assert result["idle"] == [False, True, ""]


_WALKTEST_ENTRY_DOM = (
    "<div id=\"walktests-entry\" hidden><p id=\"walktests-busy-note\" hidden></p><button id=\"walktests-start\"></button>"
    "<div id=\"walktests-list\"></div><p id=\"walktests-list-empty\" hidden></p><div id=\"walktests-entry-error\" hidden></div></div>"
)
_WALKTEST_SCREENS_JS = (
    "const WALKTEST_SCREENS = ['entry', 'step-site', 'step-areas', 'step-settings', 'run', 'area', 'end', 'sites'];\n"
    "const WALKTEST_SUBPAGES = ['end', 'area', 'sites'];\n"
    # the section title showWalktestScreen hides on a sub-page
    "if (!document.getElementById('walktests-title')) document.body.insertAdjacentHTML('beforeend', '<h2 id=\"walktests-title\"></h2>');\n"
)

# Two sites' runs, as GET /api/walktests (no site_id) returns them:
# one whose area still exists, one whose area was deleted since (no entry
# in area_names - the id is all that is left).
_WALKTEST_ENTRY_RUNS = [
    {"walktest_id": "2026-09-16_12-00-00", "broken": False, "status": "done", "site_id": "default",
     "site_name": "Home", "planned_areas": ["salon", "mutfak"], "area_status": {"salon": "done", "mutfak": "done"},
     "area_names": {"salon": "Salon", "mutfak": "Mutfak"}},
    {"walktest_id": "2026-09-15_09-30-00", "broken": False, "status": "aborted", "site_id": "ofis",
     "site_name": "Ofis", "planned_areas": ["toplanti", "gone"], "area_status": {"toplanti": "done", "gone": "aborted"},
     "area_names": {"toplanti": "Toplanti"}},
]
_WALKTEST_LIST_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `" + _WALKTEST_ENTRY_DOM + "`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _WALKTEST_T
    + "let walktestSiteId = null; let walktestDeleteConfirming = null;\n"
    + f"let walktestEntryList = {json.dumps(_WALKTEST_ENTRY_RUNS)};\n"
    "const opened = []; function showWalktestEnd(site, id) { opened.push([site, id]); }\n"
    "const LIST_ROWS = 12; let walktestListExpanded = false;\n"
    "const fetched = [];\n"
    "window.fetch = async (url, opts) => { fetched.push([url, opts && opts.method]); return { ok: true, json: async () => ({}) }; };\n"
)


def _walktest_list_rows():
    return (
        "[...document.querySelectorAll('#walktests-list tbody tr')].map((tr) => "
        "[tr.className, [...tr.children].map((td) => td.textContent)])"
    )


def test_a_broken_walktest_run_is_a_sentence_note_with_the_id_in_the_title():
    result = _walktest_js(
        ("renderWalktestList", "siteDisplayName", "fitTables", "walktestStatusLabel", "walktestIdWords", "_cell", "_th", "_whenCell",
         "_noteCell", "recordCodeText", "_limitedTable", "_scrollable", "_openCell"),
        "(function() {"
        "  walktestEntryList.push({ walktest_id: 'w-orphan', broken: true, code: 'record_missing',"
        "    site_id: 'default', site_name: 'Home' });"
        "  renderWalktestList(walktestEntryList);"
        "  const tr = [...document.querySelectorAll('#walktests-list tbody tr')].find((r) => r.className === 'broken');"
        "  return JSON.stringify({ title: tr.title, cells: [...tr.cells].map((c) => c.textContent),"
        "    note: tr.cells[0].firstChild.className, buttons: tr.querySelectorAll('button').length });"
        "})()",
        _WALKTEST_LIST_PRELUDE,
    )
    assert result == {"title": "w-orphan", "cells": ["web.record_missing", "", "", "", ""],
                      "note": "record-note", "buttons": 0}


def test_walktest_entry_table_spans_sites_and_falls_back_to_the_area_id():
    result = _walktest_js(
        ("renderWalktestList", "siteDisplayName", "fitTables", "walktestStatusLabel", "walktestIdWords", "_cell", "_th", "_whenCell",
         "_limitedTable", "_scrollable", "_openCell"),
        "(function() {"
        "  renderWalktestList(walktestEntryList);"
        "  const heads = [...document.querySelectorAll('#walktests-list th')].map((th) => th.textContent);"
        f"  return JSON.stringify({{ heads, rows: {_walktest_list_rows()} }});"
        "})()",
        _WALKTEST_LIST_PRELUDE,
    )
    assert result["heads"] == ["web.walktest_col_date", "web.walktest_col_site", "web.walktest_col_areas", "web.walktest_col_result", ""]
    home, ofis = result["rows"]
    assert home[0] == "open"
    # the action cell: Open (in the Tab order), then Delete
    assert home[1] == ["2026-09-16 12:00:00", "Home", "Salon, Mutfak",
                       'web.walktest_result_cell {"done":2,"planned":2,"status":"web.walktest_status_done"}',
                       "web.openweb.walktest_delete"]
    assert ofis[1] == ["2026-09-15 09:30:00", "Ofis", "Toplanti, gone",  # the deleted area's id
                       'web.walktest_result_cell {"done":1,"planned":2,"status":"web.walktest_status_cancelled"}',
                       "web.openweb.walktest_delete"]


def test_walktest_entry_delete_is_two_steps_then_the_row_goes():
    prelude = _WALKTEST_LIST_PRELUDE + (
        "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
        "(async () => {\n"
        "  const out = {};\n"
        "  renderWalktestList(walktestEntryList);\n"
        "  const buttons = () => [...document.querySelectorAll('#walktests-list tbody tr:nth-child(2) button')];\n"
        "  buttons().find((b) => b.textContent === 'web.walktest_delete').click();\n"
        f"  out.confirm = {_walktest_list_rows()}[1];\n"
        "  out.fetchedBeforeYes = fetched.length;\n"
        "  buttons().find((b) => b.textContent === 'web.walktest_keep').click();\n"
        f"  out.afterKeep = {_walktest_list_rows()}[1][0];\n"
        "  buttons().find((b) => b.textContent === 'web.walktest_delete').click();\n"
        "  buttons().find((b) => b.textContent === 'web.walktest_delete_yes').click();\n"
        "  await tick(); await tick();\n"
        "  out.fetched = fetched;\n"
        f"  out.rowsAfter = {_walktest_list_rows()}.length;\n"
        "  out.opened = opened;\n"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
        "})();\n"
    )
    out = _eval_index_js(
        ("renderWalktestList", "siteDisplayName", "fitTables", "walktestDeleteRun", "walktestStatusLabel", "walktestIdWords",
         "walktestFetchJson", "walktestErrorText", "walktestShowError", "walktestSiteQueryFor", "_cell", "_th",
         "_whenCell", "_limitedTable", "_scrollable", "_openCell"),
        ["0"], prelude=prelude,
    )
    result = json.loads(out[0])
    assert result["confirm"][0] == "confirm-delete"
    assert result["confirm"][1][0] == "web.walktest_delete_confirm"
    assert result["fetchedBeforeYes"] == 0  # step one deletes nothing
    assert result["afterKeep"] == "open"    # Keep restores the row
    assert result["fetched"] == [["/api/walktests/2026-09-15_09-30-00?site_id=ofis", "DELETE"]]
    assert result["rowsAfter"] == 1
    assert result["opened"] == []           # none of those clicks opened the result


def test_walktest_live_line_has_three_states():
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `<p id=\"walktests-live\"></p>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _WALKTEST_T
    )
    result = _walktest_js(
        ("renderWalktestLiveLine", "walktestBandLabel", "bandLabel", "namelessText"),
        "(function() {"
        "  const out = {};"
        "  renderWalktestLiveLine(null); out.none = el('walktests-live').textContent;"
        "  renderWalktestLiveLine({connected: false, ssid: null, bssid: null, signal_dbm: null, freq_mhz: null, channel: null, rx_mbit: null, tx_mbit: null});"
        "  out.down = el('walktests-live').textContent;"
        "  renderWalktestLiveLine({connected: true, ssid: 'bvj', bssid: 'aa:bb', signal_dbm: -61, freq_mhz: 5180, channel: 36, rx_mbit: null, tx_mbit: 433.3});"
        "  out.up = el('walktests-live').textContent;"
        "  const nameless = {connected: true, ssid: null, bssid: 'aa:bb', signal_dbm: -70, freq_mhz: 2437, channel: 6, rx_mbit: 866.7, tx_mbit: 433.3};"
        "  renderWalktestLiveLine({...nameless, hidden: true}); out.hidden = el('walktests-live').textContent;"
        "  renderWalktestLiveLine({...nameless, hidden: false}); out.unnamed = el('walktests-live').textContent;"
        "  renderWalktestLiveLine({...nameless, hidden: null}); out.unsaid = el('walktests-live').textContent;"
        "  return JSON.stringify(out);"
        "})()",
        prelude,
    )
    assert result["none"] == ""
    assert result["down"] == "web.walktest_not_connected"
    assert result["up"].startswith("web.walktest_connected_to ")
    assert '"ssid":"bvj"' in result["up"] and '"band":"band.5"' in result["up"] and '"ch":36' in result["up"]
    assert 'web.walktest_live_signal {"signal":-61}' in result["up"]
    assert "web.walktest_live_rate" not in result["up"]  # rx missing in that sample: the part is left out
    # a hidden network: its BSSID and the word, the one form every screen uses
    assert '"ssid":"aa:bb cell.hidden"' in result["hidden"] and '"band":"band.2_4"' in result["hidden"] and '"ch":6' in result["hidden"]
    assert 'web.walktest_live_rate {"rx":866.7,"tx":433.3}' in result["hidden"]
    # one without a name that nothing calls hidden: the same line without the word
    assert result["unnamed"] == result["unsaid"] == result["hidden"].replace("aa:bb cell.hidden", "aa:bb")


# --- hash routes inside the walk-test section ------------------------------


def test_walktest_routes_carry_the_site_and_still_read_the_old_shape():
    result = _walktest_js(
        ("walktestRoute", "walktestHash"),
        "(function() { return JSON.stringify({"
        "  entry: walktestRoute('#/walktests'), entrySlash: walktestRoute('#/walktests/'),"
        "  site: walktestRoute('#/walktests/ofis/2026-09-16_12-00-00'),"
        "  area: walktestRoute('#/walktests/ofis/2026-09-16_12-00-00/salon'),"
        "  sur: walktestRoute('#/walktests/ofis/2026-09-16_12-00-00/salon/surroundings'),"
        "  legacy: walktestRoute('#/walktests/2026-09-16_12-00-00'),"
        "  legacyArea: walktestRoute('#/walktests/2026-09-16_12-00-00/salon/surroundings'),"
        "  siteOnly: walktestRoute('#/walktests/ofis'),"
        "  empty: walktestRoute(''), other: walktestRoute('#/snapshots/x'), deep: walktestRoute('#/walktests/a/b/c/d/e'),"
        "  badTail: walktestRoute('#/walktests/ofis/2026-09-16_12-00-00/salon/x'),"
        "  sites: walktestRoute('#/sites'), sitesDeep: walktestRoute('#/sites/x'),"
        "  built: [walktestHash(null), walktestHash('ofis', 'x y'), walktestHash('ofis', 'x', 'salon'),"
        "          walktestHash('ofis', 'x', 'salon', 'surroundings'), walktestHash(null, 'x')],"
        "}); })()",
        "",
    )
    blank = {"view": "walktests", "legacy": False, "siteId": None, "walktestId": None, "areaId": None, "anchor": None}
    assert result["entry"] == blank and result["entrySlash"] == blank
    assert result["site"] == {**blank, "siteId": "ofis", "walktestId": "2026-09-16_12-00-00"}
    assert result["area"] == {**blank, "siteId": "ofis", "walktestId": "2026-09-16_12-00-00", "areaId": "salon"}
    assert result["sur"]["anchor"] == "surroundings" and result["sur"]["siteId"] == "ofis"
    # the old shape, id first: recognised as legacy, no site
    assert result["legacy"] == {**blank, "legacy": True, "walktestId": "2026-09-16_12-00-00"}
    assert result["legacyArea"] == {**blank, "legacy": True, "walktestId": "2026-09-16_12-00-00", "areaId": "salon", "anchor": "surroundings"}
    assert result["siteOnly"] is None  # a site without an id is not a view
    assert result["empty"] is None and result["other"] is None and result["deep"] is None and result["badTail"] is None
    assert result["built"] == [
        "#/walktests", "#/walktests/ofis/x%20y", "#/walktests/ofis/x/salon",
        "#/walktests/ofis/x/salon/surroundings", "#/walktests",  # no site, no id -> the entry
    ]
    assert result["sites"]["view"] == "sites" and result["sitesDeep"] is None


_WALKTEST_LEGACY_PRELUDE = (
    "let walktestSiteId = null; let walktestLastBody = null;\n"
    "const calls = []; const replaced = [];\n"
    "const _replace = history.replaceState.bind(history);\n"
    "history.replaceState = (s, t, url) => { replaced.push(url); _replace(s, t, url); };\n"
    "function loadWalktestEntry(o) { calls.push(['entry', !!(o && o.fromHistory)]); }\n"
    "function showWalktestEnd(site, id, o) { calls.push(['end', site, id, !!(o && o.fromHistory)]); }\n"
    "function showWalktestArea(site, id, area, o) { calls.push(['area', site, id, area, !!(o && o.fromHistory), o && o.scrollTo]); }\n"
    "const BODY = { walktest_id: '2026-09-16_12-00-00', site_id: 'ofis' };\n"
    "let found = true;\n"
    "window.fetch = async (url) => ({ ok: found, status: found ? 200 : 404, json: async () => (found ? BODY : { error: 'x' }) });\n"
    "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
    "(async () => {\n"
    "  await walktestResolveLegacyRoute(walktestRoute('#/walktests/2026-09-16_12-00-00/salon/surroundings')); await tick();\n"
    "  found = false;\n"
    "  await walktestResolveLegacyRoute(walktestRoute('#/walktests/2026-09-16_12-00-00')); await tick();\n"
    "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({ calls, replaced, site: walktestSiteId })]);\n"
    "})();\n"
)


def test_walktest_old_route_shape_is_redirected_to_the_site_one():
    """#/walktests/<id>: found in the selected site -> the URL is
    replaced with #/walktests/<site>/<id>... and that view opens without a
    second history entry; not found -> the entry (the negative-control
    target: with the redirect branch gone, nothing is replaced)."""
    out = _eval_index_js(
        ("walktestRoute", "walktestHash", "walktestResolveLegacyRoute", "walktestFetchJson",
         "walktestSiteQueryFor"),
        ["0"], prelude=_WALKTEST_LEGACY_PRELUDE,
    )
    result = json.loads(out[0])
    assert result["replaced"] == ["#/walktests/ofis/2026-09-16_12-00-00/salon/surroundings", "#/walktests"]
    assert result["calls"] == [
        ["area", "ofis", "2026-09-16_12-00-00", "salon", True, "surroundings"],
        ["entry", True],
    ]
    assert result["site"] == "ofis"


_WALKTEST_HISTORY_PRELUDE = (
    "let walktestPollTimer = null;\n"
    "const calls = [];\n"
    "function showWalktestSites(o) { calls.push(['sites', !!(o && o.fromHistory)]); }\n"
    "function loadWalktestEntry(o) { calls.push(['entry', !!(o && o.fromHistory)]); }\n"
    "function showWalktestEnd(site, id, o) { calls.push(['end', site, id, !!(o && o.fromHistory)]); }\n"
    "function showWalktestArea(site, id, area, o) { calls.push(['area', site, id, area, !!(o && o.fromHistory), o && o.scrollTo]); }\n"
    "function walktestResolveLegacyRoute() { calls.push(['legacy']); }\n"
)


def test_walktest_back_walks_area_to_site_to_entry_through_popstate():
    """The browser's Back: each popstate resolves the hash it landed on
    into the view, without pushing again (a negative-control target:
    with the popstate listener gone, nothing happens at all)."""
    result = _walktest_js(
        ("walktestRoute", "walktestOpenRoute", "walktestOnPopState", "bindWalktestHistory"),
        "(function() {"
        "  bindWalktestHistory();"
        "  const back = (hash) => { history.replaceState(null, '', hash); window.dispatchEvent(new PopStateEvent('popstate')); };"
        "  back('#/walktests/ofis/2026-09-16_12-00-00/salon/surroundings');"
        "  back('#/walktests/ofis/2026-09-16_12-00-00');"
        "  back('#/walktests');"
        "  back('#/walktests/2026-09-16_12-00-00');"  # the old shape goes through the redirect
        "  walktestPollTimer = 1; back('#/walktests/ofis/2026-09-16_12-00-00');"  # a running test ignores Back
        "  return JSON.stringify(calls);"
        "})()",
        _WALKTEST_HISTORY_PRELUDE,
    )
    assert result == [
        ["area", "ofis", "2026-09-16_12-00-00", "salon", True, "surroundings"],
        ["end", "ofis", "2026-09-16_12-00-00", True],
        ["entry", True],
        ["legacy"],
    ]


_WALKTEST_SITE_STEP_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `<div id=\"walktests-site-choices\"></div>"
    "<input id=\"walktests-new-site-name\" value=\"Ofis\"><div id=\"walktests-site-error\" hidden></div>"
    "<button id=\"walktests-site-next\"></button>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _WALKTEST_T
    + "let walktestSiteId = null; let walktestOrder = [];\n"
    "let walktestSites = [{site_id: 'default', site_name: 'Home'}, {site_id: 'test', site_name: 'Test'}];\n"
    "async function loadWalktestSites() { walktestSites.push({site_id: 'ofis', site_name: 'Ofis'}); }\n"
    "window.fetch = async (url, opts) => ({ ok: true, status: 200, json: async () => ({ site_id: 'ofis', site_name: 'Ofis' }) });\n"
    "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
    "(async () => {\n"
    "  const out = {};\n"
    "  const pressed = () => [...document.querySelectorAll('#walktests-site-choices button')].map((b) => [b.dataset.siteId, b.getAttribute('aria-pressed')]);\n"
    "  renderWalktestSiteChoices();\n"
    "  out.nextBefore = el('walktests-site-next').disabled; out.pressedBefore = pressed();\n"
    "  document.querySelector('#walktests-site-choices button[data-site-id=test]').click();\n"
    "  out.nextAfterPick = el('walktests-site-next').disabled; out.pressedAfterPick = pressed();\n"
    "  out.rememberedAfterPick = __store['glimta.snapshot-site'];\n"
    "  await walktestCreateSite(); await tick();\n"
    "  out.siteAfterCreate = walktestSiteId; out.pressedAfterCreate = pressed(); out.nextAfterCreate = el('walktests-site-next').disabled;\n"
    "  out.rememberedAfterCreate = __store['glimta.snapshot-site'];\n"
    "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
    "})();\n"
)


_WALKTEST_SITE_STEP_FUNCS = (
    "renderWalktestSiteChoices", "siteDisplayName", "walktestCreateSite", "createSite", "walktestFetchJson", "walktestErrorText", "walktestShowError",
    "walktestSettleSite", "readRememberedSite", "rememberSite", "snapshotSiteStorageKey",
)


def test_walktest_site_step_needs_a_pick_and_a_created_site_is_selected():
    # the fake store first: the prelude's own script reads it back
    out = _eval_index_js(_WALKTEST_SITE_STEP_FUNCS, ["0"], prelude=_fake_storage({}) + _WALKTEST_SITE_STEP_PRELUDE)
    result = json.loads(out[0])
    assert result["nextBefore"] is True and result["pressedBefore"] == [["default", "false"], ["test", "false"]]
    assert result["nextAfterPick"] is False and result["pressedAfterPick"] == [["default", "false"], ["test", "true"]]
    assert result["siteAfterCreate"] == "ofis"
    assert result["pressedAfterCreate"] == [["default", "false"], ["test", "false"], ["ofis", "true"]]
    assert result["nextAfterCreate"] is False
    # a pick, and a created site, are written to the ONE site memory
    assert result["rememberedAfterPick"] == "test" and result["rememberedAfterCreate"] == "ofis"


def test_walktest_site_step_opens_on_the_remembered_site():
    """The wizard's first step pre-selects the site the Snapshots picker
    remembers (localStorage "glimta.snapshot-site") when it is still listed
    - Next open - and nothing otherwise; a result opened earlier on the
    page (walktestSiteId) does not answer the question. NEGATIVE CONTROL:
    without walktestSettleSite in showWalktestStepSite the "test" case
    shows no pressed chip and the assertion on pressed fails."""
    def step(store, site_before):
        prelude = (
            "document.body.insertAdjacentHTML('beforeend', `<div id=\"walktests-site-choices\"></div>"
            "<div id=\"walktests-site-error\" hidden></div><button id=\"walktests-site-next\"></button>`);\n"
            "const el = (id) => document.getElementById(id);\n"
            + _WALKTEST_T + _fake_storage(store)
            + f"let walktestSiteId = {json.dumps(site_before)}; let walktestOrder = [];\n"
            "let walktestSites = [{site_id: 'default', site_name: 'Home'}, {site_id: 'test', site_name: 'Test'}];\n"
            "async function loadWalktestSites() {}\n"
            "function showWalktestScreen() {}\n"
            # the step is async: the prelude's own script writes the answer once it has run
            "(async () => { try { await showWalktestStepSite(); await new Promise((r) => setTimeout(r, 5));"
            " document.getElementById('o').textContent = JSON.stringify([JSON.stringify({ site: walktestSiteId,"
            " pressed: [...document.querySelectorAll('#walktests-site-choices button')].map((b) => [b.dataset.siteId, b.getAttribute('aria-pressed')]),"
            " next: el('walktests-site-next').disabled })]); } catch (e) { document.getElementById('o').textContent = 'ERR ' + e; } })();\n"
        )
        out = _eval_index_js(_WALKTEST_SITE_STEP_FUNCS + ("showWalktestStepSite",), ["0"], prelude=prelude)
        return json.loads(out[0])
    remembered = step({"glimta.snapshot-site": "test"}, None)
    assert remembered == {"site": "test", "pressed": [["default", "false"], ["test", "true"]], "next": False}
    nothing = step({}, None)
    assert nothing == {"site": None, "pressed": [["default", "false"], ["test", "false"]], "next": True}
    gone = step({"glimta.snapshot-site": "ofis"}, None)  # remembered but no longer listed
    assert gone["site"] is None and gone["next"] is True
    # a result screen left walktestSiteId = "default" on the page: not a pre-selection
    stale = step({}, "default")
    assert stale == {"site": None, "pressed": [["default", "false"], ["test", "false"]], "next": True}


_WALKTEST_SITES_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `<table id=\"walktests-sites-table\"><tbody></tbody></table>"
    "<div id=\"walktests-sites-error\" hidden></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _WALKTEST_T
    + "let walktestSiteId = null; let walktestSitesEdit = null; let walktestSitesConfirm = null;\n"
    # what loadWalktestSitesData reads from /api/sites' default_site_id
    "let walktestDefaultSiteId = 'default';\n"
    "let walktestSitesData = [\n"
    "  {site_id: 'default', site_name: 'Home', area_count: 2, snapshot_count: 5, walktest_count: 1, areas: [\n"
    "    {area_id: 'salon', area_name: 'Salon', snapshot_count: 3}, {area_id: 'mutfak', area_name: 'Mutfak', snapshot_count: 2}]},\n"
    "  {site_id: 'ofis', site_name: 'Ofis', area_count: 0, snapshot_count: 0, walktest_count: 0, areas: []},\n"
    "];\n"
    "const fetched = [];\n"
    "window.fetch = async (url, opts) => { fetched.push([url, opts ? JSON.parse(opts.body) : null]);"
    "  return { ok: true, status: 200, json: async () => ({ sites: [], areas: [] }) }; };\n"
    "async function loadWalktestSitesData() { walktestSitesData[0].areas[0].area_name = 'Oturma Odasi'; }\n"
    "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
)


def _walktest_sites_rows():
    return (
        "[...document.querySelectorAll('#walktests-sites-table tbody tr')].map((tr) => "
        "[tr.className, [...tr.children].map((td) => td.textContent), [...tr.querySelectorAll('button')].map((b) => b.textContent)])"
    )


def test_walktest_sites_page_rows_rename_flow_and_default_locked():
    prelude = _WALKTEST_SITES_PRELUDE + (
        "(async () => {\n"
        "  const out = {};\n"
        "  renderWalktestSites(walktestSitesData);\n"
        f"  out.rows = {_walktest_sites_rows()};\n"
        "  out.defaultDelete = (() => { const b = document.querySelector('#walktests-sites-table tbody tr.site button.danger');"
        "    return [b.disabled, b.title, b.getAttribute('aria-describedby'), !!b.querySelector('svg.lock')]; })();\n"
        "  walktestSitesStartRename('area', 'default', 'salon');\n"
        "  out.editing = el('walktests-sites-rename-input').value;\n"
        "  await walktestSitesSaveRename('area', 'default', 'salon', 'Oturma Odasi'); await tick();\n"
        "  out.renamePost = fetched[0];\n"
        f"  out.afterRename = {_walktest_sites_rows()}[1][1][0];\n"
        "  walktestSitesStartDelete('area', 'default', 'mutfak');\n"
        f"  out.confirmArea = {_walktest_sites_rows()}[2];\n"
        "  walktestSitesStartDelete('site', 'ofis', null);\n"
        f"  out.confirmSite = {_walktest_sites_rows()}[3];\n"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
        "})();\n"
    )
    out = _eval_index_js(
        ("renderWalktestSites", "fitTables", "_walktestSiteRow", "siteDisplayName", "_siteCountPieces", "_walktestSitesIs", "walktestSitesStartRename",
         "walktestSitesStartDelete", "walktestSitesSaveRename", "walktestFetchJson", "walktestErrorText",
         "walktestShowError", "_cell", "_lockIcon"),
        ["0"], prelude=prelude,
    )
    result = json.loads(out[0])
    rows = result["rows"]
    assert [r[0] for r in rows] == ["site", "area", "area", "site"]
    # The sentence takes pluralised pieces, not numbers: each count
    # went through its own web.count_* key first.
    assert rows[0][1][0] == (
        'Home\u00a0· web.sites_site_counts {"areas":"web.count_areas {\\"count\\":2}",'
        '"snapshots":"web.count_snapshots {\\"count\\":5}","walktests":"web.count_walktests {\\"count\\":1}"}'
    )
    # The default row keeps its Delete in the same column - disabled, with
    # the lock, the reason in its title and a pointer to the note under the
    # table; no inline sentence shifting Rename any more.
    assert rows[0][2] == ["web.sites_rename", "web.walktest_delete"]
    assert result["defaultDelete"] == [True, "web.sites_default_locked", "walktests-sites-default-note", True]
    # two cells - the name with its counts, the actions right beside it
    assert len(rows[0][1]) == 2 and "web.sites_default_locked" not in rows[0][1][1]
    assert rows[1][1][0] == 'Salon\u00a0· web.count_snapshots {"count":3}'
    assert rows[3][2] == ["web.sites_rename", "web.walktest_delete"]
    assert result["editing"] == "Salon"
    assert result["renamePost"] == ["/api/snapshots/area/rename", {"site_id": "default", "area_id": "salon", "name": "Oturma Odasi"}]
    assert result["afterRename"].startswith("Oturma Odasi")
    assert result["confirmArea"][0] == "area confirm-delete"
    assert result["confirmArea"][1][0] == (
        'web.sites_delete_area_confirm {"area":"Mutfak","snapshots":"web.count_snapshots {\\"count\\":2}"}'
    )
    assert result["confirmArea"][2] == ["web.walktest_delete_yes", "web.walktest_keep"]
    assert result["confirmSite"][1][0] == (
        'web.sites_delete_site_confirm {"site":"Ofis","areas":"web.count_areas {\\"count\\":0}",'
        '"snapshots":"web.count_snapshots {\\"count\\":0}","walktests":"web.count_walktests {\\"count\\":0}"}'
    )


def test_walktest_hover_label_nearest_point_and_gap():
    prelude = _WALKTEST_T
    result = _walktest_js(
        ("walktestHoverLabel", "walktestClock"),
        "(function() {"
        "  const points = [{x: 10, y: 50, t: 0, dbm: -60, area: 'Salon'}, {x: 40, y: null, t: 30, dbm: null, area: 'Salon'},"
        "    {x: 70, y: 55, t: 60, dbm: -65, area: 'Mutfak'}];"
        "  const silent = [{x: 10, y: null, t: 5, dbm: null, connected: true, area: 'Salon'}];"
        "  return JSON.stringify({"
        "    near: walktestHoverLabel(points, 68, true), gap: walktestHoverLabel(points, 41, true),"
        "    noArea: walktestHoverLabel(points, 0, false), none: walktestHoverLabel([], 5, true),"
        "    noSignal: walktestHoverLabel(silent, 10, true),"
        "  });"
        "})()",
        prelude,
    )
    assert result["near"]["point"]["t"] == 60
    assert result["near"]["text"] == 'web.walktest_hover {"t":"01:00","dbm":-65,"area":"Mutfak"}'
    assert result["gap"]["text"] == 'web.walktest_hover_gap {"t":"00:30","dbm":null,"area":"Salon"}'
    assert result["noSignal"]["text"] == 'web.walktest_hover_no_signal {"t":"00:05","dbm":null,"area":"Salon"}'
    assert result["noArea"]["text"] == 'web.walktest_hover {"t":"00:00","dbm":-60,"area":""}'
    assert result["none"] is None


@pytest.mark.parametrize("said, word", [
    ({"hidden": True}, " cell.hidden"), ({"hidden": False}, ""), ({}, ""),
], ids=["hidden", "not hidden", "not said"])
def test_the_walktest_screens_call_a_network_without_a_name_hidden_only_where_the_report_says_so(said, word):
    """The table of the areas, an area's connection (its name, and its list of
    networks, which has the address in the row already) and its surroundings."""
    body = copy.deepcopy(_WALKTEST_END_BODY)
    report = body["areas"][0]["report"]
    for row in (*report["connection"]["networks"], report["surroundings"]["networks"][0]):
        row["ssid"] = None
        row.update(said)
    area = _walktest_area(body, "salon")
    assert area["net"] == "aa:aa:aa:aa:aa:01" + word
    assert area["netList"].count("cell.hidden") == (2 if word else 0)
    assert area["netList"].count("cell.unknown") == (0 if word else 2)
    assert area["surRows"][0][1] == "bb:01" + word
    assert "cell.hidden" not in area["surRows"][1][1]
    cells = [text for text, _ in _walktest_end(body)["rows"][0]]
    assert sum("cell.hidden" in text for text in cells) == (1 if word else 0)
    assert sum("aa:aa:aa:aa:aa:01" + word in text for text in cells) == 1


# The result screens draw from GET /api/walktests/<id> rows that
# carry a `report` (glimta.core.walktest_report). One fixture, three areas:
# salon (a drop and a roam, worst below the threshold, a closing scan with
# two networks on its channel), mutfak (clean, closing scan failed), banyo
# (planned, never started).


def _wt_report(**over):
    base = {
        "connection": {
            "duration_s": 120.0, "connected_s": 115.0, "connected_ratio": 0.958,
            "drops": {"count": 1, "disconnected_s": 5.0},
            "networks": [
                {"ssid": "bvj", "bssid": "aa:aa:aa:aa:aa:01", "freq_mhz": 2437, "band": "2.4",
                 "channel": 6, "connected_s": 80.0, "share": 0.667},
                {"ssid": "bvj-5", "bssid": "aa:aa:aa:aa:aa:02", "freq_mhz": 5180, "band": "5",
                 "channel": 36, "connected_s": 35.0, "share": 0.292},
            ],
        },
        "signal": {"mean_dbm": -65.0, "min_dbm": -85.0, "max_dbm": -50.0, "unknown_count": 0,
                   "measured_s": 100.0, "below_threshold_s": 12.0, "threshold_dbm": -80},
        "rate": {"rx_mbit_mean": 200.0, "tx_mbit_mean": 150.0, "rx_mcs_min": 5, "rx_mcs_max": 9,
                 "tx_mcs_min": 3, "tx_mcs_max": 9, "tx_mbit_min": 12.0, "tx_mbit_min_at_s": 61.0},
        "reliability": {"tx_retries_delta": 40, "tx_retries_per_min": 20.9, "connected_s": 115.0,
                        "tx_failed_delta": 2, "beacon_loss_delta": 0, "reassociations": 0, "skipped_steps": 6},
        "events": [
            {"t_s": 30.0, "kind": "roam", "from_bssid": "aa:aa:aa:aa:aa:01", "to_bssid": "aa:aa:aa:aa:aa:02",
             "from_dbm": -72.0, "to_dbm": -60.0},
            {"t_s": 60.0, "kind": "drop", "duration_s": 5.0, "from_bssid": "aa:aa:aa:aa:aa:02"},
        ],
        "signal_series": {"points": [[0.0, -60.0], [30.0, -72.0], [60.0, None, False], [65.0, -70.0], [120.0, -85.0]],
                          "thinned": False, "step_samples": 1, "step_s": 1.0, "sample_count": 121},
        "surroundings": {
            "heard": 4, "connected_channel": 6, "connected_band": "2.4", "same_channel_count": 2,
            "networks": [
                {"ssid": "loud", "bssid": "bb:01", "band": "2.4", "channel": 11, "signal_dbm": -40.0, "same_channel": False},
                {"ssid": "bvj", "bssid": "aa:aa:aa:aa:aa:01", "band": "2.4", "channel": 6, "signal_dbm": -55.0, "same_channel": True},
                {"ssid": "near", "bssid": "bb:03", "band": "2.4", "channel": 6, "signal_dbm": -58.0, "same_channel": True},
                {"ssid": "silent", "bssid": "bb:04", "band": "5", "channel": 36, "signal_dbm": None, "same_channel": False},
            ],
        },
    }
    for key, value in over.items():
        base[key] = value
    return base


_WT_CLEAN_REPORT = _wt_report(
    connection={"duration_s": 60.0, "connected_s": 60.0, "connected_ratio": 1.0,
                "drops": {"count": 0, "disconnected_s": 0.0},
                "networks": [{"ssid": "bvj", "bssid": "aa:aa:aa:aa:aa:01", "freq_mhz": 2437, "band": "2.4",
                              "channel": 6, "connected_s": 60.0, "share": 1.0}]},
    signal={"mean_dbm": -62.0, "min_dbm": -70.0, "max_dbm": -55.0, "unknown_count": 0,
            "measured_s": 60.0, "below_threshold_s": 0.0, "threshold_dbm": -80},
    rate={"rx_mbit_mean": None, "tx_mbit_mean": None, "rx_mcs_min": None, "rx_mcs_max": None,
          "tx_mcs_min": None, "tx_mcs_max": None, "tx_mbit_min": None, "tx_mbit_min_at_s": None},
    reliability={"tx_retries_delta": 0, "tx_retries_per_min": None, "connected_s": 60.0,
                 "tx_failed_delta": 0, "beacon_loss_delta": 0, "reassociations": 0, "skipped_steps": 0},
    events=[],
    signal_series={"points": [[0.0, -60.0], [60.0, -62.0]], "thinned": False, "step_samples": 1,
                   "step_s": 1.0, "sample_count": 61},
)
del _WT_CLEAN_REPORT["surroundings"]  # the closing scan failed: nothing heard, and scan_error says why

_WALKTEST_END_BODY = {
    "walktest_id": "2026-09-16_12-00-00", "site_id": "default", "status": "done",
    "abort_reason": None, "environment_scan": True,
    "planned_areas": ["salon", "mutfak", "banyo"],
    "areas": [
        {"area_id": "salon", "area_name": "Salon", "status": "done", "incomplete": False,
         "sample_count": 121, "scan_error": None, "truncated": False, "report": _wt_report()},
        {"area_id": "mutfak", "area_name": "Mutfak", "status": "done", "incomplete": False,
         "sample_count": 61, "scan_error": "boom", "truncated": False, "report": _WT_CLEAN_REPORT},
        {"area_id": "banyo", "status": None},
    ],
}

_WALKTEST_CHART_FUNCS = (
    "walktestY", "walktestAxis", "walktestDrawLine", "walktestDrawGrid", "walktestDrawEvents", "walktestEventLabel", "walktestLegend", "walktestGapNote",
    "walktestShortBssid", "walktestEventAp", "walktestNetLinks", "walktestBindHover", "walktestHoverLabel", "svgEl",
    "chartMount", "chartFrame", "chartHeight", "chartLabelStep", "chartAxisLabel",
    "drawWalktestSiteChart", "drawWalktestAreaChart", "walktestLinkChangeKind", "walktestEventLinks", "walktestChartMaxHeight",
)
_WALKTEST_END_FUNCS = (
    "renderWalktestEnd", "walktestEndWords", "renderWalktestAreasTable", "showWalktestPackage", "walktestDoneAreas", "fitTables", "_openCell", "_loadingSign", "bandLabel", "bandNode", "namelessText", "networkNameNodes", "hiddenWordNode", "appendWithName", "nameMarker", "bandMarker", "renderWalktestSiteChart", "walktestSurroundingsCell", "walktestNetworkCell",
    "walktestSiteName", "siteDisplayName", "walktestNum", "walktestClock", "walktestAreaName", "walktestAreaColor",
    "walktestIdWords", "walktestHash", "_cell", "_th", "runErrorText",
) + _WALKTEST_CHART_FUNCS

_WALKTEST_END_DOM = (
    "<a id=\"walktests-end-crumb-root\"></a><span id=\"walktests-end-crumb-test\"></span>"
    "<h2 id=\"walktests-end-title\"></h2><a id=\"walktests-package\" hidden></a><p id=\"walktests-end-meta\"></p>"
    "<p id=\"walktests-package-note\" hidden></p><p id=\"walktests-package-error\" hidden></p><p id=\"walktests-end-abort\" hidden></p>"
    "<svg id=\"walktests-site-chart\" width=\"900\"></svg><ul id=\"walktests-site-legend\"></ul><p id=\"walktests-site-gap-note\" hidden></p>"
    "<table id=\"walktests-end-table\"><thead><tr></tr></thead><tbody></tbody></table>"
    "<p id=\"walktests-table-note\"></p>"
)
_WALKTEST_CONSTS = (
    "const SVG = 'http://www.w3.org/2000/svg';\n"
    "const WALKTEST_AREA_COLORS = ['#6fb3d2', '#8fbf6f', '#b48ede', '#d7a65a', '#e08fb8', '#5fc9b5', '#c9c56a', '#9aa7e8'];\n"
    "const WALKTEST_CHART_Y = { top: -40, bottom: -90 };\n"
    "const WALKTEST_SUR_ROWS = 6;\n"
    "let walktestSites = [{site_id: 'default', site_name: 'Home'}];\n"
    "let walktestSurShowAll = false;\n"
    "function showWalktestArea() {}\n"
)
_WALKTEST_END_PRELUDE = (
    f"document.body.insertAdjacentHTML('beforeend', `{_WALKTEST_END_DOM}`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _WALKTEST_T + _WALKTEST_AREAS + _WALKTEST_CONSTS
)


def _walktest_end(body):
    return _walktest_js(
        _WALKTEST_END_FUNCS,
        "(function() {"
        f"  renderWalktestEnd({json.dumps(body)});"
        "  return JSON.stringify({"
        "    title: el('walktests-end-title').textContent,"
        "    meta: el('walktests-end-meta').textContent,"
        "    head: [...document.querySelectorAll('#walktests-end-table th')].map((th) => [th.textContent, th.className]),"
        "    rows: [...document.querySelectorAll('#walktests-end-table tbody tr')]"
        "      .map((tr) => [...tr.children].map((td) => [td.textContent, td.className])),"
        "    surLinks: [...document.querySelectorAll('#walktests-end-table tbody tr')]"
        "      .map((tr) => { const a = tr.querySelector('td a'); return a ? a.getAttribute('href') : null; }),"
        "    crumb: el('walktests-end-crumb-test').textContent,"
        "    gapNote: [el('walktests-site-gap-note').hidden, el('walktests-site-gap-note').textContent],"
        "    tableNote: el('walktests-table-note').textContent,"
        "    strokes: [...document.querySelectorAll('#walktests-site-chart polyline.walktest-line')].map((p) => p.getAttribute('stroke')),"
        "    bands: [...document.querySelectorAll('#walktests-site-chart rect.walktest-band')].map((r) => Number(r.getAttribute('width'))),"
        "    marks: [...document.querySelectorAll('#walktests-site-chart [class^=walktest-ev-]')].map((n) => n.getAttribute('class')),"
        "  });"
        "})()",
        _WALKTEST_END_PRELUDE,
    )


def test_walktest_site_table_rows_and_the_colour_rule():
    """Three planned areas -> two data rows and one "not visited"; only a
    drops > 0 cell is bad and only a worst-below-threshold cell is warn -
    every other cell has no colour class at all."""
    result = _walktest_end(_WALKTEST_END_BODY)
    assert result["title"] == "2026-09-16 12:00:00"  # the run itself, from its id
    assert result["meta"].startswith(
        'web.walktest_finished_early {"done":2,"planned":"web.count_areas {\\"count\\":3}"} · ')
    # The site is the breadcrumb's; the summary line does not repeat it - and
    # after "Finished after 2 of 3 areas" the count is not said twice either
    # the facts that follow are the duration and the mode only.
    assert result["meta"].endswith(' · web.walktest_site_meta_early {"done":2,"planned":"web.count_areas {\\"count\\":3}",'
                                   '"duration":"03:00","mode":"web.walktest_mode_with_env"}')
    assert result["meta"].count("web.walktest_finished_early") == 1
    assert "web.walktest_site_meta {" not in result["meta"]
    assert '"site"' not in result["meta"]
    heads = result["head"]
    assert [h[0] for h in heads] == [
        "web.walktest_col_area", "web.walktest_col_time", "web.walktest_col_network", "web.walktest_col_signal_mean",
        "web.walktest_col_worst", "web.walktest_col_tx_rate", "web.walktest_col_retries_min",
        "web.walktest_col_drops", "web.walktest_col_roams", "web.walktest_col_surroundings", "",
    ]
    # th.num with td.num; Area is the row's main column, the one the spare width goes to;
    # the last, unnamed column holds the row's Open button
    assert [h[1] for h in heads] == ["main", "num", "net", "num", "num", "num", "num", "num", "num", "sur", ""]
    salon, mutfak, banyo = result["rows"]
    assert [c[0] for c in salon] == [
        "Salon", "02:00",
        # two networks: the largest share, its channel dimmed, "+1 more"
        'web.walktest_net_cell {"ssid":"bvj","band":"band.2_4"} web.walktest_net_ch {"ch":6} web.walktest_net_more {"count":1,"n":1}',
        "-65", "-85", "150", "20.9", "1", "1",
        'web.walktest_sur_cell_single {"n":4,"same":"web.walktest_sur_some {\\"count\\":2,\\"n\\":2,\\"ch\\":6}"}',
        "web.open",  # the keyboard's way into the area
    ]
    assert [c[1] for c in salon] == ["main", "num", "net", "num", "num warn", "num", "num", "num bad", "num", "sur warn", ""]
    assert [c[0] for c in mutfak] == [
        "Mutfak", "01:00", 'web.walktest_net_cell {"ssid":"bvj","band":"band.2_4"} web.walktest_net_ch {"ch":6}',
        "-62", "-70", "cell.unknown", "cell.unknown", "0", "0", "web.walktest_env_failed", "web.open",
    ]
    assert [c[1] for c in mutfak] == ["main", "num", "net", "num", "num", "num", "num", "num", "num", "sur", ""]
    assert banyo == [["Banyo", "main"], ["web.walktest_not_visited", "none"]]
    # the Surroundings cell is a real link to the area's panel
    assert result["surLinks"] == [
        "#/walktests/default/2026-09-16_12-00-00/salon/surroundings",
        "#/walktests/default/2026-09-16_12-00-00/mutfak/surroundings",
        None,
    ]
    assert result["crumb"] == "Home"  # "Walk-tests / <site>": the date is the heading now


def test_walktest_site_chart_one_colour_per_area_widths_by_duration():
    body = json.loads(json.dumps(_WALKTEST_END_BODY))
    short = json.loads(json.dumps(_WT_CLEAN_REPORT))
    short["connection"]["duration_s"] = 30.0
    body["planned_areas"] = ["salon", "mutfak", "koridor"]
    body["areas"][2] = {"area_id": "koridor", "area_name": "Koridor", "status": "done", "incomplete": False,
                        "sample_count": 31, "scan_error": None, "truncated": False, "report": short}
    result = _walktest_end(body)
    # One colour per area in planned order. Salon's series has a null in it,
    # so its line is two polylines of the same colour - collapse runs.
    runs = [s for i, s in enumerate(result["strokes"]) if i == 0 or s != result["strokes"][i - 1]]
    assert runs == ["#6fb3d2", "#8fbf6f", "#b48ede"]
    salon_w, mutfak_w, koridor_w = result["bands"]
    assert abs(salon_w / mutfak_w - 2.0) < 0.05   # 120 s vs 60 s
    assert abs(mutfak_w / koridor_w - 2.0) < 0.05  # 60 s vs 30 s
    assert koridor_w >= 60
    assert sorted(result["marks"]) == ["walktest-ev-drop", "walktest-ev-roam"]  # salon's two events, unlabelled


def test_an_aborted_walktests_end_screen_says_why_it_stopped_in_one_line():
    """last_error_code (run_errors) worded under the summary line for an
    aborted run; hidden for a finished one and for a run the person stopped
    (no code)."""
    import copy
    aborted = copy.deepcopy(_WALKTEST_END_BODY)
    aborted["status"] = "aborted"
    aborted["last_error_code"] = "disk_full"
    stopped = copy.deepcopy(aborted)
    stopped["last_error_code"] = None
    result = _walktest_js(
        _WALKTEST_END_FUNCS,
        "(function() {"
        f"  renderWalktestEnd({json.dumps(aborted)});"
        "  const a = [el('walktests-end-abort').hidden, el('walktests-end-abort').textContent];"
        f"  renderWalktestEnd({json.dumps(stopped)});"
        "  const s = [el('walktests-end-abort').hidden, el('walktests-end-abort').textContent];"
        f"  renderWalktestEnd({json.dumps(_WALKTEST_END_BODY)});"
        "  const d = [el('walktests-end-abort').hidden, el('walktests-end-abort').textContent];"
        "  return JSON.stringify({ a, s, d });"
        "})()",
        _WALKTEST_END_PRELUDE,
    )
    assert result["a"] == [False, "web.run_error_disk_full"]
    assert result["s"] == [True, ""]
    assert result["d"] == [True, ""]


def test_run_error_codes_each_have_a_sentence_and_scan_failed_keeps_its_own():
    from glimta.web.run_errors import RUN_ERROR_CODES

    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "runErrorText")
    for code in RUN_ERROR_CODES:
        assert f'case "{code}": return t("web.run_error_' in body, code
    assert "default: return null;" in body
    for key, text in _EN.items():
        if key.startswith("web.run_error_") or key == "api.storage_failed":
            for needle in ("/", "Errno", "\\", "Error(", " here"):
                assert needle not in text, (key, needle)


def test_a_refused_start_shows_only_the_kind_of_failure_on_all_three_paths():
    """A 503 with a code shows the kind of
    failure alone - the server's "could not write into its data folder, so
    nothing was started" is for a client without this script, and read
    twice on screen with the kind's own sentence. A refusal with no code
    keeps the server's sentence; only a fetch that fails or a body that is
    not JSON reads as "could not be reached". Snapshot, auto-scan and
    walk-test each go through their own start branch. NEGATIVE CONTROL N4:
    put the sentence back in front of the kind in startErrorText and the
    snapshot and auto-scan assertions fail."""
    body_503 = {"error": "Glimta could not write into its data folder, so nothing was started.", "code": "disk_full"}
    stub = (
        "function fetch(url, opts) { return Promise.resolve({ ok: false, status: 503,"
        f"  json: async () => ({json.dumps(body_503)}) }}); }}\n"
    )
    # snapshot: startSnapshot's own branch
    snap = _eval_index_js(
        _FORMAT_PICKER_FUNCS + ("startErrorText", "runErrorText"),
        ["0"],
        prelude=_FORMAT_PICKER_PRELUDE + stub
        + f"renderSnapshotsAreas({json.dumps(_AREA_DATA)});\n"
        "(async () => { await startSnapshot('salon');"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({"
        "    text: el('snapshots-area-error').textContent, hidden: el('snapshots-area-error').hidden })]); })();\n",
    )
    snap = json.loads(snap[0])
    assert snap == {"text": "web.run_error_disk_full", "hidden": False}
    # auto-scan: autoscanCommand's own branch
    auto = _eval_index_js(
        ("autoscanCommand", "autoscanBusyText", "startErrorText", "runErrorText"),
        ["0"],
        prelude="document.body.insertAdjacentHTML('beforeend', '<div id=\"autoscan-error\" hidden></div>');\n"
        "const el = (id) => document.getElementById(id);\n"
        "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
        "function pollAutoscan() {}\n" + stub
        + "(async () => { await autoscanCommand({ action: 'start' });"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({"
        "    text: el('autoscan-error').textContent, hidden: el('autoscan-error').hidden })]); })();\n",
    )
    auto = json.loads(auto[0])
    assert auto == {"text": "web.run_error_disk_full", "hidden": False}
    # walk-test: walktestErrorText is what the Start button's branch shows
    walk = _eval_index_js(
        ("walktestErrorText", "runErrorText"),
        [f"walktestErrorText({{ ok: false, status: 503, body: {json.dumps(body_503)} }})",
         "walktestErrorText({ ok: false, status: 500, body: null })",
         "walktestErrorText({ ok: false, status: 400, body: { error: 'api.walktest_rejected', problem: 'no areas selected' } })"],
        prelude="function t(key) { return key; }\n",
    )
    assert walk == ["web.run_error_disk_full", "web.error_scan_failed_fallback", "api.walktest_rejected no areas selected"]
    # and the prefix is nowhere in the page's own composition
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'sentence + " " + kind' not in _function_body(src, "startErrorText")
    assert "api.storage_failed" not in src and "api.storage_failed" in _EN  # the server keeps it


_RUN_ERROR_KEYS = {
    "scan_failed": "web.run_error_scan_failed", "scan_in_progress": "web.run_error_scan_in_progress",
    "write_denied": "web.run_error_write_denied", "disk_full": "web.run_error_disk_full",
    "write_failed": "web.run_error_write_failed", "internal_error": "web.run_error_internal",
    "run_error_legacy": "web.run_error_legacy",
}


def test_the_wrappers_around_a_run_error_sentence_read_as_prose_for_every_code():
    """Each code's sentence ends with its own full stop, so the
    wrappers that hold one must not add another: no "..", no double space,
    for every code and every wrapper."""
    from glimta.web.run_errors import RUN_ERROR_CODES

    assert set(_RUN_ERROR_KEYS) == set(RUN_ERROR_CODES)
    for code, key in _RUN_ERROR_KEYS.items():
        sentence = _EN[key]
        assert sentence.endswith("."), (code, sentence)
        for wrapper, params in (
            ("web.walktest_env_scan_failed", {"area": "Salon", "error": sentence}),
            ("web.snapshots_retrying", {"error": sentence}),
            ("web.snapshots_aborted_scan_failed", {"error": sentence}),
        ):
            text = _EN[wrapper].format(**params)
            assert ".." not in text and "  " not in text and ": ." not in text, (code, wrapper, text)
    assert _EN["web.walktest_env_scan_failed"] == "Couldn't scan the surroundings of {area}. {error} The connection recording is saved."
    assert _EN["web.snapshots_retrying"] == "Last attempt: {error}"
    assert _EN["web.snapshots_aborted_scan_failed"] == "Snapshot stopped: {error}"
    assert _EN["web.run_error_scan_in_progress"] == "Another scan was running at that moment."


def test_busy_sentences_name_the_owner_on_the_live_panel_and_the_walktest_wizard():
    """A 409 on auto-scan Start whose owner is a snapshot or a
    walk-test reads as that activity's sentence, not "an auto-scan session
    is already running"; with another session as the owner the server's
    sentence stays. The walk-test wizard's Start says the owner's sentence
    too - never the raw owner code in brackets."""
    def stub_409(body):
        return ("function fetch(url, opts) { return Promise.resolve({ ok: false, status: 409,"
                f"  json: async () => ({json.dumps(body)}) }}); }}\n")
    texts = []
    for body in ({"error": "api.autoscan_busy", "session_id": "snapshot"},
                 {"error": "api.autoscan_busy", "session_id": "walktest"},
                 {"error": "api.autoscan_busy", "session_id": "2026-09-26_07-00-00_5min"}):
        out = _eval_index_js(
            ("autoscanCommand", "autoscanBusyText", "startErrorText", "runErrorText"),
            ["0"],
            prelude="document.body.insertAdjacentHTML('beforeend', '<div id=\"autoscan-error\" hidden></div>');\n"
            "const el = (id) => document.getElementById(id);\n"
            "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
            "function pollAutoscan() {}\n" + stub_409(body)
            + "(async () => { await autoscanCommand({ action: 'start' });"
            "  document.getElementById('o').textContent = JSON.stringify([el('autoscan-error').textContent]); })();\n",
        )
        texts.append(out[0])
    assert texts == ["web.autoscan_busy_snapshot", "web.autoscan_busy_walktest", "api.autoscan_busy"]
    assert _EN["web.autoscan_busy_snapshot"] == "A snapshot is running. Start auto-scan after it finishes."
    assert _EN["web.autoscan_busy_walktest"] == "A walk-test is running. Start auto-scan after it finishes."
    # the walk-test wizard: the owner's own sentence, no "(owner)"
    walk = _eval_index_js(
        ("walktestBusyText",),
        ["walktestBusyText('snapshot')", "walktestBusyText('autoscan')", "String(walktestBusyText('walktest'))"],
        prelude="function t(key) { return key; }\n",
    )
    assert walk == ["web.walktest_busy_snapshot", "web.walktest_busy_autoscan", "null"]
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert '" (" + result.body.owner + ")"' not in src
    assert "walktestBusyText(result.body.owner)" in src


def test_the_live_panel_turns_start_off_while_a_snapshot_or_walktest_holds_the_radio():
    """The pre-warning: GET /api/autoscan carries `activity`; with
    a snapshot or a walk-test holding the radio the panel's Start is off and
    the note says which, before any click - the rule the Snapshots and
    walk-test screens already follow. With nothing holding it, Start is on
    and the note gone."""
    status = {"active": False, "session": None, "intervals_minutes": [0.5, 1, 5], "formats_available": ["json", "csv", "anon-json"],
              "planned_max": 24, "saved_to": "~/.local/share/glimta/scans/"}
    result = _full_page_js(
        "const probe = (activity) => { renderAutoscan({ ...STATUS, activity });"
        "  return { disabled: el('autoscan-start').disabled, note: el('autoscan-busy-note').hidden ? null : el('autoscan-busy-note').textContent }; };"
        f"const STATUS = {json.dumps(status)}; const snapshot = probe('snapshot'); const none = probe(null); const walktest = probe('walktest'); const again = probe(null);",
        "{ snapshot, none, walktest, again }", 1400,
    )
    assert result["snapshot"] == {"disabled": True, "note": "A snapshot is running. Start auto-scan after it finishes."}
    assert result["walktest"] == {"disabled": True, "note": "A walk-test is running. Start auto-scan after it finishes."}
    assert result["none"] == {"disabled": False, "note": None} and result["again"] == result["none"]
    # the server side of it
    from glimta.web.app import create_app
    from glimta.core.scanner.mock import MockScanner
    app = create_app(MockScanner())
    with TestClient(app) as client:
        assert client.get("/api/autoscan").json()["activity"] is None
        assert app.state.scan_activity.acquire("snapshot")
        assert client.get("/api/autoscan").json()["activity"] == "snapshot"
        app.state.scan_activity.release("snapshot")


def test_show_all_in_the_surroundings_hands_focus_to_the_first_revealed_row():
    """The "Show N more" button re-renders the table and hides itself; focus
    goes to the first row this revealed (the seventh), never stays on the
    hidden button (Firefox) or falls to the body (Chromium). NEGATIVE
    CONTROL N5: leave the focus where it was and the activeElement
    assertion fails."""
    body = copy.deepcopy(_WALKTEST_END_BODY)
    sur = body["areas"][0]["report"]["surroundings"]
    for i in range(12):
        sur["networks"].append({"ssid": f"Net-{i}", "bssid": f"cc:{i:02d}", "band": "5", "channel": 36 + i, "signal_dbm": -60 - i, "same_channel": False})
    sur["heard"] = len(sur["networks"])
    result = _walktest_js(
        _WALKTEST_AREA_FUNCS,
        "(function() {"
        f"  renderWalktestArea({json.dumps(body)}, 'salon');"
        "  const before = document.querySelectorAll('#walktests-area-sur tbody tr').length;"
        "  const button = el('walktests-show-all'); button.focus(); button.click();"
        "  const rows = document.querySelectorAll('#walktests-area-sur tbody tr');"
        "  const active = document.activeElement;"
        "  return JSON.stringify({ before, after: rows.length, buttonHidden: button.hidden,"
        "    activeIsBody: active === document.body, activeHidden: !!(active && active.closest('[hidden]')),"
        "    activeIsRow7: active === rows[6], activeTag: active && active.tagName, activeText: active && active.textContent.slice(0, 20) });"
        "})()",
        _WALKTEST_AREA_PRELUDE,
    )
    assert result["before"] == 6 and result["after"] == 16 and result["buttonHidden"] is True
    assert result["activeIsBody"] is False and result["activeHidden"] is False
    assert result["activeIsRow7"] is True and result["activeTag"] == "TR", result


def test_walktest_end_screen_all_areas_and_cancelled_variants():
    """With the run's time as the heading, the three status sentences
    (finished, finished early, cancelled) are not lost - each leads the
    summary line."""
    full = {**_WALKTEST_END_BODY, "planned_areas": ["salon", "mutfak"],
            "areas": _WALKTEST_END_BODY["areas"][:2]}
    done = _walktest_end(full)
    assert done["title"] == "2026-09-16 12:00:00"
    assert done["meta"].startswith("web.walktest_finished · ")
    assert 'web.walktest_site_meta {"done":2,' in done["meta"]  # the full facts line
    early = _walktest_end(_WALKTEST_END_BODY)
    assert early["meta"].startswith('web.walktest_finished_early {"done":2,')
    assert "web.walktest_site_meta_early" in early["meta"]

    cancelled = {**_WALKTEST_END_BODY, "status": "aborted", "abort_reason": "user_stop",
                 "environment_scan": False,
                 "areas": [_WALKTEST_END_BODY["areas"][0], {"area_id": "mutfak", "status": "aborted"},
                           {"area_id": "banyo", "status": None}]}
    result = _walktest_end(cancelled)
    assert result["title"] == "2026-09-16 12:00:00"
    assert result["meta"].startswith('web.walktest_cancelled_title {"count":1,"n":1} · ')
    # This mode takes no closing scan, and the cell and the note say so.
    assert result["rows"][0][9] == ["web.walktest_sur_cell_off", "sur none"]
    assert result["tableNote"] == "web.walktest_table_note_off"
    # With a closing scan the cell is the count (a link), and the note describes it.
    assert done["rows"][0][9][0].startswith("web.walktest_sur_cell_single")
    assert done["tableNote"] == "web.walktest_table_note"
    assert result["rows"][1] == [["Mutfak", "main"], ["web.walktest_status_cancelled", "none"]]


def test_walktest_area_colours_cycle_past_eight():
    prelude = _WALKTEST_CONSTS
    result = _walktest_js(
        ("walktestAreaColor",),
        "(function() { return JSON.stringify([...Array(9).keys()].map(walktestAreaColor)); })()",
        prelude,
    )
    assert len(set(result[:8])) == 8
    assert result[8] == result[0]


def test_walktest_strip_keeps_only_the_last_sixty_seconds():
    prelude = (
        "const WALKTEST_STRIP_S = 60;\nlet walktestStrip = [];\n"
    )
    result = _walktest_js(
        ("walktestPushStrip",),
        "(function() {"
        "  const base = 1_700_000_000_000;"
        "  let last = null;"
        "  for (let i = 0; i < 70; i++) last = walktestPushStrip({connected: i % 7 !== 0, signal_dbm: -50 - i}, base + i * 1000);"
        "  return JSON.stringify({ n: last.length, oldest: last[0].at_ms - base, newest: last[last.length - 1].at_ms - base,"
        "    nulls: last.filter((p) => p.dbm === null).length });"
        "})()",
        prelude,
    )
    assert result["newest"] == 69_000
    assert result["oldest"] >= 69_000 - 60_000
    assert result["n"] <= 61
    assert result["nulls"] >= 1  # disconnected samples stay as gaps, not dropped


_WALKTEST_AREA_DOM = (
    "<a id=\"walktests-crumb-root\"></a><span id=\"walktests-crumb-site\"></span><a id=\"walktests-crumb-test\"></a>"
    "<p id=\"walktests-area-truncated\" hidden></p><h2 id=\"walktests-area-title\"></h2><p id=\"walktests-area-meta\"></p>"
    "<b id=\"walktests-area-net\"></b><span id=\"walktests-area-net-meta\"></span><div id=\"walktests-area-net-list\"></div>"
    "<span id=\"walktests-area-connected\"></span><span id=\"walktests-area-drops\"></span><div id=\"walktests-area-during-scan\" hidden></div>"
    "<svg id=\"walktests-area-chart\" width=\"720\"></svg><ul id=\"walktests-area-legend\"></ul><p id=\"walktests-area-gap-note\" hidden></p>"
    "<dl id=\"walktests-fields-signal\"></dl><dl id=\"walktests-fields-rate\"></dl><dl id=\"walktests-fields-reliability\"></dl>"
    "<h3 id=\"walktests-sec-events\"></h3><table id=\"walktests-area-events\"><thead><tr></tr></thead><tbody></tbody></table>"
    "<p id=\"walktests-no-events\" hidden></p><span id=\"walktests-heard\"></span>"
    "<table id=\"walktests-area-sur\"><thead><tr></tr></thead><tbody></tbody></table>"
    "<button id=\"walktests-show-all\" hidden></button><p id=\"walktests-sur-note\"></p>"
    "<p id=\"walktests-sur-note-detail\" hidden></p>"
    "<a id=\"walktests-open-snapshot\" href=\"/snapshots\" hidden></a>"
    "<button id=\"walktests-area-prev\" hidden></button><button id=\"walktests-area-next\" hidden></button>"
)
_WALKTEST_AREA_FUNCS = (
    "renderWalktestArea", "_signalText", "bandLabel", "bandNode", "bandCell", "namelessText", "networkNameNodes", "hiddenWordNode", "appendWithName", "nameMarker", "bandMarker", "renderWalktestAreaChart", "renderWalktestEvents", "renderWalktestSurroundings",
    "renderScanDiagnosticLine",
    "walktestField", "walktestMcs", "walktestPerMin", "walktestDoneAreas", "walktestSiteName", "siteDisplayName", "walktestNum", "walktestClock",
    "walktestAreaName", "walktestIdWords", "walktestHash", "_cell", "_th", "runErrorText",
) + _WALKTEST_CHART_FUNCS
_WALKTEST_AREA_PRELUDE = (
    f"document.body.insertAdjacentHTML('beforeend', `{_WALKTEST_AREA_DOM}`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _WALKTEST_T + _WALKTEST_AREAS + _WALKTEST_CONSTS
)


def _walktest_area(body, area_id):
    return _walktest_js(
        _WALKTEST_AREA_FUNCS,
        "(function() {"
        f"  renderWalktestArea({json.dumps(body)}, {json.dumps(area_id)});"
        "  const dl = (id) => [...el(id).children].map((n) => n.textContent);"
        "  return JSON.stringify({"
        "    title: el('walktests-area-title').textContent, meta: el('walktests-area-meta').textContent,"
        "    net: el('walktests-area-net').textContent, netMeta: el('walktests-area-net-meta').textContent,"
        "    netList: el('walktests-area-net-list').textContent,"
        "    connected: el('walktests-area-connected').textContent, drops: el('walktests-area-drops').textContent,"
        "    duringScan: [el('walktests-area-during-scan').hidden, ...[...el('walktests-area-during-scan').children].map((n) => n.textContent)],"
        "    gapNote: [el('walktests-area-gap-note').hidden, el('walktests-area-gap-note').textContent],"
        "    signal: dl('walktests-fields-signal'), rate: dl('walktests-fields-rate'), rel: dl('walktests-fields-reliability'),"
        "    eventsHead: el('walktests-sec-events').textContent, noEventsHidden: el('walktests-no-events').hidden,"
        "    eventRows: [...document.querySelectorAll('#walktests-area-events tbody tr')].map((tr) => [...tr.children].map((td) => td.textContent)),"
        "    surHidden: el('walktests-area-sur').hidden, surNote: el('walktests-sur-note').textContent,"
        "    surNoteDetail: [el('walktests-sur-note-detail').hidden, el('walktests-sur-note-detail').textContent],"
        "    heard: el('walktests-heard').textContent,"
        "    openSnap: [el('walktests-open-snapshot').hidden, el('walktests-open-snapshot').getAttribute('href'), el('walktests-open-snapshot').textContent],"
        "    surRows: [...document.querySelectorAll('#walktests-area-sur tbody tr')].map((tr) => [tr.className, tr.children[0].textContent]),"
        "    surSignals: [...document.querySelectorAll('#walktests-area-sur tbody tr')].map((tr) => [tr.lastElementChild.textContent, tr.lastElementChild.className]),"
        "    prev: [el('walktests-area-prev').hidden, el('walktests-area-prev').textContent],"
        "    next: [el('walktests-area-next').hidden, el('walktests-area-next').textContent],"
        "    labels: [...document.querySelectorAll('#walktests-area-chart text')].map((n) => n.textContent),"
        "  });"
        "})()",
        _WALKTEST_AREA_PRELUDE,
    )


def test_walktest_area_screen_three_columns_events_and_surroundings():
    result = _walktest_area(_WALKTEST_END_BODY, "salon")
    assert result["title"] == "Salon"
    assert result["meta"] == 'web.walktest_area_of {"n":1,"total":3} · 02:00 · web.walktest_samples {"count":121,"n":121}'
    assert result["net"] == "bvj"
    assert result["netMeta"] == 'web.walktest_net_meta {"band":"band.2_4","ch":6,"bssid":"aa:aa:aa:aa:aa:01"}'
    assert "web.walktest_net_row" in result["netList"] and '"share":67' in result["netList"]
    assert result["connected"] == 'web.walktest_connected_of {"connected":"01:55","total":"02:00"}'
    assert result["drops"] == 'web.walktest_drops {"count":1,"n":1,"s":"5"}'
    assert result["signal"] == [
        "web.walktest_f_mean", 'web.walktest_v_dbm {"v":-65}',
        "web.walktest_f_range", 'web.walktest_v_range {"min":-85,"max":-50}',
        'web.walktest_f_below {"t":-80}', 'web.walktest_v_s {"s":12} web.walktest_v_pct {"pct":12}',
    ]
    # the range's ends reach t() as text (walktestMcs marks them), so they are quoted here
    assert result["rate"][1] == 'web.walktest_v_mbit {"v":200} web.walktest_f_mcs {"a":"5","b":"9"}'
    assert result["rate"][5] == 'web.walktest_v_mbit {"v":12} web.walktest_f_at {"t":"01:01"}'
    assert result["rel"] == [
        # the number reaches t() as text (walktestPerMin marks it), so it is quoted here
        "web.walktest_f_retries", 'web.walktest_v_plus {"d":40} web.walktest_f_per_min {"n":"20.9"}',
        "web.walktest_f_failed", 'web.walktest_v_plus {"d":2}',
        "web.walktest_f_beacon", 'web.walktest_v_plus {"d":0}',
    ]
    assert result["eventsHead"] == "web.walktest_sec_events · 2"
    assert result["noEventsHidden"] is True
    assert result["eventRows"][0][0:2] == ["00:30", "web.walktest_ev_roam"]
    assert '"from":"aa:01","to":"aa:02"' in result["eventRows"][0][2]
    assert result["eventRows"][1][1] == "web.walktest_ev_drop"
    assert result["surHidden"] is False
    assert result["heard"] == 'web.walktest_heard {"count":4,"n":4,"t":"02:00"}'
    assert [r[0] for r in result["surRows"]] == ["", "same", "same", ""]  # sorted by signal, ch-6 rows marked
    assert "web.walktest_tag_connected" in result["surRows"][1][1]
    assert result["surNote"] == "web.walktest_surroundings_note"
    assert result["prev"] == [True, ""]
    assert result["next"] == [False, 'web.walktest_next_area_btn {"area":"Mutfak"}']
    assert any(l.startswith("web.walktest_chart_roam") for l in result["labels"])
    assert any(l.startswith("web.walktest_chart_drop") for l in result["labels"])


@pytest.mark.parametrize("during_scan, lines", [
    ({"samples": 3, "not_connected": 2, "disconnected_s": 2.0, "drops": 1},
     ['web.walktest_during_scan_samples {"count":3,"n":3}', 'web.walktest_during_scan_drops {"count":1,"n":1}']),
    ({"samples": 1, "not_connected": 0, "disconnected_s": 0.0, "drops": 0},
     ['web.walktest_during_scan_samples {"count":1,"n":1}']),
    ({"samples": 0, "not_connected": 0, "disconnected_s": 0.0, "drops": 0}, []),
], ids=["samples and a loss", "a sample and no loss", "nothing"])
def test_walktest_area_screen_says_what_was_taken_during_a_scan_only_when_there_is_any(during_scan, lines):
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["areas"][0]["report"]["connection"]["during_scan"] = during_scan
    result = _walktest_area(body, "salon")
    assert result["duringScan"] == [not lines, *lines]
    assert result["drops"] == 'web.walktest_drops {"count":1,"n":1,"s":"5"}'    # the drops are counted as before


@pytest.mark.parametrize("points, noted", [
    ([[0.0, -60.0, True], [1.0, None, True], [2.0, -61.0, True]], True),
    ([[0.0, None, True], [1.0, -60.0, True], [2.0, None, False]], True),
    ([[0.0, -60.0, True], [1.0, -61.0, True], [2.0, -62.0, True]], False),
    # A drop has its mark; a loss during a scan has none, and gave no reading
    # the note could speak of.
    ([[0.0, -60.0, True], [1.0, None, False], [2.0, -61.0, True]], False),
], ids=["connected without a signal", "beside a loss", "no gap", "only a loss"])
def test_a_gap_without_a_mark_is_explained_under_both_walktest_charts(points, noted):
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["areas"][0]["report"]["signal_series"]["points"] = points
    note = [not noted, "web.walktest_gap_note" if noted else ""]
    assert _walktest_area(body, "salon")["gapNote"] == note
    assert _walktest_area(body, "mutfak")["gapNote"] == [True, ""]    # the other area's chart has no gap
    assert _walktest_end(body)["gapNote"] == note


def _walk_samples(seconds, off=()):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return [WalkSample(**{**dict.fromkeys(f.name for f in dataclasses.fields(WalkSample)),
                          "at_utc": (start + timedelta(seconds=s)).isoformat(), "connected": s not in off,
                          **({} if s in off else {"ssid": "bvj", "bssid": "aa:aa:aa:aa:aa:01", "freq_mhz": 2437,
                                                  "signal_dbm": -60.0 - s % 7})}) for s in seconds]


def _walk_drawings(samples):
    """The area chart, the site chart and their notes, drawn by the page from
    the report of `samples`; with the lines of each as the times they span."""
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["areas"] = body["areas"][:1]
    report = body["areas"][0]["report"] = {
        **area_report(samples), "surroundings": copy.deepcopy(body["areas"][0]["report"]["surroundings"])}
    shown = _full_page_js(
        f"showEverything(); const body = {json.dumps(body)}; const r = body.areas[0].report;"
        " const draw = (svg, render) => { render(); const box = svg.getAttribute('viewBox').split(' ').map(Number);"
        "   const x0 = 44, w = box[2] - 52, d = Math.max(r.connection.duration_s, 1);"
        "   return { svg: svg.innerHTML, lines: [...svg.querySelectorAll('polyline.walktest-line')].map((p) =>"
        "     p.getAttribute('points').split(' ').map((q) => Math.round((parseFloat(q) - x0) / w * d))).map((ts) => [ts[0], ts[ts.length - 1]]) }; };",
        "(() => { const area = draw(el('walktests-area-chart'), () => renderWalktestAreaChart(r));"
        "  const site = draw(el('walktests-site-chart'), () => renderWalktestSiteChart(body));"
        "  const note = el('walktests-area-gap-note'); walktestGapNote(note, [r]);"
        "  return { area, site, note: [note.hidden, note.textContent] }; })()",
        1100)
    return report["signal_series"], shown


@pytest.mark.parametrize("seconds, off, lines, noted", [
    ([*range(0, 11), *range(30, 41)], (), [[0, 10], [30, 40]], True),
    ([*range(0, 11), *range(16, 27)], (), [[0, 10], [16, 26]], True),
    ([*range(0, 11), *range(15, 26)], (), [[0, 25]], False),
    # Without samples from inside a drop on: the drop's own mark covers it.
    ([*range(0, 12), *range(30, 41)], (11,), [[0, 10], [30, 40]], False),
    # A line of 1800 samples, thinned to points 6 s apart, is not in pieces.
    (range(0, 1801), (), [[0, 1800]], False),
], ids=["a hole", "6 s", "5 s", "a hole in a drop", "a long walk"])
def test_the_walktest_charts_break_the_line_where_nothing_was_measured(seconds, off, lines, noted):
    series, shown = _walk_drawings(_walk_samples(seconds, off))
    assert len(series["points"]) <= 301
    assert shown["area"]["lines"] == shown["site"]["lines"] == lines
    assert shown["note"] == [not noted, _EN["web.walktest_gap_note"] if noted else ""]
    if len(lines) == 1:
        assert "gaps" not in series


def test_walktest_area_screen_none_is_dashes_no_events_and_scan_failed():
    result = _walktest_area(_WALKTEST_END_BODY, "mutfak")
    assert result["rate"] == [
        "web.walktest_f_rx", "cell.unknown", "web.walktest_f_tx", "cell.unknown", "web.walktest_f_lowest_tx", "cell.unknown",
    ]
    assert result["rel"][1] == 'web.walktest_v_plus {"d":0}'  # per-minute part left out when null
    assert result["drops"] == ""
    assert result["eventsHead"] == "web.walktest_sec_events"
    assert result["noEventsHidden"] is False and result["eventRows"] == []
    assert result["surHidden"] is True
    assert result["surNote"].startswith("web.walktest_env_scan_failed") and '"error":"boom"' in result["surNote"]
    assert result["prev"] == [False, 'web.walktest_prev_area {"area":"Salon"}']
    assert result["next"] == [True, ""]


def test_walktest_area_screen_shows_unknown_counts_without_a_sign():
    """Nothing could be counted: the three rows read "-", with no "+" in
    front and no per-minute part, and so does the retry cell of the table."""
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["areas"][0]["report"]["reliability"].update(
        tx_retries_delta=None, tx_retries_per_min=None, tx_failed_delta=None, beacon_loss_delta=None)
    assert _walktest_area(body, "salon")["rel"] == [
        "web.walktest_f_retries", "cell.unknown",
        "web.walktest_f_failed", "cell.unknown",
        "web.walktest_f_beacon", "cell.unknown",
    ]
    cells = [text for text, _ in _walktest_end(body)["rows"][0]]
    before = [text for text, _ in _walktest_end(_WALKTEST_END_BODY)["rows"][0]]
    assert [(b, c) for b, c in zip(before, cells) if b != c] == [("20.9", "cell.unknown")]


def test_walktest_area_screen_shows_only_the_missing_counter_as_unknown():
    """A card that gives no retry counter: "-" there, the other two as counted."""
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["areas"][0]["report"]["reliability"].update(tx_retries_delta=None, tx_retries_per_min=None)
    rel, known = _walktest_area(body, "salon")["rel"], _walktest_area(_WALKTEST_END_BODY, "salon")["rel"]
    assert rel[1] == "cell.unknown"
    assert rel[2:] == known[2:] and "cell.unknown" not in rel[2:]


def test_walktest_site_table_shows_no_drops_or_roams_for_an_area_without_a_sample():
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["areas"][0]["report"]["connection"]["drops"] = {"count": None, "disconnected_s": None}
    body["areas"][0]["report"]["events"] = []
    cells = [text for text, _ in _walktest_end(body)["rows"][0]]
    assert cells[7:9] == ["cell.unknown", "cell.unknown"]


def test_walktest_area_screen_counts_the_samples_without_a_signal():
    """The share below the threshold is of the time that has a signal, and
    with none of it the row says unknown, not 0 %."""
    def signal_of(**signal):
        body = copy.deepcopy(_WALKTEST_END_BODY)
        body["areas"][0]["report"]["signal"].update(signal)
        return _walktest_area(body, "salon")["signal"]

    some = signal_of(unknown_count=3, measured_s=24.0)
    assert some[1] == 'web.walktest_v_dbm {"v":-65} web.walktest_no_signal_samples {"count":3,"n":3}'
    assert some[5] == 'web.walktest_v_s {"s":12} web.walktest_v_pct {"pct":50}'
    none = signal_of(unknown_count=20, measured_s=0.0, below_threshold_s=0.0, mean_dbm=None, min_dbm=None, max_dbm=None)
    assert none[1] == 'cell.unknown web.walktest_no_signal_samples {"count":20,"n":20}'
    assert (none[3], none[5]) == ("cell.unknown", "cell.unknown")


@pytest.mark.parametrize("lang", ("en", *_TRANSLATED))
def test_a_walk_report_names_a_missing_signal_in_every_language(lang):
    """The tooltip over a sample that was connected without a signal, on the
    area chart and on the site chart, and the counted line's two forms."""
    messages = _EN if lang == "en" else _locale(lang)
    report = _wt_report(signal_series={
        "points": [[0.0, -60.0, True], [30.0, None, True], [60.0, None, False], [120.0, -85.0, True]],
        "thinned": False, "step_samples": 1, "step_s": 1.0, "sample_count": 121})
    shown = _full_page_js(
        "showEverything(); const R = " + json.dumps(report) + ";",
        "(() => { const hover = [];"
        "  walktestDrawLine(el('walktests-area-chart'), R.signal_series, (t) => t, { y: 0, h: 100 }, 'red', hover, 'Kitchen');"
        "  const at = (x, withArea) => walktestHoverLabel(hover, x, withArea).text;"
        "  const line = (n) => t('web.walktest_no_signal_samples', { count: n, n });"
        "  return { area: at(30, false), site: at(30, true), off: at(60, true), one: line(1), many: line(4) }; })()",
        1100, lang=lang)
    text = messages["web.walktest_hover_no_signal"].replace("{t}", "00:30")
    assert shown["site"] == text.replace("{area}", "Kitchen")
    assert shown["area"] == text.replace(" · {area}", "")
    assert shown["off"] == messages["web.walktest_hover_gap"].replace("{t}", "01:00").replace("{area}", "Kitchen")
    forms = messages["web.walktest_no_signal_samples"]
    assert (shown["one"], shown["many"]) == (forms["one"], forms["other"].replace("{n}", "4"))


def test_the_recording_strip_draws_no_outage_for_a_missing_signal():
    """From the polled samples to the drawn strip: a connected sample without
    a signal breaks the line, a disconnected one is the red mark, and a poll
    before the first sample is neither."""
    shown = _full_page_js(
        "showEverything(); el('walktests-run').hidden = false; el('walktests-run-sampling').hidden = false;"
        " const now = Date.now(); const S = (dbm, connected = true) => ({ connected, signal_dbm: dbm });"
        " const draw = (samples) => { walktestStrip = []; samples.forEach((s, i) => walktestPushStrip(s, now - (samples.length - 1 - i) * 1000));"
        "   renderWalktestStrip(walktestStrip, now); const svg = el('walktests-strip');"
        "   return { shown: svg.style.display, red: svg.querySelectorAll('line.rssi-outage').length, lines: svg.querySelectorAll('polyline.rssi-line').length }; };",
        "({ silent: draw([S(-60), S(-61), S(null), S(null), S(-62), S(-63)]),"
        "  off: draw([S(-60), S(-61), S(null, false), S(-62), S(-63)]), before: draw([null]) })",
        1100)
    assert shown["silent"] == {"shown": "block", "red": 0, "lines": 2}
    assert shown["off"] == {"shown": "block", "red": 1, "lines": 2}
    assert shown["before"]["shown"] == "none"


def test_walktest_area_screen_scan_failed_puts_the_command_on_a_dim_line():
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["areas"][1]["scan_error"] = _DOWN
    body["areas"][1]["scan_error_detail"] = _DIAG
    result = _walktest_area(body, "mutfak")
    assert result["surNote"].startswith("web.walktest_env_scan_failed") and _DOWN in result["surNote"]
    assert "pkexec" not in result["surNote"]
    assert result["surNoteDetail"] == [False, _DIAG]
    # and the plain "boom" fixture (no command behind it) keeps the line down
    assert _walktest_area(_WALKTEST_END_BODY, "mutfak")["surNoteDetail"][0] is True


def test_walktest_awaiting_screen_puts_the_command_on_a_dim_line():
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<p id=\"walktests-area-done\"></p><p id=\"walktests-env-scan-failed\" hidden></p>"
        "<p id=\"walktests-env-scan-failed-detail\" hidden></p>"
        "<button id=\"walktests-next-area\"></button><button id=\"walktests-finish-here\"></button>"
        "<p id=\"walktests-skips\"></p><div id=\"walktests-run-error\" hidden></div>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _WALKTEST_T
        + "let walktestAwaitingLocked = false;\n"
        + _WALKTEST_AREAS
        + "window.fetch = () => new Promise(() => {});\n"
        "function renderWalktestRun() {}\n"
    )
    status = {
        "walktest_id": "2026-09-16_12-00-00", "site_id": "default",
        "planned_areas": ["salon", "mutfak"], "area_status": {"salon": "done"},
        "current_area": "salon", "current_area_sample_count": 12,
        "last_closed_area": {"area_id": "salon", "area_name": "Salon",
                             "scan_error": _DOWN, "scan_error_detail": _DIAG},
    }
    result = _walktest_js(
        ("renderWalktestAwaiting", "walktestAdvance", "walktestAreaName", "walktestClock",
         "walktestNextPlanned", "walktestFetchJson", "walktestShowError", "walktestErrorText",
         "renderScanDiagnosticLine", "runErrorText"),
        "(function() {"
        f"  renderWalktestAwaiting({json.dumps(status)}, {{ duration_s: 65 }});"
        "  return JSON.stringify({ failed: el('walktests-env-scan-failed').textContent,"
        "    failedHidden: el('walktests-env-scan-failed').hidden,"
        "    detail: [el('walktests-env-scan-failed-detail').hidden, el('walktests-env-scan-failed-detail').textContent] });"
        "})()",
        prelude,
    )
    assert result["failedHidden"] is False
    assert _DOWN in result["failed"] and "pkexec" not in result["failed"]
    assert result["detail"] == [False, _DIAG]


def test_every_diagnostic_line_uses_the_live_pages_pattern():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "#scan-diagnostic, .scan-diagnostic {" in src
    for element in (
        '<p class="meta scan-diagnostic" id="snapshots-run-last-error-detail" hidden></p>',
        '<p class="meta scan-diagnostic" id="snapshots-run-end-detail" hidden></p>',
        '<p class="meta scan-diagnostic" id="walktests-env-scan-failed-detail" hidden></p>',
        '<p class="meta scan-diagnostic" id="walktests-sur-note-detail" hidden></p>',
    ):
        assert element in src, element


def test_walktest_area_screen_link_only_mode_says_not_scanned():
    body = {**_WALKTEST_END_BODY, "environment_scan": False}
    result = _walktest_area(body, "salon")
    assert result["surHidden"] is True
    assert result["surNote"] == "web.walktest_surroundings_off"


_WALKTEST_POLL_END_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    + "".join(
        f"<div id=\"walktests-{s}\" hidden></div>"
        for s in ("entry", "step-site", "step-areas", "step-settings", "area", "sites")
    )
    + "<div id=\"walktests-run\"><p id=\"walktests-unreachable\" hidden></p></div>"
    f"<div id=\"walktests-end\" hidden>{_WALKTEST_END_DOM}"
    "<div id=\"walktests-end-error\" hidden></div></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    + _WALKTEST_T + _WALKTEST_SCREENS_JS
    + "let walktestPollTimer = setInterval(() => {}, 100000);\n"
    "let walktestLastId = null; let walktestSiteId = 'default'; let walktestLastBody = null;\n"
    + _WALKTEST_AREAS + _WALKTEST_CONSTS
    + f"const END_BODY = {json.dumps(_WALKTEST_END_BODY)};\n"
    "const fetched = [];\n"
    "window.fetch = async (url) => { fetched.push(url);"
    "  if (url.startsWith('/api/walktests/')) return { ok: true, json: async () => END_BODY };"
    "  return { ok: true, json: async () => ({ areas: walktestAreas, activity: null }) }; };\n"
    "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
    "(async () => {\n"
    "  renderWalktestRun({ active: false, walktest: { walktest_id: '2026-09-16_12-00-00', site_id: 'default', status: 'done' } });\n"
    "  await tick(); await tick(); await tick();\n"
    "  const out = { runHidden: el('walktests-run').hidden, endHidden: el('walktests-end').hidden,\n"
    "    title: el('walktests-end-title').textContent, rows: document.querySelectorAll('#walktests-end-table tbody tr').length,\n"
    "    pollingStopped: walktestPollTimer === null, fetched };\n"
    "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
    "})();\n"
)


def test_walktest_poll_seeing_the_test_end_switches_to_the_result_screen():
    """The end screen is reached from the POLL, not from a page load: a
    status with active=false stops polling and draws GET /api/walktests/<id>
    - what the manual walk cannot capture with a fresh --dump-dom load."""
    out = _eval_index_js(
        ("renderWalktestRun", "showWalktestEnd", "walktestFetchWalktest", "showWalktestScreen",
         "stopWalktestPolling", "walktestShowError", "walktestFetchJson", "walktestErrorText",
         "walktestSiteQueryFor", "walktestNavigate", "ensureWalktestAreaNames", "loadWalktestAreas",
         "loadWalktestSites", "runErrorText", "_loadingSign")
        + _WALKTEST_END_FUNCS,
        ["0"],
        prelude=_WALKTEST_POLL_END_PRELUDE,
    )
    result = json.loads(out[0])
    assert result["runHidden"] is True
    assert result["endHidden"] is False
    assert result["pollingStopped"] is True
    assert result["title"] == "2026-09-16 12:00:00"
    assert result["rows"] == 3  # two areas walked, one "not visited" row
    assert "/api/walktests/2026-09-16_12-00-00?site_id=default" in result["fetched"]


def test_walktests_page_boots_to_the_entry_screen_in_a_browser():
    """/walktests serves the same page; the JS lands on the entry screen
    when nothing is running (the mock server's status is idle) and marks
    the nav link current."""
    dom = _render_page_dom(path="/walktests")
    section = dom[dom.index('id="walktests"') - len("<section ") : dom.index(">", dom.index('id="walktests"')) + 1]
    assert "hidden" not in section
    entry = dom[dom.index('id="walktests-entry"') - len("<div ") : dom.index(">", dom.index('id="walktests-entry"')) + 1]
    assert "hidden" not in entry
    step = dom[dom.index('id="walktests-step-site"') - len("<div ") : dom.index(">", dom.index('id="walktests-step-site"')) + 1]
    assert "hidden" in step
    assert 'href="/walktests" id="nav-walktests" aria-current="page"' in dom
    assert ">Start a walk-test</button>" in dom


# --- screen 1: the "Save as" format picker ------------------------------
#
# One control for the whole screen, not one per row - it feeds
# startSnapshot()'s formats list, so these run the REAL startSnapshot with a
# fake fetch, unlike _AREA_DELETE_PRELUDE above which stubs it out.

_FORMAT_PICKER_FUNCS = (
    "_cell", "_th", "_whenCell", "localTime", "_snapshotAreaRow", "renderSnapshotsAreas", "fitTables", "_limitedTable", "_scrollable",
    "buildSnapshotFormatControls", "chosenSnapshotFormats", "startSnapshot",
    "formatChip", "renderSavedTo", "_folderIcon", "_lockIcon",
    "selectedInterface", "scanPickNeeded", "_noteCell", "recordCodeText",
)

_FORMAT_PICKER_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<p id=\"snapshots-busy-note\" hidden></p>"
    "<span id=\"snapshots-formats-label\"></span>"
    "<div id=\"snapshots-formats\" class=\"chip-group\"></div>"
    "<p id=\"snapshots-saved-to\" hidden></p>"
    "<p id=\"snapshots-pick-note\" hidden></p>"
    "<div id=\"snapshots-list\"></div>"
    "<button id=\"snapshots-new-area-create\"></button>"
    "<div id=\"snapshots-area-error\" hidden></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
    "let INTERFACES = [{ name: 'wlp7s0' }];\nlet chosenInterface = null;\nlet scanInterface = null;\n"
    "function showSnapshotSummaryScreen() {}\n"
    "function showSnapshotRunScreen() {}\n"
    "let confirmingDeleteAreaId = null;\n"
    "let lastAreasData = null;\n"
    "const LIST_ROWS = 12; let snapshotAreasExpanded = false;\n"
    "let snapshotFormatsBuilt = false;\n"
    "let currentSiteId = null;\n"
    "function _rerenderAreas() { if (lastAreasData) renderSnapshotsAreas(lastAreasData); }\n"
    # fetch never actually resolves here (no server) - startSnapshot only
    # needs to be caught in the ACT of calling it, not finished; the
    # synchronous part of an async function (everything up to its first
    # await) has already run by the time the harness's own JSON.stringify
    # line executes, so __fetchCalls is accurate without awaiting anything.
    "let __fetchCalls = [];\n"
    "function fetch(url, opts) { __fetchCalls.push({ url, opts }); "
    "return new Promise(() => {}); }\n"
)


def _run_format_picker(expr):
    out = _eval_index_js(_FORMAT_PICKER_FUNCS, [expr], prelude=_FORMAT_PICKER_PRELUDE)
    return json.loads(out[0])


def test_default_format_selection_is_json_only_and_sent_on_start():
    result = _run_format_picker(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
        "  const boxes = [...document.querySelectorAll('#snapshots-formats input')];"
        "  startSnapshot('salon');"
        "  return JSON.stringify({"
        "    checked: boxes.filter((b) => b.checked).map((b) => b.value),"
        "    fetchCount: __fetchCalls.length,"
        "    body: JSON.parse(__fetchCalls[0].opts.body),"
        "  });"
        "})()"
    )
    assert result["checked"] == ["json"]
    assert result["fetchCount"] == 1
    assert result["body"]["formats"] == ["json"]


def test_two_formats_selected_both_are_sent():
    result = _run_format_picker(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
        "  const boxes = [...document.querySelectorAll('#snapshots-formats input')];"
        "  boxes.find((b) => b.value === 'csv').checked = true;"
        "  startSnapshot('salon');"
        "  return JSON.stringify({ body: JSON.parse(__fetchCalls[0].opts.body) });"
        "})()"
    )
    assert sorted(result["body"]["formats"]) == ["csv", "json"]


def test_the_json_chip_is_locked_on_with_a_lock_and_out_of_the_tab_order():
    """json is always saved. Its chip is ticked and disabled (so
    `input:checked` still counts it), carries aria-disabled, the lock the
    Sites screen uses, the tick, and the "Always saved" title; it cannot
    take focus. csv stays an ordinary chip. NEGATIVE CONTROL 1: drop
    `input.disabled = true` from formatChip and this fails."""
    result = _run_format_picker(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
        "  const boxes = [...document.querySelectorAll('#snapshots-formats input')];"
        "  const json = boxes.find((b) => b.value === 'json'), csv = boxes.find((b) => b.value === 'csv');"
        "  json.focus();"
        "  const focusedJson = document.activeElement === json;"
        "  csv.focus();"
        "  const focusedCsv = document.activeElement === csv;"
        "  startSnapshot('salon');"
        "  return JSON.stringify({"
        "    json: { checked: json.checked, disabled: json.disabled, aria: json.getAttribute('aria-disabled'),"
        "            labelClass: json.parentElement.className, title: json.parentElement.title,"
        "            lock: json.nextElementSibling.querySelector('svg.lock') !== null,"
        "            text: json.nextElementSibling.textContent },"
        "    csv: { checked: csv.checked, disabled: csv.disabled, lock: csv.nextElementSibling.querySelector('svg.lock') !== null },"
        "    focusedJson, focusedCsv,"
        "    chosen: chosenSnapshotFormats(),"
        "    body: JSON.parse(__fetchCalls[0].opts.body),"
        "  });"
        "})()"
    )
    assert result["json"] == {"checked": True, "disabled": True, "aria": "true", "labelClass": "locked",
                              "title": "web.format_locked_title", "lock": True, "text": "json"}
    assert result["csv"] == {"checked": False, "disabled": False, "lock": False}
    assert result["focusedJson"] is False and result["focusedCsv"] is True
    assert result["chosen"] == ["json"]
    assert result["body"]["formats"] == ["json"]


def test_a_broken_area_row_is_a_sentence_note_with_the_directory_in_the_title():
    data = {**_AREA_DATA, "areas": [{"area_id": "a-badjson", "broken": True, "code": "record_not_json"}]}
    result = _run_format_picker(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(data)});"
        "  const tr = document.querySelector('#snapshots-list tbody tr');"
        "  return JSON.stringify({ cls: tr.className, title: tr.title, cells: [...tr.cells].map((c) => c.textContent),"
        "    note: tr.cells[0].firstChild.className, buttons: tr.querySelectorAll('button').length });"
        "})()"
    )
    assert result == {"cls": "broken", "title": "a-badjson", "cells": ["web.record_not_json", "", "", "", ""],
                      "note": "record-note", "buttons": 0}


def test_an_interrupted_snapshot_is_said_under_the_area_name_and_details_stays_open():
    """A snapshot left "running" by a crash is kept, not counted, and
    said on the row; Details stays open so the summary's Excluded panel can
    name it."""
    data = {**_AREA_DATA, "areas": [
        {"area_id": "salon", "broken": False, "area_name": "Salon",
         "snapshot_count": 0, "measurement_count": 0, "unreadable_count": 0, "interrupted_count": 2,
         "last_at": None},
    ]}
    result = _run_format_picker(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(data)});"
        "  const tr = document.querySelector('#snapshots-list tbody tr');"
        "  return JSON.stringify({ note: tr.querySelector('.unreadable-note').textContent,"
        "    detailsDisabled: [...tr.querySelectorAll('button')].find((b) => b.textContent === 'web.snapshots_details').disabled });"
        "})()"
    )
    assert result == {"note": 'web.snapshots_interrupted_note {"count":2}', "detailsDisabled": False}
    out = _eval_index_js(("excludedReasonText", "recordCodeText"), ["excludedReasonText('interrupted')"],
                         prelude="function t(k) { return k; }\n")
    assert out == ["web.snapshots_excluded_interrupted"]


def test_an_interrupted_walktest_reads_interrupted_on_the_list_and_its_area_row():
    """On the page, the server's "interrupted" (run_state) has its own
    word, apart from "incomplete" (a live run) and "cancelled" (a stop);
    skipped sample lines are said on the area's row."""
    import copy
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["status"] = "interrupted"
    body["areas"][0]["bad_line_count"] = 3
    body["areas"][1] = {"area_id": body["areas"][1]["area_id"], "status": "interrupted", "sample_count": 0,
                        "truncated": False, "bad_line_count": 0, "incomplete": True, "missing": True}
    result = _walktest_js(
        _WALKTEST_END_FUNCS + ("walktestStatusLabel",),
        "(function() {"
        f"  renderWalktestEnd({json.dumps(body)});"
        "  const rows = [...document.querySelectorAll('#walktests-end-table tbody tr')];"
        "  return JSON.stringify({"
        "    labels: [walktestStatusLabel('running'), walktestStatusLabel('interrupted'), walktestStatusLabel('aborted')],"
        "    firstNote: (rows[0].querySelector('.unreadable-note') || {}).textContent || null,"
        "    secondCells: [...rows[1].cells].map((c) => c.textContent),"
        "  });"
        "})()",
        _WALKTEST_END_PRELUDE,
    )
    assert result["labels"] == ["web.walktest_status_incomplete", "web.walktest_status_interrupted", "web.walktest_status_cancelled"]
    assert result["firstNote"] == 'web.walktest_bad_samples_note {"count":3}'
    assert result["secondCells"][1] == "web.walktest_status_interrupted"


def test_opening_the_page_asks_for_the_last_result_while_auto_scan_runs():
    """The page's half: the boot calls load with onOpen, which sends
    on_open=1; a 202 (session running, no result yet) is a pending state
    the auto-scan poll clears once a turn has landed. The Rescan button and
    the interface menu call load() plain and scan as before."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "load")
    assert 'if (onOpen) params.set("on_open", "1");' in body
    assert "if (response.status === 202) {" in body and "pendingAutoscanScan = true;" in body
    boot = src[src.index("} else if (WALKTESTS_MODE) {") :][:700]
    assert "load({ onOpen: true });" in boot
    assert 'el("rescan").addEventListener("click", load);' in src
    assert "load({ onOpen: true });" in _function_body(src, "renderAutoscan")
    assert "if (autoscanResultDue(session)) {" in _function_body(src, "renderAutoscan")


def _child_server():
    import socket
    import subprocess
    import urllib.request
    root = Path(__file__).resolve().parents[1]
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
    proc = subprocess.Popen(
        [sys.executable, "-m", "glimta.web.serve", "--mock", "--no-browser", "--host", "127.0.0.1", "--port", str(port)],
        cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(80):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/interfaces", timeout=1)
            break
        except OSError:
            time.sleep(0.25)
    return proc, port


def _load_page_in_browser(port, path="/"):
    browser = _browser()
    if not browser:
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    _launch(f"http://127.0.0.1:{port}{path}", budget=4000, timeout=60)


def test_a_turn_that_lands_after_the_page_opened_is_fetched_without_a_scan():
    """The real-machine case: page opened while turn 1 was in flight, so
    on_open answered with the pre-session result; when the count grows the
    page asks again (no scan). A pending 202 is the same signal.
    NEGATIVE CONTROL: drop the `landed` clause and the third call is
    false."""
    prelude = (
        "let pendingAutoscanScan = false; let seenAutoscanScanCount = null; let scanInFlight = false;\n"
        "const calls = [];\n"
        "function step(session) { calls.push(autoscanResultDue(session)); }\n"
        "step({ scan_count: 0 }); step({ scan_count: 0 }); step({ scan_count: 1 }); step({ scan_count: 1 });"
        " step({ scan_count: 2 }); scanInFlight = true; step({ scan_count: 3 }); scanInFlight = false;"
        " pendingAutoscanScan = true; step({ scan_count: 3 }); step(null);\n"
    )
    out = _eval_index_js(("autoscanResultDue",), ["JSON.stringify(calls)"], prelude=prelude)
    assert json.loads(out[0]) == [False, False, True, False, True, False, True, False]
    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "renderAutoscan")
    assert "if (autoscanResultDue(session)) {" in body and "load({ onOpen: true });" in body
    assert "seenAutoscanScanCount = null;" in body  # forgotten when no session runs


_TURN_IN_FLIGHT_SERVER = """
# A server whose first auto-scan turn lands only after the reloaded page's
# on_open request has been answered - with the result from before the
# session, as on the real machine - and whose next status poll answers
# once the turn has landed. The real ordering, made certain.
import asyncio, sys, threading
import uvicorn
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

release = threading.Event()

class TurnWaits(MockScanner):
    def raw_scan(self, interface):
        raw = super().raw_scan(interface)
        if self._scan_calls >= 2:  # call 1 is page a)'s scan A; the turn waits
            release.wait(30)
        return raw

app = create_app(TurnWaits())
on_opens = 0

async def gated(scope, receive, send):
    global on_opens
    if scope["type"] != "http" or scope["method"] != "GET":
        return await app(scope, receive, send)
    if scope["path"] == "/api/scan" and b"on_open=1" in scope["query_string"]:
        await app(scope, receive, send)
        on_opens += 1  # page a) opened once; the reload is the second
        if on_opens == 2:
            release.set()
        return
    if scope["path"] == "/api/autoscan" and release.is_set():
        for _ in range(400):
            session = app.state.autoscan.status()["session"]
            if session and session["scan_count"] >= 1:
                break
            await asyncio.sleep(0.05)
    await app(scope, receive, send)

uvicorn.run(gated, host="127.0.0.1", port=int(sys.argv[1]), log_level="error")
"""


def test_reloading_the_live_page_while_a_turn_is_in_flight_ends_on_that_turn(tmp_path):
    """The real-machine case (auto-scan 15:14:32, turn 1 landed 15:14:37,
    page reloaded 15:14:37, header said 15:14:06): a) / loads with no
    session (scan A); b) auto-scan starts, its first turn is in flight;
    c) / reloads. The header ends on turn 1's time - scan_01.json's, the
    value /api/scan?on_open=1 and /api/export.json give afterwards - not
    scan A's. NEGATIVE CONTROL: without the landed clause the header keeps
    scan A."""
    import json as _json
    import re as _re
    import socket
    import urllib.request
    if not _browser():
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    script = tmp_path / "turn_in_flight_server.py"
    script.write_text(_TURN_IN_FLIGHT_SERVER, encoding="utf-8")
    root = Path(__file__).resolve().parents[1]
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
    # The script sits in tmp_path, so its own folder - not the source root -
    # is what Python puts on sys.path: without PYTHONPATH an interpreter with
    # an installed glimta (the system one, in a package build) would run the
    # installed copy instead of this tree.
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(root), os.environ.get("PYTHONPATH")]))}
    proc = subprocess.Popen([sys.executable, str(script), str(port)], cwd=root, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def get_json(path):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=15) as r:
            return _json.load(r)

    try:
        for _ in range(80):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/interfaces", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        _load_page_in_browser(port, "/")  # a) scan A
        scan_a = get_json("/api/export.json")["scanned_at"]
        time.sleep(1.1)  # the turn's second differs from scan A's
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/autoscan",
                                     data=_json.dumps({"action": "start", "interval_minutes": 0.5, "formats": ["json"]}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        assert urllib.request.urlopen(req, timeout=10).status == 200  # b) turn 1 in flight
        # c) the reload; its on_open answer lets the turn land
        dom = _launch(f"http://127.0.0.1:{port}/", budget=15000, timeout=90).stdout
        on_open = get_json("/api/scan?on_open=1")["scanned_at"]
        export = get_json("/api/export.json")["scanned_at"]
        session_id = get_json("/api/autoscan")["session"]["session_id"]
        scan_01 = _json.loads((scans_root() / session_id / "scan_01.json").read_text())["scanned_at"]
    finally:
        proc.terminate(); proc.wait(timeout=10)
    meta = _re.search(r'id="meta"[^>]*title="([^"]*)"', dom)
    assert meta, dom[:300]
    shown = meta.group(1).split(" · ")[0]
    assert scan_01 == on_open == export != scan_a, (scan_01, on_open, export, scan_a)
    assert shown == scan_01, {"header": shown, "scan_01": scan_01, "on_open": on_open, "export": export, "scan_a": scan_a}


def test_opening_the_live_page_during_an_auto_scan_session_does_not_scan(monkeypatch):
    """End to end in the real browser against a child server: with a
    session running, loading / writes nothing under scans/manual/ and skips
    no turn; with no session, loading / scans as it always did. NEGATIVE
    CONTROL 5: call record_manual_if_active on the on_open path again and
    a manual record appears."""
    import json as _json
    import urllib.request
    if not _browser():
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    manual = scans_root() / MANUAL_DIRNAME

    def get(port, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10) as r:
            return r.status, _json.loads(r.read().decode())

    def post(port, path, body):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=_json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status

    proc, port = _child_server()
    try:
        assert post(port, "/api/autoscan", {"action": "start", "interval_minutes": 0.5, "formats": ["json"]}) == 200
        time.sleep(0.3)
        _load_page_in_browser(port, "/")
        time.sleep(0.5)
        status, body = get(port, "/api/autoscan")
        assert body["active"] is True
        assert not manual.exists() or list(manual.glob("*.json")) == [], sorted(p.name for p in manual.glob("*.json"))
        assert body["session"]["skipped"] == 0, body["session"]
    finally:
        proc.terminate(); proc.wait(timeout=10)

    # no session: the page opening scans, as before (the export route serves the last scan)
    from glimta.core.recording import scans_root as _sr  # noqa: F401 - the fixture's data dir is per test
    proc, port = _child_server()
    try:
        assert urllib.request.urlopen(f"http://127.0.0.1:{port}/api/interfaces", timeout=5).status == 200
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/export.json", timeout=5)
            pytest.fail("a scan existed before the page opened")
        except urllib.error.HTTPError as e:
            assert e.code == 404
        _load_page_in_browser(port, "/")
        assert urllib.request.urlopen(f"http://127.0.0.1:{port}/api/export.json", timeout=5).status == 200
    finally:
        proc.terminate(); proc.wait(timeout=10)


def test_an_unreadable_snapshot_is_said_under_the_area_name_and_details_stays_open():
    """The counts leave a json-less snapshot out; the row says so, and
    Details stays enabled so the summary's Excluded panel can say why."""
    data = {**_AREA_DATA, "areas": [
        {"area_id": "salon", "broken": False, "area_name": "Salon",
         "snapshot_count": 0, "measurement_count": 0, "unreadable_count": 1,
         "last_at": "2026-09-11T10:00:00+00:00"},
        {"area_id": "mutfak", "broken": False, "area_name": "Mutfak",
         "snapshot_count": 0, "measurement_count": 0, "unreadable_count": 0, "last_at": None},
    ]}
    result = _run_format_picker(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(data)});"
        "  const rows = [...document.querySelectorAll('#snapshots-list tbody tr')];"
        "  return JSON.stringify(rows.map((tr) => ({"
        "    note: (tr.querySelector('.unreadable-note') || {}).textContent || null,"
        "    detailsDisabled: [...tr.querySelectorAll('button')].find((b) => b.textContent === 'web.snapshots_details').disabled,"
        "  })));"
        "})()"
    )
    assert result == [
        {"note": 'web.snapshots_unreadable_note {"count":1}', "detailsDisabled": False},
        {"note": None, "detailsDisabled": True},
    ]


def test_a_format_not_in_formats_available_is_not_rendered():
    json_only_data = {**_AREA_DATA, "formats_available": ["json"]}
    result = _run_format_picker(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(json_only_data)});"
        "  const boxes = [...document.querySelectorAll('#snapshots-formats input')];"
        "  return JSON.stringify({ values: boxes.map((b) => b.value) });"
        "})()"
    )
    assert result["values"] == ["json"]


# --- screen 3: the area summary, run for real in a headless browser ------


_SUMMARY_PRELUDE = (
    # insertAdjacentHTML, not body.innerHTML = ... - overwriting innerHTML
    # would also wipe the harness's own <pre id="o"> it later writes the
    # result into.
    "document.body.insertAdjacentHTML('beforeend', `"
    "<div id=\"snapshots-summary-notice\" hidden></div>"
    "<a id=\"snapshots-crumb-root\"></a><a id=\"snapshots-crumb-site\"></a>"
    "<h2 id=\"snapshots-summary-title\"></h2>"
    "<p id=\"snapshots-summary-subtitle\"></p>"
    "<div id=\"snapshots-summary-error\" hidden></div>"
    "<table id=\"snapshots-summary-table\"><thead><tr></tr></thead><tbody></tbody></table>"
    "<p id=\"snapshots-summary-empty\" hidden></p>"
    "<div id=\"snapshots-growth\">"
    "<p id=\"snapshots-growth-note\"></p>"
    "<button id=\"snapshots-growth-more\"></button></div>"
    "<p id=\"snapshots-span\" hidden></p>"
    "<p id=\"snapshots-connection-changed\" hidden></p>"
    "<p id=\"snapshots-package-note\" hidden></p><p id=\"snapshots-package-error\" hidden></p>"
    "<table id=\"snapshots-sources-table\"><thead><tr></tr></thead><tbody></tbody></table>"
    "<div id=\"snapshots-excluded\" hidden>"
    "<h2 id=\"snapshots-excluded-title\"></h2><p id=\"snapshots-excluded-package-error\" hidden></p>"
    "<table id=\"snapshots-excluded-table\"><thead><tr></tr></thead><tbody></tbody></table></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"    "let currentSiteId = 'default';\n"
    "const LOCALE = { lang: 'en' };\n"
    "let snapshotSites = [{site_id: 'default', site_name: 'Home'}];\n"
)

_SUMMARY_FUNCS = (
    "_cell", "_th", "_whenCell", "bandLabel", "bandNode", "bandCell", "localTime", "snapshotSiteName", "siteDisplayName", "_signalText", "_signalRangeText", "_summaryApRow",
    "renderSnapshotSummaryApTable", "renderSnapshotGrowth", "renderSnapshotSummary",
    "_formatSpanMinutes", "_connectionText", "cardLabelNote",
    "excludedReasonText",
    "recordCodeText", "surroundingsErrorText",
    "packageNote", "packageLink", "bindPackageLink", "snapshotPackageLink", "excludedHasPackage",  # a download
)


def test_span_durations_use_the_page_languages_units():
    """A duration's "14m" read as metres in sv/de/tr. English is byte for byte
    what the old formula said (hours + "h " + minutes + "m"), checked over
    every minute of a long span; the others say their own short units."""
    def old(total):  # Math.round: halves up, unlike Python's round()
        hours, minutes = int(total // 60), math.floor(total % 60 + 0.5)
        return f"{hours}h {minutes}m" if hours > 0 else f"{minutes}m"

    spans = [i / 2 for i in range(0, 2 * 1500)] + [59.6, 60, 61.4, 6000.2, 60_000]
    exprs = []
    for lang in ("en", "sv", "de", "tr"):
        exprs.append(f"(LOCALE = {{ lang: '{lang}' }}, JSON.stringify({json.dumps(spans)}.map(_formatSpanMinutes)))")
    out = _eval_index_js(("_formatSpanMinutes",), exprs, prelude="let LOCALE = {};\n")
    en, sv, de, tr = (json.loads(o) for o in out)
    assert en == [old(m) for m in spans]
    pick = {s: i for i, s in enumerate(spans)}
    assert [sv[pick[14]], sv[pick[204]]] == ["14 min", "3 tim 24 min"]
    assert [de[pick[14]], de[pick[204]]] == ["14 Min.", "3 Std. 24 Min."]
    assert [tr[pick[14]], tr[pick[204]]] == ["14 dk.", "3 sa. 24 dk."]
    assert en[pick[60_000]] == "1000h 0m"  # no grouping separator, as before


def _fake_ap(bssid="aa:bb:cc:dd:ee:01", ssid="net", hidden=False, hidden_in_some=False,
             band="5", channel=36, heard=10, scans=10, mean=-50.0, mn=-55.0, mx=-45.0,
             per_snapshot=None):
    return {
        "bssid": bssid, "ssid": ssid, "hidden": hidden, "hidden_in_some": hidden_in_some,
        "band": band, "channel": channel,
        "ssids_seen": [ssid] if ssid else [], "bands_seen": [band] if band else [],
        "channels_seen": [channel] if channel is not None else [],
        "heard": heard, "scans": scans,
        "mean_signal_dbm": mean, "min_signal_dbm": mn, "max_signal_dbm": mx,
        "per_snapshot": per_snapshot or [{"snapshot_id": "s1", "heard": heard, "scans": scans}],
    }


def _fake_area_report(total_scans, aps=None, sources=None, excluded=None,
                       connection_changed=False, new_in_last_snapshot=0):
    return {
        "area_id": "salon", "area_name": "Salon",
        "included_snapshot_count": len(sources) if sources is not None else 1,
        "total_scans": total_scans,
        "aps": aps if aps is not None else [],
        "sources": sources if sources is not None else [
            {"snapshot_id": "s1", "started_at": "2026-09-11T10:00:00+00:00",
             "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
             "scan_count": 10, "connection_start": None, "connection_end": None},
        ],
        "excluded": excluded if excluded is not None else [],
        "connection_changed": connection_changed,
        "new_in_last_snapshot": new_in_last_snapshot,
    }


def _run_snapshot_summary(data, extra=""):
    expr = (
        "(function() {"
        f"  renderSnapshotSummary({json.dumps(data)});"
        "  return JSON.stringify({"
        "    title: el('snapshots-summary-title').textContent,"
        "    subtitle: el('snapshots-summary-subtitle').textContent,"
        "    tableHidden: el('snapshots-summary-table').hidden,"
        "    emptyHidden: el('snapshots-summary-empty').hidden,"
        "    headers: [...document.querySelectorAll('#snapshots-summary-table thead th')]"
        "      .map((th) => th.textContent),"
        "    rows: [...document.querySelectorAll('#snapshots-summary-table tbody tr')]"
        "      .map((tr) => [...tr.children].map((td) => td.textContent)),"
        "    growthNote: el('snapshots-growth-note').textContent,"
        "    growthMoreHidden: el('snapshots-growth-more').hidden,"
        "    sourceRows: [...document.querySelectorAll('#snapshots-sources-table tbody tr')]"
        "      .map((tr) => [...tr.children].map((td) => td.textContent)),"
        "    sourceTitles: [...document.querySelectorAll('#snapshots-sources-table tbody tr')]"
        "      .map((tr) => [...tr.children].map((td) => td.title)),"
        "    excludedHidden: el('snapshots-excluded').hidden,"
        "    excludedRows: [...document.querySelectorAll('#snapshots-excluded-table tbody tr')]"
        "      .map((tr) => [...tr.children].map((td) => td.textContent)),"
        "    excludedTitles: [...document.querySelectorAll('#snapshots-excluded-table tbody tr')]"
        "      .map((tr) => tr.title),"
        "    spanHidden: el('snapshots-span').hidden,"
        "    spanText: el('snapshots-span').textContent,"
        "    connectionChangedHidden: el('snapshots-connection-changed').hidden,"
        "    connectionChangedText: el('snapshots-connection-changed').textContent,"
        "  });"
        "})()"
    )
    out = _eval_index_js(_SUMMARY_FUNCS, [expr], prelude=_SUMMARY_PRELUDE + extra)
    return json.loads(out[0])


def test_summary_ap_table_has_no_detection_column_or_breakdown():
    """The Detection column (bar, X/N, per-snapshot breakdown) left the
    screen entirely - five columns, no X/N text anywhere in a row.
    heard/scans/per_snapshot stay in the API response (_fake_ap still
    carries them, unused by any of these assertions) for a future Pro
    report and for the growth indicator below to compute from."""
    ap = _fake_ap(heard=10, scans=20, per_snapshot=[
        {"snapshot_id": "s1", "heard": 5, "scans": 10},
        {"snapshot_id": "s2", "heard": 5, "scans": 10},
    ])
    result = _run_snapshot_summary(_fake_area_report(total_scans=40, aps=[ap]))
    assert result["headers"] == [
        "web.snapshots_col_network", "web.snapshots_col_band", "web.snapshots_col_channel",
        "web.snapshots_col_mean_signal", "web.snapshots_col_signal_range",
    ]
    row = result["rows"][0]
    assert len(row) == 5
    assert "10/20" not in " ".join(row)
    assert "5/10" not in " ".join(row)


def test_summary_ap_table_marks_zero_heard_rows_without_a_number():
    """An AP heard 0 times stays in the table, with no fabricated number and
    no blank-looking row either - it is explicitly marked: a stale
    core-table entry and a card that could not hear it at this tempo look
    identical from here, so the note says only that, not which one it
    was."""
    ap = _fake_ap(bssid="00:00:00:00:00:00", heard=0, scans=10, mean=None, mn=None, mx=None,
                  per_snapshot=[{"snapshot_id": "s1", "heard": 0, "scans": 10}])
    result = _run_snapshot_summary(_fake_area_report(total_scans=40, aps=[ap]))
    row = result["rows"][0]
    assert "0/10" not in " ".join(row)
    row_text = " ".join(row)
    assert "web.snapshots_no_signal_note" in row_text


def test_summary_no_signal_note_is_not_in_the_network_name_column():
    """2026-09-14 fix: the note used to run right after the SSID in the
    name cell, reading as if it were part of the network's own name
    ("hidden seen in the scan table..."). It moved into the (otherwise
    blank) signal columns instead - the name cell must contain ONLY the
    network's own name/hidden-in-some note, nothing about signal data."""
    ap = _fake_ap(bssid="00:00:00:00:00:00", ssid="MyNetwork", heard=0, scans=10,
                  mean=None, mn=None, mx=None,
                  per_snapshot=[{"snapshot_id": "s1", "heard": 0, "scans": 10}])
    result = _run_snapshot_summary(_fake_area_report(total_scans=40, aps=[ap]))
    row = result["rows"][0]
    assert row[0] == "MyNetwork"
    assert "web.snapshots_no_signal_note" not in row[0]
    # Merged into one note cell spanning the two (otherwise blank) signal
    # columns - four cells total, not five, for a heard=0 row.
    assert len(row) == 4
    assert row[3] == "web.snapshots_no_signal_note"


def test_summary_single_sample_signal_shows_one_value_not_a_fake_range():
    """heard == 1: min == max == mean, one real reading - "-78/-78" would
    look like a measured spread that was never there (item 3)."""
    ap = _fake_ap(heard=1, scans=10, mean=-78.0, mn=-78.0, mx=-78.0)
    result = _run_snapshot_summary(_fake_area_report(total_scans=10, aps=[ap]))
    assert result["rows"][0][4] == "-78"


def test_summary_two_or_more_samples_signal_shows_the_real_range():
    ap = _fake_ap(heard=2, scans=10, mean=-65.0, mn=-70.0, mx=-60.0)
    result = _run_snapshot_summary(_fake_area_report(total_scans=10, aps=[ap]))
    assert result["rows"][0][4] == "-70/-60"


def test_summary_hidden_network_and_hidden_in_some_are_both_shown():
    ap = _fake_ap(hidden=True, hidden_in_some=True, ssid=None)
    result = _run_snapshot_summary(_fake_area_report(total_scans=40, aps=[ap]))
    row_text = " ".join(result["rows"][0])
    assert "hidden" in row_text  # cell.hidden
    assert "web.snapshots_hidden_in_some_note" in row_text


def test_summary_calls_only_a_hidden_network_hidden():
    """A network that sent no name is not hidden: its name is unknown."""
    aps = [_fake_ap(ssid=None, hidden=True), _fake_ap(ssid=None, hidden=False)]
    result = _run_snapshot_summary(_fake_area_report(total_scans=10, aps=aps))
    assert [row[0] for row in result["rows"]] == ["cell.hidden", "cell.unknown"]


def test_summary_empty_table_shows_the_empty_note_not_a_zero_row_table():
    result = _run_snapshot_summary(_fake_area_report(total_scans=0, aps=[], sources=[]))
    assert result["rows"] == []
    assert result["tableHidden"] is True
    assert result["emptyHidden"] is False


def test_summary_growth_zero_snapshots_makes_no_claim():
    """included_snapshot_count == 0 (a freshly created area, or every
    snapshot excluded) - the growth box asserts nothing, since
    "One snapshot..." would claim one exists when none does. The empty
    table's own note already says "no detection data yet for this area"
    (checked here too, confirming that premise rather than assuming it) -
    a second sentence saying the same thing would be a redundant claim,
    not new information. The button stays: taking the first snapshot is
    still the right action here, arguably the most obviously right of the
    four cases."""
    result = _run_snapshot_summary(_fake_area_report(total_scans=0, aps=[], sources=[]))
    assert result["emptyHidden"] is False
    assert result["growthNote"] == ""
    assert "web.snapshots_growth_single" not in result["growthNote"]
    assert result["growthMoreHidden"] is False


def test_summary_growth_single_snapshot():
    result = _run_snapshot_summary(_fake_area_report(total_scans=10, aps=[]))
    assert result["growthNote"] == "web.snapshots_growth_single"
    # Same action, same button, in all four states now (item 4 of the
    # previous turn, still true with the zero-snapshot case added).
    assert result["growthMoreHidden"] is False


def test_summary_growth_last_snapshot_added_new_networks():
    two_sources = [
        {"snapshot_id": "s1", "started_at": "2026-09-11T10:00:00+00:00",
         "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
         "scan_count": 10, "connection_start": None, "connection_end": None},
        {"snapshot_id": "s2", "started_at": "2026-09-11T11:00:00+00:00",
         "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
         "scan_count": 10, "connection_start": None, "connection_end": None},
    ]
    result = _run_snapshot_summary(_fake_area_report(
        total_scans=20, aps=[], sources=two_sources, new_in_last_snapshot=3,
    ))
    assert 'web.snapshots_growth_added {"count":3}' == result["growthNote"]
    assert result["growthMoreHidden"] is False


def test_summary_growth_last_snapshot_added_nothing():
    two_sources = [
        {"snapshot_id": "s1", "started_at": "2026-09-11T10:00:00+00:00",
         "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
         "scan_count": 10, "connection_start": None, "connection_end": None},
        {"snapshot_id": "s2", "started_at": "2026-09-11T11:00:00+00:00",
         "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
         "scan_count": 10, "connection_start": None, "connection_end": None},
    ]
    result = _run_snapshot_summary(_fake_area_report(
        total_scans=20, aps=[], sources=two_sources, new_in_last_snapshot=0,
    ))
    assert result["growthNote"] == "web.snapshots_growth_none"
    assert result["growthMoreHidden"] is False


def test_summary_excluded_panel_hidden_when_empty_shown_with_reasons():
    empty = _run_snapshot_summary(_fake_area_report(total_scans=10, aps=[], excluded=[]))
    assert empty["excludedHidden"] is True

    non_empty = _run_snapshot_summary(_fake_area_report(
        total_scans=10, aps=[],
        excluded=[{"snapshot_id": "2026-09-11_09-00-00", "code": "all_scans_empty", "file": None},
                  {"snapshot_id": "2026-09-11_10-00-00", "code": "file_not_json", "file": "scan_03.json"},
                  {"snapshot_id": "2026-09-11_11-00-00", "code": "something_new", "file": None},
                  {"snapshot_id": "2026-09-11_12-00-00", "code": "record_schema", "file": None}],
    ))
    assert non_empty["excludedHidden"] is False
    # the page's own sentence per code, the file name only in the row's
    # title, an unknown code the general sentence - never the bare code
    assert non_empty["excludedRows"] == [
        ["2026-09-11_09-00-00", "web.snapshots_excluded_all_empty", "web.package_download"],
        ["2026-09-11_10-00-00", "web.snapshots_excluded_file_not_json", ""],
        ["2026-09-11_11-00-00", "web.snapshots_excluded_unknown", ""],
        ["2026-09-11_12-00-00", "web.record_schema", ""],  # a broken snapshot-meta.json: the shared sentence
    ]
    assert non_empty["excludedTitles"] == ["", "scan_03.json", "", ""]


def test_a_closing_snapshot_problem_is_worded_by_its_code_and_a_sentence_passes_through():
    prelude = "function t(k) { return k; }\n"
    out = _eval_index_js(("surroundingsErrorText", "excludedReasonText", "recordCodeText"), [
        "surroundingsErrorText('snapshot_missing')",
        "surroundingsErrorText('file_not_json')",
        "surroundingsErrorText('record_missing')",
        "surroundingsErrorText('all_scans_empty')",
        "surroundingsErrorText('the closing scan failed: boom')",
    ], prelude=prelude)
    assert out == ["web.walktest_closing_snapshot_missing", "web.snapshots_excluded_file_not_json",
                   "web.record_missing", "web.snapshots_excluded_all_empty", "the closing scan failed: boom"]


def test_the_page_names_every_exclusion_code_the_server_can_send():
    from glimta.core.snapshot_report import EXCLUDED_CODES

    from glimta.core.record_codes import RECORD_CODES

    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "excludedReasonText")
    for code in EXCLUDED_CODES:
        if code in RECORD_CODES:
            # a broken snapshot-meta.json: the record sentences every listing shares
            if code == "record_invalid":  # doubles as "a scan file that is JSON but not a scan"
                assert 'case "record_invalid": return t("web.snapshots_excluded_record_invalid");' in body
            else:
                assert f'case "{code}":' in body and "return recordCodeText(code);" in body, code
        else:
            assert f'case "{code}": return t("web.snapshots_excluded_' in body, code
    assert 'default: return t("web.snapshots_excluded_unknown");' in body
    assert "web.snapshots_excluded_\" +" not in body and '"web.snapshots_excluded_" +' not in body
    # and no sentence for them carries a path, an errno or an exception's text
    for key, text in _EN.items():
        if key.startswith("web.snapshots_excluded_"):
            for needle in ("/", "Errno", "\\", "Error("):
                assert needle not in text, (key, needle)


def test_summary_sources_panel_lists_device_platform_interface_and_time():
    sources = [{"snapshot_id": "s1", "started_at": "2026-09-11T10:00:00+00:00",
                "source_platform": "android", "device_label": "Pixel 7",
                "interface": None, "scan_count": 10, "connection_start": None, "connection_end": None}]
    result = _run_snapshot_summary(_fake_area_report(total_scans=10, aps=[], sources=sources))
    assert result["sourceRows"] == [
        [_shown_at("2026-09-11T10:00:00+00:00"), "android", "Pixel 7", "cell.unknown", "cell.unknown", "10",
         "web.package_download"]
    ]


def test_summary_sources_say_what_the_label_of_a_card_is_and_nothing_of_a_card_name():
    from glimta.core import card_label

    label = card_label.without_card_names({"interface": "wlx" + "02" * 6})["interface"]
    sources = [{"snapshot_id": f"s{i}", "started_at": f"2026-09-11T1{i}:00:00+00:00", "source_platform": "linux",
                "device_label": None, "interface": interface, "scan_count": 10,
                "connection_start": None, "connection_end": None}
               for i, interface in enumerate([label, "wlan0", None])]
    result = _run_snapshot_summary(_fake_area_report(total_scans=30, aps=[], sources=sources))
    assert [row[3] for row in result["sourceRows"]] == [label, "wlan0", "cell.unknown"]
    assert [row[3] for row in result["sourceTitles"]] == ["web.title_card_label", "", ""]


def test_summary_sources_connection_column_shows_ssid_or_not_connected():
    sources = [
        {"snapshot_id": "s1", "started_at": "2026-09-11T10:00:00+00:00",
         "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
         "scan_count": 10,
         "connection_start": {"connected": True, "bssid": "aa:bb:cc:dd:ee:01", "ssid": "Home",
                               "band": "5", "channel": 36},
         "connection_end": None},
        {"snapshot_id": "s2", "started_at": "2026-09-11T13:00:00+00:00",
         "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
         "scan_count": 10,
         "connection_start": {"connected": False, "bssid": None, "ssid": None, "band": None, "channel": None},
         "connection_end": None},
    ]
    result = _run_snapshot_summary(_fake_area_report(total_scans=20, aps=[], sources=sources))
    connections = [row[4] for row in result["sourceRows"]]
    assert connections == ["Home", "web.snapshots_not_connected"]


def test_summary_span_hidden_for_a_single_snapshot_shown_for_two():
    single = _run_snapshot_summary(_fake_area_report(total_scans=10, aps=[]))
    assert single["spanHidden"] is True

    two = _run_snapshot_summary(_fake_area_report(total_scans=20, aps=[], sources=[
        {"snapshot_id": "s1", "started_at": "2026-09-11T10:00:00+00:00",
         "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
         "scan_count": 10, "connection_start": None, "connection_end": None},
        {"snapshot_id": "s2", "started_at": "2026-09-11T13:24:00+00:00",
         "source_platform": "linux", "device_label": None, "interface": "wlp2s0",
         "scan_count": 10, "connection_start": None, "connection_end": None},
    ]))
    assert two["spanHidden"] is False
    assert "3h 24m" in two["spanText"]


def test_summary_connection_changed_warning_follows_the_report_flag():
    changed = _run_snapshot_summary(_fake_area_report(total_scans=20, aps=[], connection_changed=True))
    assert changed["connectionChangedHidden"] is False
    assert "web.snapshots_connection_changed" in changed["connectionChangedText"]

    unchanged = _run_snapshot_summary(_fake_area_report(total_scans=20, aps=[], connection_changed=False))
    assert unchanged["connectionChangedHidden"] is True


# --- the auto-scan control panel -------------------------------------------


def test_autoscan_panel_explains_what_the_feature_does():
    """The panel used to offer Start/interval/formats with no explanation of
    what pressing them would do. {max} comes from the API (PLANNED_MAX), not
    a literal baked into the page - the rule that a count-bearing string
    uses a named parameter (test_i18n.py)."""
    from glimta.web.autoscan import PLANNED_MAX

    assert "{max}" in _EN["web.autoscan_explainer"]
    dom = _render_page_dom()
    explainer = dom[dom.index('id="autoscan-explainer"') : dom.index("</p>", dom.index('id="autoscan-explainer"'))]
    assert str(PLANNED_MAX) in explainer


def test_autoscan_interval_select_is_empty_in_the_static_markup():
    """The choices come from /api/autoscan (the INTERVALS_MINUTES constant),
    never baked into the page."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    select = src[src.index('id="autoscan-interval"') : src.index("</select>", src.index('id="autoscan-interval"'))]
    assert "<option" not in select
    body = _function_body(src, "buildAutoscanControls")
    assert "status.intervals_minutes" in body
    assert "status.formats_available" in body


def test_autoscan_panel_is_built_from_the_api_in_a_browser():
    dom = _render_page_dom()
    block = dom[dom.index('id="autoscan-interval"') : dom.index("</select>", dom.index('id="autoscan-interval"')) + 9]
    values = re.findall(r'<option value="([\d.]+)"', block)
    assert values == ["0.5", "1", "5", "10", "30", "60"]
    formats = dom[dom.index('id="autoscan-formats"') : dom.index("</div>", dom.index('id="autoscan-formats"'))]
    assert formats.count('type="checkbox"') == 3
    for fmt in ("json", "csv", "anon-json"):
        assert fmt in formats


def test_autoscan_start_and_stop_call_the_endpoint():
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "autoscanCommand")
    assert '"/api/autoscan"' in body and '"POST"' in body
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'action: "start"' in src and 'action: "stop"' in src
    assert "interval_minutes: Number(el(\"autoscan-interval\").value)" in src
    assert "formats: chosenFormats()" in src
    # The ONE scan selection (the header's "Scan on:" pick) rides
    # along on Start - the panel's own picker is gone.
    assert "interface: selectedInterface()" in _function_body(src, "startAutoscan")


# --- one scan selection: the auto-scan picker is gone --------------------


def test_the_autoscan_panel_has_no_interface_picker_of_its_own():
    """The header's "Scan on:" menu is THE scan selection - Rescan,
    auto-scan, snapshots and walk-tests all follow it. The panel's own
    picker (gap 3) and its state are gone; only the connected-adapter note
    stays, now following the shared selection."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'id="autoscan-iface"' not in src
    assert 'id="autoscan-iface-picker"' not in src
    assert "autoscanIface" not in src
    assert "renderAutoscanIfacePicker" not in src
    assert "pickDefaultAutoscanIface" not in src
    # the LINK picker's own label ("Follow:") is untouched by this change
    assert 'id="link-iface-picker"' in src and _EN["web.link_iface_label"] == "Follow:"


def test_the_connected_note_follows_the_one_scan_selection():
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "renderAutoscanConnectedNote")
    assert "selectedInterface()" in body
    assert "INTERFACES.length === 1 ? INTERFACES[0].name" in body  # one card: that card


# --- connected-adapter note (no disconnect mechanism) ---------------------


def test_connected_note_follows_the_card_the_scan_ran_on_in_a_browser():
    """The mock's first scan runs on wlx025a563e91c4, which the dev fixture
    (glimta/core/scanner/mock_fixtures/intel-ax56-iw-dev-dongle-connected.txt) lists as connected - so with the one
    scan selection (the card the scan ran on, until the user picks
    another) the note is SHOWN. Before that the panel's own picker
    defaulted to the idle card and hid it; that default is gone with the
    picker."""
    dom = _render_page_dom()
    note = dom[dom.index('id="autoscan-connected-note"') : dom.index(">", dom.index('id="autoscan-connected-note"')) + 1]
    assert "hidden" not in note


def test_connected_note_text_is_a_note_not_a_warning():
    """A note, not a mechanism: no disconnect/reconnect
    language, nothing stronger than "may briefly affect"."""
    text = _EN["web.autoscan_connected_note"]
    assert "disconnect" not in text.lower() and "reconnect" not in text.lower()
    assert "may" in text.lower()


def test_autoscan_strip_shows_n_over_planned_max():
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "autoscanStripText")
    assert 't("web.autoscan_strip"' in body
    assert "session.scan_count" in body and "session.planned_max" in body
    assert 't("web.autoscan_skipped"' in body


def test_autoscan_strip_shows_the_interval_and_a_running_tail():
    """Finding 2: interval_minutes, next_scan_at and scanning fold into one
    strip line rather than a bare turn count."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    strip = _function_body(src, "autoscanStripText")
    assert "autoscanIntervalTailWords(session.interval_minutes)" in strip
    assert "autoscanTail(session)" in strip
    # The 30-second option is minutes on the wire (0.5) but reads oddly as
    # "0.5 min" - the tail-words helper branches to a seconds sentence below
    # a minute, and stays with the existing "N min" wording above it.
    words = _function_body(src, "autoscanIntervalTailWords")
    assert 't("web.autoscan_interval_tail_seconds"' in words
    assert 't("web.autoscan_interval_tail"' in words
    tail = _function_body(src, "autoscanTail")
    assert 'session.scanning' in tail and 't("web.autoscan_scanning_now")' in tail
    assert "session.next_scan_at" in tail and 't("web.autoscan_next_scan"' in tail
    assert "formatCountdown" in tail


def test_the_countdown_is_computed_from_an_absolute_timestamp():
    """next_scan_at is a UTC ISO instant, not a remaining-seconds count - the
    page must derive the remainder itself from Date.now(), not trust a
    number that would go stale between polls."""
    tail = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "autoscanTail")
    assert "new Date(session.next_scan_at).getTime() - Date.now()" in tail


def test_the_countdown_ticks_locally_and_the_poll_corrects_it():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "const AUTOSCAN_TICK_MS = 1000;" in src
    assert "setInterval(renderAutoscanStrip, AUTOSCAN_TICK_MS)" in src
    tick = _function_body(src, "renderAutoscanStrip")
    assert "fetch" not in tick  # redraws from state already in hand
    render = _function_body(src, "renderAutoscan")
    assert "autoscanSession = session;" in render  # the 5s poll is the correction


def test_autoscan_stopping_state_is_shown_after_stop_is_pressed():
    """Carry-in A, folded into the state machine: stop() cannot interrupt a
    scan inside iw, so after Stop the strip's tail says 'stopping' while the
    session is still running rather than looking frozen."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "let autoscanStopping = false;" in src
    tail = _function_body(src, "autoscanTail")
    assert 'autoscanStopping && session.status === "running"' in tail
    assert 't("web.autoscan_stopping")' in tail
    # cleared once the session actually ends
    render = _function_body(src, "renderAutoscan")
    assert "autoscanStopping = false;" in render
    # the Stop button sets it
    stop_handler = src[src.index('el("autoscan-stop").addEventListener') :][:300]
    assert "autoscanStopping = true;" in stop_handler


def test_autoscan_ended_summary_reports_the_recorded_count():
    """The fourth panel state: once a session is no longer active, the idle
    view says what the one that just ran left behind."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'id="autoscan-ended-summary"' in src
    render = _function_body(src, "renderAutoscan")
    assert 't("web.autoscan_ended_summary"' in render and "session.scan_count" in render
    assert 'el("autoscan-ended-summary")' in render


def test_autoscan_shows_the_last_skip_reason_while_running():
    """Gap 4: "N skipped" alone said nothing actionable - the most recent
    skip's reason (already a human sentence, from messages.describe) is
    shown alongside it."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'id="autoscan-skip-reason"' in src
    render = _function_body(src, "renderAutoscan")
    assert "session.last_skip_reason" in render
    assert 't("web.autoscan_last_skip"' in render and "reason: session.last_skip_reason" in render


def test_autoscan_shows_why_an_aborted_session_stopped():
    """Gap 4's other half: the ended view names the reason for an abort, not
    just that the session ended."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'id="autoscan-abort-reason"' in src
    render = _function_body(src, "renderAutoscan")
    assert "session.abort_reason" in render
    assert 't("web.autoscan_abort_reason"' in render and "reason: session.abort_reason" in render


def test_the_autoscan_json_chip_is_locked_on_like_the_snapshots_one():
    """Auto-scan's json chip is ticked and
    disabled with the lock and the "Always saved" title, as on Snapshots;
    csv and anon-json stay ordinary chips; chosenFormats() still counts
    json; the "no json" warning and its key are gone. NEGATIVE CONTROL N6:
    build the chip unlocked and the first assertion fails."""
    out = _eval_index_js(
        ("buildAutoscanControls", "formatChip", "chosenFormats", "_lockIcon", "autoscanIntervalWords", "autoscanIntervalTailWords"),
        ["(function() {"
         "  buildAutoscanControls({ planned_max: 24, intervals_minutes: [0.5, 5], formats_available: ['json', 'csv', 'anon-json'] });"
         "  const boxes = [...document.querySelectorAll('#autoscan-formats input')];"
         "  const json = boxes.find((b) => b.value === 'json'), csv = boxes.find((b) => b.value === 'csv');"
         "  csv.checked = false; csv.dispatchEvent(new Event('change'));"
         "  return JSON.stringify({"
         "    json: { checked: json.checked, disabled: json.disabled, aria: json.getAttribute('aria-disabled'),"
         "            labelClass: json.parentElement.className, title: json.parentElement.title,"
         "            lock: json.nextElementSibling.querySelector('svg.lock') !== null },"
         "    csv: { checked: csv.checked, disabled: csv.disabled, lock: csv.nextElementSibling.querySelector('svg.lock') !== null },"
         "    chosen: chosenFormats() });"
         "})()"],
        prelude="document.body.insertAdjacentHTML('beforeend', '<p id=\"autoscan-explainer\"></p><select id=\"autoscan-interval\"></select><div id=\"autoscan-formats\"></div>');\n"
        "const el = (id) => document.getElementById(id);\n"
        "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
        "let autoscanBuilt = false;\n",
    )
    result = json.loads(out[0])
    assert result["json"] == {"checked": True, "disabled": True, "aria": "true", "labelClass": "locked",
                              "title": "web.format_locked_title", "lock": True}
    assert result["csv"] == {"checked": False, "disabled": False, "lock": False}
    assert result["chosen"] == ["json"]
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'formatChip(fmt, () => {}, fmt === "json")' in _function_body(src, "buildAutoscanControls")
    assert "updateFormatWarning" not in src and "autoscan-format-warning" not in src
    assert "web.autoscan_format_warning" not in _EN


def test_autoscan_panel_is_hidden_in_history_mode():
    src = INDEX_HTML.read_text(encoding="utf-8")
    live_only = src[src.index("const LIVE_ONLY = [") : src.index("];", src.index("const LIVE_ONLY = ["))]
    assert '"autoscan"' in live_only


def test_the_scanning_indicator_is_a_css_pulse_not_a_spinner_library():
    """Finding 3: a plain CSS pulse, no spinner library - and it must not
    move for a viewer who has asked for reduced motion."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert '<span id="autoscan-pulse" class="autoscan-pulse" aria-hidden="true" hidden>' in src
    style = src[src.index("<style>") : src.index("</style>")]
    assert "@keyframes autoscan-pulse" in style
    assert ".autoscan-pulse" in style and "animation:" in style
    reduced = style[style.index("@media (prefers-reduced-motion: reduce)") :][:200]
    assert "animation: none" in reduced
    # no library pulled in for this - the only <script src=...> tags are the
    # ones this page already had before Finding 3.
    assert src.count("<script src=") == 0


def test_the_pulse_shows_only_while_a_turn_is_in_flight():
    tick = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "renderAutoscanStrip")
    assert 'el("autoscan-pulse").hidden = !autoscanSession.scanning;' in tick


# --- the history session picker -----------------------------------------


def test_render_is_split_so_history_reuses_the_drawing_code():
    src = INDEX_HTML.read_text(encoding="utf-8")
    scan = _function_body(src, "renderScan")
    assert "renderPanels();" in scan and "renderTable();" in scan and "renderVendorTable();" in scan
    assert "HUES = spectrumHues(DATA);" in scan  # the page's hue map, from the scan on screen
    render = _function_body(src, "render")
    assert "renderScan();" in render  # live view wraps the same function


def test_history_list_comes_from_the_api():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "loadHistoryList();" in _function_body(src, "bootHistory")
    load = _function_body(src, "loadHistoryList")
    assert '"/api/history"' in load
    render = _function_body(src, "renderHistoryList")
    assert "data.sessions" in render and "data.manual" in render and "data.imported" in render


def test_history_list_shows_broken_sessions_as_broken():
    src = INDEX_HTML.read_text(encoding="utf-8")
    row = _function_body(src, "_sessionRow")
    assert "session.broken" in row and "recordCodeText(session.code)" in row
    assert "session.reason" not in row and "history_broken_note" not in src
    # a broken row is marked, carries the sentence as its note and an
    # "unreadable" badge, and gets no Open button
    assert 'tr.className = "broken";' in row
    assert "tr.appendChild(_noteCell(recordCodeText(session.code)));" in row
    assert '_statusBadge("unreadable")' in row
    assert row.index("if (session.broken) {") < row.index("_openCell(")


def test_opening_a_session_uses_the_history_scan_endpoint_and_the_shared_renderer():
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "openHistoryScan")
    assert '"?ref=" + encodeURIComponent(ref)' in body
    assert 'fetch("/api/history/scan" + query)' in body
    assert "DATA = payload.scan;" in body
    assert "renderScan();" in body


def test_history_list_renders_seeded_sessions_in_a_browser(monkeypatch):
    from glimta.core.recording import SessionMeta, scans_root, write_scan, write_session_meta
    from glimta.core.models import Network, ScanResult

    root = scans_root()
    good = root / "2026-08-31_14-00-00_5min"
    good.mkdir(parents=True)
    write_scan(good, 1, ScanResult(networks=[Network(bssid="aa:bb:cc:dd:ee:ff")],
                                   scanned_at="2026-08-31T12:00:00+00:00"), ["json"])
    write_session_meta(good, SessionMeta(session_id=good.name,
                                         started_at="2026-08-31T12:00:00+00:00",
                                         interval_minutes=5, formats=["json"],
                                         scan_count=1, status="completed"))
    (root / "orphan").mkdir()  # broken: no meta

    dom = _render_page_dom(path="/history")
    listing = dom[dom.index('id="history-body"') : dom.index("</section>", dom.index('id="history-body"'))]
    # a table with aligned columns, one row per record
    # two tables, each column saying one thing on every row
    # the Open column has no heading: the button says the word
    # ... and the first column is the row's main one, the room a wide window has
    assert '<th class="main">Started</th><th>Every</th><th>Status</th><th class="num">Scans</th><th></th>' in listing
    # no single scan was seeded: the group keeps its heading, one sentence stands for the table
    assert '<h2 id="history-singles-title" tabindex="-1">Single scans</h2><p class="meta">No single scans yet.</p>' in listing
    assert '<th class="main">Scanned</th>' not in listing
    assert "Auto-scan sessions" in listing and "Single scans" in listing
    # the good session: its start in the browser's zone (the one the page
    # reports), the ISO value in the cell's title, the directory name in
    # the row's title only - never the visible text
    day, clock = _shown_at("2026-08-31T12:00:00+00:00").split(" ")
    good_row = ('<tr title="2026-08-31_14-00-00_5min">'
                f'<td class="main when" title="2026-08-31T12:00:00+00:00"><span class="when-part">{day}</span> <span class="when-part">{clock}</span></td>'
                '<td>5 min</td>'
                '<td><span class="status-badge status-completed">completed</span></td>'
                '<td class="num">1&nbsp;scan</td>'  # U+00A0 after the count, as the DOM dump spells it
                '<td><button data-ref="local:2026-08-31_14-00-00_5min">Open</button></td></tr>')
    assert good_row in listing
    assert ">2026-08-31_14-00-00_5min<" not in listing
    # the broken one stays visible, marked: the sentence for its code as the
    # row's note, an "unreadable" badge, the other cells empty, the directory
    # name only in the row's title, no Open
    assert ('<tr title="orphan" class="broken">'
            '<td class="main"><span class="record-note">This record\'s file is gone. Only its folder is left.</span></td>'
            '<td></td><td><span class="status-badge status-unreadable">unreadable</span></td>'
            '<td class="num"></td><td></td></tr>') in listing
    assert ">orphan<" not in listing


def test_history_list_is_two_tables_with_the_agreed_columns():
    src = INDEX_HTML.read_text(encoding="utf-8")
    sessions = _function_body(src, "_sessionsTable")
    singles = _function_body(src, "_singlesTable")
    assert 'document.createElement("table")' in sessions and 'document.createElement("table")' in singles
    for key in ("web.history_col_started", "web.autoscan_interval_label",
                "web.history_col_status", "web.history_col_scans"):
        assert f't("{key}")' in sessions, key
    for key in ("web.history_col_scanned", "web.history_col_source", "web.history_col_networks"):
        assert f't("{key}")' in singles, key
    # the Open column is headed by nothing - and the key is gone
    assert 'head.appendChild(_th(""));' in sessions and 'head.appendChild(_th(""));' in singles
    assert "web.history_col_open" not in src and "web.history_col_open" not in _EN
    render = _function_body(src, "renderHistoryList")
    # sessions are one table; manual and imported records merge into the other
    assert "_sessionsTable(data.sessions)" in render
    assert "data.manual.map(" in render and "data.imported.map(" in render
    assert 't("web.rescan")' in render and 't("web.history_source_imported")' in render
    # rows open through a button, never a row click
    assert "tr.addEventListener" not in src[src.index("function _sessionRow") : src.index("function _historyHeading")]
    assert "history-row" not in src and "history-toggle" not in src


def test_a_flat_record_row_shows_its_kind_and_network_count_in_a_browser(monkeypatch):
    from datetime import datetime
    from glimta.core.recording import scans_root, write_manual_scan
    from glimta.core.models import Network, ScanResult

    write_manual_scan(
        ScanResult(networks=[Network(bssid="aa:bb:cc:dd:ee:ff"), Network(bssid="11:22:33:44:55:66")],
                   scanned_at="2026-08-31T12:00:00+00:00"),
        ["json"], datetime(2026, 8, 31, 15, 0, 0), root=scans_root(),
    )
    dom = _render_page_dom(path="/history")
    listing = dom[dom.index('id="history-body"') : dom.index("</section>", dom.index('id="history-body"'))]
    assert "<td>Rescan</td>" in listing
    assert '<td class="num">2&nbsp;networks</td>' in listing  # U+00A0 after the count
    day, clock = _shown_at("2026-08-31T12:00:00+00:00").split(" ")
    assert f'<td class="main when" title="2026-08-31T12:00:00+00:00"><span class="when-part">{day}</span> <span class="when-part">{clock}</span></td>' in listing


def test_opening_a_session_shows_the_scrub():
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "openSession")
    # (index: start - scan 1, or the scan a #/history/local:<id>/<n> link names)
    assert "SCRUB = { session: session.session_id, count, index: start };" in body
    assert "const start = Math.min(Math.max(1, opts.index || 1), Math.max(1, count));" in body
    assert "showScrub(count, start);" in body
    shown = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "showScrub")
    assert 'el("history-scrub").hidden = false;' in shown
    assert "range.max = String(count);" in shown
    assert "drawScrubFrame();" in body


def test_a_single_record_has_no_scrub():
    """One frame, nothing to scrub: the whole player box stays hidden."""
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "openRecord")
    assert "SCRUB = null;" in body
    assert 'el("history-scrub").hidden = true;' in body


def test_playback_is_fixed_rate_not_derived_from_timestamps():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "const PLAY_MS = 1200;" in src
    toggle = _function_body(src, "togglePlay")
    assert "setInterval(" in toggle and "PLAY_MS" in toggle
    assert "SCRUB.index += 1;" in toggle
    assert "SCRUB.index >= SCRUB.count" in toggle  # stops at the end
    # nothing in playback reads a scan's timestamp to set the delay
    assert "scanned_at" not in toggle


def test_the_scrub_line_shows_the_real_timestamp_of_each_scan():
    """Counter and time are two spans: "{index}/{count}" and the
    scan's own timestamp in local time, the ISO value in the title."""
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "drawScrubFrame")
    assert 'el("scrub-counter").textContent = t("web.scrub_counter", { index, count });' in body
    assert "const iso = loaded ? DATA.scanned_at : null;" in body
    assert 'el("scrub-when").textContent = iso ? localTime(iso) : t("cell.unknown");' in body
    assert 'el("scrub-when").title = iso || "";' in body


def test_dragging_the_scrub_stops_play_and_jumps():
    src = INDEX_HTML.read_text(encoding="utf-8")
    handler = src[src.index('el("scrub").addEventListener') :][:300]
    assert "stopPlay();" in handler
    assert "SCRUB.index = Number(el(\"scrub\").value);" in handler
    assert "drawScrubFrame();" in handler


def test_the_scrub_markup_is_present_and_hidden_by_default():
    html = INDEX_HTML.read_text(encoding="utf-8")
    block = html[html.index('id="history-scrub"') : html.index("</div>", html.index('id="history-scrub"'))]
    assert "hidden" in block[: block.index(">")]
    assert 'type="range" id="scrub"' in block
    assert 'id="scrub-play"' in block and 'id="scrub-when"' in block


# --- the spectrum legend: once, under the panels --------------------------


def test_the_legend_is_drawn_once_after_the_panels_not_in_each():
    """NEGATIVE CONTROL 3: put `legend(panel)` back into renderPanel and this
    fails. Live and History draw through the same renderPanels, so both
    screens get the one legend."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "legend(" not in _function_body(src, "renderPanel")
    assert "renderLegend(DATA.spectrum.panels);" in _function_body(src, "renderPanels")
    assert "function legend(" not in src
    # the element sits right after the panels, before the band-filter row
    assert ('<div id="panels"></div>\n'
            '<!-- What the spectrum drawings\' marks mean - once, for all the panels, not\n'
            '     repeated under each. Filled while a scan is drawn (renderLegend). -->\n'
            '<ul id="legend" class="legend" hidden></ul>') in src
    assert src.index('id="legend"') < src.index('<div class="controls">')
    # history mode hides it with the other live-only parts and shows it with a scan
    assert '"legend"' in src[src.index("const LIVE_ONLY = [") : src.index("];", src.index("const LIVE_ONLY = ["))]
    assert '"panels", "legend", "table-title", "table", "vendor"' in _function_body(src, "openHistoryScan")


def test_the_live_page_has_one_legend_and_none_inside_a_panel():
    dom = _render_page_dom(path="/")
    assert dom.count('id="legend"') == 1
    assert '<ul id="legend" class="legend">' in dom  # shown: the mock scan drew panels
    legend_at = dom.index('id="legend"')
    for m in re.finditer(r'<section class="panel">', dom):
        section = dom[m.start() : dom.index("</section>", m.start())]
        assert 'class="legend"' not in section
    assert dom.index('id="panels"') < legend_at < dom.index('class="controls"')
    # each sentence is on the page at most once (outside the script that
    # carries the whole locale)
    markup = re.sub(r"<script>.*?</script>", "", dom[dom.index("<body") :], flags=re.S)
    for text in ("filled area with an outline", "dashed outline", "dashed stem with a ring"):
        assert markup.count(text) <= 1, text
    assert markup.count("filled area with an outline") == 1


def test_the_legends_overlap_and_stem_rows_follow_any_panel_not_each():
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', '<div id=\"legend\" hidden></div>');\n"
        "const el = (id) => document.getElementById(id);\n"
        "const SVG = 'http://www.w3.org/2000/svg';\n"
        "function t(key) { return key; }\n"
        "function items(panels) { renderLegend(panels); return [el('legend').hidden,"
        "  Array.from(el('legend').children).map((s) => s.textContent)]; }\n"
    )
    out = _eval_index_js(("renderLegend", "legendItem", "svgEl"), [
        "JSON.stringify(items([{ count: 2, bells: [{ overlap: 1 }], stems: [] }]))",
        "JSON.stringify(items([{ count: 2, bells: [{ overlap: 1 }], stems: [] },"
        "                      { count: 1, bells: [{ overlap: 2 }], stems: [] }]))",
        "JSON.stringify(items([{ count: 0, bells: [], stems: [] }, { count: 1, bells: [], stems: [{}] }]))",
        "JSON.stringify(items([{ count: 0, bells: [], stems: [] }]))",
    ], prelude=prelude)
    assert json.loads(out[0]) == [False, ["web.legend_bell"]]
    assert json.loads(out[1]) == [False, ["web.legend_bell", "web.legend_overlap"]]
    assert json.loads(out[2]) == [False, ["web.legend_bell", "web.legend_stem"]]
    assert json.loads(out[3]) == [True, []]


# --- history layout: selected block on top, list at the bottom
# --- (item 1, 2026-09-11) ---------------------------------------------------


def test_history_layout_order_is_selected_then_graphs_then_tables_then_list():
    """The DOM's own source order IS the render order (no CSS reordering
    anywhere in this page) - so this is a plain position comparison, not a
    rendered-DOM check. NEGATIVE CONTROL target: see this file's own
    report (move the list section back above #panels and this must fail)."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    selected = src.index('id="history-selected"')
    panels = src.index('id="panels"')
    table_title = src.index('id="table-title"')
    table = src.index('<table id="table">')
    vendor = src.index('<section id="vendor"')
    history_list = src.index('<section id="history"')
    assert selected < panels < table_title < table < vendor < history_list


def test_the_networks_table_has_a_title_matching_the_live_screens_own_term():
    """docs: reuse the term the live screen already uses for this table's
    rows ({total} networks, web.history_networks) - not an invented one."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'el("table-title").textContent = t("web.table_title");' in _function_body(src, "renderTable")
    assert _EN["web.table_title"] == "Networks"


# The history record state / list state, run for real in a headless browser. fetch()
# is stubbed to reject immediately - there is no server in this sandboxed
# page, and openSession/openRecord fire off drawScrubFrame()/openHistoryScan()
# without awaiting them, so the synchronous part of each function (the part
# these tests check) has already run by the time the expression below reads
# the DOM back. LIST_ROWS (the fold of every list table) is read
# out of the page, not restated here, so the "Show N more" test follows the
# page's own threshold.
_HISTORY_FUNCS = (
    "localTime", "openSession", "openRecord", "stopPlay", "drawScrubFrame", "openHistoryScan",
    "showHistoryRecordState", "showHistoryList", "bindHistoryCrumb", "setHistoryTitle",
    "setHistoryCrumbKind", "historyStatusWord", "_statusBadge", "_openCell", "_sessionRow",
    "_recordRow", "_historyHeading", "_sessionsTable", "_singlesTable", "renderRecordingsLive",
    "renderHistoryList", "fitTables", "_limitedTable", "_scrollable", "_cell", "_th", "_whenCell", "autoscanIntervalWords", "_folderIcon",
    "_noteCell", "recordCodeText", "formatListWords", "_groupEmpty", "_loadingSign",
    "hashNavigate", "hashClear", "historyHash",  # the record's address
    "showSessionPackage", "packageNote",  # the download of a whole session
    "showScrub", "hideDrawings", "clearPackageParts", "showPackageRemove",  # and what an opened package leaves behind
)


def _history_session_rows() -> int:
    m = re.search(r"const LIST_ROWS = (\d+);", INDEX_HTML.read_text(encoding="utf-8"))
    assert m, "LIST_ROWS not found in the page"
    return int(m.group(1))


def _history_prelude() -> str:
    return (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<div id=\"history-selected\" hidden>"
        "<p><a href=\"/history\" id=\"history-crumb-root\"></a><span id=\"history-crumb-sep\"> / </span>"
        "<span id=\"history-crumb-kind\"></span></p>"
        "<h2 id=\"history-selected-name\"></h2><a id=\"history-package\" hidden></a><button id=\"history-remove\" hidden></button><div id=\"history-remove-confirm\" hidden></div><p id=\"history-selected-subtitle\"></p>"
        "<p id=\"history-package-note\" hidden></p><p id=\"history-package-error\" hidden></p>"
        "<p id=\"history-open-error\" hidden></p>"
        "<p id=\"history-places\"></p><div id=\"history-notes\"></div><div id=\"history-skipped\"></div><div id=\"history-walk\" hidden></div>"
        "<div id=\"history-items\"></div><p id=\"history-frame-note\"></p>"
        "<div id=\"history-scrub\" hidden><button id=\"scrub-play\"></button><input type=\"range\" id=\"scrub\">"
        "<span id=\"scrub-counter\"></span><span id=\"scrub-when\"></span></div></div>"
        "<div id=\"panels\" hidden></div><div id=\"legend\" hidden></div><p id=\"unplaced\" hidden></p>"
        "<h2 id=\"table-title\" hidden></h2><div id=\"scan-age-note\" hidden></div><table id=\"table\" hidden></table><section id=\"vendor\" hidden></section>"
        "<section id=\"history\"><div id=\"history-body\" tabindex=\"-1\"></div>"
        "<div id=\"history-import\"></div><p id=\"history-recordings-live\" hidden></p></section>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
        "let DATA = null;\n"
        "let SCRUB = null;\n"
        "let scrubTimer = null;\n"
        "let historyOpenRef = null;\n"
        "const LOCALE = { lang: 'en' };\n"
        f"const LIST_ROWS = {_history_session_rows()};\n"
        "let historySessionsExpanded = false;\n"
        "function fetch() { return Promise.reject(new Error('no server in this sandbox')); }\n"
        "function session(n, extra) { return Object.assign({ session_id: 's' + n, broken: false, status: 'completed',"
        "  interval_minutes: 5, scan_count: 11, started_at: '2026-08-31T12:00:00+00:00', formats: ['json'] }, extra || {}); }\n"
        "function record(name, extra) { return Object.assign({ ref: 'manual:' + name, filename: name, broken: false,"
        "  scanned_at: '2026-08-31T12:00:00+00:00', network_count: 7 }, extra || {}); }\n"
    )


def _run_history(expr, extra=""):
    out = _eval_index_js(_HISTORY_FUNCS, [expr], prelude=_history_prelude() + extra)
    return json.loads(out[0])


def test_opening_a_session_switches_history_to_its_record_state():
    """The list section (tables and file box) goes; the heading says
    "History / Auto-scan sessions", the start in local time as the title,
    then interval, count and state on one line; the player is shown with a
    counter of settled width."""
    extra = (
        "(async () => {"
        "  await openSession(session(1, { status: 'stopped' }));"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({"
        "    listHidden: el('history').hidden,"
        "    selectedHidden: el('history-selected').hidden,"
        "    crumb: el('history-crumb-kind').textContent,"
        "    crumbShown: !el('history-crumb-kind').hidden && !el('history-crumb-sep').hidden,"
        "    title: el('history-selected-name').textContent,"
        "    titleIso: el('history-selected-name').title,"
        "    subtitle: el('history-selected-subtitle').textContent,"
        "    scrubHidden: el('history-scrub').hidden,"
        "    counterWidth: el('scrub-counter').style.minWidth,"
        "    max: el('scrub').max,"
        "  })]);"
        "})();\n"
    )
    result = _run_history("0", extra=extra)
    assert result["listHidden"] is True and result["selectedHidden"] is False
    assert result["crumb"] == "web.history_sessions_title" and result["crumbShown"] is True
    assert result["title"] == _shown_at("2026-08-31T12:00:00+00:00")  # local time, not the directory name
    assert result["titleIso"] == "2026-08-31T12:00:00+00:00"
    assert result["subtitle"] == ('web.history_session_subtitle {"interval":"web.autoscan_interval_option '
                                  '{\\"minutes\\":5}","scans":"web.count_scans {\\"count\\":11}",'
                                  '"status":"web.history_status_stopped"}')
    assert result["scrubHidden"] is False
    assert result["counterWidth"] == "5ch"  # "11/11": 2 * 2 digits + 1 (no spaces round the slash)
    assert result["max"] == "11"


def test_opening_a_single_scan_titles_it_by_its_scan_time_and_names_its_source():
    extra = (
        "(async () => {"
        "  await openRecord('manual:x.json', record('x.json', { source: 'web.rescan' }));"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({"
        "    crumb: el('history-crumb-kind').textContent,"
        "    title: el('history-selected-name').textContent,"
        "    scrubHidden: el('history-scrub').hidden,"
        "    listHidden: el('history').hidden,"
        "  })]);"
        "})();\n"
    )
    result = _run_history("0", extra=extra)
    assert result["crumb"] == "web.history_singles_title"
    assert result["title"] == _shown_at("2026-08-31T12:00:00+00:00")
    assert result["scrubHidden"] is True and result["listHidden"] is True


def test_a_view_once_upload_has_the_bare_history_crumb():
    """No row anywhere lists it, so the crumb is "History" alone; the
    subtitle comes from the scan once it has loaded (it does not here, so
    the title stays unknown rather than borrowing an earlier scan's)."""
    result = _run_history(
        "(function() {"
        "  DATA = { scanned_at: '2026-01-01T00:00:00+00:00', networks: [1, 2, 3] };"
        "  openRecord('upload:9f2c1a3b', null);"
        "  return JSON.stringify({"
        "    crumbHidden: el('history-crumb-kind').hidden && el('history-crumb-sep').hidden,"
        "    title: el('history-selected-name').textContent,"
        "  });"
        "})()"
    )
    assert result["crumbHidden"] is True
    assert result["title"] == "cell.unknown"


def test_a_single_scan_with_no_networks_says_zero_networks_not_unknown():
    """0 is a count: the line says "0 networks". cell.unknown is only for a
    record that could not be loaded at all (no list row, and the scan itself
    failed to load). NEGATIVE CONTROL: map 0 to unknown (`!count` in place
    of `count === null`) and the first assertion fails. Read after the
    awaits, since the line is filled once the scan has (not) loaded."""
    extra = (
        "(async () => {"
        "  await openRecord('manual:z.json', record('z.json', { source: 'web.rescan', network_count: 0 }));"
        "  const zero = el('history-selected-subtitle').textContent;"
        "  await openRecord('upload:abc', null);"
        "  const unknown = el('history-selected-subtitle').textContent;"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({ zero, unknown })]);"
        "})();\n"
    )
    result = _run_history("0", extra=extra)
    assert result["zero"] == ('web.history_record_subtitle {"source":"web.rescan",'
                              '"networks":"web.count_networks {\\"count\\":0}"}')
    assert result["unknown"] == 'web.history_upload_subtitle {"networks":"cell.unknown"}'


def test_the_history_crumb_brings_the_list_back_and_focus_to_the_open_button():
    """The record state hides the file box with the list; clicking
    "History" restores the list and puts focus on the very Open button that
    opened the record."""
    extra = (
        "(async () => {"
        "  bindHistoryCrumb();"
        "  renderHistoryList({ sessions: [session(1), session(2)], manual: [record('m.json')], imported: [], saved_to: '~/x/' });"
        "  const open = el('history-body').querySelector('button[data-ref=\"local:s2\"]');"
        "  open.click();"
        "  const opening = { text: open.textContent, disabled: open.disabled, listHidden: el('history').hidden };"
        "  await new Promise((r) => setTimeout(r, 50));"
        "  const during = { listHidden: el('history').hidden, importHidden: el('history-import').closest('section').hidden,"
        "    text: open.textContent, disabled: open.disabled };"
        "  el('history-crumb-root').click();"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({"
        "    opening, during,"
        "    listHidden: el('history').hidden,"
        "    selectedHidden: el('history-selected').hidden,"
        "    focusRef: document.activeElement && document.activeElement.dataset.ref,"
        "    panelsHidden: el('panels').hidden && el('legend').hidden && el('table').hidden,"
        "  })]);"
        "})();\n"
    )
    result = _run_history("0", extra=extra)
    # while the record loads the list stays, its button says so and is off; then it is "Open" again
    assert result["opening"] == {"text": "web.opening", "disabled": True, "listHidden": False}
    assert result["during"] == {"listHidden": True, "importHidden": True, "text": "web.open", "disabled": False}
    assert result["listHidden"] is False and result["selectedHidden"] is True
    assert result["focusRef"] == "local:s2"
    assert result["panelsHidden"] is True


def test_the_history_crumb_falls_back_to_the_sessions_heading_when_the_row_is_folded():
    rows = _history_session_rows()
    extra = (
        "(async () => {"
        "  bindHistoryCrumb();"
        f"  const sessions = []; for (let i = 1; i <= {rows + 1}; i++) sessions.push(session(i));"
        "  renderHistoryList({ sessions, manual: [], imported: [], saved_to: null });"
        f"  await openSession(sessions[{rows}]);"  # the folded one, not on screen
        "  el('history-crumb-root').click();"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({ focusId: document.activeElement && document.activeElement.id })]);"
        "})();\n"
    )
    result = _run_history("0", extra=extra)
    assert result["focusId"] == "history-sessions-title"


def test_show_more_reveals_the_folded_sessions_and_moves_focus_to_the_first_of_them():
    """The sessions table shows LIST_ROWS rows and a "Show N
    more" button; the click adds the rest, removes the button and focuses
    the first revealed row's Open. NEGATIVE CONTROL 1: threshold 12 -> 13 in
    the page and the first assertion fails."""
    rows = _history_session_rows()
    result = _run_history(
        "(function() {"
        f"  const sessions = []; for (let i = 1; i <= {rows + 1}; i++) sessions.push(session(i));"
        "  renderHistoryList({ sessions, manual: [], imported: [], saved_to: null });"
        "  const table = el('history-sessions-table');"
        "  const more = el('history-sessions-more');"
        "  const before = { rows: table.tBodies[0].rows.length, more: more ? more.textContent : null };"
        "  more.click();"
        "  return JSON.stringify({"
        "    before,"
        "    rows: table.tBodies[0].rows.length,"
        "    moreGone: el('history-sessions-more') === null,"
        "    focusRef: document.activeElement && document.activeElement.dataset.ref,"
        "  });"
        "})()"
    )
    assert result["before"] == {"rows": 12, "more": 'web.list_show_more {"count":1}'}
    assert result["rows"] == 13
    assert result["moreGone"] is True
    assert result["focusRef"] == "local:s13"


def test_single_scans_never_get_a_show_more_button():
    rows = _history_session_rows()
    result = _run_history(
        "(function() {"
        f"  const manual = []; for (let i = 1; i <= {rows + 3}; i++) manual.push(record('m' + i + '.json'));"
        "  renderHistoryList({ sessions: [], manual, imported: [], saved_to: null });"
        "  return JSON.stringify({ singles: el('history-singles-table').tBodies[0].rows.length, more: el('history-sessions-more') === null });"
        "})()"
    )
    assert result == {"singles": rows + 3, "more": True}


def test_a_session_with_no_scans_has_its_open_disabled():
    result = _run_history(
        "(function() {"
        "  renderHistoryList({ sessions: [session(1, { scan_count: 0 }), session(2)], manual: [], imported: [], saved_to: null });"
        "  const buttons = Array.from(el('history-body').querySelectorAll('button[data-ref]'));"
        "  return JSON.stringify(buttons.map((b) => [b.dataset.ref, b.disabled]));"
        "})()"
    )
    assert result == [["local:s1", True], ["local:s2", False]]


def test_session_rows_show_the_start_in_local_time_and_keep_the_directory_name_in_the_title():
    """NEGATIVE CONTROL 2: Started is localTime(started_at) - put
    session_id there and this fails. The ISO value is the cell's title, the
    directory name the row's; a broken row keeps the name as its text."""
    result = _run_history(
        "(function() {"
        "  const good = _sessionRow(session(1, { session_id: '2026-08-31_14-00-00_5min', status: 'interrupted' }));"
        "  const bad = _sessionRow({ session_id: 'orphan', broken: true, code: 'record_missing' });"
        "  return JSON.stringify({"
        "    started: good.cells[0].textContent, startedTitle: good.cells[0].title, rowTitle: good.title,"
        "    every: good.cells[1].textContent, badge: [good.cells[2].firstChild.className, good.cells[2].textContent],"
        "    scans: good.cells[3].textContent, open: good.cells[4].firstChild.tagName,"
        "    bad: [bad.className, bad.title, [...bad.cells].map((c) => c.textContent), bad.cells.length,"
        "          bad.cells[0].firstChild.className, bad.cells[2].firstChild.className],"
        "  });"
        "})()"
    )
    assert result["started"] == _shown_at("2026-08-31T12:00:00+00:00")
    assert result["startedTitle"] == "2026-08-31T12:00:00+00:00"
    assert result["rowTitle"] == "2026-08-31_14-00-00_5min"
    assert result["every"] == 'web.autoscan_interval_option {"minutes":5}'
    assert result["badge"] == ["status-badge status-interrupted", "web.history_status_interrupted"]
    assert result["scans"] == 'web.count_scans {"count":11}'
    assert result["open"] == "BUTTON"
    assert result["bad"] == ["broken", "orphan",
                             ["web.record_missing", "", "web.history_status_unreadable", "", ""], 5,
                             "record-note", "status-badge status-unreadable"]


def test_a_session_without_json_has_open_disabled_and_says_what_it_was_saved_as():
    """The viewer plays scan_NN.json and nothing else. A session
    whose meta lists no json keeps its facts, gets no Open and a line under
    its start naming the formats it does have (Intl.ListFormat joins two).
    NEGATIVE CONTROL 3: drop the formats check from _sessionRow and the
    disabled assertion fails."""
    result = _run_history(
        "(function() {"
        "  const csv = _sessionRow(session(1, { formats: ['csv'] }));"
        "  const both = _sessionRow(session(2, { formats: ['csv', 'anon-json'] }));"
        "  const fine = _sessionRow(session(3, { formats: ['json', 'csv'] }));"
        "  const look = (tr) => ({ disabled: tr.querySelector('button').disabled,"
        "    note: (tr.querySelector('.no-json-note') || {}).textContent || null });"
        "  return JSON.stringify({ csv: look(csv), both: look(both), fine: look(fine) });"
        "})()"
    )
    assert result["csv"] == {"disabled": True, "note": 'web.history_no_json_note {"formats":"csv"}'}
    assert result["both"] == {"disabled": True, "note": 'web.history_no_json_note {"formats":"csv and anon-json"}'}
    assert result["fine"] == {"disabled": False, "note": None}


def test_the_page_names_every_record_code_the_server_can_send():
    from glimta.core.record_codes import RECORD_CODES

    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "recordCodeText")
    for code in RECORD_CODES:
        assert f'case "{code}": return t("web.record_{code[len("record_"):]}");' in body, code
    assert 'default: return t("web.record_unknown");' in body
    # the four listings all word a broken row through it
    for fn in ("_sessionRow", "_recordRow", "_snapshotAreaRow", "renderWalktestList"):
        assert "_noteCell(recordCodeText(" in _function_body(src, fn), fn
    # and no sentence carries a path, an errno, an exception text or "here"
    for key, text in _EN.items():
        if key.startswith("web.record_"):
            for needle in ("/", "Errno", "\\", "Error(", " here"):
                assert needle not in text, (key, needle)


def test_single_scans_merge_manual_and_imported_newest_first_with_their_source():
    result = _run_history(
        "(function() {"
        "  renderHistoryList({ sessions: [],"
        "    manual: [record('a.json', { scanned_at: '2026-08-31T10:00:00+00:00' })],"
        "    imported: [record('b.json', { ref: 'imported:b.json', scanned_at: '2026-08-31T11:00:00+00:00' }),"
        "               record('c.json', { ref: 'imported:c.json', broken: true, code: 'record_not_json', scanned_at: undefined })],"
        "    saved_to: '~/.local/share/glimta/scans/' });"
        "  const rows = Array.from(el('history-singles-table').tBodies[0].rows);"
        "  return JSON.stringify({"
        "    rows: rows.map((r) => [r.cells[0].textContent, r.cells[1].textContent, r.title]),"
        "    live: el('history-recordings-live').textContent, liveHidden: el('history-recordings-live').hidden,"
        "    folder: el('history-recordings-live').querySelector('svg.folder') !== null,"
        "  });"
        "})()"
    )
    assert result["rows"] == [
        [_shown_at("2026-08-31T11:00:00+00:00"), "web.history_source_imported", "b.json"],
        [_shown_at("2026-08-31T10:00:00+00:00"), "web.rescan", "a.json"],
        ["web.record_not_json", "", "c.json"],
    ]
    assert result["live"] == 'web.history_recordings_live {"path":"~/.local/share/glimta/scans/"}'
    assert result["liveHidden"] is False and result["folder"] is True


# The list's layout, with the page's own stylesheet and texts: the file box
# beside the two tables while there is room, under them when there is not.
_HISTORY_LAYOUT_WIDTHS = (1400, 1100, 950, 800, 600)


def _history_layout_prelude(lang: str = "en") -> str:
    src = INDEX_HTML.read_text(encoding="utf-8")
    style = src[src.index("<style>") : src.index("</style>") + len("</style>")]
    start = src.index('<section id="history"')
    section = src[start : src.index("</section>", start) + len("</section>")]
    section = section.replace('<section id="history" hidden>', '<section id="history">', 1)
    assert section != src[start:], "the history section did not lose its hidden attribute"
    return (
        "document.head.insertAdjacentHTML('beforeend', " + json.dumps(style) + ");\n"
        "document.body.insertAdjacentHTML('beforeend', " + json.dumps(section) + ");\n"
        "const el = (id) => document.getElementById(id);\n"
        "const MESSAGES = " + json.dumps(_messages(lang)) + ";\nconst LOCALE = { lang: " + json.dumps(lang) + " };\n"
        "let DATA = null, SCRUB = null, scrubTimer = null, historyOpenRef = null;\n"
        "const LIST_ROWS = 12; let historySessionsExpanded = true;\n"
        "function fetch() { return Promise.reject(new Error('no server in this sandbox')); }\n"
        "el('import-label').textContent = t('web.import_label');"
        " el('import-choose').append(_folderIcon(), t('web.import_choose'));"
        " el('import-add').textContent = t('web.import_add'); el('import-view').textContent = t('web.import_view');"
        " el('import-note').textContent = t('web.import_note');\n"
        # the widest rows the page can produce: a sub-minute interval, the
        # longest state word, a two-digit count, every row shown
        "const sessions = []; for (let i = 1; i <= 14; i++) sessions.push({ session_id: '2026-08-31_14-00-00_30sec-' + i,"
        " broken: false, status: ['interrupted', 'completed', 'aborted', 'stopped', 'running'][i % 5],"
        " interval_minutes: 0.5, scan_count: 24, started_at: '2026-08-31T12:00:00+00:00' });\n"
        "sessions.push({ session_id: 'orphan-2026-08-31_14-00-00_30sec', broken: true, reason: 'schema_version 7, this build reads 1' });\n"
        "renderHistoryList({ sessions,"
        " manual: [{ ref: 'manual:a.json', filename: 'a.json', broken: false, scanned_at: '2026-08-31T12:00:00+00:00', network_count: 99 }],"
        " imported: [{ ref: 'imported:b.json', filename: 'b.json', broken: false, scanned_at: '2026-08-31T11:00:00+00:00', network_count: 7 }],"
        " saved_to: '~/.local/share/glimta/scans/' });\n"
        "const rect = (n) => { const r = n.getBoundingClientRect(); return { left: r.left, top: r.top, right: r.right, bottom: r.bottom }; };\n"
    )


def _history_layout(width: int, lang: str = "en") -> dict:
    out = _eval_index_js(
        _HISTORY_FUNCS + ("t", "fmt"),
        ["JSON.stringify({"
         "  side: rect(el('history-side')), body: rect(el('history-body')),"
         "  tables: Array.from(el('history-body').querySelectorAll('table')).map(rect),"
         "  boxes: Array.from(el('history-body').querySelectorAll('.table-scroll')).map(rect),"
         "  innerWidth: window.innerWidth })"],
        prelude=_history_layout_prelude(lang), args=[f"--window-size={width},900"],
    )
    return json.loads(out[0])


def _intersects(a: dict, b: dict) -> bool:
    return not (a["right"] <= b["left"] or b["right"] <= a["left"]
                or a["bottom"] <= b["top"] or b["bottom"] <= a["top"])


@pytest.mark.parametrize("width, lang", _with_german(_HISTORY_LAYOUT_WIDTHS))
def test_the_file_box_never_overlaps_the_tables_and_drops_under_them_when_narrow(width, lang):
    """Reported on the real machine: at a middling width the box sat over
    the Scans/Open columns - two columns kept side by side while the nowrap
    table ran under the box. Now the break comes from the content (a flex
    row whose list basis is the sessions table's minimum), and each table
    scrolls in its own box. NEGATIVE CONTROL: `flex-wrap: nowrap` on
    .history-grid and this fails at 600."""
    layout = _history_layout(width, lang)
    # The viewport is the window minus whatever frame the platform draws
    # (0 on Linux, 26 px for headless Edge on Windows): the layout is checked
    # against the width the page really has, which is never wider than asked.
    assert layout["innerWidth"] <= width and layout["body"]["right"] <= layout["innerWidth"]
    assert len(layout["tables"]) == 2 and len(layout["boxes"]) == 2
    for table in layout["tables"]:
        assert not _intersects(layout["side"], table), (width, layout)
    for box in layout["boxes"]:
        assert box["right"] <= layout["body"]["right"] + 0.5, (width, layout)
    if width == 600:
        lowest = max(t["bottom"] for t in layout["tables"])
        assert layout["side"]["top"] > lowest, (width, layout)
    if width == 1400:
        assert layout["side"]["left"] > max(t["right"] for t in layout["tables"]), (width, layout)


def test_a_history_load_error_never_lands_in_the_hidden_list():
    """openHistoryScan reports into the record heading's own error line, not
    into #history-body, which is hidden while a record is open."""
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "openHistoryScan")
    assert "history-body" not in body
    assert 'const error = el("history-open-error");' in body
    assert "return false;" in body and "return true;" in body


# --- import / open-file UI ------------------------------------------


def test_import_uses_the_browser_file_picker_not_a_server_path():
    html = INDEX_HTML.read_text(encoding="utf-8")
    block = html[html.index('id="history-import"') : html.index("</div>", html.index('id="history-import"'))]
    assert '<input type="file" id="import-file"' in block
    assert 'id="import-add"' in block and 'id="import-view"' in block
    # no free-text path input anywhere in the import UI
    assert 'type="text"' not in block
    body = _function_body(html, "doImport")
    assert "el(\"import-file\").files[0]" in body
    assert "body: file," in body  # the CONTENTS are sent, as they are, never a path


def test_import_posts_to_the_right_endpoint_with_the_mode():
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "doImport")
    assert '"/api/history/import" + query' in body
    assert 'mode === "view" ? "?mode=view" : "?mode=import"' in body
    assert '"POST"' in body


def test_both_import_buttons_start_disabled_and_track_the_file_field():
    """With no file chosen a click on either button did nothing, silently.
    They ship disabled and are re-synced from the file input's change event
    and whenever the field is cleared in code."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    block = html[html.index('id="history-import"') : html.index("</div>", html.index('id="history-import"'))]
    assert re.search(r'<button id="import-add"[^>]*\bdisabled\b', block)
    assert re.search(r'<button id="import-view"[^>]*\bdisabled\b', block)
    sync = _function_body(html, "syncImportButtons")
    assert "el(\"import-file\").files.length > 0" in sync
    assert 'el("import-add").disabled = !chosen;' in sync
    assert 'el("import-view").disabled = !chosen;' in sync
    assert 'el("import-file").addEventListener("change", syncImportButtons);' in html
    # a successful import clears the field in code, which does not fire change
    assert "el(\"import-file\").value = \"\";\n    syncImportButtons();" in _function_body(html, "doImport")


def test_the_import_buttons_render_disabled_on_a_fresh_history_page():
    dom = _render_page_dom(path="/history")
    block = dom[dom.index('id="history-import"') : dom.index("</div>", dom.index('id="history-import"'))]
    assert re.search(r'id="import-add"[^>]*\bdisabled\b', block)
    assert re.search(r'id="import-view"[^>]*\bdisabled\b', block)


def test_import_shows_the_servers_rejection_reason():
    """CSV, anon-json (share-only), wrong schema version, corrupt - the server
    states why, and the page shows that reason, not a bare 'rejected'."""
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "doImport")
    assert "data.reason" in body
    assert 'el("import-error")' in body
    assert "el(\"import-error\").hidden = false;" in body


def test_import_add_reloads_the_list_view_only_does_not():
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "doImport")
    assert 'if (mode === "import") loadHistoryList();' in body
    assert "openRecord(data.ref, null);" in body


def test_opening_a_file_stops_session_playback_even_when_the_import_is_rejected():
    """openRecord() calls stopPlay() on the success path; a rejected import
    used to return before that, leaving the scrub advancing behind the error
    message. doImport() now stops playback up front, before the request, so
    both outcomes end it."""
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "doImport")
    assert "stopPlay();" in body
    assert body.index("stopPlay();") < body.index("try {")
    assert body.index("stopPlay();") < body.index("if (!response.ok)")


def test_the_import_rejection_messages_are_the_ones_the_page_would_show(client):
    """Belt and braces: the server-side reasons the frontend surfaces."""
    csv = client.post("/api/history/import", content=b"a,b\n1,2")
    assert csv.status_code == 400 and csv.json()["reason"] == _EN["api.import_not_json"]
    from glimta.core.anonymise import anonymise
    from glimta.core.models import Network
    payload, _ = anonymise([Network(bssid="aa:bb:cc:dd:ee:ff")], source="iw:x")
    anon = client.post("/api/history/import", content=json.dumps(payload).encode())
    assert anon.status_code == 400 and "anonymised" in anon.json()["reason"].lower()


def test_a_rejected_import_states_its_reason_in_the_pages_language(client, tmp_path, monkeypatch):
    """The five reasons were English prose typed at the raise
    site and stayed English on a page in any other language. They now come
    out of the locale through the handler, placeholders filled - the same
    path the `error` sentence beside them always took."""
    from glimta import i18n
    from synthetic_locale import faithful_copy, synthetic_locale

    messages = faithful_copy()
    messages["api.import_not_a_scan"] = "SV-NOT-A-SCAN {problems}"
    messages["api.import_anonymised"] = "SV-ANON version {payload_version}"
    synthetic_locale(tmp_path, monkeypatch, "sv", messages)
    monkeypatch.setattr(i18n, "_current", i18n.Translator("sv"))

    other = client.post("/api/history/import", content=b"[1, 2]")
    assert other.status_code == 400 and other.json()["reason"].startswith("SV-NOT-A-SCAN")
    from glimta.core.anonymise import anonymise
    from glimta.core.models import Network
    payload, _ = anonymise([Network(bssid="aa:bb:cc:dd:ee:ff")], source="iw:x")
    anon = client.post("/api/history/import", content=json.dumps(payload).encode())
    assert anon.json()["reason"] == f"SV-ANON version {payload['payload_version']}"
    # the generic sentence beside it comes from the same locale (copied English here)
    assert anon.json()["error"] == messages["api.import_rejected"]


def test_a_rejected_import_is_answered_identically_in_both_modes(client):
    """Acceptance testing reported that a rejected 'View once' wiped the
    session list while a rejected Import did not. The two modes
    share one server rejection - same status, same body - so the page, which
    branches only on `!response.ok`, has nothing to react to differently."""
    csv = b"ssid,bssid\nbvj,04:d9:f5:a5:cb:88"
    add = client.post("/api/history/import", params={"mode": "import"}, content=csv)
    view = client.post("/api/history/import", params={"mode": "view"}, content=csv)
    assert add.status_code == view.status_code == 400
    assert add.json() == view.json()
    assert "reason" in view.json()


def test_a_rejected_import_returns_before_it_opens_a_ref():
    """The page-side half of the same report. `doImport` handles a rejection in
    one branch for both buttons: it shows the server's reason in #import-error
    and returns - before openRecord(), and without ever writing #history-body
    (which is where the session list lives). A regression that let the function
    fall through to openRecord(undefined) would 404 and replace the list with
    'No saved scan matches that reference.', which is the reported symptom."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "doImport")
    guard = body.index("if (!response.ok)")
    early_return = body.index("return;", guard)
    assert guard < early_return < body.index("openRecord(")
    reject_branch = body[guard:early_return]
    assert "data.reason" in reject_branch and 'el("import-error").hidden = false;' in reject_branch
    assert "openRecord" not in reject_branch and "history-body" not in reject_branch
    # both buttons reach that branch through the one function
    assert 'el("import-add").addEventListener("click", () => doImport("import"));' in src
    assert 'el("import-view").addEventListener("click", () => doImport("view"));' in src


# --- /history empty state -------------------------------------------


def test_history_empty_state_is_rendered_not_an_error():
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "renderHistoryList")
    assert "total === 0" in body
    assert 't("web.history_empty")' in body
    assert 'className = "empty"' in body


def test_history_empty_state_in_a_browser_with_no_scans_directory():
    """A fresh machine: no scans dir. /api/history is not an error and the
    page says there is nothing yet."""
    dom = _render_page_dom(path="/history")
    body = dom[dom.index('id="history-body"') : dom.index("</section>", dom.index('id="history-body"'))]
    assert "No recordings yet" in body
    # no error box shown
    err = dom[dom.index('id="error"') : dom.index(">", dom.index('id="error"')) + 1]
    assert "hidden" in err


def test_history_endpoint_is_fine_with_no_scans_directory(client, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "nothing-here"))
    if sys.platform == "win32":   # the records folder that mirrors <data home>/glimta (glimta/core/dirs.py)
        monkeypatch.setenv("GLIMTA_RECORDS_DIR", str(tmp_path / "nothing-here" / "glimta"))
    # a folder as the page shows it: "/" at the end, "\" on Windows (dirs.display_dir)
    end = "\\" if sys.platform == "win32" else "/"
    body = client.get("/api/history").json()
    assert body == {"sessions": [], "manual": [], "imported": [], "packages": [],
                    "saved_to": f"{tmp_path / 'nothing-here' / 'glimta' / 'scans'}{end}"}


# --- browser-tab close warning + status on return -------------------


def test_a_running_autoscan_warns_that_closing_the_tab_wont_stop_it():
    """A browser tab cannot prompt on close, so while auto-scan runs the page
    says plainly that closing it does not stop the scan."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'id="autoscan-tab-warning"' in src
    render = _function_body(src, "renderAutoscan")
    assert 't("web.autoscan_tab_warning")' in render
    assert 'el("autoscan-tab-warning").hidden = false;' in render  # shown while running
    assert 'el("autoscan-tab-warning").hidden = true;' in render   # cleared when idle
    warn = _EN["web.autoscan_tab_warning"].lower()
    assert "not stop" in warn and "server keeps running" in warn


def test_autoscan_panel_warns_against_moving_the_device():
    """Auto-scan is a fixed-point time series, so the panel
    says plainly not to move the device or change its surroundings while a
    session runs. No hidden of its own - #autoscan-running already carries
    the visibility this text needs, and on a fresh page load (nothing
    running yet) that block is hidden, so the text exists but is not shown
    to the user."""
    dom = _render_page_dom()
    block = dom[dom.index('id="autoscan-running"') : dom.index(">", dom.index('id="autoscan-running"')) + 1]
    assert "hidden" in block  # not visible: no session is running yet

    running = dom[dom.index('id="autoscan-running"') : dom.index("</div>", dom.index('id="autoscan-running"'))]
    assert _EN["web.autoscan_stay_put_warning"] in running


def test_the_close_warning_wording_follows_who_owns_the_server():
    """The default line ("the server keeps running") is right for a browser tab
    and for a desktop window attached to a server it did not start, but wrong
    for a desktop window that owns its server - there, closing it stops the
    scan. The desktop marks the URL owns=server / owns=external; a build from
    before the mark leaves it absent and the wording stays non-committal."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'CLOSING_STOPS_THE_SCAN = _closeMark.get("owns") === "server";' in src
    assert 'CLOSING_EFFECT_UNKNOWN = IN_DESKTOP_WINDOW && !_closeMark.has("owns");' in src
    render = _function_body(src, "renderAutoscan")
    assert "CLOSING_STOPS_THE_SCAN" in render
    assert 't("web.autoscan_close_stops")' in render
    assert 't("web.autoscan_close_unknown")' in render
    assert 't("web.autoscan_tab_warning")' in render
    stops = _EN["web.autoscan_close_stops"].lower()
    assert "stop" in stops and "window" in stops
    assert "keeps running" not in stops  # the owned line must not claim the opposite
    unknown = _EN["web.autoscan_close_unknown"].lower()
    assert "stop" in unknown  # says how to end it for certain


def test_the_tab_title_carries_the_count_while_running():
    render = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "renderAutoscan")
    assert 'document.title = t("web.autoscan_tab_title", { done: session.scan_count, total: session.planned_max });' in render
    assert 'document.title = "Glimta";' in render  # restored when idle


# --- offering the permanent scan authorisation once, at Start --------------
#
# The offer used to be a window.confirm() call. A user testing on real
# hardware objected: a security decision should not arrive through the
# channel people are trained to click through, glimta-desktop's WebKitGTK
# view had never been checked against confirm() at all, and it was the one
# place on the page that fell through to generic browser chrome instead of
# being drawn by the page itself. It is now an inline block inside the
# auto-scan panel, opened and closed by ordinary DOM state - never
# confirm()/alert()/prompt().


def test_no_browser_dialog_is_used_anywhere_on_the_page():
    """A standing guard, not just a check on the offer: confirm()/alert()/
    prompt() must never come back here, for THIS flow or a future one.

    Searches only the <script> content, not the whole file - the HTML
    comment introducing the inline offer block below names confirm() and
    alert() in prose (explaining what the block deliberately is NOT), and a
    whole-file substring check would trip over its own explanation."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    script = src[src.index("<script>") + len("<script>") : src.rindex("</script>")]
    for name in ("confirm(", "alert(", "prompt("):
        assert name not in script


def test_the_footer_link_visibility_matches_the_real_authorisation_state():
    """A real page load against a real server: the footer link's hidden
    state must agree with whatever is_authorised() itself says RIGHT NOW on
    this machine - checked live, never assumed. The development machine is
    also used for its own real-hardware acceptance testing (docs/donanim-
    testi.md 4d) and may carry an actual grant left over from that, so a
    fixed "not granted" baseline would be wrong exactly when someone had
    just finished proving the feature works."""
    from glimta.core import authorize

    granted = authorize.is_authorised()
    dom = _render_page_dom()
    def tag(element_id):
        return dom[
            dom.index(f'id="{element_id}"')
            - len("<button ") :
            dom.index(">", dom.index(f'id="{element_id}"')) + 1
        ]

    assert ("hidden" in tag("footer-authorize-revoke")) == (granted is not True)
    # The page is served by a --mock server, whose scans ask for nothing:
    # there is no grant to offer there, whatever polkit says.
    assert "hidden" in tag("footer-authorize-grant")


def test_the_offer_block_is_a_real_hidden_button_group_in_a_browser():
    """The inline block exists and is hidden on page load REGARDLESS of the
    live authorisation state - only pressing Start ever opens it (see
    maybeOfferAuthorize's own tests), and a page load never calls it. Both
    controls inside are real <button> elements - keyboard-reachable and
    activatable the same way every other control on this page already is,
    with no special handling needed to make them so."""
    dom = _render_page_dom()
    tag = dom[
        dom.index('id="autoscan-authorize-offer"')
        - len("<div ") :
        dom.index(">", dom.index('id="autoscan-authorize-offer"')) + 1
    ]
    assert "hidden" in tag
    assert '<button id="autoscan-authorize-grant"' in dom
    assert '<button id="autoscan-authorize-skip"' in dom


def _autoscan_offer_binding(src: str) -> str:
    """The `bindAuthorizeOffer({...})` call that wires auto-scan's own offer
    - a refactor moved the element ids and the Start-button
    disable/enable out of the shared function into this one binding."""
    start = src.index("const maybeOfferAutoscanAuthorize = bindAuthorizeOffer({")
    return src[start : src.index("});", start) + 3]


def test_the_offer_shows_only_for_a_confirmed_not_granted():
    """Text-level check of bindAuthorizeOffer's gate: strict === false, so
    neither a confirmed grant NOR "cannot tell" (null - pkcheck missing,
    /proc unreadable, one of its own error exits) opens the offer. Only a
    definite "not granted" does - and for auto-scan the block it opens is
    still #autoscan-authorize-offer."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    offer = _function_body(src, "bindAuthorizeOffer")
    assert "if (maybeOffer.declined) return true;" in offer
    assert "if (grantWorthOffering(status)) {" in offer
    rule = _function_body(src, "grantWorthOffering")
    assert "return status.active === false;" in rule
    assert 'status.active === false;' in rule.rsplit("return status.authorisation", 1)[-1]
    assert "confirm(" not in offer
    assert "alert(" not in offer
    assert 'offer: "autoscan-authorize-offer",' in _autoscan_offer_binding(src)


def test_an_unknown_status_starts_the_session_without_claiming_anything():
    """The decision for status.active === null: say nothing and start, the
    same as a confirmed grant - Glimta does not know there is a problem, so
    it does not act as though there is one. Pinned down as its own case so
    a future edit cannot quietly widen the offer's condition to "anything
    but true" (which would show it for null too)."""
    offer = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "bindAuthorizeOffer")
    assert "return true;" in offer.rsplit("if (grantWorthOffering(status)) {", 1)[-1]


def test_the_offer_is_non_blocking_and_disables_start_while_open():
    """No confirm() to freeze the page - the offer is DOM state, and Start
    is disabled only for as long as the offer is open, not the whole page:
    auto-scan's binding disables it in onOpen and hands it back to
    renderScanControls in onClose (enabled iff a card is picked, not
    unconditionally), and both Grant and Skip close() before doing anything
    else."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    binding = _autoscan_offer_binding(src)
    assert 'onOpen: () => { el("autoscan-start").disabled = true; },' in binding
    assert "onClose: renderScanControls," in binding
    assert 'el("autoscan-start").disabled = needPick' in _function_body(src, "renderScanControls")
    grant = _arrow_listener_body(src, 'el(grant).addEventListener("click", async () => {')
    skip = _arrow_listener_body(src, 'el(skip).addEventListener("click", () => {')
    assert "close();" in grant
    assert "close();" in skip


def test_the_grant_button_authorises_then_starts():
    src = INDEX_HTML.read_text(encoding="utf-8")
    grant = _arrow_listener_body(src, 'el(grant).addEventListener("click", async () => {')
    # Only once the grant went through: a failed one says why.
    assert 'if (await authorizeCommand("grant", error)) proceed();' in grant
    assert "proceed: startAutoscan," in _autoscan_offer_binding(src)


def test_the_skip_button_declines_for_this_page_load_then_starts():
    """Declining here is exactly the old confirm()-cancel path's replacement:
    an in-memory flag, the same "starts normally anyway" behaviour. The
    flag is the binding's own (maybeOffer.declined), not a page-wide one."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    skip = _arrow_listener_body(src, 'el(skip).addEventListener("click", () => {')
    assert "maybeOffer.declined = true;" in skip
    assert "proceed();" in skip
    assert 'skip: "autoscan-authorize-skip",' in _autoscan_offer_binding(src)


def test_declining_does_not_persist_beyond_the_page_load():
    """maybeOffer.declined is a plain JS property, not localStorage/
    sessionStorage/a cookie - a fresh page load always gets to ask again.
    And there is no page-wide flag any more for a Skip to leak through."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "maybeOffer.declined = false;" in _function_body(src, "bindAuthorizeOffer")
    assert "authorizeOfferDeclined" not in src
    assert "localStorage" not in _function_body(src, "bindAuthorizeOffer")
    assert "sessionStorage" not in _function_body(src, "bindAuthorizeOffer")


def test_start_checks_for_the_offer_before_starting_the_session():
    src = INDEX_HTML.read_text(encoding="utf-8")
    start = src[src.index('el("autoscan-start").addEventListener'):]
    start = start[: start.index("el(\"autoscan-stop\")")]
    assert "if (await maybeOfferAutoscanAuthorize()) startAutoscan();" in start


def test_the_offer_is_never_wired_to_page_load_or_a_settings_screen():
    """The only call site for the auto-scan offer is the Start button - not
    the boot sequence at the end of the script, and there is no settings
    route/panel to call it from. The binding itself runs at script load
    (it only attaches listeners), but not from the boot branch."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    boot = src[src.index("if (HISTORY_MODE) {") :]
    assert "maybeOfferAutoscanAuthorize" not in boot
    assert "bindAuthorizeOffer" not in boot
    assert "refreshAuthorizeStatus();" in boot  # the status check IS run on load


_OFFER_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<div id=\"offer\" hidden><button id=\"grant\"></button><button id=\"skip\"></button></div>"
    "<button id=\"start\"></button>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "const fetchLog = [];\n"
    "let fetchQueue = [];\n"
    "window.fetch = async (url, opts) => {\n"
    "  fetchLog.push([url, (opts && opts.method) || 'GET', opts && opts.body]);\n"
    "  const body = fetchQueue.shift();\n"
    "  return { ok: body !== undefined, json: async () => body };\n"
    "};\n"
    "let refreshed = 0;\n"
    "function refreshAuthorizeStatus() { refreshed += 1; }\n"
    "function selectedInterface() { return null; }\n"  # no card selected: the GET names none
    "let proceeded = 0;\n"
    "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
    "(async () => {\n"
    "  const out = {};\n"
    "  const maybeOffer = bindAuthorizeOffer({\n"
    "    offer: 'offer', grant: 'grant', skip: 'skip',\n"
    "    onOpen: () => { el('start').disabled = true; },\n"
    "    onClose: () => { el('start').disabled = false; },\n"
    "    proceed: () => { proceeded += 1; },\n"
    "  });\n"
    "  fetchQueue = [{ active: false }];\n"
    "  out.notGranted = await maybeOffer();\n"
    "  out.openedOffer = !el('offer').hidden;\n"
    "  out.startDisabledWhileOpen = el('start').disabled;\n"
    "  out.proceededBeforeAnswer = proceeded;\n"
    "  el('skip').click();\n"
    "  out.skipClosed = el('offer').hidden;\n"
    "  out.skipReenabledStart = !el('start').disabled;\n"
    "  out.skipProceeded = proceeded;\n"
    "  out.skipDeclined = maybeOffer.declined;\n"
    "  const fetchesBefore = fetchLog.length;\n"
    "  out.declinedSkipsFetch = (await maybeOffer()) && fetchLog.length === fetchesBefore;\n"
    "  maybeOffer.declined = false;\n"
    "  fetchQueue = [{ active: null }];\n"
    "  out.nullProceeds = (await maybeOffer()) && el('offer').hidden;\n"
    "  fetchQueue = [{ active: true }];\n"
    "  out.grantedProceeds = (await maybeOffer()) && el('offer').hidden;\n"
    "  fetchQueue = [{ active: false }, {}];\n"
    "  out.secondNotGranted = await maybeOffer();\n"
    "  el('grant').click();\n"
    "  await tick(); await tick();\n"
    "  const grantCall = fetchLog.find((c) => c[1] === 'POST');\n"
    "  out.grantPosted = !!grantCall && grantCall[0] === '/api/authorize' && grantCall[2] === JSON.stringify({ action: 'grant' });\n"
    "  out.grantRefreshed = refreshed;\n"
    "  out.grantProceeded = proceeded;\n"
    "  out.grantClosed = el('offer').hidden && !el('start').disabled;\n"
    "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
    "})();\n"
)


def test_bindAuthorizeOffer_gates_grants_and_skips_for_real_in_browser():
    """The generalised offer, run for real with a scripted /api/authorize:
    the strict === false gate, Skip declining for the page load and then
    proceeding without another fetch, null and true proceeding with the
    block still hidden, and Grant POSTing {"action":"grant"} before
    proceeding. The prelude's async scenario overwrites the harness's own
    synchronous output once it has finished - the expression below is a
    placeholder that write happens first."""
    out = _eval_index_js(("bindAuthorizeOffer", "grantWorthOffering", "authorizeCommand", "authorizeStatusUrl"), ["0"], prelude=_OFFER_PRELUDE)
    result = json.loads(out[0])
    assert result["notGranted"] is False
    assert result["openedOffer"] is True
    assert result["startDisabledWhileOpen"] is True
    assert result["proceededBeforeAnswer"] == 0
    assert result["skipClosed"] is True
    assert result["skipReenabledStart"] is True
    assert result["skipProceeded"] == 1
    assert result["skipDeclined"] is True
    assert result["declinedSkipsFetch"] is True
    assert result["nullProceeds"] is True
    assert result["grantedProceeds"] is True
    assert result["secondNotGranted"] is False
    assert result["grantPosted"] is True
    assert result["grantRefreshed"] == 1
    assert result["grantProceeded"] == 2
    assert result["grantClosed"] is True


# --- the snapshot path offers too ------------------------------------------
#
# Measured 2026-09-18 with the grant revoked: the walk-test wizard offered
# on step 3, Take snapshot went straight to the polkit dialog. startSnapshot
# posted the run directly and the only snapshot offer block sat on the run
# screen, shown AFTER a run aborted on a dismissed prompt. Take now goes
# through takeSnapshot, which asks the SAME bindAuthorizeOffer first.


def _snapshot_offer_binding(src: str) -> str:
    start = src.index("const maybeOfferSnapshotAuthorize = bindAuthorizeOffer({")
    return src[start : src.index("});", start) + 3]


def test_take_snapshot_offers_through_the_shared_block_before_posting():
    src = INDEX_HTML.read_text(encoding="utf-8")
    # The block lives above the screens, so Take from screen 1 (a row) and
    # from screen 3 ("take one more") both have it in view.
    assert src.index('<section id="snapshots"') < src.index('id="snapshots-take-authorize-offer"') \
        < src.index('<div id="snapshots-areas">')
    assert '<button id="snapshots-take-authorize-grant"' in src
    assert '<button id="snapshots-take-authorize-skip"' in src
    binding = _snapshot_offer_binding(src)
    for line in (
        'offer: "snapshots-take-authorize-offer",',
        'grant: "snapshots-take-authorize-grant",',
        'skip: "snapshots-take-authorize-skip",',
        "startSnapshot(areaId)",
    ):
        assert line in binding, line
    # both Take buttons go through the gate, and the gate itself posts nothing
    assert 'button.addEventListener("click", () => takeSnapshot(area.area_id));' in src
    assert "if (summaryAreaId) takeSnapshot(summaryAreaId);" in src
    take = _function_body(src, "takeSnapshot")
    assert "await maybeOfferSnapshotAuthorize()" in take
    assert "fetch(" not in take
    # startSnapshot itself is untouched: still the POST, still the guards
    assert 'fetch("/api/snapshots/run"' in _function_body(src, "startSnapshot")


def test_the_snapshot_offer_reads_its_own_sentence_with_the_walktest_buttons():
    src = INDEX_HTML.read_text(encoding="utf-8")
    boot = _function_body(src, "bootSnapshots")
    assert 'el("snapshots-take-authorize-offer-text").textContent = t("web.authorise_offer_snapshot");' in boot
    assert 'el("snapshots-take-authorize-grant").textContent = t("web.walktest_authorize_grant");' in boot
    assert 'el("snapshots-take-authorize-skip").textContent = t("web.walktest_authorize_skip");' in boot
    assert _EN["web.authorise_offer_snapshot"] == (
        "Without authorisation, you'll be asked for a password each time you take a "
        "snapshot. Authorise this account to scan without asking again? This can be "
        "undone later from the footer."
    )
    assert _EN["web.walktest_authorize_grant"] == "Authorise"
    assert _EN["web.walktest_authorize_skip"] == "Skip for now"


_SNAPSHOT_OFFER_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<div id=\"snapshots-take-authorize-offer\" hidden>"
    "<p id=\"snapshots-take-authorize-offer-text\"></p>"
    "<button id=\"snapshots-take-authorize-grant\"></button>"
    "<button id=\"snapshots-take-authorize-skip\"></button></div>"
    "<div id=\"snapshots-area-error\" hidden></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
    "let currentSiteId = null;\n"
    "function chosenSnapshotFormats() { return ['json']; }\n"
    "function scanPickNeeded() { return false; }\n"
    "function selectedInterface() { return 'wlp7s0'; }\n"
    "let runScreens = 0; function showSnapshotRunScreen() { runScreens += 1; }\n"
    "function refreshAuthorizeStatus() {}\n"
    "const fetchLog = [];\n"
    "let fetchQueue = [];\n"
    "window.fetch = async (url, opts) => {\n"
    "  fetchLog.push([url, (opts && opts.method) || 'GET', opts && opts.body]);\n"
    "  const body = fetchQueue.shift();\n"
    "  return { ok: body !== undefined, json: async () => body };\n"
    "};\n"
    "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
    "const runPosts = () => fetchLog.filter((c) => c[0] === '/api/snapshots/run' && c[1] === 'POST')"
    ".map((c) => JSON.parse(c[2]).area_id);\n"
    "const grantPosts = () => fetchLog.filter((c) => c[0] === '/api/authorize' && c[1] === 'POST').length;\n"
)


def _snapshot_offer_scenario() -> str:
    """The async scenario: it overwrites the harness's own output once done
    (same trick as _OFFER_PRELUDE)."""
    return (
        "(async () => {\n"
        "  const out = {};\n"
        "  const offer = el('snapshots-take-authorize-offer');\n"
        # 1. no grant: the offer opens and NOTHING is posted
        "  fetchQueue = [{ active: false }];\n"
        "  takeSnapshot('a1');\n"
        "  await tick(); await tick();\n"
        "  out.offerOpened = !offer.hidden;\n"
        "  out.postedBeforeAnswer = runPosts();\n"
        # 2. Skip: the snapshot is still taken, no grant is requested
        "  fetchQueue = [{}];\n"
        "  el('snapshots-take-authorize-skip').click();\n"
        "  await tick(); await tick();\n"
        "  out.afterSkip = runPosts();\n"
        "  out.skipGranted = grantPosts();\n"
        "  out.skipClosed = offer.hidden;\n"
        "  out.skipDeclined = maybeOfferSnapshotAuthorize.declined;\n"
        "  out.skipRunScreens = runScreens;\n"
        # 3. Authorise: the grant is posted first, then the snapshot
        "  maybeOfferSnapshotAuthorize.declined = false;\n"
        "  fetchQueue = [{ active: false }];\n"
        "  takeSnapshot('a2');\n"
        "  await tick(); await tick();\n"
        "  out.secondOffer = !offer.hidden;\n"
        "  fetchQueue = [{}, {}];\n"
        "  el('snapshots-take-authorize-grant').click();\n"
        "  await tick(); await tick(); await tick();\n"
        "  const posts = fetchLog.filter((c) => c[1] === 'POST').map((c) => c[0]);\n"
        "  out.grantOrder = posts.slice(-2);\n"
        "  out.afterGrant = runPosts();\n"
        "  out.grantRunScreens = runScreens;\n"
        "  out.grantClosed = offer.hidden;\n"
        # 4. a confirmed grant: no offer, straight to the run
        "  fetchQueue = [{ active: true }, {}];\n"
        "  takeSnapshot('a3');\n"
        "  await tick(); await tick();\n"
        "  out.grantedOffer = !offer.hidden;\n"
        "  out.afterGranted = runPosts();\n"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
        "})();\n"
    )


def test_take_snapshot_offers_grants_and_skips_for_real_in_browser():
    """The snapshot path run for real with a scripted /api/authorize: no
    grant opens the offer with nothing posted; Skip still posts the run
    (no grant asked); Authorise posts the grant and THEN the run; a
    confirmed grant posts the run with no offer."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    # The binding is a const, not a function, so it is lifted by text into
    # the prelude; the functions it calls are declarations and hoist.
    prelude = (
        _SNAPSHOT_OFFER_PRELUDE
        + "let pendingSnapshotAreaId = null;\n"
        + _snapshot_offer_binding(src) + "\n"
        + _snapshot_offer_scenario()
    )
    out = _eval_index_js(
        ("bindAuthorizeOffer", "grantWorthOffering", "authorizeCommand", "authorizeStatusUrl", "startSnapshot", "takeSnapshot"),
        ["0"], prelude=prelude,
    )
    result = json.loads(out[0])
    assert result["offerOpened"] is True
    assert result["postedBeforeAnswer"] == []
    assert result["afterSkip"] == ["a1"]
    assert result["skipGranted"] == 0
    assert result["skipClosed"] is True
    assert result["skipDeclined"] is True
    assert result["skipRunScreens"] == 1
    assert result["secondOffer"] is True
    assert result["grantOrder"] == ["/api/authorize", "/api/snapshots/run"]
    assert result["afterGrant"] == ["a1", "a2"]
    assert result["grantRunScreens"] == 2
    assert result["grantClosed"] is True
    assert result["grantedOffer"] is False
    assert result["afterGranted"] == ["a1", "a2", "a3"]


# --- Skip is one flow's answer, not the page's -----------------------------
#
# With the snapshot path offering too, the one shared declined flag opened
# the gap the offer exists to close: Skip for a snapshot silenced the
# walk-test wizard's offer, so the walk started unauthorised and the
# password dialog arrived mid-walk. Each binding now keeps its own answer.

_THREE_FLOWS_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<div id=\"snap-offer\" hidden><button id=\"snap-grant\"></button><button id=\"snap-skip\"></button></div>"
    "<div id=\"auto-offer\" hidden><button id=\"auto-grant\"></button><button id=\"auto-skip\"></button></div>"
    "<div id=\"walk-offer\" hidden><button id=\"walk-grant\"></button><button id=\"walk-skip\"></button></div>"
    "<p id=\"walktests-not-authorised-note\" hidden></p>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "const fetchLog = [];\n"
    "let fetchQueue = [];\n"
    "window.fetch = async (url, opts) => {\n"
    "  fetchLog.push([url, (opts && opts.method) || 'GET']);\n"
    "  const body = fetchQueue.shift();\n"
    "  return { ok: body !== undefined, json: async () => body };\n"
    "};\n"
    "function refreshAuthorizeStatus() {}\n"
    "function selectedInterface() { return null; }\n"  # no card selected: the GET names none
    "let walktestEnvScan = true;\n"
    "const maybeOfferSnapshotAuthorize = bindAuthorizeOffer({ offer: 'snap-offer', grant: 'snap-grant', skip: 'snap-skip', proceed: () => {} });\n"
    "const maybeOfferAutoscanAuthorize = bindAuthorizeOffer({ offer: 'auto-offer', grant: 'auto-grant', skip: 'auto-skip', proceed: () => {} });\n"
    "const maybeOfferWalktestAuthorize = bindAuthorizeOffer({ offer: 'walk-offer', grant: 'walk-grant', skip: 'walk-skip', onClose: renderWalktestAuthNote, proceed: renderWalktestAuthNote });\n"
    "(async () => {\n"
    "  const out = {};\n"
    "  const note = el('walktests-not-authorised-note');\n"
    # 1. Skip for a snapshot
    "  fetchQueue = [{ active: false }];\n"
    "  out.snapshotOffered = (await maybeOfferSnapshotAuthorize()) === false;\n"
    "  el('snap-skip').click();\n"
    "  out.snapshotDeclined = maybeOfferSnapshotAuthorize.declined;\n"
    # 2. the walk-test wizard STILL offers, and its note stays down
    "  renderWalktestAuthNote();\n"
    "  out.noteHiddenAfterSnapshotSkip = note.hidden;\n"
    "  fetchQueue = [{ active: false }];\n"
    "  out.walktestStillOffers = (await maybeOfferWalktestAuthorize()) === false && !el('walk-offer').hidden;\n"
    "  out.walktestNotDeclined = maybeOfferWalktestAuthorize.declined;\n"
    # 3. auto-scan's Start STILL offers
    "  fetchQueue = [{ active: false }];\n"
    "  out.autoscanStillOffers = (await maybeOfferAutoscanAuthorize()) === false && !el('auto-offer').hidden;\n"
    "  out.autoscanNotDeclined = maybeOfferAutoscanAuthorize.declined;\n"
    # 4. the snapshot flow itself stays quiet for the page load: no fetch
    "  const before = fetchLog.length;\n"
    "  out.snapshotSilent = (await maybeOfferSnapshotAuthorize()) === true && fetchLog.length === before;\n"
    # 5. only the wizard's OWN Skip raises its note
    "  el('walk-skip').click();\n"
    "  out.noteShownAfterOwnSkip = !note.hidden;\n"
    "  out.walktestDeclined = maybeOfferWalktestAuthorize.declined;\n"
    "  out.autoscanStillNotDeclined = maybeOfferAutoscanAuthorize.declined === false;\n"
    "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
    "})();\n"
)


def test_skip_in_one_flow_does_not_answer_for_the_others_in_browser():
    """Three real bindings on the real bindAuthorizeOffer: Skip for a
    snapshot leaves the walk-test wizard and auto-scan's Start offering
    (each with a scripted "not granted"), the snapshot flow itself stays
    quiet for the page load without another fetch, and the wizard's
    not-authorised note follows the wizard's own Skip only."""
    out = _eval_index_js(
        ("bindAuthorizeOffer", "grantWorthOffering", "authorizeCommand", "authorizeStatusUrl", "renderWalktestAuthNote"),
        ["0"], prelude=_THREE_FLOWS_PRELUDE,
    )
    result = json.loads(out[0])
    assert result["snapshotOffered"] is True
    assert result["snapshotDeclined"] is True
    assert result["noteHiddenAfterSnapshotSkip"] is True
    assert result["walktestStillOffers"] is True
    assert result["walktestNotDeclined"] is False
    assert result["autoscanStillOffers"] is True
    assert result["autoscanNotDeclined"] is False
    assert result["snapshotSilent"] is True
    assert result["noteShownAfterOwnSkip"] is True
    assert result["walktestDeclined"] is True
    assert result["autoscanStillNotDeclined"] is True


def test_the_declined_answer_lives_on_each_binding_not_on_the_page():
    src = INDEX_HTML.read_text(encoding="utf-8")
    offer = _function_body(src, "bindAuthorizeOffer")
    assert "maybeOffer.declined = false;" in offer
    assert "return maybeOffer;" in offer
    skip = _arrow_listener_body(src, 'el(skip).addEventListener("click", () => {')
    assert "maybeOffer.declined = true;" in skip
    # no page-wide declined flag anywhere, so no third source can leak in
    assert "authorizeOfferDeclined" not in src
    assert not re.search(r"\blet\b.*declined", offer)


def test_the_walktest_note_follows_the_wizards_own_answer():
    src = INDEX_HTML.read_text(encoding="utf-8")
    note = _function_body(src, "renderWalktestAuthNote")
    assert "walktestEnvScan && maybeOfferWalktestAuthorize.declined" in note
    assert "maybeOfferSnapshotAuthorize" not in note
    assert "maybeOfferAutoscanAuthorize" not in note


def test_the_footer_revoke_button_is_wired_to_revoke_not_grant():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert (
        'el("footer-authorize-revoke").addEventListener("click", '
        '() => authorizeCommand("revoke", "error"));'
    ) in src
    # and its twin to the same grant flow the Start offers use
    assert (
        'el("footer-authorize-grant").addEventListener("click", '
        '() => authorizeCommand("grant", "error"));'
    ) in src
    assert _EN["web.authorise_link"] == "Grant scan authorisation"
    assert _EN["web.footer_authorize_revoke"] == "Revoke scan authorisation"  # untouched


def test_refresh_authorize_status_drives_the_footer_visibility():
    """Strict === true / === false, same reasoning as the offer check above:
    a null ("polkit could not be asked") shows NEITHER line - the footer
    must never claim a state it could not verify."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    render = _function_body(src, "refreshAuthorizeStatus")
    assert 'el("footer-authorize-revoke").hidden = !grantWorthRevoking(status);' in render
    assert 'el("footer-authorize-grant").hidden = !grantWorthOffering(status);' in render
    assert "return status.active === true;" in _function_body(src, "grantWorthRevoking")
    assert "return status.active === false;" in _function_body(src, "grantWorthOffering")


# --- the symmetric footer, run for real in a headless browser --------------------------

_FOOTER_AUTH_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `<footer>"
    "<button id=\"footer-authorize-grant\" hidden></button>"
    "<button id=\"footer-authorize-revoke\" hidden></button></footer>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "const fetchLog = [];\nlet statusQueue = [];\n"
    "function selectedInterface() { return null; }\n"  # no card selected: the GET names none
    "window.fetch = async (url, opts) => {\n"
    "  fetchLog.push([url, (opts && opts.method) || 'GET', opts && opts.body]);\n"
    "  if (opts && opts.method === 'POST') return { ok: true, json: async () => ({}) };\n"
    "  const next = statusQueue.shift();\n"
    "  if (next === 'down') return { ok: false, json: async () => ({}) };\n"
    "  return { ok: true, json: async () => ({ active: next }) };\n"
    "};\n"
    "const footer = () => [el('footer-authorize-grant').hidden, el('footer-authorize-revoke').hidden];\n"
    # the same listener line the page has - the test lifts functions, not listeners
    "el('footer-authorize-grant').addEventListener('click', () => authorizeCommand('grant', 'error'));\n"
)


def test_the_footer_shows_exactly_one_line_when_the_state_is_known_and_none_when_it_is_not():
    scenario = (
        "(async () => {"
        "  const out = {};"
        "  statusQueue = [false]; await refreshAuthorizeStatus(); out.notGranted = footer();"
        "  statusQueue = [true]; await refreshAuthorizeStatus(); out.granted = footer();"
        "  statusQueue = [null]; await refreshAuthorizeStatus(); out.unknown = footer();"
        "  statusQueue = [false]; await refreshAuthorizeStatus();"
        "  statusQueue = ['down']; await refreshAuthorizeStatus(); out.serverDown = footer();"
        "  document.getElementById('o').textContent = JSON.stringify(out);"
        "})()"
    )
    out = _eval_index_js(("refreshAuthorizeStatus", "grantWorthOffering", "grantWorthRevoking", "authorizeCommand", "authorizeStatusUrl"), [scenario], prelude=_FOOTER_AUTH_PRELUDE)
    assert out["notGranted"] == [False, True]   # Grant shown, Revoke hidden
    assert out["granted"] == [True, False]      # Revoke shown, Grant hidden
    assert out["unknown"] == [True, True]       # neither: nothing invented
    assert out["serverDown"] == [False, True]   # a failed read leaves the footer as it was


def test_the_footer_grant_line_runs_the_grant_flow_and_flips_to_revoke():
    scenario = (
        "(async () => {"
        "  statusQueue = [false]; await refreshAuthorizeStatus();"
        "  const before = footer();"
        "  statusQueue = [true];"           # what the server says once the grant landed
        "  el('footer-authorize-grant').click();"
        "  await new Promise((r) => setTimeout(r, 20));"
        "  document.getElementById('o').textContent = JSON.stringify([before, footer(), fetchLog]);"
        "})()"
    )
    before, after, log = _eval_index_js(("refreshAuthorizeStatus", "grantWorthOffering", "grantWorthRevoking", "authorizeCommand", "authorizeStatusUrl"), [scenario], prelude=_FOOTER_AUTH_PRELUDE)
    assert before == [False, True]
    assert after == [True, False]  # Revoke now, Grant gone - no reload
    assert log == [
        ["/api/authorize", "GET", None],
        ["/api/authorize", "POST", '{"action":"grant"}'],
        ["/api/authorize", "GET", None],  # authorizeCommand re-reads the real state
    ]


# --- the offer and the footer follow the route a scan would take ------------------------
#
# GET /api/authorize carries the probed route's `authorisation` and
# `can_grant` beside `active`, and `can_revoke`. The offer and the footer's
# grant line show only where a scan would ask (anything but "none" - the set
# is open), a grant exists for that route, and "not granted" is confirmed;
# the revoke line follows `can_revoke`. An answer with `active` alone is read
# as before (the tests above feed that form).

_ROUTE_OFFER_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<div id=\"offer\" hidden><button id=\"grant\"></button><button id=\"skip\"></button></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "let fetchQueue = [];\n"
    "window.fetch = async () => { const body = fetchQueue.shift(); return { ok: true, json: async () => body }; };\n"
    "function refreshAuthorizeStatus() {}\n"
    "function selectedInterface() { return null; }\n"  # no card selected: the GET names none
    "(async () => {\n"
    "  const maybeOffer = bindAuthorizeOffer({ offer: 'offer', grant: 'grant', skip: 'skip', proceed: () => {} });\n"
    "  const out = [];\n"
    "  for (const status of CASES) {\n"
    "    fetchQueue = [status];\n"
    "    const proceeds = await maybeOffer();\n"
    "    out.push([proceeds, el('offer').hidden]);\n"
    "    el('offer').hidden = true;\n"
    "  }\n"
    "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
    "})();\n"
)


def _route_status(authorisation, can_grant, active, can_revoke=False):
    return {"active": active, "authorisation": authorisation, "can_grant": can_grant,
            "can_revoke": can_revoke, "reason": None}


_ROUTE_CASES = [
    # (answer, offer opens)
    (_route_status("none", False, False), False),            # NetworkManager: nothing is asked
    (_route_status("none", True, False), False),
    (_route_status("per_scan", True, False), True),          # pkexec, no grant yet
    (_route_status("per_scan", True, True), False),          # pkexec, granted
    (_route_status("per_scan", True, None), False),          # polkit could not be asked
    (_route_status("per_scan", False, False), False),        # sudo: no grant to give
    (_route_status("baska_bir_sey", True, False), True),     # an unknown value asks for something
    ({"active": False}, True),                                # the short answer, read as before
    ({"active": True}, False),
]


def test_the_offer_opens_only_where_a_grant_would_spare_a_prompt_in_browser():
    cases = json.dumps([case for case, _ in _ROUTE_CASES])
    out = _eval_index_js(("bindAuthorizeOffer", "grantWorthOffering", "authorizeCommand", "authorizeStatusUrl"), ["0"],
                         prelude=f"const CASES = {cases};\n" + _ROUTE_OFFER_PRELUDE)
    result = json.loads(out[0])
    for (case, opens), (proceeds, hidden) in zip(_ROUTE_CASES, result):
        assert proceeds is (not opens), case
        assert hidden is (not opens), case


_ROUTE_FOOTER_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `<footer>"
    "<button id=\"footer-authorize-grant\" hidden></button>"
    "<button id=\"footer-authorize-revoke\" hidden></button></footer>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "let next = null;\n"
    "window.fetch = async () => ({ ok: true, json: async () => next });\n"
    "function selectedInterface() { return null; }\n"  # no card selected: the GET names none
    "const footer = () => [el('footer-authorize-grant').hidden, el('footer-authorize-revoke').hidden];\n"
)


def test_the_footer_follows_the_route_and_can_revoke_in_browser():
    """[grant hidden, revoke hidden] for each answer: the grant line by the
    offer's rule, the revoke line by can_revoke alone - a grant can be
    withdrawn while scans go through NetworkManager."""
    cases = [
        _route_status("none", False, False, can_revoke=False),
        _route_status("none", False, True, can_revoke=True),
        _route_status("per_scan", True, False, can_revoke=False),
        _route_status("per_scan", True, True, can_revoke=True),
        _route_status("per_scan", False, False, can_revoke=False),
        _route_status("baska_bir_sey", True, False, can_revoke=False),
        _route_status("per_scan", True, None, can_revoke=False),
    ]
    scenario = (
        "(async () => { const out = [];"
        f"  for (const status of {json.dumps(cases)}) {{ next = status; await refreshAuthorizeStatus(); out.push(footer()); }}"
        "  document.getElementById('o').textContent = JSON.stringify(out);"
        "})()"
    )
    out = _eval_index_js(("refreshAuthorizeStatus", "grantWorthOffering", "grantWorthRevoking", "authorizeCommand", "authorizeStatusUrl"),
                         [scenario], prelude=_ROUTE_FOOTER_PRELUDE)
    assert out == [
        [True, True],     # NetworkManager, no grant: neither line
        [True, False],    # NetworkManager, a grant from before: revoke only
        [False, True],    # pkexec, no grant: grant only
        [True, False],    # pkexec, granted: revoke only
        [True, True],     # sudo: nothing to grant
        [False, True],    # an unknown value that asks: grant
        [True, True],     # cannot tell: neither
    ]


# --- the status is asked for the card that is selected ------------------------------
#
# GET /api/authorize takes `interface`: the route a scan would take is the
# selected card's, so the footer and the offers ask about that card. With no
# card selected the request names none (the server answers for the card it
# would use); the POST that grants or revokes never names one.

_SELECTED_CARD_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `<footer>"
    "<button id=\"footer-authorize-grant\" hidden></button>"
    "<button id=\"footer-authorize-revoke\" hidden></button></footer>"
    "<div id=\"offer\" hidden><button id=\"grant\"></button><button id=\"skip\"></button></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "let chosenInterface = null;\nlet scanInterface = null;\n"
    "const fetchLog = [];\n"
    "window.fetch = async (url, opts) => {\n"
    "  fetchLog.push([url, (opts && opts.method) || 'GET']);\n"
    "  return { ok: true, json: async () => ({ active: false, authorisation: 'per_scan', can_grant: true }) };\n"
    "};\n"
)


def test_the_status_is_asked_for_the_selected_card_in_browser():
    scenario = (
        "(async () => {"
        "  const maybeOffer = bindAuthorizeOffer({ offer: 'offer', grant: 'grant', skip: 'skip', proceed: () => {} });"
        "  const asked = async () => { fetchLog.length = 0; await refreshAuthorizeStatus(); await maybeOffer();"
        "    return fetchLog.map((c) => c[1] + ' ' + c[0]); };"
        "  const out = {};"
        "  out.none = await asked();"
        "  scanInterface = 'wlan0'; out.lastScanned = await asked();"
        "  chosenInterface = 'my card&x=1'; out.picked = await asked();"
        "  fetchLog.length = 0; await authorizeCommand('grant'); await new Promise((r) => setTimeout(r, 20));"
        "  out.grant = fetchLog.map((c) => c[1] + ' ' + c[0]);"
        "  document.getElementById('o').textContent = JSON.stringify(out);"
        "})()"
    )
    out = _eval_index_js(
        ("authorizeStatusUrl", "selectedInterface", "refreshAuthorizeStatus", "bindAuthorizeOffer",
         "grantWorthOffering", "grantWorthRevoking", "authorizeCommand"),
        [scenario], prelude=_SELECTED_CARD_PRELUDE,
    )
    assert out["none"] == ["GET /api/authorize", "GET /api/authorize"]
    assert out["lastScanned"] == ["GET /api/authorize?interface=wlan0"] * 2
    assert out["picked"] == ["GET /api/authorize?interface=my%20card%26x%3D1"] * 2
    # the grant itself names no card; the status it re-reads does
    assert out["grant"] == ["POST /api/authorize", "GET /api/authorize?interface=my%20card%26x%3D1"]


def test_the_status_url_goes_through_the_one_scan_selection():
    src = INDEX_HTML.read_text(encoding="utf-8")
    url = _function_body(src, "authorizeStatusUrl")
    assert "selectedInterface()" in url
    assert "encodeURIComponent(card)" in url
    assert "fetch(authorizeStatusUrl())" in _function_body(src, "refreshAuthorizeStatus")
    assert "fetch(authorizeStatusUrl())" in _function_body(src, "bindAuthorizeOffer")
    assert 'fetch("/api/authorize", {' in _function_body(src, "authorizeCommand")


def test_the_slow_scan_line_appears_only_on_a_route_that_asks_each_scan_in_browser():
    """load()'s timer, shortened: past SLOW_SCAN_S the button says the scan
    may be waiting for a prompt only when the stored route asks on every
    scan; on a route that asks nothing, an unknown one, or none known, it
    keeps saying "scanning". The stored value is read when the timer fires."""
    prelude = _BOOT_GATE_PRELUDE.replace("const SLOW_SCAN_S = 15;\n", "const SLOW_SCAN_S = 0.02;\n") + (
        "let SCAN_ROUTE = null;\n"
        "window.fetch = (url) => new Promise((resolve) => setTimeout(() => resolve("
        "{ ok: true, status: 200, json: async () => ({ interface: 'wlp2s0', networks: [] }) }), 150));\n"
    )
    scenario = (
        "(async () => { const out = [];"
        "  const routes = [{ authorisation: 'per_scan' }, { authorisation: 'none' }, null,"
        "                  { authorisation: 'baska_bir_sey' }];"
        "  for (const route of routes) {"
        "    SCAN_ROUTE = null; nextList = [AX];"
        "    const running = load();"
        "    SCAN_ROUTE = route;"   # as loadInterfaces would have stored it, before the timer fires
        "    await new Promise((r) => setTimeout(r, 90));"
        "    out.push(el('rescan').textContent);"
        "    await running;"
        "  }"
        "  document.getElementById('o').textContent = JSON.stringify(out);"
        "})()"
    )
    out = _eval_index_js(_BOOT_GATE_FUNCS + ("scanMayWaitForPrompt",), [scenario], prelude=prelude)
    assert out == ["web.scanning_slow", "web.scanning", "web.scanning", "web.scanning"]


def test_the_route_is_stored_from_the_interfaces_report_and_read_by_the_timer():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "SCAN_ROUTE = body.scan_route || null;" in _function_body(src, "loadInterfaces")
    assert ('if (scanMayWaitForPrompt()) button.textContent = t("web.scanning_slow");'
            in _function_body(src, "load"))
    # counted from the scan, not from the wait for the list before it
    assert _function_body(src, "load").index("await loadInterfaces()") < _function_body(src, "load").index("const slow")
    assert ('return Boolean(SCAN_ROUTE) && SCAN_ROUTE.authorisation === "per_scan";'
            in _function_body(src, "scanMayWaitForPrompt"))


# --- the snapshot option, run for real in a headless browser ---------------------------
# Negative control: temporarily removing the
# `if (!walktestEnvScan) walktestCaptureMode = "single";` line from
# renderWalktestMode made test_walktest_settings_capture_row_follows_the_mode
# fail - the body kept "snapshot" after switching to "Connected network only"
# (the server would answer 400); restored.


def test_walktest_settings_capture_row_follows_the_mode():
    """The capture row exists only for "+ surroundings": choosing "Connected
    network only" hides it AND forces the request back to "single"; a
    "snapshot" choice under "+ surroundings" goes out as "snapshot"."""
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<button id=\"walktests-mode-link-only\"></button><button id=\"walktests-mode-with-env\"></button>"
        "<p id=\"walktests-capture-row\" hidden><button id=\"walktests-capture-single\"></button>"
        "<button id=\"walktests-capture-snapshot\"></button></p><p id=\"walktests-capture-hint\" hidden></p>"
        "<div id=\"walktests-authorize-offer\" hidden></div><p id=\"walktests-not-authorised-note\" hidden></p>"
        "<select id=\"walktests-ceiling\"><option value=\"20\" selected>20</option></select>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _WALKTEST_T
        + "let walktestEnvScan = true;\nlet walktestCaptureMode = 'single';\n"
        "let walktestOrder = ['salon'];\nlet walktestSiteId = 'default';\n"
        "function renderWalktestAuthNote() {}\nasync function maybeOfferWalktestAuthorize() {}\n"
        "let chosenInterface = null;\nlet scanInterface = null;\n"
    )
    result = _walktest_js(
        ("renderWalktestMode", "renderWalktestCapture", "walktestRunBody", "selectedInterface"),
        "(function() {"
        "  const row = () => el('walktests-capture-row').hidden;"
        "  const pressed = () => [el('walktests-capture-single').getAttribute('aria-pressed'),"
        "                         el('walktests-capture-snapshot').getAttribute('aria-pressed')];"
        "  renderWalktestMode();"
        "  const withEnv = { rowHidden: row(), hintHidden: el('walktests-capture-hint').hidden, pressed: pressed(), body: walktestRunBody() };"
        "  walktestCaptureMode = 'snapshot'; renderWalktestCapture();"
        "  const chosen = { pressed: pressed(), body: walktestRunBody() };"
        "  walktestEnvScan = false; renderWalktestMode();"
        "  const linkOnly = { rowHidden: row(), hintHidden: el('walktests-capture-hint').hidden, body: walktestRunBody() };"
        "  walktestEnvScan = true; renderWalktestMode();"
        "  const back = { rowHidden: row(), pressed: pressed(), body: walktestRunBody() };"
        "  return JSON.stringify({ withEnv, chosen, linkOnly, back });"
        "})()",
        prelude,
    )
    assert result["withEnv"]["rowHidden"] is False and result["withEnv"]["hintHidden"] is False
    assert result["withEnv"]["pressed"] == ["true", "false"]
    assert result["withEnv"]["body"] == {
        "site_id": "default", "area_ids": ["salon"], "ceiling_s": 1200, "environment_scan": True, "capture_mode": "single",
        "interface": None,  # the header's pick; none made here
    }
    assert result["chosen"]["pressed"] == ["false", "true"]
    assert result["chosen"]["body"]["capture_mode"] == "snapshot"
    # "Connected network only": row gone, and the body says single again
    assert result["linkOnly"]["rowHidden"] is True and result["linkOnly"]["hintHidden"] is True
    assert result["linkOnly"]["body"]["environment_scan"] is False
    assert result["linkOnly"]["body"]["capture_mode"] == "single"
    # back to "+ surroundings": the row returns at its default, not the old choice
    assert result["back"]["rowHidden"] is False
    assert result["back"]["pressed"] == ["true", "false"]
    assert result["back"]["body"]["capture_mode"] == "single"


def _walktest_closing(status):
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<p id=\"walktests-closing-text\"></p>"
        "<span id=\"walktests-closing-bar\" hidden><span></span></span><p id=\"walktests-closing-progress\"></p>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _WALKTEST_T + _WALKTEST_AREAS
    )
    return _walktest_js(
        ("renderWalktestClosing", "walktestAreaName"),
        "(function() {"
        f"  renderWalktestClosing({json.dumps(status)});"
        "  return JSON.stringify({"
        "    text: el('walktests-closing-text').textContent,"
        "    barHidden: el('walktests-closing-bar').hidden,"
        "    width: el('walktests-closing-bar').firstElementChild.style.width,"
        "    progress: el('walktests-closing-progress').textContent,"
        "  });"
        "})()",
        prelude,
    )


def test_walktest_closing_screen_shows_snapshot_progress_or_the_single_scan_text():
    base = {"current_area": "salon", "environment_scan": True, "planned_areas": ["salon"], "area_status": {"salon": "running"}}
    snapshot = _walktest_closing({**base, "capture_mode": "snapshot", "closing_progress": {"done": 4, "total": 11}})
    assert snapshot["text"] == 'web.walktest_taking_snapshot {"area":"Salon"}'
    assert snapshot["barHidden"] is False
    assert snapshot["width"] == "36%"  # 4/11
    assert snapshot["progress"] == 'web.walktest_closing_progress {"done":4,"total":11}'  # through a key

    single = _walktest_closing({**base, "capture_mode": "single", "closing_progress": None})
    assert single["text"] == 'web.walktest_scanning_env {"area":"Salon"}'
    assert single["barHidden"] is True
    assert single["progress"] == ""

    link_only = _walktest_closing({**base, "environment_scan": False, "capture_mode": "single", "closing_progress": None})
    assert link_only["text"] == 'web.walktest_saving_area {"area":"Salon"}'
    assert link_only["barHidden"] is True


def _snapshot_walktest_body():
    body = copy.deepcopy(_WALKTEST_END_BODY)
    body["capture_mode"] = "snapshot"
    salon = body["areas"][0]
    salon["snapshot_id"] = "2026-09-17_10-00-00"
    salon["report"]["surroundings"]["scans"] = 10
    return body


def test_walktest_area_surroundings_heading_has_two_states():
    snap_body = _snapshot_walktest_body()
    heard_n = snap_body["areas"][0]["report"]["surroundings"]["heard"]
    snap = _walktest_area(snap_body, "salon")
    assert snap["heard"] == (
        f'web.walktest_heard_snapshot {{"count":{heard_n},"n":{heard_n},'
        '"scans":"web.count_scans {\\"count\\":10}"}'
    )
    assert snap["surNote"] == 'web.walktest_surroundings_note_snapshot {"scans":"web.count_scans {\\"count\\":10}"}'
    assert snap["openSnap"] == [False, "/snapshots", "web.walktest_open_snapshot"]
    assert snap["surHidden"] is False

    single = _walktest_area(_WALKTEST_END_BODY, "salon")
    assert single["heard"].startswith('web.walktest_heard {')
    assert single["surNote"] == "web.walktest_surroundings_note"
    assert single["openSnap"][0] is True  # no snapshot to open


def test_walktest_site_table_prefixes_a_snapshot_cell_and_names_the_mode():
    result = _walktest_end(_snapshot_walktest_body())
    assert result["rows"][0][9][0].startswith(
        'web.walktest_sur_cell_snapshot {"scans":"web.count_scans {\\"count\\":10}","heard":')
    assert result["rows"][1][9][0] == "web.walktest_env_failed"  # mutfak's closing failed either way
    assert '"mode":"web.walktest_mode_with_env_snapshot"' in result["meta"]
    plain = _walktest_end(_WALKTEST_END_BODY)
    assert plain["rows"][0][9][0].startswith('web.walktest_sur_cell_single {"n":')
    assert '"mode":"web.walktest_mode_with_env"' in plain["meta"]


def test_snapshots_sources_label_a_walktest_snapshot():
    from_walktest = {
        "snapshot_id": "s2", "started_at": "2026-09-17T10:00:00+00:00", "source_platform": "linux",
        "device_label": None, "interface": "wlp2s0", "scan_count": 10, "connection_start": None,
        "connection_end": None, "origin": {"kind": "walktest", "walktest_id": "2026-09-17_09-58-00"},
    }
    direct = {**from_walktest, "snapshot_id": "s1", "started_at": "2026-09-11T10:00:00+00:00", "origin": None}
    result = _run_snapshot_summary(_fake_area_report(total_scans=20, sources=[direct, from_walktest]))
    assert result["sourceRows"][0][0] == _shown_at("2026-09-11T10:00:00+00:00")
    assert result["sourceRows"][1][0] == _shown_at("2026-09-17T10:00:00+00:00") + " web.snapshots_from_walktest"


# --- three wording fixes, run for real in a headless browser ---------------------------
# Negative control: temporarily dropping the
# `area.snapshot_id && net.signal_dbm === null` branch in
# renderWalktestSurroundings made test_walktest_snapshot_row_never_heard_
# uses_the_snapshots_screens_words fail ("--" instead of the note); restored.


def test_walktest_snapshot_row_never_heard_uses_the_snapshots_screens_words():
    """A 0/N row (in the table on every scan, never freshly heard) says what
    the Snapshots screen says for the same row - the one shared key - so the
    heading's count and one extra row do not contradict each other. The
    single-scan path keeps the unknown mark: there, no signal is just no
    signal."""
    snap = _walktest_area(_snapshot_walktest_body(), "salon")
    # the fake report's last row ("silent") has signal_dbm null
    assert snap["surSignals"][-1] == ["web.snapshots_no_signal_note", "meta"]
    assert all(cls == "num" for _text, cls in snap["surSignals"][:-1])
    single = _walktest_area(_WALKTEST_END_BODY, "salon")
    assert single["surSignals"][-1] == ["cell.unknown", "num"]


def test_walktest_single_scan_wording_counts_the_table_not_heard():
    area = _walktest_area(_WALKTEST_END_BODY, "salon")
    assert area["heard"] == 'web.walktest_heard {"count":4,"n":4,"t":"02:00"}'
    assert _EN["web.walktest_heard"]["other"] == "at {t} · {n} networks in the scan table"
    assert "heard" not in _EN["web.walktest_heard"]["other"]
    assert "scan table held" in _EN["web.walktest_surroundings_note"]
    end = _walktest_end(_WALKTEST_END_BODY)
    assert end["rows"][0][9][0].startswith('web.walktest_sur_cell_single {"n":4,')
    assert _EN["web.walktest_sur_cell_single"] == "{n} in the table · {same}"
    assert "web.walktest_sur_cell" not in _EN  # the ambiguous "heard" cell key is gone


def test_walktest_table_note_follows_the_capture_mode():
    single = _walktest_end(_WALKTEST_END_BODY)
    assert single["tableNote"] == "web.walktest_table_note"
    assert "in the scan table" in _EN["web.walktest_table_note"]
    snap = _walktest_end(_snapshot_walktest_body())
    assert snap["tableNote"] == 'web.walktest_table_note_snapshot {"scans":"web.count_scans {\\"count\\":10}"}'
    assert "({scans})" in _EN["web.walktest_table_note_snapshot"]  # the piece carries the noun


# --- the remembered scan pick, run for real in a headless browser --------------------

_REMEMBER_FUNCS = (
    "scanInterfaceStorageKey", "readRememberedInterface",
    "rememberInterface", "applyRememberedInterface", "usableInterface", "interfaceOff",
)

_REMEMBER_STATE = (
    "let INTERFACES = [{ name: 'wlp2s0' }, { name: 'wlx025a563e91c4' }];\n"
    "let chosenInterface = null;\n"
    "let rememberedInterfaceApplied = false;\n"
    "let suspendedSelection = null;\n"
)


def _fake_storage(initial):
    """A stand-in localStorage the test can inspect - the real one on a
    file:// page is neither reliably available nor inspectable from here."""
    return (
        f"const __store = {json.dumps(initial)};\n"
        "const __calls = [];\n"
        "Object.defineProperty(window, 'localStorage', { configurable: true, value: {\n"
        "  getItem: (k) => (k in __store ? __store[k] : null),\n"
        "  setItem: (k, v) => { __calls.push(['set', k, String(v)]); __store[k] = String(v); },\n"
        "  removeItem: (k) => { __calls.push(['remove', k]); delete __store[k]; },\n"
        "} });\n"
    )


def test_a_remembered_card_that_is_listed_becomes_the_pick_on_open():
    out = _eval_index_js(
        _REMEMBER_FUNCS,
        ["(applyRememberedInterface(), chosenInterface)", "JSON.stringify(__calls)"],
        prelude=_REMEMBER_STATE + _fake_storage({"glimta.scan-interface": "wlx025a563e91c4"}),
    )
    assert out[0] == "wlx025a563e91c4"
    assert json.loads(out[1]) == []  # read only - nothing written back


def test_a_remembered_card_that_is_gone_is_not_used_but_is_kept():
    """Not used: the selection stays empty, "pick a card above". Kept: the
    store changes only when the user picks, and the name waits
    in suspendedSelection for its card to come back."""
    out = _eval_index_js(
        _REMEMBER_FUNCS,
        ["(applyRememberedInterface(), chosenInterface)", "JSON.stringify(__calls)", "JSON.stringify(__store)",
         "JSON.stringify(suspendedSelection)"],
        prelude=_REMEMBER_STATE + _fake_storage({"glimta.scan-interface": "wlan9"}),
    )
    assert out[0] == "null"  # the selection stays empty: "pick a card above"
    assert json.loads(out[1]) == []  # nothing written, nothing removed
    assert json.loads(out[2]) == {"glimta.scan-interface": "wlan9"}
    assert json.loads(out[3]) == {"chosen": "wlan9", "scan": None}


def test_a_pick_already_made_on_this_page_is_not_overridden_by_the_memory():
    out = _eval_index_js(
        _REMEMBER_FUNCS,
        ["(chosenInterface = 'wlp2s0', applyRememberedInterface(), chosenInterface)"],
        prelude=_REMEMBER_STATE + _fake_storage({"glimta.scan-interface": "wlx025a563e91c4"}),
    )
    assert out[0] == "wlp2s0"


def test_a_remembered_pick_at_a_down_card_is_suspended_not_forgotten():
    """Listed but off is treated like not listed: the pick is
    not applied, so the page falls back to "pick a card above" rather than
    sending a scan that can only fail. The stored name stays."""
    state = (
        "let INTERFACES = [{ name: 'wlp2s0', operstate: 'down', admin_up: false },"
        " { name: 'wlx025a563e91c4', operstate: 'up', admin_up: true }];\n"
        "let chosenInterface = null;\nlet rememberedInterfaceApplied = false;\n"
    )
    out = _eval_index_js(
        _REMEMBER_FUNCS,
        ["(applyRememberedInterface(), chosenInterface)", "JSON.stringify(__calls)", "JSON.stringify(__store)"],
        prelude=state + _fake_storage({"glimta.scan-interface": "wlp2s0"}),
    )
    assert out[0] == "null"
    assert json.loads(out[1]) == []
    assert json.loads(out[2]) == {"glimta.scan-interface": "wlp2s0"}


def test_the_page_keeps_working_when_localstorage_throws():
    """A private window or blocked site data: every access throws. Reading
    answers null, writing is a no-op, and applying leaves the selection as
    it was - no exception escapes to break the page."""
    throwing = (
        "Object.defineProperty(window, 'localStorage', { configurable: true,\n"
        "  get() { throw new Error('blocked by the browser'); } });\n"
    )
    out = _eval_index_js(
        _REMEMBER_FUNCS,
        [
            "String(readRememberedInterface())",
            "(rememberInterface('wlp2s0'), 'no throw')",
            "(rememberInterface(null), 'no throw')",
            "(applyRememberedInterface(), chosenInterface)",
        ],
        prelude=_REMEMBER_STATE + throwing,
    )
    assert out == ["null", "no throw", "no throw", "null"]


def test_only_an_explicit_pick_is_ever_written():
    src = INDEX_HTML.read_text(encoding="utf-8")
    listener = src[src.index('el("iface").addEventListener') :]
    listener = listener[: listener.index("\n});") + 4]
    assert "rememberInterface(chosen);" in listener
    # never the card a scan happened to run on, never from a poll
    assert "rememberInterface(" not in _function_body(src, "load")
    assert "rememberInterface(" not in _function_body(src, "renderPicker")
    for name in _POLLING_FUNCTIONS:
        assert "rememberInterface(" not in _function_body(src, name), name
    # applied once the list is known and before the picker is drawn
    load_ifaces = _function_body(src, "loadInterfaces")
    assert load_ifaces.index("applyRememberedInterface();") < load_ifaces.index("renderPicker();")
    assert "glimta.scan-interface" in _function_body(src, "scanInterfaceStorageKey")


# --- the live interface list, run for real in a headless browser --------------------
# /api/link's `interfaces.all` feeds INTERFACES through syncLiveInterfaces;
# the picker follows a card plugged in or pulled out, and nothing is redrawn
# while the list stays the same.

_LIVE_LIST_FUNCS = (
    "interfaceListKey", "withConnections", "suspendUnusableSelection", "restoreSuspendedSelection", "syncLiveInterfaces",
    "selectedInterface", "scanPickNeeded", "renderPicker", "ifaceTitle", "describeInterface", "bandLabel",
    *_REMEMBER_FUNCS,
)

_LIVE_LIST_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<span id=\"iface-picker\" hidden><label id=\"iface-label\"></label>"
    "<select id=\"iface\"></select></span>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "const HISTORY_MODE = false;\n"
    "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
    "let controls = 0; function renderScanControls() { controls += 1; }\n"
    "const LINK = null;\nlet INTERFACES = [];\nlet chosenInterface = null;\nlet scanInterface = null;\n"
    "let suspendedSelection = null;\n"
    # the on-open rule has already run; the live path must not re-apply a stale memory
    "let rememberedInterfaceApplied = true;\n"
    "const AX = { name: 'wlp2s0', bands: ['2.4 GHz', '5 GHz', '6 GHz'], ssid: 'home', channel: 36 };\n"
    "const RT = { name: 'wlx025a563e91c4', bands: ['2.4 GHz'], ssid: null, channel: null };\n"
    "const picker = () => [el('iface-picker').hidden, [...el('iface').options].map((o) => o.value)];\n"
)


def test_the_picker_appears_with_a_second_card_and_hides_with_one():
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            # one card: nothing to choose
            "(syncLiveInterfaces([AX]), JSON.stringify(picker()))",
            # the dongle is plugged in: the menu appears, placeholder first, nothing chosen
            "(syncLiveInterfaces([AX, RT]), JSON.stringify([picker(), scanPickNeeded()]))",
            # the user picks the onboard card, then the dongle is pulled: menu gone,
            # the pick survives and is what the next scan sends
            "(chosenInterface = 'wlp2s0', syncLiveInterfaces([AX]),"
            " JSON.stringify([el('iface-picker').hidden, selectedInterface(), scanPickNeeded()]))",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({}),
    )
    assert json.loads(out[0]) == [True, []]
    assert json.loads(out[1]) == [[False, ["", "wlp2s0", "wlx025a563e91c4"]], True]
    assert json.loads(out[2]) == [True, "wlp2s0", False]


def test_a_selected_card_that_disappears_is_dropped_on_the_live_path():
    """The remembered-pick rule (a name no longer listed is not used),
    reached from the poll rather than from page open. Not forgotten: the
    stored name stays, and the pick comes back with the dongle."""
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            # the picked dongle is pulled: pick out of use, stored name kept
            "(syncLiveInterfaces([AX, RT]), chosenInterface = 'wlx025a563e91c4',"
            " rememberInterface('wlx025a563e91c4'), syncLiveInterfaces([AX]),"
            " JSON.stringify([chosenInterface, __store, __calls.at(-1), el('iface-picker').hidden]))",
            # the card the last scan ran on is pulled: not sent again either
            "(scanInterface = 'wlx025a563e91c4', syncLiveInterfaces([AX, RT]), syncLiveInterfaces([AX]),"
            " JSON.stringify([scanInterface, selectedInterface()]))",
            # an empty list is a failed `iw dev`, not a pulled card: the pick stays
            "(syncLiveInterfaces([AX, RT]), chosenInterface = 'wlp2s0', rememberInterface('wlp2s0'),"
            " syncLiveInterfaces([]), JSON.stringify([chosenInterface, __store]))",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({}),
    )
    assert json.loads(out[0]) == [None, {"glimta.scan-interface": "wlx025a563e91c4"},
                                  ["set", "glimta.scan-interface", "wlx025a563e91c4"], True]
    assert json.loads(out[1]) == [None, None]
    assert json.loads(out[2]) == ["wlp2s0", {"glimta.scan-interface": "wlp2s0"}]


def test_an_unchanged_list_does_not_redraw_the_picker():
    """Every two seconds the poll brings the same cards; the DOM is left alone.
    Only name, bands and ssid make an option, so a channel change is not a
    change either - a connect or disconnect is."""
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            "(() => {"
            " const real = renderPicker; let n = 0; renderPicker = () => { n += 1; real(); };"
            " syncLiveInterfaces([AX, RT]); const first = [n, controls];"
            " syncLiveInterfaces([{ ...AX }, { ...RT }]);"          # same cards, new objects
            " syncLiveInterfaces([{ ...AX, channel: 44 }, RT]);"    # a roam, not a card
            " const same = [n, controls];"
            " syncLiveInterfaces([{ ...AX, ssid: null }, RT]);"     # a disconnect: the option text changes
            " return JSON.stringify([first, same, [n, controls]]); })()",
            # an older server sends no `all`: the list stays as loaded
            "(syncLiveInterfaces(undefined), JSON.stringify(INTERFACES.map((i) => i.name)))",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({}),
    )
    assert json.loads(out[0]) == [[1, 1], [1, 1], [2, 2]]
    assert json.loads(out[1]) == ["wlp2s0", "wlx025a563e91c4"]


def test_an_up_card_that_associates_and_leaves_relabels_its_option():
    """The list key carries admin_up, not operstate.
    A card that stays up while it associates changes neither - its ssid
    does, and the key carries the ssid: the option says "connected to x",
    and "not connected" again once it leaves."""
    idle = "{ ...RT, operstate: 'down', admin_up: true, ssid: null }"
    joined = "{ ...RT, operstate: 'up', admin_up: true, ssid: 'x' }"
    option = "[...el('iface').options].find((o) => o.value === 'wlx025a563e91c4').textContent"
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            f"(syncLiveInterfaces([AX, {idle}]), {option})",
            f"(syncLiveInterfaces([AX, {joined}]), {option})",
            f"(syncLiveInterfaces([AX, {idle}]), {option})",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({}),
    )
    assert "error.interface_idle" in out[0] and "web.iface_connected_to" not in out[0]
    # the detail sits inside web.iface_option's own JSON params, its quotes escaped
    assert 'web.iface_connected_to {\\"ssid\\":\\"x\\"}' in out[1] and "error.interface_idle" not in out[1]
    assert "error.interface_idle" in out[2] and "web.iface_connected_to" not in out[2]


def test_a_down_card_is_listed_but_not_a_choice():
    """A card that is OFF - `admin_up` false, IFF_UP clear - is listed with
    its option disabled and its detail just "down" (`web.iface_detail_down`,
    "wlp2s0 (down)" on screen). Only that: operstate "down" on
    a card that is up (wlan1, the idle USB adapter measured 2026-10-09) is a
    normal card reading "not connected", and so are dormant, unknown and a
    missing admin_up - an unreadable state is not evidence of off."""
    prelude = _LIVE_LIST_PRELUDE + _fake_storage({}) + (
        "INTERFACES = ["
        " { name: 'wlp2s0', bands: ['2.4', '5', '6'], ssid: null, operstate: 'down', admin_up: false },"
        " { name: 'wlan1', bands: ['2.4'], ssid: null, operstate: 'down', admin_up: true },"
        " { name: 'wlan2', bands: ['2.4'], ssid: 'home', operstate: 'dormant', admin_up: true },"
        " { name: 'wlan3', bands: ['2.4'], ssid: null, operstate: 'unknown', admin_up: null },"
        " { name: 'wlan4', bands: ['2.4'], ssid: null, operstate: null, admin_up: null },"
        " { name: 'wlan5', bands: ['2.4'], ssid: null } ];\n"
    )
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        ["(renderPicker(), JSON.stringify([...el('iface').options].map((o) => [o.value, o.disabled, o.textContent])))"],
        prelude=prelude,
    )
    options = json.loads(out[0])
    assert options[0] == ["", False, "web.iface_unchosen"]  # nothing chosen: the placeholder
    down, *rest = options[1:]
    assert down == ["wlp2s0", True, 'web.iface_option {"name":"wlp2s0","detail":"web.iface_detail_down"}']
    assert [o[0] for o in rest] == ["wlan1", "wlan2", "wlan3", "wlan4", "wlan5"]
    for value, disabled, text in rest:
        assert disabled is False, value
        assert "web.iface_detail_down" not in text and "band.2_4" in text, value  # the band label, bandLabel
    assert "error.interface_idle" in rest[0][2] and "web.iface_connected_to" in rest[1][2]
    # the English sentence the user sees
    assert _EN["web.iface_detail_down"] == "down"
    assert _EN["web.iface_option"].format(name="wlp2s0", detail=_EN["web.iface_detail_down"]) == "wlp2s0 (down)"


def test_a_selected_card_that_goes_down_is_dropped_on_the_live_path():
    """The same rule from the poll: the card the user picked goes off
    (`ip link set down`) - the pick leaves the selection, the option is
    redrawn disabled. A state change alone is a list change. The stored
    name stays."""
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            "(syncLiveInterfaces([AX, RT]), chosenInterface = 'wlp2s0', rememberInterface('wlp2s0'),"
            " syncLiveInterfaces([{ ...AX, admin_up: false }, RT]),"
            " JSON.stringify([chosenInterface, __store, [...el('iface').options].map((o) => [o.value, o.disabled])]))",
            # the card the last scan ran on goes down: not sent again either
            # (a fresh page: the pick above, suspended, would come back with AX)
            "(chosenInterface = null, suspendedSelection = null,"
            " scanInterface = 'wlx025a563e91c4', syncLiveInterfaces([AX, RT]),"
            " syncLiveInterfaces([AX, { ...RT, admin_up: false }]), JSON.stringify([scanInterface, selectedInterface()]))",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({}),
    )
    assert json.loads(out[0]) == [None, {"glimta.scan-interface": "wlp2s0"},
                                  [["", False], ["wlp2s0", True], ["wlx025a563e91c4", False]]]
    assert json.loads(out[1]) == [None, None]


def test_a_pick_suspended_by_one_down_poll_comes_back_with_its_card():
    """Reproduced: wlp2s0 picked and stored, one poll reports it off
    (Wi-Fi switched off and on, the card reassociating on another band),
    then it is back, up and connected; the idle dongle next to it is up with
    no carrier. Until 8a5a384 the pick was gone for good and the store
    emptied - the screen read "(pick one)". Now the selection is empty only
    while the card is off, and comes back with it; the store is never
    touched after the pick."""
    idle = "{ ...RT, operstate: 'down', admin_up: true }"
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            f"(syncLiveInterfaces([AX, {idle}]), chosenInterface = 'wlp2s0', rememberInterface('wlp2s0'),"
            " JSON.stringify([selectedInterface(), __store]))",
            f"(syncLiveInterfaces([{{ ...AX, ssid: null, operstate: 'down', admin_up: false }}, {idle}]),"
            " JSON.stringify([selectedInterface(), __store, scanPickNeeded(), el('iface').value]))",
            f"(syncLiveInterfaces([{{ ...AX, ssid: 'zpd', operstate: 'up', admin_up: true }}, {idle}]),"
            " JSON.stringify([selectedInterface(), __store, scanPickNeeded(), el('iface').value,"
            " [...el('iface').options].map((o) => [o.value, o.disabled]), __calls]))",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({}),
    )
    assert json.loads(out[0]) == ["wlp2s0", {"glimta.scan-interface": "wlp2s0"}]
    # suspended: the scan controls wait, the menu shows the placeholder, the store stays
    assert json.loads(out[1]) == [None, {"glimta.scan-interface": "wlp2s0"}, True, ""]
    # back: selected again, the dongle a normal choice, only the user's own write ever made
    assert json.loads(out[2]) == [
        "wlp2s0", {"glimta.scan-interface": "wlp2s0"}, False, "wlp2s0",
        [["wlp2s0", False], ["wlx025a563e91c4", False]],
        [["set", "glimta.scan-interface", "wlp2s0"]],
    ]


def test_the_card_a_scan_ran_on_comes_back_only_into_an_empty_selection():
    """After a scan the page holds the card it ran on (scanInterface), not a
    pick. It is suspended and restored like a pick - unless another scan
    has put a card in the selection meanwhile, which then stays."""
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            "(syncLiveInterfaces([AX, RT]), scanInterface = 'wlp2s0',"
            " syncLiveInterfaces([{ ...AX, admin_up: false }, RT]), syncLiveInterfaces([AX, RT]),"
            " JSON.stringify([selectedInterface(), suspendedSelection]))",
            "(syncLiveInterfaces([{ ...AX, admin_up: false }, RT]), scanInterface = 'wlx025a563e91c4',"
            " syncLiveInterfaces([AX, RT]), JSON.stringify([selectedInterface(), suspendedSelection]))",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({}),
    )
    assert json.loads(out[0]) == ["wlp2s0", None]
    assert json.loads(out[1]) == ["wlx025a563e91c4", None]


def test_a_remembered_dongle_plugged_in_after_open_becomes_the_pick():
    """The remembered card is not listed at page open (the dongle is out):
    no pick, nothing removed. It is plugged in: the remembered pick is
    applied - the user's default until they pick another."""
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            "(rememberedInterfaceApplied = false, syncLiveInterfaces([AX]),"
            " JSON.stringify([selectedInterface(), __store]))",
            "(syncLiveInterfaces([AX, RT]), JSON.stringify([selectedInterface(), el('iface').value, __calls]))",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({"glimta.scan-interface": "wlx025a563e91c4"}),
    )
    assert json.loads(out[0]) == [None, {"glimta.scan-interface": "wlx025a563e91c4"}]
    assert json.loads(out[1]) == ["wlx025a563e91c4", "wlx025a563e91c4", []]


def test_a_pick_made_while_another_waits_wins():
    """The user picks another card while the remembered one is away: the
    waiting pick is let go, and its card coming back changes nothing."""
    out = _eval_index_js(
        _LIVE_LIST_FUNCS,
        [
            "(syncLiveInterfaces([AX, RT]), chosenInterface = 'wlx025a563e91c4',"
            " syncLiveInterfaces([AX, { ...RT, admin_up: false }]),"
            " chosenInterface = 'wlp2s0', suspendedSelection = null,"  # what the menu's change handler does
            " syncLiveInterfaces([AX, RT]), JSON.stringify(selectedInterface()))",
        ],
        prelude=_LIVE_LIST_PRELUDE + _fake_storage({}),
    )
    assert json.loads(out[0]) == "wlp2s0"


def test_the_menus_pick_clears_a_waiting_selection():
    script = INDEX_HTML.read_text(encoding="utf-8")
    handler = script[script.index('el("iface").addEventListener("change"'):]
    handler = handler[:handler.index("});")]
    assert "suspendedSelection = null;" in handler
    assert handler.index("suspendedSelection = null;") < handler.index("rememberInterface(chosen);")


# --- the boot gate: no scan request while a pick is needed -----------------

_BOOT_GATE_FUNCS = ("load", "selectedInterface", "scanPickNeeded", "showPickNeededState")

_BOOT_GATE_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `<span id=\"meta\">loading...</span>"
    "<button id=\"rescan\"></button><div id=\"error\" hidden></div>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "function t(key) { return key; }\n"
    "const SLOW_SCAN_S = 15;\n"
    "const CARD_LIST_WAIT_MS = 500;\n"
    "let DATA = null; let scanDiagnostic = 'pkexec ...'; let scanExitCode = 3; let scanInFlight = false; let scanBlock = null;\n"
    "let chosenInterface = null; let scanInterface = null; let INTERFACES = [];\n"
    "let controls = 0; function renderScanControls() { controls += 1; }\n"
    "function renderScanDiagnostic() {} function renderScanExitCode() {}\n"
    "function hideError() {} function showError() {} function showNotice() {} function render() {}\n"
    "function noteLiveScanShown() {}\n"
    "const AX = { name: 'wlp2s0' }; const RT = { name: 'wlx025a563e91c4' };\n"
    "let nextList = [];\n"
    "async function loadInterfaces() { INTERFACES = nextList; }\n"
    "const fetchLog = [];\n"
    "window.fetch = async (url) => { fetchLog.push(url);"
    " return { ok: true, status: 200, json: async () => ({ interface: 'wlp2s0', networks: [] }) }; };\n"
)


def test_no_scan_request_goes_out_while_a_pick_is_needed():
    """Two cards, none picked, at page open: load() sends NOTHING. The screen
    state (blank header, no error box, no dim lines, controls drawn) comes
    from the list, not from a 503. One card, or a pick, and the request goes
    out as before."""
    scenario = (
        "(async () => {"
        "  nextList = [AX, RT]; await load();"
        "  const gated = [fetchLog.slice(), el('meta').textContent, scanDiagnostic, scanExitCode,"
        "    controls, el('rescan').disabled, scanInFlight];"
        "  nextList = [AX]; await load();"
        "  const single = fetchLog.slice();"
        "  nextList = [AX, RT]; chosenInterface = 'wlp2s0'; await load();"
        "  document.getElementById('o').textContent = JSON.stringify([gated, single, fetchLog]);"
        "})()"
    )
    out = _eval_index_js(_BOOT_GATE_FUNCS, [scenario], prelude=_BOOT_GATE_PRELUDE)
    gated, single, final = out
    assert gated == [[], "", None, None, 1, False, False]
    assert single == ["/api/scan"]
    assert final == ["/api/scan", "/api/scan?interface=wlp2s0"]


# --- absolute times on screen are local wall clock, ISO in the title -------
#
# Every absolute time a page shows goes through localTime(): the browser's
# zone, to the second, "YYYY-MM-DD HH:MM:SS", with the API's own ISO string
# in the element's title. Files, API bodies and the CLI are untouched - this
# is presentation only.

_ISO_ON_SCREEN = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d")


def test_localTime_gives_the_browser_zone_to_the_second_and_leaves_the_rest_alone():
    """The zone the page reports, to the second (page_zone; in Europe/Stockholm,
    _BROWSER_TZ, +02:00 on a September evening, +01:00 on a January night -
    the second case crosses midnight). A naive stamp, an empty string and
    garbage come back unchanged: not hidden, not shifted by a guessed zone."""
    out = _eval_index_js(("localTime",), [
        'localTime("2026-09-21T20:01:40+00:00")',
        'localTime("2026-01-15T23:30:05Z")',
        'localTime("")',
        'localTime("2026-09-17 13:56:35")',
        'localTime("not a time+00:00")',
        'localTime(null)',
    ])
    assert out == [
        _shown_at("2026-09-21T20:01:40+00:00"),
        _shown_at("2026-01-15T23:30:05+00:00"),
        "",
        "2026-09-17 13:56:35",
        "not a time+00:00",
        "null",
    ]


def test_localTime_follows_the_zone_the_browser_runs_in_not_a_built_in_offset():
    """Asked for New York, the page converts with whatever zone it reports -
    New York itself where TZ is honoured (page_zone checks that), the
    machine's zone where it is not (Windows). Each stamp is checked against
    that zone's own offset on its date, and the two dates are half a year
    apart, so a fixed offset built into the page fails in any zone with
    daylight saving time."""
    env = {"TZ": "America/New_York"}
    stamps = ["2026-09-21T20:01:40+00:00", "2026-01-15T23:30:05+00:00"]
    out = _eval_index_js(("localTime",), [f'localTime("{s}")' for s in stamps], env=env)
    assert out == [_shown_at(s, env) for s in stamps]


def _visible_text(dom: str) -> str:
    """What a reader sees: the DOM minus scripts, styles and every tag - so
    a title="..." attribute (where the ISO string belongs) is not text."""
    body = re.sub(r"<(script|style)\b.*?</\1>", " ", dom, flags=re.S | re.I)
    return re.sub(r"<[^>]+>", " ", body)


def test_the_header_summary_shows_local_time_and_keeps_the_iso_in_its_title():
    """A real mock scan through the real page: the header's {time} is the
    browser's wall clock of the scan, and the same element's title is the
    ISO string the API sent, so hovering shows the exact recorded value."""
    dom = _render_page_dom()
    tag = re.search(r'<span class="meta" id="meta"([^>]*)>([^<]*)</span>', dom)
    assert tag, dom[:500]
    title = re.search(r'title="([^"]*)"', tag.group(1))
    assert title, tag.group(0)
    # "ISO · interface · source": the provenance line's content
    stamp, interface, source = title.group(1).split(" · ")
    assert _ISO_ON_SCREEN.match(stamp) and interface and source.startswith("mock:"), title.group(1)
    # The mock scan is today's, so the headline shows only its time of day.
    local = _page_clock(stamp)
    assert local.strftime("%H:%M:%S") in tag.group(2), tag.group(0)
    assert local.strftime("%Y-%m-%d") not in tag.group(2), tag.group(0)
    assert not _ISO_ON_SCREEN.search(tag.group(2))


def _seed_history_and_snapshots():
    """One auto-scan session, one manual record, one area with one done
    snapshot - the on-disk shapes whose times reach a listing without a
    click. All stamps UTC, as the files really hold them."""
    from datetime import datetime

    from glimta.core.models import Network, ScanResult
    from glimta.core.recording import (
        SessionMeta, scans_root, write_manual_scan, write_scan, write_session_meta,
    )
    from glimta.core.snapshots import (
        SnapshotMeta, create_area, create_snapshot_dir, ensure_default_site, write_snapshot_meta,
    )

    result = ScanResult(networks=[Network(bssid="aa:bb:cc:dd:ee:ff")],
                        scanned_at="2026-08-31T12:00:00+00:00")
    session = scans_root() / "2026-08-31_14-00-00_5min"
    session.mkdir(parents=True)
    write_scan(session, 1, result, ["json"])
    write_session_meta(session, SessionMeta(
        session_id=session.name, started_at="2026-08-31T12:00:00+00:00",
        interval_minutes=5, formats=["json"], scan_count=1, status="completed"))
    write_manual_scan(result, ["json"], datetime(2026, 8, 31, 14, 0, 0))

    site = ensure_default_site()
    area = create_area(site.site_id, "Salon")
    snap = create_snapshot_dir(site.site_id, area.area_id, datetime(2026, 9, 11, 12, 30, 0))
    write_snapshot_meta(snap, SnapshotMeta(
        snapshot_id=snap.name, site_id=site.site_id, area_id=area.area_id, area_name="Salon",
        started_at="2026-09-11T10:30:00+00:00", ended_at="2026-09-11T10:30:25+00:00",
        status="done", abort_reason=None, planned_scans=11, warmup_scans=1, scan_count=10,
        formats=["json"], interface="wlp2s0", source_platform="linux", device_label=None))


def test_no_page_shows_a_raw_iso_timestamp_as_text_in_a_browser():
    """The lock for the whole rule, on every page the mock server can render
    without a click: live (header summary, link panel), history (the manual
    record's Status column), snapshots (the area list's Last snapshot),
    walk-tests (the run list). The snapshot summary, the history player and
    a walk-test report need a row clicked first and are covered by the
    lifted-function tests above instead. Titles are exempt - they are where
    the ISO string is meant to be."""
    _seed_history_and_snapshots()
    for path in ("/", "/history", "/snapshots", "/walktests", "/hedy"):
        dom = _render_page_dom(path=path)
        assert 'id="meta"' in dom, path
        text = _visible_text(dom)
        assert not _ISO_ON_SCREEN.search(text), (path, _ISO_ON_SCREEN.search(text).group(0))


def test_the_listings_show_stockholm_wall_clock_with_the_iso_in_the_cell_title():
    """The seeded stamps, as the history and snapshots pages render them, on
    the wall clock of the zone the page reports (in Stockholm: 12:00 UTC on
    31 August is 14:00 CEST; 10:30 UTC on 11 September is 12:30)."""
    _seed_history_and_snapshots()
    history = _render_page_dom(path="/history")
    day, clock = _shown_at("2026-08-31T12:00:00+00:00").split(" ")
    assert f'<td class="main when" title="2026-08-31T12:00:00+00:00"><span class="when-part">{day}</span> <span class="when-part">{clock}</span></td>' in history
    snapshots = _render_page_dom(path="/snapshots")
    day, clock = _shown_at("2026-09-11T10:30:00+00:00").split(" ")
    assert f'<td class="when" title="2026-09-11T10:30:00+00:00"><span class="when-part">{day}</span> <span class="when-part">{clock}</span></td>' in snapshots


# --- Snapshots: the picked site is one variable, remembered -----------------
#
# The picker showed the newest site while the area list quietly showed the
# default's: the two read different sources. Now
# loadSites() settles currentSiteId - remembered pick if still listed,
# else the server's default_site_id - before the first area request, and
# both the picker and the request read it. The real functions run here
# against a fake fetch that records every request and a fake localStorage
# the test can inspect; the empty-storage case also runs against the real
# mock server further down.

_SITE_SETTLE_FUNCS = (
    "loadSites", "settleSite", "snapshotSiteStorageKey", "readRememberedSite", "rememberSite",
    "_siteQueryParam", "renderSnapshotSitePicker", "loadSnapshotsAreas", "snapshotsSiteChanged", "snapshotSiteName", "siteDisplayName", "_loadingSign",
    "snapshotsCreateSite", "createSite", "walktestFetchJson", "walktestErrorText", "walktestShowError",
    "snapshotsRoute",  # a link's site
)


def _site_settle_prelude(storage: dict) -> str:
    """Two sites, the newer one listed first as /api/sites really orders
    them - the condition the mismatch needed. POST create_site answers
    'ofis' and the next GET lists it."""
    return (
        "document.body.insertAdjacentHTML('beforeend', `"
        "<div id=\"snapshots-site-picker\" hidden><label id=\"snapshots-site-label\"></label>"
        "<select id=\"snapshots-site-select\"></select></div>"
        "<div id=\"snapshots-new-site\"><input id=\"snapshots-new-site-name\" value=\"Ofis\">"
        "<button id=\"snapshots-new-site-create\"></button></div>"
        "<div class=\"err\" id=\"snapshots-site-error\" hidden></div>"
        "<div id=\"snapshots-run\" hidden></div><div id=\"snapshots-summary\" hidden></div>"
        "<span id=\"snapshots-step-areas-title\"></span><div id=\"snapshots-list\"></div>"
        "<div id=\"snapshots-areas\" hidden></div><div id=\"snapshots-area-error\" hidden></div>`);\n"
        "let snapshotSites = [];\n"
        "const el = (id) => document.getElementById(id);\n"
        "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
        "let currentSiteId = null; let defaultSiteId = null;\n"
        "function showSnapshotRunScreen() {}\n"
        "function renderSnapshotsAreas(data) {}\n"
        "const SITES = [{site_id: 'test', site_name: 'Test', broken: false},"
        "  {site_id: 'default', site_name: 'Default', broken: false}];\n"
        "const fetched = [];\n"
        "window.fetch = async (url, opts) => {\n"
        "  fetched.push([url, opts ? JSON.parse(opts.body) : null]);\n"
        "  if (url === '/api/sites' && opts) { SITES.unshift({site_id: 'ofis', site_name: 'Ofis', broken: false});"
        "    return { ok: true, status: 200, json: async () => ({ site_id: 'ofis', site_name: 'Ofis' }) }; }\n"
        "  if (url === '/api/sites') return { ok: true, status: 200, json: async () => ({ sites: SITES, default_site_id: 'default' }) };\n"
        "  return { ok: true, status: 200, json: async () => ({ areas: [], activity: null }) };\n"
        "};\n"
        "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
        "const areaRequests = () => fetched.filter(([u]) => u.startsWith('/api/snapshots')).map(([u]) => u);\n"
        + _fake_storage(storage)
    )


def _run_site_settle(storage: dict, then: str = "") -> dict:
    prelude = _site_settle_prelude(storage) + (
        "(async () => {\n"
        "  await loadSites(); await tick();\n"
        + then +
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({\n"
        "    picker: el('snapshots-site-select').value, pickerHidden: el('snapshots-site-picker').hidden,\n"
        "    current: currentSiteId, areaRequests: areaRequests(), store: __store, calls: __calls,\n"
        "  })]);\n"
        "})();\n"
    )
    out = _eval_index_js(_SITE_SETTLE_FUNCS, ["0"], prelude=prelude)
    return json.loads(out[0])


def _site_of(request_url: str) -> str:
    m = re.search(r"[?&]site_id=([^&]*)$", request_url)
    assert m, request_url
    return m.group(1)


def test_snapshots_picker_and_area_request_agree_on_the_default_with_nothing_remembered():
    result = _run_site_settle({})
    assert result["areaRequests"] == ["/api/snapshots?site_id=default"]
    assert result["picker"] == _site_of(result["areaRequests"][0]) == "default"
    assert result["current"] == "default" and result["pickerHidden"] is False
    assert result["calls"] == []  # nothing remembered, nothing written


def test_snapshots_picker_and_area_request_agree_on_the_remembered_site():
    result = _run_site_settle({"glimta.snapshot-site": "test"})
    assert result["areaRequests"] == ["/api/snapshots?site_id=test"]
    assert result["picker"] == _site_of(result["areaRequests"][0]) == "test"


def test_a_remembered_site_that_no_longer_exists_falls_back_to_the_default_and_is_forgotten():
    result = _run_site_settle({"glimta.snapshot-site": "gone"})
    assert result["areaRequests"] == ["/api/snapshots?site_id=default"]
    assert result["picker"] == _site_of(result["areaRequests"][0]) == "default"
    assert result["calls"] == [["remove", "glimta.snapshot-site"]]
    assert result["store"] == {}


def test_picking_a_site_remembers_it_and_reloads_its_areas():
    result = _run_site_settle({}, then=(
        "  el('snapshots-site-select').addEventListener('change', snapshotsSiteChanged);\n"
        "  el('snapshots-site-select').value = 'test';\n"
        "  el('snapshots-site-select').dispatchEvent(new Event('change')); await tick();\n"
    ))
    assert result["areaRequests"] == ["/api/snapshots?site_id=default", "/api/snapshots?site_id=test"]
    assert result["picker"] == "test" and result["current"] == "test"
    assert result["store"] == {"glimta.snapshot-site": "test"}


def test_creating_a_site_from_snapshots_selects_and_remembers_it():
    """The new site is remembered first, then loadSites() runs the same
    path a reload takes - so the picker, the variable, the store and the
    next area request all say the new site."""
    result = _run_site_settle({}, then="  await snapshotsCreateSite(); await tick();\n")
    assert result["current"] == "ofis" and result["picker"] == "ofis"
    assert result["store"] == {"glimta.snapshot-site": "ofis"}
    assert result["areaRequests"][-1] == "/api/snapshots?site_id=ofis"
    assert result["picker"] == _site_of(result["areaRequests"][-1])


def test_a_rejected_site_name_shows_the_apis_own_error_in_the_snapshots_row():
    """Same path as the wizard: the API's `error` sentence, through
    walktestErrorText, into the row's own .err box - no wording of ours."""
    prelude = _site_settle_prelude({}) + (
        "window.fetch = async (url, opts) => ({ ok: false, status: 400,"
        "  json: async () => ({ error: 'api.site_name_taken text', problem: 'taken', site_id: 'ofis' }) });\n"
        "(async () => {\n"
        "  await snapshotsCreateSite(); await tick();\n"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({\n"
        "    error: el('snapshots-site-error').textContent, hidden: el('snapshots-site-error').hidden,\n"
        "    current: currentSiteId, store: __store })]);\n"
        "})();\n"
    )
    out = _eval_index_js(_SITE_SETTLE_FUNCS, ["0"], prelude=prelude)
    result = json.loads(out[0])
    assert result["error"] == "api.site_name_taken text taken" and result["hidden"] is False
    assert result["current"] is None and result["store"] == {}  # nothing picked, nothing remembered


def test_the_wizard_and_both_rows_share_one_create_site_call():
    src = INDEX_HTML.read_text(encoding="utf-8")
    for caller in ("walktestCreateSite", "snapshotsCreateSite", "walktestSitesCreate"):
        assert "await createSite(name)" in _function_body(src, caller), caller
    assert src.count('action: "create_site"') == 1


def _seed_two_sites():
    """The default site (older) with area Salon, and a second site created
    after it with area Ofis - so /api/sites lists the second one first."""
    from datetime import datetime

    from glimta.core.snapshots import create_area, create_site, ensure_default_site

    default = ensure_default_site()
    create_area(default.site_id, "Salon")
    # created_at has whole seconds: two sites made in the same second tie,
    # and a tie keeps the directory order (alphabetical on NTFS, "default"
    # first). The second site is made a second later, as a person would.
    stamp = default.created_at
    while datetime.now().astimezone().isoformat(timespec="seconds") <= stamp:
        time.sleep(0.05)
    second = create_site("Test")
    create_area(second.site_id, "Ofis")


def test_the_snapshots_page_opens_on_the_default_site_in_a_browser():
    """The real page against the real mock server, nothing remembered (a
    fresh browser profile): the selected option and the listed areas are
    the default's, although the newer site is listed first."""
    _seed_two_sites()
    dom = _render_page_dom(path="/snapshots")
    picker = dom[dom.index('id="snapshots-site-select"') : dom.index("</select>", dom.index('id="snapshots-site-select"'))]
    assert re.search(r'<option value="default"[^>]*\bselected\b', picker), picker
    assert not re.search(r'<option value="test"[^>]*\bselected\b', picker), picker
    assert picker.index('value="test"') < picker.index('value="default"')  # newest first, as the API orders
    areas = dom[dom.index('id="snapshots-list"') : dom.index('id="snapshots-new-area"')]
    assert "Salon" in areas and "Ofis" not in areas


def test_both_pages_offer_the_new_site_row_in_a_browser():
    snapshots = _render_page_dom(path="/snapshots")
    block = snapshots[snapshots.index('id="snapshots-new-site"') : snapshots.index('id="snapshots-site-error"')]
    assert _EN["web.sites_new_site_label"] in block and _EN["web.sites_create_site"] in block
    assert f'placeholder="{_EN["web.sites_new_site_placeholder"]}"' in block
    # and it sits with the picker, above the area list
    assert snapshots.index('id="snapshots-site-picker"') < snapshots.index('id="snapshots-new-site"') < snapshots.index('id="snapshots-list"')

    sites = _render_page_dom(path="/walktests#/sites")
    block = sites[sites.index('id="walktests-sites-new-site"') : sites.index('id="walktests-sites-error"')]
    assert _EN["web.sites_new_site_label"] in block and _EN["web.sites_create_site"] in block
    assert f'placeholder="{_EN["web.sites_new_site_placeholder"]}"' in block
    assert sites.index('id="walktests-sites-table"') < sites.index('id="walktests-sites-new-site"')


# --- the shared shell - header, footer, sub-page heading --------------------
#
# Four routes, one page: the brand, the edition badge, the divider, the
# tabs and the controls group are the same markup everywhere, and every
# page's footer carries the version. History used to differ only because
# its boot never asked the server who it was.

_SHELL_PATHS = ("/", "/history", "/snapshots", "/walktests", "/license", "/hedy")


def _header(dom: str) -> str:
    return dom[re.search(r"<header[^>]*>", dom).start() : dom.index("</header>") + len("</header>")]


def _skeleton(markup: str) -> str:
    """The markup with everything a page decides at runtime taken out: text,
    hidden flags, aria-current, titles, selected options."""
    out = re.sub(r">[^<]*<", "><", markup)
    out = re.sub(r"<option[^>]*></option>", "", out)  # the picker's cards, listed at runtime
    out = out.replace('<header class="wrapped">', "<header>")  # measured at runtime (layoutHeader)
    out = re.sub(r'\s(hidden|selected)(="")?', "", out)
    out = re.sub(r'\s(title|aria-current)="[^"]*"', "", out)
    return out


def test_every_page_renders_the_same_header_and_a_footer_with_the_version():
    from glimta.version import version

    skeletons = {}
    for path in _SHELL_PATHS:
        dom = _render_page_dom(path=path)
        header = _header(dom)
        # left: wordmark, edition badge, then the divider and the tabs; right: the controls
        assert header.index("<h1>") < header.index('id="license-note"') < header.index('class="divider"') \
            < header.index('id="nav-live"') < header.index('id="nav-history"') \
            < header.index('id="nav-snapshots"') < header.index('id="nav-walktests"') \
            < header.index('id="nav-hedy"') < header.index('class="controls-right"'), path
        badge = re.search(r'<span class="edition" id="license-note"([^>]*)>([^<]*)</span>', header)
        assert badge and "hidden" not in badge.group(1) and badge.group(2) == "Community Edition", (path, header)
        footer = dom[dom.index("<footer") : dom.index("</footer>")]
        assert f"v{version()}" in footer and 'id="footer-version" hidden' not in footer, path
        skeletons[path] = _skeleton(header)
    assert len(set(skeletons.values())) == 1, skeletons


def test_the_history_page_keeps_the_scan_controls_hidden():
    dom = _render_page_dom(path="/history")
    header = _header(dom)
    for marker in ('id="meta"', 'id="iface-picker"', 'id="rescan"'):
        block = header[header.index(marker) : header.index(">", header.index(marker)) + 1]
        assert "hidden" in block, (marker, block)


def test_no_page_shows_a_back_to_button():
    """The breadcrumb is the one way back. Not even the running-snapshot
    screen has one - its heading carries the "Snapshots / site" crumb - so
    no "Back to" text exists at all."""
    for path in _SHELL_PATHS + ("/walktests#/sites",):
        dom = _render_page_dom(path=path)
        for m in re.finditer(r"<button([^>]*)>([^<]*)</button>", dom):
            assert not m.group(2).startswith("Back to"), (path, m.group(0))
    back_keys = sorted(k for k, v in _EN.items() if k.startswith("web.") and isinstance(v, str) and v.startswith("Back to"))
    assert back_keys == []
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "snapshots-run-back" not in src and "web.snapshots_back" not in src
    run = src[src.index('<div id="snapshots-run" hidden>') : src.index('id="snapshots-run-bar"')]
    assert '<p class="meta crumbs"><a href="#" id="snapshots-run-crumb-root"></a> / <a href="#" id="snapshots-run-crumb-site"></a></p>' in run
    assert '<div class="subpage-title"><h2 id="snapshots-run-area"></h2></div>' in run


def test_the_default_site_row_has_a_disabled_delete_described_by_the_note_in_a_browser():
    dom = _render_page_dom(path="/walktests#/sites")
    row = re.search(r'<tr class="site">.*?</tr>', dom, re.S)
    assert row, dom[-2000:]
    delete = re.search(r'<button class="danger"([^>]*)>', row.group(0))
    assert delete, row.group(0)
    attrs = delete.group(1)
    assert "disabled" in attrs and f'title="{_EN["web.sites_default_locked"]}"' in attrs
    assert 'aria-describedby="walktests-sites-default-note"' in attrs
    assert '<svg class="lock"' in row.group(0)
    note = dom[dom.index('id="walktests-sites-default-note"') : dom.index("</p>", dom.index('id="walktests-sites-default-note"'))]
    assert _EN["web.sites_default_note"] in note
    assert _EN["web.sites_default_locked"] not in row.group(0).replace(f'title="{_EN["web.sites_default_locked"]}"', "")


def test_the_sites_page_marks_the_default_the_api_names_not_a_built_in_id():
    """Which row is locked comes from /api/sites' default_site_id: served
    "ev", the page locks Ev and offers to delete "default"."""
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `<table id=\"walktests-sites-table\"><tbody></tbody></table>"
        "<div id=\"walktests-sites-error\" hidden></div>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        + _WALKTEST_T
        + "let walktestSiteId = null; let walktestSitesEdit = null; let walktestSitesConfirm = null;\n"
        "let walktestSitesData = []; let walktestDefaultSiteId = null;\n"
        "window.fetch = async (url) => ({ ok: true, status: 200, json: async () => (\n"
        "  url === '/api/sites'\n"
        "    ? { sites: [{site_id: 'ev', site_name: 'Ev', area_count: 0, snapshot_count: 0, walktest_count: 0},\n"
        "                {site_id: 'default', site_name: 'Home', area_count: 0, snapshot_count: 0, walktest_count: 0}],\n"
        "        default_site_id: 'ev' }\n"
        "    : { areas: [] }) });\n"
        "(async () => {\n"
        "  await loadWalktestSitesData(); renderWalktestSites(walktestSitesData);\n"
        "  const rows = [...document.querySelectorAll('#walktests-sites-table tbody tr.site')]\n"
        "    .map((tr) => [tr.children[0].textContent.split('\\u00a0·')[0], tr.querySelector('button.danger').disabled]);\n"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({ rows, def: walktestDefaultSiteId })]);\n"
        "})();\n"
    )
    out = _eval_index_js(
        ("loadWalktestSitesData", "renderWalktestSites", "fitTables", "_walktestSiteRow", "siteDisplayName", "_siteCountPieces", "_walktestSitesIs",
         "walktestSiteQueryFor", "walktestShowError", "_cell", "_lockIcon"),
        ["0"], prelude=prelude,
    )
    result = json.loads(out[0])
    assert result["def"] == "ev"
    assert result["rows"] == [["Ev", True], ["Home", False]]


def test_history_boot_asks_only_who_the_server_is():
    """History's boot reads /api/interfaces for the edition, the version
    and the stale notice - and starts nothing: no scan, no authorisation
    offer, no timer. (The footer's authorisation STATE is read on every
    page, by the page-level call, not by this boot - see below.)"""
    ids = ["meta", "iface-picker", "history", "history-crumb-root", "rescan", "autoscan", "link",
           "panels", "legend", "unplaced", "payload", "vendor", "table", "table-title", "iface-label",
           "iface", "notice", "license-note", "footer-version", "history-intro",
           "license-link", "footer-license-page"]  # the badge's link and the footer's
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', `"
        + "".join(f'<div id="{i}"></div>' for i in ids)
        + "<div class=\"controls\"></div><select id=\"iface\"></select>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        "const SVG = 'http://www.w3.org/2000/svg';\n"
        "function t(key, params) { return key + (params ? ' ' + JSON.stringify(params) : ''); }\n"
        "const HISTORY_MODE = true;\n"
        "const LIVE_ONLY = ['rescan', 'autoscan', 'link', 'panels', 'legend', 'unplaced', 'payload', 'vendor', 'table', 'table-title'];\n"
        "const LINK = null;\n"
        "let INTERFACES = []; let scanInterface = null; let chosenInterface = null; let server = null;\n"
        "let license = null; let version = null; let rememberedInterfaceApplied = false;\n"
        "function loadHistoryList() {}\n"
        "function applyRememberedInterface() {}\n"
        "function usableInterface() { return false; }\n"
        "function describeInterface(i) { return i.name; }\n"
        "const fetched = []; const timers = [];\n"
        "window.fetch = async (url) => { fetched.push(url); return { ok: true, json: async () => ({\n"
        "  interfaces: [{ name: 'wlp2s0', bands: [] }, { name: 'wlx0', bands: [] }],\n"
        "  server: { stale: true }, license: { ai: false }, version: '9.9.9' }) }; };\n"
        "const _si = window.setInterval, _st = window.setTimeout;\n"
        "window.setInterval = (...a) => { timers.push('interval'); return _si(...a); };\n"
        "window.setTimeout = (...a) => { timers.push('timeout'); return _st(...a); };\n"
        "const tick = () => new Promise((r) => _st(r, 20));\n"
        "(async () => {\n"
        "  bootHistory(); await tick();\n"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify({\n"
        "    fetched, timers, picker: el('iface-picker').hidden, meta: el('meta').hidden,\n"
        "    badge: el('license-note').textContent, version: el('footer-version').textContent,\n"
        "    notice: el('notice').textContent })]);\n"
        "})();\n"
    )
    out = _eval_index_js(
        ("bootHistory", "loadInterfaces", "withConnections", "renderPicker", "ifaceTitle", "renderLicense", "renderFooterVersion", "showNotice", "_pageIntro", "svgEl", "buildSnapshotsSurface"),
        ["0"], prelude=prelude,
    )
    result = json.loads(out[0])
    assert result["fetched"] == ["/api/interfaces"]
    assert result["timers"] == []
    assert result["picker"] is True and result["meta"] is True  # two cards listed, still no picker
    assert result["badge"] == "web.tier_ai_off"
    assert result["version"] == 'web.footer_version {"version":"9.9.9"}'
    assert result["notice"] == "web.notice_stale_server"
    src = INDEX_HTML.read_text(encoding="utf-8")
    # The footer's authorisation state is read on every page, History
    # included: GET /api/authorize is a pkcheck read that never prompts
    # (api_authorize_status). What History never does is OFFER it - no
    # bindAuthorizeOffer, no scan, no poll - on its own boot.
    assert "\nrefreshAuthorizeStatus();" in src
    boot = _function_body(src, "bootHistory")
    for forbidden in ("refreshAuthorizeStatus", "bindAuthorizeOffer", "authorizeCommand", "load(", "startLinkPolling", "pollAutoscan", "setInterval"):
        assert forbidden not in boot, forbidden


def test_localClock_shows_only_the_time_for_todays_stamp():
    """In the zone the page reports: a stamp from right now is today's there
    too; a January night is another day and keeps its date; the
    pass-through cases stay untouched."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).replace(microsecond=0)
    out = _eval_index_js(("localTime", "localClock"), [
        f'localClock("{now.isoformat()}")',
        'localClock("2026-01-15T23:30:05Z")',
        'localClock("")',
        'localClock("2026-09-17 13:56:35")',
    ])
    assert out[0] == _page_clock(now).strftime("%H:%M:%S")
    assert out[1] == _shown_at("2026-01-15T23:30:05+00:00")
    assert out[2:] == ["", "2026-09-17 13:56:35"]


def test_the_sub_pages_share_the_heading_pattern():
    """Crumb, then the subject as the page's largest heading, then the dim
    summary line - the same three elements in the same order on the
    snapshot summary, the walk-test report, the area detail and Sites."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    for block_id, crumb_root, title_id, subtitle_id in (
        ("snapshots-summary", "snapshots-crumb-root", "snapshots-summary-title", "snapshots-summary-subtitle"),
        ("walktests-end", "walktests-end-crumb-root", "walktests-end-title", "walktests-end-meta"),
        ("walktests-area", "walktests-crumb-root", "walktests-area-title", "walktests-area-meta"),
        ("walktests-sites", "walktests-sites-crumb-root", "walktests-sites-title", None),
    ):
        block = src[src.index(f'id="{block_id}"') :]
        crumb = block.index(f'id="{crumb_root}"')
        title = block.index(f'id="{title_id}"')
        assert crumb < title, block_id
        assert 'class="meta crumbs"' in block[: crumb], block_id
        assert '<div class="subpage-title"><h2' in block[: title], block_id
        if subtitle_id:
            assert title < block.index(f'id="{subtitle_id}"'), block_id
    assert ".subpage-title h2 { font-size: 1.25rem;" in src  # larger than a section's h2 (.95rem)
    assert "&rsaquo;" not in src  # one separator, "/"


def test_the_snapshot_result_strip_sits_above_the_heading_and_only_after_a_run():
    src = INDEX_HTML.read_text(encoding="utf-8")
    block = src[src.index('id="snapshots-summary"') :]
    assert block.index('id="snapshots-summary-notice"') < block.index('id="snapshots-crumb-root"')
    assert '<div class="result-strip" id="snapshots-summary-notice" hidden></div>' in block
    assert ".result-strip {\n    border-left: 2px solid #7fb58a;" in src
    show = _function_body(src, "showSnapshotSummaryScreen")
    assert 'strip.textContent = result || "";' in show and "strip.hidden = !result;" in show
    assert "showNotice(t(\"web.snapshots_done_notice\"" not in src


def test_button_roles_are_classes_on_the_right_buttons():
    src = INDEX_HTML.read_text(encoding="utf-8")
    css = src[: src.index("</style>")]
    assert "button.primary { background: var(--accent); color: var(--bg);" in css
    assert "button.quiet, a.quiet {" in css and "button.danger { color: var(--bad); }" in css
    assert "button:disabled { opacity: .5; cursor: not-allowed; }" in css
    assert '<button id="rescan" class="primary">' in src
    assert '<button id="autoscan-start" class="primary">' in src
    assert '<button id="walktests-start" class="primary">' in src
    assert '<a href="#/sites" id="walktests-manage" class="quiet">' in src
    # every Delete is destructive: the two-step's first button and its "yes"
    # (two more for the AI analysis page's conversation list, two for an
    # imported record's Remove on the History page)
    assert src.count('.className = "danger"') == 10
    dom = _render_page_dom()
    assert '<button id="rescan" class="primary">' in dom


# --- shell fixes from a real-machine review ---------------------------------


def _style_and_header() -> str:
    """The page's own stylesheet and header, for a geometry test: what the
    browser lays out is the real CSS against the real markup, with the
    texts the page would have filled in."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    style = src[src.index("<style>") : src.index("</style>") + len("</style>")]
    header = src[src.index("<header>") : src.index("</header>") + len("</header>")]
    return json.dumps(style + header)  # a JS string literal


_HEADER_FILL = (
    "const el = (id) => document.getElementById(id);\n"
    "el('license-note').textContent = 'Community Edition'; el('license-note').hidden = false;\n"
    "for (const [id, key] of [['nav-live', 'web.nav_live'], ['nav-history', 'web.nav_history'],"
    " ['nav-snapshots', 'web.nav_snapshots'], ['nav-walktests', 'web.nav_walktests'],"
    " ['nav-hedy', 'web.nav_hedy']]) el(id).textContent = EN[key];\n"
    "el('nav-live').setAttribute('aria-current', 'page');\n"
    "el('meta').textContent = '18 networks · 4 hidden · 10:49:49';\n"
    "el('iface-label').textContent = EN['web.iface_label']; el('iface-picker').hidden = false;\n"
    "for (const n of ['wlp2s0', 'wlx025a563e91c4']) { const o = document.createElement('option'); o.textContent = n; el('iface').appendChild(o); }\n"
    "el('rescan').textContent = EN['web.rescan'];\n"
    "const tick = () => new Promise((r) => setTimeout(r, 30));\n"
    "const geometry = () => ({ wrapped: document.querySelector('header').classList.contains('wrapped'),"
    " brandLeft: document.querySelector('.brand').getBoundingClientRect().left,"
    " metaLeft: el('meta').getBoundingClientRect().left,"
    " rescanRight: el('rescan').getBoundingClientRect().right,"
    " headerRight: document.querySelector('header').getBoundingClientRect().right });\n"
)


def _header_geometry_prelude(widths) -> str:
    """Lay the real header out at each body width in turn - a window the
    header cannot resize itself, but the body's width is what it wraps
    against - and read where things landed after the observer ran."""
    steps = "".join(
        f"  document.body.style.width = '{w}px'; layoutHeader(); await tick(); out.push([{w}, geometry()]);\n"
        for w in widths
    )
    return (
        f"document.body.insertAdjacentHTML('beforeend', {_style_and_header()});\n"
        f"const EN = {json.dumps({k: v for k, v in _EN.items() if k.startswith(('web.nav_', 'web.iface_label', 'web.rescan'))})};\n"
        + _HEADER_FILL
        + "layoutHeader();\n"
        "(async () => {\n"
        "  const out = [];\n"
        + steps
        + "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
        "})();\n"
    )


def test_a_wrapped_header_puts_the_status_at_the_brands_left_edge_whatever_the_width():
    """1000 and 1280 wide: if the header is on two rows, the status starts
    where the brand does and Rescan ends where the header does; 1860: one
    row, no class, the status well to the right of the brand."""
    out = _eval_index_js(("layoutHeader",), ["0"],
                         prelude=_header_geometry_prelude([1000, 1280, 1860]),
                         args=["--window-size=1900,800"])
    result = {int(w): g for w, g in json.loads(out[0])}
    assert result[1000]["wrapped"] is True, result
    for width in (1000, 1280):
        g = result[width]
        if g["wrapped"]:
            assert abs(g["metaLeft"] - g["brandLeft"]) < 1, (width, g)
            assert abs(g["rescanRight"] - g["headerRight"]) < 1, (width, g)
    wide = result[1860]
    assert wide["wrapped"] is False and wide["metaLeft"] > wide["brandLeft"] + 300, wide


def test_the_header_comes_back_to_one_row_when_the_window_grows_and_wraps_again_when_it_shrinks():
    """Measured with the class off each time, so the full-width row
    cannot keep itself wrapped. layoutHeader is driven directly here -
    headless --dump-dom delivers no ResizeObserver notification after the
    first one (measured 2026-09-23) - so the page's two triggers, the
    observer on the header and the window's resize event, are checked as
    registered. The observer settles by construction: a toggle changes
    the header's box once, the re-run measures with the class off and
    reaches the same answer, and the box stops changing."""
    out = _eval_index_js(("layoutHeader",), ["0"],
                         prelude=_header_geometry_prelude([1000, 1860, 1000, 1860]),
                         args=["--window-size=1900,800"])
    result = [g["wrapped"] for _, g in json.loads(out[0])]
    assert result == [True, False, True, False]
    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "layoutHeader")
    assert body.index('classList.remove("wrapped")') < body.index("getBoundingClientRect") < body.index('classList.toggle("wrapped", wrapped)')
    assert "@media (max-width: 900px)" not in src
    assert 'new ResizeObserver(layoutHeader).observe(document.querySelector("header"));' in src
    assert 'window.addEventListener("resize", layoutHeader);' in src


@pytest.mark.parametrize("lang", ("en", "tr", "de"))
def test_the_real_page_marks_the_header_wrapped_at_1000px_and_not_at_1860px(lang):
    """In German and Turkish too: their headers are the widest,
    and fit one row at 1860 only with the picker capped (#iface)."""
    narrow = _header(_render_page_dom(args=["--window-size=1000,800"], lang=lang))
    assert narrow.startswith('<header class="wrapped">'), narrow[:80]
    wide = _header(_render_page_dom(args=["--window-size=1860,800"], lang=lang))
    assert wide.startswith("<header>"), wide[:80]


# The header as the mock server's page lays it out: two cards, so the
# picker is on screen, its first line "wlx025a563e91c4 (bands unknown,
# connected to bvj)" and longer in each translation.
_HEADER_READY = ("document.querySelector('#rescan').textContent.trim()"
                 " && !document.querySelector('#iface-picker').hidden"
                 " && document.querySelector('#iface').options.length === 2"
                 " && document.querySelector('#meta').textContent.trim()")
_HEADER_EXPR = """(() => {
  const box = (e) => { const r = e.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width }; };
  const lines = (e) => { const range = document.createRange(); range.selectNodeContents(e);
    return new Set([...range.getClientRects()].filter((r) => r.width > 0).map((r) => Math.round(r.top))).size; };
  const select = document.querySelector('#iface');
  const out = { scrollWidth: document.scrollingElement.scrollWidth, clientWidth: document.scrollingElement.clientWidth,
    header: box(document.querySelector('header')), rescan: box(document.querySelector('#rescan')),
    rescanLines: lines(document.querySelector('#rescan')), iface: box(select),
    title: select.title, selected: select.options[select.selectedIndex].textContent };
  const other = [...select.options].find((o) => !o.selected && !o.disabled);
  select.value = other.value; select.dispatchEvent(new Event('change'));
  out.titleAfter = select.title; out.otherText = other.textContent;
  return out; })()"""


@pytest.mark.parametrize("lang", ("en", "tr", "sv", "de"))
@pytest.mark.parametrize("width", (600, 1400))
def test_the_header_with_two_cards_keeps_rescan_whole_inside_the_window(width, lang):
    """In German at 600px Rescan stood 80px past the window's edge
    and the page scrolled sideways; at 1400 it broke onto two lines. On
    the real page with the mock's two cards, in every language: no sideways
    scroll, Rescan inside the window and the header and on one line, the
    picker no wider than its cap and its selected line in full in its
    title, before and after a pick. NEGATIVE CONTROL: the header rules
    taken out (.controls-right, .header-actions, #iface-picker,
    #iface, #rescan) and the 600 case scrolls sideways in every language
    (German 680px, Turkish 720px of a 577px page)."""
    r = _measure_served_page(_HEADER_EXPR, width, ready=_HEADER_READY, lang=lang)
    assert r["scrollWidth"] == r["clientWidth"], (width, lang, r)
    assert r["rescan"]["left"] >= r["header"]["left"] - 0.5 and r["rescan"]["right"] <= r["header"]["right"] + 0.5, (width, lang, r)
    assert 0 <= r["rescan"]["left"] and r["rescan"]["right"] <= r["clientWidth"], (width, lang, r)
    assert r["rescanLines"] == 1, (width, lang, r)
    assert r["iface"]["width"] <= 15 * 16 + 0.5, (width, lang, r)
    assert r["title"] == r["selected"] and "bvj" in r["title"], (width, lang, r)
    assert r["titleAfter"] == r["otherText"] != r["title"], (width, lang, r)


def test_a_sub_page_shows_one_heading_the_sections_title_hidden():
    """2: the subject (area name, run time, "Sites and areas") is the only
    visible h2 on the snapshot summary, the report, the area detail and
    Sites; the section title stays with the list screens."""
    ids = "".join(f'<div id="walktests-{s}" hidden></div>' for s in
                  ["entry", "step-site", "step-areas", "step-settings", "run", "area", "end", "sites"])
    prelude = (
        f"document.body.insertAdjacentHTML('beforeend', `<h2 id=\"walktests-title\"></h2>{ids}"
        "<div id=\"snapshots-areas\"></div><div id=\"snapshots-run\" hidden></div>"
        "<div id=\"snapshots-summary\" hidden><div id=\"snapshots-summary-notice\" hidden></div></div>`);\n"
        "const el = (id) => document.getElementById(id);\n"
        "const WALKTEST_SCREENS = ['entry', 'step-site', 'step-areas', 'step-settings', 'run', 'area', 'end', 'sites'];\n"
        "const WALKTEST_SUBPAGES = ['end', 'area', 'sites'];\n"
        "let summaryAreaId = null; function loadSnapshotSummary() {}\n"
        "let currentSiteId = 'default'; let snapshotsMark = null;\n"  # the summary's address
        "const tick = () => new Promise((r) => setTimeout(r, 5));\n"
        "(async () => {\n"
        "  await tick(); const out = {};\n"
        "  for (const s of ['entry', 'end', 'area', 'sites', 'run']) { showWalktestScreen(s); out[s] = el('walktests-title').hidden; }\n"
        "  showSnapshotSummaryScreen('salon'); out.summary = el('snapshots-areas').hidden;\n"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
        "})();\n"
    )
    out = _eval_index_js(("showWalktestScreen", "showSnapshotSummaryScreen", "hashNavigate", "snapshotsHash"),
                         ["0"], prelude=prelude)
    result = json.loads(out[0])
    # the list screen ("entry") hides the section title too: its intro box is the heading
    assert result == {"entry": True, "end": True, "area": True, "sites": True, "run": False, "summary": True}
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "snapshots-title" not in src  # the Snapshots section h2 is gone; the intro box is the heading
    assert ".subpage-title h2 { font-size: 1.25rem; font-weight: 600;" in src
    # the real Sites page: the section title hidden, the subject visible
    dom = _render_page_dom(path="/walktests#/sites")
    assert re.search(r'<h2 id="walktests-title" hidden(="")?>', dom), dom[dom.index('id="walktests-title"') - 10 :][:120]
    assert re.search(r'<h2 id="walktests-sites-title">Sites and areas</h2>', dom)


def test_details_waits_for_the_first_snapshot_and_the_summary_carries_the_take_button():
    """An area with no snapshot has its Details disabled, the title
    saying what to do; the summary's "Take one more snapshot" is the page
    action beside its heading, primary, and stays whatever the growth
    sentence says - the strip keeps the sentence only."""
    data = copy.deepcopy(_AREA_DATA)
    data["areas"][0]["snapshot_count"] = 0
    result = _run_area_delete(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(data)});"
        "  return JSON.stringify([...document.querySelectorAll('#snapshots-list tbody tr')].map((tr) => {"
        "    const b = [...tr.querySelectorAll('button')].find((x) => x.textContent === 'web.snapshots_details');"
        "    return [b.disabled, b.title]; }));"
        "})()"
    )
    assert result[0] == [True, "web.snapshots_details_locked"]
    assert all(row == [False, ""] for row in result[1:]), result
    assert _EN["web.snapshots_details_locked"] == "Take the first snapshot to see details."
    src = INDEX_HTML.read_text(encoding="utf-8")
    head = src[src.index('id="snapshots-summary-title"') : src.index('id="snapshots-summary-subtitle"')]
    assert '<span class="subpage-actions"><button id="snapshots-growth-more" class="primary"></button></span>' in head
    strip = src[src.index('<div id="snapshots-growth" class="growth-strip">') : src.index('id="snapshots-span"')]
    assert "<button" not in strip
    # a summary with nothing behind it goes back to the list
    load = _function_body(src, "loadSnapshotSummary")
    assert "if (!data.sources.length && !(data.excluded || []).length) {" in load
    assert "loadSnapshotsAreas();" in load[load.index("data.sources.length") :]


def test_action_buttons_share_one_width_so_rename_lines_up():
    """7: on Sites, every Rename starts at the same x and every Delete has
    the same width - the locked one's lock does not widen its row."""
    prelude = (
        _WALKTEST_SITES_PRELUDE
        + f"document.body.insertAdjacentHTML('beforeend', {json.dumps(INDEX_HTML.read_text(encoding='utf-8').split('<style>')[1].split('</style>')[0].join(['<style>', '</style>']))});\n"
        # the real words on the buttons: the stub's key names are three times
        # as wide and would swamp the shared minimum width being checked
        f"const EN = {json.dumps({k: _EN[k] for k in ('web.sites_rename', 'web.walktest_delete', 'web.sites_default_locked')})};\n"
        "t = (key, params) => EN[key] || (key + (params ? ' ' + JSON.stringify(params) : ''));\n"
        "(async () => {\n"
        "  await tick(); renderWalktestSites(walktestSitesData);\n"
        "  const buttons = (text) => [...document.querySelectorAll('#walktests-sites-table td.actions button')]"
        "    .filter((b) => b.textContent === text).map((b) => b.getBoundingClientRect());\n"
        "  const out = { renameLefts: buttons('Rename').map((r) => r.left),"
        "    deleteWidths: buttons('Delete').map((r) => r.width), rows: document.querySelectorAll('#walktests-sites-table tr').length };\n"
        "  document.getElementById('o').textContent = JSON.stringify([JSON.stringify(out)]);\n"
        "})();\n"
    )
    out = _eval_index_js(
        ("renderWalktestSites", "fitTables", "_walktestSiteRow", "siteDisplayName", "_siteCountPieces", "_walktestSitesIs", "_cell", "_lockIcon"),
        ["0"], prelude=prelude,
    )
    result = json.loads(out[0])
    assert result["rows"] == 4 and len(result["renameLefts"]) == 4 and len(result["deleteWidths"]) == 4
    assert max(result["renameLefts"]) - min(result["renameLefts"]) < 1, result
    assert max(result["deleteWidths"]) - min(result["deleteWidths"]) < 1, result
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "#walktests-sites-table td.actions button, #snapshots-list td.actions button { min-width: 6.4rem; text-align: center; }" in src


# --- format chips, "Saved to", the file picker -----------------------------
#
# These run with the page's REAL stylesheet injected: whether a hidden native
# control is still focusable, and whether a tick is drawn, are questions about
# the CSS, and the lifted-function harness has none of its own.

def _page_style_prelude() -> str:
    css = INDEX_HTML.read_text(encoding="utf-8").split("<style>")[1].split("</style>")[0]
    return f"document.head.insertAdjacentHTML('beforeend', {json.dumps('<style>' + css + '</style>')});\n"


def _real_t_prelude() -> str:
    return (
        "const LOCALE = { lang: 'en', messages: "
        + json.dumps(_EN, ensure_ascii=False)
        + " };\nconst MESSAGES = LOCALE.messages;\n"
    )


def _run_chips(expr):
    out = _eval_index_js(
        _FORMAT_PICKER_FUNCS, [expr],
        prelude=_FORMAT_PICKER_PRELUDE + _page_style_prelude(),
    )
    return json.loads(out[0])


def test_clicking_a_chip_label_ticks_its_format_and_take_sends_it():
    """The chip is the label: a click anywhere on it toggles the real
    checkbox, so chosenSnapshotFormats() and the POST follow unchanged.
    The json chip is locked on: a click on it changes nothing."""
    result = _run_chips(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
        "  const chip = (f) => [...document.querySelectorAll('#snapshots-formats label')]"
        "    .find((l) => l.querySelector('input').value === f);"
        "  chip('csv').querySelector('span').click();"
        "  const afterCsv = chosenSnapshotFormats();"
        "  chip('json').click();"
        "  const afterJson = chosenSnapshotFormats();"
        f"  startSnapshot({json.dumps(_AREA_DATA['areas'][0]['area_id'])});"
        "  return JSON.stringify({ afterCsv, afterJson,"
        "    sent: JSON.parse(__fetchCalls[0].opts.body).formats });"
        "})()"
    )
    assert result == {"afterCsv": ["json", "csv"], "afterJson": ["json", "csv"], "sent": ["json", "csv"]}


def test_format_chips_and_the_file_field_stay_focusable_and_displayed():
    """The native controls are hidden from sight only - each one takes
    focus and is not display:none, so Tab and Space reach them as before.
    The locked json chip is the one exception, by design: disabled,
    it takes no focus - checked in its own test."""
    history = INDEX_HTML.read_text(encoding="utf-8")
    start = history.index('<div id="history-import"')
    end = history.index("</div>", history.index('id="import-error"')) + len("</div>")
    prelude = (
        _FORMAT_PICKER_PRELUDE + _page_style_prelude()
        + f"document.body.insertAdjacentHTML('beforeend', {json.dumps(history[start:end])});\n"
    )
    out = _eval_index_js(
        _FORMAT_PICKER_FUNCS,
        ["(function() {"
         f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
         "  const controls = [...document.querySelectorAll('#snapshots-formats input:not(:disabled)'),"
         "    document.getElementById('import-file')];"
         "  return JSON.stringify(controls.map((c) => { c.focus(); return {"
         "    focused: document.activeElement === c,"
         "    display: getComputedStyle(c).display }; }));"
         "})()"],
        prelude=prelude,
    )
    result = json.loads(out[0])
    assert len(result) == 3, result  # csv, anon-json, the file field (json is locked)
    for control in result:
        assert control["focused"] is True, result
        assert control["display"] != "none", result


def test_a_ticked_chip_draws_a_mark_and_keeps_its_width():
    """Decision 3: a ticked chip draws a tick (not only a colour); an
    unticked one keeps the tick's room empty, so ticking never resizes it."""
    result = _run_chips(
        "(function() {"
        f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
        # csv, not json: json is locked on and cannot be unticked
        "  const input = document.querySelector('#snapshots-formats input[value=\"csv\"]');"
        "  const face = input.nextElementSibling;"
        "  const look = () => ({ width: face.getBoundingClientRect().width,"
        "    tick: getComputedStyle(face, '::before').borderRightColor });"
        "  const off = look(); input.click(); const on = look();"
        "  return JSON.stringify({ on, off });"
        "})()"
    )
    assert result["on"]["tick"] == "rgb(111, 179, 210)", result  # --accent
    assert result["off"]["tick"] == "rgba(0, 0, 0, 0)", result
    assert result["on"]["width"] == result["off"]["width"], result


def test_the_two_hidden_controls_get_a_visible_focus_ring():
    """The two hidden native boxes draw the ring on the label they show
    through - the SAME ring every other control draws (one
    rule, not two styles), and the only two selectors that reach past the
    control itself."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert ("button:focus-visible, a:focus-visible, select:focus-visible, input:focus-visible,\n"
            "  .chip-group input:focus-visible + span,\n"
            "  .file-pick input:focus-visible + label {\n"
            "    outline: 2px solid var(--accent); outline-offset: 2px;") in src
    assert [s for s in re.findall(r"([.#\w-]+(?: [.#\w-]+)*):focus-visible \+", src)] == [
        ".chip-group input", ".file-pick input", ".chip-group input", ".file-pick input"]
    assert "outline: none" not in _function_body(src, "formatChip")
    assert "input.txt:focus { border-color: var(--accent); }" in src  # no outline:none any more


def test_saved_to_line_shows_the_servers_path_and_is_absent_without_one():
    """The server's own spelling, after a folder mark; no field, or an
    empty one, and there is no line at all."""
    result = _run_chips(
        "(function() {"
        "  const line = () => { const p = el('snapshots-saved-to');"
        "    return { hidden: p.hidden, text: p.textContent,"
        "      icon: !!p.querySelector('svg.folder[aria-hidden=\"true\"]') }; };"
        f"  renderSnapshotsAreas({json.dumps({**_AREA_DATA, 'saved_to': '~/.local/share/glimta/sites/kafe/'})});"
        "  const shown = line();"
        "  const node = el('snapshots-saved-to').firstChild;"
        f"  renderSnapshotsAreas({json.dumps({**_AREA_DATA, 'saved_to': '~/.local/share/glimta/sites/kafe/'})});"
        "  shown.kept = el('snapshots-saved-to').firstChild === node;"
        f"  renderSnapshotsAreas({json.dumps({**_AREA_DATA, 'saved_to': ''})});"
        "  const empty = line();"
        f"  renderSnapshotsAreas({json.dumps(_AREA_DATA)});"
        "  const missing = line();"
        "  return JSON.stringify({ shown, empty, missing });"
        "})()"
    )
    # the same path again leaves the line's nodes alone (a selection survives)
    assert result["shown"] == {
        "hidden": False, "icon": True, "kept": True,
        "text": 'web.saved_to {"path":"~/.local/share/glimta/sites/kafe/"}',
    }
    assert result["empty"] == {"hidden": True, "text": "", "icon": False}
    assert result["missing"] == {"hidden": True, "text": "", "icon": False}


def test_the_autoscan_panel_draws_the_saved_to_line_from_its_status():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert 'renderSavedTo("autoscan-saved-to", status.saved_to);' in _function_body(src, "renderAutoscan")
    assert 'renderSavedTo("snapshots-saved-to", data.saved_to);' in _function_body(src, "renderSnapshotsAreas")
    import html as _html

    from glimta.core.dirs import display_dir

    dom = _render_page_dom()
    line = dom[dom.index('id="autoscan-saved-to"') : dom.index("</p>", dom.index('id="autoscan-saved-to"'))]
    # the folder as the server spells it for this platform (display_dir):
    # ~/.../glimta/scans/ on Linux, the native path with a backslash on Windows
    assert "Saved to " in line and _html.escape(display_dir(scans_root())) in line and 'class="folder"' in line


_SIZE_CASES = [
    (0, "0 bytes"), (1, "1 byte"), (999, "999 bytes"), (1000, "1 kB"),
    (999_499, "999 kB"), (999_500, "1.0 MB"), (1_000_000, "1.0 MB"),
    (38_000, "38 kB"), (1_400_000, "1.4 MB"),
]


def test_file_sizes_are_decimal_and_pick_the_unit_after_rounding():
    """Decision 2: 1000-based, as GNOME Files counts; 999 500 bytes rounds to
    1000 kB, which is shown as 1.0 MB, never "1000 kB"."""
    out = _eval_index_js(
        ("t", "fmt", "formatSize"), [f"formatSize({n})" for n, _ in _SIZE_CASES],
        prelude=_real_t_prelude(),
    )
    assert out == [text for _, text in _SIZE_CASES]


_IMPORT_INFO_PRELUDE = (
    "document.body.insertAdjacentHTML('beforeend', `"
    "<input type=\"file\" id=\"import-file\"><span id=\"import-file-info\" hidden></span><p id=\"import-note\"></p><div id=\"import-package-notes\"></div>"
    "<button id=\"import-add\" disabled></button><button id=\"import-view\" disabled></button>`);\n"
    "const el = (id) => document.getElementById(id);\n"
    "function pick(name, size) { const dt = new DataTransfer();"
    "  dt.items.add(new File([new Uint8Array(size)], name)); el('import-file').files = dt.files;"
    "  syncImportButtons(); }\n"
    "function info() { const i = el('import-file-info');"
    "  return { hidden: i.hidden, text: i.textContent, title: i.title,"
    "    add: el('import-add').disabled, view: el('import-view').disabled }; }\n"
)


def test_the_chosen_files_name_and_size_follow_the_field():
    """Shown when a file is picked, replaced by the next pick, and
    cleared with the field - the same call a successful Import/View makes."""
    out = _eval_index_js(
        ("t", "fmt", "formatSize", "syncImportButtons"),
        ["(function() {"
         "  pick('2026-09-05_20-24-17.json', 38000); const first = info();"
         "  pick('other.json', 999); const second = info();"
         "  el('import-file').value = ''; syncImportButtons(); const cleared = info();"
         "  return JSON.stringify({ first, second, cleared });"
         "})()"],
        prelude=_real_t_prelude() + _IMPORT_INFO_PRELUDE,
    )
    result = json.loads(out[0])
    assert result["first"] == {"hidden": False, "text": "2026-09-05_20-24-17.json · 38 kB",
                               "title": "2026-09-05_20-24-17.json", "add": False, "view": False}
    assert result["second"]["text"] == "other.json · 999 bytes"
    assert result["cleared"] == {"hidden": True, "text": "", "title": "", "add": True, "view": True}


def test_a_long_file_name_is_cut_not_overflowing():
    """One line, an ellipsis, the whole name in the tooltip (above)."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    rule = src[src.index("#import-file-info {") : src.index("}", src.index("#import-file-info {"))]
    for decl in ("overflow: hidden", "text-overflow: ellipsis", "white-space: nowrap", "max-width"):
        assert decl in rule


def test_the_file_picker_is_a_label_for_the_native_field():
    """The field opens natively through for= - no scripted click, which
    WebKitGTK may not honour - and the buttons read View once, then Import
    (primary)."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    block = src[src.index('<div id="history-import"') : src.index('id="import-error"')]
    assert '<input type="file" id="import-file" class="visually-hidden"' in block
    assert '<label for="import-file" class="button" id="import-choose"></label>' in block
    assert block.index('id="import-view"') < block.index('id="import-add"')
    assert re.search(r'<button id="import-add" class="primary"', block)
    assert "import-file\").click()" not in src
    assert 'el("import-choose").append(_folderIcon(), t("web.import_choose"));' in src


def test_retired_form_wording_is_gone_from_the_package():
    """ "Record as" became "Save as" (one name on both pages), the label
    lost its colon, and Import no longer says "(keep a copy)" - the note
    under the buttons says it."""
    package = Path(__file__).resolve().parents[1] / "glimta"
    offenders = []
    for path in package.rglob("*"):
        if path.suffix not in (".py", ".html", ".json") or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for pattern in (r"\bRecord as\b", r"Save as:", r"Import \(keep a copy\)"):
            if re.search(pattern, text):
                offenders.append((path.name, pattern))
    assert offenders == []
    assert "web.autoscan_formats_label" not in _EN and "web.snapshots_formats_label" not in _EN


def test_the_form_texts_are_the_agreed_ones():
    assert _EN["web.formats_label"] == "Save as"
    assert _EN["web.saved_to"] == "Saved to {path}"
    assert _EN["web.import_label"] == "Open a scan file or a package"
    assert _EN["web.import_choose"] == "Choose file…"
    assert _EN["web.import_add"] == "Import"
    assert _EN["web.import_note"] == "Import keeps a copy in History. View once shows it without saving."
    assert _EN["web.history_recordings_live"] == "Recordings live in {path}"
    assert _EN["web.import_file_info"] == "{name} · {size}"
    assert _EN["web.size_bytes"] == {"one": "{count} byte", "other": "{count} bytes"}
    assert _EN["web.size_kb"] == "{n} kB" and _EN["web.size_mb"] == "{n} MB"


# --- tables and long lists ---------------------------------------------------
#
# Layout questions that span the page - how wide a table is next to its box,
# whether two panels overlap, whether the page scrolls sideways, how far apart
# two sections sit - are asked of the WHOLE page: its stylesheet, its markup
# and its script, at a window width, with the locale injected the way the
# server does it and fetch() stubbed to reject (no server behind this
# sandboxed file). `setup` runs after the page's own script, feeding data into
# the page's renderers; `expr` is read back as JSON. The lifted-function
# harness (_eval_index_js) has no page around the function to measure.

def _full_page_js(setup: str, expr: str, width: int, args=(), lang: str = "en") -> dict:
    import html as _html

    browser = _browser()
    if not browser:
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "<!--i18n-->" in src and "</body>" in src
    payload = json.dumps({"lang": lang, "messages": _messages(lang)}, ensure_ascii=False).replace("<", "\\u003c")
    inject = ("<script>window.__GLIMTA_I18N__ = " + payload + ";\n"
              "window.fetch = () => Promise.reject(new Error('no server in this sandbox'));</script>")
    # setup and expr share one function scope, so what setup declares expr can read
    tail = ('<pre id="o"></pre><script>try { document.getElementById(\'o\').textContent = JSON.stringify((function() {\n'
            + _G2_SETUP + "\n" + setup + "\nreturn (" + expr + ");\n})()); }\n"
            "catch (e) { document.getElementById('o').textContent = 'ERR ' + (e && e.stack || e); }</script>")
    page_src = src.replace("<!--i18n-->", inject, 1).replace("</body>", tail + "</body>", 1)
    out = _launch(page_html=page_src, args=(f"--window-size={width},900", *args), budget=2000, timeout=120).stdout
    m = re.search(r'<pre id="o">(.*?)</pre>', out, re.S)
    assert m, out[:500]
    text = _html.unescape(m.group(1))
    assert not text.startswith("ERR"), text
    return json.loads(text)


_G2_WIDTHS = (1400, 1100, 1000, 950, 850, 800, 600)

# Representative data, as wide as the pages get: a 32-character SSID (the
# 802.11 maximum) that in the surroundings table also carries both tags,
# fourteen rows wherever a list folds at twelve, every column filled. Each
# show*() renders one page's screen through the page's own renderer; the
# rest of the page is hidden the way the real routes hide it.
_G2_SETUP = (
    "const SSID32 = 'W'.repeat(32);\n"
    "const G2 = {};\n"
    "G2.scan = (() => { const nets = []; for (let i = 0; i < 24; i++) nets.push({"
    "  ssid: i % 3 ? 'Net-' + i : SSID32, hidden: i % 7 === 0, bssid: 'aa:bb:cc:' + String(i).padStart(2, '0') + ':00:' + String(i * 3 % 100).padStart(2, '0'),"
    "  band: ['2.4', '5', '6'][i % 3], channel: 36 + i, channel_source: null, width_mhz: 80, center_freq_mhz: 5210, center_freq2_mhz: null,"
    "  center_source: null, signal_dbm: -50 - i, security: 'WPA2', encrypted: true, generation: 6, generation_basis: null,"
    "  vendor: i % 2 ? 'ASUSTek COMPUTER INC.' : null, vendor_basis: null, station_count: i % 4 ? i : null, channel_utilisation: i % 5 ? 40 : null });"
    "  return { scanned_at: '2026-09-25T10:00:00+00:00', interface: 'wlp2s0', source: 'iw:wlp2s0', source_platform: 'linux', networks: nets, spectrum: { panels: [] } }; })();\n"
    "G2.history = (() => { const sessions = []; for (let i = 1; i <= 14; i++) sessions.push({ session_id: '2026-09-' + String(i).padStart(2, '0') + '_12-00-00_30sec',"
    "  broken: false, status: ['completed', 'stopped', 'interrupted', 'aborted'][i % 4], interval_minutes: 0.5, scan_count: 24, started_at: '2026-09-01T12:00:00+00:00', formats: ['json'] });"
    "  return { sessions, manual: [{ ref: 'manual:a.json', filename: 'a.json', broken: false, scanned_at: '2026-09-01T12:00:00+00:00', network_count: 99 }],"
    "  imported: [], saved_to: '~/.local/share/glimta/scans/' }; })();\n"
    "const NAMES = [SSID32, 'After', 'D1', 'D2', 'oda1', 'new-oda-1'];\n"
    "G2.areas = (() => { const areas = []; for (let i = 1; i <= 14; i++) areas.push({ area_id: 'a' + i, broken: false, area_name: NAMES[i - 1] || 'Area ' + i,"
    "  snapshot_count: i, measurement_count: 10 * i, unreadable_count: 0, interrupted_count: 0, last_at: '2026-09-01T12:00:00+00:00' });"
    "  return { activity: null, formats_available: ['json', 'csv', 'anon-json'], planned_scans: 10, warmup_scans: 1, saved_to: '~/.local/share/glimta/sites/default/', areas }; })();\n"
    "G2.report = { area_id: 'a1', area_name: SSID32, included_snapshot_count: 2, total_scans: 20, connection_changed: false, new_in_last_snapshot: 3, excluded: [],"
    "  aps: Array.from({ length: 24 }, (_, i) => ({ ssid: i ? 'Net-' + i : SSID32, hidden: i % 7 === 0, hidden_in_some: i === 3, band: '5', channel: 36 + i,"
    "    heard: i % 5, mean_signal_dbm: -60 - i, min_signal_dbm: -70 - i, max_signal_dbm: -50 - i })),"
    "  sources: [{ started_at: '2026-09-01T12:00:00+00:00', source_platform: 'linux', device_label: 'Intel AX210', interface: 'wlp2s0',"
    "    connection_start: { connected: true, ssid: SSID32 }, scan_count: 10, origin: null },"
    "    { started_at: '2026-09-02T12:00:00+00:00', source_platform: 'linux', device_label: 'Intel AX210', interface: 'wlp2s0',"
    "    connection_start: { connected: true, ssid: SSID32 }, scan_count: 10, origin: { kind: 'walktest' } }] };\n"
    f"G2.walktest = {json.dumps(_WALKTEST_END_BODY)};\n"
    "(() => { const r = G2.walktest.areas[0].report; const sur = r.surroundings.networks[0];"
    "  sur.ssid = SSID32; sur.same_channel = true; sur.bssid = r.connection.networks[0].bssid; })();\n"
    "G2.runs = Array.from({ length: 14 }, (_, i) => ({ walktest_id: '2026-09-' + String(i + 1).padStart(2, '0') + '_12-00-00', broken: false, status: 'done',"
    "  site_id: 'default', site_name: i === 1 ? SSID32 : i === 2 ? 'test' : 'Default', planned_areas: ['salon', 'mutfak'],"
    "  area_names: { salon: i === 0 ? SSID32 : i === 3 ? 'new-oda-1' : 'oda1', mutfak: 'Mutfak' },"
    "  area_status: { salon: 'done', mutfak: 'done' } }));\n"
    "G2.sites = [{ site_id: 'default', site_name: 'Default', area_count: 6, snapshot_count: 5, walktest_count: 14, areas: G2.areas.areas.slice(0, 6) },"
    "  { site_id: 'ofis', site_name: SSID32, area_count: 0, snapshot_count: 0, walktest_count: 0, areas: [] }];\n"
    "_pageIntro(el('snapshots-intro'), t('web.snapshots_title'), t('web.snapshots_intro'), 'art-snapshots');"
    "_pageIntro(el('walktests-intro'), t('web.walktest_title'), t('web.walktests_intro'), 'art-walktest');"
    "_pageIntro(el('history-intro'), t('web.nav_history'), t('web.history_intro'), 'art-history');\n"
    "for (const [id, key] of [['snapshots-step-site-title', 'web.snapshots_step_site'], ['snapshots-sources-title', 'web.snapshots_sources_title'],"
    "    ['walktests-title', 'web.nav_walktests'], ['walktests-previous', 'web.walktest_previous'], ['walktests-start', 'web.walktest_start'],"
    "    ['walktests-manage', 'web.walktest_manage'], ['walktests-areas-title', 'web.walktest_areas_title'], ['walktests-graph-title', 'web.walktest_graph_title'],"
    "    ['walktests-sites-title', 'web.sites_title']]) el(id).textContent = t(key);\n"
    # The second fixture: only short, real names - what the pages show
    # day to day - so a narrow box squeezes the columns instead of scrolling.
    "G2.short = {};\n"
    "G2.short.areas = { ...G2.areas, areas: [['After', 1, 10], ['D2', 6, 60], ['D1', 3, 30]].map(([n, s, m], i) => ({ area_id: 'r' + i, broken: false, area_name: n,"
    "  snapshot_count: s, measurement_count: m, unreadable_count: 0, interrupted_count: 0, last_at: '2026-09-25T12:09:11+00:00' })) };\n"
    "G2.short.runs = [['2026-09-17_13-56-35', 'test', ['oda2']], ['2026-09-17_09-37-31', 'test', ['oda1']], ['2026-09-16_19-54-52', 'Default', ['D1', 'D2']],"
    "  ['2026-09-16_18-28-13', 'test', ['new-oda-1', 'new-oda-2', 'new-test']], ['2026-09-16_17-07-42', 'test', ['oda1', 'oda2']]]"
    "  .map(([id, site, areas]) => ({ walktest_id: id, broken: false, status: 'done', site_id: site.toLowerCase(), site_name: site,"
    "    planned_areas: areas, area_names: Object.fromEntries(areas.map((a) => [a, a])), area_status: Object.fromEntries(areas.map((a) => [a, 'done'])) }));\n"
    "G2.short.sites = [{ site_id: 'default', site_name: 'Default', area_count: 3, snapshot_count: 10, walktest_count: 1, areas: G2.short.areas.areas },"
    "  { site_id: 'test', site_name: 'test', area_count: 2, snapshot_count: 4, walktest_count: 10, areas: [{ area_id: 'oda1', area_name: 'oda1', snapshot_count: 2 }, { area_id: 'oda2', area_name: 'oda2', snapshot_count: 2 }] }];\n"
    "G2.short.report = { ...G2.report, area_name: 'D1', aps: G2.report.aps.map((ap, i) => ({ ...ap, ssid: i ? 'Net-' + i : 'bvj' })),"
    "  sources: G2.report.sources.map((s) => ({ ...s, connection_start: { connected: true, ssid: 'bvj' } })) };\n"
    "G2.short.walktest = JSON.parse(JSON.stringify(G2.walktest));"
    " (() => { const r = G2.short.walktest.areas[0].report; r.surroundings.networks[0].ssid = 'loud'; r.surroundings.networks[0].same_channel = false; })();\n"
    "const LIVE_IDS = ['autoscan', 'link', 'panels', 'legend', 'table-title', 'table', 'vendor'];\n"
    "function quiet() { for (const id of ['error', 'stale', 'notice', 'scan-diagnostic', 'scan-exit-code', 'link-error', 'scan-pick-note', 'unplaced', 'payload']) el(id).hidden = true; }\n"
    "function hideAll() { quiet(); for (const id of LIVE_IDS) el(id).hidden = true; document.querySelector('.controls').hidden = true;"
    "  for (const id of ['history', 'snapshots', 'walktests']) el(id).hidden = true; }\n"
    "function showLive() { hideAll(); for (const id of LIVE_IDS) el(id).hidden = false; document.querySelector('.controls').hidden = false;"
    "  DATA = G2.scan; HUES = {}; renderTable(); renderVendorTable(); el('legend').textContent = 'legend'; }\n"
    "function showHistory() { hideAll(); el('history').hidden = false; renderHistoryList(G2.history); }\n"
    "function showSnapshots() { hideAll(); el('snapshots').hidden = false; el('snapshots-areas').hidden = false; el('snapshots-summary').hidden = true;"
    "  currentSiteId = 'default'; snapshotSites = G2.sites; renderSnapshotsAreas(G2.areas); }\n"
    "function showReport() { hideAll(); el('snapshots').hidden = false; el('snapshots-areas').hidden = true; el('snapshots-summary').hidden = false;"
    "  currentSiteId = 'default'; snapshotSites = G2.sites; renderSnapshotSummary(G2.report); }\n"
    "function showWalktests(screen) { hideAll(); el('walktests').hidden = false;"
    "  for (const s of ['entry', 'end', 'area', 'sites']) el('walktests-' + s).hidden = s !== screen;"
    "  walktestSites = G2.sites;"
    "  if (screen === 'entry') renderWalktestList(G2.runs);"
    "  if (screen === 'end') renderWalktestEnd(G2.walktest);"
    "  if (screen === 'area') { walktestSurShowAll = false; renderWalktestArea(G2.walktest, 'salon'); }"
    "  if (screen === 'sites') { walktestDefaultSiteId = 'default'; renderWalktestSites(G2.sites); } }\n"
    "function showEverything() { showLive(); el('history').hidden = false; renderHistoryList(G2.history);"
    "  el('snapshots').hidden = false; el('snapshots-areas').hidden = false; el('snapshots-summary').hidden = false;"
    "  currentSiteId = 'default'; snapshotSites = G2.sites; renderSnapshotsAreas(G2.areas); renderSnapshotSummary(G2.report);"
    "  el('walktests').hidden = false; walktestSites = G2.sites; walktestDefaultSiteId = 'default';"
    "  for (const s of ['entry', 'end', 'area', 'sites']) el('walktests-' + s).hidden = false;"
    "  renderWalktestList(G2.runs); renderWalktestEnd(G2.walktest); walktestSurShowAll = false; renderWalktestArea(G2.walktest, 'salon'); renderWalktestSites(G2.sites); }\n"
    "function showEverythingShort() { showEverything(); renderHistoryList(G2.history);"
    "  currentSiteId = 'default'; snapshotSites = G2.short.sites; renderSnapshotsAreas(G2.short.areas); renderSnapshotSummary(G2.short.report);"
    "  walktestSites = G2.short.sites; renderWalktestList(G2.short.runs); renderWalktestEnd(G2.short.walktest);"
    "  walktestSurShowAll = false; renderWalktestArea(G2.short.walktest, 'salon'); renderWalktestSites(G2.short.sites); }\n"
    "const rect = (n) => { const r = n.getBoundingClientRect(); return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height }; };\n"
    "const natural = (table) => { const w = table.style.width; table.style.width = 'auto'; const n = table.getBoundingClientRect().width; table.style.width = w; return n; };\n"
    "const textRight = (cell) => { const r = document.createRange(); r.selectNodeContents(cell);"
    "  const rs = [...r.getClientRects()].filter((b) => b.width > 0); return rs.length ? Math.max(...rs.map((b) => b.right)) : null; };\n"
    # the tightest row: how far the row's first button sits from the value
    # before it - or from that column's heading, where the heading is the
    # wider (German "Letzte Momentaufnahme" over a timestamp): the
    # column holds to its widest content either way
    "const actionGap = (table) => { let best = null; const head = table.tHead ? table.tHead.rows[0] : null;"
    "  for (const tr of table.tBodies[0].rows) { const b = tr.querySelector('button'); if (!b) continue;"
    "  const i = tr.cells.length - 2; const prev = textRight(tr.cells[i]); if (prev === null) continue;"
    "  const over = head && head.cells[i] ? textRight(head.cells[i]) : null;"
    "  const g = b.getBoundingClientRect().left - (over === null ? prev : Math.max(prev, over));"
    "  best = best === null ? g : Math.min(best, g); } return best; };\n"
    "const scroll = () => ({ scrollWidth: document.documentElement.scrollWidth, clientWidth: document.documentElement.clientWidth });\n"
    # the most lines any one cell of the table takes: the distinct tops of its text's line boxes
    "const _maxLines = (table) => Math.max(0, ...[...table.querySelectorAll('th, td')].map((cell) => { const tops = new Set();"
    "  const it = document.createNodeIterator(cell, NodeFilter.SHOW_TEXT); let tn; while ((tn = it.nextNode())) { if (!tn.data.trim()) continue;"
    "    const r = document.createRange(); r.selectNodeContents(tn); for (const b of r.getClientRects()) if (b.width > 0) tops.add(Math.round(b.top)); }"
    "  return tops.size; }));\n"
    "const gap = (a, b) => Math.round((rect(b).top - rect(a).bottom) * 10) / 10;\n"
)

_G2_LIST_TABLES = {
    "history-sessions": "el('history-sessions-table')",
    "history-singles": "el('history-singles-table')",
    "snapshots-areas": "el('snapshots-list').querySelector('table')",
    "area-report-aps": "el('snapshots-summary-table')",
    "area-report-sources": "el('snapshots-sources-table')",
    "walktest-list": "el('walktests-list').querySelector('table')",
    "walktest-end": "el('walktests-end-table')",
    "walktest-events": "el('walktests-area-events')",
    "walktest-surroundings": "el('walktests-area-sur')",
    "sites": "el('walktests-sites-table')",
}
_G2_ACTION_TABLES = ("history-sessions", "history-singles", "snapshots-areas", "walktest-list", "sites")
# The tables fitTables() may squeeze: the walk-test result table
# and every table with buttons in its rows.
_FIT_TABLES = ("walktest-end", *_G2_ACTION_TABLES)


def _g2_table_expr(tables: dict) -> str:
    entries = ", ".join(
        f"{json.dumps(name)}: (() => {{ const t = {sel}; return {{ width: rect(t).width, natural: natural(t),"
        f" box: rect(t.parentElement).width, inBox: t.parentElement.classList.contains('table-scroll'),"
        f" actionGap: actionGap(t), isList: t.classList.contains('list'),"
        f" main: (() => {{ const row = t.tHead ? t.tHead.rows[0] : t.tBodies[0].rows[0]; const c = row.querySelector('.main'); return c ? rect(c).width : null; }})(),"
        f" widest: (() => {{ const row = t.tHead ? t.tHead.rows[0] : t.tBodies[0].rows[0]; return Math.max(...[...row.cells].map((c) => rect(c).width)); }})(),"
        f" boxScroll: t.parentElement.scrollWidth, boxClient: t.parentElement.clientWidth,"
        f" squeezed: t.classList.contains('squeeze'), maxLines: _maxLines(t) }}; }})()"
        for name, sel in tables.items()
    )
    return "{" + entries + "}"


@pytest.mark.parametrize("width, lang", ((1400, "en"), (1100, "en"), (1400, "de")))
def test_g2b_list_tables_fill_their_box_with_the_spare_room_in_the_main_column(width, lang):
    """Every list table is as wide as its .table-scroll
    box - the room a wide window has goes to ONE column, the row's .main
    cell (name, date or sentence), while the other columns hold to their
    content on one line, so the buttons stand right after the last value
    (18-22px at 1400, the cell padding) and the numbers side by side at the
    right. The Sites table is the agreed exception: with one value column
    its buttons sit at the box's right edge. NEGATIVE CONTROL N1: width:
    auto on one list table and the width assertion fails; N2: without the
    main-column rule the "main is the widest" assertion fails.

    The squeeze, both ways at 1400: a table fitTables() covers
    that fits its box on one line is not squeezed and every cell of it is
    one line (in English, all of them); one that does not (in German, the
    walk-test result table) is squeezed and does not scroll."""
    result = _full_page_js("showEverything();", _g2_table_expr(_G2_LIST_TABLES), width, lang=lang)
    for name, t in result.items():
        assert t["inBox"] and t["isList"], (name, t)
        # As wide as its box - or, when its content needs more than the box
        # has (the walk-test result table at 1100 since its Network cell
        # says "2.4 GHz"), as wide as that content, scrolling in the
        # box: never narrower than either.
        assert abs(t["width"] - max(t["box"], t["natural"])) < 1, (name, t)
        if t["natural"] > t["box"] + 1:
            assert t["boxScroll"] > t["boxClient"], (name, t)
        if width == 1400 and not t["squeezed"]:
            assert t["main"] is not None and t["main"] >= t["widest"] - 0.5, (name, t)
    if width == 1400:
        for name in _G2_ACTION_TABLES:
            if name == "sites":
                continue
            assert result[name]["actionGap"] is not None and result[name]["actionGap"] <= 24, (name, result[name])
        for name in _FIT_TABLES:
            t = result[name]
            if t["squeezed"]:
                assert t["boxScroll"] <= t["boxClient"], (lang, name, t)
            else:
                assert t["maxLines"] == 1, (lang, name, t)
        squeezed = {name for name in _FIT_TABLES if result[name]["squeezed"]}
        assert squeezed == ({"walktest-end"} if lang == "de" else set()), (lang, squeezed)


# What scrolls inside its box once no word is split inside, with this
# fixture's two 32-character names. At 600px (a 521px box): the Snapshots
# list ("Measurements" alone is 112px, and three buttons, two counts, a
# timestamp kept whole and a name do not make 521), the walk-test list (the
# 32-character site name and the 32-character area name both sit in columns
# that break only at a space) and two report tables. At 800px (721px): the
# walk-test list still (820px), and the two report tables; with either one
# of the two long names instead of both it is exactly its box (measured).
_G2C_SCROLLING = {
    600: {"snapshots-areas", "walktest-list", "area-report-sources", "walktest-end"},
}

# Every whitespace-free piece longer than twelve characters outside a
# table's main column - a word kept whole there, so it can hold the
# table wider than its box.
_G2C_LONG_OUTSIDE_MAIN = """
(() => { const out = {};
  for (const [name, sel] of Object.entries(TABLES)) { const t = eval(sel); out[name] = [];
    for (const cell of t.querySelectorAll('td:not(.main), th:not(.main)'))
      for (const word of cell.textContent.split(/\\s+/)) if (word.length > 12) out[name].push(word); }
  return out; })()
"""


@pytest.mark.parametrize("width, lang", ((600, "en"), (800, "en"), (800, "tr"), (800, "sv"), (800, "de")))
def test_g2c_in_a_narrow_box_what_does_not_fit_scrolls_and_the_rest_fills_the_box(width, lang):
    """In a box narrower than 48rem the other columns wrap
    at spaces (a date on two lines, the buttons under each other), and a
    table that still does not fit scrolls in its box - buttons and all,
    since a word kept whole comes before a button kept in reach.
    Every other table is exactly as wide as its box. At 600 the set of
    tables that scroll is locked (_G2C_SCROLLING, English).

    At 800, a rule in every language instead of a set per
    language: a table with buttons in its rows never scrolls because of
    its headings or its buttons - the squeeze wraps those - only when a
    word longer than twelve characters outside its main column holds it
    wider (this fixture's 32-character site and area names on the
    walk-test list, in every language). The report tables without buttons
    (an area's sources, the walk-test result) may scroll."""
    result = _full_page_js("showEverything();", _g2_table_expr(_G2_LIST_TABLES), width, lang=lang)
    scrolling = {name for name, t in result.items() if t["boxScroll"] > t["boxClient"]}
    if width in _G2C_SCROLLING:
        assert scrolling == _G2C_SCROLLING[width], (width, {n: (t["boxScroll"], t["boxClient"]) for n, t in result.items()})
    else:
        long_words = _full_page_js("showEverything(); const TABLES = " + json.dumps(_G2_LIST_TABLES) + ";",
                                   _G2C_LONG_OUTSIDE_MAIN, width, lang=lang)
        for name in scrolling & set(_G2_ACTION_TABLES):
            assert result[name]["squeezed"] and long_words[name], (lang, name, result[name], long_words[name])
        assert scrolling & set(_G2_ACTION_TABLES) <= {"walktest-list"}, (lang, scrolling)
    for name, t in result.items():
        if name not in scrolling:
            assert abs(t["width"] - t["box"]) < 1, (width, lang, name, t)


@pytest.mark.parametrize("width, lang", ((600, "en"), (800, "en"), (800, "de")))
def test_g2d_short_real_names_squeeze_the_columns_without_splitting_a_word(width, lang):
    """With the names the pages show day to day - the Default site,
    the areas After/D2/D1, a walk-test list of test/oda1/oda2, "D1, D2" and
    "new-oda-1, new-oda-2, new-test" - a narrow box squeezes the columns
    rather than scrolling, and still no piece of twelve characters or fewer
    is split: not a name, not a heading, not a date or a time (each drawn
    as its own unbreakable piece by _whenCell, with the space between them
    the one place a timestamp wraps). At 800px no table with buttons
    scrolls. At 600px the Snapshots list does, by 33px (its main column's
    floor, "Measurements", two counts, the date and a button do not make a
    521px box) - measured, reported, not locked here. NEGATIVE CONTROL N1:
    the Snapshots timestamp as plain text again and its date breaks at a
    hyphen at 600; N2: the main cell's floor removed and "After" breaks."""
    pieces = _full_page_js(
        "showEverythingShort(); const TABLES = " + json.dumps(_G2_LIST_TABLES) + ";",
        _G2C_PIECES, width, lang=lang,
    )
    seen = {p["piece"] for p in pieces}
    default = _messages(lang)["web.site_default_name"]  # the default site's shown name
    day, clock = _shown_at("2026-09-25T12:09:11+00:00").split(" ")  # last_at, in the zone the page reports
    for word in ("After", "D1", "D2", default, "oda1", "oda2", "new-oda-1", "new-test", "test", day, clock):
        # a name in a list carries its comma ("new-oda-1,")
        assert any(p == word or p == word + "," for p in seen), (word, sorted(seen)[:40])
    split = [p for p in pieces if len(p["piece"]) <= 12 and p["lines"] != 1 and not p["hyphenBreaksOnly"]]
    assert split == [], (width, split[:12])
    result = _full_page_js("showEverythingShort();", _g2_table_expr(_G2_LIST_TABLES), width, lang=lang)
    scrolling = {name for name, t in result.items() if t["boxScroll"] > t["boxClient"]}
    if width == 800:
        # in German too: its Snapshots list was 6px wider than the box
        assert not (scrolling & set(_G2_ACTION_TABLES)), (width, lang, scrolling)


# Every whitespace-free piece of text in a list table's cells and headers -
# a name, a count, a word of a sentence - with its line count from its own
# Range: a piece on one line has one client rect.
_G2C_PIECES = """
(() => {
  const out = [];
  for (const [name, sel] of Object.entries(TABLES)) {
    const table = eval(sel);
    const walker = document.createTreeWalker(table, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const cell = node.parentElement.closest("td, th");
      if (!cell) continue;
      const text = node.data;
      const re = /\\S+/g; let m;
      while ((m = re.exec(text))) {
        const range = document.createRange();
        range.setStart(node, m.index); range.setEnd(node, m.index + m[0].length);
        const lines = [...range.getClientRects()].filter((r) => r.width > 0).length;
        let hyphenBreaksOnly = false;
        if (lines > 1 && m[0].includes("-")) {
          hyphenBreaksOnly = true;
          const frag = /[^-]*-?/g; let f; let at = m.index;
          while ((f = frag.exec(m[0])) && f[0]) {
            const r = document.createRange(); r.setStart(node, at); r.setEnd(node, at + f[0].length); at += f[0].length;
            if ([...r.getClientRects()].filter((b) => b.width > 0).length !== 1) hyphenBreaksOnly = false;
          }
        }
        // a timestamp is one piece however it is drawn (G2d): a date split at its hyphens is the bug, not the exception
        if (node.parentElement.closest(".when-part") || /^\\d{4}-\\d{2}-\\d{2}$/.test(m[0])) hyphenBreaksOnly = false;
        out.push({ table: name, piece: m[0], lines, main: cell.classList.contains("main"), hyphenBreaksOnly });
      }
    }
  }
  return out;
})()
"""


@pytest.mark.parametrize("width", (600, 800))
def test_g2c_no_word_of_twelve_characters_or_fewer_is_split_in_a_narrow_box(width):
    """At 600 and 800px, in every list table, every
    whitespace-free piece of text of twelve characters or fewer - in a cell
    or a header - sits on one line: "After", "Default", "new-oda-1",
    "Measurements". Only a longer unbroken name (the 32-character one) may
    break, and only in the main cell, which never has less than twelve
    characters of room. NEGATIVE CONTROL N1: overflow-wrap: anywhere back
    on the other columns and "Default" (a Site cell) breaks; N2: the main
    cell's floor removed and "After" breaks."""
    pieces = _full_page_js(
        "showEverything(); const TABLES = " + json.dumps(_G2_LIST_TABLES) + ";",
        _G2C_PIECES, width,
    )
    assert len(pieces) > 200, len(pieces)
    seen = {p["piece"] for p in pieces}
    for word in ("After", "D1", "D2", "Default", "oda1", "new-oda-1", "Measurements", "test", "2026-09-01", "12:00:00"):
        assert word in seen, (word, sorted(seen)[:40])
    # A piece on more than one line is allowed only where each of its
    # hyphen-ended fragments is whole: the browser breaks after a hyphen
    # and no CSS turns that off (measured: word-break: keep-all, line-break:
    # strict). "Defa/ult" and "Af/te/r" have no hyphen to hide behind.
    split = [p for p in pieces if len(p["piece"]) <= 12 and p["lines"] != 1 and not p["hyphenBreaksOnly"]]
    assert split == [], (width, split[:12])
    long_split = [p for p in pieces if len(p["piece"]) > 12 and p["lines"] != 1]
    assert all(p["main"] for p in long_split), (width, [p for p in long_split if not p["main"]][:8])


def test_g2_the_live_tables_keep_the_full_width_inside_a_scroll_box():
    """Networks and Access points are redrawn on every auto-scan turn, so
    they keep width: 100% - a table following its content would move the
    page under the reader each turn - inside a .table-scroll box like the
    rest. NEGATIVE CONTROL 3: `#table { width: auto }` and the first
    assertion fails."""
    result = _full_page_js(
        "showLive();",
        "{ networks: (() => { const t = el('table'); return { width: rect(t).width, box: rect(t.parentElement).width,"
        "    inBox: t.parentElement.classList.contains('table-scroll'), natural: natural(t) }; })(),"
        "  aps: (() => { const t = el('vendor-table'); return { width: rect(t).width, box: rect(t.parentElement).width,"
        "    inBox: t.parentElement.classList.contains('table-scroll'), natural: natural(t) }; })() }",
        1400,
    )
    for name in ("networks", "aps"):
        t = result[name]
        assert abs(t["width"] - t["box"]) < 1, (name, t)
        assert t["inBox"], (name, t)
        assert t["natural"] < t["box"] - 100, (name, t)  # so the full width IS a choice, not the content's own


@pytest.mark.parametrize("width, lang", _with_german(_G2_WIDTHS))
def test_g2_walktest_area_panels_break_by_content_and_never_overlap(width, lang):
    """The events and surroundings panels of an area's result are a
    flex row that wraps by content (the History list's pattern), the three
    number columns likewise; each table scrolls in its own box, never past
    its panel, never under the neighbour, and the page never scrolls
    sideways - with a 32-character SSID carrying both tags (607px of table).
    NEGATIVE CONTROL 1: `flex-wrap: nowrap` on .walktest-two and the
    stacked-at-600 assertion fails."""
    result = _full_page_js(
        "showWalktests('area');",
        "(() => { const two = document.querySelector('#walktests-area .walktest-two'); const panels = [...two.children].map((p) => ({"
        "    panel: rect(p), box: rect(p.querySelector('.table-scroll')), table: rect(p.querySelector('table')) }));"
        "  const cols = [...document.querySelectorAll('#walktests-area .walktest-cols > div')].map(rect);"
        "  return { panels, cols, ...scroll(), innerWidth: window.innerWidth }; })()",
        width, lang=lang,
    )
    events, sur = result["panels"]
    assert not _intersects(events["panel"], sur["panel"]), (width, result)
    for p in (events, sur):
        assert p["box"]["right"] <= p["panel"]["right"] + 0.5, (width, p)
        assert p["box"]["left"] >= p["panel"]["left"] - 0.5, (width, p)
    for i, a in enumerate(result["cols"]):
        for b in result["cols"][i + 1:]:
            assert not _intersects(a, b), (width, result["cols"])
    assert result["scrollWidth"] == result["clientWidth"], (width, result)
    if width == 1400:
        assert sur["panel"]["left"] > events["panel"]["right"], (width, result)  # side by side
    if width == 600:
        assert sur["panel"]["top"] >= events["panel"]["bottom"], (width, result)  # stacked


_G2_PAGES = ("showLive()", "showHistory()", "showSnapshots()", "showReport()",
             "showWalktests('entry')", "showWalktests('end')", "showWalktests('area')", "showWalktests('sites')")


@pytest.mark.parametrize("width, lang", _with_german(_G2_WIDTHS))
def test_g2_no_page_scrolls_sideways(width, lang):
    """Every screen with a table - Live, History, the Snapshots list and an
    area report, the walk-test list, a site result, an area result, Sites -
    at every width, with the 32-character SSID: the document is never wider
    than the window. Before, the site result's 934px table pushed the page
    into a horizontal scroll from 950px down, and at 600px five tables did."""
    result = _full_page_js(
        "",
        "[" + ", ".join(f"(() => {{ {page}; return {{ page: {json.dumps(page)}, ...scroll() }}; }})()" for page in _G2_PAGES) + "]",
        width, lang=lang,
    )
    assert [r["page"] for r in result] == list(_G2_PAGES)
    for r in result:
        assert r["scrollWidth"] == r["clientWidth"], (width, r)


_G2_GAPS = {
    # heading -> what it heads: .4rem
    "live networks h2 -> table box": ("el('table-title')", "el('table').parentElement", 6.4),
    "live access points h2 -> table box": ("el('vendor').querySelector('h2')", "el('vendor-table').parentElement", 6.4),
    "history sessions h2 -> table box": ("el('history-sessions-title')", "el('history-body').querySelector('.table-scroll')", 6.4),
    "history table box -> show more": ("el('history-body').querySelector('.table-scroll')", "el('history-sessions-more')", 6.4),
    "snapshots formats row -> saved-to line": ("document.querySelector('#snapshots .formats-row')", "el('snapshots-saved-to')", 6.4),
    "area report sources h2 -> package note": ("el('snapshots-sources-title')", "el('snapshots-package-note')", 6.4),
    "walk-tests previous h3 -> list box": ("el('walktests-previous')", "el('walktests-list').querySelector('.table-scroll')", 6.4),
    "walk-test result areas h3 -> table box": ("el('walktests-areas-title').parentElement", "el('walktests-end-table').parentElement", 6.4),
    "walk-test result table box -> note": ("el('walktests-end-table').parentElement", "el('walktests-table-note')", 6.4),
    "walk-test area events h3 -> table box": ("el('walktests-sec-events')", "el('walktests-area-events').parentElement", 6.4),
    "walk-test area surroundings h3 -> table box": ("document.querySelector('#walktests-sur-panel h3')", "el('walktests-area-sur').parentElement", 6.4),
    "sites title -> table box": ("document.querySelector('#walktests-sites .subpage-title')", "el('walktests-sites-table').parentElement", 6.4),
    "sites table box -> lock note": ("el('walktests-sites-table').parentElement", "el('walktests-sites-default-note')", 6.4),
    # block -> block within a section: .9rem
    "live panels -> legend": ("el('panels')", "el('legend')", 14.4),
    "live band row -> networks h2": ("document.querySelector('.controls')", "el('table-title')", 14.4),
    "live autoscan h2 -> explainer": ("el('autoscan-title')", "el('autoscan-explainer')", 14.4),
    "snapshots step-1 h3 -> new-site row": ("document.querySelector('#snapshots-step-site h3')", "el('snapshots-new-site')", 14.4),
    "snapshots new-site row -> formats row": ("el('snapshots-new-site')", "document.querySelector('#snapshots .formats-row')", 14.4),
    "snapshots step-2 h3 -> area list": ("document.querySelector('#snapshots-step-areas h3')", "el('snapshots-list')", 14.4),
    "snapshots area list -> new-area row": ("el('snapshots-list')", "el('snapshots-new-area')", 14.4),
    "area report subtitle -> ap table box": ("el('snapshots-summary-subtitle')", "el('snapshots-summary-table').parentElement", 14.4),
    "area report ap table box -> growth strip": ("el('snapshots-summary-table').parentElement", "el('snapshots-growth')", 14.4),
    "area report growth strip -> span line": ("el('snapshots-growth')", "el('snapshots-span')", 14.4),
    "area report package note -> sources table box": ("el('snapshots-package-note')", "el('snapshots-sources-table').parentElement", 14.4),
    "snapshots step 1 -> step 2": ("el('snapshots-step-site')", "el('snapshots-step-areas')", 14.4),
    "walk-test result meta -> package note": ("el('walktests-end-meta')", "el('walktests-package-note')", 14.4),
    "walk-test result package note -> chart panel": ("el('walktests-package-note')", "document.querySelector('#walktests-end .walktest-panel')", 14.4),
    "walk-test result chart panel -> areas panel": ("document.querySelector('#walktests-end .walktest-panel')", "document.querySelectorAll('#walktests-end .walktest-panel')[1]", 14.4),
    "walk-test area meta -> connection panel": ("el('walktests-area-meta')", "document.querySelector('#walktests-area .walktest-panel')", 14.4),
    "walk-test area connection panel -> two panels": ("document.querySelector('#walktests-area .walktest-panel')", "document.querySelector('#walktests-area .walktest-two')", 14.4),
    "sites lock note -> new-site row": ("el('walktests-sites-default-note')", "el('walktests-sites-new-site')", 14.4),
    # section -> section: 1.4rem
    "live header -> autoscan panel": ("document.querySelector('header')", "el('autoscan')", 22.4),
    "snapshots intro -> step 1": ("el('snapshots-intro')", "el('snapshots-step-site')", 22.4),
    "walk-tests intro -> actions row": ("el('walktests-intro')", "document.querySelector('#walktests-entry .walktest-actions')", 22.4),
    "history intro -> sessions h2": ("el('history-intro')", "el('history-sessions-title')", 22.4),
    "live autoscan panel -> connected network panel": ("el('autoscan')", "el('link')", 22.4),
    "live connected network panel -> spectrum panels": ("el('link')", "el('panels')", 22.4),
    "live legend -> band row": ("el('legend')", "document.querySelector('.controls')", 22.4),
    "live networks table box -> access points": ("el('table').parentElement", "el('vendor')", 22.4),
    "history show more -> single scans h2": ("el('history-sessions-more')", "el('history-singles-title')", 22.4),
    "area report span line -> sources h2": ("el('snapshots-span')", "el('snapshots-sources-title')", 22.4),
    "walk-tests actions row -> previous h3": ("document.querySelector('#walktests-entry .walktest-actions')", "el('walktests-previous')", 22.4),
}


def test_g2_vertical_rhythm_is_three_steps():
    """The space between a heading and its content, between the blocks
    of a section and between sections is one of three values - .4rem,
    .9rem, 1.4rem - on every page (15 different values before, two of them
    the browser's own p/h3 margins). The two the review named: the
    Auto-scan and Connected network boxes no longer touch (0 -> 22.4px),
    and in the History viewer, where the band row is hidden, the legend no
    longer touches the "Networks" heading (0 -> 22.4px)."""
    def measure(prefix: str, on: bool) -> str:
        return ", ".join(f"{json.dumps(name)}: gap({a}, {b})"
                         for name, (a, b, _) in _G2_GAPS.items() if name.startswith(prefix) == on)
    # The Live gaps are measured with the other pages hidden, as the Live
    # route has them: in the markup those sections sit between the legend
    # and the band row, and would be counted in.
    result = _full_page_js(
        "showLive(); const live = {" + measure("live ", True) + "};"
        " document.querySelector('.controls').hidden = true;"
        " const viewerGap = gap(el('legend'), el('table-title')); document.querySelector('.controls').hidden = false;"
        " showEverything(); const rest = {" + measure("live ", False) + "};",
        "{ viewerGap, gaps: { ...live, ...rest } }",
        1400,
    )
    for name, (_, _, expected) in _G2_GAPS.items():
        assert abs(result["gaps"][name] - expected) < 0.15, (name, result["gaps"][name], expected)
    assert abs(result["viewerGap"] - 22.4) < 0.15, result["viewerGap"]
    assert len({round(v, 1) for v in result["gaps"].values()}) == 3


def test_g2_walktest_list_folds_after_twelve_and_show_more_focuses_the_open_button():
    """The walk-test list folds after LIST_ROWS rows behind "Show N
    more" (the History list's helper); the click reveals the rest and puts
    focus on the first revealed row's Open - a button, so Enter activates
    it natively - never on the Delete beside it; that Open opens the run.
    NEGATIVE CONTROL 4: point the focus at the row's Delete and the
    focusText assertion fails."""
    result = _walktest_js(
        ("renderWalktestList", "siteDisplayName", "fitTables", "walktestStatusLabel", "walktestIdWords", "_cell", "_th", "_whenCell",
         "_limitedTable", "_scrollable", "_openCell"),
        "(function() {"
        "  const runs = []; for (let i = 1; i <= 14; i++) runs.push({ walktest_id: '2026-09-' + String(i).padStart(2, '0') + '_12-00-00',"
        "    broken: false, status: 'done', site_id: 'default', site_name: 'Home', planned_areas: ['salon'], area_names: { salon: 'Salon' }, area_status: { salon: 'done' } });"
        "  el('walktests-entry').hidden = false;"  # the stub DOM starts hidden, and a hidden button cannot take focus
        "  walktestEntryList = runs; renderWalktestList(runs);"
        "  const table = el('walktests-list').querySelector('table');"
        "  const more = el('walktests-list-more');"
        "  const before = { rows: table.tBodies[0].rows.length, more: more ? more.textContent : null, inBox: table.parentElement.className };"
        "  more.click();"
        "  const active = document.activeElement;"
        "  const row13 = table.tBodies[0].rows[12];"
        "  const focus = { tag: active.tagName, text: active.textContent, ref: active.dataset.ref, inRow13: row13.contains(active),"
        "    firstInCell: active === active.parentElement.querySelector('button') };"
        "  active.click();"
        "  return JSON.stringify({ before, rows: table.tBodies[0].rows.length, moreGone: el('walktests-list-more') === null, focus, opened, expanded: walktestListExpanded });"
        "})()",
        _WALKTEST_LIST_PRELUDE,
    )
    assert result["before"] == {"rows": 12, "more": 'web.list_show_more {"count":2}', "inBox": "table-scroll"}
    assert result["rows"] == 14 and result["moreGone"] is True and result["expanded"] is True
    assert result["focus"]["tag"] == "BUTTON" and result["focus"]["inRow13"] is True
    assert result["focus"]["text"] == "web.open", result["focus"]  # Open, not Delete
    assert result["focus"]["ref"] == "walktest:default/2026-09-13_12-00-00" and result["focus"]["firstInCell"]
    assert result["opened"] == [["default", "2026-09-13_12-00-00"]]


def test_g2_snapshot_area_list_folds_after_twelve_like_the_other_lists():
    result = _eval_index_js(
        _AREA_DELETE_FUNCS,
        ["(function() {"
         "  const areas = []; for (let i = 1; i <= 14; i++) areas.push({ area_id: 'a' + i, broken: false, area_name: 'Area ' + i,"
         "    snapshot_count: i, measurement_count: 10 * i, unreadable_count: 0, interrupted_count: 0, last_at: null });"
         f"  renderSnapshotsAreas({{ ...{json.dumps(_AREA_DATA)}, areas }});"
         "  const table = el('snapshots-list').querySelector('table');"
         "  const before = { rows: table.tBodies[0].rows.length, more: el('snapshots-list-more').textContent };"
         "  el('snapshots-list-more').click();"
         "  return JSON.stringify({ before, rows: table.tBodies[0].rows.length, moreGone: el('snapshots-list-more') === null,"
         "    focus: document.activeElement.textContent, row13: table.tBodies[0].rows[12].contains(document.activeElement) });"
         "})()"],
        prelude=_AREA_DELETE_PRELUDE,
    )
    result = json.loads(result[0])
    assert result["before"] == {"rows": 12, "more": 'web.list_show_more {"count":2}'}
    assert result["rows"] == 14 and result["moreGone"] is True
    assert result["focus"] == "web.snapshots_take" and result["row13"] is True  # the row's first enabled button


def test_g2_table_rules_in_the_source():
    """The statics behind the measurements: content-width tables with the
    Live pair excepted, only the sortable table's headers look like buttons,
    every table in a scroll box, the Sites actions no longer pushed right,
    the events table's Time a number column, no 800px switch."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    css = src[src.index("<style>"): src.index("</style>")]
    assert "table { border-collapse: collapse; width: 100%; font-size: .82rem; }" in css
    # the list tables: one main column takes the room, the rest hold to
    # their content; under 48rem of box everything may wrap
    assert "table.list th:not(.main), table.list td:not(.main) { width: 1%; white-space: nowrap; }" in css
    assert "table.list .main { white-space: normal; overflow-wrap: anywhere; }" in css
    assert ".when-part { white-space: nowrap; }" in css and "td.when {" not in css
    # every timestamp in a list table is drawn by _whenCell
    for fn in ("_sessionRow", "_recordRow", "_snapshotAreaRow", "renderSnapshotSummary", "renderWalktestList",
               "_packagedRow"):
        assert "_whenCell(" in _function_body(src, fn), fn
    assert src.count("_whenCell(") == 7  # the definition and its six callers
    # the main column's floor, everywhere - not inside the container query
    assert "\n  table.list .main { min-width: calc(12ch + 1.1rem); }" in css
    assert "    table.list .main { min-width" not in css
    assert ".table-scroll { container-type: inline-size; }" in css and "@container (max-width: 48rem) {" in css
    for fn in ("_sessionsTable", "_singlesTable", "renderSnapshotsAreas", "renderWalktestList"):
        assert 'table.className = "list";' in _function_body(src, fn), fn
    assert src.count('class="list">') == 8  # the eight static list tables; the Live pair has no class
    assert 'id="table" class' not in src and 'id="vendor-table" class' not in src
    assert "#table th { cursor: pointer; }" in css and "#table th:hover { color: var(--accent); }" in css
    assert "th { color: var(--dim); font-weight: 600; user-select: none; }" in css
    assert "\n  th { cursor: pointer" not in css and "#history-body th" not in css
    assert 'th.style.cursor = "default"' not in src
    assert "text-align: right; white-space: nowrap" not in css
    assert "@media (max-width: 800px)" not in css
    assert ".walktest-two { display: flex; flex-wrap: wrap;" in css and ".walktest-cols { display: flex; flex-wrap: wrap;" in css
    # the nine tables written in the markup each sit in a scroll box; the
    # four built by script go through _scrollable (three of them via _limitedTable)
    for table_id in ("snapshots-summary-table", "snapshots-sources-table", "snapshots-excluded-table",
                     "walktests-area-events", "walktests-area-sur", "walktests-sites-table", "walktests-end-table"):
        assert f'<div class="table-scroll"><table id="{table_id}" class="list">' in src, table_id
    for table_id in ("table", "vendor-table"):
        assert f'<div class="table-scroll"><table id="{table_id}">' in src, table_id
    for fn in ("_sessionsTable", "renderWalktestList", "renderSnapshotsAreas"):
        assert "_limitedTable(" in _function_body(src, fn), fn
    assert "_scrollable(table)" in _function_body(src, "_singlesTable")
    assert "_scrollable(table)" in _function_body(src, "_limitedTable")
    events = _function_body(src, "renderWalktestEvents")
    assert 'head.appendChild(_th(t("web.walktest_col_ev_time"), "num"));' in events
    assert 'tr.appendChild(_cell(walktestClock(event.t_s), "num"));' in events
    # the Sites row: name, then actions - no spacer cell, no colSpan to skip it
    row = _function_body(src, "_walktestSiteRow")
    assert 'tr.appendChild(_cell(""));' not in row and "colSpan" not in row


# ---- page intro boxes with drawings, Snapshots step boxes -------------------

_G3_INTROS = {
    # route: (intro box, title key, text key, symbol id)
    "/history": ("history-intro", "web.nav_history", "web.history_intro", "art-history"),
    "/snapshots": ("snapshots-intro", "web.snapshots_title", "web.snapshots_intro", "art-snapshots"),
    "/walktests": ("walktests-intro", "web.walktest_title", "web.walktests_intro", "art-walktest"),
}


def test_g3_each_list_page_opens_with_one_intro_box_and_no_second_heading():
    """The History, Snapshots and Walk-tests list pages open with one
    intro box - heading, one sentence or two, a drawing - and that box IS
    the page heading: the h2 the page used to carry is gone (Snapshots) or
    hidden on the list screen (Walk-tests). The other two boxes stay empty
    on that route (only the current page boots)."""
    for path, (box_id, title_key, text_key, art_id) in _G3_INTROS.items():
        dom = _render_page_dom(path=path)
        # the boxes in the markup: these three and the AI analysis page's...
        assert dom.count('class="page-intro"') == 4, path
        assert dom.count('<svg class="page-art"') == 1, path  # ...one is filled
        title, text = _EN[title_key], _EN[text_key]
        assert re.search(rf'<div class="page-intro" id="{box_id}"><div class="page-intro-text"><h2 id="{box_id}-title" tabindex="-1">{re.escape(title)}</h2><p>{re.escape(text)}</p></div><svg class="page-art" viewBox="[^"]+" aria-hidden="true" focusable="false"><use href="#{art_id}"></use></svg></div>', dom), (path, dom[dom.index(f'id="{box_id}"') - 40 : dom.index(f'id="{box_id}"') + 700])
        shown = [h for h in re.findall(rf"<h2[^>]*>{re.escape(title)}</h2>", dom) if 'hidden=""' not in h]
        assert len(shown) == 1, (path, shown)  # the heading once
        for other, (other_box, *_rest) in _G3_INTROS.items():
            if other != path:
                assert f'<div class="page-intro" id="{other_box}"></div>' in dom, (path, other_box)
    # the Walk-tests section h2 stays for the sub-pages; the list screen hides it
    dom = _render_page_dom(path="/walktests")
    assert re.search(r'<h2 id="walktests-title"[^>]*\shidden=""', dom), dom[dom.index('id="walktests-title"') - 10 : dom.index('id="walktests-title"') + 80]
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "snapshots-title" not in src
    assert 'el("walktests-title").hidden = WALKTEST_SUBPAGES.includes(name) || name === "entry";' in _function_body(src, "showWalktestScreen")
    for fn, (box_id, title_key, text_key, art_id) in zip(("bootHistory", "bootSnapshots", "buildWalktestStatics"), _G3_INTROS.values()):
        assert f'_pageIntro(el("{box_id}"), t("{title_key}"), t("{text_key}"), "{art_id}");' in _function_body(src, fn), fn


def _g3_art_facts(width: int) -> dict:
    return _full_page_js(
        "showEverything(); const facts = {};"
        " for (const id of ['history-intro', 'snapshots-intro', 'walktests-intro']) {"
        "   const box = el(id), words = box.querySelector('.page-intro-text'), art = box.querySelector('.page-art');"
        "   const cs = getComputedStyle(art);"
        "   facts[id] = { box: rect(box), words: rect(words), art: rect(art), display: cs.display, opacity: cs.opacity, pointer: cs.pointerEvents,"
        "     ariaHidden: art.getAttribute('aria-hidden'), symbol: art.querySelector('use').getAttribute('href'), boxHeight: rect(box).height }; }",
        "facts",
        width,
    )


def test_g3_the_drawing_sits_beside_the_text_inside_the_box():
    """At 1400 and 1100px the drawing is inside its box, to the right
    of the text without overlapping it, drawn at .8 opacity, ignores the
    pointer and is hidden from assistive tech. The box keeps its minimum
    height (140px) so the drawing is never clipped."""
    for width in (1400, 1100):
        facts = _g3_art_facts(width)
        for box_id, f in facts.items():
            assert f["display"] != "none", (width, box_id)
            assert f["opacity"] == "0.8" and f["pointer"] == "none" and f["ariaHidden"] == "true", (width, box_id, f)
            assert f["symbol"] == "#" + _G3_INTROS["/" + box_id.split("-")[0]][3], (box_id, f["symbol"])
            art, words, box = f["art"], f["words"], f["box"]
            assert art["left"] >= words["right"], (width, box_id, art, words)  # no intersection with the text
            assert box["left"] <= art["left"] and art["right"] <= box["right"] + 0.5, (width, box_id, art, box)
            assert box["top"] <= art["top"] and art["bottom"] <= box["bottom"] + 0.5, (width, box_id, art, box)
            assert abs(art["width"] - 170) < 0.5, (width, box_id, art["width"])
            assert box["height"] >= 140, (width, box_id, box["height"])


def test_g3_the_drawing_hides_when_its_box_is_narrow():
    """Below 560px of box width (a 600px window here) the drawing
    goes; the words keep the whole box. A container query on the box, not
    a media query: the History box is narrower than the window."""
    facts = _g3_art_facts(600)
    for box_id, f in facts.items():
        assert f["box"]["width"] < 560, (box_id, f["box"]["width"])
        assert f["display"] == "none", (box_id, f)
        assert f["words"]["right"] <= f["box"]["right"], (box_id, f)
    css = INDEX_HTML.read_text(encoding="utf-8")
    assert ".page-intro {" in css and "container-type: inline-size;" in css[css.index(".page-intro {") : css.index("}", css.index(".page-intro {"))]
    assert "  @container (max-width: 560px) {\n    .page-art { display: none; }\n  }\n" in css


def test_g3_the_snapshots_surface_is_generated_once_and_reused_by_the_lens():
    """The Snapshots drawing's dotted surface is not in the markup - it
    is 62 x 18 samples of five gaussian peaks, projected by script into the
    sprite's #art-snapshots-surface group once, back row first; the lens
    shows the same group through a <use>, so the page carries one copy."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    for art_id in ("art-walktest", "art-history", "art-snapshots"):
        assert f'<symbol id="{art_id}"' in src, art_id
    assert '<g class="surf" id="art-snapshots-surface"></g>' in src
    assert '<g clip-path="url(#lens)"><g class="surf" transform="translate(102 100) scale(2) translate(-102 -100)"><use href="#art-snapshots-surface"/></g></g>' in src
    assert "const SNAPSHOT_SURFACE = {\n  peaks: [" in src and "\n  nx: 62, ny: 18,\n};" in src
    result = _full_page_js(
        "showEverything(); buildSnapshotsSurface();"  # a second call must not add a second surface
        " const g = el('art-snapshots-surface'); const lines = [...g.querySelectorAll('polyline')]; const dots = [...g.querySelectorAll('circle')];"
        " const meanY = (l) => { const ys = l.getAttribute('points').split(' ').map((pt) => parseFloat(pt.split(',')[1])); return ys.reduce((a, b) => a + b, 0) / ys.length; };"
        " const ops = lines.map((l) => parseFloat(l.getAttribute('stroke-opacity')));"
        " const uses = document.querySelectorAll('#art-snapshots use[href=\"#art-snapshots-surface\"]').length;"
        " const decimals = Math.max(...dots.slice(0, 50).map((c) => ((c.getAttribute('cx').split('.')[1] || '').length)));",
        "{ lines: lines.length, dots: dots.length, nodes: g.childElementCount, uses, backFirst: meanY(lines[0]) < meanY(lines[lines.length - 1]),"
        "  fadesBack: ops.every((o, i) => !i || o >= ops[i - 1]), decimals,"
        "  firstOpacity: lines[0].getAttribute('stroke-opacity'), lastOpacity: lines[lines.length - 1].getAttribute('stroke-opacity'),"
        "  rFront: dots[dots.length - 1].getAttribute('r'), rBack: dots[0].getAttribute('r') }",
        1400,
    )
    assert result["lines"] == 18 and result["dots"] == 62 * 18 and result["nodes"] == 18 + 62 * 18, result
    assert result["uses"] == 1
    assert result["backFirst"] is True and result["fadesBack"] is True  # the far row (higher up, fainter) first
    assert result["decimals"] <= 1
    assert float(result["firstOpacity"]) < float(result["lastOpacity"])  # the far row is fainter
    assert float(result["rBack"]) < float(result["rFront"])


def test_g3_snapshots_lists_its_two_steps_in_numbered_boxes():
    """Under the intro the Snapshots page has two panels, "1 Site"
    (the site picker, New site, the formats and the saved-to line) and "2
    Areas of <site>" (the area table and New area). The number is a
    decoration (aria-hidden) in the accent colour."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    areas = src[src.index('<div id="snapshots-areas"') : src.index('<div id="snapshots-summary"')]
    order = [areas.index(s) for s in (
        '<div class="page-intro" id="snapshots-intro"></div>',
        '<div class="panel snapshots-step" id="snapshots-step-site">',
        '<h3><span class="step-no" aria-hidden="true">1</span><span id="snapshots-step-site-title"></span></h3>',
        'id="snapshots-site-picker"', 'id="snapshots-new-site"', 'class="formats-row', 'id="snapshots-saved-to"',
        '<div class="panel snapshots-step" id="snapshots-step-areas">',
        '<h3><span class="step-no" aria-hidden="true">2</span><span id="snapshots-step-areas-title"></span></h3>',
        'id="snapshots-list"', 'id="snapshots-new-area"',
    )]
    assert order == sorted(order), order
    assert ".step-no { color: var(--accent);" in src
    assert 'el("snapshots-step-site-title").textContent = t("web.snapshots_step_site");' in _function_body(src, "bootSnapshots")
    assert 'el("snapshots-step-areas-title").textContent = t("web.snapshots_step_areas", { site: snapshotSiteName(currentSiteId) });' in _function_body(src, "loadSnapshotsAreas")
    assert _EN["web.snapshots_step_site"] == "Site" and _EN["web.snapshots_step_areas"] == "Areas of {site}"
    dom = _render_page_dom(path="/snapshots")
    assert '<span class="step-no" aria-hidden="true">1</span><span id="snapshots-step-site-title">Site</span>' in dom
    assert re.search(r'<span class="step-no" aria-hidden="true">2</span><span id="snapshots-step-areas-title">Areas of [^<]+</span>', dom), dom[dom.index("snapshots-step-areas-title") - 80 : dom.index("snapshots-step-areas-title") + 80]


def test_g3_the_snapshots_area_table_heads_its_count_column_measurements():
    """The area table's count column is headed "Measurements" - the same
    number the area report's subtitle ("{measurements}") and the run screen
    ("measurement {m} of {planned}") call a measurement; one screen, one
    name. "Scans" is gone with its key."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert '_th(t("web.snapshots_col_measurements"), "num")' in _function_body(src, "renderSnapshotsAreas")
    assert "snapshots_col_scans" not in src and "web.snapshots_col_scans" not in _EN
    assert _EN["web.snapshots_col_measurements"] == "Measurements"
    headers = _full_page_js("showSnapshots();", "[...el('snapshots-list').querySelectorAll('thead th')].map((th) => th.textContent)", 1400)
    assert "Measurements" in headers and "Scans" not in headers, headers


# ---- empty groups, the loading sign, empty-note spacing, two links ----------------

def test_g3_an_empty_history_group_keeps_its_heading_and_says_so():
    """With sessions but no single scan (or the other way round) the
    empty group keeps its h2 and one sentence stands where its table would
    be - no table with a header row and nothing under it. Both empty is
    still the one general note."""
    result = _run_history(
        "(function() {"
        "  const shape = () => [...el('history-body').children].map((n) => n.tagName === 'DIV' ? 'div:' + (n.querySelector('table') ? 'table' : 'no table') : n.tagName.toLowerCase() + (n.className ? '.' + n.className : '') + ':' + n.textContent);"
        "  renderHistoryList({ sessions: [session(1)], manual: [], imported: [], saved_to: null }); const noSingles = shape();"
        "  renderHistoryList({ sessions: [], manual: [record('m.json')], imported: [], saved_to: null }); const noSessions = shape();"
        "  renderHistoryList({ sessions: [], manual: [], imported: [], saved_to: null }); const none = shape();"
        "  return JSON.stringify({ noSingles, noSessions, none });"
        "})()"
    )
    assert result["noSingles"] == ["h2:web.history_sessions_title", "div:table", "h2:web.history_singles_title", "p.meta:web.history_no_singles"]
    assert result["noSessions"] == ["h2:web.history_sessions_title", "p.meta:web.history_no_sessions", "h2:web.history_singles_title", "div:table"]
    assert result["none"] == ["p.empty:web.history_empty"]
    assert _EN["web.history_no_sessions"] == "No auto-scan sessions yet."
    assert _EN["web.history_no_singles"] == "No single scans yet."


_G3_PENDING = "window.fetch = () => new Promise(() => {});"  # a request that never answers

#: What the page answers to prefers-reduced-motion: reduce, for a test that
#: watches an animation. The page plays none under reduce, on purpose, and
#: a launch states no preference unless the test asks for reduce
#: (browser_run.launch); such a test returns this first and checks it
#: before anything else, so a browser that reports reduce all the same
#: fails with _NEEDS_MOTION instead of somewhere further on.
_REDUCED = "matchMedia('(prefers-reduced-motion: reduce)').matches"
_NEEDS_MOTION = "the browser reports prefers-reduced-motion: reduce; this test needs motion allowed"


def test_g3_a_list_says_loading_while_its_request_is_pending():
    """Every list that is fetched says "Loading" with the counting
    dots where the list will be - History (its column), Snapshots, the
    walk-test list, and the facts line of a walk-test result or area page
    reached by a deep link - instead of standing empty. The dots are the
    one CSS animation, 1.2 s in steps, on a pseudo-element of fixed width.
    The pending request is a stub: Edge's virtual-time budget cannot end
    while a real request is open, so the held-server version of this check
    ran outside the suite (Firefox, geckodriver)."""
    result = _full_page_js(
        _G3_PENDING + " showEverything();"
        " loadHistoryList(); loadSnapshotsAreas(); loadWalktestEntry({ fromHistory: true });"
        " showWalktestEnd('default', 'x', { fromHistory: true });"
        " walktestLastBody = null; showWalktestArea('default', 'x', 'a', { fromHistory: true });"
        " const sign = (box) => { const n = el(box).querySelector('.loading'); if (!n) return null; const cs = getComputedStyle(n, '::after');"
        "   return { tag: n.tagName.toLowerCase(), cls: n.className, text: n.textContent, only: el(box).childElementCount === 1,"
        "     anim: cs.animationName, duration: cs.animationDuration, timing: cs.animationTimingFunction, iterations: cs.animationIterationCount,"
        "     width: parseFloat(cs.width), font: parseFloat(getComputedStyle(n).fontSize), display: cs.display }; };",
        "{ reduced: " + _REDUCED + ", history: sign('history-body'), snapshots: sign('snapshots-list'), walktests: sign('walktests-list'),"
        "  end: sign('walktests-end-meta'), area: sign('walktests-area-meta'), listEmptyHidden: el('walktests-list-empty').hidden,"
        "  endTitle: el('walktests-end-title').textContent, areaTitle: el('walktests-area-title').textContent }",
        1400,
    )
    assert result.pop("reduced") is False, _NEEDS_MOTION
    for box in ("history", "snapshots", "walktests"):
        assert result[box] and result[box]["tag"] == "p" and result[box]["cls"] == "meta loading", (box, result[box])
        assert result[box]["text"] == "Loading" and result[box]["only"] is True, (box, result[box])
    for box in ("end", "area"):  # the facts line is itself a p.meta: the sign goes inside it
        assert result[box] and result[box]["tag"] == "p" and result[box]["text"] == "Loading", (box, result[box])
    assert result["listEmptyHidden"] is True and result["endTitle"] == "" and result["areaTitle"] == ""
    for box, f in result.items():
        if not isinstance(f, dict):
            continue
        assert f["anim"] == "loading-dots" and f["duration"] == "1.2s" and f["timing"] in ("steps(1)", "steps(1, end)") and f["iterations"] == "infinite", (box, f)
        assert f["display"] == "inline-block" and abs(f["width"] - 1.2 * f["font"]) < 0.5, (box, f)  # room for three dots, always
    src = INDEX_HTML.read_text(encoding="utf-8")
    # the Live status line: the same sign, inline (a span inside the header's
    # span), and put there only on the Live route - see the next test
    assert 'el("meta").replaceChildren(_loadingSign(null, "span"));' in src
    assert "web.loading" not in src.replace('t("web.loading")', "")  # the one key, the one word
    assert _EN["web.loading"] == "Loading" and _EN["web.opening"] == "Opening"


def test_g3_the_open_button_says_opening_and_the_list_stays_until_the_record_is_in_hand():
    """A click on Open turns the button into "Opening" with the dots
    and disables it; the list stays on screen meanwhile (the record view
    replaces it once the scan is loaded - see the crumb test for the way
    back, where the button is "Open" again after a failure)."""
    result = _full_page_js(
        _G3_PENDING + " showHistory();"
        " const open = el('history-body').querySelector('button[data-ref]:not(:disabled)'); open.click();"
        " const sign = open.querySelector('.loading');",
        "{ reduced: " + _REDUCED + ", text: open.textContent, disabled: open.disabled,"
        "  sign: sign ? [sign.tagName.toLowerCase(), sign.className, getComputedStyle(sign, '::after').animationName] : null,"
        "  listHidden: el('history').hidden, selectedHidden: el('history-selected').hidden }",
        1400,
    )
    assert result.pop("reduced") is False, _NEEDS_MOTION
    assert result == {"text": "Opening", "disabled": True, "sign": ["span", "loading", "loading-dots"], "listHidden": False, "selectedHidden": True}
    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "_openCell")
    assert 'button.replaceChildren(_loadingSign(t("web.opening"), "span"));' in body
    assert "finally {" in body and 'button.textContent = t("web.open");' in body
    # the screen switch waits for the scan, in both openers
    assert _function_body(src, "openSession").index("await drawScrubFrame();") < _function_body(src, "openSession").index("showHistoryRecordState(")
    assert _function_body(src, "openRecord").index("await openHistoryScan(ref);") < _function_body(src, "openRecord").index("showHistoryRecordState(ref);")


def test_g3_the_loading_dots_stand_still_under_reduced_motion():
    """With prefers-reduced-motion the sign is "Loading..." - no
    animation, the three dots there from the start."""
    result = _full_page_js(
        "el('history-body').replaceChildren(_loadingSign()); const n = el('history-body').firstChild; const cs = getComputedStyle(n, '::after');",
        "{ anim: cs.animationName, content: cs.content, reduced: matchMedia('(prefers-reduced-motion: reduce)').matches }",
        1400, args=("--force-prefers-reduced-motion",),
    )
    assert result == {"anim": "none", "content": '"..."', "reduced": True}


def test_g3_the_open_button_says_opening_with_still_dots_under_reduced_motion():
    """The same sign in the History Open button: with
    prefers-reduced-motion a click turns it into "Opening..." - no
    animation, the three dots there from the start."""
    result = _full_page_js(
        _G3_PENDING + " showHistory();"
        " const open = el('history-body').querySelector('button[data-ref]:not(:disabled)'); open.click();"
        " const sign = open.querySelector('.loading'); const cs = sign && getComputedStyle(sign, '::after');",
        "{ text: open.textContent, disabled: open.disabled,"
        "  sign: sign ? [sign.tagName.toLowerCase(), sign.className, cs.animationName, cs.content] : null,"
        "  reduced: " + _REDUCED + " }",
        1400, args=("--force-prefers-reduced-motion",),
    )
    assert result == {"text": "Opening", "disabled": True, "sign": ["span", "loading", "none", '"..."'], "reduced": True}


def test_g3_empty_notes_sit_on_the_rhythm_scale():
    """An empty note (.empty) has no margin of its own and .9rem of
    padding - the "Events" heading of a walk-test area with no events is
    at most 1.4rem (22.4px) above the sentence's text, where the p margin
    plus 1.2rem of padding used to put it well past that. Every other
    empty note: the same p, the same distance rule."""
    result = _full_page_js(
        "showEverything();"
        " renderWalktestEvents([]); renderWalktestList([]); renderSnapshotsAreas({ ...G2.areas, areas: [] });"
        " renderHistoryList({ sessions: [], manual: [], imported: [], saved_to: null });"
        # the two static notes get their sentence at boot, which this harness skips
        " el('walktests-no-events').textContent = t('web.walktest_no_events'); el('walktests-list-empty').textContent = t('web.walktest_list_empty');"
        " const textTop = (p) => { const r = document.createRange(); r.selectNodeContents(p); return Math.min(...[...r.getClientRects()].map((b) => b.top)); };"
        " const contentTop = (p) => rect(p).top + parseFloat(getComputedStyle(p).paddingTop);"
        " const above = (heading, p) => ({ gap: Math.round((contentTop(p) - rect(heading).bottom) * 10) / 10, glyphGap: Math.round((textTop(p) - rect(heading).bottom) * 10) / 10,"
        "   boxGap: Math.round((rect(p).top - rect(heading).bottom) * 10) / 10,"
        "   margin: getComputedStyle(p).margin, padding: getComputedStyle(p).padding, cls: p.className, shown: !p.hidden && p.getClientRects().length > 0 });",
        "{ events: above(el('walktests-sec-events'), el('walktests-no-events')),"
        "  runs: above(el('walktests-previous'), el('walktests-list-empty')),"
        "  areas: above(document.querySelector('#snapshots-step-areas h3'), el('snapshots-list').querySelector('.empty')),"
        "  history: above(el('history-intro'), el('history-body').querySelector('.empty')) }",
        1400,
    )
    for name, f in result.items():
        assert f["shown"] is True and f["cls"] == "empty", (name, f)
        assert f["margin"] == "0px" and f["padding"] == "14.4px 0px", (name, f)
        # the note's box starts a scale step below what precedes it (the
        # heading's .4rem, a block's .9rem, the intro's 1.4rem) ...
        assert round(f["boxGap"], 1) in (6.4, 14.4, 22.4), (name, f)
        assert 0 <= f["glyphGap"] - f["gap"] < 3, (name, f)  # the glyph box adds only the line's half-leading
    # ... and under a heading the sentence's line starts within 1.4rem of
    # it: the heading's .4rem and the note's .9rem of padding (20.8px)
    for name in ("events", "runs"):
        assert result[name]["gap"] <= 22.4, (name, result[name])
    assert result["areas"]["gap"] == 14.4 + 14.4 and result["history"]["gap"] == 22.4 + 14.4  # a block gap / the intro's, then the padding
    css = INDEX_HTML.read_text(encoding="utf-8")
    assert "  .empty { color: var(--dim); font-size: .82rem; margin: 0; padding: .9rem 0; }" in css


def test_g3_two_connected_interfaces_are_said_once_by_the_orange_note():
    """With two interfaces connected the Connected network panel
    said it twice - "More than one interface is connected" by the title
    and the orange note below it. The note stays (it names the remedy);
    the sentence by the title is gone, its key with it. The payload comes
    from the real link route over the two-connected fixture."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("iface_selection", Path(__file__).with_name("test_iface_selection.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    client, _ = mod.client_for(mod.BOTH_CONNECTED)
    with client as c:
        body = c.get("/api/link").json()
    assert body["interfaces"]["choice"] == "ambiguous" and body["connected"] is False
    result = _full_page_js(
        "LINK = " + json.dumps(body) + "; renderLink();",
        "{ statusHidden: el('link-status').hidden, statusText: el('link-status').textContent,"
        "  warn: [...el('link-notes').querySelectorAll('p.warn')].map((p) => p.textContent), notes: el('link-notes').childElementCount,"
        "  title: el('link-title').textContent }",
        1400,
    )
    assert result["statusHidden"] is True and result["statusText"] == ""
    assert result["title"] == "Connected network"
    assert result["notes"] == 1 and len(result["warn"]) == 1
    names = " and ".join(body["interfaces"]["connected"])  # the fixture's own order
    assert result["warn"][0] == f"Both {names} are connected, so this panel can't tell which one to show. Pick one to follow."
    assert {"wlp7s0", "wlx025a563e91c4"} == set(body["interfaces"]["connected"])
    assert "web.link_ambiguous" not in _EN
    assert '"web.link_ambiguous"' not in INDEX_HTML.read_text(encoding="utf-8")


def test_g3_the_open_button_keeps_its_row_still_while_opening():
    """The History Open button is as wide as its "Opening" state
    (a min-width in ch, the dots' em, the padding and the border), so when
    it says "Opening" the Started and Scans cells do not move and the Open
    cell keeps its width. The walk-test list's Open is not widened: its
    screen switches at once, the word is never seen there."""
    result = _full_page_js(
        _G3_PENDING + " showEverything();"
        " const open = el('history-body').querySelector('button[data-ref]:not(:disabled)'); const tr = open.closest('tr');"
        " const cells = () => [...tr.cells].map((c) => [Math.round(c.getBoundingClientRect().left * 10) / 10, Math.round(c.getBoundingClientRect().width * 10) / 10]);"
        " const walk = document.querySelector('#walktests-list button[data-ref]').getBoundingClientRect().width;"
        " const before = { cells: cells(), btn: open.getBoundingClientRect().width, walk };"
        " open.click();"
        " const bareOpen = open.cloneNode(true); bareOpen.style.minWidth = '0'; open.parentNode.appendChild(bareOpen);"
        " const openingWidth = bareOpen.getBoundingClientRect().width; bareOpen.remove();"
        " const walkMin = getComputedStyle(document.querySelector('#walktests-list button[data-ref]')).minWidth;"
        " const after = { cells: cells(), btn: open.getBoundingClientRect().width, text: open.textContent, minWidth: getComputedStyle(open).minWidth, natural: openingWidth, walkMin };",
        "{ before, after }",
        1400,
    )
    before, after = result["before"], result["after"]
    assert after["text"] == "Opening"
    for i, name in ((0, "Started"), (3, "Scans")):
        assert abs(after["cells"][i][0] - before["cells"][i][0]) <= 0.5, (name, before["cells"][i], after["cells"][i])
    assert abs(after["cells"][4][1] - before["cells"][4][1]) <= 0.5, (before["cells"][4], after["cells"][4])
    assert abs(after["btn"] - before["btn"]) <= 0.5, (before["btn"], after["btn"])
    # "Opening" with its dots fits the reserved width in whatever monospace
    # font the machine resolves (95.4px with DejaVu Sans Mono, 90.6px with
    # Consolas); the walk-test list's Open reserves nothing
    assert after["btn"] >= after["natural"] - 0.5, (after["btn"], after["natural"])
    assert after["walkMin"] in ("0px", "auto"), after["walkMin"]
    css = INDEX_HTML.read_text(encoding="utf-8")
    assert "  #history-body button[data-ref] { min-width: calc(7ch + 1.2em + 1.4rem + 2px); }" in css


def test_g3_the_status_line_sign_is_inline_and_only_on_the_live_page():
    """The header's status line (#meta, a span) gets the loading sign
    as a span, and only when the Live route boots; History, Snapshots and
    Walk-tests hide the line and leave it empty, as before bee2825, so the
    header skeleton is the same on every page (the header test above)."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    start = src.index("if (HISTORY_MODE) {\n  bootHistory();")
    dispatch = src[start : src.index("refreshAuthorizeStatus();", start)]
    live = dispatch[dispatch.index("} else {") :]
    assert src.count('_loadingSign(null, "span")') == 1
    assert 'el("meta").replaceChildren(_loadingSign(null, "span"));' in live
    assert live.index('el("meta").replaceChildren') < live.index("load({ onOpen: true });")
    for path in ("/history", "/snapshots", "/walktests", "/license", "/hedy"):
        dom = _render_page_dom(path=path)
        assert '<span class="meta" id="meta" hidden=""></span>' in dom, (path, dom[dom.index('id="meta"') - 40 : dom.index('id="meta"') + 120])
    for fn in ("_sessionsTable", "_singlesTable"):  # the two tables carry a name
        assert f'table.id = "history-{fn[1:-5]}-table";' in _function_body(src, fn), fn


# ---- charts drawn in pixels, one time strip, widening axes ------------------

_G4_HISTORY = {
    "window_seconds": 60.0, "gap_seconds": 5.0, "sample_count": 12, "unmeasured_count": 1,
    # two segments (a 12 s hole between them), one outage inside the hole, one finished scan
    "segments": [
        [{"age_s": 58.0, "signal_dbm": -79.0}, {"age_s": 56.0, "signal_dbm": -78.0}, {"age_s": 54.0, "signal_dbm": -76.0},
         {"age_s": 52.0, "signal_dbm": -77.0}, {"age_s": 50.0, "signal_dbm": -75.0}, {"age_s": 48.0, "signal_dbm": -74.0},
         {"age_s": 46.0, "signal_dbm": -75.0}, {"age_s": 44.0, "signal_dbm": -76.0}],
        [{"age_s": 6.0, "signal_dbm": -77.0}, {"age_s": 4.0, "signal_dbm": -78.0}, {"age_s": 2.0, "signal_dbm": -76.0},
         {"age_s": 0.0, "signal_dbm": -75.0}],
    ],
    "outages": [{"age_s": 30.0}], "no_signal": [],
    "scans": [{"age_s": 40.0, "end_age_s": 37.5, "ongoing": False}],
}


def _g4_scan_payload() -> dict:
    with TestClient(create_app(MockScanner())) as c:
        return c.get("/api/scan").json()


# Every chart on one page: the spectrum panels from a real /api/scan payload,
# the Live strip from a history snapshot, the recording strip from strip
# points, the walk-test result and area charts from the G2 walk-test.
def _g4_setup(scan: dict) -> str:
    return (
        "showEverything();"
        " DATA = " + json.dumps(scan) + "; renderPanels();"
        " const H = " + json.dumps(_G4_HISTORY) + "; LINK = { rssi: { history: H } };"
        " el('link').hidden = false; el('link-body').hidden = false; const facts = renderRssi(H);"
        " el('walktests-run').hidden = false; el('walktests-run-sampling').hidden = false;"
        " const now = Date.now(); const strip = []; for (let i = 0; i < 30; i++) strip.push({ at_ms: now - i * 2000, dbm: i === 10 ? null : -70 - (i % 5) });"
        " renderWalktestStrip(strip, now);"
    )


_G4_MEASURE = (
    "const charts = {}; const boxes = (n) => { const b = n.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height, r: b.right, b: b.bottom }; };"
    " const overlap = (a, b) => a.x < b.r - 0.5 && b.x < a.r - 0.5 && a.y < b.b - 0.5 && b.y < a.b - 0.5;"
    " const svgs = [...document.querySelectorAll('#panels svg'), el('rssi'), el('walktests-strip'), el('walktests-site-chart'), el('walktests-area-chart')];"
    " svgs.forEach((svg, i) => { const key = svg.id || ('panel' + i); const texts = [...svg.querySelectorAll('text')];"
    "   const axis = [...svg.querySelectorAll('g.grid text')].map(boxes); let hits = 0;"
    "   for (let a = 0; a < axis.length; a++) for (let b = a + 1; b < axis.length; b++) if (overlap(axis[a], axis[b])) hits++;"
    "   charts[key] = { rect: boxes(svg), viewBox: svg.getAttribute('viewBox'), parentW: svg.parentElement.getBoundingClientRect().width,"
    "     px: texts.map((t) => Math.round(parseFloat(getComputedStyle(t).fontSize) * t.getScreenCTM().d * 100) / 100),"
    "     big: texts.filter((t) => t.classList.contains('rssi-value') || t.getAttribute('font-size') === '12').length,"
    "     axisTexts: axis.length, axisOverlaps: hits, labels: [...svg.querySelectorAll('g.grid text')].map((t) => t.textContent) }; });"
)


def _g4_charts(width: int, scan: dict) -> dict:
    return _full_page_js(_g4_setup(scan) + _G4_MEASURE, "charts", width)


def test_g4_every_chart_writes_its_axis_text_at_11px_on_screen():
    """A chart's viewBox is its own box in pixels (chartMount /
    chartFrame), so axis text is 11px on screen at 1400, 1100 and 800 - the
    same 11px that used to read 4.5px in a spectrum panel and 24.5px on the
    recording strip. Values and area names are 12px. No two axis labels
    overlap: what would touch is dropped (chartLabelStep, chartAxisLabel)."""
    scan = _g4_scan_payload()
    for width in (1400, 1100, 800):
        charts = _g4_charts(width, scan)
        # two spectrum panels drawn (the mock hears nothing on 6 GHz), the two strips, the two walk-test charts
        assert sorted(charts) == ["panel0", "panel1", "rssi", "walktests-area-chart", "walktests-site-chart", "walktests-strip"], (width, list(charts))
        for key, c in charts.items():
            assert c["rect"]["w"] > 100 and c["rect"]["h"] > 100, (width, key, c["rect"])
            assert c["viewBox"] == f"0 0 {round(c['rect']['w'])} {round(c['rect']['h'])}", (width, key, c)
            small = [p for p in c["px"] if abs(p - 11) <= 0.5]
            big = [p for p in c["px"] if abs(p - 12) <= 0.5]
            assert len(small) + len(big) == len(c["px"]), (width, key, c["px"])
            assert len(big) == c["big"], (width, key, c["px"], c["big"])
            assert c["axisTexts"] >= 4 and c["axisOverlaps"] == 0, (width, key, c["axisTexts"], c["axisOverlaps"], c["labels"])


def test_g4_live_and_recording_strips_are_one_component_with_a_fitted_axis():
    """The "Signal, last 60 seconds" chart and the walk-test recording strip
    are drawn by drawTimeStrip: 180px tall at every width, a dBm axis fitted
    to the window (3 dB of room, bounds on 5 dB, at least 25 dB, ticks every
    5 dB up to 30 dB, else 10), the gap not joined, the scan band, the
    outage line, the current value inside the plot at its right edge."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    for fn in ("renderRssi", "renderWalktestStrip"):
        body = _function_body(src, fn)
        assert "timeStripFacts(spec)" in body and "drawTimeStrip(svg, width, spec, facts)" in body, fn
    assert "const STRIP_HEIGHT = 180;" in src
    scan = _g4_scan_payload()
    for width in (1400, 800):
        result = _full_page_js(
            _g4_setup(scan) + " const svg = el('rssi'); const r = svg.getBoundingClientRect(); const stripBox = el('walktests-strip').getBoundingClientRect();"
            " const value = svg.querySelector('text.rssi-value'); const vb = value.getBoundingClientRect();",
            "{ h: r.height, stripH: stripBox.height, axis: facts.axis, gapCount: facts.gapCount,"
            "  labels: [...svg.querySelectorAll('g.grid text')].map((t) => t.textContent),"
            "  lines: svg.querySelectorAll('polyline.rssi-line').length, dots: svg.querySelectorAll('circle').length,"
            "  scans: [...svg.querySelectorAll('rect.rssi-scan')].map((b) => b.getBoundingClientRect().width), outages: svg.querySelectorAll('line.rssi-outage').length,"
            "  value: value.textContent, valueInside: vb.right <= r.right && vb.left >= r.left && vb.top >= r.top,"
            "  wide: fittedDbmAxis([-95, -45]), flat: fittedDbmAxis([-70, -70]), none: fittedDbmAxis([]) }",
            width,
        )
        assert result["h"] == 180 and result["stripH"] == 180, (width, result["h"], result["stripH"])
        # -79..-74: -82 -> -85, -71 -> -70 (15 dB), then 5 dB below, 5 above: -90..-65
        assert result["axis"] == {"top": -65, "bottom": -90, "step": 5}, result["axis"]
        assert result["labels"][:6] == ["-65", "-70", "-75", "-80", "-85", "-90"], result["labels"]
        assert result["gapCount"] == 1 and result["lines"] == 2  # the hole is not joined
        assert result["scans"] and result["scans"][0] >= 3 and result["outages"] == 1
        assert result["value"] == "-75 dBm" and result["valueInside"] is True, result
        assert result["wide"] == {"top": -40, "bottom": -100, "step": 10}
        assert result["flat"]["top"] - result["flat"]["bottom"] >= 25 and result["flat"] == {"top": -60, "bottom": -85, "step": 5}
        assert result["none"] == {"top": -40, "bottom": -100, "step": 10}


def test_g4_walktest_charts_widen_their_axis_for_a_weak_sample_instead_of_clipping():
    """The walk-test result and area charts start from -40..-90 and
    widen in 10 dB steps for a value outside it (walktestAxis) - a -95 dBm
    sample moves the floor to -100 and is drawn above it, not on it. The
    clamp that used to pin such a point to the floor is gone."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "Math.max(WALKTEST_CHART_Y.bottom" not in _function_body(src, "walktestY")
    assert "walktestAxis(" in _function_body(src, "drawWalktestSiteChart") and "walktestAxis(" in _function_body(src, "drawWalktestAreaChart")
    result = _full_page_js(
        "showEverything(); const r = JSON.parse(JSON.stringify(G2.walktest.areas[0].report));"
        " r.signal_series.points.push([r.connection.duration_s, -95]); renderWalktestAreaChart(r);"
        " const svg = el('walktests-area-chart'); const lines = [...svg.querySelectorAll('g.grid line')].map((l) => parseFloat(l.getAttribute('y1')));"
        " const floor = Math.max(...lines); const ys = [...svg.querySelectorAll('polyline.walktest-line')].flatMap((p) => p.getAttribute('points').split(' ').map((pt) => parseFloat(pt.split(',')[1])));"
        " const weak = Math.max(...ys);",
        "{ base: walktestAxis([-60, -70]), wide: walktestAxis([-95, -60]), high: walktestAxis([-35]),"
        "  labels: [...svg.querySelectorAll('g.grid text')].map((t) => t.textContent), floor, weak, above: weak < floor - 5 }",
        1400,
    )
    assert result["base"] == {"top": -40, "bottom": -90}
    assert result["wide"] == {"top": -40, "bottom": -100} and result["high"] == {"top": -30, "bottom": -90}
    assert "-100" in result["labels"] and result["labels"][0] == "-40", result["labels"]
    assert result["above"] is True, (result["weak"], result["floor"])  # the -95 point sits above the -100 floor


def test_g4_a_value_that_is_no_signal_does_not_stretch_a_chart_axis():
    """Both page axes make one grid line per step, so a sample outside
    -130..30 dBm (glimta/core/bounds.py) must not decide their length."""
    result = _full_page_js(
        "",
        "{ live: fittedDbmAxis([-60, 1e12, -1e12]), walk: walktestAxis([-60, 1e12, -1e12]),"
        "  ends: walktestAxis([-130, 30]), alone: fittedDbmAxis([1e6]) }",
        1400,
    )
    assert result["live"] == {"top": -50, "bottom": -75, "step": 5}
    assert result["walk"] == {"top": -40, "bottom": -90}
    assert result["ends"] == {"top": 30, "bottom": -130}
    assert result["alone"] == {"top": -40, "bottom": -100, "step": 10}


# ---- the link panel stays on Live, legends are lists, one key per word -------------

def _g4_visibility_handler() -> str:
    src = INDEX_HTML.read_text(encoding="utf-8")
    start = src.index('document.addEventListener("visibilitychange"')
    return src[start : src.index("});", start) + 3]


def test_g4_snapshots_and_walktests_never_start_link_polling_on_visibilitychange():
    """On Snapshots and Walk-tests a tab hidden and shown again used
    to start the link poll, whose first answer opened the Connected network
    panel above the page's intro (a leak found in a survey of the pages). The
    handler now returns on every non-Live route, as it did for History;
    only Live stops and restarts the poll."""
    handler = _g4_visibility_handler()
    assert "if (HISTORY_MODE || SNAPSHOTS_MODE || WALKTESTS_MODE) return;" in handler
    assert handler.index("return;") < handler.index("stopLinkPolling()") < handler.index("startLinkPolling()")
    # the same handler, run with each route's flags: started only on Live
    prelude = (
        "const calls = [];\n"
        "function startLinkPolling() { calls.push('start'); }\nfunction stopLinkPolling() { calls.push('stop'); }\n"
        "let HISTORY_MODE = false, SNAPSHOTS_MODE = false, WALKTESTS_MODE = false, LICENSE_MODE = false, HEDY_MODE = false;\n"
        "Object.defineProperty(document, 'hidden', { get: () => false, configurable: true });\n"
        + handler + "\n"
        "function shown(flags) { [HISTORY_MODE, SNAPSHOTS_MODE, WALKTESTS_MODE, LICENSE_MODE = false, HEDY_MODE = false] = flags; calls.length = 0;"
        "  document.dispatchEvent(new Event('visibilitychange')); return calls.slice(); }\n"
    )
    out = _eval_index_js((), [
        "JSON.stringify({ snapshots: shown([false, true, false]), walktests: shown([false, false, true]),"
        "  history: shown([true, false, false]), license: shown([false, false, false, true]),"
        "  hedy: shown([false, false, false, false, true]),"
        "  live: shown([false, false, false]) })",
    ], prelude=prelude)
    # /license and /hedy return too, on their own line before the three
    assert json.loads(out[0]) == {"snapshots": [], "walktests": [], "history": [], "license": [], "hedy": [],
                                  "live": ["start"]}


def test_g4_legends_are_lists_with_one_entry_per_item():
    """The Live spectrum legend and the two walk-test legends are
    ul > li, the swatch (svg or i) aria-hidden: in the accessibility tree
    each entry is its own node, so "signal", "roam", "reconnect", "drop"
    are four items, not one word "signalroamreconnectdrop". Same look."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert '<ul id="legend" class="legend" hidden></ul>' in src
    assert '<ul class="meta walktest-legend" id="walktests-area-legend"></ul>' in src
    assert '<ul class="meta walktest-legend" id="walktests-site-legend"></ul>' in src
    assert "  .legend { display: flex;" in src and "list-style: none; }" in src[src.index("  .legend { display: flex;") : src.index("\n", src.index("  .legend { display: flex;"))]
    assert "  .walktest-legend { margin: .4rem 0 0; padding: 0; list-style: none; }" in src
    scan = _g4_scan_payload()
    result = _full_page_js(
        "showEverything(); DATA = " + json.dumps(scan) + "; renderPanels();"
        " const read = (id) => { const box = el(id); return { tag: box.tagName, items: [...box.children].map((li) => ({ tag: li.tagName, text: li.textContent,"
        "   swatch: li.firstElementChild ? [li.firstElementChild.tagName, li.firstElementChild.getAttribute('aria-hidden')] : null })), listStyle: getComputedStyle(box).listStyleType, padding: getComputedStyle(box).paddingLeft }; };",
        "{ live: read('legend'), site: read('walktests-site-legend'), area: read('walktests-area-legend') }",
        1400,
    )
    for name, words in (("live", None), ("site", ["roam", "reconnect", "drop"]), ("area", ["signal", "roam", "reconnect", "drop"])):
        box = result[name]
        assert box["tag"] == "UL" and box["listStyle"] == "none" and box["padding"] == "0px", (name, box)
        assert box["items"] and all(item["tag"] == "LI" for item in box["items"]), (name, box)
        assert all(item["swatch"] and item["swatch"][1] == "true" for item in box["items"]), (name, box)
        texts = [item["text"] for item in box["items"]]
        if words:
            assert texts == words, texts
        assert all(" " in t or t.isalpha() for t in texts) and len(set(texts)) == len(texts), texts  # one entry, one word or sentence
    assert result["live"]["items"][0]["text"] == _EN["web.legend_bell"]


def test_g4_one_key_per_plain_word_and_the_strip_title_is_the_live_title():
    """The title "Signal, last {n} seconds" is one key, web.rssi_title, on
    Live and above the recording strip (web.walktest_strip_caption is gone);
    roam / reconnect / drop are web.walktest_ev_* wherever the plain word
    appears - legend, table cell, chart label (the templates "roam {from} -> {to}"
    and "drop {s} s" keep their own keys); "signal" is web.walktest_lg_signal."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    for gone in ("web.walktest_strip_caption", "web.walktest_lg_roam", "web.walktest_lg_reconnect", "web.walktest_lg_drop"):
        assert gone not in _EN and gone not in src, gone
    assert 'el("walktests-strip-title").textContent = t("web.rssi_title", { count: WALKTEST_STRIP_S });' in src
    assert src.index('id="walktests-strip-title"') < src.index('<svg id="walktests-strip"')  # the title above the chart
    assert 'el("rssi-title").textContent =\n    t("web.rssi_title", { count: LINK.rssi.history.window_seconds })' in src
    legend = _function_body(src, "walktestLegend")
    for word in ("roam", "reconnect", "drop"):
        assert f't("web.walktest_ev_{word}")' in legend and _EN[f"web.walktest_ev_{word}"] == word
    assert 't("web.walktest_lg_signal")' in legend and _EN["web.walktest_lg_signal"] == "signal"
    events = _function_body(src, "renderWalktestEvents")
    assert 't("web.walktest_ev_roam")' in events and 't("web.walktest_ev_drop")' in events and 't("web.walktest_ev_reconnect")' in events
    assert 't("web.walktest_ev_reconnect")' in _function_body(src, "walktestDrawEvents")
    assert _EN["web.walktest_chart_roam"] == "roam {from} → {to}" and _EN["web.walktest_chart_drop"] == "drop {s} s"
    dom = _render_page_dom(path="/walktests")
    assert '<p class="meta" id="walktests-strip-title">Signal, last 60 seconds</p>' in dom


# ---- panel height, occupied channels keep their label, the strip's rules -----------

def _g4_two_four_payload() -> dict:
    """A 2.4 GHz scan with networks on channels 11 and 13 (and 1, 6): the
    fixtures on disk have none on 13."""
    from glimta.core.models import Network, ScanResult
    from glimta.web.app import scan_payload
    nets = [
        Network(bssid="aa:bb:cc:00:00:01", ssid="One", freq_mhz=2412, band="2.4", channel=1, width_mhz=20, signal_dbm=-55.0),
        Network(bssid="aa:bb:cc:00:00:06", ssid="Six", freq_mhz=2437, band="2.4", channel=6, width_mhz=20, signal_dbm=-62.0),
        Network(bssid="aa:bb:cc:00:00:11", ssid="Eleven", freq_mhz=2462, band="2.4", channel=11, width_mhz=20, signal_dbm=-70.0),
        Network(bssid="aa:bb:cc:00:00:13", ssid="Thirteen", freq_mhz=2472, band="2.4", channel=13, width_mhz=None, signal_dbm=-75.0),
    ]
    return scan_payload(ScanResult(networks=nets))


def test_g4_a_spectrum_panel_is_at_least_200px_tall_and_labels_every_10_db():
    """The panel svg is never under 200px (width x the old ratio
    when that is more), so at 1400px in three columns the seven dBm labels
    -100..-40 fit at 11px, one every 10 dB, none dropped. A panel whose
    channel numbers step down a row is that row taller, below the plot."""
    payload = _g4_scan_payload()  # the mock: 2.4 and 5 GHz drawn, the 6 GHz panel empty but in the grid
    for width, columns in ((1400, 3), (800, 1)):
        result = _full_page_js(
            "showLive(); DATA = " + json.dumps(payload) + "; renderPanels();"
            " const svgs = [...document.querySelectorAll('#panels svg')];"
            " const read = (svg) => { const dbm = [...svg.querySelectorAll('g.grid text')].filter((t) => /^-\\d+$/.test(t.textContent));"
            "   const ys = dbm.map((t) => t.getBoundingClientRect().top); const gaps = ys.slice(1).map((y, i) => Math.round((y - ys[i]) * 10) / 10);"
            "   const rows = new Set([...svg.querySelectorAll('g.grid text[text-anchor=middle]')].map((t) => t.getAttribute('y'))).size;"
            "   return { w: Math.round(svg.getBoundingClientRect().width), h: Math.round(svg.getBoundingClientRect().height), rows, dbm: dbm.map((t) => t.textContent), gaps }; };",
            "{ columns: getComputedStyle(el('panels')).gridTemplateColumns.split(' ').length, panels: svgs.map(read) }",
            width,
        )
        assert len(result["panels"]) == 2 and result["columns"] == columns, (width, result)
        for p in result["panels"]:
            assert (p["w"] < 450) == (columns == 3), (width, p)
            # 17px more for each row of channel numbers under the first
            assert p["h"] == max(200, round(p["w"] * 0.32)) + 17 * (p["rows"] - 1), (width, p)
            assert p["dbm"] == ["-100", "-90", "-80", "-70", "-60", "-50", "-40"], (width, p)
            assert all(abs(g) >= 13 for g in p["gaps"]), (width, p["gaps"])


def test_g4_an_occupied_channel_keeps_its_label_at_every_width():
    """At 1400px in three columns the 2.4 GHz panel cannot label
    all fourteen channels at 11px; the ones with a network on them (1, 6,
    11, 13 here) are labelled whatever the width, only empty channels are
    thinned, and no two visible labels touch. NEGATIVE CONTROL: thin the
    occupied ones too and 11 or 13 goes."""
    payload = _g4_two_four_payload()
    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "drawSpectrumPanel")
    assert "const occupied = new Set([...panel.bells, ...panel.stems].map((n) => n.channel));" in body
    assert "if (tick.label && occupied.has(tick.channel)) place(tick, true);" in body
    for width in (1400, 1100, 800):
        result = _full_page_js(
            "showLive(); DATA = " + json.dumps(payload) + "; renderPanels();"
            " const svg = document.querySelector('#panels svg'); const labels = [...svg.querySelectorAll('g.grid text')];"
            " const boxes = labels.map((t) => t.getBoundingClientRect()); let hits = 0;"
            " for (let a = 0; a < boxes.length; a++) for (let b = a + 1; b < boxes.length; b++) { const A = boxes[a], B = boxes[b];"
            "   if (A.left < B.right && B.left < A.right && A.top < B.bottom && B.top < A.bottom) hits++; }",
            "{ w: Math.round(svg.getBoundingClientRect().width), channels: labels.map((t) => t.textContent).filter((l) => /^\\d+$/.test(l)), hits }",
            width,
        )
        for ch in ("1", "6", "11", "13"):
            assert ch in result["channels"], (width, ch, result)
        assert result["hits"] == 0, (width, result)
        if width == 1400:
            # three columns; whether empty channels must be thinned there
            # depends on the font's width (all 14 fit in Consolas)
            assert result["w"] < 450, result


# ---- every occupied channel is labelled, on all three bands ------------------
# Occupied channels' numbers that do not fit side by side step down to a
# second or a third row; which row a number lands in depends on the font,
# so the tests below assert the rules, and row numbers only where no font
# could change them.

_CHANNEL_LABEL_WIDTHS = (1400, 1100, 800)


def _occupied_payload(*networks) -> dict:
    """A scan from (band, primary channel, networks on it[, width MHz,
    centre MHz]) tuples, each network with its own BSSID."""
    from glimta.core.models import Network, ScanResult
    from glimta.web.app import scan_payload
    base = {"2.4": 2407, "5": 5000, "6": 5950}
    nets = []
    for band, channel, count, *wide in networks:
        width, centre = wide or (20, base[band] + 5 * channel)
        for _ in range(count):
            n = len(nets) + 1
            nets.append(Network(bssid=f"aa:bb:cc:dd:{n // 256:02x}:{n % 256:02x}", ssid=f"Net-{n}", freq_mhz=base[band] + 5 * channel,
                                band=band, channel=channel, width_mhz=width, center_freq_mhz=centre, signal_dbm=-50.0 - n))
    return scan_payload(ScanResult(networks=nets))


# Per drawn panel: its ticks (channel, the x of its grid line, how many
# BSSIDs have it as their primary channel, how wide its number is set), the
# channel labels drawn, with their x, y and set width - what the page
# measures its label boxes with - and whether each comes right after its
# tick line; the svg's size attributes and the plot's bottom edge.
_CHANNEL_LABELS_JS = (
    "[...document.querySelectorAll('#panels section.panel')].map((section, i) => {"
    "  const panel = DATA.spectrum.panels[i]; const svg = section.querySelector('svg');"
    "  if (!svg) return { panel: panel.panel, drawn: false };"
    "  const grid = svg.querySelector('g.grid');"
    "  const nets = {}; for (const n of [...panel.bells, ...panel.stems]) (nets[n.channel] = nets[n.channel] || new Set()).add(n.bssid);"
    "  const lines = [...grid.querySelectorAll('line')].slice(0, panel.channel_ticks.length);"
    "  const probe = (s) => { const t = svgEl('text', {}, grid); t.textContent = s; const w = t.getComputedTextLength(); t.remove(); return w; };"
    "  return { panel: panel.panel, drawn: true, width: Math.round(svg.getBoundingClientRect().width),"
    "    height: svg.getAttribute('height'), viewBox: svg.getAttribute('viewBox'), style: svg.getAttribute('style'), plotBottom: lines[0].getAttribute('y2'),"
    "    ticks: panel.channel_ticks.map((tick, j) => ({ channel: tick.channel, x: lines[j].getAttribute('x1'), vertical: lines[j].getAttribute('x2') === lines[j].getAttribute('x1'),"
    "      networks: nets[tick.channel] ? nets[tick.channel].size : 0, width: probe(String(tick.channel)) })),"
    "    labels: [...grid.querySelectorAll('text[text-anchor=middle]')].map((t) => ({ text: t.textContent, x: t.getAttribute('x'), y: t.getAttribute('y'), width: t.getComputedTextLength(),"
    "      afterLine: !!(t.previousElementSibling && t.previousElementSibling.tagName === 'line' && t.previousElementSibling.getAttribute('x1') === t.getAttribute('x')) })) }; })"
)


def _channel_labels(payload: dict, width: int) -> dict:
    panels = _full_page_js("showLive(); DATA = " + json.dumps(payload) + "; renderPanels();", _CHANNEL_LABELS_JS, width)
    return {p["panel"]: p for p in panels}


def _label_rows(panel: dict, where) -> list[list[int]]:
    """The channels labelled in a drawn panel, row by row from the top (a
    row is the labels at one y), after checking what holds at any width and
    in any font: each label is its tick's channel number, at its tick's x;
    an occupied channel's label comes right after its tick line; there are
    at most three rows; two occupied labels in one row are at least 2px
    apart; an empty channel's label is in the top row only, 4px from any
    other label there; an occupied label below the top row has, in every
    row above it, an occupied label closer to it than 2px that was placed
    before it - busier (more networks, or as many and a lower number) - so
    it went to the highest row it fitted in; and an occupied channel left
    without a label has such a busier one in each of the three rows."""
    ticks = panel["ticks"]
    assert ticks and all(tick["vertical"] for tick in ticks), where
    by_x = {tick["x"]: tick for tick in ticks}
    ys = sorted({float(label["y"]) for label in panel["labels"]})
    assert len(ys) <= 3, (where, ys)
    rows = [[] for _ in ys]
    for label in panel["labels"]:
        tick = by_x[label["x"]]  # every label stands on a tick line
        assert label["text"] == str(tick["channel"]), (where, label, tick)
        assert label["afterLine"] or not tick["networks"], (where, label)
        x = float(label["x"])
        row = ys.index(float(label["y"]))
        assert tick["networks"] or row == 0, (where, label)
        rows[row].append((tick, x - label["width"] / 2, x + label["width"] / 2))

    def apart(a, b):
        return max(a[1], b[1]) - min(a[2], b[2])

    def rank(box):
        return box[0]["networks"], -box[0]["channel"]

    def crowded(box, row):
        return any(other[0]["networks"] and rank(other) > rank(box) and apart(box, other) < 2 + 1e-6 for other in row)

    for r, row in enumerate(rows):
        for i, a in enumerate(row):
            for b in row[i + 1:]:
                need = 2 if a[0]["networks"] and b[0]["networks"] else 4
                assert apart(a, b) >= need - 1e-6, (where, r, a, b)
            if r:
                assert all(crowded(a, rows[above]) for above in range(r)), (where, r, a)
    labelled = [box[0]["channel"] for row in rows for box in row]
    for tick in ticks:
        if not tick["networks"] or tick["channel"] in labelled:
            continue
        x = float(tick["x"])
        own = (tick, x - tick["width"] / 2, x + tick["width"] / 2)
        assert len(rows) == 3 and all(crowded(own, row) for row in rows), (where, tick, rows)
    assert len(set(labelled)) == len(labelled), (where, labelled)
    return [[box[0]["channel"] for box in row] for row in rows]


def _labelled_channels(panel: dict, where) -> list[int]:
    """The channels labelled in a drawn panel, in any row (_label_rows)."""
    return [channel for row in _label_rows(panel, where) for channel in row]


def test_an_occupied_5_or_6_ghz_channel_the_server_does_not_label_is_labelled():
    """The server labels a few landmark channels on 5 and 6 GHz (36, 52,
    100, 149, 165; 1, 33, 65, ...) for when they are empty. A channel with
    a network on it gets its number whether it is listed or not: 40 and 37
    here, alone on their bands, at every width. NEGATIVE CONTROL: label
    only the server's channels and 40 and 37 go."""
    payload = _occupied_payload(("5", 40, 1), ("6", 37, 1))
    for width in _CHANNEL_LABEL_WIDTHS:
        panels = _channel_labels(payload, width)
        assert 40 in _labelled_channels(panels["5"], (width, "5")), (width, panels["5"]["labels"])
        assert 37 in _labelled_channels(panels["6"], (width, "6")), (width, panels["6"]["labels"])


def test_an_occupied_channel_the_server_labels_keeps_its_label():
    """A network on a listed channel (100; 33) keeps that channel's label,
    as before, and a panel with one network draws the server's labels
    that fit around it, nothing else."""
    payload = _occupied_payload(("5", 100, 1), ("6", 33, 1))
    listed = {"5": {36, 52, 100, 149, 165}, "6": {1, 33, 65, 97, 129, 161, 193, 225}}
    for width in _CHANNEL_LABEL_WIDTHS:
        panels = _channel_labels(payload, width)
        for name, channel in (("5", 100), ("6", 33)):
            labelled = _labelled_channels(panels[name], (width, name))
            assert channel in labelled and set(labelled) <= listed[name], (width, name, labelled)


_CROWDED = (
    ("2.4", 10, 1), ("2.4", 11, 1), ("2.4", 12, 1), ("2.4", 13, 1),
    ("5", 36, 1), ("5", 40, 1), ("5", 44, 2), ("5", 48, 1), ("5", 100, 1), ("5", 104, 1), ("5", 108, 1),
    ("6", 17, 1), ("6", 21, 1), ("6", 25, 2), ("6", 29, 1), ("6", 97, 1), ("6", 101, 1), ("6", 105, 1),
)


def test_crowded_occupied_channels_keep_their_labels_apart_at_every_width():
    """Four neighbouring occupied channels (one with two networks) and three
    neighbouring three-digit ones on 5 and 6 GHz, at every width: every
    occupied channel is labelled, the numbers that do not fit side by side
    a row or two lower, and the rules of _label_rows hold. On 2.4 GHz, 10
    to 13 (one network each) are all in the top row at 1100 and 800; at
    1400 the room left there depends on the font. On 5 GHz at 1400 the
    neighbours are about 9px apart, under the width of any two-digit
    number, so the numbers take at least two rows. NEGATIVE CONTROL: keep
    every occupied label in the top row and 40 goes unlabelled at 1400."""
    payload = _occupied_payload(*_CROWDED)
    occupied = {name: {channel for band, channel, *_ in _CROWDED if band == name} for name in ("2.4", "5", "6")}
    for width in _CHANNEL_LABEL_WIDTHS:
        panels = _channel_labels(payload, width)
        for name in ("2.4", "5", "6"):
            rows = _label_rows(panels[name], (width, name))
            assert occupied[name] <= {channel for row in rows for channel in row}, (width, name, rows)
            if name == "2.4" and width != 1400:
                assert {10, 11, 12, 13} <= set(rows[0]), (width, rows)
            if name == "5" and width == 1400:
                assert len(rows) >= 2, (width, rows)


def test_very_crowded_channels_keep_the_rules():
    """Eight neighbouring occupied channels from 36 to 64 and eight from 100
    to 128 on 5 GHz: which of them are labelled, and in which row, depends
    on the font; the rules of _label_rows hold at every width (a number
    that fits in none of the three rows is the only one left out)."""
    payload = _occupied_payload(*[("5", channel, 1) for channel in (*range(36, 65, 4), *range(100, 129, 4))])
    for width in _CHANNEL_LABEL_WIDTHS:
        _label_rows(_channel_labels(payload, width)["5"], (width, "5"))


def test_a_panel_with_one_row_of_numbers_keeps_its_size():
    """A panel with one network, and the 2.4 GHz panel of 1, 6, 11 and 13,
    use one row of channel numbers and are the size they always were: the
    width, and the height from it (never under 200px), in the svg's
    viewBox, height attribute and style alike."""
    for payload, name in ((_occupied_payload(("5", 40, 1)), "5"), (_g4_two_four_payload(), "2.4")):
        for width in _CHANNEL_LABEL_WIDTHS:
            panel = _channel_labels(payload, width)[name]
            assert len(_label_rows(panel, (width, name))) == 1, (width, name)
            w, h = panel["width"], max(200, round(panel["width"] * 0.32))
            assert (panel["viewBox"], panel["height"], panel["style"]) == (f"0 0 {w} {h}", str(h), f"height: {h}px;"), (width, name, panel)


def test_a_panel_grows_below_the_plot_for_its_stepped_rows():
    """At 1400 the crowded 5 GHz panel steps its numbers down and is 17px
    taller for each row under the first than the panel with one network on
    40; the plot's bottom edge is at the same y in both, so the drawing
    does not move. NEGATIVE CONTROL: leave the panel its first height and
    the two are as tall."""
    crowded = _channel_labels(_occupied_payload(*_CROWDED), 1400)["5"]
    alone = _channel_labels(_occupied_payload(("5", 40, 1)), 1400)["5"]
    rows = len(_label_rows(crowded, "crowded"))
    assert rows >= 2 and len(_label_rows(alone, "alone")) == 1, (rows,)
    assert crowded["width"] == alone["width"] and crowded["plotBottom"] == alone["plotBottom"], (crowded, alone)
    assert int(crowded["height"]) == int(alone["height"]) + 17 * (rows - 1), (crowded["height"], alone["height"], rows)
    assert crowded["viewBox"] == f"0 0 {crowded['width']} {crowded['height']}", crowded


def test_a_wide_network_labels_its_primary_channel_only():
    """An 80 MHz network on 36-48 with its primary on 40 makes 40 an
    occupied channel; 44 and 48, the rest of its width, are not, and the
    page draws no label for them at any width."""
    payload = _occupied_payload(("5", 40, 1, 80, 5210))
    for width in _CHANNEL_LABEL_WIDTHS:
        labelled = _labelled_channels(_channel_labels(payload, width)["5"], (width, "5"))
        assert 40 in labelled and not {44, 48} & set(labelled), (width, labelled)


def test_an_empty_panel_draws_no_channel_labels():
    """A band with no network keeps its note and draws no chart, as before."""
    panels = _channel_labels(_occupied_payload(("2.4", 6, 1)), 1100)
    assert panels["2.4"]["drawn"] and not panels["5"]["drawn"] and not panels["6"]["drawn"], panels


def _g4_strip_prelude() -> str:
    """The strip's constants as the page declares them, a t() that renders
    the two tick keys and the value the way en.json does, and one 1000px box."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    consts = "\n".join(re.findall(r"^const STRIP_\w+ = .*;$", src, re.M))
    assert consts.count("\n") == 3, consts
    return (
        "document.body.insertAdjacentHTML('beforeend', '<svg id=\"strip\" width=\"1000\"></svg>');\n"
        "const el = (id) => document.getElementById(id);\n"
        "const SVG = 'http://www.w3.org/2000/svg';\n" + consts + "\n"
        "function t(key, p) { if (key === 'rssi.tick_now') return 'now'; if (key === 'rssi.tick_past') return '-' + p.seconds + 's';"
        "  if (key === 'link.signal') return p.signal + ' dBm'; if (key === 'web.axis_unit') return 'dBm'; return key + (p ? ' ' + JSON.stringify(p) : ''); }\n"
        "const draw = (samples, scans) => { const spec = { windowS: 60, gapS: 5, samples, scans: scans || [] }; const svg = el('strip'); svg.textContent = '';"
        "  const facts = drawTimeStrip(svg, 1000, spec, timeStripFacts(spec)); return { svg, facts }; };\n"
        "const num = (n, a) => parseFloat(n.getAttribute(a));\n"
    )


_G4_STRIP_FUNCS = ("timeStripFacts", "drawTimeStrip", "fittedDbmAxis", "chartFrame", "chartLabelStep", "chartAxisLabel", "svgEl")


def test_g4_the_time_axis_runs_from_the_window_start_to_now_and_holds_older_ages_at_the_left_edge():
    """Was tests/test_link_history.py::test_time_axis_runs_from_the_window_start_to_now
    and ::test_ages_beyond_the_window_are_held_at_the_left_edge (d5ed0ca): in a
    1000px box the plot runs 46..986; the window's start is at the left,
    now at the right, 30 s ago in the middle; an age older than the window
    is drawn at the left edge, not off the chart."""
    out = _eval_index_js(_G4_STRIP_FUNCS, [
        "JSON.stringify((() => { const samples = []; for (let age = 60; age >= 0; age -= 2) samples.push({ age, dbm: -60 });"
        "  const { svg } = draw(samples, []); const pts = svg.querySelector('polyline.rssi-line').getAttribute('points').split(' ');"
        "  return [pts[0], pts[15], pts[30], pts.length]; })())",
        "JSON.stringify((() => { const { svg } = draw([{ age: 90, dbm: -60 }, { age: 0, dbm: -60 }], []);"
        "  return [...svg.querySelectorAll('circle')].map((c) => num(c, 'cx')); })())",
    ], prelude=_g4_strip_prelude())
    assert json.loads(out[0]) == ["46,76", "516,76", "986,76", 31]  # x: left edge, middle, right edge (y: -60 on a -75..-50 axis)
    assert json.loads(out[1])[0] == 46  # age 90 in a 60 s window: a dot at the left edge, not off the chart


def test_g4_the_time_tick_labels():
    """Was tests/test_link_history.py::test_time_tick_labels (d5ed0ca): four
    intervals, "-60s" at the window's start, "now" at the right."""
    out = _eval_index_js(_G4_STRIP_FUNCS, [
        "JSON.stringify((() => { const { svg } = draw([{ age: 0, dbm: -60 }], []);"
        "  return [...svg.querySelectorAll('g.grid text')].map((t) => [t.textContent, t.getAttribute('text-anchor'), num(t, 'x')]).filter((l) => /s$|^now$/.test(l[0])); })())",
    ], prelude=_g4_strip_prelude())
    assert json.loads(out[0]) == [["-60s", "start", 46], ["-45s", "middle", 281], ["-30s", "middle", 516], ["-15s", "middle", 751], ["now", "end", 986]]


def test_g4_a_scan_band_is_as_wide_as_it_lasted_never_thinner_than_3px_nor_past_the_right_edge():
    """Was ::test_a_long_scan_is_drawn_as_wide_as_it_lasted, ::test_a_scan_band_is_drawn_wide_enough_to_see
    and ::test_a_scan_band_never_runs_past_the_right_hand_edge (d5ed0ca): a
    30 s scan is half the plot; a 0.05 s one still 3px; one started just
    now (ongoing) ends exactly at the right edge."""
    out = _eval_index_js(_G4_STRIP_FUNCS, [
        "JSON.stringify((() => { const { svg } = draw([{ age: 0, dbm: -60 }], [{ age: 30, endAge: 0, ongoing: false }]);"
        "  const b = svg.querySelector('rect.rssi-scan'); return [num(b, 'x'), num(b, 'width')]; })())",
        "JSON.stringify((() => { const { svg } = draw([{ age: 0, dbm: -60 }], [{ age: 0.05, endAge: 0, ongoing: false }]);"
        "  const b = svg.querySelector('rect.rssi-scan'); return [num(b, 'x'), num(b, 'width'), num(b, 'x') + num(b, 'width')]; })())",
        "JSON.stringify((() => { const { svg } = draw([{ age: 0, dbm: -60 }], [{ age: 0, endAge: 0, ongoing: true }]);"
        "  const b = svg.querySelector('rect.rssi-scan'); return [num(b, 'x') + num(b, 'width'), b.getAttribute('class')]; })())",
    ], prelude=_g4_strip_prelude())
    assert json.loads(out[0]) == [516, 470]  # half of the 940px plot
    x, w, right = json.loads(out[1])
    assert w == 3 and right <= 986
    assert json.loads(out[2]) == [986, "rssi-scan rssi-scan-ongoing"]


def test_g4_scan_bands_and_outages_sit_at_the_moment_they_happened_beside_their_samples():
    """Was ::test_scan_markers_line_up_with_the_samples and
    ::test_outages_are_marked_on_the_chart_at_the_moment_they_happened (d5ed0ca):
    the dip taken during a scan falls inside its band; an outage 30 s ago
    is a red line in the middle of the plot."""
    out = _eval_index_js(_G4_STRIP_FUNCS, [
        "JSON.stringify((() => { const { svg } = draw([{ age: 20, dbm: -63 }, { age: 18, dbm: -63 }, { age: 16, dbm: -80 }, { age: 14, dbm: -63 }, { age: 0, dbm: -63 }],"
        "    [{ age: 18, endAge: 15, ongoing: false }]);"
        "  const b = svg.querySelector('rect.rssi-scan'); const pts = svg.querySelector('polyline.rssi-line').getAttribute('points').split(' ').map((p) => p.split(',').map(Number));"
        "  const dip = pts.reduce((a, p) => (p[1] > a[1] ? p : a)); return { band: [num(b, 'x'), num(b, 'x') + num(b, 'width')], dip }; })())",
        "JSON.stringify((() => { const { svg, facts } = draw([{ age: 40, dbm: -63 }, { age: 30, dbm: null }, { age: 0, dbm: -63 }], []);"
        "  const o = svg.querySelector('line.rssi-outage'); return { x: num(o, 'x1'), outages: facts.outages.length, segments: facts.segments.length, lines: svg.querySelectorAll('polyline.rssi-line, circle').length }; })())",
    ], prelude=_g4_strip_prelude())
    r = json.loads(out[0])
    assert r["band"][0] <= r["dip"][0] <= r["band"][1], r
    r = json.loads(out[1])
    assert r["x"] == 516 and r["outages"] == 1 and r["segments"] == 2  # the two sides of the outage are not joined


def test_g4_the_latest_sample_is_the_value_at_the_right_edge_and_a_strong_one_widens_the_axis():
    """Was ::test_the_latest_point_is_the_newest_sample and
    ::test_a_stronger_signal_widens_the_axis_rather_than_being_clipped (d5ed0ca):
    the newest sample is the dot and the "-71 dBm" label at the plot's right
    edge; a -35 dBm sample moves the axis top to -30 and sits inside the plot."""
    out = _eval_index_js(_G4_STRIP_FUNCS, [
        "JSON.stringify((() => { const { svg, facts } = draw([{ age: 2, dbm: -63 }, { age: 0, dbm: -71 }], []);"
        "  const dot = [...svg.querySelectorAll('circle')].pop(); const label = svg.querySelector('text.rssi-value');"
        "  return { latest: facts.latest, cx: num(dot, 'cx'), label: label.textContent, lx: num(label, 'x'), anchor: label.getAttribute('text-anchor') }; })())",
        "JSON.stringify((() => { const { svg, facts } = draw([{ age: 2, dbm: -63 }, { age: 0, dbm: -35 }], []);"
        "  const dot = [...svg.querySelectorAll('circle')].pop(); return { axis: facts.axis, cy: num(dot, 'cy'), plotTop: STRIP_PAD.top }; })())",
    ], prelude=_g4_strip_prelude())
    r = json.loads(out[0])
    assert r["latest"] == {"age": 0, "dbm": -71} and r["cx"] == 986 and r["label"] == "-71 dBm" and r["lx"] == 986 and r["anchor"] == "end"
    r = json.loads(out[1])
    assert r["axis"]["top"] == -30 and r["cy"] > r["plotTop"]  # not clipped: inside the plot, not on its top edge


def test_g4_an_empty_window_is_a_sentence_not_a_chart():
    """Was ::test_an_empty_chart_still_has_axes (d5ed0ca), whose rule changed
    with the page-side strip: with no sample at all the Live panel hides
    the chart and says "No samples yet."; with nothing but outages it says
    so with the span and the count. Both are timeStripFacts's calls."""
    prelude = (
        _g4_strip_prelude()
        + "document.body.insertAdjacentHTML('beforeend', '<svg id=\"rssi\" width=\"1000\"></svg><ul id=\"rssi-legend\" hidden></ul><p id=\"rssi-empty\" hidden></p>');\n"
        "function renderRssiTitle() {}\n"
        "const H = (segments, outages) => ({ window_seconds: 60, gap_seconds: 5, segments, outages, no_signal: [], scans: [] });\n"
        "const state = () => ({ shown: el('rssi').style.display, note: el('rssi-empty').hidden ? null : el('rssi-empty').textContent });\n"
    )
    out = _eval_index_js(_G4_STRIP_FUNCS + ("renderRssi", "rssiStripSpec", "chartMount", "walktestLegend"), [
        "JSON.stringify((() => { renderRssi(H([], [])); return state(); })())",
        "JSON.stringify((() => { renderRssi(H([], [{ age_s: 58 }, { age_s: 30 }, { age_s: 0 }])); return state(); })())",
        "JSON.stringify((() => { renderRssi(H([[{ age_s: 0, signal_dbm: -63 }]], [{ age_s: 30 }])); return { ...state(), axes: el('rssi').querySelectorAll('g.grid line').length }; })())",
    ], prelude=prelude)
    assert json.loads(out[0]) == {"shown": "none", "note": "web.rssi_empty"}
    assert json.loads(out[1]) == {"shown": "none", "note": 'web.rssi_all_outage {"seconds":58,"count":3}'}
    r = json.loads(out[2])
    assert r["shown"] == "block" and r["note"] is None and r["axes"] > 5  # one reading is enough to draw around


# --- one focus ring, the lock in the tick's place ---------------------------


def test_every_tab_stop_draws_the_one_accent_ring():
    """A button, a link, a select, a text input, a chip, the file label
    and the scrub range all draw the same ring when focused from the
    keyboard - 2px of the accent, offset 2px - where the browser's own ring
    (1px, its colour) used to show on everything but the chips and the
    file label, and the text inputs drew none. Focused by script with no
    pointer interaction before it, which Chromium treats as keyboard focus
    (:focus-visible matches)."""
    result = _full_page_js(
        "showEverything(); el('history-selected').hidden = false; el('history-scrub').hidden = false;",
        "(() => { const out = {}; const pick = {"
        "  button: el('walktests-start'), link: el('walktests-manage'), select: el('autoscan-interval'),"
        "  text: el('snapshots-new-area-name'), chip: el('snapshots-formats').querySelector('input:not(:disabled)'),"
        "  file: el('import-file'), range: el('scrub') };"
        "  for (const [kind, node] of Object.entries(pick)) { node.focus();"
        "    const shown = kind === 'chip' ? node.nextElementSibling : kind === 'file' ? el('import-choose') : node;"
        "    const cs = getComputedStyle(shown);"
        "    out[kind] = { focused: document.activeElement === node, visible: node.matches(':focus-visible'),"
        "      style: cs.outlineStyle, width: cs.outlineWidth, color: cs.outlineColor, offset: cs.outlineOffset }; }"
        "  return out; })()",
        1100,
    )
    accent = "rgb(111, 179, 210)"  # var(--accent), #6fb3d2
    for kind, ring in result.items():
        assert ring["focused"] and ring["visible"], (kind, ring)
        assert (ring["style"], ring["width"], ring["color"], ring["offset"]) == ("solid", "2px", accent, "2px"), (kind, ring)


def test_the_locked_chip_is_wider_than_its_neighbour_only_by_its_letters():
    """The lock sits where the tick would be, in the same .65em slot,
    so "json" (locked) is wider than "csv" by exactly one character - the
    width a character has is read off the chips themselves ("anon-json" is
    six characters longer than "csv"). Before, the lock was added beside
    the tick's slot and the locked chip was 15px wider than its letters."""
    result = _full_page_js(
        "showSnapshots();",
        "(() => { const w = [...el('snapshots-formats').querySelectorAll('label span')]"
        "    .map((s) => [s.textContent.trim(), s.getBoundingClientRect().width]);"
        "  const of = (name) => w.find((x) => x[0] === name)[1];"
        "  const lock = el('snapshots-formats').querySelector('label.locked span svg.lock');"
        "  return { w, json: of('json'), csv: of('csv'), ch: (of('anon-json') - of('csv')) / 6,"
        "    lock: lock ? lock.getBoundingClientRect().width : null,"
        "    tick: getComputedStyle(el('snapshots-formats').querySelector('label.locked span'), '::before').display }; })()",
        1100,
    )
    assert result["lock"], result
    assert result["tick"] == "none", result  # no tick beside the lock
    assert abs((result["json"] - result["csv"]) - result["ch"]) < 1.0, result


# --- the main column's floor everywhere, Open on result rows ---------------

_G5_LETTER_SPLITS = (
    # words split across lines inside the cells `sel` matches: for every
    # word, the line tops of its characters (Range.getClientRects)
    "(sel) => { const found = []; for (const cell of document.querySelectorAll(sel)) {"
    "  const it = document.createNodeIterator(cell, NodeFilter.SHOW_TEXT); let tn;"
    "  while ((tn = it.nextNode())) { const text = tn.textContent; const re = /\\S+/g; let m;"
    "    while ((m = re.exec(text))) { const tops = new Set();"
    "      for (let i = m.index; i < m.index + m[0].length; i++) { const r = document.createRange(); r.setStart(tn, i); r.setEnd(tn, i + 1);"
    "        const rc = r.getClientRects()[0]; if (rc) tops.add(Math.round(rc.top)); }"
    "      if (tops.size > 1) found.push([m[0], tops.size]); } } } return found; }"
)


@pytest.mark.parametrize("width", (950, 1000))
def test_g5_the_result_tables_main_column_never_splits_a_word_at_950_and_1000(width):
    """In a 830-1040px window the walk-test result table's fixed
    columns (884px) took the room and the Area column shrank to 34px -
    "Salon" came out one letter per line. The main column's floor
    (12 characters) now holds at every box width; what does not fit
    scrolls in the box. NEGATIVE CONTROL: move the floor back inside the
    48rem container query and the splits assertion fails at both widths."""
    result = _full_page_js(
        "showWalktests('end');",
        "(() => { const t = el('walktests-end-table'); const splits = (" + _G5_LETTER_SPLITS + ")('#walktests-end-table td.main');"
        "  return { splits, main: rect(t.querySelector('td.main')).width, box: rect(t.parentElement).width,"
        "    table: rect(t).width, scrolls: t.parentElement.scrollWidth > t.parentElement.clientWidth }; })()",
        width,
    )
    assert result["splits"] == [], result
    assert result["main"] >= 12 * 7 and result["table"] >= result["box"] - 1, result


def test_g5_a_result_row_opens_from_the_keyboard_through_its_open_button():
    """The walk-test result rows opened on a click only; a row is not
    in the Tab order, so the keyboard reached nothing but the Surroundings
    link. Every done row now ends in the list's Open button - a real
    button, in the Tab order - and the click on the row still works."""
    body = copy.deepcopy(_WALKTEST_END_BODY)
    result = _walktest_js(
        _WALKTEST_END_FUNCS,
        "(function() {"
        f"  renderWalktestEnd({json.dumps(body)});"
        "  const opened = []; window.showWalktestArea = (site, id, area) => opened.push([site, id, area]);"
        "  const rows = [...document.querySelectorAll('#walktests-end-table tbody tr')];"
        "  const buttons = rows.map((tr) => { const b = tr.querySelector('td:last-child button'); return b ? [b.textContent, b.dataset.ref, b.disabled] : null; });"
        "  rows[0].querySelector('td:last-child button').click();"
        "  return JSON.stringify({ buttons, opened });"
        "})()",
        _WALKTEST_END_PRELUDE,
    )
    assert result["buttons"][:2] == [
        ["web.open", "walktest-area:default/2026-09-16_12-00-00/salon", False],
        ["web.open", "walktest-area:default/2026-09-16_12-00-00/mutfak", False],
    ]
    assert result["buttons"][2] is None  # a never-visited area has nothing to open
    assert result["opened"] == [["default", "2026-09-16_12-00-00", "salon"]]


# --- the strip's legend and band, the charts' ceiling -----------------------


def _live_window(readings, lang="en"):
    """What the Live page shows of a window of readings, one every two
    seconds and the last one now: a number is a signal, "none" a connected
    reading without one, "off" not connected, None no reading at all."""
    from glimta.web.history import RssiHistory

    history = RssiHistory()
    for i, reading in enumerate(readings):
        if reading is not None:
            signal = None if isinstance(reading, str) else reading
            history.add(signal, connected=reading != "off", at=2.0 * i)
    snapshot = history.snapshot(now=2.0 * (len(readings) - 1))
    return _full_page_js(
        "el('link').hidden = false; el('link-body').hidden = false; LINK = { rssi: { history: " + json.dumps(snapshot) + " } };",
        "(() => { renderLinkNotes(renderRssi(LINK.rssi.history)); const svg = el('rssi');"
        "  return { chart: svg.style.display !== 'none', sentence: el('rssi-empty').hidden ? null : el('rssi-empty').textContent,"
        "    lines: svg.querySelectorAll('polyline.rssi-line').length, red: svg.querySelectorAll('line.rssi-outage').length,"
        "    legend: [...el('rssi-legend').querySelectorAll('li')].map((li) => li.textContent),"
        "    notes: [...el('link-notes').querySelectorAll('p')].map((p) => p.textContent) }; })()",
        1100, lang=lang,
    )


def _live_bands(own, reported):
    """The bands the Live page draws when a link answer comes in, and their
    line in the legend."""
    from glimta.web.history import RssiHistory

    history = RssiHistory()
    for i in range(20):
        history.add(-60 - i % 3, connected=True, at=2.0 * i)
    snapshot = {**history.snapshot(now=38.0), "scans": own}
    with TestClient(create_app(MockScanner())) as c:
        link = c.get("/api/link").json()
    link["rssi"] = {"history": snapshot, "reported_scans": reported}
    return _full_page_js(
        "LINK = " + json.dumps(link) + "; renderLink();",
        "(() => { const legend = [...el('rssi-legend').querySelectorAll('li')].map((li) => li.textContent);"
        "  return { bands: el('rssi').querySelectorAll('rect.rssi-scan').length,"
        "    running: el('rssi').querySelectorAll('rect.rssi-scan-ongoing').length, legend }; })()",
        1100,
    )


def test_the_live_chart_draws_a_scan_the_scanner_tells_of():
    over = {"age_s": 20.0, "end_age_s": 16.0, "ongoing": False}
    running = {"age_s": 3.0, "end_age_s": 0.0, "ongoing": True}
    assert _live_bands([], []) == {"bands": 0, "running": 0, "legend": []}
    own = _live_bands([over], [])
    assert own["bands"] == 1 and len(own["legend"]) == 1
    assert _live_bands([], [over]) == own  # the same band, the same words
    both = _live_bands([over], [running])
    assert (both["bands"], both["running"]) == (2, 1)


def test_a_scan_the_page_asked_for_is_one_band():
    """A scan of the watched card is told by the scanner too, and drawn once."""
    with TestClient(create_app(MockScanner())) as c:
        card = c.get("/api/link").json()["interface"]
        assert c.get("/api/scan", params={"interface": card}).status_code == 200
        rssi = c.get("/api/link").json()["rssi"]
    assert _live_bands(rssi["history"]["scans"], rssi["reported_scans"])["bands"] == 1


def test_a_connected_sample_without_a_signal_only_breaks_the_live_line():
    shown = _live_window([-60, -61, "none", "none", -62, -63])
    assert shown == {"chart": True, "sentence": None, "lines": 2, "red": 0, "legend": [],
                     "notes": [_EN["web.note_no_signal"]]}
    # At the edge of the window it breaks nothing in two, and is still explained.
    assert _live_window([-60, -61, "none"])["notes"] == [_EN["web.note_no_signal"]]


def test_the_live_notes_name_each_kind_of_break_that_is_there():
    # A real dropout is what it was: a red line, and its own note.
    out = _live_window([-60, -61, "off", -62, -63])
    assert (out["red"], out["legend"]) == (1, [_EN["web.rssi_lg_outage"]])
    assert out["notes"] == [_EN["web.note_gap"], _EN["web.note_outage"]]
    # A hole nobody measured is said beside a sample without a signal, also
    # when both are in the same break.
    for readings in ([-60, -61, None, None, None, -62, "none", -63], [-60, -61, "none", None, None, None, -62, -63]):
        assert _live_window(readings)["notes"] == [_EN["web.note_gap"], _EN["web.note_no_signal"]], readings


@pytest.mark.parametrize("lang", ("en", *_TRANSLATED))
def test_a_live_window_without_a_single_signal_is_a_sentence(lang):
    messages = _EN if lang == "en" else _locale(lang)
    shown = _live_window(["none"] * 6, lang)
    assert shown == {"chart": False, "sentence": messages["web.rssi_all_no_signal"].replace("{seconds}", "10"),
                     "lines": 0, "red": 0, "legend": [], "notes": []}


@pytest.mark.parametrize("lang", ("en", *_TRANSLATED))
@pytest.mark.parametrize("readings", [["none", "off", "none"], ["off", "none", "none"], ["none", "none", "off"]],
                         ids=["between", "first", "last"])
def test_a_live_window_without_a_signal_for_two_reasons_is_one_sentence(lang, readings):
    """The two seconds between the readings: the window is four seconds long
    whichever kind the oldest one is."""
    messages = _EN if lang == "en" else _locale(lang)
    assert _live_window(readings, lang) == {
        "chart": False, "sentence": messages["web.rssi_all_no_value"].replace("{seconds}", "4"),
        "lines": 0, "red": 0, "legend": [], "notes": []}


def test_one_signal_in_a_live_window_of_both_kinds_keeps_the_chart():
    shown = _live_window(["none", "off", -60, "none"])
    assert (shown["chart"], shown["sentence"], shown["red"]) == (True, None, 1)
    assert shown["notes"] == [_EN["web.note_outage"], _EN["web.note_no_signal"]]
    only_off = _live_window(["off"] * 3)
    assert only_off["sentence"] not in (None, _EN["web.rssi_all_no_value"].replace("{seconds}", "4"))


def test_g5_the_live_strip_names_its_marks_only_while_they_are_drawn():
    """Under the Live strip a legend in the walk-test charts' shape - a
    list, one entry per mark in the window: the scan band, the red
    no-connection line; nothing when neither is drawn. The band is neutral
    (the dim colour, faint, no dashed edge), so it cannot be read as the
    walk-test charts' warn dashed "reconnect"."""
    def strip(scans, outages):
        samples = [{"age_s": 10, "signal_dbm": -60}, {"age_s": 5, "signal_dbm": -62}]
        history = {"window_seconds": 60, "gap_seconds": 6, "segments": [samples], "outages": outages, "no_signal": [], "scans": scans}
        return _full_page_js(
            "el('link').hidden = false; el('link-body').hidden = false; LINK = { rssi: { history: " + json.dumps(history) + " } };",
            "(() => { const facts = renderRssi(LINK.rssi.history); const legend = el('rssi-legend');"
            "  const band = el('rssi').querySelector('rect.rssi-scan'); const cs = band ? getComputedStyle(band) : null;"
            "  return { hidden: legend.hidden, entries: [...legend.querySelectorAll('li')].map((li) => [li.textContent, li.querySelector('i').className]),"
            "    swatches: [...legend.querySelectorAll('li i')].map((i) => [getComputedStyle(i).backgroundColor, getComputedStyle(i).borderTopColor]),"
            "    band: cs ? [cs.fill, cs.fillOpacity, cs.strokeDasharray, cs.stroke] : null }; })()",
            1100,
        )
    both = strip([{"age_s": 8, "end_age_s": 6, "ongoing": False}], [{"age_s": 3}])
    assert both["hidden"] is False
    assert both["entries"] == [["scan", "fill band"], ["no connection", ""]]
    # the scan swatch is FILLED with the dim colour, the outage swatch is a red line
    assert both["swatches"][0][0] == "rgb(139, 148, 158)" and both["swatches"][1][1] == "rgb(209, 97, 93)"
    assert both["band"] == ["rgb(139, 148, 158)", "0.14", "none", "none"]  # --dim, faint, no dashed edge
    scans_only = strip([{"age_s": 8, "end_age_s": 6, "ongoing": False}], [])
    assert scans_only["entries"] == [["scan", "fill band"]]
    none = strip([], [])
    assert none["hidden"] is True and none["entries"] == [] and none["band"] is None


@pytest.mark.parametrize("width", (1400, 1700))
def test_g5_the_walktest_charts_stop_at_320px(width):
    """The site chart and the area chart grow with the window up to
    320px and no further (at 1700px they drew 412 and 468-493px for a
    dozen samples). NEGATIVE CONTROL: drop the cap from chartHeight's
    callers and the 1700px case fails (412 and 468)."""
    end = _full_page_js("showWalktests('end');", "rect(el('walktests-site-chart')).height", width)
    area = _full_page_js("showWalktests('area');", "rect(el('walktests-area-chart')).height", width)
    assert end <= 320 and area <= 320, (end, area)
    if width == 1700:
        assert end == 320 and area == 320, (end, area)


# --- the result table holds its box at 1100 and 1400 -----------------------

_G5_END_FIXTURE = (
    # like a real run: three areas done, one on 2.4 GHz with two networks
    # ("+1 more"), one on 5 GHz, one on 2.4 GHz again - the Network cell
    # reads "bvj · 2.4 GHz ch 6 +1 more" / "bvj-5 · 5 GHz ch 36"
    "const body = JSON.parse(JSON.stringify(G2.walktest));"
    " body.areas[1].report.connection.networks = [{ ssid: 'bvj-5', bssid: 'aa:aa:aa:aa:aa:05', freq_mhz: 5180, band: '5', channel: 36, share: 1 }];"
    " body.areas[2] = { ...JSON.parse(JSON.stringify(body.areas[0])), area_id: 'banyo', area_name: 'Banyo', status: 'done' };"
    " showWalktests('end'); renderWalktestEnd(body);"
)


@pytest.mark.parametrize("lang", ("en", "tr", "sv", "de"))
@pytest.mark.parametrize("width", (1100, 1400))
def test_g5_the_result_table_holds_its_box_at_1100_and_1400(width, lang):
    """With "2.4 GHz" in its Network cell the result table needed 15px more
    than an 1100px window's box and scrolled sideways. In a box narrower
    than 73rem the Network and Surroundings cells may break at their spaces -
    never inside a word - so the table holds its box; at 1400 every cell
    stays on one line. NEGATIVE CONTROL: white-space: nowrap back on the
    Network cell and the 1100 case scrolls again.

    In every language: the German headings needed 159px more
    than the 1400 box, Swedish 33, Turkish 17 - there the table is
    squeezed (fitTables) and holds its box; one line per cell is the
    claim only where it is not. NEGATIVE CONTROL 2: fitTables() never
    adding the class and the German 1400 case scrolls."""
    result = _full_page_js(
        _G5_END_FIXTURE,
        "(() => { const t = el('walktests-end-table'); const box = t.parentElement;"
        "  const splits = (" + _G5_LETTER_SPLITS + ")('#walktests-end-table td.net, #walktests-end-table td.sur');"
        # how many lines a cell's words occupy: the distinct tops of its word boxes
        "  const lines = (sel) => [...t.querySelectorAll(sel)].map((td) => { const tops = new Set();"
        "    const it = document.createNodeIterator(td, NodeFilter.SHOW_TEXT); let tn; while ((tn = it.nextNode())) {"
        "      const re = /\\S+/g; let m; while ((m = re.exec(tn.textContent))) { const r = document.createRange(); r.setStart(tn, m.index); r.setEnd(tn, m.index + m[0].length);"
        "        for (const rc of r.getClientRects()) tops.add(Math.round(rc.top)); } } return tops.size; });"
        "  return { table: rect(t).width, box: rect(box).width, scrolls: box.scrollWidth > box.clientWidth, squeezed: t.classList.contains('squeeze'),"
        "    net: [...t.querySelectorAll('td.net')].map((td) => td.textContent), lines: lines('td.net').concat(lines('td.sur')), splits }; })()",
        width, lang=lang,
    )
    assert result["scrolls"] is False, result
    assert result["table"] <= result["box"] + 0.5, result
    assert result["splits"] == [], result  # a fold is at a space, never inside "GHz" or a name
    assert any("5 GHz" in n and "2.4 GHz" not in n for n in result["net"]), result["net"]
    if width == 1400 and not result["squeezed"]:
        assert all(n == 1 for n in result["lines"]), result  # room enough: one line each
    if lang == "en":
        assert result["squeezed"] is False, result  # English fits both boxes as it is


def test_the_squeeze_comes_off_when_the_box_grows_and_back_when_it_shrinks():
    """fitTables() measures with the class off each time, so a
    squeezed table whose box grows back to room for one line returns to
    one line. Driven directly here - headless --dump-dom delivers no
    ResizeObserver notification after the first (as for layoutHeader) -
    and the observer on the boxes is checked as registered. In German, the
    walk-test result table: squeezed at 1400, not in a 2400px body."""
    result = _full_page_js(
        _G5_END_FIXTURE,
        "(() => { const t = el('walktests-end-table'); const box = t.parentElement; const out = [];"
        "  const read = () => out.push([t.classList.contains('squeeze'), box.scrollWidth > box.clientWidth]);"
        "  read(); document.body.style.width = '2400px'; fitTables(); read();"
        "  document.body.style.width = ''; fitTables(); read(); return out; })()",
        1400, lang="de",
    )
    assert result == [[True, False], [False, False], [True, False]], result
    src = INDEX_HTML.read_text(encoding="utf-8")
    body = _function_body(src, "fitTables")
    assert body.index('table.classList.remove("squeeze")') < body.index("box.scrollWidth > box.clientWidth")
    assert "new ResizeObserver(" in body and "reg.observer.observe(box)" in body
    for fn in ("renderHistoryList", "renderSnapshotsAreas", "renderWalktestList", "renderWalktestEnd", "renderWalktestSites"):
        assert _function_body(src, fn).rstrip().endswith("fitTables();\n}"), fn
    css = src[src.index("<style>"): src.index("</style>")]
    assert ":lang(" not in css


# --- the edition badge, the formats row, the default site's name -------------


@pytest.mark.parametrize("ai, text", ((True, "AI EDITION (HEDY)"), (False, "COMMUNITY EDITION")))
def test_the_edition_badge_is_capitalised_by_english_rules_on_a_turkish_page(ai, text):
    """The edition's name is English in every language, set in capitals by
    CSS: on a Turkish page the capitals followed Turkish rules and the
    badge read "COMMUNİTY EDİTİON". The badge says lang="en", so i is I
    (U+0049). NEGATIVE CONTROL: without the attribute the Turkish page
    shows U+0130 again."""
    result = _full_page_js(
        # the language the server writes on <html> for a Turkish page
        f"document.documentElement.lang = 'tr'; renderLicense({{ ai: {json.dumps(ai)} }});",
        "{ text: el('license-note').innerText, lang: el('license-note').lang }",
        1400, lang="tr",
    )
    assert result == {"text": text, "lang": "en"}, result
    assert "\u0130" not in result["text"]


_FORMATS_ROW = (
    "showLive(); el('autoscan').hidden = false;"
    " for (const f of ['json', 'csv', 'anon-json']) el('autoscan-formats').appendChild(formatChip(f, () => {}, f === 'json'));"
)
_FORMATS_ROW_EXPR = (
    "(() => { const row = document.querySelector('#autoscan .formats-row'); const group = el('autoscan-formats'); const start = el('autoscan-start');"
    "  return { row: rect(row), group: rect(group), start: rect(start) }; })()"
)


@pytest.mark.parametrize("width, lang", ((1400, "en"), (600, "en"), (600, "de")))
def test_the_start_button_starts_a_line_of_its_own_at_the_rows_left_edge(width, lang):
    """Start was set apart from the chips by its own left
    margin, which it kept where the row wrapped - a line starting .6rem in.
    The margin is the chip group's right one now: on one line Start stands
    as far from the chips as before (.6rem and the row's .7rem gap), and on
    a line of its own it starts where the row does. NEGATIVE CONTROL: the
    margin back on the button and the wrapped case is 9.6px in."""
    r = _full_page_js(_FORMATS_ROW, _FORMATS_ROW_EXPR, width, lang=lang)
    if r["start"]["top"] >= r["group"]["bottom"] - 1:  # on a line of its own
        assert abs(r["start"]["left"] - r["row"]["left"]) < 0.5, (width, lang, r)
    else:
        assert abs(r["start"]["left"] - r["group"]["right"] - 20.8) < 0.5, (width, lang, r)
    if lang == "de" and width == 600:
        assert r["start"]["top"] >= r["group"]["bottom"] - 1, (width, lang, r)  # the case this is about: it wraps
    if width == 1400:
        assert r["start"]["top"] < r["group"]["bottom"] - 1, (width, lang, r)


def test_the_default_site_is_named_in_the_pages_language_on_the_snapshots_page():
    """The site Glimta makes by itself is stored as "Default" and was
    shown so in every language - "Bereiche von Default" on a German page.
    The real page, its default site created by the mock server."""
    dom = _render_page_dom(path="/snapshots", lang="de")
    assert "Bereiche von Standard" in dom
    assert "Bereiche von Default" not in dom


_SITE_NAME_PLACES = """
(() => {
  const out = {};
  snapshotSites = SITES; walktestSites = SITES; currentSiteId = 'default';
  out.snapshotSiteName = snapshotSiteName('default');
  out.walktestSiteName = walktestSiteName('default');
  renderSnapshotSitePicker(SITES);
  out.picker = [...el('snapshots-site-select').options].map((o) => o.textContent);
  walktestSiteId = null; renderWalktestSiteChoices();
  out.chips = [...el('walktests-site-choices').querySelectorAll('button')].map((b) => b.textContent);
  renderWalktestList([{ walktest_id: '2026-09-01_12-00-00', broken: false, status: 'done', site_id: 'default', site_name: SITES[0].site_name,
    planned_areas: ['salon'], area_names: { salon: 'Salon' }, area_status: { salon: 'done' } }]);
  out.list = el('walktests-list').querySelector('tbody tr').cells[1].textContent;
  walktestDefaultSiteId = 'default'; walktestSitesData = SITES.map((s) => ({ ...s, areas: [] })); renderWalktestSites(walktestSitesData);
  out.sites = [...document.querySelectorAll('#walktests-sites-table tr.site td.main')].map((td) => td.firstChild.textContent);
  out.hedy = [hedyRecordLabel('snapshot', { attach: { kind: 'snapshot', site_id: 'default' }, site_name: SITES[0].site_name, area_name: 'Salon', started_at: '2026-09-01T12:00:00+00:00' }),
              hedyRecordLabel('walktest', { attach: { kind: 'walktest', site_id: 'default' }, site_name: SITES[0].site_name, area_names: [], started_at: '2026-09-01T12:00:00+00:00' })];
  return out;
})()
"""


@pytest.mark.parametrize("lang, stored, shown", (
    ("de", "Default", "Standard"), ("tr", "Default", "Varsayılan"), ("sv", "Default", "Standard"), ("en", "Default", "Default"),
    ("de", "Zuhause", "Zuhause"),
))
def test_every_place_a_site_name_is_shown_names_the_default_site_in_the_pages_language(lang, stored, shown):
    """Every place a site's name is shown: the Snapshots area heading
    and breadcrumbs (snapshotSiteName), the site picker, the walk-test
    wizard's site chips, the walk-test list's Site column, the result
    breadcrumbs (walktestSiteName), the Sites page and the Hedy record
    picker's labels. The default site still called "Default" is shown by
    web.site_default_name; renamed ("Zuhause"), by its own name - and a
    site of another id is never translated, whatever its name. NEGATIVE
    CONTROL: siteDisplayName returning the stored name and the German
    case shows "Default" everywhere."""
    sites = [{"site_id": "default", "site_name": stored, "area_count": 0, "snapshot_count": 0, "walktest_count": 0},
             {"site_id": "ofis", "site_name": "Default copy", "area_count": 0, "snapshot_count": 0, "walktest_count": 0}]
    r = _full_page_js("const SITES = " + json.dumps(sites, ensure_ascii=False) + "; showWalktests('sites');"
                      " el('walktests-entry').hidden = false; el('walktests').hidden = false;",
                      _SITE_NAME_PLACES, 1400, lang=lang)
    assert r["snapshotSiteName"] == r["walktestSiteName"] == shown, r
    assert r["picker"] == r["chips"] == r["sites"] == [shown, "Default copy"], r
    assert r["list"] == shown, r
    assert r["hedy"][0].startswith(shown + " / Salon") and r["hedy"][1].startswith(shown), r


def test_the_shown_default_site_name_is_only_shown():
    """Translating the default site's name changes what is shown, nothing
    else: the literals the page tests are the core's (DEFAULT_SITE_ID,
    DEFAULT_SITE_NAME); a default site whose rename box is saved as it
    opened - on its shown name - sends no rename; the stored name stays
    "Default"."""
    from glimta.core.snapshots import DEFAULT_SITE_ID, DEFAULT_SITE_NAME

    src = INDEX_HTML.read_text(encoding="utf-8")
    assert (f'siteId === "{DEFAULT_SITE_ID}" && name === "{DEFAULT_SITE_NAME}"'
            ' ? t("web.site_default_name") : name') in _function_body(src, "siteDisplayName")
    result = _full_page_js(
        "const SITES = [{ site_id: 'default', site_name: 'Default', area_count: 0, snapshot_count: 0, walktest_count: 0, areas: [] }];"
        " showWalktests('sites'); walktestDefaultSiteId = 'default'; walktestSitesData = SITES;"
        " const sent = []; walktestSitesSaveRename = (...args) => { sent.push(args); };",
        "(() => { walktestSitesEdit = { kind: 'site', site_id: 'default', area_id: null }; renderWalktestSites(walktestSitesData);"
        "  const input = el('walktests-sites-rename-input'); const opened = input.value;"
        "  input.closest('tr').querySelector('td.actions button').click();"
        "  const unchanged = sent.length;"
        "  walktestSitesEdit = { kind: 'site', site_id: 'default', area_id: null }; renderWalktestSites(walktestSitesData);"
        "  el('walktests-sites-rename-input').value = 'Zuhause'; el('walktests-sites-rename-input').closest('tr').querySelector('td.actions button').click();"
        "  return { opened, unchanged, sent }; })()",
        1400, lang="de",
    )
    assert result == {"opened": "Standard", "unchanged": 0, "sent": [["site", "default", None, "Zuhause"]]}, result


# --- one number format for a merged snapshot's signal ----------------------


def test_g5_the_surroundings_signal_uses_the_snapshots_whole_dbm_format():
    """The Surroundings table is a merged snapshot, so its Signal
    column prints the snapshot mean the way the Snapshots area detail's
    "Mean signal" does - a whole dBm through _signalText - never a mix of
    "-64" (a whole-number mean, whose ".0" JSON drops) and "-64.7".
    NEGATIVE CONTROL: back to walktestNum(net.signal_dbm) and the column
    reads "-64.7" / "-66.9" again."""
    body = _snapshot_walktest_body()
    nets = body["areas"][0]["report"]["surroundings"]["networks"]
    means = [-64.0, -64.7, -66.9, -73.2]
    for net, mean in zip(nets, means):
        net["signal_dbm"] = mean
    area = _walktest_area(body, "salon")
    shown = [text for text, _cls in area["surSignals"][:len(means)]]
    assert shown == ["-64", "-65", "-67", "-73"], shown
    assert not any("." in text for text, _cls in area["surSignals"]), area["surSignals"]
    # the same formatter the Snapshots detail uses, for the same mean
    summary = _run_snapshot_summary(_fake_area_report(total_scans=10, aps=[
        _fake_ap(heard=5, scans=10, mean=m, mn=m, mx=m) for m in means]))
    assert [row[3] for row in summary["rows"]] == shown


# --- one rounding for a merged snapshot's mean ------------------------------


def test_a_snapshot_mean_rounds_once_so_both_screens_show_the_same_dbm():
    """The walk-test Surroundings panel and the Snapshots area detail read
    the same per-snapshot table (snapshot_aps). The walk-test report used to
    round the mean to 0.1 first, so a mean of -64.54 became -64.5 and the
    page's whole-dBm rounding made it -64 there, -65 on Snapshots. Now the
    report sends it unrounded and both screens round it once.
    NEGATIVE CONTROL: round(..., 1) back in surroundings_from_snapshot and
    the equality assertion fails (-64.5 != -64.54)."""
    from glimta.core.models import Network, ScanResult
    from glimta.core.snapshot_report import snapshot_aps
    from glimta.core.walktest_report import surroundings_from_snapshot

    def scan(boottime, signal):
        net = Network(bssid="aa:aa:aa:aa:aa:aa", ssid="bvj", band="2.4", channel=6,
                      signal_dbm=signal, last_seen_boottime_s=boottime)
        return ScanResult(networks=[net], interface="wlp2s0", source="iw:wlp2s0", scanned_at="t")

    # a warm-up scan, then two measurements whose mean is -64.54
    aps = snapshot_aps([scan(1, -60.0), scan(2, -64.50), scan(3, -64.58)], "snap")
    snapshots_mean = aps[0].mean_signal_dbm
    assert round(snapshots_mean, 2) == -64.54
    walktest_mean = surroundings_from_snapshot(aps, connected_channel=6, connected_band="2.4")["networks"][0]["signal_dbm"]
    assert walktest_mean == snapshots_mean
    shown = _eval_index_js(("_signalText",), [f"_signalText({walktest_mean})", f"_signalText({snapshots_mean})"],
                           prelude="function t(key) { return key; }\n")
    assert shown == ["-65", "-65"]


def test_there_are_no_documentation_pages_and_the_schema_stays():
    with TestClient(create_app(MockScanner())) as client:
        assert [client.get(path).status_code for path in ("/docs", "/docs/oauth2-redirect", "/redoc")] == [404] * 3
        assert client.get("/openapi.json").json()["info"]["title"] == "Glimta"
