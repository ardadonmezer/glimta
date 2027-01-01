"""The privacy claim at the endpoint, not at the function.

`tests/test_anonymise.py` proves that `anonymise()` gives nothing away. This
file proves that the thing actually reachable over HTTP gives nothing away -
which is a different statement, and the one a user can check for themselves by
pressing a button.

The two load-bearing tests are `test_nothing_identifying_survives_the_endpoint`
and, right beside it, `test_the_sweep_has_teeth`: the same sweep run against
/api/scan has to FIND leaks. Without that second one the first is a test that
passes because it looks at nothing, and it would keep passing after the
endpoint stopped anonymising anything at all.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core.hedy_payload import build_scan_payload
from glimta.core.recording import write_scan
from glimta.i18n import t
from glimta.core.scanner.errors import AmbiguousLinkInterface
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import INDEX_HTML, create_app

# The page-source helper is the one test_web_api.py already uses; the JavaScript
# cannot be executed here either way, and two copies of a brace matcher would
# drift apart.
from test_web_api import _function_body

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture
def app():
    return create_app(MockScanner())


@pytest.fixture(scope="module")
def client():
    """A server that has scanned and has read the link once - the ordinary state
    of the page after it loads."""
    with TestClient(create_app(MockScanner())) as c:
        c.get("/api/scan")
        c.get("/api/link")
        yield c


@pytest.fixture(scope="module")
def payload(client):
    response = client.get("/api/anonymised")
    assert response.status_code == 200
    return response.json()


@pytest.fixture(scope="module")
def raw_scan(client):
    """One /api/scan response, kept as both parsed data and raw text.

    The two have to come from the SAME call. `scanned_at` is generated per scan
    with one-second resolution, so comparing one call's text against another
    call's timestamp passes whenever the two land in the same second and fails
    when they do not - which is how this file was briefly flaky, and only in a
    full-suite run.
    """
    response = client.get("/api/scan")
    return response.json(), response.text


@pytest.fixture(scope="module")
def scan(raw_scan):
    return raw_scan[0]


# --- nothing to send yet ----------------------------------------------------


def test_no_scan_yet_is_a_404(app):
    with TestClient(app) as c:
        response = c.get("/api/anonymised")
    assert response.status_code == 404


def test_the_error_body_is_a_closed_list_too(app):
    """An error body leaves the machine like any other body.

    Two keys, and adding a third means changing this line - which means asking
    whether the new one may be sent. A `source` or an `interface` field slipped
    into a failure path is exactly the kind of leak nobody reviews.
    """
    with TestClient(app) as c:
        body = c.get("/api/anonymised").json()
    assert set(body) == {"error", "scanned"}
    assert body["scanned"] is False


def test_the_error_sentence_comes_from_the_locale(app):
    """Structural error object, presentation-layer wording: the same split core
    uses. A sentence built in the route would be untranslatable."""
    with TestClient(app) as c:
        body = c.get("/api/anonymised").json()
    assert body["error"] == t("api.nothing_to_send")
    assert body["error"] != "api.nothing_to_send"  # i.e. the key really exists


def test_the_error_body_carries_no_data(app):
    """It is emitted before any scan exists, but the fixture path and the
    interface name are on the server the whole time."""
    with TestClient(app) as c:
        blob = c.get("/api/anonymised").text
    assert "/home/" not in blob and "fixtures" not in blob
    assert not re.search(r"(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b", blob)


# --- it describes the last scan, it does not run one ------------------------


def test_the_endpoint_never_scans():
    """A preview that scans would make pressing the button a measurement - and
    on real hardware it would interrupt the connection to show a preview."""
    scans = []

    class Counting(MockScanner):
        def raw_scan(self, interface):
            scans.append(interface)
            return super().raw_scan(interface)

    with TestClient(create_app(Counting())) as c:
        c.get("/api/scan")
        assert len(scans) == 1
        c.get("/api/anonymised")
        c.get("/api/anonymised")
        assert len(scans) == 1


def test_the_preview_never_touches_the_rssi_chart():
    """It reads the last link, not the hardware: a preview must not add a sample
    to the chart it is previewing."""
    with TestClient(create_app(MockScanner())) as c:
        c.get("/api/scan")
        c.get("/api/link")
        before = c.get("/api/link").json()["rssi"]["history"]
        c.get("/api/anonymised")
        c.get("/api/anonymised")
        after = c.get("/api/link").json()["rssi"]["history"]

    def samples(history):
        return sum(len(segment) for segment in history["segments"])

    # Two link polls, two samples; the previews in between added none.
    assert samples(after) == samples(before) + 1


# --- absent versus null -----------------------------------------------------


def test_the_link_and_the_history_are_absent_until_the_link_view_is_read(app):
    """A missing key means "never measured". It is not the same statement as
    "measured, and there was no connection", which is a link object with
    connected=false in it - see the test below."""
    with TestClient(app) as c:
        c.get("/api/scan")
        payload = c.get("/api/anonymised").json()
    assert "link" not in payload
    assert "rssi" not in payload
    # Findings are there regardless - the rules run without a link too.
    assert set(payload) == {"payload_version", "source_kind", "networks", "findings", "scan_freshness"}


def test_a_disconnected_link_is_present_with_nulls_in_it():
    """The other half of the rule. `iw link` said "Not connected." - that is a
    measurement, so the field is there and its insides are null."""
    scanner = MockScanner(link_fixture=FIXTURES / "link-not-connected.txt")
    with TestClient(create_app(scanner)) as c:
        c.get("/api/scan")
        c.get("/api/link")
        payload = c.get("/api/anonymised").json()

    assert "link" in payload and "rssi" in payload
    assert payload["link"]["connected"] is False
    assert payload["link"]["token"] is None
    assert payload["link"]["signal_dbm"] is None


def test_an_ambiguous_link_leaves_the_field_absent():
    """Two connected adapters, so the link view cannot pick either.

    Nothing was measured, so nothing is claimed: the panel says it is ambiguous
    and the payload simply has no link in it. Sending the connected=false
    placeholder the panel draws with would state a fact that is not true, and
    keeping an older reading would file one adapter's numbers under a name
    nobody can confirm.
    """
    class Ambiguous(MockScanner):
        # What RealScanner does when `iw dev` shows two associated interfaces.
        def resolve_link_interface(self, requested=None):
            raise AmbiguousLinkInterface(self.list_interfaces())

    with TestClient(create_app(Ambiguous())) as c:
        c.get("/api/scan")
        assert c.get("/api/link").json()["interfaces"]["choice"] == "ambiguous"
        payload = c.get("/api/anonymised").json()
    assert "link" not in payload
    assert "rssi" not in payload


def test_an_ambiguous_reading_also_forgets_the_previous_one():
    """It is not enough to skip the placeholder: the reading from before the
    second adapter was plugged in belongs to an interface we can no longer
    name."""
    ambiguous = False

    class SometimesAmbiguous(MockScanner):
        def resolve_link_interface(self, requested=None):
            if ambiguous:
                raise AmbiguousLinkInterface(self.list_interfaces())
            return super().resolve_link_interface(requested)

    with TestClient(create_app(SometimesAmbiguous())) as c:
        c.get("/api/scan")
        c.get("/api/link")
        assert "link" in c.get("/api/anonymised").json()
        ambiguous = True
        c.get("/api/link")
        assert "link" not in c.get("/api/anonymised").json()


# --- the shape --------------------------------------------------------------


def test_the_payload_keys_are_a_closed_list(payload):
    """The same guard as in test_anonymise.py, repeated here on purpose: this is
    the list that is actually reachable from outside, and a route that wrapped
    or enriched the payload would pass the other test and fail this one."""
    assert set(payload) == {
        "payload_version", "source_kind", "networks", "link", "rssi", "findings", "scan_freshness",
    }
    # The export-contract fields are deliberately NOT here: payload_version
    # already versions this shape, and the payload is intentionally
    # lossy/reshaped rather than schema-3-shaped.
    assert "source_platform" not in payload
    assert "schema_version" not in payload
    assert payload["payload_version"] == 4   # 4: findings
    assert payload["source_kind"] == "mock"
    assert set(payload["networks"][0]) == {
        "token", "ap", "hidden", "vendor", "vendor_basis", "locally_administered",
        "band", "channel", "channel_source", "freq_mhz", "width_mhz",
        "center_freq_mhz", "center_freq2_mhz", "center_source", "signal_dbm",
        "encrypted", "security", "generation", "generation_basis",
        "station_count", "channel_utilisation_pct", "age_s",
    }
    assert set(payload["link"]) == {
        "connected", "token", "ap", "hidden", "vendor", "vendor_basis",
        "locally_administered", "band", "channel", "freq_mhz", "signal_dbm",
        "signal_avg_dbm", "rx_mbps", "rx_mcs", "rx_nss", "rx_width_mhz",
        "tx_mbps", "tx_mcs", "tx_nss", "tx_width_mhz", "dtim_period",
        "beacon_int_tu",
    }
    assert set(payload["rssi"]) == {
        "samples", "min_dbm", "max_dbm", "mean_dbm", "gaps", "outages",
        "no_signal", "window_seconds",
    }


def test_the_body_is_the_payload_and_nothing_around_it(payload):
    """No envelope: what the panel shows is byte for byte what would be sent.
    A wrapper would put the page one indirection away from the claim."""
    assert "payload" not in payload and "data" not in payload


def test_the_token_map_never_leaves(payload):
    """It lives in memory for the length of one call. Serving it would be the
    file glimta.core.anonymise exists to avoid, delivered over HTTP."""
    blob = json.dumps(payload)
    for forbidden in ("mapping", "ssids", "Mapping", "token_map", "area_counter"):
        assert forbidden not in blob


def test_every_bss_survives_and_shares_its_network_token(payload, scan):
    """Anonymised is not aggregated: one entry per BSS, and the nine BSSes of
    "bvj" share one token, so the mesh is still there to be analysed."""
    assert len(payload["networks"]) == len(scan["networks"]) == 20

    bvj_indices = [i for i, n in enumerate(scan["networks"]) if n["ssid"] == "bvj"]
    assert len(bvj_indices) == 9
    tokens = {payload["networks"][i]["token"] for i in bvj_indices}
    assert len(tokens) == 1
    # The connected link is one of them, and carries the same token.
    assert payload["link"]["token"] == tokens.pop()


def test_the_link_counters_do_not_reach_the_endpoint(payload):
    """Byte counters are behaviour: how much the user browses."""
    blob = json.dumps(payload["link"])
    for forbidden in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "raw"):
        assert forbidden not in blob


def test_the_history_arrives_as_a_summary_not_a_timeline(payload):
    """A timestamped series says whether someone was walking around."""
    assert payload["rssi"]["samples"] >= 1
    assert "age_s" not in json.dumps(payload["rssi"])


# --- the claim itself, over HTTP --------------------------------------------


def identifying_leaks(blob: str, scan: dict, link: dict) -> list[str]:
    """Everything in this recording that identifies a network, a machine or a
    person, looked for in a serialised response."""
    found = []
    for network in scan["networks"]:
        if network["ssid"]:
            if network["ssid"] in blob:
                found.append(f"SSID {network['ssid']}")
        for spelling in (
            network["bssid"], network["bssid"].upper(), network["bssid"].replace(":", "")
        ):
            if spelling in blob:
                found.append(f"BSSID {spelling}")
    if link.get("ssid") and link["ssid"] in blob:
        found.append(f"link SSID {link['ssid']}")
    if link.get("bssid") and link["bssid"] in blob:
        found.append(f"link BSSID {link['bssid']}")
    # This machine: on a USB adapter the interface name is wlx + our own MAC.
    if scan["interface"] in blob:
        found.append(f"interface {scan['interface']}")
    if scan["interface"].replace("wlx", "") in blob:
        found.append("our own MAC, from the interface name")
    # The source path carries a home directory and a username.
    if scan["source"] in blob or "/home/" in blob or "fixtures" in blob:
        found.append("source path")
    if scan["scanned_at"] in blob:
        found.append("when it happened")
    return found


def test_nothing_identifying_survives_the_endpoint(client, payload, scan):
    link = client.get("/api/link").json()
    assert identifying_leaks(json.dumps(payload), scan, link) == []


def test_the_sweep_has_teeth(client, raw_scan):
    """The proof that the test above is not vacuous.

    Run the same sweep over the RAW scan the page draws from, and every category
    it looks for has to turn up. If this ever comes back empty, the sweep has
    stopped looking at anything and the test above means nothing.
    """
    scan, text = raw_scan
    link = client.get("/api/link").json()
    leaks = identifying_leaks(text, scan, link)
    assert any(leak.startswith("SSID ") for leak in leaks)
    assert any(leak.startswith("BSSID ") for leak in leaks)
    assert "interface wlx025a563e91c4" in leaks
    assert "our own MAC, from the interface name" in leaks
    assert "source path" in leaks
    assert "when it happened" in leaks


def test_no_hardware_address_in_any_shape(payload):
    """Not just the addresses in this recording: nothing MAC-shaped at all, so a
    field added to the payload later cannot quietly reintroduce one."""
    blob = json.dumps(payload)
    for pattern in (
        r"(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b",
        r"(?i)\b([0-9a-f]{2}-){5}[0-9a-f]{2}\b",
        r"(?i)\b[0-9a-f]{12}\b",
    ):
        assert not re.search(pattern, blob), f"MAC-shaped string found: {pattern}"


def test_the_same_sweep_would_catch_a_raw_link(client, scan):
    """/api/link is the other body with a BSSID in it. Named separately because
    the link is anonymised by different code than the networks are."""
    response = client.get("/api/link")
    leaks = identifying_leaks(response.text, scan, response.json())
    assert any(leak.startswith("link ") for leak in leaks)


# --- the page's side of it --------------------------------------------------


@pytest.fixture(scope="module")
def script():
    return INDEX_HTML.read_text(encoding="utf-8")


def test_the_page_offers_the_button(script, app):
    assert 'id="payload-toggle"' in script
    assert 'fetch("/api/anonymised")' in script
    assert "/api/anonymised" in {route.path for route in app.routes}


def test_the_payload_is_written_as_text_not_markup(script):
    """It prints server data verbatim. Rendering it as HTML would both hide what
    is really in it and execute it."""
    body = _function_body(script, "loadPayload")
    assert "textContent" in body
    # The whole page, not just this function: nothing here assigns markup, and
    # a helper that did would be one call away from this panel. (The word does
    # occur in a comment above, which is why the assignment is what is matched.)
    assert not re.search(r"\.innerHTML\s*=", script)


def test_a_rescan_refreshes_an_open_panel(script):
    """Otherwise the panel keeps showing the previous scan's payload beside the
    new scan's table - and the claim it makes is that what is on screen is what
    would be sent."""
    body = _function_body(script, "render")
    assert "payloadOpen" in body and "loadPayload" in body


def test_closing_the_panel_empties_it(script):
    """So reopening cannot flash an older payload while the new one is in
    flight."""
    body = _function_body(script, "setPayloadOpen")
    assert 'el("payload-body").textContent = ""' in body


def test_the_panel_is_not_populated_at_load_time(script):
    """It is fetched on demand. Fetching it with the page would mean the server
    builds a payload for every visit, including ones nobody looks at."""
    assert "loadPayload();\nstartLinkPolling" not in script
    # Two calls: opening the panel, and a scan finishing under an open one.
    assert script.count("loadPayload();") == 2


# --- the kind of scanner a record came from -----------------------------------


@pytest.mark.parametrize("source, kind", [
    ("iw:card 1", "iw"), ("mock:scan.txt", "mock"), ("wlanapi:card 1", "wlanapi"),
    ("wifimanager:api37", "wifimanager"), ("another:card 1", None)])
def test_every_listed_scanner_keeps_its_kind_in_all_three_places(tmp_path, source, kind):
    """What is sent for an analysis, the preview of it, and the anonymised
    file beside a record. A scanner that is not listed is not known."""

    class Elsewhere(MockScanner):
        def scan(self, requested=None):
            return replace(super().scan(requested), source=source)

    result = Elsewhere().scan()
    assert build_scan_payload(result.networks, source=result.source)[0]["source_kind"] == kind
    with TestClient(create_app(Elsewhere())) as c:
        c.get("/api/scan")
        assert c.get("/api/anonymised").json()["source_kind"] == kind
    write_scan(tmp_path, 1, result, ["anon-json"])
    (path,) = tmp_path.glob("*.anon.json")
    assert json.loads(path.read_text(encoding="utf-8"))["source_kind"] == kind
