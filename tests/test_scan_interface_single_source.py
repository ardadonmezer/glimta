"""One scan selection for everything that scans.

The header's "Scan on:" menu is THE scan selection - Rescan, auto-scan,
snapshots and walk-tests all send it. The server side of that: snapshot and
walk-test requests carry `interface` (same fallback to --interface at startup
as auto-scan), a walk-test's one interface serves both its link sampling and
its closing scan, and an ambiguity answer is marked as data
(`ambiguous_interface`) so the page can show its own "pick a card above" line
instead of the CLI's "--interface" sentence.

The two-card world here is the real 2026-09-17 recording (AX210 wlp2s0 +
AX56 wlx025a563e91c4, both connected to the same network) behind the REAL
selection rules from glimta.core.scanner.iface - MockScanner's own resolve_*
follow the recording instead, which is right for --mock and useless for
testing ambiguity. The rules themselves are not touched here; they are
exercised through the HTTP surface only.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import glimta
import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.iface import select_interface, select_link_interface
from fixture_files import FIXTURES
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import DEFAULT_SITE_ID
from glimta.core.walktests import walktests_dir
from glimta.web.app import create_app

PACKAGE = Path(glimta.__file__).resolve().parent
INDEX_HTML = PACKAGE / "web" / "static" / "index.html"
EN = json.loads((PACKAGE / "locales" / "en.json").read_text(encoding="utf-8"))

AX210, AX56 = "wlp2s0", "wlx025a563e91c4"
#: The two-card recording taken on both cards at one moment, per card.
PAIRED = {AX210: "ax210", AX56: "ax56"}


@pytest.fixture(autouse=True)
def _xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))


class _RealRulesMixin:
    """MockScanner with the real selection rules instead of "the recording's
    own interface": the two selection functions themselves, reached the way
    RealScanner reaches them."""

    def resolve_interface(self, requested=None):
        return select_interface(self.list_interfaces(), requested).name

    def resolve_link_interface(self, requested=None):
        chosen = select_link_interface(self.list_interfaces(), requested)
        return chosen.name if chosen is not None else None


class _TwoCardScanner(_RealRulesMixin, MockScanner):
    """Two cards, both connected - the machine this milestone is for. Every
    raw read is per card, so a scan or link on one card is that card's own
    recording and its interface name."""

    def __init__(self):
        super().__init__(
            dev_fixture=FIXTURES / "ax210-ax56-iw-dev-paired.txt",
            phy_fixture=FIXTURES / "ax210-ax56-iw-phy-paired.txt",
        )

    def _per_card(self, kind, interface):
        return self._read(FIXTURES / f"{PAIRED.get(interface, interface)}-{kind}-paired.txt")

    def raw_scan(self, interface):
        return self._per_card("scan", interface)

    def raw_link(self, interface):
        return self._per_card("link", interface)

    def raw_station_dump(self, interface):
        return self._per_card("station-dump", interface)


class _OneCardScanner(_RealRulesMixin, MockScanner):
    """One card (fixtures/iw-dev-one-card.txt: wlp7s0, idle): nothing
    to pick, and the server resolves it alone - the behaviour that must not
    change."""

    def __init__(self):
        super().__init__(dev_fixture=FIXTURES / "iw-dev-one-card.txt")


def _wait_until(predicate, timeout=5.0, interval=0.005):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError("condition never became true within timeout")


def _create_area(client, name="Salon"):
    response = client.post("/api/snapshots", json={"action": "create_area", "name": name})
    assert response.status_code == 200
    return response.json()["area_id"]


def _start_snapshot(client, area_id, **extra):
    return client.post(
        "/api/snapshots/run",
        json={"action": "start", "area_id": area_id, "formats": ["json"], **extra},
    )


def _run_walktest(client, area_id, **extra):
    return client.post(
        "/api/walktests/run",
        json={
            "area_ids": [area_id], "ceiling_s": 100.0,
            "environment_scan": True, "capture_mode": "single", **extra,
        },
    )


def _finish_one_area(app, client):
    """Let the running walk-test sample once, close its only area, and wait
    for the closing scan and the write-out. Returns the walktest_id."""
    session = app.state.walktest._session
    assert session is not None
    _wait_until(lambda: session.current_area_sample_count >= 1)
    assert client.post("/api/walktests/area/done").status_code == 200
    session.join(timeout=5)
    return session.meta.walktest_id


# --- /api/scan: the ambiguity answer is data, not only a sentence ---------


def test_two_cards_and_no_pick_is_marked_ambiguous_on_scan():
    with TestClient(create_app(_TwoCardScanner())) as client:
        response = client.get("/api/scan")
    assert response.status_code == 503
    body = response.json()
    assert body["ambiguous_interface"] is True
    assert body["exit_code"] == 2
    # the sentence itself is unchanged - it is still the CLI's
    assert "--interface" in body["error"]


def test_a_picked_card_scans_on_that_card():
    with TestClient(create_app(_TwoCardScanner())) as client:
        ax = client.get("/api/scan", params={"interface": AX210})
        rt = client.get("/api/scan", params={"interface": AX56})
    assert ax.status_code == 200 and ax.json()["interface"] == AX210
    assert rt.status_code == 200 and rt.json()["interface"] == AX56
    # two different recordings, not one relabelled
    assert ax.json()["networks"] != rt.json()["networks"]


def test_an_unknown_card_is_not_marked_ambiguous():
    """The marker means "pick one of these", nothing else: a name that is
    not a card stays the ordinary error it always was."""
    with TestClient(create_app(_TwoCardScanner())) as client:
        response = client.get("/api/scan", params={"interface": "wlan9"})
    assert response.status_code == 503
    assert "ambiguous_interface" not in response.json()


# --- snapshots: the request names the card -------------------------------


def test_two_cards_snapshot_without_a_pick_is_400_and_marked_ambiguous():
    app = create_app(_TwoCardScanner())
    with TestClient(app) as client:
        salon = _create_area(client)
        response = _start_snapshot(client, salon)
        assert response.status_code == 400
        assert response.json()["ambiguous_interface"] is True
        assert client.get("/api/snapshots/run").json()["active"] is False
    assert app.state.snapshot._session is None


@pytest.mark.parametrize("card", [AX210, AX56])
def test_two_cards_snapshot_with_a_pick_runs_on_that_card(card):
    app = create_app(_TwoCardScanner())
    with TestClient(app) as client:
        salon = _create_area(client)
        assert _start_snapshot(client, salon, interface=card).status_code == 200
        session = app.state.snapshot._session
        assert session is not None
        session.join(timeout=10)
    assert session.meta.interface == card
    assert session.meta.scan_count == 10  # the whole run happened (N=10 counted, warm-up excluded), on that card


def test_two_cards_snapshot_falls_back_to_the_startup_interface():
    """Same rule as auto-scan: a client that sent no pick gets --interface."""
    app = create_app(_TwoCardScanner(), interface=AX210)
    with TestClient(app) as client:
        salon = _create_area(client)
        assert _start_snapshot(client, salon).status_code == 200
        session = app.state.snapshot._session
        session.join(timeout=10)
    assert session.meta.interface == AX210


# --- walk-tests: ONE card for the link sampling AND the closing scan ------


def test_two_cards_walktest_without_a_pick_is_400_and_marked_ambiguous():
    """Both cards are connected, so the link rule (select_link_interface)
    cannot choose either - refused before anything touches disk."""
    app = create_app(_TwoCardScanner())
    with TestClient(app) as client:
        salon = _create_area(client)
        response = _run_walktest(client, salon)
        assert response.status_code == 400
        assert response.json()["ambiguous_interface"] is True
        assert client.get("/api/walktests/status").json()["active"] is False
    assert not walktests_dir(DEFAULT_SITE_ID).exists()


#: What the files, and what is read from them, call the two cards: the
#: dongle's own name is built from its hardware address.
WRITTEN = {AX210: AX210, AX56: "card 1"}


@pytest.mark.parametrize("card", [AX210, AX56])
def test_two_cards_walktest_with_a_pick_samples_and_scans_on_that_card(card):
    """The one value in the request reaches both sides: the walk-test's own
    interface (what the 1 Hz link sampler read) and the closing scan's
    interface are the SAME card, the one picked."""
    app = create_app(_TwoCardScanner())
    with TestClient(app) as client:
        salon = _create_area(client)
        assert _run_walktest(client, salon, interface=card).status_code == 200
        walktest_id = _finish_one_area(app, client)
        summary = client.get(f"/api/walktests/{walktest_id}").json()

    link_side = summary["interface"]
    scan_path = walktests_dir(DEFAULT_SITE_ID) / walktest_id / salon / "scan_00.json"
    scan_side = json.loads(scan_path.read_text(encoding="utf-8"))["interface"]
    assert link_side == WRITTEN[card]
    assert scan_side == WRITTEN[card]
    assert scan_side == link_side
    # and the closing scan is that card's own recording, not the other's
    assert summary["areas"][0]["scan_error"] is None


def test_two_cards_walktest_falls_back_to_the_startup_interface():
    app = create_app(_TwoCardScanner(), interface=AX56)
    with TestClient(app) as client:
        salon = _create_area(client)
        assert _run_walktest(client, salon).status_code == 200
        walktest_id = _finish_one_area(app, client)
        summary = client.get(f"/api/walktests/{walktest_id}").json()
    assert summary["interface"] == WRITTEN[AX56]


# --- one card: nothing changed ------------------------------------------


def test_one_card_snapshot_and_walktest_need_no_pick():
    app = create_app(_OneCardScanner())
    with TestClient(app) as client:
        salon = _create_area(client)
        assert _start_snapshot(client, salon).status_code == 200
        session = app.state.snapshot._session
        session.join(timeout=10)
        assert session.meta.interface == "wlp7s0"

        assert _run_walktest(client, salon).status_code == 200
        walktest_id = _finish_one_area(app, client)
        summary = client.get(f"/api/walktests/{walktest_id}").json()
    assert summary["interface"] == "wlp7s0"


def test_one_card_scan_needs_no_pick_and_carries_no_marker():
    with TestClient(create_app(_OneCardScanner())) as client:
        response = client.get("/api/scan")
    assert response.status_code == 200
    assert response.json()["interface"] == "wlp7s0"


# --- the words: no CLI flag reaches the web ------------------------------


def _flatten(value):
    if isinstance(value, dict):
        for inner in value.values():
            yield from _flatten(inner)
    else:
        yield value


def test_no_web_string_mentions_a_cli_flag():
    """error.ambiguous_interface stays as it is - "--interface" is right on a
    terminal. The web keys are where a browser reads, and no flag belongs
    there."""
    offenders = [
        key for key, value in EN.items()
        if key.startswith("web.")
        and any("--interface" in text or "--link-interface" in text for text in _flatten(value))
    ]
    assert offenders == []


def test_the_pick_hint_and_the_runs_on_line_are_the_agreed_words():
    assert EN["web.pick_interface_to_scan"] == "Pick a card to scan."
    assert EN["web.walktest_runs_on"] == "Runs on {interface}, the card picked for scanning."


def test_the_snapshot_capture_label_counts_scans_not_seconds():
    """The duration depends on the card (AX210 29-34 s, AX56 51 s on the
    2026-09-17 machine), so a fixed number of seconds was wrong; the scan
    count is the fact."""
    assert EN["web.walktest_capture_snapshot"] == "A snapshot (11 scans)"
    assert "25" not in EN["web.walktest_capture_snapshot"]


# --- the page: one selection, four senders -------------------------------


def _function_body(script: str, name: str) -> str:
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


def test_every_scan_starter_sends_the_one_selection():
    src = INDEX_HTML.read_text(encoding="utf-8")
    load = _function_body(src, "load")
    assert "chosenInterface || scanInterface" in load  # Rescan, as before
    assert "chosenInterface || scanInterface" in _function_body(src, "selectedInterface")
    for starter in ("startAutoscan", "startSnapshot", "walktestRunBody"):
        assert "interface: selectedInterface()" in _function_body(src, starter), starter
    # the "Follow:" menu is a different question and stays out of it
    assert "linkInterface" not in _function_body(src, "selectedInterface")
    assert "linkInterface" not in _function_body(src, "renderScanControls")


def test_the_header_picker_serves_snapshots_and_walktests_too():
    src = INDEX_HTML.read_text(encoding="utf-8")
    live_only = src[src.index("const LIVE_ONLY = [") : src.index("];", src.index("const LIVE_ONLY = ["))]
    assert '"iface-picker"' not in live_only
    assert '"rescan"' in live_only  # Rescan itself stays live-only
    assert "loadInterfaces()" in _function_body(src, "bootSnapshots")
    assert "loadInterfaces()" in _function_body(src, "bootWalktests")
    assert 'el("iface-picker").hidden = true' in _function_body(src, "bootHistory")


def test_a_pick_on_the_snapshots_or_walktests_page_does_not_rescan():
    src = INDEX_HTML.read_text(encoding="utf-8")
    listener = src[src.index('el("iface").addEventListener') :]
    listener = listener[: listener.index("\n});") + 4]
    assert "if (SNAPSHOTS_MODE || WALKTESTS_MODE) renderScanControls();" in listener
    assert "else load();" in listener


def test_nothing_starts_without_a_pick_when_there_are_two_cards():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "INTERFACES.length >= 2 && selectedInterface() === null" in _function_body(src, "scanPickNeeded")
    controls = _function_body(src, "renderScanControls")
    for line in (
        'el("rescan").disabled = needPick',
        'el("autoscan-start").disabled = needPick',
        't("web.pick_interface_to_scan")',
    ):
        assert line in controls, line
    # the two guards behind the disabled attribute
    assert "if (scanPickNeeded()) return;" in _function_body(src, "startSnapshot")
    begin = src[src.index('el("walktests-begin").addEventListener') :]
    assert "if (scanPickNeeded()) return;" in begin[:200]
    assert "_snapshotAreaRow(area, busy, needPick)" in _function_body(src, "renderSnapshotsAreas")
    assert 'el("walktests-begin").disabled = needPick' in _function_body(src, "renderWalktestIfaceHint")
    assert 't("web.walktest_runs_on"' in _function_body(src, "renderWalktestIfaceHint")


def test_ambiguity_is_a_screen_state_on_the_page_not_an_error_box():
    src = INDEX_HTML.read_text(encoding="utf-8")
    load = _function_body(src, "load")
    branch = load[load.index("if (body.ambiguous_interface) {") : load.index("return;", load.index("if (body.ambiguous_interface) {"))]
    assert "showPickNeededState();" in branch
    assert "showError" not in branch
    state = _function_body(src, "showPickNeededState")
    assert 'el("error").hidden = true' in state
    assert "scanExitCode = null" in state
    # since turn 4 the same state is entered BEFORE any request when the list
    # already says a pick is needed - the 503 branch is the fallback
    gate = load[load.index("if (scanPickNeeded()) {") : load.index("return;", load.index("if (scanPickNeeded()) {"))]
    assert "showPickNeededState();" in gate
    assert load.index("if (scanPickNeeded()) {") < load.index('fetch("/api/scan"')
    # ... and the gate holds ONLY when the server cannot choose either: its
    # own answer seeds the selection, never over a card a scan ran on here
    load_ifaces = _function_body(src, "loadInterfaces")
    assert "if (scanInterface === null && body.scan_interface) scanInterface = body.scan_interface;" in load_ifaces
    # the other three starters swap the CLI sentence for the page's own line
    assert 'data.ambiguous_interface' in _function_body(src, "autoscanCommand")
    assert 'data.ambiguous_interface' in _function_body(src, "startSnapshot")
    assert 'result.body.ambiguous_interface' in _function_body(src, "walktestErrorText")
    # and the page never renders the CLI sentence's key
    assert "error.ambiguous_interface" not in src


def test_a_failed_scan_does_not_leave_the_header_on_loading():
    src = INDEX_HTML.read_text(encoding="utf-8")
    load = _function_body(src, "load")
    # the pick gate, the 4xx/5xx branch and the catch
    assert load.count('if (!DATA) el("meta").textContent = "";') == 3
    assert "renderScanControls();" in load[load.index("} finally {") :]


def test_the_page_has_one_pick_note_per_scan_starter():
    src = INDEX_HTML.read_text(encoding="utf-8")
    for marker in (
        'id="scan-pick-note"', 'id="autoscan-pick-note"',
        'id="snapshots-pick-note"', 'id="walktests-iface-hint"',
    ):
        assert src.count(marker) == 1, marker
    # the hint sits with Rescan: after the header, before the error box
    assert src.index("</header>") < src.index('id="scan-pick-note"') < src.index('<div id="error"')


# --- turn 2: what the web shows for a mock fixture mismatch --------------


def test_a_mock_fixture_mismatch_on_the_web_names_no_cli_flag():
    """The default mock lists two cards (intel-ax56-iw-dev-dongle-connected.txt) and its
    scan recording is wlx025a563e91c4's; picking wlp7s0 in the menu is a
    FixtureInterfaceMismatch. The CLI's sentence for that says --interface
    and --fixture; the page's must not - it has the menu."""
    with TestClient(create_app(MockScanner())) as client:
        scan = client.get("/api/scan", params={"interface": "wlp7s0"})
        salon = _create_area(client)
        snapshot = _start_snapshot(client, salon, interface="wlp7s0")
    assert scan.status_code == 503
    assert "--" not in scan.json()["error"]
    assert "wlp7s0" in scan.json()["error"] and "wlx025a563e91c4" in scan.json()["error"]
    assert "ambiguous_interface" not in scan.json()
    assert snapshot.status_code == 400
    assert "--" not in snapshot.json()["problem"]
