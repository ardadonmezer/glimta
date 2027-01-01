"""A scanner with no text at all, plugged into the whole application.

Textless derives from the neutral Scanner and writes only what that class
asks of a new platform: list_interfaces, resolve_interface, source_label,
scan, read_link and stations. card_bands() stays at the default ({}, bands
unknown) in one variant and is answered in another; a third variant's
card_bands() fails with a ScannerError. None of them has a raw_* attribute.

Through create_app each answers every GET route the app registers, the
walk-test sampler and one walk-test over the test client, with no exception
reaching the client - and what the scanner does not know is shown as
unknown, never guessed. Names are made up; every address is built from parts
at run time.
"""

from __future__ import annotations

import logging
import re
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from starlette.routing import Route

from glimta.core.models import ScanResult
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.link import Bitrate, Link
from glimta.core.models.network import Network
from glimta.core.models.phy import PhyBands, PhyChannel
from glimta.core.models.station import Station
from glimta.core.scanner.base import Scanner
from glimta.core.scanner.errors import ScanFailed
from glimta.i18n import t
from glimta.web.app import (
    ScanService,
    build_autoscan_turn,
    build_snapshot_scan,
    build_walktest_sample_factory,
    create_app,
)
from glimta.web.autoscan import AutoScanRejected
from glimta.web.snapshot_runner import SnapshotRejected

IF = "synth0"

#: The routes whose answer comes from the scanner, and what each must answer.
SCANNER_ROUTES = ("/api/scan", "/api/link", "/api/interfaces", "/api/capabilities",
                  "/api/anonymised", "/api/export.json", "/api/export.csv")


def addr(n: int) -> str:
    """A made-up, locally administered address, built from parts."""
    return ":".join(("02", "00", "5e", "00", "00", f"{n:02x}"))


@pytest.fixture(autouse=True)
def _xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))


class Textless(Scanner):
    """The neutral contract and nothing else."""

    def list_interfaces(self):
        return [WirelessInterface(name=IF, ifindex=3, type="managed")]

    def resolve_interface(self, requested=None):
        return requested or IF

    def source_label(self, interface):
        return f"textless:{interface}"

    def scan(self, requested=None):
        interface = self.resolve_interface(requested)
        networks = [
            Network(bssid=addr(1), ssid="synth-a", freq_mhz=2412, band="2.4", channel=1, signal_dbm=-50.0),
            Network(bssid=addr(2), ssid="synth-b", freq_mhz=5180, band="5", channel=36, signal_dbm=-70.0),
        ]
        return ScanResult(networks=networks, interface=interface, source=self.source_label(interface))

    def read_link(self, interface):
        return Link(connected=True, interface=interface, bssid=addr(1), ssid="synth-a", freq_mhz=2412,
                    band="2.4", channel=1, signal_dbm=-50.0, source=self.link_source_label(interface))

    def stations(self, interface):
        return [Station(mac=addr(1), interface=interface, signal_dbm=-51.0, signal_avg_dbm=-52.0,
                        tx_bitrate=Bitrate(mbps=144.4, mcs=15), tx_retries=3)]


class WithBands(Textless):
    """The same, answering card_bands() itself."""

    def card_bands(self):
        return {IF: PhyBands(phy="radio-a", bands=["2.4"],
                             channels={"2.4": [PhyChannel(2412, 1, False, False, False)]})}


class FailingBands(Textless):
    """The same, with a card_bands() that fails."""

    def card_bands(self):
        raise ScanFailed()


VARIANTS = [Textless, WithBands, FailingBands]
IDS = ["default-card-bands", "own-card-bands", "failing-card-bands"]


def get_paths(app) -> list[str]:
    """Every GET route the app registers, path parameters filled with a
    made-up value - the documentation routes included."""
    out = []
    for route in app.routes:
        if isinstance(route, Route) and "GET" in (route.methods or ()):
            out.append(re.sub(r"\{[^}]+\}", "textless-none", route.path))
    return sorted(out)


def client_for(app) -> TestClient:
    # From the loopback address, so the routes kept to this computer answer.
    return TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))


@pytest.mark.parametrize("make", VARIANTS, ids=IDS)
def test_the_scanner_has_no_raw_attribute_at_all(make):
    assert [name for name in dir(make) if name.startswith("raw_")] == []
    make()  # the neutral contract is complete without one


@pytest.mark.parametrize("make", VARIANTS, ids=IDS)
def test_every_get_route_answers_without_an_error(make):
    app = create_app(make())
    paths = get_paths(app)
    assert len(paths) > 20 and set(SCANNER_ROUTES) <= set(paths)  # the sweep sees the app
    answers = {}
    with client_for(app) as client:  # a server exception would be raised here
        for path in paths:
            answers[path] = client.get(path).status_code
        # Then the scanner's routes once more, a scan first, as the page asks them.
        again = {path: client.get(path).status_code for path in SCANNER_ROUTES}
    assert {p: s for p, s in answers.items() if s >= 500} == {}
    assert again == dict.fromkeys(SCANNER_ROUTES, 200), answers


def test_unknown_bands_are_shown_as_unknown():
    """card_bands() at its default: no band is invented anywhere."""
    with client_for(create_app(Textless())) as client:
        (card,) = client.get("/api/interfaces").json()["interfaces"]
        capabilities = client.get("/api/capabilities").json()
    assert card["name"] == IF and card["bands"] is None
    (adapter,) = capabilities["adapters"]
    assert adapter["bands"] is None and adapter["channels"] is None
    assert capabilities["tools"]["new_measurement"]["reason"] is None  # unknown is not a failure


def test_bands_the_scanner_answers_are_shown():
    with client_for(create_app(WithBands())) as client:
        (card,) = client.get("/api/interfaces").json()["interfaces"]
        (adapter,) = client.get("/api/capabilities").json()["adapters"]
    assert card["bands"] == ["2.4"]
    assert adapter["bands"] == ["2.4"]
    assert adapter["channels"] == {"2.4": {"allowed": [1], "radar": [], "no_ir": []}}


def test_a_failing_card_bands_leaves_the_bands_unknown_with_one_log_line(caplog):
    """The neutral interfaces(): a ScannerError of card_bands() costs the
    bands of every card, not the card list, and is one line without a
    traceback."""
    caplog.set_level(logging.DEBUG)
    listed = FailingBands().interfaces()
    assert [(i.name, i.bands) for i in listed] == [(IF, None)]
    (record,) = [r for r in caplog.records if r.name.startswith("glimta")]
    assert record.name == "glimta.core.scanner.base" and record.levelno == logging.WARNING
    assert not record.exc_info
    assert record.getMessage() == "card bands could not be read: ScanFailed (scan_failed)"


def test_any_other_exception_of_card_bands_passes_through():
    class Broken(Textless):
        def card_bands(self):
            raise RuntimeError("planted")

    with pytest.raises(RuntimeError):
        Broken().interfaces()


@pytest.mark.parametrize("make", VARIANTS, ids=IDS)
def test_the_scan_and_the_link_reach_the_client(make):
    with client_for(create_app(make())) as client:
        scan = client.get("/api/scan").json()
        link = client.get("/api/link").json()
    assert [n["ssid"] for n in scan["networks"]] == ["synth-a", "synth-b"]
    assert scan["source"] == f"textless:{IF}"
    assert link["connected"] is True and link["ssid"] == "synth-a"


def test_link_is_read_link_of_the_resolved_card():
    link = Textless().link()
    assert (link.connected, link.interface, link.source) == (True, IF, f"textless:{IF}")

    class Nothing(Textless):
        def resolve_link_interface(self, requested=None):
            return None

        def read_link(self, interface):
            raise AssertionError("no card to read")

    idle = Nothing().link()
    assert (idle.connected, idle.interface) == (False, None)


@pytest.mark.parametrize("make", VARIANTS, ids=IDS)
def test_the_walktest_sampler_takes_the_link_and_the_station(make):
    resolved, sample = build_walktest_sample_factory(SimpleNamespace(scanner=make()), None)
    assert resolved == IF
    taken = sample().to_dict()
    assert (taken["connected"], taken["bssid"], taken["signal_dbm"]) == (True, addr(1), -51.0)
    assert (taken["tx_bitrate_mbps"], taken["tx_mcs"], taken["tx_retries"]) == (144.4, 15, 3)
    assert taken["rx_bitrate_mbps"] is None  # not given: unknown


def _wait_until(predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("condition never became true within timeout")


@pytest.mark.parametrize("make", VARIANTS, ids=IDS)
def test_one_walktest_over_http(make):
    app = create_app(make())
    with client_for(app) as client:
        area = client.post("/api/snapshots", json={"action": "create_area", "name": "Synth"})
        assert area.status_code == 200
        area_id = area.json()["area_id"]
        started = client.post("/api/walktests/run", json={
            "area_ids": [area_id], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "single"})
        assert started.status_code == 200
        session = app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        status = client.get("/api/walktests/status")
        assert status.status_code == 200
        latest = status.json()["walktest"]["latest_sample"]
        assert latest["connected"] is True and latest["signal_dbm"] == -51.0
        assert client.post("/api/walktests/area/done").status_code == 200
        session.join(timeout=15)
        summary = client.get(f"/api/walktests/{session.meta.walktest_id}")
    assert summary.status_code == 200
    assert session.meta.status == "done"


# --- a scanner that cannot say which card to scan -----------------------------------


class Cardless(Textless):
    """resolve_interface answers None, as the contract allows."""

    def resolve_interface(self, requested=None):
        return None

    def scan(self, requested=None):
        raise AssertionError("a scan was started without a card")


@pytest.mark.parametrize("build, refused", [(build_autoscan_turn, AutoScanRejected),
                                            (build_snapshot_scan, SnapshotRejected)])
@pytest.mark.parametrize("requested", [None, IF])
def test_no_card_to_scan_refuses_an_auto_scan_and_a_snapshot_before_they_start(build, refused, requested):
    with pytest.raises(refused) as raised:
        build(ScanService(Cardless()), interface=requested)
    assert raised.value.problem == t("error.no_interface_found_web")


@pytest.mark.parametrize("build", [build_autoscan_turn, build_snapshot_scan])
def test_a_card_that_resolves_is_the_one_the_session_scans(build):
    assert build(ScanService(Textless()))[0] == IF


def test_the_page_is_told_that_there_is_no_card(tmp_path):
    with TestClient(create_app(Cardless()), base_url="http://127.0.0.1") as client:
        auto = client.post("/api/autoscan", json={"action": "start", "interval_minutes": 5, "formats": ["json"]})
        area = client.post("/api/snapshots", json={"action": "create_area", "name": "Room"}).json()
        snap = client.post("/api/snapshots/run", json={"action": "start", "area_id": area["area_id"],
                                                       "formats": ["json"], "interface": IF})
        assert client.get("/api/autoscan").json()["active"] is False
    assert (auto.status_code, snap.status_code) == (400, 400)
    assert all(t("error.no_interface_found_web") in answer.text for answer in (auto, snap))
    assert not list(tmp_path.rglob("scan_*"))
