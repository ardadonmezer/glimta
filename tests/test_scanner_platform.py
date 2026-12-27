"""Which platform's scanner produced a result: Scanner.platform.

Three values are kept apart. The word a RECORD carries (ScanResult.
source_platform, one of glimta.core.scan_schema.SUPPORTED_PLATFORMS) is
said by the scanner that produced the result - this file. The key a scanner
is chosen by (glimta.core.scanner.choice, the raw sys.platform) is another
vocabulary: "win32" is a key, never a record's word. The platform this
client runs on (glimta.core.platform) names the client to the licence
server.

The key -> word table below is written out here, not taken from the code:
every registered key must be in it, and the scanner its registration builds
must say the table's word. A later registration has to add its line.

NEGATIVE CONTROLS: make IwTextScanner.platform answer "windows" and
test_every_registered_scanner_says_its_keys_word fails; register a key the
table does not have and the same test fails naming it; drop
source_platform=self.platform from IwTextScanner.scan and
test_an_iw_text_result_carries_its_scanners_word fails; put a constant
back into a snapshot meta or into create_app's platform= and the runner
tests fail; make MockScanner.platform answer "linux" always and, on
Windows, test_the_mock_says_the_word_of_the_machine_it_runs_on and the
"windows" case of test_the_mock_reads_the_clients_value_when_asked fail.
"""

from __future__ import annotations

import json
import sys
import time

import pytest
from fastapi.testclient import TestClient

from glimta.core import platform as client_platform
from glimta.core import scan_schema
from glimta.core.models import ScanResult
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.link import Link
from glimta.core.models.network import PLATFORM_LINUX, Network
from glimta.core.models.station import Station
from glimta.core.scanner import choice
from glimta.core.scanner import mock as mock_module
from glimta.core.scanner import real as real_module
from glimta.core.scanner.base import Scanner
from glimta.core.scanner.choice import ScannerSettings
from glimta.core.snapshots import read_snapshot_meta, sites_root
from glimta.web.app import create_app
from test_scanner_package_init import glimta_modules_after

#: choice.REGISTRY key (a sys.platform value) -> the word a record of that
#: platform's scanner carries. Spelled here on purpose.
KEY_TO_WORD = {"linux": "linux", "win32": "windows"}


def _no_command(argv, timeout=None):
    raise AssertionError(f"no command may run here: {argv!r}")


@pytest.fixture
def iw_scanner_runs_nothing(monkeypatch):
    """RealScanner as the registration builds it, with a runner that
    refuses every command and no file found: building it starts nothing."""

    class RunsNothing(real_module.RealScanner):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, runner=_no_command, exists=lambda _path: False, **kwargs)

    monkeypatch.setattr(real_module, "RealScanner", RunsNothing)


def addr(n: int) -> str:
    """A made-up, locally administered address, built from parts."""
    return ":".join(("02", "00", "5e", "00", "00", f"{n:02x}"))


class Minimal(Scanner):
    """The neutral contract's six methods and nothing else: one made-up
    network, heard afresh on every scan, and a connected link."""

    def __init__(self):
        self._boottime = 1000.0

    def list_interfaces(self):
        return [WirelessInterface(name="synth0", ifindex=3, type="managed")]

    def resolve_interface(self, requested=None):
        return requested or "synth0"

    def source_label(self, interface):
        return f"synth:{interface}"

    def scan(self, requested=None):
        interface = self.resolve_interface(requested)
        self._boottime += 1.0
        networks = [Network(bssid=addr(1), ssid="synth-a", freq_mhz=2412, band="2.4", channel=1,
                            signal_dbm=-50.0, last_seen_boottime_s=self._boottime)]
        return ScanResult(networks=networks, interface=interface, source=self.source_label(interface),
                          source_platform=self.platform)

    def read_link(self, interface):
        return Link(connected=True, interface=interface, bssid=addr(1), ssid="synth-a", freq_mhz=2412,
                    band="2.4", channel=1, signal_dbm=-50.0, source=self.link_source_label(interface))

    def stations(self, interface):
        return [Station(mac=addr(1), interface=interface, signal_dbm=-51.0)]


class SaysWindows(Minimal):
    """A scanner of another platform: it says "windows"."""

    @property
    def platform(self):
        return "windows"


def test_every_registered_scanner_says_its_keys_word(iw_scanner_runs_nothing):
    assert choice.REGISTRY  # the sweep sees the registry
    for key, registration in sorted(choice.REGISTRY.items()):
        assert key in KEY_TO_WORD, f"registered key {key!r} has no word in KEY_TO_WORD"
        scanner = registration.build(ScannerSettings())
        assert scanner.platform == KEY_TO_WORD[key], (key, scanner.platform)
        assert scanner.platform in scan_schema.SUPPORTED_PLATFORMS, (key, scanner.platform)


def test_the_tables_words_are_words_a_record_may_carry():
    assert set(KEY_TO_WORD.values()) <= set(scan_schema.SUPPORTED_PLATFORMS)


@pytest.mark.parametrize("word", sorted(scan_schema.SUPPORTED_PLATFORMS))
def test_an_iw_text_result_carries_its_scanners_word(word):
    """IwTextScanner.scan sets the field from the property, so a subclass
    saying another word gets results that say it."""

    class Says(mock_module.MockScanner):
        @property
        def platform(self):
            return word

    result = Says().scan()
    assert result.networks  # the recording was read
    assert result.source_platform == word
    assert result.to_dict()["source_platform"] == word


def test_the_base_default_is_what_a_record_has_always_said():
    assert Minimal().platform == PLATFORM_LINUX == ScanResult().source_platform == "linux"
    assert Minimal().scan().source_platform == "linux"


# --- the records written before the first scan ask the scanner -----------------


def _wait_until(predicate, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("condition never became true within timeout")


def _snapshot_metas() -> list:
    return [read_snapshot_meta(path.parent) for path in sorted(sites_root().rglob("snapshot-meta.json"))]


def _sources_words(client, area_id) -> list:
    report = client.get("/api/snapshots/area", params={"area_id": area_id})
    assert report.status_code == 200
    sources = report.json()["sources"]
    assert sources  # the snapshot is in the report
    return [source["source_platform"] for source in sources]


def test_a_snapshots_meta_and_the_area_report_say_the_scanners_word():
    with TestClient(create_app(SaysWindows())) as client:
        area_id = client.post("/api/snapshots", json={"action": "create_area", "name": "Synth"}).json()["area_id"]
        started = client.post("/api/snapshots/run", json={"action": "start", "area_id": area_id, "formats": ["json"]})
        assert started.status_code == 200
        _wait_until(lambda: not client.get("/api/snapshots/run").json().get("active"))
        metas = _snapshot_metas()
        assert [meta.source_platform for meta in metas] == ["windows"]
        assert metas[0].status == "done"
        assert _sources_words(client, area_id) == ["windows"]
    scans = sorted(sites_root().rglob("scan_*.json"))
    assert scans and {json.loads(p.read_text(encoding="utf-8"))["source_platform"] for p in scans} == {"windows"}


def test_a_walk_tests_closing_snapshot_says_the_scanners_word():
    with TestClient(create_app(SaysWindows())) as client:
        area_id = client.post("/api/snapshots", json={"action": "create_area", "name": "Synth"}).json()["area_id"]
        started = client.post("/api/walktests/run", json={
            "area_ids": [area_id], "ceiling_s": 100.0, "environment_scan": True, "capture_mode": "snapshot"})
        assert started.status_code == 200
        session = client.app.state.walktest._session
        _wait_until(lambda: session.current_area_sample_count >= 2)
        assert client.post("/api/walktests/area/done").status_code == 200
        session.join(timeout=60)
        assert session.meta.status == "done"
        metas = _snapshot_metas()
        assert [meta.source_platform for meta in metas] == ["windows"]
        assert metas[0].origin == {"kind": "walktest", "walktest_id": session.meta.walktest_id}
        assert _sources_words(client, area_id) == ["windows"]


def test_create_app_hands_the_scanners_platform_to_both_runners():
    """Asked at the time of the call, from the scanner the app serves."""

    class Changes(Minimal):
        word = "windows"

        @property
        def platform(self):
            return self.word

    scanner = Changes()
    app = create_app(scanner)
    assert app.state.snapshot._platform() == app.state.walktest._platform() == "windows"
    scanner.word = "android"
    assert app.state.snapshot._platform() == app.state.walktest._platform() == "android"


# --- the mock says the platform it runs on ------------------------------------

#: sys.platform -> the word the mock's records carry on that machine.
#: Spelled here on purpose.
MOCK_WORD = {"linux": "linux", "win32": "windows"}


def test_the_mock_says_the_word_of_the_machine_it_runs_on():
    scanner = mock_module.MockScanner()
    assert scanner.platform == MOCK_WORD[sys.platform]
    assert scanner.scan().source_platform == MOCK_WORD[sys.platform]


@pytest.mark.parametrize("word", ["linux", "windows"])
def test_the_mock_reads_the_clients_value_when_asked(monkeypatch, word):
    """The value of glimta.core.platform at the time of the call, not a
    copy taken at import: the property, a scan, the records a snapshot
    saves and its meta all say the replaced word."""
    monkeypatch.setattr(client_platform, "PLATFORM", word)
    scanner = mock_module.MockScanner()
    assert scanner.platform == word
    assert scanner.scan().source_platform == word
    with TestClient(create_app(mock_module.MockScanner())) as client:
        assert client.get("/api/scan").json()["source_platform"] == word
        area_id = client.post("/api/snapshots", json={"action": "create_area", "name": "Synth"}).json()["area_id"]
        started = client.post("/api/snapshots/run", json={"action": "start", "area_id": area_id, "formats": ["json"]})
        assert started.status_code == 200
        _wait_until(lambda: not client.get("/api/snapshots/run").json().get("active"))
    assert [meta.source_platform for meta in _snapshot_metas()] == [word]
    scans = sorted(sites_root().rglob("scan_*.json"))
    assert scans and {json.loads(p.read_text(encoding="utf-8"))["source_platform"] for p in scans} == {word}


# --- the privileged helper loads neither --------------------------------------


def test_the_helper_loads_neither_the_mock_nor_the_clients_platform():
    """The mock's module imports glimta.core.platform; the helper loads
    neither. tests/test_scanner_package_init.py::test_the_helper_loads_exactly_its_modules
    holds the helper's whole module set."""
    loaded = glimta_modules_after("import glimta.core.scanner.helper")
    assert "glimta.core.scanner.helper" in loaded
    assert "glimta.core.scanner.mock" not in loaded
    assert "glimta.core.platform" not in loaded
