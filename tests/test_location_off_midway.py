"""Location access that is turned off while Glimta runs: the connection's view
and a walk test name it, where they said only that something could not be read.

The scanner is asked after the failure (ScanRoute.blocked_by, through the
capability object's table), once, for the card in question. A failure without
a known block keeps the words it had, and a walk test's record on disk is the
same with a block and without one. No scanner in this repository has such a
block (test_no_linux_route_is_a_known_block).
"""

from __future__ import annotations

import asyncio
import html
import json
import re
import time
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from browser_run import launch
from glimta import i18n
from glimta.core.capability import known_block
from glimta.core.scanner.errors import InterfaceGone, ScanFailed, ScanRefused
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import RealScanner
from glimta.core.walktests import WALKTEST_AREA_META_NAME, walktests_dir
from glimta.web import app as app_module
from glimta.web.app import create_app
from test_license_page import serving

SAID = "Location access is turned off, so the system refuses scans."
SCAN_SAID = ("Scanning is blocked because location access is turned off on this device. Turn it on in the system's "
             "privacy settings, then scan again.")
LANGUAGES = ["en", "tr", "sv", "de"]


class _Switched(MockScanner):
    """A system whose location access can be turned off: every read and every
    scan then fails with `error`, and the route names `block`."""

    def __init__(self, error=None, block="location_off"):
        super().__init__()
        self.off, self.error, self.block = False, error or ScanFailed(), block
        self.asked, self.scans, self.off_at_scan = [], 0, None

    def _refuse(self):
        if self.off:
            raise self.error

    def link(self, requested=None):
        self._refuse()
        return super().link(requested)

    def read_link(self, interface):
        self._refuse()
        return super().read_link(interface)

    def scan(self, requested=None):
        self.scans += 1
        if self.scans == self.off_at_scan:
            self.off = True
        self._refuse()
        return super().scan(requested)

    def probe_route(self, interface=None):
        self.asked.append(interface)
        if isinstance(self.block, Exception):
            raise self.block
        return replace(super().probe_route(interface), blocked_by=self.block if self.off else None)


@pytest.fixture(autouse=True)
def english(monkeypatch, tmp_path):
    monkeypatch.setattr(i18n, "_current", i18n.Translator("en"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))


#: What a failure without a known block is: none, one the table has no row
#: for, and a question that fails.
NO_KNOWN_BLOCK = [None, "needs_root", "synth_blocked", RuntimeError("synth")]
_name = lambda b: b if isinstance(b, str) else type(b).__name__  # noqa: E731


# --- the connection ---------------------------------------------------------------


def _link(scanner, query=""):
    scanner.off = True
    with TestClient(create_app(scanner), base_url="http://127.0.0.1") as client:
        scanner.asked.clear()
        return client.get("/api/link" + query)


@pytest.mark.parametrize("query, card", [("", None), ("?interface=synth0", "synth0")])
def test_the_connection_names_the_block(query, card):
    scanner = _Switched()
    response = _link(scanner, query)
    assert response.status_code == 503
    assert response.json() == {"error": SAID, "exit_code": 3, "blocked": "location_off"}
    assert scanner.asked == [card]  # once, for the card in question


@pytest.mark.parametrize("block", NO_KNOWN_BLOCK, ids=_name)
def test_a_connection_that_fails_for_no_known_block_keeps_its_words(block):
    scanner = _Switched(block=block)
    assert _link(scanner).json() == {"error": "The connection could not be read.", "exit_code": 3}
    assert scanner.asked == [None]


def test_a_refusal_that_says_it_itself_is_not_asked_about():
    scanner = _Switched(ScanRefused(reason="location_off"), block=None)
    assert _link(scanner).json()["error"] == SAID and scanner.asked == []


def test_a_card_that_is_gone_is_gone_whatever_the_route_says():
    scanner = _Switched(InterfaceGone())
    assert _link(scanner).json()["error"] == i18n.t("error.interface_gone") and scanner.asked == []


# --- a walk test ------------------------------------------------------------------


def _until(predicate):
    deadline = time.monotonic() + 15
    while not predicate():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


def _status(client):
    return client.get("/api/walktests/status").json()


def _started(client, app, *names, **settings):
    app.state.walktest._sample_interval_s = 0.01
    app.state.walktest._retry_delay_s = 0.0
    areas = [client.post("/api/snapshots", json={"action": "create_area", "name": n}).json()["area_id"] for n in names]
    answer = client.post("/api/walktests/run", json={"area_ids": areas, "ceiling_s": 100.0, "environment_scan": True,
                                                     "capture_mode": "single", **settings})
    assert answer.status_code == 200, answer.text
    _until(lambda: _status(client)["walktest"]["current_area_sample_count"] >= 2)
    return areas


def _on_disk(walktest_id):
    return walktests_dir("default") / walktest_id


def _ended_while_sampling(scanner):
    """(the status, the record on disk) of a walk test whose reads began to
    fail in its first area."""
    app = create_app(scanner)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        _started(client, app, "Salon", "Mutfak")
        scanner.asked.clear()
        scanner.off = True
        _until(lambda: not _status(client)["active"])
        run = _status(client)["walktest"]
        # The run's own page says it as well, and nothing else is new there.
        summary = client.get(f"/api/walktests/{run['walktest_id']}").json()
        assert summary.get("block_error") == run.get("block_error")
        assert ("block_error" in summary) == ("block_error" in run)
    # A server that starts later knows the record alone.
    with TestClient(create_app(_Switched()), base_url="http://127.0.0.1") as later:
        assert "block_error" not in later.get(f"/api/walktests/{run['walktest_id']}").json()
    return run, json.loads((_on_disk(run["walktest_id"]) / "walktest-meta.json").read_text(encoding="utf-8"))


def test_a_walk_test_stops_and_its_status_names_the_block():
    scanner = _Switched()
    run, record = _ended_while_sampling(scanner)
    assert run["block_error"] == SAID
    assert scanner.asked == [run["interface"]]
    # The rest is what a failure without a block leaves, on the wire and on disk.
    plain = _Switched(block=None)
    plain_run, plain_record = _ended_while_sampling(plain)
    assert "block_error" not in plain_run and plain.asked == [run["interface"]]
    varying = {"walktest_id", "started_at", "ended_at", "elapsed_s", "current_area_elapsed_s",
               "current_area_sample_count", "block_error"}
    assert run.keys() - {"block_error"} == plain_run.keys() and record.keys() == plain_record.keys()
    for one, other in ((run, plain_run), (record, plain_record)):
        assert {k: v for k, v in one.items() if k not in varying} == {k: v for k, v in other.items() if k not in varying}
    assert (record["status"], record["abort_reason"], record["last_error_code"]) == ("aborted", "scan_failed", "scan_failed")


@pytest.mark.parametrize("block", NO_KNOWN_BLOCK, ids=_name)
def test_a_walk_test_that_fails_for_no_known_block_says_no_more_than_before(block):
    scanner = _Switched(block=block)
    run, _record = _ended_while_sampling(scanner)
    assert (run.get("block_error"), run["abort_reason"], run["last_error_code"]) == (None, "scan_failed", "scan_failed")
    assert len(scanner.asked) == 1


def test_a_walk_test_whose_read_says_it_itself_is_not_asked_about():
    scanner = _Switched(ScanRefused(reason="location_off"), block=None)
    run, _record = _ended_while_sampling(scanner)
    assert run["block_error"] == SAID and scanner.asked == []


def test_a_walk_test_whose_card_is_gone_is_not_asked_about():
    scanner = _Switched(InterfaceGone())
    run, _record = _ended_while_sampling(scanner)
    assert (run.get("block_error"), run["abort_reason"]) == (None, "interface_lost") and scanner.asked == []


def _closed(scanner, mode, off_at_scan):
    """(the closed area as the status has it, its area-meta.json) where the
    access goes off at that scan of the closing."""
    app = create_app(scanner)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        areas = _started(client, app, "Salon", "Mutfak", capture_mode=mode)
        scanner.asked.clear()
        scanner.off_at_scan = scanner.scans + off_at_scan
        assert client.post("/api/walktests/area/done").status_code == 200
        _until(lambda: _status(client)["walktest"]["phase"] == "awaiting_next")
        run = _status(client)["walktest"]
        client.post("/api/walktests/stop")
    meta = _on_disk(run["walktest_id"]) / areas[0] / WALKTEST_AREA_META_NAME
    return run, json.loads(meta.read_text(encoding="utf-8"))


@pytest.mark.parametrize("mode, off_at_scan", [("single", 1), ("snapshot", 4)])
def test_a_closing_that_fails_names_the_block_and_the_walk_test_goes_on(mode, off_at_scan):
    scanner = _Switched()
    run, meta = _closed(scanner, mode, off_at_scan)
    closed = run["last_closed_area"]
    assert run["status"] == "running" and closed["block_error"] == SAID
    assert scanner.asked == [run["interface"]]
    assert "block_error" not in meta and meta["snapshot_id"] is None
    # The record's own words are a failed scan's, as they were.
    assert (meta["scan_error"], meta["scan_error_code"]) == (i18n.t("error.scan_failed"), "scan_failed")
    assert closed["scan_error"] == meta["scan_error"]


@pytest.mark.parametrize("block", NO_KNOWN_BLOCK, ids=_name)
def test_a_closing_that_fails_for_no_known_block_says_no_more_than_before(block):
    run, _meta = _closed(_Switched(block=block), "snapshot", 4)
    closed = run["last_closed_area"]
    assert "block_error" not in closed and closed["scan_error"] == i18n.t("error.scan_failed")


def test_a_closing_scan_that_says_it_itself_keeps_its_sentence():
    scanner = _Switched(ScanRefused(reason="location_off"))
    run, meta = _closed(scanner, "snapshot", 4)
    assert "block_error" not in run["last_closed_area"] and scanner.asked == []
    assert run["last_closed_area"]["scan_error"] == meta["scan_error"] == SCAN_SAID


# --- Linux ------------------------------------------------------------------------


@pytest.mark.parametrize("via", ["auto", "nm", "pkexec", "sudo", "direct"])
@pytest.mark.parametrize("root", [True, False])
def test_no_linux_route_is_a_known_block(via, root):
    route = RealScanner(scan_via=via, running_as_root=lambda: root).probe_route(None)
    assert known_block(blocked_by=route.blocked_by) is None


# --- the page ---------------------------------------------------------------------


class _Watched:
    """The app, and an image on its page that is answered once `done(path)`
    has been true of a request, and a moment later: it holds the load event,
    so that the browser, on the real clock, gives the page as it is then."""

    def __init__(self, app, done, before=lambda path: None):
        self.app, self.done, self.before, self.seen = app, done, before, False

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] == "http" and path == "/held":
            deadline = time.monotonic() + 40
            while not self.seen and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            await asyncio.sleep(1)
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        self.before(path)
        await self.app(scope, receive, send)
        self.seen = self.seen or self.done(path)


@pytest.fixture
def held_page(monkeypatch, tmp_path):
    source = app_module.INDEX_HTML.read_text(encoding="utf-8")
    page = tmp_path / "index.html"
    page.write_text(source.replace("</body>", '<img src="/held" alt=""></body>', 1), encoding="utf-8")
    monkeypatch.setattr(app_module, "INDEX_HTML", page)


def _shown(dom: str, element: str) -> str | None:
    """The text of `element`, or None while it is hidden."""
    tag, text = re.search(rf'<\w+([^>]*\bid="{element}"[^>]*)>([^<]*)<', dom).groups()
    return None if re.search(r"\bhidden\b", tag) else html.unescape(text)


@pytest.mark.parametrize("lang", LANGUAGES)
def test_live_shows_why_the_connection_is_not_there(lang, monkeypatch, held_page):
    monkeypatch.setattr(i18n, "_current", i18n.Translator(lang))
    scanner = _Switched()
    app = create_app(scanner)
    scanner.off = True
    with serving(_Watched(app, lambda path: path == "/api/link")) as base:
        dom = launch(base + "/", budget=None).stdout
    assert _shown(dom, "link-error") == i18n.load(lang)["error.location_off"]


@pytest.mark.parametrize("lang", LANGUAGES)
@pytest.mark.parametrize("block, key", [("location_off", "error.location_off"), (None, "web.run_error_scan_failed")])
def test_the_page_of_a_running_walk_test_shows_why_it_stopped(lang, block, key, monkeypatch, held_page):
    """The page is open on the running test when the access goes off, polls,
    and goes to the run's result."""
    monkeypatch.setattr(i18n, "_current", i18n.Translator(lang))
    scanner = _Switched(block=block)
    app = create_app(scanner)
    asked = []

    def before(path):
        if path == "/api/walktests/status":
            asked.append(path)
            scanner.off = len(asked) > 1  # the page has seen it running

    with TestClient(app, base_url="http://127.0.0.1") as client:
        _started(client, app, "Salon")
        run = _status(client)["walktest"]["walktest_id"]
        with serving(_Watched(app, lambda path: path == f"/api/walktests/{run}", before)) as base:
            dom = launch(base + "/walktests", budget=None).stdout
    assert len(asked) > 1
    assert _shown(dom, "walktests-end-abort") == i18n.load(lang)[key]


def test_the_result_opened_anew_still_shows_it_while_the_server_knows(held_page):
    scanner = _Switched()
    app = create_app(scanner)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        _started(client, app, "Salon")
        scanner.off = True
        _until(lambda: not _status(client)["active"])
        run = _status(client)["walktest"]["walktest_id"]
        with serving(_Watched(app, lambda path: path == f"/api/walktests/{run}")) as base:
            dom = launch(f"{base}/walktests#/walktests/default/{run}", budget=None).stdout
    assert _shown(dom, "walktests-end-abort") == SAID


@pytest.mark.parametrize("lang", LANGUAGES)
def test_the_page_between_two_areas_shows_why_the_closing_failed(lang, monkeypatch, held_page):
    monkeypatch.setattr(i18n, "_current", i18n.Translator(lang))
    scanner = _Switched()
    app = create_app(scanner)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        areas = _started(client, app, "Salon", "Mutfak", capture_mode="snapshot")
        scanner.off_at_scan = scanner.scans + 4
        client.post("/api/walktests/area/done")
        _until(lambda: _status(client)["walktest"]["phase"] == "awaiting_next")
        with serving(_Watched(app, lambda path: path == "/api/walktests/status")) as base:
            dom = launch(base + "/walktests", budget=None).stdout
    messages = i18n.load(lang)
    assert areas and _shown(dom, "walktests-env-scan-failed") == messages["web.walktest_env_scan_failed"].format(
        area="Salon", error=messages["error.location_off"])
