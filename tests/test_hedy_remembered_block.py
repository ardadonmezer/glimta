"""A measurement approved while the scanner says that a scan is blocked.

A platform may tell a scanner that it blocks scans only by refusing one; the
scanner then answers its route from what the last scan met, and says so
(ScanRoute.remembered). The user may have removed the block since, so the
approval tries one scan before it refuses. Every other reason is refused
without a scan, as before.
"""

from __future__ import annotations

import pytest

from glimta.core import hedy_store
from glimta.core.scanner.base import NO_ROUTE, ScanRoute
from glimta.core.scanner.errors import InterfaceGone, ScanRefused
from glimta.core.scanner.real import RealScanner

from test_hedy_api import hedy_calls, ok
from test_hedy_attach import (  # noqa: F401  (fixtures used by name)
    _no_proxy_from_the_environment,
    licence_server,
    said,
    server,
)
from test_hedy_measure import api, approve, asked, finish, request_item, slow, view  # noqa: F401


class _Blocked:
    """The scanner of a platform that says "blocked" only to a scan: put in
    place of the mock's own answers."""

    def __init__(self, scanner, monkeypatch, blocked_by="location_off", remembered=True):
        self.fixed, self.blocked_by, self.remembered = False, blocked_by, remembered
        self.memory, self.scans, self.error = blocked_by, 0, ScanRefused(reason="location_off")
        self._scan = scanner.scan
        monkeypatch.setattr(scanner, "scan", self.scan)
        monkeypatch.setattr(scanner, "probe_route", self.probe_route)

    def probe_route(self, interface=None):
        return NO_ROUTE if self.memory is None else ScanRoute("synth", None, "none", False, self.memory, self.remembered)

    def scan(self, interface=None):
        self.scans += 1
        if not self.fixed:
            raise self.error
        self.memory = None
        return self._scan(interface)


@pytest.fixture
def blocked(api, monkeypatch):  # noqa: F811
    def make(**kwargs):
        return _Blocked(api.app.state.service.scanner, monkeypatch, **kwargs)
    return make


def _refusal(response):
    assert response.status_code == 409, response.text
    return response.json()["error"]


LOCATION_OFF = {"kind": "measurement_unavailable", "reason": "location_off",
                "message_key": "web.hedy_measurement_unavailable.location_off", "params": {}}


def test_a_block_that_is_gone_is_found_out_by_the_one_scan_that_is_then_sent(api, server, blocked):  # noqa: F811
    cid, scanner = asked(api, server), blocked()
    scanner.fixed = True
    server.answer("POST", "/v1/hedy", 200, ok(said("fine")))
    response = approve(api, cid)
    assert response.status_code == 200, response.text
    assert scanner.scans == 1  # the try is the measurement
    sent = hedy_calls(server)[-1]["json"]
    assert sent["conversation"][-1]["result"] == "completed" and "networks" in sent["conversation"][-1]["data"]
    assert sent["capabilities"]["tools"]["new_measurement"]["available"] is True


@pytest.mark.parametrize("error", [ScanRefused(reason="location_off"), ScanRefused(by_user=True), InterfaceGone(),
                                   RuntimeError("anything")], ids=lambda e: type(e).__name__)
def test_a_block_that_is_still_there_is_refused_as_before(api, server, blocked, error):  # noqa: F811
    cid, scanner = asked(api, server), blocked()
    scanner.error = error
    path = hedy_store.hedy_root() / f"{cid}.json"
    before, calls = path.read_bytes(), len(hedy_calls(server))
    assert _refusal(approve(api, cid)) == LOCATION_OFF
    assert scanner.scans == 1
    assert path.read_bytes() == before and len(hedy_calls(server)) == calls
    assert request_item(view(api, cid))["state"] == "pending"
    assert _refusal(approve(api, cid)) == LOCATION_OFF and scanner.scans == 2  # once per approval


def test_a_series_starts_after_the_try(api, server, blocked, slow):  # noqa: F811
    cid, scanner = asked(api, server, mode="series", count=2, interval_s=300), blocked()
    assert _refusal(approve(api, cid)) == LOCATION_OFF
    scanner.fixed = True
    assert approve(api, cid).status_code == 200
    assert api.app.state.autoscan.active
    finish(api, server, cid)


def test_a_block_that_was_just_looked_up_is_not_tried(api, server, blocked):  # noqa: F811
    cid, scanner = asked(api, server), blocked(blocked_by="needs_root", remembered=False)
    scanner.fixed = True
    assert _refusal(approve(api, cid))["reason"] == "permission_insufficient"
    assert scanner.scans == 0


@pytest.mark.parametrize("reason", ["device_busy", "wifi_off", "no_adapter"])
def test_another_reason_is_not_tried_whatever_the_route_remembers(api, server, blocked, monkeypatch, reason):  # noqa: F811
    cid, scanner = asked(api, server), blocked()
    scanner.fixed, real = True, api.app.state.service.scanner
    if reason == "device_busy":
        assert api.app.state.scan_activity.acquire("snapshot")
    elif reason == "wifi_off":
        monkeypatch.setattr(real, "radio_state", lambda name: "off_soft")
    else:
        monkeypatch.setattr(real, "interfaces", list)
    assert _refusal(approve(api, cid))["reason"] == reason
    assert scanner.scans == 0


# --- the system refuses the list of cards as well ------------------------------


@pytest.fixture
def unlisted(api, monkeypatch):  # noqa: F811
    """The same system keeps the cards from being listed, with `error`."""
    def make(error):
        def refuse(*_args):
            raise error

        for name in ("interfaces", "list_interfaces", "resolve_interface"):
            monkeypatch.setattr(api.app.state.service.scanner, name, refuse)
    return make


REFUSED = [ScanRefused(reason="location_off"), PermissionError(13, "refused")]


@pytest.mark.parametrize("remembered", [True, False])
@pytest.mark.parametrize("error", REFUSED, ids=lambda e: type(e).__name__)
def test_a_card_list_that_is_refused_names_the_block(api, server, blocked, unlisted, error, remembered):  # noqa: F811
    cid, scanner = asked(api, server), blocked(remembered=remembered)
    unlisted(error)
    assert _refusal(approve(api, cid)) == LOCATION_OFF
    assert scanner.scans == (1 if remembered else 0)
    described = api.get("/api/capabilities").json()
    assert described["adapters"] == [] and described["tools"]["new_measurement"]["reason"] == "location_off"


@pytest.mark.parametrize("block", [None, "needs_root", "a_code_with_no_row"])
@pytest.mark.parametrize("error", REFUSED, ids=lambda e: type(e).__name__)
def test_a_card_list_that_fails_for_no_known_block_is_still_a_failure(api, server, blocked, unlisted, error, block):  # noqa: F811
    """What the Linux scanners answer: no block, or needs_root."""
    cid, scanner = asked(api, server), blocked(blocked_by=block, remembered=False)
    unlisted(error)
    refusal = _refusal(approve(api, cid))
    assert (refusal["reason"], refusal["message_key"]) == ("failed", "web.hedy_measurement_unavailable.failed")
    assert scanner.scans == 0


@pytest.mark.parametrize("via", ["auto", "nm", "pkexec", "sudo", "direct"])
@pytest.mark.parametrize("root", [True, False])
def test_the_linux_scanner_remembers_no_block(via, root):
    """Its one block, the direct route without root, is asked at every probe."""
    route = RealScanner(scan_via=via, running_as_root=lambda: root).probe_route(None)
    assert not route.remembered
    assert (route.blocked_by is not None) == (via == "direct" and not root)
