"""A refusal that carries a reason: ScanRefused(reason="location_off").

A platform whose location permission stops every scan raises the neutral base
with the reason and needs no class of its own. The page, the auto-scan panel
and the command line say it; the capability object gives the reason code of
the route, as it did. No scanner in this repository raises it.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from glimta import cli, i18n, messages
from glimta.core.scanner import errors
from glimta.core.scanner.errors import ScanNotAuthorised, ScanRefused
from glimta.core.scanner.mock import MockScanner
from glimta.i18n import t
from glimta.web.app import ScanService, build_autoscan_turn, create_app
from glimta.web.autoscan import TurnOutcome

from scanner_seam import build_with

PAGE = ("Scanning is blocked because location access is turned off on this device. Turn it on in the system's "
        "privacy settings, then scan again.")
PANEL = ("Auto-scan stopped: location access is turned off on this device. Turn it on in the system's privacy "
         "settings, then start auto-scan again.")
COMMAND_LINE = "Location access is turned off, so the system refuses scans."


class _LocationOff(MockScanner):
    """A platform whose location permission is off."""

    def probe_route(self, interface=None):
        return replace(super().probe_route(interface), blocked_by="location_off")

    def scan(self, requested=None):
        raise ScanRefused(reason="location_off")


@pytest.fixture(autouse=True)
def english(monkeypatch):
    monkeypatch.setattr(i18n, "_current", i18n.Translator("en"))


def test_the_page_says_that_location_access_is_off_and_the_capability_keeps_its_code():
    with TestClient(create_app(_LocationOff()), base_url="http://127.0.0.1") as client:
        response = client.get("/api/scan")
        measurement = client.get("/api/capabilities").json()["tools"]["new_measurement"]
    assert response.status_code == 503
    assert response.json() == {"error": PAGE, "exit_code": 3, "blocked": "location_off"}
    assert (measurement["available"], measurement["reason"]) == (False, "location_off")


def test_the_command_line_says_that_location_access_is_off(monkeypatch, capsys):
    build_with(monkeypatch, lambda settings: _LocationOff())
    capsys.readouterr()
    assert cli.main(["--lang", "en"]) == 3
    assert capsys.readouterr().err.strip() == t("cli.error_prefix", message=COMMAND_LINE)


def test_an_auto_scan_stops_and_says_what_to_turn_on(tmp_path):
    _, run_turn = build_autoscan_turn(ScanService(_LocationOff()))
    turn = run_turn(1, tmp_path, ["json"], wait=lambda _s: False)
    assert turn.outcome is TurnOutcome.ABORT
    assert turn.panel_reason == PANEL


def test_a_reason_changes_no_other_answer_of_a_refusal():
    error = ScanRefused(reason="location_off")
    assert error.reason == "location_off" and error.by_user is False
    assert (error.exit_code, error.fields, str(error), error.reason_params) == (3, (), "ScanRefused()", {})
    assert ScanRefused().reason is None and vars(ScanRefused()) == {}
    assert ScanNotAuthorised("synth-cmd").reason is None
    with pytest.raises(AttributeError):
        error.reason = None


@pytest.mark.parametrize("by_user, sentence", [
    (False, "error.scan_refused"), (True, "error.scan_not_authorised.polkit")])
def test_a_reason_nobody_knows_is_a_refusal_without_one(by_user, sentence):
    error = ScanRefused(by_user=by_user, reason="synth")
    assert messages.describe(error) == messages.describe_for_web(error) == t(sentence)


def test_every_reason_a_refusal_can_give_is_an_id_with_sentences():
    ids = set(errors.REFUSAL_REASON_IDS.values())
    assert ids <= errors.NEUTRAL_REASON_IDS
    for surface in ("cli", "web", "panel_structural"):
        assert ids <= messages.reason_ids_worded(surface)
