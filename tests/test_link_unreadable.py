"""A connection that could not be read says so, on the page and with --link.

Every scanner error of the table in tests/test_scanner_reason_ids.py is raised
by the reading of the connection. One that says there is no card to ask, that
the card is gone, or that nothing here can ask, keeps its own sentence; every
other one is "the connection could not be read", and none is the sentence of
a scan. What the command said stays: in the answer's `detail`, and first on
the command line.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from glimta import cli, i18n, messages
from glimta.core.scanner import errors
from glimta.core.scanner.mock import MockScanner
from glimta.i18n import t
from glimta.web.app import create_app

from scanner_seam import build_with
from test_scanner_reason_ids import ROWS
from test_web_api import _full_page_js

#: The reasons whose own sentence the connection views show.
OWN_SENTENCE = {
    "no_card_chosen", "ambiguous_interface", "ambiguous_link_interface", "unknown_interface",
    "fixture_interface_mismatch", "no_wireless_hardware", "no_scan_interface", "no_link_interface",
    "no_interface_found", "interface_gone", "fixture_unreadable", "iw_not_found", "helper_not_found",
    "no_scanner_for_platform",
}


class _Unreadable(MockScanner):
    def __init__(self, error):
        super().__init__()
        self._error = error

    def link(self, requested=None):
        raise self._error


@pytest.fixture(autouse=True)
def english(monkeypatch):
    monkeypatch.setattr(i18n, "_current", i18n.Translator("en"))


@pytest.mark.parametrize("row", [r for r in ROWS if r[3] not in ("ambiguous_link_interface", "link_interface_unread")],
                         ids=lambda r: f"{r[0]}-{r[1]}")
def test_a_failed_read_of_the_connection_is_said_as_one(row, monkeypatch, capsys):
    """AmbiguousLinkInterface and LinkInterfaceUnread are left out: the
    server answers them as a fact (the second: tests/test_card_states.py)."""
    error = row[2]()
    with TestClient(create_app(_Unreadable(error)), base_url="http://127.0.0.1") as client:
        response = client.get("/api/link")
    assert response.status_code == 503
    body = response.json()
    assert body["exit_code"] == error.exit_code
    raw = messages.diagnostic_for_web(error)
    assert body.get("detail") == raw
    build_with(monkeypatch, lambda settings: _Unreadable(error))
    capsys.readouterr()
    assert cli.main(["--lang", "en", "--link"]) == error.exit_code
    printed = capsys.readouterr().err.rstrip("\n")
    if error.reason_id in OWN_SENTENCE:
        assert body["error"] == messages.describe_for_web(error)
        assert printed == t("cli.error_prefix", message=messages.describe(error))
    else:
        sentence = "The connection could not be read."
        # The page also says why, where the failure names a known block.
        block = messages.describe_block(error.reason_id)
        assert (block is not None) == (error.reason_id == "location_off")
        assert body["error"] == (block or sentence)
        assert printed == t("cli.error_prefix", message=f"{raw}\n{sentence}" if raw else sentence)


def test_a_reason_nobody_knows_is_a_connection_that_could_not_be_read():
    error = type("SynthError", (errors.ScanFailed,), {"reason_id": ["synth"]})()
    assert messages.describe_link(error) == messages.describe_link_for_web(error) == t("error.link_unreadable")


def test_a_scan_that_fails_beside_link_keeps_the_scans_sentence(monkeypatch, capsys):
    """--list-interfaces wins over --link, and it does not read the connection."""
    class _NoList(MockScanner):
        def interfaces(self):
            raise errors.ScanBusy()

    build_with(monkeypatch, lambda settings: _NoList())
    capsys.readouterr()
    cli.main(["--lang", "en", "--list-interfaces", "--link"])
    assert capsys.readouterr().err.strip() == t("cli.error_prefix", message=t("error.scan_device_busy"))


def test_a_connection_without_an_address_has_the_unknown_sign_in_its_header():
    with TestClient(create_app(MockScanner()), base_url="http://127.0.0.1") as client:
        body = client.get("/api/link").json()
    shown = _full_page_js(
        "LINK = " + json.dumps({**body, "ssid": "synth", "bssid": None}) + "; renderLink();",
        "el('link-status').textContent", 1200)
    assert shown == "synth | " + t("cell.unknown")
