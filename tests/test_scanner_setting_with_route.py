"""Scanner.setting_with_route: the start-up line's question, on the contract.

The server command prints "Scans go through: <answer>" at start-up and asks
the scanner it was given, whatever its class. The base answers with the
setting alone, scan_via. The iw scanner's own answer ("auto: nm" and the
like) is its override, pinned by tests/test_scan_route_api.py and left as
it is.
"""

from __future__ import annotations

import pytest

from glimta.core.scanner.base import Scanner
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import RealScanner


class Minimal(Scanner):
    """A scanner of no platform: it answers nothing the test asks besides
    the start-up line, and runs nothing."""

    def __init__(self, scan_via):
        self.scan_via = scan_via

    def list_interfaces(self):
        raise AssertionError("not asked")

    def resolve_interface(self, requested=None):
        raise AssertionError("not asked")

    def source_label(self, interface):
        raise AssertionError("not asked")

    def scan(self, requested=None):
        raise AssertionError("not asked")

    def read_link(self, interface):
        raise AssertionError("not asked")

    def stations(self, interface):
        raise AssertionError("not asked")


@pytest.mark.parametrize("interface", [None, "synth0"])
@pytest.mark.parametrize("scan_via", ["synth-door", None])
def test_a_scanner_of_no_platform_answers_its_setting(scan_via, interface):
    assert Minimal(scan_via).setting_with_route(interface) == scan_via


def test_the_mock_answers_what_the_base_gives():
    mock = MockScanner()
    assert "setting_with_route" not in vars(MockScanner)
    assert mock.setting_with_route(None) == Scanner.setting_with_route(mock, None) == mock.scan_via
    assert mock.setting_with_route("synth0") == mock.scan_via


def test_the_iw_scanner_keeps_its_own_answer():
    """Its answers are pinned elsewhere; here only that it still overrides."""
    assert RealScanner.setting_with_route is not Scanner.setting_with_route
