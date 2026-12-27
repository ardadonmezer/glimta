"""tests/scanner_seam.py: the entry points get the test's scanner, and the
registry and the platform are put back afterwards."""

from __future__ import annotations

import pytest

from glimta.core.scanner import choice
from glimta.core.scanner.choice import ScannerSettings, build_scanner, scan_via_options
from scanner_seam import build_with


def test_the_seam_builds_the_tests_scanner_with_the_settings_asked_for():
    before_registry = dict(choice.REGISTRY)
    before_platform = choice.current_platform
    seen: list[ScannerSettings] = []
    made = object()
    with pytest.MonkeyPatch.context() as monkeypatch:
        build_with(monkeypatch, lambda settings: seen.append(settings) or made)
        assert choice.current_platform() == "linux"
        assert build_scanner(ScannerSettings(scan_via="direct")) is made
        assert scan_via_options() == before_registry["linux"].scan_via()
    assert seen == [ScannerSettings(scan_via="direct")]
    assert choice.REGISTRY == before_registry
    assert choice.current_platform is before_platform


def test_the_mock_does_not_go_through_the_seam():
    with pytest.MonkeyPatch.context() as monkeypatch:
        build_with(monkeypatch, lambda settings: pytest.fail("the registration was asked"))
        assert type(build_scanner(ScannerSettings(), mock=True)).__name__ == "MockScanner"
