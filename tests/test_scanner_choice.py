"""The scanner choice: glimta.core.scanner.choice, the registry and the factory.

What an entry point was asked for (ScannerSettings, the --mock flag) goes in;
a Scanner comes out. The mock is built on any platform; otherwise the
platform's registration builds its scanner. "linux" builds the iw scanner
with exactly the arguments the entry points used to pass themselves. A
platform with nothing registered gets NoScannerForPlatform, naming it, and
no scan routes; it never gets another platform's scanner.

Nothing here runs a program: the iw scanner is built with a runner that
refuses every command, or replaced by a recording stand-in.
"""

from __future__ import annotations

import inspect
import sys

import pytest

from glimta.core.scanner import choice, errors
from glimta.core.scanner import mock as mock_module
from glimta.core.scanner import real as real_module
from glimta.core.scanner.choice import ScannerSettings, ScanViaOptions, build_scanner, scan_via_options
from test_scanner_package_init import HELPER_MODULES, NOT_WITH_THE_CONTRACT, glimta_modules_after

UNREGISTERED = "synth-platform"


def _no_command(argv, timeout=None):
    raise AssertionError(f"no command may run here: {argv!r}")


@pytest.fixture
def built_mocks(monkeypatch):
    """MockScanner, recording the arguments of every construction."""
    calls: list[tuple[tuple, dict]] = []

    class Recorded(mock_module.MockScanner):
        def __init__(self, *args, **kwargs):
            calls.append((args, kwargs))
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(mock_module, "MockScanner", Recorded)
    return calls


@pytest.fixture
def built_iw_scanners(monkeypatch):
    """RealScanner, recording the arguments the factory passed; the object
    built is a real RealScanner whose runner refuses every command."""
    calls: list[tuple[tuple, dict]] = []

    class Recorded(real_module.RealScanner):
        def __init__(self, *args, **kwargs):
            calls.append((args, dict(kwargs)))
            super().__init__(*args, runner=_no_command, exists=lambda _path: False, **kwargs)

    monkeypatch.setattr(real_module, "RealScanner", Recorded)
    return calls


@pytest.mark.parametrize("platform", ["linux", UNREGISTERED])
def test_the_mock_is_built_with_the_given_recordings_on_any_platform(platform, built_mocks):
    settings = ScannerSettings(scan_fixture="synth-scan.txt", link_fixture="synth-link.txt", scan_via="direct")
    scanner = build_scanner(settings, mock=True, platform=platform)
    assert isinstance(scanner, mock_module.MockScanner)
    assert built_mocks == [((), {"scan_fixture": "synth-scan.txt", "link_fixture": "synth-link.txt"})]


def test_the_mock_without_recordings_gets_its_defaults(built_mocks):
    build_scanner(ScannerSettings(), mock=True, platform="linux")
    assert built_mocks == [((), {"scan_fixture": None, "link_fixture": None})]


@pytest.mark.parametrize("scan_via, arguments", [
    (None, {}),
    ("auto", {"scan_via": "auto"}),
    ("direct", {"scan_via": "direct"}),
    ("pkexec", {"scan_via": "pkexec"}),
])
def test_linux_builds_the_iw_scanner_with_the_entry_points_arguments(scan_via, arguments, built_iw_scanners):
    scanner = build_scanner(ScannerSettings(scan_via=scan_via), platform="linux")
    assert isinstance(scanner, real_module.RealScanner)
    assert built_iw_scanners == [((), arguments)]
    assert scanner.scan_via == (scan_via or real_module.DEFAULT_SCAN_VIA)
    assert scanner.last_route is None


def test_linux_is_this_platform_when_current_platform_says_so(monkeypatch, built_iw_scanners):
    monkeypatch.setattr(choice, "current_platform", lambda: "linux")
    build_scanner(ScannerSettings(scan_via="sudo"))
    assert built_iw_scanners == [((), {"scan_via": "sudo"})]


def test_the_linux_routes_are_the_iw_scanners():
    assert scan_via_options("linux") == ScanViaOptions(tuple(real_module.SCAN_VIA), real_module.DEFAULT_SCAN_VIA)
    assert scan_via_options("linux").choices == real_module.SCAN_VIA


def test_the_mock_default_recording_is_the_mocks():
    assert choice.mock_default_fixture() == mock_module.DEFAULT_SCAN_FIXTURE


def test_the_one_registration_is_linux_under_its_exact_key():
    assert set(choice.REGISTRY) == {"linux"}


def test_the_platform_is_this_interpreters():
    assert choice.current_platform() == sys.platform


def test_a_second_registration_for_a_platform_raises(monkeypatch):
    monkeypatch.setattr(choice, "REGISTRY", dict(choice.REGISTRY))
    choice.register(UNREGISTERED, lambda settings: None)
    with pytest.raises(ValueError, match=UNREGISTERED):
        choice.register(UNREGISTERED, lambda settings: None)
    with pytest.raises(ValueError, match="linux"):
        choice.register("linux", lambda settings: None)


# --- a platform with no scanner registered ---------------------------------------

@pytest.fixture
def marked(monkeypatch):
    """A registry whose "linux" builds a marker and offers marker routes,
    and a record of every time that registration is asked."""
    marker = object()
    routes = ScanViaOptions(("synth-a", "synth-b"), "synth-a")
    asked: list[str] = []

    def build(settings):
        asked.append("build")
        return marker

    def offer():
        asked.append("routes")
        return routes

    monkeypatch.setattr(choice, "REGISTRY", {"linux": choice.Registration(build, offer)})
    return marker, routes, asked


def test_linux_is_built_by_its_own_registration(monkeypatch, marked):
    marker, routes, asked = marked
    assert build_scanner(ScannerSettings(), platform="linux") is marker
    assert scan_via_options("linux") is routes
    monkeypatch.setattr(choice, "current_platform", lambda: "linux")
    assert build_scanner(ScannerSettings()) is marker
    assert scan_via_options() is routes
    assert asked == ["build", "routes"] * 2


def test_an_unregistered_platform_gets_the_error_naming_it(monkeypatch, marked):
    _marker, _routes, asked = marked
    with pytest.raises(errors.NoScannerForPlatform) as given:
        build_scanner(ScannerSettings(scan_via="direct"), platform=UNREGISTERED)
    assert given.value.platform == UNREGISTERED
    monkeypatch.setattr(choice, "current_platform", lambda: UNREGISTERED)
    with pytest.raises(errors.NoScannerForPlatform) as given:
        build_scanner(ScannerSettings())
    assert given.value.platform == UNREGISTERED
    assert asked == []


def test_an_unregistered_platform_offers_no_scan_routes(monkeypatch, marked):
    _marker, _routes, asked = marked
    assert scan_via_options(UNREGISTERED) is None
    monkeypatch.setattr(choice, "current_platform", lambda: UNREGISTERED)
    assert scan_via_options() is None
    assert asked == []


def test_the_mock_is_built_on_an_unregistered_platform_without_its_registry(monkeypatch, marked, built_mocks):
    _marker, _routes, asked = marked
    monkeypatch.setattr(choice, "current_platform", lambda: UNREGISTERED)
    assert isinstance(build_scanner(ScannerSettings(), mock=True), mock_module.MockScanner)
    assert built_mocks == [((), {"scan_fixture": None, "link_fixture": None})]
    assert asked == []


def test_the_error_names_the_platform_as_it_is(monkeypatch):
    """Whatever the interpreter calls its platform, unchanged."""
    monkeypatch.setattr(choice, "current_platform", lambda: "Synth Platform 9")
    with pytest.raises(errors.NoScannerForPlatform) as given:
        build_scanner(ScannerSettings())
    assert given.value.platform == "Synth Platform 9"


def test_no_platform_falls_back_to_another_platforms_scanner():
    """The module has no fallback of any kind any more."""
    assert not hasattr(choice, "_temporary_fallback_to_linux")
    assert [name for name in vars(choice) if "fallback" in name.lower()] == []
    assert "fallback" not in inspect.getsource(choice).lower()


# --- what importing it loads --------------------------------------------------------

def test_importing_the_choice_loads_no_iw_module_and_building_loads_the_iw_scanner():
    """In a fresh interpreter where no program can start: the import loads
    none of the iw modules; the iw scanner's module is loaded by the build."""
    loaded = glimta_modules_after(
        "import subprocess\n"
        "def _refuse(self, *a, **k):\n"
        "    raise AssertionError('no program may start here')\n"
        "subprocess.Popen.__init__ = _refuse\n"
        "import glimta.core.scanner.choice as c\n"
        "assert not any(m in sys.modules for m in " + repr(sorted(NOT_WITH_THE_CONTRACT)) + ")\n"
        "s = c.build_scanner(c.ScannerSettings(), platform='linux')\n"
        "assert type(s).__name__ == 'RealScanner', type(s)\n"
    )
    assert "glimta.core.scanner.real" in loaded


def test_importing_the_choice_alone_loads_no_iw_module():
    loaded = glimta_modules_after("import glimta.core.scanner.choice")
    assert "glimta.core.scanner.choice" in loaded
    assert loaded & NOT_WITH_THE_CONTRACT == set()


def test_the_privileged_helper_does_not_load_the_choice():
    """The helper's exact module set (tests/test_scanner_package_init.py)
    does not hold this module."""
    assert "glimta.core.scanner.choice" not in HELPER_MODULES
