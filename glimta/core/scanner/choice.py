"""Which scanner this process runs: the registry and the factory.

The entry points (glimta-scan, glimta) say what they were asked for - the
mock or not, its recordings, the scan route - and this module answers with
a Scanner. They name no scanner class: the choice, and the platform it
depends on, are made here.

A platform's scanner is registered under its `sys.platform` value as a
builder: a function that takes the settings and returns a Scanner. The
builder imports its scanner's module when it is called - at the moment of
choice - and not before, so importing this module imports no scanner at
all: only the neutral base. The mock is not a platform: it is chosen by the
--mock flag, on every platform.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Callable

from glimta.core.scanner.base import Scanner
from glimta.core.scanner.errors import NoScannerForPlatform


@dataclass(frozen=True)
class ScannerSettings:
    """What an entry point was asked for. `scan_fixture` and `link_fixture`
    are the mock's recordings (None: its defaults); `scan_via` is the scan
    route (None: the scanner's default)."""

    scan_fixture: str | None = None
    link_fixture: str | None = None
    scan_via: str | None = None


@dataclass(frozen=True)
class ScanViaOptions:
    """The --scan-via values a platform's scanner offers, and its default."""

    choices: tuple[str, ...]
    default: str


Builder = Callable[[ScannerSettings], Scanner]


@dataclass(frozen=True)
class Registration:
    build: Builder
    #: The platform's scan routes, read when asked (it may import the
    #: scanner's module); None for a scanner that has no routes.
    scan_via: Callable[[], ScanViaOptions] | None = None


#: sys.platform value -> its scanner. Filled by register() below.
REGISTRY: dict[str, Registration] = {}


def register(platform: str, build: Builder, scan_via: Callable[[], ScanViaOptions] | None = None) -> None:
    """Register `build` as the scanner of `platform` (a sys.platform value).
    A second registration for the same platform is a programming error."""
    if platform in REGISTRY:
        raise ValueError(f"a scanner is already registered for {platform!r}")
    REGISTRY[platform] = Registration(build, scan_via)


def current_platform() -> str:
    """The platform the choice is made for: this interpreter's sys.platform.
    The one place it is read; a test replaces this function."""
    return sys.platform


def _registration(platform: str | None) -> tuple[str, Registration | None]:
    """The platform the choice is made for, and its registration - None
    when no scanner is registered for it."""
    key = current_platform() if platform is None else platform
    return key, REGISTRY.get(key)


def scan_via_options(platform: str | None = None) -> ScanViaOptions | None:
    """The --scan-via values of this platform's scanner, or None for a
    scanner without routes and for a platform with no scanner."""
    _key, registration = _registration(platform)
    if registration is None or registration.scan_via is None:
        return None
    return registration.scan_via()


def build_scanner(settings: ScannerSettings, *, mock: bool = False, platform: str | None = None) -> Scanner:
    """The scanner for `settings`: the mock when `mock` (on any platform),
    else this platform's. A platform with no scanner registered raises
    NoScannerForPlatform, naming the platform."""
    if mock:
        return _build_mock(settings)
    key, registration = _registration(platform)
    if registration is None:
        raise NoScannerForPlatform(platform=key)
    return registration.build(settings)


def mock_default_fixture() -> str:
    """The scan recording --mock reads when no --fixture is given (its file
    name, for --help). Imports the mock's module."""
    from glimta.core.scanner.mock import DEFAULT_SCAN_FIXTURE

    return DEFAULT_SCAN_FIXTURE


def _build_mock(settings: ScannerSettings) -> Scanner:
    from glimta.core.scanner.mock import MockScanner

    return MockScanner(scan_fixture=settings.scan_fixture, link_fixture=settings.link_fixture)


# --- the registrations: functions only, no scanner module imported here -----

_LINUX = "linux"


def _build_linux(settings: ScannerSettings) -> Scanner:
    from glimta.core.scanner.real import RealScanner

    if settings.scan_via is None:
        return RealScanner()
    return RealScanner(scan_via=settings.scan_via)


def _linux_scan_via() -> ScanViaOptions:
    from glimta.core.scanner.real import DEFAULT_SCAN_VIA, SCAN_VIA

    return ScanViaOptions(tuple(SCAN_VIA), DEFAULT_SCAN_VIA)


register(_LINUX, _build_linux, _linux_scan_via)
