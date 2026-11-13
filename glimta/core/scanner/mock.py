"""The scanner that reads recorded `iw` output (--mock).

Mock mode reads a saved scan instead of touching hardware - for the tests, for
CI, for exercising the recorded captures in `fixtures/`, and for any machine
that lacks the hardware or the radio conditions a given scan needs. It is turned
on by the --mock flag and never by an environment variable: which data is on
screen has to be visible on the command line.

On interface selection: the recorded scan output already says which interface it
was taken on ("BSS xx:xx(on wlx025a563e91c4)"). Mock mode therefore does not
guess an interface, it reads one; the `iw dev` fixture is used only for listing
interfaces and for validating --interface.
"""

from __future__ import annotations

import re
from pathlib import Path

import glimta
from glimta.core.scanner.base import Scanner, parsed
from glimta.core.scanner.errors import (
    FixtureInterfaceMismatch,
    FixtureUnreadable,
    ScanFailed,
    UnknownInterface,
)
from glimta.core.scanner.iface import WirelessInterface, parse_iw_dev
from glimta.core.scanner.iw_parser import interface_in_scan
from glimta.core.scanner.link_parser import interface_in_link

# One card, one world: the default scan, link and station recordings all
# describe the AX56 dongle (wlx025a563e91c4) associated with
# 04:d9:f5:83:7a:50 ("bvj", channel 6) - the BSSID the link names is in the
# scan, with same-channel and hidden neighbours, and heads the station dump.
# A walk-test in --mock therefore runs end to end (samples, closing scan,
# surroundings) instead of failing its scan with an interface mismatch.
# The station dump is derived from the Intel AX210 recording and the `iw
# dev` listing from the real two-card capture with the association moved
# to the dongle (each fixture's header says so); `iw phy` stays the real
# two-card capture.
#: The AX56 recording WITH a boottime line per BSS (a hand-edited copy of
#: ax56-scan-2.4-5ghz.txt, see the file's own header): the mock
#: world must be able to produce a detection rate, or the Snapshots screen
#: says "missing_last_seen_boottime_s" for every mock snapshot. raw_scan
#: advances those values per call - see there.
DEFAULT_SCAN_FIXTURE = "ax56-scan-2.4-5ghz-boottime.txt"
#: "\tlast seen: 1000.250s [boottime]" - the prefix up to the number is kept,
#: the number is what raw_scan shifts.
_BOOTTIME_LINE = re.compile(r"(last seen: )(\d+(?:\.\d+)?)s \[boottime\]")

DEFAULT_DEV_FIXTURE = "intel-ax56-iw-dev-dongle-connected.txt"
DEFAULT_LINK_FIXTURE = "ax56-link-ht-2.4ghz.txt"
DEFAULT_PHY_FIXTURE = "intel-ax56-iw-phy.txt"
DEFAULT_STATION_FIXTURE = "ax56-station-dump.txt"


def fixtures_dir() -> Path:
    """The repository's fixtures/ directory (next to the package in an editable
    install).

    Anchored on the package root rather than counted in parent directories:
    this module has already moved once (glimta/scanner -> glimta/core/scanner)
    and a hard-coded depth breaks silently when it happens again - every
    fixture read turns into "file not found" at runtime.
    """
    return Path(glimta.__file__).resolve().parent.parent / "fixtures"


class MockScanner(Scanner):
    def __init__(
        self,
        scan_fixture: str | Path | None = None,
        dev_fixture: str | Path | None = None,
        link_fixture: str | Path | None = None,
        phy_fixture: str | Path | None = None,
        station_fixture: str | Path | None = None,
    ) -> None:
        self.scan_fixture = self._resolve(scan_fixture, DEFAULT_SCAN_FIXTURE)
        self.dev_fixture = self._resolve(dev_fixture, DEFAULT_DEV_FIXTURE)
        self.link_fixture = self._resolve(link_fixture, DEFAULT_LINK_FIXTURE)
        self.phy_fixture = self._resolve(phy_fixture, DEFAULT_PHY_FIXTURE)
        self.station_fixture = self._resolve(station_fixture, DEFAULT_STATION_FIXTURE)
        #: How many times raw_scan has run - the boottime offset (see raw_scan).
        self._scan_calls = 0

    @staticmethod
    def _resolve(given: str | Path | None, default_name: str) -> Path:
        if given is not None:
            return Path(given)
        return fixtures_dir() / default_name

    def _read(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise FixtureUnreadable(path, exc.strerror) from exc

    def list_interfaces(self) -> list[WirelessInterface]:
        return parsed(parse_iw_dev, self._read(self.dev_fixture), f"mock:{self.dev_fixture}")

    def resolve_interface(self, requested: str | None = None) -> str | None:
        # The recording's own interface; None when unreadable - never guessed.
        recorded = interface_in_scan(self._read(self.scan_fixture))
        if requested is None:
            return recorded
        names = [i.name for i in self.list_interfaces()]
        if requested not in names:
            raise UnknownInterface(requested, names)
        if recorded is not None and requested != recorded:
            raise FixtureInterfaceMismatch(requested, recorded)
        return requested

    def raw_scan(self, interface: str | None) -> str:
        """The scan recording, with every ``last seen: <T>s [boottime]``
        value moved forward by one second per call. A replayed file would
        otherwise carry the SAME boottime on every scan, and detection rate
        (glimta.core.detection_rate: heard in scan i <=> boottime rose since
        scan i-1) would read every AP as never heard - a static recording
        cannot show "freshly heard", but one that ticks can. A recording
        with no boottime line at all is returned unchanged, and stays
        honestly uncomputable."""
        text = self._read(self.scan_fixture)
        self._scan_calls += 1
        offset = float(self._scan_calls)
        return _BOOTTIME_LINE.sub(
            lambda m: f"{m.group(1)}{float(m.group(2)) + offset:.3f}s [boottime]", text
        )

    def resolve_link_interface(self, requested: str | None = None) -> str | None:
        """Read the interface from the LINK recording, not the scan one.

        The defaults agree (both wlx025a563e91c4), but --fixture and
        --link-fixture can pair recordings from different adapters (the
        Intel link fixtures are on wlp7s0). Resolving the link against the
        scan fixture would then report the reading under the wrong name.
        """
        recorded = interface_in_link(self._read(self.link_fixture))
        if requested is None:
            return recorded
        names = [i.name for i in self.list_interfaces()]
        if requested not in names:
            raise UnknownInterface(requested, names)
        if recorded is not None and requested != recorded:
            raise FixtureInterfaceMismatch(requested, recorded)
        return requested

    def raw_link(self, interface: str | None) -> str:
        return self._read(self.link_fixture)

    def raw_station_dump(self, interface: str | None) -> str:
        return self._read(self.station_fixture)

    def raw_phy(self) -> str | None:
        """The recorded `iw phy` output.

        Note the recordings were taken at different moments, and a USB adapter
        comes back with a higher phy number after a replug. The join is by that
        number, so an interface whose phy is not in this recording ends up with
        bands=None - which is the honest answer, and visible in mock mode.
        """
        try:
            return self._read(self.phy_fixture)
        except ScanFailed:
            return None

    def fixture_interfaces_differ(self) -> bool:
        """True when the scan and link recordings come from different adapters.

        The page surfaces this: mock data showing two interface names at once is
        confusing, and hiding one of them would be worse than explaining it.
        """
        scan_iface = interface_in_scan(self._read(self.scan_fixture))
        link_iface = interface_in_link(self._read(self.link_fixture))
        return bool(scan_iface and link_iface and scan_iface != link_iface)

    def source_label(self, interface: str | None) -> str:
        return f"mock:{self.scan_fixture}"

    def link_source_label(self, interface: str | None) -> str:
        return f"mock:{self.link_fixture}"
