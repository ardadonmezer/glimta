"""The scanner contract: what every scanner gives the layers above it.

Scanner names the calls a scanner of any platform answers, with models and
never with text: the networks of a scan, the link, the station records, the
cards and their bands. A scanner that reads `iw` text derives from
IwTextScanner (glimta.core.scanner.iwtext), where the parsers are called;
this module imports none of them.
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from glimta.core.models import ScanResult
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.link import Link
from glimta.core.models.network import PLATFORM_LINUX
from glimta.core.models.phy import PhyBands
from glimta.core.models.station import Station
from glimta.core.scanner.errors import ScannerError

if TYPE_CHECKING:  # named for type checking only: the contract's modules stay what they are
    from glimta.core.permission_flow import PermissionFlow

log = logging.getLogger(__name__)


def boottime_clock() -> float | None:
    """This machine's CLOCK_BOOTTIME in seconds - the clock iw's "last seen:
    <T>s [boottime]" is on - or None where there is no such clock (Windows,
    macOS). Read through time's attribute, so the module loads everywhere."""
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    if clock is None:
        return None
    return time.clock_gettime(clock)


def age_of(last_seen_boottime_s: float | None, read_at: float | None) -> float | None:
    """How long before `read_at` the platform last updated its entry for a
    BSS (`last_seen_boottime_s`), both on CLOCK_BOOTTIME, to the millisecond. None when either
    is unknown, or when the difference is negative - a reading from
    another boot, or a clock that is not the one iw used, is not an age."""
    if last_seen_boottime_s is None or read_at is None:
        return None
    age = read_at - last_seen_boottime_s
    if age < 0:
        return None
    return round(age, 3)


@dataclass(frozen=True)
class ScanRoute:
    """Which door a scan goes through, as the scanner says it: a plain
    record of six fields. This module names no route; the examples below
    are the Linux scanner's (glimta.core.scanner.real), which decides per
    scan for scan_via "auto" and "nm" and has a fixed route for the others.

    - `route`: for the Linux scanner "nm", "pkexec", "sudo" or "direct";
      None for a scanner that needs no door at all (the mock).
    - `reason`: why the NetworkManager route is NOT the one taken (auto) or
      cannot be taken (nm): "no_nm", "unmanaged", "not_local", "refused"
      (glimta.core.scanner.errors.ScanRouteUnavailable); None otherwise.
    - `authorisation`: "per_scan" when the route asks for authorisation on
      each scan (pkexec, sudo), "none" when it asks nothing (nm, direct).
    - `can_grant`: whether this route has a way to give a permanent
      permission, so that a scan stops asking - for the Linux scanner,
      pkexec only. What that way is, is not part of the field: it is the
      scanner's permission flow (Scanner.permission_flow).
    - `blocked_by`: on this route a scan cannot happen until the user fixes
      something OUTSIDE the application; None when nothing blocks it. The
      value is a short opaque code the scanner chooses. It is not `reason`
      (why the NetworkManager route is not the one taken) and not
      `authorisation` (what a scan will ask for).
    - `remembered`: `blocked_by` is what the last scan met, not what the
      system says now, because the system does not say it without a scan.
      It can have gone stale: the user may have fixed it since. Where the
      user asks for a measurement, such a block is tried once before it is
      a refusal. False - the default, and every answer of the Linux
      scanner - says the block was looked up for this very answer.

    For the layers above core, `route` and `reason` are opaque text: they
    are not counted or compared, only turned into a message key or passed
    on as they are. Scanners on other platforms add their own values. The
    set of `authorisation` values is open as well: a value not listed here
    is not an error, and a reader that does not know it treats it as "asks
    for something" - only "none" says that a scan asks nothing.

    A scanner builds its routes itself, with the values its own routes
    need: the Linux scanner derives `authorisation` and `can_grant` from
    its route names (glimta.core.scanner.real.route_of).
    """

    route: str | None
    reason: str | None = None
    authorisation: str = "none"
    can_grant: bool = False
    blocked_by: str | None = None
    remembered: bool = False


#: What probe_route answers for a scanner that goes through no door.
NO_ROUTE = ScanRoute(route=None, reason=None, authorisation="none", can_grant=False)


class Scanner(ABC):
    #: How this scanner gets the privilege to scan, or None when it needs none.
    #: Reported to the user rather than kept internal: a scan that went through
    #: a different door than the reader believes is exactly the confusion v1.3
    #: exists to end, and "which door" must never be something you work out
    #: from what failed.
    scan_via: str | None = None

    #: The route the last scan was decided to take, set by the scanner when
    #: it decides (so a scan that then failed still says which door it
    #: tried); None before any scan. A scanner that has no doors (the mock)
    #: says so after a scan with a ScanRoute whose route is None.
    _last_route: ScanRoute | None = None

    @property
    def platform(self) -> str:
        """Which platform's scanner this is, as the word a record carries in
        ScanResult.source_platform: one of the words a record may carry
        (glimta.core.scan_schema.SUPPORTED_PLATFORMS). It is not the key
        the scanner was chosen by (glimta.core.scanner.choice), which is the
        raw sys.platform.

        The default is PLATFORM_LINUX, what every record has always said. A
        scanner for another platform overrides it. A scanner that builds its
        own results sets their source_platform from it."""
        return PLATFORM_LINUX

    @property
    def last_route(self) -> ScanRoute | None:
        """The last scan's ScanRoute, or None when there was none yet."""
        return self._last_route

    @property
    def last_scan_read_text(self) -> bool:
        """Whether the last scan's results were read from a program's text
        because the scanner's preferred way of reading them does not work on
        this system. False before any scan, and always for a scanner that
        has one way only - the default."""
        return False

    #: activity_listener(kind: str, running: bool) -> None, or None: nobody
    #: listens, the default. For a platform that must act while Glimta
    #: measures over a longer time (keep the system awake, say). Set it on the
    #: scanner before the server is built: create_app() registers it once.
    #: It is called with running=True when an activity begins and with False
    #: when it is over; kind is "autoscan", "snapshot" or "walktest". The
    #: calls come in pairs, never overlapping, also after an error, a stop or
    #: a shutdown; a killed process tells nothing. The activity waits for the
    #: call: return soon, and ask nothing of the server from inside it. An
    #: exception is logged by its class and changes nothing.
    activity_listener: Callable[[str, bool], None] | None = None

    def scan_window(self, interface: str | None = None) -> tuple[float, float | None] | None:
        """When the last scan request on the card `interface` began and
        ended, on time.monotonic(): (start, end). end is None while it runs.
        None: this scanner cannot tell - the default - or that card has not
        scanned. Without a card: the last request on any card.

        A walk-test sample read while its card scanned is marked with it, and
        the Live chart shows it for the card it follows: a scan can take the
        radio off the connection for a moment. The window must
        close when the request is over, however it ended (failed, timed out,
        refused): one left open marks every sample after it. A scan that
        ended before a sample's reading began does not mark that sample."""
        return None

    @property
    def permission_flow(self) -> PermissionFlow | None:
        """How this scanner's standing permission to scan is read, made and
        withdrawn (glimta.core.permission_flow.PermissionFlow), or None:
        this scanner has no permission flow. The default is None. Asking
        for it asks nothing of the user and starts nothing."""
        return None

    def probe_route(self, interface: str | None = None) -> ScanRoute:
        """The route a scan on `interface` would take now, without scanning.
        `interface` is None when no card can be chosen yet.

        The contract, binding on every implementation:

        (a) it does not start a scan;
        (b) it does not change the state of the network;
        (c) it asks the user nothing and opens no prompt;
        (d) it raises NO exception - a route that cannot be used is said
            with a ScanRoute (its `reason`), never with an error;
        (e) it does not change last_route;
        (f) it keeps nothing: every call answers for the state of the
            system at that moment. The one exception is a block the system
            tells only to a scan: that may be answered from the last scan,
            and the answer says so (ScanRoute.remembered).

        The default is a scanner that needs no door at all: route None,
        authorisation "none", nothing to grant. The mock keeps it.
        """
        return NO_ROUTE

    def setting_with_route(self, interface: str | None) -> str | None:
        """The scan setting for the start-up line ("Scans go through: ..."),
        for `interface` - None when no card can be chosen yet.

        What it returns is display text for that line and nothing else:
        nothing above the scanner compares it or reads a route out of it.
        Like probe_route it scans nothing and asks nothing.

        The default is the setting alone, scan_via (None for a scanner that
        needs no door). A scanner whose setting decides the route per scan
        may say that route as well."""
        return self.scan_via

    @abstractmethod
    def list_interfaces(self) -> list[WirelessInterface]:
        """Wireless interfaces present on the system."""

    @abstractmethod
    def resolve_interface(self, requested: str | None = None) -> str | None:
        """Name of the interface to scan on, or None when it cannot be derived."""

    @abstractmethod
    def source_label(self, interface: str | None) -> str:
        """Where the data came from: "iw:wlp7s0" or "mock:<file name>".

        Written into the JSON output so mock data cannot pass for a real scan.
        """

    @abstractmethod
    def scan(self, requested: str | None = None) -> ScanResult:
        """One scan on the interface `requested` resolves to
        (resolve_interface), as a model: a ScanResult with the networks
        heard, that interface and source_label(interface). This is the way
        networks reach the layers above the scanner; they never get text."""

    @abstractmethod
    def read_link(self, interface: str) -> Link:
        """The link of an interface that is ALREADY resolved, as a model:
        no listing of the cards and no re-resolving. Its source is
        link_source_label(interface); when the reading names no interface,
        the one asked.

        For a caller that polls one known card (the walk-test sampler), and
        the reading link() takes once it has resolved a card."""

    @abstractmethod
    def stations(self, interface: str) -> list[Station]:
        """The station records of one interface that is ALREADY resolved,
        as models (glimta.core.models.station). This is the way station
        records reach the layers above the scanner; they never get text.

        The contract:

        - Not connected, nothing associated: an empty list, never an error.
        - Several records may be returned, in the scanner's own order.
          Choosing the one of the connection is the caller's job; ``mac``
          is the field a caller matches on. Every other field may be None,
          which means unknown.
        - A failure is not "nothing associated" and is not hidden: it is
          raised, never answered with an empty list.
        """

    def boottime_now(self) -> float | None:
        """CLOCK_BOOTTIME now, in seconds, on the clock the scan text's
        boottime values are on - or None when this scanner cannot say,
        which is the default: a scanner reading text from somewhere else
        has no clock that text was written against. RealScanner reads this
        machine's; MockScanner answers for its recording."""
        return None

    def card_bands(self) -> dict[str, PhyBands]:
        """What each wireless card can listen on, as a model: {interface
        name: PhyBands} - the bands of a card and, per band, its channels
        with their regulatory flags (glimta.core.models.phy). This is the
        way bands reach the layers above the scanner; they never get text.

        The contract:

        - The key is the card's interface name, as list_interfaces() gives
          it. The value is a PhyBands, never text.
        - A card whose bands are unknown is ABSENT, never present with an
          empty or another card's entry; a scanner that knows no bands at
          all returns {}. Unknown is a normal answer, and nothing here
          raises for it.
        - Each call reads afresh and keeps nothing.
        - A failure is not "unknown" and is not hidden: it is raised. The
          callers decide what a failure costs them.

        This default knows no bands at all: {}.
        """
        return {}

    def operstate(self, interface: str) -> str | None:
        """The kernel's operational state of one interface, raw, or None when
        this scanner cannot say. Optional: the mock has no such
        recording and answers None for every card, which the page treats as a
        normal card - there is nothing honest to invent about a recording.
        """
        return None

    def admin_up(self, interface: str) -> bool | None:
        """Whether the kernel has this interface administratively up (IFF_UP),
        or None when this scanner cannot say. Optional like operstate, and for
        the same reason: the mock has no flags to read and answers None, a
        normal card. Only False is shown as off - operstate "down" alone is
        also what an up card with no carrier reads (measured 2026-10-09).
        """
        return None

    def radio_state(self, interface: str) -> str:
        """Whether this card's radio is switched off (rfkill): "on",
        "off_soft", "off_hard" or "unknown". The default is "unknown" - the
        mock has no rfkill to read, and nothing honest to invent."""
        return "unknown"

    def interfaces(self) -> list[WirelessInterface]:
        """Interfaces with band support, operstate and admin_up filled in
        wherever they can be derived.

        This default lists the cards (list_interfaces()), asks operstate()
        and admin_up() for each, and takes the bands from card_bands() by
        interface name: a card absent from that answer has bands None -
        unknown, never another card's.

        Band support is an enrichment: a ScannerError from card_bands()
        leaves every card's bands unknown, the same as no answer at all,
        and is logged as one line. Any other exception passes through.
        """
        found = self.list_interfaces()
        for iface in found:
            iface.operstate = self.operstate(iface.name)
            iface.admin_up = self.admin_up(iface.name)
        try:
            bands = self.card_bands()
        except ScannerError as exc:
            from glimta.core.logline import kind_of  # here: the privileged helper loads this module, not that one

            log.warning("card bands could not be read: %s", kind_of(exc))
            bands = {}
        for iface in found:
            entry = bands.get(iface.name)
            iface.bands = entry.bands if entry is not None else None
        return found

    def link_source_label(self, interface: str | None) -> str:
        """Source marker for link data. Defaults to the scan one."""
        return self.source_label(interface)

    def station_source_label(self, interface: str) -> str:
        """Where the station records of `interface` came from: what a
        failure to read them names (the command of the error, and the log
        line). Defaults to the link one, so a scanner that gives no label
        of its own names its link source; the scanners that read a station
        listing of their own override it."""
        return self.link_source_label(interface)

    def resolve_link_interface(self, requested: str | None = None) -> str | None:
        """Interface for the link query - chosen independently of the scan one.

        Both real and mock override this. The default is kept for scanners that
        genuinely have one interface for both views; it is NOT the general rule,
        because the two views answer different questions. A scan on the wrong
        adapter shows fewer networks than exist, so it is never auto-selected;
        the link view can select itself, because which interface is associated
        is a fact `iw dev` already reports.

        Returning None means "hardware is present and none of it is connected" -
        a complete answer, not a failure.
        """
        return self.resolve_interface(requested)

    def link(self, requested: str | None = None) -> Link:
        """The link of the interface `requested` resolves to
        (resolve_link_interface), as a model: read_link() of that interface.
        """
        interface = self.resolve_link_interface(requested)
        if interface is None:
            # Nothing is associated, and the scanner already said so - there
            # is no interface to ask. Naming one of several idle adapters
            # would be a guess about which one was meant.
            result = Link(connected=False)
            result.source = self.link_source_label(interface)
            return result
        return self.read_link(interface)
