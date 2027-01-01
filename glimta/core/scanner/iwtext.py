"""The iw text scanner: a Scanner whose data is `iw` text.

RealScanner and MockScanner implement it. Where the raw text comes from - a
subprocess or a fixture file - is the subclass's business; parsing and
building the models happen here, so the two paths never diverge. The
neutral contract every scanner answers is Scanner, in base.py.
"""

from __future__ import annotations

import logging
import threading
import time
from abc import abstractmethod
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from types import MappingProxyType

from glimta.core.logline import failure
from glimta.core.models import ScanResult
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.link import Link
from glimta.core.models.network import PLATFORM_LINUX
from glimta.core.models.phy import PhyBands
from glimta.core.models.station import Station
from glimta.core.scanner.base import Scanner, age_of
from glimta.core.scanner.errors import IwOutputUnreadable, ScannerError
from glimta.core.scanner.heard import claims_of
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.phy_parser import bands_by_phy, parse_iw_phy, phy_index
from glimta.core.scanner.station_parser import parse_station_dump

log = logging.getLogger(__name__)

#: Held while a scan window is written, never while a scan runs: two requests
#: that end together must not write over each other's end.
_WINDOWS_LOCK = threading.Lock()

#: How much of a parser exception's own text travels as the diagnostic.
_DETAIL_MAX = 200


def parsed(parser, text, source: str, *, log_failure: bool = True):
    """``parser(text)``, with a failure of the parser itself turned into a
    scan failure (IwOutputUnreadable) and logged as one ERROR line without
    a traceback: "the output of iw could not be read: <class> at <where in
    the program>" (logline.failure). The text of the exception, which can
    quote a stranger's beacon, and ``source``, which can hold a card's name
    or a path, stay out of the log; both are in the error that is raised.

    The parsers are written never to raise - unreadable input is unknown,
    not an error - but a parser is a few hundred lines of regular
    expressions over text a stranger's beacon or a hand-edited recording
    controls, and the fuzzer found inputs that got through (a 310-digit
    frequency, a Unicode digit). Whatever slips past them is a scan
    that failed, with the same exit code and the same HTTP status as any
    other, rather than a traceback on the CLI or a 500 on the web. Every
    parser call of a scanner goes through here, so the rule exists once.

    ``source`` names where the text came from (the scanner's source label).
    A ScannerError the parser raised on purpose passes through unchanged.
    ``log_failure=False`` raises the same error without the log line, for
    a caller whose own caller decides whether the failure is worth one.
    """
    try:
        return parser(text)
    except ScannerError:
        raise
    except Exception as exc:
        detail = f"{type(exc).__name__}: {exc}"
        if log_failure:
            log.error("the output of iw could not be read: %s", failure(exc))
        if len(detail) > _DETAIL_MAX:
            detail = detail[:_DETAIL_MAX] + "..."
        raise IwOutputUnreadable(source, detail) from exc


class IwTextScanner(Scanner):
    """A scanner whose data is `iw` text: RealScanner and MockScanner.

    Where the raw text comes from - a subprocess or a fixture file - is the
    subclass's business; parsing and building the models happen here, so the
    two paths never diverge. A subclass gives raw_scan() and raw_link();
    raw_station_dump() and raw_phy() are optional. Every parser call goes
    through parsed().
    """

    @property
    def platform(self) -> str:
        """iw text is what Linux's `iw` prints: PLATFORM_LINUX."""
        return PLATFORM_LINUX

    #: scan_window()'s answers: a card's own under its name, the last request
    #: on any card under None. Replaced whole, never changed in place: a
    #: sample is read in another thread than the scan runs in.
    _scan_windows: Mapping[str | None, tuple[float, float | None]] = MappingProxyType({})

    def scan_window(self, interface: str | None = None) -> tuple[float, float | None] | None:
        return self._scan_windows.get(interface)

    @contextmanager
    def _scan_request(self, interface: str | None) -> Iterator[None]:
        """Held around one scan request on `interface`, from asking for it to
        its end. A request whose card has no name counts for no card."""
        running = (time.monotonic(), None)
        with _WINDOWS_LOCK:
            self._scan_windows = {**self._scan_windows, None: running, interface: running}
        try:
            yield
        finally:
            ended = (running[0], time.monotonic())
            # A request that began after this one has the window to itself.
            with _WINDOWS_LOCK:
                self._scan_windows = {card: ended if window is running else window
                                      for card, window in self._scan_windows.items()}

    @abstractmethod
    def raw_scan(self, interface: str | None) -> str:
        """Raw `iw scan` text."""

    @abstractmethod
    def raw_link(self, interface: str | None) -> str:
        """Raw `iw link` text.

        Kept separate from raw_scan because the two commands differ in cost and
        in privilege: a scan takes seconds and needs either root or
        NetworkManager to do it, `iw link` is immediate and needs neither.
        """

    def raw_station_dump(self, interface: str | None) -> str:
        """Raw `iw dev <interface> station dump` text - raw_link's sibling.

        Same cost and privilege profile as raw_link (immediate, no root). Not
        an abstractmethod like raw_scan/raw_link: existing minimal
        IwTextScanner subclasses used only in tests predate this method and
        are not expected to grow it. RealScanner and MockScanner both
        override it; its caller is the default stations(), so the default
        here only exists to fail loudly rather than silently for whatever
        does not.
        """
        raise NotImplementedError("raw_station_dump")

    def stations(self, interface: str) -> list[Station]:
        """Scanner.stations() over iw text: raw_station_dump() parsed by
        parse_station_dump.

        An exception of raw_station_dump() passes through unchanged, and
        text the parser cannot read raises IwOutputUnreadable (logged by
        parsed()) under station_source_label(interface). A subclass that has
        no station dump raises NotImplementedError from raw_station_dump().
        """
        return parsed(parse_station_dump, self.raw_station_dump(interface),
                      self.station_source_label(interface))

    def raw_phy(self) -> str | None:
        """Raw `iw phy` text, or None when this scanner cannot supply it.

        Optional on purpose: band support is an enrichment, and everything works
        without it. Like `iw link` and unlike `iw scan`, it needs no root.
        """
        return None

    def card_bands(self) -> dict[str, PhyBands]:
        """Scanner.card_bands() over iw text: raw_phy() parsed by
        parse_iw_phy and joined to list_interfaces() by nl80211 phy number,
        by the same rule as interfaces()' join (bands_by_phy) - a card or a
        phy entry without a number joins nothing, and of two entries with
        one number the later wins.

        - A failure is not "unknown" and is not hidden: an exception of
          raw_phy() or of list_interfaces() passes through unchanged, and
          a listing the parser cannot read raises IwOutputUnreadable,
          without a log line of its own: the caller that catches it
          decides whether it is worth one (the capability gathering
          writes one WARNING, scan_card_phy one DEBUG line).
          tests/test_card_bands.py pins each case.
        - Without a band listing at all, list_interfaces() is not asked:
          the answer is {} even for a scanner that cannot list its cards.
        """
        text = self.raw_phy()
        if not text:
            return {}
        phys = parsed(parse_iw_phy, text, "iw phy", log_failure=False)
        by_index = {p.index: p for p in phys if p.index is not None}
        bands: dict[str, PhyBands] = {}
        for iface in self.list_interfaces():
            entry = by_index.get(phy_index(iface.phy))
            if entry is not None:
                bands[iface.name] = entry
        return bands

    def interfaces(self) -> list[WirelessInterface]:
        """Interfaces with band support, operstate and admin_up filled in
        wherever they can be derived.

        The join is by phy number, which `iw dev` prints as "phy#1" and `iw phy`
        as "phy2". That number is not stable across replugs, so a card missing
        from the phy recording keeps bands=None - unknown, never another card's.

        The bands come from this join over raw_phy(), not from card_bands(),
        which would list the cards a second time. A scanner that answers
        card_bands() without `iw phy` text is a Scanner, not an iw text
        scanner: the neutral interfaces() takes its bands by interface name.
        """
        found = self.list_interfaces()
        for iface in found:
            iface.operstate = self.operstate(iface.name)
            iface.admin_up = self.admin_up(iface.name)
        self._complete_ssids(found)
        text = self.raw_phy()
        if not text:
            return found
        try:
            bands = parsed(bands_by_phy, text, "iw phy")
        except IwOutputUnreadable:
            # Band support is an enrichment (raw_phy: "a failure is not
            # fatal"); a phy listing the parser cannot read leaves every
            # card's bands unknown, the same as no listing at all. Logged by
            # parsed() already.
            return found
        for iface in found:
            iface.bands = bands.get(phy_index(iface.phy))
        return found

    def _complete_listing(self, found: list[WirelessInterface]) -> list[WirelessInterface]:
        """``found`` - a list_interfaces() answer - with admin_up read and
        the network names completed (_complete_ssids), for a caller whose
        answer depends on which card is connected: RealScanner's
        resolve_link_interface, and resolve_interface's AmbiguousInterface
        message when that message is read. The same
        completion interfaces() makes, so the card list, the link view, the
        walk test and the scan choice give one answer to "is it connected".
        No operstate and no bands: nothing here decides by them, and the
        bands would cost an `iw phy` whose failure is not the resolver's.
        """
        for iface in found:
            iface.admin_up = self.admin_up(iface.name)
        self._complete_ssids(found)
        return found

    def _complete_ssids(self, found: list[WirelessInterface]) -> None:
        """The network name of a managed card `iw dev` printed no ssid line
        for, from that card's own `iw dev <if> link`.

        Called by interfaces() and, through _complete_listing, by the
        resolvers whose answer depends on it - never by list_interfaces()
        itself, so card_bands() and a resolver that does not need it cost
        no command.

        Measured on kernel 7.0 with iw 6.17: an associated iwlwifi
        card's `iw dev` block had type and channel but no ssid line, while
        `iw dev <if> link` said connected - so the card read as not
        connected. The name is taken from where the kernel does print it,
        and a link without a name (a network that hides it) is a connection
        too (WirelessInterface.associated).

        - Asked only of a card whose type is "managed", that has no ssid,
          that has a channel or a multi-link block, and that is not known to be down
          (admin_up False). A card with its line, or any other type, costs
          no command.
        - The channel: an associated card's block carries a channel line -
          the measured iwlwifi block without its ssid line has one too -
          while an idle managed card's has none. So an idle card, the USB
          adapter waiting beside the onboard card, is never asked: it stays
          not connected, as `iw dev` says, with no command and no record.
          A multi-link connection has no channel line of the card's own: its
          "MLD with links:" block, printed for an association, stands in.
        - Written only when the reading is connected and
          names this card itself ("(on <if>)"): a recording that belongs to
          another card - the mock answers every card with its one link
          recording - is not this card's connection.
        - Best effort: a ScannerError leaves the card without a name and
          says so (link_unread), which is not "not connected" - with one DEBUG
          line, never a WARNING (/api/link lists the cards on every poll).
          Any other exception passes through.
        """
        for iface in found:
            associated = iface.channel is not None or iface.multi_link
            if (iface.type != "managed" or iface.ssid is not None or not associated
                    or iface.admin_up is False):
                continue
            try:
                link = self.read_link(iface.name)
            except ScannerError as exc:
                iface.link_unread = True
                detail = " ".join(str(exc).splitlines())
                if len(detail) > _DETAIL_MAX:
                    detail = detail[:_DETAIL_MAX] + "..."
                log.debug("the link of %s could not be read for its network name: %s",
                          iface.name, detail)
                continue
            if link.connected and link.interface == iface.name:
                iface.associated = True
                iface.ssid = link.ssid

    def read_link(self, interface: str) -> Link:
        """Scanner.read_link() over iw text: `iw dev <if> link` and nothing
        else - no `iw dev` listing, no re-resolving.

        The listing asks every card, and a second card that is busy scanning or
        associating (a USB dongle cycling after its AP vanished, measured
        2026-09-30) held it - and with it the whole sample - for 4-6 s.
        """
        result = parsed(parse_link, self.raw_link(interface), self.link_source_label(interface))
        result.source = self.link_source_label(interface)
        # The interface the recording itself names wins: in mock mode it may
        # differ from the one that resolved, and pretending otherwise would
        # attribute the reading to the wrong adapter.
        if result.interface is None:
            result.interface = interface
        return result

    def scan(self, requested: str | None = None) -> ScanResult:
        interface = self.resolve_interface(requested)
        with self._scan_request(interface):
            text = self.raw_scan(interface)
        return self._result_of_text(interface, text)

    def _result_of_text(self, interface: str | None, text: str) -> ScanResult:
        return self._result_of(interface, parse_scan, text)

    def _result_of(self, interface: str | None, parser, read) -> ScanResult:
        """The ScanResult of what was just read for `interface`: scan text
        and its parser here, the kernel's table and its own in RealScanner.
        Called the moment the reading is in hand."""
        # The read moment: right after the reading arrived, before parsing -
        # the same on every route, so every network's age_s is measured to
        # the same instant. An age the parser already gave is kept.
        read_at = self.boottime_now()
        networks = parsed(parser, read, self.source_label(interface))
        for network in networks:
            if network.age_s is None:
                network.age_s = age_of(network.last_seen_boottime_s, read_at)
        # Networks read from text know no element list: no claim is made of them.
        claims = claims_of(networks)
        for network, names in zip(networks, claims.not_applicable, strict=True):
            network.not_applicable = names
        return ScanResult(
            networks=networks,
            interface=interface,
            source=self.source_label(interface),
            source_platform=self.platform,
            not_available=claims.not_available,
        )
