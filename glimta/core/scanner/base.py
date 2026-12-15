"""The scanner contract.

RealScanner and MockScanner implement the same contract. Where the raw text
comes from - a subprocess or a fixture file - is the subclass's business;
parsing and building the ScanResult happen here, so the two paths never diverge.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod

from glimta.core.models import ScanResult
from glimta.core.models.link import Link
from glimta.core.scanner.errors import IwOutputUnreadable, ScannerError
from glimta.core.scanner.iface import WirelessInterface
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.phy_parser import bands_by_phy, phy_index

log = logging.getLogger(__name__)

#: How much of a parser exception's own text travels as the diagnostic.
_DETAIL_MAX = 200


def parsed(parser, text: str, source: str):
    """``parser(text)``, with a failure of the parser itself turned into a
    scan failure (IwOutputUnreadable) and logged with its traceback.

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
    """
    try:
        return parser(text)
    except ScannerError:
        raise
    except Exception as exc:
        log.exception("the output of %s could not be read", source)
        detail = f"{type(exc).__name__}: {exc}"
        if len(detail) > _DETAIL_MAX:
            detail = detail[:_DETAIL_MAX] + "..."
        raise IwOutputUnreadable(source, detail) from exc


class Scanner(ABC):
    #: How this scanner gets the privilege to scan, or None when it needs none.
    #: Reported to the user rather than kept internal: a scan that went through
    #: a different door than the reader believes is exactly the confusion v1.3
    #: exists to end, and "which door" must never be something you work out
    #: from what failed.
    scan_via: str | None = None

    @abstractmethod
    def list_interfaces(self) -> list[WirelessInterface]:
        """Wireless interfaces present on the system."""

    @abstractmethod
    def resolve_interface(self, requested: str | None = None) -> str | None:
        """Name of the interface to scan on, or None when it cannot be derived."""

    @abstractmethod
    def raw_scan(self, interface: str | None) -> str:
        """Raw `iw scan` text."""

    @abstractmethod
    def raw_link(self, interface: str | None) -> str:
        """Raw `iw link` text.

        Kept separate from raw_scan because the two commands differ in cost and
        in privilege: `iw scan` takes seconds and needs root, `iw link` is
        immediate and does not.
        """

    def raw_station_dump(self, interface: str | None) -> str:
        """Raw `iw dev <interface> station dump` text - raw_link's sibling.

        Same cost and privilege profile as raw_link (immediate, no root). Not
        an abstractmethod like raw_scan/raw_link: existing minimal Scanner
        subclasses used only in tests predate this method and are not expected
        to grow it. RealScanner and MockScanner both override it; nothing else
        calls this yet, so the default only exists to
        fail loudly rather than silently for whatever does not.
        """
        raise NotImplementedError("raw_station_dump")

    @abstractmethod
    def source_label(self, interface: str | None) -> str:
        """Where the data came from: "iw:wlp7s0" or "mock:fixtures/...".

        Written into the JSON output so mock data cannot pass for a real scan.
        """

    def raw_phy(self) -> str | None:
        """Raw `iw phy` text, or None when this scanner cannot supply it.

        Optional on purpose: band support is an enrichment, and everything works
        without it. Like `iw link` and unlike `iw scan`, it needs no root.
        """
        return None

    def operstate(self, interface: str) -> str | None:
        """The kernel's operational state of one interface, raw, or None when
        this scanner cannot say. Optional like raw_phy: the mock has no such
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

        The join is by phy number, which `iw dev` prints as "phy#1" and `iw phy`
        as "phy2". That number is not stable across replugs, so a card missing
        from the phy recording keeps bands=None - unknown, never another card's.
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
        message when that message is read. The same completion interfaces()
        makes, so the card list, the link view, the walk test and the scan
        choice give one answer to "is it connected". No operstate and no
        bands: nothing here decides by them, and the bands would cost an
        `iw phy` whose failure is not the resolver's.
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
        itself, so a resolver that does not need it costs no command.

        Measured 2026-12-14 (kernel 7.0, iw 6.17): an associated iwlwifi
        card's `iw dev` block had type and channel but no ssid line, while
        `iw dev <if> link` said connected - so the card read as not
        connected (WirelessInterface.connected is "ssid is not None"). The
        rule stays; the name is taken from where the kernel does print it.

        - Asked only of a card whose type is "managed", that has no ssid,
          that has a channel, and that is not known to be down (admin_up
          False). A card with its line, or any other type, costs no
          command.
        - The channel: an associated card's block carries a channel line -
          the measured iwlwifi block without its ssid line has one too -
          while an idle managed card's has none. So an idle card, the USB
          adapter waiting beside the onboard card, is never asked: it stays
          not connected, as `iw dev` says, with no command and no record.
        - Written only when the reading is connected, has a name, and
          names this card itself ("(on <if>)"): a recording that belongs to
          another card - the mock answers every card with its one link
          recording - is not this card's connection.
        - Best effort: a ScannerError leaves the card as it was, not
          connected, the same as before this was asked - with one DEBUG
          line, never a WARNING (/api/link lists the cards on every poll).
          Any other exception passes through.
        """
        for iface in found:
            if (iface.type != "managed" or iface.ssid is not None or iface.channel is None
                    or iface.admin_up is False):
                continue
            try:
                link = self.read_link(iface.name)
            except ScannerError as exc:
                detail = " ".join(str(exc).splitlines())
                if len(detail) > _DETAIL_MAX:
                    detail = detail[:_DETAIL_MAX] + "..."
                log.debug("the link of %s could not be read for its network name: %s",
                          iface.name, detail)
                continue
            if link.connected and link.ssid is not None and link.interface == iface.name:
                iface.ssid = link.ssid

    def link_source_label(self, interface: str | None) -> str:
        """Source marker for link data. Defaults to the scan one."""
        return self.source_label(interface)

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

    def read_link(self, interface: str) -> Link:
        """The link of an interface that is ALREADY resolved: `iw dev <if>
        link` and nothing else - no `iw dev` listing, no re-resolving.

        For a caller that polls one known card (the walk-test sampler). The
        listing asks every card, and a second card that is busy scanning or
        associating (a USB dongle cycling after its AP vanished, measured
        2026-09-30) held it - and with it the whole sample - for 4-6 s.
        """
        result = parsed(parse_link, self.raw_link(interface), self.link_source_label(interface))
        result.source = self.link_source_label(interface)
        if result.interface is None:
            result.interface = interface
        return result

    def scan(self, requested: str | None = None) -> ScanResult:
        interface = self.resolve_interface(requested)
        text = self.raw_scan(interface)
        return ScanResult(
            networks=parsed(parse_scan, text, self.source_label(interface)),
            interface=interface,
            source=self.source_label(interface),
        )

    def link(self, requested: str | None = None) -> Link:
        interface = self.resolve_link_interface(requested)
        if interface is None:
            # Nothing is associated, and `iw dev` already said so - there is no
            # interface to ask and no command to run. Naming one of several idle
            # adapters would be a guess about which one was meant.
            result = Link(connected=False)
        else:
            result = parsed(parse_link, self.raw_link(interface), self.link_source_label(interface))
        result.source = self.link_source_label(interface)
        # The interface the recording itself names wins: in mock mode it may
        # differ from the one that resolved, and pretending otherwise would
        # attribute the reading to the wrong adapter.
        if result.interface is None:
            result.interface = interface
        return result
