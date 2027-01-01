"""Which card a scan or the connected-network view uses, chosen from the
cards a scanner lists.

The rules see glimta.core.models.interface.WirelessInterface and nothing of
how the list was read, so a scanner of any platform can use them. What a
platform has to fill in for them: `type`, "managed" for a card that can scan,
and `connected`.
"""

from __future__ import annotations

from glimta.core.models.interface import WirelessInterface
from glimta.core.scanner.errors import (
    AmbiguousInterface,
    AmbiguousLinkInterface,
    LinkInterfaceUnread,
    NoInterfaceFound,
    UnknownInterface,
)


def scannable(interfaces: list[WirelessInterface]) -> list[WirelessInterface]:
    """Interfaces a scan can run on (type managed)."""
    return [i for i in interfaces if i.type == "managed"]


def select_interface(
    interfaces: list[WirelessInterface], requested: str | None = None
) -> WirelessInterface:
    """Pick the interface to use.

    - If `requested` is given, only that one is looked for (UnknownInterface
      when it is missing).
    - If exactly one managed candidate exists, it is chosen.
    - If several exist, NO choice is made: AmbiguousInterface is raised and all
      candidates are listed. Silently taking the first would mean scanning on
      the wrong interface.
    """
    if requested is not None:
        for iface in interfaces:
            if iface.name == requested:
                return iface
        raise UnknownInterface(requested, [i.name for i in interfaces])

    candidates = scannable(interfaces)
    if not candidates:
        raise NoInterfaceFound()
    if len(candidates) > 1:
        # The whole interface is handed over, not just the names: the error
        # message says which one is connected, which is what makes the choice
        # possible.
        raise AmbiguousInterface(candidates)
    return candidates[0]


def select_link_interface(
    interfaces: list[WirelessInterface], requested: str | None = None
) -> WirelessInterface | None:
    """Pick the interface the connected-network view should read.

    Different from the scan rule on purpose. A scan on the wrong adapter shows
    fewer networks than exist and the user may not notice; the link view has no
    such failure mode, because being associated is a fact the card list
    already carries. So this one CAN choose, and the user never has to learn a
    flag:

    - one candidate: it, connected or not. There is nothing to be ambiguous
      about, and `iw link` on an idle interface answers "Not connected" -
      which is the right answer, with the adapter named.
    - several candidates, exactly one associated: that one, automatically.
    - several candidates, none associated: None. Not an error - the answer is
      known already, and no `iw link` call of the reading is made to produce
      it. None is returned rather than an arbitrary interface because naming
      one of several idle adapters would be a guess about which the user
      meant.
    - several candidates, none known to be associated, and the connection of
      one could not be read (WirelessInterface.link_unread):
      LinkInterfaceUnread. "None is connected" would be a claim nobody made.
    - several associated: AmbiguousLinkInterface. Two connections mean two
      different signals; showing one unlabelled would attribute a reading to the
      wrong adapter.

    "Associated" is each candidate's `connected` as handed in; this function
    runs no command. `iw dev` alone does not always say it: an associated
    iwlwifi card can print a channel line but no ssid line (measured with
    kernel 7.0 and iw 6.17). RealScanner.resolve_link_interface therefore completes,
    before choosing among several cards, each managed card that has a
    channel but no ssid line from its own `iw dev <if> link`
    (IwTextScanner._complete_ssids); an idle card has no channel line and is
    not asked, so with every card idle no link command is run at all.
    """
    if requested is not None:
        for iface in interfaces:
            if iface.name == requested:
                return iface
        raise UnknownInterface(requested, [i.name for i in interfaces])

    candidates = scannable(interfaces)
    if not candidates:
        raise NoInterfaceFound()
    if len(candidates) == 1:
        return candidates[0]

    connected = [i for i in candidates if i.connected]
    if len(connected) == 1:
        return connected[0]
    if not connected:
        if any(i.link_unread for i in candidates):
            raise LinkInterfaceUnread()
        return None
    raise AmbiguousLinkInterface(connected)
