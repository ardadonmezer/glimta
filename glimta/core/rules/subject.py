"""Finding the subject: the connected BSS and the user's own network.

The connected BSS is the scanned Network whose BSSID equals the link's - not
the one carrying the `associated` flag. `iw` marks the associated BSS on some
scans and not on others (the default mock scan lists the link's BSSID without
the mark), while the link always names it.

A multi-link connection has no one connected BSS: which of its links carries
the traffic is not known. Its links are the subject's members
(glimta.core.connections.members_of).
"""

from __future__ import annotations

from glimta.core.connections import members_of, record_unclear
from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.network_name import name_state
from glimta.core.rules.model import (
    OWN_BASIS_LINK,
    OWN_BASIS_NONE,
    OWN_BASIS_USER_PICK,
    Subject,
    nameless_reason,
)


def find_subject(
    networks: list[Network], link: Link | None = None, picked_ssid: str | None = None
) -> Subject:
    """The subject of one scan.

    - Connected: the BSS is looked up by the link's BSSID. If the scan does not
      list it, the subject still exists - the link supplies band, channel and
      signal - but nothing the scan alone knows (width, generation, BSS Load).
      A multi-link connection with several links has members and no BSS. One
      whose BSSID the scan lists more than once, none of them marked, has
      neither: which record is the connected BSS is not known.
    - Own network: every BSS with the link's SSID, on every band, plus the
      connected BSS itself (the scan may list it without an SSID). An own
      network without a name has nothing to match on, so the connected BSS -
      or every link of a multi-link connection - is all of it. It is hidden
      when the link or the scan's entry of such a BSS says so, else unnamed.
    - Not connected, but the user picked their network from the list: the
      own network is that SSID, with no connected BSS.
    """
    networks = list(networks)
    if link is not None and link.connected:
        members = members_of(networks, link)
        bss = next((n for n in members if n.bssid == link.bssid), None)
        unclear = record_unclear(networks, link)
        if link.hidden or link.ssid is None:
            hidden = link.hidden or any(n.hidden for n in members)
            return Subject(
                bss=bss,
                link=link,
                members=members,
                own=members,
                own_basis=OWN_BASIS_LINK,
                own_nameless=nameless_reason(name_state(None, hidden)),
                record_unclear=unclear,
            )
        own = [n for n in networks if n.ssid == link.ssid or any(n is m for m in members)]
        return Subject(bss=bss, link=link, members=members, own=own, own_ssid=link.ssid,
                       own_basis=OWN_BASIS_LINK, record_unclear=unclear)

    if picked_ssid is not None:
        own = [n for n in networks if n.ssid == picked_ssid]
        return Subject(link=link, own=own, own_ssid=picked_ssid, own_basis=OWN_BASIS_USER_PICK)

    return Subject(link=link, own_basis=OWN_BASIS_NONE)
