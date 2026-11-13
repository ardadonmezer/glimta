"""Finding the subject: the connected BSS and the user's own network.

The connected BSS is the scanned Network whose BSSID equals the link's - not
the one carrying the `associated` flag. `iw` marks the associated BSS on some
scans and not on others (the default mock scan lists the link's BSSID without
the mark), while the link always names it.
"""

from __future__ import annotations

from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.rules.model import (
    OWN_BASIS_LINK,
    OWN_BASIS_NONE,
    OWN_BASIS_USER_PICK,
    Subject,
)


def find_subject(
    networks: list[Network], link: Link | None = None, picked_ssid: str | None = None
) -> Subject:
    """The subject of one scan.

    - Connected: the BSS is looked up by the link's BSSID. If the scan does not
      list it, the subject still exists - the link supplies band, channel and
      signal - but nothing the scan alone knows (width, generation, BSS Load).
    - Own network: every BSS with the link's SSID, on every band, plus the
      connected BSS itself (the scan may list it without an SSID). A hidden
      own network has no name to match on, so the connected BSS is all of it.
    - Not connected, but the user picked their network from the list: the
      own network is that SSID, with no connected BSS.
    """
    networks = list(networks)
    if link is not None and link.connected:
        bss = next((n for n in networks if link.bssid and n.bssid == link.bssid), None)
        if link.hidden or link.ssid is None:
            return Subject(
                bss=bss,
                link=link,
                own=[bss] if bss is not None else [],
                own_basis=OWN_BASIS_LINK,
                own_hidden=True,
            )
        own = [n for n in networks if n.ssid == link.ssid or n is bss]
        return Subject(bss=bss, link=link, own=own, own_ssid=link.ssid, own_basis=OWN_BASIS_LINK)

    if picked_ssid is not None:
        own = [n for n in networks if n.ssid == picked_ssid]
        return Subject(link=link, own=own, own_ssid=picked_ssid, own_basis=OWN_BASIS_USER_PICK)

    return Subject(link=link, own_basis=OWN_BASIS_NONE)
