"""From an entry of the kernel's scan table to a Network.

networks_of(entries) gives one Network per entry of
glimta.core.scanner.nl80211.scan_table(), in the same order, with the field
values the iw text parser (glimta.core.scanner.iw_parser) gives for the same
BSS. The record itself is made by glimta.core.scanner.heard.network_of_heard,
the same for every platform; what is added here is Linux's part:

- the BSSID, the signal, the last-seen time and the association, from the
  entry's own fields and in the record's units. The association is the
  kernel's word about each entry: a connection over several links marks
  several;
- the vendor, over the whole scan at once.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace

from glimta.core.models.network import Network
from glimta.core.scanner.heard import Refusal, network_of_heard
from glimta.core.scanner.nl80211 import STATUS_ASSOCIATED, BssEntry
from glimta.core.vendor import vendors_for_scan

#: Any address that is one; it reaches no record (_network).
_STAND_IN = "02:00:00:00:00:00"


def networks_of(entries: Iterable[BssEntry]) -> list[Network]:
    """One Network per entry. age_s is left None: it is measured to the
    moment the table was read, which the caller knows."""
    networks = [_network(entry) for entry in entries]
    vendors = vendors_for_scan([one_network.bssid for one_network in networks])
    for network in networks:
        found = vendors[network.bssid]
        network.vendor, network.vendor_basis = found.vendor, found.basis
    return networks


def _network(entry: BssEntry) -> Network:
    bssid = entry.bssid.hex(":")
    heard = {
        "freq_mhz": entry.freq_mhz,
        "capability": entry.capability,
        "elements": entry.elements,
        "signal_dbm": None if entry.signal_mbm is None else entry.signal_mbm / 100,
        "last_seen_boottime_s": _seconds(entry.last_seen_boottime_ns),
        "associated": entry.status == STATUS_ASSOCIATED,
    }
    network = network_of_heard(bssid=bssid, **heard)
    if isinstance(network, Refusal):
        # The kernel sends no all-zero address (nl80211._entry). An entry
        # that holds one all the same keeps its place in the list.
        network = replace(network_of_heard(bssid=_STAND_IN, **heard), bssid=bssid)
    return network


def _seconds(nanoseconds: int | None) -> float | None:
    """Nanoseconds as seconds, cut (not rounded) to the millisecond, which
    is how iw prints them: one BSS has one value whichever way it was read."""
    return None if nanoseconds is None else nanoseconds // 1_000_000 / 1000
