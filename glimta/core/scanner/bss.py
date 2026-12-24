"""From an entry of the kernel's scan table to a Network.

networks_of(entries) gives one Network per entry of
glimta.core.scanner.nl80211.scan_table(), in the same order, with the field
values the iw text parser (glimta.core.scanner.iw_parser) gives for the same
BSS. The element bytes are read by glimta.core.elements.parse; what is added
here is what the elements do not say, or say in another form:

- the BSSID, the signal, the last-seen time and the association, from the
  entry's own fields. The association is the kernel's word about each entry:
  a connection over several links marks several;
- the name, through the one rule for a name (glimta.core.scanner.ssid);
- suite names: elements.parse writes some suites as their raw selector that
  glimta.core.scanner.suites, the list records are written from, has a name
  for;
- the vendor, over the whole scan at once;
- the bounds every number passes (glimta.core.bounds).

Values elements.parse gives and a Network has no field for are left out.
"""

from __future__ import annotations

from collections.abc import Iterable

from glimta.core import bounds, elements
from glimta.core.models.network import Network
from glimta.core.scanner import suites
from glimta.core.scanner.iw_parser import SECURITY_OPEN
from glimta.core.scanner.nl80211 import STATUS_ASSOCIATED, BssEntry
from glimta.core.scanner.ssid import ssid_of
from glimta.core.vendor import VendorInfo, vendors_for_scan

_SSID_ELEMENT = 0


def networks_of(entries: Iterable[BssEntry]) -> list[Network]:
    """One Network per entry."""
    entries = list(entries)
    addresses = [entry.bssid.hex(":") for entry in entries]
    vendors = vendors_for_scan(addresses)
    return [_network(entry, bssid, vendors[bssid]) for entry, bssid in zip(entries, addresses, strict=True)]


def _network(entry: BssEntry, bssid: str, vendor: VendorInfo) -> Network:
    found = elements.parse(entry.elements, bounds.frequency_mhz(entry.freq_mhz), entry.capability)
    ssid, hidden = ssid_of(_ssid_octets(entry.elements))
    encrypted, security = found.encrypted, found.security
    if encrypted is None:
        # No capability field, no RSN and no WPA element: the text path sees
        # no Privacy word there and says open.
        encrypted, security = False, SECURITY_OPEN
    return Network(
        bssid=bssid,
        ssid=ssid,
        hidden=hidden,
        freq_mhz=found.freq_mhz,
        band=found.band,
        channel=bounds.octet(found.channel),
        channel_source=found.channel_source,
        width_mhz=bounds.channel_width_mhz(found.width_mhz),
        center_freq_mhz=bounds.frequency_mhz(found.center_freq_mhz),
        center_freq2_mhz=bounds.frequency_mhz(found.center_freq2_mhz),
        center_source=found.center_source,
        signal_dbm=None if entry.signal_mbm is None else bounds.signal_dbm(entry.signal_mbm / 100),
        last_seen_boottime_s=_seconds(entry.last_seen_boottime_ns),
        encrypted=encrypted,
        security=security,
        mfp=found.mfp,
        group_cipher=_suite(found.group_cipher, suites.CIPHER),
        pairwise_ciphers=[_suite(name, suites.CIPHER) for name in found.pairwise_ciphers],
        akm_suites=[_suite(name, suites.AKM) for name in found.akm_suites],
        wps=found.wps,
        rm_neighbor_report=found.rm_neighbor_report,
        bss_transition=found.bss_transition,
        ft=found.ft,
        generation=found.generation,
        generation_basis=dict(found.generation_basis),
        associated=entry.status == STATUS_ASSOCIATED,
        vendor=vendor.vendor,
        vendor_basis=vendor.basis,
        station_count=bounds.two_octets(found.station_count),
        channel_utilisation=bounds.octet(found.channel_utilisation),
    )


def _seconds(nanoseconds: int | None) -> float | None:
    """Nanoseconds as seconds, cut (not rounded) to the millisecond, which
    is how iw prints them: one BSS has one value whichever way it was read."""
    return None if nanoseconds is None else bounds.seconds(nanoseconds // 1_000_000 / 1000)


def _suite(name: str, table: dict) -> str:
    """The name records use for a suite: a raw selector ("50-6F-9A:2")
    through the suite table, any other name as it is."""
    oui, colon, number = name.partition(":")
    return suites.from_selector(oui, int(number), table) if colon else name


def _ssid_octets(blob: bytes) -> bytes | None:
    """The body of the first SSID element, None when there is none. Walked
    here because elements.parse answers "no such element" and "longer than a
    name may be" alike, and the two are not the same network."""
    at = 0
    while at + 2 <= len(blob) and at + 2 + blob[at + 1] <= len(blob):
        if blob[at] == _SSID_ELEMENT:
            return blob[at + 2:at + 2 + blob[at + 1]]
        at += 2 + blob[at + 1]
    return None
