"""From one heard BSS to a Network, whatever platform heard it.

A scanner that has the element bytes of a beacon or probe response hands them
to network_of_heard() with what its system says beside them, and gets the
record every other scanner gives for the same BSS. The element bytes are read
by glimta.core.elements.parse; what is added here is what the elements do not
say, or say in another form:

- the name, through the one rule for a name (glimta.core.scanner.ssid);
- suite names: elements.parse writes some suites as their raw selector that
  glimta.core.scanner.suites, the list records are written from, has a name
  for;
- the bounds every number passes (glimta.core.bounds);
- what may be said of a BSS whose element list is not whole: a value an
  element gives, and none that rests on an element being absent
  (_without_absences).

What only a whole scan can show - which fields do not apply to a BSS, which
could not be collected at all - is claims_of()'s to say.

Values elements.parse gives and a Network has no field for are left out.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace

from glimta.core import bounds, elements as information_elements
from glimta.core.models.frequency import BAND_5, BAND_6
from glimta.core.models.network import (
    BSS_LOAD_FIELDS,
    MLD_FIELDS,
    OPTIONAL_SECURITY_FIELDS,
    ElementList,
    Network,
)
from glimta.core.models.vocabulary import IE_EHT, NO_RSN, SECURITY_OPEN
from glimta.core.scanner import suites
from glimta.core.scanner.ssid import ssid_of

#: Why a heard BSS is no Network, a closed list.
REFUSALS = ("bssid_malformed", "bssid_zero")

_BSSID = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
_ZERO_BSSID = "00:00:00:00:00:00"
#: Element ids; an extension element is keyed as (255, extension id).
_SSID, _BSS_LOAD, _RM_CAPABILITIES, _EXTENDED_CAPABILITIES, _VHT_OPERATION = 0, 11, 70, 127, 192
_EHT_OPERATION = (255, 106)

#: The first source of a band's width, on the bands that have a second one:
#: what a later source says holds only where this one was heard.
_FIRST_WIDTH_SOURCE = {BAND_5: _VHT_OPERATION, BAND_6: _EHT_OPERATION}

#: The fields nothing but an element gives, in the order a record lists them.
ELEMENT_FIELDS = (*MLD_FIELDS, *OPTIONAL_SECURITY_FIELDS, *BSS_LOAD_FIELDS)


@dataclass(frozen=True)
class Refusal:
    """The answer for what is no BSS."""

    #: One of REFUSALS; never carries the refused value.
    reason: str

    def __post_init__(self) -> None:
        if self.reason not in REFUSALS:
            raise ValueError("not a reason of REFUSALS")


@dataclass(frozen=True)
class Claims:
    """What a scan as a whole shows about its fields, by name."""

    #: One tuple per network, in the networks' order: Network.not_applicable.
    not_applicable: tuple[tuple[str, ...], ...]
    #: ScanResult.not_available.
    not_available: tuple[str, ...]


def claims_of(networks: Sequence[Network]) -> Claims:
    """The fields that do not apply to each network of one scan, and those
    that could not be collected in it.

    A claim is made only where the record itself shows it:

    - ``center_freq2_mhz`` does not apply to a BSS whose width is known and
      is not 80+80;
    - ``mld_address`` and ``mlo_link_id`` do not apply to a BSS whose whole
      element list has no Basic Multi-Link element, in a scan where another
      BSS's address was read from one: the card and its driver hand the
      element on;
    - the fields nothing but an element gives could not be collected in a
      scan where no BSS came with any element.

    A network that knows of no element list (Network.elements None: iw's
    text, a file) is given no claim, and a scan of such networks none.
    """
    multi_link_heard = any("mld_address" in network.mld_keys for network in networks)

    def not_applicable(network: Network) -> tuple[str, ...]:
        heard = network.elements
        if heard is None:
            return ()
        names: tuple[str, ...] = ()
        if network.width_mhz is not None and network.center_freq2_mhz is None:
            names += ("center_freq2_mhz",)
        if multi_link_heard and heard.whole and not heard.multi_link:
            names += MLD_FIELDS
        return names

    nothing_came = bool(networks) and all(
        network.elements is not None and not network.elements.received for network in networks)
    return Claims(tuple(not_applicable(network) for network in networks), ELEMENT_FIELDS if nothing_came else ())


def network_of_heard(
    *,
    bssid: str,
    freq_mhz: int | None,
    capability: int | None,
    elements: bytes,
    signal_dbm: float | int | None = None,
    last_seen_boottime_s: float | None = None,
    age_s: float | None = None,
    associated: bool | None = None,
) -> Network | Refusal:
    """One heard BSS as a Network, whatever platform heard it.

    None means "the platform did not say" for every argument that takes it;
    empty `elements` means that no element was received. Without elements, and
    with a list that lacks the SSID or the Supported Rates element - the mark
    of one that was cut -, a value is given where an element in the list
    gives it, and what would rest on an element being absent is unknown: no
    "no_rsn", no empty list, no False, no older generation. A number outside its
    range (glimta.core.bounds; 16 bits for `capability`) is unknown, never
    clamped. No unit is converted and no number is rounded or cast here: the
    caller hands over MHz, dBm and seconds, and the record holds them as
    given.

    The answer is a Refusal only when the BSSID is not one - six octets in
    hexadecimal joined by colons, in either letter case, not all zero:
    everything else that is missing or unusable leaves its field unknown.

    Left to the caller, because one BSS cannot answer it: the vendor (decided
    over the whole scan; None and "unknown" here), the not-applicable and
    not-available lists (claims_of), and the moment the scan was read. Nothing here asks
    the system, reads a clock or knows a card.

    A wrong Python type is the caller's mistake and raises TypeError.
    """
    _check_types(bssid, freq_mhz, capability, elements, signal_dbm, last_seen_boottime_s, age_s, associated)
    bssid = bssid.lower()
    if _BSSID.fullmatch(bssid) is None:
        return Refusal("bssid_malformed")
    if bssid == _ZERO_BSSID:
        return Refusal("bssid_zero")

    octets = bytes(elements)
    found = information_elements.parse(octets, bounds.frequency_mhz(freq_mhz), bounds.two_octets(capability))
    sent, ends_clean = _first_bodies(octets)
    ssid, hidden = ssid_of(sent.get(_SSID))
    encrypted, security = found.encrypted, found.security
    if encrypted is None and found.complete_ie_list:
        # No capability field, no RSN and no WPA element: the iw text path
        # sees no Privacy word there and says open.
        encrypted, security = False, SECURITY_OPEN
    network = Network(
        bssid=bssid,
        ssid=ssid,
        hidden=hidden,
        ssid_hex=found.ssid_hex,
        freq_mhz=found.freq_mhz,
        band=found.band,
        channel=bounds.octet(found.channel),
        channel_source=found.channel_source,
        width_mhz=bounds.channel_width_mhz(found.width_mhz),
        center_freq_mhz=bounds.frequency_mhz(found.center_freq_mhz),
        center_freq2_mhz=bounds.frequency_mhz(found.center_freq2_mhz),
        center_source=found.center_source,
        signal_dbm=bounds.signal_dbm(signal_dbm),
        last_seen_boottime_s=bounds.seconds(last_seen_boottime_s),
        age_s=bounds.seconds(age_s),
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
        associated=associated,
        station_count=bounds.two_octets(found.station_count),
        channel_utilisation=bounds.octet(found.channel_utilisation),
        mld_address=found.mld_address,
        mlo_link_id=found.mlo_link_id,
        # A link id that could not be read is null beside the address that
        # was; an element whose address could not be read leaves no key.
        mld_keys=() if found.mld_address is None else MLD_FIELDS,
        elements=ElementList(received=bool(sent), whole=found.complete_ie_list,
                             multi_link=found.has_basic_multi_link,
                             no_name=bool(sent) and ends_clean and _SSID not in sent),
    )
    return network if found.complete_ie_list else _without_absences(network, sent)


def _without_absences(network: Network, sent: dict) -> Network:
    """The network of a list that is not whole, `sent` its elements: every
    value that rests on an element being absent is unknown.

    The security label and `encrypted` need nothing here: they come from an
    RSN or WPA element that was heard, or from the Privacy bit alone. So does
    a hidden name, which is an element that was heard."""
    unknown: dict = {}
    if network.mfp == NO_RSN:
        unknown |= dict.fromkeys(("mfp", "group_cipher", "pairwise_ciphers", "akm_suites", "ft"))
    if not network.wps:
        unknown["wps"] = None
    if _RM_CAPABILITIES not in sent:
        unknown["rm_neighbor_report"] = None
    if _EXTENDED_CAPABILITIES not in sent:
        unknown["bss_transition"] = None
    if _BSS_LOAD not in sent:
        unknown["unsaid"] = BSS_LOAD_FIELDS
    if network.generation_basis["ie"] != IE_EHT:
        # An older generation is one whose newer elements are absent.
        unknown |= {"generation": None, "generation_basis": {"ie": None, "ignored": None}}
    if network.band in _FIRST_WIDTH_SOURCE and _FIRST_WIDTH_SOURCE[network.band] not in sent:
        unknown |= dict.fromkeys(("width_mhz", "center_freq_mhz", "center_freq2_mhz", "center_source"))
    return replace(network, **unknown)


def _check_types(bssid, freq_mhz, capability, elements, signal_dbm, last_seen_boottime_s, age_s, associated) -> None:
    """TypeError for a wrong Python type. Asked before the bounds, which
    answer None for one, as for a number out of range."""
    if not isinstance(bssid, str):
        raise TypeError("bssid must be a str")
    if not isinstance(elements, (bytes, bytearray, memoryview)):
        raise TypeError("elements must be bytes")
    if associated is not None and not isinstance(associated, bool):
        raise TypeError("associated must be a bool or None")
    for name, value, kinds in (
        ("freq_mhz", freq_mhz, int),
        ("capability", capability, int),
        ("signal_dbm", signal_dbm, (int, float)),
        ("last_seen_boottime_s", last_seen_boottime_s, (int, float)),
        ("age_s", age_s, (int, float)),
    ):
        if value is not None and (isinstance(value, bool) or not isinstance(value, kinds)):
            raise TypeError(f"{name} must be {'an int' if kinds is int else 'a number'} or None")


def _suite(name: str, table: dict) -> str:
    """The name records use for a suite: a raw selector ("50-6F-9A:2")
    through the suite table, any other name as it is."""
    oui, colon, number = name.partition(":")
    return suites.from_selector(oui, int(number), table) if colon else name


def _first_bodies(blob: bytes) -> tuple[dict, bool]:
    """The body of the first element of each kind, up to the first one that
    runs past the end, and whether there was none that does. Walked here
    because elements.parse says what the elements give and not which of them
    were there, and gives the name decoded where a scan shows it by the rule
    for its octets (glimta.core.scanner.ssid)."""
    bodies: dict = {}
    at = 0
    while at + 2 <= len(blob) and at + 2 + blob[at + 1] <= len(blob):
        kind, body = blob[at], blob[at + 2:at + 2 + blob[at + 1]]
        bodies.setdefault((kind, body[0]) if kind == 255 and body else kind, body)
        at += 2 + len(body)
    return bodies, at == len(blob)
