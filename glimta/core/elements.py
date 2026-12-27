"""The fields of a network record from the raw information elements of a
beacon or a probe response.

parse(blob, freq_mhz, capability) reads the element bytes as the access
point sent them, with the primary frequency in MHz and the Capability
Information field as an int (either may be None), and gives the record
fields by the rules of the shared export contract:

- The walk: each element is an id, a length and a body; id 255 is an
  extension, whose first body octet is the extension id. An element whose
  length runs past the end of the blob ends the walk, and what was read
  before it stays. Unknown elements are skipped. DS Parameter Set (1 octet),
  HT Capabilities (26), HT Operation (22) and BSS Load (5) with any other
  length are unusable: their fields read as missing, while their presence
  still counts for the generation.
- The list is complete when it holds an SSID element (a zero-length one
  counts) and Supported Rates. complete_ie_list says so and nothing else
  does: every rule below is applied to the letter on an incomplete list as
  on a complete one, absent elements included, and what a writer of records
  makes of an incomplete list is the writer's business, not this module's.
- SSID: zero length or all octets zero is hidden; valid UTF-8 is the text;
  any other octets give ssid_hex, the lower-case hex; an absent element or
  one longer than 32 octets gives nothing. No other encoding is tried.
- Band from the frequency alone. Channel from the first source that gives
  a number: DS Parameter Set, then the HT Operation primary channel, then
  the frequency. The sources are not cross-checked.
- Generation by element presence only, capabilities or operation: EHT,
  then HE, then VHT on 5 or 6 GHz, then HT; VHT on 2.4 GHz or on an unknown
  band is ignored, and says so in the basis.
- Width and centre, the width the access point operates on: EHT Operation
  and HE 6 GHz Operation Information on 6 GHz, VHT Operation on 5 GHz, HT
  Operation on 2.4 and 5 GHz, in that order. An element that is absent, not
  a source in the band, or without its optional sub-field passes to the
  next one; an element present but unusable gives no width, no centre and
  no source, and nothing after it is read. VHT width code 0 hands over to
  HT Operation. No operation element: no width (there is no 20 MHz
  default).
- Security: the label from the RSN element's AKM suites, the WPA vendor
  element and the Privacy bit; ciphers and management frame protection
  never change it. A field the RSN element leaves out, or a count that runs
  past its end, takes the standard default from that field on. Suite names
  are the contract's lists (AKM_NAMES, CIPHER_NAMES); any other selector is
  written raw, "00-0F-AC:<n>" or "<OUI, upper case, dashes>:<n>".
- BSS Load gives the station count and the raw channel utilisation; the
  Basic Multi-Link element gives the MLD address and the link id.

The Privacy bit of an unknown Capability Information (capability None) is
not taken as clear: without an RSN or WPA element the label and "encrypted"
are then None.

Four values are kept apart from the record fields (KEPT_APART), for the
code that calls this module and for no record: whether the list holds a
TIM element (a record with one came from a beacon), the access point's
spatial stream count per PHY kind, the width limit a rate resolver
should use (the operating width, with 80+80 counted as 160), and whether the
list holds a Basic Multi-Link element, which tells a field of it that could
not be read from an element that is not there.

Pure: standard library only, nothing from the rest of the package; no file,
process, environment, log or network.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

#: The OUI of the IEEE suite selectors, as suite names write it.
IEEE_OUI = "00-0F-AC"

#: AKM suite names by IEEE selector number - the contract's list. Any other
#: selector is written raw.
AKM_NAMES = {
    1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256", 7: "TDLS",
    8: "SAE", 9: "FT-SAE", 10: "APPEERKEY", 11: "802.1X-SUITE-B", 12: "802.1X-SUITE-B-192",
    13: "FT-802.1X-SHA384", 14: "FILS-SHA256", 15: "FILS-SHA384", 16: "FT-FILS-SHA256", 17: "FT-FILS-SHA384",
    18: "OWE", 19: "FT-PSK-SHA384", 20: "PSK-SHA384", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY",
}

#: Cipher suite names by IEEE selector number - the contract's list. Any
#: other selector is written raw.
CIPHER_NAMES = {
    1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104", 6: "BIP-CMAC-128", 8: "GCMP-128", 9: "GCMP-256",
    10: "CCMP-256", 11: "BIP-GMAC-128", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256",
}

SAE_AKMS = frozenset({"SAE", "FT-SAE", "SAE-EXT-KEY", "FT-SAE-EXT-KEY"})
PSK_AKMS = frozenset({"PSK", "FT-PSK", "PSK-SHA256", "PSK-SHA384", "FT-PSK-SHA384"})

#: What an RSN element that leaves a field out means.
DEFAULT_AKMS = ("802.1X",)
DEFAULT_PAIRWISE = ("CCMP-128",)
DEFAULT_GROUP = "CCMP-128"

#: The record fields of the result, in record order.
RECORD_FIELDS = (
    "ssid", "ssid_hex", "hidden", "freq_mhz", "band", "channel", "channel_source", "width_mhz",
    "center_freq_mhz", "center_freq2_mhz", "center_source", "encrypted", "security", "mfp", "group_cipher",
    "pairwise_ciphers", "akm_suites", "wps", "rm_neighbor_report", "bss_transition", "ft", "generation",
    "generation_basis", "station_count", "channel_utilisation", "mld_address", "mlo_link_id", "complete_ie_list",
)

#: The values of the result that are not record fields.
KEPT_APART = ("has_tim", "ap_streams", "rate_width_mhz", "has_basic_multi_link")

# Element ids. An extension element is keyed as (255, extension id).
_SSID, _RATES, _DS, _TIM, _BSS_LOAD, _RSN, _EXT_RATES = 0, 1, 3, 5, 11, 48, 50
_HT_CAP, _HT_OP, _RM, _EXT_CAP, _VHT_CAP, _VHT_OP, _VENDOR = 45, 61, 70, 127, 191, 192, 221
_HE_CAP, _HE_OP, _EHT_OP, _MULTI_LINK, _EHT_CAP = (255, 35), (255, 36), (255, 106), (255, 107), (255, 108)

# Elements of a fixed length; another length makes them unusable.
_FIXED_LENGTH = {_DS: 1, _HT_CAP: 26, _HT_OP: 22, _BSS_LOAD: 5}

_WFA_MS_OUI = b"\x00\x50\xf2"   # the WPA (type 1) and WPS (type 4) vendor elements
_PRIVACY = 0x0010


@dataclass(frozen=True)
class StreamCounts:
    """The access point's spatial stream count per PHY kind, None where the
    capabilities element is absent, too short to hold its stream map, or
    names no stream."""

    ht: int | None = None
    vht: int | None = None
    he: int | None = None
    eht: int | None = None


@dataclass(frozen=True)
class ParsedElements:
    """What parse() gives. RECORD_FIELDS are the record fields; record()
    gives them as a record holds them. KEPT_APART are not record fields."""

    ssid: str | None
    ssid_hex: str | None
    hidden: bool
    freq_mhz: int | None
    band: str | None
    channel: int | None
    channel_source: str | None
    width_mhz: int | None
    center_freq_mhz: int | None
    center_freq2_mhz: int | None
    center_source: str | None
    encrypted: bool | None
    security: str | None
    mfp: str
    group_cipher: str
    pairwise_ciphers: tuple[str, ...]
    akm_suites: tuple[str, ...]
    wps: bool
    rm_neighbor_report: bool
    bss_transition: bool
    ft: bool
    generation: int | None
    generation_basis: Mapping[str, str | None]
    station_count: int | None
    channel_utilisation: int | None
    mld_address: str | None
    mlo_link_id: int | None
    complete_ie_list: bool
    has_tim: bool
    ap_streams: StreamCounts
    rate_width_mhz: int | None
    has_basic_multi_link: bool

    def record(self) -> dict:
        """The record fields, in record order, as a record holds them: lists
        as lists, the generation basis as a dict."""
        out = {}
        for name in RECORD_FIELDS:
            value = getattr(self, name)
            if isinstance(value, tuple):
                value = list(value)
            elif isinstance(value, Mapping):
                value = dict(value)
            out[name] = value
        return out


def parse(blob: bytes, freq_mhz: int | None, capability: int | None) -> ParsedElements:
    """The record fields of one access point from its information elements.
    `blob` is the element bytes, `freq_mhz` the primary frequency in MHz,
    `capability` the Capability Information field; either of the last two
    may be None."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise TypeError("blob must be bytes")
    for name, value in (("freq_mhz", freq_mhz), ("capability", capability)):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise TypeError(f"{name} must be an int or None")
    if capability is not None and not 0 <= capability <= 0xFFFF:
        raise ValueError("capability is a 16-bit field")
    elements = _walk(bytes(blob))
    present = {key for key, _body in elements}
    band = _band(freq_mhz)
    ssid, ssid_hex, hidden = _ssid(elements)
    channel, channel_source = _channel(elements, freq_mhz)
    generation, generation_ie, generation_ignored = _generation(present, band)
    width, centre, centre2, centre_source = _width(elements, band, freq_mhz)
    security = _security(elements, capability)
    station_count = channel_utilisation = None
    bss_load = _usable(elements, _BSS_LOAD)
    if bss_load is not None:
        station_count = int.from_bytes(bss_load[0:2], "little")
        channel_utilisation = bss_load[2]
    has_basic_multi_link, mld_address, link_id = _multi_link(elements)
    rate_width = 160 if width == 80 and centre2 is not None else width
    return ParsedElements(
        ssid=ssid, ssid_hex=ssid_hex, hidden=hidden, freq_mhz=freq_mhz, band=band, channel=channel,
        channel_source=channel_source, width_mhz=width, center_freq_mhz=centre, center_freq2_mhz=centre2,
        center_source=centre_source, **security, generation=generation,
        generation_basis=MappingProxyType({"ie": generation_ie, "ignored": generation_ignored}),
        station_count=station_count, channel_utilisation=channel_utilisation, mld_address=mld_address,
        mlo_link_id=link_id,
        complete_ie_list=bool(elements) and _SSID in present and _RATES in present,
        has_tim=_TIM in present, ap_streams=_streams(elements), rate_width_mhz=rate_width,
        has_basic_multi_link=has_basic_multi_link,
    )


# --- the walk -------------------------------------------------------------------

def _walk(blob: bytes) -> list[tuple]:
    """(key, body) of every element up to the first one that runs past the
    end. The key is the id, or (255, extension id) for an extension element
    with a body."""
    out = []
    pos = 0
    while pos + 2 <= len(blob):
        eid, length = blob[pos], blob[pos + 1]
        end = pos + 2 + length
        if end > len(blob):
            break
        body = blob[pos + 2:end]
        out.append(((eid, body[0]), body[1:]) if eid == 255 and body else (eid, body))
        pos = end
    return out


def _first(elements: list[tuple], key) -> bytes | None:
    """The body of the first element with this key, or None."""
    return next((body for k, body in elements if k == key), None)


def _usable(elements: list[tuple], key) -> bytes | None:
    """The body of the first element with this key, or None when it is
    absent or a fixed-length element of another length."""
    body = _first(elements, key)
    if body is None or (key in _FIXED_LENGTH and len(body) != _FIXED_LENGTH[key]):
        return None
    return body


# --- SSID, band, channel, generation ----------------------------------------------

def _ssid(elements: list[tuple]) -> tuple[str | None, str | None, bool]:
    body = _first(elements, _SSID)
    if body is None or len(body) > 32:
        return None, None, False
    if not body.strip(b"\x00"):
        return None, None, True
    try:
        return body.decode("utf-8", errors="strict"), None, False
    except UnicodeDecodeError:
        return None, body.hex(), False


def _band(freq: int | None) -> str | None:
    if freq is None:
        return None
    if 2401 <= freq <= 2495:
        return "2.4"
    if 5150 <= freq <= 5924:
        return "5"
    if 5925 <= freq <= 7125:
        return "6"
    return None


def _channel_of(freq: int | None) -> int | None:
    band = _band(freq)
    if band == "2.4":
        if freq == 2484:
            return 14
        if 2412 <= freq <= 2472 and (freq - 2412) % 5 == 0:
            return (freq - 2407) // 5
    elif band == "5":
        if (freq - 5000) % 5 == 0:
            return (freq - 5000) // 5
    elif band == "6":
        if freq == 5935:
            return 2
        if 5955 <= freq <= 7115 and (freq - 5955) % 5 == 0:
            return (freq - 5950) // 5
    return None


def _channel(elements: list[tuple], freq: int | None) -> tuple[int | None, str | None]:
    ds = _usable(elements, _DS)
    if ds is not None:
        return ds[0], "ds"
    ht = _usable(elements, _HT_OP)
    if ht is not None:
        return ht[0], "ht"
    channel = _channel_of(freq)
    return (channel, "freq") if channel is not None else (None, None)


def _generation(present: set, band: str | None) -> tuple[int | None, str | None, str | None]:
    ht = _HT_CAP in present or _HT_OP in present
    vht = _VHT_CAP in present or _VHT_OP in present
    if _EHT_CAP in present or _EHT_OP in present:
        return 7, "eht", None
    if _HE_CAP in present or _HE_OP in present:
        return 6, "he", None
    if vht:
        if band in ("5", "6"):
            return 5, "vht", None
        ignored = "vht-on-2.4" if band == "2.4" else "vht-band-unknown"
        return (4, "ht", ignored) if ht else (None, None, ignored)
    if ht:
        return 4, "ht", None
    if _RATES in present or _EXT_RATES in present:
        return None, "legacy-rates", None
    return None, "no-generation-ie", None


# --- width and centre --------------------------------------------------------------

_NO_WIDTH = (None, None, None, None)
_UNUSABLE = "unusable"
_SEE_HT = "see-ht"


def _segment_centre(band: str, index: int) -> int:
    if band == "6":
        return 5935 if index == 2 else 5950 + 5 * index
    return 5000 + 5 * index


def _paired(band: str, first: int, second: int, source: str):
    """Two segments: difference 8 is 160 MHz centred on the second (the 160
    block); more than 16 is 80+80; anything else is unusable."""
    difference = abs(second - first)
    if difference == 8:
        return 160, _segment_centre(band, second), None, source
    if difference > 16:
        return 80, _segment_centre(band, first), _segment_centre(band, second), source
    return _UNUSABLE


def _vht_width(body: bytes, band: str):
    if len(body) < 5:
        return _UNUSABLE
    code, first, second = body[0], body[1], body[2]
    if code == 0:
        return _SEE_HT
    if code > 3 or first == 0:
        return _UNUSABLE
    if code == 1:
        if second == 0:
            return 80, _segment_centre(band, first), None, "vht"
        return _paired(band, first, second, "vht")
    if code == 2:
        return 160, _segment_centre(band, first), None, "vht"
    if second == 0:
        return _UNUSABLE
    return 80, _segment_centre(band, first), _segment_centre(band, second), "vht"


def _he_6ghz_width(body: bytes, band: str):
    if len(body) < 6:
        return _UNUSABLE
    params = int.from_bytes(body[0:3], "little")
    if not params & (1 << 17):
        return None
    pos = 6 + (3 if params & (1 << 14) else 0) + (1 if params & (1 << 15) else 0)
    if len(body) < pos + 5:
        return _UNUSABLE
    code, first, second = body[pos + 1] & 3, body[pos + 2], body[pos + 3]
    if first == 0:
        return _UNUSABLE
    if code < 3:
        return (20, 40, 80)[code], _segment_centre(band, first), None, "he-6ghz"
    if second == 0:
        return _UNUSABLE
    return _paired(band, first, second, "he-6ghz-inferred")


def _eht_width(body: bytes, band: str):
    if len(body) < 5:
        return _UNUSABLE
    if not body[0] & 1:
        return None
    if len(body) < 8 + (2 if body[0] & 2 else 0):
        return _UNUSABLE
    width = {0: 20, 1: 40, 2: 80, 3: 160, 4: 320}.get(body[5] & 7)
    first, second = body[6], body[7]
    if width is None or first == 0:
        return _UNUSABLE
    if width >= 160:
        if second == 0:
            return _UNUSABLE
        return width, _segment_centre(band, second), None, "eht-6ghz"
    return width, _segment_centre(band, first), None, "eht-6ghz"


def _ht_width(body: bytes, freq: int | None):
    if len(body) != _FIXED_LENGTH[_HT_OP]:
        return _UNUSABLE
    offset, any_width = body[1] & 3, body[1] & 4
    if offset == 2 or (offset and not any_width):
        return _UNUSABLE
    if freq is None:
        return _NO_WIDTH
    if offset == 0:
        return 20, freq, None, "primary"
    return 40, freq + (10 if offset == 1 else -10), None, "ht"


def _width(elements: list[tuple], band: str | None, freq: int | None):
    """(width, centre, centre2, centre source)."""
    sources = {"6": ((_EHT_OP, _eht_width), (_HE_OP, _he_6ghz_width)),
               "5": ((_VHT_OP, _vht_width), (_HT_OP, None)),
               "2.4": ((_HT_OP, None),)}.get(band, ())
    for key, read in sources:
        body = _first(elements, key)
        if body is None:
            continue
        found = _ht_width(body, freq) if read is None else read(body, band)
        if found is None:
            continue
        if found == _SEE_HT:
            body = _first(elements, _HT_OP)
            found = _NO_WIDTH if body is None else _ht_width(body, freq)
        return _NO_WIDTH if found == _UNUSABLE else found
    return _NO_WIDTH


# --- security --------------------------------------------------------------------

def _suite(octets: bytes, names: dict) -> str:
    oui = "-".join(f"{b:02X}" for b in octets[:3])
    if oui == IEEE_OUI and octets[3] in names:
        return names[octets[3]]
    return f"{oui}:{octets[3]}"


def _rsn(body: bytes) -> tuple[str, tuple, tuple, int]:
    """(group, pairwise, akms, capabilities); a field left out, cut, or after
    a count that runs past the end takes the default."""
    group, pairwise, akms, caps = DEFAULT_GROUP, DEFAULT_PAIRWISE, DEFAULT_AKMS, 0
    if len(body) < 2 + 4:
        return group, pairwise, akms, caps
    group = _suite(body[2:6], CIPHER_NAMES)
    pos = 6
    lists = []
    for names in (CIPHER_NAMES, AKM_NAMES):
        if len(body) < pos + 2:
            break
        count = int.from_bytes(body[pos:pos + 2], "little")
        if len(body) < pos + 2 + 4 * count:
            break
        lists.append(tuple(_suite(body[pos + 2 + 4 * i:pos + 6 + 4 * i], names) for i in range(count)))
        pos += 2 + 4 * count
    if lists:
        pairwise = lists[0]
    if len(lists) == 2:
        akms = lists[1]
        if len(body) >= pos + 2:
            caps = int.from_bytes(body[pos:pos + 2], "little")
    return group, pairwise, akms, caps


def _rsn_label(akms: tuple) -> str | None:
    sae = any(a in SAE_AKMS for a in akms)
    psk = any(a in PSK_AKMS for a in akms)
    if sae and psk:
        return "WPA2/WPA3"
    if sae:
        return "WPA3"
    if "OWE" in akms:
        return "OWE"
    if any("802.1X" in a for a in akms):
        return "WPA2-Enterprise"
    if psk:
        return "WPA2"
    return None


def _bit(body: bytes | None, n: int) -> bool:
    """Bit n of an element body; absent, or beyond its length, is 0."""
    return body is not None and n // 8 < len(body) and bool(body[n // 8] >> (n % 8) & 1)


def _security(elements: list[tuple], capability: int | None) -> dict:
    vendor = {body[3] for k, body in elements if k == _VENDOR and len(body) >= 4 and body[:3] == _WFA_MS_OUI}
    wpa = 1 in vendor
    rsn = _first(elements, _RSN)
    privacy = None if capability is None else bool(capability & _PRIVACY)
    if rsn is not None:
        group, pairwise, akms, caps = _rsn(rsn)
        mfp = "required" if caps & 0x40 else "capable" if caps & 0x80 else "none"
        label = _rsn_label(akms)
        security = "WPA/" + label if wpa and label is not None else label
    else:
        group, pairwise, akms, mfp = "no_rsn", (), (), "no_rsn"
        security = "WPA" if wpa else None if privacy is None or privacy else "Open"
    return {
        "encrypted": True if rsn is not None or wpa else privacy,
        "security": security, "mfp": mfp, "group_cipher": group, "pairwise_ciphers": pairwise,
        "akm_suites": akms, "wps": 4 in vendor, "rm_neighbor_report": _bit(_first(elements, _RM), 1),
        "bss_transition": _bit(_first(elements, _EXT_CAP), 19), "ft": any(a.startswith("FT-") for a in akms),
    }


# --- Multi-Link --------------------------------------------------------------------

def _multi_link(elements: list[tuple]) -> tuple[bool, str | None, int | None]:
    """(True, MLD address, link id) of the first Basic Multi-Link element,
    (False, None, None) when there is none. A field
    is read when all its octets lie inside the Common Info length and inside
    the element as received; otherwise it is None. A longer Common Info,
    other presence bits and a Fragment element right after (nothing is
    reassembled) take no field away."""
    for key, body in elements:
        if key != _MULTI_LINK or len(body) < 2 or body[0] & 7 != 0:
            continue
        # The Common Info octets that are there: its length octet, which
        # counts itself, the address, then the optional fields in the order
        # of the presence bits, Link ID Info (the lowest bit) first.
        info = body[2:2 + body[2]] if len(body) > 2 else b""
        address = info[1:7].hex(":") if len(info) >= 7 else None
        link = info[7] & 0x0F if body[0] & 0x10 and len(info) >= 8 else None
        return True, address, None if link == 15 else link
    return False, None, None


# --- stream counts (kept apart) -------------------------------------------------------

def _nss(stream_map: int) -> int:
    """The highest stream number a 2-bit-per-stream MCS map supports (3 =
    not supported); 0 when none is."""
    return max((i + 1 for i in range(8) if stream_map >> (2 * i) & 3 != 3), default=0)


def _streams(elements: list[tuple]) -> StreamCounts:
    counts = {}
    ht = _usable(elements, _HT_CAP)
    if ht is not None:
        counts["ht"] = max((i + 1 for i in range(4) if ht[3 + i]), default=0)
    vht = _first(elements, _VHT_CAP)
    if vht is not None and len(vht) >= 12:
        counts["vht"] = max(_nss(int.from_bytes(vht[4:6], "little")), _nss(int.from_bytes(vht[8:10], "little")))
    he = _first(elements, _HE_CAP)
    if he is not None and len(he) >= 21:
        counts["he"] = max(_nss(int.from_bytes(he[17:19], "little")), _nss(int.from_bytes(he[19:21], "little")))
    eht = _first(elements, _EHT_CAP)
    if eht is not None and len(eht) >= 14:
        # An access point always sends the map for 80 MHz and below (three
        # octets of receive and transmit stream counts, a nibble each); the
        # four-octet 20 MHz-only map is a non-AP station's.
        counts["eht"] = max(max(octet & 0x0F, octet >> 4) for octet in eht[11:14])
    return StreamCounts(**{kind: n or None for kind, n in counts.items()})
