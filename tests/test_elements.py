"""glimta.core.elements: the record fields from raw information elements.

What is held here:
- the rules, one synthetic row at a time: the walk, the complete list, the
  SSID, band and channel, generation, width and centre, the security label
  and block, the suite names, BSS Load and the Multi-Link element; each row
  carries the fields of its rule written by hand;
- the values kept apart from the record: TIM, stream counts, the rate width;
- the ties to today's code, by tests and not by imports: band and channel
  against the frequency helpers, generation against the scanner's inference,
  the label against the iw text path over a grid of inputs, and the suite
  names against the scanner's tables;
- the shared label vectors (tests/vectors/security-label-vectors-v1.json),
  read as they are, through this module and through the iw text path;
- the vector file tests/vectors/ie-parser-vectors-v2.json: it is rebuilt
  here from the rows and must equal the file on disk byte for byte, and
  every identity in it comes from the closed made-up sets below;
- the module stands alone: it imports nothing from the package.

After a deliberate change, the vector file is written out again by running
this file as a script from the repository root: python tests/test_elements.py
"""

from __future__ import annotations

import ast
import dataclasses
import itertools
import json
import re
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from glimta.core import elements
from glimta.core.elements import (
    AKM_NAMES,
    CIPHER_NAMES,
    KEPT_APART,
    RECORD_FIELDS,
    ParsedElements,
    StreamCounts,
    parse,
)
from glimta.core.models.frequency import band_for_freq, channel_for_freq
from glimta.core.scanner import suites
from glimta.core.scanner.generation import infer_generation
from glimta.core.scanner.iw_parser import parse_scan

ROOT = Path(__file__).resolve().parents[1]
GLIMTA = ROOT / "glimta"
MODULE = GLIMTA / "core" / "elements.py"
MODULE_NAME = "glimta.core.elements"
VECTORS = ROOT / "tests" / "vectors"
VECTOR_FILE = VECTORS / "ie-parser-vectors-v2.json"
LABEL_FILE = VECTORS / "security-label-vectors-v1.json"


# --- the closed set of made-up identities ------------------------------------------
#
# Every name, address, country, WPS value and vendor body a row carries comes
# from here; test_every_identity_in_the_file_is_made_up holds the file to it.

#: Network names: made up, including the octets of the not-UTF-8, the
#: control-character and the over-long cases. The hidden forms are zero.
NAMES = (
    b"example", b"Quiet Orchard", "Ünïcode Example".encode(), b"ctl\x1bname", b"nul\x00inside",
    b"\xff\xfebad", b"x" * 32, b"y" * 33, b"mesh-example",
)
#: Locally administered unicast addresses, made up.
ADDRESSES = tuple(bytes([0x02, 0, 0, 0, 0, n]) for n in range(1, 17))
#: A country code that is no country's.
COUNTRIES = (b"XX",)
#: WPS attribute values, made up, by attribute type.
WPS_VALUES = {
    0x1011: (b"Example Device",), 0x1021: (b"Example Maker",), 0x1023: (b"Model Example",),
    0x1024: (b"0000",), 0x1042: (b"0000-0000",), 0x1047: (bytes(15) + b"\x01",),
}
#: Short SSIDs: computed from the made-up names, or zero.
SHORT_SSIDS = {zlib.crc32(name) for name in NAMES} | {0}
#: What may follow the last element the walk reads.
TAILS = (b"", b"\x03", bytes([3, 5, 1]),
         # the header of an element whose length runs past the end, with what is left of its body
         bytes([45, 26]) + bytes(10), bytes([48, 20, 1, 0, 0, 0x0F]), bytes([0, 7]), bytes([1, 8, 0x82, 0x84]),
         bytes([255, 10, 35]) + bytes(3))


def _text(address: bytes) -> str:
    return ":".join(f"{b:02x}" for b in address)


# --- element builders -------------------------------------------------------------

def E(eid: int, body: bytes = b"") -> bytes:
    assert len(body) <= 255
    return bytes([eid, len(body)]) + bytes(body)


def X(ext: int, body: bytes = b"") -> bytes:
    return E(255, bytes([ext]) + bytes(body))


IEEE = b"\x00\x0f\xac"
WFA = b"\x50\x6f\x9a"
MS = b"\x00\x50\xf2"


def S(n: int, oui: bytes = IEEE) -> bytes:
    return oui + bytes([n])


def ssid(name: bytes = NAMES[0]) -> bytes:
    return E(0, name)


RATES = E(1, b"\x82\x84\x8b\x96\x0c\x12\x18\x24")
BASE = ssid() + RATES
TIM = E(5, b"\x00\x01\x00\x00")
FREQ_24, FREQ_5, FREQ_6 = 2437, 5180, 5975
ESS, PRIVACY = 0x0001, 0x0011


def ht_cap(nss: int = 2, length: int = 26) -> bytes:
    b = bytearray(26)
    for i in range(nss):
        b[3 + i] = 0xFF
    return E(45, bytes(b[:length]) if length <= 26 else bytes(b) + bytes(length - 26))


def ht_op(primary: int = 6, offset: int = 0, any_width: bool = False, length: int = 22) -> bytes:
    b = bytes([primary, offset | (4 if any_width else 0)]) + bytes(20)
    return E(61, b[:length] if length <= 22 else b + bytes(length - 22))


def _map(nss: int) -> bytes:
    m = 0
    for i in range(8):
        m |= (0 if i < nss else 3) << (2 * i)
    return m.to_bytes(2, "little")


def vht_cap(nss: int = 2) -> bytes:
    return E(191, bytes(4) + _map(nss) + bytes(2) + _map(nss) + bytes(2))


def vht_op(code: int, first: int, second: int, length: int = 5) -> bytes:
    return E(192, bytes([code, first, second, 0xFC, 0xFF])[:length])


def he_cap(nss: int = 2, width_set: int = 0x06) -> bytes:
    return X(35, bytes(6) + bytes([width_set << 1]) + bytes(10) + _map(nss) + _map(nss))


def he_op(info6=None, vht_info: bool = False, cohosted: bool = False, cut=None) -> bytes:
    params = (1 << 14 if vht_info else 0) | (1 << 15 if cohosted else 0) | (1 << 17 if info6 is not None else 0)
    b = params.to_bytes(3, "little") + b"\x01" + b"\xfc\xff"
    if vht_info:
        b += b"\x00\x00\x00"
    if cohosted:
        b += b"\x00"
    if info6 is not None:
        b += bytes(info6)
    return X(36, b[:cut] if cut is not None else b)


def he6(primary: int, code: int, first: int, second: int) -> list[int]:
    return [primary, code, first, second, 0x06]


def eht_op(info=None, bitmap: bool = False, with_bitmap: bool = True, cut=None) -> bytes:
    b = bytes([(1 if info is not None else 0) | (2 if bitmap else 0)]) + b"\x22\x22\x22\x22"
    if info is not None:
        b += bytes(info)
        if bitmap and with_bitmap:
            b += b"\x00\x00"
    return X(106, b[:cut] if cut is not None else b)


def eht_cap(nss: int = 2) -> bytes:
    n = nss | (nss << 4)
    return X(108, bytes(2) + bytes(9) + bytes([n, n, n]))


def rsn(group=4, pairwise=(4,), akms=(2,), caps=0, pmkids=None, group_mgmt=None, raw_akms=None, cut=None) -> bytes:
    b = b"\x01\x00" + S(group) + len(pairwise).to_bytes(2, "little") + b"".join(S(p) for p in pairwise)
    listed = raw_akms if raw_akms is not None else [S(a) for a in akms]
    b += len(listed).to_bytes(2, "little") + b"".join(listed) + caps.to_bytes(2, "little")
    if pmkids is not None:
        b += len(pmkids).to_bytes(2, "little") + b"".join(pmkids)
    if group_mgmt is not None:
        b += S(group_mgmt)
    return E(48, b[:cut] if cut is not None else b)


WPA = E(221, MS + b"\x01\x01\x00" + S(2, MS) + b"\x01\x00" + S(2, MS) + b"\x01\x00" + S(2, MS))
WMM = E(221, MS + b"\x02\x00\x01\x80")


def wps(identifying: bool = False) -> bytes:
    attributes = [(0x104A, b"\x10")]
    if identifying:
        attributes += [(t, values[0]) for t, values in WPS_VALUES.items()]
    return E(221, MS + b"\x04" + b"".join(t.to_bytes(2, "big") + len(v).to_bytes(2, "big") + v
                                          for t, v in attributes))


OTHER_VENDOR = E(221, b"\x02\x00\x00\x01" + bytes(6))
COUNTRY = E(7, COUNTRIES[0] + b"\x20" + bytes([1, 11, 20]))
MESH_ID = E(114, NAMES[8])
SSID_LIST = E(84, ssid(NAMES[1]) + ssid(b""))


def rnr(entries) -> bytes:
    """A Reduced Neighbor Report with one neighbour AP set of 13-octet TBTT
    entries: offset, address, short SSID, BSS parameters, PSD."""
    header = ((len(entries) - 1) << 4 | 13 << 8).to_bytes(2, "little") + bytes([131, 5])
    return E(201, header + b"".join(b"\xff" + a + zlib.crc32(n).to_bytes(4, "little") + b"\x00\x00"
                                    for a, n in entries))


def multi_link(link=3, kind=0, bad_length=False, cut=None, presence=0x1, address=ADDRESSES[6], per_sta=None,
               length=None, extra=b""):
    """`length` is the Common Info length octet when it is not the length of
    the fields written; `extra` is what follows those fields."""
    control = (kind & 7) | (presence << 4)
    info = b""
    if presence & 1:
        info += bytes([link & 0x0F])
    if presence & 2:
        info += b"\x00"
    if length is None:
        length = 1 + 6 + len(info) + (1 if bad_length else 0)
    b = control.to_bytes(2, "little") + bytes([length]) + address + info + extra
    if per_sta is not None:
        sta = (1 | 1 << 4 | 1 << 5).to_bytes(2, "little") + bytes([7]) + per_sta
        b += bytes([0, len(sta)]) + sta
    return X(107, b[:cut] if cut is not None else b)


MLD = _text(ADDRESSES[6])


# --- the rows -------------------------------------------------------------------------

#: The sections of the shared export schema a row's rule may name.
SECTION_NUMBERS = ("3.2", "3.3", "3.4", "3.5", "4.3", "5.1", "5.1a", "5.1b", "5.3a", "5.3b", "5.4")

#: The schema section that gives the expected values of each kind of row; a
#: row whose values another section gives names that one (rule=...).
SECTIONS = {
    "walk": "3.5", "complete": "4.3", "ssid": "3.3", "band": "5.1a", "channel": "5.1a", "generation": "5.1b",
    "width": "5.1", "label": "5.3a", "suite-names": "5.4", "rsn-fields": "5.3b", "security": "3.2",
    "bss-load": "3.2", "multi-link": "4.3",
}
#: Fixed-length elements of another length (section 3.4), in whatever kind of row.
FIXED = "3.4"

ROWS: list[dict] = []


def row(kind: str, name: str, blob: bytes, freq=FREQ_24, cap=ESS, *, rule: str | None = None, **expect) -> None:
    ROWS.append({"kind": kind, "name": name, "rule": rule or SECTIONS[kind], "blob": blob, "freq": freq, "cap": cap,
                 "expect": expect})


NO_WIDTH = {"width_mhz": None, "center_freq_mhz": None, "center_freq2_mhz": None, "center_source": None}
NO_RSN = {"mfp": "no_rsn", "group_cipher": "no_rsn", "pairwise_ciphers": [], "akm_suites": [], "ft": False}

# the walk
row("walk", "walk-last-element-runs-past-the-end", BASE + bytes([3, 5, 1]), ssid="example", channel=6,
    channel_source="freq", complete_ie_list=True)
row("walk", "walk-one-trailing-octet-ends-the-walk", BASE + b"\x03", ssid="example", complete_ie_list=True)
row("walk", "walk-unknown-element-is-skipped", BASE + E(200, b"\x01\x02") + E(3, b"\x0b"), channel=11,
    channel_source="ds")
row("walk", "walk-extension-of-zero-length-is-skipped", BASE + E(255) + E(3, b"\x01"), channel=1,
    channel_source="ds")
row("walk", "walk-identity-elements-are-skipped", BASE + COUNTRY + SSID_LIST + MESH_ID
    + rnr([(ADDRESSES[1], NAMES[1]), (ADDRESSES[2], b"")]) + wps(identifying=True) + OTHER_VENDOR + WMM,
    ssid="example", wps=True, security="Open", generation=None,
    generation_basis={"ie": "legacy-rates", "ignored": None})
row("walk", "walk-ds-of-two-octets-is-unusable", BASE + E(3, b"\x01\x00"), rule=FIXED, channel=6,
    channel_source="freq")
row("walk", "walk-ds-of-zero-octets-is-unusable", BASE + E(3, b""), rule=FIXED, channel=6, channel_source="freq")
row("walk", "walk-ht-capabilities-of-25-octets-still-count", BASE + ht_cap(2, 25), rule=FIXED, generation=4,
    generation_basis={"ie": "ht", "ignored": None})
row("walk", "walk-ht-capabilities-of-27-octets-still-count", BASE + ht_cap(2, 27), rule=FIXED, generation=4)
row("walk", "walk-ht-operation-of-23-octets-is-unusable-but-counts", BASE + ht_op(11, 0, False, 23), rule=FIXED,
    generation=4, channel=6, channel_source="freq", **NO_WIDTH)
row("walk", "walk-bss-load-of-4-octets-is-unusable", BASE + E(11, b"\x01\x00\x10\x00"), rule=FIXED,
    station_count=None, channel_utilisation=None)
row("walk", "walk-bss-load-of-6-octets-is-unusable", BASE + E(11, b"\x01\x00\x10\x00\x00\x00"), rule=FIXED,
    station_count=None, channel_utilisation=None)

# the complete list, and the rules to the letter on an incomplete one
row("complete", "complete-ssid-and-supported-rates", BASE, complete_ie_list=True, security="Open")
row("complete", "complete-with-a-zero-length-ssid", ssid(b"") + RATES, complete_ie_list=True, hidden=True)
row("complete", "incomplete-without-supported-rates", ssid(), complete_ie_list=False, security="Open",
    encrypted=False, wps=False, rm_neighbor_report=False, bss_transition=False, generation=None,
    generation_basis={"ie": "no-generation-ie", "ignored": None}, **NO_RSN)
row("complete", "incomplete-without-an-ssid-element", RATES, complete_ie_list=False, ssid=None, hidden=False,
    security="Open", generation_basis={"ie": "legacy-rates", "ignored": None})
row("complete", "incomplete-empty-list", b"", complete_ie_list=False, ssid=None, hidden=False, generation=None,
    generation_basis={"ie": "no-generation-ie", "ignored": None}, security="Open", encrypted=False, **NO_RSN)
row("complete", "incomplete-with-the-privacy-bit", ssid(), cap=PRIVACY,
    complete_ie_list=False, security=None, encrypted=True, wps=False, **NO_RSN)
row("complete", "incomplete-with-wpa", ssid() + WPA, cap=PRIVACY, complete_ie_list=False, security="WPA",
    encrypted=True, **NO_RSN)
row("complete", "incomplete-with-rsn", ssid() + rsn(akms=(2,)), cap=PRIVACY, complete_ie_list=False,
    security="WPA2", mfp="none", akm_suites=["PSK"])

# SSID
row("ssid", "ssid-of-zero-length-is-hidden", ssid(b"") + RATES, ssid=None, hidden=True, ssid_hex=None)
row("ssid", "ssid-of-zero-octets-is-hidden", ssid(bytes(3)) + RATES, ssid=None, hidden=True, ssid_hex=None)
row("ssid", "ssid-of-valid-utf-8", ssid(NAMES[2]) + RATES, ssid=NAMES[2].decode(), hidden=False, ssid_hex=None)
row("ssid", "ssid-with-a-control-character-is-the-text", ssid(NAMES[3]) + RATES, ssid=NAMES[3].decode(),
    hidden=False, ssid_hex=None)
row("ssid", "ssid-of-32-octets", ssid(NAMES[6]) + RATES, ssid=NAMES[6].decode(), hidden=False)
row("ssid", "ssid-not-utf-8-gives-the-hex", ssid(NAMES[5]) + RATES, ssid=None, hidden=False,
    ssid_hex=NAMES[5].hex())
row("ssid", "ssid-with-a-zero-octet-inside-is-not-hidden", ssid(NAMES[4]) + RATES, ssid=NAMES[4].decode(),
    hidden=False)
row("ssid", "ssid-element-absent", RATES, ssid=None, hidden=False, ssid_hex=None)
row("ssid", "ssid-longer-than-32-octets", ssid(NAMES[7]) + RATES, ssid=None, hidden=False, ssid_hex=None)

# band
for _f, _b in ((2400, None), (2401, "2.4"), (2495, "2.4"), (2496, None), (5149, None), (5150, "5"), (5924, "5"),
               (5925, "6"), (7125, "6"), (7126, None)):
    row("band", f"band-at-{_f}-mhz", BASE, _f, band=_b, freq_mhz=_f)
row("band", "band-without-a-frequency", BASE, None, band=None, freq_mhz=None, channel=None)

# channel
row("channel", "channel-from-ds", BASE + E(3, b"\x0b") + ht_op(6), channel=11, channel_source="ds")
row("channel", "channel-from-the-ht-operation-primary", BASE + ht_op(9), channel=9, channel_source="ht")
row("channel", "channel-sources-are-not-cross-checked", BASE + E(3, b"\x01") + ht_op(9), channel=1,
    channel_source="ds")
for _f, _c in ((2412, 1), (2472, 13), (2484, 14), (2477, None), (5180, 36), (5885, 177), (5182, None),
               (5935, 2), (5955, 1), (7115, 233), (5940, None), (5950, None), (2399, None)):
    row("channel", f"channel-from-frequency-{_f}", BASE, _f, channel=_c,
        channel_source="freq" if _c is not None else None)
row("channel", "channel-without-a-frequency", BASE, None, channel=None, channel_source=None)

# generation
row("generation", "generation-eht-capabilities", BASE + eht_cap(), FREQ_6, generation=7,
    generation_basis={"ie": "eht", "ignored": None})
row("generation", "generation-eht-operation-alone", BASE + eht_op(), FREQ_6, generation=7)
row("generation", "generation-he-capabilities", BASE + he_cap(), FREQ_5, generation=6,
    generation_basis={"ie": "he", "ignored": None})
row("generation", "generation-he-operation-alone", BASE + he_op(), FREQ_5, generation=6)
row("generation", "generation-vht-on-5-ghz", BASE + vht_cap(), FREQ_5, generation=5,
    generation_basis={"ie": "vht", "ignored": None})
row("generation", "generation-vht-on-6-ghz", BASE + vht_op(1, 7, 0), FREQ_6, generation=5)
row("generation", "generation-vht-on-2-4-ghz-with-ht", BASE + ht_cap() + vht_cap(), FREQ_24, generation=4,
    generation_basis={"ie": "ht", "ignored": "vht-on-2.4"})
row("generation", "generation-vht-on-2-4-ghz-without-ht", BASE + vht_cap(), FREQ_24, generation=None,
    generation_basis={"ie": None, "ignored": "vht-on-2.4"})
row("generation", "generation-vht-band-unknown-with-ht", BASE + ht_cap() + vht_cap(), None, generation=4,
    generation_basis={"ie": "ht", "ignored": "vht-band-unknown"})
row("generation", "generation-vht-band-unknown-without-ht", BASE + vht_op(1, 42, 0), 9999, generation=None,
    generation_basis={"ie": None, "ignored": "vht-band-unknown"})
row("generation", "generation-ht-operation-alone", BASE + ht_op(), FREQ_24, generation=4,
    generation_basis={"ie": "ht", "ignored": None})
row("generation", "generation-legacy-rates", BASE, FREQ_24, generation=None,
    generation_basis={"ie": "legacy-rates", "ignored": None})
row("generation", "generation-extended-supported-rates-count", ssid() + E(50, b"\x30\x48"), FREQ_24,
    generation=None, generation_basis={"ie": "legacy-rates", "ignored": None})
row("generation", "generation-nothing-at-all", ssid(), FREQ_24, generation=None,
    generation_basis={"ie": "no-generation-ie", "ignored": None})

# width and centre: 2.4 GHz
row("width", "width-ht-no-secondary-is-20-primary", BASE + ht_op(6, 0), width_mhz=20, center_freq_mhz=2437,
    center_freq2_mhz=None, center_source="primary")
row("width", "width-ht-above-is-40", BASE + ht_op(6, 1, True), width_mhz=40, center_freq_mhz=2447,
    center_freq2_mhz=None, center_source="ht")
row("width", "width-ht-below-is-40", BASE + ht_op(6, 3, True), width_mhz=40, center_freq_mhz=2427,
    center_freq2_mhz=None, center_source="ht")
row("width", "width-unusable-ht-above-with-sta-width-20", BASE + ht_op(6, 1, False), **NO_WIDTH)
row("width", "width-unusable-ht-below-with-sta-width-20", BASE + ht_op(6, 3, False), **NO_WIDTH)
row("width", "width-unusable-ht-reserved-offset", BASE + ht_op(6, 2, True), **NO_WIDTH)
row("width", "width-unusable-ht-operation-of-21-octets", BASE + ht_op(6, 0, False, 21), rule=FIXED, **NO_WIDTH)
row("width", "width-vht-on-2-4-ghz-is-not-a-source", BASE + vht_op(1, 42, 0) + ht_op(6, 0), width_mhz=20,
    center_freq_mhz=2437, center_source="primary")
row("width", "width-no-operation-element", BASE + ht_cap(), **NO_WIDTH)
row("width", "width-without-a-frequency", BASE + ht_op(6, 0), None, **NO_WIDTH)
row("width", "width-ht-40-without-a-frequency", BASE + ht_op(6, 1, True), None, **NO_WIDTH)
# width and centre: 5 GHz
row("width", "width-vht-80", BASE + vht_op(1, 42, 0) + ht_op(36, 1, True), FREQ_5, width_mhz=80,
    center_freq_mhz=5210, center_freq2_mhz=None, center_source="vht")
row("width", "width-vht-difference-8-is-160", BASE + vht_op(1, 42, 50), FREQ_5, width_mhz=160,
    center_freq_mhz=5250, center_freq2_mhz=None, center_source="vht")
row("width", "width-vht-difference-over-16-is-80-plus-80", BASE + vht_op(1, 42, 106), FREQ_5, width_mhz=80,
    center_freq_mhz=5210, center_freq2_mhz=5530, center_source="vht")
row("width", "width-unusable-vht-difference-16", BASE + vht_op(1, 42, 58) + ht_op(36, 1, True), FREQ_5, **NO_WIDTH)
row("width", "width-unusable-vht-difference-4", BASE + vht_op(1, 42, 46) + ht_op(36, 1, True), FREQ_5, **NO_WIDTH)
row("width", "width-unusable-vht-segment-1-zero", BASE + vht_op(1, 0, 0) + ht_op(36, 1, True), FREQ_5, **NO_WIDTH)
row("width", "width-vht-old-code-160", BASE + vht_op(2, 50, 0), FREQ_5, width_mhz=160, center_freq_mhz=5250,
    center_freq2_mhz=None, center_source="vht")
row("width", "width-vht-old-code-80-plus-80", BASE + vht_op(3, 42, 106), FREQ_5, width_mhz=80, center_freq_mhz=5210,
    center_freq2_mhz=5530, center_source="vht")
row("width", "width-unusable-vht-old-80-plus-80-segment-2-zero", BASE + vht_op(3, 42, 0) + ht_op(36, 1, True),
    FREQ_5, **NO_WIDTH)
row("width", "width-unusable-vht-reserved-code", BASE + vht_op(4, 42, 0) + ht_op(36, 1, True), FREQ_5, **NO_WIDTH)
row("width", "width-unusable-vht-operation-of-4-octets", BASE + vht_op(1, 42, 0, 4) + ht_op(36, 1, True), FREQ_5,
    **NO_WIDTH)
row("width", "width-vht-code-0-hands-over-to-ht", BASE + vht_op(0, 0, 0) + ht_op(36, 1, True), FREQ_5, width_mhz=40,
    center_freq_mhz=5190, center_freq2_mhz=None, center_source="ht")
row("width", "width-vht-code-0-without-ht-operation", BASE + vht_op(0, 0, 0), FREQ_5, **NO_WIDTH)
row("width", "width-vht-code-0-with-unusable-ht", BASE + vht_op(0, 0, 0) + ht_op(36, 1, False), FREQ_5, **NO_WIDTH)
row("width", "width-ht-no-secondary-on-5-ghz", BASE + ht_op(36, 0), FREQ_5, width_mhz=20, center_freq_mhz=5180,
    center_source="primary")
row("width", "width-he-6-ghz-information-on-5-ghz-is-not-a-source", BASE + he_op(he6(36, 2, 42, 0)) + ht_op(36, 0),
    FREQ_5, width_mhz=20, center_freq_mhz=5180, center_source="primary")
row("width", "width-eht-information-on-5-ghz-is-not-a-source", BASE + eht_op([2, 42, 0]) + ht_op(36, 0), FREQ_5,
    width_mhz=20, center_freq_mhz=5180, center_source="primary")
# width and centre: 6 GHz
row("width", "width-eht-320-centre-from-segment-1", BASE + eht_op([4, 15, 31]) + he_op(he6(5, 3, 7, 15)), FREQ_6,
    width_mhz=320, center_freq_mhz=6105, center_freq2_mhz=None, center_source="eht-6ghz")
row("width", "width-eht-160-centre-from-segment-1", BASE + eht_op([3, 7, 15]), FREQ_6, width_mhz=160,
    center_freq_mhz=6025, center_freq2_mhz=None, center_source="eht-6ghz")
row("width", "width-eht-80-centre-from-segment-0", BASE + eht_op([2, 7, 0]), FREQ_6, width_mhz=80,
    center_freq_mhz=5985, center_source="eht-6ghz")
row("width", "width-eht-40", BASE + eht_op([1, 3, 0]), FREQ_6, width_mhz=40, center_freq_mhz=5965,
    center_source="eht-6ghz")
row("width", "width-eht-20", BASE + eht_op([0, 5, 0]), FREQ_6, width_mhz=20, center_freq_mhz=5975,
    center_source="eht-6ghz")
row("width", "width-eht-with-the-disabled-subchannel-bitmap", BASE + eht_op([2, 7, 0], bitmap=True), FREQ_6,
    width_mhz=80, center_freq_mhz=5985, center_source="eht-6ghz")
row("width", "width-unusable-eht-bitmap-announced-but-missing",
    BASE + eht_op([2, 7, 0], bitmap=True, with_bitmap=False) + he_op(he6(5, 2, 7, 0)), FREQ_6, **NO_WIDTH)
row("width", "width-unusable-eht-reserved-code", BASE + eht_op([5, 7, 15]) + he_op(he6(5, 2, 7, 0)), FREQ_6, **NO_WIDTH)
row("width", "width-unusable-eht-segment-0-zero", BASE + eht_op([2, 0, 0]) + he_op(he6(5, 2, 7, 0)), FREQ_6, **NO_WIDTH)
row("width", "width-unusable-eht-320-segment-1-zero", BASE + eht_op([4, 15, 0]) + he_op(he6(5, 3, 7, 15)), FREQ_6,
    **NO_WIDTH)
row("width", "width-unusable-eht-160-segment-1-zero", BASE + eht_op([3, 7, 0]), FREQ_6, **NO_WIDTH)
row("width", "width-unusable-eht-operation-of-4-octets", BASE + eht_op([2, 7, 0], cut=4) + he_op(he6(5, 2, 7, 0)),
    FREQ_6, **NO_WIDTH)
row("width", "width-eht-without-information-hands-over-to-he", BASE + eht_op() + he_op(he6(5, 2, 7, 0)), FREQ_6,
    width_mhz=80, center_freq_mhz=5985, center_source="he-6ghz")
row("width", "width-he-6-ghz-code-0", BASE + he_op(he6(5, 0, 5, 0)), FREQ_6, width_mhz=20, center_freq_mhz=5975,
    center_source="he-6ghz")
row("width", "width-he-6-ghz-code-1", BASE + he_op(he6(5, 1, 3, 0)), FREQ_6, width_mhz=40, center_freq_mhz=5965,
    center_source="he-6ghz")
row("width", "width-he-6-ghz-code-2", BASE + he_op(he6(5, 2, 7, 0)), FREQ_6, width_mhz=80, center_freq_mhz=5985,
    center_source="he-6ghz")
row("width", "width-he-6-ghz-code-3-difference-8-is-160", BASE + he_op(he6(5, 3, 7, 15)), FREQ_6, width_mhz=160,
    center_freq_mhz=6025, center_freq2_mhz=None, center_source="he-6ghz-inferred")
row("width", "width-he-6-ghz-code-3-difference-over-16-is-80-plus-80", BASE + he_op(he6(5, 3, 7, 47)), FREQ_6,
    width_mhz=80, center_freq_mhz=5985, center_freq2_mhz=6185, center_source="he-6ghz-inferred")
row("width", "width-unusable-he-6-ghz-code-3-difference-16", BASE + he_op(he6(5, 3, 7, 23)), FREQ_6, **NO_WIDTH)
row("width", "width-unusable-he-6-ghz-code-3-segment-1-zero", BASE + he_op(he6(5, 3, 7, 0)), FREQ_6, **NO_WIDTH)
row("width", "width-unusable-he-6-ghz-segment-0-zero", BASE + he_op(he6(5, 2, 0, 0)), FREQ_6, **NO_WIDTH)
row("width", "width-unusable-he-6-ghz-information-cut", BASE + he_op(he6(5, 2, 7, 0), cut=9), FREQ_6, **NO_WIDTH)
row("width", "width-unusable-he-operation-of-5-octets", BASE + he_op(he6(5, 2, 7, 0), cut=5), FREQ_6, **NO_WIDTH)
row("width", "width-he-without-6-ghz-information-on-6-ghz", BASE + he_op() + ht_op(5, 0), FREQ_6, **NO_WIDTH)
row("width", "width-he-with-vht-information-and-co-hosted-indicator",
    BASE + he_op(he6(5, 2, 7, 0), vht_info=True, cohosted=True), FREQ_6, width_mhz=80, center_freq_mhz=5985,
    center_source="he-6ghz")
row("width", "width-6-ghz-segment-index-2-is-5935", BASE + he_op(he6(2, 0, 2, 0)), 5935, width_mhz=20,
    center_freq_mhz=5935, center_source="he-6ghz")
row("width", "width-ht-operation-on-6-ghz-is-not-a-source", BASE + ht_op(5, 0), FREQ_6, **NO_WIDTH)
row("width", "width-vht-operation-on-6-ghz-is-not-a-source", BASE + vht_op(1, 7, 0), FREQ_6, **NO_WIDTH)
row("width", "width-band-unknown", BASE + ht_op(6, 0), 9999, **NO_WIDTH)

# the security label
row("label", "label-psk", BASE + rsn(akms=(2,)), cap=PRIVACY, security="WPA2", encrypted=True)
row("label", "label-sae", BASE + rsn(akms=(8,)), cap=PRIVACY, security="WPA3", encrypted=True)
row("label", "label-psk-and-sae", BASE + rsn(akms=(2, 8)), cap=PRIVACY, security="WPA2/WPA3")
row("label", "label-owe", BASE + rsn(akms=(18,)), cap=PRIVACY, security="OWE")
row("label", "label-802-1x", BASE + rsn(akms=(1,)), cap=PRIVACY, security="WPA2-Enterprise")
row("label", "label-psk-and-802-1x", BASE + rsn(akms=(2, 1)), cap=PRIVACY, security="WPA2-Enterprise")
row("label", "label-sae-before-owe", BASE + rsn(akms=(8, 18)), cap=PRIVACY, security="WPA3")
row("label", "label-owe-before-802-1x", BASE + rsn(akms=(18, 1)), cap=PRIVACY, security="OWE")
row("label", "label-vendor-akm-gives-no-label", BASE + rsn(raw_akms=[S(2, WFA)]), cap=PRIVACY, security=None,
    akm_suites=["50-6F-9A:2"], encrypted=True)
row("label", "label-raw-selector-gives-no-label", BASE + rsn(akms=(21,)), cap=PRIVACY, security=None,
    akm_suites=["00-0F-AC:21"], encrypted=True)
row("label", "label-empty-akm-list", BASE + rsn(akms=()), cap=PRIVACY, security=None, akm_suites=[],
    encrypted=True)
row("label", "label-akm-field-absent-is-802-1x", BASE + rsn(akms=(2,), cut=12), cap=PRIVACY,
    security="WPA2-Enterprise", akm_suites=["802.1X"])
row("label", "label-wpa-and-rsn", BASE + rsn(akms=(2, 8)) + WPA, cap=PRIVACY, security="WPA/WPA2/WPA3")
row("label", "label-wpa-and-rsn-without-a-label", BASE + rsn(akms=(21,)) + WPA, cap=PRIVACY, security=None)
row("label", "label-wpa-only", BASE + WPA, cap=PRIVACY, security="WPA", encrypted=True, mfp="no_rsn")
row("label", "label-privacy-bit-alone", BASE, cap=PRIVACY, security=None, encrypted=True)
row("label", "label-nothing-is-open", BASE, cap=ESS, security="Open", encrypted=False)
row("label", "label-rsn-without-the-privacy-bit", BASE + rsn(akms=(2,)), cap=ESS, security="WPA2", encrypted=True)
row("label", "label-capability-unknown", BASE, cap=None, security=None, encrypted=None)
row("label", "label-capability-unknown-with-rsn", BASE + rsn(akms=(8,)), cap=None, security="WPA3",
    encrypted=True)
row("label", "label-ciphers-and-mfp-never-change-it", BASE + rsn(akms=(2,), group=2, pairwise=(2,), caps=0xc0),
    cap=PRIVACY, security="WPA2", mfp="required", group_cipher="TKIP")

# RSN fields: every cut point of one element, and counts that run past the end
FULL_RSN = rsn(akms=(8,), pairwise=(10,), group=9, caps=0x00c0, pmkids=[bytes(16)], group_mgmt=6)[2:]
_DEFAULTS = {"group_cipher": "CCMP-128", "pairwise_ciphers": ["CCMP-128"], "akm_suites": ["802.1X"], "mfp": "none",
             "security": "WPA2-Enterprise"}
_G = {**_DEFAULTS, "group_cipher": "GCMP-256"}
_GP = {**_G, "pairwise_ciphers": ["CCMP-256"]}
_GPA = {**_GP, "akm_suites": ["SAE"], "security": "WPA3"}
for _n, _e in ((0, _DEFAULTS), (1, _DEFAULTS), (2, _DEFAULTS), (4, _DEFAULTS), (6, _G), (7, _G), (8, _G), (10, _G),
               (12, _GP), (13, _GP), (14, _GP), (16, _GP), (18, _GPA), (19, _GPA), (20, {**_GPA, "mfp": "required"}),
               (22, {**_GPA, "mfp": "required"}), (30, {**_GPA, "mfp": "required"}),
               (38, {**_GPA, "mfp": "required"}), (len(FULL_RSN), {**_GPA, "mfp": "required"})):
    # a cut before the end of the capabilities leaves a field to its default (section 5.4)
    row("rsn-fields", f"rsn-cut-at-{_n}-octets", BASE + E(48, FULL_RSN[:_n]), cap=PRIVACY,
        rule="5.4" if _n < 20 else "5.3b", **_e)
row("rsn-fields", "rsn-pairwise-count-past-the-end", BASE + E(48, b"\x01\x00" + S(4) + b"\x05\x00" + S(2) + S(2)),
    cap=PRIVACY, rule="5.4", group_cipher="CCMP-128", pairwise_ciphers=["CCMP-128"], akm_suites=["802.1X"],
    security="WPA2-Enterprise", mfp="none")
row("rsn-fields", "rsn-akm-count-past-the-end",
    BASE + E(48, b"\x01\x00" + S(4) + b"\x01\x00" + S(9) + b"\x02\x00" + S(2)), cap=PRIVACY, rule="5.4",
    pairwise_ciphers=["GCMP-256"], akm_suites=["802.1X"], security="WPA2-Enterprise", mfp="none")
row("rsn-fields", "rsn-pmkid-count-past-the-end-keeps-the-capabilities",
    BASE + E(48, b"\x01\x00" + S(4) + b"\x01\x00" + S(4) + b"\x01\x00" + S(8) + b"\x80\x00" + b"\x02\x00"
             + bytes(16)), cap=PRIVACY, mfp="capable", security="WPA3", akm_suites=["SAE"])

# suite names
row("suite-names", "suite-names-ciphers-and-raw-forms", BASE + E(48, b"\x01\x00" + S(7) + b"\x03\x00" + S(2) + S(5)
    + S(2, b"\x00\x10\x18") + b"\x01\x00" + S(2) + b"\x00\x00"), cap=PRIVACY, group_cipher="00-0F-AC:7",
    pairwise_ciphers=["TKIP", "WEP-104", "00-10-18:2"])
row("suite-names", "suite-names-group-cipher-0-is-raw", BASE + rsn(group=0), cap=PRIVACY, group_cipher="00-0F-AC:0")
row("suite-names", "suite-names-unlisted-and-new-akms", BASE + rsn(akms=(22, 23, 24, 25, 19, 20)), cap=PRIVACY,
    akm_suites=["00-0F-AC:22", "00-0F-AC:23", "SAE-EXT-KEY", "FT-SAE-EXT-KEY", "FT-PSK-SHA384", "PSK-SHA384"],
    security="WPA2/WPA3", ft=True)
row("suite-names", "suite-names-vendor-akms-are-raw", BASE + rsn(raw_akms=[S(1, WFA), S(2, WFA), S(1, MS)]),
    cap=PRIVACY, akm_suites=["50-6F-9A:1", "50-6F-9A:2", "00-50-F2:1"], security=None)
row("suite-names", "suite-names-every-listed-akm", BASE + rsn(akms=tuple(sorted(AKM_NAMES))), cap=PRIVACY,
    akm_suites=[AKM_NAMES[n] for n in sorted(AKM_NAMES)])
row("suite-names", "suite-names-every-listed-cipher", BASE + rsn(pairwise=tuple(sorted(CIPHER_NAMES))), cap=PRIVACY,
    pairwise_ciphers=[CIPHER_NAMES[n] for n in sorted(CIPHER_NAMES)])

# the rest of the security block
row("security", "security-mfp-capable", BASE + rsn(caps=0x80), cap=PRIVACY, mfp="capable")
row("security", "security-mfp-required", BASE + rsn(caps=0x40), cap=PRIVACY, mfp="required")
row("security", "security-mfp-none", BASE + rsn(caps=0x00), cap=PRIVACY, mfp="none")
row("security", "security-no-rsn", BASE, cap=ESS, **NO_RSN)
row("security", "security-ft-psk", BASE + rsn(akms=(4,)), cap=PRIVACY, ft=True, security="WPA2")
row("security", "security-wps", BASE + wps(), wps=True)
row("security", "security-no-wps", BASE + WMM, wps=False)
row("security", "security-rm-neighbour-report", BASE + E(70, b"\x02\x00\x00\x00\x00"), rm_neighbor_report=True)
row("security", "security-rm-without-neighbour-report", BASE + E(70, b"\x01\x00\x00\x00\x00"),
    rm_neighbor_report=False)
row("security", "security-rm-of-zero-length", BASE + E(70, b""), rm_neighbor_report=False)
row("security", "security-bss-transition", BASE + E(127, b"\x00\x00\x08"), bss_transition=True)
row("security", "security-bss-transition-bit-beyond-the-element", BASE + E(127, b"\xff\xff"), bss_transition=False)

# BSS Load
row("bss-load", "bss-load-of-5-octets", BASE + E(11, b"\x03\x02\x80\x00\x00"), station_count=515,
    channel_utilisation=128)
row("bss-load", "bss-load-station-count-0-is-a-value", BASE + E(11, bytes(5)), station_count=0,
    channel_utilisation=0)
row("bss-load", "bss-load-absent", BASE, station_count=None, channel_utilisation=None)

# Multi-Link: a field is read when all its octets lie inside the Common Info length and inside the element;
# a row name may say "malformed" and still give the link id
row("multi-link", "multi-link-address-and-link-id", BASE + multi_link(3), FREQ_6, mld_address=MLD, mlo_link_id=3)
row("multi-link", "multi-link-link-id-15-is-none", BASE + multi_link(15), FREQ_6, mld_address=MLD, mlo_link_id=None)
row("multi-link", "multi-link-without-link-id-info", BASE + multi_link(presence=0), FREQ_6, mld_address=MLD,
    mlo_link_id=None)
row("multi-link", "multi-link-with-a-per-station-profile", BASE + multi_link(2, per_sta=ADDRESSES[7]), FREQ_6,
    mld_address=MLD, mlo_link_id=2)
row("multi-link", "multi-link-malformed-with-the-address", BASE + multi_link(3, bad_length=True), FREQ_6,
    mld_address=MLD, mlo_link_id=3)
row("multi-link", "multi-link-malformed-address-cut", BASE + multi_link(3, cut=6), FREQ_6, mld_address=None,
    mlo_link_id=None)
row("multi-link", "multi-link-followed-by-a-fragment", BASE + multi_link(3) + E(242, b"\x00"), FREQ_6,
    mld_address=MLD, mlo_link_id=3)
row("multi-link", "multi-link-body-shorter-than-2-octets", BASE + X(107, b"\x00"), FREQ_6, mld_address=None,
    mlo_link_id=None)
row("multi-link", "multi-link-not-basic-is-ignored", BASE + multi_link(3, kind=1), FREQ_6, mld_address=None,
    mlo_link_id=None)
row("multi-link", "multi-link-two-basic-the-first", BASE + multi_link(3) + multi_link(5, address=ADDRESSES[8]),
    FREQ_6, mld_address=MLD, mlo_link_id=3)

# The same element twice, a cut last element and the edges of the walk (section 3.5): the fields of an
# element are read only from its first occurrence in list order, also when that one is unusable; width
# passes to the next kind of element in the band's order, never to a second element of the same kind;
# presence counts any whole occurrence of any length; the WPA and WPS vendor elements count in any
# occurrence of 4 octets or more; a cut last piece does not exist for any rule.
OTHER_MLD = _text(ADDRESSES[8])
# the same element twice
row("walk", "walk-ssid-twice-gives-the-first-name", ssid(NAMES[0]) + ssid(NAMES[1]) + RATES,
    ssid=NAMES[0].decode())
row("walk", "walk-ssid-twice-in-the-other-order-gives-the-other-name", ssid(NAMES[1]) + ssid(NAMES[0]) + RATES,
    ssid=NAMES[1].decode())
row("walk", "walk-ssid-of-zero-length-then-a-name-is-hidden", ssid(b"") + ssid(NAMES[0]) + RATES, hidden=True,
    ssid=None)
row("walk", "walk-ssid-name-then-zero-length-gives-the-name", ssid(NAMES[0]) + ssid(b"") + RATES,
    ssid=NAMES[0].decode(), hidden=False)
row("walk", "walk-ds-twice-gives-the-first-channel", BASE + E(3, b"\x01") + E(3, b"\x0b"), channel=1,
    channel_source="ds")
row("walk", "walk-ds-of-two-octets-then-a-usable-one-gives-the-frequency", BASE + E(3, b"\x01\x00") + E(3, b"\x0b"),
    channel=6, channel_source="freq")
row("walk", "walk-ds-then-one-of-two-octets-gives-the-first", BASE + E(3, b"\x0b") + E(3, b"\x01\x00"), channel=11,
    channel_source="ds")
row("walk", "walk-bss-load-twice-gives-the-first",
    BASE + E(11, b"\x03\x02\x80\x00\x00") + E(11, b"\x03\x00\x10\x00\x00"), station_count=515, channel_utilisation=128)
row("walk", "walk-bss-load-of-4-octets-then-one-of-5-gives-none",
    BASE + E(11, b"\x01\x00\x10\x00") + E(11, b"\x03\x00\x10\x00\x00"), station_count=None, channel_utilisation=None)
row("walk", "walk-rsn-twice-gives-the-first", BASE + rsn(akms=(2,)) + rsn(akms=(8,), caps=0x40), cap=PRIVACY,
    security="WPA2", akm_suites=["PSK"], mfp="none")
row("walk", "walk-rsn-of-zero-length-then-a-full-one-gives-the-defaults", BASE + E(48) + rsn(akms=(8,)), cap=PRIVACY,
    security="WPA2-Enterprise", akm_suites=["802.1X"])
row("walk", "walk-ht-operation-twice-gives-the-first", BASE + ht_op(6, 0) + ht_op(9, 1, True), channel=6,
    channel_source="ht", width_mhz=20, center_freq_mhz=2437, center_source="primary")
row("walk", "walk-ht-operation-of-23-octets-then-a-usable-one-gives-none",
    BASE + ht_op(11, 0, False, 23) + ht_op(9, 1, True), channel=6, channel_source="freq", generation=4, **NO_WIDTH)
row("walk", "walk-vht-operation-twice-gives-the-first", BASE + vht_op(1, 42, 0) + vht_op(2, 50, 0), FREQ_5,
    width_mhz=80, center_freq_mhz=5210, center_source="vht")
row("walk", "walk-vht-operation-code-0-then-another-hands-over-to-ht",
    BASE + vht_op(0, 0, 0) + vht_op(1, 42, 0) + ht_op(36, 1, True), FREQ_5, width_mhz=40, center_freq_mhz=5190,
    center_source="ht")
row("walk", "walk-he-operation-twice-gives-the-first", BASE + he_op(he6(5, 2, 7, 0)) + he_op(he6(5, 0, 5, 0)),
    FREQ_6, width_mhz=80, center_freq_mhz=5985, center_source="he-6ghz")
row("walk", "walk-eht-operation-without-information-then-another-hands-over-to-he",
    BASE + eht_op() + eht_op([2, 7, 0]) + he_op(he6(5, 0, 5, 0)), FREQ_6, width_mhz=20, center_freq_mhz=5975,
    center_source="he-6ghz")
row("walk", "walk-rm-capabilities-twice-gives-the-first",
    BASE + E(70, b"\x02\x00\x00\x00\x00") + E(70, b"\x01\x00\x00\x00\x00"), rm_neighbor_report=True)
row("walk", "walk-extended-capabilities-twice-gives-the-first",
    BASE + E(127, b"\x00\x00\x08") + E(127, b"\x00\x00\x00"), bss_transition=True)
row("walk", "walk-wpa-after-another-vendor-element-counts", BASE + rsn(akms=(2,)) + WMM + WPA, cap=PRIVACY,
    security="WPA/WPA2")
row("walk", "walk-wps-after-another-vendor-element-counts", BASE + WMM + wps(), wps=True)
row("walk", "walk-vendor-element-of-4-octets-is-wpa", BASE + E(221, MS + b"\x01"), cap=PRIVACY, security="WPA",
    encrypted=True)
row("walk", "walk-vendor-element-of-3-octets-does-not-exist", BASE + E(221, MS), cap=PRIVACY, security=None,
    encrypted=True)
row("multi-link", "multi-link-not-basic-then-basic-gives-the-basic",
    BASE + multi_link(3, kind=1) + multi_link(5, address=ADDRESSES[8]), FREQ_6, mld_address=OTHER_MLD, mlo_link_id=5)
row("multi-link", "multi-link-malformed-basic-then-another-gives-the-first-address",
    BASE + multi_link(3, bad_length=True) + multi_link(5, address=ADDRESSES[8]), FREQ_6, mld_address=MLD,
    mlo_link_id=3)
row("multi-link", "multi-link-basic-with-the-address-cut-then-another-gives-none",
    BASE + multi_link(3, cut=6) + multi_link(5, address=ADDRESSES[8]), FREQ_6, mld_address=None, mlo_link_id=None)
row("multi-link", "multi-link-fragment-after-the-second-basic-is-not-looked-for",
    BASE + multi_link(3) + multi_link(5, address=ADDRESSES[8]) + E(242, b"\x00"), FREQ_6, mld_address=MLD,
    mlo_link_id=3)
# a cut last element
row("walk", "walk-cut-ht-capabilities-does-not-count", BASE + bytes([45, 26]) + bytes(10), generation=None,
    generation_basis={"ie": "legacy-rates", "ignored": None}, complete_ie_list=True)
row("walk", "walk-cut-rsn-does-not-exist", BASE + bytes([48, 20]) + rsn(akms=(8,))[2:6], cap=PRIVACY, security=None,
    encrypted=True, mfp="no_rsn", akm_suites=[])
row("walk", "walk-cut-ssid-alone-is-an-empty-list", bytes([0, 7]), complete_ie_list=False, ssid=None, hidden=False)
row("walk", "walk-cut-supported-rates-does-not-complete-the-list", ssid() + bytes([1, 8, 0x82, 0x84]),
    complete_ie_list=False, generation_basis={"ie": "no-generation-ie", "ignored": None})
row("walk", "walk-cut-extension-element-does-not-count", BASE + bytes([255, 10, 35]) + bytes(3), generation=None,
    generation_basis={"ie": "legacy-rates", "ignored": None})
row("walk", "walk-cut-ds-after-a-whole-one-keeps-the-whole-one", BASE + E(3, b"\x0b") + bytes([3, 5, 1]), channel=11,
    channel_source="ds")
# the edges
row("walk", "walk-blob-of-one-octet-is-an-empty-list", b"\x03", complete_ie_list=False, ssid=None, hidden=False,
    generation_basis={"ie": "no-generation-ie", "ignored": None})
row("walk", "walk-unknown-element-of-zero-length-alone-is-not-complete", E(200), complete_ie_list=False)
row("walk", "walk-supported-rates-of-zero-length-completes-the-list", ssid() + E(1), complete_ie_list=True,
    generation_basis={"ie": "legacy-rates", "ignored": None})
row("walk", "walk-extended-supported-rates-of-zero-length-alone-is-not-complete", ssid() + E(50),
    complete_ie_list=False, generation_basis={"ie": "legacy-rates", "ignored": None})
row("walk", "walk-extension-of-one-octet-with-an-unknown-id-is-skipped", BASE + E(255, b"\x01") + E(3, b"\x0b"),
    channel=11, channel_source="ds")
row("walk", "walk-he-capabilities-id-alone-counts", BASE + X(35), generation=6,
    generation_basis={"ie": "he", "ignored": None})
row("walk", "walk-he-operation-id-alone-counts-but-gives-no-width", BASE + X(36), FREQ_6, generation=6, **NO_WIDTH)
row("walk", "walk-eht-capabilities-id-alone-counts", BASE + X(108), generation=7,
    generation_basis={"ie": "eht", "ignored": None})
row("width", "width-eht-operation-id-alone-is-unusable-and-he-is-not-read", BASE + X(106) + he_op(he6(5, 2, 7, 0)),
    FREQ_6, generation=7, **NO_WIDTH)
row("walk", "walk-ssid-of-33-octets-then-a-valid-one-gives-no-name", ssid(NAMES[7]) + ssid(NAMES[0]) + RATES,
    ssid=None, ssid_hex=None, hidden=False, complete_ie_list=True)
row("rsn-fields", "rsn-of-zero-length-without-the-privacy-bit-takes-the-defaults", BASE + E(48), cap=ESS, rule="5.4",
    security="WPA2-Enterprise", encrypted=True, group_cipher="CCMP-128", pairwise_ciphers=["CCMP-128"],
    akm_suites=["802.1X"])

#: The rows of version 1 of the vector file; what follows was added in version 2.
VERSION_1_ROWS = len(ROWS)

# each Multi-Link field by its own octets (section 4.3)
row("multi-link", "multi-link-common-info-one-octet-longer-than-known", BASE + multi_link(3, length=9, extra=b"\x00"),
    FREQ_6, mld_address=MLD, mlo_link_id=3)
row("multi-link", "multi-link-reserved-presence-bit-and-a-longer-common-info",
    BASE + multi_link(3, presence=0x1 | 1 << 7, length=9, extra=b"\x00"), FREQ_6, mld_address=MLD, mlo_link_id=3)
row("multi-link", "multi-link-common-info-length-ends-before-the-link-id", BASE + multi_link(3, length=7), FREQ_6,
    mld_address=MLD, mlo_link_id=None)
row("multi-link", "multi-link-element-ends-before-the-link-id", BASE + multi_link(3, cut=9), FREQ_6, mld_address=MLD,
    mlo_link_id=None)
row("multi-link", "multi-link-of-255-octets-followed-by-a-fragment",
    BASE + multi_link(3, length=8, extra=bytes(244)) + E(242, b"\x00"), FREQ_6, mld_address=MLD, mlo_link_id=3)
row("multi-link", "multi-link-eighth-octet-without-the-link-id-bit-is-no-link-id", BASE + multi_link(presence=0x2),
    FREQ_6, mld_address=MLD, mlo_link_id=None)
row("multi-link", "multi-link-body-shorter-than-2-octets-then-basic-gives-the-basic",
    BASE + X(107, b"\x00") + multi_link(5, address=ADDRESSES[8]), FREQ_6, mld_address=OTHER_MLD, mlo_link_id=5)
# an unusable first operation element is not replaced by a second one of the same kind (section 3.5)
row("walk", "walk-vht-operation-of-4-octets-then-a-usable-one-gives-none",
    BASE + vht_op(1, 42, 0, 4) + vht_op(1, 42, 0), FREQ_5, **NO_WIDTH)
row("walk", "walk-he-operation-of-5-octets-then-a-usable-one-gives-none",
    BASE + he_op(he6(5, 2, 7, 0), cut=5) + he_op(he6(5, 2, 7, 0)), FREQ_6, **NO_WIDTH)
row("walk", "walk-eht-operation-of-4-octets-then-a-usable-one-gives-none",
    BASE + eht_op([2, 7, 0], cut=4) + eht_op([2, 7, 0]), FREQ_6, **NO_WIDTH)


# --- the rows: hand-written fields ---------------------------------------------------

@pytest.mark.parametrize("r", ROWS, ids=[r["name"] for r in ROWS])
def test_a_row_gives_its_hand_written_fields(r):
    got = parse(r["blob"], r["freq"], r["cap"]).record()
    assert r["expect"], "a row without hand-written fields"
    wrong = {k: (v, got.get(k, "<no such field>")) for k, v in r["expect"].items() if got.get(k, "<none>") != v}
    assert wrong == {}


def test_the_row_names_are_unique_and_plain():
    names = [r["name"] for r in ROWS]
    assert len(set(names)) == len(names)
    assert all(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", n) for n in names)
    assert {r["kind"] for r in ROWS} == set(SECTIONS)


# --- the vector file -----------------------------------------------------------------

HEADER = {
    "name": "glimta-ie-parser-vectors",
    "version": 2,
    "contract": ("shared export schema v1, rev 15; the rule of a row is the number of the schema section that gives"
                 " its expected values (3.2, 3.3, 3.4, 3.5, 4.3, 5.1, 5.1a, 5.1b, 5.3a, 5.3b, 5.4)"),
    "source": ("The rows are synthetic, built from the contract's rules; no row comes from a real record. For"
               " each row the fields of the rule it is about were written by hand and checked, and the"
               " remaining fields were produced by the reference implementation."),
    "null_means": ("null means the parser gives no value for the field; whether a record writes the key, leaves"
                   " it out or lists it as not applicable is the writer's rule, not part of this file."),
    "change_rule": ("Changed only together by every platform that implements the contract; any change bumps"
                    " the version."),
    "changes": ("version 2: the expected mlo_link_id of three rows changed from null to the value read"
                " (multi-link-malformed-with-the-address,"
                " multi-link-malformed-basic-then-another-gives-the-first-address,"
                f" multi-link-followed-by-a-fragment); {len(ROWS) - VERSION_1_ROWS} rows were added after row"
                f" {VERSION_1_ROWS}; nothing else changed."),
}


def build() -> dict:
    vectors = [{"name": r["name"], "rule": r["rule"], "ies": r["blob"].hex(), "freq_mhz": r["freq"],
                "capability": r["cap"], "expect": parse(r["blob"], r["freq"], r["cap"]).record()} for r in ROWS]
    return {**HEADER, "vectors": vectors}


def render() -> str:
    """The file's text: JSON, two-space indent, ASCII only, LF line ends and
    a final newline."""
    return json.dumps(build(), indent=2, ensure_ascii=True) + "\n"


def _on_disk() -> dict:
    return json.loads(VECTOR_FILE.read_text(encoding="ascii"))


def test_the_vector_file_is_the_rows_rebuilt():
    assert VECTOR_FILE.read_bytes() == render().encode("ascii")


def test_the_vector_file_has_its_shape():
    doc = _on_disk()
    assert list(doc) == [*HEADER, "vectors"]
    assert {k: doc[k] for k in HEADER} == HEADER
    for v in doc["vectors"]:
        assert list(v) == ["name", "rule", "ies", "freq_mhz", "capability", "expect"], v["name"]
        assert list(v["expect"]) == list(RECORD_FIELDS), v["name"]
        assert not set(KEPT_APART) & set(v["expect"]), v["name"]
        assert re.fullmatch(r"(?:[0-9a-f]{2})*", v["ies"]), v["name"]
        assert v["rule"] in SECTION_NUMBERS, v["name"]
        assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", v["name"])
    text = VECTOR_FILE.read_bytes()
    assert b"\r" not in text and text.endswith(b"}\n")


def test_every_row_of_the_file_parses_to_its_expectation():
    for v in _on_disk()["vectors"]:
        assert parse(bytes.fromhex(v["ies"]), v["freq_mhz"], v["capability"]).record() == v["expect"], v["name"]


# --- identities in the file: the closed set --------------------------------------------

def _walk(blob: bytes) -> tuple[list[tuple[int, bytes]], bytes]:
    """(id, body) up to the first element that runs past the end; the tail."""
    out, pos = [], 0
    while pos + 2 <= len(blob) and pos + 2 + blob[pos + 1] <= len(blob):
        out.append((blob[pos], blob[pos + 2:pos + 2 + blob[pos + 1]]))
        pos += 2 + blob[pos + 1]
    return out, blob[pos:]


def _rnr_entries(body: bytes):
    pos = 0
    while pos + 4 <= len(body):
        header = int.from_bytes(body[pos:pos + 2], "little")
        count, length = (header >> 4 & 0xF) + 1, header >> 8
        pos += 4
        for _ in range(count):
            yield body[pos:pos + length], length
            pos += length


def identity_places(blob: bytes) -> list[tuple[str, bytes]]:
    """(kind of place, value) of every place an identity can stand in one
    element list."""
    found = []
    elements, tail = _walk(blob)
    found.append(("tail", tail))
    for eid, body in elements:
        if eid == 0:
            found.append(("ssid", body))
        elif eid == 84:
            found += [("ssid", inner) for inner_id, inner in _walk(body)[0] if inner_id == 0]
            found.append(("tail", _walk(body)[1]))
        elif eid == 7:
            found.append(("country", body[:2]))
        elif eid == 114:
            found.append(("mesh id", body))
        elif eid == 201:
            for entry, length in _rnr_entries(body):
                if length in (7, 8, 9) or length >= 11:
                    found.append(("neighbour address", entry[1:7]))
                if length in (5, 6):
                    found.append(("short ssid", entry[1:5]))
                elif length >= 11:
                    found.append(("short ssid", entry[7:11]))
                if length not in (1, 2, 5, 6, 7, 8, 9) and length < 11:
                    found.append(("unreadable neighbour entry", entry))
        elif eid == 255 and body[:1] == b"\x6b":
            ml = body[1:]
            if len(ml) > 3:
                found.append(("mld address", ml[3:9]))
            if len(ml) >= 3:
                for sub_id, sub in _walk(ml[2 + ml[2]:])[0]:
                    if sub_id == 0 and len(sub) >= 2 and sub[0] >> 5 & 1:
                        found.append(("station address", sub[3:9]))
        elif eid == 221 and len(body) >= 4:
            oui_type = body[:4]
            if oui_type == MS + b"\x04":
                pos = 4
                while pos + 4 <= len(body):
                    t, n = int.from_bytes(body[pos:pos + 2], "big"), int.from_bytes(body[pos + 2:pos + 4], "big")
                    if t in WPS_VALUES:
                        found.append((f"wps {t:#06x}", body[pos + 4:pos + 4 + n]))
                    pos += 4 + n
            elif oui_type not in (MS + b"\x01", MS + b"\x02"):
                found.append(("vendor body", body[4:]))
    return found


def _allowed(kind: str, value: bytes) -> bool:
    zero = not value.strip(b"\x00")
    if kind in ("ssid", "mesh id"):
        return value in NAMES or zero
    if kind == "country":
        return value in COUNTRIES
    if kind in ("neighbour address", "station address"):
        return value in ADDRESSES
    if kind == "mld address":
        return any(a.startswith(value) for a in ADDRESSES)
    if kind == "short ssid":
        return len(value) == 4 and int.from_bytes(value, "little") in SHORT_SSIDS
    if kind.startswith("wps "):
        return value in WPS_VALUES[int(kind[4:], 16)]
    if kind == "vendor body":
        return zero
    if kind == "tail":
        return value in TAILS
    return False


def test_every_identity_in_the_file_is_made_up():
    seen = {}
    bad = []
    for v in _on_disk()["vectors"]:
        for kind, value in identity_places(bytes.fromhex(v["ies"])):
            seen[kind] = seen.get(kind, 0) + 1
            if not _allowed(kind, value):
                bad.append((v["name"], kind))
        e = v["expect"]
        if e["ssid"] is not None and e["ssid"].encode() not in NAMES:
            bad.append((v["name"], "expect ssid"))
        if e["ssid_hex"] is not None and bytes.fromhex(e["ssid_hex"]) not in NAMES:
            bad.append((v["name"], "expect ssid_hex"))
        if e["mld_address"] is not None and e["mld_address"] not in {_text(a) for a in ADDRESSES}:
            bad.append((v["name"], "expect mld_address"))
    assert bad == []
    # every kind of place is looked at at least once
    assert set(seen) >= {"ssid", "country", "mesh id", "neighbour address", "short ssid", "mld address",
                         "station address", "vendor body", *(f"wps {t:#06x}" for t in WPS_VALUES)}


def test_the_identity_check_sees_what_it_is_meant_to():
    outsider = b"Outsider Net"
    assert not _allowed("ssid", outsider)
    assert ("ssid", outsider) in identity_places(ssid(outsider) + RATES)
    assert ("ssid", outsider) in identity_places(BASE + E(84, ssid(outsider)))
    assert ("mesh id", outsider) in identity_places(E(114, outsider))
    far = bytes([0x02, 0, 0, 0, 0, 0x99])
    assert not _allowed("neighbour address", far)
    assert ("neighbour address", far) in identity_places(rnr([(far, NAMES[0])]))
    assert not _allowed("short ssid", zlib.crc32(outsider).to_bytes(4, "little"))
    assert ("mld address", far) in identity_places(multi_link(address=far))
    assert ("station address", far) in identity_places(multi_link(per_sta=far))
    assert not _allowed("country", b"SE")
    assert not _allowed("vendor body", b"\x01")
    assert not _allowed("wps 0x1011", outsider)
    assert not _allowed("tail", b"\x00\x09ab")


# --- the values kept apart ------------------------------------------------------------

def test_the_record_holds_the_record_fields_only():
    result = parse(BASE + TIM + ht_cap(), FREQ_24, ESS)
    assert tuple(result.record()) == RECORD_FIELDS
    assert len(RECORD_FIELDS) == 28 and RECORD_FIELDS[-1] == "complete_ie_list"
    assert not set(KEPT_APART) & set(RECORD_FIELDS)
    assert all(hasattr(result, name) for name in KEPT_APART)


@pytest.mark.parametrize("more, present", [
    (b"", False), (multi_link(3), True), (multi_link(15), True), (multi_link(presence=0), True),
    (multi_link(3, cut=6), True), (multi_link(3, kind=1), False), (X(107, b"\x00"), False),
    (multi_link(3, kind=1) + multi_link(5), True),
])
def test_whether_a_basic_multi_link_element_is_there(more, present):
    """Whatever could be read of it; another variant, or a body too short to
    name one, is none."""
    assert parse(BASE + more, FREQ_6, ESS).has_basic_multi_link is present


def test_a_tim_element_marks_a_beacon():
    assert parse(BASE + TIM, FREQ_24, ESS).has_tim is True
    assert parse(BASE, FREQ_24, ESS).has_tim is False


def test_the_stream_counts_per_phy_kind():
    got = parse(BASE + ht_cap(3) + vht_cap(2) + he_cap(4) + eht_cap(2), FREQ_6, ESS).ap_streams
    assert got == StreamCounts(ht=3, vht=2, he=4, eht=2)
    assert parse(BASE, FREQ_6, ESS).ap_streams == StreamCounts()


def test_an_access_point_s_eht_map_is_read_on_2_4_ghz_too():
    """The 20 MHz-only map is a non-AP station's: an access point whose HE
    channel width set is empty still sends the three-octet map."""
    assert parse(BASE + he_cap(2, width_set=0) + eht_cap(3), FREQ_24, ESS).ap_streams.eht == 3


@pytest.mark.parametrize("blob", [BASE + ht_cap(2, 25), BASE + E(191, bytes(11)), BASE + X(35, bytes(20)),
                                  BASE + X(108, bytes(13)), BASE + ht_cap(0), BASE + eht_cap(0)],
                         ids=["ht-short", "vht-short", "he-short", "eht-short", "ht-no-stream", "eht-no-stream"])
def test_no_stream_count_from_a_short_or_empty_map(blob):
    assert parse(blob, FREQ_6, ESS).ap_streams == StreamCounts()


#: A capabilities element of each kind, by stream count.
_CAPABILITIES = {"ht": ht_cap, "vht": vht_cap, "he": he_cap, "eht": eht_cap}
#: A capabilities element of each kind too short to give a stream count.
_UNUSABLE_CAPABILITIES = {"ht": ht_cap(2, 25), "vht": E(191, bytes(11)), "he": X(35, bytes(20)),
                          "eht": X(108, bytes(13))}


@pytest.mark.parametrize("kind", list(_CAPABILITIES))
def test_a_stream_count_comes_from_the_first_capabilities_element(kind):
    build = _CAPABILITIES[kind]
    for first, second in ((2, 3), (3, 2)):
        got = parse(BASE + build(first) + build(second), FREQ_6, ESS).ap_streams
        assert getattr(got, kind) == first, (first, second)


@pytest.mark.parametrize("kind", list(_UNUSABLE_CAPABILITIES))
def test_an_unusable_first_capabilities_element_gives_no_stream_count(kind):
    usable = _CAPABILITIES[kind](3)
    assert getattr(parse(BASE + usable, FREQ_6, ESS).ap_streams, kind) == 3
    assert getattr(parse(BASE + _UNUSABLE_CAPABILITIES[kind] + usable, FREQ_6, ESS).ap_streams, kind) is None


@pytest.mark.parametrize("blob", [BASE + bytes([5, 4]), BASE + bytes([5, 4, 0])],
                         ids=["header-alone", "header-and-one-octet"])
def test_a_cut_tim_header_gives_no_tim(blob):
    assert parse(blob, FREQ_24, ESS).has_tim is False


@pytest.mark.parametrize("blob", [TIM + BASE, ssid() + TIM + RATES, BASE + TIM, BASE + TIM + TIM],
                         ids=["first", "between", "last", "twice"])
def test_a_whole_tim_in_any_position_gives_one(blob):
    assert parse(blob, FREQ_24, ESS).has_tim is True


@pytest.mark.parametrize("blob, freq, width", [
    (BASE + vht_op(1, 42, 106), FREQ_5, 160),
    (BASE + vht_op(1, 42, 50), FREQ_5, 160),
    (BASE + vht_op(1, 42, 0), FREQ_5, 80),
    (BASE + ht_op(6, 0), FREQ_24, 20),
    (BASE, FREQ_24, None),
    (BASE + he_op(he6(5, 3, 7, 47)), FREQ_6, 160),
], ids=["80-plus-80", "160", "80", "20", "none", "he-80-plus-80"])
def test_the_rate_width_counts_80_plus_80_as_160(blob, freq, width):
    assert parse(blob, freq, ESS).rate_width_mhz == width


@pytest.mark.parametrize("args, error", [
    (("00", FREQ_24, ESS), TypeError), ((BASE, "2437", ESS), TypeError), ((BASE, True, ESS), TypeError),
    ((BASE, FREQ_24, 1.0), TypeError), ((BASE, FREQ_24, -1), ValueError), ((BASE, FREQ_24, 0x10000), ValueError),
])
def test_a_wrong_argument_raises(args, error):
    with pytest.raises(error):
        parse(*args)


def test_the_result_is_frozen():
    result = parse(BASE, FREQ_24, ESS)
    with pytest.raises(AttributeError):
        result.ssid = "other"
    with pytest.raises(TypeError):
        result.generation_basis["ie"] = "ht"
    assert isinstance(result, ParsedElements)
    assert result.generation_basis == {"ie": "legacy-rates", "ignored": None}


def test_the_fields_are_the_record_fields_and_the_values_kept_apart():
    assert tuple(f.name for f in dataclasses.fields(ParsedElements)) == RECORD_FIELDS + KEPT_APART


# --- ties to today's code ----------------------------------------------------------------

def test_band_and_channel_equal_the_frequency_helpers():
    frequencies = range(2300, 7201)
    for f in frequencies:
        got = parse(BASE, f, ESS)
        assert (got.band, got.channel) == (band_for_freq(f), channel_for_freq(f)), f
    assert len(frequencies) == 4901


_PRESENCE = {
    "rates": (E(1, b"\x82"), E(50, b"\x30")),
    "ht": (ht_cap(), ht_op()),
    "vht": (vht_cap(), vht_op(1, 42, 0)),
    "he": (he_cap(), he_op()),
    "eht": (eht_cap(), eht_op()),
}


def test_generation_equals_the_scanner_s_inference():
    """Every combination of the flags infer_generation takes, each flag made
    true by either of its elements, on every band value."""
    rows = 0
    for band, freq in ((None, None), ("2.4", FREQ_24), ("5", FREQ_5), ("6", FREQ_6)):
        for choice in itertools.product(*[(None, 0, 1)] * len(_PRESENCE)):
            flags = {name: c is not None for name, c in zip(_PRESENCE, choice)}
            blob = ssid() + b"".join(_PRESENCE[name][c] for name, c in zip(_PRESENCE, choice) if c is not None)
            got = parse(blob, freq, ESS)
            assert (got.generation, got.generation_basis) == infer_generation(band, flags), (band, flags)
            rows += 1
    assert rows == 4 * 3 ** 5


def _iw_name(name: str) -> str:
    """What iw prints for a suite of this canonical name: its own name for a
    selector it knows, else the selector raw, lower case."""
    selector = _selector(name)
    known = suites.from_selector(selector[0], selector[1], suites.AKM)
    iw = {canonical: printed for printed, canonical in suites.IW_AKM.items()}
    return iw.get(known, f"{selector[0].lower()}:{selector[1]}")


def _selector(name: str) -> tuple[str, int]:
    by_name = {v: k for k, v in CONTRACT_AKMS.items()}
    if name in by_name:
        return "00-0F-AC", by_name[name]
    oui, _, n = name.rpartition(":")
    return oui, int(n)


def _iw_text(rsn_present: bool, akm_field: bool, akm_names, wpa: bool, privacy: bool) -> str:
    text = (f"BSS {_text(ADDRESSES[0])}\n\tfreq: 5180\n"
            f"\tcapability: {'ESS Privacy (0x0011)' if privacy else 'ESS (0x0001)'}\n\tSSID: example\n")
    if rsn_present:
        text += "\tRSN:\t * Version: 1\n\t\t * Group cipher: CCMP\n\t\t * Pairwise ciphers: CCMP\n"
        if akm_field:
            text += "\t\t * Authentication suites: " + " ".join(_iw_name(n) for n in akm_names) + "\n"
        text += "\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)\n"
    if wpa:
        text += ("\tWPA:\t * Version: 1\n\t\t * Group cipher: TKIP\n\t\t * Pairwise ciphers: TKIP\n"
                 "\t\t * Authentication suites: PSK\n")
    return text


def _blob(rsn_present: bool, akm_field: bool, akm_names, wpa: bool) -> bytes:
    blob = BASE
    if rsn_present:
        body = b"\x01\x00" + S(4) + b"\x01\x00" + S(4)
        if akm_field:
            listed = []
            for name in akm_names:
                oui, n = _selector(name)
                listed.append(bytes.fromhex(oui.replace("-", "")) + bytes([n]))
            body += len(listed).to_bytes(2, "little") + b"".join(listed) + b"\x0c\x00"
        blob += E(48, body)
    if wpa:
        blob += WPA
    return blob


#: The AKM names of the contract, written here by hand.
CONTRACT_AKMS = {
    1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256", 7: "TDLS", 8: "SAE",
    9: "FT-SAE", 10: "APPEERKEY", 11: "802.1X-SUITE-B", 12: "802.1X-SUITE-B-192", 13: "FT-802.1X-SHA384",
    14: "FILS-SHA256", 15: "FILS-SHA384", 16: "FT-FILS-SHA256", 17: "FT-FILS-SHA384", 18: "OWE",
    19: "FT-PSK-SHA384", 20: "PSK-SHA384", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY",
}
#: The cipher names of the contract, written here by hand.
CONTRACT_CIPHERS = {
    1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104", 6: "BIP-CMAC-128", 8: "GCMP-128", 9: "GCMP-256",
    10: "CCMP-256", 11: "BIP-GMAC-128", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256",
}
GRID_ITEMS = [*CONTRACT_AKMS.values(), "00-0F-AC:21"]
GRID_SUBSETS = [c for k in range(4) for c in itertools.combinations(GRID_ITEMS, k)]


def test_the_module_s_tables_are_the_contract_s():
    assert AKM_NAMES == CONTRACT_AKMS
    assert CIPHER_NAMES == CONTRACT_CIPHERS


def test_the_label_equals_the_text_path_over_the_grid():
    """RSN present or not, its AKM field present or not, every subset of up
    to three of the contract's AKM names and one raw selector, WPA present or
    not, the Privacy bit set or not: label and "encrypted" equal."""
    rows = 0
    differing = []
    for rsn_present, akm_field, akms, wpa, privacy in itertools.product(
            (False, True), (False, True), GRID_SUBSETS, (False, True), (False, True)):
        rows += 1
        text = parse_scan(_iw_text(rsn_present, akm_field, akms, wpa, privacy))[0]
        raw = parse(_blob(rsn_present, akm_field, akms, wpa), FREQ_5, PRIVACY if privacy else ESS)
        if (text.security, text.encrypted) != (raw.security, raw.encrypted):
            differing.append((rsn_present, akm_field, akms, wpa, privacy, text.security, raw.security))
    assert len(GRID_SUBSETS) == 1 + 23 + 253 + 1771
    assert rows == 2 * 2 * len(GRID_SUBSETS) * 2 * 2
    assert differing == []


#: Selectors the two tables name differently, and what each side gives:
#: (kind, selector) -> (this module, the scanner's suites.py).
DIFFERING_NAMES = {
    ("cipher", ("00-0F-AC", 0)): ("00-0F-AC:0", "USE-GROUP"),
    ("cipher", ("00-0F-AC", 7)): ("00-0F-AC:7", "NO-GROUP-ADDRESSED"),
    ("akm", ("50-6F-9A", 1)): ("50-6F-9A:1", "OSEN"),
    ("akm", ("50-6F-9A", 2)): ("50-6F-9A:2", "DPP"),
}


def _module_name(kind: str, oui: str, n: int) -> str:
    suite = bytes.fromhex(oui.replace("-", "")) + bytes([n])
    if kind == "akm":
        return parse(BASE + rsn(raw_akms=[suite]), FREQ_24, PRIVACY).akm_suites[0]
    return parse(BASE + E(48, b"\x01\x00" + suite), FREQ_24, PRIVACY).group_cipher


def test_the_suite_names_equal_the_scanner_s_tables():
    selectors = {("akm", ("00-0F-AC", n)) for n in range(32)} | {("cipher", ("00-0F-AC", n)) for n in range(32)}
    selectors |= {("akm", key) for key in suites.AKM} | {("cipher", key) for key in suites.CIPHER}
    selectors |= {("akm", ("50-6F-9A", n)) for n in range(4)}
    differing = {}
    for kind, (oui, n) in sorted(selectors):
        mine = _module_name(kind, oui, n)
        theirs = suites.from_selector(oui, n, suites.AKM if kind == "akm" else suites.CIPHER)
        if mine != theirs:
            differing[(kind, (oui, n))] = (mine, theirs)
    assert differing == DIFFERING_NAMES
    for n, name in CONTRACT_AKMS.items():
        assert _module_name("akm", "00-0F-AC", n) == name == suites.AKM[("00-0F-AC", n)]
    for n, name in CONTRACT_CIPHERS.items():
        assert _module_name("cipher", "00-0F-AC", n) == name == suites.CIPHER[("00-0F-AC", n)]


# --- the shared label vectors -------------------------------------------------------------

def _label_rows() -> list[dict]:
    return json.loads(LABEL_FILE.read_text(encoding="utf-8"))["vectors"]


_LABEL_ROWS = _label_rows()


def test_the_label_vectors_are_all_here():
    assert len(_LABEL_ROWS) == 33
    assert [r["id"] for r in _LABEL_ROWS] == list(range(1, 34))


@pytest.mark.parametrize("v", _LABEL_ROWS, ids=[f"row{r['id']:02d}" for r in _LABEL_ROWS])
def test_a_label_vector_through_this_module(v):
    akms = v["akm_suites"] or []
    got = parse(_blob(v["rsn_present"], bool(v["akm_suites_field_present"]), akms, v["wpa_present"]), FREQ_5,
                PRIVACY if v["privacy"] else ESS)
    assert (got.security, got.encrypted) == (v["expected_label"], v["expected_encrypted"])
    if v["rsn_present"] and v["akm_suites_field_present"]:
        assert list(got.akm_suites) == akms


@pytest.mark.parametrize("v", _LABEL_ROWS, ids=[f"row{r['id']:02d}" for r in _LABEL_ROWS])
def test_a_label_vector_through_the_text_path(v):
    akms = v["akm_suites"] or []
    net = parse_scan(_iw_text(v["rsn_present"], bool(v["akm_suites_field_present"]), akms, v["wpa_present"],
                              v["privacy"]))[0]
    assert (net.security, net.encrypted) == (v["expected_label"], v["expected_encrypted"])


# --- the module stands alone --------------------------------------------------------------

def _imports(path: Path) -> list[tuple[str, int]]:
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found += [(alias.name, 0) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append((node.module or "", node.level))
    return found


def test_the_module_imports_nothing_from_the_package():
    found = _imports(MODULE)
    assert all(level == 0 for _name, level in found)
    tops = {name.split(".")[0] for name, _level in found}
    assert tops == {"__future__", "collections", "dataclasses", "types"}


def test_the_module_loads_no_other_part_of_the_package():
    """In a fresh interpreter, importing it loads the packages it lives in and
    nothing else of glimta."""
    code = ("import json, sys, glimta.core.elements, glimta; "
            "print(json.dumps([glimta.__file__, sorted(m for m in sys.modules "
            "if m == 'glimta' or m.startswith('glimta.'))]))")
    done = subprocess.run([sys.executable, "-c", code], check=False, cwd=ROOT, capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr
    where, loaded = json.loads(done.stdout.strip().splitlines()[-1])
    assert Path(where).resolve().parent == GLIMTA
    assert loaded == ["glimta", "glimta.core", MODULE_NAME]


def _absolute(node: ast.ImportFrom, module: str, is_package: bool) -> str:
    if not node.level:
        return node.module or ""
    base = module.split(".")
    if not is_package:
        base = base[:-1]
    base = base[: len(base) - (node.level - 1)]
    return ".".join([*base, *([node.module] if node.module else [])])


def _names_of(source: str, module: str, target: str, is_package: bool = False) -> set[str]:
    """Every way one source names the target module: an import in any
    spelling, or the dotted name as a string (an import by name)."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = _absolute(node, module, is_package)
            found.add(base)
            found.update(f"{base}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.add(node.value)
    return {name for name in found if name == target or name.startswith(target + ".")}


def test_the_importer_sweep_sees_what_it_is_meant_to():
    for source, module in (
        ("from glimta.core import elements\n", "glimta.web.app"),
        ("import glimta.core.elements as e\n", "glimta.cli"),
        ("from glimta.core.elements import parse\n", "glimta.cli"),
        ("from . import elements\n", "glimta.core.capability"),
        ("from .elements import parse\n", "glimta.core.capability"),
        ("from ..elements import parse\n", "glimta.core.models.network"),
        ("import importlib\nimportlib.import_module('glimta.core.elements')\n", "glimta.cli"),
    ):
        assert _names_of(source, module, MODULE_NAME), source
    for source, module in (
        ("from glimta.core import rates\n", "glimta.web.app"),
        ("from . import elements\n", "glimta.core.models.network"),
        ("import glimta.core.elementsx\n", "glimta.cli"),
    ):
        assert not _names_of(source, module, MODULE_NAME), source


def test_the_rate_resolver_and_this_module_do_not_import_each_other():
    rates = GLIMTA / "core" / "rates.py"
    assert not _names_of(rates.read_text(encoding="utf-8"), "glimta.core.rates", MODULE_NAME)
    assert not _names_of(MODULE.read_text(encoding="utf-8"), MODULE_NAME, "glimta.core.rates")


def test_the_module_object_is_the_one_in_this_tree():
    assert Path(elements.__file__).resolve() == MODULE


if __name__ == "__main__":
    VECTOR_FILE.write_bytes(render().encode("ascii"))
