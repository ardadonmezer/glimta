"""glimta.core.scanner.bss: from an entry of the kernel's scan table to a
Network.

The element bytes are built here. What a record holds is written out by
hand, and where the iw text parser has a word for the same BSS - the names,
one full network - the two are compared: a record does not say which way it
was read.
"""

from __future__ import annotations

import dataclasses
import struct

import pytest

from glimta.core import elements
from glimta.core.models.network import BSS_LOAD_FIELDS, OPTIONAL_SECURITY_FIELDS, ElementList, Network
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.scanner.nl80211 import BssEntry
from glimta.core.scanner.ssid import as_printed, ssid_of
from scanner_seam import bssid, element, entry

RSN_PSK = element(48, bytes.fromhex("0100" "000fac04" "0100" "000fac04" "0100" "000fac02" "0000"))


def one(record: BssEntry) -> Network:
    (network,) = networks_of([record])
    return network


# --- one whole network -----------------------------------------------------------------

#: A 5 GHz network, 80 MHz wide on channel 36, and what iw prints for it.
WHOLE = entry(
    1, b"example", freq_mhz=5180, capability=0x0011, signal_mbm=-5500,
    last_seen_boottime_ns=1_000_250_999_999, status=1,
    more=(RSN_PSK
          + element(11, struct.pack("<HBH", 3, 128, 0))
          + element(45, bytes(26))
          + element(61, bytes([36, 0x05]) + bytes(20))
          + element(191, bytes(12))
          + element(192, bytes([1, 42, 0, 0, 0]))))
WHOLE_TEXT = """\
BSS 02:00:00:00:00:01(on wlp2s0) -- associated
\tlast seen: 1000.250s [boottime]
\tfreq: 5180.0
\tcapability: ESS Privacy (0x0011)
\tsignal: -55.00 dBm
\tSSID: example
\tRSN:\t * Version: 1
\t\t * Group cipher: CCMP
\t\t * Pairwise ciphers: CCMP
\t\t * Authentication suites: PSK
\t\t * Capabilities: 1-PTKSA-RC 1-GTKSA-RC (0x0000)
\tBSS Load:
\t\t * station count: 3
\t\t * channel utilisation: 128/255
\t\t * available admission capacity: 0 [*32us]
\tHT capabilities:
\t\tCapabilities: 0x00
\tHT operation:
\t\t * primary channel: 36
\t\t * secondary channel offset: above
\t\t * STA channel width: any
\tVHT capabilities:
\t\tVHT Capabilities (0x00000000):
\tVHT operation:
\t\t * channel width: 1 (80 MHz)
\t\t * center freq segment 1: 42
\t\t * center freq segment 2: 0
"""


def test_a_whole_network():
    network = one(WHOLE)
    assert (network.bssid, network.ssid, network.hidden) == (bssid(1), "example", False)
    assert (network.freq_mhz, network.band, network.channel) == (5180, "5", 36)
    assert (network.width_mhz, network.center_freq_mhz) == (80, 5210)
    assert (network.signal_dbm, network.last_seen_boottime_s, network.age_s) == (-55.0, 1000.25, None)
    assert (network.encrypted, network.associated, network.station_count) == (True, True, 3)
    assert network.channel_utilisation == 128
    assert (network.group_cipher, network.pairwise_ciphers, network.akm_suites) == (
        "CCMP-128", ["CCMP-128"], ["PSK"])


def test_every_field_is_the_one_the_text_gives():
    (from_text,) = parse_scan(WHOLE_TEXT)
    network = one(WHOLE)
    assert network == from_text
    # What only the element bytes tell: iw's text has no list to know of.
    assert (network.elements, from_text.elements) == (ElementList(received=True, whole=True, multi_link=False), None)


def test_every_record_keeps_its_place_and_its_own_values():
    networks = networks_of([entry(2, b"two", freq_mhz=5180), entry(1, b"one"), entry(3, None)])
    assert [(n.bssid, n.ssid, n.freq_mhz) for n in networks] == [
        (bssid(2), "two", 5180), (bssid(1), "one", 2412), (bssid(3), None, 2412)]
    assert networks_of([]) == []


def test_the_vendor_is_decided_over_the_whole_scan(monkeypatch):
    from glimta.core.scanner import bss
    asked = []
    original = bss.vendors_for_scan
    monkeypatch.setattr(bss, "vendors_for_scan", lambda found: asked.append(list(found)) or original(found))
    networks_of([entry(1), entry(2)])
    assert asked == [[bssid(1), bssid(2)]]


# --- names ------------------------------------------------------------------------------

NAMES = {
    "utf-8": ("Çay evi".encode(), "Çay evi", False),
    "not utf-8": (b"caf\xe9-1", r"caf\xe9-1", False),
    "utf-8 cut at octet 32": ("é".encode().rjust(33, b"a")[:32], "a" * 31 + r"\xc3", False),
    "an escape character": (b"ab\x1b[31mcd", r"ab\x1b[31mcd", False),
    "a direction override": ("ab\u202ecd".encode(), r"ab\xe2\x80\xaecd", False),
    "octet 0x0a": (b"ab\ncd", r"ab\x0acd", False),
    "a NUL inside": (b"ab\0cd", r"ab\x00cd", False),
    "a backslash": (b"a\\b", "a\\b", False),
    "a written escape": (b"caf\\xe9", "caf\\xe9", False),
    "a space at the end": (b"abc ", "abc ", False),
    "empty": (b"", None, True),
    "all NUL": (bytes(8), None, True),
    "no SSID element": (None, None, False),
    "longer than a name may be": (b"a" * 33, None, False),
}


def _printed(name: bytes | None) -> str:
    """iw's SSID line."""
    if name is None:
        return ""
    if len(name) > 32:
        return f"\tSSID: <invalid: {len(name)} bytes:{''.join(f' {octet:02x}' for octet in name)}>\n"
    return f"\tSSID: {as_printed(name)}\n"


@pytest.mark.parametrize("case", [case for case in NAMES if case != "no SSID element"])
def test_a_name_is_the_string_the_text_path_gives(case):
    octets, _expected, hidden = NAMES[case]
    network = one(entry(1, octets))
    (from_text,) = parse_scan(f"BSS {bssid(1)}(on wlp2s0)\n\tfreq: 2412.0\n{_printed(octets)}")
    assert (network.ssid, network.hidden) == (from_text.ssid, from_text.hidden)
    assert network.hidden is hidden


@pytest.mark.parametrize("case", list(NAMES))
def test_a_name_as_a_record_holds_it(case):
    octets, expected, hidden = NAMES[case]
    assert ssid_of(octets) == (expected, hidden)


def test_without_an_ssid_element_the_name_is_unknown_and_only_the_text_says_hidden():
    """iw prints no line then, and the text parser cannot tell why."""
    network = one(entry(1, None))
    (from_text,) = parse_scan(f"BSS {bssid(1)}(on wlp2s0)\n\tfreq: 2412.0\n")
    assert (network.ssid, network.hidden) == (None, False)
    assert (from_text.ssid, from_text.hidden) == (None, True)


def test_the_first_of_two_names_counts():
    assert one(entry(1, b"first", more=element(0, b"second"))).ssid == "first"


# --- an element that holds text ----------------------------------------------------------

def test_an_entry_gives_one_record_whatever_its_device_name_holds():
    """The WPS device name holds text written like another BSS block. One
    record, with the values of the entry's own fields."""
    text = (f"\nBSS {bssid(9)}(on wlp2s0) -- associated\n\tfreq: 5180\n"
            "\tsignal: -10.00 dBm\n\tSSID: other\n").encode()
    wps = element(221, bytes.fromhex("0050f204") + struct.pack(">HHB", 0x104A, 1, 0x10)
                  + struct.pack(">HH", 0x1011, len(text)) + text)
    plain, holding = entry(1, b"example", status=None), entry(1, b"example", more=wps, status=None)
    network = one(holding)
    assert (network.bssid, network.ssid, network.freq_mhz) == (bssid(1), "example", 2412)
    assert (network.signal_dbm, network.associated, network.wps) == (-50.0, False, True)
    assert dataclasses.replace(network, wps=False) == one(plain)


# --- the entry's own fields ----------------------------------------------------------------

@pytest.mark.parametrize("marks, expected", [
    ((None, None, None), [False, False, False]),
    ((None, 1, None), [False, True, False]),
    ((1, 1, 1), [True, True, True]),
    ((0, 2, 1), [False, False, True]),
])
def test_the_association_is_what_the_kernel_says_of_each_entry(marks, expected):
    """0 is "authenticated" and 2 "IBSS joined": neither is a connection."""
    networks = networks_of([entry(n, status=mark) for n, mark in enumerate(marks, 1)])
    assert [n.associated for n in networks] == expected


@pytest.mark.parametrize("mbm, dbm", [(-5500, -55.0), (-5550, -55.5), (0, 0.0), (None, None),
                                      (2_000_000_000, None), (-2_000_000_000, None)])
def test_the_signal(mbm, dbm):
    assert one(entry(1, signal_mbm=mbm)).signal_dbm == dbm


@pytest.mark.parametrize("nanoseconds, seconds", [
    (1_000_250_000_000, 1000.25), (1_000_250_999_999, 1000.25), (999_999, 0.0), (None, None), (2**64 - 1, None)])
def test_the_last_seen_time_is_cut_to_the_millisecond(nanoseconds, seconds):
    assert one(entry(1, last_seen_boottime_ns=nanoseconds)).last_seen_boottime_s == seconds


@pytest.mark.parametrize("freq", [None, 0, 2**32 - 1])
def test_a_frequency_that_is_none_leaves_the_place_unknown(freq):
    network = one(entry(1, freq_mhz=freq))
    assert (network.freq_mhz, network.band, network.channel) == (None, None, None)
    assert network.ssid == "example"


def test_an_entry_with_nothing_but_its_address():
    (network,) = networks_of([BssEntry(bytes([2, 0, 0, 0, 0, 1]))])
    (from_text,) = parse_scan(f"BSS {bssid(1)}(on wlp2s0)\n")
    # The text parser knows no element list: it says open, no RSN, no WPS.
    assert (from_text.encrypted, from_text.mfp, from_text.wps) == (False, "no_rsn", False)
    unknown = dict.fromkeys(("encrypted", "security", *OPTIONAL_SECURITY_FIELDS))
    assert dataclasses.asdict(network) == {
        **dataclasses.asdict(from_text), **unknown, "hidden": False, "unsaid": BSS_LOAD_FIELDS,
        "generation_basis": {"ie": None, "ignored": None},
        "elements": {"received": False, "whole": False, "multi_link": False,
                     "no_name": False}}


def test_elements_that_are_cut_keep_what_came_before():
    network = one(entry(1, more=b"\x30\x14\x01"))
    assert (network.bssid, network.ssid) == (bssid(1), "example")


# --- where the element parser says it does not know -------------------------------------------

def test_without_a_capability_field_a_network_is_open_as_from_the_text():
    """elements.parse says None there; the record field is a plain bool and
    the text path, which finds no Privacy word, says open."""
    record = entry(1, capability=None)
    assert elements.parse(record.elements, 2412, None).encrypted is None
    network = one(record)
    (from_text,) = parse_scan(f"BSS {bssid(1)}(on wlp2s0)\n\tfreq: 2412.0\n\tSSID: example\n")
    assert (network.encrypted, network.security) == (from_text.encrypted, from_text.security)
    assert network.encrypted is False


@pytest.mark.parametrize("selector", ["000fac00", "000fac07", "506f9a01", "506f9a02", "0010187f"])
def test_a_suite_has_the_name_the_text_path_gives_it(selector):
    """What iw prints for a suite it has no name for is the raw selector."""
    raw = bytes.fromhex(selector)
    rsn = element(48, bytes.fromhex("0100") + raw + bytes.fromhex("0100") + raw + bytes.fromhex("0100") + raw
                  + bytes(2))
    shown = f"{raw[0]:02x}-{raw[1]:02x}-{raw[2]:02x}:{raw[3]}"
    if raw[:3] == b"\x00\x0f\xac":
        cipher = {0: "Use group cipher suite", 7: "NO-GROUP"}[raw[3]]
        akm = {0: shown, 7: "TDLS/TPK"}[raw[3]]
    else:
        cipher = akm = shown
    (from_text,) = parse_scan(f"BSS {bssid(1)}(on wlp2s0)\n\tfreq: 2412.0\n\tcapability: ESS Privacy (0x0011)\n"
                              f"\tRSN:\t * Version: 1\n\t\t * Group cipher: {cipher}\n"
                              f"\t\t * Pairwise ciphers: {cipher}\n\t\t * Authentication suites: {akm}\n")
    network = one(entry(1, capability=0x0011, more=rsn))
    assert (network.group_cipher, network.pairwise_ciphers, network.akm_suites, network.security) == (
        from_text.group_cipher, from_text.pairwise_ciphers, from_text.akm_suites, from_text.security)
