"""An element that iw prints twice in one BSS block.

The rule the parser follows, and these tests hold:

- an element whose fields are read is read from its first occurrence only,
  also when that first one is unusable; nothing is filled in from a second;
- the operating width passes to the next kind of element, never to a second
  element of the same kind;
- an element of which only the presence counts (WPA, WPS) counts wherever it
  stands among the vendor elements.

Every case is parsed three times: with A alone, with B alone, and with A then
B. A and B alone must differ, or the third result could not tell them apart.

All input is synthetic. The lines have the shape iw prints; the "<invalid: ..."
value of an element with a wrong length is built after the message format in
the iw binary, as no recording holds one.
"""

from __future__ import annotations

from typing import NamedTuple

import pytest

from glimta.core.scanner.iw_parser import parse_scan

#: Made up and locally administered, built from parts.
BSSID = ":".join(("02", "00", "5e", "00", "00", "01"))

NAME = "\tSSID: example\n"
OTHER_NAME = "\tSSID: Quiet Orchard\n"
EMPTY_NAME = "\tSSID: \n"
WMM = "\tWMM:\t * Parameter version 1\n\t\t * BE: CW 15-1023, AIFSN 3\n"
WPA = (
    "\tWPA:\t * Version: 1\n"
    "\t\t * Group cipher: TKIP\n"
    "\t\t * Pairwise ciphers: TKIP\n"
    "\t\t * Authentication suites: PSK\n"
)
WPS = "\tWPS:\t * Version: 1.0\n"


def invalid(element: str, body: bytes) -> str:
    """The element with a length iw does not accept."""
    return f"\t{element}: <invalid: {len(body)} bytes: {body.hex(' ')}>\n"


def ds(channel: int) -> str:
    return f"\tDS Parameter set: channel {channel}\n"


def bss_load(stations: int, utilisation: int) -> str:
    return (
        "\tBSS Load:\n"
        f"\t\t * station count: {stations}\n"
        f"\t\t * channel utilisation: {utilisation}/255\n"
        "\t\t * available admission capacity: 0 [*32us]\n"
    )


def ht_operation(primary: int, offset: str, width: str) -> str:
    return (
        "\tHT operation:\n"
        f"\t\t * primary channel: {primary}\n"
        f"\t\t * secondary channel offset: {offset}\n"
        f"\t\t * STA channel width: {width}\n"
    )


def vht_operation(width: str, segment1: int, segment2: int) -> str:
    return (
        "\tVHT operation:\n"
        f"\t\t * channel width: {width}\n"
        f"\t\t * center freq segment 1: {segment1}\n"
        f"\t\t * center freq segment 2: {segment2}\n"
    )


def he_operation(*info: int) -> str:
    """With the five octets of its 6 GHz Operation Information."""
    return (
        "\tHE Operation:\n"
        "\t\tHE Operation Parameters: (0x000000)\n"
        "\t\t\t6 GHz Operation Information Present\n"
        f"\t\t6 GHz Operation Information: 0x{bytes(info).hex()}\n"
    )


def eht_operation(*info: int) -> str:
    """With the three octets of its EHT Operation Information."""
    return (
        "\tEHT Operation:\n"
        "\t\tEHT Operation Parameters: (0x00)\n"
        f"\t\tEHT Operation Info: 0x{bytes(info).hex()}\n"
    )


def rsn(cipher: str, akm: str, capabilities: str) -> str:
    return (
        "\tRSN:\t * Version: 1\n"
        f"\t\t * Group cipher: {cipher}\n"
        f"\t\t * Pairwise ciphers: {cipher}\n"
        f"\t\t * Authentication suites: {akm}\n"
        f"\t\t * Capabilities: {capabilities}\n"
    )


def rm_enabled(octet: int, bit: str) -> str:
    return (
        "\tRM enabled capabilities:\n"
        f"\t\tCapabilities: 0x{octet:02x} 0x00 0x00 0x00 0x00\n"
        f"\t\t\t{bit}\n"
    )


def extended(bit: str) -> str:
    return f"\tExtended capabilities:\n\t\t * {bit}\n"


RSN_PSK = rsn("CCMP", "PSK", "1-PTKSA-RC 1-GTKSA-RC (0x0000)")
RSN_FT_SAE = rsn("GCMP-256", "FT/SAE", "1-PTKSA-RC 1-GTKSA-RC MFP-required MFP-capable (0x00c0)")
NEIGHBOR_REPORT = rm_enabled(0x02, "Neighbor Report")
LINK_MEASUREMENT = rm_enabled(0x01, "Link Measurement")


class Case(NamedTuple):
    fields: tuple[str, ...]
    a: str
    b: str
    a_alone: tuple
    b_alone: tuple
    freq: int = 2437
    #: What stands in the block before and after the two elements.
    before: str = NAME
    after: str = ""


SSID = ("ssid", "hidden")
CHANNEL = ("channel", "channel_source")
LOAD = ("station_count", "channel_utilisation")
WIDTH = ("width_mhz", "center_freq_mhz", "center_freq2_mhz", "center_source")
SECURITY = ("security", "group_cipher", "pairwise_ciphers", "akm_suites", "mfp", "ft")

HT_20 = ht_operation(6, "no secondary", "20 MHz")
HT_40 = ht_operation(9, "above", "any")
VHT_80 = vht_operation("1 (80 MHz)", 42, 0)
VHT_160 = vht_operation("1 (80 MHz)", 42, 50)
VHT_SEE_HT = vht_operation("0 (20 or 40 MHz)", 0, 0)

FIRST = {
    "ssid": Case(SSID, NAME, OTHER_NAME, ("example", False), ("Quiet Orchard", False), before=""),
    "ssid-empty-then-name": Case(SSID, EMPTY_NAME, NAME, (None, True), ("example", False), before=""),
    "ssid-name-then-empty": Case(SSID, NAME, EMPTY_NAME, ("example", False), (None, True), before=""),
    "ds-parameter-set": Case(CHANNEL, ds(1), ds(11), (1, "ds"), (11, "ds")),
    "bss-load": Case(LOAD, bss_load(3, 35), bss_load(515, 128), (3, 35), (515, 128)),
    "ht-operation": Case(
        CHANNEL + WIDTH, HT_20, HT_40,
        (6, "ht", 20, 2437, None, "primary"), (9, "ht", 40, 2447, None, "ht")),
    "vht-operation": Case(
        WIDTH, VHT_80, VHT_160, (80, 5210, None, "vht"), (160, 5250, None, "vht"), freq=5180),
    "he-operation-6ghz": Case(
        WIDTH, he_operation(5, 2, 7, 0, 6), he_operation(5, 0, 5, 0, 6),
        (80, 5985, None, "he-6ghz"), (20, 5975, None, "he-6ghz"), freq=5975),
    "eht-operation": Case(
        WIDTH, eht_operation(2, 7, 0), eht_operation(4, 15, 31),
        (80, 5985, None, "eht-6ghz"), (320, 6105, None, "eht-6ghz"), freq=5975),
    "rsn": Case(
        SECURITY, RSN_PSK, RSN_FT_SAE,
        ("WPA2", "CCMP-128", ["CCMP-128"], ["PSK"], "none", False),
        ("WPA3", "GCMP-256", ["GCMP-256"], ["FT-SAE"], "required", True)),
    "rm-enabled-set-then-clear": Case(
        ("rm_neighbor_report",), NEIGHBOR_REPORT, LINK_MEASUREMENT,
        (True,), (False,)),
    "rm-enabled-clear-then-set": Case(
        ("rm_neighbor_report",), LINK_MEASUREMENT, NEIGHBOR_REPORT,
        (False,), (True,)),
    "extended-set-then-clear": Case(
        ("bss_transition",), extended("BSS Transition"), extended("TFS"), (True,), (False,)),
    "extended-clear-then-set": Case(
        ("bss_transition",), extended("TFS"), extended("BSS Transition"), (False,), (True,)),
}

#: The first one gives nothing: the value is the one the block has without it.
UNUSABLE_FIRST = {
    "ds-parameter-set": Case(
        CHANNEL, invalid("DS Parameter set", b"\x01\x00"), ds(11), (6, "freq"), (11, "ds")),
    "bss-load": Case(
        LOAD, invalid("BSS Load", b"\x01\x00\x10\x00"), bss_load(3, 35), (None, None), (3, 35)),
    "ht-operation": Case(
        CHANNEL + WIDTH, invalid("HT operation", bytes((11, *[0] * 22))), HT_40,
        (6, "freq", None, None, None, None), (9, "ht", 40, 2447, None, "ht")),
}

NEXT_KIND = {
    "vht-says-see-ht": Case(
        WIDTH, VHT_SEE_HT, VHT_80, (40, 5190, None, "ht"), (80, 5210, None, "vht"),
        freq=5180, after=ht_operation(36, "above", "any")),
}

#: A is another vendor element, B the one whose presence counts.
PRESENCE = {
    "wpa-after-wmm": Case(
        ("security", "encrypted"), WMM, WPA, ("WPA2", True), ("WPA/WPA2", True), before=NAME + RSN_PSK),
    "wps-after-wmm": Case(("wps",), WMM, WPS, (False,), (True,)),
}


def read(case: Case, *elements: str) -> tuple:
    text = (
        f"BSS {BSSID}(on wlan0)\n"
        f"\tfreq: {case.freq}.0\n"
        "\tcapability: ESS Privacy (0x0011)\n"
        "\tsignal: -50.00 dBm\n"
        + case.before + "".join(elements) + case.after
    )
    [network] = parse_scan(text)
    record = network.to_dict()
    return tuple(record[field] for field in case.fields)


def check(case: Case, both: tuple) -> None:
    assert case.a_alone != case.b_alone
    assert read(case, case.a) == case.a_alone
    assert read(case, case.b) == case.b_alone
    assert read(case, case.a, case.b) == both


@pytest.mark.parametrize("case", FIRST.values(), ids=FIRST.keys())
def test_the_first_occurrence_is_read(case):
    check(case, both=case.a_alone)


@pytest.mark.parametrize("case", UNUSABLE_FIRST.values(), ids=UNUSABLE_FIRST.keys())
def test_an_unusable_first_one_is_not_replaced_by_the_second(case):
    assert read(case) == case.a_alone
    check(case, both=case.a_alone)


@pytest.mark.parametrize("case", NEXT_KIND.values(), ids=NEXT_KIND.keys())
def test_width_passes_to_the_next_kind_not_to_a_second_of_the_same_kind(case):
    check(case, both=case.a_alone)


@pytest.mark.parametrize("case", PRESENCE.values(), ids=PRESENCE.keys())
def test_presence_counts_after_another_vendor_element(case):
    check(case, both=case.b_alone)
