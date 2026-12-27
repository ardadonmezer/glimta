"""Canonical suite names.

The tables in glimta/core/scanner/suites.py are the contract: every
Authentication suites and cipher string in the recorded fixtures maps to one
canonical name, and the security labels stay what they were.
"""

from __future__ import annotations

import re
from collections import Counter

import pytest
from fixture_files import every_recording

from glimta.core.scanner import suites
from glimta.core.scanner.iw_parser import parse_scan


# Every Authentication suites / cipher string in the recorded fixtures (grep
# over fixtures/*.txt and glimta/core/scanner/mock_fixtures/*.txt, the files
# every_recording() reads), mapped by hand to the canonical names.
_SEEN_AKM = {"PSK": "PSK", "SAE": "SAE", "FT/SAE": "FT-SAE",
             "PSK/SHA-256": "PSK-SHA256", "SAE-EXT-KEY": "SAE-EXT-KEY"}
_SEEN_CIPHER = {"CCMP": "CCMP-128", "GCMP-256": "GCMP-256"}


def _scans():
    for path in every_recording():
        text = path.read_text(encoding="utf-8")
        if any(line.startswith("BSS ") for line in text.splitlines()):
            yield path.name, text


def test_every_string_in_the_fixtures_has_a_canonical_name():
    akm, cipher = set(), set()
    for _, text in _scans():
        for line in text.splitlines():
            key, _, value = line.strip().lstrip("* ").partition(": ")
            if key == "Authentication suites":
                akm.update(value.split())
            elif key in ("Group cipher", "Pairwise ciphers"):
                cipher.update(value.split())
    assert akm == set(_SEEN_AKM) and cipher == set(_SEEN_CIPHER)
    for raw, name in _SEEN_AKM.items():
        assert suites.parse_akms(raw) == [name]
        assert name in suites.AKM.values()
    for raw, name in _SEEN_CIPHER.items():
        assert suites.parse_ciphers(raw) == [name]
        assert name in suites.CIPHER.values()


def test_every_parsed_suite_is_canonical_or_raw():
    raw = re.compile(r"^[0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2}:\d+$")
    akms, ciphers = set(suites.AKM.values()), set(suites.CIPHER.values())
    for _, text in _scans():
        for n in parse_scan(text):
            for a in n.akm_suites:
                assert a in akms or raw.match(a), a
            for c in [*n.pairwise_ciphers, *([n.group_cipher] if n.group_cipher != "no_rsn" else [])]:
                assert c in ciphers or raw.match(c), c


@pytest.mark.parametrize("line, expected", [
    ("IEEE 802.1X", ["802.1X"]),
    ("FT/IEEE 802.1X", ["FT-802.1X"]),
    ("IEEE 802.1X FT/IEEE 802.1X", ["802.1X", "FT-802.1X"]),
    ("IEEE 802.1X/SHA-256 PSK", ["802.1X-SHA256", "PSK"]),
    ("PSK PSK/SHA-256 SAE SAE-EXT-KEY", ["PSK", "PSK-SHA256", "SAE", "SAE-EXT-KEY"]),
])
def test_names_with_spaces_are_matched_not_split(line, expected):
    assert suites.parse_akms(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("00-0f-ac:23", ["00-0F-AC:23"]),        # iw's raw form, lowercase
    ("00-0f-ac:21", ["00-0F-AC:21"]),        # PASN: not verified, stays raw
    ("00-0f-ac:9", ["FT-SAE"]),              # raw but in the list
    ("50-6F-9A:2", ["DPP"]),
    ("50-6f-9a:1", ["OSEN"]),
    ("00-10-18:7", ["00-10-18:7"]),          # unknown vendor suite
    ("PSK 00-0f-ac:23", ["PSK", "00-0F-AC:23"]),
])
def test_raw_selectors(line, expected):
    assert suites.parse_akms(line) == expected


def test_raw_cipher_selector():
    assert suites.parse_ciphers("00-0f-ac:10 00-0f-ac:3") == ["CCMP-256", "00-0F-AC:3"]
    assert suites.parse_ciphers("Use group cipher suite") == ["USE-GROUP"]


def _rsn(akms=None, pairwise="CCMP", group="CCMP", ft_only=False):
    lines = ["BSS aa:bb:cc:dd:ee:ff(on wlan0)", "\tfreq: 5180",
             "\tcapability: ESS Privacy (0x0011)", "\tSSID: x", "\tRSN:\t * Version: 1"]
    if group is not None:
        lines.append(f"\t\t * Group cipher: {group}")
    if pairwise is not None:
        lines.append(f"\t\t * Pairwise ciphers: {pairwise}")
    if akms is not None:
        lines.append(f"\t\t * Authentication suites: {akms}")
    lines.append("\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)")
    return parse_scan("\n".join(lines) + "\n")[0]


@pytest.mark.parametrize("akms, ft", [
    ("FT/SAE", True), ("FT/PSK", True), ("FT/SAE-EXT-KEY", True), ("SAE", False),
    ("PSK PSK/SHA-256", False), ("SAE-EXT-KEY", False), ("IEEE 802.1X", False),
])
def test_ft_from_the_canonical_names(akms, ft):
    assert _rsn(akms).ft is ft


def test_a_short_rsn_element_takes_the_standard_defaults():
    """Not seen in any capture; iw 6.17 itself prints default names
    for a short element (its "%s" format strings), so this shape reaches the
    parser only from another source - it is tested synthetically."""
    net = _rsn(akms=None)
    assert (net.akm_suites, net.security) == (["802.1X"], "WPA2-Enterprise")
    assert _rsn("PSK", pairwise=None).pairwise_ciphers == ["CCMP-128"]
    assert _rsn("PSK", group=None).group_cipher == "CCMP-128"
    assert _rsn("PSK").akm_suites == ["PSK"]


# The security label of every BSS in every fixture, counted per label before
# the canonical suite names came in. They must not change a single one.
_LABELS_BEFORE = {
    "wifi7-ap-scan-all-radios.txt": {"Open": 4, "WPA/WPA2": 1, "WPA2": 11, "WPA3": 6},
    "wifi7-ap-scan-6ghz-with-neighbours.txt": {"None": 1, "Open": 1, "WPA2": 8, "WPA3": 3},
    "wifi7-ap-scan-6ghz-single-bss.txt": {"WPA3": 1},
    "ax210-scan-2.4-5ghz.txt": {"None": 1, "Open": 1, "WPA2": 6, "WPA3": 2},
    "wifi7-router-scan-6ghz-160mhz.txt": {"WPA3": 1},
    "wifi7-router-scan-6ghz-20mhz.txt": {"WPA3": 1},
    "wifi7-router-scan-6ghz-320mhz.txt": {"WPA3": 1},
    "wifi7-router-scan-6ghz-40mhz.txt": {"WPA3": 1},
    "wifi7-router-scan-6ghz-80mhz.txt": {"WPA3": 1},
    "ax210-scan-paired.txt": {
        "None": 1, "Open": 1, "WPA/WPA2": 1, "WPA2": 1, "WPA2/WPA3": 2, "WPA3": 2},
    "ax56-scan-paired.txt": {
        "None": 1, "Open": 1, "WPA2": 5, "WPA2/WPA3": 9},
    "intel-scan-2.4ghz.txt": {"Open": 1, "WPA/WPA2": 1, "WPA2": 3},
    "intel-scan-single-band.txt": {"Open": 1, "WPA2": 1},
    "ax56-scan-wpa3.txt": {"Open": 1, "WPA/WPA2": 1, "WPA2": 11, "WPA3": 2},
    "ax56-scan-2.4-5ghz.txt": {"None": 2, "Open": 1, "WPA/WPA2": 1, "WPA2": 16},
    "ax56-scan-null-ssid.txt": {"None": 2, "Open": 1, "WPA/WPA2": 1, "WPA2": 11},
    "ax56-scan-2.4-5ghz-boottime.txt": {
        "None": 2, "Open": 1, "WPA/WPA2": 1, "WPA2": 16},
}


def test_labels_are_unchanged_for_every_fixture():
    after = {name: dict(Counter(str(n.security) for n in parse_scan(text)))
             for name, text in _scans()}
    assert after == _LABELS_BEFORE
