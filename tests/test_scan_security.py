"""RSN details, WPS, 802.11k/v/r and legacy rates in the scan.

None on these fields means NOT RECORDED (an old scan file); a parsed scan
always writes a value. The per-fixture counts below were taken with grep/awk
over the raw files, independently of the parser, and written as literals.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fixture_files import every_recording

from glimta.core.models import Network, ScanResult
from glimta.core.models.network import OPTIONAL_SECURITY_FIELDS
from glimta.core.scan_schema import InvalidScanRecord, read_record, validate
from glimta.core.scanner.iw_parser import parse_block, parse_scan, split_blocks

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
ALL_RADIOS = FIXTURES / "wifi7-ap-scan-all-radios.txt"
WLP2S0 = FIXTURES / "ax210-scan-paired.txt"
AX56_SCAN = FIXTURES / "ax56-scan-2.4-5ghz.txt"


def _block_at(path: Path, line_no: int) -> tuple[str, Network]:
    """The BSS whose block contains line `line_no` (1-based), and that line."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = max(i for i in range(line_no) if lines[i].startswith("BSS "))
    end = next((i for i in range(line_no, len(lines)) if lines[i].startswith("BSS ")), len(lines))
    return lines[line_no - 1], parse_block("\n".join(lines[start:end]))


def _parse(path: Path) -> list[Network]:
    return parse_scan(path.read_text(encoding="utf-8"))


# --- MFP, ciphers, AKMs --------------------------------------------------------


def _capabilities_line(path: Path, rsn_line: int) -> str:
    """The RSN element starting at `rsn_line` has its Capabilities four lines on."""
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines[rsn_line - 1].startswith("\tRSN:")
    return lines[rsn_line + 3]


def test_mfp_required():
    _, net = _block_at(ALL_RADIOS, 1648)          # the RSN element of an SAE BSS
    assert "MFP-required MFP-capable" in _capabilities_line(ALL_RADIOS, 1648)
    assert (net.mfp, net.akm_suites, net.security) == ("required", ["SAE"], "WPA3")
    # Canonical names: iw's "CCMP" is CCMP-128.
    assert (net.group_cipher, net.pairwise_ciphers) == ("CCMP-128", ["CCMP-128"])


def test_mfp_capable_on_a_transition_network():
    _, net = _block_at(WLP2S0, 214)             # the RSN element of a PSK+SAE BSS
    line = _capabilities_line(WLP2S0, 214)
    assert "MFP-capable" in line and "MFP-required" not in line
    assert (net.mfp, net.akm_suites, net.security) == ("capable", ["PSK", "SAE"], "WPA2/WPA3")


def test_mfp_none_on_psk_without_the_bits():
    """ax56-scan-2.4-5ghz: 17 RSN elements, 2 MFP-capable, 0 MFP-required
    (grep) -> 15 with neither bit, every one PSK."""
    nets = _parse(AX56_SCAN)
    none = [n for n in nets if n.mfp == "none"]
    assert len(none) == 15
    assert all(n.akm_suites == ["PSK"] for n in none)


def test_an_open_network_has_no_rsn():
    """wifi7-ap-scan-all-radios: four BSSes with no Privacy bit and no RSN/WPA element."""
    open_nets = [n for n in _parse(ALL_RADIOS) if n.security == "Open"]
    assert len(open_nets) == 4
    for n in open_nets:
        assert (n.mfp, n.group_cipher, n.pairwise_ciphers, n.akm_suites, n.ft) == (
            "no_rsn", "no_rsn", [], [], False,
        )


def test_gcmp_256_then_ccmp():
    line, net = _block_at(WLP2S0, 454)
    assert line.strip() == "* Pairwise ciphers: GCMP-256 CCMP"
    assert net.pairwise_ciphers == ["GCMP-256", "CCMP-128"]


def test_sae_with_ft_sae():
    line, net = _block_at(ALL_RADIOS, 279)
    assert line.strip() == "* Authentication suites: SAE FT/SAE"
    assert (net.akm_suites, net.ft, net.security) == (["SAE", "FT-SAE"], True, "WPA3")


def _synthetic(akms: str, extra: str = "") -> Network:
    text = (
        "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n"
        "\tfreq: 5180\n"
        "\tcapability: ESS Privacy (0x0011)\n"
        "\tSSID: x\n"
        "\tRSN:\t * Version: 1\n"
        "\t\t * Group cipher: CCMP\n"
        "\t\t * Pairwise ciphers: CCMP\n"
        f"\t\t * Authentication suites: {akms}\n"
        "\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)\n"
        + extra
    )
    return parse_scan(text)[0]


@pytest.mark.parametrize("akms, label, ft", [
    ("FT/PSK", "WPA2", True),       # was None before FT was read
    ("FT/SAE", "WPA3", True),
    ("PSK FT/PSK", "WPA2", True),
    ("PSK", "WPA2", False),
    ("SAE", "WPA3", False),
    ("PSK SAE", "WPA2/WPA3", False),
])
def test_ft_suites_label_as_their_base(akms, label, ft):
    net = _synthetic(akms)
    assert (net.security, net.ft, net.mfp) == (label, ft, "none")


def test_the_wpa_elements_suites_are_not_mixed_in():
    extra = ("\tWPA:\t * Version: 1\n"
             "\t\t * Group cipher: TKIP\n"
             "\t\t * Pairwise ciphers: TKIP\n"
             "\t\t * Authentication suites: PSK\n")
    net = _synthetic("SAE", extra)
    assert (net.group_cipher, net.pairwise_ciphers, net.akm_suites) == (
        "CCMP-128", ["CCMP-128"], ["SAE"])


# --- WPS, 802.11k/v/r, per fixture ---------------------------------------------

# wps: lines "\tWPS:"; nr: "\t\t\tNeighbor Report" under RM enabled capabilities;
# bt: "\t\t * BSS Transition" under Extended capabilities; ft: RSN
# "Authentication suites:" lines with an FT/ token. Counted with grep.
_COUNTS = {
    "wifi7-ap-scan-all-radios.txt": (1, 13, 19, 4),
    "wifi7-ap-scan-6ghz-with-neighbours.txt": (1, 5, 11, 1),
    "wifi7-ap-scan-6ghz-single-bss.txt": (0, 1, 1, 1),
    "ax210-scan-2.4-5ghz.txt": (1, 4, 8, 0),
    "ax210-scan-paired.txt": (1, 2, 5, 0),
    "ax56-scan-paired.txt": (5, 9, 14, 0),
    "intel-scan-2.4ghz.txt": (2, 1, 3, 0),
    "intel-scan-single-band.txt": (0, 0, 1, 0),
    "ax56-scan-wpa3.txt": (2, 7, 13, 0),
    "ax56-scan-2.4-5ghz.txt": (5, 8, 16, 0),
    "ax56-scan-null-ssid.txt": (3, 7, 11, 0),
}


@pytest.mark.parametrize("name", sorted(_COUNTS))
def test_wps_and_80211kvr_counts(name):
    nets = _parse(FIXTURES / name)
    got = (
        sum(n.wps for n in nets),
        sum(n.rm_neighbor_report for n in nets),
        sum(n.bss_transition for n in nets),
        sum(n.ft for n in nets),
    )
    assert got == _COUNTS[name]
    # Parsed means recorded: never None.
    for n in nets:
        assert all(getattr(n, key) is not None for key in OPTIONAL_SECURITY_FIELDS)


# --- legacy rates ------------------------------------------------------------------


def _all_scans():
    for path in every_recording():
        text = path.read_text(encoding="utf-8")
        if any(line.startswith("BSS ") for line in text.splitlines()):
            yield path.name, parse_scan(text)


def test_legacy_rates_and_no_ie_are_told_apart():
    """The recorded scans hold 21 BSSes with no generation: 11 on 2.4 GHz
    with only legacy Supported rates, 10 on 5 GHz with no rates element at
    all (awk over the raw blocks gives the same 11)."""
    legacy = [(name, n) for name, nets in _all_scans() for n in nets
              if n.generation_basis["ie"] == "legacy-rates"]
    blank = [(name, n) for name, nets in _all_scans() for n in nets
             if n.generation_basis["ie"] == "no-generation-ie"]
    assert len(legacy) == 11 and {n.band for _, n in legacy} == {"2.4"}
    assert len(blank) == 10 and {n.band for _, n in blank} == {"5"}
    assert all(n.generation is None for _, n in legacy + blank)


# --- the file: round trip and not-recorded ---------------------------------------


def test_a_new_scan_keeps_every_new_field_through_json():
    nets = _parse(ALL_RADIOS)
    result = ScanResult(networks=nets, interface="wlan0", source="mock:x")
    loaded = read_record(json.loads(json.dumps(result.to_dict()))).result
    for before, after in zip(nets, loaded.networks):
        for key in OPTIONAL_SECURITY_FIELDS:
            assert getattr(after, key) == getattr(before, key), key


def test_an_old_file_loads_the_new_fields_as_not_recorded():
    record = ScanResult(networks=_parse(ALL_RADIOS), interface="wlan0").to_dict()
    for network in record["networks"]:
        for key in OPTIONAL_SECURITY_FIELDS:
            network.pop(key)
    loaded = read_record(record).result
    for n in loaded.networks:
        assert all(getattr(n, key) is None for key in OPTIONAL_SECURITY_FIELDS)
    # ... and it round-trips without gaining them.
    assert all(not set(OPTIONAL_SECURITY_FIELDS) & set(n.to_dict()) for n in loaded.networks)


@pytest.mark.parametrize("key, bad", [
    ("mfp", 1), ("wps", "yes"), ("akm_suites", "PSK"), ("pairwise_ciphers", [1]),
])
def test_the_schema_checks_the_new_keys_when_present(key, bad):
    record = ScanResult(networks=_parse(ALL_RADIOS)[:1]).to_dict()
    record["networks"][0][key] = bad
    with pytest.raises(InvalidScanRecord):
        validate(record)
