"""A network whose element list is not whole: empty, or without the SSID or
the Supported Rates element, the mark of a list that was cut. What an element
in it gives is a value like any other; what would rest on an element being
absent is unknown, and has no key in a record."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from glimta.cli import render_table
from glimta.core.export import scan_to_csv
from glimta.core.hedy_payload import build_scan_payload
from glimta.core.models import ScanResult
from glimta.core.models.link import Link
from glimta.core.models.network import BSS_LOAD_FIELDS, OPTIONAL_SECURITY_FIELDS, Network
from glimta.core.scan_schema import read_record
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.heard import network_of_heard
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.nl80211 import BssEntry
from glimta.web.app import create_app, scan_payload
from scanner_seam import bssid, element
from test_page_pins import render

VECTORS = json.loads((Path(__file__).parent / "vectors" / "ie-parser-vectors-v2.json").read_bytes())["vectors"]
NAME, RATES = element(0, b"example"), element(1, b"\x82\x84")
RSN = element(48, bytes.fromhex("0100" "000fac04" "0100" "000fac04" "0100" "000fac02" "0000"))
FT_RSN = element(48, bytes.fromhex("0100" "000fac04" "0100" "000fac04" "0100" "000fac04" "0000"))
WPA, WPS = element(221, bytes.fromhex("0050f201")), element(221, bytes.fromhex("0050f204"))
LOAD = element(11, bytes([3, 0, 30, 0, 0]))
HT, VHT = element(45, bytes(26)), element(191, bytes(12))
HT_OPERATION = element(61, bytes([36, 5]) + bytes(20))
HE = element(255, bytes([35]) + bytes(21))
EHT = element(255, bytes([108]) + bytes(11))


def vht_operation(code: int) -> bytes:
    return element(192, bytes([code, 42, 0, 0, 0]))


def he_operation() -> bytes:
    """HE Operation with its 6 GHz field: 80 MHz around segment 7."""
    return element(255, bytes([36]) + (1 << 17).to_bytes(3, "little") + bytes(3) + bytes([5, 2, 7, 0, 0]))


def eht_operation(told: bool) -> bytes:
    """EHT Operation, with its width (320 MHz) or without the field."""
    return element(255, bytes([106, int(told)]) + bytes(4) + (bytes([4, 15, 31]) if told else b""))


def heard(elements: bytes, freq_mhz: int = 5180, capability: int | None = 0x0011) -> Network:
    network = network_of_heard(bssid=bssid(1), freq_mhz=freq_mhz, capability=capability, elements=elements)
    assert isinstance(network, Network)
    return network


def record_of(elements: bytes, **given) -> dict:
    return heard(elements, **given).to_record()


#: The keys of a record that a list without any of the elements they rest on
#: leaves out.
LEFT_OUT = {*OPTIONAL_SECURITY_FIELDS, *BSS_LOAD_FIELDS}


# --- what is not said -------------------------------------------------------------------


@pytest.mark.parametrize("elements", [b"", NAME, RATES, NAME + b"\x01\x08\x82"],
                         ids=["none", "no rates", "no name", "cut in the rates"])
def test_nothing_is_said_that_rests_on_an_absent_element(elements):
    record = record_of(elements)
    assert not LEFT_OUT & set(record)
    assert (record["generation"], record["generation_basis"]) == (None, {"ie": None, "ignored": None})
    assert (record["encrypted"], record["security"]) == (True, None)
    assert record["hidden"] is False


def test_a_whole_list_says_no():
    record = record_of(NAME + RATES)
    assert LEFT_OUT <= set(record)
    assert (record["mfp"], record["group_cipher"], record["pairwise_ciphers"], record["akm_suites"]) == (
        "no_rsn", "no_rsn", [], [])
    assert [record[key] for key in ("wps", "rm_neighbor_report", "bss_transition", "ft")] == [False] * 4
    assert (record["station_count"], record["channel_utilisation"]) == (None, None)
    assert record["generation_basis"] == {"ie": "legacy-rates", "ignored": None}


@pytest.mark.parametrize("capability, said", [
    (0x0011, {"encrypted": True, "security": None}), (0x0001, {"encrypted": False, "security": "Open"}), (None, {})])
def test_without_a_security_element_only_the_privacy_bit_speaks(capability, said):
    for elements in (b"", NAME):
        record = record_of(elements, capability=capability)
        assert {key: record[key] for key in ("encrypted", "security") if key in record} == said


def test_a_whole_list_without_a_capability_field_is_open_as_before():
    record = record_of(NAME + RATES, capability=None)
    assert (record["encrypted"], record["security"]) == (False, "Open")


# --- what is still said -----------------------------------------------------------------


@pytest.mark.parametrize("element_there, said", [
    (RSN, {"encrypted": True, "security": "WPA2", "mfp": "none", "group_cipher": "CCMP-128",
           "pairwise_ciphers": ["CCMP-128"], "akm_suites": ["PSK"], "ft": False}),
    (FT_RSN, {"security": "WPA2", "akm_suites": ["FT-PSK"], "ft": True}),
    (WPA, {"encrypted": True, "security": "WPA"}),
    (WPS, {"wps": True}),
    (element(70, b"\x02"), {"rm_neighbor_report": True}),
    (element(70, b"\x00"), {"rm_neighbor_report": False}),
    (element(127, bytes([0, 0, 8])), {"bss_transition": True}),
    (element(127, bytes(3)), {"bss_transition": False}),
    (LOAD, {"station_count": 3, "channel_utilisation": 30}),
    (element(11, b"\x03"), {"station_count": None, "channel_utilisation": None}),
    (EHT, {"generation": 7, "generation_basis": {"ie": "eht", "ignored": None}}),
], ids=["rsn", "ft", "wpa", "wps", "rm", "rm without the bit", "ext cap", "ext cap without the bit", "load",
        "a load of another length", "eht"])
def test_a_value_an_element_gives_is_written(element_there, said):
    record, bare = record_of(NAME + element_there), record_of(NAME)
    assert {key: record[key] for key in said} == said
    groups = ({"mfp", "group_cipher", "pairwise_ciphers", "akm_suites", "ft"}, set(BSS_LOAD_FIELDS),
              {"generation", "generation_basis"}, {"encrypted", "security"})
    may_change = set(said).union(*(group for group in groups if group & set(said)))
    assert {key: record.get(key) for key in {*record, *bare} - may_change} == {
        key: bare.get(key) for key in {*record, *bare} - may_change}


@pytest.mark.parametrize("name, hidden", [(b"", True), (bytes(6), True), (b"example", False)])
def test_an_empty_name_that_was_heard_is_hidden(name, hidden):
    assert heard(element(0, name)).hidden is hidden


@pytest.mark.parametrize("there", [HT, HT + VHT, HE, HT + VHT + HE])
def test_an_older_generation_is_not_concluded(there):
    assert heard(NAME + RATES + there).generation in (4, 5, 6)
    assert (heard(NAME + there).generation, heard(NAME + there).generation_basis) == (None, {"ie": None, "ignored": None})


def test_an_element_that_was_disregarded_is_not_named_either():
    assert heard(NAME + RATES + VHT, freq_mhz=2412).generation_basis["ignored"] == "vht-on-2.4"
    assert heard(NAME + VHT, freq_mhz=2412).generation_basis == {"ie": None, "ignored": None}


WIDTH = ("width_mhz", "center_freq_mhz", "center_freq2_mhz", "center_source")


@pytest.mark.parametrize("freq_mhz, there, width", [
    (2412, HT_OPERATION, (40, 2422, None, "ht")),
    (5180, HT_OPERATION, None),
    (5180, HT_OPERATION + vht_operation(0), (40, 5190, None, "ht")),
    (5180, vht_operation(1), (80, 5210, None, "vht")),
    (5975, he_operation(), None),
    (5975, he_operation() + eht_operation(False), (80, 5985, None, "he-6ghz")),
    (5975, eht_operation(True), (320, 6105, None, "eht-6ghz")),
], ids=["2.4 ht", "5 ht alone", "5 ht after vht", "5 vht", "6 he alone", "6 he after eht", "6 eht"])
def test_a_width_is_written_where_the_first_source_of_the_band_was_heard(freq_mhz, there, width):
    whole, cut = (heard(start + there, freq_mhz=freq_mhz) for start in (NAME + RATES, NAME))
    assert whole.width_mhz is not None
    assert tuple(getattr(cut, key) for key in WIDTH) == (width or (None,) * 4)
    if width is not None:
        assert tuple(getattr(whole, key) for key in WIDTH) == width


# --- the vectors ------------------------------------------------------------------------


def of_vector(vector: dict) -> Network:
    return heard(bytes.fromhex(vector["ies"]), freq_mhz=vector["freq_mhz"], capability=vector["capability"])


def test_the_vectors_with_a_list_that_is_not_whole():
    cut = [v for v in VECTORS if not v["expect"]["complete_ie_list"]]
    assert len(cut) == 14
    for vector in cut:
        record, expect = of_vector(vector).to_record(), vector["expect"]
        assert "no_rsn" not in record.values() and [] not in record.values(), vector["name"]
        assert record["generation"] in (None, 7), vector["name"]
        for key in set(record) & set(expect) - {"ssid", "security", "generation", "generation_basis"} - set(WIDTH):
            assert record[key] == expect[key], (vector["name"], key)


def test_a_vector_with_a_whole_list_says_yes_or_no_about_everything():
    for vector in VECTORS:
        if vector["expect"]["complete_ie_list"]:
            record = of_vector(vector).to_record()
            assert {*LEFT_OUT, "encrypted", "security"} <= set(record), vector["name"]
            assert record["generation"] == vector["expect"]["generation"], vector["name"]


# --- a file, the rules, a payload, the screens ----------------------------------------------


def scan(*networks: Network) -> ScanResult:
    return ScanResult(networks=list(networks), interface="wlan0", source="iw:wlan0",
                      scanned_at="2026-01-01T10:00:00+00:00")


@pytest.mark.parametrize("elements", [b"", NAME, NAME + RSN, NAME + LOAD, NAME + element(11, b"\x03"), NAME + RATES])
@pytest.mark.parametrize("capability", [None, 0x0001, 0x0011])
def test_a_record_reads_back_as_it_was_written(elements, capability):
    written = json.loads(json.dumps(scan(heard(elements, capability=capability)).to_record()))
    assert read_record(written).result.to_record() == written


def test_a_file_that_says_nothing_about_security_reads_as_unknown_and_one_that_says_half_as_before():
    given = scan(heard(NAME)).to_record()
    network = given["networks"][0]
    del network["encrypted"], network["security"]
    assert read_record(given).result.networks[0].encrypted is None
    network["security"] = None
    assert read_record(given).result.networks[0].encrypted is False


def test_no_rule_concludes_from_an_absent_element():
    """The own network, connected, with a list that is not whole."""
    entry = BssEntry(bytes([2, 0, 0, 0, 0, 1]), 5180, None, NAME + HT + HT_OPERATION, -5000, status=1)
    (network,) = networks_of([entry])
    data, _ = build_scan_payload(
        [network], link=Link(connected=True, bssid=network.bssid, ssid=network.ssid, freq_mhz=5180),
        source="iw:wlan0")
    results = data["findings"]["results"]
    (row,) = results["security.own"]["value"]["bss"]
    assert (row["label"], row["class"], row["flags"]) == (None, None, [])
    assert set(row["not_recorded"]) == {"mfp", "group_cipher", "pairwise_ciphers", "akm_suites", "wps"}
    assert results["security.own"]["value"]["classes_present"] == []
    assert results["generation.connected"] == {"status": "unknown", "reason": "generation_unknown"}
    assert results["load.connected"] == {"status": "unknown", "reason": "field_not_recorded"}
    assert results["width.narrow_high_band"]["status"] == "unknown"


def test_a_payload_has_null_and_no_word_for_absence():
    data, _ = build_scan_payload([heard(NAME + HT, capability=None)], source="iw:wlan0")
    (network,) = data["networks"]
    assert (network["encrypted"], network["security"], network["generation"]) == (None, None, None)
    assert "no_rsn" not in json.dumps(network) and "unsaid" not in network


def test_the_table_and_the_csv_show_the_unknown():
    network = heard(NAME + HT, capability=None)
    row = render_table([network]).splitlines()[2].split()
    # The band is two words; then the channel, width, signal, security, generation, age.
    assert row[2:] == ["5", "GHz", "36", *["-"] * 5]
    line = scan_to_csv(scan(network).to_dict()).splitlines()[1]
    assert ",Open," not in line and "false" in line  # hidden is still known


NO_SECURITY = "This network's data arrived incomplete, so its security is unknown."
NO_GENERATION = "This network's data arrived incomplete, so its WiFi generation is unknown."

_CELLS = """
    const cells = (table) => {
      const heads = [...table.querySelectorAll("thead th")].map((th) => th.firstChild.textContent);
      const cell = (tr, name) => { const td = tr.children[heads.indexOf(name)]; return [td.textContent, td.title]; };
      return Object.fromEntries([...table.querySelectorAll("tbody tr")].map((tr) =>
        [tr.dataset.bssid.slice(-2), [cell(tr, "Security"), cell(tr, "Generation")]]));
    };
    const table = d.getElementById("table");
    await wait(() => table.querySelector("tbody tr"));
"""


class Cut(MockScanner):
    def scan(self, requested=None) -> ScanResult:
        entries = [BssEntry(bytes([2, 0, 0, 0, 0, last]), 5180, capability, elements, -5000)
                   for last, capability, elements in ((1, None, NAME), (2, 0x0011, NAME), (3, 0x0011, NAME + RATES),
                                                      (4, 0x0001, NAME + RATES))]
        return scan(*networks_of(entries))


def test_the_page_says_that_the_data_was_incomplete_and_names_no_absent_element():
    out = render("/", """
    const table = d.getElementById("table");
    await wait(() => table.querySelector("tbody tr"));
    const heads = [...table.querySelectorAll("thead th")].map((th) => th.firstChild.textContent);
    const cell = (tr, name) => { const td = tr.children[heads.indexOf(name)]; return [td.textContent, td.title]; };
    out.rows = Object.fromEntries([...table.querySelectorAll("tbody tr")].map((tr) =>
      [tr.dataset.bssid.slice(-2), [cell(tr, "Security"), cell(tr, "Generation")]]));
""", app=create_app(Cut()))
    no_element, legacy = "Privacy bit is set but no security IE is present", "only legacy rates (802.11a/b/g)"
    assert out["rows"] == {
        "01": [["-", NO_SECURITY], ["-", NO_GENERATION]],
        "02": [["encrypted?", NO_SECURITY], ["-", NO_GENERATION]],
        "03": [["encrypted?", no_element], ["-", legacy]],
        "04": [["Open", ""], ["-", legacy]],
    }


class CutWithValues(MockScanner):
    """Lists without the rates, one with an RSN element and one with an EHT
    element: a value that was heard has no reason to be unknown."""

    def scan(self, requested=None) -> ScanResult:
        return scan(*networks_of([BssEntry(bytes([2, 0, 0, 0, 0, last]), 5180, 0x0011, NAME + more, -5000)
                                  for last, more in ((1, RSN), (2, HT + HE + EHT))]))


def test_the_page_gives_a_known_value_no_reason_to_be_unknown():
    out = render("/", _CELLS + "out.rows = cells(table);", app=create_app(CutWithValues()))
    assert out["rows"]["01"] == [["WPA2", ""], ["-", NO_GENERATION]]
    security, generation = out["rows"]["02"]
    assert security == ["encrypted?", NO_SECURITY]
    assert generation[0] == "WiFi 7" and generation[1] != NO_GENERATION


def test_a_scan_answer_drawn_as_a_card_says_the_same_and_an_opened_file_does_not_know():
    out = render("/", _CELLS + """
    const box = d.createElement("div"); box.className = "panel hedy-card"; d.body.appendChild(box);
    const drawn = async (scan) => { box.textContent = ""; w.hedyDrawScan(box, scan); return cells(box.querySelector("table")); };
    out.card = await drawn(await (await w.fetch("/api/scan")).json());
    out.live = cells(table);
    const record = await (await w.fetch("/api/export.json")).json();
    const { ref } = await (await w.fetch("/api/history/import?mode=view",
      { method: "POST", body: JSON.stringify(record) })).json();
    out.opened = await drawn((await (await w.fetch("/api/history/scan?ref=" + encodeURIComponent(ref))).json()).scan);
""", app=create_app(Cut()))
    assert out["card"] == out["live"]
    assert out["live"]["01"] == [["-", NO_SECURITY], ["-", NO_GENERATION]]
    assert out["opened"]["01"] == [["-", ""], ["-", ""]]


def test_the_scan_answer_says_which_lists_were_incomplete_beside_the_record():
    result = scan(heard(NAME), heard(NAME + RATES), heard(RATES), Network(bssid=bssid(4), ssid="example"))
    assert scan_payload(result)["elements"] == [
        {"incomplete": True, "no_name": False}, {"incomplete": False, "no_name": False},
        {"incomplete": True, "no_name": True}, None]
    assert "elements" not in result.to_dict() and "no_name" not in json.dumps(result.to_record())


@pytest.mark.parametrize("elements, no_name", [
    (RATES, True), (RATES + HT, True), (NAME + RATES, False), (b"", False),
    (element(0, b"") + RATES, False), (element(0, b"a" * 33) + RATES, False),
    (RATES + b"\x00\x08exa", False), (RATES + b"\x00", False),
], ids=["rates only", "two elements", "a name", "nothing", "a hidden name", "a name too long",
        "cut in the name", "cut after one octet"])
def test_a_network_sent_no_name_only_when_its_list_ends_without_one(elements, no_name):
    assert heard(elements).elements.no_name is no_name
