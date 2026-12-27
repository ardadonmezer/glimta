"""not_applicable_fields and not_available_fields: what a record says of the
fields that do not apply to a network, and of those that could not be
collected in the whole scan. Written only where the record itself shows it,
never empty, never beside a value; no payload has them."""

from __future__ import annotations

import json
from datetime import timezone

import pytest

from fixture_files import every_recording, fixture
from glimta.core.anonymise import anonymise
from glimta.core.export import scan_to_csv, scan_to_json
from glimta.core.hedy_payload import build_scan_payload, build_session_payload, build_snapshot_payload
from glimta.core.models import ScanResult
from glimta.core.models.network import BSS_LOAD_FIELDS, MLD_FIELDS, OPTIONAL_SECURITY_FIELDS, Network
from glimta.core.scan_schema import read_record
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.heard import claims_of, network_of_heard
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.nl80211 import BssEntry
from glimta.core.scanner.real import RealScanner
from glimta.web.app import scan_payload
from scanner_seam import bssid, element, entry, kernel_has

NA, NAV = "not_applicable_fields", "not_available_fields"
CENTRE = "center_freq2_mhz"
NAME, RATES = element(0, b"example"), element(1, b"\x82\x84")
MLD = bytes([2, 0, 0, 0, 0, 0xAB])
MULTI_LINK = element(255, bytes([107, 0x10, 0, 8]) + MLD + bytes([3]))
UNREADABLE = element(255, bytes([107, 0x10, 0, 1]))
HT_20, HT_40 = element(61, bytes([36, 0]) + bytes(20)), element(61, bytes([36, 5]) + bytes(20))
VHT_80_80 = element(192, bytes([1, 42, 155, 0, 0]))


def heard(last: int, elements: bytes = NAME + RATES, freq_mhz: int = 2412) -> Network:
    network = network_of_heard(bssid=bssid(last), freq_mhz=freq_mhz, capability=1, elements=elements)
    assert isinstance(network, Network)
    return network


def listed(*networks: Network) -> list[set]:
    return [set(names) for names in claims_of(networks).not_applicable]


# --- the claims ----------------------------------------------------------------------


@pytest.mark.parametrize("elements, freq_mhz, claimed", [
    (NAME + RATES, 2412, False), (NAME + RATES + HT_20, 2412, True), (NAME + HT_40, 2412, True),
    (NAME + RATES + VHT_80_80, 5180, False), (b"", 2412, False)])
def test_a_second_centre_does_not_apply_to_a_known_width_that_is_not_80_80(elements, freq_mhz, claimed):
    assert listed(heard(1, elements, freq_mhz)) == [{CENTRE} if claimed else set()]


def test_the_multi_link_fields_do_not_apply_where_another_network_shows_them():
    whole, cut, none = heard(1), heard(2, NAME), heard(3, b"")
    assert listed(whole, cut, none) == [set(), set(), set()]
    assert listed(whole, heard(4, NAME + RATES + MULTI_LINK), cut, none) == [set(MLD_FIELDS), set(), set(), set()]


def test_an_element_whose_address_could_not_be_read_shows_nothing_and_is_not_absent():
    unreadable, whole = heard(1, NAME + RATES + UNREADABLE), heard(2)
    assert listed(unreadable, whole) == [set(), set()]
    assert listed(unreadable, whole, heard(3, NAME + RATES + MULTI_LINK)) == [set(), set(MLD_FIELDS), set()]


def test_nothing_was_available_only_where_no_network_came_with_an_element():
    every = {*MLD_FIELDS, *OPTIONAL_SECURITY_FIELDS, *BSS_LOAD_FIELDS}
    found = claims_of([heard(1, b""), heard(2, b"")])
    assert set(found.not_available) == every and len(found.not_available) == 12
    assert found.not_applicable == ((), ())
    assert claims_of([heard(1, b""), heard(2)]).not_available == ()
    assert claims_of([heard(1, NAME)]).not_available == ()
    assert claims_of([]) == type(found)((), ())


def test_a_network_that_knows_no_element_list_claims_nothing():
    known = Network(bssid=bssid(1), width_mhz=20)
    assert claims_of([known, heard(4, NAME + RATES + MULTI_LINK)]).not_applicable == ((), ())
    assert claims_of([known]).not_available == ()


# --- a scan and its record --------------------------------------------------------------


def scan(*entries: BssEntry) -> ScanResult:
    scanner = RealScanner(scan_via="direct", **kernel_has(*entries))
    return scanner._result_of("wlan0", networks_of, entries)


MIXED = (entry(1, more=HT_40), entry(2, more=MULTI_LINK, freq_mhz=5955), entry(3, None, more=HT_20),
         entry(4, more=VHT_80_80, freq_mhz=5180))


def test_a_listed_field_has_no_key_and_an_unlisted_network_no_list():
    record = scan(*MIXED).to_record()
    assert [set(n.get(NA, ())) for n in record["networks"]] == [
        {CENTRE, *MLD_FIELDS}, set(), {CENTRE}, set(MLD_FIELDS)]
    for network in record["networks"]:
        assert network.get(NA) != []
        assert not set(network.get(NA, ())) & set(network)
    assert NA not in record and NAV not in record


def test_a_scan_without_any_element_says_what_was_not_available():
    nothing = scan(BssEntry(bytes([2, 0, 0, 0, 0, 1]), 2412, 1), BssEntry(bytes([2, 0, 0, 0, 0, 2]), 5180, 0x11))
    record = nothing.to_record()
    assert set(record[NAV]) == {*MLD_FIELDS, *OPTIONAL_SECURITY_FIELDS, *BSS_LOAD_FIELDS}
    assert not any(set(record[NAV]) & set(network) or NA in network for network in record["networks"])
    assert [n["encrypted"] for n in record["networks"]] == [False, True]


def test_an_empty_scan_has_no_list():
    record = scan().to_record()
    assert record["networks"] == [] and not {NA, NAV} & set(record)


def test_without_the_lists_a_record_is_the_page_s_own_form():
    result = scan(*MIXED)
    record = result.to_record()
    for network, shown in zip(record["networks"], result.to_dict()["networks"], strict=True):
        network.pop(NA, None)
        assert {key: shown[key] for key in network} == network
        assert all(shown[key] is None for key in set(shown) - set(network))
    assert not {NA, NAV} & set(json.dumps(scan_payload(result)).split('"'))


@pytest.mark.parametrize("path", every_recording(), ids=lambda path: path.name)
def test_a_scan_read_from_text_writes_no_list(path):
    record = json.dumps(MockScanner(scan_fixture=path).scan().to_record())
    assert NA not in record and NAV not in record


# --- a file ----------------------------------------------------------------------------


@pytest.mark.parametrize("entries", [MIXED, (BssEntry(bytes([2, 0, 0, 0, 0, 1]), 2412, 1),), ()])
def test_a_record_reads_back_and_is_written_the_same(entries):
    written = json.loads(json.dumps(scan(*entries).to_record()))
    read = read_record(written).result
    assert read.to_record() == written
    assert read.to_dict() == {**scan(*entries).to_dict(), "scanned_at": read.scanned_at}


@pytest.mark.parametrize("index", range(4))
def test_a_scan_of_another_platform_keeps_every_value_and_claim(index):
    given = json.loads(fixture("android-snapshot-synthetic-v1.json").read_bytes())["scans"][index]
    written = json.loads(json.dumps(read_record(given).result.to_record()))
    assert read_record(written).result == read_record(given).result
    assert {key: written.get(key, "absent") for key in given if key != "networks"} == {
        key: value for key, value in given.items() if key != "networks"}
    assert "interface" not in written  # the file says that it does not apply
    for before, after in zip(given["networks"], written["networks"], strict=True):
        assert {key: after.get(key, "absent") for key in before} == before


def record(*networks: dict, **top) -> dict:
    return {"schema_version": 3, "scanned_at": "2026-01-01T10:00:00+00:00", "source_platform": "linux",
            "networks": [{"bssid": bssid(at), "vendor": None, "generation_basis": {"ie": None, "ignored": None}, **n}
                         for at, n in enumerate(networks, 1)], **top}


def lists_of(given: dict) -> tuple:
    result = read_record(given).result
    return [n.not_applicable for n in result.networks], result.not_applicable, result.not_available


ADDRESS = {"mld_address": MLD.hex(":")}


@pytest.mark.parametrize("given, kept", [
    (record({NA: ["mld_address"]}), ([()], (), ())),
    (record({NA: ["mld_address"]}, ADDRESS), ([("mld_address",), ()], (), ())),
    (record({NA: ["mld_address"]}, {"mld_address": None}), ([("mld_address",), ()], (), ())),
    (record({"mld_address": None, NA: ["mld_address"]}), ([()], (), ())),
    (record({}, **{NA: ["mld_address", "interface"]}), ([()], ("interface",), ())),
    (record({"mlo_link_id": None}, **{NAV: ["mlo_link_id", "wps"]}), ([()], (), ("wps",))),
    (record({NA: ["a_later_field", "wps", "wps"]}, **{NAV: ["a_later_field"]}), ([("wps",)], (), ())),
])
def test_a_claim_the_record_does_not_show_is_not_carried_on(given, kept):
    assert lists_of(given) == kept


@pytest.mark.parametrize("name", ["hidden", "generation_basis", "vendor_basis", "station_count", "encrypted"])
def test_a_field_with_no_null_is_left_out_when_it_is_listed(name):
    given = record({NA: [name]})
    written = read_record(given).result.to_record()
    assert name not in written["networks"][0]
    assert read_record(written).result.to_record() == written


def test_a_file_cannot_set_what_only_a_scan_knows():
    given = record({"elements": {"received": True}, "not_applicable": ["wps"], "unsaid": ["wps"]},
                   not_available=["wps"])
    network = read_record(given).result.networks[0]
    assert (network.elements, network.not_applicable, set(network.unsaid)) == (None, (), set(BSS_LOAD_FIELDS))
    assert read_record(given).result.not_available == ()


# --- where they do not go ----------------------------------------------------------------


@pytest.mark.parametrize("build", [
    lambda s: build_scan_payload(s[0].networks, source=s[0].source)[0],
    lambda s: build_session_payload(s, tz=timezone.utc)[0],
    lambda s: build_snapshot_payload(s, "s", tz=timezone.utc)[0],
    lambda s: anonymise(s[0].networks, source=s[0].source)[0],
    lambda s: scan_to_csv(s[0].to_dict()),
], ids=["scan", "session", "snapshot", "anonymised file", "csv"])
@pytest.mark.parametrize("entries", [MIXED, (BssEntry(bytes([2, 0, 0, 0, 0, 1]), 2412, 1),)])
def test_no_payload_and_no_table_has_them(build, entries):
    with_them, without = [], []
    for at in ("2026-01-01T10:00:00+00:00", "2026-01-01T10:01:00+00:00"):
        for into in (with_them, without):
            into.append(scan(*entries))
            into[-1].scanned_at = at
    for result in without:
        result.not_available = ()
        for network in result.networks:
            network.not_applicable = ()
    assert '_fields"' in scan_to_json(with_them[0].to_record())
    assert build(with_them) == build(without)
    assert NA not in json.dumps(build(with_them)) and NAV not in json.dumps(build(with_them))
