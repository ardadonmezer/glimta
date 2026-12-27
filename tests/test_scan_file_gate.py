"""A scan record that comes from a file, read through the one gate
(glimta.core.scan_schema.read_record).

The input from another platform is fixtures/android-snapshot-synthetic-v1.json:
a snapshot bundle in the form the Android app writes, every value in it
invented. The bundle itself cannot be imported; each entry of its "scans" is a
single scan record, and those four are read here.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import fields
from datetime import timezone

import pytest
from fastapi.testclient import TestClient

from fixture_files import every_recording, fixture
from glimta import i18n
from glimta.core.hedy_payload import build_session_payload
from glimta.core.models.network import Network, ScanResult
from glimta.core.recording import scans_root
from glimta.core.rules import evaluate_series
from glimta.core.scan_schema import InvalidScanRecord, read_record, validate
from glimta.core.scanner.mock import MockScanner
from glimta.core.session_summary import summarize_session
from glimta.core.vendor import vendors_for_scan
from glimta.i18n import t
from glimta.web.app import create_app

ANDROID = fixture("android-snapshot-synthetic-v1.json")
SCANS = json.loads(ANDROID.read_bytes())["scans"]
#: No fields of a record: mld_keys, unsaid and not_applicable say which keys it
#: has, elements where the network was read from.
MODEL_FIELDS = {f.name for f in fields(Network)} - {"mld_keys", "unsaid", "not_applicable", "elements"}


# --- the synthetic Android scans ----------------------------------------------


def test_the_android_fixture_is_the_file_that_was_handed_over():
    digest = hashlib.sha256(ANDROID.read_bytes()).hexdigest()
    assert [digest[i:i + 16] for i in range(0, 64, 16)] == [
        "5f6fd2165f6c15a3", "b3df6264d153db19", "c41dd69ed4fd46d0", "26b092208acdb4f7"]


def test_each_android_scan_opens_with_all_its_networks():
    results = [read_record(scan).result for scan in SCANS]
    assert [len(r.networks) for r in results] == [14, 11, 14, 14]
    assert [sum(n.associated for n in r.networks) for r in results] == [2, 2, 2, 2]
    assert {(r.source_platform, r.interface) for r in results} == {("android", None)}


def test_the_android_scans_read_as_a_session_are_one_connection_throughout():
    """Each scan marks the two links of one multi-link connection."""
    results = [read_record(scan).result for scan in SCANS]
    summary = summarize_session(results, timezone.utc)
    assert [s.connection for s in summary.scans] == ["connected"] * 4
    assert [len(s.connected_bssids) for s in summary.scans] == [2] * 4
    assert len({s.connection_key for s in summary.scans}) == 1
    found = evaluate_series(summary)
    assert found.subject.basis == "link"
    value = found.results["series.connection"].value
    assert (value["not_connected"], value["connection_unknown"], value["switches"]) == ([], [], [])
    assert build_session_payload(results, tz=timezone.utc)[0]["session"]["scans"][0]["connection"] == "connected"


@pytest.mark.parametrize("index", range(4))
def test_no_value_of_an_android_scan_is_lost_or_changed(index):
    """Every key the model has a field for arrives with the file's value."""
    raw = copy.deepcopy(SCANS[index])
    for written, read in zip(raw["networks"], read_record(SCANS[index]).result.networks, strict=True):
        for key in MODEL_FIELDS & set(written):
            assert getattr(read, key) == written[key], key


# --- a value of the wrong type is unknown, and the scan opens -------------------


def addr(n: int) -> str:
    """A made-up, locally administered address, built from parts."""
    return ":".join(("02", "00", "5e", "00", "53", f"{n:02x}"))


NO_BASIS = {"ie": None, "ignored": None}
#: A network with a value in every field the gate reads, but the two of a
#: multi-link access point (tests/test_multi_link_fields.py) and the octets of
#: a name that is not valid UTF-8 (tests/test_undecodable_name.py).
FULL = {
    "bssid": addr(1), "ssid": "Lantern", "hidden": True, "freq_mhz": 5180, "band": "5", "channel": 36,
    "channel_source": "ht", "width_mhz": 80, "center_freq_mhz": 5210, "center_freq2_mhz": 5530,
    "center_source": "vht", "signal_dbm": -50.5, "last_seen_boottime_s": 4990.0, "age_s": 1.5,
    "encrypted": True, "security": "WPA2", "mfp": "capable", "group_cipher": "CCMP-128",
    "pairwise_ciphers": ["CCMP-128"], "akm_suites": ["PSK"], "wps": True, "rm_neighbor_report": True,
    "bss_transition": True, "ft": True, "generation": 5, "generation_basis": {"ie": "vht", "ignored": None},
    "associated": True, "vendor": "Example Works", "vendor_basis": "oui", "station_count": 3,
    "channel_utilisation": 30,
}
VALUES = {"object": {"a": 1}, "list": [1], "string": "x", "number": 7, "bool": True, "null": None}
#: The JSON types a field may have, by field. A null is listed only where the
#: record format allows one.
NUMBERS = ("freq_mhz", "channel", "width_mhz", "center_freq_mhz", "center_freq2_mhz", "signal_dbm", "generation",
           "station_count", "channel_utilisation")
TEXTS = ("ssid", "band", "channel_source", "center_source", "security", "vendor")
BOOLS = ("hidden", "encrypted", "associated", "wps", "rm_neighbor_report", "bss_transition", "ft")
RIGHT = {
    **dict.fromkeys(NUMBERS, {"number", "null"}), "last_seen_boottime_s": {"number"}, "age_s": {"number"},
    **dict.fromkeys(TEXTS, {"string", "null"}), "mfp": {"string"}, "group_cipher": {"string"},
    "vendor_basis": {"string"}, **dict.fromkeys(BOOLS, {"bool"}),
    "pairwise_ciphers": {"list"}, "akm_suites": {"list"}, "generation_basis": {"object"},
}
#: What unknown is, where it is not None: the model's value for an absent key.
UNKNOWN = {"hidden": False, "encrypted": False, "vendor_basis": "unknown",
           "generation_basis": NO_BASIS}


def record(*networks: dict, **top: object) -> dict:
    return {"schema_version": 3, "scanned_at": "2026-01-01T10:00:00+00:00", "source_platform": "linux",
            "interface": "wlan0", "source": "iw:wlan0", "networks": list(networks), **top}


def read(**changed: object) -> Network:
    return read_record(record({**FULL, **changed})).result.networks[0]


def test_the_table_of_types_covers_every_field_of_a_network():
    assert set(FULL) == MODEL_FIELDS - {"mld_address", "mlo_link_id", "ssid_hex"} == {"bssid", *RIGHT}
    assert read().to_dict() == FULL


@pytest.mark.parametrize("field, kind", [
    (field, kind) for field in sorted(RIGHT) for kind in VALUES if kind not in RIGHT[field]
])
def test_a_value_of_the_wrong_type_is_unknown_and_nothing_else_changes(field, kind):
    changed, whole = read(**{field: VALUES[kind]}), read()
    assert getattr(changed, field) == UNKNOWN.get(field)
    assert type(getattr(changed, field)) is type(UNKNOWN.get(field))
    setattr(changed, field, getattr(whole, field))
    if field == "vendor":  # its basis goes with it
        assert changed.vendor_basis == "unknown"
        changed.vendor_basis = whole.vendor_basis
    assert changed == whole


@pytest.mark.parametrize("field", ["encrypted", "associated", "hidden"])
def test_a_flag_of_the_wrong_type_reads_like_a_flag_that_is_not_there(field):
    absent = {key: value for key, value in FULL.items() if key != field}
    assert read(**{field: 1}) == read_record(record(absent)).result.networks[0]


@pytest.mark.parametrize("field", ["pairwise_ciphers", "akm_suites"])
def test_a_list_of_names_with_something_else_in_it_is_unknown(field):
    assert getattr(read(**{field: ["CCMP-128", 4]}), field) is None


@pytest.mark.parametrize("basis", [{"ie": 7, "ignored": None}, {"ie": "vht", "ignored": ["x"]}, {}, [], "vht", 0, False])
def test_a_basis_that_is_not_two_words_says_nothing(basis):
    assert read(generation_basis=basis).generation_basis == NO_BASIS


def test_a_basis_keeps_its_two_keys_only():
    assert read(generation_basis={"ie": "ht", "other": 1}).generation_basis == {"ie": "ht", "ignored": None}


def test_reading_leaves_the_callers_record_as_it_was():
    given = record({**FULL, "encrypted": 1, "ssid": 7, "generation_basis": None})
    before = copy.deepcopy(given)
    read_record(given)
    assert given == before


# --- a value outside its field's closed list is unknown ---------------------------

RSN = ("WPA2", "WPA3", "WPA2/WPA3", "OWE", "WPA2-Enterprise")
CLOSED = {
    "band": ("2.4", "5", "6"),
    "channel_source": ("ds", "ht", "freq"),
    "security": ("Open", "WPA", *RSN, *(f"WPA/{label}" for label in RSN)),
    "mfp": ("required", "capable", "none", "no_rsn"),
    "vendor_basis": ("oui", "inferred-from-bssid", "unknown"),
}


@pytest.mark.parametrize("field, value", [(field, value) for field in CLOSED for value in CLOSED[field]])
def test_every_member_of_a_closed_list_is_kept(field, value):
    assert getattr(read(**{field: value}), field) == value


@pytest.mark.parametrize("field, value", [
    ("band", "60"), ("band", "2.4 GHz"), ("channel_source", "dsss"), ("channel_source", "HT"),
    ("security", "WPA4"), ("security", "wpa2"), ("security", "open"), ("security", "WPA/WPA"),
    ("security", "WPA/Open"), ("security", ""), ("mfp", "optional"), ("mfp", "Required"),
    ("vendor_basis", "guess"), ("vendor_basis", "OUI"),
])
def test_a_word_outside_its_closed_list_is_unknown(field, value):
    changed, whole = read(**{field: value}), read()
    assert getattr(changed, field) == UNKNOWN.get(field)
    setattr(changed, field, getattr(whole, field))
    assert changed == whole


def test_an_unknown_mfp_is_not_recorded_rather_than_null():
    assert "mfp" not in read(mfp="optional").to_dict()


@pytest.mark.parametrize("value, kept", [(4, 4), (5, 5), (6, 6), (7, 7), (3, None), (8, None), (0, None), (5.0, None)])
def test_a_generation_is_four_to_seven(value, kept):
    assert read(generation=value).generation == kept


@pytest.mark.parametrize("word, kept", [("vht-on-2.4", "vht-on-2.4"), ("vht-band-unknown", "vht-band-unknown"),
                                        ("he-on-2.4", None), ("VHT-on-2.4", None)])
def test_an_unknown_reason_in_a_basis_is_unknown_and_the_element_stays(word, kept):
    assert read(generation_basis={"ie": "ht", "ignored": word}).generation_basis == {"ie": "ht", "ignored": kept}


@pytest.mark.parametrize("word, kept", [
    *((word, True) for word in ("primary", "ht", "vht", "he-6ghz", "he-6ghz-inferred", "eht-6ghz", "android-framework")),
    ("a-later-word", False), ("Android-Framework", False), ("VHT", False)])
def test_where_the_centre_came_from_is_a_word_of_the_reader_or_unknown(word, kept):
    assert read(center_source=word).center_source == (word if kept else None)


@pytest.mark.parametrize("word, kept", [
    *((word, True) for word in ("eht", "he", "vht", "ht", "legacy-rates", "no-generation-ie", "android-framework")),
    ("a-later-word", False), ("Android-Framework", False), ("HE", False)])
def test_the_element_of_a_generation_is_a_word_of_the_reader_or_unknown(word, kept):
    basis = read(generation_basis={"ie": word, "ignored": "vht-on-2.4"}).generation_basis
    assert basis == {"ie": word if kept else None, "ignored": "vht-on-2.4"}


@pytest.mark.parametrize("vendor, basis, read_basis", [
    (None, "oui", "unknown"), (None, "inferred-from-bssid", "unknown"), (None, "unknown", "unknown"),
    (None, None, "unknown"),
    ("Any Name", "oui", "oui"), ("Any Name", "inferred-from-bssid", "inferred-from-bssid"),
    ("Any Name", "unknown", "unknown"), ("Any Name", None, "unknown"),
])
def test_a_vendor_basis_needs_a_vendor(vendor, basis, read_basis):
    """basis None: the file has no key vendor_basis."""
    network = {**FULL, "vendor": vendor, "vendor_basis": basis}
    if basis is None:
        del network["vendor_basis"]
    got = read_record(record(network)).result.networks[0]
    assert (got.vendor, got.vendor_basis) == (vendor, read_basis)


@pytest.mark.parametrize("field, value", [
    ("group_cipher", "00-0F-AC:99"), ("pairwise_ciphers", ["a-later-cipher"]), ("akm_suites", ["00-0F-AC:21"]),
    ("vendor", "Any Name"), ("ssid", "any name"),
])
def test_an_open_ended_field_keeps_any_text(field, value):
    assert getattr(read(**{field: value}), field) == value


# --- the BSSID ------------------------------------------------------------------

LETTERS = "02:00:5e:00:53:" + "ab"


@pytest.mark.parametrize("written", [LETTERS, LETTERS.upper(), LETTERS.replace("5e", "5E")])
def test_a_bssid_is_read_in_lower_case(written):
    assert read(bssid=written).bssid == LETTERS


@pytest.mark.parametrize("written", [
    "", "x", LETTERS[:-3], LETTERS + ":00", LETTERS.replace(":", "-"), LETTERS.replace(":", ""),
    LETTERS[:-1], LETTERS.replace("ab", "ag"), " " + LETTERS, LETTERS + "\n", None, 7, [LETTERS],
])
def test_a_network_whose_bssid_is_no_address_is_refused_like_one_without(written):
    with pytest.raises(InvalidScanRecord) as refused:
        read(bssid=written)
    assert [p.split(" ")[0] for p in refused.value.problems] == ["networks[0].bssid"]
    without = {key: value for key, value in FULL.items() if key != "bssid"}
    with pytest.raises(InvalidScanRecord) as missing:
        read_record(record(without))
    assert missing.value.problems == ["networks[0] missing bssid"]


# --- "does not apply" and "not available" --------------------------------------------

NA, NAV = "not_applicable_fields", "not_available_fields"
OTHER = {"bssid": addr(2), "ssid": "Harbour"}


def problems_of(given: dict) -> list[str]:
    with pytest.raises(InvalidScanRecord) as refused:
        read_record(given)
    return refused.value.problems


@pytest.mark.parametrize("claim", ["station_count", 7, None, True, {"station_count": 1}, ["station_count", 7],
                                   ["station_count", None]])
def test_what_is_not_a_list_of_names_claims_nothing(claim):
    assert read(**{NA: claim}) == read()
    assert read_record(record(FULL, **{NA: claim, NAV: claim})).result.networks == [read()]


def test_a_name_the_format_does_not_have_is_ignored():
    assert read(**{NA: ["a_later_field"], "a_later_field": 5}) == read()
    given = record({**FULL, "a_later_field": 5}, a_later_field=5, **{NA: ["a_later_field"], NAV: ["a_later_field"]})
    assert read_record(given).result.networks == [read()]


@pytest.mark.parametrize("field", ["station_count", "hidden", "center_freq2_mhz", "mfp"])
def test_a_network_that_gives_a_value_it_calls_not_applicable_is_refused(field):
    found = problems_of(record(OTHER, {**FULL, NA: [field]}))
    assert found == [f"networks[1].{field} has a value and is in networks[1].{NA}"]


def test_a_zero_and_a_false_are_values():
    assert problems_of(record({**FULL, "station_count": 0, "wps": False, NA: ["station_count", "wps"]}))


#: A value its field cannot hold, by field: of the wrong type, out of range,
#: outside the closed set.
UNREADABLE = [
    ("center_freq2_mhz", 999_999_999), ("center_freq2_mhz", "5775"), ("center_freq2_mhz", True),
    ("station_count", 70_000), ("station_count", "many"), ("band", "7"), ("mfp", "optional"), ("hidden", 1),
    ("age_s", -1), ("generation_basis", {"ie": "a-later-word", "ignored": None}), ("vendor_basis", "guess"),
    ("mlo_link_id", 15), ("mlo_link_id", -1), ("mlo_link_id", "3"), ("mlo_link_id", True), ("mld_address", "x"),
    ("mld_address", 7), ("mld_address", addr(9).replace(":", "-")),
]


@pytest.mark.parametrize("field, value", UNREADABLE)
def test_a_value_that_could_not_be_read_contradicts_no_list(field, value):
    """It is unknown, like a key that is not there: in the network's own list
    and in both lists of the record."""
    network = {**FULL, field: value}
    plain = read_record(record(network)).result
    assert read_record(record({**network, NA: [field]})).result.to_dict() == plain.to_dict()
    for key in (NA, NAV):
        assert read_record(record(network, **{key: [field]})).result.to_dict() == plain.to_dict()


@pytest.mark.parametrize("field, value", [
    ("center_freq2_mhz", 5775), ("station_count", 65_535), ("band", "5"), ("mfp", "no_rsn"), ("hidden", False),
    ("generation_basis", {"ie": None, "ignored": "vht-on-2.4"}), ("vendor_basis", "oui"), ("mlo_link_id", 14),
    ("mlo_link_id", 3), ("mld_address", addr(9)), ("mld_address", addr(0xAB).upper()), ("pairwise_ciphers", []),
])
def test_a_value_that_was_read_contradicts_each_list(field, value):
    network = {**FULL, field: value}
    assert problems_of(record({**network, NA: [field]})) == [
        f"networks[0].{field} has a value and is in networks[0].{NA}"]
    for key in (NA, NAV):
        assert problems_of(record(network, **{key: [field]})) == [f"networks[0].{field} has a value and is in {key}"]


@pytest.mark.parametrize("network", [
    {**OTHER, "generation_basis": NO_BASIS, NA: ["generation_basis"]},
    {**OTHER, "vendor": None, "vendor_basis": "oui", NA: ["vendor_basis"]},
])
def test_a_field_that_says_it_is_unknown_contradicts_no_list(network):
    assert len(read_record(record(network)).result.networks) == 1


def test_a_manufacturer_worked_out_here_contradicts_no_list():
    """Only the file's own word can contradict the file."""
    scan = copy.deepcopy(SCANS[0])
    scan[NAV] = ["vendor", "vendor_basis"]
    assert read_record(scan).result.to_dict() == read_record(SCANS[0]).result.to_dict()


def test_the_records_own_field_of_the_wrong_type_is_refused_in_a_list_too():
    assert problems_of(record(OTHER, interface=5, **{NA: ["interface"]})) == ["interface has the wrong type: 5"]


@pytest.mark.parametrize("field, value", UNREADABLE)
def test_the_strict_check_goes_by_what_the_file_has(field, value):
    with pytest.raises(InvalidScanRecord) as refused:
        validate(record({**FULL, field: value, NA: [field]}))
    assert f"networks[0].{field} has a value and is in networks[0].{NA}" in refused.value.problems


@pytest.mark.parametrize("key", [NA, NAV])
def test_a_records_list_is_contradicted_by_any_of_its_networks(key):
    found = problems_of(record(OTHER, {**OTHER, "station_count": 3}, **{key: ["station_count"]}))
    assert found == [f"networks[1].station_count has a value and is in {key}"]
    assert len(read_record(record(OTHER, OTHER, **{key: ["station_count"]})).result.networks) == 2


@pytest.mark.parametrize("key", [NA, NAV])
def test_a_records_list_is_contradicted_by_the_records_own_field(key):
    assert problems_of(record(OTHER, **{key: ["interface"]})) == [f"interface has a value and is in {key}"]
    assert read_record(record(OTHER, interface=None, **{key: ["interface"]})).result.interface is None


def test_another_network_may_have_the_field_a_network_says_does_not_apply():
    given = record({**OTHER, NA: ["center_freq2_mhz"]}, FULL)
    assert [n.center_freq2_mhz for n in read_record(given).result.networks] == [None, 5530]


def test_a_null_beside_its_name_in_a_list_is_no_contradiction():
    bare = {**FULL, "center_freq2_mhz": None}
    given = record({**bare, NA: ["center_freq2_mhz"]}, **{NA: ["center_freq2_mhz"], NAV: ["center_freq2_mhz"]})
    assert [n.to_dict() for n in read_record(given).result.networks] == [read(center_freq2_mhz=None).to_dict()]


@pytest.mark.parametrize("field", ["mld_address", "mlo_link_id"])
def test_an_unsupported_multi_link_claim_is_no_claim(field):
    """No network of the record has the key, so nothing shows that the field
    would have been seen: the claim is not believed, and the scan opens."""
    assert read(**{NA: [field]}) == read()


@pytest.mark.parametrize("field, value", [("mld_address", addr(9)), ("mlo_link_id", 0)])
def test_a_multi_link_field_with_a_value_contradicts_the_list_too(field, value):
    assert problems_of(record({**FULL, field: value, NA: [field]}))
    supported = record({**FULL, NA: [field]}, {**OTHER, field: value})
    assert len(read_record(supported).result.networks) == 2


def test_the_model_carries_the_claims_and_the_page_gets_none_of_them():
    bare = {key: value for key, value in FULL.items() if key != "center_freq2_mhz"}
    result = read_record(record({**bare, NA: ["center_freq2_mhz"]}, **{NA: ["ssid_hex"], NAV: ["mlo_link_id"]})).result
    assert result.networks[0].not_applicable == ("center_freq2_mhz",)
    assert (result.not_applicable, result.not_available) == (("ssid_hex",), ("mlo_link_id",))
    assert NA not in result.to_dict() and NAV not in result.to_dict()
    assert result.networks[0].to_dict() == {**FULL, "center_freq2_mhz": None}


# --- the manufacturers of a scan from a program that names none -----------------------


G, A, I = "Google, Inc.", "Atheros Communications, Inc.", "Intel Corporate"
OUI, BORROWED, NONE = "oui", "inferred-from-bssid", (None, "unknown")


def makers(networks) -> list[tuple]:
    return [(n.vendor, n.vendor_basis) for n in networks]


def test_an_android_scan_gets_its_manufacturers_from_the_addresses():
    """The rule of a live scan, for the scan as a whole: an address of a
    manufacturer names it, a local one borrows the name of a relative heard in
    the same scan. In the second scan one of the relatives was not heard."""
    assert not any("vendor" in n or "vendor_basis" in n for scan in SCANS for n in scan["networks"])
    first, second, third, fourth = (makers(read_record(scan).result.networks) for scan in SCANS)
    assert first == [(G, BORROWED), NONE, (G, OUI), (A, BORROWED), NONE, (G, BORROWED), (G, BORROWED), (G, BORROWED),
                     (A, OUI), (G, BORROWED), (G, BORROWED), (A, OUI), (A, OUI), (G, BORROWED)]
    assert second == [NONE, NONE, NONE, (A, BORROWED), NONE, (A, OUI), (A, OUI), NONE, NONE, NONE, NONE]
    assert third == fourth == [
        (G, BORROWED), (I, OUI), (G, BORROWED), (G, OUI), (A, BORROWED), NONE, (G, BORROWED), (G, BORROWED), (A, OUI),
        (G, BORROWED), (G, BORROWED), (A, OUI), (A, OUI), (G, BORROWED)]


def test_the_manufacturers_are_those_the_function_of_a_live_scan_gives():
    for scan in SCANS:
        networks = read_record(scan).result.networks
        found = vendors_for_scan(n.bssid for n in networks)
        assert makers(networks) == [(found[n.bssid].vendor, found[n.bssid].basis) for n in networks]


@pytest.mark.parametrize("given", ["Example Works", None, 7])
def test_a_network_with_the_key_keeps_the_files_answer_and_the_others_get_theirs(given):
    """An answer the table would not give, on one network only: it stands,
    null and a value that is no name included, and every other network has
    the manufacturer it has in a scan that names none."""
    scan = copy.deepcopy(SCANS[0])
    scan["networks"][3].update(vendor=given, vendor_basis="oui")
    read_back = makers(read_record(scan).result.networks)
    plain = makers(read_record(SCANS[0]).result.networks)
    assert read_back.pop(3) == ((given, "oui") if given == "Example Works" else NONE)
    assert plain.pop(3) == (A, BORROWED)
    assert read_back == plain


def test_a_network_without_the_key_borrows_from_a_relative_that_has_it():
    """The relative's address counts, not the name the file gives it."""
    scan = copy.deepcopy(SCANS[0])
    for network, (_vendor, basis) in zip(scan["networks"], makers(read_record(SCANS[0]).result.networks), strict=True):
        if basis == "oui":
            network["vendor"] = None
    read_back = makers(read_record(scan).result.networks)
    assert [n for n in read_back if n[1] == BORROWED] == [
        n for n in makers(read_record(SCANS[0]).result.networks) if n[1] == BORROWED] != []
    assert OUI not in [basis for _vendor, basis in read_back]


def test_a_scan_in_which_every_network_has_the_key_gets_nothing_worked_out():
    scan = copy.deepcopy(SCANS[0])
    for network in scan["networks"]:
        network["vendor"] = None
    assert set(makers(read_record(scan).result.networks)) == {NONE}


def test_a_basis_without_the_key_vendor_is_worked_out_with_it():
    scan = copy.deepcopy(SCANS[0])
    for network in scan["networks"]:
        network["vendor_basis"] = "oui"
    assert read_record(scan).result == read_record(SCANS[0]).result


def test_an_address_in_upper_case_finds_its_manufacturer_too():
    scan = copy.deepcopy(SCANS[0])
    for network in scan["networks"]:
        network["bssid"] = network["bssid"].upper()
    assert read_record(scan).result == read_record(SCANS[0]).result


def test_an_empty_scan_without_manufacturers_opens():
    assert read_record(record()).result.networks == []


# --- what this program wrote itself -------------------------------------------------


def linux_scan(name: str) -> ScanResult:
    return MockScanner(scan_fixture=fixture(name)).scan()


@pytest.mark.parametrize("name", [p.name for p in every_recording() if "-scan-" in p.name])
def test_a_scan_of_this_program_is_read_back_as_it_was(name):
    """Manufacturers included; and reading it changes nothing of the scan."""
    live = linux_scan(name)
    written = live.to_dict()
    before = copy.deepcopy(written)
    assert read_record(json.loads(json.dumps(written))).result == live
    assert live.to_dict() == written == before


def test_a_live_scan_does_not_pass_the_gate(monkeypatch, tmp_path):
    """The page's scan is what the scanner returned: with a reader that fails
    on everything, the answer is the same."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    def answer():
        with TestClient(create_app(MockScanner()), base_url="http://127.0.0.1") as client:
            response = client.get("/api/scan")
            assert response.status_code == 200
            return sorted(response.json()["networks"], key=lambda n: n["bssid"])

    def refuse(data):
        raise AssertionError("a live scan went through the reader of files")

    plain = answer()
    monkeypatch.setattr("glimta.web.app.read_record", refuse)
    monkeypatch.setattr("glimta.core.history_source.read_record", refuse)
    assert answer() == plain == sorted(MockScanner().scan().to_dict()["networks"], key=lambda n: n["bssid"])


# --- through the import of the page ----------------------------------------------------


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    with TestClient(create_app(MockScanner()), base_url="http://127.0.0.1") as made:
        yield made


def test_an_imported_android_scan_shows_manufacturers_and_keeps_its_bytes(client):
    payload = json.dumps(SCANS[0], indent=3).encode()
    ref = client.post("/api/history/import", content=payload).json()["ref"]
    assert (scans_root() / "imported" / ref.split(":", 1)[1]).read_bytes() == payload
    shown = client.get("/api/history/scan", params={"ref": ref}).json()["scan"]["networks"]
    assert [(n["vendor"], n["vendor_basis"]) for n in shown] == makers(read_record(SCANS[0]).result.networks)


@pytest.mark.parametrize("key, extra", [
    (NA, {"networks": [{**FULL, NA: ["station_count"]}]}),
    (NA, {NA: ["station_count"]}),
    (NAV, {NAV: ["station_count"]}),
], ids=["network", "record not applicable", "record not available"])
@pytest.mark.parametrize("language", ["en", "tr"])
def test_an_import_that_contradicts_itself_names_the_field_in_the_readers_language(
        client, monkeypatch, key, extra, language):
    monkeypatch.setattr(i18n, "_current", i18n.Translator(language))
    answer = client.post("/api/history/import", content=json.dumps({**record(FULL), **extra}))
    assert answer.status_code == 400
    assert answer.json()["reason"] == t("api.import_contradiction", count=1, field="station_count")
    assert "has a value and is in" not in answer.text
    assert not (scans_root() / "imported").exists()


def test_an_import_that_contradicts_itself_twice_names_each_field_once(client):
    networks = [{**FULL, NA: ["station_count", "vendor"]}, {**FULL, NA: ["station_count"]}]
    answer = client.post("/api/history/import", content=json.dumps({**record(FULL), "networks": networks}))
    assert answer.json()["reason"] == t("api.import_contradiction", count=2, field="station_count, vendor")
    assert answer.json()["reason"] == "the file says that it has no values for station_count, vendor, but also gives them"


def test_a_contradiction_comes_back_as_the_list_and_the_field():
    with pytest.raises(InvalidScanRecord) as refused:
        read_record(record(FULL, **{NAV: ["station_count"]}))
    assert [(c.kind, c.field) for c in refused.value.contradictions] == [(NAV, "station_count")]
    assert refused.value.problems == [str(c) for c in refused.value.contradictions]
    with pytest.raises(InvalidScanRecord) as missing:
        read_record({})
    assert missing.value.contradictions == ()


@pytest.mark.parametrize("broken", [{"bssid": "x"}])
def test_an_import_that_is_refused_says_so_with_the_sentence_of_a_missing_bssid(client, broken):
    without = {key: value for key, value in FULL.items() if key != "bssid"}
    answers = [client.post("/api/history/import", content=json.dumps(record(network)))
               for network in ({**FULL, **broken}, without)]
    assert [a.status_code for a in answers] == [400, 400]
    opening = t("api.import_not_a_scan", problems="")
    assert all(a.json()["reason"].startswith(opening) for a in answers)
    assert not (scans_root() / "imported").exists()
