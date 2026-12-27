"""glimta.core.scanner.heard.network_of_heard: one heard BSS as a Network,
called directly, the way a scanner of any platform calls it. What the element
bytes themselves say is tests/test_elements.py's."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from glimta.core.models.network import Network
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.heard import REFUSALS, Refusal, network_of_heard
from glimta.core.scanner.nl80211 import BssEntry
from scanner_seam import bssid, element, entry

VECTORS = json.loads((Path(__file__).parent / "vectors" / "ie-parser-vectors-v2.json").read_bytes())["vectors"]
ELEMENTS = element(0, b"example") + element(1, b"\x82\x84")
#: A suite selector elements.parse has no name for and the suite list has.
OSEN = bytes.fromhex("0100" "000fac04" "0100" "000fac04" "0100" "506f9a01" "0000")


def heard(**changed) -> Network | Refusal:
    given = {"bssid": bssid(1), "freq_mhz": 2412, "capability": 0x0001, "elements": ELEMENTS, **changed}
    return network_of_heard(**given)


def test_the_entry_path_and_a_direct_call_give_the_same_network_for_every_vector():
    entries = [
        BssEntry(bytes([2, 0, 0, 0, at >> 8, at & 255]), vector["freq_mhz"], vector["capability"],
                 bytes.fromhex(vector["ies"]), -5000 - at, 10**12 + at * 1_234_567, at % 2)
        for at, vector in enumerate(VECTORS)
    ]
    assert len(entries) == 256
    direct = [
        network_of_heard(
            bssid=one.bssid.hex(":"), freq_mhz=one.freq_mhz, capability=one.capability, elements=one.elements,
            signal_dbm=one.signal_mbm / 100, last_seen_boottime_s=one.last_seen_boottime_ns // 1_000_000 / 1000,
            associated=one.status == 1)
        for one in entries
    ]
    # The addresses are local ones with no relative in the scan: no vendor.
    assert direct == networks_of(entries)


def test_a_direct_call_with_every_value():
    network = heard(signal_dbm=-55, last_seen_boottime_s=1000.25, age_s=1.5, associated=True)
    assert (network.bssid, network.ssid, network.hidden, network.freq_mhz) == (bssid(1), "example", False, 2412)
    assert (network.last_seen_boottime_s, network.age_s, network.associated) == (1000.25, 1.5, True)
    assert (network.vendor, network.vendor_basis) == (None, "unknown")


@pytest.mark.parametrize("given", [-55, -55.0])
def test_a_number_keeps_its_type(given):
    assert json.dumps(heard(signal_dbm=given).signal_dbm) == json.dumps(given)


# --- what the platform did not say ----------------------------------------------------


@pytest.mark.parametrize("argument, fields", [
    ("freq_mhz", {"freq_mhz": None, "band": None, "channel": None, "channel_source": None}),
    ("signal_dbm", {"signal_dbm": None}),
    ("last_seen_boottime_s", {"last_seen_boottime_s": None}),
    ("age_s", {"age_s": None}),
    ("associated", {"associated": None}),
])
def test_none_leaves_only_its_own_fields_unknown(argument, fields):
    known = {"signal_dbm": -50, "last_seen_boottime_s": 10.0, "age_s": 0.5, "associated": True}
    with_it, without = heard(**known), heard(**{**known, argument: None})
    changed = {name for name in vars(with_it) if getattr(with_it, name) != getattr(without, name)}
    assert changed == set(fields)
    assert {name: getattr(without, name) for name in fields} == fields


def test_without_a_capability_field_and_a_security_element_a_network_is_open():
    network = heard(capability=None)
    assert (network.encrypted, network.security) == (False, "Open")


def test_no_element_at_all():
    network = heard(elements=b"", capability=0x0011)
    assert (network.ssid, network.hidden) == (None, False)
    assert (network.band, network.channel, network.channel_source) == ("2.4", 1, "freq")
    assert (network.encrypted, network.security, network.mfp) == (True, None, None)
    assert (network.generation, network.width_mhz, network.station_count) == (None, None, None)


# --- numbers out of range ---------------------------------------------------------------


@pytest.mark.parametrize("argument, value", [
    ("freq_mhz", 0), ("freq_mhz", 2**32 - 1), ("freq_mhz", -2412), ("signal_dbm", 31), ("signal_dbm", -131),
    ("signal_dbm", float("nan")), ("last_seen_boottime_s", -0.001), ("last_seen_boottime_s", float("inf")),
    ("age_s", -1), ("capability", 0x10000), ("capability", -1),
])
def test_a_number_out_of_range_reads_like_one_that_was_not_given(argument, value):
    assert heard(**{argument: value}) == heard(**{argument: None})


# --- names and suites ---------------------------------------------------------------------


@pytest.mark.parametrize("octets, ssid, hidden", [
    (b"", None, True), (bytes(5), None, True), (b"a" * 33, None, False), (b"caf\xe9", r"caf\xe9", False)])
def test_the_name_follows_the_rule_for_names(octets, ssid, hidden):
    network = heard(elements=element(0, octets) + element(1, b"\x82"))
    assert (network.ssid, network.hidden) == (ssid, hidden)


def test_a_suite_has_the_name_of_the_suite_list():
    assert heard(elements=ELEMENTS + element(48, OSEN)).akm_suites == ["OSEN"]


@pytest.mark.parametrize("kind", [bytearray, memoryview])
def test_the_elements_may_be_any_kind_of_bytes(kind):
    assert heard(elements=kind(ELEMENTS)) == heard()


# --- the address --------------------------------------------------------------------------

LETTERS = ":".join(["02", "00", "00", "00", "00", "ab"])


def test_an_address_in_upper_case_is_lowered():
    assert heard(bssid=LETTERS.upper()) == heard(bssid=LETTERS)
    assert heard(bssid=LETTERS.upper()).bssid == LETTERS


@pytest.mark.parametrize("written", [
    "", "x", LETTERS[:-3], LETTERS + ":00", LETTERS.replace(":", "-"), LETTERS.replace(":", ""), LETTERS + "\n",
    LETTERS.replace("ab", "ag")])
def test_what_is_no_address_is_refused(written):
    assert heard(bssid=written) == Refusal("bssid_malformed")


def test_the_all_zero_address_is_refused():
    assert heard(bssid=":".join(["00"] * 6)) == Refusal("bssid_zero")


def test_the_reasons_are_a_closed_list_and_say_nothing_of_the_value():
    assert REFUSALS == ("bssid_malformed", "bssid_zero")
    with pytest.raises(ValueError):
        Refusal("another reason")
    assert LETTERS not in repr(heard(bssid=LETTERS + ":00"))


def test_an_entry_with_the_all_zero_address_keeps_its_place():
    """The kernel sends none; the list still has one record per entry."""
    zero = BssEntry(bytes(6), 2412, 0x0001, ELEMENTS)
    networks = networks_of([zero, entry(1)])
    assert [n.bssid for n in networks] == [bytes(6).hex(":"), bssid(1)]
    assert networks[0].ssid == "example"


# --- a wrong type is the caller's mistake --------------------------------------------------


@pytest.mark.parametrize("argument, value", [
    ("bssid", None), ("bssid", b"\x02"), ("elements", None), ("elements", "00"), ("elements", [0]),
    ("freq_mhz", 2412.0), ("freq_mhz", "2412"), ("freq_mhz", True), ("capability", 1.0), ("capability", False),
    ("signal_dbm", "-50"), ("signal_dbm", True), ("last_seen_boottime_s", "1"), ("age_s", False),
    ("associated", 1), ("associated", "yes"),
])
def test_a_wrong_type_raises(argument, value):
    with pytest.raises(TypeError, match=argument):
        heard(**{argument: value})
