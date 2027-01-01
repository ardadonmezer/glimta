"""What may leave the machine, and what may not.

Glimta's central claim is that raw scan data stays local. The analysis feature
that will test that claim is four versions away; this is the claim itself,
written down as code and checked against a real recording rather than against
an intention.

The important test in this file is the last one. Everything else describes the
shape of the payload; that one sweeps the whole serialised thing for anything
that identifies a network, a machine or a person, and it is the test that would
have to fail for the promise to be broken.
"""

from __future__ import annotations

import json
import re

import pytest

from glimta.core.anonymise import (
    Mapping,
    anonymise,
    deanonymise,
    rssi_summary,
    tokenise_addresses,
    tokenise_text,
)
from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.scanner.mock import MockScanner


@pytest.fixture(scope="module")
def scanner():
    return MockScanner()


@pytest.fixture(scope="module")
def scan(scanner):
    return scanner.scan()


@pytest.fixture(scope="module")
def payload_and_map(scan, scanner):
    return anonymise(scan.networks, link=scanner.link(), source=scan.source)


@pytest.fixture(scope="module")
def payload(payload_and_map):
    return payload_and_map[0]


# --- tokens, and the relationships they have to keep ------------------------


def test_one_token_per_network_not_per_bss(scan, payload_and_map):
    """Nine BSSes advertise "bvj" in this recording. They share a token, so the
    mesh is still visible; nine separate tokens would describe nine unrelated
    networks that happen to be on the same channels."""
    payload, mapping = payload_and_map
    bvj = [n.bssid for n in scan.networks if n.ssid == "bvj"]
    assert len(bvj) == 9

    tokens = {
        entry["token"]
        for entry, network in zip(payload["networks"], scan.networks)
        if network.ssid == "bvj"
    }
    assert len(tokens) == 1
    assert mapping.ssids[tokens.pop()] == "bvj"


def test_every_bss_is_still_present(scan, payload):
    """One entry per BSS, sharing tokens: the channels an SSID occupies are
    part of what an analysis is for."""
    assert len(payload["networks"]) == len(scan.networks)


def test_hidden_networks_get_a_token_each(scan, payload_and_map):
    """Seven hidden networks, seven tokens. A shared one would assert they
    belong together, which nothing here measured."""
    payload, mapping = payload_and_map
    hidden_entries = [e for e in payload["networks"] if e["hidden"]]
    assert len(hidden_entries) == 7
    assert len({e["token"] for e in hidden_entries}) == 7
    assert all(mapping.ssids[e["token"]] is None for e in hidden_entries)


def test_tokens_are_indices_not_invented_names(payload):
    """A plausible name reads as meaningful and invites comment on something
    that is not there."""
    for entry in payload["networks"]:
        assert re.fullmatch(r"network_\d+", entry["token"])


def test_one_ap_token_per_bssid_in_first_seen_order(scan):
    """ap_1..ap_n, one per BSSID, in the order the scan lists them. The index is
    all that leaves: no form of the address is anywhere in the payload."""
    payload, mapping = anonymise(scan.networks)
    aps = [e["ap"] for e in payload["networks"]]
    assert aps == [f"ap_{i}" for i in range(1, len(scan.networks) + 1)]
    assert mapping.aps == {
        f"ap_{i}": n.bssid for i, n in enumerate(scan.networks, start=1)
    }
    blob = json.dumps(payload).lower()
    for network in scan.networks:
        assert network.bssid.lower() not in blob
        assert network.bssid.replace(":", "").lower() not in blob


def test_a_shared_mapping_keeps_every_token_across_calls(scan):
    """A Hedy session passes one map to every call: the same SSID and the same
    BSSID come back with the same tokens, and nothing new is minted for them."""
    mapping = Mapping()
    first, returned = anonymise(scan.networks, mapping=mapping)
    assert returned is mapping
    ssids, aps = dict(mapping.ssids), dict(mapping.aps)

    second, _ = anonymise(scan.networks, mapping=mapping)
    assert [e["token"] for e in second["networks"]] == [
        e["token"] for e in first["networks"]
    ]
    assert [e["ap"] for e in second["networks"]] == [
        e["ap"] for e in first["networks"]
    ]
    assert mapping.ssids == ssids and mapping.aps == aps


def test_a_hidden_network_keeps_its_token_for_its_bssid(scan):
    """Within one map a hidden BSS is the same network in every scan; two
    different hidden BSSes are still two networks, as before."""
    mapping = Mapping()
    first, _ = anonymise(scan.networks, mapping=mapping)
    second, _ = anonymise(scan.networks, mapping=mapping)
    hidden_first = [e["token"] for e in first["networks"] if e["hidden"]]
    hidden_second = [e["token"] for e in second["networks"] if e["hidden"]]
    assert hidden_first == hidden_second
    assert len(set(hidden_first)) == len(hidden_first) == 7


# --- manufacturers ----------------------------------------------------------


def test_locally_administered_addresses_get_a_vendor_only_by_inference(scan, payload):
    """A locally-administered BSSID has no OUI of its own. It gets a vendor only
    when the scan could borrow one from a globally-administered sibling - and
    then vendor_basis is "inferred-from-bssid". The rest stay None / "unknown".
    Seven such addresses in this recording; four have a sibling, three do not.
    """
    local = [e for e in payload["networks"] if e["locally_administered"]]
    assert len(local) == 7

    inferred = [e for e in local if e["vendor"] is not None]
    unresolved = [e for e in local if e["vendor"] is None]
    assert len(inferred) == 4 and len(unresolved) == 3

    assert all(
        isinstance(e["vendor"], str) and e["vendor"]
        and e["vendor_basis"] == "inferred-from-bssid"
        for e in inferred
    )
    assert all(e["vendor_basis"] == "unknown" for e in unresolved)


def test_an_inferred_local_vendor_survives_anonymisation(scan, payload):
    """The bug this commit fixes. The anonymised form used to blank the vendor
    for every locally-administered BSSID. But vendor_basis "inferred-from-bssid"
    exists because the maker CAN sometimes be known - from a globally-
    administered sibling in the same scan - and that answer has to reach the
    payload, exactly as it reaches the raw export.
    """
    by_bssid = {n.bssid: e for n, e in zip(scan.networks, payload["networks"])}

    # 7a:d9:f5:83:7a:5c is locally administered; 04:d9:f5:83:7a:50 is its
    # globally-administered sibling in this fixture (commits 4 and 6).
    local = by_bssid["7a:d9:f5:83:7a:5c"]
    sibling = by_bssid["04:d9:f5:83:7a:50"]

    assert local["locally_administered"] is True
    assert local["vendor"] is not None
    assert local["vendor"] == sibling["vendor"]
    assert local["vendor_basis"] == "inferred-from-bssid"
    assert sibling["vendor_basis"] == "oui"


def test_anonymisation_copies_the_scan_vendor_and_invents_none(scan, payload):
    """anonymise does no lookup of its own now - it carries through what the
    scan resolved. Every payload vendor equals its Network's, and no entry
    gained a vendor that was not there."""
    for network, entry in zip(scan.networks, payload["networks"]):
        assert entry["vendor"] == network.vendor
        assert entry["vendor_basis"] == network.vendor_basis
    # The fixture exercises all three outcomes.
    assert {e["vendor_basis"] for e in payload["networks"]} == {
        "oui", "inferred-from-bssid", "unknown",
    }


# --- BSS Load ---------------------------------------------------------------


@pytest.mark.parametrize("raw, pct", [(0, 0), (128, 50), (255, 100), (None, None)])
def test_channel_utilisation_is_sent_as_a_percentage(raw, pct):
    """iw's raw 0-255 numerator becomes a percentage; the raw value is not sent.
    None (no BSS Load element) stays None, and station_count passes through."""
    network = Network(bssid="02:00:00:00:00:01", ssid="x", channel_utilisation=raw,
                      station_count=7)
    entry = anonymise([network])[0]["networks"][0]
    assert entry["channel_utilisation_pct"] == pct
    assert entry["station_count"] == 7
    assert "channel_utilisation" not in entry


# --- the signal history is a shape, not a timeline --------------------------


def test_the_rssi_history_is_reduced_to_a_summary():
    """A raw series is behavioural: thirty timestamped readings say whether
    someone was moving. A minimum, a maximum and a mean say the signal varies,
    which is what an analysis needs."""
    snapshot = {
        "window_seconds": 60.0,
        "segments": [[{"age_s": 4, "signal_dbm": -60.0}, {"age_s": 2, "signal_dbm": -70.0}],
                     [{"age_s": 0, "signal_dbm": -65.0}]],
        "outages": [{"age_s": 3}],
        "no_signal": [{"age_s": 5}, {"age_s": 6}],
    }
    summary = rssi_summary(snapshot)
    assert summary == {
        "samples": 3, "min_dbm": -70.0, "max_dbm": -60.0, "mean_dbm": -65.0,
        "gaps": 1, "outages": 1, "no_signal": 2, "window_seconds": 60.0,
    }
    # No timestamps anywhere in it.
    assert "age_s" not in json.dumps(summary)


def test_an_empty_history_is_still_described():
    summary = rssi_summary({"window_seconds": 60.0, "segments": [], "outages": []})
    assert summary["samples"] == 0 and summary["mean_dbm"] is None
    assert (summary["outages"], summary["no_signal"]) == (0, 0)


def test_no_history_means_no_field():
    payload, _ = anonymise([], rssi=None)
    assert "rssi" not in payload


# --- the connected link -----------------------------------------------------


def test_the_link_carries_rates_but_not_counters(payload):
    """Byte counters say how much the user browses. That is behaviour, and no
    analysis of a radio environment needs it."""
    link = payload["link"]
    assert link["rx_mbps"] == 39.0 and link["rx_mcs"] == 4  # ax56-link-ht-2.4ghz.txt
    for forbidden in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "raw"):
        assert forbidden not in json.dumps(link)


def test_the_link_is_tokenised_like_any_other_network(payload_and_map):
    payload, mapping = payload_and_map
    token = payload["link"]["token"]
    assert re.fullmatch(r"network_\d+", token)
    assert mapping.ssids[token] == "bvj"


def test_a_link_to_a_hidden_network_shares_the_scanned_tokens(scan):
    """Connected to a hidden BSS: the link carries the token and the ap of the
    scanned entry with that BSSID, not a new hidden network of its own."""
    target = next(n for n in scan.networks if n.hidden)
    link = Link(connected=True, bssid=target.bssid, ssid=None, hidden=True)
    payload, _ = anonymise(scan.networks, link=link)
    entry = next(
        e for e, n in zip(payload["networks"], scan.networks) if n.bssid == target.bssid
    )
    assert payload["link"]["token"] == entry["token"]
    assert payload["link"]["ap"] == entry["ap"]


# --- reversing --------------------------------------------------------------


def test_an_answer_comes_back_with_real_names(payload_and_map):
    _, mapping = payload_and_map
    answer = "network_2 is the strongest, and network_5 overlaps with it."
    assert deanonymise(answer, mapping) == (
        "bvj is the strongest, and HauMfqt overlaps with it."
    )


def test_longer_tokens_are_replaced_first():
    """network_10 must not be half-replaced by the rule for network_1."""
    mapping = Mapping()
    for _ in range(10):
        mapping.token_for_ssid(f"net{len(mapping.ssids)}")
    assert deanonymise("network_10 and network_1", mapping) == "net9 and net0"


def test_ap_tokens_come_back_as_bssids_longest_first():
    """ap_10 must not be half-replaced by the rule for ap_1."""
    mapping = Mapping()
    for i in range(10):
        mapping.token_for_bssid(f"02:00:00:00:00:{i:02x}")
    assert deanonymise("ap_10 and ap_1", mapping) == (
        "02:00:00:00:00:09 and 02:00:00:00:00:00"
    )


def test_a_hidden_token_has_no_name_to_restore(payload_and_map):
    """Left alone by default: core does not decide what the word for "hidden"
    is, in any language."""
    _, mapping = payload_and_map
    hidden = next(tok for tok, ssid in mapping.ssids.items() if ssid is None)
    assert deanonymise(hidden, mapping) == hidden
    assert deanonymise(hidden, mapping, hidden_label="gizli") == "gizli"


def test_the_map_is_returned_not_stored(scan):
    """One map per call, held by the caller. anonymise() writes nothing: the
    only place a map may be stored is the local Hedy conversation file,
    and that is the caller's doing (glimta.core.hedy_store)."""
    first, map_a = anonymise(scan.networks)
    second, map_b = anonymise(scan.networks)
    assert map_a is not map_b
    assert map_a.ssids == map_b.ssids  # deterministic, but not shared
    assert first == second


# --- the map as data -------------------------------------------------------


def _full_map(payload_and_map) -> Mapping:
    _, mapping = payload_and_map
    copy = Mapping.from_dict(mapping.to_dict())
    copy.new_area_token("Ayse's room")
    copy.new_area_token(None)
    return copy


def test_the_map_round_trips_exactly(payload_and_map):
    mapping = _full_map(payload_and_map)
    data = mapping.to_dict()
    assert data["schema"] == 1
    assert set(data) == {"schema", "ssids", "aps", "hidden", "areas", "area_counter"}
    back = Mapping.from_dict(json.loads(json.dumps(data)))
    assert back == mapping
    assert back.to_dict() == data
    assert list(back.ssids) == list(mapping.ssids)  # order kept: tokens are numbered in it
    assert any(v is None for v in back.ssids.values())  # hidden networks survive as None
    # The counter is part of the state: the next area after a reload is the next number.
    assert back.new_area_token("x") == mapping.new_area_token("x") == "area_3"


@pytest.mark.parametrize("bad", [
    None, [], {}, {"schema": 2, "ssids": {}, "aps": {}, "hidden": {}, "areas": {}, "area_counter": 0},
    {"schema": 1, "ssids": {}, "aps": {}, "hidden": {}, "areas": {}},
    {"schema": 1, "ssids": {}, "aps": {"ap_1": None}, "hidden": {}, "areas": {}, "area_counter": 0},
    {"schema": 1, "ssids": [], "aps": {}, "hidden": {}, "areas": {}, "area_counter": 0},
    {"schema": 1, "ssids": {}, "aps": {}, "hidden": {}, "areas": {}, "area_counter": -1},
    {"schema": 1, "ssids": {}, "aps": {}, "hidden": {}, "areas": {}, "area_counter": True},
])
def test_a_malformed_map_is_refused(bad):
    with pytest.raises(ValueError):
        Mapping.from_dict(bad)


def test_area_tokens_count_on_and_keep_their_names():
    mapping = Mapping()
    assert [mapping.new_area_token(n) for n in ("Salon", None, "Salon")] == ["area_1", "area_2", "area_3"]
    assert mapping.areas == {"area_1": "Salon", "area_3": "Salon"}
    assert mapping.area_counter == 3


def test_a_place_name_met_again_keeps_its_newest_token():
    mapping = Mapping()
    mapping.new_area_token("Salon")
    mapping.new_area_token("Salon")
    assert mapping.area_token_for("Salon") == "area_2"
    assert mapping.area_token_for("Bahce Evi") == "area_3"
    assert mapping.area_token_for("Bahce Evi") == "area_3"
    assert mapping.areas == {"area_1": "Salon", "area_2": "Salon", "area_3": "Bahce Evi"}
    assert mapping.area_counter == 3


# --- the user's text, tokenised ---------------------------------------------


def _map(*ssids) -> Mapping:
    mapping = Mapping()
    for ssid in ssids:
        if ssid is None:
            mapping.new_hidden_token()
        else:
            mapping.token_for_ssid(ssid)
    return mapping


def test_known_names_become_tokens():
    m = _map("bvj", "HauMfqt")
    assert tokenise_text("Why is bvj slower than HauMfqt?", m) == "Why is network_1 slower than network_2?"


def test_names_with_spaces_and_punctuation():
    m = _map("Cafe Wi-Fi (5G)", "AT&T 2.4", "a.b")
    assert tokenise_text("On Cafe Wi-Fi (5G) and AT&T 2.4, not axb.", m) == (
        "On network_1 and network_2, not axb.")  # "a.b" is a literal, not a regex
    assert tokenise_text("a.b!", m) == "network_3!"


def test_a_name_inside_another_name_takes_the_longer_one():
    m = _map("zpd", "zpd house", "house")
    assert tokenise_text("zpd house is far from zpd, the house too", m) == (
        "network_2 is far from network_1, the network_3 too")


def test_a_name_glued_to_a_letter_or_digit_is_not_a_name():
    m = _map("zpd", "Net")
    assert tokenise_text("zpdside zpd2 2zpd Network zpd", m) == "zpdside zpd2 2zpd Network network_1"
    # Next to punctuation, a quote or an underscore it is still the name.
    assert tokenise_text('"zpd", (zpd) _zpd_ zpd.', m) == '"network_1", (network_1) _network_1_ network_1.'
    # Letters outside ASCII are letters too.
    assert tokenise_text("zpdö öNet", m) == "zpdö öNet"


def test_tokenising_is_case_sensitive():
    m = _map("Zpd", "zpd")
    assert tokenise_text("Zpd zpd ZPD", m) == "network_1 network_2 ZPD"


def test_hidden_networks_have_no_name_to_find():
    m = _map(None, "bvj")
    assert tokenise_text("bvj and None and hidden", m) == "network_2 and None and hidden"


def test_a_token_put_in_is_not_matched_again():
    # A network literally called "network_1" (or one whose name contains
    # another's token) must not chain.
    m = _map("network_2", "x")
    assert tokenise_text("network_2 x", m) == "network_1 network_2"
    # An underscore is not a letter: replaced name by name, a network called
    # "network" would match again inside the token just put in ("network_2_1").
    m = _map("zpd house", "network")
    assert tokenise_text("zpd house, network", m) == "network_1, network_2"


def test_an_empty_map_or_text_changes_nothing():
    assert tokenise_text("anything", Mapping()) == "anything"
    assert tokenise_text("", _map("bvj")) == ""


def test_area_names_become_their_tokens_too():
    m = _map("bvj")
    m.new_area_token("Salon")
    m.new_area_token("Ayse'nin odasi")
    m.new_area_token(None)
    assert tokenise_text("Salon vs Ayse'nin odasi on bvj; Salonu, salon, xSalon", m) == (
        "area_1 vs area_2 on network_1; Salonu, salon, xSalon")


def test_a_shared_area_name_is_the_newest_area_and_a_network_name_wins():
    m = _map("Office")
    m.new_area_token("Salon")
    m.new_area_token("Office")
    m.new_area_token("Salon")
    assert tokenise_text("Salon and Office", m) == "area_3 and network_1"


def test_area_and_network_names_are_one_longest_first_pass():
    m = _map("Salon")
    m.new_area_token("Salon kosesi")
    assert tokenise_text("Salon kosesi or Salon", m) == "area_1 or network_1"
    assert deanonymise(tokenise_text("Salon kosesi or Salon", m), m) == "Salon kosesi or Salon"


def test_other_names_are_tokenised_last_in_priority():
    m = _map("wlan0 home")
    m.new_area_token("lab")
    others = {"wlp2s0": "card_1", "wlan0": "card_2", "lab": "card_9"}
    assert tokenise_text("wlp2s0, wlan0, wlan0 home, lab, wlp2s01", m, others=others) == (
        "card_1, card_2, network_1, area_1, wlp2s01")


@pytest.mark.parametrize("typed", [
    "04:d9:f5:83:7a:50", "04:D9:F5:83:7A:50", "04-d9-f5-83-7a-50", "04d9f5837a50", "04D9F5837A50",
])
def test_a_typed_address_is_the_known_ap_token(typed):
    m = Mapping()
    m.token_for_bssid("02:00:00:00:00:01")
    known = m.token_for_bssid("04:d9:f5:83:7a:50")
    assert tokenise_addresses(f"is {typed} mine?", m) == f"is {known} mine?"
    assert len(m.aps) == 2


def test_an_unknown_address_gets_a_new_token_that_comes_back():
    m = Mapping()
    text = tokenise_addresses("router label: AA:BB:CC:00:11:22.", m)
    assert text == "router label: ap_1." and m.aps == {"ap_1": "aa:bb:cc:00:11:22"}
    assert deanonymise(text, m) == "router label: aa:bb:cc:00:11:22."


@pytest.mark.parametrize("text", [
    "call 123456789012", "04:d9:f5:83:7a", "04:d9:f5:83:7a:50:ff", "04:d9-f5:83:7a:50",
    "x04d9f5837a50", "04d9f5837a50b", "wlx025a563e91c4", "network_12",
])
def test_what_is_not_an_address_is_left_alone(text):
    m = Mapping()
    assert tokenise_addresses(text, m) == text and m.aps == {}


# --- deanonymise: tokens only where they stand alone --------------------------


def test_deanonymise_reads_tokens_only_at_their_boundaries():
    m = Mapping()
    for i in range(10):
        m.token_for_bssid(f"02:00:00:00:00:{i:02x}")
    m.token_for_ssid("bvj")
    assert deanonymise("ap_1, ap_10, map_1, ap_1x, ap_12, xap_1 (ap_1).", m) == (
        "02:00:00:00:00:00, 02:00:00:00:00:09, map_1, ap_1x, ap_12, xap_1 (02:00:00:00:00:00).")
    assert deanonymise("network_1_b network_1. network_11", m) == "network_1_b bvj. network_11"


def test_deanonymise_restores_area_names():
    m = Mapping()
    m.new_area_token("Ayse's room")
    m.new_area_token(None)
    m.new_area_token("kitchen")
    assert deanonymise("area_1 vs area_3; area_2 and area_30", m) == (
        "Ayse's room vs kitchen; area_2 and area_30")


def test_deanonymise_does_not_replace_inside_a_restored_name():
    m = Mapping()
    m.token_for_ssid("see ap_2")
    m.token_for_bssid("02:00:00:00:00:01")
    m.token_for_bssid("02:00:00:00:00:02")
    assert deanonymise("network_1 / ap_1", m) == "see ap_2 / 02:00:00:00:00:01"


def test_deanonymise_hidden_label():
    m = _map(None, "bvj")
    assert deanonymise("network_1 network_2", m) == "network_1 bvj"
    assert deanonymise("network_1 network_2", m, hidden_label="hidden") == "hidden bvj"
    # A token's own label goes before the common one, and never before a name.
    assert deanonymise("network_1 network_2", m, "hidden", {"network_1": "no name", "network_2": "x"}) == "no name bvj"
    assert deanonymise("network_1", m, nameless={"network_1": "no name"}) == "no name"


def test_tokenise_then_deanonymise_is_the_identity_for_known_names():
    m = _map("zpd", "zpd house", "Cafe Wi-Fi (5G)")
    text = "zpd house or zpd? Cafe Wi-Fi (5G) - zpdside stays."
    assert deanonymise(tokenise_text(text, m), m) == text


# --- the claim itself -------------------------------------------------------


def test_nothing_identifying_survives(scan, scanner, payload):
    """The privacy promise, as a test.

    Everything the payload could give away, swept out of the serialised form:
    the names of the networks around the user, their hardware addresses, the
    address of the user's own adapter (which the interface name contains), the
    path the data came from - which carries a username and a home directory -
    and the time of day.
    """
    blob = json.dumps(payload)

    for network in scan.networks:
        if network.ssid:
            assert network.ssid not in blob, f"SSID leaked: {network.ssid}"
        assert network.bssid not in blob, f"BSSID leaked: {network.bssid}"
        assert network.bssid.replace(":", "") not in blob
        assert network.bssid.upper() not in blob

    link = scanner.link()
    assert link.ssid not in blob
    assert link.bssid not in blob

    # This machine: the interface name is wlx + our own MAC on a USB adapter.
    assert scan.interface not in blob
    assert scan.interface.replace("wlx", "") not in blob

    # The source path carries a home directory and a username.
    assert str(scan.source) not in blob
    assert "/home/" not in blob and "fixtures" not in blob
    assert payload["source_kind"] == "mock"

    # When it happened.
    assert scan.scanned_at not in blob


def test_no_hardware_address_in_any_shape(payload):
    """Not just the ones in this recording: nothing MAC-shaped at all, in
    either separator, so a future field cannot quietly reintroduce one."""
    blob = json.dumps(payload)
    patterns = [
        r"(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b",
        r"(?i)\b([0-9a-f]{2}-){5}[0-9a-f]{2}\b",
        r"(?i)\b[0-9a-f]{12}\b",
    ]
    for pattern in patterns:
        assert not re.search(pattern, blob), f"MAC-shaped string found: {pattern}"


def test_the_payload_keys_are_a_closed_list(payload):
    """A new field cannot arrive unnoticed: adding one means changing this
    list, which means thinking about whether it may be sent."""
    assert set(payload) == {"payload_version", "source_kind", "networks", "link"}
    assert set(payload["networks"][0]) == {
        "token", "ap", "hidden", "vendor", "vendor_basis", "locally_administered",
        "band", "channel", "channel_source", "freq_mhz", "width_mhz",
        "center_freq_mhz", "center_freq2_mhz", "center_source", "signal_dbm",
        "encrypted", "security", "generation", "generation_basis",
        "station_count", "channel_utilisation_pct",
    }


def test_the_link_keys_are_a_closed_list_too(payload):
    """Same guard, mirrored onto the link entry: it has a vendor / vendor_basis
    now (resolved from the scan, or a singleton lookup when the connection is
    on an interface the scan did not cover), and no other field may creep in."""
    assert set(payload["link"]) == {
        "connected", "token", "ap", "hidden", "vendor", "vendor_basis",
        "locally_administered", "band", "channel", "freq_mhz", "signal_dbm",
        "signal_avg_dbm", "rx_mbps", "rx_mcs", "rx_nss", "rx_width_mhz",
        "tx_mbps", "tx_mcs", "tx_nss", "tx_width_mhz", "dtim_period",
        "beacon_int_tu",
    }


# --- the two texts a scan file brings ---------------------------------


@pytest.mark.parametrize("source, kind", [
    ("iw:wlp2s0", "iw"), ("mock:/home/someone/scan.txt", "mock"), ("wlanapi:Card 1", "wlanapi"),
    ("wifimanager:api37", "wifimanager"), ("iw", "iw"),
    ("any other words: and more", None), ("wlan:Card 1", None), ("IW:x", None), (" iw:x", None), ("", None), (None, None)])
def test_the_source_kind_is_one_of_a_closed_list_or_not_known(source, kind):
    assert anonymise([], source=source)[0]["source_kind"] == kind


@pytest.mark.parametrize("vendor, sent", [
    ("TP-Link Systems Inc", "TP-Link Systems Inc"),
    ("Hon Hai Precision Ind. Co.,Ltd.", "Hon Hai Precision Ind. Co.,Ltd."),
    ("One\nTwo\r\tThree\u2028Four", "One Two  Three Four"),
    ("Es\x1b[31mcape\x00\x7f\x9b\u202e", "Es[31mcape"),
    ("x" * 5000, "x" * 128),
    ("\x00\n", None), ("", None), (None, None)])
def test_a_maker_s_name_is_sent_as_one_bounded_line(vendor, sent):
    network = Network(bssid="02:00:00:00:00:01", ssid="n", vendor=vendor, vendor_basis="oui")
    link = Link(connected=True, bssid=network.bssid, ssid="n")
    payload, _ = anonymise([network], link=link)
    assert payload["networks"][0]["vendor"] == payload["link"]["vendor"] == sent


def test_a_name_of_the_address_registry_loses_no_visible_character():
    from glimta.core.anonymise import VENDOR_TEXT_MAX, vendor_text
    from glimta.core.vendor import load_table
    names = set(load_table().values())
    assert max(map(len, names)) <= VENDOR_TEXT_MAX
    invisible = re.compile("[\u200b-\u200f]")     # two entries of the registry carry some
    assert [name for name in names if vendor_text(name) != invisible.sub("", name).strip()] == []
