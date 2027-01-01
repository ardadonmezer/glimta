"""The rules about a multi-link connection: whose BSSs are the user's own, what
is offered as another one, and why a rule cannot compute."""

from __future__ import annotations

from dataclasses import replace

import pytest

from glimta.core.connections import members_of
from glimta.core.models.link import Link
from glimta.core.rules import evaluate_scan, find_subject
from glimta.core.rules.overlap import density_band
from multi_link import BSSIDS, MLD, OTHER_MLD, PLAIN, link, network, parts, plain_link, scan

#: The rules that need the connected BSS or its band.
LINK_UNKNOWN_RULES = ("band.better_option", "band.weak_high_band_tradeoff", "width.narrow_high_band",
                      "overlap.width_24_40", "load.connected", "link.width_vs_advertised", "generation.connected",
                      "own.stronger_same_band", "own.stronger_other_band")


def bssids(networks) -> list[str]:
    return [n.bssid for n in networks]


# --- which scanned records a connection uses ------------------------------------


def test_the_links_are_found_by_their_bssids_in_the_connections_order():
    assert bssids(members_of(scan()[::-1], link())) == list(BSSIDS)


def test_the_links_are_found_in_a_scan_that_carries_no_mark_and_no_address_of_the_whole():
    assert bssids(members_of(scan(associated=None, mld=None), link())) == list(BSSIDS)


def test_a_link_the_scan_did_not_list_is_left_out():
    assert bssids(members_of(scan()[1:], link())) == list(BSSIDS[1:])


def test_a_link_listed_twice_is_one_member_only_where_a_record_is_marked():
    twice = [*scan(), replace(scan()[0], signal_dbm=-40.0)]
    found = members_of(twice, link())
    assert bssids(found) == list(BSSIDS) and found[0] is twice[0]
    unmarked = [replace(n, associated=None) for n in twice]
    assert bssids(members_of(unmarked, link())) == list(BSSIDS[1:])


@pytest.mark.parametrize("mark", [False, None])
def test_of_a_bssid_listed_twice_the_marked_record_is_the_member(mark):
    """The same address under another name and on another channel."""
    other = network(PLAIN, 2412, -40.0, ssid="example-2", associated=mark)
    marked = network(PLAIN, 5180, -60.0, associated=True)
    again = replace(marked, signal_dbm=-50.0)
    for networks in ([other, marked], [marked, other], [other, marked, again]):
        found = members_of(networks, plain_link())
        assert len(found) == 1 and found[0] is marked
        assert find_subject(networks, plain_link()).bss is marked


@pytest.mark.parametrize("mark", [False, None])
@pytest.mark.parametrize("ssid", ["example-1", None])
def test_of_a_bssid_listed_twice_with_no_mark_the_access_point_is_not_known(mark, ssid):
    """Neither the stronger record nor the first one: the rules answer as they
    do for a connection over several links."""
    here = network(PLAIN, 5180, -60.0, ssid=ssid, associated=mark)
    other = network(PLAIN, 2412, -40.0, ssid="example-2", associated=mark)
    connection = plain_link(ssid=ssid)
    for networks in ([other, here], [here, other]):
        assert members_of(networks, connection) == []
        found = evaluate_scan(networks, connection)
        s = find_subject(networks, connection)
        assert (s.bss, s.bssid, s.band, s.connected, s.link_unknown) == (None, None, None, True, True)
        reasons = {rule: (found.results[rule].status, found.results[rule].reason) for rule in LINK_UNKNOWN_RULES}
        if ssid is not None:
            assert reasons == dict.fromkeys(LINK_UNKNOWN_RULES, ("unknown", "connected_link_unknown"))
        assert "no_connected_bss" not in {r.reason for r in found.results.values()}
        assert found.results["plan.channel_24"].value["subject_channel"] is None
    for one in ([here], [replace(here, associated=True)], [other, replace(here, associated=True)]):
        assert find_subject(one, connection).bssid == PLAIN


def test_the_links_come_before_the_address_of_the_whole():
    """A marked record with the same address that is not one of the links."""
    other = network(PLAIN, 5180, -50.0, associated=True, mld_address=MLD)
    assert bssids(members_of([other, *scan()], link())) == list(BSSIDS)


def test_without_a_link_list_the_address_of_the_whole_needs_the_mark():
    unlisted = link(links=())
    assert bssids(members_of(scan()[::-1], unlisted)) == list(BSSIDS)
    assert members_of(scan(associated=False), unlisted) == []
    assert members_of(scan(associated=None), unlisted) == []
    one = scan(associated=False)
    one[1] = replace(one[1], associated=True)
    assert bssids(members_of(one, unlisted)) == [BSSIDS[1]]


def test_an_ordinary_connection_is_found_by_its_bssid_alone():
    here = network(PLAIN, 5180, -60.0, associated=False)
    assert members_of([*scan(), here], plain_link()) == [here]
    assert members_of(scan(), plain_link()) == []
    assert members_of(scan(), Link(connected=True)) == []


# --- the subject ----------------------------------------------------------------


def test_the_links_are_the_users_own_and_no_option():
    s = find_subject(scan(), link())
    assert s.bss is None and s.bssid is None and s.band is None
    assert bssids(s.members) == bssids(s.own) == list(BSSIDS)
    assert s.alternatives == []


def test_a_radio_of_the_same_access_point_that_is_not_in_use_is_no_option():
    """It carries the address of the whole: the device is on that access point."""
    spare = network(PLAIN, 5180, -50.0, associated=False, mld_address=MLD)
    s = find_subject([*scan(), spare], link())
    assert spare in s.own and spare not in s.alternatives


def test_another_access_point_of_the_own_network_stays_an_option():
    near = network(PLAIN, 5180, -50.0, associated=False, mld_address=OTHER_MLD)
    assert find_subject([*scan(), near], link()).alternatives == [near]


@pytest.mark.parametrize("hidden, reason", [(True, "own_network_hidden"), (False, "own_network_unnamed")])
def test_a_connection_without_a_name_owns_its_links(hidden, reason):
    networks = [replace(n, hidden=hidden) if n.ssid is None else n for n in scan(ssid=None)]
    s = find_subject(networks, link(ssid=None, hidden=False))
    assert bssids(s.own) == list(BSSIDS) and s.own_nameless == reason


# --- the rules --------------------------------------------------------------------


@pytest.mark.parametrize("networks", [scan(), []], ids=["listed", "not listed"])
def test_a_rule_that_needs_the_link_says_that_it_is_not_known(networks):
    results = evaluate_scan(networks, link()).results
    assert {rule: (results[rule].status, results[rule].reason) for rule in LINK_UNKNOWN_RULES} == dict.fromkeys(
        LINK_UNKNOWN_RULES, ("unknown", "connected_link_unknown"))
    assert {rule for rule, r in results.items() if r.reason == "connected_link_unknown"} == set(LINK_UNKNOWN_RULES)
    assert "no_connected_bss" not in {r.reason for r in results.values()}


@pytest.mark.parametrize("not_connected", [None, Link(), Link(connected=False, mld_address=MLD)])
def test_not_connected_never_reads_as_a_link_that_is_not_known(not_connected):
    reasons = {r.reason for r in evaluate_scan(scan(), not_connected).results.values()}
    assert "no_connected_bss" in reasons and "connected_link_unknown" not in reasons


@pytest.mark.parametrize("connection", [plain_link(), link(links=parts(only=[1]))], ids=["ordinary", "one link"])
def test_a_known_link_that_the_scan_did_not_list_keeps_the_four_reasons(connection):
    """The link in use is known; what is missing is its record in the scan."""
    results = evaluate_scan([], connection).results
    assert {rule: results[rule].reason for rule in (
        "link.width_vs_advertised", "generation.connected", "own.stronger_same_band", "own.stronger_other_band")} == {
        "link.width_vs_advertised": "width_unknown", "generation.connected": "generation_unknown",
        "own.stronger_same_band": "signal_unknown", "own.stronger_other_band": "signal_unknown"}


def test_an_own_network_without_a_name_is_still_the_first_reason_of_the_own_rules():
    networks = [replace(n, hidden=True) if n.ssid is None else n for n in scan(ssid=None)]
    results = evaluate_scan(networks, link(ssid=None, hidden=False)).results
    assert {results[r].reason for r in ("own.stronger_same_band", "own.stronger_other_band")} == {"own_network_hidden"}
    assert results["generation.connected"].reason == "connected_link_unknown"


def test_an_ordinary_connection_that_does_not_name_its_band_keeps_its_reason():
    reasons = {r.reason for r in evaluate_scan(scan(), Link(connected=True, ssid="example-1")).results.values()}
    assert "no_connected_bss" in reasons and "connected_link_unknown" not in reasons


def test_what_belongs_to_the_whole_connection_is_computed():
    results = evaluate_scan(scan(), link()).results
    assert results["signal.connected"].value == {"signal_dbm": -69.0, "source": "link"}
    assert results["signal.drop_prone"].status == "computed"


def test_one_link_is_the_connected_bss():
    s = find_subject(scan(), link(links=parts(only=[1])))
    assert s.bss.bssid == s.bssid == BSSIDS[1] and s.band == "5"
    assert s.alternatives == [], "the other radios of the same access point"
    results = evaluate_scan(scan(), link(links=parts(only=[1]))).results
    assert "connected_link_unknown" not in {r.reason for r in results.values()}
    assert results["load.connected"].reason == "no_bss_load"


@pytest.mark.parametrize("name", ["example-1", None])
def test_the_links_are_not_counted_as_foreign(name):
    networks = scan(ssid=name)
    per_band = density_band(find_subject(networks, link(ssid=name)), networks).value["per_band"]
    assert {band: row["foreign_above_floor"] for band, row in per_band.items()} == {"2.4": 1, "5": 1, "6": 0}
    plan = evaluate_scan(networks, link(ssid=name)).results["plan.channel_24"]
    assert plan.cls == "1_6_11" and plan.value["subject_class"] is None
