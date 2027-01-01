"""What is sent about a multi-link connection, and what a snapshot keeps of
one: the links are access points, the address of the whole is none."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from glimta.core.anonymise import Mapping, anonymise
from glimta.core.hedy_payload import (
    build_scan_payload, build_session_payload, build_snapshot_payload, build_walktest_payload, check_payload,
)
from glimta.core.models import ScanResult
from glimta.core.models.link import Link, LinkPart
from glimta.core.snapshot_report import _connection_key
from glimta.core.snapshots import ConnectionSnapshot
from glimta.core.vendor import vendors_for_scan
from glimta.core.walktest_report import area_report
from glimta.core.walktests import build_walk_sample
from glimta.web.app import connection_record
from multi_link import (
    BSSIDS, MLD, NEIGHBOURS, OTHER_BSSIDS, OTHER_MLD, PLAIN, link, network, parts, plain_link, scan, station,
)


def aps(mapping: Mapping, addresses) -> list[str]:
    known = {address: token for token, address in mapping.aps.items()}
    return [known[address] for address in addresses]


def clean(payload, mapping: Mapping) -> None:
    """Nothing address-shaped is sent, and the token table - the whole of it -
    does not know the address of a connection as a whole."""
    check_payload(payload, mapping)
    table = json.dumps(mapping.to_dict())
    assert MLD not in table and OTHER_MLD not in table


# --- the link -----------------------------------------------------------------------


def test_the_link_names_its_access_points_and_no_single_one():
    payload, mapping = build_scan_payload(scan(), link())
    sent = payload["link"]
    assert (sent["ap"], sent["locally_administered"]) == (None, None)
    assert sent["connected_aps"] == aps(mapping, BSSIDS)
    assert (sent["band"], sent["channel"], sent["freq_mhz"], sent["signal_dbm"]) == (None, None, None, -69.0)
    assert sent["token"] == payload["networks"][0]["token"] == payload["findings"]["subject"]["own_token"]
    assert payload["findings"]["subject"]["connected_ap"] is None
    assert payload["findings"]["subject"]["connected_band"] is None
    assert len(mapping.aps) == len(scan()), "no access point beside those of the scan"
    clean(payload, mapping)


def test_a_link_whose_address_is_not_known_is_no_access_point():
    partly = link(links=(LinkPart(None, 0, 2412), *parts(only=[1])))
    payload, mapping = build_scan_payload(scan(), partly)
    # The one it names, and the marked record that is the other: the link id
    # says so. The third marked record is neither.
    assert payload["link"]["connected_aps"] == aps(mapping, (BSSIDS[1], BSSIDS[0])) and payload["link"]["ap"] is None
    clean(payload, mapping)
    # None of them known: the marked records with the address of the whole.
    payload, mapping = build_scan_payload(scan(), link(links=(LinkPart(None, 1, 5500),)))
    assert payload["link"]["connected_aps"] == aps(mapping, BSSIDS) and payload["link"]["ap"] is None
    clean(payload, mapping)


@pytest.mark.parametrize("part, found", [
    (LinkPart(None, 0, 2412), [0]), (LinkPart(None, 0), [0]), (LinkPart(None, None, 2412), [0]),
    (LinkPart(None, 0, 2437), [0]),              # the id says which: the link moved to another channel
    (LinkPart(None, 9, 2412), []), (LinkPart(None, None, 2437), []),
    (LinkPart(None), [0, 2]),                    # nothing speaks against either
], ids=repr)
def test_the_marks_name_the_links_the_reading_has_no_address_of(part, found):
    payload, mapping = build_scan_payload(scan(), link(links=(part, *parts(only=[1]))))
    assert payload["link"]["connected_aps"] == aps(mapping, [BSSIDS[1], *(BSSIDS[i] for i in found)])
    clean(payload, mapping)


@pytest.mark.parametrize("mark", [False, None])
def test_a_record_without_the_mark_is_not_taken_for_a_link(mark):
    networks = [replace(n, associated=mark) if n.bssid == BSSIDS[0] else n for n in scan()]
    partly = link(links=(LinkPart(None, 0, 2412), *parts(only=[1])))
    payload, mapping = build_scan_payload(networks, partly)
    assert payload["link"]["connected_aps"] == aps(mapping, BSSIDS[1:2])
    # Of a reading that has every address the marks say nothing.
    known, mapping = build_scan_payload(scan(), link(links=parts(only=[0, 1])))
    assert known["link"]["connected_aps"] == aps(mapping, BSSIDS[:2])


def test_only_links_the_scan_has_are_listed():
    payload, mapping = build_scan_payload(scan()[1:], link())
    assert payload["link"]["connected_aps"] == aps(mapping, BSSIDS[1:])
    assert BSSIDS[0] not in mapping.aps.values()
    assert build_scan_payload([], link())[0]["link"]["connected_aps"] == []


def test_one_link_is_the_access_point():
    payload, mapping = build_scan_payload(scan(), link(links=parts(only=[1])))
    (own,) = aps(mapping, BSSIDS[1:2])
    sent = payload["link"]
    assert (sent["ap"], sent["connected_aps"], sent["locally_administered"]) == (own, [own], True)
    assert (sent["band"], sent["channel"]) == ("5", 100)
    assert payload["findings"]["subject"]["connected_ap"] == own
    clean(payload, mapping)


@pytest.mark.parametrize("mark", [False, None])
def test_a_link_listed_twice_with_no_mark_is_sent_as_not_known(mark):
    here = network(PLAIN, 5180, -60.0, associated=mark)
    twice = [here, replace(here, ssid="example-2", signal_dbm=-40.0)]
    payload, mapping = build_scan_payload(twice, plain_link())
    sent, subject = payload["link"], payload["findings"]["subject"]
    assert (sent["ap"], sent["locally_administered"]) == (None, None) and "connected_aps" not in sent
    assert (subject["connected_ap"], subject["connected_band"]) == (None, None)
    assert sent["connected"] is True and sent["token"] == payload["networks"][0]["token"] == subject["own_token"]
    clean(payload, mapping)
    marked, mapping = build_scan_payload([twice[1], replace(here, associated=True)], plain_link())
    assert marked["link"]["ap"] == marked["findings"]["subject"]["connected_ap"] == aps(mapping, [PLAIN])[0]


def test_a_link_heard_in_every_scan_of_a_snapshot_is_not_listed_twice():
    scans = [ScanResult(networks=scan(associated=None, mld=None), interface="wifi7") for _ in range(3)]
    payload, mapping = build_snapshot_payload(scans, "s", connection_end=connection_record(link()))
    assert payload["snapshot"]["connection_end"]["connected_aps"] == aps(mapping, BSSIDS)


def test_an_ordinary_link_has_no_list():
    payload, _ = build_scan_payload([*scan(), network(PLAIN, 5180, -60.0)], plain_link())
    assert payload["link"]["ap"] is not None and "connected_aps" not in payload["link"]


@pytest.mark.parametrize("hidden", [True, False])
def test_a_connection_without_a_name_goes_by_its_first_link(hidden):
    networks = [replace(n, hidden=hidden) if n.ssid is None else n for n in scan(ssid=None)]
    payload, mapping = build_scan_payload(networks, link(ssid=None, hidden=hidden))
    first = payload["networks"][0]["token"]
    assert payload["link"]["token"] == payload["findings"]["subject"]["own_token"] == first
    assert len(mapping.ssids) == len(networks), "no network beside those of the scan"
    clean(payload, mapping)
    alone, mapping = build_scan_payload([], link(ssid=None, hidden=hidden))
    assert mapping.hidden == {BSSIDS[0]: alone["link"]["token"]}
    clean(alone, mapping)


def test_a_connection_that_names_nothing_gets_no_token():
    payload, mapping = build_scan_payload([], link(ssid=None, links=()))
    assert payload["link"]["token"] is None and mapping.ssids == {} == mapping.aps
    clean(payload, mapping)


def test_the_maker_is_read_from_the_address_of_the_whole():
    """An access point's own address has a maker where a link's made-up one
    has none. A maker is no address."""
    maker = ":".join(["04", "d9", "f5", "00", "00", "05"])
    sent = anonymise([], link=link(mld=maker))[0]["link"]
    info = vendors_for_scan([maker])[maker]
    assert info.vendor and (sent["vendor"], sent["vendor_basis"]) == (info.vendor, info.basis)


# --- the other kinds ------------------------------------------------------------------


def result(networks, minute=0) -> ScanResult:
    return ScanResult(networks=networks, interface="wifi7", source="iw:wifi7",
                      scanned_at=f"2026-01-02T10:{minute:02d}:00+00:00")


def test_a_snapshot_lists_the_links_its_scans_heard():
    scans = [result(scan()[:3], 0), result(scan()[1:], 1)]
    start, end = connection_record(link()), connection_record(plain_link())
    payload, mapping = build_snapshot_payload(scans, "s", connection_start=start, connection_end=end)
    block = payload["snapshot"]
    assert block["connection_start"] == {
        "connected": True, "ap": None, "connected_aps": aps(mapping, BSSIDS),
        "token": payload["networks"][0]["token"], "band": None, "channel": None}
    assert "connected_aps" not in block["connection_end"]
    clean(payload, mapping)


def test_a_snapshots_findings_know_the_links():
    scans = [result(scan(ssid=None), minute) for minute in range(2)]
    payload, mapping = build_snapshot_payload(scans, "s", connection_end=connection_record(link(ssid=None)))
    assert payload["findings"]["results"]["band.better_option"]["reason"] == "connected_link_unknown"
    assert payload["findings"]["subject"]["own_token"] == mapping.hidden[BSSIDS[0]]
    assert payload["snapshot"]["connection_end"]["token"] == mapping.hidden[BSSIDS[0]]
    clean(payload, mapping)


def test_a_session_whose_last_link_is_a_multi_link_one():
    scans = [result(scan(), minute) for minute in range(2)]
    payload, mapping = build_session_payload(scans, last_link=link())
    assert payload["link"]["connected_aps"] == aps(mapping, BSSIDS)
    clean(payload, mapping)


def walk_payload(*links, networks=None):
    samples = [build_walk_sample(read, [station(read.key, since=10.0 + at)] if read.connected else [],
                                 f"2026-01-02T10:00:{at:02d}.000+00:00") for at, read in enumerate(links)]
    return build_walktest_payload({"a": area_report(samples, networks if networks is not None else scan())})


def test_a_walk_tests_events_list_the_links_of_each_side():
    other = link(mld=OTHER_MLD, links=parts(OTHER_BSSIDS))
    payload, mapping = walk_payload(link(), other, plain_link(), Link(), link())
    roam, onward, drop = payload["walktest"]["areas"][0]["events"][:3]
    assert (roam["from_ap"], roam["to_ap"]) == (None, None)
    assert (roam["from_aps"], roam["to_aps"]) == (aps(mapping, BSSIDS), aps(mapping, OTHER_BSSIDS))
    assert onward["to_ap"] == aps(mapping, [PLAIN])[0] and "to_aps" not in onward
    assert "from_aps" not in drop and drop["to_aps"] == aps(mapping, BSSIDS)
    row = payload["findings"]["results"]["walk.roams"]["value"]["roams"][0]
    assert (row["from_ap"], row["from_aps"], row["to_aps"]) == (None, roam["from_aps"], roam["to_aps"])
    clean(payload, mapping)


def test_a_reconnect_over_several_links_lists_them_beside_the_null():
    payload, mapping = walk_payload(link(), link())
    (event,) = payload["walktest"]["areas"][0]["events"]
    assert event == {"t_s": 1.0, "kind": "reconnect", "ap": None, "aps": aps(mapping, BSSIDS)}
    clean(payload, mapping)


def test_a_change_of_links_is_sent_as_its_own_kind_and_feeds_no_rule():
    two, others = link(links=parts(only=[0, 2])), link(links=parts(only=[1]))
    payload, mapping = walk_payload(two, link(links=(), dbm=None), others)
    (event,) = payload["walktest"]["areas"][0]["events"]
    assert event == {"t_s": 2.0, "kind": "link_change", "from_ap": None, "to_ap": aps(mapping, [BSSIDS[1]])[0],
                     "from_aps": aps(mapping, [BSSIDS[0], BSSIDS[2]]), "to_aps": aps(mapping, [BSSIDS[1]]),
                     "from_bands": ["2.4", "6"], "to_bands": ["5"]}
    results = payload["findings"]["results"]
    assert results["walk.roams"]["value"] == {"roams": [], "late_count": 0}
    assert results["walk.ping_pong"]["value"] == {"returns": []}
    assert results["walk.drop_instead_of_roam"]["value"] == {"drops": [], "undecided": []}
    assert results["walk.sticky"]["value"]["roam_count"] == 0
    clean(payload, mapping)


def test_an_area_named_like_a_band_does_not_refuse_a_change_of_links():
    samples = [build_walk_sample(read, [station(read.key)], f"2026-01-02T10:00:0{at}.000+00:00")
               for at, read in enumerate((link(), link(links=parts(only=[0]))))]
    payload, mapping = build_walktest_payload({"a": area_report(samples)}, area_names={"a": "2.4"})
    clean(payload, mapping)


@pytest.mark.parametrize("connection, address", [(plain_link(), PLAIN), (link(links=parts(only=[1])), BSSIDS[1])],
                         ids=["ordinary", "one link"])
def test_a_reconnect_to_one_known_access_point_has_no_list(connection, address):
    payload, mapping = walk_payload(connection, connection)
    (event,) = payload["walktest"]["areas"][0]["events"]
    assert event == {"t_s": 1.0, "kind": "reconnect", "ap": aps(mapping, [address])[0]}


def test_a_return_lists_the_links_only_where_its_access_point_is_not_known():
    payload, mapping = walk_payload(link(), plain_link(), link(), plain_link())
    back, again = payload["findings"]["results"]["walk.ping_pong"]["value"]["returns"]
    assert (back["ap"], back["aps"]) == (None, aps(mapping, BSSIDS))
    assert again["ap"] == aps(mapping, [PLAIN])[0] and "aps" not in again
    clean(payload, mapping)


def test_the_surroundings_are_sent_as_before():
    payload, mapping = walk_payload(link())
    rows = payload["walktest"]["areas"][0]["surroundings"]["networks"]
    assert {frozenset(row) for row in rows} == {
        frozenset({"token", "ap", "hidden", "band", "channel", "signal_dbm", "heard_count", "same_channel"})}
    clean(payload, mapping)


# --- the snapshot's record ----------------------------------------------------------------


def test_the_record_of_a_multi_link_connection_reads_back():
    record = connection_record(link())
    written = json.loads(json.dumps(record.to_dict()))
    assert written == {"connected": True, "bssid": None, "ssid": "example-1", "band": None, "channel": None,
                       "mld_address": MLD, "link_bssids": list(BSSIDS)}
    assert ConnectionSnapshot.from_dict(written) == record


def test_the_record_of_another_connection_has_nothing_new():
    assert set(connection_record(plain_link()).to_dict()) == {"connected", "bssid", "ssid", "band", "channel"}
    assert set(connection_record(Link()).to_dict()) == {"connected", "bssid", "ssid", "band", "channel"}


def test_other_links_are_no_other_connection():
    def key(read):
        return _connection_key(connection_record(read).to_dict())

    assert key(link()) == key(link(links=parts(only=[1]))) == key(link(links=()))
    assert len({key(link()), key(link(mld=OTHER_MLD)), key(plain_link()), key(Link())}) == 4


def test_the_neighbours_stay_neighbours():
    payload, mapping = build_scan_payload(scan(), link())
    assert not set(aps(mapping, NEIGHBOURS)) & set(payload["link"]["connected_aps"])


def test_a_change_of_links_without_addresses_is_sent_with_the_bands():
    def nameless(*numbers):
        return link(links=tuple(replace(part, bssid=None) for part in parts(only=numbers)))

    payload, mapping = walk_payload(nameless(0, 2), nameless(1, 2))
    (event,) = payload["walktest"]["areas"][0]["events"]
    assert event == {"t_s": 1.0, "kind": "link_change", "from_ap": None, "to_ap": None, "from_aps": [], "to_aps": [],
                     "from_bands": ["2.4", "6"], "to_bands": ["5", "6"]}
    clean(payload, mapping)
