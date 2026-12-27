"""A walk test on a multi-link connection: the samples, the segments, the
events and the rules follow the address of the whole connection."""

from __future__ import annotations

import json

import pytest

from glimta.core.models.link import Link
from glimta.core.rules.walk import evaluate_walktest
from glimta.core.snapshot_report import ApSummary
from glimta.core.walktest_report import area_report, surroundings_from_snapshot
from glimta.core.walktests import (
    WalkSample,
    WalktestAreaMeta,
    append_walk_sample,
    build_walk_sample,
    derive_connection_segments,
    read_walk_samples,
    read_walktest_area_meta,
    write_walktest_area_meta,
)
from multi_link import (
    BSSIDS, MLD, NEIGHBOURS, OTHER_BSSIDS, OTHER_MLD, PLAIN, link, network, parts, plain_link, scan, station,
)


def at(second: int) -> str:
    return f"2026-01-02T10:00:{second:02d}.000+00:00"


def walk(*readings) -> list[WalkSample]:
    """One sample a second. A reading is a Link, or a Link and its station."""
    out = []
    for second, reading in enumerate(readings):
        read, entry = reading if isinstance(reading, tuple) else (reading, None)
        entry = entry or station(read.key, dbm=read.signal_dbm if read.signal_dbm is not None else -69.0)
        out.append(build_walk_sample(read, [entry] if read.connected else [], at(second)))
    return out


def other(**fields) -> Link:
    return link(mld=OTHER_MLD, links=parts(OTHER_BSSIDS), **fields)


OFF = Link()


def kinds(samples) -> list[str]:
    return [e["kind"] for e in area_report(samples)["events"]]


# --- the sample -------------------------------------------------------------------


def test_the_station_entry_is_found_by_the_address_of_the_whole():
    sample = build_walk_sample(link(), [station(BSSIDS[0], dbm=-30.0), station(retries=7)], at(0))
    assert (sample.signal_dbm, sample.tx_retries, sample.rx_bytes, sample.associated_at_boottime_s) == (
        -69.0, 7, 176224, 10.0)
    assert (sample.bssid, sample.freq_mhz, sample.mld_address, sample.link_bssids) == (None, None, MLD, BSSIDS)


def test_one_link_gives_the_sample_its_bssid_and_frequency():
    sample = build_walk_sample(link(links=parts(only=[1])), [station()], at(0))
    assert (sample.bssid, sample.freq_mhz, sample.signal_dbm) == (BSSIDS[1], 5500, -69.0)
    assert (sample.mld_address, sample.link_bssids) == (MLD, BSSIDS[1:2])


def test_a_sample_without_a_station_entry_still_says_which_connection():
    sample = build_walk_sample(link(), [], at(0))
    assert sample.signal_dbm is None and (sample.mld_address, sample.link_bssids) == (MLD, BSSIDS)


def test_the_line_of_a_sample_reads_back(tmp_path):
    samples = walk(link(), plain_link(), OFF)
    for sample in samples:
        append_walk_sample(tmp_path, sample)
    lines = [json.loads(line) for line in (tmp_path / "samples.jsonl").read_text().splitlines()]
    assert lines[0]["bssid"] is None and lines[0]["freq_mhz"] is None
    assert lines[0]["mld_address"] == MLD and lines[0]["link_bssids"] == list(BSSIDS)
    assert "link_bands" not in lines[0]
    for line in lines[1:]:
        assert not {"mld_address", "link_bssids", "link_bands"} & set(line)
    back = read_walk_samples(tmp_path).samples
    assert [s.key for s in back] == [MLD, PLAIN, None] and back[0].link_bssids == BSSIDS
    hash(back[0])


def test_the_area_record_reads_back(tmp_path):
    segments = derive_connection_segments(walk(link(), link(), plain_link()))
    write_walktest_area_meta(tmp_path, WalktestAreaMeta(
        area_id="a", area_name="A", site_id="s", started_at=at(0), ended_at=at(3), sample_count=3,
        ended_by="user", connection_segments=segments))
    written = json.loads((tmp_path / "area-meta.json").read_text())["connection_segments"]
    assert written == [
        {"bssid": None, "from_utc": at(0), "to_utc": at(1), "mld_address": MLD, "link_bssids": list(BSSIDS)},
        {"bssid": PLAIN, "from_utc": at(2), "to_utc": at(2)},
    ]
    assert read_walktest_area_meta(tmp_path).connection_segments == segments


# --- segments and events ------------------------------------------------------------


def test_a_change_of_the_links_is_no_roam_and_no_new_network():
    samples = walk(link(), link(links=parts(only=[0, 1])), link(links=parts(only=[2])), link())
    assert kinds(samples) == []
    report = area_report(samples)
    (row,) = report["connection"]["networks"]
    assert (row["bssid"], row["band"], row["channel"], row["mld_address"]) == (None, None, None, MLD)
    assert row["link_bssids"] == list(BSSIDS) and row["connected_s"] == 4.0 and row["share"] == 1.0
    (segment,) = derive_connection_segments(samples)
    assert segment.bssid is None and segment.link_bssids == BSSIDS


def test_one_link_all_the_time_is_that_links_row():
    one = link(links=parts(only=[1]))
    (row,) = area_report(walk(one, one))["connection"]["networks"]
    assert (row["bssid"], row["freq_mhz"], row["band"], row["channel"]) == (BSSIDS[1], 5500, "5", 100)
    assert row["mld_address"] == MLD


def test_going_from_one_link_to_another_names_neither():
    samples = walk(link(links=parts(only=[1])), link(links=parts(only=[2])))
    (row,) = area_report(samples)["connection"]["networks"]
    assert (row["bssid"], row["band"], row["link_bssids"]) == (None, None, list(BSSIDS[1:]))
    assert kinds(samples) == []


def test_a_roam_to_another_multi_link_access_point():
    (roam,) = area_report(walk(link(dbm=-70.0), other(dbm=-50.0)))["events"]
    assert roam == {
        "t_s": 1.0, "kind": "roam", "from_bssid": None, "to_bssid": None,
        "from_mld_address": MLD, "from_link_bssids": list(BSSIDS),
        "to_mld_address": OTHER_MLD, "to_link_bssids": list(OTHER_BSSIDS), "from_dbm": -70.0, "to_dbm": -50.0,
    }


def test_a_roam_to_an_ordinary_access_point_and_back():
    there, back = area_report(walk(link(), plain_link(), link()))["events"]
    assert (there["from_bssid"], there["to_bssid"]) == (None, PLAIN) and "to_mld_address" not in there
    assert (back["from_bssid"], back["to_mld_address"]) == (PLAIN, MLD) and "from_mld_address" not in back


def test_a_drop_says_what_was_left_and_where_the_device_landed():
    drop = area_report(walk(link(), OFF, other()))["events"][0]
    assert drop["kind"] == "drop" and drop["from_bssid"] is drop["to_bssid"] is None
    assert (drop["from_mld_address"], drop["to_mld_address"]) == (MLD, OTHER_MLD)
    open_ended = area_report(walk(link(), OFF))["events"][0]
    assert open_ended["to_bssid"] is None and "to_mld_address" not in open_ended


def test_a_new_association_to_the_same_access_point_is_a_reconnect():
    samples = walk(link(), (link(links=parts(only=[0, 1])), station(since=20.0)))
    (event,) = area_report(samples)["events"]
    assert event == {"t_s": 1.0, "kind": "reconnect", "bssid": None, "mld_address": MLD,
                     "link_bssids": list(BSSIDS[:2])}


# --- the closing scan -----------------------------------------------------------------


def test_every_link_of_the_connection_is_marked_in_the_surroundings():
    found = area_report(walk(link()), scan())["surroundings"]
    marked = {row["bssid"] for row in found["networks"] if row.get("mld_address") == MLD}
    assert marked == set(BSSIDS)
    assert all("mld_address" not in row for row in found["networks"] if row["bssid"] in NEIGHBOURS)
    assert found["connected_channel"] is found["connected_band"] is None and found["same_channel_count"] == 0


def test_the_links_are_marked_in_the_surroundings_of_a_snapshot():
    aps = [ApSummary(
        bssid=n.bssid, ssid=n.ssid, hidden=False, hidden_in_some=False, band=n.band, channel=n.channel,
        ssids_seen=(n.ssid,), bands_seen=(n.band,), channels_seen=(n.channel,), heard=2, scans=3,
        mean_signal_dbm=n.signal_dbm, min_signal_dbm=n.signal_dbm, max_signal_dbm=n.signal_dbm,
        per_snapshot=()) for n in scan()]
    rows = surroundings_from_snapshot(aps, None, None, derive_connection_segments(walk(link())))["networks"]
    assert {row["bssid"] for row in rows if row.get("mld_address") == MLD} == set(BSSIDS)


def test_an_ordinary_area_marks_nothing():
    rows = area_report(walk(plain_link(BSSIDS[1], 5500)), scan())["surroundings"]["networks"]
    assert all("mld_address" not in row for row in rows)


# --- the rules --------------------------------------------------------------------------


def results(samples, networks):
    return evaluate_walktest({"area": area_report(samples, networks)}).results


def test_a_link_in_use_is_not_the_access_point_a_drop_could_have_roamed_to():
    drops = results(walk(link(), OFF, OFF), scan())["walk.drop_instead_of_roam"]
    assert drops.cls == "no" and drops.value["drops"] == []


def test_a_link_in_use_is_not_a_better_access_point():
    samples = walk(*[link(dbm=-90.0)] * 3)
    sticky = results(samples, scan())["walk.sticky"]
    assert sticky.cls == "no" and sticky.value["areas"] == []


def test_a_link_the_connection_did_not_list_is_found_by_the_mark():
    samples = walk(*[link(links=(), dbm=-90.0)] * 3)
    assert results(samples, scan())["walk.sticky"].cls == "no"


def test_another_access_point_of_the_own_network_is_still_found():
    networks = [*scan(), network(PLAIN, 5180, -60.0, associated=False)]
    sticky = results(walk(*[link(dbm=-90.0)] * 3), networks)["walk.sticky"]
    assert sticky.cls == "sticky" and sticky.value["areas"][0]["better_ap"] == PLAIN
    (drop,) = results(walk(link(), OFF, other()), networks)["walk.drop_instead_of_roam"].value["drops"]
    assert drop["alternative_ap"] == PLAIN and drop["from_ap"] is drop["to_ap"] is None
    assert (drop["from_aps"], drop["to_aps"]) == (list(BSSIDS), list(OTHER_BSSIDS))


def test_the_roam_rows_list_the_links_of_a_multi_link_side_only():
    (roam,) = results(walk(link(dbm=-80.0), plain_link()), scan())["walk.roams"].value["roams"]
    assert roam["from_ap"] is None and roam["from_aps"] == list(BSSIDS) and roam["to_ap"] == PLAIN
    assert "to_aps" not in roam and roam["late"] is True


def test_a_return_is_told_by_the_address_of_the_whole():
    samples = walk(link(), other(), link(links=parts(only=[0, 1])), other())
    found = results(samples, scan())["walk.ping_pong"]
    assert found.cls == "ping_pong" and [r["ap"] for r in found.value["returns"]] == [None, None]


@pytest.mark.parametrize("hidden, reason", [(True, "own_network_hidden"), (False, "own_network_unnamed")])
def test_an_own_network_without_a_name_is_known_by_its_links(hidden, reason):
    found = evaluate_walktest({"area": area_report(walk(link(ssid=None, hidden=hidden)), scan(ssid=None))})
    assert found.subject.bssids == BSSIDS and found.subject.nameless == reason
