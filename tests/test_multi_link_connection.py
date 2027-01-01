"""Link for a multi-link (WiFi 7) connection: its address as a whole is kept
apart from every BSSID, and no value stands beside a link it may not belong to."""

from __future__ import annotations

import json

import pytest

from glimta.core.models.link import Link, LinkPart
from glimta.web.app import connection_record
from multi_link import BSSIDS, MLD, link, parts, plain_link


def test_with_several_links_nothing_says_which_one_the_values_belong_to():
    read = link()
    assert (read.bssid, read.freq_mhz, read.band, read.channel, read.channel_source) == (None,) * 5
    assert (read.signal_dbm, read.rx.mbps, read.tx.mbps, read.rx_packets) == (-69.0, 34.4, 86.0, 685)
    assert read.key == read.mld_address == MLD
    assert read.bssids == BSSIDS and read.link_unknown


def test_with_one_link_everything_is_that_links():
    read = link(links=parts(only={1}))
    assert (read.bssid, read.freq_mhz, read.band, read.channel) == (BSSIDS[1], 5500, "5", 100)
    assert read.channel_source == "freq" and read.signal_dbm == -69.0
    assert read.key == read.mld_address == MLD
    assert read.bssids == (BSSIDS[1],) and not read.link_unknown


def test_a_link_whose_address_is_not_known_is_listed_and_names_nothing():
    unknown = LinkPart(None, 0, 2412)
    read = link(links=(unknown, *parts(only=[1])))
    assert read.to_dict()["links"][0] == {"link_id": 0, "bssid": None, "freq_mhz": 2412}
    assert read.link_bssids == () and read.bssids == (BSSIDS[1],) and read.key == MLD
    alone = link(links=(unknown,))
    assert (alone.bssid, alone.bssids, alone.freq_mhz, alone.band) == (None, (), 2412, "2.4")
    assert connection_record(read).to_dict()["link_bssids"] == []


def test_without_a_list_of_links_no_bssid_is_made_up():
    read = link(links=())
    assert read.bssid is None and read.bssids == () and read.key == MLD and read.link_unknown


@pytest.mark.parametrize("read", [plain_link(), Link(connected=False), Link(connected=True)])
def test_an_ordinary_connection_has_no_multi_link_key(read):
    assert read.key == read.bssid and not read.link_unknown
    assert read.bssids == ((read.bssid,) if read.bssid else ())
    assert not {"mld_address", "links"} & set(read.to_dict())


@pytest.mark.parametrize("links", [parts(), parts(only={2}), (LinkPart(BSSIDS[0]), LinkPart(BSSIDS[1], 1)), ()])
def test_the_json_of_a_link_says_all_of_it(links):
    read = link(links=links)
    data = json.loads(json.dumps(read.to_dict()))
    assert data["mld_address"] == MLD and [part["bssid"] for part in data["links"]] == list(read.bssids)
    again = link(links=[LinkPart(**part) for part in data["links"]], mld=data["mld_address"])
    again.sampled_at = read.sampled_at
    assert again == read and again.to_dict() == data
