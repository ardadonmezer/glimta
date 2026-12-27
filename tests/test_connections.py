"""glimta.core.connections: the connections of one scan, from its marks."""

from __future__ import annotations

import pytest

from glimta.core.connections import CONNECTED, NOT_CONNECTED, UNKNOWN, connections_of
from glimta.core.models.network import Network


def address(n: int) -> str:
    return ":".join(["02"] + ["00"] * 4 + [f"{n:02x}"])


MLD = address(0xAA)


def net(n, mark, ssid="own", mld=None, link=None):
    return Network(
        bssid=address(n), ssid=ssid, band="5", channel=36, freq_mhz=5180, signal_dbm=-50.0,
        associated=mark, mld_address=mld, mlo_link_id=link,
    )


def test_one_mark_is_one_connection():
    found = connections_of([net(1, False), net(2, True), net(3, False)])
    assert found.state == CONNECTED
    assert (found.only.key, found.only.bssids, found.only.ssid) == (address(2), (address(2),), "own")
    assert found.own == found.connections


def test_marks_with_one_mld_address_are_one_connection():
    found = connections_of([net(1, True, mld=MLD, link=2), net(2, True, mld=MLD, link=1), net(3, False)])
    assert len(found.connections) == 1
    assert found.only.key == MLD
    assert found.only.bssids == (address(2), address(1))


def test_marks_without_a_common_mld_address_are_two_connections():
    for other in (None, address(0xAB)):
        found = connections_of([net(1, True, mld=MLD, link=0), net(2, True, mld=other)])
        assert found.state == CONNECTED
        assert [c.key for c in found.connections] == [MLD, other or address(2)]
        assert found.only is None


def test_the_representative_is_the_smallest_link_then_the_bssid():
    links = [net(5, True, mld=MLD), net(4, True, mld=MLD, link=3), net(3, True, mld=MLD, link=0), net(2, True, mld=MLD)]
    assert connections_of(links).only.bssids == (address(3), address(4), address(2), address(5))
    assert connections_of(links[::-1]).only.bssids == (address(3), address(4), address(2), address(5))


def test_a_change_of_links_keeps_the_identity():
    both = connections_of([net(1, True, mld=MLD, link=0), net(2, True, mld=MLD, link=1)])
    one = connections_of([net(1, False, mld=MLD, link=0), net(2, True, mld=MLD, link=1)])
    assert both.only.bssids[0] != one.only.bssids[0]
    assert both.only.key == one.only.key


def test_all_unknown_is_unknown_not_not_connected():
    found = connections_of([net(1, None), net(2, None)])
    assert (found.state, found.connections) == (UNKNOWN, ())
    assert found.unknown_bssids == (address(1), address(2))


def test_no_mark_and_one_unknown_is_unknown():
    found = connections_of([net(1, False), net(2, None)])
    assert (found.state, found.unknown_bssids) == (UNKNOWN, (address(2),))


def test_one_mark_among_unknown_ones_is_connected():
    found = connections_of([net(1, True), net(2, None)])
    assert found.state == CONNECTED
    assert found.only.key == address(1)
    assert found.unknown_bssids == (address(2),)


def test_all_false_is_not_connected():
    found = connections_of([net(1, False), net(2, False)])
    assert (found.state, found.connections, found.unknown_bssids) == (NOT_CONNECTED, (), ())


def test_an_empty_scan_says_nothing():
    assert connections_of([]).state == UNKNOWN


@pytest.mark.parametrize("names, chosen", [
    (("own", "own"), 2), (("own", "second"), 0), (("own", None), 0), ((None, None), 0),
])
def test_two_connections_choose_the_own_network_only_under_one_name(names, chosen):
    found = connections_of([net(1, True, ssid=names[0]), net(2, True, ssid=names[1])])
    assert len(found.own) == chosen
    assert len(found.connections) == 2


def test_a_hidden_link_does_not_hide_the_name_of_the_connection():
    found = connections_of([net(1, True, ssid=None, mld=MLD, link=0), net(2, True, mld=MLD, link=1)])
    assert found.only.ssid == "own"
    assert connections_of([net(1, True, ssid=None)]).only.ssid is None
