"""Which entries of a scan are old, when most of them are, and how an age is
written (glimta.core.scan_age)."""

from __future__ import annotations

import pytest

from glimta.core.models.network import Network
from glimta.core.scan_age import OLD_AFTER_S, Age, is_mostly_old, is_old, written_age


def net(age_s, associated=False, n=1):
    return Network(bssid=f"02:00:00:00:00:{n:02x}", age_s=age_s, associated=associated)


def nets(*ages):
    return [net(age, n=n) for n, age in enumerate(ages, 1)]


# --- how an age is written -----------------------------------------------------


@pytest.mark.parametrize("age_s, written", [
    (0, ("seconds", 0)), (0.0, ("seconds", 0)), (0.999, ("seconds", 0)), (3.2, ("seconds", 3)),
    (30.4, ("seconds", 30)), (59, ("seconds", 59)), (59.999, ("seconds", 59)),
    (60, ("minutes", 1)), (60.0, ("minutes", 1)), (119.999, ("minutes", 1)), (120, ("minutes", 2)),
    (3599, ("minutes", 59)), (7200.5, ("minutes", 120)),
])
def test_an_age_is_whole_seconds_below_a_minute_and_whole_minutes_from_there(age_s, written):
    assert written_age(age_s) == Age(*written)
    assert type(written_age(age_s).count) is int


def test_an_unknown_age_is_not_written():
    assert written_age(None) is None


# --- one entry ------------------------------------------------------------------


def test_the_threshold_is_fifteen_seconds():
    assert OLD_AFTER_S == 15


@pytest.mark.parametrize("age_s, old", [
    (0, False), (14.999, False), (15, False), (15.0, False), (15.001, True), (16, True), (3600, True), (None, False),
])
def test_an_entry_is_old_when_it_was_heard_more_than_fifteen_seconds_before(age_s, old):
    assert is_old(net(age_s)) is old


@pytest.mark.parametrize("age_s", [16, 3600.0, None])
def test_the_connected_network_is_never_old(age_s):
    assert is_old(net(age_s, associated=True)) is False


def test_a_network_that_may_or_may_not_be_the_connected_one_is_judged():
    assert is_old(net(16, associated=None)) is True


# --- a scan ----------------------------------------------------------------------


@pytest.mark.parametrize("ages, mostly", [
    ((), False),
    ((40,), False),
    ((40, 40), False),                  # two entries: too few to say
    ((40, 40, 40), True),
    ((40, 40, 1), True),
    ((40, 1, 1), False),
    ((40, 40, 1, 1), False),            # exactly half is not most
    ((40, 40, 40, 1, 1), True),
    ((15, 15, 15), False),              # exactly the threshold is not old
    ((None, None, None, None), False),
    ((40, 40, None, None, None), False),  # two known ages: too few
    ((40, 40, 1, None, None, None), True),  # unknown ages are not counted
])
def test_a_scan_is_mostly_old_when_more_than_half_of_at_least_three_known_ages_are(ages, mostly):
    assert is_mostly_old(nets(*ages)) is mostly


def test_the_connected_network_is_left_out_of_the_count():
    connected = net(500, associated=True, n=99)
    assert is_mostly_old([*nets(40, 40), connected]) is False       # not the third entry
    assert is_mostly_old([*nets(40, 40, 1, 1), connected]) is False  # not the old one that tips it
    young = net(0.1, associated=True, n=98)
    assert is_mostly_old([*nets(40, 40, 1), young]) is True         # nor the young one that saves it


def test_the_networks_are_left_as_they_are():
    networks = nets(40, 40, None)
    before = [n.to_dict() for n in networks]
    is_mostly_old(networks)
    assert [n.to_dict() for n in networks] == before
