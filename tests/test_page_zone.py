"""The expectation side of the zone tests (browser_run.page_zone and
page_clock), without a browser: the zone a page would report is filled in
by hand, as if a page had reported it. The expected wall clocks are written
out from each zone's offset on that date, not computed with zoneinfo, so a
mistake in page_clock cannot hide behind the same mistake in the test."""

from __future__ import annotations

import pytest

import browser_run
from browser_run import BROWSER_TZ, page_clock, page_zone

STAMPS = ("2026-09-21T20:01:40+00:00", "2026-01-15T23:30:05Z", "2026-08-31T12:00:00+00:00")

#: zone reported: the three stamps on its wall clock, as localTime() shows them
CASES = {
    "Europe/Stockholm": ("2026-09-21 22:01:40", "2026-01-16 00:30:05", "2026-08-31 14:00:00"),  # +2 / +1 / +2
    "America/New_York": ("2026-09-21 16:01:40", "2026-01-15 18:30:05", "2026-08-31 08:00:00"),  # -4 / -5 / -4
    "UTC": ("2026-09-21 20:01:40", "2026-01-15 23:30:05", "2026-08-31 12:00:00"),
    "Asia/Kathmandu": ("2026-09-22 01:46:40", "2026-01-16 05:15:05", "2026-08-31 17:45:00"),  # +5:45
    "Pacific/Marquesas": ("2026-09-21 10:31:40", "2026-01-15 14:00:05", "2026-08-31 02:30:00"),  # -9:30
    "Australia/Sydney": ("2026-09-22 06:01:40", "2026-01-16 10:30:05", "2026-08-31 22:00:00"),  # +10 / +11 / +10
    "Pacific/Kiritimati": ("2026-09-22 10:01:40", "2026-01-16 13:30:05", "2026-09-01 02:00:00"),  # +14
    "Etc/GMT+12": ("2026-09-21 08:01:40", "2026-01-15 11:30:05", "2026-08-31 00:00:00"),  # -12
}


@pytest.fixture
def reported(monkeypatch):
    """reported(zone, honoured, asked): the page asked for `asked` reports
    `zone`, on a platform where TZ is (or is not) honoured."""
    def set_zone(zone, honoured=False, asked=BROWSER_TZ):
        monkeypatch.setattr(browser_run, "TZ_HONOURED", honoured)
        monkeypatch.setitem(browser_run._ZONES, asked, zone)
    return set_zone


def _shown(stamp, env=None) -> str:
    return page_clock(stamp, env).strftime("%Y-%m-%d %H:%M:%S")


@pytest.mark.parametrize("zone", CASES)
def test_the_expected_wall_clock_is_the_reported_zones(reported, zone):
    reported(zone)
    assert tuple(_shown(s) for s in STAMPS) == CASES[zone]


@pytest.mark.parametrize("zone", CASES)
def test_an_env_asking_for_new_york_uses_what_the_page_reports_for_it(reported, zone):
    reported(zone, asked="America/New_York")
    assert _shown(STAMPS[0], {"TZ": "America/New_York"}) == CASES[zone][0]


def test_an_aware_datetime_is_taken_as_well_as_a_string(reported):
    from datetime import datetime, timezone

    reported("Asia/Kathmandu")
    when = datetime(2026, 9, 21, 20, 1, 40, tzinfo=timezone.utc)
    assert page_clock(when).strftime("%Y-%m-%d %H:%M:%S") == CASES["Asia/Kathmandu"][0]


def test_where_tz_is_honoured_a_page_in_another_zone_fails(reported):
    reported("Europe/Stockholm", honoured=True, asked="America/New_York")
    with pytest.raises(AssertionError, match="not in the America/New_York it was given"):
        page_zone({"TZ": "America/New_York"})
    with pytest.raises(AssertionError, match="not in the America/New_York it was given"):
        page_clock(STAMPS[0], {"TZ": "America/New_York"})


def test_where_tz_is_honoured_the_asked_zone_passes(reported):
    reported("America/New_York", honoured=True, asked="America/New_York")
    assert page_zone({"TZ": "America/New_York"}) == "America/New_York"
    assert _shown(STAMPS[0], {"TZ": "America/New_York"}) == CASES["America/New_York"][0]


def test_where_tz_is_not_honoured_any_reported_zone_is_taken(reported):
    reported("UTC", honoured=False, asked="America/New_York")
    assert page_zone({"TZ": "America/New_York"}) == "UTC"
    assert _shown(STAMPS[0], {"TZ": "America/New_York"}) == CASES["UTC"][0]
