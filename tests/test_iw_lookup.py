"""Where RealScanner finds `iw` when it is not told.

Debian keeps iw in /usr/sbin, and a normal user's PATH there has no sbin
directory, so a bare "iw" left the interface list, the link and the station
dump failing with "iw not found". The default now comes from the helper's own
candidate list - the same tuple, not a copy - and PATH is the last resort.

Every case answers `exists` itself: nothing here depends on where this
machine keeps its iw.
"""

from __future__ import annotations

import pytest

from glimta.core.scanner import helper
from glimta.core.scanner.errors import IwNotFound
from glimta.core.scanner.real import RealScanner


class Recorder:
    """Answers every command with empty output and keeps what was run."""

    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        return 0, "", ""


def test_the_default_is_the_first_candidate_that_exists():
    present = {"/sbin/iw", "/usr/bin/iw"}
    assert RealScanner(exists=present.__contains__).iw_path == "/sbin/iw"


def test_usr_sbin_comes_first_when_it_is_there():
    assert RealScanner(exists=lambda _p: True).iw_path == "/usr/sbin/iw"


def test_with_no_candidate_the_default_is_iw_on_path():
    assert RealScanner(exists=lambda _p: False).iw_path == "iw"


def test_the_candidates_asked_are_the_helpers_own_in_its_order():
    asked: list[str] = []
    RealScanner(exists=lambda path: asked.append(path) or False)
    assert tuple(asked) == helper.IW_CANDIDATES


@pytest.mark.parametrize("given", ["iw", "/opt/iw/bin/iw", "/usr/bin/iw"])
def test_a_given_path_is_used_as_given(given):
    asked: list[str] = []
    scanner = RealScanner(iw_path=given, exists=lambda path: asked.append(path) or True)
    assert scanner.iw_path == given
    assert asked == []


def test_iw_only_in_usr_sbin_and_not_on_path_is_still_run(monkeypatch):
    """Debian's case: PATH without /usr/sbin, and iw nowhere else. Every
    unprivileged command - dev, phy, link, station dump - runs it by its
    absolute path."""
    monkeypatch.setenv("PATH", "/usr/local/bin:/usr/bin:/bin")
    runner = Recorder()
    scanner = RealScanner(runner=runner, exists=lambda path: path == "/usr/sbin/iw")

    scanner.list_interfaces()
    scanner.raw_phy()
    scanner.raw_link("wlan0")
    scanner.raw_station_dump("wlan0")

    assert [argv[0] for argv in runner.calls] == ["/usr/sbin/iw"] * 4
    assert [argv[1:] for argv in runner.calls] == [
        ["dev"],
        ["phy"],
        ["dev", "wlan0", "link"],
        ["dev", "wlan0", "station", "dump"],
    ]


def test_nothing_found_still_reports_iw_by_the_same_name():
    """The failure and its wording are unchanged: with no candidate present
    the path tried is "iw", exactly as before."""

    def missing(argv, timeout=None):
        raise FileNotFoundError(argv[0])

    scanner = RealScanner(runner=missing, exists=lambda _p: False)
    with pytest.raises(IwNotFound) as raised:
        scanner.list_interfaces()
    assert raised.value.iw_path == "iw"
