"""RealScanner.scan(): which way the results of a scan are read.

On every route the results come from the kernel's scan table and no scan
text is parsed. Text is read for three causes only, all about the system:
no netlink socket, no nl80211 family, a reply that cannot be decoded. A card
that is gone or down is none of them. The first scan read from text logs one
warning; the process logs no second one.
"""

from __future__ import annotations

import logging

import pytest

from glimta.core.scanner import errors, iwtext, nl80211
from glimta.core.scanner.mock import MockScanner
from scanner_seam import IFINDEX, bssid, entry, kernel_fails, kernel_has, kernel_unreadable
from test_nm_route import DUMP, IFACE, FakeSystem, ok, refused, scanner

ROUTES = ("auto", "nm", "pkexec", "sudo", "direct")
#: What each route runs to have the card scanned.
ASKS = {"auto": "RequestScan", "nm": "RequestScan", "pkexec": "pkexec", "sudo": "sudo", "direct": "scan"}
CAUSES = (nl80211.CAUSE_SOCKET, nl80211.CAUSE_FAMILY, nl80211.CAUSE_REPLY)
PRINTED = ok("BSS 02:00:00:00:00:02(on wlp2s0)\n\tfreq: 2437.0\n\tSSID: printed\n")


@pytest.fixture
def no_text(monkeypatch):
    """Parsing scan text fails the test."""
    monkeypatch.setattr(iwtext, "parse_scan", lambda _text: pytest.fail("scan text was parsed"))


def asked(system: FakeSystem) -> list[str]:
    words = [word for call in system.calls for word in call]
    return [what for what in ("RequestScan", "pkexec", "sudo") if what in words] + [
        "scan" for call in system.calls if call[0] == "iw" and call[-1] == "scan"]


def warnings_of(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records
            if r.name == "glimta.core.scanner.real" and r.levelno >= logging.WARNING]


# --- the table -------------------------------------------------------------------------

@pytest.mark.parametrize("scan_via", ROUTES)
def test_the_results_are_the_kernels_and_no_text_is_read(scan_via, no_text, caplog):
    system, reads = FakeSystem(helper=PRINTED), []
    s = scanner(system, scan_via, **kernel_has(entry(1, b"kernel"), reads=reads))
    result = s.scan(IFACE)
    assert [(n.bssid, n.ssid) for n in result.networks] == [(bssid(1), "kernel")]
    assert result.interface == IFACE
    assert asked(system) == [ASKS[scan_via]]
    assert "dump" not in [call[-1] for call in system.calls]
    assert reads == [(IFINDEX, s.command_timeout)]
    assert s.last_scan_read_text is False
    assert warnings_of(caplog) == []


def test_auto_without_networkmanager_reads_the_table_after_pkexec(no_text):
    system = FakeSystem(version=refused(), helper=PRINTED)
    s = scanner(system, "auto", **kernel_has(entry(1)))
    assert [n.bssid for n in s.scan(IFACE).networks] == [bssid(1)]
    assert (s.last_route.route, s.last_route.reason) == ("pkexec", "no_nm")


def test_the_table_is_read_after_the_scan_was_asked_for():
    order = []

    class Watched(FakeSystem):
        def __call__(self, argv, timeout=None):
            order.append(argv[0])
            return super().__call__(argv, timeout)

    table = {"scan_table": lambda _i, _t: order.append("table") or [], "ifindex_of": lambda _n: IFINDEX}
    scanner(Watched(), "pkexec", **table).scan(IFACE)
    assert order == ["iw", "pkexec", "table"]


@pytest.mark.parametrize("scan_via", ["pkexec", "sudo", "direct"])
def test_a_scan_command_that_failed_is_its_error_and_no_table_is_read(scan_via):
    system = FakeSystem(helper=(240, "", "command failed: Device or resource busy (-16)\n"))
    reads = []
    with pytest.raises(errors.ScanDeviceBusy):
        scanner(system, scan_via, **kernel_has(entry(1), reads=reads)).scan(IFACE)
    assert reads == []


def test_an_empty_table_is_a_scan_that_found_nothing(no_text):
    assert scanner(FakeSystem(), "nm", **kernel_has()).scan(IFACE).networks == []


def test_entries_that_cannot_be_turned_into_networks_are_unreadable_output():
    """The same error as text the parser fails on, and no text read instead."""
    broken = nl80211.BssEntry(bssid=None)
    s = scanner(FakeSystem(), "nm", **kernel_has(broken))
    with pytest.raises(errors.IwOutputUnreadable):
        s.scan(IFACE)
    assert s.last_scan_read_text is False


# --- the text, for three causes ------------------------------------------------------------

@pytest.mark.parametrize("cause", CAUSES)
@pytest.mark.parametrize("scan_via", ROUTES)
def test_the_text_is_read_where_the_table_cannot_be(scan_via, cause):
    """What the scan command printed; after a NetworkManager scan the dump.
    The scan is not asked for a second time."""
    system = FakeSystem(helper=PRINTED, dump=ok(DUMP))
    s = scanner(system, scan_via, **kernel_unreadable(cause))
    through_nm = scan_via in ("auto", "nm")
    assert [n.bssid for n in s.scan(IFACE).networks] == [bssid(1) if through_nm else bssid(2)]
    assert asked(system) == [ASKS[scan_via]]
    assert [call[-1] for call in system.calls].count("dump") == (1 if through_nm else 0)
    assert s.last_scan_read_text is True


def test_the_three_causes_are_all_there_are():
    assert nl80211.CAUSES == CAUSES


@pytest.mark.parametrize("error", [
    nl80211.TableRefused(19), nl80211.TableRefused(100), nl80211.TableRefused(16), nl80211.TableRefused(1),
    nl80211.TableRefused(95), nl80211.TableTimedOut(), nl80211.TableInterrupted(),
], ids=["gone", "down", "busy", "not permitted", "another number", "time up", "changed"])
@pytest.mark.parametrize("scan_via", ROUTES)
def test_any_other_failure_is_an_error_and_no_text_is_read(scan_via, error, no_text, caplog):
    system = FakeSystem(helper=PRINTED)
    s = scanner(system, scan_via, **kernel_fails(error))
    with pytest.raises(errors.ScannerError) as caught:
        s.scan(IFACE)
    assert caught.value.__cause__ is error
    assert "dump" not in [call[-1] for call in system.calls]
    assert s.last_scan_read_text is False
    assert warnings_of(caplog) == []


# --- what is said about it ------------------------------------------------------------------

def test_the_warning_is_logged_once_per_process(caplog):
    caplog.set_level(logging.WARNING)
    for _ in range(2):
        s = scanner(FakeSystem(), "direct", **kernel_unreadable())
        s.scan(IFACE)
        s.scan(IFACE)
    (line,) = warnings_of(caplog)
    assert "scan results are read from the text iw prints" in line
    assert "TableUnusable (socket)" in line and "made up" not in line
    assert IFACE not in line and "example" not in line


def test_what_is_said_is_about_the_last_scan():
    """The table is tried again on every scan."""
    answers = [nl80211.TableUnusable(nl80211.CAUSE_REPLY, "made up"), None]

    def table(_ifindex, _timeout):
        problem = answers.pop(0)
        if problem:
            raise problem
        return [entry(1)]

    s = scanner(FakeSystem(), "direct", scan_table=table, ifindex_of=lambda _name: IFINDEX)
    assert s.last_scan_read_text is False
    s.scan(IFACE)
    assert s.last_scan_read_text is True
    s.scan(IFACE)
    assert s.last_scan_read_text is False


def test_the_mock_has_one_way_of_reading():
    s = MockScanner()
    s.scan()
    assert s.last_scan_read_text is False
