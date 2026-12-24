"""RealScanner.scan(): which way the results of a scan are read.

On every route the results come from the kernel's scan table and no scan
text is parsed. Text is read for three causes only, all about the system:
no netlink socket, no nl80211 family, a reply that cannot be decoded. A card
that is gone or down is none of them. The first scan read from text logs one
warning; the process logs no second one.
"""

from __future__ import annotations

import logging
import os

import pytest

from glimta import messages
from glimta.core.scanner import errors, nl80211, real
from glimta.core.scanner.real import RealScanner
from glimta.web.walktest_runner import _card_gone
from scanner_seam import IFINDEX, bssid, entry, kernel_fails, kernel_has, kernel_unreadable

IFACE = "wlan0"
LISTING = f"phy#0\n\tInterface {IFACE}\n\t\ttype managed\n"
PRINTED = "BSS 02:00:00:00:00:02(on wlan0)\n\tfreq: 2437.0\n\tSSID: printed\n"
ROUTES = ("pkexec", "sudo", "direct")
CAUSES = (nl80211.CAUSE_SOCKET, nl80211.CAUSE_FAMILY, nl80211.CAUSE_REPLY)


class FakeSystem:
    """pkexec, sudo and iw. `scan` is what the scan command answers."""

    def __init__(self, scan=(0, PRINTED, "")):
        self.scan = scan
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        program = os.path.basename(argv[0])
        if program == "iw" and argv[1:] == ["dev"]:
            return 0, LISTING, ""
        if program in ("pkexec", "sudo") or program == "iw" and argv[-1] == "scan":
            return self.scan
        raise AssertionError(f"unexpected command {argv}")


def scanner(system, scan_via, **kwargs) -> RealScanner:
    return RealScanner(runner=system, iw_path="iw", scan_via=scan_via, exists=lambda _p: True,
                       sysfs_net="/nonexistent/glimta-sysfs", **kwargs)


@pytest.fixture
def no_text(monkeypatch):
    """Parsing scan text fails the test."""
    monkeypatch.setattr(real, "parse_scan", lambda _text: pytest.fail("scan text was parsed"))


def scans_asked(system: FakeSystem) -> list[str]:
    return [os.path.basename(call[0]) for call in system.calls if call[1:] != ["dev"]]


def warnings_of(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records
            if r.name == "glimta.core.scanner.real" and r.levelno >= logging.WARNING]


ASKS = {"pkexec": "pkexec", "sudo": "sudo", "direct": "iw"}


# --- the table -------------------------------------------------------------------------

@pytest.mark.parametrize("scan_via", ROUTES)
def test_the_results_are_the_kernels_and_no_text_is_read(scan_via, no_text, caplog):
    system, reads = FakeSystem(), []
    s = scanner(system, scan_via, **kernel_has(entry(1, b"kernel"), reads=reads))
    result = s.scan(IFACE)
    assert [(n.bssid, n.ssid) for n in result.networks] == [(bssid(1), "kernel")]
    assert (result.interface, result.source, result.source_platform) == (IFACE, f"iw:{IFACE}", "linux")
    assert scans_asked(system) == [ASKS[scan_via]]
    assert reads == [(IFINDEX, s.command_timeout)]
    assert warnings_of(caplog) == []


def test_the_table_is_read_after_the_scan_was_asked_for():
    order = []

    class Watched(FakeSystem):
        def __call__(self, argv, timeout=None):
            order.append(argv[0])
            return super().__call__(argv, timeout)

    table = {"scan_table": lambda _i, _t: order.append("table") or [], "ifindex_of": lambda _n: IFINDEX}
    scanner(Watched(), "pkexec", **table).scan(IFACE)
    assert order == ["iw", "pkexec", "table"]


@pytest.mark.parametrize("scan_via", ROUTES)
def test_a_scan_command_that_failed_is_its_error_and_no_table_is_read(scan_via):
    system = FakeSystem((240, "", "command failed: Device or resource busy (-16)\n"))
    reads = []
    with pytest.raises(errors.ScanDeviceBusy):
        scanner(system, scan_via, **kernel_has(entry(1), reads=reads)).scan(IFACE)
    assert reads == []


def test_an_empty_table_is_a_scan_that_found_nothing(no_text):
    assert scanner(FakeSystem(), "pkexec", **kernel_has()).scan(IFACE).networks == []


def test_entries_that_cannot_be_turned_into_networks_are_unreadable_output(no_text):
    """The same error as text the parser fails on, and no text read instead."""
    broken = nl80211.BssEntry(bssid=None)
    with pytest.raises(errors.IwOutputUnreadable):
        scanner(FakeSystem(), "pkexec", **kernel_has(broken)).scan(IFACE)


def test_a_record_has_the_keys_it_has_from_the_text():
    """age_s and every other field this version has not stay out of a record."""
    def keys(**table):
        (network,) = scanner(FakeSystem(), "direct", **table).scan(IFACE).to_dict()["networks"]
        return set(network)

    assert keys(**kernel_has(entry(1))) == keys(**kernel_unreadable())
    seen = keys(**kernel_has(entry(1, last_seen_boottime_ns=10**12)))
    assert seen - keys(**kernel_has(entry(1))) == {"last_seen_boottime_s"}


# --- the text, for three causes ------------------------------------------------------------

@pytest.mark.parametrize("cause", CAUSES)
@pytest.mark.parametrize("scan_via", ROUTES)
def test_the_text_is_read_where_the_table_cannot_be(scan_via, cause):
    """What the scan command printed. The scan is not asked for a second time."""
    system = FakeSystem()
    s = scanner(system, scan_via, **kernel_unreadable(cause))
    assert [n.bssid for n in s.scan(IFACE).networks] == [bssid(2)]
    assert scans_asked(system) == [ASKS[scan_via]]


def test_the_three_causes_are_all_there_are():
    assert nl80211.CAUSES == CAUSES


@pytest.mark.parametrize("error, expected", [
    (nl80211.TableRefused(19), errors.IwFailed), (nl80211.TableRefused(100), errors.ScanInterfaceDown),
    (nl80211.TableRefused(16), errors.ScanDeviceBusy), (nl80211.TableRefused(1), errors.ScanNotAuthorised),
    (nl80211.TableRefused(95), errors.IwFailed), (nl80211.TableTimedOut(), errors.ScanTimedOut),
    (nl80211.TableInterrupted(), errors.IwFailed),
], ids=["gone", "down", "busy", "not permitted", "another number", "time up", "changed"])
@pytest.mark.parametrize("scan_via", ROUTES)
def test_any_other_failure_is_an_error_and_no_text_is_read(scan_via, error, expected, no_text, caplog):
    with pytest.raises(errors.ScannerError) as caught:
        scanner(FakeSystem(), scan_via, **kernel_fails(error)).scan(IFACE)
    assert type(caught.value) is expected
    assert caught.value.__cause__ is error
    assert caught.value.command == "nl80211 get-scan"
    assert warnings_of(caplog) == []


def test_a_card_that_is_down_is_named_and_one_that_is_gone_is_known_as_gone():
    def failure(number):
        with pytest.raises(errors.IwFailed) as caught:
            scanner(FakeSystem(), "pkexec", **kernel_fails(nl80211.TableRefused(number))).scan(IFACE)
        return caught.value

    assert failure(100).interface == IFACE
    assert _card_gone(failure(19)) and not _card_gone(failure(95))
    assert IFACE not in messages.describe(failure(19))


@pytest.mark.parametrize("hard, switch", [(0, "soft"), (1, "hard")])
def test_a_card_that_is_down_with_its_radio_off_is_radio_off(monkeypatch, hard, switch):
    monkeypatch.setattr(RealScanner, "radio_state", lambda _self, _card: "off_hard" if hard else "off_soft")
    with pytest.raises(errors.ScanRadioOff) as caught:
        scanner(FakeSystem(), "pkexec", **kernel_fails(nl80211.TableRefused(100))).scan(IFACE)
    assert (caught.value.switch, caught.value.interface) == (switch, IFACE)


# --- what is said about it ------------------------------------------------------------------

def test_the_warning_is_logged_once_per_process(caplog):
    caplog.set_level(logging.WARNING)
    for _ in range(2):
        s = scanner(FakeSystem(), "direct", **kernel_unreadable())
        s.scan(IFACE)
        s.scan(IFACE)
    (line,) = warnings_of(caplog)
    assert "scan results are read from the text iw prints" in line
    assert "socket: made up" in line
    assert IFACE not in line and "printed" not in line


def test_the_table_is_tried_again_on_every_scan():
    answers = [nl80211.TableUnusable(nl80211.CAUSE_REPLY, "made up"), None]

    def table(_ifindex, _timeout):
        problem = answers.pop(0)
        if problem:
            raise problem
        return [entry(1)]

    s = scanner(FakeSystem(), "direct", scan_table=table, ifindex_of=lambda _name: IFINDEX)
    assert [n.bssid for n in s.scan(IFACE).networks] == [bssid(2)]
    assert [n.bssid for n in s.scan(IFACE).networks] == [bssid(1)]
