"""A card that is gone, as the iw scanner says it: ScanInterfaceGone.

iw answers "command failed: No such device (-19)" (ENODEV) when it is asked
about a card that is not there. RealScanner._classify makes that a
ScanInterfaceGone when the command named a card and some line of iw's words
is that failed-command line ending in "(-19)". Everything else stays what it
was: ENXIO ("(-6)") and the listing commands stay a plain IwFailed. Every
place a person reads it says that the card is no longer there.

Every runner here answers from a script; no process is started. The card
names, the networks and the addresses are made up.
"""

from __future__ import annotations

import pytest

from glimta import i18n, messages
from glimta.core.scanner import errors, nl80211
from glimta.core.scanner.helper import EXIT_BAD_INTERFACE, EXIT_IW_FAILED
from glimta.core.scanner.real import SCAN_VIA_DIRECT, RealScanner

from scanner_seam import kernel_fails, kernel_has, kernel_unreadable
from test_nm_route import FakeSystem
from test_nm_route import scanner as nm_scanner

CARD = "synthgone0"
ENODEV = "command failed: No such device (-19)"
ENXIO = "command failed: No such device or address (-6)"
ENETDOWN = "command failed: Network is down (-100)"
HELPER = "/synthetic/glimta-scan-helper"


def _addr(last: int) -> str:
    return ":".join(["02", "00", "5e", "00", "00", f"{last:02x}"])


#: `iw dev` with one managed card, built from parts.
LISTING = f"phy#0\n\tInterface {CARD}\n\t\tifindex 5\n\t\twdev 0x1\n\t\taddr {_addr(9)}\n\t\ttype managed\n"


class Iw:
    """iw (and the helper) answering from a script: argv tuple -> (code,
    stdout, stderr). `iw dev` answers the listing unless told otherwise."""

    def __init__(self, answers: dict[tuple[str, ...], tuple[int, str, str]]) -> None:
        self.answers = {("iw", "dev"): (0, LISTING, ""), **answers}
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        try:
            return self.answers[tuple(argv)]
        except KeyError:
            raise AssertionError(f"unexpected command {argv}") from None


def _real(runner, scan_via=SCAN_VIA_DIRECT) -> RealScanner:
    return RealScanner(iw_path="iw", runner=runner, scan_via=scan_via, helper_path=HELPER,
                       exists=lambda _path: True, sysfs_net="/nonexistent/glimta-sysfs")


SCAN = ("iw", "dev", CARD, "scan")
LINK = ("iw", "dev", CARD, "link")
STATIONS = ("iw", "dev", CARD, "station", "dump")

#: what a command is, and how a test makes the scanner run it.
CALLS = {
    "scan": (SCAN, lambda s: s.raw_scan(CARD)),
    "link": (LINK, lambda s: s.raw_link(CARD)),
    "station dump": (STATIONS, lambda s: s.raw_station_dump(CARD)),
}


def _failure(which: str, code: int, out: str, err: str):
    command, call = CALLS[which]
    scanner = _real(Iw({command: (code, out, err)}))
    with pytest.raises(errors.ScannerError) as caught:
        call(scanner)
    return caught.value


# --- ENODEV on a command that names a card -----------------------------------------

def test_enodev_on_a_direct_scan_is_a_card_that_is_gone():
    error = _failure("scan", 237, "", ENODEV + "\n")
    assert type(error) is errors.ScanInterfaceGone
    assert isinstance(error, errors.InterfaceGone) and isinstance(error, errors.IwFailed)
    assert error.exit_code == 3
    assert error.reason_id == "interface_gone"
    assert error.command == f"iw dev {CARD} scan"
    assert error.detail == ENODEV
    assert error.exit_code_from_iw == 237
    assert error.fields == ("command", "detail", "exit_code_from_iw")


@pytest.mark.parametrize("which", ["link", "station dump"])
def test_enodev_on_the_link_or_the_station_dump_is_a_card_that_is_gone(which):
    error = _failure(which, 237, "", ENODEV)
    assert type(error) is errors.ScanInterfaceGone
    assert error.command == " ".join(CALLS[which][0])
    assert error.detail == ENODEV
    assert error.exit_code_from_iw == 237


def test_enodev_on_the_networkmanager_dump_is_a_card_that_is_gone_and_auto_stays_on_its_route():
    """The dump that is read where the kernel's table cannot be."""
    system = FakeSystem(dump=(237, "", ENODEV), listing=LISTING)
    scanner = nm_scanner(system, "auto", **kernel_unreadable())
    with pytest.raises(errors.ScannerError) as caught:
        scanner.scan(CARD)
    assert type(caught.value) is errors.ScanInterfaceGone
    assert caught.value.detail == ENODEV
    assert caught.value.command == f"iw dev {CARD} scan dump"
    assert "pkexec" not in system.programs()
    assert scanner.last_route.route == "nm"


@pytest.mark.parametrize("scan_via", ["auto", "nm", "pkexec", "sudo", "direct"])
def test_enodev_from_the_table_read_is_a_card_that_is_gone_on_every_route(scan_via):
    """The kernel's own number instead of iw's words: the same class, no
    text read in its place, and no command that names the card."""
    system = FakeSystem(listing=LISTING)
    scanner = nm_scanner(system, scan_via, **kernel_fails(nl80211.TableRefused(19)))
    with pytest.raises(errors.ScannerError) as caught:
        scanner.scan(CARD)
    error = caught.value
    assert type(error) is errors.ScanInterfaceGone
    assert error.command == "nl80211 get-scan"
    assert error.detail.endswith("(-19)")
    assert error.exit_code_from_iw is None
    assert "dump" not in [call[-1] for call in system.calls]
    assert scanner.last_scan_read_text is False


def test_a_card_whose_name_has_no_index_any_more_is_a_card_that_is_gone():
    def no_index(_name):
        raise nl80211.TableRefused(19)

    system = FakeSystem(listing=LISTING)
    reads = []
    scanner = nm_scanner(system, "auto", **{**kernel_has(reads=reads), "ifindex_of": no_index})
    with pytest.raises(errors.ScanInterfaceGone):
        scanner.scan(CARD)
    assert reads == []
    assert "dump" not in [call[-1] for call in system.calls]


def test_enodev_from_the_helper_is_a_card_that_is_gone():
    runner = Iw({("pkexec", HELPER, CARD): (EXIT_IW_FAILED, "", ENODEV + "\n")})
    with pytest.raises(errors.ScannerError) as caught:
        _real(runner, scan_via="pkexec").raw_scan(CARD)
    error = caught.value
    assert type(error) is errors.ScanInterfaceGone
    assert error.detail == ENODEV
    assert error.exit_code_from_iw == EXIT_IW_FAILED == 3
    assert error.command == f"pkexec {HELPER} {CARD}"


def test_the_helpers_own_bad_interface_answer_stays_an_unknown_interface():
    runner = Iw({("pkexec", HELPER, CARD): (EXIT_BAD_INTERFACE, "", ENODEV)})
    with pytest.raises(errors.ScannerError) as caught:
        _real(runner, scan_via="pkexec").raw_scan(CARD)
    assert type(caught.value) is errors.UnknownInterface
    assert EXIT_BAD_INTERFACE == 2


def test_enodev_in_lower_case_is_a_card_that_is_gone():
    error = _failure("scan", 237, "", ENODEV.lower())
    assert type(error) is errors.ScanInterfaceGone
    assert error.detail == ENODEV.lower()


def test_enodev_on_the_second_line_of_the_words_is_a_card_that_is_gone():
    words = "synth: a line before it\n" + ENODEV
    error = _failure("scan", 237, "", words)
    assert type(error) is errors.ScanInterfaceGone
    assert error.detail == words


# --- what stays a plain failure -----------------------------------------------------

@pytest.mark.parametrize("which", ["scan", "link", "station dump"])
def test_enxio_stays_a_plain_failure(which):
    error = _failure(which, 250, "", ENXIO)
    assert type(error) is errors.IwFailed
    assert error.detail == ENXIO


def test_enodev_on_the_listing_stays_a_plain_failure():
    runner = Iw({("iw", "dev"): (237, "", ENODEV)})
    with pytest.raises(errors.ScannerError) as caught:
        _real(runner).list_interfaces()
    assert type(caught.value) is errors.IwFailed
    assert caught.value.command == "iw dev"


def test_enodev_on_iw_phy_stays_a_plain_failure():
    runner = Iw({("iw", "phy"): (237, "", ENODEV)})
    scanner = _real(runner)
    with pytest.raises(errors.ScannerError) as caught:
        scanner._iw("phy")
    assert type(caught.value) is errors.IwFailed
    assert scanner.raw_phy() is None


def test_a_network_name_with_the_words_in_a_failed_scans_output_is_not_a_card_that_is_gone():
    """No stderr: the detail is stdout, a scan's text. Its line with the
    words is a network's name, which starts with "SSID:"."""
    out = (f"BSS {_addr(3)}(on {CARD})\n\tfreq: 2412\n\tSSID: {ENODEV}\n"
           f"BSS {_addr(4)}(on {CARD})\n\tfreq: 2437\n\tSSID: synth-net\n")
    error = _failure("scan", 1, out, "")
    assert not isinstance(error, errors.ScanInterfaceGone)
    assert type(error) is errors.IwFailed
    assert error.detail == out.strip()


@pytest.mark.parametrize("which", ["link", "station dump"])
def test_network_is_down_on_the_link_or_the_station_dump_stays_what_it_was(which):
    """No scan was asked for, so no card is named to be down: a plain
    IwFailed, as before."""
    error = _failure(which, 156, "", ENETDOWN)
    assert type(error) is errors.IwFailed
    assert error.detail == ENETDOWN


def test_a_card_name_the_user_gives_that_is_not_listed_is_an_unknown_interface_after_the_listing_only():
    runner = Iw({})
    with pytest.raises(errors.ScannerError) as caught:
        _real(runner).scan("synthgone7")
    assert type(caught.value) is errors.UnknownInterface
    assert caught.value.requested == "synthgone7"
    assert caught.value.available == [CARD]
    assert runner.calls == [["iw", "dev"]]


# --- what it says --------------------------------------------------------------------

@pytest.fixture
def language(monkeypatch):
    """Switch the language for one test; the previous one comes back after."""
    monkeypatch.setattr(i18n, "_current", i18n.current())
    return i18n.use


@pytest.mark.parametrize("language_code", sorted(i18n.available()))
@pytest.mark.parametrize(("detail", "code"), [(ENODEV, 237), (None, 3)], ids=["words", "no-words"])
def test_every_place_says_that_the_card_is_gone(language, language_code, detail, code):
    """iw's own line stays: first on the command line, the faint line of the page."""
    language(language_code)
    gone = errors.ScanInterfaceGone(f"iw dev {CARD} link", detail, code)
    line = messages.diagnostic_for_web(errors.IwFailed(f"iw dev {CARD} link", detail, code))
    assert messages.diagnostic_for_web(gone) == line
    assert messages.describe(gone) == f"{line}\n{i18n.t('error.interface_gone')}"
    assert messages.describe_for_web(gone) == i18n.t("error.interface_gone")
    assert messages.describe_for_panel(gone, transient=False) == i18n.t("autoscan_error.interface_gone")
