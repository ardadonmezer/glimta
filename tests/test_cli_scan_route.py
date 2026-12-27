"""glimta-scan's note after a scan that did not go through NetworkManager.

With scan_via "auto" a scan that took pkexec because NetworkManager could
not be used may have asked for a password; glimta-scan says so on stderr,
with the reason's sentence (messages.route_reason, the same sentence the
error of --scan-via nm uses). A scan through NetworkManager, or a fixed
mechanism, says nothing. The exit code does not change, and with --json
stdout stays JSON only.

The scanner answers from a script (test_scan_route_api.Machine); nothing
runs busctl, pkcheck, pkexec or iw for real.
"""

from __future__ import annotations

import json

import pytest

from glimta import cli, messages
from glimta.core.scanner import nl80211
from glimta.core.scanner.real import RealScanner
from glimta.i18n import t
from test_nm_route import FakeClock, refused
from test_scan_route_api import CARD, Machine
from scanner_seam import build_with, entry, kernel_fails, kernel_has, kernel_unreadable


@pytest.fixture
def scan(monkeypatch, capsys):
    """Runs glimta-scan against `machine`; returns (exit code, stdout, stderr)."""

    def run(machine: Machine, *argv: str, kernel=None):
        clock = FakeClock()
        build_with(monkeypatch, lambda settings: RealScanner(
            runner=machine, scan_via=settings.scan_via, exists=lambda _p: True, iw_path="iw",
            sysfs_net="/nonexistent/glimta-sysfs", process_triple=lambda: "4242,123456,1000",
            sleep=clock.sleep, monotonic=clock.monotonic,
            **(kernel_has(entry(1)) if kernel is None else kernel)))
        code = cli.main(["--lang", "en", *argv])
        out, err = capsys.readouterr()
        return code, out, err

    return run


def _note(reason: str) -> str:
    return t("cli.warn.scan_route", why=messages.route_reason(reason, CARD))


@pytest.mark.parametrize("argv", [(), ("--json",)])
def test_auto_without_networkmanager_says_so(scan, argv):
    code, out, err = scan(Machine(version=refused()), *argv)
    assert code == 0
    assert err.splitlines() == [_note("no_nm")]
    assert err.startswith("note: this scan did not go through NetworkManager")
    assert "NetworkManager is not running on this computer." in err
    if argv:
        assert json.loads(out)["interface"] == CARD   # stdout is JSON and nothing else


def test_the_note_names_the_card_networkmanager_does_not_manage(scan):
    code, _out, err = scan(Machine(managed=(0, '{"type":"b","data":false}', "")))
    assert code == 0
    assert err.splitlines() == [_note("unmanaged")]
    assert f"NetworkManager does not manage {CARD}." in err


@pytest.mark.parametrize("argv", [(), ("--json",)])
def test_auto_through_networkmanager_says_nothing(scan, argv):
    machine = Machine()
    code, _out, err = scan(machine, *argv)
    assert code == 0
    assert err == ""
    assert machine.asked("RequestScan")


@pytest.mark.parametrize("via", ["pkexec", "sudo"])
def test_a_fixed_mechanism_says_nothing(scan, via):
    code, _out, err = scan(Machine(), "--scan-via", via)
    assert code == 0
    assert err == ""


def test_a_failed_scan_has_its_error_and_no_note(scan):
    """--scan-via nm where NetworkManager cannot be used: the error, exit
    code 3, and no note - the note is for a scan that went through."""
    code, _out, err = scan(Machine(version=refused()), "--scan-via", "nm")
    assert code == 3
    assert "note: this scan" not in err


# --- the note after a scan whose results were read from iw's text ----------------------

READ_TEXT = ("note: the results of this scan could not be read from the kernel, "
             "so they were read from the text iw prints.")


@pytest.mark.parametrize("argv", [(), ("--json",)])
def test_a_scan_read_from_the_text_says_so_in_one_line(scan, argv):
    code, out, err = scan(Machine(), *argv, kernel=kernel_unreadable())
    assert code == 0
    assert err.splitlines() == [READ_TEXT]
    assert CARD not in err
    if argv:
        assert [n["bssid"] for n in json.loads(out)["networks"]] == ["02:00:00:00:00:01"]


def test_the_note_about_the_route_comes_before_the_one_about_the_text(scan):
    code, _out, err = scan(Machine(version=refused()), kernel=kernel_unreadable())
    assert code == 0
    assert err.splitlines() == [_note("no_nm"), READ_TEXT]


@pytest.mark.parametrize("language", ["de", "en", "sv", "tr"])
def test_every_language_has_the_note_about_the_text(scan, language):
    """glimta-scan --lang: the sentence is there, and is that language's own."""
    code, _out, err = scan(Machine(), "--lang", language, kernel=kernel_unreadable())
    assert code == 0
    (line,) = err.splitlines()
    assert "cli.warn" not in line and "iw" in line
    assert (line == READ_TEXT) is (language == "en")


def test_a_card_that_is_gone_when_the_results_are_read_is_an_error_and_no_note(scan):
    code, _out, err = scan(Machine(), kernel=kernel_fails(nl80211.TableRefused(19)))
    assert code == 3
    assert READ_TEXT not in err
    assert "nl80211 get-scan" in err and CARD not in err
