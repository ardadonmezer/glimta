"""The parts of the Scanner contract that no scanner in this repo uses.

Two kinds of code end up here, both found by measuring coverage.

The base-class defaults - `raw_phy` and `resolve_link_interface` - are
overridden by both RealScanner and MockScanner, so nothing today runs them. The
next scanner will: a Windows implementation inherits whatever it does not
override, and finding out only then that the inherited behaviour was never
exercised is finding out late.

And `_run_command`, the single place a subprocess is actually started. It needs
no wireless hardware to test - only a command - and it was the one link in the
chain between the parsers and the operating system that nothing had ever run.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from glimta.core.models.link import Link
from glimta.core.scanner import errors
from glimta.core.scanner.iwtext import IwTextScanner
from glimta.core.models.interface import WirelessInterface
from glimta.core.scanner.real import SCAN_VIA_DIRECT, RealScanner, _run_command
from scanner_seam import kernel_unreadable

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


# --- the subprocess seam ----------------------------------------------------


def test_run_command_returns_code_stdout_and_stderr():
    code, out, err = _run_command([sys.executable, "-c", "print('hello')"])
    assert (code, out, err) == (0, "hello\n", "")


def test_run_command_captures_a_failure_without_raising():
    """A non-zero exit is data, not an exception: _iw decides what it means."""
    code, out, err = _run_command(
        [sys.executable, "-c", "import sys; sys.stderr.write('nope'); sys.exit(3)"]
    )
    assert (code, out, err) == (3, "", "nope")


def test_run_command_returns_text_not_bytes():
    """The parsers take str. The seam decodes (UTF-8, see below), and a change
    to that would surface as a confusing failure deep inside a parser."""
    _, out, _ = _run_command([sys.executable, "-c", "print('x')"])
    assert isinstance(out, str)


# --- what iw prints is not always UTF-8 ---------------------------------------
#
# iw prints the WPS Device name, Manufacturer, Model and Serial Number fields
# straight from the beacon, unescaped. A neighbour whose device name is not
# UTF-8 is therefore a neighbour whose presence used to end every scan in a
# UnicodeDecodeError at the seam (`text=True` is strict). The bytes have to
# come out of a real child process: a fake runner never decodes anything.

_NOT_UTF8 = "import sys; sys.stdout.buffer.write(b'\\t\\t * Device name: \\xff\\xfe\\n')"


def fake_iw(tmp_path) -> str:
    """An `iw` that answers `dev` with a real listing and `scan` with a real
    scan whose WPS Device name carries two bytes that are not UTF-8 - written
    raw to stdout, as iw writes them. Returns the path to run it by."""
    dev = tmp_path / "dev.bin"
    dev.write_bytes((FIXTURES / "ax210-ax56-iw-dev-dongle-connected.txt").read_bytes())
    scan = tmp_path / "scan.bin"
    scan.write_bytes((FIXTURES / "ax210-scan-2.4-5ghz.txt").read_bytes().replace(
        b"* Device name: WR-1000", b"* Device name: \xff\xfeWR-1000", 1))
    script = tmp_path / "iw"
    script.write_text(
        f"#!{sys.executable}\nimport sys\n"
        f"name = {str(scan)!r} if 'scan' in sys.argv else {str(dev)!r}\n"
        "sys.stdout.buffer.write(open(name, 'rb').read())\n"
    )
    script.chmod(0o755)
    return str(script)


def test_run_command_keeps_bytes_that_are_not_utf8_as_escapes():
    code, out, err = _run_command([sys.executable, "-c", _NOT_UTF8])
    assert (code, err) == (0, "")
    assert out == "\t\t * Device name: \\xff\\xfe\n"


@pytest.mark.linux_only(reason="the iw scanner: RealScanner runs iw, faked here by a shebang script")
def test_a_neighbour_whose_wps_name_is_not_utf8_does_not_end_the_scan(tmp_path):
    """The whole scan path through the real seam: `iw dev`, then a direct
    `iw dev wlp2s0 scan` whose output holds the raw bytes. The scan succeeds,
    every network is listed, and the device name is readable as escapes.
    Read from the text: the kernel's table cannot be read here."""
    scanner = RealScanner(iw_path=fake_iw(tmp_path), scan_via=SCAN_VIA_DIRECT,
                          exists=lambda _p: True, sysfs_net=str(tmp_path), **kernel_unreadable())
    assert "* Device name: \\xff\\xfeWR-1000" in scanner.raw_scan("wlp2s0")
    result = scanner.scan("wlp2s0")
    assert result.interface == "wlp2s0" and len(result.networks) == 10
    assert any(n.wps for n in result.networks)


def test_a_missing_command_raises_rather_than_returning_a_code():
    """FileNotFoundError is what RealScanner turns into IwNotFound."""
    with pytest.raises(FileNotFoundError):
        _run_command(["glimta-no-such-binary-12345"])


# --- what iw's failures are classified as ------------------------------------
#
# The two-card round produced a real "Device or resource busy": NetworkManager
# was scanning at the same moment. It exited with the same code 3 as a refused
# scan, so the CLI's contract could not tell a permission problem - which will
# not fix itself - from a race that is usually gone a second later.


class _FailingIw:
    """A runner that reports one particular failure."""

    def __init__(self, stderr: str, code: int = 240) -> None:
        self.stderr = stderr
        self.code = code
        self.calls: list[list[str]] = []
        self.timeouts: list[float | None] = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        return self.code, "", self.stderr


def _scanner(runner, **kwargs):
    from glimta.core.scanner.real import RealScanner

    # exists: the helper is not installed on a development machine, and every
    # test here is about what happens AFTER it was found.
    kwargs.setdefault("exists", lambda _path: True)
    # Named, because `exists` above says yes to every path, which would make the
    # default /usr/sbin/iw; the argv below are written with a plain "iw".
    kwargs.setdefault("iw_path", "iw")
    kwargs.setdefault("sysfs_net", "/nonexistent/glimta-sysfs")  # never this machine's cards
    return RealScanner(runner=runner, **kwargs)


def _raises(scanner, interface="wlan0"):
    """ScannerError rather than ScanFailed: a scan can also end in an INTERFACE
    problem, and which of the two it is is the point of several tests below."""
    with pytest.raises(errors.ScannerError) as caught:
        scanner.raw_scan(interface)
    return caught.value


def _scan_error(stderr: str):
    """A failure from iw run DIRECTLY - no helper, no authorisation service."""
    from glimta.core.scanner.real import SCAN_VIA_DIRECT

    return _raises(_scanner(_FailingIw(stderr), scan_via=SCAN_VIA_DIRECT))


def _helper_error(stderr: str, code: int):
    """The same failure arriving through the privileged helper (pkexec,
    named: the default goes to NetworkManager first)."""
    return _raises(_scanner(_FailingIw(stderr, code), scan_via="pkexec"))


def test_a_refused_scan_is_a_permission_failure():
    error = _scan_error("command failed: Operation not permitted (-1)")
    assert isinstance(error, errors.ScanNotAuthorised)
    assert error.exit_code == 3
    # iw refused it, not polkit: we ran the command ourselves.
    assert error.refused_by == "iw"


def test_a_busy_device_is_not_a_permission_failure():
    """Different remedy, so a different exit code: waiting fixes this one."""
    error = _scan_error("command failed: Device or resource busy (-16)")
    assert isinstance(error, errors.ScanDeviceBusy)
    assert not isinstance(error, errors.ScanNotAuthorised)
    assert error.exit_code == 4


def test_the_two_transient_and_permanent_codes_do_not_collide():
    assert errors.ScanNotAuthorised.exit_code != errors.ScanDeviceBusy.exit_code
    # Both are still scan failures, so anything catching ScanFailed keeps working.
    assert issubclass(errors.ScanDeviceBusy, errors.IwFailed)


def test_iw_is_matched_without_regard_to_case():
    """The lesson from iw 6.17, applied here before it costs anything: the
    capitalisation of iw's own messages is not a contract."""
    error = _scan_error("command failed: DEVICE OR RESOURCE BUSY (-16)")
    assert isinstance(error, errors.ScanDeviceBusy)


def test_any_other_iw_failure_stays_a_plain_failure():
    error = _scan_error("command failed: Invalid argument (-22)")
    assert type(error) is errors.IwFailed
    assert error.exit_code == 3


def test_an_interface_that_is_down_is_its_own_failure_and_names_the_card():
    """ENETDOWN, measured 2026-09-17: the AX210's firmware crashed, the
    kernel left wlp2s0 in "state DOWN", and iw answered "command failed:
    Network is down (-100)". Its own class because its remedy is its own
    (another card, or bring this one up), with the interface carried so the
    sentence can say which. Exit code 3 - still a scan failure."""
    error = _scan_error("command failed: Network is down (-100)")
    assert type(error) is errors.ScanInterfaceDown
    assert isinstance(error, errors.IwFailed)
    assert error.exit_code == 3
    assert error.interface == "wlan0"
    assert error.detail == "command failed: Network is down (-100)"


def test_an_interface_that_is_down_classifies_through_the_helper_too():
    from glimta.core.scanner.helper import EXIT_IW_FAILED

    error = _helper_error("command failed: Network is down (-100)", EXIT_IW_FAILED)
    assert type(error) is errors.ScanInterfaceDown
    assert error.interface == "wlan0"
    assert error.command == f"pkexec {HELPER} wlan0"


def test_network_is_down_on_a_listing_is_not_an_interface_down_scan():
    """Only a SCAN can be told which card was down. A listing command that
    happened to say the same words stays a plain failure rather than a
    ScanInterfaceDown with nothing to name."""
    with pytest.raises(errors.ScannerError) as caught:
        _scanner(_FailingIw("command failed: Network is down (-100)")).list_interfaces()
    assert type(caught.value) is errors.IwFailed


# --- how the scan gets its privilege ----------------------------------------
#
# v1.3: the scan goes through a privileged helper and the privilege comes from
# polkit. The mechanism is CHOSEN rather than fallen back to, so these tests are
# about argv - which door a scan went through has to be decidable by looking,
# not by guessing from what failed.


class _Ok:
    def __init__(self, out: str = "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n") -> None:
        self.out = out
        self.calls: list[list[str]] = []
        self.timeouts: list[float | None] = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        return 0, self.out, ""


HELPER = "/usr/libexec/glimta-scan-helper"


def test_the_default_is_auto():
    """A setting, not "whatever worked": auto knows two routes,
    NetworkManager and pkexec, decides between them by written rules and
    reports the one it took (last_route) - see test_nm_route.py."""
    from glimta.core.scanner import real

    assert real.DEFAULT_SCAN_VIA == real.SCAN_VIA_AUTO
    assert _scanner(_Ok()).scan_via == "auto"


@pytest.mark.parametrize("scan_via, expected", [
    ("pkexec", ["pkexec", HELPER, "wlan0"]),
    ("sudo", ["sudo", HELPER, "wlan0"]),
    ("direct", ["iw", "dev", "wlan0", "scan"]),
])
def test_each_mechanism_builds_the_argv_it_says_it_does(scan_via, expected):
    runner = _Ok()
    _scanner(runner, scan_via=scan_via).raw_scan("wlan0")
    assert runner.calls == [expected]


def test_an_unknown_mechanism_is_refused_at_construction():
    """Before a scan rather than during one: a typo in a flag should not become
    a scan that silently did something else."""
    with pytest.raises(ValueError):
        _scanner(_Ok(), scan_via="magic")


def test_the_unprivileged_commands_never_go_near_the_helper():
    """The whole point of the narrow scope. `iw dev`, `iw link` and `iw phy`
    need no privilege, so nothing about them is authorised, prompted or
    delegated - and the polkit action stays about one command."""
    runner = _Ok("Not connected.\n")
    scanner = _scanner(runner)
    scanner.raw_link("wlan0")
    scanner.raw_phy()
    scanner.list_interfaces()
    assert all(HELPER not in c for call in runner.calls for c in call)
    assert all(call[0] == "iw" for call in runner.calls)


def test_a_missing_helper_is_our_own_answer_not_pkexecs():
    """Checked before pkexec is invoked. "It is not installed" and "you may not
    run it" are different sentences, and pkexec reports the second with codes
    this project has not confirmed on hardware yet."""
    runner = _Ok()
    scanner = _scanner(runner, exists=lambda _p: False, scan_via="pkexec")
    with pytest.raises(errors.HelperNotFound) as caught:
        scanner.raw_scan("wlan0")
    assert caught.value.helper_path == HELPER
    assert runner.calls == []  # pkexec was never asked


# --- iw's failures, arriving through the helper -----------------------------


def test_iws_own_wording_still_classifies_after_the_helper(monkeypatch):
    """The property the raw-text protocol was chosen for: the helper forwards
    iw's stderr untouched, so the table that was confirmed on real hardware
    keeps matching without knowing a helper exists."""
    from glimta.core.scanner.helper import EXIT_IW_FAILED

    refused = _helper_error("command failed: Operation not permitted (-1)", EXIT_IW_FAILED)
    assert isinstance(refused, errors.ScanNotAuthorised)
    assert refused.refused_by == "iw"

    busy = _helper_error("command failed: Device or resource busy (-16)", EXIT_IW_FAILED)
    assert isinstance(busy, errors.ScanDeviceBusy)


def test_a_helper_that_rejects_the_interface_is_an_interface_problem():
    """Between our resolution and its check the adapter can be unplugged. That
    is exit code 2, not a scan failure."""
    from glimta.core.scanner.helper import EXIT_BAD_INTERFACE

    error = _raises(_scanner(_FailingIw("wlan0", EXIT_BAD_INTERFACE), scan_via="pkexec"))
    assert isinstance(error, errors.UnknownInterface)
    assert error.exit_code == 2


def test_a_helper_that_cannot_find_iw_says_which_paths_it_tried():
    from glimta.core.scanner.helper import EXIT_NO_IW

    error = _raises(_scanner(_FailingIw("/usr/sbin/iw /sbin/iw", EXIT_NO_IW), scan_via="pkexec"))
    assert isinstance(error, errors.IwNotFound)
    assert "/usr/sbin/iw" in error.iw_path


@pytest.mark.parametrize("code", [126, 127])
def test_pkexec_refusing_is_not_iw_refusing(code):
    """Both of pkexec's codes land in the same place on purpose. Measured on
    hardware: 126 is "not authorised or dismissed", 127 is "program not found".
    Neither ever ran the helper, so neither produced a scan, and the sentence
    the user reads is pkexec's own - forwarded verbatim, not derived from the
    number."""
    error = _raises(_scanner(_FailingIw("", code), scan_via="pkexec"))
    assert isinstance(error, errors.ScanNotAuthorised)
    assert error.refused_by == "polkit"
    assert error.exit_code == 3


def test_sudo_refusing_says_sudo():
    """The development door. It refuses with 1, which is why the helper's own
    codes start at 2."""
    from glimta.core.scanner.real import SCAN_VIA_SUDO

    error = _raises(_scanner(_FailingIw("Sorry, try again.", 1), scan_via=SCAN_VIA_SUDO))
    assert isinstance(error, errors.ScanNotAuthorised)
    assert error.refused_by == "sudo"


def test_pkexecs_codes_are_not_read_as_refusals_on_the_sudo_path():
    """126 from sudo is not polkit saying no. The mechanism decides how a code
    is read, because the codes belong to different programs."""
    from glimta.core.scanner.real import SCAN_VIA_SUDO

    error = _raises(_scanner(_FailingIw("", 126), scan_via=SCAN_VIA_SUDO))
    assert not isinstance(error, errors.ScanNotAuthorised)


# --- nothing waits for ever -------------------------------------------------


def test_a_scan_and_a_listing_wait_for_different_lengths_of_time():
    """A scan has to allow for a person answering a prompt; `iw dev` does not.
    One number for both would either cut the prompt short or let a broken
    listing hang for two minutes."""
    from glimta.core.scanner import real

    runner = _Ok()
    scanner = _scanner(runner, scan_via="pkexec")
    scanner.list_interfaces()
    scanner.raw_scan("wlan0")
    assert runner.timeouts == [real.COMMAND_TIMEOUT_S, real.SCAN_TIMEOUT_S]
    assert real.SCAN_TIMEOUT_S > real.COMMAND_TIMEOUT_S


def test_a_command_that_never_returns_becomes_an_error_rather_than_a_wait():
    """The failure this whole design is guarding against: a dismissed polkit
    prompt used to mean an unbounded wait, and the caller holds a lock while it
    waits. It ends as an error with its own exit code, so a script can tell
    "somebody has to answer something" from "try again"."""
    import subprocess

    def never_returns(argv, timeout=None):
        raise subprocess.TimeoutExpired(argv, timeout)

    error = _raises(_scanner(never_returns, scan_via="pkexec"))
    assert isinstance(error, errors.ScanTimedOut)
    assert error.exit_code == 5
    assert error.timeout_s == 120.0
    assert HELPER in error.command


def test_the_timeout_reaches_the_actual_subprocess():
    """Against a real process that will not return, not against the signature.

    Checking that `_run_command` merely ACCEPTS a timeout passed the whole suite
    while the argument was being dropped on the floor - which is the one bug this
    parameter exists to prevent. So this starts something that sleeps and waits
    for it to be killed.
    """
    import subprocess
    import sys

    from glimta.core.scanner.real import _run_command

    with pytest.raises(subprocess.TimeoutExpired):
        _run_command([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)


def test_no_timeout_still_means_no_timeout():
    """The seam stays usable without one: the helper's own limit and the
    caller's are separate, and a call that passes None must not acquire a
    surprise deadline."""
    import sys

    from glimta.core.scanner.real import _run_command

    code, out, _ = _run_command([sys.executable, "-c", "print('quick')"], timeout=None)
    assert (code, out) == (0, "quick\n")


# --- the base-class defaults ------------------------------------------------


class MinimalScanner(IwTextScanner):
    """An iw text scanner that implements only what IwTextScanner demands.

    It reads `iw` text, as RealScanner and MockScanner do, so it is the test
    of what such a scanner inherits: the iw defaults of scan(), link(),
    interfaces() and the rest. A platform without iw text starts from the
    neutral Scanner instead.
    """

    def __init__(self, interfaces=(), link_text="Not connected.\n"):
        self._interfaces = list(interfaces)
        self.link_text = link_text
        self.calls = []

    def list_interfaces(self):
        return list(self._interfaces)

    def resolve_interface(self, requested=None):
        self.calls.append(("resolve_interface", requested))
        return requested or "wlan0"

    def raw_scan(self, interface):
        return ""

    def raw_link(self, interface):
        self.calls.append(("raw_link", interface))
        return self.link_text

    def source_label(self, interface):
        return f"test:{interface}"


def test_band_support_is_optional():
    """raw_phy defaults to None, and interfaces() has to cope: band information
    is an enrichment, and a platform without an equivalent of `iw phy` must
    still list its interfaces."""
    scanner = MinimalScanner([WirelessInterface(name="wlan0", type="managed")])
    assert scanner.raw_phy() is None
    listed = scanner.interfaces()
    assert [i.name for i in listed] == ["wlan0"]
    assert listed[0].bands is None  # unknown, not empty


def test_the_default_link_interface_follows_the_scan_one():
    """The default is the simple case - one interface for both views - and the
    docstring says as much. Real and mock both override it, because on Linux
    the two views can legitimately read different adapters."""
    scanner = MinimalScanner()
    assert scanner.resolve_link_interface() == "wlan0"
    assert scanner.resolve_link_interface("wlan3") == "wlan3"
    assert ("resolve_interface", "wlan3") in scanner.calls


def test_the_inherited_link_path_still_produces_a_link():
    """What a new adapter gets for free: resolution, the command, the parse and
    the source label, without implementing any of it."""
    scanner = MinimalScanner(
        link_text="Connected to 04:d9:f5:a5:cb:81 (on wlan0)\n\tSSID: bvj\n\tsignal: -60 dBm\n"
    )
    link = scanner.link()
    assert (link.connected, link.ssid, link.signal_dbm) == (True, "bvj", -60.0)
    assert link.source == "test:wlan0"
    assert ("raw_link", "wlan0") in scanner.calls


def test_a_scanner_that_cannot_name_an_interface_reports_not_connected():
    """resolve_link_interface returning None means "nothing is associated", and
    the inherited link() answers without running any command at all."""

    class Nameless(MinimalScanner):
        def resolve_link_interface(self, requested=None):
            return None

    scanner = Nameless()
    link = scanner.link()
    assert isinstance(link, Link)
    assert (link.connected, link.interface) == (False, None)
    assert scanner.calls == []  # raw_link was never reached


def test_the_default_source_label_covers_both_views():
    scanner = MinimalScanner()
    assert scanner.link_source_label("wlan0") == "test:wlan0"
