"""The privileged helper: the only Glimta code that runs as root.

Everything here is about what it REFUSES to do. It takes one argument, checks it
against the machine rather than believing it, runs one command and forwards what
that command said. The tests are written from the outside - argv in, exit code
and streams out - because that is the entire contract between the two halves,
and anything else about it is free to change.

`tests/test_layering.py` already proves the other half of the design: living
under glimta.core, this module cannot import glimta.i18n or glimta.messages, so
the root-running program has no way to hold a sentence.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from glimta.core.scanner import helper

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
# Two managed interfaces and a P2P-device entry, from the two-card machine.
DEV_TEXT = (FIXTURES / "ax210-ax56-iw-dev-dongle-connected.txt").read_text(encoding="utf-8")
SCAN_TEXT = (FIXTURES / "ax210-scan-2.4-5ghz.txt").read_text(encoding="utf-8")

IW = "/usr/sbin/iw"


class FakeIw:
    """Answers `iw dev` and `iw ... scan`, and remembers what it was asked."""

    def __init__(
        self,
        dev: tuple[int, str, str] = (0, DEV_TEXT, ""),
        scan: tuple[int, str, str] = (0, SCAN_TEXT, ""),
    ) -> None:
        self.dev = dev
        self.scan = scan
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        return self.dev if argv[1:] == ["dev"] else self.scan

    @property
    def scanned(self) -> bool:
        return any("scan" in c for c in self.calls)


def run(args, runner=None, iw_path=IW):
    runner = runner or FakeIw()
    return helper.main(args, runner=runner, iw_path=iw_path), runner


# --- the calling convention -------------------------------------------------


@pytest.mark.parametrize("args", [[], ["wlp2s0", "extra"], ["a", "b", "c"]])
def test_exactly_one_argument_or_nothing_happens(args):
    """The argument count IS the calling convention. No usage text, no flags:
    this is not a command anybody types, and every option would be one more
    thing reachable from an unprivileged caller."""
    code, runner = run(args)
    assert code == helper.EXIT_BAD_INTERFACE
    assert runner.calls == []


def test_a_known_interface_is_scanned_and_its_output_forwarded(capsys):
    code, runner = run(["wlp2s0"])
    assert code == helper.EXIT_OK
    assert runner.calls == [[IW, "dev"], [IW, "dev", "wlp2s0", "scan"]]
    # Byte for byte: the caller hands this straight to the parser.
    assert capsys.readouterr().out == SCAN_TEXT


def test_the_scan_and_the_listing_get_different_time_limits():
    """`iw dev` is immediate, a scan is not. The helper carries its own limits
    because it is a separate process and cannot borrow the caller's."""
    _, runner = run(["wlp2s0"])
    assert runner.timeouts == [helper.DEV_TIMEOUT_S, helper.SCAN_TIMEOUT_S]
    assert helper.SCAN_TIMEOUT_S > helper.DEV_TIMEOUT_S


# --- the interface is checked, not believed ---------------------------------


def test_an_unknown_interface_is_refused_before_iw_is_asked_to_scan(capsys):
    """The check that matters. Whatever the caller validated, it validated as
    somebody who is not allowed to scan."""
    code, runner = run(["wlan9"])
    assert code == helper.EXIT_BAD_INTERFACE
    assert not runner.scanned
    # The name back, and nothing else: no sentence, no advice, no locale.
    assert capsys.readouterr().err == "wlan9\n"


def test_a_flag_shaped_argument_is_refused_like_any_other_unknown_name():
    """There is no shell, so nothing can be injected - but an argument to a
    command running as root is still an argument, and `--help` is a name that
    is not on this machine."""
    code, runner = run(["--help"])
    assert code == helper.EXIT_BAD_INTERFACE
    assert not runner.scanned


def test_the_real_cards_are_accepted():
    """The two-card machine's adapters, from its own `iw dev`."""
    assert helper.is_scannable("wlp2s0", DEV_TEXT)
    assert helper.is_scannable("wlx025a563e91c4", DEV_TEXT)


def test_a_named_interface_of_the_wrong_type_is_refused():
    """Synthetic on purpose: the P2P-device entry in the real recording has no
    name at all, so it would be turned away for being unknown and would never
    reach the type check. A monitor interface HAS a name, which is what makes
    this the test that the type is looked at rather than just the name.
    """
    dev = (
        "phy#0\n"
        "\tInterface mon0\n"
        "\t\tifindex 5\n"
        "\t\taddr aa:bb:cc:dd:ee:ff\n"
        "\t\ttype monitor\n"
        "\tInterface wlp2s0\n"
        "\t\tifindex 3\n"
        "\t\taddr aa:bb:cc:dd:ee:f0\n"
        "\t\ttype managed\n"
    )
    assert helper.is_scannable("wlp2s0", dev)
    assert not helper.is_scannable("mon0", dev)

    code, runner = run(["mon0"], FakeIw(dev=(0, dev, "")))
    assert code == helper.EXIT_BAD_INTERFACE
    assert not runner.scanned


def test_a_failing_iw_dev_stops_the_run(capsys):
    """If we cannot list the interfaces we cannot check the name, and an
    unchecked name is the one thing this program exists to prevent."""
    code, runner = run(["wlp2s0"], FakeIw(dev=(1, "", "command failed: boom")))
    assert code == helper.EXIT_IW_FAILED
    assert not runner.scanned
    assert capsys.readouterr().err == "command failed: boom"


# --- iw itself --------------------------------------------------------------


def test_iw_is_found_by_absolute_path_and_never_through_PATH():
    """pkexec replaces the environment, so PATH here is not the one anybody
    tested - and trusting it while running as root is a poor habit anyway."""
    assert all(p.startswith("/") for p in helper.IW_CANDIDATES)
    found = helper.find_iw(("/no/such/iw", "/usr/sbin/iw"), exists=lambda p: p == "/usr/sbin/iw")
    assert found == "/usr/sbin/iw"
    assert helper.find_iw(("/no/such/iw",), exists=lambda _p: False) is None


def test_no_iw_anywhere_reports_the_paths_it_tried(capsys, monkeypatch):
    """Not left to the machine to decide: this test has to say the same thing
    on a laptop with iw installed and on the WSL2 box without it."""
    monkeypatch.setattr(helper, "find_iw", lambda: None)
    runner = FakeIw()
    assert helper.main(["wlp2s0"], runner=runner, iw_path=None) == helper.EXIT_NO_IW
    assert capsys.readouterr().err.split() == list(helper.IW_CANDIDATES)
    assert runner.calls == []


def test_a_failed_scan_forwards_iw_stderr_untouched(capsys):
    """The reason the caller's failure table still works. It matches iw's own
    wording, and the helper must not reword, prefix or translate it."""
    detail = "command failed: Operation not permitted (-1)"
    code, _ = run(["wlp2s0"], FakeIw(scan=(240, "", detail)))
    assert code == helper.EXIT_IW_FAILED
    assert capsys.readouterr().err == detail


def test_a_helper_side_timeout_is_reported_as_a_failed_scan():
    """The helper's own limit, exercised against a real process that will not
    return. If the caller is killed this one is still running as root, and it
    must not outlive its work."""
    code, out, err = helper._run(
        [sys.executable, "-c", "import time; time.sleep(30)"], 0.2
    )
    assert code == helper.EXIT_IW_FAILED
    assert "timed out" in err
    assert out == ""


# --- the policy file and the code have to agree -----------------------------
#
# polkit names the helper by absolute path, and the caller invokes it by
# absolute path. If those two drift apart the symptom is a scan that asks for a
# password and then fails, on a machine nobody here can test.


POLICY = (
    Path(__file__).resolve().parents[1]
    / "packaging" / "polkit" / "net.glimta.scan.policy"
)


@pytest.fixture(scope="module")
def policy():
    import xml.etree.ElementTree as ET

    return ET.parse(POLICY).getroot()


def test_the_policy_authorises_exactly_one_action(policy):
    """The narrow scope, as a test. `iw dev`, `iw link` and `iw phy` need no
    privilege, so nothing about them is authorised - and an action added here
    later has to be argued for rather than slipped in."""
    actions = policy.findall("action")
    assert [a.get("id") for a in actions] == ["net.glimta.scan"]


def test_the_policy_points_at_the_path_the_caller_invokes(policy):
    """The drift that would only show up on somebody else's machine."""
    from glimta.core.scanner.real import HELPER_PATH

    annotated = {
        a.get("key"): a.text
        for a in policy.find("action").findall("annotate")
    }
    assert annotated["org.freedesktop.policykit.exec.path"] == HELPER_PATH


def test_the_answer_is_remembered_for_the_session(policy):
    """auth_admin_keep, because the acceptance test says "asks on the first
    scan, then works". A password on every press of Rescan teaches people to
    stop pressing it."""
    defaults = policy.find("action").find("defaults")
    assert defaults.find("allow_active").text == "auth_admin_keep"
    # Not for anyone, and not for a login that is not in front of the machine.
    assert defaults.find("allow_any").text == "auth_admin"
    assert defaults.find("allow_inactive").text == "auth_admin"


def test_the_helper_is_installed_outside_any_virtualenv():
    """pkexec refuses a program that is not root-owned or that others can write
    to, which a .venv always is. That is why a development checkout cannot
    exercise this path and uses --scan-via=sudo instead."""
    from glimta.core.scanner.real import HELPER_PATH

    assert HELPER_PATH.startswith("/usr/")
    assert "venv" not in HELPER_PATH


# --- what iw prints is not always UTF-8 ---------------------------------------


def test_run_keeps_bytes_that_are_not_utf8_as_escapes():
    """The helper's own seam decodes the way the caller's does: a WPS device
    name that is not UTF-8 comes out as escapes, not as a UnicodeDecodeError
    in a root process."""
    from test_scanner_contract import _NOT_UTF8

    code, out, err = helper._run([sys.executable, "-c", _NOT_UTF8], 5.0)
    assert (code, err) == (0, "")
    assert out == "\t\t * Device name: \\xff\\xfe\n"


@pytest.mark.linux_only(reason="the privileged iw scan helper: it runs iw, faked here by a shebang script")
def test_a_scan_whose_wps_name_is_not_utf8_reaches_stdout_escaped(tmp_path, capsys):
    """The whole helper through a real child: `iw dev`, the interface check,
    `iw dev wlp2s0 scan` with raw bytes in the output - exit 0, the scan on
    stdout with the bytes escaped."""
    from test_scanner_contract import fake_iw

    code = helper.main(["wlp2s0"], runner=helper._run, iw_path=fake_iw(tmp_path))
    assert code == helper.EXIT_OK
    out = capsys.readouterr().out
    assert "* Device name: \\xff\\xfeWR-1000" in out
    assert out.count("\nBSS ") + out.startswith("BSS ") == 10
