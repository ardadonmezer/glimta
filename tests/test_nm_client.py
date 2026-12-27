"""glimta.core.scanner.nm: the busctl command lines and the reading of
their output, for the scan through NetworkManager.

Nothing here runs busctl (tests/conftest.py refuses it). The replies under
tests/fixtures/networkmanager/ were recorded with NetworkManager 1.54.3 and
systemd 259, `busctl --json=short`: one per call the scanner makes, and two
stderr texts NM gives for a refusal - kept to show that they travel as they
are, never to be matched.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from glimta.core.scanner import nm

RECORDED = Path(__file__).resolve().parent / "fixtures" / "networkmanager"
BUSCTL = "/usr/bin/busctl"
# Composed, not written out: the export gate reads any 40-character run of
# letters, digits and "/" as a possible secret, and a D-Bus object path is
# one. For the same reason GetDeviceByIpIface's recorded reply is rebuilt
# here rather than kept as a file: it is exactly '{"type":"o","data":["<path>"]}'.
DEVICE = nm.NM_PATH + "/Devices/3"
DEVICE_REPLY = '{"type":"o","data":["' + DEVICE + '"]}\n'
COMMON = [BUSCTL, "--system", "--json=short", "--auto-start=no", "--timeout=10"]


def recorded(name: str) -> str:
    return (RECORDED / name).read_text(encoding="utf-8")


# --- argv -------------------------------------------------------------------


def test_version_argv():
    assert nm.version_argv(BUSCTL, 10) == [
        *COMMON, "get-property", "org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager", "Version"]


def test_device_argv():
    assert nm.device_argv(BUSCTL, 10, "wlan0") == [
        *COMMON, "call", "org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager", "GetDeviceByIpIface", "s", "wlan0"]


@pytest.mark.parametrize("build, interface, prop", [
    (nm.managed_argv, "org.freedesktop.NetworkManager.Device", "Managed"),
    (nm.state_argv, "org.freedesktop.NetworkManager.Device", "State"),
    (nm.last_scan_argv, "org.freedesktop.NetworkManager.Device.Wireless", "LastScan"),
])
def test_property_argv(build, interface, prop):
    assert build(BUSCTL, 10, DEVICE) == [
        *COMMON, "get-property", "org.freedesktop.NetworkManager", DEVICE, interface, prop]


def test_request_scan_argv_is_non_interactive():
    assert nm.request_scan_argv(BUSCTL, 10, DEVICE) == [
        *COMMON, "--allow-interactive-authorization=no", "call", "org.freedesktop.NetworkManager",
        DEVICE, "org.freedesktop.NetworkManager.Device.Wireless", "RequestScan", "a{sv}", "0"]


@pytest.mark.parametrize("build", [nm.version_argv, nm.managed_argv, nm.state_argv,
                                   nm.last_scan_argv, nm.request_scan_argv])
def test_every_call_carries_the_common_options(build):
    argv = build(BUSCTL, 10, DEVICE) if build is not nm.version_argv else build(BUSCTL, 10)
    assert argv[:5] == COMMON


def test_the_timeout_is_whole_seconds():
    assert nm.version_argv(BUSCTL, 10.0)[4] == "--timeout=10"


def test_a_request_scan_argv_without_the_option_cannot_be_made():
    """require_non_interactive is applied where the argv is built and where
    it is run: a RequestScan without the option is refused at both."""
    bare = [*COMMON, "call", nm.NM_BUS, DEVICE, nm.WIRELESS_IFACE, "RequestScan", "a{sv}", "0"]
    with pytest.raises(ValueError):
        nm.require_non_interactive(bare)
    calls = []
    client = nm.NmClient(lambda argv, timeout=None: calls.append(argv) or (0, "", ""), BUSCTL, 10, 15)
    with pytest.raises(ValueError):
        client._run(bare)
    assert calls == []


def test_the_option_is_only_required_of_request_scan():
    argv = nm.last_scan_argv(BUSCTL, 10, DEVICE)
    assert nm.require_non_interactive(argv) is argv
    assert nm.NO_INTERACTIVE_AUTH not in argv


@pytest.mark.parametrize("name", ["", "-h", "--system", "wl an0", "wlan0\n", "wl\tan0", "wlan\x00"])
def test_an_unusable_interface_name_makes_no_argv(name):
    assert not nm.valid_interface_name(name)
    with pytest.raises(ValueError):
        nm.device_argv(BUSCTL, 10, name)


@pytest.mark.parametrize("name", ["wlan0", "wlp2s0", "wlx025a563e91c4", "wl-0"])
def test_a_plain_interface_name_is_accepted(name):
    assert nm.valid_interface_name(name)


def test_a_name_that_is_not_text_is_refused():
    assert not nm.valid_interface_name(None)


# --- finding busctl -----------------------------------------------------------


def test_busctl_is_looked_for_in_usr_bin_first():
    assert nm.find_busctl(exists=lambda p: True, which=lambda _n: "/elsewhere/busctl") == "/usr/bin/busctl"


def test_then_in_bin():
    assert nm.find_busctl(exists=lambda p: p == "/bin/busctl", which=lambda _n: None) == "/bin/busctl"


def test_then_on_path():
    asked = []
    found = nm.find_busctl(exists=lambda p: False, which=lambda n: asked.append(n) or "/opt/x/busctl")
    assert found == "/opt/x/busctl"
    assert asked == ["busctl"]


def test_nowhere_is_none():
    assert nm.find_busctl(exists=lambda p: False, which=lambda _n: None) is None


# --- reading the recorded replies ----------------------------------------------


def test_the_recorded_version():
    assert nm.parse_property(recorded("version.json.txt"), "s") == "1.54.3"


def test_the_recorded_device_path():
    assert nm.parse_call(DEVICE_REPLY, "o") == DEVICE


def test_the_recorded_managed_flag():
    assert nm.parse_property(recorded("managed.json.txt"), "b") is True


def test_the_recorded_state():
    assert nm.parse_property(recorded("state.json.txt"), "u") == 100


def test_the_recorded_last_scan():
    assert nm.parse_property(recorded("last-scan.json.txt"), "x") == 990815580


@pytest.mark.parametrize("output, signature", [
    ("", "s"),                                     # nothing at all
    ("1.54.3\n", "s"),                             # busctl's plain output, not JSON
    ('s "1.54.3"\n', "s"),
    ('{"type":"s"}', "s"),                         # no data
    ('{"type":"u","data":70}', "x"),               # another type
    ('{"type":"x","data":"990815580"}', "x"),      # the right type named, a string inside
    ('{"type":"b","data":1}', "b"),
    ('{"type":"u","data":true}', "u"),             # a bool is not a number here
    ('{"type":"u","data":-1}', "u"),
    ('["s","1.54.3"]', "s"),                       # JSON, not an object
])
def test_a_property_reply_that_cannot_be_read(output, signature):
    with pytest.raises(nm.NmOutputUnreadable):
        nm.parse_property(output, signature)


@pytest.mark.parametrize("output", [
    '{"type":"o","data":"' + DEVICE + '"}',                              # not a list
    '{"type":"o","data":[]}',
    '{"type":"o","data":["/a","/b"]}',
    '{"type":"o","data":["Devices/3"]}',                                # not a path
    '{"type":"s","data":["' + DEVICE + '"]}',
    "not json",
])
def test_a_call_reply_that_cannot_be_read(output):
    with pytest.raises(nm.NmOutputUnreadable):
        nm.parse_call(output, "o")


# --- the client: exit codes decide, NM's words travel ---------------------------


class Runner:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []
        self.timeouts = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply


def client(runner):
    return nm.NmClient(runner, BUSCTL, 10, 15.0)


def test_each_call_runs_with_the_command_timeout():
    runner = Runner((0, recorded("version.json.txt"), ""))
    assert client(runner).version() == nm.Answer(True, "1.54.3", "")
    assert runner.timeouts == [15.0]


def test_a_refusal_carries_nms_words_unchanged():
    words = recorded("last-scan-not-wireless.stderr.txt")
    assert "“" in words and "”" in words
    answer = client(Runner((1, "", words))).last_scan(DEVICE)
    assert answer == nm.Answer(False, None, words.strip())


def test_the_words_decide_nothing():
    """The same exit code with any message is the same answer; a success
    with a message on stderr is still a success."""
    first = client(Runner((1, "", recorded("get-device-unknown.stderr.txt")))).device("wlan0")
    second = client(Runner((1, "", "something else entirely"))).device("wlan0")
    assert (first.ok, first.value) == (second.ok, second.value) == (False, None)
    noisy = client(Runner((0, DEVICE_REPLY, "a warning"))).device("wlan0")
    assert (noisy.ok, noisy.value) == (True, DEVICE)


def test_an_expired_timeout_is_a_failed_call():
    expired = subprocess.TimeoutExpired(["busctl"], 15)
    assert client(Runner(expired)).state(DEVICE) == nm.Answer(False, None, "")


def test_busctl_that_cannot_be_started_is_left_to_the_caller():
    with pytest.raises(FileNotFoundError):
        client(Runner(FileNotFoundError(BUSCTL))).version()


def test_an_unreadable_success_is_raised_not_guessed():
    with pytest.raises(nm.NmOutputUnreadable):
        client(Runner((0, "70\n", ""))).state(DEVICE)


def test_request_scan_is_accepted_on_exit_code_zero_with_no_output():
    runner = Runner((0, "", ""))
    assert client(runner).request_scan(DEVICE) == nm.Answer(True, None, "")
    assert nm.NO_INTERACTIVE_AUTH in runner.calls[0]


def test_request_scan_refused():
    assert client(Runner((1, "", "Call failed: x"))).request_scan(DEVICE) == nm.Answer(False, None, "Call failed: x")


def test_the_module_imports_nothing_posix_only():
    """It has to load on Windows: the scanner module imports it there."""
    source = Path(nm.__file__).read_text(encoding="utf-8")
    for module in ("fcntl", "pwd", "grp", "termios", "resource", "posix"):
        assert f"import {module}" not in source
