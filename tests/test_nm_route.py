"""The scan through NetworkManager (scan_via "auto" and "nm"): which route a
scan takes, and what each finding along the way means.

The rule under test (glimta/core/scanner/real.py, its module docstring):
until NetworkManager ACCEPTS the scan request every finding
chooses the route - "auto" goes to pkexec, "nm" raises
ScanRouteUnavailable; after it accepted, every failure is a failure and
pkexec is not tried. "auto" never goes to sudo or to direct.

Every test runs against a fake system (FakeSystem below): busctl, pkcheck,
pkexec and iw answer from a script, the clock and the sleep are fakes, and
nothing waits or starts a process. The busctl replies are the recorded ones
in tests/fixtures/networkmanager/.

The results of a scan come from the kernel's scan table, which holds one
made-up network here (KERNEL). A test about the text that is read where the
table cannot be read says so with kernel_unreadable(), or calls raw_scan().

NEGATIVE CONTROLS (each was made, the named tests failed, and it was undone):
skipping the pkcheck step fails the not_local tests; dropping
--allow-interactive-authorization=no from request_scan_argv fails
test_request_scan_is_asked_without_interaction (and the argv tests in
tests/test_nm_client.py); making "auto" go to pkexec after the request was
accepted fails the after-acceptance tests; letting "auto" go to sudo fails
test_auto_never_goes_to_sudo_or_direct.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from glimta import messages
from glimta.core import authorize
from glimta.core.scanner import errors, nl80211, nm
from glimta.core.scanner.base import NO_ROUTE, ScanRoute
from glimta.core.scanner.mock import MockScanner
from glimta.core.models.vocabulary import RADIO_OFF_HARD, RADIO_OFF_SOFT
from glimta.core.scanner.real import (
    BLOCKED_NEEDS_ROOT,
    COMMAND_TIMEOUT_S,
    HELPER_PATH,
    NM_SCAN_ACTION,
    RealScanner,
    route_of,
)
from glimta.i18n import t

from scanner_seam import IFINDEX, bssid, entry, kernel_fails, kernel_has, kernel_unreadable

RECORDED = Path(__file__).resolve().parent / "fixtures" / "networkmanager"
# Composed, not written out: the export gate reads any 40-character run of
# letters, digits and "/" as a possible secret, and a D-Bus object path is one.
DEVICE = nm.NM_PATH + "/Devices/3"
IFACE = "wlan0"
DUMP = "BSS 02:00:00:00:00:01(on wlan0)\n\tlast seen: 1000.250s [boottime]\n\tfreq: 2412\n"
#: GetDeviceByIpIface's reply as busctl printed it (NetworkManager 1.54.3).
DEVICE_REPLY = '{"type":"o","data":["' + DEVICE + '"]}\n'
LISTING = f"phy#0\n\tInterface {IFACE}\n\t\ttype managed\n"
#: What the kernel's table holds; none of the texts above and below has it.
KERNEL = entry(9)
HELPER_OUT = "BSS 02:00:00:00:00:02(on wlan0)\n\tfreq: 2437\n"


def recorded(name: str) -> str:
    return (RECORDED / name).read_text(encoding="utf-8")


def ok(out: str = ""):
    return (0, out, "")


def refused(err: str = "Call failed: refused"):
    return (1, "", err)


def last_scan(value: int):
    return ok(f'{{"type":"x","data":{value}}}')


class FakeSystem:
    """busctl, pkcheck, pkexec, sudo and iw, answering from a script.

    `last_scans` is the sequence of LastScan replies; the last one repeats.
    A reply that is an exception is raised.
    """

    def __init__(self, *, version=None, device=None, managed=None, state=None,
                 last_scans=None, request=None, pkcheck=None, helper=None, dump=None, listing=LISTING):
        self.version = version or ok(recorded("version.json.txt"))
        self.device = device or ok(DEVICE_REPLY)
        self.managed = managed or ok(recorded("managed.json.txt"))
        self.state = state or ok(recorded("state.json.txt"))
        self.last_scans = list(last_scans or [ok(recorded("last-scan.json.txt")), last_scan(990815999)])
        self.request = request or ok()
        self.pkcheck = pkcheck if pkcheck is not None else ok()
        self.helper = helper or ok(HELPER_OUT)
        self.dump = dump or ok(DUMP)
        self.listing = listing
        self.calls: list[list[str]] = []
        self.timeouts: list[float | None] = []

    def _answer(self, argv):
        program = os.path.basename(argv[0])
        if program == "busctl":
            if "Version" in argv:
                return self.version
            if "GetDeviceByIpIface" in argv:
                return self.device
            if "Managed" in argv:
                return self.managed
            if "State" in argv:
                return self.state
            if "LastScan" in argv:
                return self.last_scans.pop(0) if len(self.last_scans) > 1 else self.last_scans[0]
            if "RequestScan" in argv:
                return self.request
        if program == "pkcheck":
            return self.pkcheck
        if program in ("pkexec", "sudo"):
            return self.helper
        if program == "iw" and argv[-1] == "dump":
            return self.dump
        if program == "iw" and argv[1:] == ["dev"]:
            return ok(self.listing)
        if program == "iw" and argv[-1] == "scan":
            return self.helper
        raise AssertionError(f"unexpected command {argv}")

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        reply = self._answer(argv)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    def programs(self) -> list[str]:
        return [os.path.basename(c[0]) for c in self.calls]

    def busctl_methods(self) -> list[str]:
        names = ("Version", "GetDeviceByIpIface", "Managed", "State", "LastScan", "RequestScan")
        return [next(w for w in c if w in names) for c in self.calls
                if os.path.basename(c[0]) == "busctl"]

    def asked(self, word: str) -> bool:
        return any(word in call for call in self.calls)


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept: list[float] = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def scanner(system, scan_via="auto", clock=None, **kwargs):
    clock = clock or FakeClock()
    kwargs.setdefault("exists", lambda _p: True)   # the helper and /usr/bin/busctl are there
    kwargs.setdefault("iw_path", "iw")
    kwargs.setdefault("sysfs_net", "/nonexistent/glimta-sysfs")
    kwargs.setdefault("process_triple", lambda: "4242,123456,1000")
    kwargs = {**kernel_has(KERNEL), **kwargs}
    return RealScanner(runner=system, scan_via=scan_via, sleep=clock.sleep,
                       monotonic=clock.monotonic, **kwargs)


def found(result) -> list[str]:
    return [n.bssid for n in result.networks]


def route_error(system, **kwargs) -> errors.ScanRouteUnavailable:
    with pytest.raises(errors.ScanRouteUnavailable) as caught:
        scanner(system, "nm", **kwargs).raw_scan(IFACE)
    return caught.value


def assert_auto_went_to_pkexec(system, reason, **kwargs):
    s = scanner(system, "auto", **kwargs)
    assert s.raw_scan(IFACE) == HELPER_OUT
    assert system.calls[-1] == ["pkexec", HELPER_PATH, IFACE]
    assert not system.asked("RequestScan") or reason == "refused"
    assert s.last_route == ScanRoute("pkexec", reason, "per_scan", True)


# --- the 4c table, row by row, for auto and nm ------------------------------

# Row 1: no busctl, busctl that cannot be started, or no answer from NM.


@pytest.fixture
def no_busctl_anywhere(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    return lambda path: path == HELPER_PATH


def test_row1_no_busctl_auto_takes_pkexec(no_busctl_anywhere):
    system = FakeSystem()
    assert_auto_went_to_pkexec(system, "no_nm", exists=no_busctl_anywhere)
    assert system.programs() == ["pkexec"]


def test_row1_no_busctl_nm_is_unavailable(no_busctl_anywhere):
    system = FakeSystem()
    error = route_error(system, exists=no_busctl_anywhere)
    assert (error.reason, error.interface, error.diagnostic) == ("no_nm", IFACE, "")
    assert system.calls == []


def test_row1_busctl_that_cannot_start_auto_takes_pkexec():
    system = FakeSystem(version=FileNotFoundError("busctl"))
    assert_auto_went_to_pkexec(system, "no_nm")


def test_row1_busctl_that_cannot_start_nm_is_unavailable():
    assert route_error(FakeSystem(version=FileNotFoundError("busctl"))).reason == "no_nm"


def test_row1_version_refused_auto_takes_pkexec():
    system = FakeSystem(version=refused('Call failed: Name "org.freedesktop.NetworkManager" does not exist'))
    assert_auto_went_to_pkexec(system, "no_nm")


def test_row1_version_refused_nm_is_unavailable_and_carries_the_words():
    words = 'Call failed: Name "org.freedesktop.NetworkManager" does not exist'
    error = route_error(FakeSystem(version=refused(words)))
    assert (error.reason, error.diagnostic) == ("no_nm", words)
    assert error.exit_code == 3


# Row 2: NM has no device by this name.


def test_row2_no_device_auto_takes_pkexec():
    assert_auto_went_to_pkexec(FakeSystem(device=refused(recorded("get-device-unknown.stderr.txt"))),
                               "unmanaged")


def test_row2_no_device_nm_is_unavailable():
    words = recorded("get-device-unknown.stderr.txt")
    error = route_error(FakeSystem(device=refused(words)))
    assert (error.reason, error.diagnostic) == ("unmanaged", words.strip())


# Row 3: the device is not managed.


def test_row3_managed_false_auto_takes_pkexec():
    system = FakeSystem(managed=ok('{"type":"b","data":false}'))
    assert_auto_went_to_pkexec(system, "unmanaged")
    assert not system.asked("State")


def test_row3_managed_false_nm_is_unavailable():
    assert route_error(FakeSystem(managed=ok('{"type":"b","data":false}'))).reason == "unmanaged"


def test_row3_state_unmanaged_auto_takes_pkexec():
    assert_auto_went_to_pkexec(FakeSystem(state=ok('{"type":"u","data":10}')), "unmanaged")


def test_row3_state_unmanaged_nm_is_unavailable():
    assert route_error(FakeSystem(state=ok('{"type":"u","data":10}'))).reason == "unmanaged"


# Row 4: NM calls the card unavailable - today's ENETDOWN sentences, no route.

UNAVAILABLE = ok('{"type":"u","data":20}')


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_row4_unavailable_is_the_card_down_and_no_route_is_tried(scan_via):
    system = FakeSystem(state=UNAVAILABLE)
    with pytest.raises(errors.ScannerError) as caught:
        scanner(system, scan_via).raw_scan(IFACE)
    assert type(caught.value) is errors.ScanInterfaceDown
    assert caught.value.interface == IFACE
    assert caught.value.exit_code == 3
    assert "pkexec" not in system.programs()
    assert not system.asked("RequestScan")


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
@pytest.mark.parametrize("radio, switch", [(RADIO_OFF_SOFT, "soft"), (RADIO_OFF_HARD, "hard")])
def test_row4_unavailable_with_the_radio_off_is_radio_off(scan_via, radio, switch):
    system = FakeSystem(state=UNAVAILABLE)
    s = scanner(system, scan_via)
    s.radio_state = lambda _interface: radio
    with pytest.raises(errors.ScanRadioOff) as caught:
        s.raw_scan(IFACE)
    assert (caught.value.switch, caught.value.interface) == (switch, IFACE)
    assert "pkexec" not in system.programs()


# Row 5: polkit says no without a prompt.


def test_row5_pkcheck_refusal_auto_takes_pkexec():
    system = FakeSystem(pkcheck=(1, "", ""))
    assert_auto_went_to_pkexec(system, "not_local")
    assert not system.asked("LastScan")


def test_row5_pkcheck_refusal_nm_is_unavailable():
    system = FakeSystem(pkcheck=(2, "", ""))
    assert route_error(system).reason == "not_local"
    assert not system.asked("RequestScan")


def test_row5_pkcheck_is_asked_about_nms_action_for_this_process_without_interaction():
    system = FakeSystem()
    scanner(system, "nm").scan(IFACE)
    pkcheck = [(c, t) for c, t in zip(system.calls, system.timeouts) if c[0] == "pkcheck"]
    assert pkcheck == [(["pkcheck", "--action-id", NM_SCAN_ACTION, "--process", "4242,123456,1000"],
                        authorize.PKCHECK_TIMEOUT_S)]
    assert NM_SCAN_ACTION == "org.freedesktop.NetworkManager.wifi.scan"


@pytest.mark.parametrize("missing", [FileNotFoundError("pkcheck")])
def test_row5_no_pkcheck_skips_the_step(missing):
    system = FakeSystem(pkcheck=missing)
    assert found(scanner(system, "nm").scan(IFACE)) == [bssid(9)]


def test_row5_no_pkcheck_leaves_the_answer_to_request_scan():
    system = FakeSystem(pkcheck=FileNotFoundError("pkcheck"), request=refused())
    assert route_error(system).reason == "refused"


def test_row5_no_proc_skips_the_step():
    def no_proc():
        raise OSError("no /proc here")

    system = FakeSystem(pkcheck=(1, "", ""))
    assert found(scanner(system, "nm", process_triple=no_proc).scan(IFACE)) == [bssid(9)]
    assert "pkcheck" not in system.programs()


# Row 6: LastScan cannot be read before the request.


def test_row6_last_scan_refused_auto_takes_pkexec():
    system = FakeSystem(last_scans=[refused(recorded("last-scan-not-wireless.stderr.txt"))])
    assert_auto_went_to_pkexec(system, "refused")
    assert not system.asked("RequestScan")


def test_row6_last_scan_refused_nm_is_unavailable_with_nms_words_verbatim():
    words = recorded("last-scan-not-wireless.stderr.txt")
    error = route_error(FakeSystem(last_scans=[refused(words)]))
    assert (error.reason, error.diagnostic) == ("refused", words.strip())
    assert "“" in error.diagnostic


# Row 7: RequestScan refused.


def test_row7_request_refused_auto_takes_pkexec():
    assert_auto_went_to_pkexec(FakeSystem(request=refused()), "refused")


def test_row7_request_refused_nm_is_unavailable():
    error = route_error(FakeSystem(request=refused("Call failed: Scanning not allowed while unavailable")))
    assert (error.reason, error.diagnostic) == ("refused", "Call failed: Scanning not allowed while unavailable")


# Rows 8-10: accepted, waited for, read.


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_rows8_to_10_the_scan_through_nm(scan_via):
    """The one iw command is the listing the card is chosen from; the
    results are one read of the kernel's table."""
    system = FakeSystem()
    clock = FakeClock()
    reads = []
    s = scanner(system, scan_via, clock=clock, **kernel_has(KERNEL, reads=reads))
    assert found(s.scan(IFACE)) == [bssid(9)]
    assert system.busctl_methods() == ["Version", "GetDeviceByIpIface", "Managed", "State",
                                       "LastScan", "RequestScan", "LastScan"]
    assert system.programs() == ["iw"] + ["busctl"] * 4 + ["pkcheck"] + ["busctl"] * 3
    assert system.calls[0] == ["iw", "dev"]
    assert reads == [(IFINDEX, COMMAND_TIMEOUT_S)]
    assert s.last_route == ScanRoute("nm", None, "none", False)
    assert s.last_scan_read_text is False
    assert clock.slept == [0.25]


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_where_the_table_cannot_be_read_the_dump_is(scan_via):
    system = FakeSystem()
    s = scanner(system, scan_via, **kernel_unreadable())
    assert found(s.scan(IFACE)) == ["02:00:00:00:00:01"]
    assert system.programs() == ["iw"] + ["busctl"] * 4 + ["pkcheck"] + ["busctl"] * 3 + ["iw"]
    assert system.calls[-1] == ["iw", "dev", IFACE, "scan", "dump"]
    assert s.last_route == ScanRoute("nm", None, "none", False)
    assert s.last_scan_read_text is True


def test_request_scan_is_asked_without_interaction():
    system = FakeSystem()
    scanner(system, "nm").scan(IFACE)
    (request,) = [c for c in system.calls if "RequestScan" in c]
    assert nm.NO_INTERACTIVE_AUTH in request


def test_every_busctl_call_has_the_command_timeout():
    system = FakeSystem()
    scanner(system, "nm").scan(IFACE)
    assert {t for c, t in zip(system.calls, system.timeouts) if "busctl" in c[0]} == {COMMAND_TIMEOUT_S}


def test_the_source_label_is_unchanged():
    assert scanner(FakeSystem(), "nm").source_label(IFACE) == f"iw:{IFACE}"


# --- the parse failures: before acceptance a route decision, after it a wait ---


@pytest.mark.parametrize("field", ["version", "device", "managed", "state", "last_scans"])
def test_an_unreadable_reply_before_the_request_is_refused(field):
    garbage = ok("not json")
    system = FakeSystem(**{field: [garbage] if field == "last_scans" else garbage})
    assert route_error(system).reason == "refused"
    assert not system.asked("RequestScan")


@pytest.mark.parametrize("field", ["version", "managed", "last_scans"])
def test_an_unreadable_reply_before_the_request_sends_auto_to_pkexec(field):
    garbage = ok("not json")
    system = FakeSystem(**{field: [garbage] if field == "last_scans" else garbage})
    assert_auto_went_to_pkexec(system, "refused")


# --- the wait (step 9) ------------------------------------------------------


def test_last_scan_that_changes_on_the_first_read():
    clock = FakeClock()
    system = FakeSystem(last_scans=[last_scan(100), last_scan(200)])
    scanner(system, "nm", clock=clock).scan(IFACE)
    assert clock.slept == [0.25]
    assert system.busctl_methods().count("LastScan") == 2


def test_last_scan_that_changes_on_the_nth_read():
    clock = FakeClock()
    system = FakeSystem(last_scans=[last_scan(100)] * 6 + [last_scan(200)])
    scanner(system, "nm", clock=clock).scan(IFACE)
    assert clock.slept == [0.25] * 6
    assert system.busctl_methods().count("LastScan") == 7


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_last_scan_that_never_changes_times_out_waiting_for_the_scan(scan_via):
    clock = FakeClock()
    system = FakeSystem(last_scans=[last_scan(100)])
    with pytest.raises(errors.ScanTimedOut) as caught:
        scanner(system, scan_via, clock=clock).raw_scan(IFACE)
    assert caught.value.waited_for == "scan"
    assert caught.value.timeout_s == 30.0
    assert caught.value.exit_code == 5
    assert caught.value.command == ""   # no command was still running: NM's scan was
    assert sum(clock.slept) == pytest.approx(30.0)
    assert "pkexec" not in system.programs()
    assert "dump" not in [c[-1] for c in system.calls]


def test_a_failed_or_unreadable_read_while_waiting_is_not_yet_changed():
    clock = FakeClock()
    system = FakeSystem(last_scans=[last_scan(100), refused(), ok("garbage"),
                                    refused(""), last_scan(100), last_scan(300)])
    assert found(scanner(system, "nm", clock=clock).scan(IFACE)) == [bssid(9)]
    assert clock.slept == [0.25] * 5


def test_a_read_that_fails_to_the_end_times_out():
    clock = FakeClock()
    system = FakeSystem(last_scans=[last_scan(100), refused()])
    with pytest.raises(errors.ScanTimedOut) as caught:
        scanner(system, "auto", clock=clock).raw_scan(IFACE)
    assert caught.value.waited_for == "scan"
    assert "pkexec" not in system.programs()


# --- after acceptance, nothing falls back ------------------------------------


@pytest.mark.parametrize("stderr, kind", [
    ("command failed: Device or resource busy (-16)", errors.ScanDeviceBusy),
    ("command failed: Network is down (-100)", errors.ScanInterfaceDown),
    ("command failed: Operation not permitted (-1)", errors.ScanNotAuthorised),
    ("command failed: No such device (-19)", errors.ScanInterfaceGone),
])
def test_a_dump_failure_is_classified_as_today_and_auto_does_not_go_to_pkexec(stderr, kind):
    """The dump that is read where the kernel's table cannot be."""
    system = FakeSystem(dump=(240, "", stderr))
    s = scanner(system, "auto", **kernel_unreadable())
    with pytest.raises(errors.ScannerError) as caught:
        s.scan(IFACE)
    assert type(caught.value) is kind
    assert "pkexec" not in system.programs()
    assert s.last_route.route == "nm"


@pytest.mark.parametrize("number, kind", [
    (16, errors.ScanDeviceBusy),
    (100, errors.ScanInterfaceDown),
    (1, errors.ScanNotAuthorised),
    (19, errors.ScanInterfaceGone),
    (22, errors.ScanResultsUnread),
])
@pytest.mark.parametrize("scan_via", ["auto", "nm", "pkexec", "sudo", "direct"])
def test_an_error_number_from_the_kernel_is_the_class_its_words_from_iw_are(scan_via, number, kind):
    """On every route, with no text read instead and no other route tried."""
    system = FakeSystem()
    s = scanner(system, scan_via, **kernel_fails(nl80211.TableRefused(number)))
    with pytest.raises(errors.ScannerError) as caught:
        s.scan(IFACE)
    error = caught.value
    assert type(error) is kind
    assert error.command == "nl80211 get-scan"
    assert error.detail.endswith(f"(-{number})") and IFACE not in error.detail
    assert getattr(error, "interface", IFACE) == IFACE
    assert getattr(error, "refused_by", "kernel") == "kernel"
    assert "dump" not in [c[-1] for c in system.calls]
    if scan_via in ("auto", "nm"):
        assert "pkexec" not in system.programs()
        assert s.last_route.route == "nm"


@pytest.mark.parametrize("radio, switch", [(RADIO_OFF_SOFT, "soft"), (RADIO_OFF_HARD, "hard")])
def test_a_network_that_is_down_with_the_radio_off_is_radio_off_from_the_table_too(radio, switch):
    s = scanner(FakeSystem(), "auto", **kernel_fails(nl80211.TableRefused(100)))
    s.radio_state = lambda _interface: radio
    with pytest.raises(errors.ScanRadioOff) as caught:
        s.scan(IFACE)
    assert (caught.value.switch, caught.value.interface) == (switch, IFACE)


@pytest.mark.parametrize("scan_via", ["auto", "nm", "pkexec", "sudo", "direct"])
def test_a_table_read_that_does_not_end_is_a_timeout_waiting_for_the_results(scan_via):
    system = FakeSystem()
    with pytest.raises(errors.ScanTimedOut) as caught:
        scanner(system, scan_via, **kernel_fails(nl80211.TableTimedOut())).scan(IFACE)
    assert (caught.value.command, caught.value.timeout_s) == ("nl80211 get-scan", COMMAND_TIMEOUT_S)
    assert caught.value.waited_for == "results" and caught.value.reason_id == "scan_results_unread"
    assert "dump" not in [c[-1] for c in system.calls]


@pytest.mark.parametrize("scan_via", ["auto", "nm", "pkexec", "sudo", "direct"])
def test_a_refused_read_of_the_table_names_no_helper_and_no_root(scan_via):
    """The scan itself was not refused, so its remedies are not the remedy."""
    with pytest.raises(errors.ScanNotAuthorised) as caught:
        scanner(FakeSystem(), scan_via, **kernel_fails(nl80211.TableRefused(1))).scan(IFACE)
    error = caught.value
    assert (error.reason_id, error.by_user) == ("scan_refused", False)
    assert messages.describe_for_web(error) == t("error.scan_refused")
    assert messages.describe(error) == f"{messages.diagnostic_for_web(error)}\n{t('error.scan_refused')}"
    assert messages.describe_for_panel(error, transient=False) == t("autoscan_error.scan_refused")


@pytest.mark.parametrize("failure", [nl80211.TableTimedOut(), nl80211.TableRefused(22)], ids=["timed out", "errno 22"])
def test_a_read_of_the_table_that_fails_says_the_results_could_not_be_read(failure):
    with pytest.raises(errors.ScannerError) as caught:
        scanner(FakeSystem(), "auto", **kernel_fails(failure)).scan(IFACE)
    error = caught.value
    assert messages.describe_for_web(error) == t("error.scan_results_unread")
    raw = messages.diagnostic_for_web(error)
    assert "nl80211 get-scan" in raw
    assert messages.describe(error) == f"{raw}\n{t('error.scan_results_unread')}"


def test_a_table_that_changed_under_every_read_is_a_busy_kind_of_failure():
    system = FakeSystem()
    with pytest.raises(errors.ScannerError) as caught:
        scanner(system, "auto", **kernel_fails(nl80211.TableInterrupted())).scan(IFACE)
    assert type(caught.value) is errors.ScanResultsChanged
    assert isinstance(caught.value, errors.ScanBusy)
    assert (caught.value.command, caught.value.detail) == ("nl80211 get-scan", "NLM_F_DUMP_INTR")
    assert messages.describe_for_web(caught.value) == t("error.scan_results_changed")
    assert "dump" not in [c[-1] for c in system.calls]


def test_a_dump_that_does_not_return_is_a_timeout_waiting_for_the_scan():
    import subprocess

    system = FakeSystem(dump=subprocess.TimeoutExpired(["iw"], 15))
    with pytest.raises(errors.ScanTimedOut) as caught:
        scanner(system, "auto", **kernel_unreadable()).scan(IFACE)
    assert caught.value.waited_for == "scan"
    assert caught.value.command == f"iw dev {IFACE} scan dump"
    assert "pkexec" not in system.programs()


# --- auto never goes to sudo or direct ----------------------------------------

_EVERY_PATH = {
    "success": {},
    "no NM": {"version": refused()},
    "no device": {"device": refused()},
    "unmanaged": {"managed": ok('{"type":"b","data":false}')},
    "not local": {"pkcheck": (1, "", "")},
    "refused": {"request": refused()},
    "timed out": {"last_scans": [last_scan(1)]},
    "dump failed": {"dump": (240, "", "command failed: Device or resource busy (-16)")},
    "helper refused": {"request": refused(), "helper": (126, "", "dismissed")},
}


@pytest.mark.parametrize("case", sorted(_EVERY_PATH))
def test_auto_never_goes_to_sudo_or_direct(case):
    system = FakeSystem(**_EVERY_PATH[case])
    kernel = kernel_unreadable() if case == "dump failed" else {}   # the one case that runs the dump
    try:
        scanner(system, "auto", **kernel).scan(IFACE)
    except errors.ScannerError:
        pass
    assert "sudo" not in system.programs()
    assert ["iw", "dev", IFACE, "scan"] not in system.calls


# --- a name that could be read as an option -------------------------------------


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_an_unusable_interface_name_reaches_no_program(scan_via):
    system = FakeSystem()
    with pytest.raises(errors.UnknownInterface):
        scanner(system, scan_via).raw_scan("--system")
    assert system.calls == []


# --- ScanRoute ----------------------------------------------------------------


@pytest.mark.parametrize("route, expected", [
    ("nm", ScanRoute("nm", None, "none", False)),
    ("pkexec", ScanRoute("pkexec", None, "per_scan", True)),
    ("sudo", ScanRoute("sudo", None, "per_scan", False)),
    ("direct", ScanRoute("direct", None, "none", False)),
    (None, ScanRoute(None, None, "none", False)),
])
def test_scan_route_of_each_route(route, expected):
    assert route_of(route) == expected


def test_nothing_blocks_a_route_unless_it_is_said():
    """blocked_by defaults to None, built directly or through route_of()."""
    assert ScanRoute("synth_route").blocked_by is None
    assert route_of("synth_route").blocked_by is None
    assert route_of("synth_route", "synth_reason").blocked_by is None
    assert NO_ROUTE.blocked_by is None


@pytest.mark.parametrize("route", ["nm", "pkexec", "sudo", "direct", None, "synth_route"])
def test_scan_route_of_passes_blocked_by_on(route):
    """route_of() derives authorisation and can_grant as before and passes
    blocked_by on as given, whatever the route."""
    plain = route_of(route, "synth_reason")
    blocked = route_of(route, "synth_reason", blocked_by="synth_blocked")
    assert blocked.blocked_by == "synth_blocked"
    assert (blocked.route, blocked.reason, blocked.authorisation, blocked.can_grant) == \
        (plain.route, plain.reason, plain.authorisation, plain.can_grant)
    assert route_of(route, blocked_by="synth_blocked").reason is None


def test_scan_route_accepts_a_route_it_does_not_know():
    """route is opaque to everything above core, and other platforms bring
    their own: a route this table does not list asks nothing and grants
    nothing, and is not an error."""
    assert route_of("another_platforms_route") == ScanRoute("another_platforms_route", None, "none", False)
    assert route_of("auto", "why") == ScanRoute("auto", "why", "none", False)


def test_the_default_tries_the_networkmanager_route():
    """Built with no scan_via, the scanner asks NetworkManager first - and
    scans through it when it can, with no pkexec anywhere."""
    system = FakeSystem()
    kwargs = {"exists": lambda _p: True, "iw_path": "iw", "sysfs_net": "/nonexistent/glimta-sysfs",
              "process_triple": lambda: "4242,123456,1000"}
    clock = FakeClock()
    s = RealScanner(runner=system, sleep=clock.sleep, monotonic=clock.monotonic, **kernel_has(KERNEL), **kwargs)
    assert s.scan_via == "auto"
    assert found(s.scan(IFACE)) == [bssid(9)]
    assert system.asked("RequestScan")
    assert "pkexec" not in system.programs()
    assert s.last_route == ScanRoute("nm", None, "none", False)


def test_the_default_goes_to_pkexec_where_networkmanager_cannot_scan():
    system = FakeSystem(version=refused())
    s = RealScanner(runner=system, exists=lambda _p: True, iw_path="iw",
                    sysfs_net="/nonexistent/glimta-sysfs", process_triple=lambda: "4242,123456,1000")
    assert s.raw_scan(IFACE) == HELPER_OUT
    assert system.calls[-1] == ["pkexec", HELPER_PATH, IFACE]
    assert s.last_route == ScanRoute("pkexec", "no_nm", "per_scan", True)


def test_no_scan_yet_is_no_route():
    for s in (scanner(FakeSystem(), "auto"), scanner(FakeSystem(), "pkexec"), MockScanner()):
        assert s.last_route is None


@pytest.mark.parametrize("scan_via, expected", [
    ("pkexec", ScanRoute("pkexec", None, "per_scan", True)),
    ("sudo", ScanRoute("sudo", None, "per_scan", False)),
    ("direct", ScanRoute("direct", None, "none", False)),
])
def test_a_fixed_mechanism_reports_its_fixed_route(scan_via, expected):
    # Root: the direct probe answers the fixed route itself (blocked_by None).
    s = scanner(_Plain(), scan_via, running_as_root=lambda: True)
    s.raw_scan(IFACE)
    assert s.last_route == expected
    assert s.probe_route(IFACE) is s.last_route


class _Plain:
    """Answers every command with a scan and records nothing about NM."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        return 0, HELPER_OUT, ""


@pytest.mark.parametrize("scan_via, argv", [
    ("pkexec", ["pkexec", HELPER_PATH, IFACE]),
    ("sudo", ["sudo", HELPER_PATH, IFACE]),
    ("direct", ["iw", "dev", IFACE, "scan"]),
])
def test_the_fixed_mechanisms_run_exactly_what_they_did(scan_via, argv):
    runner = _Plain()
    scanner(runner, scan_via).raw_scan(IFACE)
    assert runner.calls == [argv]


def test_a_mock_scan_has_a_route_of_none():
    s = MockScanner()
    s.scan()
    assert s.last_route == ScanRoute(None, None, "none", False)


def test_a_failed_nm_scan_still_says_which_route_it_tried():
    s = scanner(FakeSystem(request=refused()), "nm")
    with pytest.raises(errors.ScanRouteUnavailable):
        s.raw_scan(IFACE)
    assert s.last_route == ScanRoute("nm", "refused", "none", False)


# --- probe_route: steps 1-5, no scan ------------------------------------------


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_probe_never_requests_a_scan_nor_reads_last_scan(scan_via):
    system = FakeSystem()
    assert scanner(system, scan_via).probe_route(IFACE) == ScanRoute("nm", None, "none", False)
    assert not system.asked("RequestScan")
    assert not system.asked("LastScan")
    assert "iw" not in system.programs()


@pytest.mark.parametrize("change, reason", [
    ({"version": refused()}, "no_nm"),
    ({"device": refused()}, "unmanaged"),
    ({"state": ok('{"type":"u","data":10}')}, "unmanaged"),
    ({"pkcheck": (1, "", "")}, "not_local"),
    ({"managed": ok("garbage")}, "refused"),
])
def test_probe_says_why_not(change, reason):
    auto = scanner(FakeSystem(**change), "auto").probe_route(IFACE)
    only = scanner(FakeSystem(**change), "nm").probe_route(IFACE)
    assert auto == ScanRoute("pkexec", reason, "per_scan", True)
    assert only == ScanRoute("nm", reason, "none", False)


@pytest.mark.parametrize("scan_via", ["auto", "nm"])
def test_probe_of_an_unavailable_card_is_nm_and_raises_nothing(scan_via):
    assert scanner(FakeSystem(state=UNAVAILABLE), scan_via).probe_route(IFACE) == route_of("nm")


def test_probe_of_an_unusable_name_raises_nothing():
    assert scanner(FakeSystem(), "auto").probe_route("-x") == route_of("pkexec", "unmanaged")


def test_probe_does_not_change_the_last_route():
    s = scanner(FakeSystem(version=refused()), "auto")
    s.probe_route(IFACE)
    assert s.last_route is None


@pytest.mark.parametrize("scan_via, expected", [
    ("auto", ScanRoute("pkexec", None, "per_scan", True)),
    ("nm", ScanRoute("nm", None, "none", False)),
    ("pkexec", ScanRoute("pkexec", None, "per_scan", True)),
    ("direct", ScanRoute("direct", None, "none", False)),
])
def test_probe_without_a_card_asks_nothing_and_promises_no_nm_route(scan_via, expected):
    """No card chosen yet: "auto" cannot know whether NM manages the card,
    so it answers pkexec rather than promise the route without a password.
    Root, so that direct's answer is its fixed route (blocked_by None)."""
    system = FakeSystem()
    assert scanner(system, scan_via, running_as_root=lambda: True).probe_route(None) == expected
    assert scanner(system, scan_via, running_as_root=lambda: True).probe_route() == expected
    assert system.calls == []


# --- probe_route: what blocks a scan (blocked_by) ----------------------------------
#
# Only the direct route can be blocked here: iw runs in this process, so a
# scan needs root, and nothing in the application can give it. Root-ness is
# said through the constructor's seam (running_as_root) or by replacing the
# one function real.py reads; it is asked at every probe, never kept.

#: The NetworkManager resolutions a probe of "nm" or "auto" can meet, with
#: the busctl methods (and pkcheck) it asks, in order - as before the field.
_RESOLUTIONS = {
    "usable": ({}, ["Version", "GetDeviceByIpIface", "Managed", "State", "pkcheck"]),
    "no_nm": ({"version": refused()}, ["Version"]),
    "unreadable": ({"version": ok("not json")}, ["Version"]),
    "unknown_device": ({"device": refused()}, ["Version", "GetDeviceByIpIface"]),
    "not_managed": ({"managed": ok('{"type":"b","data":false}')}, ["Version", "GetDeviceByIpIface", "Managed"]),
    "managed_refused": ({"managed": refused()}, ["Version", "GetDeviceByIpIface", "Managed"]),
    "state_unmanaged": ({"state": ok('{"type":"u","data":10}')},
                        ["Version", "GetDeviceByIpIface", "Managed", "State"]),
    "state_unavailable": ({"state": UNAVAILABLE}, ["Version", "GetDeviceByIpIface", "Managed", "State"]),
    "not_local": ({"pkcheck": (1, "", "")}, ["Version", "GetDeviceByIpIface", "Managed", "State", "pkcheck"]),
}


def _asked(system) -> list[str]:
    names = ("Version", "GetDeviceByIpIface", "Managed", "State")
    return [next((w for w in c if w in names), os.path.basename(c[0])) for c in system.calls]


@pytest.mark.parametrize("card", [IFACE, None])
def test_the_direct_probe_says_it_needs_root_while_the_process_is_not_root(card):
    system = FakeSystem()
    probe = scanner(system, "direct", running_as_root=lambda: False).probe_route(card)
    assert probe == ScanRoute("direct", None, "none", False, BLOCKED_NEEDS_ROOT)
    assert BLOCKED_NEEDS_ROOT == "needs_root"
    assert system.calls == []


@pytest.mark.parametrize("card", [IFACE, None])
def test_the_direct_probe_says_nothing_blocks_it_as_root(card):
    system = FakeSystem()
    probe = scanner(system, "direct", running_as_root=lambda: True).probe_route(card)
    assert probe == ScanRoute("direct", None, "none", False)
    assert probe.blocked_by is None
    assert system.calls == []


@pytest.mark.parametrize("root", [False, True], ids=["not-root", "root"])
@pytest.mark.parametrize("scan_via", ["pkexec", "sudo"])
@pytest.mark.parametrize("card", [IFACE, None])
def test_the_other_fixed_probes_are_never_blocked(scan_via, card, root):
    system = FakeSystem()
    probe = scanner(system, scan_via, running_as_root=lambda: root).probe_route(card)
    assert probe == route_of(scan_via) and probe.blocked_by is None
    assert system.calls == []


@pytest.mark.parametrize("root", [False, True], ids=["not-root", "root"])
@pytest.mark.parametrize("scan_via", ["nm", "auto"])
@pytest.mark.parametrize("resolution", sorted(_RESOLUTIONS))
def test_a_networkmanager_probe_is_never_blocked_and_asks_what_it_asked(resolution, scan_via, root):
    change, expected = _RESOLUTIONS[resolution]
    system = FakeSystem(**change)
    probe = scanner(system, scan_via, running_as_root=lambda: root).probe_route(IFACE)
    assert probe.blocked_by is None
    assert _asked(system) == expected


@pytest.mark.parametrize("root", [False, True], ids=["not-root", "root"])
@pytest.mark.parametrize("scan_via", ["nm", "auto"])
def test_a_networkmanager_probe_without_a_card_is_never_blocked(scan_via, root):
    system = FakeSystem()
    assert scanner(system, scan_via, running_as_root=lambda: root).probe_route(None).blocked_by is None
    assert system.calls == []


@pytest.mark.parametrize("euid", [0, 1000], ids=["root", "not-root"])
def test_the_mock_probe_is_never_blocked(monkeypatch, euid):
    monkeypatch.setattr(os, "geteuid", lambda: euid, raising=False)
    assert MockScanner().probe_route(IFACE).blocked_by is None
    assert MockScanner().probe_route(None).blocked_by is None


@pytest.mark.parametrize("scan_via", ["auto", "nm", "pkexec", "sudo", "direct"])
def test_root_ness_does_not_change_what_a_probe_asks(scan_via):
    asked = []
    for root in (False, True):
        system = FakeSystem()
        scanner(system, scan_via, running_as_root=lambda r=root: r).probe_route(IFACE)
        asked.append(system.calls)
    assert asked[0] == asked[1]


def test_root_ness_is_asked_at_every_probe_and_not_at_construction():
    answers = [False, True, False]
    asked = []

    def running_as_root():
        asked.append(1)
        return answers[len(asked) - 1]

    s = scanner(FakeSystem(), "direct", running_as_root=running_as_root)
    assert asked == []
    assert [s.probe_route(IFACE).blocked_by for _ in answers] == [BLOCKED_NEEDS_ROOT, None, BLOCKED_NEEDS_ROOT]
    assert len(asked) == 3


def test_without_a_seam_the_probe_reads_the_modules_function(monkeypatch):
    import glimta.core.scanner.real as real

    s = scanner(FakeSystem(), "direct")
    monkeypatch.setattr(real, "_running_as_root", lambda: True)
    assert s.probe_route(IFACE).blocked_by is None
    monkeypatch.setattr(real, "_running_as_root", lambda: False)
    assert s.probe_route(IFACE).blocked_by == BLOCKED_NEEDS_ROOT


def test_root_is_an_effective_user_id_of_zero_and_none_at_all_is_not_root(monkeypatch):
    import glimta.core.scanner.real as real

    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    assert real._running_as_root() is True
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert real._running_as_root() is False
    monkeypatch.delattr(os, "geteuid")
    assert real._running_as_root() is False
    assert scanner(FakeSystem(), "direct").probe_route(IFACE).blocked_by == BLOCKED_NEEDS_ROOT


@pytest.mark.parametrize("root", [False, True], ids=["not-root", "root"])
def test_a_direct_scan_is_not_touched_by_the_probes_answer(root):
    """The scan path keeps its fixed route: a direct scan's last_route has
    blocked_by None whatever the root-ness, and runs exactly what it ran."""
    runner = _Plain()
    s = scanner(runner, "direct", running_as_root=lambda: root)
    s.probe_route(IFACE)
    s.raw_scan(IFACE)
    assert s.last_route == ScanRoute("direct", None, "none", False)
    assert s.last_route.blocked_by is None
    assert runner.calls == [["iw", "dev", IFACE, "scan"]]


@pytest.mark.parametrize("raised", [PermissionError("no"), RuntimeError("boom")])
@pytest.mark.parametrize("step", ["version", "pkcheck"])
def test_probe_raises_nothing_whatever_the_runner_raises(raised, step):
    """Contract (d): an exception from the runner or from the pkcheck step
    is a route that cannot be used - "refused" - never an exception."""
    auto = scanner(FakeSystem(**{step: raised}), "auto").probe_route(IFACE)
    only = scanner(FakeSystem(**{step: raised}), "nm").probe_route(IFACE)
    assert auto == ScanRoute("pkexec", "refused", "per_scan", True)
    assert only == ScanRoute("nm", "refused", "none", False)


def test_probe_raises_nothing_when_the_process_cannot_be_named():
    def unnamed():
        raise RuntimeError("no /proc")

    probe = scanner(FakeSystem(), "auto", process_triple=unnamed).probe_route(IFACE)
    assert probe == ScanRoute("pkexec", "refused", "per_scan", True)


def test_the_wide_catch_is_the_probes_only():
    """A scan through the same failing runner raises as it always did."""
    with pytest.raises(PermissionError):
        scanner(FakeSystem(version=PermissionError("no")), "auto").raw_scan(IFACE)


def test_the_mock_keeps_the_default_probe():
    """The mock goes through no door: route None, nothing asked, nothing
    to grant - with or without a card, and without touching last_route."""
    s = MockScanner()
    assert "probe_route" not in vars(MockScanner)
    assert s.probe_route() == ScanRoute(None, None, "none", False)
    assert s.probe_route(IFACE) == ScanRoute(None, None, "none", False)
    assert s.last_route is None


# --- the prompt timeout keeps its meaning ----------------------------------------


def test_a_pkexec_timeout_still_waits_for_a_prompt():
    import subprocess

    def hangs(argv, timeout=None):
        raise subprocess.TimeoutExpired(argv, timeout)

    with pytest.raises(errors.ScanTimedOut) as caught:
        scanner(hangs, "pkexec").raw_scan(IFACE)
    assert caught.value.waited_for == "prompt"


def test_waited_for_defaults_to_prompt():
    assert errors.ScanTimedOut("pkexec x wlan0", 120.0).waited_for == "prompt"


def test_the_route_error_is_a_scan_failure_with_exit_code_3():
    error = errors.ScanRouteUnavailable("refused", IFACE, "")
    assert isinstance(error, errors.ScanFailed)
    assert error.exit_code == 3


def test_the_default_scanner_of_linux_is_the_auto_one_and_building_it_runs_nothing(monkeypatch):
    """What the scanner choice builds for "linux" when nothing was asked
    (default settings, no scan_via): the iw scanner, scan_via "auto", no
    route decided yet. Building it runs nothing - the routes are only
    decided when a scan asks."""
    from glimta.core.scanner import real as real_module
    from glimta.core.scanner.choice import ScannerSettings, build_scanner

    ran = []
    monkeypatch.setattr(real_module, "_run_command", lambda argv, timeout=None: ran.append(argv) or (1, "", ""))
    scanner = build_scanner(ScannerSettings(), platform="linux")
    assert isinstance(scanner, RealScanner)
    assert scanner.scan_via == "auto"
    assert scanner.last_route is None
    assert ran == []
