"""Which interface each view uses.

The two views choose differently, on purpose:

- **Scanning is never chosen automatically** when there is a choice to make.
  Which adapter scans decides which networks are seen at all - one may cover
  5 GHz while the other does not - and a user who did not notice the choice
  would read a short list as the whole picture. A loud error beats a quiet
  wrong answer.
- **The link view chooses itself**, because being associated is a fact `iw dev`
  already reports. Only when that fact does not settle it - none connected, or
  more than one - does it stop.

The two-connected and none-connected captures are SYNTHETIC: the hardware run
had one adapter associated and one idle, which is the ordinary case.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fixture_files import fixture

from glimta import messages
from glimta.core.scanner.errors import (
    AmbiguousInterface,
    AmbiguousLinkInterface,
    NoInterfaceFound,
    UnknownInterface,
)
from glimta.core.models.interface import WirelessInterface
from glimta.core.scanner.iface import (
    parse_iw_dev,
    select_interface,
    select_link_interface,
)
from scanner_seam import entry, kernel_has

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

ONE_CARD = FIXTURES / "iw-dev-one-card.txt"
NONE_CONNECTED = FIXTURES / "iw-dev-two-cards-none-connected.txt"
BOTH_CONNECTED = FIXTURES / "iw-dev-two-cards-both-connected.txt"
# A real capture: two adapters, exactly one of them associated.
REAL_TWO = FIXTURES / "intel-ax56-iw-dev.txt"
# A card the fixtures name can exist on the machine the tests run on too
# (wlp2s0 is a common name), so operstate is read from a directory that does
# not exist - every card answers None - unless a test builds its own sysfs
# under tmp_path.
NO_SYSFS = str(FIXTURES / "no-such-sysfs")


def interfaces(path: Path):
    return parse_iw_dev(path.read_text(encoding="utf-8"))


# --- one card: nothing to ask ----------------------------------------------


def test_a_single_card_is_used_by_both_views_without_asking():
    """The common case. The user should never have to learn a flag for it."""
    only = interfaces(ONE_CARD)
    assert select_interface(only).name == "wlp7s0"
    assert select_link_interface(only).name == "wlp7s0"


def test_a_single_idle_card_is_still_the_link_interface():
    """Not connected is not a reason to refuse: `iw link` answers "Not
    connected", and the answer names the adapter it came from."""
    only = [WirelessInterface(name="wlan0", type="managed", addr="aa:bb:cc:dd:ee:ff")]
    assert only[0].connected is False
    assert select_link_interface(only).name == "wlan0"


# --- two cards, one connected: the ordinary multi-adapter case -------------


def test_the_link_view_picks_the_connected_card():
    assert select_link_interface(interfaces(REAL_TWO)).name == "wlp7s0"


def test_scanning_still_refuses_to_choose():
    """Deliberately NOT "take the idle one": on the machine this was found on,
    the idle adapter was the only one that could see 5 GHz."""
    with pytest.raises(AmbiguousInterface) as exc:
        select_interface(interfaces(REAL_TWO))
    assert exc.value.exit_code == 2
    assert set(exc.value.candidates) == {"wlp7s0", "wlx025a563e91c4"}


def test_the_ambiguity_message_says_which_card_is_connected():
    """Two bare names are not enough to choose between two adapters."""
    with pytest.raises(AmbiguousInterface) as exc:
        select_interface(interfaces(REAL_TWO))
    # The wording lives in the presentation layer now; core carries the facts.
    message = messages.describe(exc.value)

    assert "74:e5:0b:6c:cd:a8" in message and "02:5a:56:3e:91:c4" in message
    assert 'connected to "bvj" (channel 6)' in message
    assert "not connected" in message
    assert "--interface" in message
    # And the one thing a user cannot see for themselves.
    assert "not necessarily the one that sees the most" in message


def test_ambiguity_still_carries_plain_names():
    """The API and the page read .candidates; it stays a list of names."""
    with pytest.raises(AmbiguousInterface) as exc:
        select_interface(interfaces(REAL_TWO))
    assert exc.value.candidates == ["wlx025a563e91c4", "wlp7s0"]
    assert all(isinstance(name, str) for name in exc.value.candidates)


def test_ambiguity_accepts_bare_names():
    """A caller holding only names still gets a usable message."""
    error = AmbiguousInterface(["wlan0", "wlan1"])
    assert error.candidates == ["wlan0", "wlan1"]
    message = messages.describe(error)
    assert "wlan0" in message and "wlan1" in message
    # With nothing known about them, they are not claimed to be connected.
    assert "connected to" not in message


# --- two cards, none connected: a known answer, not an error ---------------


def test_no_connected_card_means_no_link_interface():
    """None, not an error and not an arbitrary pick.

    `iw dev` has already answered the question - nothing is associated - so
    there is no call to make. Naming one of two idle adapters would be a guess
    about which one the user meant.
    """
    assert select_link_interface(interfaces(NONE_CONNECTED)) is None


def test_scanning_is_unaffected_by_nothing_being_connected():
    """Both adapters can still scan; the choice is still the user's."""
    with pytest.raises(AmbiguousInterface):
        select_interface(interfaces(NONE_CONNECTED))


# --- two cards, both connected: the link view stops too --------------------


def test_two_connected_cards_are_not_guessed_between():
    """Two associations mean two signals. Showing one unlabelled would file a
    reading under the wrong adapter."""
    with pytest.raises(AmbiguousLinkInterface) as exc:
        select_link_interface(interfaces(BOTH_CONNECTED))
    assert exc.value.exit_code == 2
    assert set(exc.value.candidates) == {"wlp7s0", "wlx025a563e91c4"}


def test_the_link_ambiguity_message_names_both_connections():
    with pytest.raises(AmbiguousLinkInterface) as exc:
        select_link_interface(interfaces(BOTH_CONNECTED))
    message = messages.describe(exc.value)
    assert 'connected to "bvj" (channel 6)' in message
    assert 'connected to "xajglgv" (channel 36)' in message
    assert "--link-interface" in message


# --- explicit requests ------------------------------------------------------


@pytest.mark.parametrize("select", [select_interface, select_link_interface])
def test_an_explicit_request_wins(select):
    assert select(interfaces(REAL_TWO), "wlx025a563e91c4").name == "wlx025a563e91c4"


@pytest.mark.parametrize("select", [select_interface, select_link_interface])
def test_an_explicit_request_may_be_an_idle_card(select):
    """Asking for the idle adapter is allowed - for scanning it is often the
    point, and for the link view it produces an honest "Not connected"."""
    chosen = select(interfaces(NONE_CONNECTED), "wlp7s0")
    assert (chosen.name, chosen.connected) == ("wlp7s0", False)


@pytest.mark.parametrize("select", [select_interface, select_link_interface])
def test_an_unknown_name_is_refused(select):
    with pytest.raises(UnknownInterface) as exc:
        select(interfaces(REAL_TWO), "wlan9")
    assert exc.value.exit_code == 2
    assert exc.value.requested == "wlan9"
    assert "wlan9" in messages.describe(exc.value)


# --- nothing usable ---------------------------------------------------------


@pytest.mark.parametrize("select", [select_interface, select_link_interface])
def test_no_wireless_hardware_at_all(select):
    with pytest.raises(NoInterfaceFound) as exc:
        select([])
    assert exc.value.exit_code == 2


@pytest.mark.parametrize("select", [select_interface, select_link_interface])
def test_non_managed_interfaces_are_not_candidates(select):
    """A monitor-mode interface is neither scanned on nor read for a link."""
    mixed = [
        WirelessInterface(name="mon0", type="monitor"),
        WirelessInterface(name="wlan0", type="managed", ssid="bvj"),
    ]
    assert select(mixed).name == "wlan0"


# --- the real scanner, without real hardware -------------------------------
#
# RealScanner takes an injectable runner, so the command path can be exercised
# here: the fixtures stand in for what `iw` would have printed.


SCAN_TEXT = (FIXTURES / "intel-scan-single-band.txt").read_text(encoding="utf-8")
LINK_TEXT = (FIXTURES / "intel-link-mcs-both.txt").read_text(encoding="utf-8")


HELPER = "glimta-scan-helper"


class FakeIw:
    """Serves recorded output and remembers which commands were asked for."""

    def __init__(
        self,
        dev_text: str,
        link_text: str = "Not connected.\n",
        scan_text: str = SCAN_TEXT,
    ) -> None:
        self.dev_text = dev_text
        self.link_text = link_text
        self.scan_text = scan_text
        self.calls: list[list[str]] = []
        self.timeouts: list[float | None] = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        self.timeouts.append(timeout)
        if argv[1:] == ["dev"]:
            return 0, self.dev_text, ""
        if len(argv) > 3 and argv[3] == "link":
            return 0, self.link_text, ""
        # A scan reaches iw two ways: directly, and through the privileged
        # helper. Both are answered here so these tests keep testing interface
        # selection rather than which door the scan went through.
        if len(argv) > 3 and argv[3] == "scan":
            return 0, self.scan_text, ""
        if any(str(a).endswith(HELPER) for a in argv):
            return 0, self.scan_text, ""
        return 1, "", "unexpected command"

    @property
    def link_calls(self):
        return [c for c in self.calls if "link" in c]


def real_scanner(path: Path, link_text: str = "Not connected.\n"):
    from glimta.core.scanner.real import RealScanner

    runner = FakeIw(path.read_text(encoding="utf-8"), link_text)
    # iw_path given: `exists` answers yes to every path here, which would make
    # the default /usr/sbin/iw, and the calls below are compared as "iw".
    return RealScanner(runner=runner, iw_path="iw", exists=lambda _p: True, sysfs_net=NO_SYSFS), runner


def test_real_scanner_follows_the_connection_while_the_scan_waits_to_be_told():
    """The arrangement this whole change exists for."""
    scanner, _ = real_scanner(REAL_TWO)
    assert scanner.resolve_link_interface() == "wlp7s0"
    with pytest.raises(AmbiguousInterface):
        scanner.resolve_interface()


def test_no_link_command_is_run_when_nothing_is_connected():
    """`iw dev` already answered; asking an interface would add nothing.

    It also avoids naming one of two idle adapters as though it had been
    singled out.
    """
    scanner, runner = real_scanner(NONE_CONNECTED)
    link = scanner.link()
    assert (link.connected, link.interface) == (False, None)
    assert runner.link_calls == []


def test_a_single_idle_card_is_still_queried_and_named():
    """With one adapter there is no ambiguity, so the answer names it."""
    scanner, runner = real_scanner(ONE_CARD)
    link = scanner.link()
    assert (link.connected, link.interface) == (False, "wlp7s0")
    assert runner.link_calls == [["iw", "dev", "wlp7s0", "link"]]


def test_the_scan_interface_does_not_reach_the_link_view():
    """The behaviour change: --interface selects the scan only.

    Asking for the idle adapter by name still works - through --link-interface.
    """
    scanner, _ = real_scanner(REAL_TWO)
    assert scanner.resolve_link_interface() == "wlp7s0"
    assert scanner.resolve_link_interface("wlx025a563e91c4") == "wlx025a563e91c4"


# --- the two commands, wired ------------------------------------------------


def test_cli_link_ignores_interface_and_says_so(capsys):
    """Someone relying on the old meaning must not be left guessing."""
    from glimta import cli

    assert cli.main(["--mock", "--link", "--interface", "wlx025a563e91c4"]) == 0
    captured = capsys.readouterr()
    assert "--link-interface" in captured.err
    assert "wlx025a563e91c4" in captured.out  # the link fixture's own interface


def test_cli_link_stays_quiet_when_both_are_given(capsys):
    from glimta import cli

    assert cli.main([
        "--mock", "--link",
        "--interface", "wlx025a563e91c4",
        "--link-interface", "wlx025a563e91c4",  # the mock's one card
    ]) == 0
    assert "--link-interface" not in capsys.readouterr().err


def test_the_web_app_keeps_the_two_choices_apart():
    from glimta.core.scanner.mock import MockScanner
    from glimta.web.app import create_app

    app = create_app(MockScanner(), interface="wlx025a563e91c4", link_interface="wlp7s0")
    assert app.state.service.interface == "wlx025a563e91c4"
    assert app.state.link_service.interface == "wlp7s0"


def test_the_web_app_leaves_the_link_interface_unset_by_default():
    """Unset means "choose the connected one", not "use the scan interface"."""
    from glimta.core.scanner.mock import MockScanner
    from glimta.web.app import create_app

    app = create_app(MockScanner(), interface="wlx025a563e91c4")
    assert app.state.link_service.interface is None


# --- over HTTP --------------------------------------------------------------


def client_for(path: Path, link_text: str = "Not connected.\n", **kwargs):
    from fastapi.testclient import TestClient
    from glimta.core.scanner.real import RealScanner
    from glimta.web.app import create_app

    runner = FakeIw(path.read_text(encoding="utf-8"), link_text)
    return TestClient(create_app(RealScanner(runner=runner, exists=lambda _p: True, sysfs_net=NO_SYSFS,
                                             **kwargs))), runner


def test_ambiguous_link_is_a_panel_state_not_a_failure():
    """The link view needs no root and must not fail. "Two interfaces are
    connected" is a fact about the machine, and the panel can say it."""
    client, _ = client_for(BOTH_CONNECTED)
    with client as c:
        body = c.get("/api/link").json()

    assert body["connected"] is False
    assert body["interfaces"]["choice"] == "ambiguous"
    assert set(body["interfaces"]["connected"]) == {"wlp7s0", "wlx025a563e91c4"}
    assert body["interfaces"]["link"] is None


def test_an_ambiguous_link_records_no_sample():
    """A None sample means "measured, and there was no connection" - it draws a
    dropout. Here there IS a connection; we only cannot say which."""
    client, _ = client_for(BOTH_CONNECTED)
    with client as c:
        c.get("/api/link")
        history = c.get("/api/link").json()["rssi"]["history"]
    assert history["sample_count"] == 0
    assert history["outages"] == []


def test_nothing_connected_is_a_different_answer_from_ambiguous():
    """Both leave the panel without a reading, and they are not the same thing."""
    client, _ = client_for(NONE_CONNECTED)
    with client as c:
        body = c.get("/api/link").json()

    assert body["interfaces"]["choice"] == "none"
    assert body["interfaces"]["connected"] == []
    # This one IS a measurement: the adapters were asked about and none is
    # associated, so it goes into the history as a dropout.
    assert body["rssi"]["history"]["unmeasured_count"] == 1


def test_scanning_still_fails_loudly_while_the_panel_keeps_working():
    client, _ = client_for(BOTH_CONNECTED)
    with client as c:
        assert c.get("/api/link").status_code == 200
        scan = c.get("/api/scan")
    assert scan.status_code == 503
    assert scan.json()["exit_code"] == 2
    # The page prints this straight into its error box, so it has to carry the
    # candidates, not just the fact that there are several.
    assert "wlp7s0" in scan.json()["error"]


def test_choosing_a_scan_interface_does_not_move_the_panel():
    """The selector's contract, end to end.

    Scanning is pointed at the idle adapter; the panel stays on the connected
    one, and the payload says so rather than leaving the user to notice.
    """
    client, _ = client_for(REAL_TWO, link_text=LINK_TEXT, scan_via="pkexec", **kernel_has(entry(1)))
    with client as c:
        scan = c.get("/api/scan", params={"interface": "wlx025a563e91c4"}).json()
        link = c.get("/api/link").json()

    assert scan["interface"] == "wlx025a563e91c4"
    assert link["interface"] == "wlp7s0"
    assert {k: v for k, v in link["interfaces"].items() if k != "all"} == {
        "link": "wlp7s0",
        "scan": "wlx025a563e91c4",
        "differ": True,
        "choice": "auto",
        "connected": ["wlp7s0"],
    }


def test_api_interfaces_says_which_card_a_scan_would_run_on():
    """`scan_interface` is the server's own answer, resolved
    without a scan - so the page can tell "two cards, pick one" from "two
    cards, but --interface was given" without asking /api/scan and reading
    the 503. Null exactly when the server would refuse to choose."""
    client, _ = client_for(ONE_CARD)
    with client as c:
        assert c.get("/api/interfaces").json()["scan_interface"] == "wlp7s0"

    client, _ = client_for(REAL_TWO)
    with client as c:
        assert c.get("/api/interfaces").json()["scan_interface"] is None

    from fastapi.testclient import TestClient
    from glimta.core.scanner.real import RealScanner
    from glimta.web.app import create_app
    runner = FakeIw(REAL_TWO.read_text(encoding="utf-8"))
    app = create_app(RealScanner(runner=runner, exists=lambda _p: True, sysfs_net=NO_SYSFS), interface="wlx025a563e91c4")
    with TestClient(app) as c:
        assert c.get("/api/interfaces").json()["scan_interface"] == "wlx025a563e91c4"
    assert not any("scan" in call for call in runner.calls)  # resolved, never scanned


def _sysfs(tmp_path, states: dict, flags: dict | None = None) -> str:
    """A /sys/class/net stand-in: one directory per card, `operstate` inside
    unless the state given is None (no file at all), and `flags` for every
    card named in `flags` (the raw text, e.g. "0x1003")."""
    root = tmp_path / "sysfs"
    for name, state in states.items():
        (root / name).mkdir(parents=True)
        if state is not None:
            (root / name / "operstate").write_text(state + "\n", encoding="ascii")
    for name, value in (flags or {}).items():
        (root / name).mkdir(parents=True, exist_ok=True)
        (root / name / "flags").write_text(value + "\n", encoding="ascii")
    return str(root)


def _sysfs_from_capture(tmp_path, capture: Path) -> str:
    """A /sys/class/net stand-in rebuilt from a `grep -H .` capture of the
    real one: lines "/sys/class/net/<card>/<file>:<value>"."""
    root = tmp_path / "sysfs"
    for line in capture.read_text(encoding="ascii").splitlines():
        path, value = line.split(":", 1)
        card, name = path.split("/")[-2:]
        (root / card).mkdir(parents=True, exist_ok=True)
        (root / card / name).write_text(value + "\n", encoding="ascii")
    return str(root)


def test_operstate_rides_on_both_interface_lists(tmp_path):
    """`ip link set wlp2s0 down` leaves the card in `iw dev` (measured
    2026-09-19), so the menu needs the kernel's operstate to tell a card that
    is off from one that is merely not associated. The raw string travels -
    never a boolean, never a guess about what "dormant" means - on
    /api/interfaces and, entry for entry, on /api/link's `interfaces.all`."""
    from fastapi.testclient import TestClient
    from glimta.core.scanner.real import RealScanner
    from glimta.web.app import create_app

    runner = FakeIw(REAL_TWO.read_text(encoding="utf-8"))
    sysfs = _sysfs(tmp_path, {"wlp7s0": "down", "wlx025a563e91c4": "dormant",
                              "wlan8": "up", "wlan9": "unknown"},
                   flags={"wlp7s0": "0x1002", "wlx025a563e91c4": "0x1003"})
    scanner = RealScanner(runner=runner, exists=lambda _p: True, sysfs_net=sysfs)
    with TestClient(create_app(scanner)) as c:
        listed = c.get("/api/interfaces").json()["interfaces"]
        live = c.get("/api/link").json()["interfaces"]["all"]

    assert {i["name"]: i["operstate"] for i in listed} == {"wlp7s0": "down", "wlx025a563e91c4": "dormant"}
    # The decision rides next to the raw string, on both lists
    assert {i["name"]: i["admin_up"] for i in listed} == {"wlp7s0": False, "wlx025a563e91c4": True}
    assert live == listed
    assert scanner.operstate("wlan8") == "up" and scanner.operstate("wlan9") == "unknown"
    # one file per card, no command: iw was asked for dev/phy/link only
    assert {call[1] for call in runner.calls} <= {"dev", "phy"}


@pytest.mark.linux_only(reason="the interface state the iw scanner reads from /sys/class/net/<name>/operstate")
def test_an_unreadable_operstate_is_unknown_not_down(tmp_path):
    """No directory, no file, an empty file, a file this user may not read:
    all None, and None is a NORMAL card on the page. An unreadable state is
    not evidence that the card is off."""
    import os
    from glimta.core.scanner.real import RealScanner

    sysfs = _sysfs(tmp_path, {"wlx025a563e91c4": None, "wlan8": "", "wlan9": "down"})
    os.chmod(Path(sysfs) / "wlan9" / "operstate", 0)
    scanner = RealScanner(runner=FakeIw(REAL_TWO.read_text(encoding="utf-8")),
                          exists=lambda _p: True, sysfs_net=sysfs)
    assert scanner.operstate("wlp7s0") is None            # no directory
    assert scanner.operstate("wlx025a563e91c4") is None   # no file
    assert scanner.operstate("wlan8") is None             # empty file
    if os.geteuid() != 0:                                 # root reads anything
        assert scanner.operstate("wlan9") is None         # not readable
    assert {i.operstate for i in scanner.interfaces()} == {None}


# --- admin_up: off is IFF_UP clear, not operstate "down" -------------------

REAL_IDLE_DEV = FIXTURES / "ax210-ax56-iw-dev-dongle-idle.txt"
REAL_IDLE_SYSFS = FIXTURES / "ax210-ax56-sysfs-net-dongle-idle.txt"


def test_an_up_card_with_no_carrier_is_up_though_operstate_says_down(tmp_path):
    """Measured 2026-10-09 on this machine: the USB adapter is up (flags
    0x1003) and not associated (carrier 0), and operstate reads "down" - the
    same word `ip link set down` gives. The card scans; it is not off. The
    raw operstate still travels unchanged, and admin_up carries the answer."""
    from glimta.core.scanner.real import RealScanner

    sysfs = _sysfs_from_capture(tmp_path, REAL_IDLE_SYSFS)
    scanner = RealScanner(runner=FakeIw(REAL_IDLE_DEV.read_text(encoding="utf-8")),
                          exists=lambda _p: True, sysfs_net=sysfs)
    found = {i.name: i for i in scanner.interfaces()}
    idle, connected = found["wlx025a563e91c4"], found["wlp2s0"]
    assert (idle.operstate, idle.admin_up, idle.connected) == ("down", True, False)
    assert (connected.operstate, connected.admin_up, connected.connected) == ("up", True, True)
    assert idle.to_dict()["admin_up"] is True and idle.to_dict()["operstate"] == "down"


def test_iff_up_clear_is_off(tmp_path):
    """IFF_UP (0x1) clear is the one state that reads as off: 0x1002 is what
    0x1003 becomes after `ip link set down`. Synthetic - taking the real card
    down needs root."""
    from glimta.core.scanner.real import RealScanner

    sysfs = _sysfs(tmp_path, {"wlx025a563e91c4": "down", "wlp2s0": "up"},
                   flags={"wlx025a563e91c4": "0x1002", "wlp2s0": "0x1003"})
    scanner = RealScanner(runner=FakeIw(REAL_IDLE_DEV.read_text(encoding="utf-8")),
                          exists=lambda _p: True, sysfs_net=sysfs)
    assert scanner.admin_up("wlx025a563e91c4") is False
    assert scanner.admin_up("wlp2s0") is True
    assert {i.name: i.admin_up for i in scanner.interfaces()} == {
        "wlx025a563e91c4": False, "wlp2s0": True}


def test_unreadable_flags_are_unknown_not_off(tmp_path):
    """No directory, no file, an empty file, text that is not a number: all
    None - a normal card on the page, as for an unreadable operstate."""
    from glimta.core.scanner.real import RealScanner

    sysfs = _sysfs(tmp_path, {"wlx025a563e91c4": "down", "wlan8": "down", "wlan9": "down"},
                   flags={"wlan8": "", "wlan9": "up"})
    scanner = RealScanner(runner=FakeIw(REAL_TWO.read_text(encoding="utf-8")),
                          exists=lambda _p: True, sysfs_net=sysfs)
    assert scanner.admin_up("wlp7s0") is None            # no directory
    assert scanner.admin_up("wlx025a563e91c4") is None   # no file
    assert scanner.admin_up("wlan8") is None             # empty file
    assert scanner.admin_up("wlan9") is None             # not hex


def test_the_mock_says_nothing_about_admin_up():
    """A recording has no flags; the mock answers None for every card."""
    from glimta.core.scanner.mock import MockScanner

    scanner = MockScanner(dev_fixture=REAL_IDLE_DEV)
    assert {i.admin_up for i in scanner.interfaces()} == {None}


def test_the_link_poll_carries_the_whole_interface_list():
    """`interfaces.all` on /api/link is entry for entry what
    /api/interfaces returns, so the page's "Scan on:" menu can follow a card
    plugged in or pulled out from the poll it already runs - no reload, no
    second poll. `connected` stays the names of the associated candidates."""
    client, _ = client_for(REAL_TWO, link_text=LINK_TEXT)
    with client as c:
        link = c.get("/api/link").json()["interfaces"]
        listed = c.get("/api/interfaces").json()["interfaces"]

    assert link["all"] == listed
    assert [i["name"] for i in link["all"]] == ["wlx025a563e91c4", "wlp7s0"]
    # the same fields the picker is drawn from, bands included
    assert set(link["all"][0]) >= {"name", "type", "ssid", "bands"}
    assert link["connected"] == ["wlp7s0"]


def test_the_note_follows_the_scan_that_actually_ran():
    """Before any scan there is nothing to compare against; after one, the note
    describes what is on screen rather than what is merely selected."""
    client, _ = client_for(REAL_TWO, link_text=LINK_TEXT, scan_via="pkexec", **kernel_has(entry(1)))
    with client as c:
        assert c.get("/api/link").json()["interfaces"]["differ"] is False
        c.get("/api/scan", params={"interface": "wlx025a563e91c4"})
        assert c.get("/api/link").json()["interfaces"]["differ"] is True


def test_the_panel_can_be_pointed_at_one_of_two_connections_per_request():
    """The page's own interface menu. /api/link?interface=X picks which
    connection the panel follows without --link-interface at startup: once it
    is honoured the choice is as explicit as a startup flag (no longer
    "ambiguous"), and every candidate stays listed so the menu keeps being
    offered. The server holds nothing - the page repeats the pick each poll."""
    client, _ = client_for(BOTH_CONNECTED, link_text=LINK_TEXT)
    with client as c:
        auto = c.get("/api/link").json()["interfaces"]
        picked = c.get("/api/link", params={"interface": "wlp7s0"}).json()["interfaces"]
        again = c.get("/api/link").json()["interfaces"]

    assert auto["choice"] == "ambiguous" and auto["link"] is None
    assert picked["choice"] == "explicit"
    assert picked["link"] == "wlp7s0"
    assert set(picked["connected"]) == {"wlp7s0", "wlx025a563e91c4"}
    # nothing stuck server-side: the next plain poll is ambiguous again
    assert again["choice"] == "ambiguous"


@pytest.mark.parametrize("phy_available", [True, False])
def test_every_listed_interface_carries_a_bands_field(phy_available):
    """The picker reads `bands`, so the field has to be THERE - null when it
    could not be derived, never absent.

    Checked through the real scanner rather than the mock, since that is the
    path the browser exercises, and with `iw phy` both working and failing:
    a card with no band data still gets the key.
    """
    from fastapi.testclient import TestClient
    from glimta.core.scanner.real import RealScanner
    from glimta.web.app import create_app

    phy_text = fixture("intel-ax56-iw-phy.txt").read_text(encoding="utf-8")

    class Iw(FakeIw):
        def __call__(self, argv, timeout=None):
            if argv[1:] == ["phy"]:
                return (0, phy_text, "") if phy_available else (1, "", "no such command")
            return super().__call__(argv, timeout)

    runner = Iw(REAL_TWO.read_text(encoding="utf-8"))
    with TestClient(create_app(RealScanner(runner=runner, exists=lambda _p: True, sysfs_net=NO_SYSFS))) as client:
        listed = client.get("/api/interfaces").json()["interfaces"]

    assert listed and all("bands" in i for i in listed)
    by_name = {i["name"]: i for i in listed}
    if phy_available:
        # phy#0 is in the recording; phy#1 is not - the numbering shifted.
        assert by_name["wlp7s0"]["bands"] == ["2.4"]
        assert by_name["wlx025a563e91c4"]["bands"] is None
    else:
        assert all(i["bands"] is None for i in listed)


def test_the_picker_can_tell_which_interface_is_connected():
    """The dropdown marks the connected one, so it needs the ssid."""
    client, _ = client_for(REAL_TWO)
    with client as c:
        listed = c.get("/api/interfaces").json()["interfaces"]
    by_name = {i["name"]: i for i in listed}
    assert by_name["wlp7s0"]["ssid"] == "bvj"
    assert by_name["wlx025a563e91c4"]["ssid"] is None
