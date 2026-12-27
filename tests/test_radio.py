"""A radio switched off, told apart from a card that is down.

Both make iw say "Network is down (-100)". The kernel's rfkill state for the
card - read from sysfs, no root - is what says which. Every test here reads a
sysfs tree built in tmp_path, never this machine's."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta import i18n, messages
from glimta.core.scanner import errors
from glimta.core.scanner.radio import radio_state
from glimta.core.scanner.real import SCAN_VIA_DIRECT, RealScanner
from glimta.web.app import create_app

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
DOWN = "command failed: Network is down (-100)"
SOFT_TEXT = "WiFi is turned off for this card. Turn it on and try again."
HARD_TEXT = "WiFi is switched off with a hardware switch or key on this computer."


def sysfs(tmp_path: Path, cards: dict) -> Path:
    """A /sys tree: cards = {interface: (phyN, {rfkillM: (soft, hard)})}.
    A value of None for a flag leaves that file out."""
    root = tmp_path / "sys"
    for interface, (phy, switches) in cards.items():
        net = root / "class" / "net" / interface
        net.mkdir(parents=True)
        device = root / "devices" / phy
        device.mkdir(parents=True, exist_ok=True)
        (net / "phy80211").symlink_to(device)
        phy_dir = root / "class" / "ieee80211" / phy
        phy_dir.mkdir(parents=True, exist_ok=True)
        for name, (soft, hard) in switches.items():
            (phy_dir / name).mkdir()
            state = root / "class" / "rfkill" / name
            state.mkdir(parents=True)
            if soft is not None:
                (state / "soft").write_text(f"{soft}\n")
            if hard is not None:
                (state / "hard").write_text(f"{hard}\n")
    return root


@pytest.mark.parametrize("soft, hard, expected", [
    (0, 0, "on"),
    (1, 0, "off_soft"),
    (0, 1, "off_hard"),
    (1, 1, "off_hard"),  # a hardware switch wins
    (None, 0, "unknown"),
    (0, None, "unknown"),
    ("x", 0, "unknown"),
])
def test_radio_state_from_rfkill(tmp_path, soft, hard, expected):
    root = sysfs(tmp_path, {"wlan0": ("phy0", {"rfkill1": (soft, hard)})})
    assert radio_state("wlan0", root) == expected


def test_a_missing_link_or_switch_is_unknown(tmp_path):
    root = sysfs(tmp_path, {"wlan0": ("phy0", {})})
    assert radio_state("wlan0", root) == "unknown"     # a phy with no rfkill switch
    assert radio_state("wlan9", root) == "unknown"     # no such interface
    assert radio_state("wlan0", tmp_path / "nothing") == "unknown"
    (root / "class" / "net" / "wlan0" / "phy80211").unlink()
    assert radio_state("wlan0", root) == "unknown"     # no phy80211 link


def test_cards_are_read_separately(tmp_path):
    root = sysfs(tmp_path, {"wlan0": ("phy0", {"rfkill1": (1, 0)}),
                            "wlan1": ("phy1", {"rfkill2": (0, 0)})})
    assert radio_state("wlan0", root) == "off_soft"
    assert radio_state("wlan1", root) == "on"


class _DownIw:
    """iw that lists the dev fixture and answers every scan "Network is down"."""

    def __init__(self) -> None:
        self.dev = (FIXTURES / "intel-ax56-iw-dev.txt").read_text(encoding="utf-8")

    def __call__(self, argv, timeout=None):
        if argv[1:] == ["dev"]:
            return 0, self.dev, ""
        if "scan" in argv:
            return 240, "", DOWN
        return 1, "", "unexpected command"


def scanner(root) -> RealScanner:
    return RealScanner(runner=_DownIw(), scan_via=SCAN_VIA_DIRECT, exists=lambda _p: True,
                       sysfs_net="/nonexistent/glimta-sysfs", sysfs_root=str(root))


def scan_error(root, interface="wlp7s0") -> errors.ScannerError:
    with pytest.raises(errors.ScannerError) as caught:
        scanner(root).raw_scan(interface)
    return caught.value


@pytest.mark.parametrize("language, text", [
    ("en", SOFT_TEXT),
    ("de", "WiFi ist für diese Karte ausgeschaltet. Schalten Sie es ein und versuchen Sie es erneut."),
    ("sv", "WiFi är avstängt för det här kortet. Slå på det och försök igen."),
    ("tr", "Bu kart için WiFi kapalı. Açıp yeniden deneyin."),
])
def test_the_sentence_speaks_of_the_card_not_of_the_computer(language, text):
    """With two cards, one may be off and the other on."""
    assert i18n.load(language)["error.scan_radio_off_soft"] == text


@pytest.mark.parametrize("soft, hard, switch, text", [(1, 0, "soft", SOFT_TEXT), (0, 1, "hard", HARD_TEXT)])
def test_network_is_down_with_the_radio_off_is_radio_off_on_every_surface(tmp_path, soft, hard, switch, text):
    root = sysfs(tmp_path, {"wlp7s0": ("phy0", {"rfkill1": (soft, hard)})})
    error = scan_error(root)
    assert type(error) is errors.ScanRadioOff and error.switch == switch
    assert isinstance(error, errors.ScanInterfaceDown) and error.exit_code == 3
    assert error.interface == "wlp7s0" and error.detail == DOWN
    # web, panel, CLI
    assert messages.describe_for_web(error) == text
    assert messages.describe_for_panel(error, transient=False) == text
    cli = messages.describe(error)
    assert cli.endswith("\n" + text) and DOWN in cli  # iw's words first, as for a busy radio
    assert messages.diagnostic_for_web(error) is not None


def test_network_is_down_with_the_radio_on_stays_interface_down(tmp_path):
    root = sysfs(tmp_path, {"wlp7s0": ("phy0", {"rfkill1": (0, 0)})})
    error = scan_error(root)
    assert type(error) is errors.ScanInterfaceDown
    old = "wlp7s0 is down. Pick another card, or bring the adapter up and try again."
    assert messages.describe_for_web(error) == old
    assert messages.describe_for_panel(error, transient=False) == old


def test_an_unreadable_radio_state_stays_interface_down(tmp_path):
    error = scan_error(tmp_path / "no-sysfs-here")
    assert type(error) is errors.ScanInterfaceDown


@pytest.mark.linux_only(reason="rfkill: the iw scanner reads the radio switch under /sys")
def test_without_a_sysfs_root_no_radio_is_read():
    """A scanner whose operstate was moved off /sys and that names no root
    reads no rfkill at all - never this machine's."""
    plain = RealScanner(runner=_DownIw(), sysfs_net="/nonexistent/glimta-sysfs")
    assert plain.sysfs_root is None and plain.radio_state("wlp7s0") == "unknown"
    assert RealScanner().sysfs_root == "/sys"


def test_the_scan_route_shows_the_radio_sentence(tmp_path):
    root = sysfs(tmp_path, {"wlp7s0": ("phy0", {"rfkill1": (1, 0)})})
    client = TestClient(create_app(scanner(root), interface="wlp7s0"))
    response = client.get("/api/scan")
    assert response.status_code == 503
    assert response.json()["error"] == SOFT_TEXT
    assert DOWN in response.json()["detail"]


def test_radio_off_is_not_transient_for_auto_scan():
    from glimta.web.app import _TRANSIENT_SCANNER_ERRORS

    assert not issubclass(errors.ScanRadioOff, _TRANSIENT_SCANNER_ERRORS)
