"""A control or steering character in `iw` text, written raw instead of the
way iw escapes it: the name reads the same either way, and the only line end
is "\\n". Names are made up; the addresses are made up and locally
administered, built from parts."""

from __future__ import annotations

import sys
import unicodedata

import pytest

from glimta.cli import render_table
from glimta.core.export import scan_to_csv, scan_to_json
from glimta.core.models import ScanResult
from glimta.core.scanner import helper, real
from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.iw_parser import interface_in_scan, parse_scan
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.ssid import escaped
from glimta.web.app import scan_payload


def address(last: int) -> str:
    return ":".join(["02", "00", "5e", "00", "53", f"{last:02x}"])


BEFORE, OWN, AFTER, ADDED = (address(n) for n in (1, 2, 3, 4))

CONTROLS = [chr(c) for c in (*range(0x01, 0x0A), *range(0x0B, 0x20), 0x7F, *range(0x80, 0xA0))]
STEERING = [chr(c) for c in (0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x2028, 0x2029)]
#: str.splitlines() ends a line at each of these; iw ends one at "\n" only.
NOT_LINE_ENDS = ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " "]


def code_point(ch: str) -> str:
    return f"U+{ord(ch):04X}"


def as_iw_prints(name: str) -> str:
    """The name's bytes as iw writes them; written here on its own, so that
    the module under test is not its own measure."""
    raw = name.encode("utf-8")
    ends = (0, len(raw) - 1)
    return "".join(chr(b) if 0x21 <= b <= 0x7E and b != 0x5C or b == 0x20 and at not in ends else f"\\x{b:02x}"
                   for at, b in enumerate(raw))


def block(bssid: str, name: str, device: str = "Example") -> str:
    return (f"BSS {bssid}(on wlan0)\n\tfreq: 5180.0\n\tcapability: ESS (0x0001)\n\tsignal: -50.00 dBm\n"
            f"\tSSID: {name}\n\tWPS:\t * Version: 1.0\n\t\t * Device name: {device}\n\t\t * Config methods: Label\n")


def outputs(name_text: str) -> dict:
    """Everything that shows or stores the name of a scan with that SSID line."""
    networks = parse_scan(block(OWN, name_text))
    assert [n.bssid for n in networks] == [OWN]
    result = ScanResult(networks=networks, interface="wlan0", source="iw:wlan0", scanned_at="2026-01-01T10:00:00+00:00")
    link = parse_link(f"Connected to {OWN} (on wlan0)\n\tSSID: {name_text}\n\tfreq: 5180\n")
    card = parse_iw_dev(f"phy#0\n\tInterface wlan0\n\t\ttype managed\n\t\tssid {name_text}\n")[0]
    return {"ssid": networks[0].ssid, "hidden": networks[0].hidden, "link": link.ssid, "card": card.ssid,
            "table": render_table(networks), "page": scan_payload(result),
            "json": scan_to_json(result.to_dict()), "csv": scan_to_csv(result.to_dict())}


@pytest.mark.parametrize("ch", CONTROLS + STEERING, ids=code_point)
def test_a_raw_character_gives_what_its_escaped_form_gives(ch):
    name = f"A{ch}B"
    raw, printed = outputs(name), outputs(as_iw_prints(name))
    assert raw == printed
    assert raw["ssid"] == as_iw_prints(name)  # kept as iw's text, not decoded
    for where in ("ssid", "link", "card", "table", "json", "csv"):
        assert ch not in raw[where].replace("\r\n", "\n")  # the CSV's own line end


@pytest.mark.parametrize("name", [
    "\x1b[31mB", "å\x1b", " A\x1b ", "A\\B\x1b", "‮\U0001f355", "\x7f", "AÃ©B",
])
def test_the_rest_of_such_a_name_is_the_same_too(name):
    assert outputs(name) == outputs(as_iw_prints(name))


@pytest.mark.parametrize("name", [
    "Orchard", "My Orchard", "Çay", "Hemmanätet", "\U0001f355 pizza", "שלום", "a‍b",
    "网络", "A\\B", " A ",
])
def test_a_well_formed_name_is_shown_as_it_is(name):
    assert outputs(name)["ssid"] == name == outputs(as_iw_prints(name))["ssid"]
    assert escaped(as_iw_prints(name)) == as_iw_prints(name)


def test_nul_bytes_written_raw_are_a_hidden_network_too():
    assert (outputs("\x00\x00")["ssid"], outputs("\x00\x00")["hidden"]) == (None, True)


@pytest.mark.parametrize("ch", ["\x1b", "\x85", "‮", " "], ids=code_point)
def test_a_suite_name_carries_no_raw_character_either(ch):
    text = block(OWN, "Orchard") + (f"\tRSN:\t * Version: 1\n\t\t * Group cipher: X{ch}Y\n"
                                    f"\t\t * Pairwise ciphers: X{ch}Y\n\t\t * Authentication suites: PSK X{ch}Y\n")
    network = parse_scan(text)[0]
    kept = as_iw_prints(f"X{ch}Y")
    assert (network.group_cipher, network.pairwise_ciphers, network.akm_suites) == (kept, [kept], ["PSK", kept])
    shown = scan_to_json(ScanResult(networks=[network]).to_dict())
    assert not [c for c in shown if c != "\n" and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")]


# --- line ends ---------------------------------------------------------------


def scan_with_device_name(device: str) -> str:
    return block(BEFORE, "Orchard") + block(OWN, "Lantern", device) + block(AFTER, "Harbour")


def record(end: str) -> str:
    return end.join(["x", f"BSS {ADDED}(on wlan1)", "\tfreq: 5955", "\tsignal: -20.00 dBm", "\tSSID: Other"])


@pytest.mark.parametrize("ch", NOT_LINE_ENDS, ids=code_point)
def test_what_is_not_a_line_end_starts_no_line(ch):
    text = scan_with_device_name(record(ch))
    assert parse_scan(text) == parse_scan(scan_with_device_name("Example"))
    assert interface_in_scan(text) == "wlan0"


def test_a_line_feed_ends_a_line_wherever_it_stands():
    """The present behaviour, stated and not called right: the text alone
    cannot say who wrote a line end."""
    assert [n.bssid for n in parse_scan(scan_with_device_name(record("\n")))] == [BEFORE, OWN, ADDED, AFTER]


# --- the command's output ----------------------------------------------------

_PRINTS = ("import sys; sys.stdout.buffer.write(b'a\\rb\\r\\nc\\xff\\n'); sys.stderr.buffer.write(b'd\\re\\r\\nf\\xff\\n')")


def test_a_scan_keeps_its_carriage_returns_and_no_other_command_does():
    argv = [sys.executable, "-c", _PRINTS]
    kept = (0, "a\rb\r\nc\\xff\n", "d\ne\nf\\xff\n")
    translated = (0, "a\nb\nc\\xff\n", "d\ne\nf\\xff\n")
    assert real._run_scan_command(argv, timeout=30) == kept
    assert real._run_command(argv, timeout=30) == translated
    assert helper._run(argv, 30, keep_cr=True) == kept
    assert helper._run(argv, 30) == translated


@pytest.mark.parametrize("via", ["direct", "sudo", "pkexec"])
def test_only_the_scan_is_read_with_its_carriage_returns(monkeypatch, via):
    asked = []

    def run(argv, timeout=None, *, keep_cr=False):
        asked.append((argv[-1], keep_cr))
        return 0, "", ""

    monkeypatch.setattr(real, "_run_command", run)
    scanner = real.RealScanner(iw_path="iw", scan_via=via, exists=lambda path: True, helper_path="helper")
    scanner.raw_scan("wlan0")
    scanner.raw_link("wlan0")
    scanner.raw_phy()
    assert asked == [("scan" if via == "direct" else "wlan0", True), ("link", False), ("phy", False)]


def test_the_helper_reads_only_its_scan_that_way(monkeypatch, capsys):
    asked = []

    def run(argv, timeout, *, keep_cr=False):
        asked.append((argv[-1], keep_cr))
        return 0, "phy#0\n\tInterface wlan0\n\t\ttype managed\n" if argv[-1] == "dev" else "a\rb\n", ""

    monkeypatch.setattr(helper, "_run", run)
    assert helper.main(["wlan0"], iw_path="iw") == 0
    assert asked == [("dev", False), ("scan", True)]
    assert capsys.readouterr().out == "a\rb\n"
