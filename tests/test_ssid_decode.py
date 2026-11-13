"""Network names as iw prints them: every byte outside printable ASCII, a
backslash and a space at either end come out as ``\\xNN``. The decoder gives
the name back when the bytes are valid UTF-8 and safe to print, and keeps
iw's escaped text otherwise. Every name here is made up."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from glimta.core.export import scan_to_csv
from glimta.core.rules.subject import find_subject
from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.iw_parser import parse_scan
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.ssid import decode_ssid, parse_ssid, ssid_bytes

# Addresses the other tests already use; both are made up.
AP_1, AP_2 = "04:d9:f5:83:7a:50", "a4:2b:b0:1c:93:23"

ESCAPED, DECODED = r"Hemman\xc3\xa4tet", "Hemmanätet"
CEDILLA_ESCAPED, CEDILLA = r"\xc3\x87ay", "Çay"
ESC_NAME = r"\x1bEvil"  # an ESC byte: must never reach a terminal as a byte


def _scan(*entries: tuple[str, str]) -> str:
    return "".join(f"BSS {bssid}(on wlp2s0)\n\tfreq: 2437\n\tsignal: -50.00 dBm\n\tSSID: {ssid}\n"
                   for bssid, ssid in entries)


def _link(bssid: str, ssid: str) -> str:
    return f"Connected to {bssid} (on wlp2s0)\n\tSSID: {ssid}\n\tfreq: 2437\n\tsignal: -50 dBm\n"


# --- the decoder -------------------------------------------------------------


@pytest.mark.parametrize("text, name", [
    ("Cafe", "Cafe"),
    (CEDILLA_ESCAPED, CEDILLA),
    (ESCAPED, DECODED),
    (r"\xf0\x9f\x8d\x95 pizza", "\U0001f355 pizza"),  # a four-byte sequence
    (r"\x20Cafe\x20", " Cafe "),  # iw escapes a space at either end only
    ("My Cafe", "My Cafe"),  # an inner space is printed as it is
    (r"a\x5cb", "a\\b"),  # a backslash is always escaped
    (r"\xc3\xa4" * 16, "ä" * 16),  # the 32-byte maximum, as 16 two-byte letters
])
def test_valid_printable_names_are_decoded(text, name):
    assert parse_ssid(text) == (name, False)
    assert decode_ssid(text) == name


@pytest.mark.parametrize("text", [
    r"a\x0ab",  # a line feed
    r"a\x09b",  # a tab
    ESC_NAME,  # ESC would start a terminal escape sequence
    r"ab\xe2\x80\xaecd",  # U+202E, right-to-left override: the name would display reversed
    r"\x48\xe4\x6d",  # not UTF-8 (a lone 0xe4): no other encoding is guessed
])
def test_control_characters_and_invalid_utf8_keep_the_escaped_text(text):
    assert parse_ssid(text) == (text, False)
    assert decode_ssid(text) == text


@pytest.mark.parametrize("text", ["", r"\x00\x00", r"\x00" * 32])
def test_an_empty_or_all_nul_name_is_hidden(text):
    assert parse_ssid(text) == (None, True)


def test_the_bytes_behind_the_text():
    assert ssid_bytes(r"\xc3\x87ay") == b"\xc3\x87ay"
    assert ssid_bytes(r"\xC3\x87ay") == b"\xc3\x87ay"  # upper-case hex digits are the same byte
    assert ssid_bytes("Āx") is None  # not a byte: not iw's text, left alone
    assert decode_ssid("Āx") == "Āx"


def test_a_name_that_is_literally_an_escape_sequence_stays_itself():
    """Bytes 5c 78 30 30 are the four characters backslash, x, 0, 0: iw prints
    the backslash escaped, and the decoded name is those four characters -
    a visible network, not a hidden one."""
    assert parse_ssid(r"\x5cx00") == ("\\x00", False)


# --- an element too long to be a name -----------------------------------------


def _overlong(n: int, groups: int | None = None, byte: str = "41") -> str:
    """iw's text for an SSID element of n octets: "<invalid: n bytes: 41 41 ...>"."""
    return f"<invalid: {n} bytes:" + f" {byte}" * (n if groups is None else groups) + ">"


@pytest.mark.parametrize("n", [33, 40])
def test_an_overlong_element_is_no_name_and_not_hidden(n):
    assert parse_ssid(_overlong(n)) == (None, False)


@pytest.mark.parametrize("text", [
    "<invalid: 3 bytes: 41 42 43>",  # fewer than 33: not iw's over-long shape
    _overlong(33, groups=32),  # the count of hex groups differs from N
    _overlong(33, groups=34),
    _overlong(33, byte="4A"),  # iw prints lower-case hex digits
])
def test_text_that_is_not_the_exact_overlong_shape_stays_as_today(text):
    assert parse_ssid(text) == (decode_ssid(text), False) == (text, False)


# --- the readers agree ---------------------------------------------------------


def test_scan_link_and_dev_give_the_same_name_and_the_connected_network_is_found():
    networks = parse_scan(_scan((AP_1, ESCAPED), (AP_2, ESCAPED), ("02:00:00:00:00:03", "Other")))
    link = parse_link(_link(AP_1, ESCAPED))
    assert [n.ssid for n in networks] == [DECODED, DECODED, "Other"]
    assert link.ssid == DECODED and link.hidden is False
    subject = find_subject(networks, link, None)
    assert subject.own_ssid == DECODED
    assert sorted(n.bssid for n in subject.own) == sorted([AP_1, AP_2])
    dev = parse_iw_dev(f"phy#0\n\tInterface wlp2s0\n\t\tifindex 3\n\t\ttype managed\n\t\tssid {ESCAPED}\n")
    assert dev[0].ssid == DECODED and dev[0].connected is True


def test_a_hidden_network_in_a_scan_is_still_hidden():
    networks = parse_scan(_scan((AP_1, r"\x00\x00\x00"), (AP_2, "")))
    assert [(n.ssid, n.hidden) for n in networks] == [(None, True), (None, True)]


def test_a_scan_with_an_overlong_element_stores_no_name_for_that_bss(tmp_path, capsys):
    from glimta import cli

    long_ap, named_ap = "02:00:00:00:00:01", "02:00:00:00:00:02"
    fixture = tmp_path / "scan.txt"
    fixture.write_text(_scan((long_ap, _overlong(33)), (named_ap, "Lanterna")), encoding="utf-8")
    networks = parse_scan(fixture.read_text(encoding="utf-8"))
    assert [(n.bssid, n.ssid, n.hidden) for n in networks] == [
        (long_ap, None, False), (named_ap, "Lanterna", False)]
    assert cli.main(["--mock", "--fixture", str(fixture), "--json"]) == 0
    out = capsys.readouterr().out
    by_bssid = {n["bssid"]: n for n in json.loads(out)["networks"]}
    assert (by_bssid[long_ap]["ssid"], by_bssid[long_ap]["hidden"]) == (None, False)
    assert "<invalid" not in out
    assert "<invalid" not in scan_to_csv(json.loads(out))


# --- the outputs ------------------------------------------------------------


def test_glimta_scan_prints_the_decoded_name_and_keeps_the_esc_name_escaped(tmp_path, capsys):
    from glimta import cli

    fixture = tmp_path / "scan.txt"
    fixture.write_text(_scan((AP_1, CEDILLA_ESCAPED), (AP_2, ESC_NAME)), encoding="utf-8")
    assert cli.main(["--mock", "--fixture", str(fixture)]) == 0
    out = capsys.readouterr().out
    assert CEDILLA in out and CEDILLA_ESCAPED not in out
    assert ESC_NAME in out and "\x1b" not in out


def test_glimta_scan_json_carries_the_decoded_name(tmp_path, capsys):
    from glimta import cli

    fixture = tmp_path / "scan.txt"
    fixture.write_text(_scan((AP_1, CEDILLA_ESCAPED)), encoding="utf-8")
    assert cli.main(["--mock", "--fixture", str(fixture), "--json"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["networks"][0]["ssid"] == CEDILLA
    assert CEDILLA in out  # written as the letter, not as a \\u escape


def test_csv_round_trips_the_decoded_name_as_utf8():
    text = scan_to_csv({"networks": [{"bssid": AP_1, "ssid": DECODED, "hidden": False}]})
    assert not text.startswith("﻿")
    encoded = text.encode("utf-8")
    rows = list(csv.reader(io.StringIO(encoded.decode("utf-8"))))
    assert rows[1][rows[0].index("ssid")] == DECODED
