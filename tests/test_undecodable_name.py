"""ssid_hex: a network name that is not valid UTF-8.

In memory and on the page it is the escaped text a scan has always shown; a
written record has null for the name and the octets in ssid_hex; reading the
record gives the same text back. No payload, no anonymised file and no CSV
has the octets."""

from __future__ import annotations

import json
from datetime import timezone
from pathlib import Path

import pytest

from glimta.core.anonymise import anonymise
from glimta.core.export import CSV_COLUMNS, scan_to_csv
from glimta.core.hedy_payload import build_scan_payload, build_session_payload, build_snapshot_payload
from glimta.core.models.network import ScanResult, as_printed
from glimta.core.scan_schema import InvalidScanRecord, read_record, validate
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.heard import network_of_heard
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app, scan_payload
from fastapi.testclient import TestClient
from scanner_seam import bssid, element, entry

NAME = b"caf\xe9"
VECTORS = json.loads((Path(__file__).parent / "vectors" / "ie-parser-vectors-v2.json").read_bytes())["vectors"]


def scan(name: bytes = NAME) -> ScanResult:
    return ScanResult(networks=networks_of([entry(1, name), entry(2, b"example")]), interface="wlan0",
                      source="iw:wlan0", scanned_at="2026-01-01T10:00:00+00:00")


def record(**network) -> dict:
    return {**scan().to_record(), "networks": [{"bssid": bssid(1), **network}]}


def name_of(**network) -> tuple:
    read = read_record(record(**network)).result.networks[0]
    return read.ssid, read.ssid_hex, read.hidden


# --- what a scan shows and what it writes ----------------------------------------------


def test_the_page_has_the_text_and_the_record_the_octets():
    shown, written = scan().networks[0].to_dict(), scan().networks[0].to_record()
    assert (shown["ssid"], shown["hidden"]) == (r"caf\xe9", False) and "ssid_hex" not in shown
    assert (written["ssid"], written["ssid_hex"], written["hidden"]) == (None, NAME.hex(), False)
    rest = {key: value for key, value in written.items() if key not in ("ssid", "ssid_hex")}
    assert rest == {key: value for key, value in shown.items() if key != "ssid"}
    assert "ssid_hex" not in scan_payload(scan())["networks"][0]


@pytest.mark.parametrize("name", [b"example", "\u00c7ay".encode(), b"", bytes(4), b"a" * 33])
def test_any_other_name_is_written_as_the_page_has_it(name):
    network = scan(name).networks[0]
    assert network.to_record() == network.to_dict()


def test_every_name_of_the_vectors_reads_back_as_the_scan_shows_it():
    networks = [network_of_heard(bssid=bssid(1), freq_mhz=v["freq_mhz"], capability=v["capability"],
                                 elements=bytes.fromhex(v["ies"])) for v in VECTORS]
    result = ScanResult(networks=networks, source="iw:wlan0")
    read = read_record(json.loads(json.dumps(result.to_record()))).result
    assert [(n.ssid, n.ssid_hex) for n in read.networks] == [(n.ssid, n.ssid_hex) for n in networks]
    assert sum(n.ssid_hex is not None for n in networks) == sum(v["expect"]["ssid_hex"] is not None for v in VECTORS) > 0


@pytest.mark.parametrize("name", [NAME, b"\xff", b" \xff\\ ", b"\x00\xff", b"\xff" * 32, b"\xed\xa0\x80"])
def test_the_round_trip_keeps_the_text_and_the_octets(name):
    once = read_record(json.loads(json.dumps(scan(name).to_record()))).result
    assert once == scan(name)
    assert once.networks[0].ssid == as_printed(name)
    assert once.to_record() == scan(name).to_record()


# --- a file -----------------------------------------------------------------------------


def test_the_octets_of_a_file_are_the_name():
    assert name_of(ssid=None, ssid_hex=NAME.hex(), hidden=False) == (r"caf\xe9", NAME.hex(), False)
    assert name_of(ssid_hex=NAME.hex()) == (r"caf\xe9", NAME.hex(), False)


@pytest.mark.parametrize("value", [
    "", "zz", "636166e", "636166E9", "63 61 66 e9", "0x636166e9", "636166e9\n", "ff" * 33,
    b"example".hex(), "00", None, 7, True, [NAME.hex()], {}])
def test_octets_that_are_no_such_name_are_no_name(value):
    """Not hexadecimal, too long, in upper case, or valid UTF-8, which belongs
    in ssid: the name is unknown, not hidden, and the file opens."""
    assert name_of(ssid=None, ssid_hex=value, hidden=False) == (None, None, False)
    assert name_of(ssid="example", ssid_hex=value) == ("example", None, False)


def test_of_two_names_neither_is_believed():
    assert name_of(ssid="example", ssid_hex=NAME.hex(), hidden=False) == (None, None, False)


def test_a_hidden_network_has_no_octets():
    assert name_of(ssid=None, ssid_hex=NAME.hex(), hidden=True) == (None, None, True)


def test_the_strict_check_takes_a_text_only():
    validate(record(ssid=None, ssid_hex=NAME.hex()))
    with pytest.raises(InvalidScanRecord):
        validate(record(ssid=None, ssid_hex=7))


# --- where the octets do not go -----------------------------------------------------------


@pytest.mark.parametrize("build", [
    lambda s: build_scan_payload(s[0].networks, source=s[0].source)[0],
    lambda s: build_session_payload(s, tz=timezone.utc)[0],
    lambda s: build_snapshot_payload(s, "s", tz=timezone.utc)[0],
    lambda s: anonymise(s[0].networks, source=s[0].source)[0],
], ids=["scan", "session", "snapshot", "anonymised file"])
@pytest.mark.parametrize("read", [False, True], ids=["live", "from a file"])
def test_no_payload_has_the_name_in_any_form(build, read):
    scans = [scan(), scan()]
    scans[1].scanned_at = "2026-01-01T10:01:00+00:00"
    if read:
        scans = [read_record(one.to_record()).result for one in scans]
    text = json.dumps(build(scans))
    assert "network_1" in text
    assert not any(form in text for form in (NAME.hex(), "caf", "ssid_hex"))


def test_the_csv_has_the_text_it_always_had():
    assert "ssid_hex" not in CSV_COLUMNS
    text = scan_to_csv(scan().to_dict())
    assert r"caf\xe9" in text and NAME.hex() not in text


def test_the_two_downloads():
    app = create_app(MockScanner())
    app.state.service.last_result = scan()
    client = TestClient(app, base_url="http://127.0.0.1")
    first = client.get("/api/export.json").json()["networks"][0]
    assert (first["ssid"], first["ssid_hex"]) == (None, NAME.hex())
    assert r"caf\xe9" in client.get("/api/export.csv").text


def test_the_text_scanner_knows_no_octets():
    """It has the text iw printed and keeps it, as a name."""
    from glimta.core.scanner.iw_parser import parse_scan
    (network,) = parse_scan(f"BSS {bssid(1)}(on wlan0)\n\tSSID: caf\\xe9\n")
    assert (network.ssid, network.ssid_hex, network.to_record()["ssid"]) == (r"caf\xe9", None, r"caf\xe9")
