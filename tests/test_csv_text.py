"""Text cells of the CSV: text that starts with =, +, -, @, a tab or a line
break is written with an apostrophe in front, everything else as it is.

The tests go through each way a CSV leaves Glimta: scan_to_csv, the download
(/api/export.csv) and a CSV recording. Synthetic data only.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core import export, hedy_payload
from glimta.core.export import CSV_COLUMNS, scan_to_csv, scan_to_json, text_cell
from glimta.core.models import Network, ScanResult
from glimta.core.models.frequency import BANDS
from glimta.core.recording import write_manual_scan, write_scan
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

#: The characters the rule names, as the first one of a text.
FIRST = {"equals": "=", "plus": "+", "minus": "-", "at": "@", "tab": "\t", "cr": "\r", "lf": "\n"}


# --- the function ----------------------------------------------------------


@pytest.mark.parametrize("ch", FIRST.values(), ids=FIRST)
def test_text_with_the_character_first_gets_one_apostrophe(ch):
    assert text_cell(ch + "PROBE") == "'" + ch + "PROBE"
    assert text_cell(ch) == "'" + ch
    assert text_cell(ch + ch) == "'" + ch + ch


@pytest.mark.parametrize("ch", FIRST.values(), ids=FIRST)
def test_text_with_the_character_later_is_unchanged(ch):
    for text in ("PROBE" + ch, "PRO" + ch + "BE", " " + ch + "PROBE"):
        assert text_cell(text) == text


@pytest.mark.parametrize("text", ["", "PROBE", "'", "'PROBE", "'=PROBE", "7", "\\x09PROBE"])
def test_other_text_is_unchanged(text):
    assert text_cell(text) == text


# --- a whole scan, through each way a CSV leaves ---------------------------

IFACE = "wlan-test0"
SCANNED_AT = "2026-01-02T03:04:05+00:00"


def _mac(n: int) -> str:
    return ":".join(["02", "00", "00", "00", "00", f"{n:02x}"])


def _scan(networks: list[Network]) -> ScanResult:
    return ScanResult(networks=networks, interface=IFACE, source=f"iw:{IFACE}", scanned_at=SCANNED_AT,
                      source_platform="linux")


# Both scans are in the order the page sorts them (strongest first): the
# download serves the scan the page shows.

#: Names and makers, none of which the rule changes: a character it names
#: stands later in the text, or the text is empty or starts with an apostrophe.
PLAIN = _scan([
    Network(bssid=_mac(1), ssid="a=b-c@d", signal_dbm=3.0),
    Network(bssid=_mac(2), hidden=True, signal_dbm=-55.5),
    Network(bssid=_mac(3), ssid="synthetic, one", freq_mhz=2412, band="2.4", channel=1, channel_source="ds",
            width_mhz=20, center_freq_mhz=2412, center_source="primary", signal_dbm=-67.0, encrypted=True,
            security="WPA2", generation=4, generation_basis={"ie": "ht", "ignored": "vht-on-2.4"},
            associated=True, vendor="Synthetic + Sons", vendor_basis="oui", station_count=0,
            channel_utilisation=35),
    Network(bssid=_mac(4), ssid="'=PROBE", signal_dbm=-80),
    Network(bssid=_mac(5), ssid='say "=PROBE"'),
])

#: One name for each character the rule names, a name that looks like a number,
#: one that needs quoting as well, and two makers.
LEADING = _scan([
    *(Network(bssid=_mac(n), ssid=ch + "PROBE", signal_dbm=-60.0 - n)
      for n, ch in enumerate(FIRST.values(), 1)),
    Network(bssid=_mac(8), ssid="-67", signal_dbm=-68.0),
    Network(bssid=_mac(9), ssid='=PROBE,"1"', signal_dbm=-69.0),
    Network(bssid=_mac(10), ssid="PROBE", signal_dbm=-70.0, vendor="+PROBE", vendor_basis="oui"),
    Network(bssid=_mac(11), ssid="PROBE", signal_dbm=-71.0, vendor="@PROBE", vendor_basis="oui"),
])
#: The cells of LEADING the rule changes: (row in the file, column).
CHANGED = {(n, "ssid") for n in range(1, 10)} | {(10, "vendor"), (11, "vendor")}

_HEADER = ("ssid,hidden,bssid,band,channel,channel_source,freq_mhz,width_mhz,center_freq_mhz,center_freq2_mhz,"
           "center_source,signal_dbm,encrypted,security,generation,generation_ie,generation_ignored,associated,"
           "scanned_at,interface,source,vendor,vendor_basis,station_count,channel_utilisation\r\n")
_FROM = f"{SCANNED_AT},{IFACE},iw:{IFACE}"

#: The two scans as they were written before the rule, byte for byte.
PLAIN_BEFORE = _HEADER + (
    f"a=b-c@d,false,{_mac(1)},,,,,,,,,3,false,,,,,false,{_FROM},,unknown,,\r\n"
    f",true,{_mac(2)},,,,,,,,,-55.5,false,,,,,false,{_FROM},,unknown,,\r\n"
    f'"synthetic, one",false,{_mac(3)},2.4,1,ds,2412,20,2412,,primary,-67,true,WPA2,4,ht,vht-on-2.4,true,{_FROM},Synthetic + Sons,oui,0,35\r\n'
    f"'=PROBE,false,{_mac(4)},,,,,,,,,-80,false,,,,,false,{_FROM},,unknown,,\r\n"
    f'"say ""=PROBE""",false,{_mac(5)},,,,,,,,,,false,,,,,false,{_FROM},,unknown,,\r\n'
)
LEADING_BEFORE = _HEADER + (
    f"=PROBE,false,{_mac(1)},,,,,,,,,-61,false,,,,,false,{_FROM},,unknown,,\r\n"
    f"+PROBE,false,{_mac(2)},,,,,,,,,-62,false,,,,,false,{_FROM},,unknown,,\r\n"
    f"-PROBE,false,{_mac(3)},,,,,,,,,-63,false,,,,,false,{_FROM},,unknown,,\r\n"
    f"@PROBE,false,{_mac(4)},,,,,,,,,-64,false,,,,,false,{_FROM},,unknown,,\r\n"
    f"\tPROBE,false,{_mac(5)},,,,,,,,,-65,false,,,,,false,{_FROM},,unknown,,\r\n"
    f'"\rPROBE",false,{_mac(6)},,,,,,,,,-66,false,,,,,false,{_FROM},,unknown,,\r\n'
    f'"\nPROBE",false,{_mac(7)},,,,,,,,,-67,false,,,,,false,{_FROM},,unknown,,\r\n'
    f"-67,false,{_mac(8)},,,,,,,,,-68,false,,,,,false,{_FROM},,unknown,,\r\n"
    f'"=PROBE,""1""",false,{_mac(9)},,,,,,,,,-69,false,,,,,false,{_FROM},,unknown,,\r\n'
    f"PROBE,false,{_mac(10)},,,,,,,,,-70,false,,,,,false,{_FROM},+PROBE,oui,,\r\n"
    f"PROBE,false,{_mac(11)},,,,,,,,,-71,false,,,,,false,{_FROM},@PROBE,oui,,\r\n"
)


def _with_age_s(before: str) -> str:
    """The same file with the column added at the end since; neither scan has an age."""
    header, rows = before.split("\r\n", 1)
    return header + ",age_s\r\n" + rows.replace("\r\n", ",\r\n")


def _by_function(result: ScanResult, tmp_path, monkeypatch) -> bytes:
    return scan_to_csv(result.to_dict()).encode("utf-8")


def _by_download(result: ScanResult, tmp_path, monkeypatch) -> bytes:
    scanner = MockScanner()
    monkeypatch.setattr(scanner, "scan", lambda *args, **kwargs: replace(result))
    with TestClient(create_app(scanner)) as client:
        assert client.get("/api/scan").status_code == 200
        return client.get("/api/export.csv").content


def _by_session_recording(result: ScanResult, tmp_path, monkeypatch) -> bytes:
    [path] = write_scan(tmp_path, 1, result, ["csv"])
    return path.read_bytes()


def _by_manual_recording(result: ScanResult, tmp_path, monkeypatch) -> bytes:
    [path] = write_manual_scan(result, ["csv"], datetime(2026, 1, 2, 3, 4, 5), root=tmp_path)
    return path.read_bytes()


WAYS = pytest.mark.parametrize("written", [_by_function, _by_download, _by_session_recording, _by_manual_recording],
                               ids=["function", "download", "session", "manual"])


def _rows(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text, newline="")))


@WAYS
def test_a_scan_with_no_such_text_is_written_byte_for_byte_as_before(written, tmp_path, monkeypatch):
    assert written(PLAIN, tmp_path, monkeypatch) == _with_age_s(PLAIN_BEFORE).encode("utf-8")


@WAYS
def test_only_the_named_cells_differ_and_by_one_apostrophe(written, tmp_path, monkeypatch):
    before, after = _rows(_with_age_s(LEADING_BEFORE)), _rows(written(LEADING, tmp_path, monkeypatch).decode("utf-8"))
    assert [len(row) for row in after] == [len(row) for row in before] == [len(CSV_COLUMNS)] * 12
    differ = {(r, CSV_COLUMNS[c]) for r, row in enumerate(before) for c, cell in enumerate(row)
              if after[r][c] != cell}
    assert differ == CHANGED
    for r, column in CHANGED:
        c = CSV_COLUMNS.index(column)
        assert after[r][c] == "'" + before[r][c]


@pytest.mark.parametrize(("result", "digest"), [
    (PLAIN, ("5f1394c574990716", "94fd2bb7c1203962", "32008b5648bdb248", "1934dadb65b0e710")),
    (LEADING, ("db71441d792ffdb8", "42e1f769105a01b6", "b5006abc59d1cd61", "abc68e8049be17a2")),
], ids=["plain", "leading"])
def test_the_json_export_is_byte_for_byte_as_before(result, digest):
    data = scan_to_json(result.to_dict()).encode("utf-8")
    assert hashlib.sha256(data).hexdigest() == "".join(digest)


# --- numbers, and the product's own codes ----------------------------------

NUMBER_COLUMNS = ("channel", "freq_mhz", "width_mhz", "center_freq_mhz", "center_freq2_mhz", "signal_dbm",
                  "generation", "station_count", "channel_utilisation")


@pytest.mark.parametrize("column", NUMBER_COLUMNS)
@pytest.mark.parametrize(("number", "cell"), [(-67, "-67"), (-67.0, "-67"), (-55.5, "-55.5"), (0, "0"), (36, "36")])
def test_a_number_is_written_as_a_number(column, number, cell):
    text = scan_to_csv({"networks": [{column: number}]})
    assert _rows(text)[1][CSV_COLUMNS.index(column)] == cell


def test_no_code_of_a_closed_set_is_changed():
    """These columns hold codes from sets in Glimta's own source. None starts
    with a character the rule names, so the rule leaves the columns as they are."""
    codes = {*BANDS, *hedy_payload.CHANNEL_SOURCES, *hedy_payload.CENTER_SOURCES, *hedy_payload.SECURITY_LABELS,
             *hedy_payload.GENERATION_IES, *hedy_payload.GENERATION_IGNORED, *hedy_payload.VENDOR_BASES}
    assert len(codes) > 20
    assert {code for code in codes if text_cell(code) != code} == set()


def test_one_module_writes_csv():
    """glimta.core.export is the only module that uses the csv module, so no
    other writer can leave the rule out."""
    root = Path(export.__file__).resolve().parents[1]
    users = {path.relative_to(root).as_posix() for path in root.rglob("*.py")
             if re.search(r"^\s*(?:import|from)\s+csv\b", path.read_text(encoding="utf-8"), re.M)}
    assert users == {"core/export.py"}
