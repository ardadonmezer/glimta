"""JSON and CSV export.

Two things are pinned here. The first is the file format itself - quoting, empty
cells, column order - because a CSV that is subtly wrong still opens fine in a
spreadsheet and is only noticed much later. The second is that an export never
runs a new scan: the file has to be the snapshot the page is showing.
"""

from __future__ import annotations

import csv
import io
import json
import sys

import pytest
from fastapi.testclient import TestClient

from glimta.core.export import CSV_COLUMNS, export_filename, scan_to_csv, scan_to_json
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

#: sys.platform -> the source_platform of a mock scan on that machine: the
#: mock says the platform it runs on. Spelled here, not taken from the code.
MOCK_WORD = {"linux": "linux", "win32": "windows"}


@pytest.fixture()
def client():
    with TestClient(create_app(MockScanner())) as c:
        yield c


@pytest.fixture()
def payload(client):
    return client.get("/api/scan").json()


def rows(text):
    return list(csv.reader(io.StringIO(text)))


# --- the CSV format --------------------------------------------------------


def test_header_and_one_row_per_network(payload):
    """An 80+80 network occupies two ranges but is still one network."""
    parsed = rows(scan_to_csv(payload))
    assert parsed[0] == list(CSV_COLUMNS)
    assert len(parsed) == len(payload["networks"]) + 1


def test_hidden_networks_have_an_empty_ssid_cell():
    """Not the word "hidden": an SSID may literally be that string.

    The hidden column carries the fact instead, so nothing is lost and nothing
    can be confused with a real name.
    """
    text = scan_to_csv({
        "networks": [
            {"bssid": "aa:bb:cc:dd:ee:ff", "ssid": None, "hidden": True},
            {"bssid": "11:22:33:44:55:66", "ssid": "hidden", "hidden": False},
        ]
    })
    parsed = rows(text)
    ssid, hidden = parsed[1][0], parsed[1][1]
    assert (ssid, hidden) == ("", "true")
    # The network actually CALLED "hidden" is still distinguishable.
    assert (parsed[2][0], parsed[2][1]) == ("hidden", "false")


def test_unknown_values_are_empty_cells_not_dashes():
    """"-" is presentation; a spreadsheet would sort and filter it as text."""
    text = scan_to_csv({"networks": [{"bssid": "aa:bb:cc:dd:ee:ff", "width_mhz": None}]})
    parsed = rows(text)
    assert parsed[1][CSV_COLUMNS.index("width_mhz")] == ""


def test_awkward_ssids_are_quoted():
    """SSIDs are arbitrary bytes: commas, quotes and newlines all occur."""
    text = scan_to_csv({
        "networks": [
            {"bssid": "1", "ssid": 'cafe, free'},
            {"bssid": "2", "ssid": 'say "hi"'},
            {"bssid": "3", "ssid": "two\nlines"},
        ]
    })
    assert [row[0] for row in rows(text)[1:]] == ["cafe, free", 'say "hi"', "two\nlines"]
    assert '"cafe, free"' in text
    assert '"say ""hi"""' in text


def test_booleans_match_the_json_spelling():
    text = scan_to_csv({"networks": [{"bssid": "1", "encrypted": True, "associated": False}]})
    row = rows(text)[1]
    assert row[CSV_COLUMNS.index("encrypted")] == "true"
    assert row[CSV_COLUMNS.index("associated")] == "false"


def test_signal_is_written_as_it_is_shown():
    text = scan_to_csv({"networks": [{"bssid": "1", "signal_dbm": -63.0}]})
    assert rows(text)[1][CSV_COLUMNS.index("signal_dbm")] == "-63"


def test_provenance_is_repeated_on_every_row(payload):
    """A CSV read months later must still say it came from a mock fixture."""
    parsed = rows(scan_to_csv(payload))
    source = CSV_COLUMNS.index("source")
    values = {row[source] for row in parsed[1:]}
    assert values == {payload["source"]}
    assert payload["source"].startswith("mock:")


def test_crlf_line_endings():
    text = scan_to_csv({"networks": [{"bssid": "1"}]})
    assert text.endswith("\r\n")
    assert "\r\n" in text.split("1")[0]


def test_ranges_are_not_in_the_csv(payload):
    """The occupied ranges are left to the JSON export - see the module docstring."""
    assert not {"ranges", "low_mhz", "high_mhz"} & set(CSV_COLUMNS)
    # But the columns a range can be derived from are all there.
    assert {"width_mhz", "center_freq_mhz", "center_freq2_mhz"} <= set(CSV_COLUMNS)


# --- vendor and BSS Load columns (schema 3) ------------------------------
#
# The payload fixture is the default MockScanner scan, which is
# ax56-scan-2.4-5ghz.txt - the same recording the iw_parser and
# model tests use, so the BSSIDs below carry known values.


def _row_for(payload, bssid):
    parsed = rows(scan_to_csv(payload))
    bssid_col = CSV_COLUMNS.index("bssid")
    for row in parsed[1:]:
        if row[bssid_col] == bssid:
            return {name: row[i] for i, name in enumerate(CSV_COLUMNS)}
    raise AssertionError(f"{bssid} not in the export")


#: The column order is the file format: one may be added at the end, none moves.
FIRST_25_COLUMNS = (
    "ssid", "hidden", "bssid", "band", "channel", "channel_source", "freq_mhz", "width_mhz", "center_freq_mhz",
    "center_freq2_mhz", "center_source", "signal_dbm", "encrypted", "security", "generation", "generation_ie",
    "generation_ignored", "associated", "scanned_at", "interface", "source",
    "vendor", "vendor_basis", "station_count", "channel_utilisation",
)


def test_later_columns_are_appended_and_the_earlier_ones_stay_where_they_were():
    assert CSV_COLUMNS == (*FIRST_25_COLUMNS, "age_s")


def test_the_header_row_carries_the_new_columns(payload):
    header = rows(scan_to_csv(payload))[0]
    assert header[-5:] == [
        "vendor",
        "vendor_basis",
        "station_count",
        "channel_utilisation",
        "age_s",
    ]
    assert header == list(CSV_COLUMNS)


def test_bss_load_counters_export_as_plain_integers(payload):
    # 8c:85:80:81:25:cc: station count 3, channel utilisation 35/255 -> 35.
    row = _row_for(payload, "8c:85:80:81:25:cc")
    assert row["station_count"] == "3"
    assert row["channel_utilisation"] == "35"


def test_a_real_zero_station_count_is_written_as_zero(payload):
    # 04:d9:f5:a5:cb:88 publishes "station count: 0" - a value, not a gap.
    row = _row_for(payload, "04:d9:f5:a5:cb:88")
    assert row["station_count"] == "0"
    assert row["channel_utilisation"] == "24"


def test_an_absent_bss_load_element_leaves_empty_cells(payload):
    # be:dd:c2:6f:78:6a carries no BSS Load element at all.
    row = _row_for(payload, "be:dd:c2:6f:78:6a")
    assert row["station_count"] == ""
    assert row["channel_utilisation"] == ""
    assert row["station_count"] != "0"


def test_vendor_basis_oui_and_inferred_export_their_codes(payload):
    ordinary = _row_for(payload, "04:d9:f5:83:7a:50")
    assert ordinary["vendor_basis"] == "oui"
    assert "ASUS" in ordinary["vendor"].upper()

    inferred = _row_for(payload, "7a:d9:f5:83:7a:5c")  # locally administered
    assert inferred["vendor_basis"] == "inferred-from-bssid"
    assert inferred["vendor"] == ordinary["vendor"]


def test_unknown_vendor_is_an_empty_cell_but_the_basis_is_still_written(payload):
    # be:dd:c2:6f:78:6a: locally administered, no sibling -> vendor is None but
    # vendor_basis is "unknown", never absent.
    row = _row_for(payload, "be:dd:c2:6f:78:6a")
    assert row["vendor"] == ""
    assert row["vendor_basis"] == "unknown"


# --- the JSON export -------------------------------------------------------


def test_json_export_is_the_cli_output(payload):
    """Identical to `glimta-scan --json`, with no drawing geometry attached."""
    data = json.loads(scan_to_json(payload))
    assert set(data) == {
        "schema_version", "scanned_at", "interface", "source", "source_platform",
        "networks",
    }
    assert {"spectrum", "ages", "elements"} <= set(payload) and not {"spectrum", "ages", "elements"} & set(data)
    assert data["networks"] == payload["networks"]


def test_the_json_export_carries_the_source_platform(payload):
    """The export-contract field: every JSON scan export names the platform
    its scanner ran on - here the mock's, the platform it runs on."""
    assert json.loads(scan_to_json(payload))["source_platform"] == MOCK_WORD[sys.platform]


def test_the_export_json_endpoint_carries_the_source_platform(client, payload):
    body = json.loads(client.get("/api/export.json").text)
    assert body["source_platform"] == MOCK_WORD[sys.platform]


def test_json_keeps_hidden_networks_null(payload):
    """The data contract holds in the export too: the raw file never says "hidden"."""
    data = json.loads(scan_to_json(payload))
    hidden = [n for n in data["networks"] if n["hidden"]]
    assert hidden and all(n["ssid"] is None for n in hidden)


def test_filenames_carry_the_moment_of_the_scan():
    assert export_filename("2026-08-16T12:42:33+00:00", "csv") == "glimta-20260816-124233.csv"
    assert export_filename(None, "json") == "glimta.json"
    assert export_filename("not a date", "csv").endswith(".csv")


# --- the endpoints ---------------------------------------------------------


def test_export_endpoints_serve_the_scan_that_is_on_screen(client, payload):
    """No new scan: the file must be the snapshot the page is showing."""
    for path, parse in (("/api/export.json", json.loads), ("/api/export.csv", rows)):
        response = client.get(path, params={"scanned_at": payload["scanned_at"]})
        assert response.status_code == 200
        parse(response.text)  # must be well formed

    exported = json.loads(client.get("/api/export.json").text)
    assert exported["scanned_at"] == payload["scanned_at"]


def test_downloads_are_attachments_with_a_name(client, payload):
    for path, media in (("/api/export.json", "application/json"), ("/api/export.csv", "text/csv")):
        response = client.get(path)
        assert response.headers["content-type"].startswith(media)
        disposition = response.headers["content-disposition"]
        assert disposition.startswith("attachment; filename=")
        assert path.rsplit(".", 1)[1] in disposition


def test_exporting_before_any_scan_says_so():
    """404 rather than a silent empty file, and never an implicit scan."""
    with TestClient(create_app(MockScanner())) as c:
        response = c.get("/api/export.csv")
    assert response.status_code == 404
    assert response.json()["error"]


def test_a_stale_snapshot_request_is_refused(client, payload):
    """The page is behind: it asked for a scan the server no longer holds."""
    client.get("/api/scan")  # a newer scan happens
    response = client.get("/api/export.csv", params={"scanned_at": "2020-01-01T00:00:00+00:00"})
    assert response.status_code == 409
    body = response.json()
    assert body["error"]
    assert body["scanned_at"]  # what the server does hold


def test_the_page_links_to_the_export_endpoints():
    """The buttons are plain links, so pytest can check they point somewhere real."""
    from glimta.web.app import INDEX_HTML

    html = INDEX_HTML.read_text(encoding="utf-8")
    paths = {route.path for route in create_app(MockScanner()).routes}
    for path in ("/api/export.json", "/api/export.csv"):
        assert path in html
        assert path in paths


def test_the_csv_carries_the_basis_as_codes(payload):
    """A flat file should be filterable: two columns of codes, not a sentence
    in one language."""
    parsed = rows(scan_to_csv(payload))
    header = parsed[0]
    assert "generation_basis" not in header
    ie = header.index("generation_ie")
    ignored = header.index("generation_ignored")

    values = {(row[ie], row[ignored]) for row in parsed[1:]}
    assert ("ht", "vht-on-2.4") in values  # the 2.4 GHz vendor-VHT networks
    # The ones with no IEs at all. This used to be two empty cells - filterable
    # in the sense that anything is, but indistinguishable from a column the
    # exporter had failed to fill.
    assert ("no-generation-ie", "") in values
    assert ("", "") not in values
    assert all(v[0] in {"eht", "he", "vht", "ht", "legacy-rates", "no-generation-ie", ""}
               for v in values)


def test_the_schema_version_records_the_change(payload):
    """The version tracks the network schema: it went to 2 when generation_basis
    stopped being a string, and to 3 when vendor / vendor_basis and the BSS Load
    fields (station_count, channel_utilisation) were added. A consumer needs to
    know which shape it is holding."""
    assert payload["schema_version"] == 3
    assert json.loads(scan_to_json(payload))["schema_version"] == 3
