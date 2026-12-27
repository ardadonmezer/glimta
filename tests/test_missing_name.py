"""A network whose scan entry has no SSID element: its name is unknown and it
is not hidden, in the record, on the page, in the command line's table, in
the CSV and in a payload."""

from __future__ import annotations

import csv
import io

from glimta.cli import render_table
from glimta.core.export import scan_to_csv
from glimta.core.hedy_payload import build_scan_payload
from glimta.core.models import ScanResult
from glimta.core.scan_schema import read_record
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from scanner_seam import bssid, entry
from test_page_pins import render

NO_ELEMENT, EMPTY, TOO_LONG = entry(1, None), entry(2, b""), entry(3, b"a" * 33)


def scan() -> ScanResult:
    return ScanResult(networks=networks_of([NO_ELEMENT, EMPTY, TOO_LONG]), interface="wlan0", source="iw:wlan0",
                      scanned_at="2026-01-01T10:00:00+00:00")


class Unnamed(MockScanner):
    def scan(self, requested=None) -> ScanResult:
        return scan()


def test_only_an_empty_name_is_hidden():
    assert [(n.ssid, n.hidden) for n in scan().networks] == [(None, False), (None, True), (None, False)]
    read = read_record(scan().to_record()).result
    assert [(n.ssid, n.hidden) for n in read.networks] == [(None, False), (None, True), (None, False)]


def test_the_table_of_the_command_line_shows_the_unknown_sign():
    rows = render_table(scan().networks).splitlines()[2:]
    assert [(row.split()[0], row.split()[1]) for row in rows] == [
        ("-", bssid(1)), ("hidden", bssid(2)), ("-", bssid(3))]


def test_the_csv_has_an_empty_name_that_is_not_hidden():
    rows = list(csv.DictReader(io.StringIO(scan_to_csv(scan().to_dict()))))
    assert [(row["ssid"], row["hidden"]) for row in rows] == [("", "false"), ("", "true"), ("", "false")]


def test_a_payload_does_not_call_it_hidden():
    data, _ = build_scan_payload(scan().networks, source="iw:wlan0")
    assert [n["hidden"] for n in data["networks"]] == [False, True, False]
    assert len({n["token"] for n in data["networks"]}) == 3


NAMES = {"01": ["-", "This network sent no name."], "02": ["hidden", ""], "03": ["-", ""]}


def test_the_page_shows_the_unknown_sign_and_says_when_no_name_was_sent():
    out = render("/", """
    const table = d.getElementById("table");
    await wait(() => table.querySelector("tbody tr"));
    out.names = Object.fromEntries([...table.querySelectorAll("tbody tr")].map((tr) =>
      [tr.dataset.bssid.slice(-2), [tr.children[0].textContent.trim(), tr.children[0].title]]));
""", app=create_app(Unnamed()))
    assert out["names"] == NAMES


def test_the_vendor_table_says_it_as_the_networks_table_does():
    out = render("/", """
    const table = d.getElementById("vendor-table");
    await wait(() => table.querySelector("tbody tr"));
    out.names = Object.fromEntries([...table.querySelectorAll("tbody tr")].map((tr) => {
      const label = tr.querySelector(".ssid-list span:not(.swatch)");
      return [tr.children[0].textContent.slice(-2), [label.textContent, label.title]]; }));
""", app=create_app(Unnamed()))
    assert out["names"] == NAMES


def test_the_tables_of_a_session_and_of_a_snapshot_call_only_the_hidden_one_hidden():
    """The card of a session shows the address of a network without a name, as
    it does before the word for a hidden one; the snapshot table shows no
    address, so the unknown sign."""
    out = render("/", """
    const scan = await (await w.fetch("/api/scan")).json();
    const shared = { seen: 1, scans: 1, heard: 1, bands_seen: ["2.4"], channels_seen: [1], band: "2.4", channel: 1,
      signal_min_dbm: -50, signal_max_dbm: -50, signal_mean_dbm: -50, min_signal_dbm: -50, max_signal_dbm: -50,
      mean_signal_dbm: -50, own: false, hidden_in_some: false };
    const aps = scan.networks.map((n) => ({ ...shared, bssid: n.bssid, ssid: n.ssid, hidden: n.hidden }));
    const names = (draw) => {
      const holder = d.createElement("div");
      d.body.appendChild(holder);
      draw(holder);
      return [...holder.querySelectorAll("table tbody tr")].slice(0, aps.length).map((tr) => tr.children[0].textContent);
    };
    out.session = names((holder) => w.hedyDrawSession(holder, { aps, last_scan: scan }));
    out.snapshot = names((holder) => w.hedyDrawSnapshot(holder, { aps }));
""", app=create_app(Unnamed()))
    assert out["session"] == [bssid(1), f"{bssid(2)} hidden", bssid(3)]
    assert out["snapshot"] == ["-", "hidden", "-"]
