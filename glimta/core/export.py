"""Exporting a scan snapshot as JSON and CSV.

Both formats describe the SAME snapshot - the one already on screen. Neither
export triggers a new scan: a file that quietly differed from the table it was
downloaded from would be worse than no export at all.

What each format carries:

- **JSON is the whole thing.** Byte for byte what `glimta-scan --json` prints:
  schema version, timestamp, interface, source and every network field. The
  drawing geometry (`spectrum`) is deliberately left out - pixel coordinates are
  a property of the chart, not of the measurement, and they would change with
  the layout while claiming to be data.
- **CSV is one row per network.** `generation_basis` is split into
  `generation_ie` and `generation_ignored`, since a flat file should carry
  codes rather than a sentence in one language; `vendor_basis` is already a
  flat code and needs no such split. The occupied ranges are NOT in it: an 80+80
  network occupies two separate ranges, and a flat table can only express that
  by duplicating the network (which corrupts row counts) or by packing two
  values into one cell (which needs parsing and is not a table any more). Width
  and both centre frequencies are columns, so a range can be derived. The JSON
  does not carry the ranges either: it carries the same width and both centre
  frequencies, from which a range can be derived in the same way.

- Both name the card that scanned by its label (glimta.core.card_label): a
  name built from a hardware address reaches no file.

Provenance travels with the rows: `scanned_at`, `interface` and `source` are
repeated on every line. It is redundant in a flat format, but it means a CSV
opened six months later still says it came from a mock fixture.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime

from glimta.core.card_label import without_card_names

# Column order is part of the file format: appending is safe, reordering is not.
CSV_COLUMNS = (
    "ssid",
    "hidden",
    "bssid",
    "band",
    "channel",
    "channel_source",
    "freq_mhz",
    "width_mhz",
    "center_freq_mhz",
    "center_freq2_mhz",
    "center_source",
    "signal_dbm",
    "encrypted",
    "security",
    "generation",
    # The basis is two columns rather than one sentence: a data file should
    # carry codes a reader can filter on, not prose in one language.
    "generation_ie",
    "generation_ignored",
    "associated",
    # Repeated on every row: see the module docstring.
    "scanned_at",
    "interface",
    "source",
    # Schema 3: the manufacturer behind the BSSID and the BSS Load
    # counters. vendor_basis is already a flat code ("oui" /
    # "inferred-from-bssid" / "unknown"), so unlike generation_basis it goes in
    # one column with no splitting. Appended, per the note above.
    "vendor",
    "vendor_basis",
    "station_count",
    "channel_utilisation",
    # How many seconds before the scan was read the platform last updated its
    # entry for the network from a received frame: the record's own number
    # (_seconds_cell), empty when it has none.
    "age_s",
)

_SCAN_KEYS = ("scanned_at", "interface", "source")

#: What GET /api/scan carries beside the record (glimta.web.app.scan_payload).
_DERIVED_KEYS = ("spectrum", "ages", "elements")

# RFC 4180 line ending. Excel is the main consumer of a CSV nobody wrote code
# for, and it is the one that cares.
_LINE_ENDING = "\r\n"


#: A spreadsheet program reads a cell that starts with one of these as a formula.
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r", "\n")


def text_cell(text: str) -> str:
    """Text for a CSV cell: with an apostrophe in front when it starts with
    =, +, -, @, a tab or a line break, unchanged otherwise. For text only - a
    number is written as it is, so -67 stays -67."""
    return "'" + text if text.startswith(_FORMULA_STARTS) else text


def _cell(value) -> str:
    """One CSV cell.

    - None becomes an EMPTY cell, never "null" or "-": a dash is presentation,
      and a spreadsheet would sort and filter it as text.
    - Booleans are written as in the JSON, lowercase, so the two exports agree.
    - Floats drop a trailing ".0" so -63.0 reads as -63, as it does in the table.
    - Text goes through text_cell; numbers never do.
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, str):
        return text_cell(value)
    return str(value)


def _seconds_cell(value) -> str:
    """age_s as the record holds it: every digit, where _cell keeps six
    ("1234.567", not "1234.57"). A trailing ".0" goes, as in _cell."""
    return "" if value is None else repr(value).removesuffix(".0")


def scan_to_csv(payload: dict) -> str:
    """A flat table of the networks in a scan payload.

    A hidden network gets an EMPTY ssid cell plus hidden=true, rather than the
    word "hidden". The presentation layer writes "hidden" because it has a
    human reading it; a data file cannot, because an SSID may literally BE the
    string "hidden" and the two would become indistinguishable. The `hidden`
    column carries the fact without the collision - nothing is lost.
    """
    payload = without_card_names(payload)
    scan_fields = {key: payload.get(key) for key in _SCAN_KEYS}

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator=_LINE_ENDING, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for network in payload.get("networks", []):
        basis = network.get("generation_basis") or {}
        row = {
            **network,
            "generation_ie": basis.get("ie"),
            "generation_ignored": basis.get("ignored"),
            **scan_fields,
            "age_s": _seconds_cell(network.get("age_s")),
        }
        writer.writerow([_cell(row.get(column)) for column in CSV_COLUMNS])
    return buffer.getvalue()


def scan_to_json(payload: dict) -> str:
    """The scan as JSON, identical to `glimta-scan --json`.

    What the page's answer carries beside the record is dropped: `spectrum`, the
    chart's geometry, `ages`, what the page writes about age_s, and
    `elements`, why the page has no value to show. None of them is the
    measurement.
    """
    data = without_card_names({key: value for key, value in payload.items() if key not in _DERIVED_KEYS})
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def export_filename(scanned_at: str | None, extension: str) -> str:
    """A filename carrying the moment of the scan: glimta-20260816-124233.csv."""
    stamp = None
    if scanned_at:
        try:
            stamp = datetime.fromisoformat(scanned_at).strftime("%Y%m%d-%H%M%S")
        except ValueError:
            # An unparseable timestamp is still worth keeping, just sanitised.
            stamp = "".join(c if c.isalnum() else "-" for c in scanned_at)
    return f"glimta-{stamp}.{extension}" if stamp else f"glimta.{extension}"
