"""The IEEE OUI snapshot, reduced.

Two kinds of check. The reduction logic in tools/refresh_vendor_data.py
(reduce_rows / clean_name) is pinned against a small hand-written CSV, so a
change to it shows up as a diff on a handful of known rows rather than as a
shift somewhere in a 50,000-line file. Then a few assertions run against the
real committed glimta/core/data/oui.tsv, to catch a reduction that passes the
synthetic fixture but produces nonsense on the actual registry.

The script is imported as a module, not shelled out to - its filename uses
underscores for exactly this.
"""

from __future__ import annotations

import csv
import importlib.util
import io
import json
from datetime import datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
COMPACT_TSV = ROOT / "glimta" / "core" / "data" / "oui.tsv"
COMPACT_META = ROOT / "glimta" / "core" / "data" / "oui-meta.json"
RAW_META = ROOT / "vendor-data" / "meta.json"

_spec = importlib.util.spec_from_file_location(
    "refresh_vendor_data", ROOT / "tools" / "refresh_vendor_data.py"
)
rvd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rvd)


# --- the reduction, against a hand-written CSV -------------------------------

# One row for each thing the reducer has to get right: all three registries, a
# comma inside a quoted name, ragged internal/edge whitespace, a lower-case
# assignment, a "Private" row, a nameless row, a foreign-registry row, and the
# header line.
SYNTHETIC_MA_L = '''\
Registry,Assignment,Organization Name,Organization Address
MA-L,AABBCC,Acme Widgets,1 Main St Anytown US
MA-L,00A1B2,"Beta, Comma & Co.","2 Side Rd, Suite 5, Elsewhere US"
MA-L,DDEEFF,"  Padded   Name   Ltd.  ",3 Space Ave
MA-L,0a0b0c,Lower Case Assign Co.,4 Case Ln
MA-L,999999,Private,
MA-L,777777,,6 Nameless Way
MA-S,ABCDEF123,Wrong File Row,should be skipped - MA-S line in the MA-L file
'''

SYNTHETIC_MA_M = '''\
Registry,Assignment,Organization Name,Organization Address
MA-M,1122334,Midrange Devices LLC,4 Mid Blvd
'''

SYNTHETIC_MA_S = '''\
Registry,Assignment,Organization Name,Organization Address
MA-S,55667788A,"Tiny Assign, S.L.",5 Small Ct
'''


def _reduce(text: str, registry: str):
    return rvd.reduce_rows(csv.reader(io.StringIO(text)), registry)


@pytest.fixture(scope="module")
def synthetic():
    triples = (
        _reduce(SYNTHETIC_MA_L, "MA-L")
        + _reduce(SYNTHETIC_MA_M, "MA-M")
        + _reduce(SYNTHETIC_MA_S, "MA-S")
    )
    triples.sort()
    return triples


@pytest.fixture(scope="module")
def by_prefix(synthetic):
    return {prefix: (bits, name) for prefix, bits, name in synthetic}


def test_all_three_bit_lengths_survive(synthetic):
    assert {bits for _p, bits, _n in synthetic} == {24, 28, 36}


def test_bits_come_from_the_registry_not_the_prefix_length(by_prefix):
    # 6 / 7 / 9 hex digits -> 24 / 28 / 36 - but the reducer is TOLD the number
    # by its registry argument, it does not count digits. This is the assertion
    # the negative control breaks.
    assert by_prefix["AABBCC"][0] == 24
    assert by_prefix["1122334"][0] == 28
    assert by_prefix["55667788A"][0] == 36


def test_a_comma_in_the_name_is_not_a_column_break(by_prefix):
    # Proves the csv module is doing the parsing: a naive split(",") would cut
    # "Beta, Comma & Co." in half and shift every column after it.
    assert by_prefix["00A1B2"] == (24, "Beta, Comma & Co.")


def test_whitespace_is_collapsed_and_trimmed(by_prefix):
    assert by_prefix["DDEEFF"] == (24, "Padded Name Ltd.")


def test_the_prefix_is_upper_cased(by_prefix):
    assert "0A0B0C" in by_prefix and "0a0b0c" not in by_prefix


def test_private_is_kept_as_a_real_value(by_prefix):
    assert by_prefix["999999"] == (24, "Private")


def test_a_nameless_row_is_dropped(by_prefix):
    assert "777777" not in by_prefix


def test_the_header_and_foreign_registry_rows_are_skipped(synthetic):
    names = {name for _p, _b, name in synthetic}
    assert "Organization Name" not in names
    assert "Wrong File Row" not in names
    # AABBCC, 00A1B2, DDEEFF, 0A0B0C, 999999 (MA-L) + 1122334 + 55667788A.
    assert len(synthetic) == 7


# --- the real committed snapshot ------------------------------------------
#
# Against glimta/core/data/oui.tsv as generated from the real IEEE registry
# (fetched September 2026). Deliberately loose - a floor, not an exact count;
# substring matches, not equality - but NOT synthetic. If a future
# tools/refresh_vendor_data.py run picks up an IEEE change (a renamed
# "Intel Corporate", a reassigned prefix), the spot-checks here may need
# updating. That is expected; the point is to catch a reducer that passes the
# hand-written fixture yet produces garbage on real input.

@pytest.fixture(scope="module")
def lines():
    return COMPACT_TSV.read_text(encoding="utf-8").splitlines()


@pytest.fixture(scope="module")
def compact(lines):
    # prefix -> [(bits, name), ...]. A list, not a scalar: a few prefixes carry
    # more than one owner (see test_a_prefix_can_carry_more_than_one_owner).
    entries: dict[str, list[tuple[int, str]]] = {}
    for line in lines:
        prefix, bits, name = line.split("\t")
        entries.setdefault(prefix, []).append((int(bits), name))
    return entries


def test_the_compact_file_has_tens_of_thousands_of_entries(lines):
    # ~54k in the Sept 2026 snapshot. 40k is a floor a truncated download or a
    # broken reducer falls straight through.
    assert len(lines) > 40_000


def test_all_three_lengths_are_present_in_the_real_data(compact):
    assert {bits for owners in compact.values() for bits, _n in owners} == {24, 28, 36}


def test_prefix_length_matches_the_bit_tag_in_the_real_data(compact):
    hexlen = {24: 6, 28: 7, 36: 9}
    for prefix, owners in compact.items():
        for bits, _name in owners:
            assert len(prefix) == hexlen[bits], (prefix, bits)


def test_the_compact_file_is_sorted(lines):
    assert lines == sorted(lines)


def test_a_prefix_can_carry_more_than_one_owner(compact):
    # Not a defect: the raw MA-L registry has historical multi-assignments, and
    # the reducer keeps them rather than pick one. Pinned so a future dedupe is
    # a deliberate choice. 080030 is CERN + NRC + RMIT. If IEEE ever cleans
    # this up the assertion below is what will flag it.
    owners = compact["080030"]
    assert len(owners) >= 2
    assert all(bits == 24 for bits, _n in owners)
    assert any("CERN" in name for _b, name in owners)


@pytest.mark.parametrize("prefix, substring", [
    ("001B21", "intel"),
    ("00E04C", "realtek"),
    ("3C0754", "apple"),
])
def test_well_known_ouis_resolve(compact, prefix, substring):
    assert prefix in compact, f"{prefix} missing from the snapshot"
    owners = compact[prefix]
    assert len(owners) == 1
    bits, name = owners[0]
    assert bits == 24
    assert substring in name.casefold()


def test_the_meta_gives_the_ui_a_data_date_without_the_raw_files(lines):
    meta = json.loads(COMPACT_META.read_text(encoding="utf-8"))
    # A parseable timestamp - the field the UI shows as "vendor data as of ...".
    datetime.fromisoformat(meta["source_fetched_utc"])
    assert meta["entries"] == len(lines)
    # And it matches the raw snapshot it was reduced from.
    raw = json.loads(RAW_META.read_text(encoding="utf-8"))
    assert meta["source_fetched_utc"] == raw["fetched_utc"]
