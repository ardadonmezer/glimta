"""glimta/core/vendor.py - OUI lookup, longest prefix wins.

Edge cases run against a hand-built table so they stay small and readable; a
few tests at the end confirm the same code works against the real 53k-row
glimta/core/data/oui.tsv. Local-MAC inference (vendors_for_scan) has its own
file, test_vendor_scan.py.
"""

from __future__ import annotations

import pytest

from glimta.core.vendor import load_table, oui_vendor

# AABBCC is a 24-bit block; AABBCCD a 28-bit sub-block of it; AABBCCDDE a
# 36-bit sub-block of THAT. The owner of an address is always the most
# specific block it falls inside.
LADDER = {
    "AABBCC": "Generic Corp",
    "AABBCCD": "Midblock LLC",
    "AABBCCDDE": "Specific Sub Ltd",
}


@pytest.mark.parametrize("bssid, expected", [
    ("AA:BB:CC:DD:EE:FF", "Specific Sub Ltd"),  # inside all three -> 36-bit wins
    ("AA:BB:CC:D0:00:00", "Midblock LLC"),      # inside 28 and 24 -> 28-bit wins
    ("AA:BB:CC:00:00:00", "Generic Corp"),      # inside 24 only
    ("A0:B0:C0:00:00:00", None),                # inside nothing
])
def test_longest_prefix_wins(bssid, expected):
    assert oui_vendor(bssid, LADDER) == expected


def test_separators_and_case_do_not_matter():
    assert oui_vendor("aabbcc000000", LADDER) == "Generic Corp"
    assert oui_vendor("AA-BB-CC-00-00-00", LADDER) == "Generic Corp"


@pytest.mark.parametrize("bad", [
    "", "nonsense", "AA:BB:CC", "AA:BB:CC:00:00:00:00", "zz:zz:zz:zz:zz:zz",
])
def test_a_non_bssid_yields_none(bad):
    assert oui_vendor(bad, LADDER) is None


def test_a_multi_owner_prefix_is_joined_not_picked(tmp_path):
    path = tmp_path / "oui.tsv"
    path.write_text(
        "0800AA\t24\tFirst Owner\n"
        "0800AA\t24\tSecond Owner\n"
        "0800AA\t24\tThird Owner\n",
        encoding="utf-8",
    )
    table = load_table(path)
    assert table["0800AA"] == "First Owner / Second Owner / Third Owner"
    assert oui_vendor("08:00:AA:12:34:56", table) == (
        "First Owner / Second Owner / Third Owner"
    )


# --- against the real committed snapshot --------------------------------
#
# Loose on purpose, and NOT synthetic: a future tools/refresh_vendor_data.py
# run that picks up an IEEE rename or reassignment for these OUIs may need
# these updated. That is expected.

def test_the_bundled_table_loads_and_is_large():
    assert len(load_table()) > 40_000


@pytest.mark.parametrize("bssid, substring", [
    ("00:1B:21:00:00:00", "intel"),
    ("00:E0:4C:00:00:00", "realtek"),
    ("3C:07:54:00:00:00", "apple"),
])
def test_well_known_ouis_resolve_against_the_real_table(bssid, substring):
    name = oui_vendor(bssid)
    assert name is not None
    assert substring in name.casefold()


def test_the_real_multi_owner_prefix_08_00_30_is_joined():
    # Three owners in the Sept 2026 snapshot (CERN / Network Research Corp /
    # Royal Melbourne Inst of Tech). If IEEE ever dedups it, this flags it.
    name = oui_vendor("08:00:30:1c:93:23")
    assert name is not None
    assert " / " in name
    assert "CERN" in name
