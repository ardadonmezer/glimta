"""vendors_for_scan - OUI lookup plus local-MAC inference, one scan at a time.

The inference cases use seven local/global sibling pairs seen in the real
fixtures, and one whole real fixture scan. Precedence and joining live
in test_vendor.py; this file is about the scan-wide resolution and the
"inferred" / "unknown" boundary.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from glimta.core.vendor import (
    BASIS_INFERRED,
    BASIS_OUI,
    BASIS_UNKNOWN,
    VendorInfo,
    oui_vendor,
    vendors_for_scan,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _bssids(fixture_name: str) -> list[str]:
    text = (FIXTURES / fixture_name).read_text(encoding="utf-8", errors="replace")
    return re.findall(r"^BSS ([0-9a-fA-F:]{17})", text, re.MULTILINE)


# --- the decided vocabulary --------------------------------------------


def test_the_basis_values_are_exactly_the_three_decided_strings():
    assert (BASIS_OUI, BASIS_INFERRED, BASIS_UNKNOWN) == (
        "oui",
        "inferred-from-bssid",
        "unknown",
    )


def test_vendorinfo_is_a_frozen_pair():
    info = VendorInfo("Example", BASIS_OUI)
    assert (info.vendor, info.basis) == ("Example", "oui")
    with pytest.raises(Exception):
        info.vendor = "changed"  # type: ignore[misc]


# --- inference against the cited sibling pairs -------------------------

# (globally-administered, locally-administered). All seven from real
# fixtures; every global half is a real, listed OUI.
CITED_PAIRS = [
    ("04:d9:f5:83:7a:50", "7a:d9:f5:83:7a:5c"),
    ("04:d9:f5:a5:cb:81", "a2:d9:f5:a5:cb:8d"),
    ("04:d9:f5:83:7a:50", "b2:d9:f5:83:7a:51"),
    ("04:d9:f5:83:7a:54", "d2:d9:f5:83:7a:55"),
    ("04:42:1a:ba:aa:21", "92:42:1a:ba:aa:2d"),
    ("7c:f1:7e:fd:70:da", "82:f1:7e:fd:70:da"),
    ("7c:f1:7e:fd:70:db", "82:f1:7e:fd:70:db"),
]


@pytest.mark.parametrize("global_bssid, local_bssid", CITED_PAIRS)
def test_a_local_bssid_borrows_its_global_siblings_vendor(global_bssid, local_bssid):
    name = oui_vendor(global_bssid)
    assert name is not None, f"cited OUI {global_bssid} not in the real table"

    result = vendors_for_scan([global_bssid, local_bssid])

    assert result[global_bssid] == VendorInfo(name, BASIS_OUI)
    assert result[local_bssid] == VendorInfo(name, BASIS_INFERRED)


def test_a_local_bssid_with_no_sibling_in_the_set_is_unknown():
    # 3c:07:54 (Apple, global) shares no octets 4-5 with the local address, so
    # there is nothing to borrow.
    result = vendors_for_scan(["7a:d9:f5:83:7a:5c", "3c:07:54:1c:93:23"])
    assert result["7a:d9:f5:83:7a:5c"] == VendorInfo(None, BASIS_UNKNOWN)
    assert result["3c:07:54:1c:93:23"].basis == BASIS_OUI


def test_a_local_bssid_alone_is_unknown():
    result = vendors_for_scan(["7a:d9:f5:83:7a:5c"])
    assert result["7a:d9:f5:83:7a:5c"] == VendorInfo(None, BASIS_UNKNOWN)


def test_the_inference_never_reaches_outside_the_given_set():
    # Both are locally administered; their global siblings exist in other
    # fixtures but not in THIS set, so neither can be inferred.
    result = vendors_for_scan(["7a:d9:f5:83:7a:5c", "92:42:1a:ba:aa:2d"])
    assert result["7a:d9:f5:83:7a:5c"].basis == BASIS_UNKNOWN
    assert result["92:42:1a:ba:aa:2d"].basis == BASIS_UNKNOWN


def test_a_global_bssid_with_an_unlisted_oui_is_unknown_not_inferred():
    result = vendors_for_scan(["10:20:30:56:8b:f0"], table={})
    assert result["10:20:30:56:8b:f0"] == VendorInfo(None, BASIS_UNKNOWN)


def test_two_global_siblings_of_different_vendors_leave_the_local_unknown():
    # Same sibling_key (octets 4-5 equal, octet 6 high nibble equal), two
    # different OUIs -> the honest answer for the local one is "unknown".
    table = {"08BBCC": "Vendor A", "0CEEFF": "Vendor B"}
    scan = [
        "08:bb:cc:1c:93:20",  # global -> Vendor A, key (0x11, 0x22, 0x30)
        "0c:ee:ff:1c:93:2f",  # global -> Vendor B, same key
        "b2:bb:cc:1c:93:21",  # local, same key
    ]
    result = vendors_for_scan(scan, table)
    assert result["08:bb:cc:1c:93:20"] == VendorInfo("Vendor A", BASIS_OUI)
    assert result["0c:ee:ff:1c:93:2f"] == VendorInfo("Vendor B", BASIS_OUI)
    assert result["b2:bb:cc:1c:93:21"] == VendorInfo(None, BASIS_UNKNOWN)


def test_duplicate_input_bssids_collapse_and_order_is_kept():
    result = vendors_for_scan(
        ["04:42:1a:ba:aa:21", "92:42:1a:ba:aa:2d", "04:42:1a:ba:aa:21"]
    )
    assert list(result) == ["04:42:1a:ba:aa:21", "92:42:1a:ba:aa:2d"]


# --- one whole real fixture scan -------------------------------------
#
# ax56-scan-2.4-5ghz.txt carries the ASUSTek base OUIs 04:d9:f5 and
# 04:42:1a, TP-Link 7c:f1:7e, and their locally-administered siblings, plus a
# local address (be:dd:c2:...) with no sibling anywhere in the file. If a
# future IEEE refresh renames these OUIs the substring checks may need
# updating; the basis assertions will not.

def test_inference_across_a_full_fixture_scan():
    result = vendors_for_scan(_bssids("ax56-scan-2.4-5ghz.txt"))

    asus = oui_vendor("04:d9:f5:83:7a:50")
    tplink = oui_vendor("7c:f1:7e:fd:70:da")
    assert asus and "ASUS" in asus.upper()
    assert tplink and "TP-LINK" in tplink.upper()

    assert result["04:d9:f5:83:7a:50"] == VendorInfo(asus, BASIS_OUI)
    assert result["7a:d9:f5:83:7a:5c"] == VendorInfo(asus, BASIS_INFERRED)
    assert result["a2:d9:f5:a5:cb:8d"] == VendorInfo(asus, BASIS_INFERRED)
    assert result["92:42:1a:ba:aa:2d"] == VendorInfo(asus, BASIS_INFERRED)
    assert result["82:f1:7e:fd:70:db"] == VendorInfo(tplink, BASIS_INFERRED)

    # Locally administered, no sibling in the file.
    assert result["be:dd:c2:6f:78:6a"] == VendorInfo(None, BASIS_UNKNOWN)
