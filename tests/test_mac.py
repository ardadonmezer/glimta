"""MAC-address helpers, checked at the bit level.

These exercise the raw helpers in glimta/core/mac.py directly. Tests that go
through anonymise() - the locally_administered field on a payload, the
"7 of 20" fixture count - stay in test_anonymise.py, because they describe
that module's output rather than these six bytes.
"""

from __future__ import annotations

import pytest

from glimta.core.mac import is_locally_administered, sibling_key


@pytest.mark.parametrize("bssid, local", [
    ("be:dd:c2:6f:78:6a", True),   # 0xbe -> bit 1 set
    ("62:45:b7:81:f6:60", True),
    ("04:d9:f5:83:7a:50", False),  # 0x04 -> not set
    ("8c:85:80:81:25:cc", False),
    ("", False),
    ("nonsense", False),
])
def test_locally_administered_detection(bssid, local):
    assert is_locally_administered(bssid) is local


# --- sibling_key: virtual BSSIDs of one radio share it --------------------

# Real (global, local) sibling pairs from the fixtures - the seven the
# matching rule was built on. Each shares octets 4-5 and
# the high nibble of octet 6; the local half has no real OUI of its own.
CITED_SIBLING_PAIRS = [
    ("04:d9:f5:83:7a:50", "7a:d9:f5:83:7a:5c"),
    ("04:d9:f5:a5:cb:81", "a2:d9:f5:a5:cb:8d"),
    ("04:d9:f5:83:7a:50", "b2:d9:f5:83:7a:51"),
    ("04:d9:f5:83:7a:54", "d2:d9:f5:83:7a:55"),
    ("04:42:1a:ba:aa:21", "92:42:1a:ba:aa:2d"),
    ("7c:f1:7e:fd:70:da", "82:f1:7e:fd:70:da"),
    ("7c:f1:7e:fd:70:db", "82:f1:7e:fd:70:db"),
]


@pytest.mark.parametrize("global_bssid, local_bssid", CITED_SIBLING_PAIRS)
def test_cited_sibling_pairs_share_a_key(global_bssid, local_bssid):
    assert sibling_key(global_bssid) == sibling_key(local_bssid)


def test_the_key_is_the_masked_octets():
    # 0x5c -> 0x50: the low nibble of octet 6 is dropped, octets 4-5 kept.
    assert sibling_key("04:d9:f5:83:7a:5c") == (0x83, 0x7a, 0x50)


def test_different_octets_4_5_are_not_siblings():
    # 83:7a:.. against ba:aa:.. and fd:70:.. - different radios entirely.
    assert sibling_key("04:d9:f5:83:7a:50") != sibling_key("04:42:1a:ba:aa:21")
    assert sibling_key("7c:f1:7e:fd:70:da") != sibling_key("04:d9:f5:83:7a:50")


def test_octet_6_high_nibble_still_has_to_match():
    # Same base (83:7a) but 0x50 and 0xf0 differ in the HIGH nibble: the mask
    # frees the low nibble only, not the whole octet.
    assert sibling_key("04:d9:f5:83:7a:50") != sibling_key("04:d9:f5:83:7a:f0")


def test_a_malformed_address_is_rejected_not_silently_grouped():
    # No safe default here: two unparseable strings must not compare equal
    # through this function and end up in the same AP.
    for bad in ("", "nonsense", "04:d9:f5:83:7a"):
        with pytest.raises(ValueError):
            sibling_key(bad)
