"""The rule engine's foundation: closed lists, output shape, the subject.

The status values, reason codes and thresholds are pinned here against the
specification, so a change to any of them is a deliberate edit in two
places, not a drift.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.rules import CATALOG, CATALOG_R1, constants, evaluate_scan
from glimta.core.rules.model import (
    COMPUTED,
    NOT_APPLICABLE,
    REASONS,
    STATUSES,
    UNKNOWN,
    Result,
)
from glimta.core.rules.subject import find_subject
from glimta.core.scanner.mock import MockScanner

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

# The five real fixture situations shared with tests/test_rules_single.py.
PAIRS = {
    "F1": ("ax210-scan-paired.txt", "ax210-link-paired.txt"),
    "F2": (
        "ax56-scan-paired.txt",
        "ax56-link-paired.txt",
    ),
    "F3": ("intel-scan-2.4ghz.txt", "intel-link-legacy-tx.txt"),
    "F4": (None, None),  # the default MockScanner
    "F5": (None, "link-not-connected.txt"),
}


def scan_and_link(key):
    scan_name, link_name = PAIRS[key]
    scanner = MockScanner(
        scan_fixture=FIXTURES / scan_name if scan_name else None,
        link_fixture=FIXTURES / link_name if link_name else None,
    )
    return scanner.scan().networks, scanner.link()


def test_status_values_are_the_specs_closed_list():
    """Section 1a."""
    assert STATUSES == ("computed", "unknown", "not_applicable")


def test_reason_codes_are_the_specs_closed_list():
    """Section 1b, in the table's order."""
    assert REASONS == (
        "no_connected_bss",
        "no_own_network",
        "own_network_hidden",
        "signal_unknown",
        "width_unknown",
        "generation_unknown",
        "no_bss_load",
        "field_not_recorded",
        "no_regulatory_data",
        "single_scan",
        "no_walktest",
        "wrong_band",
    )


def test_every_threshold_of_section_2_with_its_value():
    expected = {
        "FLOOR_DBM": -82, "STRONG_DBM": -67, "ADEQUATE_DBM": -67, "USABLE_DBM": -72,
        "WEAK_DBM": -80, "DROP_PRONE_DBM": -75, "LATE_ROAM_DBM": -75, "ALT_BAND_DBM": -70,
        "WEAK_HIGH_BAND_DBM": -75, "OWN_BETTER_DB": 10, "UNSTABLE_RANGE_DB": 15,
        "LOAD_BUSY_PCT": 50, "LOAD_HEAVY_PCT": 70, "PINGPONG_S": 60,
        "CHANGE_MEDIUM_DELTA": 3, "NEAR_EDGE_DB": 2, "LEGACY_MAX_GENERATION": 3,
        "LIMITED_GENERATION": 4, "PLAN_SHARE": 0.6, "DENSE_24_COUNT": 10,
        "DROP_ALT_OWN_DBM": -75,
    }
    found = {k: v for k, v in vars(constants).items() if k.isupper()}
    assert found == expected


def test_a_reason_outside_the_list_is_refused():
    with pytest.raises(ValueError):
        Result(UNKNOWN, reason="not_a_code")
    with pytest.raises(ValueError):
        Result("maybe")


def test_computed_carries_no_reason_and_the_others_must():
    with pytest.raises(ValueError):
        Result(COMPUTED, value={}, reason="wrong_band")
    with pytest.raises(ValueError):
        Result(NOT_APPLICABLE)


def test_the_output_shape_is_section_1():
    networks, link = scan_and_link("F2")
    out = evaluate_scan(networks, link).to_dict()
    assert set(out) == {"rules_version", "subject", "results"}
    assert out["rules_version"] == 2
    assert set(out["subject"]) == {"own_token", "own_basis", "connected_ap", "connected_band"}
    assert out["subject"]["own_basis"] == "link"
    assert out["subject"]["connected_band"] == "5"
    # computed: status, value, class; unknown: status and reason only.
    assert set(out["results"]["signal.connected"]) == {"status", "value", "class"}
    assert out["results"]["load.connected"] == {"status": "unknown", "reason": "no_bss_load"}
    json.dumps(out)  # plain data all the way down


@pytest.mark.parametrize("key", sorted(PAIRS))
def test_every_r1_rule_is_always_in_the_results(key):
    # Later rules come after these; the whole catalogue is always there, these first.
    networks, link = scan_and_link(key)
    results = evaluate_scan(networks, link).results
    assert tuple(results) == CATALOG
    assert tuple(results)[: len(CATALOG_R1)] == CATALOG_R1
    assert all(r.status in STATUSES for r in results.values())


# --- the subject --------------------------------------------------------------


def test_the_connected_bss_is_found_by_the_links_bssid_not_the_flag():
    """F4: the default mock scan lists the link's BSSID without marking it
    associated. The subject is still that BSS - #1 in the scan, 2.4 GHz
    channel 6 at -74 dBm (fixtures/ax56-scan-2.4-5ghz-boottime.txt)."""
    networks, link = scan_and_link("F4")
    assert not any(n.associated for n in networks)
    s = find_subject(networks, link)
    assert s.bss is networks[1]
    assert (s.bss.band, s.bss.channel, s.bss.signal_dbm) == ("2.4", 6, -74.0)


def test_the_own_network_spans_every_band():
    """F4: the link's SSID is on three 2.4 GHz and six 5 GHz BSSes (scan
    entries 1, 2, 4 and 8, 9, 10, 12, 13, 15)."""
    networks, link = scan_and_link("F4")
    s = find_subject(networks, link)
    assert [networks.index(n) for n in s.own] == [1, 2, 4, 8, 9, 10, 12, 13, 15]
    assert s.own_basis == "link"


def _net(bssid, ssid="home", band="5", channel=36, freq=5180, signal=-60.0, **kw):
    return Network(bssid=bssid, ssid=ssid, hidden=ssid is None, band=band, channel=channel,
                   freq_mhz=freq, signal_dbm=signal, **kw)


def _link(bssid="aa", ssid="home", band="5", channel=36, freq=5180, signal=-60.0):
    return Link(connected=True, bssid=bssid, ssid=ssid, hidden=ssid is None, band=band,
                channel=channel, freq_mhz=freq, signal_dbm=signal)


def test_a_link_to_a_bss_the_scan_did_not_list():
    """The subject comes from the link; the scan-only facts are unknown."""
    networks = [_net("bb", width_mhz=80)]
    link = _link(bssid="aa", band="5", channel=36, signal=-70.0)
    s = find_subject(networks, link)
    assert s.bss is None
    assert (s.bssid, s.band) == ("aa", "5")
    r = evaluate_scan(networks, link).results
    assert r["signal.connected"].value == {"signal_dbm": -70.0, "source": "link"}
    assert r["width.narrow_high_band"].reason == "width_unknown"
    assert r["link.width_vs_advertised"].reason == "width_unknown"
    assert r["generation.connected"].reason == "generation_unknown"
    # The other BSS of the same SSID is still the own network.
    assert [n.bssid for n in s.own] == ["bb"]


def test_a_hidden_own_network_is_the_connected_bss_alone():
    networks = [_net("aa", ssid=None), _net("bb", ssid=None, band="2.4", channel=6, freq=2437)]
    link = _link(bssid="aa", ssid=None)
    s = find_subject(networks, link)
    assert s.own_hidden and s.own == [networks[0]] and s.own_ssid is None
    r = evaluate_scan(networks, link).results
    for rule_id in ("own.summary", "own.stronger_same_band", "own.stronger_other_band",
                    "own.all_weak", "band.weak_high_band_tradeoff"):
        assert (r[rule_id].status, r[rule_id].reason) == ("unknown", "own_network_hidden"), rule_id
    # A fact about the connected BSS itself is still a fact.
    assert r["signal.connected"].status == "computed"


def test_a_picked_ssid_without_a_link():
    """Not connected, the user chose their network from the
    list. Own-network rules run; connection rules do not."""
    networks = [_net("aa", signal=-78.0), _net("bb", band="2.4", channel=1, freq=2412, signal=-75.0),
                _net("cc", ssid="neighbour")]
    s = find_subject(networks, None, picked_ssid="home")
    assert s.bss is None and s.own_basis == "user_pick"
    assert [n.bssid for n in s.own] == ["aa", "bb"]
    r = evaluate_scan(networks, None, picked_ssid="home").results
    assert r["own.summary"].status == "computed"
    assert r["own.all_weak"].cls == "edge_of_coverage"
    assert r["signal.connected"].reason == "no_connected_bss"
    assert r["own.stronger_same_band"].reason == "no_connected_bss"
    out = evaluate_scan(networks, None, picked_ssid="home").to_dict()["subject"]
    assert out == {"own_token": "home", "own_basis": "user_pick",
                   "connected_ap": None, "connected_band": None}


def test_nothing_connected_and_nothing_picked():
    networks, link = scan_and_link("F5")
    s = find_subject(networks, link)
    assert s.bss is None and s.own == [] and s.own_basis == "none"
