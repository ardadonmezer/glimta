"""security.own and security.consistency.

Real case: the 2026-09-17 AX210 recording (F1). The own network's three BSSes
and their RSN elements, read from the raw file:
  6 GHz ch 85 (subject): Authentication suites: SAE, Capabilities ...
      MFP-required MFP-capable; no WPS element            -> WPA3
  2.4 GHz ch 11: PSK SAE, MFP-capable; a WPS element        -> WPA2/WPA3
  5 GHz ch 52:   PSK SAE, MFP-capable; no WPS element        -> WPA2/WPA3
All three: Group cipher CCMP, Pairwise ciphers CCMP.
"""

from __future__ import annotations

from dataclasses import replace

from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.rules import evaluate_scan
from glimta.core.rules.security import security_class
from test_rules_foundation import scan_and_link


def test_f1_own_network_security():
    networks, link = scan_and_link("F1")
    r = evaluate_scan(networks, link).results
    rows = {row["band"]: row for row in r["security.own"].value["bss"]}
    assert {b: (row["label"], row["class"], row["flags"], row["not_recorded"])
            for b, row in rows.items()} == {
        "6": ("WPA3", "wpa3", ["mfp_required"], []),
        "2.4": ("WPA2/WPA3", "transition", ["mfp_capable", "wps"], []),
        "5": ("WPA2/WPA3", "transition", ["mfp_capable"], []),
    }
    assert r["security.own"].value["classes_present"] == ["transition", "wpa3"]
    consistency = r["security.consistency"]
    assert consistency.cls == "expected_6ghz"
    assert consistency.value["per_band"] == {"6": ["WPA3"], "2.4": ["WPA2/WPA3"], "5": ["WPA2/WPA3"]}


def test_no_own_network_and_a_hidden_one():
    networks, link = scan_and_link("F5")
    r = evaluate_scan(networks, link).results
    assert r["security.own"].reason == r["security.consistency"].reason == "no_own_network"
    hidden = [_net("aa", ssid=None)]
    r = evaluate_scan(hidden, _link("aa", ssid=None)).results
    assert r["security.own"].reason == r["security.consistency"].reason == "own_network_hidden"
    unnamed = replace(hidden[0], hidden=False)
    r = evaluate_scan([unnamed], replace(_link("aa", ssid=None), hidden=False)).results
    assert r["security.own"].reason == r["security.consistency"].reason == "own_network_unnamed"


# --- synthetic -----------------------------------------------------------------


def _net(bssid, band="5", security="WPA2", encrypted=True, ssid="home", **fields):
    recorded = {"mfp": "none", "group_cipher": "CCMP", "pairwise_ciphers": ["CCMP"],
                "akm_suites": ["PSK"], "wps": False}
    recorded.update(fields)
    freq = {"2.4": 2437, "5": 5180, "6": 5955}[band]
    return Network(bssid=bssid, ssid=ssid, hidden=ssid is None, band=band, freq_mhz=freq,
                   security=security, encrypted=encrypted, signal_dbm=-60.0, **recorded)


def _link(bssid, ssid="home", band="5"):
    freq = {"2.4": 2437, "5": 5180, "6": 5955}[band]
    return Link(connected=True, bssid=bssid, ssid=ssid, hidden=ssid is None, band=band,
                freq_mhz=freq, signal_dbm=-60.0)


def _own(*networks):
    return evaluate_scan(list(networks), _link(networks[0].bssid, band=networks[0].band)).results


def _classes(*networks):
    return [row["class"] for row in _own(*networks)["security.own"].value["bss"]]


def test_the_label_table():
    assert _classes(_net("a", security="Open", encrypted=False,
                         mfp="no_rsn", group_cipher="no_rsn", pairwise_ciphers=[], akm_suites=[]),
                    _net("b", security="WPA/WPA2"),
                    _net("c", security=None, encrypted=True),
                    _net("d", security="WPA"),
                    _net("e", security="WPA2-Enterprise"),
                    _net("f", security="OWE")) == [
        "open", "wpa_mixed", "undetermined", "wpa_legacy", "enterprise", "owe",
    ]


def test_an_unknown_label_has_no_class():
    assert security_class(_net("a", security="WEP-something")) is None
    assert _own(_net("a", security="WEP-something"))["security.own"].value["classes_present"] == []


def test_two_nodes_that_disagree_are_inconsistent():
    r = _own(_net("a", security="WPA2"), _net("b", security="WPA2/WPA3"), _net("c", security="WPA2"))
    c = r["security.consistency"]
    assert c.cls == "inconsistent"
    assert c.value["common_label"] == "WPA2"
    assert c.value["differing"] == [{"ap": "b", "band": "5", "label": "WPA2/WPA3"}]


def test_owe_on_6ghz_next_to_transition_is_expected():
    r = _own(_net("a", security="WPA2/WPA3"), _net("b", band="2.4", security="WPA2/WPA3"),
             _net("c", band="6", security="OWE"))
    assert r["security.consistency"].cls == "expected_6ghz"


def test_a_6ghz_label_that_is_not_wpa3_or_owe_is_not_excused():
    r = _own(_net("a", security="WPA2/WPA3"), _net("c", band="6", security="WPA2/WPA3"),
             _net("d", band="6", security="WPA2"))
    assert r["security.consistency"].cls == "inconsistent"


def test_one_label_everywhere_is_consistent():
    r = _own(_net("a", security="WPA3"), _net("b", band="6", security="WPA3"))
    assert r["security.consistency"].cls == "consistent"


def test_tkip_in_the_group_cipher_only():
    rows = _own(_net("a", group_cipher="TKIP", pairwise_ciphers=["CCMP"]))["security.own"].value["bss"]
    assert rows[0]["flags"] == ["tkip"]


def test_sae_ext_key_and_mfp_required():
    rows = _own(_net("a", security="WPA3", mfp="required",
                     akm_suites=["SAE", "SAE-EXT-KEY"]))["security.own"].value["bss"]
    assert rows[0]["flags"] == ["mfp_required", "sae_ext_key"]


def test_an_old_file_bss_asserts_nothing_it_did_not_record():
    old = Network(bssid="a", ssid="home", band="5", freq_mhz=5180, security="WPA2",
                  encrypted=True, signal_dbm=-60.0)          # security-detail fields all None
    row = _own(old)["security.own"].value["bss"][0]
    assert row["not_recorded"] == ["mfp", "group_cipher", "pairwise_ciphers", "akm_suites", "wps"]
    assert (row["class"], row["flags"]) == ("wpa2", [])
