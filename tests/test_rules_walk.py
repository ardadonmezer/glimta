"""Walk-test rules.

Synthetic samples, one per second, go through walktest_report.area_report
and the walk-test digest, exactly as a real walk-test would.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from glimta.core.models import Network
from glimta.core.rules import CATALOG_WALK, evaluate_walktest
from glimta.core.walktest_report import area_report
from glimta.core.walktests import WalkSample

T0 = datetime(2026, 9, 29, 8, 0, 0, tzinfo=timezone.utc)
A, B = "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"


def _s(i, bssid=A, dbm=-60.0, ssid="home", connected=True):
    return WalkSample(
        at_utc=(T0 + timedelta(seconds=i)).isoformat(timespec="seconds"),
        connected=connected, bssid=bssid if connected else None,
        signal_dbm=dbm if connected else None, signal_avg_dbm=None,
        tx_bitrate_mbps=None, rx_bitrate_mbps=None, tx_retries=None, tx_failed=None,
        beacon_loss=None, rx_bytes=None, tx_bytes=None, associated_at_boottime_s=1.0,
        ssid=ssid if connected else None, freq_mhz=5180 if connected else None,
    )


def _run_of(bssid, start, end, dbm=-60.0, ssid="home"):
    return [_s(i, bssid, dbm, ssid) for i in range(start, end)]


def _net(bssid, dbm, ssid="home"):
    return Network(bssid=bssid, ssid=ssid, band="5", channel=36, signal_dbm=dbm)


def _walk(*areas, picked_ssid=None):
    reports = {name: area_report(samples, scan_networks=scan) for name, samples, scan in areas}
    return evaluate_walktest(reports, picked_ssid=picked_ssid).results


def test_every_walk_rule_is_always_present():
    r = _walk(("salon", _run_of(A, 0, 5), None))
    assert tuple(r) == CATALOG_WALK
    empty = evaluate_walktest({}).results
    assert all((x.status, x.reason) == ("unknown", "no_walktest") for x in empty.values())


def test_a_roam_below_minus_75_is_late():
    late = _walk(("salon", _run_of(A, 0, 5, dbm=-76.0) + _run_of(B, 5, 10), None))["walk.roams"]
    assert [(r["from_ap"], r["to_ap"], r["from_dbm"], r["late"]) for r in late.value["roams"]] == [(A, B, -76.0, True)]
    assert late.flags == ("late",)
    ok = _walk(("salon", _run_of(A, 0, 5, dbm=-75.0) + _run_of(B, 5, 10), None))["walk.roams"]
    assert ok.value["roams"][0]["late"] is False and ok.flags == ()


def test_ping_pong_twice_at_59_seconds():
    """Leave A at 10, back to A at 69 (59 s); leave B at 69, back to B at 128 (59 s)."""
    samples = _run_of(A, 0, 10) + _run_of(B, 10, 69) + _run_of(A, 69, 128) + _run_of(B, 128, 135)
    r = _walk(("salon", samples, None))["walk.ping_pong"]
    assert [(x["ap"], x["after_s"]) for x in r.value["returns"]] == [(A, 59.0), (B, 59.0)]
    assert r.cls == "ping_pong"


def test_ping_pong_once_is_no():
    samples = _run_of(A, 0, 10) + _run_of(B, 10, 69) + _run_of(A, 69, 80)
    assert _walk(("salon", samples, None))["walk.ping_pong"].cls == "no"


def test_a_return_after_60_seconds_is_not_counted():
    samples = _run_of(A, 0, 10) + _run_of(B, 10, 70) + _run_of(A, 70, 130) + _run_of(B, 130, 140)
    r = _walk(("salon", samples, None))["walk.ping_pong"]
    assert r.value["returns"] == [] and r.cls == "no"


def test_ping_pong_does_not_cross_areas():
    """Area 1 leaves A at 10; area 2 roams B -> A at 30 (area-relative). Not a
    return: the areas are separate walks. Area 3 has one real return."""
    one = _run_of(A, 0, 10) + _run_of(B, 10, 20)
    two = _run_of(B, 0, 30) + _run_of(A, 30, 40)
    three = _run_of(A, 0, 10) + _run_of(B, 10, 40) + _run_of(A, 40, 50)
    r = _walk(("salon", one, None), ("mutfak", two, None), ("yatak", three, None))["walk.ping_pong"]
    assert [x["area"] for x in r.value["returns"]] == ["yatak"]
    assert r.cls == "no"


def _dropping():
    return _run_of(A, 0, 5) + [_s(5, connected=False), _s(6, connected=False)] + _run_of(A, 7, 10)


def test_a_drop_with_an_own_alternative_at_minus_75():
    r = _walk(("salon", _dropping(), [_net(A, -60.0), _net(B, -75.0)]))["walk.drop_instead_of_roam"]
    assert r.cls == "yes"
    assert r.value["drops"] == [{"area": "salon", "t_s": 5.0, "from_ap": A,
                                 "to_ap": A, "alternative_ap": B, "alternative_dbm": -75.0}]


def test_a_drop_with_the_alternative_at_minus_76_is_no():
    r = _walk(("salon", _dropping(), [_net(A, -60.0), _net(B, -76.0)]))["walk.drop_instead_of_roam"]
    assert r.cls == "no"


def test_the_ap_it_dropped_from_is_not_an_alternative():
    r = _walk(("salon", _dropping(), [_net(A, -50.0), _net("cc:cc", -40.0, ssid="other")]))
    assert r["walk.drop_instead_of_roam"].cls == "no"


def test_a_drop_without_a_closing_scan_is_undecided():
    r = _walk(("salon", _dropping(), None))["walk.drop_instead_of_roam"]
    assert r.value["undecided"] == [{"area": "salon", "t_s": 5.0, "to_ap": A}]
    assert r.cls == "no" and r.value["drops"] == []


def test_sticky():
    """No roam; mean -80 (below -75); own B in the closing scan at -70: 10 dB
    stronger than the mean."""
    r = _walk(("salon", _run_of(A, 0, 10, dbm=-80.0), [_net(A, -80.0), _net(B, -70.0)]))["walk.sticky"]
    assert r.cls == "sticky"
    assert r.value["areas"] == [{"area": "salon", "mean_dbm": -80.0, "better_ap": B, "better_dbm": -70.0,
                                 "better_by_db": 10.0, "connected_band": "5", "better_band": "5"}]


#: A recorded walk-test (an evaluation case): connected on 6 GHz at a mean
#: of -78, an own 5 GHz BSS at -57 in the closing scan.
C029 = {"mean_dbm": -78.0, "better_dbm": -57.0, "better_by_db": 21.0,
        "connected_band": "6", "better_band": "5"}
#: 6 GHz channel 85 (the c029 connected channel) and 5 GHz channel 52.
F6_CH85, F5_CH52 = 6375, 5260


def _on(samples, freq_mhz):
    return [replace(s, freq_mhz=freq_mhz) for s in samples]


def _band_net(bssid, dbm, band, channel):
    return Network(bssid=bssid, ssid="home", band=band, channel=channel, signal_dbm=dbm)


def test_sticky_across_bands_carries_both_bands():
    """c029: the condition does not look at bands; the evidence shows them.
    A same-band own BSS 2 dB stronger (c029's ap_8) is not the better one."""
    C = "cc:cc:cc:cc:cc:cc"
    r = _walk(("salon", _on(_run_of(A, 0, 10, dbm=C029["mean_dbm"]), F6_CH85),
               [_band_net(B, C029["better_dbm"], "5", 52), _band_net(C, -76.0, "6", 85)]))["walk.sticky"]
    assert r.cls == "sticky"
    assert r.value["areas"] == [{"area": "salon", "better_ap": B, **C029}]


def test_sticky_same_band_evidence():
    r = _walk(("salon", _on(_run_of(A, 0, 10, dbm=-80.0), F6_CH85),
               [_band_net(B, -65.0, "6", 37)]))["walk.sticky"]
    (row,) = r.value["areas"]
    assert r.cls == "sticky"
    assert row["connected_band"] == row["better_band"] == "6"
    assert row["better_by_db"] == 15.0


def test_sticky_bands_not_known_are_null():
    """No band on the closing-scan row, no frequency on the samples: the
    fields are null and the class is what it would be with them."""
    unbanded = [replace(s, freq_mhz=None) for s in _run_of(A, 0, 10, dbm=-80.0)]
    r = _walk(("salon", unbanded, [_band_net(B, -70.0, None, None)]))["walk.sticky"]
    assert r.cls == "sticky"
    (row,) = r.value["areas"]
    assert (row["connected_band"], row["better_band"], row["better_by_db"]) == (None, None, 10.0)


def test_sticky_condition_is_the_same_on_every_band():
    """-74 is not below -75: no candidate, whatever the bands (locks the
    rules_version 1 condition)."""
    for net in (_band_net(B, -62.0, "6", 37), _band_net(B, -62.0, "5", 52)):
        r = _walk(("salon", _on(_run_of(A, 0, 10, dbm=-74.0), F6_CH85), [net]))["walk.sticky"]
        assert r.cls == "no" and r.value["areas"] == []


def test_sticky_edges():
    nine = _walk(("salon", _run_of(A, 0, 10, dbm=-80.0), [_net(B, -71.0)]))["walk.sticky"]
    assert nine.cls == "no"
    at_75 = _walk(("salon", _run_of(A, 0, 10, dbm=-75.0), [_net(B, -60.0)]))["walk.sticky"]
    assert at_75.cls == "no"
    # The connected AP itself is not a better one.
    itself = _walk(("salon", _run_of(A, 0, 10, dbm=-80.0), [_net(A, -60.0)]))["walk.sticky"]
    assert itself.cls == "no"


def test_a_roam_elsewhere_rules_out_sticky():
    roamed = ("salon", _run_of(A, 0, 5) + _run_of(B, 5, 10), None)
    weak = ("mutfak", _run_of(A, 0, 10, dbm=-80.0), [_net(B, -65.0)])
    r = _walk(roamed, weak)["walk.sticky"]
    assert r.value["roam_count"] == 1 and r.cls == "no"


def test_areas():
    r = _walk(("salon", _run_of(A, 0, 10, dbm=-60.0), None),
              ("banyo", _run_of(A, 0, 10, dbm=-78.0) + [_s(10, connected=False)], None))["walk.areas"]
    rows = {row["area"]: row for row in r.value["areas"]}
    assert (rows["salon"]["class"], rows["salon"]["drops"], rows["salon"]["connected_ratio"]) == ("adequate", 0, 1.0)
    assert (rows["banyo"]["class"], rows["banyo"]["drops"], rows["banyo"]["signal_mean_dbm"]) == ("weak", 1, -78.0)


@pytest.mark.parametrize("hidden, reason", [
    (True, "own_network_hidden"), (False, "own_network_unnamed"),
    # A line of an older samples.jsonl does not say.
    (None, "own_network_unnamed"),
])
def test_an_own_network_without_a_name(hidden, reason):
    samples = [replace(s, hidden=hidden) for s in _run_of(A, 0, 10, ssid=None)]
    r = _walk(("salon", samples, [_net(B, -60.0)]))
    assert r["walk.drop_instead_of_roam"].reason == reason
    assert r["walk.sticky"].reason == reason
    assert r["walk.areas"].status == "computed"


def test_a_picked_own_network():
    never = [_s(i, connected=False) for i in range(5)]
    picked = evaluate_walktest({"salon": area_report(never, scan_networks=[_net(B, -60.0)])},
                               picked_ssid="home")
    assert picked.subject.to_dict()["own_basis"] == "user_pick"
    assert picked.results["walk.drop_instead_of_roam"].status == "computed"
    nobody = evaluate_walktest({"salon": area_report(never)}).results
    assert nobody["walk.sticky"].reason == "no_own_network"
