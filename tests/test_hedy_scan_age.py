"""What an analysis is told of the age of a scan: the age of each network, and
the product's own verdict on the scan - the one that decides the page's warning
(glimta.core.scan_age), never a second one."""

from __future__ import annotations

import json
from datetime import timezone
from pathlib import Path

import pytest

from glimta.core import anonymise as anonymise_module
from glimta.core.anonymise import anonymise
from glimta.core.hedy_payload import (
    PayloadLeak, build_scan_payload, build_session_payload, build_snapshot_payload, build_walktest_payload,
    check_payload,
)
from glimta.core.models import ScanResult
from glimta.core.models.network import Network
from glimta.core.models.vocabulary import SCAN_FRESHNESS, SOURCE_KINDS
from glimta.core.scan_age import MOSTLY_OLD_MIN_ENTRIES, OLD_AFTER_S, freshness, written_age
from glimta.core.scan_schema import read_record
from glimta.core.walktest_report import area_report
from glimta.web.app import ages_payload

ANDROID = Path(__file__).parent.parent / "fixtures" / "android-snapshot-synthetic-v1.json"
OLD, YOUNG = (40.0, 40.0, 90.5), (1.0, 2.9, 3.0)
#: Ages of a scan's networks; the last list also has the connected network.
SCANS = [(), (40.0,), (40.0, 40.0), OLD, YOUNG, (40.0, 40.0, 1.0), (40.0, 1.0, 1.0), (40.0, 40.0, 1.0, 1.0),
         (15.0, 15.0, 15.0), (15.001,) * 3, (None,) * 4, (40.0, 40.0, None, None), (1.0, 1.0, None)]


def net(n: int, age_s, associated=False) -> Network:
    return Network(bssid=f"02:00:00:00:00:{n:02x}", ssid=f"net-{n}", freq_mhz=2412, band="2.4", channel=1,
                   signal_dbm=-40.0 - n, age_s=age_s, associated=associated)


def result(ages, source="iw:wlan0", minute=0, connected_age=None) -> ScanResult:
    networks = [net(n, age) for n, age in enumerate(ages, 1)]
    if connected_age is not None:
        networks.append(net(99, connected_age, associated=True))
    return ScanResult(networks=networks, interface="wlan0", source=source,
                      scanned_at=f"2026-01-02T10:{minute:02d}:00+00:00")


def sent(scan: ScanResult) -> dict:
    payload, mapping = build_scan_payload(scan.networks, source=scan.source)
    check_payload(payload, mapping)
    return payload


@pytest.mark.parametrize("connected_age", [None, 0.5, 500.0])
@pytest.mark.parametrize("kind", [*SOURCE_KINDS, "another"])
@pytest.mark.parametrize("ages", SCANS, ids=repr)
def test_the_payload_says_stale_exactly_where_the_page_warns(ages, kind, connected_age):
    scan = result(ages, f"{kind}:x", connected_age=connected_age)
    payload, page = sent(scan), ages_payload(scan)
    assert payload["scan_freshness"] in SCAN_FRESHNESS
    assert (payload["scan_freshness"] == "stale") is page["mostly_old"]
    # The age the warning names, and only beside it.
    assert payload.get("stale_after_s") == (OLD_AFTER_S if page["mostly_old"] else None)
    if page["mostly_old"]:
        assert written_age(payload["stale_after_s"])._asdict() == page["old_after"]


def test_the_threshold_is_the_modules_own(monkeypatch):
    """No copy of it: what the page is told and what is sent move together."""
    from glimta.core import scan_age

    scan = result((10.0,) * 3)
    assert sent(scan)["scan_freshness"] == "fresh"
    monkeypatch.setattr(scan_age, "OLD_AFTER_S", 5)
    payload = sent(scan)
    assert ages_payload(scan)["mostly_old"] is True
    assert (payload["scan_freshness"], payload["stale_after_s"]) == ("stale", 5)


def test_an_age_is_whole_seconds_and_absent_where_it_is_not_known():
    networks = sent(result((0.0, 3.99, 150.4, None)))["networks"]
    assert [n.get("age_s", "absent") for n in networks] == [0, 3, 150, "absent"]
    assert all(type(n["age_s"]) is int for n in networks[:3])


def test_a_scan_without_ages_has_no_age_and_an_unknown_verdict():
    payload = sent(result((None, None, None, None)))
    assert "age_s" not in json.dumps(payload) and "stale_after_s" not in payload
    assert payload["scan_freshness"] == "unknown"


@pytest.mark.parametrize("ages, verdict", [(YOUNG[:MOSTLY_OLD_MIN_ENTRIES - 1], "unknown"), (YOUNG, "fresh")])
def test_fresh_takes_as_many_ages_as_stale_does(ages, verdict):
    assert freshness(result(ages).networks, "iw") == verdict


def test_the_connected_network_alone_says_nothing_of_the_scan():
    assert sent(result((1.0, 1.0), connected_age=0.1))["scan_freshness"] == "unknown"


# --- a source whose time is that of the delivery ----------------------------------


@pytest.mark.parametrize("source", ["wifimanager:api37", "another:x", None])
def test_young_ages_of_a_source_that_may_not_mean_the_hearing_are_not_fresh(source):
    payload, _ = build_scan_payload(result(YOUNG).networks, source=source)
    assert payload["scan_freshness"] == "unknown"


def test_the_scans_of_the_android_file_are_of_unknown_age():
    for scan in json.loads(ANDROID.read_text(encoding="utf-8"))["scans"]:
        read = read_record(scan).result
        payload = sent(read)
        assert payload["source_kind"] == "wifimanager" and payload["scan_freshness"] == "unknown"
        assert "age_s" not in json.dumps(payload)
        # The page: no age at any network, and no warning.
        page = ages_payload(read)
        assert set(page["entries"]) == {None} and page["mostly_old"] is False


# --- blocks of several scans --------------------------------------------------------


def test_a_session_has_the_last_scans_verdict_and_counts_them_all():
    scans = [result(YOUNG, minute=0), result(OLD, minute=1), result((None,) * 3, minute=2), result(OLD, minute=3)]
    payload, mapping = build_session_payload(scans, tz=timezone.utc)
    check_payload(payload, mapping)
    assert payload["session"]["scans_by_freshness"] == {"fresh": 1, "stale": 2, "unknown": 1}
    assert sum(payload["session"]["scans_by_freshness"].values()) == payload["session"]["scan_count"]
    assert (payload["scan_freshness"], payload["stale_after_s"]) == ("stale", 15)
    assert [n["age_s"] for n in payload["networks"]] == [40, 40, 90]


def test_a_snapshot_counts_the_scans_it_counts_and_gives_no_age_of_the_merged_list():
    scans = [result(OLD, minute=n) for n in range(2)] + [result(YOUNG, minute=2)]
    for index, scan in enumerate(scans):
        for network in scan.networks:
            network.last_seen_boottime_s = 100.0 + index
    payload, mapping = build_snapshot_payload(scans, "s", tz=timezone.utc)
    check_payload(payload, mapping)
    block = payload["snapshot"]
    # The reference scan, an old one, is not in "n" and not in the count.
    assert block["n"] == 2 and block["scans_by_freshness"] == {"fresh": 1, "stale": 1, "unknown": 0}
    assert "age_s" not in json.dumps(payload)
    assert not {"scan_freshness", "stale_after_s"} & set(payload)


def test_a_walk_test_has_the_count_only_where_it_was_given():
    report = area_report([], [net(1, 40.0)])
    for given in ({"fresh": 0, "stale": 1, "unknown": 0}, None):
        if given is None:
            del report["surroundings"]["scans_by_freshness"]
        else:
            report["surroundings"]["scans_by_freshness"] = given
        payload, mapping = build_walktest_payload({"a": report}, tz=timezone.utc)
        check_payload(payload, mapping)
        assert payload["walktest"]["areas"][0]["surroundings"].get("scans_by_freshness") == given


# --- what does not change -------------------------------------------------------------


def test_the_anonymised_file_keeps_its_shape():
    """The .anon.json share file is anonymise()'s own payload."""
    payload, _ = anonymise(result(OLD).networks, source="iw:wlan0")
    assert set(payload) == {"payload_version", "source_kind", "networks"}
    assert "age_s" not in json.dumps(payload) and "scan_age" not in vars(anonymise_module)


@pytest.mark.parametrize("word", SCAN_FRESHNESS)
def test_a_network_named_like_a_verdict(word):
    """It can be sent, and its name in a free field is still a leak."""
    scan = result(OLD if word == "stale" else YOUNG if word == "fresh" else ())
    scan.networks.append(net(50, None))
    scan.networks[-1].ssid = word
    payload, mapping = build_scan_payload(scan.networks, source=scan.source)
    assert payload["scan_freshness"] == word and word in mapping.ssids.values()
    check_payload(payload, mapping)
    for key in ("note", "freshness", "source_kind"):
        with pytest.raises(PayloadLeak):
            check_payload({**payload, key: word}, mapping)
