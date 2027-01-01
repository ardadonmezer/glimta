"""The single-scan Hedy payload: anonymised scan + tokenised findings.

The sweeps run over the WHOLE payload, findings included: no SSID, no BSSID in
any spelling, nothing MAC-shaped at all. And the tokens in the findings must be
the tokens of the network entries they talk about.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core.anonymise import PAYLOAD_VERSION
from glimta.core.hedy_payload import BSSID_KEYS, build_scan_payload, scan_card_phy
from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.rules import CATALOG
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from test_rules_foundation import PAIRS, scan_and_link

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
KEYS = ("F1", "F2", "F3", "F4")
_MAC = [
    r"(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b",
    r"(?i)\b([0-9a-f]{2}-){5}[0-9a-f]{2}\b",
    r"(?i)\b[0-9a-f]{12}\b",
]


def _payload(key):
    networks, link = scan_and_link(key)
    payload, _ = build_scan_payload(networks, link=link, source="mock:x")
    return networks, link, payload


def _ap_tokens(value, under=False):
    """Every value under a BSSID key, anywhere in the findings."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _ap_tokens(v, under or k in BSSID_KEYS)
    elif isinstance(value, list):
        for v in value:
            yield from _ap_tokens(v, under)
    elif under and isinstance(value, str):
        yield value


def test_the_version_and_the_keys():
    _, _, payload = _payload("F1")
    assert PAYLOAD_VERSION == 4 and payload["payload_version"] == 4
    assert set(payload) == {"payload_version", "source_kind", "networks", "link", "findings", "scan_freshness"}
    findings = payload["findings"]
    assert set(findings) == {"rules_version", "subject", "results"}
    assert findings["rules_version"] == 6
    assert tuple(findings["results"]) == CATALOG


@pytest.mark.parametrize("key", KEYS)
def test_nothing_identifying_survives_anywhere(key):
    networks, link, payload = _payload(key)
    blob = json.dumps(payload)
    for n in networks:
        if n.ssid:
            assert json.dumps(n.ssid) not in blob, n.ssid
        for form in (n.bssid, n.bssid.upper(), n.bssid.replace(":", ""), n.bssid.replace(":", "-")):
            assert form not in blob
    if link.ssid:
        assert json.dumps(link.ssid) not in blob
    for pattern in _MAC:
        assert not re.search(pattern, blob), pattern


def test_the_sweep_has_teeth():
    """The same MAC sweep over the RAW findings must find something."""
    from glimta.core.rules import evaluate_scan

    networks, link = scan_and_link("F1")
    raw = json.dumps(evaluate_scan(networks, link).to_dict())
    assert any(re.search(p, raw) for p in _MAC)


@pytest.mark.parametrize("key", KEYS)
def test_finding_tokens_are_the_network_tokens(key):
    _, _, payload = _payload(key)
    known = {n["ap"] for n in payload["networks"]} | {payload["link"].get("ap")}
    tokens = list(_ap_tokens(payload["findings"]["results"]))
    assert tokens, "no ap token in the findings at all"
    _, mapping = build_scan_payload(*scan_and_link(key))
    _only_bssids_in(mapping)
    assert set(tokens) <= known
    subject = payload["findings"]["subject"]
    connected = next(n for n in payload["networks"] if n["ap"] == subject["connected_ap"])
    assert subject["own_token"] == connected["token"] == payload["link"]["token"]


def test_a_hidden_own_network_keeps_its_hidden_token():
    nets = [Network(bssid="02:00:00:00:00:01", ssid=None, hidden=True, band="5", channel=36,
                    freq_mhz=5180, signal_dbm=-60.0, width_mhz=20, center_freq_mhz=5180)]
    link = Link(connected=True, bssid="02:00:00:00:00:01", ssid=None, hidden=True, band="5",
                channel=36, freq_mhz=5180, signal_dbm=-60.0)
    payload, _ = build_scan_payload(nets, link=link)
    assert payload["findings"]["subject"]["own_token"] == payload["networks"][0]["token"]
    assert payload["findings"]["subject"]["connected_ap"] == payload["networks"][0]["ap"]


def test_the_default_mock_disconnected_and_picked():
    """F5-style: no connection, a picked network. The own token is the
    picked network's token, and no connected_ap."""
    networks, link = scan_and_link("F5")
    payload, _ = build_scan_payload(networks, link=link, picked_ssid=networks[1].ssid)
    subject = payload["findings"]["subject"]
    assert subject["connected_ap"] is None
    assert subject["own_token"] == payload["networks"][1]["token"]


# --- the preview route ------------------------------------------------------------


def _preview(scanner):
    with TestClient(create_app(scanner)) as c:
        c.get("/api/scan")
        c.get("/api/link")
        response = c.get("/api/anonymised")
    assert response.status_code == 200
    return response.json()


def test_the_default_mock_preview_carries_findings_without_card_flags():
    """The default mock scans on phy#1, which the recorded `iw phy` does not
    list: no card flags, basis none."""
    payload = _preview(MockScanner())
    cand = payload["findings"]["results"]["channel.candidates"]
    assert cand["status"] == "computed" and cand["value"]["basis"] == "none"


def _paired():
    """The 2026-09-17 recording set: scan, link, iw dev and iw phy of the
    same machine and moment - wlp2s0 is phy#0 there, and phy0 is in the phy
    recording. Existing fixtures; no new pairing was needed."""
    return MockScanner(
        scan_fixture=FIXTURES / "ax210-scan-paired.txt",
        dev_fixture=FIXTURES / "ax210-ax56-iw-dev-paired.txt",
        link_fixture=FIXTURES / "ax210-link-paired.txt",
        phy_fixture=FIXTURES / "ax210-ax56-iw-phy-paired.txt",
    )


def test_a_matching_phy_recording_gives_the_card_flags():
    scanner = _paired()
    assert scan_card_phy(scanner, "wlp2s0").phy == "phy0"
    payload = _preview(scanner)
    assert payload["findings"]["results"]["channel.candidates"]["value"]["basis"] == "adapter_flags"


def test_a_failing_phy_read_never_breaks_the_preview():
    """raw_phy raises only once the page is loaded: /api/link's interface
    listing reads it too, and that older path is not what is under test
    (RealScanner.raw_phy catches its own errors)."""
    armed = False

    class Broken(MockScanner):
        def raw_phy(self):
            if armed:
                raise OSError("iw phy exploded")
            return super().raw_phy()

    broken = Broken(
        scan_fixture=FIXTURES / "ax210-scan-paired.txt",
        dev_fixture=FIXTURES / "ax210-ax56-iw-dev-paired.txt",
        link_fixture=FIXTURES / "ax210-link-paired.txt",
        phy_fixture=FIXTURES / "ax210-ax56-iw-phy-paired.txt",
    )
    with TestClient(create_app(broken)) as c:
        c.get("/api/scan")
        c.get("/api/link")
        armed = True
        response = c.get("/api/anonymised")
    assert response.status_code == 200
    # This pairing WOULD give adapter_flags (test above); the failure gives none.
    assert response.json()["findings"]["results"]["channel.candidates"]["value"]["basis"] == "none"
    assert scan_card_phy(broken, "wlp2s0") is None


# --- session, snapshot and walk-test payloads ------------------------------------

from datetime import datetime, timedelta, timezone  # noqa: E402
from zoneinfo import ZoneInfo  # noqa: E402

from glimta.core.anonymise import Mapping, deanonymise, tokenise_text  # noqa: E402
from glimta.core.hedy_payload import (  # noqa: E402
    build_session_payload,
    build_snapshot_payload,
    build_walktest_payload,
)
from glimta.core.models import ScanResult  # noqa: E402
from glimta.core.rules import CATALOG_SERIES, CATALOG_WALK  # noqa: E402
from glimta.core.snapshot_report import snapshot_aps  # noqa: E402
from glimta.core.walktest_report import area_report  # noqa: E402
from test_session_summary import A as S_A, B as S_B, D as S_D, E as S_E, X as S_X  # noqa: E402
from test_session_summary import _session_scans  # noqa: E402
from test_rules_walk import _net as _wnet, _run_of, _s  # noqa: E402

_DATE = re.compile(r"\d{4}-\d{2}-\d{2}|T\d{2}:\d{2}|\d{2}:\d{2}:\d{2}")


#: The record's own times are the one place a date may stand.
_RECORD_TIME = re.compile(r'"(?:started_at|ended_at|scanned_at)": "\d{4}-\d{2}-\d{2}T\d{2}:\d{2}[+-]\d{2}:\d{2}"')


def _no_leaks(blob: str, names=(), extra=()):
    blob = _RECORD_TIME.sub('"<time>": null', blob)
    for pattern in _MAC:
        assert not re.search(pattern, blob), pattern
    assert not _DATE.search(blob), _DATE.search(blob)
    for forbidden in ("+00:00", "+02:00", "Europe", "UTC", "wlan0", "wlp2s0", *names, *extra):
        assert forbidden not in blob, forbidden


def _only_bssids_in(mapping):
    """Every ap token stands for a BSSID - nothing else was tokenised as one."""
    mac = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
    assert all(mac.match(b) for b in mapping.aps.values()), mapping.aps


def _session():
    scans = _session_scans()
    link = Link(connected=True, bssid=S_A, ssid="net-1", band="2.4", channel=6, freq_mhz=2437,
                signal_dbm=-70.0)
    return scans, link


def test_the_session_payload():
    scans, link = _session()
    payload, mapping = build_session_payload(scans, last_link=link, tz=ZoneInfo("Europe/Stockholm"))
    assert set(payload) == {"payload_version", "source_kind", "networks", "link", "session", "findings",
                            "scan_freshness"}
    assert set(payload["session"]) == {"started_at", "ended_at", "seen_basis", "connection_basis", "scan_count",
                                       "duration_s", "interval_s_median", "scans_by_freshness", "scans", "aps",
                                       "missing"}
    # The first and the last scan's times, local with the offset, to the minute (08:00:00Z .. +220 s, CEST).
    assert (payload["session"]["started_at"], payload["session"]["ended_at"]) == (
        "2026-09-29T10:00+02:00", "2026-09-29T10:03+02:00")
    assert set(payload["session"]["scans"][0]) == {"index", "t_s", "local_hhmm", "connection", "connected_ap",
                                                      "connected_aps", "count"}
    assert set(payload["session"]["aps"][0]) == {
        "ap", "token", "hidden", "bands_seen", "channels_seen", "seen", "scans", "first_seen_t_s",
        "last_seen_t_s", "absences", "channel_changes", "signal_min_dbm", "signal_max_dbm",
        "signal_mean_dbm", "connected_in", "connection_unknown_in"}
    assert set(payload["findings"]) == {"rules_version", "subject", "results", "series_subject"}
    assert tuple(payload["findings"]["results"]) == CATALOG + CATALOG_SERIES
    # scanned_at 08:00:00Z .. +220 s, in Stockholm (CEST).
    assert [s["local_hhmm"] for s in payload["session"]["scans"]] == [
        "10:00", "10:00", "10:01", "10:01", "10:02", "10:03", "10:03"]
    _no_leaks(json.dumps(payload), names=[f"net-{i}" for i in range(1, 6)])


def test_session_tokens_are_one_map():
    scans, link = _session()
    payload, mapping = build_session_payload(scans, last_link=link, tz=timezone.utc)
    # Session APs in first-seen order: A, B, X, D, E - each ap token must be
    # the returned map's token for that BSSID, like the networks entries.
    assert [mapping.aps[ap["ap"]] for ap in payload["session"]["aps"]] == [S_A, S_B, S_X, S_D, S_E]
    net_tokens = {n["ap"]: n["token"] for n in payload["networks"]}
    for ap in payload["session"]["aps"]:
        if ap["ap"] in net_tokens:
            assert ap["token"] == net_tokens[ap["ap"]]
    for s in payload["session"]["scans"]:
        assert s["connected_aps"] == ([s["connected_ap"]] if s["connected_ap"] else [])
    connected = [s["connected_ap"] for s in payload["session"]["scans"]]
    assert [mapping.aps[c] if c else None for c in connected] == [S_A, S_A, S_A, S_B, S_B, S_B, None]
    # Own network: the last scan's subject (link to A) and the series' (A's
    # network, connected most often - tie with B, A first).
    a_token = next(n["token"] for n in payload["networks"] if mapping.aps[n["ap"]] == S_A)
    assert payload["findings"]["subject"]["own_token"] == a_token
    assert payload["findings"]["series_subject"]["own_token"] == a_token
    results = payload["findings"]["results"]
    assert set(_ap_tokens(results)) <= set(mapping.aps)
    _only_bssids_in(mapping)
    absent = results["series.own_absent"]
    assert absent["status"] == "computed" or absent["reason"] != "no_own_network"


def test_the_counts_of_a_walk_test_are_not_sent_known_or_unknown():
    """The retry, failure and beacon sums stay on this machine, so an area
    where they are unknown is sent byte for byte like one where they are 0."""
    samples = [dataclasses.replace(_s(i), tx_retries=0, tx_failed=0, beacon_loss=0) for i in range(5)]
    unknown = area_report([dataclasses.replace(s, associated_at_boottime_s=None) for s in samples])
    assert unknown["reliability"]["tx_retries_delta"] is None
    known = {**unknown, "reliability": area_report(samples)["reliability"]}
    assert known["reliability"]["tx_retries_delta"] == 0
    first, second = (json.dumps(build_walktest_payload({"room": r}, tz=timezone.utc)[0]) for r in (unknown, known))
    assert first == second
    assert "retries" not in first and "beacon_loss" not in first


def test_the_drops_of_an_area_without_a_sample_are_sent_as_unknown():
    payload, _ = build_walktest_payload({"room": area_report([]), "hall": area_report([_s(0)])}, tz=timezone.utc)
    room, hall = payload["walktest"]["areas"]
    assert room["connection"]["drops"] == {"count": None, "disconnected_s": None}
    assert hall["connection"]["drops"] == {"count": 0, "disconnected_s": 0.0}
    rows = payload["findings"]["results"]["walk.areas"]["value"]["areas"]
    assert [row["drops"] for row in rows] == [None, 0]


def test_a_given_mapping_is_reused():
    scans, link = _session()
    first, mapping = build_scan_payload(scans[-1].networks, link=link)
    second, same = build_session_payload(scans, last_link=link, tz=timezone.utc, mapping=mapping)
    assert same is mapping
    assert [n["ap"] for n in first["networks"]] == [n["ap"] for n in second["networks"]]
    assert [n["token"] for n in first["networks"]] == [n["token"] for n in second["networks"]]


def _snapshot():
    scans = []
    for i in range(3):
        nets = [Network(bssid="02:00:00:00:01:01", ssid="snap-home", band="5", channel=36,
                        freq_mhz=5180, width_mhz=20, center_freq_mhz=5180,
                        signal_dbm=-50.0, last_seen_boottime_s=100.0 + i),
                Network(bssid="02:00:00:00:01:02", ssid="snap-other", band="5", channel=40,
                        freq_mhz=5200, width_mhz=20, center_freq_mhz=5200,
                        signal_dbm=-60.0, last_seen_boottime_s=100.0)]
        scans.append(ScanResult(networks=nets, interface="wlp2s0", source="iw:wlp2s0",
                                scanned_at=(datetime(2026, 9, 29, 8, 0, tzinfo=timezone.utc)
                                            + timedelta(seconds=i)).isoformat()))
    connection = {"connected": True, "bssid": "02:00:00:00:01:01", "ssid": "snap-home",
                  "band": "5", "channel": 36}
    return scans, connection


def test_the_snapshot_payload():
    scans, connection = _snapshot()
    payload, mapping = build_snapshot_payload(scans, "2026-09-29T10-00-00", connection_start=connection,
                                              connection_end=connection)
    assert set(payload) == {"payload_version", "source_kind", "networks", "snapshot", "findings"}
    block = payload["snapshot"]
    assert set(block) == {"started_at", "ended_at", "seen_basis", "findings_basis", "n", "aps", "uncomputable", "connection_start",
                          "connection_end", "scans_by_freshness"}
    assert (block["seen_basis"], block["n"], block["uncomputable"]) == ("fresh", 2, None)
    assert set(block["aps"][0]) == {
        "ap", "token", "hidden", "hidden_in_some", "band", "channel", "tokens_seen", "bands_seen",
        "channels_seen", "heard", "scans", "mean_signal_dbm", "min_signal_dbm", "max_signal_dbm",
        "per_snapshot"}
    assert set(block["connection_end"]) == {"connected", "ap", "token", "band", "channel"}
    home = next(n for n in payload["networks"] if mapping.aps[n["ap"]] == "02:00:00:00:01:01")
    assert block["connection_end"]["ap"] == home["ap"] and block["connection_end"]["token"] == home["token"]
    assert payload["findings"]["subject"]["own_token"] == home["token"]
    assert {a["ap"]: a["heard"] for a in block["aps"]}[home["ap"]] == 2
    _no_leaks(json.dumps(payload), names=["snap-home", "snap-other"], extra=["2026-09-29T10-00-00"])
    _only_bssids_in(mapping)


def test_a_snapshot_says_that_its_findings_are_of_all_its_scans():
    """Three access points in the scans, two in the last one: both lists and
    the counts of the findings have the three, and the block says so. The
    other kinds have one list and one count, and no such key."""
    scans, connection = _snapshot()
    scans[-1].networks[0].generation = 6
    gone = dataclasses.replace(scans[0].networks[1], bssid=scans[0].networks[1].bssid[:-1] + "3", ssid="snap-gone", signal_dbm=-55.0)
    for scan in scans[:2]:
        scan.networks.append(dataclasses.replace(gone, last_seen_boottime_s=scan.networks[0].last_seen_boottime_s))
    payload, _ = build_snapshot_payload(scans, "s", connection_end=connection)
    block, results = payload["snapshot"], payload["findings"]["results"]
    assert block["findings_basis"] == "all_scans"
    heard = [ap["ap"] for ap in block["aps"]]
    assert len(scans[-1].networks) == 2 and len(heard) == 3 and [n["ap"] for n in payload["networks"]] == heard
    assert results["density.band"]["value"]["per_band"]["5"]["total"] == 3
    assert sum(results["generation.connected"]["value"]["visible"].values()) == 3
    for other in (build_scan_payload(scans[-1].networks)[0], build_session_payload(scans, tz=timezone.utc)[0]):
        assert "findings_basis" not in json.dumps(other)


@pytest.mark.parametrize("said, reason", [
    ({"hidden": True}, "own_network_hidden"), ({"hidden": False}, "own_network_unnamed"),
    # A snapshot written before the key existed does not say.
    ({}, "own_network_unnamed"),
])
def test_the_snapshot_payload_of_a_connection_without_a_name(said, reason):
    """The access point is not in the scans, so only the record can say it."""
    scans, connection = _snapshot()
    connection = {**connection, "bssid": connection["bssid"][:-1] + "3", "ssid": None, **said}
    payload, mapping = build_snapshot_payload(scans, "s", connection_end=connection)
    end, findings = payload["snapshot"]["connection_end"], payload["findings"]
    assert set(end) == {"connected", "ap", "token", "band", "channel"}
    assert findings["subject"]["own_token"] == end["token"] and mapping.ssids[end["token"]] is None
    assert {row["reason"] for row in findings["results"].values() if (row.get("reason") or "").startswith("own_network")} == {reason}


_THREE_NAMES = {"-01": ("shows-one", False), "-02": (None, True), "-03": (None, False)}


def _entries_by_name():
    """(the block, its network / access-point entries as {address: entry}) of
    each kind of block, with one named, one hidden and one unnamed network."""
    nets = [Network(bssid="02:00:00:00:02" + tail.replace("-", ":"), ssid=ssid, hidden=hidden, band="5", channel=36,
                    freq_mhz=5180, width_mhz=20, center_freq_mhz=5180, signal_dbm=-60.0, last_seen_boottime_s=100.0)
            for tail, (ssid, hidden) in _THREE_NAMES.items()]
    scans = [ScanResult(networks=nets, interface="wlp2s0", source="iw:wlp2s0",
                        scanned_at=f"2026-09-29T08:00:0{i}+00:00") for i in range(2)]
    walk = area_report([_s(0)], nets)
    for name, (payload, mapping), rows in (
        ("scan", build_scan_payload(nets), lambda p: p["networks"]),
        ("session networks", build_session_payload(scans, tz=timezone.utc), lambda p: p["networks"]),
        ("session", build_session_payload(scans, tz=timezone.utc), lambda p: p["session"]["aps"]),
        ("snapshot networks", build_snapshot_payload(scans, "s"), lambda p: p["networks"]),
        ("snapshot", build_snapshot_payload(scans, "s"), lambda p: p["snapshot"]["aps"]),
        ("walk test", build_walktest_payload({"a": walk}),
         lambda p: p["walktest"]["areas"][0]["surroundings"]["networks"]),
    ):
        yield name, {mapping.aps[row["ap"]][-3:].replace(":", "-"): row for row in rows(payload)}


def test_a_network_without_a_name_is_marked_on_its_own_entry_in_every_block():
    """Marked: no name and nothing says hidden. A named or a hidden network
    has no such key at all, and nothing else about an entry changes."""
    blocks = dict(_entries_by_name())
    assert len(blocks) == 6
    for name, entries in blocks.items():
        assert {tail: entry.get("unnamed", "no key") for tail, entry in entries.items()} == {
            "-01": "no key", "-02": "no key", "-03": True}, name
        assert set(entries["-03"]) - {"unnamed"} == set(entries["-02"]) == set(entries["-01"]), name
        assert [entries[tail]["hidden"] for tail in _THREE_NAMES] == [False, True, False], name


def test_a_network_around_a_walk_test_says_whether_it_is_hidden():
    """True or false on every entry, from a closing scan and from a closing
    snapshot. A row that does not say it (an older walk) is not called hidden."""
    nets = [dataclasses.replace(_net_without_name(i, hidden), ssid=ssid, last_seen_boottime_s=9.0)
            for i, (ssid, hidden) in enumerate(_THREE_NAMES.values())]
    scans = [ScanResult(networks=nets, scanned_at=f"2026-09-29T08:00:0{i}+00:00") for i in range(2)]
    silent = area_report([_s(0)], nets)
    for row in silent["surroundings"]["networks"]:
        row.pop("hidden", None)
    for report, said in ((area_report([_s(0)], nets), [False, True, False]),
                         (area_report([_s(0)], snapshot_aps=snapshot_aps(scans, "s")), [False, True, False]),
                         (silent, [False, False, False])):
        payload, mapping = build_walktest_payload({"a": report})
        rows = {mapping.aps[row["ap"]]: row["hidden"] for row in payload["walktest"]["areas"][0]["surroundings"]["networks"]}
        assert [rows[n.bssid] for n in nets] == said


def test_the_marked_entries_are_as_many_as_the_unnamed_count():
    scans = [_net_without_name(i, hidden) for i, hidden in enumerate((True, False, False))]
    payload, _ = build_scan_payload(scans)
    counted = payload["findings"]["results"]["density.band"]["value"]["per_band"]["5"]
    assert (counted["unnamed"], counted["hidden"]) == (2, 1)
    assert sum(entry.get("unnamed", False) for entry in payload["networks"]) == counted["unnamed"]


def _net_without_name(i, hidden):
    return Network(bssid=f"02:00:00:00:03:0{i}", ssid=None, hidden=hidden, band="5", channel=36, freq_mhz=5180,
                   width_mhz=20, center_freq_mhz=5180, signal_dbm=-60.0)


def test_an_older_snapshot_of_a_network_its_scans_call_hidden():
    scans, connection = _snapshot()
    for scan in scans:
        scan.networks[0].ssid, scan.networks[0].hidden = None, True
    payload, _ = build_snapshot_payload(scans, "s", connection_end={**connection, "ssid": None})
    assert payload["findings"]["results"]["own.summary"]["reason"] == "own_network_hidden"


def test_area_tokens_continue_across_walktests_in_one_conversation():
    first = {"a1": area_report(_run_of(A_W, 0, 5)), "a2": area_report(_run_of(A_W, 0, 5))}
    second = {"b1": area_report(_run_of(B_W, 0, 5))}
    p1, mapping = build_walktest_payload(first, area_names={"a1": "Ayse odasi", "a2": "mutfak"})
    p2, same = build_walktest_payload(second, mapping=mapping, area_names={"b1": "Ayse odasi"})
    assert same is mapping
    assert [a["area"] for a in p1["walktest"]["areas"]] == ["area_1", "area_2"]
    assert [a["area"] for a in p2["walktest"]["areas"]] == ["area_3"]
    assert mapping.areas == {"area_1": "Ayse odasi", "area_2": "mutfak", "area_3": "Ayse odasi"}
    for payload in (p1, p2):
        blob = json.dumps(payload)
        assert "Ayse" not in blob and "mutfak" not in blob
        assert not any(f'"{area_id}"' in blob for area_id in ("a1", "a2", "b1"))
    assert deanonymise("area_3 is weaker than area_1", mapping) == "Ayse odasi is weaker than Ayse odasi"


def test_a_network_the_walk_was_connected_to_is_learned_after_the_block():
    """The guest network the walk roamed to is neither the own network nor
    in a closing scan, so the block never names it; the map still learns
    it - after the block, so it takes the next number and no token in the
    block moves - and a typed question naming it is tokenised."""
    areas = {"a1": area_report(_run_of(A_W, 0, 6) + _run_of(B_W, 6, 8, ssid="guest-net"))}
    payload, mapping = build_walktest_payload(areas)
    assert "guest-net" not in json.dumps(payload)
    own = payload["findings"]["subject"]["own_token"]
    assert list(mapping.ssids.items()) == [(own, "home"), ("network_2", "guest-net")]
    assert tokenise_text("home or guest-net?", mapping) == f"{own} or network_2?"


def test_the_walktest_payload():
    areas = {
        "Ayse odasi": area_report(_run_of(A_W, 0, 5, dbm=-76.0) + _run_of(B_W, 5, 10)),
        "mutfak": area_report(_run_of(A_W, 0, 5) + [_s(5, connected=False), _s(6, connected=False)]
                              + _run_of(A_W, 7, 10),
                              scan_networks=[_wnet(A_W, -60.0), _wnet(B_W, -70.0)]),
    }
    payload, mapping = build_walktest_payload(areas)
    assert set(payload) == {"payload_version", "walktest", "findings"}
    assert payload["payload_version"] == 4
    names = [a["area"] for a in payload["walktest"]["areas"]]
    assert names == ["area_1", "area_2"]
    assert set(payload["walktest"]["areas"][0]) == {"area", "connection", "signal", "events", "surroundings"}
    roam = payload["walktest"]["areas"][0]["events"][0]
    assert set(roam) == {"t_s", "kind", "from_ap", "to_ap", "from_dbm", "to_dbm"}
    assert (mapping.aps[roam["from_ap"]], mapping.aps[roam["to_ap"]]) == (A_W, B_W)
    # A drop names where the device landed, as an ap token (A again here).
    drop = next(e for e in payload["walktest"]["areas"][1]["events"] if e["kind"] == "drop")
    assert (mapping.aps[drop["from_ap"]], mapping.aps[drop["to_ap"]]) == (A_W, A_W)
    net = payload["walktest"]["areas"][1]["surroundings"]["networks"][0]
    assert set(net) == {"token", "ap", "hidden", "band", "channel", "signal_dbm", "heard_count", "same_channel"}
    results = payload["findings"]["results"]
    assert tuple(results) == CATALOG_WALK
    assert results["walk.roams"]["value"]["roams"][0]["area"] == "area_1"
    assert set(_ap_tokens(results)) <= set(mapping.aps)
    _only_bssids_in(mapping)
    assert payload["findings"]["subject"]["own_token"] == net["token"]   # "home"
    _no_leaks(json.dumps(payload), names=["Ayse", "odasi", "mutfak", "home"])


A_W, B_W = "aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"


# --- when a record was taken ---------------------------------------------------------------

STOCKHOLM = ZoneInfo("Europe/Stockholm")
_LOCAL_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}[+-]\d{2}:\d{2}")


def test_local_time():
    from glimta.core.hedy_payload import local_time

    assert local_time("2026-09-29T08:00:00+00:00", STOCKHOLM) == "2026-09-29T10:00+02:00"
    assert local_time("2026-12-01T08:00:00.123456+00:00", STOCKHOLM) == "2026-12-01T09:00+01:00"
    assert local_time(datetime(2026, 9, 29, 8, 0, tzinfo=timezone.utc), timezone.utc) == "2026-09-29T08:00+00:00"
    # To the minute. The seconds are dropped - not rounded up, not sent as ":00".
    assert local_time("2026-09-18T19:12:03+00:00", STOCKHOLM) == "2026-09-18T21:12+02:00"
    assert local_time("2026-09-18T19:12:59.999+00:00", STOCKHOLM) == "2026-09-18T21:12+02:00"
    assert local_time("2026-09-18T23:59:59+02:00", STOCKHOLM) == "2026-09-18T23:59+02:00"
    # A time recorded without a zone is this machine's wall clock; it gains the offset, not a shift.
    assert _LOCAL_TIME.fullmatch(local_time("2026-09-29T11:00:00"))
    assert local_time("2026-09-29T11:00:42").startswith("2026-09-29T11:00") and ":42" not in local_time("2026-09-29T11:00:42")
    for nothing in (None, "", "yesterday", 5):
        assert local_time(nothing) is None


def test_a_single_scan_says_when_it_was_taken():
    networks, link = scan_and_link("F1")
    payload, _ = build_scan_payload(networks, link=link, scanned_at="2026-09-17T07:30:05+00:00", tz=STOCKHOLM)
    assert payload["scanned_at"] == "2026-09-17T09:30+02:00"
    # A scan whose time is not known says nothing about it.
    bare, _ = build_scan_payload(networks, link=link)
    assert "scanned_at" not in bare
    _no_leaks(json.dumps(payload))


def test_a_session_says_when_it_ran():
    scans, link = _session()
    # The session's own times (its meta's) win over the scans'.
    payload, _ = build_session_payload(scans, last_link=link, tz=STOCKHOLM,
                                       started_at="2026-09-29T07:59:58+00:00", ended_at="2026-09-29T08:05:00+00:00")
    assert (payload["session"]["started_at"], payload["session"]["ended_at"]) == (
        "2026-09-29T09:59+02:00", "2026-09-29T10:05+02:00")
    # An already built summary has no scans to read a time from: null, not a guess.
    from glimta.core.session_summary import summarize_session

    payload, _ = build_session_payload(summarize_session(scans, STOCKHOLM), last_scan=scans[-1], last_link=link)
    assert (payload["session"]["started_at"], payload["session"]["ended_at"]) == (None, None)
    assert "scanned_at" not in payload


def test_a_snapshot_says_when_it_was_taken():
    scans, connection = _snapshot()
    payload, _ = build_snapshot_payload(scans, "2026-09-29T10-00-00", connection_start=connection, tz=STOCKHOLM)
    # Without the meta's times: the first scan's, and no end.
    assert (payload["snapshot"]["started_at"], payload["snapshot"]["ended_at"]) == ("2026-09-29T10:00+02:00", None)
    payload, _ = build_snapshot_payload(scans, "2026-09-29T10-00-00", connection_start=connection, tz=STOCKHOLM,
                                        started_at="2026-09-29T07:59:50+00:00", ended_at="2026-09-29T08:00:30+00:00")
    assert (payload["snapshot"]["started_at"], payload["snapshot"]["ended_at"]) == (
        "2026-09-29T09:59+02:00", "2026-09-29T10:00+02:00")
    _no_leaks(json.dumps(payload), names=["snap-home", "snap-other"], extra=["2026-09-29T10-00-00"])


def test_a_walktest_says_when_it_started():
    areas = {"a1": area_report(_run_of(A_W, 0, 5))}
    payload, _ = build_walktest_payload(areas, started_at="2026-09-16T17:54:52+00:00", tz=STOCKHOLM)
    assert payload["walktest"]["started_at"] == "2026-09-16T19:54+02:00"
    assert set(payload["walktest"]) == {"started_at", "areas"}
    payload, _ = build_walktest_payload(areas)
    assert payload["walktest"]["started_at"] is None


def test_no_block_sends_seconds():
    """Over every builder at once, each record time is HH:MM and an
    offset - a second is in none of them."""
    scans, link = _session()
    snaps, connection = _snapshot()
    blocks = [
        build_scan_payload(scans[-1].networks, link=link, scanned_at="2026-09-17T07:30:05+00:00")[0],
        build_session_payload(scans, last_link=link, started_at="2026-09-29T07:59:58+00:00",
                              ended_at="2026-09-29T08:05:07+00:00")[0],
        build_snapshot_payload(snaps, "2026-09-29T10-00-00", connection_start=connection,
                               started_at="2026-09-29T07:59:50+00:00", ended_at="2026-09-29T08:00:30+00:00")[0],
        build_walktest_payload({"a1": area_report(_run_of(A_W, 0, 5))}, started_at="2026-09-16T17:54:52+00:00")[0],
    ]
    times = [blocks[0]["scanned_at"], blocks[1]["session"]["started_at"], blocks[1]["session"]["ended_at"],
             blocks[2]["snapshot"]["started_at"], blocks[2]["snapshot"]["ended_at"], blocks[3]["walktest"]["started_at"]]
    assert all(_LOCAL_TIME.fullmatch(t) for t in times), times
    # ... while a session's per-scan times stay as they were.
    assert set(blocks[1]["session"]["scans"][0]) == {"index", "t_s", "local_hhmm", "connection", "connected_ap",
                                                      "connected_aps", "count"}


# --- which card took the record ---------------------------------------------------------------


def test_every_builder_names_the_card_when_it_is_told():
    scans, link = _session()
    snaps, connection = _snapshot()
    areas = {"a1": area_report(_run_of(A_W, 0, 5))}
    for card in ("card_1", "card_12", None):
        blocks = [
            build_scan_payload(scans[-1].networks, link=link, card=card)[0],
            build_session_payload(scans, last_link=link, card=card)[0],
            build_snapshot_payload(snaps, "2026-09-29T10-00-00", connection_start=connection, card=card)[0],
            build_walktest_payload(areas, card=card)[0],
        ]
        assert [block["card"] for block in blocks] == [card] * 4
        assert all(block["payload_version"] == 4 for block in blocks)
    # Not told: no key - the builder does not answer for the caller.
    assert "card" not in build_scan_payload(scans[-1].networks, link=link)[0]
    assert "card" not in build_walktest_payload(areas)[0]


@pytest.mark.parametrize("not_a_token", ["wlp2s0", "wlx025a563e91c4", "card_", "card_1 ", "phy0", "", 1])
def test_a_card_is_a_token_or_nothing_never_an_interface_name(not_a_token):
    scans, link = _session()
    with pytest.raises(ValueError, match="never an interface name"):
        build_scan_payload(scans[-1].networks, link=link, card=not_a_token)
    with pytest.raises(ValueError, match="never an interface name"):
        build_walktest_payload({"a1": area_report(_run_of(A_W, 0, 5))}, card=not_a_token)


# --- the last look before a payload leaves (fail closed) -----------------------
#
# The findings and walk-test blocks are tokenised by key name: a value under
# a key nobody listed is copied as it is. check_payload is the net under
# that - run on every real fixture's payload to show it stays quiet, and on
# injected leaks to show it catches them.

from glimta.core.hedy_payload import (  # noqa: E402
    PayloadLeak, _step, build_session_payload, build_snapshot_payload, build_walktest_payload, check_payload,
)
from glimta.core.anonymise import Mapping  # noqa: E402


def _every_real_payload():
    """(label, payload, mapping, interface names) for every builder over the
    real recordings in fixtures/ - the whole surface a conversation sends."""
    out = []
    for key in ("F1", "F2", "F3", "F4"):
        networks, link = scan_and_link(key)
        payload, mapping = build_scan_payload(networks, link=link, source="iw:wlp2s0", card="card_1")
        out.append((f"scan-{key}", payload, mapping))
    scans, link = _session()
    payload, mapping = build_session_payload(scans, last_link=link, tz=ZoneInfo("Europe/Stockholm"))
    out.append(("session", payload, mapping))
    scans, connection = _snapshot()
    payload, mapping = build_snapshot_payload(scans, "2026-09-29T10-00-00", connection_start=connection,
                                              connection_end=connection)
    out.append(("snapshot", payload, mapping))
    areas = {"Ayse odasi": area_report(_run_of(A_W, 0, 5, dbm=-76.0) + _run_of(B_W, 5, 10)),
             "mutfak": area_report(_run_of(A_W, 0, 5), scan_networks=[_wnet(A_W, -60.0), _wnet(B_W, -70.0)])}
    payload, mapping = build_walktest_payload(areas, area_names={"Ayse odasi": "Ayse odasi", "mutfak": "mutfak"})
    out.append(("walktest", payload, mapping))
    return out


@pytest.mark.parametrize("label, payload, mapping", _every_real_payload(), ids=lambda v: v if isinstance(v, str) else "")
def test_every_real_payload_passes_the_last_look(label, payload, mapping):
    assert mapping.ssids or mapping.aps, "the map is empty - the check would have nothing to compare"
    check_payload(payload, mapping, names=("wlp2s0", "wlx025a563e91c4", "wlp7s0"))


@pytest.mark.parametrize("leak, what, path", [
    ({"ssid": "JnlqeItwt-786A"}, "a name", "findings.results.(key left out).ssid"),
    ({"note": "aa:bb:cc:dd:ee:ff"}, "an address", "findings.results.(key left out).note"),
    ({"note": "AA-BB-CC-DD-EE-FF"}, "an address", "findings.results.(key left out).note"),
    ({"peer": ["ok", "04:d9:f5:83:7a:50"]}, "an address", "findings.results.(key left out).(key left out)[1]"),
    ({"card": "wlx025a563e91c4"}, "a name", "findings.results.(key left out).card"),
    ({"room": "Ayse odasi"}, "a name", "findings.results.(key left out).(key left out)"),
], ids=["ssid", "mac-colon", "mac-dash-upper", "mac-in-list", "interface", "area"])
def test_an_injected_leak_is_caught_with_its_path_and_not_its_value(leak, what, path):
    networks, link = scan_and_link("F1")
    payload, mapping = build_scan_payload(networks, link=link, source="iw:wlp2s0")
    mapping.new_area_token("Ayse odasi")
    payload["findings"]["results"]["leak"] = leak
    with pytest.raises(PayloadLeak) as info:
        check_payload(payload, mapping, names=("wlx025a563e91c4",))
    assert (info.value.what, info.value.path) == (what, path)
    assert not any(v in str(info.value) for v in leak.values() if isinstance(v, str))


def test_the_path_names_every_key_a_payload_of_ours_has_and_no_other():
    """A block of a stored conversation can hold any key: the path says so
    with a fixed word. In a payload built here no key is left out."""
    networks, link = scan_and_link("F1")
    payload, _mapping = build_scan_payload(networks, link=link, source="iw:wlp2s0")

    def keys(value):
        for k, v in value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ():
            yield from ([k] if isinstance(value, dict) else [])
            yield from keys(v)

    assert {k for k in keys(payload) if _step(k) != k} == set()
    for key in ("Kitchen", "my network", "1234", "\u0661", "", 7, None):
        assert _step(key) == "(key left out)"


def test_the_last_look_compares_whole_values_and_exempts_the_vendor():
    """"home" inside a sentence is a word; a value that IS "home" is the name.
    The manufacturer travels by design, so a network named like one is no leak."""
    mapping = Mapping()
    mapping.token_for_ssid("home")
    mapping.token_for_ssid("TP-Link")
    check_payload({"text": "the home network", "networks": [{"vendor": "TP-Link"}]}, mapping)
    with pytest.raises(PayloadLeak):
        check_payload({"networks": [{"label": "TP-Link"}]}, mapping)
    with pytest.raises(PayloadLeak):
        check_payload({"x": "home"}, mapping)
    check_payload({"prompt_version": "0123456789ab", "n": 3, "flag": None}, mapping)  # twelve hex is not an address


# --- closed values are codes, not names -----------------------------------------
#
# A stored site or area name equal to a payload value is no leak when the
# value sits under a key whose values come from a closed set in the code AND
# is a member of that set. Before this rule an area named "Open", "WPA2" or "2.4"
# refused every send with a record attached.

from glimta.core.hedy_payload import CLOSED_VALUES  # noqa: E402
from glimta.core.rules.model import COMPUTED, Result  # noqa: E402


def _closed_pairs():
    return sorted((key, member) for key, members in CLOSED_VALUES.items() for member in members)


def _block(key, value) -> dict:
    """A data block carrying ``value`` under ``key`` as a plain field and
    as a list item (a list item takes its list's key)."""
    return {"findings": {"results": {"r": {key: value, "many": {key: [value]}}}}}


@pytest.mark.parametrize("key, member", _closed_pairs(), ids=lambda v: v)
def test_a_stored_name_equal_to_a_closed_value_under_its_key_is_no_leak(key, member):
    mapping = Mapping()
    mapping.new_area_token(member)
    check_payload(_block(key, member), mapping)


@pytest.mark.parametrize("key, member", _closed_pairs(), ids=lambda v: v)
def test_the_same_stored_name_under_a_free_key_is_still_a_leak(key, member):
    mapping = Mapping()
    mapping.new_area_token(member)
    with pytest.raises(PayloadLeak) as info:
        check_payload({"findings": {"results": {"r": {"note": member}}}}, mapping)
    assert (info.value.what, info.value.path) == ("a name", "findings.results.(key left out).note")


@pytest.mark.parametrize("key", sorted(CLOSED_VALUES), ids=lambda v: v)
def test_a_value_outside_the_closed_set_under_a_closed_key_is_a_leak(key):
    """Condition 2: the key alone exempts nothing."""
    mapping = Mapping()
    mapping.new_area_token("Kitchen")
    assert "Kitchen" not in CLOSED_VALUES[key]
    with pytest.raises(PayloadLeak) as info:
        check_payload(_block(key, "Kitchen"), mapping)
    assert info.value.what == "a name"


@pytest.mark.parametrize("key", ["center_source", "ie"])
def test_a_network_named_like_the_word_of_an_android_file_refuses_no_payload(key):
    word = "android-framework"
    mapping = Mapping()
    mapping.token_for_ssid(word)
    check_payload(_block(key, word), mapping)
    with pytest.raises(PayloadLeak):
        check_payload(_block("channel_source", word), mapping)


def test_every_closed_set_is_built_from_strings_and_is_not_empty():
    for key, members in CLOSED_VALUES.items():
        assert members and all(isinstance(m, str) and m for m in members), key


@pytest.mark.parametrize("label, payload, mapping", _every_real_payload(), ids=lambda v: v if isinstance(v, str) else "")
def test_every_value_a_real_payload_carries_under_a_closed_key_is_in_its_set(label, payload, mapping):
    """The closed lists are complete over the real recordings: a value the
    builders put under a closed key and that the list lacks would be refused
    the moment a user names an area after it."""
    outside = []

    def walk(value, key):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, k)
        elif isinstance(value, list):
            for v in value:
                walk(v, key)
        elif isinstance(value, str) and key in CLOSED_VALUES and value not in CLOSED_VALUES[key]:
            outside.append((key, value))

    walk(payload, None)
    assert outside == []


def test_a_result_refuses_a_class_or_flag_outside_the_closed_lists():
    """The producer side of the closed-value rule: every class and flag a rule answers with is
    in rules.model.CLASSES / FLAGS, checked where STATUSES and REASONS are."""
    Result(COMPUTED, value={}, cls="adequate", flags=("near_edge",))
    with pytest.raises(ValueError, match="unknown class"):
        Result(COMPUTED, value={}, cls="splendid")
    with pytest.raises(ValueError, match="unknown flag"):
        Result(COMPUTED, value={}, flags=("shiny",))


# --- a network named like a word this program writes itself ----------------------


def _leaves(value, path=()):
    """(path, key, text) of every string in a payload."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _leaves(v, (*path, k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _leaves(v, (*path, i))
    elif isinstance(value, str):
        yield path, next(p for p in reversed(path) if isinstance(p, str)), value


def _with(payload: dict, path, value) -> dict:
    changed = copy.deepcopy(payload)
    at = changed
    for step in path[:-1]:
        at = at[step]
    at[path[-1]] = value
    return changed


@pytest.mark.parametrize("label, payload, mapping", _every_real_payload(), ids=lambda v: v if isinstance(v, str) else "")
def test_a_network_named_like_any_value_of_a_payload_refuses_nothing(label, payload, mapping):
    """Whatever word the payload carries, a stored name that is the same word
    is no leak: every one of them was written by this program."""
    words = {text for _path, _key, text in _leaves(payload)}
    assert words
    for word in words:
        named = copy.deepcopy(mapping)
        named.areas["area_0"] = word           # a stored name; no counter moves
        check_payload(payload, named)


@pytest.mark.parametrize("label, payload, mapping", _every_real_payload(), ids=lambda v: v if isinstance(v, str) else "")
@pytest.mark.parametrize("name", ["Ada's phone", "network_77", "ap_77", "area_77", "10-05", "iw2"])
def test_a_real_name_in_any_field_is_refused(label, payload, mapping, name):
    """Put in the place of each text in turn - the token fields included, and
    names of a token's shape that this map never gave out. The maker's name is
    the one field that is not compared (NAME_EXEMPT_KEYS)."""
    named = copy.deepcopy(mapping)
    named.areas["area_0"] = name
    swept = 0
    for path, key, _text in _leaves(payload):
        if key == "vendor":
            continue
        with pytest.raises(PayloadLeak):
            check_payload(_with(payload, path, name), named)
        swept += 1
    assert swept > 5


@pytest.mark.parametrize("name", ["network_1", "ap_1", "area_1", "card_1", "iw", "mock", "10:05",
                                  "2026-01-05T09:00+00:00", "Open", "2.4"])
def test_the_same_word_under_a_key_that_does_not_hold_it_is_refused(name):
    """The map gave each of these tokens out; the place decides."""
    mapping = Mapping()
    mapping.token_for_ssid(name)
    mapping.token_for_bssid("02:00:00:00:00:01")
    mapping.new_area_token("Kitchen")
    for key in ("note", "ssid", "channel_source", "code", "text"):
        with pytest.raises(PayloadLeak):
            check_payload({"findings": {"results": {"r": {"value": {key: name}}}}}, mapping)
    others = {"network_1": "ap", "ap_1": "token", "area_1": "token", "card_1": "area", "iw": "started_at",
              "mock": "card", "10:05": "started_at", "2026-01-05T09:00+00:00": "local_hhmm",
              "Open": "source_kind", "2.4": "security"}
    with pytest.raises(PayloadLeak):
        check_payload({others[name]: name}, mapping)


def test_every_scan_named_like_a_token_a_kind_or_a_code_can_be_sent():
    """End to end: the network itself has the name, on every payload kind."""
    for name in ("network_1", "network_2", "ap_1", "ap_5", "area_1", "card_1", "iw", "mock", "wlanapi",
                 "wifimanager", "WPA2", "10:00", "unknown", "computed", "fresh", "stale"):
        networks, link = scan_and_link("F1")
        own = link.ssid
        networks = [replace(n, ssid=name) if n.ssid == own else n for n in networks]
        payload, mapping = build_scan_payload(networks, link=replace(link, ssid=name), source="iw:wlp2s0",
                                              card="card_1")
        assert name in mapping.ssids.values()
        check_payload(payload, mapping)
        scans, link = _session()
        scans = [replace(s, networks=[replace(n, ssid=name) if n.ssid == own else n for n in s.networks])
                 for s in scans]
        check_payload(*build_session_payload(scans, last_link=replace(link, ssid=name)))
        check_payload(*build_snapshot_payload(scans, "2026-09-29T10-00-00"))
        areas = {"a": area_report(_run_of(A_W, 0, 5))}
        check_payload(*build_walktest_payload(areas, area_names={"a": name}))
