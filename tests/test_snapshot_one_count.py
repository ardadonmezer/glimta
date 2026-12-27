"""A snapshot sends one set of access points: every count in its findings is
counted again here, from snapshot.aps and from networks, by this file's own
arithmetic and never by the rules' code."""

from __future__ import annotations

import json
import random
from dataclasses import replace
from datetime import timezone
from pathlib import Path

import pytest

from glimta.core.anonymise import anonymise
from glimta.core.hedy_payload import build_scan_payload, build_snapshot_payload, check_payload
from glimta.core.models import Network, ScanResult, band_for_freq, channel_for_freq
from glimta.core.rules import CATALOG
from glimta.core.scan_schema import read_record
from glimta.core.snapshot_report import snapshot_aps
from glimta.web.app import connection_record
from multi_link import BSSIDS, MLD, link, plain_link
from multi_link import scan as multi_link_scan
from scanner_seam import bssid

FIXTURE = Path(__file__).parent.parent / "fixtures" / "android-snapshot-synthetic-v1.json"
FLOOR, STRONG = -82, -67


# --- counted again ------------------------------------------------------------------------


def _ranges(entry):
    if entry["width_mhz"] is None or entry["center_freq_mhz"] is None:
        return []
    centres = [entry["center_freq_mhz"]] + ([entry["center_freq2_mhz"]] if entry["center_freq2_mhz"] else [])
    return [(c - entry["width_mhz"] / 2, c + entry["width_mhz"] / 2) for c in centres]


def _meet(ranges, other):
    return any(low < other[1] and other[0] < high for low, high in ranges)


def _overlap(here, rest, own):
    """overlap.connected's counts and the lists beside them."""
    primary, span = (here["freq_mhz"] - 10, here["freq_mhz"] + 10), _ranges(here)
    lists = {"primary_foreign": [], "primary_foreign_strong": [], "co_channel_foreign": [], "secondary_only_foreign": []}
    if here["band"] == "2.4":
        lists["adjacent_24_foreign"] = []
    counts = {"primary_own": 0, "excluded_unknown_width": 0, "excluded_unknown_signal": 0, "below_floor": 0}
    for n in rest:
        if n["band"] != here["band"]:
            continue
        if n["signal_dbm"] is None or n["signal_dbm"] < FLOOR:
            counts["excluded_unknown_signal" if n["signal_dbm"] is None else "below_floor"] += 1
        elif not _ranges(n):
            counts["excluded_unknown_width"] += 1
        elif _meet(_ranges(n), primary):
            if n["ap"] in own:
                counts["primary_own"] += 1
                continue
            lists["primary_foreign"].append(n["ap"])
            if n["signal_dbm"] >= STRONG:
                lists["primary_foreign_strong"].append(n["ap"])
            if n["channel"] == here["channel"]:
                lists["co_channel_foreign"].append(n["ap"])
            elif here["band"] == "2.4":
                lists["adjacent_24_foreign"].append(n["ap"])
        elif any(_meet(_ranges(n), part) for part in span) and n["ap"] not in own:
            lists["secondary_only_foreign"].append(n["ap"])
    return {"adjacent_24_foreign": None, **{k: len(v) for k, v in lists.items()}, **counts, "aps": lists}


def _score(here, rest, own):
    """The score channel.candidates gives the channel in use."""
    primary, span, score = (here["freq_mhz"] - 10, here["freq_mhz"] + 10), _ranges(here), [0, 0, 0]
    for n in rest:
        if n["band"] == here["band"] and n["ap"] not in own and (n["signal_dbm"] or -999) >= FLOOR and _ranges(n):
            if _meet(_ranges(n), primary):
                score[0 if n["signal_dbm"] >= STRONG else 1] += 1
            elif any(_meet(_ranges(n), part) for part in span):
                score[2] += 1
    return score


def recount(payload) -> set[str]:
    """Every count in a snapshot's findings, again, from both lists. Returns
    the rules that had one."""
    block, networks, findings = payload["snapshot"], payload["networks"], payload["findings"]
    assert block["findings_basis"] == "all_scans"
    # One set, entry for entry.
    assert [(a["ap"], a["token"], a["hidden"], a.get("unnamed"), a["band"], a["channel"], a["mean_signal_dbm"])
            for a in block["aps"]] == [(n["ap"], n["token"], n["hidden"], n.get("unnamed"), n["band"], n["channel"],
                                        n["signal_dbm"]) for n in networks]
    assert len({n["ap"] for n in networks}) == len(networks)

    subject, results = findings["subject"], findings["results"]
    end = block["connection_end"] or block["connection_start"] or {}
    in_use = {end.get("ap"), *end.get("connected_aps", [])} - {None} if end.get("connected") else set()
    named = subject["own_token"] is not None and any(
        n["token"] == subject["own_token"] and not n["hidden"] and "unnamed" not in n for n in networks)
    own = {n["ap"] for n in networks if n["ap"] in in_use or (named and n["token"] == subject["own_token"])}
    value = {rule: row["value"] for rule, row in results.items() if row["status"] == "computed"}

    for rows, signal in ((block["aps"], "mean_signal_dbm"), (networks, "signal_dbm")):
        for band, said in value["density.band"]["per_band"].items():
            here = [r for r in rows if r["band"] == band]
            loud = [r for r in here if r[signal] is not None and r[signal] >= FLOOR]
            assert (said["total"], said["above_floor"], said["foreign_above_floor"]) == (
                len(here), len(loud), sum(r["ap"] not in own for r in loud)), band
            assert (said["hidden"], said["unnamed"]) == (sum(r["hidden"] for r in here), sum("unnamed" in r for r in here))
            assert said["distinct_networks"] == len({r["token"] for r in here if not r["hidden"] and "unnamed" not in r})
        if "plan.channel_24" in value:
            channels = [r["channel"] for r in rows if r["band"] == "2.4" and r["ap"] not in own
                        and r["channel"] is not None and r[signal] is not None and r[signal] >= FLOOR]
            said = value["plan.channel_24"]
            assert (said["total"], said["on_1_6_11"], said["on_1_5_9_13"]) == (
                len(channels), sum(c in (1, 6, 11) for c in channels), sum(c in (1, 5, 9, 13) for c in channels))
        if "own.summary" in value:
            assert {band: (row["count"], row["channels"]) for band, row in value["own.summary"]["per_band"].items()} == {
                band: (len(here), sorted({r["channel"] for r in here})) for band in ("2.4", "5", "6")
                if (here := [r for r in rows if r["band"] == band and r["ap"] in own])}
        if "own.all_weak" in value:
            assert value["own.all_weak"]["count"] == sum(r["ap"] in own for r in rows)
        if "security.own" in value:
            assert sorted(row["ap"] for row in value["security.own"]["bss"]) == sorted(own)
        if "channel.dfs" in value:
            assert sorted(row["ap"] for row in value["channel.dfs"]["bss"]) == sorted(
                r["ap"] for r in rows if r["ap"] in own and r["band"] == "5")
        if "generation.connected" in value:
            assert sum(value["generation.connected"]["visible"].values()) == len(rows)
    here = next((n for n in networks if n["ap"] == subject["connected_ap"]), None)
    rest = [n for n in networks if n is not here]
    if "generation.connected" in value:
        said = value["generation.connected"]["visible"]
        assert {k: v for k, v in said.items() if k.isdigit()} == {
            str(g): sum(n["generation"] == g for n in networks) for g in {n["generation"] for n in networks} - {None}}
    if "overlap.connected" in value:
        assert value["overlap.connected"] == _overlap(here, rest, own)
    if "channel.candidates" in value:
        assert value["channel.candidates"]["current"]["score"] == _score(here, rest, own)
    return set(value)


# --- made-up snapshots --------------------------------------------------------------------


def network(last, freq, dbm, ssid, width=20, **fields) -> Network:
    centre = freq if width == 20 else freq + width // 2 - 10
    return Network(bssid=bssid(last), ssid=ssid, freq_mhz=freq, band=band_for_freq(freq), channel=channel_for_freq(freq),
                   width_mhz=width, center_freq_mhz=centre, signal_dbm=dbm, encrypted=True,
                   **{"hidden": False, "generation": 6, "security": "WPA2", **fields})


def snapshot(*scans) -> list[ScanResult]:
    """The scans of a snapshot, the reference first, every entry updated
    before each of them."""
    return [ScanResult(networks=[replace(n, last_seen_boottime_s=100.0 + 3 * turn) for n in nets], interface="wifi7",
                       source="iw:wifi7", scanned_at=f"2026-01-02T10:00:{3 * turn:02d}+00:00")
            for turn, nets in enumerate(scans)]


HOME, HOME_24, GUEST = 0x31, 0x32, 0x33


def world() -> list[Network]:
    return [network(HOME, 5180, -61.0, "example-1", 80), network(HOME_24, 2437, -52.0, "example-1"),
            network(0x41, 2412, -60.0, "example-2"), network(0x42, 2437, -70.0, "example-3", 40),
            network(0x43, 2462, -75.0, None, hidden=True), network(0x44, 2422, -66.0, None),
            network(0x45, 5200, -72.0, "example-4", 80, generation=5), network(0x46, 5180, -64.0, "example-5"),
            network(0x47, 5260, -84.0, "example-6"), network(0x48, 5955, -71.0, "example-7", 80),
            network(0x49, 2437, -58.0, "example-8", width=20, generation=4)]


def without(nets, *lasts):
    gone = {bssid(last) for last in lasts}
    return [n for n in nets if n.bssid not in gone]


def changed(nets, last, **fields):
    return [replace(n, **fields) if n.bssid == bssid(last) else n for n in nets]


def moved(nets, last, freq, width=20):
    new = network(last, freq, None, None, width)
    return changed(nets, last, freq_mhz=freq, band=new.band, channel=new.channel, width_mhz=width,
                   center_freq_mhz=new.center_freq_mhz)


LINKS = [replace(n, center_freq_mhz=n.freq_mhz) for n in multi_link_scan()]
MANY_LINKS = [*LINKS, *without(world(), HOME, HOME_24)]
SNAPSHOTS = {
    "the scans hear different sets": [world(), without(world(), 0x41, 0x46), without(world(), 0x44), without(world(), 0x42, 0x43, 0x45)],
    "one heard only in the reference scan": [world(), *[without(world(), 0x46)] * 3],
    "one heard only in the first counted scan": [without(world(), 0x46), world(), without(world(), 0x46), without(world(), 0x46)],
    "one that changed its channel": [world(), world(), *[moved(world(), 0x41, 2437)] * 2],
    "one that changed its band and is gone": [world(), moved(world(), 0x46, 2437), without(world(), 0x46)],
    "one that changed its width": [world(), world(), moved(world(), 0x42, 2437, 20), without(world(), 0x42)],
    "one that hid its name on the way": [world(), world(), changed(world(), 0x41, ssid=None, hidden=True)],
    "the connected one is not in the last scan": [world(), world(), without(world(), HOME)],
    "the links come and go": [MANY_LINKS, MANY_LINKS, MANY_LINKS[1:], [MANY_LINKS[0], *MANY_LINKS[2:]]],
}
CONNECTIONS = {
    "none recorded": None, "not connected": {"connected": False}, "5 GHz": plain_link(bssid(HOME), 5180),
    "2.4 GHz": plain_link(bssid(HOME_24), 2437), "hidden": plain_link(bssid(0x43), 2462, ssid=None),
    "not heard": plain_link(bssid(0x77), 5180), "several links": link(), "one link": link(links=link().links[1:2]),
}


def build(scans, connection=None):
    record = connection if connection is None or isinstance(connection, dict) else connection_record(connection)
    payload, mapping = build_snapshot_payload(scans, "s", connection_end=record, tz=timezone.utc)
    check_payload(payload, mapping)
    return payload, mapping


@pytest.mark.parametrize("connection", CONNECTIONS)
@pytest.mark.parametrize("name", SNAPSHOTS)
def test_every_count_is_the_count_of_both_lists(name, connection):
    computed = recount(build(snapshot(*SNAPSHOTS[name]), CONNECTIONS[connection])[0])
    assert "density.band" in computed
    if connection in ("5 GHz", "2.4 GHz") and name != "the links come and go":
        assert {"generation.connected", "overlap.connected", "channel.candidates", "own.summary", "security.own"} <= computed


@pytest.mark.parametrize("seed", range(40))
def test_every_count_of_a_snapshot_made_at_random(seed):
    dice = random.Random(seed)
    turns = []
    for _ in range(dice.randint(2, 6)):
        nets = [replace(n, signal_dbm=dice.choice([None, *range(-90, -45)]),
                        ssid=dice.choice([n.ssid, None]) if dice.random() < .2 else n.ssid) for n in MANY_LINKS + world()[:2]]
        for last in (0x41, 0x42, 0x45):
            if dice.random() < .3:
                nets = moved(nets, last, dice.choice([2412, 2432, 2437, 5180, 5220]), dice.choice([20, 40]))
        heard = [n for n in nets if dice.random() < .7] or nets
        dice.shuffle(heard)
        turns.append(heard)
    scans = snapshot(*turns)
    for scan in scans[1:]:  # some entries are listed and were not updated
        for n in scan.networks:
            if dice.random() < .2:
                n.last_seen_boottime_s = 1.0
    for connection in CONNECTIONS.values():
        recount(build(scans, connection)[0])


def fixture_scans() -> list[ScanResult]:
    return [read_record(scan).result for scan in json.loads(FIXTURE.read_bytes())["scans"]]


@pytest.mark.parametrize("connected", [False, True])
def test_every_count_of_the_recorded_shape(connected):
    scans = fixture_scans()
    n = scans[1].networks[0]
    connection = {"connected": True, "bssid": n.bssid, "ssid": n.ssid, "band": n.band, "channel": n.channel}
    payload, _ = build(scans, connection if connected else None)
    assert "density.band" in recount(payload)
    assert len({len(scan.networks) for scan in scans}) > 1 and len(payload["networks"]) >= max(len(s.networks) for s in scans)


# --- what an entry says -------------------------------------------------------------------


@pytest.mark.parametrize("name", SNAPSHOTS)
def test_an_entry_is_the_latest_appearance_with_the_signal_of_the_table(name):
    scans = snapshot(*SNAPSHOTS[name])
    table = snapshot_aps(scans, "s")
    latest = {n.bssid: n for scan in scans for n in scan.networks}
    wanted = [replace(latest[ap.bssid], signal_dbm=ap.mean_signal_dbm) for ap in table]
    payload, _ = build(scans)
    entries = [{k: v for k, v in entry.items() if k != "unnamed"} for entry in payload["networks"]]
    assert entries == anonymise(wanted)[0]["networks"]


def _entry(payload, mapping, last):
    return next(n for n in payload["networks"] if mapping.aps[n["ap"]] == bssid(last))


def test_a_changed_width_is_the_last_one_heard_and_the_signal_the_mean():
    loud = changed(moved(world(), 0x42, 2437, 20), 0x42, signal_dbm=-61.0, security="WPA3", generation=7, station_count=4,
                   channel_utilisation=51)
    payload, mapping = build(snapshot(world(), world(), loud, without(world(), 0x42)))
    entry = _entry(payload, mapping, 0x42)
    assert (entry["width_mhz"], entry["center_freq_mhz"], entry["security"], entry["generation"]) == (20, 2437, "WPA3", 7)
    assert (entry["station_count"], entry["channel_utilisation_pct"]) == (4, 20)
    assert entry["signal_dbm"] == -65.5


def test_the_connected_one_missing_from_the_last_scan_is_still_known():
    payload, _ = build(snapshot(*SNAPSHOTS["the connected one is not in the last scan"]), CONNECTIONS["5 GHz"])
    results = payload["findings"]["results"]
    assert payload["findings"]["subject"]["connected_band"] == "5"
    assert results["signal.connected"]["value"] == {"signal_dbm": -61.0, "source": "scan"}
    assert results["generation.connected"]["class"] == "current"


def test_every_link_a_scan_heard_is_the_own_network():
    payload, mapping = build(snapshot(*SNAPSHOTS["the links come and go"]), link())
    own = payload["findings"]["results"]["security.own"]["value"]["bss"]
    assert {mapping.aps[row["ap"]] for row in own} == set(BSSIDS)
    assert payload["findings"]["results"]["generation.connected"]["reason"] == "connected_link_unknown"
    assert MLD not in json.dumps(payload)


def test_one_that_was_listed_and_never_heard_counts_without_a_signal():
    """In the table of the scans, and its entry never updated: 0 of N, and no
    signal, as snapshot.aps has always said it."""
    scans = snapshot(world(), world(), world())
    for scan in scans:
        next(n for n in scan.networks if n.bssid == bssid(HOME)).last_seen_boottime_s = 1.0
    payload, mapping = build(scans, CONNECTIONS["5 GHz"])
    assert _entry(payload, mapping, HOME)["signal_dbm"] is None
    results = payload["findings"]["results"]
    five = results["density.band"]["value"]["per_band"]["5"]
    assert (five["total"], five["above_floor"]) == (4, 2)
    assert results["signal.connected"]["reason"] == results["own.stronger_other_band"]["reason"] == "signal_unknown"
    recount(payload)


# --- scans that are the same --------------------------------------------------------------


def _addresses(value, mapping):
    """The findings with the addresses back, and every list in one order."""
    if isinstance(value, dict):
        return {k: _addresses(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return sorted((_addresses(v, mapping) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    return mapping.aps.get(value, mapping.ssids.get(value, value)) if isinstance(value, str) else value


@pytest.mark.parametrize("connection", CONNECTIONS)
@pytest.mark.parametrize("nets", [world(), MANY_LINKS], ids=["world", "links"])
def test_scans_that_are_the_same_have_the_findings_of_one(nets, connection):
    """The values, the classes and the reasons of the last scan alone; what
    differs is the order of the lists, and so the numbers of the tokens."""
    scans = snapshot(nets, nets, nets)
    payload, mapping = build(scans, CONNECTIONS[connection])
    # The same connection, as a snapshot that cannot be computed reads it.
    last = [replace(n, last_seen_boottime_s=None) for n in scans[-1].networks]
    alone, other = build([replace(scans[-1], networks=last)] * 2, CONNECTIONS[connection])
    assert alone["snapshot"]["findings_basis"] == "last_scan"
    assert _addresses(payload["findings"], mapping) == _addresses(alone["findings"], other)
    assert _addresses(payload["networks"], mapping) == _addresses(alone["networks"], other)


def test_a_tie_goes_to_the_first_of_the_table():
    """Two own access points, two labels, one each: which of them is "the
    common one" has always been the first of the list. The list is now the
    table's, the strongest first, not the scan's; the class is the same."""
    nets = changed(world(), HOME, security="WPA3")
    payload, _ = build(snapshot(nets, nets, nets), CONNECTIONS["5 GHz"])
    row = payload["findings"]["results"]["security.consistency"]
    assert (row["class"], row["value"]["common_label"], [d["label"] for d in row["value"]["differing"]]) == (
        "inconsistent", "WPA2", ["WPA3"])


# --- a snapshot that cannot be computed ---------------------------------------------------


@pytest.mark.parametrize("spoil, reason", [
    (lambda scans: setattr(scans[0].networks[0], "last_seen_boottime_s", None), "missing_last_seen_boottime_s"),
    (lambda scans: scans[1].networks.clear(), "empty_scan_in_snapshot"),
])
def test_a_snapshot_that_cannot_be_computed_is_its_last_scan(spoil, reason):
    scans = snapshot(world(), world(), without(world(), 0x41))
    spoil(scans)
    payload, _ = build(scans)
    block = payload["snapshot"]
    assert (block["findings_basis"], block["uncomputable"], block["aps"], block["n"]) == ("last_scan", reason, [], None)
    alone, _ = build_scan_payload(scans[-1].networks)
    assert payload["networks"] == alone["networks"] and len(payload["networks"]) == len(world()) - 1
    assert payload["findings"] == alone["findings"] and tuple(alone["findings"]["results"]) == CATALOG
