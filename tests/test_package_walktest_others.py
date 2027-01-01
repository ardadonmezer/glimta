"""Walk-tests written by another program, which leaves out what it does not know
and has words and times of its own (walktest_variants): they are looked at and
imported, and what they do not say is not known. What a reader refuses, it
still refuses."""

from __future__ import annotations

import json
import random

import pytest
from fastapi.testclient import TestClient

import package_records as records
import walktest_variants as variants
from glimta.core import package_reader
from glimta.core.holes import GAP_SECONDS, gap_seconds_for
from glimta.core.package_reader import MAX_INTERVAL_S, PackageUnreadable, read_package
from glimta.core.package_samples import read_samples
from glimta.core.recording import scans_root
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from test_package_open_api import record, view
from test_package_reader import _swap, remade
from test_package_store import folders, store

ALL = {**variants.EACH, **variants.ALSO}


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as client:
        yield client


def areas_of(client, raw: bytes) -> list[dict]:
    """Its areas when it is looked at; the imported record says the same."""
    ref = view(client, raw).json()["ref"]
    looked = record(client, ref)["item"]
    kept = record(client, store(client, raw)["ref"])["item"]
    assert {**looked, "ref": ""} == {**kept, "ref": ""}
    return kept["walktest"]["areas"]


def refused(raw: bytes) -> str:
    with pytest.raises(PackageUnreadable) as caught:
        read_package(raw)
    return caught.value.code


def in_area(number: int, **said):
    return lambda manifest, _files: manifest["meta"]["areas"][number].update(said)


# --- each is looked at and imported --------------------------------------------


@pytest.mark.parametrize("name", ALL)
def test_it_is_looked_at_and_imported_once(client, name):
    raw = variants.made(ALL[name])
    areas = areas_of(client, raw)
    assert len(areas) == 3 and all(area["report"] for area in areas[:2])
    again = store(client, raw)["package"]["records"]
    assert [one["new"] for one in again] == [False] and len(folders()) == 1


def test_none_is_taken_for_another(client):
    """A key that is not there and one that is null are two things a package
    can say, so they are two records; so are two that differ in a key this
    version does not read."""
    raws = [variants.base(), *(variants.made(edit, site=f"Site {n}") for n, edit in enumerate(ALL.values()))]
    same = [remade(raw, lambda manifest, _files: manifest["meta"]["site"].update(name="Same")) for raw in raws]
    moved = remade(same[-1], lambda _manifest, files: files[variants.FIRST]["samples"][0].update(position=[7]))
    digests = [read_package(raw).items[0].digest for raw in (*same, moved)]
    # Whether a file that is not there is null or not said is the same: there is none.
    twin = 1 + list(ALL).index("no samples, absent")
    assert digests[twin] == digests[1 + list(ALL).index("6c-no-samples")]
    assert len(set(digests)) == len(digests) - 1


def test_a_sample_need_only_say_when_and_whether(client):
    first, second, _ = areas_of(client, variants.made(variants.least))
    assert (first["sample_count"], first["bad_line_count"], first["samples_code"]) == (10, 0, None)
    report = first["report"]
    assert report["connection"]["duration_s"] == 10.0 and report["connection"]["drops"]["count"] == 1
    assert report["connection"]["networks"] == [] and report["signal"]["mean_dbm"] is None
    assert second["report"]["signal"]["mean_dbm"] is not None
    for area in (first, second):
        assert {area["report"]["reliability"][key] for key in (
            "tx_retries_delta", "tx_failed_delta", "beacon_loss_delta", "tx_retries_per_min")} == {None}


@pytest.mark.parametrize("left", ["absent", None])
def test_counters_nobody_explains_are_not_known(client, left):
    def edit(_manifest, files):
        file = files[variants.FIRST]
        file["samples"][0].update(retry_counter=5, retry_counter_basis="card_phy_total")
        del file["counters"]
        if left is None:
            file["counters"] = None
    first, second, _ = areas_of(client, variants.made(edit))
    assert first["report"]["reliability"]["tx_retries_delta"] is None and "card_retries" not in first["report"]
    assert first["report"]["signal"]["mean_dbm"] is not None
    assert second["report"]["reliability"]["tx_retries_delta"] is not None


def test_absent_is_null():
    whole = {"at": records.at(0), "connected": True}
    keys = ("association", "bssid", "ssid", "freq_mhz", "signal_dbm", "signal_avg_dbm", "tx_bitrate_mbps",
            "rx_bitrate_mbps", "tx_mcs", "rx_mcs", "tx_retries", "tx_failed", "beacon_loss")
    one, other = (read_samples({"counters": "cumulative", "samples": [sample]}).samples
                  for sample in (whole, {**whole, **dict.fromkeys(keys)}))
    assert one == other


def test_the_ones_handed_out_are_the_same_every_time():
    raw = variants.made(variants.least)
    first, again = variants.dated(raw), variants.dated(remade(raw, lambda _manifest, _files: None))
    assert first == again and read_package(first).items[0].digest == read_package(raw).items[0].digest


# --- the times -----------------------------------------------------------------


def series(area: dict) -> dict:
    return area["report"]["signal_series"]


def test_an_even_walk_has_no_gap_whatever_its_interval(client):
    for interval in (0.5, 2.0, 10.0):
        for said in (interval, None):
            edit = variants.spaced([interval * n for n in range(9)], said)
            first = areas_of(client, variants.made(edit, site=f"Site {interval} {said}"))[0]
            assert "gaps" not in series(first)
            assert [point[0] for point in series(first)["points"]] == [interval * n for n in range(9)]
            assert first["report"]["connection"]["duration_s"] == 8 * interval


def test_an_uneven_walk_has_the_gaps_its_times_show(client):
    """Said to be 10 seconds apart, or not said (the middle one of the
    distances is 7.9): only the 31 seconds are a gap. Said to be one second
    apart, the four longer than the Live chart's limit are."""
    for said, gaps in ((10.0, [[13.0, 44.0]]), ("absent", [[13.0, 44.0]]), (None, [[13.0, 44.0]]),
                       (1.0, [[4.0, 12.0], [13.0, 44.0], [45.0, 52.0], [52.0, 60.0]])):
        first = areas_of(client, variants.made(variants.spaced(variants.UNEVEN, said), site=f"Site {said}"))[0]
        assert series(first)["gaps"] == gaps, said
        assert first["report"]["connection"]["duration_s"] == 60.0


def test_the_limit_of_a_gap_is_the_recorders_own_at_its_own_pace():
    assert [gap_seconds_for(interval) for interval in (0, 0.5, 1.0, 2.0, 10.0)] == [GAP_SECONDS] * 4 + [25.0]


@pytest.mark.parametrize("said, read", [
    (MAX_INTERVAL_S, MAX_INTERVAL_S), (0.001, 0.001), (MAX_INTERVAL_S + 1, None), (0, None), (-1, None), (True, None),
    ("1", None), ([], None), (1e300, None)])
def test_an_interval_out_of_its_bound_is_not_known(said, read):
    raw = variants.made(lambda manifest, _files: manifest["meta"].update(sample_interval_s=said))
    assert read_package(raw).items[0].facts.sample_interval_s == read


def test_no_second_is_made_up_for_the_last_sample(client):
    """One sample, and an area that ended when it was taken or before."""
    for n, end in enumerate((0, -3)):
        def edit(manifest, files, end=end):
            variants.spaced([0], 10.0)(manifest, files)
            manifest["meta"]["areas"][0]["ended_at"] = records.at(end)
        first = areas_of(client, variants.made(edit, site=f"Site {n}"))[0]
        assert first["report"]["connection"]["duration_s"] == 0.0


# --- areas ---------------------------------------------------------------------


def test_an_area_without_samples_has_what_there_is(client):
    for n, mode in enumerate(("single", "snapshot")):
        def edit(manifest, files):
            variants.unsampled(0)(manifest, files)
            for held in files.values():
                # One without a time it was heard at leaves a snapshot uncounted.
                if "networks" in held:
                    held["networks"] = [one for one in held["networks"] if one.get("last_seen_boottime_s") is not None]
        raw = variants.made(edit, capture_mode=mode, site=f"Site {n}")
        first, second, _ = areas_of(client, raw)
        assert (first["status"], first["sampled"], first["samples_code"], first["sample_count"]) == ("done", False, None, 0)
        assert first["report"]["surroundings"]["networks"] and first["report"]["connection"]["duration_s"] == 10.0
        assert first["report"]["connection"]["drops"]["count"] is None and second["sampled"]


def test_an_area_of_nothing_is_none():
    raw = variants.made(variants.unsampled(0))
    bare = remade(raw, lambda manifest, files: files.pop(manifest["meta"]["areas"][0].pop("closing_scan_file"))
                  and manifest["meta"]["areas"][0].update(closing_scan_file=None, closing_code="scan_failed"))
    assert refused(bare) == "package_manifest_invalid"


def test_its_words_may_be_new_ones(client):
    def edit(manifest, _files):
        first, second, third = manifest["meta"]["areas"]
        first.update(ended_by="battery", capture_mode="panorama")
        second.update(state="paused")
        third.update(state="paused")
    raw = variants.made(edit)
    facts = read_package(raw).items[0].facts.areas
    assert (facts[0].ended_by, facts[0].capture_mode, facts[1].state) == ("unknown", "single", "unknown")
    first, second, third = areas_of(client, raw)
    assert (first["status"], second["status"], third["status"]) == ("done", "unknown", "unknown")
    assert second["report"] and "report" not in third
    without = remade(raw, lambda manifest, _files: manifest["meta"]["areas"][0].pop("ended_by"))
    assert read_package(without).items[0].facts.areas[0].ended_by is None


@pytest.mark.parametrize("mode", ["single", "snapshot"])
def test_an_aborted_area_has_the_numbers_of_a_completed_one(client, mode):
    whole = areas_of(client, variants.base(capture_mode=mode))[1]
    stopped = areas_of(client, variants.made(variants.aborted, capture_mode=mode))[1]
    assert stopped.pop("status") == "aborted" and whole.pop("status") == "done"
    assert stopped == whole


def test_an_aborted_area_need_not_say_the_rest(client):
    def edit(manifest, _files):
        variants.aborted(manifest, _files)
        area = manifest["meta"]["areas"][1]
        for key in ("capture_mode", "started_at", "ended_at", "ended_by", "unread_samples", "closing_code",
                    "closing_snapshot"):
            del area[key]
        area["area"]["name"] = None
    area = areas_of(client, variants.made(edit))[1]
    assert (area["area_name"], area["sample_count"], len(area["closing"])) == (None, 8, 1)
    # Until the last sample: nobody says when the area ended.
    assert area["report"]["connection"]["duration_s"] == 7.0

    def unsampled(manifest, files):
        edit(manifest, files)
        variants.unsampled(1)(manifest, files)
    area = areas_of(client, variants.made(unsampled, site="Site 2"))[1]
    assert area["report"]["connection"]["duration_s"] is None


def test_its_file_names_are_no_part_of_what_an_aborted_area_says():
    raw = variants.made(variants.aborted, capture_mode="snapshot")

    def renamed(manifest, files):
        held = manifest["meta"]["areas"][1]["closing_snapshot"]
        for name in held["scan_files"]:
            files[f"other-{name}"] = files.pop(name)
        held["scan_files"] = [f"other-{name}" for name in held["scan_files"]]
    assert read_package(remade(raw, renamed)).items[0].digest == read_package(raw).items[0].digest


@pytest.mark.parametrize("said, code", [
    ({"samples_file": "../../x.json"}, "package_files_differ"), ({"samples_file": "area1-samples.json"}, "package_files_differ"),
    ({"samples_file": 5}, "package_manifest_invalid"), ({"closing_scan_file": "nothing.json"}, "package_files_differ"),
    ({"unread_samples": -1}, "package_manifest_invalid"), ({"unread_samples": 2**60}, "package_manifest_invalid"),
    ({"ended_at": "then"}, "package_manifest_invalid"), ({"closing_code": "scan_failed"}, "package_manifest_invalid"),
    ({"capture_mode": "snapshot"}, "package_manifest_invalid"), ({"state": 5}, "package_manifest_invalid"),
    ({"area": {"id": "x" * 300, "name": "n"}}, "package_manifest_invalid"),
    ({"closing_scan_file": None, "closing_snapshot": {"scan_files": 5}}, "package_manifest_invalid"),
    ({"closing_scan_file": None, "closing_snapshot": {}}, "package_manifest_invalid")])
def test_an_aborted_area_is_checked_as_well(said, code):
    raw = variants.made(variants.aborted)
    assert refused(remade(raw, in_area(1, **said))) == code


def test_an_area_walked_twice_is_two(client):
    first, second, _ = areas_of(client, variants.made(variants.twice))
    assert (first["area_id"], second["area_id"]) == ("1", "2") and first["area_name"] == second["area_name"]
    assert (first["sample_count"], second["sample_count"], first["closing"], second["closing"]) == (10, 8, [1], [2])
    shared = variants.made(lambda manifest, files: (variants.twice(manifest, files), manifest["meta"]["areas"][1].update(
        samples_file=variants.FIRST)))
    assert refused(shared) == "package_files_differ"


# --- the reserved names, and the limits ----------------------------------------


def test_the_reserved_names_are_neither_said_nor_stored(client):
    raw = variants.made(variants.reserved)
    ref = store(client, raw)["ref"]
    folder = scans_root() / "imported" / ref.partition(":")[2]
    assert all(word not in path.read_text(encoding="utf-8")
               for path in folder.iterdir() for word in ("RESERVED", '"position"', '"plan"'))
    said = json.dumps(record(client, ref)) + json.dumps(record(client, view(client, raw).json()["ref"]))
    assert not [word for word in ("RESERVED", '"position"', '"plan"') if word in said]


@pytest.mark.parametrize("value", [None, True, 5, -1e300, "x", "x" * 5000, [], {}, [[1]], {"scan_files": ["x.json"]}])
def test_a_reserved_name_may_hold_anything(value):
    def edit(manifest, files):
        manifest["meta"]["plan"] = value
        for area in manifest["meta"]["areas"]:
            area["position"] = value
        for sample in files[variants.FIRST]["samples"]:
            sample["position"] = value
    (item,) = read_package(variants.made(edit)).items
    assert len(item.facts.areas[0].samples) == 10 and item.facts.areas[0].unread_samples == 0


def nested(levels: int) -> list:
    value: list = []
    for _ in range(levels - 1):
        value = [value]
    return value


def test_a_reserved_name_has_the_depth_of_everything_else():
    """The manifest and "meta" are the first two of the 64 levels; the file of
    samples, its list and the sample the first three."""
    def plan(levels):
        return variants.made(lambda manifest, _files: manifest["meta"].update(plan=nested(levels)), site=f"Plan {levels}")
    assert read_package(plan(62)).items and refused(plan(63)) == "package_manifest_invalid"

    def position(levels):
        return variants.made(lambda _manifest, files: files[variants.FIRST]["samples"][0].update(
            position=nested(levels)), site=f"Position {levels}")
    assert read_package(position(61)).items[0].facts.areas[0].samples_code is None
    assert read_package(position(62)).items[0].facts.areas[0].samples_code == "record_not_json"


def test_the_limits_count_every_area(monkeypatch):
    stopped, bare = variants.made(variants.aborted), variants.made(variants.least, site="Site 2")
    monkeypatch.setattr(package_reader, "MAX_ALL_SAMPLES", 17)
    assert refused(stopped) == refused(bare) == "package_over_limit"
    monkeypatch.setattr(package_reader, "MAX_ALL_SAMPLES", 18)
    assert read_package(stopped) and read_package(bare)
    monkeypatch.setattr(package_reader, "MAX_SCANS", 1)
    assert refused(stopped) == "package_over_limit"
    monkeypatch.setattr(package_reader, "MAX_AREAS", 2)
    assert refused(variants.made(variants.twice, site="Site 3")) == "package_over_limit"


def test_a_damaged_one_is_no_failure_of_this_program(client):
    raws = [variants.made(edit, site=f"Site {n}", capture_mode=("single", "snapshot")[n % 2])
            for n, edit in enumerate((*variants.EACH.values(), variants.reserved, variants.unsampled(0, 1)))]
    chance, shown = random.Random(23), 0
    for turn in range(240):
        raw = remade(raws[turn % len(raws)], lambda manifest, files: _swap(
            chance.choice([manifest, manifest["meta"], *manifest["meta"]["areas"], *files.values()]), chance))
        answer = view(client, raw)
        assert answer.status_code in (200, 400), turn
        if answer.status_code == 200:
            shown += record(client, answer.json()["ref"])["item"] is not None
        if turn % 8 == 0:
            kept = client.post("/api/history/import", content=raw)
            assert kept.status_code == answer.status_code, turn
            if kept.status_code == 200:
                assert record(client, kept.json()["ref"])["item"] is not None
    assert 40 < shown < 240
