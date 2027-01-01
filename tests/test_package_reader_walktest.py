"""A walk-test read back out of a package (glimta.core.package_reader): what
its writer said is what comes back, and what somebody else made of it is
refused, left out or not known."""

from __future__ import annotations

import json
import time

import pytest

import package_records as records
from glimta.core import package_reader, package_samples, walktests
from glimta.core.package import walktest_package
from glimta.core.package_reader import PackageUnreadable, read_package
from glimta.core.walktest_report import area_report
from test_package_reader import collection, packed, remade, unzip


def walked(**kwargs) -> bytes:
    return walktest_package(*records.walktest_ids(records.walktest(**kwargs))).data


@pytest.fixture
def walktest() -> bytes:
    return walked()


def refused(raw: bytes) -> str:
    with pytest.raises(PackageUnreadable) as caught:
        read_package(raw)
    return caught.value.code


def in_area(number: int, **said):
    """An edit of one area of the manifest."""
    return lambda manifest, _files: manifest["meta"]["areas"][number].update(said)


def in_samples(edit, name: str = "area1-samples.json"):
    return lambda _manifest, files: edit(files[name])


# --- what comes back -----------------------------------------------------------


@pytest.mark.parametrize("mode", ["single", "snapshot"])
def test_a_walktest_comes_back(mode):
    raw = walked(capture_mode=mode)
    said = json.loads(unzip(raw)["manifest.json"])["meta"]
    read = read_package(raw)
    (item,) = read.items
    assert (read.kind, item.kind, item.source_platform, read.left_out, read.unknown_keys) == (
        "walktest", "walktest", "linux", (), ())
    facts = item.facts
    for key in ("started_at", "ended_at", "state", "end_code", "area_cap_s", "sample_interval_s", "last_heard_basis"):
        assert getattr(facts, key) == said[key], key
    assert facts.site.name == "Sample Site"
    first, second, third = facts.areas
    assert [area.name for area in facts.areas] == ["Sample Area A", "Sample Area B", "Sample Area C"]
    assert (first.state, first.capture_mode, first.ended_by, second.ended_by, third.state, third.samples) == (
        "completed", mode, "user", "ceiling", "not_started", ())
    each = 1 if mode == "single" else 3
    assert item.numbers == tuple(range(1, 2 * each + 1)) and item.left_out == ()
    assert (first.closing, second.closing) == (item.numbers[:each], item.numbers[each:])
    assert first.warmup_scans == (0 if mode == "single" else 1)


def test_the_samples_say_what_they_said(walktest):
    """Every key but the time since the machine started and the bytes."""
    areas = read_package(walktest).items[0].facts.areas
    for was, area in zip(records.walks(), areas):
        assert len(area.samples) == len(was)
        for one, other in zip(was, area.samples, strict=True):
            kept = {key: value for key, value in one.to_dict().items()
                    if key not in ("rx_bytes", "tx_bytes", "associated_at_boottime_s")}
            now = other.to_dict()
            if one.tx_mcs is None:
                kept.pop("tx_mark", None)
            assert {key: now[key] for key in kept} == kept
            assert now["rx_bytes"] is now["tx_bytes"] is None


def test_the_report_of_the_samples_is_the_report_of_the_record(walktest):
    for was, area in zip(records.walks(), read_package(walktest).items[0].facts.areas):
        assert area_report(area.samples, ended_at=area.ended_at) == area_report(was, ended_at=area.ended_at)


def test_a_walktest_in_a_collection(walktest):
    records.session()
    from glimta.core.package import session_package
    both = collection(session_package(records.SESSION).data, walktest)
    read = read_package(both)
    assert [(item.kind, len(item.scans)) for item in read.items] == [("session", 6), ("walktest", 2)]
    assert read.items[1].digest == read_package(walktest).items[0].digest


def test_one_without_a_scan_is_read_for_its_samples():
    (item,) = read_package(walked(environment_scan=False)).items
    assert item.scans == () and len(item.facts.areas[0].samples) == 10


def test_the_digest_is_of_what_it_says_and_not_of_how_it_is_packed(walktest):
    digest = read_package(walktest).items[0].digest

    def renamed(manifest, files):
        for area in manifest["meta"]["areas"][:2]:
            for key in ("samples_file", "closing_scan_file"):
                files[f"other-{area[key]}"] = files.pop(area[key])
                area[key] = f"other-{area[key]}"
    assert read_package(remade(walktest, renamed)).items[0].digest == digest
    changed = [in_samples(lambda file: file["samples"][3].update(signal_dbm=-41)),
               in_samples(lambda file: file["samples"].pop()), in_area(0, ended_by="ceiling"),
               in_area(1, unread_samples=3),
               lambda _manifest, files: files["area1-scan-00-20260110T090010Z.json"]["networks"].pop()]
    others = {read_package(remade(walktest, edit)).items[0].digest for edit in changed}
    assert digest not in others and len(others) == len(changed)
    without = [walked(site=f"Site {n}", environment_scan=False, samples=[[records.sample(n)]] * 2) for n in range(2)]
    texts = [remade(raw, lambda manifest, _f: manifest["meta"]["site"].update(name="Same")) for raw in without]
    assert len({read_package(raw).items[0].digest for raw in texts}) == 2


# --- what is left out ----------------------------------------------------------


@pytest.mark.parametrize("content, code", [
    (b"{", "record_not_json"), (b"[]", "record_invalid"), (b'{"samples_version": 2}', "record_invalid"),
    (b'{"samples_version": 1, "counters": "each", "samples": []}', "record_invalid"),
    (b'{"samples_version": true, "counters": "cumulative", "samples": []}', "record_invalid"),
    (b'{"samples_version": 1, "counters": "cumulative", "samples": {}}', "record_invalid")])
def test_a_samples_file_that_is_none(walktest, content, code):
    files = unzip(walktest)
    manifest = json.loads(files.pop("manifest.json"))
    files["area1-samples.json"] = content
    from test_package_reader import listing
    manifest["files"] = listing(files)
    (item,) = read_package(packed({"manifest.json": json.dumps(manifest), **files})).items
    first, second, _ = item.facts.areas
    assert (first.samples, first.samples_code, second.samples_code, len(second.samples)) == ((), code, None, 8)


@pytest.mark.parametrize("said", [
    {"at": None}, {"at": "2026-01-10T09:00:00"}, {"at": "9" * 70}, {"at": "0001-01-01T00:00:00+23:00"},
    {"connected": 1}, {"connected": None}, {"bssid": "nowhere"}, {"bssid": 7}, {"association": 0},
    {"association": 1.5}, {"association": True}, {"association": 2**60}, {"ssid": "n" * 300}, {"ssid": 5},
    {"mld_address": "x"}, {"link_bssids": [None], "mld_address": records.address(1)},
    {"link_bssids": [records.address(1)]}, {"link_freqs_mhz": [5180] * 16, "mld_address": records.address(1)}])
def test_a_sample_that_cannot_be_one_is_left_out_and_counted(walktest, said):
    raw = remade(walktest, in_samples(lambda file: file["samples"][2].update(said)))
    first = read_package(raw).items[0].facts.areas[0]
    assert (len(first.samples), first.unread_samples) == (9, 1)


def test_what_is_no_object_is_no_sample(walktest):
    raw = remade(walktest, in_samples(lambda file: file.update(samples=[None, 5, "x", [], *file["samples"]])))
    first = read_package(raw).items[0].facts.areas[0]
    assert (len(first.samples), first.unread_samples) == (10, 4)


@pytest.mark.parametrize("key, field, values", [
    ("signal_dbm", "signal_dbm", [-500, 1e300, "-50", True, []]), ("freq_mhz", "freq_mhz", [0, 10**9, 5180.5]),
    ("tx_bitrate_mbps", "tx_bitrate_mbps", [-1, 10**12]), ("rx_mcs", "rx_mcs", [-1, 999, 1.5]),
    ("tx_retries", "tx_retries", [-1, 2**70, 1.5]), ("rx_mark", "rx_mark", ["other", [], 5]),
    ("retry_counter", "retry_counter", [-1, 5]), ("hidden", "hidden", [True, "yes"])])
def test_a_value_that_cannot_be_is_not_known(walktest, key, field, values):
    for value in values:
        raw = remade(walktest, in_samples(lambda file, value=value: file["samples"][2].update({key: value})))
        first = read_package(raw).items[0].facts.areas[0]
        assert len(first.samples) == 10 and getattr(first.samples[2], field) is None, value


def test_nan_is_no_signal(walktest):
    files = unzip(walktest)
    from test_package_reader import listing
    manifest = json.loads(files.pop("manifest.json"))
    files["area1-samples.json"] = files["area1-samples.json"].replace(b'"signal_dbm": -55.0', b'"signal_dbm": NaN')
    manifest["files"] = listing(files)
    first = read_package(packed({"manifest.json": json.dumps(manifest), **files})).items[0].facts.areas[0]
    assert first.samples[0].signal_dbm is None


def test_without_a_connection_nothing_else_is_said(walktest):
    raw = remade(walktest, in_samples(lambda file: file["samples"][2].update(connected=False)))
    sample = read_package(raw).items[0].facts.areas[0].samples[2]
    assert (sample.connected, sample.bssid, sample.ssid, sample.signal_dbm, sample.tx_retries) == (
        False, None, None, None, None)


def test_a_closing_scan_that_is_none_keeps_its_number(walktest):
    raw = remade(walktest, lambda _manifest, files: files["area1-scan-00-20260110T090010Z.json"].clear())
    (item,) = read_package(raw).items
    assert (item.numbers, [(scan.number, scan.code) for scan in item.left_out]) == ((2,), [(1, "record_invalid")])
    assert item.facts.areas[0].closing == (1,)


def test_keys_nobody_knows_are_named(walktest):
    def edit(manifest, files):
        manifest["meta"]["later"] = manifest["meta"]["areas"][0]["more"] = files["area1-samples.json"]["samples"][0][
            "new"] = 1
    assert read_package(remade(walktest, edit)).unknown_keys == ("meta.later", "meta.areas.more", "sample.new")


def test_words_of_a_later_version_are_unknown(walktest):
    raw = remade(walktest, lambda manifest, _files: manifest["meta"].update(state="aborted", end_code="moved"))
    assert read_package(raw).items[0].facts.end_code == "unknown"


def test_a_name_that_is_not_known(walktest):
    raw = remade(walktest, in_area(2, area={"id": "area-3", "name": None}, state="aborted"))
    assert read_package(raw).items[0].facts.areas[2] == package_reader.AreaFacts(None, "aborted")


# --- masked --------------------------------------------------------------------


@pytest.mark.parametrize("key", ["bssid", "mld_address", "link_bssids"])
def test_a_masked_one_has_no_real_address_in_its_samples_either(key):
    made_up = ":".join(["02", "4d", "4b", "00", "00", "01"])
    said = {"bssid": None, "ssid": None, "mld_address": made_up, "link_bssids": (made_up,)}
    raw = walked(environment_scan=False, samples=[[records.sample(0, **said)]] * 2)
    masked = remade(raw, lambda manifest, _files: manifest.update(masked=True))
    assert read_package(masked).masked
    real = records.address(0x99)
    unmasked = remade(masked, in_samples(
        lambda file: file["samples"][0].update({key: [real] if key == "link_bssids" else real})))
    read = read_package(unmasked)
    assert read.says_masked and not read.masked


# --- what is refused -----------------------------------------------------------


@pytest.mark.parametrize("said", [
    {"site": None}, {"areas": []}, {"areas": {}}, {"areas": [5]}, {"area_cap_s": 0}, {"area_cap_s": True},
    {"area_cap_s": 1e12}, {"area_cap_s": "1"}, {"state": "done"}, {"ended_at": None}, {"end_code": "disk_full"},
    {"started_at": "then"}])
def test_a_walktest_that_does_not_say_what_it_has_to(walktest, said):
    assert refused(remade(walktest, lambda manifest, _files: manifest["meta"].update(said))) \
        == "package_manifest_invalid"


@pytest.mark.parametrize("said", [
    {"area": {"id": "area-1", "name": None}}, {"area": None}, {"state": None}, {"state": ["x"]},
    {"capture_mode": 5}, {"capture_mode": "snapshot"}, {"ended_by": 5}, {"ended_by": []}, {"started_at": None},
    {"ended_at": None}, {"unread_samples": -1}, {"unread_samples": None}, {"samples_file": 5},
    {"closing_code": "scan_failed"}, {"closing_scan_file": 5},
    {"closing_scan_file": None, "capture_mode": "snapshot", "closing_snapshot": {}}])
def test_an_area_that_does_not_say_what_it_has_to(walktest, said):
    assert refused(remade(walktest, in_area(0, **said))) == "package_manifest_invalid"


@pytest.mark.parametrize("edit, code", [
    (lambda manifest, _files: manifest["meta"]["areas"][0].pop("closing_code"), "package_manifest_invalid"),
    (lambda manifest, _files: manifest.update(scan_files=[]), "package_manifest_invalid"),
    (lambda manifest, _files: manifest.pop("meta"), "package_manifest_invalid"),
    (lambda manifest, _files: manifest.update(kind="walktest-draft"), "package_kind_unknown"),
    (lambda manifest, _files: manifest.update(bundle_version=2), "package_from_newer_version"),
    (in_area(0, samples_file="area2-samples.json"), "package_files_differ"),
    (in_area(0, samples_file="nothing.json"), "package_files_differ"),
    (in_area(0, samples_file="../../x.json"), "package_files_differ"),
    (in_area(0, closing_scan_file="area1-samples.json"), "package_files_differ"),
    (lambda manifest, _files: manifest["meta"].update(areas=manifest["meta"]["areas"][2:]),
     "package_no_readable_scan"),
    (lambda manifest, _files: manifest["meta"].update(areas=manifest["meta"]["areas"][2:] * 101),
     "package_over_limit")])
def test_a_package_that_is_refused(walktest, edit, code):
    assert refused(remade(walktest, edit)) == code


def test_without_its_list_of_files_it_is_none(walktest):
    files = unzip(walktest)
    manifest = json.loads(files.pop("manifest.json"))
    del manifest["files"]
    assert refused(packed({"manifest.json": json.dumps(manifest), **files})) == "package_manifest_invalid"
    assert refused(json.dumps(manifest).encode()) == "package_manifest_invalid"


def test_the_sketch_of_this_kind_is_not_taken_for_it(walktest):
    """The sample other programs were shown before the format was fixed."""
    assert refused(remade(walktest, lambda manifest, _f: manifest.update(kind="walktest-draft"))) \
        == "package_kind_unknown"


def test_the_most_samples(walktest, monkeypatch):
    monkeypatch.setattr(package_reader, "MAX_SAMPLES", 9)
    assert refused(walktest) == "package_over_limit"
    monkeypatch.undo()
    monkeypatch.setattr(package_reader, "MAX_ALL_SAMPLES", 17)
    assert refused(walktest) == "package_over_limit"
    monkeypatch.setattr(package_reader, "MAX_ALL_SAMPLES", 18)
    assert read_package(walktest)


def test_the_largest_package_of_samples_is_read_and_reported_in_time():
    """As many as fit, each on another access point than the one before and
    every other second without a connection, with times that go back."""
    many = [records.off(second) if second % 2 else records.sample(-second, bssid=records.address(second))
            for second in range(5000)]
    raw = walked(samples=[many] * 2, environment_scan=False)
    began = time.monotonic()
    (item,) = read_package(raw).items
    for area in item.facts.areas[:2]:
        report = area_report(area.samples, ended_at=area.ended_at)
        assert len(report["signal_series"]["points"]) < 5000
    assert time.monotonic() - began < 30


def test_a_moment_out_of_the_calendar():
    assert package_samples.read_samples({"samples": [{"at": "9999-12-31T23:59:59-23:00", "connected": True}]}
                                        ).left_out == 1
