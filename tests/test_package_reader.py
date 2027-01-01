"""Reading a package somebody else made: what comes back, and that whatever is
wrong with it ends in one of the reader's own codes. The packages are built
here - the good ones by the writer - and every name and address is invented."""

from __future__ import annotations

import hashlib
import io
import json
import random
import struct
import tracemalloc
import warnings
import zipfile

import pytest

import package_records as records
from glimta.core import package_reader, vendor
from glimta.core.package import session_package, snapshot_package
from glimta.core.package_reader import (
    ITEM_LEFT_OUT,
    MIB,
    REFUSALS,
    SCAN_LEFT_OUT,
    PackageUnreadable,
    read_package,
)
from glimta.core.record_codes import RECORD_CODES
from glimta.core.recording import SkippedTurn
from glimta.core.scan_schema import read_record


def refused(raw: bytes) -> str:
    with pytest.raises(PackageUnreadable) as caught:
        read_package(raw)
    assert caught.value.code in REFUSALS
    return caught.value.code


def unzip(raw: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(raw)) as held:
        return {name: held.read(name) for name in held.namelist()}


def packed(files, method=zipfile.ZIP_DEFLATED) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as made, warnings.catch_warnings():
        warnings.simplefilter("ignore")  # a name twice is what one test is about
        for name, data in files.items() if isinstance(files, dict) else files:
            made.writestr(name, data)
    return out.getvalue()


def remade(raw: bytes, edit) -> bytes:
    """The package with its manifest and scans edited as values - ``edit(manifest,
    scans)`` - and its list of files, where it has one, true again."""
    files = unzip(raw)
    manifest = json.loads(files.pop("manifest.json"))
    scans = {name: json.loads(data) for name, data in files.items()}
    edit(manifest, scans)
    data = {name: json.dumps(scan).encode() for name, scan in scans.items()}
    if "files" in manifest:
        manifest["files"] = listing(data)
    return packed({"manifest.json": json.dumps(manifest), **data})


def listing(files: dict[str, bytes]) -> list[dict]:
    return [{"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in files.items()]


@pytest.fixture
def session() -> bytes:
    records.session()
    return session_package(records.SESSION).data


@pytest.fixture
def snapshot() -> bytes:
    return snapshot_package(*records.ids(records.snapshot(measured=3))).data


@pytest.fixture
def both(session, snapshot) -> bytes:
    return collection(session, snapshot)


def collection(*packages: bytes, **top) -> bytes:
    items, files = [], {}
    for number, raw in enumerate(packages, 1):
        held = unzip(raw)
        item = json.loads(held.pop("manifest.json"))
        item.pop("files", None), item.pop("producer", None)
        if item["kind"] == "walktest":
            _named_again(item, f"item{number}-")
        else:
            item["scan_files"] = [f"item{number}-{name}" for name in item["scan_files"]]
        files.update({f"item{number}-{name}": data for name, data in held.items()})
        items.append(item)
    manifest = {"kind": "collection", "bundle_version": 1, "items": items, "files": listing(files), **top}
    return packed({"manifest.json": json.dumps(manifest), **files})


def _named_again(item: dict, front: str) -> None:
    for area in item["meta"]["areas"]:
        for key in ("samples_file", "closing_scan_file"):
            if area.get(key) is not None:
                area[key] = front + area[key]
        if area.get("closing_snapshot"):
            area["closing_snapshot"]["scan_files"] = [front + name for name in area["closing_snapshot"]["scan_files"]]


def single(raw: bytes, **changes) -> bytes:
    """The snapshot as one JSON file."""
    files = unzip(raw)
    manifest = json.loads(files["manifest.json"])
    manifest["scans"] = [json.loads(files[name]) for name in manifest.pop("scan_files")]
    return json.dumps({**manifest, **changes}).encode()


def scans_of(raw: bytes) -> list[dict]:
    files = unzip(raw)
    return [read_record(json.loads(files[name])).result.to_record()
            for name in json.loads(files["manifest.json"])["scan_files"]]


# --- what comes back -----------------------------------------------------------


def test_a_session_comes_back(session):
    read = read_package(session)
    (item,) = read.items
    meta = json.loads(unzip(session)["manifest.json"])["meta"]
    assert (read.kind, read.left_out, read.unknown_keys, read.says_masked, read.masked) == (
        "session", (), (), False, False)
    assert read.producer.startswith("glimta/")
    assert (item.kind, item.source_platform, item.numbers, item.left_out) == ("session", "linux", (1, 2, 3, 4, 5, 6), ())
    facts = item.facts
    for key in ("started_at", "ended_at", "interval_s", "state", "end_code", "planned_turns", "recorded_scans",
                "last_heard_basis"):
        assert getattr(facts, key) == meta[key], key
    assert [(turn.turn, turn.at, turn.code) for turn in facts.skipped_turns] == [
        (turn["turn"], turn["at"], turn["code"]) for turn in meta["skipped_turns"]]
    assert [scan.to_record() for scan in item.scans] == scans_of(session)


def test_a_snapshot_comes_back_as_a_zip_and_as_one_file(snapshot):
    for raw in (snapshot, single(snapshot)):
        read = read_package(raw)
        (item,) = read.items
        assert (read.kind, read.producer, read.unknown_keys, item.numbers) == ("snapshot", None, (), (0, 1, 2, 3))
        facts = item.facts
        assert (facts.site.name, facts.area.name, facts.warmup_scans) == ("Sample Site", "Sample Area A", 1)
        assert (facts.started_at, facts.ended_at) == (records.at(0), records.at(9))
        assert [scan.to_record() for scan in item.scans] == scans_of(snapshot)


@pytest.mark.parametrize("meta", [
    {"status": "running", "ended_at": None},
    {"status": "stopped"},
    {"status": "aborted", "abort_reason": "disk_full"},
    {"status": "aborted", "abort_reason": "a sentence of somebody's"},
    {"planned_max": None, "skipped_turns": []},
    {"skipped_turns": [SkippedTurn(4, records.at(900), "a sentence", 1, None)]}])
def test_every_kind_of_end_the_writer_knows(meta):
    records.session(**meta)
    made = session_package(records.SESSION).data
    said = json.loads(unzip(made)["manifest.json"])["meta"]
    facts = read_package(made).items[0].facts
    assert (facts.state, facts.end_code, facts.ended_at, facts.planned_turns) == (
        said["state"], said["end_code"], said["ended_at"], said["planned_turns"])


def test_scans_the_writer_could_not_read_keep_their_numbers():
    folder = records.session()
    (folder / "scan_02.json").unlink()
    (folder / "scan_05.json").write_text("{", encoding="utf-8")
    item = read_package(session_package(records.SESSION).data).items[0]
    assert item.numbers == (1, 3, 4, 6) and item.left_out == ()
    assert [(scan.number, scan.code) for scan in item.facts.unread_scans] == [
        (2, "record_missing"), (5, "record_invalid")]


def test_a_collection(both, session, snapshot):
    read = read_package(both)
    assert [(item.kind, len(item.scans)) for item in read.items] == [("session", 6), ("snapshot", 4)]
    assert [scan.to_record() for item in read.items for scan in item.scans] == scans_of(session) + scans_of(snapshot)


def test_nothing_is_written(both, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    before = sorted(tmp_path.rglob("*"))
    read_package(both)
    assert sorted(tmp_path.rglob("*")) == before


# --- what is left out, and named --------------------------------------------------


def _collection_with(both, edit) -> bytes:
    return remade(both, lambda manifest, _scans: edit(manifest["items"]))


@pytest.mark.parametrize("change, kind, code", [
    ({"kind": "walktest-draft"}, "walktest-draft", "package_kind_unknown"),
    ({"kind": "x" * 300}, None, "package_kind_unknown"),
    ({"kind": ["session"]}, None, "package_manifest_invalid"),
    ({"bundle_version": 2}, "session", "package_from_newer_version"),
    ({"source_platform": "other"}, "session", "package_manifest_invalid"),
    ({"meta": []}, "session", "package_manifest_invalid")])
def test_an_item_that_cannot_be_read_is_left_out(both, change, kind, code):
    read = read_package(_collection_with(both, lambda items: items[0].update(change)))
    assert [item.kind for item in read.items] == ["snapshot"]
    assert [(out.position, out.kind, out.code) for out in read.left_out] == [(0, kind, code)]
    assert code in ITEM_LEFT_OUT


def test_a_collection_with_no_item_left_is_refused(both):
    assert refused(_collection_with(both, lambda items: [item.update(kind="later") for item in items])) \
        == "package_kind_unknown"


def test_a_broken_scan_is_left_out_and_the_warm_up_stays_the_warm_up(snapshot):
    def broken(manifest, scans):
        first, second, *_ = manifest["scan_files"]
        scans[first] = {"schema_version": 3}
        scans[second]["schema_version"] = 99
    item = read_package(remade(snapshot, broken)).items[0]
    assert item.numbers == (2, 3) and item.facts.warmup_scans == 1
    assert [(scan.number, scan.code) for scan in item.left_out] == [(0, "record_invalid"), (1, "record_schema")]


@pytest.mark.parametrize("when", ["2026-01-10T09:00:00", "yesterday", "2026-01-10T09:00:00+00:00" + " " * 60])
def test_a_scan_whose_time_is_no_time_is_left_out(snapshot, when):
    def edit(manifest, scans):
        scans[manifest["scan_files"][1]]["scanned_at"] = when
    assert [scan.code for scan in read_package(remade(snapshot, edit)).items[0].left_out] == ["record_invalid"]


def test_an_optional_text_too_long_is_not_known(snapshot):
    def edit(manifest, scans):
        scans[manifest["scan_files"][0]]["networks"][0].update(vendor="v" * 257, ssid="s" * 257)
    first = read_package(remade(snapshot, edit)).items[0].scans[0].networks[0]
    assert (first.vendor, first.vendor_basis, first.ssid) == (None, vendor.BASIS_UNKNOWN, None)


def test_unknown_keys_are_named_and_change_nothing(both):
    def edit(manifest, scans):
        manifest["later"] = 1
        manifest["items"][0]["meta"]["mood"] = 1
        manifest["items"][1]["meta"]["site"]["floor"] = 1
        manifest["items"][1]["masked"] = True  # only the package says that
        scan = next(iter(scans.values()))
        scan["weather"] = scan["networks"][0]["colour"] = "x"
    read, before = read_package(remade(both, edit)), read_package(both)
    assert set(read.unknown_keys) == {"later", "meta.mood", "meta.place.floor", "items.masked", "scan.weather",
                                      "scan.networks.colour"}
    assert [item.scans for item in read.items] == [item.scans for item in before.items] and not read.says_masked


def test_the_names_of_unknown_keys_are_bounded(snapshot):
    def edit(manifest, _scans):
        manifest.update({f"key{number}": 0 for number in range(500)}, **{"k" * 300: 0})
    assert len(read_package(remade(snapshot, edit)).unknown_keys) == package_reader.MAX_NAMED_KEYS


def test_words_of_a_closed_list_nobody_knows_are_unknown(session):
    def edit(manifest, _scans):
        manifest["meta"].update(state="aborted", end_code="later", last_heard_basis="later")
        manifest["meta"]["skipped_turns"][0]["code"] = "later"
    facts = read_package(remade(session, edit)).items[0].facts
    assert (facts.end_code, facts.last_heard_basis, facts.skipped_turns[0].code) == ("unknown", None, "unknown")


def test_masked_is_what_the_package_says_and_what_its_addresses_look_like(snapshot):
    def mask(manifest, scans):
        manifest["masked"] = True
        for scan in scans.values():
            for network in scan["networks"]:
                for key in ("bssid", "mld_address"):
                    if key in network:
                        network[key] = ":".join(["02", "4d", "4b", *network[key].split(":")[3:]])
    good = remade(snapshot, mask)
    read = read_package(good)
    assert (read.says_masked, read.masked) == (True, True)
    read = read_package(remade(snapshot, lambda manifest, _scans: manifest.update(masked=True)))
    assert (read.says_masked, read.masked) == (True, False)
    read = read_package(remade(good, lambda manifest, _scans: manifest.pop("masked")))
    assert (read.says_masked, read.masked) == (False, False)


# --- what is refused ----------------------------------------------------------------


def test_what_is_no_package():
    for raw in (b"", b"PK", b"hello", b"[" * 100_000, b"\xff\xfe", b'{"kind": "snapshot"'):
        assert refused(raw) == "package_not_json"
    for raw in (b"[]", b"{}", b"3", b'{"schema_version": 3, "networks": []}'):
        assert refused(raw) == "package_not_a_package"


def test_no_other_encoding_is_guessed(snapshot):
    text = single(snapshot).decode()
    for encoding in ("utf-16", "utf-32", "utf-8-sig"):
        assert refused(text.encode(encoding)) == "package_not_json"


@pytest.mark.parametrize("changes, code", [
    ({"kind": "later"}, "package_kind_unknown"),
    ({"kind": 3}, "package_manifest_invalid"),
    ({"bundle_version": 2}, "package_from_newer_version"),
    ({"bundle_version": True}, "package_manifest_invalid"),
    ({"bundle_version": 0}, "package_manifest_invalid"),
    ({"kind": "session"}, "package_manifest_invalid"),
    ({"kind": "collection", "items": [{}]}, "package_manifest_invalid"),
    ({"scan_files": []}, "package_manifest_invalid"),
    ({"scans": []}, "package_manifest_invalid"),
    ({"files": []}, "package_manifest_invalid"),
    ({"scans": [3, None, "x"]}, "package_no_readable_scan"),
    ({"scans": [{}] * 513}, "package_over_limit")])
def test_a_single_file_is_refused(snapshot, changes, code):
    raw = single(snapshot, **changes)
    if "scans" in changes and code != "package_manifest_invalid":
        # as many warm-up scans as there are scans, so that only the scans are wrong
        data = json.loads(raw)
        data["meta"]["warmup_scans"] = 0
        raw = json.dumps(data).encode()
    assert refused(raw) == code


@pytest.mark.parametrize("change", [
    {"started_at": None}, {"started_at": "2026-01-10T09:00:00"}, {"ended_at": None}, {"interval_s": 0},
    {"interval_s": 86_401}, {"interval_s": True}, {"interval_s": float("nan")}, {"state": "running"},
    {"state": ["completed"]}, {"end_code": "disk_full"}, {"state": "aborted"}, {"planned_turns": 6},
    {"planned_turns": 100_001}, {"recorded_scans": 7}, {"recorded_scans": 6.0}, {"skipped_turns": None},
    {"skipped_turns": [3]}, {"skipped_turns": [{"turn": 8, "at": records.at(0), "code": "unknown"}]},
    {"skipped_turns": [{"turn": 1, "at": records.at(0), "code": None}]},
    {"skipped_turns": [{"turn": 1, "at": records.at(0), "code": "unknown"}] * 2, "planned_turns": None},
    {"unread_scans": [{"scan": 1, "code": "unknown"}]},
    {"unread_scans": [{"scan": 9, "code": "unknown"}], "recorded_scans": 7, "planned_turns": None}])
def test_a_session_that_says_something_impossible_is_refused(session, change):
    assert refused(remade(session, lambda manifest, _scans: manifest["meta"].update(change))) \
        == "package_manifest_invalid"


@pytest.mark.parametrize("change", [
    {"site": None}, {"site": {"id": "a", "name": ""}}, {"site": {"id": "a", "name": "n" * 257}},
    {"site": {"name": "a"}}, {"area": None}, {"warmup_scans": 5}, {"warmup_scans": -1}, {"warmup_scans": None}])
def test_a_snapshot_that_says_something_impossible_is_refused(snapshot, change):
    assert refused(remade(snapshot, lambda manifest, _scans: manifest["meta"].update(change))) \
        == "package_manifest_invalid"


def test_the_files_are_those_the_manifest_names(session, snapshot):
    files = unzip(session)
    manifest = json.loads(files["manifest.json"])
    first = manifest["scan_files"][0]

    def of(changed_files=None, **changes):
        return packed({**files, **(changed_files or {}), "manifest.json": json.dumps({**manifest, **changes})})

    assert refused(of({"extra.json": b"{}"})) == "package_files_differ"
    assert refused(of({first: files[first] + b" "})) == "package_files_differ"
    assert refused(of(files=manifest["files"][1:])) == "package_files_differ"
    assert refused(of(files=[*manifest["files"][1:], manifest["files"][1]])) == "package_files_differ"
    assert refused(of(files=[{**manifest["files"][0], "size": 1}, *manifest["files"][1:]])) == "package_files_differ"
    assert refused(of(files=[{**manifest["files"][0], "name": []}, *manifest["files"][1:]])) \
        == "package_manifest_invalid"
    assert refused(of(files="all")) == "package_manifest_invalid"
    assert refused(of(scan_files=[first] * 6)) == "package_files_differ"
    held = unzip(session)
    held["manifest.json"] = json.dumps({key: value for key, value in manifest.items() if key != "files"}).encode()
    assert refused(packed(held)) == "package_manifest_invalid"
    # a snapshot need not say its files, and is held to it when it does
    held = unzip(snapshot)
    head = json.loads(held.pop("manifest.json"))
    good = packed({**held, "manifest.json": json.dumps({**head, "files": listing(held)})})
    assert len(read_package(good).items[0].scans) == 4
    assert refused(packed({**held, "extra.json": b"{}", "manifest.json": json.dumps(head)})) == "package_files_differ"


def test_a_file_that_only_the_list_names_is_not_opened(session):
    files = unzip(session)
    manifest = json.loads(files.pop("manifest.json"))
    files["later.json"] = b"no JSON at all"
    raw = packed({**files, "manifest.json": json.dumps({**manifest, "files": listing(files)})})
    assert read_package(raw).items == read_package(session).items


def test_a_collection_in_a_collection_and_a_file_used_by_two_items(both):
    inner = {"kind": "collection", "bundle_version": 1, "items": []}
    assert refused(_collection_with(both, lambda items: items.append(inner))) == "package_manifest_invalid"
    assert refused(_collection_with(both, lambda items: items.append(items[0]))) == "package_files_differ"


@pytest.mark.parametrize("name", ["../a.json", "/a.json", "a/b.json", "a\\b.json", ".a.json", "a.txt", "a" * 96 + ".json",
                                  "a\n.json", "å.json", ".json"])
def test_a_name_that_is_not_allowed(snapshot, name):
    assert refused(packed({**unzip(snapshot), name: b"{}"})) == "package_entry_not_allowed"


def test_other_things_a_zip_may_not_hold(snapshot):
    files = unzip(snapshot)
    first = next(name for name in files if name != "manifest.json")
    assert refused(packed([*files.items(), (first.upper().replace(".JSON", ".json"), b"{}")])) \
        == "package_entry_not_allowed"
    assert refused(packed([*files.items(), (first, b"{}")])) == "package_entry_not_allowed"
    assert refused(packed({**files, first: packed({"a": b""})})) == "package_entry_not_allowed"
    assert refused(packed({**files, first: packed({})})) == "package_entry_not_allowed"
    assert refused(packed(files, zipfile.ZIP_BZIP2)) == "package_entry_not_allowed"
    assert refused(packed({name: data for name, data in files.items() if name != "manifest.json"})) \
        == "package_manifest_invalid"
    for head in (b"", b"[]", b"{", b"[" * 65 + b"]" * 65, b"\xff"):
        assert refused(packed({**files, "manifest.json": head})) == "package_manifest_invalid"
    encrypted = bytearray(snapshot)
    encrypted[encrypted.rfind(b"PK\x01\x02") + 8] |= 1
    assert refused(bytes(encrypted)) == "package_encrypted"
    # stored, and with a comment: both are allowed
    stored = io.BytesIO(packed(files, zipfile.ZIP_STORED))
    with zipfile.ZipFile(stored, "a") as commented:
        commented.comment = b"said by PK\x05\x06 somebody"
    assert read_package(stored.getvalue()) == read_package(snapshot)


# --- a zip written by a program that could not go back in it ------------------------------


class _NoWayBack(io.RawIOBase):
    """What java.util.zip writes to: bytes go out and stay as they are."""

    def __init__(self) -> None:
        self.out = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:
        self.out += data
        return len(data)


def streamed(files: dict[str, bytes], method=zipfile.ZIP_DEFLATED) -> bytes:
    """The files with their sizes after them (bit 3), and zeros in front."""
    sink = _NoWayBack()
    with zipfile.ZipFile(sink, "w", method) as made:
        for name, data in files.items():
            made.writestr(name, data)
    return bytes(sink.out)


def _entries_of(raw: bytes) -> list[tuple[int, int, bytes]]:
    """Of every file: where its own header is, where its bytes end, and the
    checksum and sizes the directory has."""
    found = []
    with zipfile.ZipFile(io.BytesIO(raw)) as held:
        for entry in held.infolist():
            name, extra = struct.unpack_from("<2H", raw, entry.header_offset + 26)
            found.append((entry.header_offset, entry.header_offset + 30 + name + extra + entry.compress_size,
                          struct.pack("<3L", entry.CRC, entry.compress_size, entry.file_size)))
    return found


def _without_marks(raw: bytes) -> bytes:
    """The same zip, the four bytes in front of each file's sizes gone."""
    entries, out, start = _entries_of(raw), bytearray(), 0
    for _header, end, _sizes in entries:
        assert raw[end:end + 4] == b"PK\x07\x08"
        out += raw[start:end]
        start = end + 4
    directory = raw.find(b"PK\x01\x02", start)
    out += raw[start:directory]
    moved = len(out)
    out += raw[directory:]
    at = moved
    for number, (header, _end, _sizes) in enumerate(entries):
        assert out[at:at + 4] == b"PK\x01\x02"
        out[at + 42:at + 46] = struct.pack("<L", header - 4 * number)
        at += 46 + sum(struct.unpack_from("<3H", out, at + 28))
    out[at + 16:at + 20] = struct.pack("<L", moved)
    return bytes(out)


@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED])
@pytest.mark.parametrize("kind", ["snapshot", "session", "both"])
def test_sizes_that_follow_the_bytes_are_as_good(kind, method, request):
    good = request.getfixturevalue(kind)
    raw = streamed(unzip(good), method)
    for header, end, sizes in _entries_of(raw):
        assert struct.unpack_from("<H", raw, header + 6)[0] & 0x0008
        assert raw[header + 14:header + 26] == bytes(12)
        assert raw[end:end + 16] == b"PK\x07\x08" + sizes
    bare = _without_marks(raw)
    assert len(bare) == len(raw) - 4 * len(_entries_of(raw))
    assert read_package(raw) == read_package(bare) == read_package(good)


@pytest.mark.parametrize("bare", [False, True])
def test_sizes_that_follow_and_differ_are_refused(snapshot, bare):
    raw = streamed(unzip(snapshot))
    raw = _without_marks(raw) if bare else raw
    skip = 0 if bare else 4
    for header, end, sizes in _entries_of(raw):
        for place in range(12):  # each byte of the checksum and the two sizes
            changed = bytearray(raw)
            changed[end + skip + place] ^= 1
            assert refused(bytes(changed)) == "package_damaged"
        for place in range(14, 26, 4):  # in front: nothing, or what is right
            changed = bytearray(raw)
            changed[header + place:header + place + 4] = sizes[place - 14:place - 10]
            assert read_package(bytes(changed)) == read_package(snapshot)
            changed[header + place] ^= 1
            assert refused(bytes(changed)) == "package_damaged"


def test_zeros_in_front_need_the_sizes_behind(snapshot):
    """Without bit 3 nothing says that they follow; and with it they do."""
    raw = streamed(unzip(snapshot))
    said = bytearray(raw)
    header = _entries_of(raw)[0][0]
    for flags in (header + 6, raw.find(b"PK\x01\x02") + 8):
        said[flags] &= ~0x0008 & 0xFF
    assert refused(bytes(said)) == "package_damaged"
    plain = bytearray(snapshot)
    plain[_entries_of(snapshot)[0][0] + 14] ^= 1
    assert refused(bytes(plain)) == "package_damaged"
    plain = bytearray(snapshot)
    for flags in (_entries_of(snapshot)[0][0] + 6, snapshot.find(b"PK\x01\x02") + 8):
        plain[flags] |= 0x0008
    assert refused(bytes(plain)) == "package_damaged"


# --- the limits ------------------------------------------------------------------------


def _scan_of(count: int) -> dict:
    return {"schema_version": 3, "scanned_at": records.at(0), "source_platform": "linux",
            "networks": [{"bssid": records.address(number), "vendor": None} for number in range(count)]}


def _snapshot_of(scans: list) -> bytes:
    names = [f"s{number}.json" for number in range(len(scans))]
    place = {"id": "a", "name": "a"}
    manifest = {"kind": "snapshot", "bundle_version": 1, "source_platform": "linux", "scan_files": names,
                "meta": {"site": place, "started_at": records.at(0), "ended_at": records.at(1), "warmup_scans": 0}}
    return packed({"manifest.json": json.dumps(manifest),
                   **{name: scan if isinstance(scan, bytes) else json.dumps(scan)
                      for name, scan in zip(names, scans, strict=True)}})


def test_the_limits_are_those_of_the_format():
    held = package_reader
    assert (held.MAX_PACKAGE_BYTES, held.MAX_FILES, held.MAX_FILE_BYTES, held.MAX_TOTAL_BYTES, held.MAX_SCANS,
            held.MAX_RECORDS) == (25 * MIB, 512, 8 * MIB, 64 * MIB, 512, 50_000)


def test_a_limit_holds_to_the_last_one_allowed(monkeypatch):
    # the size of the file, before anything of it is looked at
    assert refused(b"PK\x03\x04" + bytes(25 * MIB - 3)) == "package_file_too_large"
    assert refused(b"PK\x03\x04" + bytes(25 * MIB - 4)) == "package_damaged"
    # networks: in a scan, and in the package
    monkeypatch.setattr(package_reader, "MAX_RECORDS", 5000)
    read = read_package(_snapshot_of([_scan_of(5001), _scan_of(5000)]))
    assert [(scan.number, scan.code) for scan in read.items[0].left_out] == [(0, "record_too_large")]
    assert refused(_snapshot_of([_scan_of(5000), _scan_of(1)])) == "package_over_limit"
    # files
    monkeypatch.setattr(package_reader, "MAX_FILES", 4)
    assert len(read_package(_snapshot_of([_scan_of(1)] * 3)).items[0].scans) == 3
    assert refused(_snapshot_of([_scan_of(1)] * 4)) == "package_over_limit"
    # one unpacked file, and all of them
    small = json.dumps(_scan_of(1)).encode()
    monkeypatch.setattr(package_reader, "MAX_FILE_BYTES", 1000)
    assert read_package(_snapshot_of([small.ljust(1000)]))
    assert refused(_snapshot_of([small.ljust(1001)])) == "package_over_limit"
    raw = _snapshot_of([small.ljust(1000)] * 2)
    total = sum(map(len, unzip(raw).values()))
    monkeypatch.setattr(package_reader, "MAX_TOTAL_BYTES", total)
    assert read_package(raw)
    monkeypatch.setattr(package_reader, "MAX_TOTAL_BYTES", total - 1)
    assert refused(raw) == "package_over_limit"


def test_a_scan_nested_too_deep_is_left_out(snapshot):
    deep = b'{"a":' * 65 + b"1" + b"}" * 65
    item = read_package(_snapshot_of([deep, b"[" * 200_000, _scan_of(1)])).items[0]
    assert [(scan.number, scan.code) for scan in item.left_out] == [(0, "record_not_json"), (1, "record_not_json")]
    assert set(SCAN_LEFT_OUT) - set(RECORD_CODES) == {"record_too_large"}


def _lying(raw: bytes, name: bytes, size: int) -> bytes:
    """The zip with both headers of a file saying another unpacked size."""
    held = bytearray(raw)
    held[held.find(name) - 30 + 22:held.find(name) - 30 + 26] = size.to_bytes(4, "little")
    held[held.rfind(name) - 46 + 24:held.rfind(name) - 46 + 28] = size.to_bytes(4, "little")
    return bytes(held)


@pytest.mark.parametrize("files, lie", [
    ([(9, 1)], None), ([(9, 1)], 1000), ([(200, 1)], 1000), ([(8, 9)], None)])
def test_what_unpacks_to_too_much_is_stopped_on_the_way(files, lie):
    """Measured in what is held at once, for a zip of a few kilobytes."""
    ((size, count),) = files
    raw = packed({f"s{number}.json": bytes(size * MIB) for number in range(count)})
    if lie is not None:
        raw = _lying(raw, b"s0.json", lie)
    tracemalloc.start()
    try:
        assert refused(raw) == "package_over_limit"
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 20 * MIB


def test_the_single_json_file_has_the_bound_of_a_file(snapshot):
    """8 MB, as any JSON file of a package: one byte more is not parsed."""
    raw = single(snapshot)
    full = raw + b" " * (8 * MIB - len(raw))
    assert read_package(full) == read_package(raw)
    assert refused(full + b" ") == "package_file_too_large"
    assert refused(b"[" * (8 * MIB + 1)) == "package_file_too_large"


def test_an_item_has_one_digest_however_it_was_packed(session, snapshot):
    """The zip and the single file, other compression, other file names, alone
    or with another item, a key nobody knows beside it: the same item. Another
    value in it, or a scan that cannot be read, is another one."""
    (alone,), (one_file,) = read_package(snapshot).items, read_package(single(snapshot)).items
    in_two = read_package(collection(session, snapshot)).items
    stored = packed(unzip(session), zipfile.ZIP_STORED)
    assert alone.digest == one_file.digest == in_two[1].digest
    assert read_package(session).items[0].digest == in_two[0].digest == read_package(stored).items[0].digest
    assert alone.digest != in_two[0].digest

    def renamed(manifest, _scans):
        manifest["meta"]["site"]["name"] += "x"

    def broken(_manifest, scans):
        next(iter(scans.values()))["networks"] = "none"

    others = {read_package(remade(snapshot, edit)).items[0].digest for edit in (renamed, broken)}
    assert len(others | {alone.digest}) == 3


# --- bytes that are not what they were ---------------------------------------------------


def _outcome(raw: bytes):
    """What was read, or None for a refusal; anything else is an error."""
    try:
        return read_package(raw)
    except PackageUnreadable as exc:
        assert exc.code in REFUSALS
        return None


def test_a_package_cut_at_any_length_is_refused(session):
    for length in {*range(0, len(session), 13), *range(len(session) - 60, len(session))}:
        assert _outcome(session[:length]) is None, length


def test_a_package_with_a_changed_byte_is_refused_or_read_the_same(session):
    good = read_package(session)
    chance = random.Random(7)
    directory = session.rfind(b"PK\x05\x06") - 400
    places = [*chance.sample(range(len(session)), 500), *range(directory, len(session))]
    refusals = 0
    for place in places:
        changed = bytearray(session)
        changed[place] ^= chance.randrange(1, 256)
        outcome = _outcome(bytes(changed))
        refusals += outcome is None
        # A date or a version in the zip's headers says nothing about the package.
        assert outcome is None or outcome == good, place
    assert refusals > len(places) // 2


_ODD = [None, True, -1, 0, 1.5, 10**400, float("inf"), float("nan"), "", "x" * 300, "\x00", [], {}, [[]], [None],
        {"kind": []}, ":".join(["02", "4d", "4b", "00", "00", "01"]), "2026-01-10T09:00:00+00:00"]


def _swap(value, chance) -> None:
    """Put something odd somewhere into a parsed value."""
    while True:
        keys = list(value) if isinstance(value, dict) else list(range(len(value)))
        key = chance.choice(keys)
        if isinstance(value[key], (dict, list)) and value[key] and chance.random() < 0.85:
            value = value[key]
            continue
        value[key] = chance.choice(_ODD)
        return


def test_a_value_of_any_other_kind_is_no_other_exception(both, snapshot):
    chance = random.Random(11)
    read = 0
    for _ in range(150):
        read += _outcome(remade(both, lambda manifest, scans: _swap(chance.choice(
            [manifest, manifest["items"], *scans.values()]), chance))) is not None
        data = json.loads(single(snapshot))
        _swap(data, chance)
        read += _outcome(json.dumps(data).encode()) is not None
    assert 0 < read < 300
