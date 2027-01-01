"""The package of a session and of a snapshot: what is in it, what is not, and
what gives none. tests/package_check.py reads each one by the format's rules."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path

import pytest

import package_records as records
from package_check import Bad, check, unpack
from glimta.core import package, snapshots
from glimta.core.package import FIELDS, PackageRefused, session_package, snapshot_package
from glimta.core.history_source import ScanNotFound
from glimta.core.recording import SESSION_META_NAME, SkippedTurn, scans_root
from glimta.core.scan_schema import fits_import, read_record
from glimta.web.run_errors import RUN_ERROR_CODES


def of_session(name=records.SESSION, **kwargs):
    return check(session_package(name, **kwargs).data, writer=True)


def of_snapshot(folder, **kwargs):
    return check(snapshot_package(*records.ids(folder), **kwargs).data, writer=True)


def change(path: Path, **values) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**data, **values}), encoding="utf-8")


def change_scan(path: Path, edit) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    edit(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def refused(make) -> str:
    with pytest.raises(PackageRefused) as caught:
        make()
    return caught.value.code


# --- what is in it -----------------------------------------------------------


def test_a_session():
    records.session()
    made = session_package(records.SESSION)
    assert made.filename == "glimta-session-20260110T090000Z.zip"
    read = check(made.data, writer=True)
    manifest = read["manifest"]
    assert (manifest["kind"], manifest["bundle_version"], manifest["source_platform"]) == ("session", 1, "linux")
    assert manifest["producer"].startswith("glimta/")
    assert manifest["meta"] == {
        "started_at": "2026-01-10T09:00:00+00:00", "ended_at": "2026-01-10T09:30:00+00:00", "interval_s": 300,
        "state": "completed", "end_code": None, "planned_turns": 7, "recorded_scans": 6,
        "skipped_turns": [{"turn": 4, "at": "2026-01-10T09:15:00+00:00", "code": "scan_in_progress"}],
        "unread_scans": [], "last_heard_basis": "heard"}
    assert manifest["scan_files"][:2] == ["scan-01-20260110T090000Z.json", "scan-02-20260110T090500Z.json"]
    assert len(read["scans"]) == 6


def test_a_snapshot_is_what_a_reader_of_snapshots_already_knows():
    folder = records.snapshot()
    made = snapshot_package(*records.ids(folder))
    assert made.filename == "glimta-snapshot-20260110T090000Z.zip"
    read = check(made.data, writer=True)
    manifest = read["manifest"]
    assert list(manifest) == ["kind", "bundle_version", "source_platform", "meta", "scan_files"]
    assert manifest["meta"] == {
        "site": {"id": "site-1", "name": "Sample Site"}, "area": {"id": "area-1", "name": "Sample Area A"},
        "started_at": "2026-01-10T09:00:00+00:00", "ended_at": "2026-01-10T09:00:30+00:00", "warmup_scans": 1}
    assert manifest["scan_files"][0] == "scan-00-20260110T090000Z.json" and len(read["scans"]) == 11


def test_the_same_record_gives_the_same_bytes_and_nothing_on_disk_changes():
    session, snapshot = records.session(), records.snapshot()

    def state():
        return {p: (p.read_bytes(), p.stat().st_mtime_ns) for root in (session, snapshots.sites_root())
                for p in root.rglob("*") if p.is_file()}

    before = state()
    assert session_package(records.SESSION) == session_package(records.SESSION)
    assert snapshot_package(*records.ids(snapshot)) == snapshot_package(*records.ids(snapshot))
    assert state() == before


def test_the_zip_says_nothing_of_its_own():
    records.session()
    with zipfile.ZipFile(io.BytesIO(session_package(records.SESSION).data)) as made:
        assert made.comment == b""
        for entry in made.infolist():
            assert (entry.date_time, entry.create_system, entry.external_attr >> 16, entry.compress_type) == (
                (1980, 1, 1, 0, 0, 0), 3, 0o644, zipfile.ZIP_DEFLATED)
            assert entry.comment == entry.extra == b""


@pytest.mark.parametrize("kind", ["session", "snapshot"])
def test_every_scan_comes_back_through_the_import(kind):
    """What the history import reads of a file is what it reads of the stored
    scan, but for the four fields a package changes."""
    folder = records.session() if kind == "session" else records.snapshot()
    read = of_session() if kind == "session" else of_snapshot(folder)
    stored = [read_record(json.loads(p.read_bytes())).result for p in sorted(folder.glob("scan_*.json"))]
    zero = min(n.last_seen_boottime_s for s in stored for n in s.networks if n.last_seen_boottime_s is not None)
    assert len(stored) == len(read["scans"]) > 5
    for was, carried in zip(stored, read["scans"].values(), strict=True):
        assert fits_import(carried)
        now = read_record(carried).result
        assert (now.interface, now.source) == (None, "iw")
        now.interface, now.source = was.interface, was.source
        for one, other in zip(was.networks, now.networks, strict=True):
            if one.last_seen_boottime_s is not None:
                assert other.last_seen_boottime_s == round(one.last_seen_boottime_s - zero, 6)
                other.last_seen_boottime_s = one.last_seen_boottime_s
        assert now == was


def test_the_first_hearing_is_zero_and_one_zero_serves_every_scan():
    records.session()
    heard = [n["last_seen_boottime_s"] for s in of_session()["scans"].values() for n in s["networks"]
             if "last_seen_boottime_s" in n]
    assert min(heard) == 0 and max(heard) < records.UP / 10
    assert heard[3] - heard[0] == pytest.approx(300)


# --- what never is -----------------------------------------------------------

MARK = "MARKED-VALUE"
#: What a package carries of the two records' own files, by the key it is stored under.
CARRIED = {
    "session": {"started_at", "ended_at", "interval_minutes", "scan_count", "planned_max", "status", "skipped_turns",
                "schema_version", "formats"},
    "snapshot": {"started_at", "ended_at", "status", "warmup_scans", "scan_count", "area_name", "source_platform",
                 "schema_version", "formats"},
}


def _mark_scan(data: dict) -> None:
    data.update(interface=f"{MARK}-card", source=f"iw:{MARK}-detail", later_field=f"{MARK}-later",
                hostname=f"{MARK}-host")
    for network in data["networks"]:
        network.update(rx_bytes=f"{MARK}-rx", tx_bytes=f"{MARK}-tx", later_field=[f"{MARK}-list"],
                       element_ids=[f"{MARK}-ids"], country=f"{MARK}-country",
                       not_applicable_fields=[*network.get("not_applicable_fields", []), f"{MARK}-name"])
        if network.get("generation_basis"):
            network["generation_basis"]["later"] = f"{MARK}-basis"


def _marked(path: Path, carried: set) -> None:
    """Every field a package does not carry gets a marked value, of the kind
    its field takes; two that no version stores yet are added."""
    data = json.loads(path.read_text(encoding="utf-8"))
    connection = {"connected": True, "bssid": MARK, "ssid": MARK, "band": MARK, "channel": 1}
    shaped = {"retries": [{"scan_index": 1, "attempts": 2, "delay_s": 1.0, "at_utc": f"{MARK}-retry"}],
              "connection_start": connection, "connection_end": connection, "origin": {"kind": f"{MARK}-origin"},
              "planned_scans": 987654321}
    for key in data.keys() - carried:
        data[key] = shaped.get(key, f"{MARK}-{key}")
    data.update(user=f"{MARK}-user", rx_bytes=f"{MARK}-rx")
    for turn in data.get("skipped_turns", []):
        turn.update(reason=f"{MARK}-reason", exit_code=987654321, later=f"{MARK}-turn")
    path.write_text(json.dumps(data), encoding="utf-8")


def _nothing_marked(raw: bytes, *more: str) -> None:
    texts = [raw, *unpack(raw).values()]
    assert len(texts) > 5
    for text in texts:
        for word in (MARK, "987654321", records.CARD, *more):
            assert word.encode() not in text


def test_no_other_field_of_a_session_leaves():
    folder = records.session()
    _marked(folder / SESSION_META_NAME, CARRIED["session"])
    for path in folder.glob("scan_*.json"):
        change_scan(path, _mark_scan)
    raw = session_package(records.SESSION).data
    _nothing_marked(raw, records.SESSION, str(scans_root()))
    check(raw, writer=True)


def test_no_other_field_of_a_snapshot_leaves():
    folder = records.snapshot("Quiet House", "Long Corridor")
    site_id, area_id, snapshot_id = records.ids(folder)
    _marked(folder / snapshots.SNAPSHOT_META_NAME, CARRIED["snapshot"])
    change(folder.parents[3] / snapshots.SITE_META_NAME, description=f"{MARK}-site", created_at=f"{MARK}-made")
    change(folder.parents[1] / snapshots.AREA_META_NAME, description=f"{MARK}-area", area_name=f"{MARK}-renamed")
    for path in folder.glob("scan_*.json"):
        change_scan(path, _mark_scan)
    raw = snapshot_package(site_id, area_id, snapshot_id).data
    _nothing_marked(raw, site_id, area_id, snapshot_id)
    assert check(raw, writer=True)["manifest"]["meta"]["area"]["name"] == "Long Corridor"


def test_the_marks_would_be_found(monkeypatch):
    """The two tests above look for something that can be there."""
    folder = records.session()
    for path in folder.glob("scan_*.json"):
        change_scan(path, _mark_scan)
    monkeypatch.setitem(package.FIELDS, "scan", (*FIELDS["scan"], "interface"))
    with pytest.raises(AssertionError):
        _nothing_marked(session_package(records.SESSION).data)


def test_a_source_that_is_no_kind_of_scanner_is_not_known():
    folder = records.session()
    change_scan(folder / "scan_01.json", lambda data: data.update(source=records.CARD))
    read = of_session()
    assert [scan["source"] for scan in read["scans"].values()][:2] == [None, "iw"]
    assert "last_heard_basis" not in read["manifest"]["meta"]


def test_every_object_of_a_package_is_in_the_table():
    records.session()
    read = of_session()
    manifest, meta = read["manifest"], read["manifest"]["meta"]
    pairs = [("session", manifest), ("session meta", meta), *(("file", f) for f in manifest["files"]),
             *(("skipped turn", s) for s in meta["skipped_turns"]), *(("scan", s) for s in read["scans"].values()),
             *(("network", n) for s in read["scans"].values() for n in s["networks"])]
    for kind, held in pairs:
        assert held.keys() <= set(FIELDS[kind]), kind
    never = {"interface", "rx_bytes", "tx_bytes", "device_label", "reason", "session_id", "snapshot_id"}
    assert not never & {name for names in FIELDS.values() for name in names}


# --- records that are old, incomplete or damaged -----------------------------


def test_a_turn_without_a_code_is_unknown_whatever_else_it_says():
    records.session(skipped_turns=[SkippedTurn(4, records.at(900), "The scan failed: scan_failed", 4)])
    assert of_session()["manifest"]["meta"]["skipped_turns"][0]["code"] == "unknown"


def test_scans_that_cannot_be_read_are_named_and_counted():
    folder = records.session()
    (folder / "scan_01.json").unlink()
    (folder / "scan_02.json").write_bytes(b"{")
    change(folder / "scan_03.json", schema_version=99)
    change(folder / "scan_04.json", scanned_at="yesterday")
    read = of_session()
    meta = read["manifest"]["meta"]
    assert meta["unread_scans"] == [
        {"scan": 1, "code": "record_missing"}, {"scan": 2, "code": "record_invalid"},
        {"scan": 3, "code": "record_schema"}, {"scan": 4, "code": "record_invalid"}]
    assert meta["recorded_scans"] == 6
    assert [name[:7] for name in read["scans"]] == ["scan-05", "scan-06"]


def test_a_session_without_a_scan_gives_no_package():
    folder = records.session()
    for path in folder.glob("scan_*.json"):
        path.unlink()
    assert refused(lambda: session_package(records.SESSION)) == "no_readable_scan"
    records.session("empty", recorded=0, skipped_turns=[], status="stopped")
    assert refused(lambda: session_package("empty")) == "no_readable_scan"


@pytest.mark.parametrize("damage, code", [
    (lambda path: path.unlink(), "file_missing"),
    (lambda path: path.write_bytes(b"\xff{"), "file_not_json"),
    (lambda path: change(path, schema_version=99), "schema_unsupported"),
    (lambda path: change(path, networks=7), "record_invalid"),
    (lambda path: change(path, scanned_at="2026-01-10T09:00:00"), "record_invalid"),
    (lambda path: change(path, scanned_at="2026-01-10T09:00:00." + "0" * 40 + "+00:00"), "record_invalid")],
    ids=["missing", "not-json", "other-version", "no-scan", "time-without-offset", "time-too-long"])
def test_a_snapshot_short_of_one_scan_gives_no_package(damage, code):
    folder = records.snapshot(measured=2)
    damage(folder / "scan_01.json")
    assert refused(lambda: snapshot_package(*records.ids(folder))) == code


def test_a_text_beyond_its_bound_is_not_known():
    folder = records.session()
    change_scan(folder / "scan_01.json", lambda data: data["networks"][0].update(vendor="V" * 257, ssid="s" * 300))
    network = next(iter(of_session()["scans"].values()))["networks"][0]
    assert (network["vendor"], network["vendor_basis"], network["ssid"]) == (None, "unknown", None)
    assert network["channel"] == 36


@pytest.mark.parametrize("field, value", [
    ("started_at", "soon"), ("started_at", "2026-01-10T09:00:00"), ("ended_at", None), ("status", "done"),
    ("interval_minutes", 0), ("interval_minutes", float("nan")), ("interval_minutes", 1e9), ("planned_max", 3),
    ("scan_count", -1), ("scan_count", True),
    ("skipped_turns", [{"turn": 0, "at_utc": "2026-01-10T09:15:00+00:00", "reason": "x"}]),
    ("skipped_turns", [{"turn": 9, "at_utc": "2026-01-10T09:15:00+00:00", "reason": "x"}]),
    ("skipped_turns", [{"turn": 2, "at_utc": "then", "reason": "x"}])])
def test_a_session_that_says_something_impossible_gives_no_package(field, value):
    folder = records.session()
    change(folder / SESSION_META_NAME, **{field: value})
    assert refused(lambda: session_package(records.SESSION)) == "record_invalid"


@pytest.mark.parametrize("field, value, code", [
    ("ended_at", None, "record_invalid"), ("source_platform", "plan9", "record_invalid"),
    ("warmup_scans", -1, "record_invalid"), ("area_name", "", "record_invalid"),
    ("area_name", "A" * 257, "record_invalid"), ("status", "aborted", "interrupted"),
    ("status", "running", "interrupted"), ("status", "?", "record_invalid"), ("formats", ["csv"], "no_json"),
    ("scan_count", "many", "record_invalid")])
def test_a_snapshot_that_is_not_whole_gives_no_package(field, value, code):
    folder = records.snapshot(measured=2)
    change(folder / snapshots.SNAPSHOT_META_NAME, **{field: value})
    assert refused(lambda: snapshot_package(*records.ids(folder))) == code


def test_a_site_that_cannot_be_read_gives_no_name_and_no_package():
    folder = records.snapshot(measured=2)
    (folder.parents[3] / snapshots.SITE_META_NAME).write_text("{", encoding="utf-8")
    assert refused(lambda: snapshot_package(*records.ids(folder))) == "record_not_json"


def test_a_record_that_is_still_written_gives_no_package():
    records.session(status="running", ended_at=None)
    assert refused(lambda: session_package(records.SESSION, live_session_id=records.SESSION)) == "record_running"
    folder = records.snapshot(measured=2, status="running", ended_at=None)
    assert refused(lambda: snapshot_package(*records.ids(folder), live=True)) == "record_running"


def test_a_session_whose_program_ended_says_so():
    records.session(status="running", ended_at=None)
    meta = of_session()["manifest"]["meta"]
    assert (meta["state"], meta["ended_at"], meta["end_code"]) == ("interrupted", None, None)


LAST = [SkippedTurn(7, records.at(1800), "x", 3, "scan_failed")]


@pytest.mark.parametrize("reason, skipped, code", [
    ("disk_full", [], "disk_full"), ("internal_error", LAST, "internal_error"),
    ("A sentence.", LAST, "scan_failed"),
    ("A sentence.", [SkippedTurn(7, records.at(1800), "x", 3)], "unknown"),
    ("A sentence.", [SkippedTurn(3, records.at(600), "x", 3, "scan_failed")], "unknown"),
    ("turn_error", LAST, "unknown"), (None, LAST, "unknown"), ("A sentence.", [], "unknown")])
def test_why_a_session_was_aborted(reason, skipped, code):
    records.session(status="aborted", abort_reason=reason, skipped_turns=skipped)
    assert of_session()["manifest"]["meta"]["end_code"] == code


def test_the_codes_of_an_end_are_the_runners_own():
    assert set(package.END_CODES) == set(RUN_ERROR_CODES) - {"run_error_legacy"}


@pytest.mark.parametrize("name", ["", ".", "..", "../scans", "a/b", "/etc", "manual", "imported", "nothing-there"])
def test_an_id_that_names_no_record(name):
    records.session()
    folder = records.snapshot(measured=2)
    (scans_root() / "manual").mkdir()
    (scans_root() / "imported").mkdir()
    with pytest.raises(ScanNotFound):
        session_package(name)
    with pytest.raises(ScanNotFound):
        snapshot_package(*records.ids(folder)[:2], name)


# --- the limits --------------------------------------------------------------


def _networks(count: int, start: int = 0) -> list[dict]:
    return [{"bssid": records.address(start + n), "ssid": None, "hidden": True} for n in range(count)]


def test_the_most_a_scan_may_hold():
    folder = records.session()
    change(folder / "scan_01.json", networks=_networks(5000))
    assert len(next(iter(of_session()["scans"].values()))["networks"]) == 5000
    change(folder / "scan_01.json", networks=_networks(5001))
    assert refused(lambda: session_package(records.SESSION)) == "package_too_large"


def test_a_count_no_package_can_hold_is_refused_before_a_file_is_opened(monkeypatch):
    folder = records.session(planned_max=100_000)
    monkeypatch.setattr(package, "load_session", lambda *a: pytest.fail("opened"))
    for count in (400, 10**15):
        change(folder / SESSION_META_NAME, scan_count=count)
        assert refused(lambda: session_package(records.SESSION)) == "package_too_large"


@pytest.mark.parametrize("limit, value", [
    ("MAX_FILES", 6), ("MAX_FILE_BYTES", 900), ("MAX_TOTAL_BYTES", 9000), ("MAX_RECORDS", 23),
    ("MAX_PACKAGE_BYTES", 2000)])
def test_beyond_a_limit_there_is_no_package(monkeypatch, limit, value):
    records.session()
    assert len(of_session()["scans"]) == 6
    monkeypatch.setattr(package, limit, value)
    assert refused(lambda: session_package(records.SESSION)) == "package_too_large"


def test_the_limits_are_those_of_the_format():
    assert (package.MAX_PACKAGE_BYTES, package.MAX_FILES, package.MAX_RECORDS, package.IMPORT_MAX_NETWORKS) == (
        20 * 1024 * 1024, 400, 50_000, 5000)


# --- the checker itself ------------------------------------------------------


def _again(raw: bytes, edit) -> bytes:
    """The package with one thing changed: edit(files) works on {name: bytes}."""
    files = unpack(raw)
    edit(files)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as made:
        for name, data in files.items():
            made.writestr(name, data)
    return out.getvalue()


def _manifest(**values):
    def edit(files):
        files["manifest.json"] = json.dumps({**json.loads(files["manifest.json"]), **values}).encode()
    return edit


@pytest.mark.parametrize("edit, step", [
    (lambda f: f.update({"extra.json": b"{}"}), 9), (lambda f: f.pop(list(f)[2]), 9),
    (lambda f: f.update({"../x.json": b"{}"}), 4), (lambda f: f.update({"MANIFEST.json": b"{}"}), 4),
    (lambda f: f.update({list(f)[1]: b"{}"}), 10), (lambda f: f.update({"manifest.json": b"["}), 6),
    (lambda f: f.update({list(f)[1]: b"PK\3\4"}), 5), (lambda f: f.update({list(f)[1]: b" " * (8 * 1024**2 + 1)}), 5),
    (_manifest(bundle_version=2), 7), (_manifest(kind="other"), 7), (_manifest(meta={}), 8), (_manifest(files=None), 9)])
def test_the_checker_refuses(edit, step):
    records.session()
    raw = session_package(records.SESSION).data
    check(_again(raw, lambda files: None))
    with pytest.raises(Bad) as caught:
        check(_again(raw, edit))
    assert caught.value.step == step


def test_the_checker_shares_nothing_with_the_writer():
    tree = ast.parse((Path(__file__).parent / "package_check.py").read_text(encoding="utf-8"))
    names = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    names += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    assert not [name for name in names if name.startswith("glimta")]


def test_a_hash_in_the_list_is_of_the_unpacked_file():
    records.session()
    raw = session_package(records.SESSION).data
    for entry in check(raw)["manifest"]["files"]:
        assert re.fullmatch("[0-9a-f]{64}", entry["sha256"])
        assert hashlib.sha256(unpack(raw)[entry["name"]]).hexdigest() == entry["sha256"]
