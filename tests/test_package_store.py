"""Records imported from packages, on disk: what is written and what is not,
the same package twice, a crash or a full disk in the middle, a restart, and
who may read them - History, and nothing that measures or sends."""

from __future__ import annotations

import errno
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import package_records as records
from child_procs import end
from glimta.core import inplace, package_store, securefile
from glimta.core.package_items import opened
from glimta.core.package_reader import read_package
from glimta.core.package_store import PACKAGE_META_NAME, PackageStore
from glimta.core.recording import scans_root
from glimta.core.scan_schema import read_record
from glimta.core.scanner.mock import MockScanner
from glimta.i18n import t
from glimta.web.app import _has_records, create_app
from test_hedy_attach import _no_proxy_from_the_environment, api, hedy_calls, licence_server, post, server  # noqa: F401
from test_package_open_api import record, scan, view
from test_package_open_page import masked, tree
from test_package_reader import (  # noqa: F401 - fixtures
    both, collection, packed, remade, scans_of, session, single, snapshot, unzip)

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as client:
        yield client


@pytest.fixture
def elsewhere(monkeypatch, tmp_path, both):
    """The package's own records are on another computer: this one is empty."""
    monkeypatch.setenv("GLIMTA_RECORDS_DIR" if sys.platform == "win32" else "XDG_DATA_HOME", str(tmp_path / "here"))
    return both


def store(client, raw: bytes) -> dict:
    answer = client.post("/api/history/import", content=raw)
    assert answer.status_code == 200, answer.json()
    return answer.json()


def folders() -> list[str]:
    directory = scans_root() / "imported"
    return sorted(entry.name for entry in directory.iterdir()) if directory.is_dir() else []


def items(raw: bytes):
    return opened(read_package(raw)).items


# --- what is stored ---------------------------------------------------------------


def test_each_record_of_a_package_is_stored_on_its_own_and_read_after_a_restart(client, elsewhere, session, snapshot):
    answer = store(client, elsewhere)
    refs = [one["ref"] for one in answer["package"]["records"]]
    assert answer["ref"] == refs[0] and [one["new"] for one in answer["package"]["records"]] == [True, True]
    assert answer["package"]["notes"] == [] and len(set(refs)) == 2
    assert sorted(ref.partition(":")[2] for ref in refs) == folders()
    seen = view(client, elsewhere).json()["ref"]
    with TestClient(create_app(MockScanner())) as again:
        listed = again.get("/api/history").json()
        assert (listed["sessions"], listed["manual"], listed["imported"]) == ([], [], [])
        assert {one["ref"] for one in listed["packages"]} == set(refs)
        for place, (ref, raw) in enumerate(zip(refs, (session, snapshot), strict=True)):
            kept, looked = record(again, ref), record(client, f"{seen}/{place}")
            assert {**kept["item"], "ref": ""} == {**looked["item"], "ref": ""}
            got = [scan(again, f"{ref}/{line['number']}").json()["scan"] for line in kept["item"]["scans"]]
            wanted = [read_record(held).result.to_dict() for held in scans_of(raw)]
            assert [held["networks"] for held in got] == json.loads(json.dumps([held["networks"] for held in wanted]))


def test_the_files_hold_what_the_layout_says_and_nothing_else(client, elsewhere):
    def edit(manifest, scans):
        manifest["items"][0]["meta"]["later"] = "UNKNOWN-KEY"
        manifest["items"][1]["meta"]["site"].update(id="../../../PATH", name="../../PLACE")
        list(scans.values())[0]["later"] = "UNKNOWN-KEY"
    before = set(tree())
    store(client, remade(elsewhere, edit))
    new = set(tree()) - before
    assert all(Path(name).parts[:2] in (("scans",), ("scans", "imported")) for name in new)
    root = scans_root() / "imported"
    names = {path.name for path in root.rglob("*") if path.is_file()}
    assert names == {PACKAGE_META_NAME, *(f"scan-{number:03d}.json" for number in range(7))}
    held = "".join(path.read_text(encoding="utf-8") for path in root.rglob("*") if path.is_file())
    assert "../../PLACE" in held and "UNKNOWN-KEY" not in held and "PATH" not in held and "producer" not in held
    meta = json.loads(next(root.glob("*/" + PACKAGE_META_NAME)).read_text(encoding="utf-8"))
    assert set(meta) == {"schema_version", "record_id", "imported_at", "digest", "item"}
    assert meta["schema_version"] == 1 and meta["imported_at"].endswith("+00:00")
    assert "PLACE" not in json.dumps(
        client.get("/api/sites").json())


def test_only_this_user_may_read_them(client, elsewhere):
    if sys.platform == "win32":
        return  # no mode bits there; glimta/core/securefile.py says what holds instead
    old = os.umask(0)
    try:
        store(client, elsewhere)
    finally:
        os.umask(old)
    root = scans_root() / "imported"
    modes = {path.is_dir(): stat.S_IMODE(path.stat().st_mode) for path in [root, *root.rglob("*")]}
    assert modes == {True: 0o700, False: 0o600}


# --- the same one again -------------------------------------------------------------


def test_the_same_record_is_not_written_twice_however_it_comes(client, monkeypatch, tmp_path, session, snapshot):
    monkeypatch.setenv("GLIMTA_RECORDS_DIR" if sys.platform == "win32" else "XDG_DATA_HOME", str(tmp_path / "here"))
    first = store(client, snapshot)["package"]["records"]
    before = tree()
    again = packed(dict(reversed(unzip(snapshot).items())), method=0)
    assert again != snapshot
    for raw in (snapshot, again, single(snapshot), single(snapshot, producer={"name": "another"})):
        assert store(client, raw)["package"]["records"] == [{"ref": first[0]["ref"], "new": False}]
    assert tree() == before
    # In a collection, beside one that is new; and twice in one package.
    stored = store(client, collection(session, snapshot, session))["package"]["records"]
    assert [one["new"] for one in stored] == [True, False, False]
    assert stored[0]["ref"] == stored[2]["ref"] and stored[1]["ref"] == first[0]["ref"]
    # A record that says something else is another one.
    other = remade(snapshot, lambda manifest, _scans: manifest["meta"]["area"].update(name="Other"))
    assert store(client, other)["package"]["records"][0]["new"] is True
    assert len(folders()) == 3


def test_a_record_that_lost_a_scan_is_not_the_one_there_is(client, elsewhere):
    first = store(client, elsewhere)["package"]["records"]
    (scans_root() / "imported" / first[0]["ref"].partition(":")[2] / "scan-002.json").unlink()
    second = store(client, elsewhere)["package"]["records"]
    assert [one["new"] for one in second] == [True, False]
    assert scan(client, first[0]["ref"] + "/2").status_code == 404
    assert scan(client, second[0]["ref"] + "/2").status_code == 200


def test_two_at_once_write_one(elsewhere):
    held, got = items(elsewhere), []
    threads = [threading.Thread(target=lambda: got.append(PackageStore().store(held))) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert len(got) == 6 and len({tuple(ref for ref, _new in one) for one in got}) == 1
    assert sum(new for one in got for _ref, new in one) == 2 and len(folders()) == 2


# --- what is not stored -------------------------------------------------------------


def test_a_masked_package_is_looked_at_and_not_stored(client, snapshot):
    lie = remade(snapshot, lambda manifest, _scans: manifest.update(masked=True))
    before = tree()
    for raw, key in ((remade(snapshot, masked), "web.package_masked"), (lie, "web.package_open_damaged")):
        answer = client.post("/api/history/import", content=raw)
        assert (answer.status_code, answer.json()) == (
            400, {"error": t(key), "reason": None, "code": "package_masked"})
        assert view(client, raw).status_code == 200
    assert tree() == before


def test_what_cannot_be_read_is_left_out_and_said(client, elsewhere):
    def edit(manifest, _scans):
        manifest["items"][0]["kind"] = "later"
    answer = store(client, remade(elsewhere, edit))["package"]
    assert answer["notes"] == [t("web.package_records_left_out", count=1, total=2), t("web.package_open_kind")]
    assert len(answer["records"]) == len(folders()) == 1


@pytest.mark.parametrize("fails_at", [1, 3, 9, 12])
def test_a_full_disk_leaves_nothing_behind(client, elsewhere, monkeypatch, fails_at):
    real, count = securefile.create, []

    def create(path, data, **how):
        count.append(path)
        if len(count) == fails_at:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path, data, **how)
    monkeypatch.setattr(securefile, "create", create)
    answer = client.post("/api/history/import", content=elsewhere)
    assert (answer.status_code, answer.json()["code"]) == (503, "disk_full")
    assert folders() == []


# --- how much is stored --------------------------------------------------------------


def size_of(name: str) -> int:
    return sum(path.stat().st_size for path in (scans_root() / "imported" / name).iterdir())


def refused_for_room(client, raw: bytes) -> None:
    before = tree()
    answer = client.post("/api/history/import", content=raw)
    assert (answer.status_code, answer.json()) == (
        409, {"error": t("web.package_store_full"), "reason": None, "code": "package_store_full"})
    assert tree() == before


def test_the_bounds_are_the_decided_ones():
    assert (package_store.MAX_RECORDS, package_store.MAX_BYTES) == (500, 2 * 1024 ** 3)


def test_the_number_of_records_is_bounded(client, elsewhere, session, snapshot, monkeypatch):
    monkeypatch.setattr(package_store, "MAX_RECORDS", 1)
    refused_for_room(client, elsewhere)  # two: all of a package or nothing of it
    first = store(client, snapshot)["package"]["records"]  # the last one there is room for
    refused_for_room(client, session)
    refused_for_room(client, elsewhere)
    # The one that is there opens, and a file is looked at as before.
    assert store(client, snapshot)["package"]["records"] == [{**first[0], "new": False}]
    assert view(client, session).status_code == 200
    monkeypatch.setattr(package_store, "MAX_RECORDS", 2)
    assert [one["new"] for one in store(client, elsewhere)["package"]["records"]] == [True, False]
    # More than the bound, from before there was one: they stay, and open.
    monkeypatch.setattr(package_store, "MAX_RECORDS", 1)
    assert [one["new"] for one in store(client, elsewhere)["package"]["records"]] == [False, False]
    assert len(client.get("/api/history").json()["packages"]) == 2


def test_the_bytes_of_the_records_are_bounded(client, elsewhere, session, snapshot, monkeypatch):
    store(client, elsewhere)
    both_sizes = sum(size_of(name) for name in folders())
    for name in folders():
        shutil.rmtree(scans_root() / "imported" / name)
    monkeypatch.setattr(package_store, "MAX_BYTES", both_sizes - 1)
    refused_for_room(client, elsewhere)
    store(client, session)
    refused_for_room(client, snapshot)
    monkeypatch.setattr(package_store, "MAX_BYTES", both_sizes)
    store(client, snapshot)
    assert sum(size_of(name) for name in folders()) == both_sizes
    assert [one["new"] for one in store(client, elsewhere)["package"]["records"]] == [False, False]


def test_the_total_is_what_is_on_the_disk(client, elsewhere, session, snapshot, monkeypatch):
    """After a removal by hand, of a record or of a file in one; a folder a
    crash left and anything else in the place is no record; one that cannot
    be read is."""
    refs = [one["ref"].partition(":")[2] for one in store(client, elsewhere)["package"]["records"]]
    imported = scans_root() / "imported"
    held = PackageStore()._held
    assert held() == (2, size_of(refs[0]) + size_of(refs[1]))
    time.sleep(0.1)  # the clock a folder's time is taken from moves in steps
    (imported / refs[0] / "scan-002.json").unlink()
    (imported / refs[1] / PACKAGE_META_NAME).unlink()
    assert held() == (2, size_of(refs[0]) + size_of(refs[1]))
    (imported / (refs[0][:-1] + ("0" if refs[0][-1] != "0" else "1") + ".tmp")).mkdir()
    (imported / "another").mkdir()
    (imported / "scan.json").write_text("{}", encoding="utf-8")
    assert held() == (2, size_of(refs[0]) + size_of(refs[1]))
    shutil.rmtree(imported / refs[0])
    assert held() == (1, size_of(refs[1]))
    monkeypatch.setattr(package_store, "MAX_RECORDS", 2)
    assert store(client, session)["package"]["records"][0]["new"] is True
    refused_for_room(client, snapshot)


def test_a_folder_is_measured_once_and_a_page_asks_for_no_total(client, elsewhere, session, snapshot, monkeypatch):
    refs = [one["ref"].partition(":")[2] for one in store(client, elsewhere)["package"]["records"]]
    PackageStore()._held()
    looked, real = [], Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda self: looked.append(self.name) or real(self))
    PackageStore()._held()
    assert "imported" in looked and not set(refs) & set(looked)
    monkeypatch.setattr(PackageStore, "_held", lambda self: pytest.fail("a total was asked for"))
    assert client.get("/api/history").status_code == 200
    assert record(client, f"package:{refs[0]}")["item"]["kind"] == "session"
    assert view(client, snapshot).status_code == 200


# --- a crash in the middle ----------------------------------------------------------

_CHILD = """
import sys, time
from pathlib import Path
from glimta.core import inplace, package_store, securefile
from glimta.core.package_items import opened
from glimta.core.package_reader import read_package
stop, count = int(sys.argv[2]), 0
def held(): print("here", flush=True); time.sleep(600)
real, put = securefile.create, inplace.put_in_place
def create(path, data, **how):
    global count
    count += 1
    if count == stop: held()
    real(path, data, **how)
def put_in_place(tmp, target):
    if stop == 0: held()
    put(tmp, target)
securefile.create, inplace.put_in_place = create, put_in_place
package_store.PackageStore().store(opened(read_package(Path(sys.argv[1]).read_bytes())).items)
print("done", flush=True)
"""


@pytest.mark.parametrize("stop, whole", [(2, 0), (7, 0), (0, 0), (9, 1)])
def test_a_process_killed_while_it_stores_leaves_no_half_record(client, elsewhere, tmp_path, stop, whole):
    """Killed between two files, before the last file, before the folder has
    its name, and in the second record of two."""
    raw = tmp_path / "raw.zip"
    raw.write_bytes(elsewhere)
    child = subprocess.Popen([sys.executable, "-c", _CHILD, str(raw), str(stop)], stdout=subprocess.PIPE, text=True,
                             cwd=ROOT)
    try:
        assert child.stdout.readline().strip() == "here"
        child.kill()
        child.wait(30)
    finally:
        end(child)
        child.stdout.close()
    left = [name for name in folders() if name.endswith(".tmp")]
    assert len(left) == 1 and len(folders()) == whole + 1
    listed = client.get("/api/history").json()["packages"]
    assert [one["broken"] for one in listed] == [False] * whole
    # Again: what is whole stays, the rest is written, and the half is not in the way.
    stored = store(client, elsewhere)["package"]["records"]
    assert [one["new"] for one in stored] == [not whole, True]
    assert left[0] in folders()  # it might be another process's, and is no hour old
    os.utime(scans_root() / "imported" / left[0], (time.time() - 4000,) * 2)
    store(client, elsewhere)
    assert len(folders()) == 2 and left[0] not in folders()


def test_a_folder_that_is_no_whole_record_is_named_and_not_opened(client, elsewhere):
    stored = [one["ref"] for one in store(client, elsewhere)["package"]["records"]]
    first, second = (scans_root() / "imported" / ref.partition(":")[2] for ref in stored)
    meta = json.loads((second / PACKAGE_META_NAME).read_text(encoding="utf-8"))

    def listed():
        return {one["ref"]: one.get("code") for one in client.get("/api/history").json()["packages"]}

    def said(change) -> str:
        (second / PACKAGE_META_NAME).write_text(json.dumps(change), encoding="utf-8")
        code = listed()[stored[1]]
        answer = client.get("/api/history/record", params={"ref": stored[1]})
        assert (answer.status_code, answer.json()["code"]) == (400, code)
        return code
    item = meta["item"]
    assert said({**meta, "schema_version": 3}) == "record_schema"
    assert said({**meta, "schema_version": 2}) == "record_invalid"  # a walk-test's
    assert said({**meta, "record_id": first.name}) == "record_invalid"
    assert said({**meta, "item": {**item, "kind": "walktest"}}) == "record_invalid"
    assert said({**meta, "item": {**item, "scans": [{"number": "x", "scanned_at": 1, "network_count": []}]}}) == \
        "record_invalid"
    assert said({**meta, "item": {**item, "started_at": None}}) == "record_invalid"
    assert said({**meta, "item": None}) == "record_missing_field"
    assert said({**meta, "item": {**item, "scans": [[]]}}) in ("record_missing_field", "record_invalid")
    (second / PACKAGE_META_NAME).unlink()
    assert listed() == {stored[0]: None, stored[1]: "record_missing"}


# --- removing one -------------------------------------------------------------------


def remove(client, ref: str, **headers):
    return client.delete("/api/history/record", params={"ref": ref}, headers=headers)


def listed_refs(client) -> set[str]:
    return {one["ref"] for one in client.get("/api/history").json()["packages"]}


def test_a_removed_record_is_gone_and_can_be_imported_again(client, elsewhere, monkeypatch):
    before = tree()
    session_ref, snapshot_ref = (one["ref"] for one in store(client, elsewhere)["package"]["records"])
    monkeypatch.setattr(package_store, "MAX_RECORDS", 2)
    others = {path: seen for path, seen in tree().items() if snapshot_ref.partition(":")[2] in path}
    answer = remove(client, session_ref)
    assert (answer.status_code, answer.json()) == (200, {"deleted": session_ref})
    assert listed_refs(client) == {snapshot_ref} and folders() == [snapshot_ref.partition(":")[2]]
    assert {path: seen for path, seen in tree().items() if snapshot_ref.partition(":")[2] in path} == others
    # Opened in another tab: its next scan, the record itself, and a second removal.
    for answer in (scan(client, f"{session_ref}/1"), remove(client, session_ref),
                   client.get("/api/history/record", params={"ref": session_ref})):
        assert (answer.status_code, answer.json()["error"]) == (404, t("api.history_not_found"))
    # There is room again, for the same one too, under a new id.
    again = store(client, elsewhere)["package"]["records"]
    assert [one["new"] for one in again] == [True, False] and again[0]["ref"] != session_ref
    for one in again:
        assert remove(client, one["ref"]).status_code == 200
    assert folders() == [] and {path for path in tree()} - set(before) <= {"scans", str(Path("scans") / "imported")}


def test_only_a_record_of_a_package_can_be_removed(client, elsewhere, session):
    """No other record, no place above or beside it, however it is spelled."""
    ref = store(client, elsewhere)["ref"]
    name = ref.partition(":")[2]
    imported = scans_root() / "imported"
    plain = json.dumps(records.scan(0, 1).to_record()).encode()
    single_ref = store(client, plain)["ref"]
    looked = view(client, elsewhere).json()["ref"]
    records.session()
    (imported / f"{name}.tmp").mkdir()
    before = tree()
    for wrong in (single_ref, f"local:{records.SESSION}", f"local:{records.SESSION}/1", "manual:a.json", f"imported:{name}",
                  f"local:imported/{name}", looked, f"{looked}/0", "sites:default", "package:", "package", "", name,
                  f"Package:{name}", f" {ref}"):
        assert remove(client, wrong).status_code == 400, wrong
    for wrong in ("package:.", "package:..", "package:../imported", f"package:../{name}", f"package:./{name}",
                  f"package:{name}/", f"package:{name}/1", f"package:{name}/..", f"package:{name}.tmp", f"package:{name}.",
                  f"package:{name} ", f"package:{name}\n", f"package:{name}\0", f"package:{name}\\..", f"package:%2e%2e/{name}",
                  f"package:{name.replace('-', '%2d')}", f"package:{name.upper()}", f"package:{name[:-1]}", f"package:{name}0",
                  f"package:/{name}", f"package:{imported / name}", f"package:{records.SESSION}",
                  "package:package-" + "\u0661" * 16, "package:package-" + "0" * 16):
        assert remove(client, wrong).status_code == 404, wrong
    # Percent signs a client sends as they are: decoded once, before the check.
    assert client.delete(f"/api/history/record?ref=package%3A%2e%2e%2f{name}").status_code == 404
    assert client.delete(f"/api/history/record?ref=package%253A{name}").status_code == 400
    assert client.delete("/api/history/record").status_code == 422
    assert tree() == before
    # The name a removal gives the folder first has to be free: Windows renames onto no folder, an empty one either.
    (imported / f"{name}.tmp").rmdir()
    # Two in one request: the last is the one, and only that.
    assert client.delete(f"/api/history/record?ref={single_ref}&ref={ref}").status_code == 200
    assert (imported / single_ref.partition(":")[2]).is_file() and not (imported / name).exists()


def test_a_folder_that_is_not_as_the_store_wrote_it_is_refused(client, elsewhere):
    ref, other = (one["ref"] for one in store(client, elsewhere)["package"]["records"])
    folder, beside = (scans_root() / "imported" / one.partition(":")[2] for one in (ref, other))
    meta = (folder / PACKAGE_META_NAME).read_bytes()

    def refused(code: str) -> None:
        before = tree()
        answer = remove(client, ref)
        assert (answer.status_code, answer.json()["code"]) == (400, code)
        assert tree() == before
    (folder / "notes.txt").write_text("mine", encoding="utf-8")
    refused("record_invalid")
    (folder / "notes.txt").unlink()
    (folder / "scan-900.json").write_text("{}", encoding="utf-8")  # a scan's name, and none of this record's
    refused("record_invalid")
    (folder / "scan-900.json").unlink()
    (folder / "scan-001.json").rename(folder.parent / "kept")
    (folder / "scan-001.json").mkdir()
    refused("record_invalid")
    (folder / "scan-001.json").rmdir()
    (folder / PACKAGE_META_NAME).write_bytes((beside / PACKAGE_META_NAME).read_bytes())  # another record's id
    refused("record_invalid")
    (folder / PACKAGE_META_NAME).write_bytes(b"{")
    refused("record_not_json")
    (folder / PACKAGE_META_NAME).unlink()
    refused("record_missing")
    # One that lost a scan is still the store's own.
    (folder / PACKAGE_META_NAME).write_bytes(meta)
    assert remove(client, ref).status_code == 200
    assert listed_refs(client) == {other}


def test_nothing_behind_a_link_is_removed(client, elsewhere, tmp_path):
    if sys.platform == "win32":
        return  # making a link needs a right there that a test cannot count on
    ref, other = (one["ref"] for one in store(client, elsewhere)["package"]["records"])
    imported, name = scans_root() / "imported", ref.partition(":")[2]

    def refused() -> None:
        before = sorted((path, path.lstat().st_mtime_ns) for path in tmp_path.rglob("*"))
        assert remove(client, ref).status_code == 400
        assert sorted((path, path.lstat().st_mtime_ns) for path in tmp_path.rglob("*")) == before
    outside = tmp_path / "outside"
    # The record's folder, a file in it, and the place of all records.
    (imported / name).rename(outside)
    (imported / name).symlink_to(outside)
    refused()
    (imported / name).unlink()
    (imported / name).symlink_to(imported / other.partition(":")[2])
    refused()
    (imported / name).unlink()
    outside.rename(imported / name)
    (imported / name / "scan-001.json").rename(outside)
    (imported / name / "scan-001.json").symlink_to(outside)
    refused()
    (imported / name / "scan-001.json").unlink()
    outside.rename(imported / name / "scan-001.json")
    imported.rename(outside)
    imported.symlink_to(outside)
    refused()
    imported.unlink()
    outside.rename(imported)
    assert remove(client, ref).status_code == 200


def test_a_removal_the_disk_refuses_leaves_the_record_whole(client, elsewhere, monkeypatch):
    ref = store(client, elsewhere)["ref"]
    before = tree()

    def refuse(_tmp, _target):
        raise PermissionError(errno.EACCES, "Permission denied")
    with monkeypatch.context() as patched:
        patched.setattr(inplace, "put_in_place", refuse)
        answer = remove(client, ref)
    assert (answer.status_code, answer.json()["code"]) == (503, "write_denied")
    assert tree() == before and ref in listed_refs(client)

    # Refused after that: it is said, and it is no record any more.
    def busy(_path):
        raise PermissionError(errno.EACCES, "Permission denied")
    with monkeypatch.context() as patched:
        patched.setattr(inplace, "remove_tree", busy)
        assert remove(client, ref).status_code == 503
    left = scans_root() / "imported" / (ref.partition(":")[2] + ".tmp")
    assert ref not in listed_refs(client) and left.is_dir()
    os.utime(left, (time.time() - 4000,) * 2)
    assert remove(client, ref).status_code == 404 and not left.exists()  # the next one takes what was left


def test_two_removals_at_once_remove_one_record_once(client, elsewhere):
    ref, other = (one["ref"] for one in store(client, elsewhere)["package"]["records"])
    got = []
    threads = [threading.Thread(target=lambda: got.append(remove(client, ref).status_code)) for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert sorted(got) == [200, 404, 404, 404, 404] and listed_refs(client) == {other}


_REMOVING_CHILD = """
import os, sys, time
from glimta.core import inplace, package_store
from glimta.core.history_source import ScanRef
stop = sys.argv[2]
def held(): print("here", flush=True); time.sleep(600)
put = inplace.put_in_place
def put_in_place(tmp, target):
    if stop == "before": held()
    put(tmp, target)
def remove_tree(path):
    if stop == "half": os.unlink(os.path.join(path, package_store.PACKAGE_META_NAME))
    held()
inplace.put_in_place, inplace.remove_tree = put_in_place, remove_tree
package_store.PackageStore().remove(ScanRef.parse(sys.argv[1]))
"""


@pytest.mark.parametrize("stop", ["before", "renamed", "half"])
def test_a_process_killed_while_it_removes_leaves_a_whole_record_or_none(client, elsewhere, stop):
    ref, other = (one["ref"] for one in store(client, elsewhere)["package"]["records"])
    child = subprocess.Popen([sys.executable, "-c", _REMOVING_CHILD, ref, stop], stdout=subprocess.PIPE, text=True, cwd=ROOT)
    try:
        assert child.stdout.readline().strip() == "here"
        child.kill()
        child.wait(30)
    finally:
        end(child)
        child.stdout.close()
    assert not any(one["broken"] for one in client.get("/api/history").json()["packages"])
    if stop == "before":
        assert listed_refs(client) == {ref, other} and scan(client, f"{ref}/1").status_code == 200
        assert remove(client, ref).status_code == 200
        return
    assert listed_refs(client) == {other} and remove(client, ref).status_code == 404
    left = scans_root() / "imported" / (ref.partition(":")[2] + ".tmp")
    if left.exists():  # it was changed less than an hour ago
        os.utime(left, (time.time() - 4000,) * 2)
    assert [one["new"] for one in store(client, elsewhere)["package"]["records"]] == [True, False]
    assert not left.exists() and len(folders()) == 2


def test_only_this_page_on_this_computer_may_remove_one(elsewhere):
    """Another device on the network, another website, another name for this
    server: refused, and the record stays."""
    app = create_app(MockScanner())
    with TestClient(app) as client:
        ref = store(client, elsewhere)["ref"]
        with TestClient(app, client=("192.168.1.20", 50000)) as lan:
            answer = remove(lan, ref)
            assert (answer.status_code, answer.json()) == (403, {"error": t("api.local_only")})
        for headers in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}, {"Origin": "http://example.com"},
                        {"Origin": "null"}):
            answer = remove(client, ref, **headers)
            assert (answer.status_code, answer.json()) == (403, {"error": t("api.cross_site_refused")})
        assert remove(client, ref, Host="example.com").status_code in (400, 403, 421)
        assert ref in listed_refs(client)
        assert remove(client, ref, **{"Sec-Fetch-Site": "same-origin"}).status_code == 200


# --- who may read them ---------------------------------------------------------------


def test_no_ref_of_another_kind_reaches_one_and_no_ref_leaves_them(client, elsewhere, tmp_path):
    ref = store(client, elsewhere)["ref"]
    name = ref.partition(":")[2]
    for wrong in (f"local:imported/{name}/1", f"local:imported/{name}/001", f"imported:{name}", f"manual:{name}",
                  f"imported:{name}/scan-001.json", f"local:{name}/1", f"{ref}/99", ref, f"{ref}/", f"{ref}/01/2",
                  f"{ref}/../1", f"package:../{name}/1", "package:x/1", f"package:{name}.tmp/1", "package:/etc/1"):
        assert scan(client, wrong).status_code in (400, 404), wrong
    for wrong in (f"{ref}/1", "package:..", "package:imported", f"package:{name}.tmp"):
        assert client.get("/api/history/record", params={"ref": wrong}).status_code in (400, 404), wrong
    if sys.platform != "win32":
        outside = tmp_path / "outside"
        (scans_root() / "imported" / name).rename(outside)
        (scans_root() / "imported" / name).symlink_to(outside)
        assert scan(client, f"{ref}/1").status_code == 400
        assert client.get("/api/history").json()["packages"] != [] and ref not in json.dumps(
            client.get("/api/history").json()["packages"])


def test_nothing_that_measures_counts_one(client, elsewhere):
    sites, areas = client.get("/api/sites").json(), client.get("/api/snapshots/areas", params={"site_id": "default"})
    assert _has_records() is False
    store(client, elsewhere)
    assert _has_records() is False
    assert client.get("/api/sites").json() == sites
    assert client.get("/api/snapshots/areas", params={"site_id": "default"}).json() == areas.json()
    listed = client.get("/api/history").json()
    assert (listed["sessions"], listed["manual"], listed["imported"]) == ([], [], [])
    name = folders()[0]
    for session_id in (name, f"imported/{name}", "imported"):
        assert client.get("/api/history/package", params={"session_id": session_id}).status_code in (400, 404)


def test_the_ai_analysis_takes_no_record_of_a_package(server, api, elsewhere):  # noqa: F811
    """Not offered, and refused when asked for by name - stored or only
    looked at - before anything is sent."""
    stored = [one["ref"] for one in store(api, elsewhere)["package"]["records"]]
    looked = view(api, elsewhere).json()["ref"]
    offered = json.dumps([api.get("/api/hedy/attachables", params={"what": what}).json()
                          for what in ("", "session", "scan", "snapshot", "walktest")])
    assert "package-" not in offered and "upload" not in offered and "Sample" not in offered
    name = stored[0].partition(":")[2]
    asked = [{"kind": "scan", "ref": ref} for ref in (
        f"{stored[0]}/1", stored[0], f"{looked}/0/1", looked, f"local:imported/{name}/1", f"imported:{name}",
        f"imported:{name}/scan-001.json")]
    asked += [{"kind": "session", "ref": ref} for ref in (stored[0], f"local:{name}", f"local:imported/{name}", looked)]
    asked += [{"kind": "snapshot", "site_id": "default", "area_id": "imported", "snapshot_id": name}]
    for attach in asked:
        answer = post(api, "/api/hedy/turn", {"text": "x", "attach": attach})
        assert answer.status_code == 400, attach
        assert answer.json()["error"]["kind"].startswith("attach_"), attach
    assert hedy_calls(server) == []
