"""A walk-test imported from a package, on disk: its files, the same one twice,
a crash, the bounds and removing it - and that nothing which measures, compares,
counts or sends ever meets it."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import package_records as records
from child_procs import end
from glimta import i18n
from glimta.core import package_store
from glimta.core.package import walktest_package
from glimta.core.package_reader import read_package
from glimta.core.package_store import PACKAGE_META_NAME, PackageStore, PackageStoreFull
from glimta.core.recording import scans_root
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import sites_root
from glimta.web.app import _has_records, create_app
from test_hedy_attach import _no_proxy_from_the_environment, api, hedy_calls, licence_server, post, server  # noqa: F401
from test_package_open_api import record, scan, view
from test_package_open_page import LANGS, _REMOVING, _STEPS, clock, said, tree
from test_package_reader import collection, remade
from test_package_store import _CHILD, ROOT, folders, items, remove, store
from test_page_pins import render


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as client:
        yield client


@pytest.fixture
def raw(monkeypatch, tmp_path) -> bytes:
    """The package of a walk-test of another computer: this one is empty."""
    made = walktest_package(*records.walktest_ids(records.walktest(capture_mode="snapshot"))).data
    monkeypatch.setenv("GLIMTA_RECORDS_DIR" if sys.platform == "win32" else "XDG_DATA_HOME", str(tmp_path / "here"))
    return made


def imported() -> Path:
    return scans_root() / "imported"


def meta_of(name: str) -> dict:
    return json.loads((imported() / name / PACKAGE_META_NAME).read_text(encoding="utf-8"))


# --- what is stored ------------------------------------------------------------


def test_it_is_stored_and_read_after_a_restart_as_it_was_looked_at(client, raw):
    before = set(tree())
    answer = store(client, raw)
    ref, (name,) = answer["ref"], folders()
    assert answer["package"] == {"records": [{"ref": ref, "new": True}], "notes": []}
    new = {Path(path) for path in set(tree()) - before}
    assert new == {Path("scans"), Path("scans/imported"), Path("scans/imported") / name, *(
        Path("scans/imported") / name / file for file in (
            PACKAGE_META_NAME, "samples-001.json", "samples-002.json", *(f"scan-00{n}.json" for n in range(1, 7))))}
    looked = record(client, view(client, raw).json()["ref"])["item"]
    with TestClient(create_app(MockScanner())) as again:
        (line,) = again.get("/api/history").json()["packages"]
        assert (line["ref"], line["kind"], line["state"], line["site_name"], line["total"]) == (
            ref, "walktest", "completed", "Sample Site", 6)
        assert {**record(again, ref)["item"], "ref": ""} == {**looked, "ref": ""}
        assert [scan(again, f"{ref}/{n}").status_code for n in range(8)] == [404, *[200] * 6, 404]


def test_the_files_hold_what_the_layout_says_and_nothing_else(client, raw):
    def edit(manifest, files):
        manifest["meta"]["later"] = manifest["meta"]["areas"][0]["later"] = "UNKNOWN-KEY"
        manifest["meta"]["site"].update(id="../../../PATH", name="../../PLACE")
        manifest["meta"]["areas"][0]["area"].update(id="../../AREA")
        files["area1-samples.json"]["samples"][0]["later"] = files["area1-samples.json"]["later"] = "UNKNOWN-KEY"
    store(client, remade(raw, edit))
    (name,) = folders()
    meta = meta_of(name)
    assert set(meta) == {"schema_version", "record_id", "imported_at", "digest", "item"}
    assert meta["schema_version"] == 2 and meta["item"]["site_name"] == "../../PLACE"
    held = b"".join(path.read_bytes() for path in (imported() / name).iterdir())
    for word in (b"UNKNOWN-KEY", b"../PATH", b"AREA", b"area1-samples", records.CARD.encode()):
        assert word not in held, word


def test_the_meta_of_the_other_kinds_has_no_word_of_it(client, raw):
    from glimta.core.package import session_package
    records.session()
    store(client, session_package(records.SESSION).data)
    (name,) = folders()
    meta = meta_of(name)
    assert meta["schema_version"] == 1 and set(meta["item"]) == {
        "kind", "source_platform", "started_at", "ended_at", "last_heard_basis", "scans", "left_out", "site_name",
        "area_name", "warmup_scans", "interval_s", "state", "end_code", "planned_turns", "skipped_turns"}


def test_only_this_user_may_read_them(client, raw):
    if sys.platform == "win32":
        return  # no mode bits there; glimta/core/securefile.py says what holds instead
    old = os.umask(0)
    try:
        store(client, raw)
    finally:
        os.umask(old)
    root = imported()
    assert {path.is_dir(): stat.S_IMODE(path.stat().st_mode) for path in [root, *root.rglob("*")]} == {
        True: 0o700, False: 0o600}


def test_the_same_one_is_not_written_twice(client, raw):
    first = store(client, raw)["ref"]
    before = tree()
    again = store(client, collection(raw))
    assert again["package"]["records"] == [{"ref": first, "new": False}] and tree() == before
    # One that lost a file is not the one there is.
    (imported() / folders()[0] / "samples-002.json").unlink()
    assert store(client, raw)["package"]["records"][0]["new"] is True and len(folders()) == 2


def test_one_with_other_samples_is_another(client, raw):
    store(client, raw)
    other = remade(raw, lambda _manifest, files: files["area2-samples.json"]["samples"].pop())
    assert store(client, other)["package"]["records"][0]["new"] is True


def test_one_without_a_scan_is_stored(client, raw):
    bare = walktest_package(*records.walktest_ids(records.walktest(environment_scan=False))).data
    ref = store(client, bare)["ref"]
    item = record(client, ref)["item"]
    assert item["scans"] == [] and item["walktest"]["areas"][0]["sample_count"] == 10


def test_a_masked_one_is_not_stored(client, raw):
    made_up = ":".join(["02", "4d", "4b", "00", "00", "01"])

    def edit(manifest, files):
        manifest["masked"] = True
        for held in files.values():
            for one in (*held.get("samples", ()), *held.get("networks", ())):
                for key in ("bssid", "mld_address"):
                    if one.get(key):
                        one[key] = made_up
                if one.get("link_bssids"):
                    one["link_bssids"] = [made_up, made_up]
    masked = remade(raw, edit)
    assert view(client, masked).status_code == 200
    answer = client.post("/api/history/import", content=masked)
    assert answer.status_code == 400 and folders() == []


# --- a crash, the bounds -------------------------------------------------------


@pytest.mark.parametrize("stop", [2, 7, 9, 0])
def test_a_process_killed_while_it_stores_leaves_no_half_record(client, raw, tmp_path, stop):
    """Killed among the scans, at the samples, at the meta file, and before the
    folder has its name."""
    path = tmp_path / "raw.zip"
    path.write_bytes(raw)
    child = subprocess.Popen([sys.executable, "-c", _CHILD, str(path), str(stop)], stdout=subprocess.PIPE, text=True,
                             cwd=ROOT)
    try:
        assert child.stdout.readline().strip() == "here"
        child.kill()
        child.wait(30)
    finally:
        end(child)
        child.stdout.close()
    assert [name.endswith(".tmp") for name in folders()] == [True]
    assert client.get("/api/history").json()["packages"] == []
    assert store(client, raw)["package"]["records"][0]["new"] is True


def test_the_bounds_count_its_samples_too(client, raw, monkeypatch):
    store(client, raw)
    size = sum(path.stat().st_size for path in (imported() / folders()[0]).iterdir())
    other = items(remade(raw, lambda manifest, _files: manifest["meta"]["site"].update(name="Other Site!")))
    monkeypatch.setattr(package_store, "MAX_BYTES", 2 * size - 200)
    with pytest.raises(PackageStoreFull):
        PackageStore().store(other)
    monkeypatch.setattr(package_store, "MAX_BYTES", 2 * size + 200)
    assert PackageStore().store(other)[0][1] is True
    monkeypatch.setattr(package_store, "MAX_RECORDS", 2)
    third = remade(raw, lambda manifest, _files: manifest["meta"]["site"].update(name="Third"))
    answer = client.post("/api/history/import", content=third)
    assert (answer.status_code, answer.json()["code"]) == (409, "package_store_full") and len(folders()) == 2


# --- damaged, and removed ------------------------------------------------------


def test_a_damaged_one_says_so_and_breaks_nothing(client, raw):
    ref = store(client, raw)["ref"]
    folder = imported() / folders()[0]
    meta = meta_of(folder.name)

    def code(**item) -> str:
        (folder / PACKAGE_META_NAME).write_text(json.dumps({**meta, "item": {**meta["item"], **item}}), encoding="utf-8")
        answer = client.get("/api/history/record", params={"ref": ref})
        assert client.get("/api/history").status_code == 200 and answer.status_code == 400
        return answer.json()["code"]
    walked = meta["item"]["walktest"]
    areas = walked["areas"]
    known = {"record_invalid", "record_missing_field"}
    for wrong in ({"kind": "session"}, {"walktest": None}, {"walktest": 5}, {"walktest": {}}, {"state": None},
                  {"walktest": {**meta["item"]["walktest"], "areas": 5}},
                  {"walktest": {**meta["item"]["walktest"], "areas": [{**areas[0], "state": "else"}]}},
                  {"walktest": {**meta["item"]["walktest"], "areas": [{**areas[0], "closing": "x"}]}},
                  *({"walktest": {**walked, "sample_interval_s": wrong}} for wrong in ("x", -1, True, [], 1e9)),
                  *({"walktest": {**walked, "areas": [{**area, key: wrong}, areas[1]]}} for wrong in ("then", 5, "2026-01-10")
                    for key in ("started_at", "ended_at")
                    for area in (areas[0], {**areas[0], "sample_count": None}))):
        assert code(**wrong) in known, wrong
    (folder / PACKAGE_META_NAME).write_text(json.dumps(meta), encoding="utf-8")
    (folder / "samples-001.json").write_text("{", encoding="utf-8")
    (folder / "samples-002.json").unlink()
    (folder / "scan-002.json").write_text("[]", encoding="utf-8")
    first, second, _ = record(client, ref)["item"]["walktest"]["areas"]
    assert first["samples_code"] and second["samples_code"] and first["report"]["surroundings_error"]


def test_it_is_removed_whole_and_only_as_it_was_written(client, raw):
    ref = store(client, raw)["ref"]
    folder = imported() / folders()[0]
    (folder / "samples-003.json").write_text("{}", encoding="utf-8")  # an area without samples: not the store's
    assert remove(client, ref).status_code == 400 and folder.is_dir()
    (folder / "samples-003.json").unlink()
    assert remove(client, ref).status_code == 200 and folders() == []
    assert store(client, raw)["package"]["records"][0]["new"] is True


# --- who does not meet it ------------------------------------------------------


def test_nothing_that_measures_compares_or_counts_meets_it(client, raw):
    empty = {path: client.get(path).json() for path in ("/api/walktests", "/api/sites", "/api/snapshots")}
    had = _has_records()
    ref = store(client, raw)["ref"]
    name = ref.partition(":")[2]
    assert {path: client.get(path).json() for path in empty} == empty and _has_records() == had
    listed = client.get("/api/history").json()
    assert (listed["sessions"], listed["manual"], listed["imported"]) == ([], [], [])
    for walktest_id in (name, ref, f"../../scans/imported/{name}"):
        assert client.get(f"/api/walktests/{walktest_id}").status_code in (400, 404)
        assert client.get("/api/walktests/package", params={"walktest_id": walktest_id}).status_code in (400, 404)
        assert client.delete(f"/api/walktests/{walktest_id}").status_code in (400, 404, 405)
    for other in (f"{ref}/samples-001", f"{ref}/samples-001.json", f"local:imported/{name}/1", f"local:{name}/1",
                  f"imported:{name}/samples-001.json", f"imported:{name}"):
        assert scan(client, other).status_code in (400, 404), other
    assert folders() == [name]
    assert not list(sites_root().glob("*/walktests/*"))


def test_the_ai_analysis_cannot_take_it(server, api, raw):  # noqa: F811
    ref = store(api, raw)["ref"]
    name, looked = ref.partition(":")[2], view(api, raw).json()["ref"]
    offered = json.dumps([api.get("/api/hedy/attachables", params={"what": what}).json()
                          for what in ("", "session", "scan", "snapshot", "walktest")])
    assert "package-" not in offered and "upload" not in offered and "Sample" not in offered
    asked = [{"kind": "walktest", "site_id": site, "walktest_id": walktest} for site in ("default", "imported", "Sample Site")
             for walktest in (name, ref, looked, f"../../../scans/imported/{name}")]
    asked += [{"kind": "walktest", "ref": one} for one in (ref, looked)]
    asked += [{"kind": kind, "ref": one} for kind in ("scan", "session") for one in (ref, f"{ref}/1", looked, f"{looked}/0/1")]
    for attach in asked:
        answer = post(api, "/api/hedy/turn", {"text": "x", "attach": attach})
        assert answer.status_code == 400 and answer.json()["error"]["kind"].startswith("attach_"), attach
    assert hedy_calls(server) == []


# --- the page ------------------------------------------------------------------


@pytest.mark.parametrize("lang", LANGS)
def test_it_is_in_the_list_opens_and_is_removed(lang, raw, monkeypatch):
    monkeypatch.setattr(i18n, "_current", i18n.Translator(lang))
    (ref, _new), = PackageStore().store(items(raw))
    got = render("/history", _STEPS + _REMOVING + """
out.row = rows("history-packages-table")[0];
button(0, 0).click();
await wait(() => seen("history-walk")); await settle();
out.open = shown();
out.areas = rows("history-areas-table").length;
d.getElementById("history-remove").click();
d.querySelector("#history-remove-confirm button.danger").click();
await wait(() => !open());
await wait(() => !d.querySelector("#history-packages-table"));
out.walk = seen("history-walk");
""", app=create_app(MockScanner()))
    assert got["row"][:4] == [clock(records.at(0)) + "\nSample Site", said(lang, "web.hedy_card_walktest"),
                              said(lang, "web.history_status_completed"), said(lang, "web.count_scans", count=6)]
    assert got["open"]["crumb"] == said(lang, "web.history_source_imported")
    assert (got["open"]["counter"], got["open"]["download"], got["areas"]) == ("1/6", None, 3)
    assert got["walk"] is None and folders() == []


def test_the_digest_kept_is_the_readers(raw):
    PackageStore().store(items(raw))
    assert meta_of(folders()[0])["digest"] == read_package(raw).items[0].digest
