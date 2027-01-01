"""POST /api/history/import with a package, and GET /api/history/record: what
the server answers, what it holds and for how long. The page's side is
tests/test_package_open_page.py."""

from __future__ import annotations

import json
import threading

import pytest
from fastapi.testclient import TestClient

import package_records as records
from glimta.core import package_reader
from glimta.core.history_source import UploadedBytesSource, ScanNotFound, ScanRef
from glimta.core.package_items import BY_READER, BY_WRITER, opened
from glimta.core.package_reader import read_package
from glimta.core.scan_schema import read_record
from glimta.core.scanner.mock import MockScanner
from glimta.i18n import t
from glimta.web import app as web_app
from glimta.web.app import create_app
from test_package_open_page import masked, tree
from test_package_reader import (  # noqa: F401 - fixtures
    both, collection, packed, remade, scans_of, session, single, snapshot)


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as client:
        yield client


def view(client, raw: bytes):
    return client.post("/api/history/import", params={"mode": "view"}, content=raw)


def record(client, ref: str) -> dict:
    answer = client.get("/api/history/record", params={"ref": ref})
    assert answer.status_code == 200, answer.json()
    return answer.json()


def scan(client, ref: str):
    return client.get("/api/history/scan", params={"ref": ref})


def test_every_code_of_the_reader_has_one_sentence():
    assert set(web_app._OPEN_PACKAGE_REFUSALS) == {*package_reader.REFUSALS, *package_reader.ITEM_LEFT_OUT}


def test_a_scan_of_a_package_is_the_scan_it_was_made_of(client, both, session):
    ref = view(client, both).json()["ref"]
    first, second = record(client, ref)["items"]
    whole = record(client, first["ref"])["item"]
    assert (first["ref"], second["ref"]) == (f"{ref}/0", f"{ref}/1")
    got = [scan(client, f"{first['ref']}/{held['number']}").json()["scan"] for held in whole["scans"]]
    wanted = [read_record(held).result.to_dict() for held in scans_of(session)]
    assert [held["networks"] for held in got] == [json.loads(json.dumps(held["networks"])) for held in wanted]
    assert [held["scanned_at"] for held in whole["scans"]] == [held["scanned_at"] for held in got]


def test_what_is_said_of_an_item(client, session):
    def edit(manifest, scans):
        list(scans.values())[1].clear()
        manifest["meta"]["later"] = "a key nobody here knows"
    item = record(client, view(client, remade(session, edit)).json()["ref"])["item"]
    assert (item["kind"], item["source_platform"], item["started_at"], item["ended_at"]) == (
        "session", "linux", records.at(0), records.at(1800))
    assert (item["interval_s"], item["state"], item["end_code"], item["planned_turns"]) == (300, "completed", None, 7)
    assert item["left_out"] == [{"number": 2, "code": "record_invalid", "by": BY_READER}]
    assert item["skipped_turns"] == [{"turn": 4, "at": records.at(900), "code": "scan_in_progress"}]
    assert (item["total"], len(item["scans"])) == (6, 5)
    assert item["notes"] == [t("web.package_scans_left_out", count=1, total=6)]
    assert "a key nobody here knows" not in json.dumps(item)


def test_who_could_not_read_a_scan_is_kept_apart():
    folder = records.session()
    (folder / "scan_05.json").write_text("{", encoding="utf-8")
    from glimta.core.package import session_package
    item = opened(read_package(session_package(records.SESSION).data)).items[0].item
    assert [(held.number, held.by) for held in item.left_out] == [(5, BY_WRITER)]


def test_no_kind_of_ref_reaches_anything_else(client, both):
    raw = json.dumps(records.scan(0, 1).to_record()).encode()
    ref, plain = view(client, both).json()["ref"], view(client, raw).json()["ref"]
    for wrong in (ref, f"{ref}/0", f"{ref}/2/1", f"{ref}/0/99", f"{ref}/0/", f"{ref}/-1/1", f"{ref}/0/1/2",
                  f"{ref}/0/\u0661", f"{ref}/../1", plain + "/0", "upload:package", "upload:package/", "upload:package/x/0/1"):
        assert scan(client, wrong).status_code == 404, wrong
    for wrong in (f"{ref}/2", f"{ref}/x", f"{ref}/0/1", plain, "upload:package/x"):
        assert client.get("/api/history/record", params={"ref": wrong}).status_code == 404, wrong
    for wrong in ("local:a/1", "manual:a.json", "imported:a.json", "sites:a", "x"):
        assert client.get("/api/history/record", params={"ref": wrong}).status_code == 400, wrong


def test_nothing_of_a_package_that_is_looked_at_is_on_the_disk(client, both, snapshot):
    before = tree()
    for raw in (both, snapshot, single(snapshot), remade(snapshot, masked), b"PK\x03\x04", b"{"):
        view(client, raw)
    assert tree() == before
    assert client.get("/api/history").json()["imported"] == []


def test_a_refusal_carries_its_code_and_its_sentence(client, snapshot):
    answer = view(client, snapshot[:-30])
    assert (answer.status_code, answer.json()) == (
        400, {"error": t("web.package_open_damaged"), "reason": None, "code": "package_damaged"})


def test_an_old_scan_file_that_says_a_kind_is_still_a_scan(client):
    held = {**records.scan(0, 1).to_record(), "kind": "snapshot"}
    assert view(client, json.dumps(held).encode()).json()["ref"].startswith("upload:")
    assert "package" not in view(client, json.dumps(held).encode()).json()["ref"].split("/")[0]


@pytest.mark.parametrize("chunked", [False, True])
def test_a_package_has_a_limit_of_its_own_on_the_way_in(client, monkeypatch, snapshot, chunked):
    """The zip's and not the scan file's, whether or not a length is told."""
    monkeypatch.setattr(web_app, "IMPORT_MAX_BYTES", 10)
    monkeypatch.setattr(web_app, "MAX_PACKAGE_BYTES", len(snapshot))

    def sent(raw):
        return iter([raw[:2], raw[2:9], raw[9:]]) if chunked else raw
    assert view(client, sent(snapshot)).status_code == 200
    answer = view(client, sent(snapshot + b"x"))
    assert (answer.status_code, answer.json()["code"]) == (400, "package_file_too_large")
    assert package_reader.MAX_PACKAGE_BYTES == 25 * 1024 * 1024


def test_the_program_answers_while_a_file_is_read(client, monkeypatch, snapshot):
    """Reading runs beside the event loop, one file at a time."""
    reading, finish, inside, most = threading.Event(), threading.Event(), [], []

    def slow(raw):
        inside.append(raw)
        most.append(len(inside))
        reading.set()
        assert finish.wait(30)
        inside.pop()
        return read_package(raw)
    monkeypatch.setattr(web_app, "read_package", slow)
    answers = []
    asked = [threading.Thread(target=lambda: answers.append(view(client, snapshot).status_code)) for _ in range(3)]
    for thread in asked:
        thread.start()
    assert reading.wait(30)
    assert client.get("/api/history").status_code == 200
    finish.set()
    for thread in asked:
        thread.join(30)
    assert (answers, max(most)) == ([200] * 3, 1)


def test_what_is_held_is_bounded_and_lapses(snapshot):
    held = opened(read_package(snapshot))
    now = [0.0]
    source = UploadedBytesSource(ttl_seconds=60, clock=lambda: now[0], max_items=2, max_bytes=10**9)
    first, second, third = (ScanRef("upload", source.put(held)) for _ in range(3))
    with pytest.raises(ScanNotFound):
        source.package(first)
    assert source.package(second)[0] is held
    now[0] = 61
    with pytest.raises(ScanNotFound):
        source.package(third)
    # By size, as it is held: compressed, and more than its scans alone.
    assert len(held) > sum(len(raw) for item in held.items for raw in item.scans.values())
    source = UploadedBytesSource(max_items=9, max_bytes=2 * len(held))
    first, *_others = (ScanRef("upload", source.put(held)) for _ in range(3))
    with pytest.raises(ScanNotFound):
        source.package(first)
