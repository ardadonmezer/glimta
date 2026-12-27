"""The local Hedy conversation store (glimta.core.hedy_store)."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path, PureWindowsPath

import pytest

import winacl
from glimta.core import dirs, hedy_store, license_state
from glimta.core.anonymise import Mapping
from glimta.core.hedy_payload import build_scan_payload
from glimta.core.hedy_store import (
    Conversation,
    ConversationNotFound,
    ConversationUnreadable,
    InvalidConversationId,
    delete,
    hedy_root,
    list_conversations,
    load,
    new,
    rename,
    save,
)
from glimta.core.recording import scans_root, write_scan
from glimta.core.scanner.mock import MockScanner
from glimta.core.xdg import data_home

WINDOWS = sys.platform == "win32"

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _real():
    scanner = MockScanner(
        scan_fixture=FIXTURES / "ax210-scan-paired.txt",
        dev_fixture=FIXTURES / "ax210-ax56-iw-dev-paired.txt",
        link_fixture=FIXTURES / "ax210-link-paired.txt",
    )
    return scanner.scan(), scanner.link()


def _filled() -> Conversation:
    scan, link = _real()
    conversation = new("Why is it slow?")
    payload, mapping = build_scan_payload(scan.networks, link=link, source=scan.source,
                                          mapping=conversation.mapping)
    assert mapping is conversation.mapping
    conversation.mapping.new_area_token("Ayse's room")
    conversation.turns = [
        {"role": "user", "text": "Why is network_1 slow?", "data": payload},
        {"role": "hedy", "tool_request": {"id": "r1", "tool": "past_scan", "reason": "x",
                                          "params": {"what": "session", "looking_for": "y"}}},
    ]
    conversation.data_sources = {0: {"kind": "scan", "ref": "live", "captured_at": scan.scanned_at}}
    conversation.add_sources({"wfa-1": {"title": "T", "publisher": "Wi-Fi Alliance", "url": "https://x"}})
    conversation.note_prompt_version("abcdef012345")
    conversation.note_prompt_version("abcdef012345")
    conversation.pending_request = conversation.turns[1]["tool_request"]
    conversation.last_credit = {"remaining_usd": "4.200000", "remaining_pct": 84, "period_resets_at": "x"}
    conversation.last_daily = {"used": 3, "limit": 50, "resets_at": "y"}
    return conversation


# --- the place and the modes ---------------------------------------------------


@pytest.mark.linux_only(reason="the XDG data home: Windows reads no XDG variable (glimta/core/dirs.py)")
def test_the_store_is_a_sibling_of_scans_and_sites():
    assert hedy_root() == data_home() / "glimta" / "hedy"
    assert hedy_root().parent == scans_root().parent


def test_on_windows_the_store_is_private_beside_the_licence(windows_dirs, monkeypatch):
    """The Windows counterpart: the conversations are private state, beside
    license.json in LocalAppData\\Glimta, not among the records - and move
    with GLIMTA_PRIVATE_DIR, not with GLIMTA_RECORDS_DIR."""
    assert PureWindowsPath(hedy_root()) == PureWindowsPath(windows_dirs.local_app_data / "Glimta" / "hedy")
    assert hedy_root().parent == license_state.state_path().parent
    assert hedy_root().parent != scans_root().parent
    monkeypatch.setenv("GLIMTA_RECORDS_DIR", r"D:\records")
    monkeypatch.setenv("GLIMTA_PRIVATE_DIR", r"E:\private")
    assert PureWindowsPath(hedy_root()) == PureWindowsPath(r"E:\private\hedy")


@pytest.mark.linux_only(reason="POSIX permission bits: Windows decides who may open a file by its ACL "
                               "(the ACL counterpart is named in the test's docstring)")
def test_a_saved_conversation_is_0600_in_a_0700_directory():
    """Counterpart: test_a_saved_conversation_is_private_in_its_own_folder."""
    conversation = _filled()
    path = save(conversation)
    assert path == hedy_root() / f"{conversation.id}.json"
    assert _mode(path) == 0o600
    assert _mode(hedy_root()) == 0o700


def test_a_saved_conversation_is_private_in_its_own_folder(tmp_path, acl_grant):
    """A saved conversation holds the map back to real network names: only
    its owner may read it, in a folder only its owner may open - also when
    the folder above lets others in. Windows, under the per-test private
    root: the test's folder gives Users read on everything below it, the
    hedy folder save() creates does not inherit it, and neither that folder
    nor the file names anyone else. Linux: 0600 in 0700."""
    if WINDOWS:
        acl_grant(tmp_path, winacl.USERS, "(OI)(CI)(RX)")
    conversation = _filled()
    path = save(conversation)
    assert path == hedy_root() / f"{conversation.id}.json"
    if WINDOWS:
        assert winacl.USERS in winacl.read_dacl(hedy_root().parent).sids()  # the folder above IS wider
        winacl.assert_private_dir(hedy_root())
        winacl.assert_private_file(path)
    else:
        assert _mode(path) == 0o600
        assert _mode(hedy_root()) == 0o700


def test_new_is_in_memory_until_saved():
    conversation = new()
    assert len(conversation.id) == 32 and int(conversation.id, 16) >= 0
    assert conversation.schema_version == 1 and conversation.turns == []
    assert not hedy_root().exists()
    assert list_conversations() == []
    assert new().id != conversation.id


# --- round trip ----------------------------------------------------------------


def test_round_trip():
    conversation = _filled()
    save(conversation)
    back = load(conversation.id)
    assert back == conversation
    assert back.to_dict() == conversation.to_dict()
    assert back.data_sources == {0: conversation.data_sources[0]}
    assert back.prompt_versions == ["abcdef012345"]
    assert back.mapping.areas == {"area_1": "Ayse's room"}
    assert back.mapping.new_area_token(None) == "area_2"
    data = json.loads((hedy_root() / f"{conversation.id}.json").read_text())
    assert set(data) == {"schema_version", "id", "title", "created_at", "updated_at", "turns",
                         "mapping", "data_sources", "sources", "prompt_versions",
                         "pending_request", "last_credit", "last_daily", "measurement", "pending_result",
                         "card_maps"}
    assert data["schema_version"] == 1


def test_turns_are_kept_exactly():
    conversation = new()
    odd = {"role": "hedy", "answer": {"summary": [{"text": "ünïcode — ok", "label": "general",
                                                    "sources": ["s1"]}],
                                       "observations": [], "recommendations": [],
                                       "uncertainties": [], "extra_from_a_newer_server": [1, None]}}
    conversation.turns = [{"role": "user", "text": "", "data": {"omitted": True}}, odd]
    save(conversation)
    assert load(conversation.id).turns == conversation.turns


def test_sources_accumulate_and_save_stamps_updated_at():
    conversation = new()
    conversation.add_sources({"a": {"title": "A"}})
    conversation.add_sources({"b": {"title": "B"}, "a": {"title": "A2"}})
    assert conversation.sources == {"a": {"title": "A2"}, "b": {"title": "B"}}
    conversation.updated_at = "2000-01-01T00:00:00+00:00"
    save(conversation)
    assert conversation.updated_at > "2000"
    assert load(conversation.id).updated_at == conversation.updated_at


# --- list, rename, delete --------------------------------------------------------


def test_list_newest_first_with_turn_counts():
    first, second = _filled(), new("second")
    save(first)
    save(second)
    first.updated_at = "2099-01-01T00:00:00+00:00"
    (hedy_root() / f"{first.id}.json").write_text(json.dumps(first.to_dict()))
    listed = list_conversations()
    assert [e["id"] for e in listed] == [first.id, second.id]
    assert listed[0] == {"id": first.id, "broken": False, "title": "Why is it slow?",
                         "updated_at": "2099-01-01T00:00:00+00:00", "turn_count": 2}


@pytest.mark.parametrize("content, code", [
    (b"{not json", "record_not_json"),
    (b"[]", "record_not_json"),
    (b"\xff\xfe", "record_unreadable"),
    (json.dumps({"schema_version": 99}).encode(), "record_schema"),
    (json.dumps({"schema_version": 1}).encode(), "record_missing_field"),
])
def test_a_corrupt_file_is_listed_as_broken_and_never_raises(content, code):
    good = new("ok")
    save(good)
    bad_id = "f" * 32
    (hedy_root() / f"{bad_id}.json").write_bytes(content)
    listed = list_conversations()
    assert listed[0]["id"] == good.id
    assert listed[-1] == {"id": bad_id, "broken": True, "code": code}
    with pytest.raises(ConversationUnreadable) as caught:
        load(bad_id)
    assert caught.value.code == code


def test_a_malformed_field_is_listed_as_invalid():
    conversation = _filled()
    data = conversation.to_dict()
    data["mapping"]["area_counter"] = "three"
    (hedy_root()).mkdir(parents=True)
    (hedy_root() / f"{conversation.id}.json").write_text(json.dumps(data))
    assert list_conversations() == [{"id": conversation.id, "broken": True, "code": "record_invalid"}]
    data = conversation.to_dict()
    data["id"] = "0" * 32  # a file whose id is not its name
    (hedy_root() / f"{conversation.id}.json").write_text(json.dumps(data))
    assert list_conversations()[0]["code"] == "record_invalid"


def test_other_files_in_the_folder_are_not_listed():
    conversation = new("x")
    save(conversation)
    (hedy_root() / f"{conversation.id}.json.tmp").write_text("{")
    (hedy_root() / "notes.json").write_text("{}")
    (hedy_root() / ("A" * 32 + ".json")).write_text("{}")
    assert [e["id"] for e in list_conversations()] == [conversation.id]


def test_rename_and_delete():
    conversation = new("old")
    save(conversation)
    assert rename(conversation.id, "new title").title == "new title"
    assert load(conversation.id).title == "new title"
    (hedy_root() / f"{conversation.id}.json.tmp").write_text("{")
    assert delete(conversation.id) is True
    assert list(hedy_root().iterdir()) == []
    assert delete(conversation.id) is False
    with pytest.raises(ConversationNotFound):
        load(conversation.id)
    with pytest.raises(ConversationNotFound):
        rename(conversation.id, "x")


def test_list_without_a_store_is_empty():
    assert list_conversations() == []


# --- ids: no way out of the folder -------------------------------------------------


@pytest.mark.parametrize("bad", [
    "../" + "a" * 29, "a" * 31, "a" * 33, "A" * 32, "g" * 32, "", None, 7,
    "/etc/passwd", "a" * 32 + "/", "..", "a" * 16 + "/" + "a" * 15, "a" * 32 + "\n",
])
def test_ids_are_validated(bad):
    for call in (lambda: load(bad), lambda: delete(bad), lambda: rename(bad, "t")):
        with pytest.raises(InvalidConversationId):
            call()
    conversation = new()
    conversation.id = bad
    with pytest.raises(InvalidConversationId):
        save(conversation)
    assert not hedy_root().exists()


# --- privacy: the map lives in the store file and nowhere else -----------------------


def test_the_map_appears_only_in_the_store_file(tmp_path):
    scan, _ = _real()
    conversation = _filled()
    path = save(conversation)
    session = scans_root() / "2026-10-01_10-00-00_5min"
    session.mkdir(parents=True)
    written = write_scan(session, 1, scan, ["json", "anon-json"])
    anon = next(p for p in written if p.name.endswith(".anon.json"))
    anon_text = anon.read_text()
    for network in scan.networks:
        if network.ssid:
            assert json.dumps(network.ssid) not in anon_text
    # Linux: one data home holds scans and store. Windows: the records and
    # the private folder (glimta/core/dirs.py), each searched.
    homes = [data_home()] if not WINDOWS else [dirs.records_root(), dirs.private_root()]
    holders = sorted(p for home in homes for p in home.rglob("*") if p.is_file()
                     and '"area_counter"' in p.read_text(encoding="utf-8", errors="replace"))
    assert holders == [path]
    stored = path.read_text()
    real = [n.ssid for n in scan.networks if n.ssid]
    assert real and all(json.dumps(ssid) in stored for ssid in real)
    assert Mapping.from_dict(json.loads(stored)["mapping"]) == conversation.mapping


def test_the_store_is_never_touched_by_a_module_that_writes_shares():
    root = Path(__file__).resolve().parents[1] / "glimta"
    users = sorted(p.relative_to(root).as_posix() for p in root.rglob("*.py")
                   if "hedy_store" in p.read_text(encoding="utf-8") and p.name != "hedy_store.py")
    assert not any(name.endswith(("export.py", "recording.py", "snapshots.py")) for name in users)


def test_a_file_from_before_the_measurement_fields_reads_them_as_null():
    conversation = _filled()
    data = conversation.to_dict()
    del data["measurement"], data["pending_result"]
    hedy_root().mkdir(parents=True)
    (hedy_root() / f"{conversation.id}.json").write_text(json.dumps(data))
    back = load(conversation.id)
    assert back.measurement is None and back.pending_result is None


def test_card_maps_round_trip_and_an_older_file_has_none():
    """The card map of each request, beside the turn that answered it;
    local only. A conversation stored before this existed loads without."""
    conversation = hedy_store.new("cards")
    conversation.card_maps[1] = {"card_1": {"interface": "wlp2s0", "bands": ["2.4", "5", "6"]}}
    hedy_store.save(conversation)
    loaded = hedy_store.load(conversation.id)
    assert loaded.card_maps == {1: {"card_1": {"interface": "wlp2s0", "bands": ["2.4", "5", "6"]}}}
    path = hedy_store.hedy_root() / f"{conversation.id}.json"
    if WINDOWS:  # who may read it is the ACL there, not a mode
        winacl.assert_private_file(path)
    else:
        assert oct(path.stat().st_mode & 0o777) == "0o600"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["card_maps"]                       # as an older Glimta wrote it
    path.write_text(json.dumps(data), encoding="utf-8")
    assert hedy_store.load(conversation.id).card_maps == {}
    data["card_maps"] = {"1": {"card_1": "wlp2s0"}}   # not the shape: refused, not half-read
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(hedy_store.ConversationUnreadable):
        hedy_store.load(conversation.id)
