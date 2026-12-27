"""What a file calls a wireless card (glimta.core.card_label): a name built
from a hardware address is written as "card 1", "card 2", ... and kept where
nothing is written - in memory, on the page, in the local API."""

from __future__ import annotations

import csv
import io
import json
import os
import threading
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from glimta import cli
from glimta.core import card_label, export
from glimta.core.anonymise import Mapping
from glimta.core.models.link import Link
from glimta.core.recording import SessionMeta, scans_root, write_imported_scan, write_scan, write_session_meta
from glimta.core.scan_schema import read_record
from glimta.core.scanner.bss import networks_of
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import RealScanner
from glimta.core.models.network import ScanResult
from glimta.core.snapshots import SnapshotMeta, create_area, create_site, create_snapshot_dir, write_snapshot_meta
from glimta.core.walktests import (
    WalktestAreaMeta,
    WalktestMeta,
    create_walktest_area_dir,
    create_walktest_dir,
    write_walktest_area_meta,
    write_walktest_meta,
)
from glimta.web.app import create_app
from scanner_seam import entry

# Built here: no address-shaped name stands in a test file.
FIRST, SECOND, THIRD = ("wlx" + pair * 6 for pair in ("02", "06", "0a"))
PLAIN = "wlan0"
AT = "2026-01-01T10:00:00+00:00"


def listing(*names: str) -> str:
    return "phy#0\n" + "".join(
        f"\tInterface {name}\n\t\tifindex {n}\n\t\ttype managed\n" for n, name in enumerate(names, 3))


def lists(*names: str) -> None:
    """What the real scanner does with `iw dev` naming these cards."""
    class Dev(RealScanner):
        def _iw(self, *args):
            return listing(*names)
    assert [i.name for i in Dev().list_interfaces()] == list(names)


def label(name: str) -> str:
    return card_label.without_card_names({"interface": name})["interface"]


def scan(card: str = FIRST) -> ScanResult:
    return ScanResult(networks=networks_of([entry(1, b"example")]), interface=card, source=f"iw:{card}", scanned_at=AT)


# --- the numbers -----------------------------------------------------------------------


def test_cards_are_numbered_in_the_order_they_are_listed():
    lists(PLAIN, SECOND, FIRST)
    assert (label(FIRST), label(SECOND), label(PLAIN)) == ("card 2", "card 1", PLAIN)


def test_a_number_stays_when_another_card_leaves_and_is_not_given_again():
    lists(FIRST, SECOND)
    lists(SECOND)
    assert label(SECOND) == "card 2"
    lists(THIRD, SECOND)
    assert (label(THIRD), label(SECOND)) == ("card 3", "card 2")
    lists(THIRD, SECOND, FIRST)
    assert (label(FIRST), label(SECOND), label(THIRD)) == ("card 1", "card 2", "card 3")


def test_a_card_never_listed_gets_the_next_number_when_it_is_written():
    lists(FIRST)
    assert (label(SECOND), label(SECOND), label(FIRST)) == ("card 2", "card 2", "card 1")


def test_threads_that_meet_new_cards_together_agree_on_the_numbers():
    names = [f"wlx{n:012x}" for n in range(200)]
    labels, start, found = card_label.CardLabels(), threading.Barrier(8), []

    def meet(order):
        start.wait()
        found.append({name: labels.labelled(name) for name in order})

    threads = [threading.Thread(target=meet, args=(names[k * 25:] + names[:k * 25],)) for k in range(8)]
    for one in threads:
        one.start()
    for one in threads:
        one.join()
    assert all(one == found[0] for one in found) and len(found) == 8
    assert sorted(found[0].values()) == sorted(f"card {n}" for n in range(1, 201))


@pytest.mark.parametrize("name", [
    PLAIN, "wlp2s0", "wlxdongle0", "wlx" + "0" * 11, "wlx" + "0" * 13, "wlx" + "0" * 11 + "g", "a" + FIRST, "", "wlx"])
def test_a_name_not_built_from_an_address_is_written_as_it_is(name):
    lists(FIRST)
    assert label(name) == name


def test_only_the_keys_that_name_a_card_are_rewritten():
    data = {"interface": FIRST, "source": f"iw:{FIRST}", "title": FIRST, "reason": f"{FIRST}: No such device (-19)",
            "retries": [{"reason": f"{SECOND} is down"}], "networks": [{"ssid": FIRST, "source": FIRST}],
            "last_error": None, "nested": {"interface": None}}
    before = json.dumps(data)
    assert card_label.without_card_names(data) == {
        **data, "interface": "card 1", "source": "iw:card 1", "reason": "card 1: No such device (-19)",
        "retries": [{"reason": "card 2 is down"}]}
    assert json.dumps(data) == before


# --- each place that writes ------------------------------------------------------------


def test_the_json_and_csv_of_a_recording_name_the_card_by_its_label(tmp_path):
    result = scan()
    paths = write_scan(tmp_path, 1, result, ["json", "csv", "anon-json"])
    assert not any(FIRST in path.read_text() for path in paths)
    written = json.loads(paths[0].read_text())
    assert (written["interface"], written["source"]) == ("card 1", "iw:card 1")
    row = next(csv.DictReader(io.StringIO(paths[1].read_text())))
    assert (row["interface"], row["source"]) == ("card 1", "iw:card 1")
    assert (result.interface, result.source) == (FIRST, f"iw:{FIRST}")


def test_a_plain_card_changes_no_byte_of_an_export():
    payload = scan(PLAIN).to_record()
    assert export.scan_to_json(payload) == json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def test_every_meta_file_names_the_card_by_its_label(tmp_path):
    folder = tmp_path / "session"
    folder.mkdir()
    site = create_site("Example site")
    area = create_area(site.site_id, "Example area").area_id
    at = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    snapshot = create_snapshot_dir(site.site_id, area, at)
    walk = create_walktest_dir(site.site_id, at)
    metas = {
        write_session_meta(folder, SessionMeta(
            session_id="s", started_at=AT, interval_minutes=5, formats=["json"], scan_count=1, status="completed",
            interface=FIRST)): "interface",
        write_snapshot_meta(snapshot, SnapshotMeta(
            snapshot_id=snapshot.name, site_id=site.site_id, area_id=area, area_name="Example area", started_at=AT,
            ended_at=AT, status="aborted", abort_reason=f"{FIRST} is gone", planned_scans=1, warmup_scans=0,
            scan_count=0, formats=["json"], interface=FIRST, source_platform="linux", device_label=None)): "interface",
        write_walktest_meta(walk, WalktestMeta(
            walktest_id=walk.name, site_id=site.site_id, started_at=AT, ended_at=AT, status="done", interface=FIRST,
            planned_areas=[area], area_status={area: "done"}, capture_mode="single", duration_cap_s=60.0)): "interface",
    }
    for path, key in metas.items():
        text = path.read_text()
        assert json.loads(text)[key] == "card 1" and FIRST not in text, path.name
    assert json.loads((snapshot / "snapshot-meta.json").read_text())["abort_reason"] == "card 1 is gone"


def test_the_area_file_of_a_walk_test_names_the_card_by_its_label():
    site = create_site("Example site")
    area = create_area(site.site_id, "Example area").area_id
    folder = create_walktest_area_dir(create_walktest_dir(site.site_id, datetime(2026, 1, 1, tzinfo=timezone.utc)), area)
    meta = WalktestAreaMeta(area_id=area, area_name="Example area", site_id=site.site_id, started_at=AT, ended_at=AT,
                            sample_count=0, ended_by="user", connection_segments=[])
    meta.to_dict = lambda: {"scan_error_detail": f"iw dev {FIRST} scan: failed"}
    assert json.loads(write_walktest_area_meta(folder, meta).read_text()) == {
        "scan_error_detail": "iw dev card 1 scan: failed"}


@pytest.fixture
def two_cards(tmp_path):
    """A mock whose recording was taken on the second of two listed cards."""
    dev = tmp_path / "dev.txt"
    dev.write_text(listing(FIRST, SECOND, PLAIN))
    scanned = tmp_path / "scan.txt"
    scanned.write_text(f"BSS 02:00:00:00:00:01(on {SECOND})\n\tfreq: 2412\n\tsignal: -40.00 dBm\n\tSSID: example\n")
    return MockScanner(scan_fixture=scanned, dev_fixture=dev)


def test_both_exports_write_the_label_and_the_page_gets_the_name(two_cards):
    with TestClient(create_app(two_cards)) as client:
        page = client.get("/api/scan").json()
        assert page["interface"] == SECOND and page["source"] == two_cards.scan().source
        # The page asks for the next scan with the name it was given.
        assert client.get("/api/scan", params={"interface": page["interface"]}).json()["interface"] == SECOND
        as_json, as_csv = client.get("/api/export.json"), client.get("/api/export.csv")
    assert as_json.json()["interface"] == "card 2" and "card 2" in as_csv.text
    assert SECOND not in as_json.text + as_csv.text


def test_the_command_line_json_numbers_the_card_by_the_list_of_its_run(two_cards, monkeypatch, capsys):
    monkeypatch.setattr(cli, "build_scanner", lambda *args, **kwargs: two_cards)
    assert cli.main(["--mock", "--json"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["interface"] == "card 2" and SECOND not in out


def test_the_connected_network_as_command_line_json_has_the_label(two_cards, monkeypatch, capsys):
    two_cards.link = lambda interface=None: Link(connected=False, interface=FIRST, source=f"iw:{FIRST}")
    monkeypatch.setattr(cli, "build_scanner", lambda *args, **kwargs: two_cards)
    assert cli.main(["--mock", "--link", "--json"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["interface"] == "card 1" and FIRST not in out


def test_a_live_scan_kept_in_a_conversation_has_the_label(two_cards):
    app = create_app(two_cards)
    result = two_cards.scan()
    hedy = app.state.hedy
    hedy._live = lambda: (result, None, None, None)
    data, source = hedy._attach({"kind": "live"}, Mapping())
    assert source["record"]["interface"] == "card 2" and SECOND not in json.dumps([data, source])
    assert data["card"] is not None


def test_the_cards_a_conversation_keeps_have_their_labels(two_cards):
    hedy = create_app(two_cards).state.hedy
    tokens = hedy._cards()
    body = {"capabilities": {"adapters": [{"card": token, "bands": ["2.4"]} for token in tokens.values()]}}
    kept = {entry["interface"] for entry in hedy._card_map(body).values()}
    assert kept == {"card 1", "card 2", PLAIN}


def test_the_listing_of_the_cards_gives_the_names_that_interface_takes(two_cards, monkeypatch, capsys):
    monkeypatch.setattr(cli, "build_scanner", lambda *args, **kwargs: two_cards)
    assert cli.main(["--list-interfaces", "--json"]) == 0
    names = [i["name"] for i in json.loads(capsys.readouterr().out)["interfaces"]]
    assert names == [FIRST, SECOND, PLAIN]
    assert cli.main(["--interface", names[1], "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["interface"] == "card 2"


# --- what was written, read back -------------------------------------------------------


def write_session(record: dict) -> str:
    folder = scans_root() / "2026-01-01_10-00-00_5min"
    folder.mkdir(parents=True)
    (folder / "scan_01.json").write_text(json.dumps(record))
    return f"local:{folder.name}/1"


def test_a_file_with_the_name_of_the_card_reads_as_it_always_did():
    old = scan().to_record()
    read = read_record(json.loads(json.dumps(old))).result
    assert (read.interface, read.source) == (FIRST, f"iw:{FIRST}")


@pytest.mark.parametrize("card, named", [(SECOND, False), (PLAIN, True)])
def test_a_saved_scan_this_process_did_not_write_is_sent_without_a_card(two_cards, card, named):
    hedy = create_app(two_cards).state.hedy
    ref = write_session(json.loads(export.scan_to_json(scan(card).to_record())))
    data, _ = hedy._attach({"kind": "scan", "ref": ref}, Mapping())
    assert (data["card"] == hedy._cards()[card]) is named and (data["card"] is None) is not named


def test_a_saved_scan_that_still_has_the_name_is_sent_with_its_card(two_cards):
    hedy = create_app(two_cards).state.hedy
    data, _ = hedy._attach({"kind": "scan", "ref": write_session(scan(SECOND).to_record())}, Mapping())
    assert data["card"] == hedy._cards()[SECOND]


# --- a file this process wrote gives its card back ----------------------------------------------


def written_scan(tmp_path, card=SECOND) -> tuple:
    result = scan(card)
    path, = write_scan(tmp_path, 1, result, ["json"])
    return path, json.loads(path.read_text(encoding="utf-8"))["interface"]


def saved(card=SECOND) -> tuple:
    """A session of one scan, written by this process: (its ref, its file)."""
    folder = scans_root() / "2026-01-01_10-00-00_5min"
    folder.mkdir(parents=True)
    path, = write_scan(folder, 1, scan(card), ["json"])
    return f"local:{folder.name}/1", path


def sent_card(hedy, ref: str):
    return hedy._attach({"kind": "scan", "ref": ref}, Mapping())[0]["card"]


def test_the_label_in_a_file_this_process_wrote_is_its_card_again(tmp_path):
    path, written = written_scan(tmp_path)
    assert written == label(SECOND) != SECOND
    assert card_label.card_of(path, written) == SECOND
    # The same file by another spelling of its path.
    assert card_label.card_of(tmp_path / "x" / ".." / path.name, written) == SECOND
    assert card_label.card_of(path, label(THIRD)) is None


def test_a_name_that_is_in_the_file_itself_is_not_remembered(tmp_path):
    path, written = written_scan(tmp_path)
    write_scan(tmp_path, 1, scan(PLAIN), ["json"])
    assert card_label.card_of(path, written) is None
    assert card_label.card_of(path, PLAIN) is None


def test_a_file_that_changed_or_is_gone_gives_no_card(tmp_path):
    path, written = written_scan(tmp_path)
    state = path.stat()
    path.write_text(path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    os.utime(path, ns=(state.st_atime_ns, state.st_mtime_ns))
    assert card_label.card_of(path, written) is None   # the size
    path, written = written_scan(tmp_path)
    os.utime(path, ns=(0, 0))
    assert card_label.card_of(path, written) is None   # the time
    path, written = written_scan(tmp_path)
    path.unlink()
    assert card_label.card_of(path, written) is None


def test_a_saved_scan_of_this_process_is_sent_with_its_card(two_cards):
    hedy = create_app(two_cards).state.hedy
    ref, path = saved()
    assert SECOND not in path.read_text(encoding="utf-8")
    assert sent_card(hedy, ref) == hedy._cards()[SECOND]


def test_a_saved_scan_that_was_changed_is_sent_without_a_card(two_cards):
    hedy = create_app(two_cards).state.hedy
    ref, path = saved()
    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert sent_card(hedy, ref) is None


def test_a_saved_scan_of_an_earlier_process_is_sent_without_a_card(two_cards, monkeypatch):
    hedy = create_app(two_cards).state.hedy
    ref, _ = saved()
    monkeypatch.setattr(card_label, "FILES", card_label.WrittenFiles())
    assert sent_card(hedy, ref) is None


def test_a_saved_scan_whose_card_is_gone_is_sent_without_a_card(two_cards):
    hedy = create_app(two_cards).state.hedy
    ref, _ = saved(THIRD)
    assert sent_card(hedy, ref) is None


def test_an_imported_file_never_gives_a_card(two_cards):
    """Also when it is the very file this process wrote, copied back."""
    hedy = create_app(two_cards).state.hedy
    _, path = saved()
    copy = write_imported_scan(path.read_bytes(), datetime(2026, 1, 1, 11))
    assert sent_card(hedy, f"imported:{copy.name}") is None


@pytest.mark.parametrize("in_the_meta", [True, False])
def test_a_session_of_this_process_is_sent_with_its_card(two_cards, in_the_meta):
    hedy = create_app(two_cards).state.hedy
    ref, first = saved()
    write_scan(first.parent, 2, scan(SECOND), ["json"])
    write_session_meta(first.parent, SessionMeta(
        session_id=first.parent.name, started_at=AT, interval_minutes=5, formats=["json"], scan_count=2,
        status="completed", ended_at=AT, interface=SECOND if in_the_meta else None))
    data, _ = hedy._attach({"kind": "session", "ref": ref.rpartition("/")[0]}, Mapping())
    assert data["card"] == hedy._cards()[SECOND]
