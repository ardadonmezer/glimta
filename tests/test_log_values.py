"""No log line at WARNING or above carries a value: not a network's name,
not an address, not a path, not a word the user gave to something. A package
may write this log to a file (glimta.core.logline says what a line holds
instead).

Every marked call is reached with a marker in each free text it could
quote; the whole record is formatted as a handler writes it, traceback
included.
"""

from __future__ import annotations

import ast
import io
import json
import logging
import shutil
import os
import time
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import glimta
from glimta import i18n
from glimta.core import dirs, hedy_store, inplace, intro, walktests
from glimta.core.capability import build_capabilities
from glimta.core.anonymise import Mapping
from glimta.core.hedy_request import InvalidTurns
from glimta.core.history_source import LocalFilesystemSource
from glimta.core.license_client import ContractError, ServerUnreachable
from glimta.core.logline import failure, kind_of, own_name
from glimta.core.recording import scans_root
from glimta.core.scan_schema import InvalidScanRecord, ScanRecordError, SchemaFromNewerGlimta
from glimta.core.scanner import iwtext
from glimta.core.scanner.base import Scanner
from glimta.core.scanner.errors import InterfaceGone, IwFailed, UnknownInterface
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshot_report import area_report
from glimta.core.snapshots import (
    AREA_META_NAME,
    SITE_META_NAME,
    SITE_META_SCHEMA,
    list_areas,
    list_sites,
    list_snapshots,
    sites_root,
)
from glimta.web import autoscan
from glimta.web.app import _closing_scan_networks, _closing_snapshot_aps, create_app
from glimta.web.run_errors import StorageFailed, log_run_error
from glimta.web.snapshot_runner import _safe_connection
from glimta.web.walktest_runner import WalkTestSession

#: In every value a line could quote. Not a word of the program.
MARK = "Zq7Marker"
STAMP = "2026-09-11_10-00-00"


class _Lines(logging.Handler):
    """What a file handler would write, whole."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))


@pytest.fixture
def lines():
    handler, logger = _Lines(), logging.getLogger("glimta")
    logger.addHandler(handler)
    yield handler.lines
    logger.removeHandler(handler)


def _clean(lines, *said):
    text = "\n".join(lines)
    assert lines, "nothing was logged: the path was not reached"
    assert MARK.lower() not in text.lower(), text
    assert "/home/" not in text and str(Path.home()) not in text, text
    assert "Traceback" not in text, text
    for words in said:
        assert words in text, text


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _record(**fields) -> str:
    """A scan record that is wrong and quotes the marker wherever it can."""
    from glimta.core import export

    record = json.loads(export.scan_to_json(MockScanner().scan().to_record()))
    record["source"] = record["interface"] = MARK
    for network in record["networks"]:
        network["ssid"] = network["vendor"] = network["bssid"] = MARK
        network["channel"] = {MARK: MARK}
    return json.dumps({**record, **fields})


BAD_FILES = {
    "not-json": '{"ssid": "' + MARK, "not-an-object": json.dumps([MARK]),
    "newer": json.dumps({"schema_version": 99, "ssid": MARK}),
    "wrong": _record, "wrong-types": lambda: _record(networks=MARK, scanned_at={MARK: MARK}),
}


@pytest.fixture(params=sorted(BAD_FILES))
def bad(request):
    text = BAD_FILES[request.param]
    return text() if callable(text) else text


# --- records on disk ----------------------------------------------------------


def test_the_history_listing(lines, bad):
    root = scans_root()
    _write(root / f"{MARK}-session" / "session-meta.json", bad)
    (root / f"{MARK}-orphan").mkdir()
    _write(root / "manual" / f"{MARK}.json", bad)
    _write(root / "imported" / f"{MARK}.json", bad)
    source = LocalFilesystemSource(root)
    assert all(entry["broken"] for entry in source.list_sessions())
    source.list_flat("manual")
    source.list_flat("imported")
    _clean(lines, "session (name left out) broken: record_missing", "imported/(name left out) broken: record_")


def _snapshot_tree(bad):
    areas = sites_root() / f"{MARK}-site" / "areas"
    _write(areas.parent / SITE_META_NAME, json.dumps(
        {"schema_version": SITE_META_SCHEMA, "site_id": f"{MARK}-site", "site_name": MARK, "created_at": "2026-09-11T10:00:00Z"}))
    _write(areas / f"{MARK}-broken" / AREA_META_NAME, bad)
    _write(sites_root() / f"{MARK}-broken" / SITE_META_NAME, bad)
    _write(areas / f"{MARK}-room" / "snapshots" / f"{MARK}-odd" / "snapshot-meta.json", bad)
    _write(areas / f"{MARK}-room" / "snapshots" / STAMP / "snapshot-meta.json", bad)
    return areas


def test_the_snapshot_listings(lines, bad):
    _snapshot_tree(bad)
    list_sites()
    list_areas(f"{MARK}-site")
    list_snapshots(f"{MARK}-site", f"{MARK}-room")
    _clean(lines, "a site is broken: record_", "an area is broken: record_", f"snapshot {STAMP} broken: record_",
           "snapshot (name left out) broken: record_")


def _area(client):
    return client.post("/api/snapshots", json={"action": "create_area", "name": MARK}).json()["area_id"]


def _finished_snapshot(client, app):
    """A real snapshot, one scan file of which a test then replaces."""
    area = _area(client)
    client.post("/api/snapshots/run", json={"action": "start", "area_id": area, "formats": ["json"]})
    app.state.snapshot._session.join(timeout=30)
    (folder,) = (sites_root() / "default" / "areas" / area / "snapshots").iterdir()
    return area, folder


def test_a_snapshots_scan_file(lines, bad):
    app = create_app(MockScanner())
    with TestClient(app) as client:
        area, folder = _finished_snapshot(client, app)
    _write(folder / "scan_03.json", bad)
    # The same snapshot under a name somebody gave it.
    shutil.copytree(folder, folder.parent / f"{MARK}-copy")
    meta = json.loads((folder / "snapshot-meta.json").read_text(encoding="utf-8"))
    _write(folder.parent / f"{MARK}-copy" / "snapshot-meta.json", json.dumps({**meta, "snapshot_id": f"{MARK}-copy"}))
    report = area_report("default", area)
    assert len(report.to_dict()["excluded"]) == 2
    _closing_snapshot_aps(sites_root(), "default", area, folder.name)
    _write(folder / "snapshot-meta.json", bad)
    _closing_snapshot_aps(sites_root(), "default", area, folder.name)
    _clean(lines, f"snapshot {folder.name} excluded: ", " in scan_03.json", "snapshot (name left out) excluded: ", f"closing snapshot {folder.name} broken: record_")


def test_a_walk_tests_files(lines, bad, tmp_path):
    folder = walktests.walktests_dir("default") / f"{MARK}-run"
    _write(folder / "walktest-meta.json", bad)
    walktests.list_walktests("default")
    area = tmp_path / f"{MARK}-room"
    _write(area / "scan_00.json", bad)
    _closing_scan_networks(area)
    _write(area / "samples.jsonl", '{"ssid": "' + MARK + "\n" + json.dumps({MARK: MARK}) + "\n")
    walktests.read_walk_samples(area)
    _clean(lines, "walk-test (name left out) broken: record_", "closing scan scan_00.json",
           "samples.jsonl: skipped an unreadable sample, line 2: ")


@pytest.mark.parametrize("error", [
    OSError(5, MARK, f"/home/{MARK}/scan_00.json"), SchemaFromNewerGlimta(MARK, 7),
    InvalidScanRecord([f"ssid has the wrong type: {MARK!r}"]), ValueError(MARK)], ids=lambda e: type(e).__name__)
def test_a_reader_whose_error_quotes_what_it_read(lines, monkeypatch, tmp_path, error):
    from glimta.web import app as app_module

    def read(data):
        raise error

    (tmp_path / "scan_00.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(app_module, "read_record", read)
    app_module._closing_scan_networks(tmp_path)
    _clean(lines, "closing scan scan_00.json", kind_of(error))
    if isinstance(error, ValueError):
        monkeypatch.setattr(walktests.WalkSample, "from_dict", read)
        (tmp_path / "samples.jsonl").write_text("{}\n", encoding="utf-8")
        walktests.read_walk_samples(tmp_path)
        _clean(lines, "samples.jsonl: skipped an unreadable sample, line 1: ValueError")


def test_the_routes_own_refusals(lines):
    """The handlers themselves, and the folders of a snapshot and a walk
    test that somebody gave a name of their own."""
    app = create_app(MockScanner())
    app.exception_handlers[walktests.BrokenWalktestAreaMeta](
        None, walktests.BrokenWalktestAreaMeta(f"/home/{MARK}", MARK, "record_missing"))
    app.exception_handlers[ScanRecordError](None, InvalidScanRecord([MARK, MARK]))
    with TestClient(app) as client:
        area, folder = _finished_snapshot(client, app)
        odd = folder.rename(folder.with_name(f"{MARK}-mine"))
        _write(odd / "scan_03.json", "{")
        area_report("default", area)
        _closing_snapshot_aps(sites_root(), "default", area, odd.name)
        _write(odd / "snapshot-meta.json", "{")
        _closing_snapshot_aps(sites_root(), "default", area, odd.name)
        client.post("/api/walktests/run", json={"area_ids": [area], "ceiling_s": 0.2,
                                                "environment_scan": False, "capture_mode": "single"})
        session = app.state.walktest._session
        session.join(timeout=30)
        run = walktests.walktests_dir("default") / session.meta.walktest_id
        meta = run / area / "area-meta.json"
        meta.write_text(json.dumps({**json.loads(meta.read_text(encoding="utf-8")), "scan_error": MARK,
                                    "scan_error_code": None}), encoding="utf-8")
        run.rename(run.with_name(f"{MARK}-run"))
        client.get(f"/api/walktests/{MARK}-run")
    _clean(lines, "BrokenWalktestAreaMeta (record_missing)", "InvalidScanRecord (problems: 2)",
           "snapshot (name left out) excluded: file_not_json in scan_03.json",
           "closing snapshot (name left out) excluded: ", "closing snapshot (name left out) broken: ",
           "walk-test (name left out): an area's legacy scan_error")


def test_what_the_page_asks_for(lines, bad):
    """The routes' own refusals: a record, a reference, a walk test."""
    root = scans_root()
    _write(root / "manual" / f"{MARK}.json", bad)
    with TestClient(create_app(MockScanner()), raise_server_exceptions=False) as client:
        _write(walktests.walktests_dir("default") / f"{MARK}-run" / "walktest-meta.json", bad)
        for ref in (f"manual:{MARK}.json", MARK, f"local:../../{MARK}"):
            client.get("/api/history/scan", params={"ref": ref})
        client.get(f"/api/walktests/{MARK}-run")
    _clean(lines, "history ref rejected: InvalidScanRef", "walk-test record broken: BrokenWalktestMeta (record_")


def test_a_conversation(lines, bad):
    ident = hedy_store.new().id
    _write(hedy_store.hedy_root() / f"{ident}.json", bad)
    hedy_store.list_conversations()
    _clean(lines, f"hedy conversation {ident} is unreadable: record_")


# --- the radio, the cards and the system ----------------------------------------


@pytest.mark.parametrize("source", [f"iw:{MARK}", f"/home/{MARK}/iw dev {MARK} link", f"mock:{MARK}.txt",
                                    f"/opt/{MARK} tools/iw dev", f"/opt/a {MARK}/iw dev", MARK])
def test_a_parser_over_what_was_heard(lines, source):
    def parser(text):
        raise ValueError(f"no frequency in {text!r}") from KeyError(text)

    with pytest.raises(Exception, match=MARK):
        iwtext.parsed(parser, MARK, source)
    _clean(lines, "could not be read: ValueError at glimta.core.scanner.iwtext:", "; from KeyError")


class _Raising:
    """A list that cannot be read: `error` for whoever goes over it."""

    def __init__(self, error):
        self.error = error

    def __iter__(self):
        raise self.error


ERRORS = [OSError(28, "full", f"/home/{MARK}/scan_00.json"), RuntimeError(MARK), KeyError(MARK),
          IwFailed(f"iw dev {MARK} scan", MARK, 240), UnknownInterface(MARK, [MARK]), InterfaceGone()]


@pytest.mark.parametrize("error", ERRORS, ids=lambda e: type(e).__name__)
def test_a_card_that_cannot_be_asked(lines, error):
    class Broken(MockScanner):
        broken = False

        def interfaces(self):
            if self.broken:
                raise error
            return super().interfaces()

    class NoBands(MockScanner):
        interfaces = Scanner.interfaces

        def card_bands(self):
            raise error

    scanner = Broken()
    app = create_app(scanner)
    scanner.broken = True
    app.state.gather_capabilities()
    with TestClient(app):
        assert app.state.hedy._cards() == {}
        app.state.hedy._card_token(MARK)
    if hasattr(error, "log_facts"):
        NoBands().interfaces()
        assert any("card bands could not be read" in line for line in lines)

    def reader(interface):
        raise error

    _safe_connection(reader, MARK)
    build_capabilities(interfaces=_Raising(error), scan_interface=MARK, card_bands={}, radio=reader,
                       authorised=None, blocked_by=None, activity=None, has_records=False)
    log_run_error(logging.getLogger("glimta.web.test"), "a run failed", error)
    _clean(lines, "capability inputs could not be gathered: ", "the connection could not be read for a snapshot: ",
           "a run failed: ")


def test_what_hedy_cannot_read(lines):
    app = create_app(MockScanner())
    service = app.state.hedy

    def broken(*args, **kwargs):
        raise OSError(5, MARK, f"/home/{MARK}/area-meta.json")

    service._records = replace(service._records, places=broken, sites=broken, areas=broken)
    service._cards = broken
    service._site_name(MARK)
    service._area_names(MARK)
    service._card_map({"capabilities": {"adapters": []}})
    service._card_token(MARK)
    with pytest.raises(Exception, match="payload_refused"):
        service._learn_stored_places(None)
    _clean(lines, "the name of a site could not be read: OSError (EIO) at glimta.", "the turn was refused: OSError (EIO)")


def test_the_place_of_a_value_that_was_not_sent(lines):
    """A block read from a stored conversation can hold any key."""
    service, mapping = create_app(MockScanner()).state.hedy, Mapping()
    mapping.token_for_ssid(MARK)
    data = {"networks": [{MARK: {f"my {MARK}": [MARK]}}]}
    with pytest.raises(Exception, match="payload_refused"):
        service._check_data({"conversation": [{"data": data}]}, mapping)
    _clean(lines, "a name at conversation[0].data.networks[0].(key left out).(key left out)[0]")


def test_what_a_measurement_for_hedy_meets(lines, monkeypatch):
    """The scan, the reading after it, the series, its end and its card."""
    app = create_app(MockScanner())
    service, measure = app.state.hedy, app.state.hedy._measurements

    def broken(*args, **kwargs):
        raise OSError(13, MARK, f"/home/{MARK}/x")

    def storage(*args, **kwargs):
        raise StorageFailed("write_denied") from OSError(13, MARK, f"/home/{MARK}/x")

    monkeypatch.setattr(app.state.link_service, "link", broken)
    measure.scan(None)
    monkeypatch.setattr(app.state.autoscan, "start", storage)
    with pytest.raises(Exception, match="measurement_unavailable"):
        measure.start_series(5, MARK, 2, None)

    service._cards = broken
    conversation = hedy_store.new()
    conversation.measurement = {"interface": MARK}
    service._card_measured_on(conversation)
    service._check_data({}, None)
    monkeypatch.setattr(service, "_load", broken)
    service._finish_series(conversation.id, "r1", "s1", ("failed", None), False)
    monkeypatch.setattr(service, "_send", lambda *args: None)
    service._measurements = replace(measure, scan=broken)
    service._measure_once(conversation, "r1", MARK, None, None)
    _clean(lines, "no link reading after the measurement scan: PermissionError", "the series could not be started: Storage",
           "the card list could not be read: PermissionError", "a finished measurement could not be handled: Perm",
           "the measurement scan failed: PermissionError")


def test_an_auto_scans_listener_and_a_copy_that_is_not_saved(lines, monkeypatch):
    app = create_app(MockScanner())

    def broken(*args, **kwargs):
        raise OSError(28, MARK, f"/home/{MARK}/manual")

    monkeypatch.setattr(app.state.autoscan, "record_manual_if_active", broken)
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 1000.0)
    with TestClient(app) as client:
        app.state.autoscan.start(5, ["json"], None, on_finish=broken)
        session, deadline = app.state.autoscan._session, time.monotonic() + 30
        while session.next_scan_at is None and time.monotonic() < deadline:
            time.sleep(0.005)  # the first turn holds the scan lock
        assert client.get("/api/scan").status_code == 200
        app.state.autoscan.stop()
        app.state.autoscan._session.join(timeout=30)
    _clean(lines, "the end listener failed: OSError (ENOSPC)", "could not be saved: OSError (ENOSPC)")


def test_a_run_that_fails(lines, monkeypatch):
    """The three runners, each with a failure that quotes a path."""
    def full(*args, **kwargs):
        raise OSError(28, "full", f"/home/{MARK}/x.json")

    monkeypatch.setattr(autoscan, "write_session_meta", full)
    monkeypatch.setattr("glimta.core.snapshot_capture.write_snapshot_scan", full)
    monkeypatch.setattr("glimta.web.walktest_runner.write_walktest_scan", full)
    app = create_app(MockScanner())
    with TestClient(app) as client:
        client.post("/api/autoscan", json={"action": "start", "interval_minutes": 5, "formats": ["json"]})
        app.state.autoscan._session.join(timeout=30)
        area = _area(client)
        client.post("/api/snapshots/run", json={"action": "start", "area_id": area, "formats": ["json"]})
        app.state.snapshot._session.join(timeout=30)
        client.post("/api/walktests/run", json={"area_ids": [area], "ceiling_s": 0.2,
                                                "environment_scan": True, "capture_mode": "single"})
        app.state.walktest._session.join(timeout=30)
        monkeypatch.setattr(WalkTestSession, "_run_one_area", full)
        client.post("/api/walktests/run", json={"area_ids": [area], "ceiling_s": 0.2,
                                                "environment_scan": True, "capture_mode": "single"})
        app.state.walktest._session.join(timeout=30)
    _clean(lines, "auto-scan ", "snapshot ", "closing scan failed: OSError (ENOSPC) at glimta.", "walk-test ")


def test_a_file_in_use_and_a_folder_that_is_not_reported(lines, monkeypatch, tmp_path):
    """Windows' two: the retries of a write, and a missing known folder."""
    tries = []

    def replacing(tmp, target):
        tries.append(1)
        if len(tries) < 4:
            refused = PermissionError(13, "in use", f"/home/{MARK}/x")
            refused.winerror = 32
            raise refused

    monkeypatch.setattr(inplace.sys, "platform", "win32")
    monkeypatch.setattr(inplace.os, "replace", replacing)
    inplace.put_in_place(tmp_path / "a.tmp", tmp_path / f"{MARK}.json")
    tries.clear()
    inplace.put_in_place(tmp_path / "a.tmp", tmp_path / MARK / "scan_00.json")
    tries.clear()

    def once_refused():
        tries.append(1)
        if len(tries) < 4:
            raise PermissionError(13, "in use", f"/home/{MARK}/x")
        return "read"

    monkeypatch.setattr(inplace, "open", lambda *a, **k: io.StringIO(once_refused()), raising=False)
    monkeypatch.setattr(Path, "unlink", lambda self, *a, **k: replacing(self, self))
    monkeypatch.setattr(inplace, "READ_RETRY_BUDGET_S", 5.0)
    inplace.read_text(tmp_path / f"{MARK}.json")
    tries.clear()
    inplace.read_bytes(tmp_path / f"{MARK}.json")
    tries.clear()
    inplace.remove_file(tmp_path / f"{MARK}.json")

    def rmtree(path, onexc=None, onerror=None):  # Python 3.11 has only the second
        try:
            replacing(path, path)
        except PermissionError as exc:
            if onexc is None:
                onerror(os.unlink, str(tmp_path / f"{MARK}.json"), (type(exc), exc, exc.__traceback__))
            else:
                onexc(os.unlink, str(tmp_path / f"{MARK}.json"), exc)

    tries.clear()
    (tmp_path / f"{MARK}.json").touch()
    # deleted by os.unlink itself, refused twice more first
    unlink = os.unlink
    monkeypatch.setattr(os, "unlink", lambda path: (replacing(path, path), unlink(path)))
    os.unlink.__name__ = "unlink"
    monkeypatch.setattr(inplace.shutil, "rmtree", rmtree)
    inplace.remove_tree(tmp_path)
    monkeypatch.setattr(dirs, "_warned", set())
    monkeypatch.setattr(dirs, "_known_folder", lambda folder_id: None)
    dirs._known_or_fallback("id", "Documents", Path(f"/home/{MARK}/Documents"))
    _clean(lines, "replacing (name left out) needed 3 retries", "reading (name left out)",
           "deleting (name left out)", "replacing scan_00.json needed 3 retries", "Documents")


def test_the_opening_that_cannot_be_remembered(lines, tmp_path):
    (tmp_path / MARK).write_text("a file where a folder should be", encoding="utf-8")
    assert not intro.mark_seen("0.2.0", tmp_path / MARK / "intro.json")
    _clean(lines, "could not remember the opening for 0.2.0: ")


def test_the_licence_refresh_and_a_listener(lines, monkeypatch):
    app = create_app(MockScanner())
    service = app.state.license_service

    def broken(*args, **kwargs):
        service._stop.set()
        raise OSError(13, "no", f"/home/{MARK}/license.json")

    monkeypatch.setattr(service, "refresh", broken)
    service._run(refresh_first=True)

    def listener(kind, running):
        raise RuntimeError(MARK)

    app.state.scan_activity.add_listener(listener)
    app.state.scan_activity.acquire("snapshot")
    _clean(lines, "licence refresh crashed: PermissionError (EACCES) at glimta.", "RuntimeError")


def test_what_the_server_the_kernel_and_a_folder_say(lines, monkeypatch, tmp_path):
    """A code and a reason from outside, the kernel's words, a conversation
    that breaks the turn grammar, a file among the locale files."""
    from glimta.core.scanner import nl80211, real
    from glimta.web import hedy_service

    app = create_app(MockScanner())
    app.state.license_service._record(ContractError(MARK, 418, MARK))
    app.state.license_service._record(ContractError("rate_limited", 429, MARK))
    app.state.license_service._record(ServerUnreachable("tls", MARK))

    monkeypatch.setattr(real, "_text_warning_logged", False)
    try:
        raise nl80211.TableUnusable(nl80211.CAUSE_SOCKET, MARK) from OSError(13, MARK)
    except nl80211.TableUnusable as why:
        real._log_text_fallback(why)

    def broken(*args):
        raise InvalidTurns(f"a {MARK} turn", 3)

    monkeypatch.setattr(hedy_service, "build_request", broken)
    with pytest.raises(hedy_service.HedyFailure, match="invalid_turns"):
        app.state.hedy._body(hedy_store.new(), None)

    (tmp_path / f"{MARK}.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr(i18n, "LOCALES_DIR", tmp_path)
    assert i18n.available() == []
    _clean(lines, "licence server: ContractError (unknown code, HTTP 418)",
           "licence server: ContractError (rate_limited, HTTP 429)", "licence server: ServerUnreachable (tls)",
           "TableUnusable (socket); from PermissionError (EACCES)",
           "the turn grammar: InvalidTurns (turn 3) at ", "and is ignored: (name left out)")


# --- the words themselves ---------------------------------------------------------


def test_kind_and_place_name_the_failure_and_the_programs_own_calls():
    try:
        iwtext.parsed(lambda text: 1 / 0, "", "x")
    except Exception as exc:  # noqa: BLE001
        assert kind_of(exc) == "IwOutputUnreadable (command_failed)"
        assert failure(exc).startswith("IwOutputUnreadable (command_failed) at glimta.core.scanner.iwtext:")
        assert failure(exc).endswith("; from ZeroDivisionError")
    assert kind_of(IwFailed("iw", "x", 240)) == "IwFailed (command_failed, exit code 240)"
    assert kind_of(PermissionError(13, "x", "y")) == "PermissionError (EACCES)"
    assert kind_of(OSError("no number")) == "OSError"


@pytest.mark.parametrize("name", ["scan_00.json", "scan_10.anon.json", STAMP, f"{STAMP}_5min", f"{STAMP}_30sec-2",
                                  f"{STAMP}-3.csv", "session-meta.json", "site.json", "samples.jsonl"])
def test_a_name_the_program_gave_stays(name):
    assert own_name(name) == name


@pytest.mark.parametrize("name", ["kitchen", "site", "area", "home-meta.json", f"{STAMP} my flat.json", "scan_00 copy.json", "", f"{STAMP}\n"])
def test_any_other_name_is_left_out(name):
    assert own_name(name) == "(name left out)"


#: The ways a line is written at WARNING or above.
_LOUD = {"warning", "warn", "error", "exception", "critical", "fatal", "log"}
#: The functions whose answer a loud line may take as it is.
_SAFE_CALLS = {"kind_of", "failure", "described", "own_name", "locale_file"}
#: Every other thing a loud line takes today, by module: codes, counts, ids
#: this program makes, and names it chose. An addition is looked at by whoever
#: makes it - never a name, an address, a path, or a text that came from
#: outside (an exception's, a file's, the system's, the server's).
_LOOKED_AT = {
    "core/dirs.py": {"label"},
    "core/hedy_store.py": {"stem", "code"},
    "core/history_source.py": {"exc.code", "subdir", "code"},
    "core/inplace.py": {"what", "retries", "(clock() - start) * 1000"},
    "core/intro.py": {"version"},
    "core/package_store.py": {"folder.name", "exc.code", "place", "number"},  # ids made there (its _ID), and counts
    "core/securefile.py": {"count", "reason"},
    "core/snapshot_report.py": {"scans.code", "scans.file"},
    "core/snapshots.py": {"exc.code"},
    "core/walktests.py": {"exc.code", "SAMPLES_NAME", "number"},
    "messages.py": {"type(error).__name__", "reason_id", "missing.name", "surface"},
    "web/app.py": {"scans.code", "scans.file", "exc.code", "path.name", "exc.record_id"},
    "web/autoscan.py": {"self._meta.session_id"},
    "web/hedy_service.py": {"conversation_id", "failure.kind", "leak.what", "index", "leak.path", "entry['id']"},
    "web/run_errors.py": {"what"},
    "web/scan_activity.py": {"'beginning' if running else 'end'", "kind", "type(exc).__name__"},
}


def _loud_calls(source: str):
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _LOUD
                and "log" in ast.unparse(node.func.value).lower()):
            yield node


def _not_allowed(node: ast.Call, looked_at: set[str]) -> list[str]:
    """What a loud call has that it may not have."""
    if node.func.attr == "exception":
        return ["exception()"]
    found = [f"{keyword.arg}=" for keyword in node.keywords]
    words, *values = node.args[1:] if node.func.attr == "log" else node.args
    if not (isinstance(words, ast.Constant) and isinstance(words.value, str)):
        found.append(ast.unparse(words))
    for value in values:
        called = isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in _SAFE_CALLS
        if not called and ast.unparse(value) not in looked_at:
            found.append(ast.unparse(value))
    return found


def test_a_loud_line_takes_only_what_is_known_to_hold_no_value():
    """The rule for a call added later, in every module: kind_of() or
    failure() of an exception, own_name() of a name, and nothing else that is
    not listed above."""
    root = Path(glimta.__file__).parent
    calls, used = 0, {}
    for path in sorted(root.rglob("*.py")):
        name = path.relative_to(root).as_posix()
        for node in _loud_calls(path.read_text(encoding="utf-8")):
            calls += 1
            assert _not_allowed(node, _LOOKED_AT.get(name, set())) == [], f"{name}:{node.lineno}"
            used.setdefault(name, set()).update(map(ast.unparse, node.args))
    assert calls > 50 and len(used) > 15
    # Nothing stays listed that no line takes any more.
    assert {name: sorted(listed - used.get(name, set())) for name, listed in _LOOKED_AT.items()
            if listed - used.get(name, set())} == {}


@pytest.mark.parametrize("line", [
    'log.warning("x: %s", exc)', 'log.warning("x: %s", str(exc))', 'log.error("x: %s", one_line(why))',
    'log.warning("x: %s", path.name)', 'log.warning("x: %s", error.detail)', 'log.warning(f"x: {exc}")',
    'log.warning("x: %s" % exc)', 'log.exception("x")', 'log.error("x", exc_info=True)',
    'logging.getLogger("glimta").error("x: %s", name)', 'self._log.critical("x: %s", ssid)',
    'log.log(logging.ERROR, "x: %s", detail)', 'log.warning("%s: %s", kind_of(exc), exc.args[0])'])
def test_the_rule_refuses(line):
    (node,) = _loud_calls(line)
    assert _not_allowed(node, set())


@pytest.mark.parametrize("line", ['log.warning("x")', 'log.warning("x: %s", kind_of(exc))',
                                  'log.log(logging.ERROR, "x %s: %s", own_name(name), failure(exc))'])
def test_the_rule_allows(line):
    (node,) = _loud_calls(line)
    assert _not_allowed(node, set()) == []
