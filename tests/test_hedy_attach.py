"""Session, snapshot and walk-test data in a Hedy conversation:
records built on disk in the per-test XDG_DATA_HOME, attached through POST
/api/hedy/turn, the fake licence server answering /v1/hedy."""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from glimta.core import hedy_store
from glimta.core.models import Network, ScanResult
from glimta.core.recording import SessionMeta, scans_root, write_scan, write_session_meta
from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import (
    DEFAULT_SITE_ID,
    SnapshotMeta,
    create_area,
    create_snapshot_dir,
    create_site,
    ensure_default_site,
    rename_site,
    sites_root,
    write_snapshot_meta,
    write_snapshot_scan,
)
from glimta.core.walktests import (
    WalkSample,
    WalktestAreaMeta,
    WalktestMeta,
    append_walk_sample,
    create_walktest_area_dir,
    create_walktest_dir,
    write_walktest_area_meta,
    write_walktest_meta,
)
from glimta.web.app import create_app

from test_hedy_api import activated, hedy_calls, ok, post
from test_license_client import (  # noqa: F401  (fixtures used by name)
    _no_proxy_from_the_environment,
    licence_server,
)

T0 = datetime(2026, 9, 29, 8, 0, 0, tzinfo=timezone.utc)
HOME_AP, NEIGHBOUR_AP, WARMUP_AP = "04:d9:f5:83:7a:50", "a4:2b:b0:1c:93:23", "02:11:22:3a:56:b5"
SSIDS = ("Ev Agi", "Komsu 5G", "WARMUP-ONLY")
_MAC = re.compile(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|\b[0-9a-f]{12}\b")


def sent(at: datetime) -> str:
    """A record time as a block carries it: this machine's zone, to the minute."""
    return at.astimezone().replace(second=0, microsecond=0).isoformat(timespec="minutes")


def said(text: str) -> dict:
    """A Hedy answer whose one summary item is ``text``."""
    return {"answer": {"summary": [{"text": text, "label": "observed", "sources": []}],
                       "observations": [], "recommendations": [], "uncertainties": []}}


def _net(bssid, ssid, signal=-55.0, channel=36, band="5", last_seen=0.0):
    return Network(bssid=bssid, ssid=ssid, hidden=False, band=band, channel=channel, signal_dbm=signal,
                   last_seen_boottime_s=last_seen)


#: The card the records below were taken on.
CARD = "wlp2s0"


def _scan(at: datetime, networks, interface=None) -> ScanResult:
    return ScanResult(networks=networks, interface=interface or CARD, source=f"iw:{interface or CARD}",
                      scanned_at=at.isoformat(timespec="seconds"))


def write_session(session_id="2026-09-29_10-00-00_5min", scans=3, status="completed", formats=("json",),
                  started=T0):
    folder = scans_root() / session_id
    folder.mkdir(parents=True)
    for index in range(1, scans + 1):
        at = started + timedelta(minutes=5 * (index - 1))
        write_scan(folder, index, _scan(at, [_net(HOME_AP, "Ev Agi", -50.0 - index),
                                             _net(NEIGHBOUR_AP, "Komsu 5G", -70.0)]), list(formats))
    write_session_meta(folder, SessionMeta(
        session_id=session_id, started_at=started.isoformat(), interval_minutes=5, formats=list(formats),
        scan_count=scans, status=status,
        ended_at=None if status == "running" else (started + timedelta(minutes=5 * scans)).isoformat()))
    return session_id


def write_session_at(instants, session_id="2026-07-15_12-00-00_5min"):
    """A session whose scans were taken at the given instants, in order."""
    folder = scans_root() / session_id
    folder.mkdir(parents=True)
    for index, at in enumerate(instants, start=1):
        write_scan(folder, index, _scan(at, [_net(HOME_AP, "Ev Agi", -50.0 - index),
                                             _net(NEIGHBOUR_AP, "Komsu 5G", -70.0)]), ["json"])
    write_session_meta(folder, SessionMeta(
        session_id=session_id, started_at=instants[0].isoformat(), interval_minutes=5, formats=["json"],
        scan_count=len(instants), status="completed", ended_at=instants[-1].isoformat()))
    return session_id


def write_snapshot(site_id, area_id, started=datetime(2026, 9, 29, 11, 0, 0), scans=3, warmup=1,
                   status="done", connection=True, started_at=None):
    folder = create_snapshot_dir(site_id, area_id, started)
    for turn in range(warmup + scans):
        networks = [_net(HOME_AP, "Ev Agi", -52.0, last_seen=100.0 + turn),
                    _net(NEIGHBOUR_AP, "Komsu 5G", -71.0, last_seen=100.0 + turn)]
        if turn < warmup:
            networks.append(_net(WARMUP_AP, "WARMUP-ONLY", -40.0, last_seen=100.0))
        write_snapshot_scan(folder, turn, _scan(started.replace(tzinfo=timezone.utc) + timedelta(seconds=3 * turn),
                                                networks), ["json"])
    start = started.replace(tzinfo=timezone.utc)
    meta = SnapshotMeta(
        snapshot_id=folder.name, site_id=site_id, area_id=area_id, area_name="Salon",
        started_at=started_at or start.isoformat(timespec="seconds"),
        ended_at=None if status == "running" else (start + timedelta(seconds=30)).isoformat(timespec="seconds"),
        status=status, abort_reason=None, planned_scans=warmup + scans, warmup_scans=warmup,
        scan_count=scans, formats=["json"], interface=CARD, source_platform="linux", device_label=None)
    write_snapshot_meta(folder, meta)
    return folder.name


def _sample(at: datetime, bssid=HOME_AP, ssid="Ev Agi", signal=-55.0) -> WalkSample:
    return WalkSample(at_utc=at.isoformat(timespec="seconds"), connected=True, bssid=bssid, signal_dbm=signal,
                      signal_avg_dbm=signal, tx_bitrate_mbps=433.3, rx_bitrate_mbps=866.7, tx_retries=1,
                      tx_failed=0, beacon_loss=0, rx_bytes=1000, tx_bytes=500, associated_at_boottime_s=100.0,
                      ssid=ssid, freq_mhz=5180)


def write_walktest(site_id, area_ids, started=datetime(2026, 9, 29, 12, 0, 0), status="done", started_at=None,
                   roam_ssid="Ev Agi", without=()):
    """Eight samples 5 s apart in each area; those numbered in `without` are not taken."""
    folder = create_walktest_dir(site_id, started)
    start = started.replace(tzinfo=timezone.utc)
    for n, area_id in enumerate(area_ids):
        area_dir = create_walktest_area_dir(folder, area_id)
        area_start = start + timedelta(minutes=2 * n)
        for i in (i for i in range(8) if i not in without):
            # the second area roams to the neighbour's AP half way
            bssid = NEIGHBOUR_AP if (n == 1 and i >= 4) else HOME_AP
            append_walk_sample(area_dir, _sample(area_start + timedelta(seconds=5 * i), bssid=bssid,
                                                 ssid=roam_ssid if bssid == NEIGHBOUR_AP else "Ev Agi",
                                                 signal=-55.0 - 3 * n - i))
        write_walktest_area_meta(area_dir, WalktestAreaMeta(
            area_id=area_id, area_name="(copy)", site_id=site_id,
            started_at=area_start.isoformat(timespec="seconds"),
            ended_at=(area_start + timedelta(seconds=40)).isoformat(timespec="seconds"),
            sample_count=8, ended_by="user", connection_segments=[]))
    write_walktest_meta(folder, WalktestMeta(
        walktest_id=folder.name, site_id=site_id, started_at=started_at or start.isoformat(timespec="seconds"),
        ended_at=(start + timedelta(minutes=5)).isoformat(timespec="seconds"), status=status,
        interface=CARD, planned_areas=list(area_ids), area_status={a: "done" for a in area_ids},
        capture_mode="single", duration_cap_s=600.0))
    return folder.name


@pytest.fixture()
def server(monkeypatch, licence_server):
    monkeypatch.setenv("GLIMTA_SERVER_URL", licence_server.url)
    return licence_server


#: Windows: the zones local_zone pins, in the POSIX form the C runtime reads
#: from its own TZ. The runtime knows only US daylight-saving dates, so each
#: pin is checked against the zone database at the instants used here.
#: The string sets the runtime's standard offset, its daylight flag and its
#: zone names, but not its daylight bias (how far summer time moves the
#: clock): that keeps the value the process had - one hour where the
#: machine's own zone has summer time, 0 where it has none (a hosted runner
#: in UTC), which puts summer time an hour off. So the pin sets the bias to
#: one hour itself and puts back the value it found.
_CRT_ZONES = {"Europe/Stockholm": "CET-1CEST", "America/New_York": "EST5EDT"}
_ZONE_CHECKS = (T0, datetime(2026, 7, 15, 10, 0, 0, tzinfo=timezone.utc),
                datetime(2027, 1, 15, 10, 0, 0, tzinfo=timezone.utc))


def _ucrt():
    """ucrtbase, the C runtime whose localtime Python's astimezone() uses,
    with the calls the pin makes typed, and its daylight bias in seconds:
    the cell its own accessor __dstbias() points at."""
    import ctypes

    ucrt = ctypes.CDLL("ucrtbase")
    ucrt._wputenv_s.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p)
    ucrt._wgetenv.argtypes = (ctypes.c_wchar_p,)
    ucrt._wgetenv.restype = ctypes.c_wchar_p
    ucrt.__dstbias.restype = ctypes.POINTER(ctypes.c_long)
    return ucrt, ucrt.__dstbias().contents


def _crt_local_zone():
    """local_zone where there is no time.tzset() (Windows): the C runtime's
    TZ is set and its _tzset() called - ucrtbase, whose localtime Python's
    astimezone() uses - and its daylight bias set to one hour. TZ, what
    _tzset() derives from it and the bias are restored after the test, also
    when the test raised."""
    from zoneinfo import ZoneInfo

    ucrt, bias = _ucrt()
    before, bias_before = ucrt._wgetenv("TZ") or "", bias.value

    def pin(name):
        assert ucrt._wputenv_s("TZ", _CRT_ZONES[name]) == 0
        ucrt._tzset()
        bias.value = -3600
        for at in _ZONE_CHECKS:
            assert at.astimezone().utcoffset() == at.astimezone(ZoneInfo(name)).utcoffset(), (name, at)

    try:
        yield pin
    finally:
        ucrt._wputenv_s("TZ", before)
        # With TZ unset, _tzset() reads the machine's own zone and its bias
        # again, so the bias found is put back after it, not before.
        ucrt._tzset()
        bias.value = bias_before


@pytest.fixture()
def local_zone():
    """Pins this process's local zone: local_zone("Europe/Stockholm"). TZ and
    time.tzset() are restored after the test, so the machine's own zone and
    today's date no longer decide what a test sees."""
    if not hasattr(time, "tzset"):
        yield from _crt_local_zone()
        return
    patch = pytest.MonkeyPatch()

    def pin(name):
        patch.setenv("TZ", name)
        time.tzset()

    yield pin
    patch.undo()
    time.tzset()


@pytest.fixture()
def site():
    meta = create_site("Ev")
    salon = create_area(meta.site_id, "Ayse'nin odasi").area_id
    mutfak = create_area(meta.site_id, "Mutfak").area_id
    return meta.site_id, salon, mutfak


@pytest.fixture()
def api(server):
    activated()
    return TestClient(create_app(MockScanner()))


def turn(api, server, attach, text="what do you see?", conversation_id=None, reply=None):
    server.answer("POST", "/v1/hedy", 200, ok(reply or said("ok")))
    body = {"text": text, "attach": attach}
    if conversation_id:
        body["conversation_id"] = conversation_id
    response = post(api, "/api/hedy/turn", body)
    assert response.status_code == 200, response.text
    return response.json(), hedy_calls(server)[-1]["json"]


def assert_private(body: dict, extra=()):
    blob = json.dumps(body)
    for name in SSIDS:
        assert json.dumps(name) not in blob, name
    for name in ("Ayse", "odasi", "Mutfak", "wlp2s0", "wlx025a563e91c4", "phy", *extra):
        assert name not in blob, name
    for bssid in (HOME_AP, NEIGHBOUR_AP, WARMUP_AP):
        assert bssid not in blob and bssid.replace(":", "") not in blob
    assert not _MAC.search(blob)


# --- session ---------------------------------------------------------------------------


def test_a_session(api, server, local_zone):
    local_zone("Europe/Stockholm")
    session_id = write_session(scans=3)
    view, body = turn(api, server, {"kind": "session", "ref": f"local:{session_id}"}, text="Ev Agi drops?")
    block = body["conversation"][0]["data"]
    assert body["kind"] == "session"
    assert set(block) >= {"networks", "session", "findings"}
    assert block["session"]["scan_count"] == 3 and len(block["session"]["scans"]) == 3
    # local_hhmm is the machine's own clock: the first scan is 08:00 UTC on a summer-time day
    assert block["session"]["scans"][0]["local_hhmm"] == "10:00"
    assert body["conversation"][0]["text"] == "network_1 drops?"
    # When the session ran is sent: its meta's times, in the machine's own zone, with the offset.
    assert block["session"]["started_at"] == sent(T0)
    assert block["session"]["ended_at"] == sent(T0 + timedelta(minutes=15))
    assert_private(body, extra=(session_id,))
    card = view["items"][0]["data"]
    assert card["kind"] == "session" and card["ref"] == f"local:{session_id}"
    assert (card["scan_count"], card["duration_s"], card["started_at"]) == (3, 600.0, T0.isoformat())
    assert card["captured_at"] == (T0 + timedelta(minutes=10)).isoformat(timespec="seconds")
    assert card["network_count"] == 2
    stored = hedy_store.load(view["id"]).data_sources[0]
    assert stored["kind"] == "session" and stored["ref"] == f"local:{session_id}"


@pytest.mark.parametrize("zone, july, january", [
    ("Europe/Stockholm", ("12:00", "+02:00"), ("11:00", "+01:00")),
    ("America/New_York", ("06:00", "-04:00"), ("05:00", "-05:00")),
])
def test_session_times_take_each_instants_own_offset(api, server, local_zone, zone, july, january):
    """A July scan and a January scan in one session, sent in one call: each
    is in the machine's zone with its OWN offset - summer time for the one,
    winter time for the other - whatever today's date is. A zone taken once
    from now() is one fixed offset and puts one of them an hour off."""
    local_zone(zone)
    summer = datetime(2026, 7, 15, 10, 0, 0, tzinfo=timezone.utc)
    winter = datetime(2027, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    session_id = write_session_at([summer, winter])
    _, body = turn(api, server, {"kind": "session", "ref": f"local:{session_id}"})
    session = body["conversation"][0]["data"]["session"]
    assert [scan["local_hhmm"] for scan in session["scans"]] == [july[0], january[0]]
    assert session["started_at"] == f"2026-07-15T{july[0]}{july[1]}"
    assert session["ended_at"] == f"2027-01-15T{january[0]}{january[1]}"


@pytest.mark.windows_only(reason="__dstbias: the Windows C runtime's daylight bias (ucrtbase)")
def test_a_pinned_zone_does_not_take_the_daylight_bias_of_the_machines_own_zone():
    """Where the machine's own zone has no summer time (a hosted runner in
    UTC) the C runtime's daylight bias is 0, and a pin that left it there put
    summer time an hour off. Here the bias is put to 0 first: each zone pinned
    through the fixture's own code then gives the zone database's offsets at
    the fixture's check instants, and TZ and the bias are what they were
    once the fixture is torn down."""
    from zoneinfo import ZoneInfo

    ucrt, bias = _ucrt()
    tz_found, bias_found = ucrt._wgetenv("TZ"), bias.value
    try:
        for name in _CRT_ZONES:
            bias.value = 0
            steps = _crt_local_zone()
            next(steps)(name)
            offsets = [at.astimezone().utcoffset() for at in _ZONE_CHECKS]
            assert offsets == [at.astimezone(ZoneInfo(name)).utcoffset() for at in _ZONE_CHECKS], name
            next(steps, None)
            assert (ucrt._wgetenv("TZ"), bias.value) == (tz_found, 0), name
    finally:
        ucrt._wputenv_s("TZ", tz_found or "")
        ucrt._tzset()
        bias.value = bias_found


@pytest.mark.windows_only(reason="__dstbias: the Windows C runtime's daylight bias (ucrtbase)")
def test_the_zone_pin_puts_tz_and_the_bias_back_also_when_the_test_raised():
    """The fixture's teardown, driven by hand: after a test that ended and
    after one that raised, TZ and the daylight bias are what they were
    before the fixture - from a bias of 0, which the pin changes, and from
    the one the process had."""
    ucrt, bias = _ucrt()
    tz_found, bias_found = ucrt._wgetenv("TZ"), bias.value
    try:
        for start in (0, bias_found):
            for name in _CRT_ZONES:
                bias.value = start
                ended = _crt_local_zone()
                next(ended)(name)
                assert bias.value == -3600
                next(ended, None)
                assert (ucrt._wgetenv("TZ"), bias.value) == (tz_found, start), (start, name)
                raised = _crt_local_zone()
                next(raised)(name)
                with pytest.raises(LookupError):
                    raised.throw(LookupError("the test failed"))
                assert (ucrt._wgetenv("TZ"), bias.value) == (tz_found, start), (start, name)
    finally:
        ucrt._wputenv_s("TZ", tz_found or "")
        ucrt._tzset()
        bias.value = bias_found


def test_a_single_scan_says_when_it_was_taken(api, server):
    """A recorded scan and the live one both carry "scanned_at", the
    scan's own time in the machine's zone with its offset."""
    from glimta.core.hedy_payload import local_time

    session_id = write_session(scans=3)
    _, body = turn(api, server, {"kind": "scan", "ref": f"local:{session_id}/2"})
    block = body["conversation"][0]["data"]
    assert body["kind"] == "scan" and "session" not in block
    assert block["scanned_at"] == sent(T0 + timedelta(minutes=5))
    assert_private(body, extra=(session_id,))

    assert api.get("/api/scan").status_code == 200
    _, body = turn(api, server, {"kind": "live"})
    live = api.app.state.service.last_result
    assert body["conversation"][0]["data"]["scanned_at"] == local_time(live.scanned_at)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}[+-]\d{2}:\d{2}",
                        body["conversation"][0]["data"]["scanned_at"])
    # ... and the preview shows what would be sent.
    preview = api.post("/api/hedy/preview", content=json.dumps({"text": "x", "attach": {"kind": "live"}}),
                       headers={"Content-Type": "application/json"}).json()["body"]
    assert preview["conversation"][0]["data"]["scanned_at"] == local_time(live.scanned_at)


# --- which card took the record ----------------------------------------------------------------


def _cards_of(body: dict) -> dict:
    return {adapter["card"]: adapter for adapter in body["capabilities"]["adapters"]}


def test_a_live_scan_names_the_card_that_took_it(api, server):
    assert api.get("/api/scan").status_code == 200
    _, body = turn(api, server, {"kind": "live"})
    block = body["conversation"][0]["data"]
    # The token is the one the capability object of the SAME request marks as in use.
    assert re.fullmatch(r"card_\d+", block["card"])
    assert _cards_of(body)[block["card"]]["in_use"] is True
    assert_private(body)


def test_records_of_a_card_this_machine_does_not_have_say_null(api, server, site):
    """The records below were taken on wlp2s0; the mock machine has no such
    card. "card" is there, and null - never the name, never a guess."""
    site_id, salon, mutfak = site
    session_id = write_session(scans=3)
    attaches = [
        {"kind": "scan", "ref": f"local:{session_id}/2"},
        {"kind": "session", "ref": f"local:{session_id}"},
        {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": write_snapshot(site_id, salon)},
        {"kind": "walktest", "site_id": site_id, "walktest_id": write_walktest(site_id, [salon, mutfak])},
    ]
    for attach in attaches:
        _, body = turn(api, server, attach)
        block = body["conversation"][0]["data"]
        assert "card" in block and block["card"] is None, attach["kind"]
        assert_private(body)


def test_records_name_the_card_that_took_them(server, site):
    """On a machine that has the card (the two-card desk: wlp2s0 is card_1)
    every kind of record carries its token, and the token is an adapter of
    the request's own capability object."""
    from fixture_files import FIXTURES

    activated()
    desk = TestClient(create_app(MockScanner(dev_fixture=FIXTURES / "ax210-ax56-iw-dev-paired.txt",
                                             phy_fixture=FIXTURES / "ax210-ax56-iw-phy-paired.txt")))
    site_id, salon, mutfak = site
    session_id = write_session(scans=3)
    attaches = [
        {"kind": "scan", "ref": f"local:{session_id}/2"},
        {"kind": "session", "ref": f"local:{session_id}"},
        {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": write_snapshot(site_id, salon)},
        {"kind": "walktest", "site_id": site_id, "walktest_id": write_walktest(site_id, [salon, mutfak])},
    ]
    for attach in attaches:
        _, body = turn(desk, server, attach)
        block = body["conversation"][0]["data"]
        assert block["card"] == "card_1", attach["kind"]
        assert "6" in _cards_of(body)["card_1"]["bands"]   # the 6 GHz card, by the object's own numbering
        assert_private(body)                               # ... and still no interface name anywhere


@pytest.mark.parametrize("same_process", [True, False])
def test_records_with_a_label_name_their_card_only_to_the_process_that_wrote_them(
        server, site, tmp_path, monkeypatch, same_process):
    """The files say "card 1"; which card that is, only the process that
    wrote them knows."""
    from glimta.core import card_label

    card = "wlx" + "02" * 6
    monkeypatch.setattr("test_hedy_attach.CARD", card)
    dev = tmp_path / "dev.txt"
    dev.write_text(f"phy#0\n\tInterface wlan0\n\t\tifindex 3\n\t\ttype managed\n"
                   f"\tInterface {card}\n\t\tifindex 4\n\t\ttype managed\n")
    activated()
    desk = TestClient(create_app(MockScanner(dev_fixture=dev)))
    site_id, salon, mutfak = site
    session_id = write_session(scans=3)
    attaches = [
        {"kind": "scan", "ref": f"local:{session_id}/2"},
        {"kind": "session", "ref": f"local:{session_id}"},
        {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": write_snapshot(site_id, salon)},
        {"kind": "walktest", "site_id": site_id, "walktest_id": write_walktest(site_id, [salon, mutfak])},
    ]
    if not same_process:
        monkeypatch.setattr(card_label, "FILES", card_label.WrittenFiles())
    token = desk.app.state.hedy._cards()[card]
    for attach in attaches:
        _, body = turn(desk, server, attach)
        assert body["conversation"][0]["data"]["card"] == (token if same_process else None), attach["kind"]
        assert_private(body, (card,))


@pytest.mark.parametrize("scans", [0, 1])
def test_a_session_with_fewer_than_two_scans_is_invalid(api, server, scans):
    session_id = write_session(scans=scans)
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": {"kind": "session", "ref": f"local:{session_id}"}})
    assert response.status_code == 400
    assert response.json()["error"] == {"kind": "attach_invalid", "reason": "too_few_scans",
                                        "message_key": "web.hedy_error_attach_too_few_scans", "params": {}}
    assert hedy_calls(server) == []


def test_a_session_with_a_missing_scan_counts_the_readable_ones(api, server):
    session_id = write_session(scans=2)
    (scans_root() / session_id / "scan_02.json").unlink()
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": {"kind": "session", "ref": f"local:{session_id}"}})
    assert response.status_code == 400 and response.json()["error"]["reason"] == "too_few_scans"


@pytest.mark.parametrize("ref, kind", [
    ("local:nope", "attach_not_found"),
    ("local:../manual", "attach_not_found"),
    ("local:a/b", "attach_not_found"),
    ("manual:x", "attach_not_found"),
    (None, "attach_not_found"),
])
def test_a_session_ref_that_names_nothing(api, server, ref, kind):
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": {"kind": "session", "ref": ref}})
    assert response.status_code == 400 and response.json()["error"]["kind"] == kind
    assert response.json()["error"]["message_key"] == "web.hedy_error_attach_not_found"


def test_a_session_ref_that_climbs_back_in_is_refused(api, server):
    """A path that would lead back to a real session is still not an id."""
    session_id = write_session(scans=2)
    for ref in (f"local:manual/../{session_id}", f"local:./{session_id}"):
        response = post(api, "/api/hedy/turn", {"text": "x", "attach": {"kind": "session", "ref": ref}})
        assert response.status_code == 400 and response.json()["error"]["kind"] == "attach_not_found"
    assert hedy_calls(server) == []


def test_snapshot_and_walktest_ids_that_climb_back_in_are_refused(api, server, site):
    site_id, salon, _ = site
    snapshot_id = write_snapshot(site_id, salon)
    walktest_id = write_walktest(site_id, [salon])
    for attach in (
        {"kind": "snapshot", "site_id": site_id, "area_id": f"../areas/{salon}", "snapshot_id": snapshot_id},
        {"kind": "snapshot", "site_id": f"{site_id}/.", "area_id": salon, "snapshot_id": snapshot_id},
        {"kind": "walktest", "site_id": site_id, "walktest_id": f"../walktests/{walktest_id}"},
    ):
        response = post(api, "/api/hedy/turn", {"text": "x", "attach": attach})
        assert response.status_code == 400 and response.json()["error"]["kind"] == "attach_not_found", attach
    assert hedy_calls(server) == []


def test_a_session_with_a_broken_meta_is_unreadable(api, server):
    session_id = write_session(scans=2)
    (scans_root() / session_id / "session-meta.json").write_text("{")
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": {"kind": "session", "ref": f"local:{session_id}"}})
    assert response.json()["error"] == {"kind": "attach_unreadable", "reason": "record_not_json",
                                        "message_key": "web.hedy_error_attach_unreadable", "params": {}}


# --- snapshot --------------------------------------------------------------------------


def test_a_snapshot_reads_as_the_snapshots_page_reads_it(api, server, site):
    """The warm-up scan is detection_rate's reference frame, exactly as on
    the Snapshots page (area_report): N is the meta's scan_count. The networks
    and the findings are of the page's access points, so one that only the
    warm-up listed is among them: heard in none of the N, without a signal."""
    site_id, salon, _ = site
    snapshot_id = write_snapshot(site_id, salon, scans=3, warmup=1)
    view, body = turn(api, server, {"kind": "snapshot", "site_id": site_id, "area_id": salon,
                                    "snapshot_id": snapshot_id})
    block = body["conversation"][0]["data"]
    assert body["kind"] == "snapshot"
    assert block["snapshot"]["n"] == 3
    assert all(ap["scans"] == 3 for ap in block["snapshot"]["aps"])
    mapping = hedy_store.load(view["id"]).mapping
    warmup_token = next(t for t, b in mapping.aps.items() if b == WARMUP_AP)
    assert [n["ap"] for n in block["networks"]] == [ap["ap"] for ap in block["snapshot"]["aps"]]
    assert {n["ap"]: n["signal_dbm"] for n in block["networks"]}[warmup_token] is None
    assert sum(b["total"] for b in block["findings"]["results"]["density.band"]["value"]["per_band"].values()) == 3
    # present in the table at the warm-up, never freshly heard: 0/N, as the page shows it
    assert {ap["ap"]: ap["heard"] for ap in block["snapshot"]["aps"]}[warmup_token] == 0
    # When it was taken is sent; the snapshot id - a folder name - is not.
    assert block["snapshot"]["started_at"] == sent(datetime(2026, 9, 29, 11, 0, tzinfo=timezone.utc))
    # ended 30 s later: the same minute, the seconds are not sent
    assert block["snapshot"]["ended_at"] == sent(datetime(2026, 9, 29, 11, 0, 30, tzinfo=timezone.utc))
    assert block["snapshot"]["ended_at"] == block["snapshot"]["started_at"]
    assert_private(body, extra=(snapshot_id,))
    card = view["items"][0]["data"]
    assert card["kind"] == "snapshot" and card["network_count"] == 3
    assert card["ref"] == {"site_id": site_id, "area_id": salon, "snapshot_id": snapshot_id}
    assert (card["area_name"], card["scan_count"]) == ("Ayse'nin odasi", 3)
    assert card["started_at"] == "2026-09-29T11:00:00+00:00"
    assert card["captured_at"] == "2026-09-29T11:00:09+00:00"  # the last measurement scan


def test_the_snapshot_numbers_are_the_area_reports(api, server, site):
    site_id, salon, _ = site
    snapshot_id = write_snapshot(site_id, salon, scans=3, warmup=1)
    view, body = turn(api, server, {"kind": "snapshot", "site_id": site_id, "area_id": salon,
                                    "snapshot_id": snapshot_id})
    page = api.get("/api/snapshots/area", params={"site_id": site_id, "area_id": salon}).json()
    mapping = hedy_store.load(view["id"]).mapping
    sent = {mapping.aps[ap["ap"]]: (ap["heard"], ap["scans"]) for ap in body["conversation"][0]["data"]["snapshot"]["aps"]}
    shown = {ap["bssid"]: (ap["heard"], ap["scans"]) for ap in page["aps"]}
    assert sent == shown


def test_a_snapshot_without_a_measurement_is_invalid(api, server, site):
    site_id, salon, _ = site
    snapshot_id = write_snapshot(site_id, salon, scans=0, warmup=1)
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": {
        "kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": snapshot_id}})
    assert response.status_code == 400 and response.json()["error"]["reason"] == "too_few_scans"


def test_an_unfinished_snapshot_is_invalid(api, server, site):
    site_id, salon, _ = site
    snapshot_id = write_snapshot(site_id, salon, status="aborted")
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": {
        "kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": snapshot_id}})
    assert response.json()["error"]["reason"] == "not_finished"
    assert response.json()["error"]["message_key"] == "web.hedy_error_attach_not_finished"


def test_a_snapshot_with_a_missing_scan_is_unreadable(api, server, site):
    site_id, salon, _ = site
    snapshot_id = write_snapshot(site_id, salon)
    from glimta.core.snapshots import sites_root
    (sites_root() / site_id / "areas" / salon / "snapshots" / snapshot_id / "scan_02.json").unlink()
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": {
        "kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": snapshot_id}})
    assert response.json()["error"] == {"kind": "attach_unreadable", "reason": "file_missing",
                                        "message_key": "web.hedy_error_attach_unreadable", "params": {}}


@pytest.mark.parametrize("override", [
    {"snapshot_id": "nope"}, {"snapshot_id": ".."}, {"area_id": "../.."}, {"site_id": "x/y"}, {"site_id": None},
])
def test_snapshot_ids_that_name_nothing(api, server, site, override):
    site_id, salon, _ = site
    attach = {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": write_snapshot(site_id, salon)}
    attach.update(override)
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": attach})
    assert response.status_code == 400 and response.json()["error"]["kind"] == "attach_not_found"


# --- walk test ---------------------------------------------------------------------------


def test_a_walktest_with_area_names_through_the_map(api, server, site):
    site_id, salon, mutfak = site
    walktest_id = write_walktest(site_id, [salon, mutfak])
    view, body = turn(api, server, {"kind": "walktest", "site_id": site_id, "walktest_id": walktest_id},
                      text="Is Mutfak worse than Ayse'nin odasi?",
                      reply=said("area_2 is weaker than area_1."))
    block = body["conversation"][0]["data"]
    assert body["kind"] == "walktest"
    assert [a["area"] for a in block["walktest"]["areas"]] == ["area_1", "area_2"]
    assert body["conversation"][0]["text"] == "Is area_2 worse than area_1?"
    # When the run started is sent; its id - a folder name - is not.
    assert block["walktest"]["started_at"] == sent(datetime(2026, 9, 29, 12, 0, tzinfo=timezone.utc))
    assert_private(body, extra=(walktest_id,))
    card = view["items"][0]["data"]
    assert card["kind"] == "walktest" and card["area_names"] == ["Ayse'nin odasi", "Mutfak"]
    assert card["ref"] == {"site_id": site_id, "walktest_id": walktest_id}
    assert (card["started_at"], card["capture_mode"]) == ("2026-09-29T12:00:00+00:00", "single")
    assert card["network_count"] is None and card["connected"] is None
    assert view["items"][1]["summary"][0]["text"] == "Mutfak is weaker than Ayse'nin odasi."


def test_a_walktest_says_how_old_its_closing_scans_are_and_its_page_does_not(api, server, site):
    """One area with a closing scan, one with a closing snapshot whose
    reference scan is not counted, one with neither."""
    site_id, salon, mutfak = site
    hall = create_area(site_id, "Hol").area_id
    walktest_id = write_walktest(site_id, [salon, mutfak, hall])
    folder = sites_root() / site_id / "walktests" / walktest_id
    old = [_net(HOME_AP, "Ev Agi"), _net(NEIGHBOUR_AP, "Komsu 5G"), _net(WARMUP_AP, "WARMUP-ONLY")]
    for network in old:
        network.age_s = 40.0
    write_scan(folder / salon, 0, _scan(T0, old), ["json"])
    snapshot_id = write_snapshot(site_id, mutfak)
    meta_file = folder / mutfak / "area-meta.json"
    meta_file.write_text(json.dumps({**json.loads(meta_file.read_text()), "snapshot_id": snapshot_id}))
    view, body = turn(api, server, {"kind": "walktest", "site_id": site_id, "walktest_id": walktest_id})
    areas = body["conversation"][0]["data"]["walktest"]["areas"]
    assert [(a["surroundings"] or {}).get("scans_by_freshness") for a in areas] == [
        {"fresh": 0, "stale": 1, "unknown": 0}, {"fresh": 0, "stale": 0, "unknown": 3}, None]
    # The route's own answer and the card of the conversation have no such key.
    assert "freshness" not in api.get(f"/api/walktests/{walktest_id}", params={"site_id": site_id}).text
    assert "freshness" not in json.dumps(view)


def test_area_tokens_continue_across_two_walktests(api, server, site):
    site_id, salon, mutfak = site
    first = write_walktest(site_id, [salon, mutfak])
    second = write_walktest(site_id, [mutfak], started=datetime(2026, 9, 30, 9, 0, 0))
    view, _ = turn(api, server, {"kind": "walktest", "site_id": site_id, "walktest_id": first})
    view, body = turn(api, server, {"kind": "walktest", "site_id": site_id, "walktest_id": second},
                      conversation_id=view["id"], text="And today's Mutfak?",
                      reply=said("area_4 is better than area_2; area_1 unchanged."))
    # area_3 is the site's name, learned after the first run's block (so
    # the first block is as it was); the second run's area comes after it.
    assert [a["area"] for a in body["conversation"][-1]["data"]["walktest"]["areas"]] == ["area_4"]
    # a name shared by two walk-tests stands for the newest
    assert body["conversation"][-1]["text"] == "And today's area_4?"
    mapping = hedy_store.load(view["id"]).mapping
    assert mapping.areas == {"area_1": "Ayse'nin odasi", "area_2": "Mutfak", "area_3": "Ev", "area_4": "Mutfak"}
    assert view["items"][-1]["summary"][0]["text"] == "Mutfak is better than Mutfak; Ayse'nin odasi unchanged."
    assert view["items"][2]["data"]["area_names"] == ["Mutfak"]
    for call in hedy_calls(server):
        assert_private(call["json"])


def test_an_unfinished_walktest_is_invalid(api, server, site):
    site_id, salon, _ = site
    walktest_id = write_walktest(site_id, [salon], status="aborted")
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": {
        "kind": "walktest", "site_id": site_id, "walktest_id": walktest_id}})
    assert response.json()["error"]["reason"] == "not_finished"


@pytest.mark.parametrize("override", [{"walktest_id": "nope"}, {"site_id": "nosite"}, {"walktest_id": "../x"}])
def test_walktest_ids_that_name_nothing(api, server, site, override):
    site_id, salon, _ = site
    attach = {"kind": "walktest", "site_id": site_id, "walktest_id": write_walktest(site_id, [salon])}
    attach.update(override)
    response = post(api, "/api/hedy/turn", {"text": "x", "attach": attach})
    assert response.status_code == 400 and response.json()["error"]["kind"] == "attach_not_found"


# --- every kind in one conversation ---------------------------------------------------------


def test_every_kind_in_one_conversation_sends_nothing_private(api, server, site):
    site_id, salon, mutfak = site
    api.get("/api/scan")
    api.get("/api/link")
    attaches = [
        {"kind": "live"},
        {"kind": "session", "ref": f"local:{write_session()}"},
        {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": write_snapshot(site_id, salon)},
        {"kind": "walktest", "site_id": site_id, "walktest_id": write_walktest(site_id, [salon, mutfak])},
    ]
    texts = ["bvj on wlp7s0, 04:d9:f5:83:7a:50?", "Ev Agi over time, on wlp7s0?",
             "Ev Agi in that room? a4:2b:b0:1c:93:23", "Mutfak vs Ayse'nin odasi on wlp7s0?"]
    cid = None
    for attach, text in zip(attaches, texts):
        view, body = turn(api, server, attach, conversation_id=cid, text=text)
        cid = view["id"]
        assert_private(body, extra=("bvj", "HauMfqt", "wlp7s0"))
    assert [i["data"]["kind"] for i in view["items"] if i["type"] == "user"] == [
        "scan", "session", "snapshot", "walktest"]
    assert re.fullmatch(r"Mutfak vs Ayse'nin odasi on card_\d\?", [i["text"] for i in view["items"] if i["type"] == "user"][3])


def test_names_only_the_records_hold_are_tokenised_in_the_question(api, server):
    """A name the attached record holds but its block does not carry is
    still a name: the snapshot's area, a network the walk was connected
    to that is neither the own network nor in a closing scan, and the
    record's site. Each kind in a conversation of its own, so it is that
    record that puts the name into the map."""
    site_id = create_site("Bahce Evi").site_id
    salon = create_area(site_id, "Ayse'nin odasi").area_id
    mutfak = create_area(site_id, "Mutfak").area_id
    snapshot = {"kind": "snapshot", "site_id": site_id, "area_id": salon,
                "snapshot_id": write_snapshot(site_id, salon)}
    walktest = {"kind": "walktest", "site_id": site_id,
                "walktest_id": write_walktest(site_id, [salon, mutfak], roam_ssid="Konuk Agi")}
    _, body = turn(api, server, snapshot, text="Ev Agi in Ayse'nin odasi at Bahce Evi, on wlp7s0?")
    assert_private(body, extra=("Ev Agi", "Bahce", "Evi"))
    assert re.fullmatch(r"network_\d+ in area_\d+ at area_\d+, on card_\d\?", body["conversation"][0]["text"])
    _, body = turn(api, server, walktest, text="Ev Agi or Konuk Agi in Mutfak at Bahce Evi, on wlp7s0?")
    assert_private(body, extra=("Ev Agi", "Konuk", "Bahce", "Evi"))
    assert re.fullmatch(r"network_\d+ or network_\d+ in area_\d+ at area_\d+, on card_\d\?",
                        body["conversation"][0]["text"])


# --- every stored place, attached or not -------------------------------------------------------


def test_every_stored_place_is_tokenised_in_a_typed_question(api, server, site):
    """A room of the attached record's site that the record does not hold,
    and another site with its room: all named in the question, all
    tokenised. The attached record's own places keep the numbers they had
    (its area, then its site); the rest are appended after them, site by
    site in id order, areas then site."""
    site_id, salon, mutfak = site
    create_area(create_site("Yazlik").site_id, "Teras")
    snapshot = {"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": write_snapshot(site_id, salon)}
    view, body = turn(api, server, snapshot, text="Mutfak at Ev, or Teras at Yazlik?")
    assert body["conversation"][0]["text"] == "area_3 at area_2, or area_4 at area_5?"
    assert_private(body, extra=("Teras", "Yazlik"))
    mapping = hedy_store.load(view["id"]).mapping
    assert mapping.areas == {"area_1": "Ayse'nin odasi", "area_2": "Ev", "area_3": "Mutfak", "area_4": "Teras",
                             "area_5": "Yazlik"}


def test_a_typed_place_is_tokenised_with_nothing_attached(api, server, site):
    """The first turn, no record attached: the stored places are still
    learned, so a room and a site typed before anything is attached are
    tokenised - and the preview shows the same text. A network name is not
    a place: with no record to bring it, it goes as typed."""
    text = "Is Mutfak at Ev slower than Komsu 5G?"
    preview = post(api, "/api/hedy/preview", {"text": text})
    assert preview.status_code == 200
    assert preview.json()["body"]["conversation"][0]["text"] == "Is area_2 at area_3 slower than Komsu 5G?"
    view, body = turn(api, server, None, text=text)
    assert body["conversation"][0]["text"] == "Is area_2 at area_3 slower than Komsu 5G?"
    assert hedy_store.load(view["id"]).mapping.areas == {"area_1": "Ayse'nin odasi", "area_2": "Mutfak", "area_3": "Ev"}
    assert "Mutfak" not in json.dumps(body) and "Ayse" not in json.dumps(body)


def test_place_tokens_of_the_attached_record_keep_their_numbers(api, server, site):
    """The two-walk-test flow above with a site nobody attaches: the first
    block's tokens and the site's are as before, the stored extras come
    after them, and the second run's area takes the next number."""
    site_id, salon, mutfak = site
    create_area(create_site("Yazlik").site_id, "Teras")
    first = write_walktest(site_id, [salon, mutfak])
    second = write_walktest(site_id, [mutfak], started=datetime(2026, 9, 30, 9, 0, 0))
    view, body = turn(api, server, {"kind": "walktest", "site_id": site_id, "walktest_id": first})
    assert [a["area"] for a in body["conversation"][0]["data"]["walktest"]["areas"]] == ["area_1", "area_2"]
    view, body = turn(api, server, {"kind": "walktest", "site_id": site_id, "walktest_id": second},
                      conversation_id=view["id"], text="And today's Mutfak, or Teras?",
                      reply=said("area_6 is better than area_2."))
    assert [a["area"] for a in body["conversation"][-1]["data"]["walktest"]["areas"]] == ["area_6"]
    assert body["conversation"][-1]["text"] == "And today's area_6, or area_4?"
    mapping = hedy_store.load(view["id"]).mapping
    assert mapping.areas == {"area_1": "Ayse'nin odasi", "area_2": "Mutfak", "area_3": "Ev", "area_4": "Teras",
                             "area_5": "Yazlik", "area_6": "Mutfak"}
    assert view["items"][-1]["summary"][0]["text"] == "Mutfak is better than Mutfak."
    for call in hedy_calls(server):
        assert_private(call["json"], extra=("Teras", "Yazlik"))


def test_the_default_site_lends_its_areas_and_not_its_stock_name(api, server):
    """The default site the app makes on first start is where a person who
    never made a site keeps every area: those areas are learned. Its stock
    name is not a name anyone chose and would match the word in a sentence;
    once renamed, the site is a place like any other."""
    ensure_default_site()
    create_area(DEFAULT_SITE_ID, "Mutfak")
    _, body = turn(api, server, None, text="Is Mutfak the Default?")
    assert body["conversation"][0]["text"] == "Is area_1 the Default?"
    rename_site(DEFAULT_SITE_ID, "Bahce Evi")
    _, body = turn(api, server, None, text="Is Mutfak at Bahce Evi the Default?")
    assert body["conversation"][0]["text"] == "Is area_1 at area_2 the Default?"


def test_an_unreadable_sites_tree_refuses_the_turn(api, server, site, caplog):
    """The places cannot be read: the turn is refused as our side's problem
    (the same answer as a data block that failed its last check), nothing
    is sent, nothing is saved - an existing conversation's file is as it
    was, a new one is not written - and the log names no place."""
    site_id, salon, _ = site
    view, _ = turn(api, server, {"kind": "snapshot", "site_id": site_id, "area_id": salon,
                                 "snapshot_id": write_snapshot(site_id, salon)})
    path = hedy_store.hedy_root() / f"{view['id']}.json"
    before, files = path.read_bytes(), sorted(hedy_store.hedy_root().iterdir())

    def unreadable():
        raise OSError(5, "Input/output error")

    service = api.app.state.hedy
    service._records = replace(service._records, places=unreadable)
    server.answer("POST", "/v1/hedy", 200, ok(said("never sent")))
    with caplog.at_level(logging.ERROR, logger="glimta.web.hedy_service"):
        for payload in ({"text": "Mutfak?", "conversation_id": view["id"]}, {"text": "Mutfak?"}):
            response = post(api, "/api/hedy/turn", payload)
            assert response.status_code == 500, response.text
            error = response.json()["error"]
            assert (error["kind"], error["message_key"]) == ("payload_refused", "web.hedy_error_our_side")
            assert post(api, "/api/hedy/preview", payload).status_code == 500
    assert len(hedy_calls(server)) == 1
    assert path.read_bytes() == before and sorted(hedy_store.hedy_root().iterdir()) == files
    assert "OSError (EIO)" in caplog.text and "the turn was refused" in caplog.text
    for name in ("Mutfak", "Ayse", "odasi", "Salon"):
        assert name not in caplog.text


# --- a name with letters outside ASCII -----------------------------------------------


def test_a_typed_name_with_letters_outside_ascii_matches_the_scanned_one(server, tmp_path):
    """iw prints "Hemmanätet" as ``Hemman\\xc3\\xa4tet``. The scan decodes it, so
    the name as a person types it is the name the map holds, and the typed
    question carries the network's placeholder - not the name."""
    escaped, name = r"Hemman\xc3\xa4tet", "Hemmanätet"
    scan = tmp_path / "scan.txt"
    scan.write_text(f"BSS {HOME_AP}(on wlp2s0)\n\tfreq: 2437\n\tsignal: -50.00 dBm\n\tSSID: {escaped}\n"
                    f"BSS {NEIGHBOUR_AP}(on wlp2s0)\n\tfreq: 2437\n\tsignal: -70.00 dBm\n\tSSID: Komsu 5G\n",
                    encoding="utf-8")
    link = tmp_path / "link.txt"
    link.write_text(f"Connected to {HOME_AP} (on wlp2s0)\n\tSSID: {escaped}\n\tfreq: 2437\n\tsignal: -50 dBm\n",
                    encoding="utf-8")
    activated()
    api = TestClient(create_app(MockScanner(scan_fixture=scan, link_fixture=link)))
    assert api.get("/api/scan").status_code == 200
    assert api.get("/api/link").status_code == 200
    _, body = turn(api, server, {"kind": "live"}, text=f"Why is {name} slower than Komsu 5G?")
    assert re.fullmatch(r"Why is network_\d+ slower than network_\d+\?", body["conversation"][0]["text"])
    blob = json.dumps(body)
    assert name not in blob and "Hemman" not in blob and escaped not in blob
    assert body["conversation"][0]["data"]["link"]["connected"] is True
