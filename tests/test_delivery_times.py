"""A record from outside whose "last heard" times are those of the delivery:
the page shows no age for its networks (glimta.core.scan_age.is_delivery,
GET /api/history/scan). Every record here is invented."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import package_records as records
from glimta.core.package import session_package
from glimta.core.package_store import PACKAGE_META_NAME
from glimta.core.recording import scans_root
from glimta.core.scan_age import is_delivery
from glimta.core.scan_schema import read_record
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from test_package_reader import remade
from test_page_ages import _OPEN, _READ
from test_page_pins import render

#: Seconds between the reading of the scan and each network's time: stamped by
#: one delivery, spread over a scan, and one delivery long before the reading.
DELIVERED = (0.021, 0.02, 0.023, 0.022)
HEARD = (0.4, 2.1, 3.7, 1.2)
OLD_DELIVERY = (40.001, 40.0, 40.003, 40.002)


def record(ages, source: str = "wifimanager:api37") -> dict:
    made = json.loads(json.dumps(records.scan(0, 1).to_record()))
    first = {**made["networks"][0], "associated": False}
    made["source"] = source
    made["networks"] = [
        {**first, "bssid": records.address(number), "last_seen_boottime_s": round(500 - age, 6), "age_s": age}
        for number, age in enumerate(ages, 1)]
    return made


def package(ages, basis: str | None, source: str = "wifimanager:api37") -> bytes:
    def edit(manifest, scans):
        manifest["source_platform"] = "android"
        manifest["meta"].pop("last_heard_basis")
        if basis is not None:
            manifest["meta"]["last_heard_basis"] = basis
        for scan in scans.values():
            scan.clear()
            scan.update(record(ages, source))
    if not (scans_root() / records.SESSION).exists():
        records.session()
    return remade(session_package(records.SESSION).data, edit)


@pytest.fixture
def client():
    with TestClient(create_app(MockScanner())) as client:
        yield client


def opened(client, raw: bytes, mode: str) -> str:
    answer = client.post("/api/history/import", params={"mode": mode}, content=raw)
    assert answer.status_code == 200, answer.json()
    return answer.json()["ref"]


def scan(client, ref: str) -> dict:
    answer = client.get("/api/history/scan", params={"ref": ref})
    assert answer.status_code == 200, answer.json()
    return answer.json()["scan"]


def shown(client, ref: str) -> list[bool]:
    """For each network, whether an age is shown."""
    return [entry is not None for entry in scan(client, ref)["ages"]["entries"]]


# --- the rule ------------------------------------------------------------------


@pytest.mark.parametrize("ages, delivered", [
    (DELIVERED, True), (OLD_DELIVERY, True), (HEARD, False),
    ((1.0, 1.01), True), ((1.0, 1.010001), False),   # at most 10 ms apart
    ((1.0,), False), ((), False),                     # one time cannot be told
])
def test_without_a_basis_the_times_say_it(ages, delivered):
    networks = read_record(record(ages)).result.networks if ages else []
    assert is_delivery(networks, "wifimanager", None) is delivered
    assert is_delivery(networks, None, None) is delivered
    for kind in ("iw", "mock", "wlanapi"):
        assert is_delivery(networks, kind, None) is False


def test_a_network_without_a_time_does_not_count():
    networks = read_record(record((1.0, 1.001, 9.0))).result.networks
    networks[2].last_seen_boottime_s = None
    assert is_delivery(networks, "wifimanager", None) is True
    networks[1].last_seen_boottime_s = None
    assert is_delivery(networks, "wifimanager", None) is False


@pytest.mark.parametrize("ages", [DELIVERED, HEARD])
def test_a_basis_settles_it(ages):
    networks = read_record(record(ages)).result.networks
    assert is_delivery(networks, "wifimanager", "delivered") is True
    assert is_delivery(networks, "wifimanager", "heard") is False


# --- what the server says ---------------------------------------------------------


@pytest.mark.parametrize("mode", ["view", "import"])
def test_a_scan_file(client, mode):
    for ages, wanted in ((DELIVERED, False), (HEARD, True)):
        assert shown(client, opened(client, json.dumps(record(ages)).encode(), mode)) == [wanted] * 4
    linux = json.dumps(record(DELIVERED, "iw:wlp0demo")).encode()
    assert shown(client, opened(client, linux, mode)) == [True] * 4


@pytest.mark.parametrize("mode", ["view", "import"])
@pytest.mark.parametrize("ages, basis, wanted", [
    (DELIVERED, "delivered", False), (HEARD, "delivered", False), (DELIVERED, "heard", True),
    (HEARD, "heard", True), (DELIVERED, None, False), (HEARD, None, True),
])
def test_a_package(client, mode, ages, basis, wanted):
    ref = opened(client, package(ages, basis), mode)
    if mode == "view":
        ref += "/0"
    assert shown(client, f"{ref}/1") == [wanted] * 4


def test_the_record_itself_is_as_it_was_and_the_warning_stands(client):
    """What was handed over 40 s before the reading was heard no later."""
    held = record(OLD_DELIVERY)
    got = scan(client, opened(client, json.dumps(held).encode(), "import"))
    assert [network["age_s"] for network in got["networks"]] == list(OLD_DELIVERY)
    assert got["ages"]["entries"] == [None] * 4 and got["ages"]["mostly_old"] is True


def test_a_record_measured_here_is_not_asked(client):
    folder = records.session()
    (folder / "scan_01.json").write_text(json.dumps(record(DELIVERED)), encoding="utf-8")
    assert shown(client, f"local:{records.SESSION}/1") == [True] * 4


def test_a_stored_record_whose_description_is_unreadable_goes_by_its_times(client):
    ref = opened(client, package(DELIVERED, "heard"), "import")
    meta = scans_root() / "imported" / ref.removeprefix("package:") / PACKAGE_META_NAME
    meta.write_text("{", encoding="utf-8")
    assert shown(client, f"{ref}/1") == [False] * 4


# --- what the page draws ------------------------------------------------------------


def test_the_page_shows_no_age_and_no_mark_and_keeps_the_warning():
    out = render("/history", _READ + _OPEN + f"""
    await w.openHistoryScan(await ref({json.dumps(record(OLD_DELIVERY))}));
    out.old = [rows(table), note.hidden];
    await w.openHistoryScan(await ref({json.dumps(record(DELIVERED))}));
    out.young = [rows(table), note.hidden];
    await w.openHistoryScan(await ref({json.dumps(record(HEARD))}));
    out.heard = rows(table).map((row) => row[1]);
""")
    unknown = [[f"{number:02x}", "-", None] for number in (1, 2, 3, 4)]
    assert (sorted(out["old"][0]), out["old"][1]) == (unknown, False)
    assert (sorted(out["young"][0]), out["young"][1]) == (unknown, True)
    assert sorted(out["heard"]) == ["0 s", "1 s", "2 s", "3 s"]
