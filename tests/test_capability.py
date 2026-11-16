"""The capability object (glimta.core.capability) and
GET /api/capabilities.

The builder is pure, so most of this is a table: inputs in, object out. Then
a privacy sweep over the JSON - no interface name, MAC, phy name or SSID may
reach it - for the default mock and a recorded two-card machine, and the
endpoint itself."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core.capability import (
    MAX_SERIES_S,
    PAST_SCAN_SUPPORTS,
    REASON_CODES,
    RESULT_CODES,
    build_capabilities,
    card_tokens,
    failed_capabilities,
)
from glimta.core.scanner.iface import WirelessInterface
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.phy_parser import PhyBands, PhyChannel
from glimta.core.scanner.real import SCAN_VIA_DIRECT, RealScanner
from glimta.web.app import create_app

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def card(name, ifindex, phy="phy#0", ssid=None, bands=("2.4", "5")):
    return WirelessInterface(name=name, phy=phy, ifindex=ifindex, addr="ac:45:ef:31:3d:57",
                             type="managed", ssid=ssid, bands=list(bands) if bands else None)


PHY0 = PhyBands(phy="phy0", index=0, bands=["2.4", "5"], channels={
    "2.4": [PhyChannel(2412, 1, False, False, False), PhyChannel(2467, 12, False, True, False),
            PhyChannel(2484, 14, True, False, False)],
    "5": [PhyChannel(5180, 36, False, False, False), PhyChannel(5260, 52, False, True, True),
          PhyChannel(5900, 180, True, True, True)],
})

INTERNAL = card("wlp2s0", 3, "phy#0", ssid="zpd")
DONGLE = card("wlx025a563e91c4", 5, "phy#1")


def build(**over):
    inputs = dict(
        interfaces=[DONGLE, INTERNAL], scan_interface="wlp2s0", phys={0: PHY0},
        radio=lambda name: "on", authorised=True, scan_via="pkexec",
        running_as_root=False, activity=None, has_records=True,
    )
    inputs.update(over)
    return build_capabilities(**inputs)


def measurement(obj):
    return obj["tools"]["new_measurement"]


# --- the shape -----------------------------------------------------------------


def test_the_object_for_a_two_card_machine():
    obj = build()
    assert obj["capability_version"] == 1
    # stable order: ifindex, then name - the internal card (3) before the dongle (5)
    assert [a["card"] for a in obj["adapters"]] == ["card_1", "card_2"]
    first, second = obj["adapters"]
    assert first == {
        "card": "card_1", "in_use": True, "bands": ["2.4", "5"], "connected": True, "radio": "on",
        "channels": {"2.4": {"allowed": [1, 12], "radar": [], "no_ir": [12]},
                     "5": {"allowed": [36, 52], "radar": [52], "no_ir": [52]}},
    }
    assert second["in_use"] is False and second["connected"] is False
    assert second["channels"] is None  # no phy data for phy#1: unknown, not borrowed
    assert measurement(obj) == {"available": True, "reason": None, "retry_after_s": None,
                                "needs_authorisation": False, "series": True, "max_series_s": 3600}
    assert obj["tools"]["past_scan"] == {"available": True, "reason": None,
                                         "supports": ["scan", "session", "snapshot", "walktest"]}


def test_order_falls_back_to_the_name_without_an_ifindex():
    a, b = card("wlb", None), card("wla", None)
    obj = build(interfaces=[a, b], scan_interface="wla", phys={})
    assert [x["in_use"] for x in obj["adapters"]] == [True, False]


# --- new_measurement: reasons and their order --------------------------------------


@pytest.mark.parametrize("over, reason", [
    (dict(interfaces=[]), "no_adapter"),
    (dict(radio=lambda n: "off_soft" if n == "wlp2s0" else "on"), "wifi_off"),
    (dict(radio=lambda n: "off_hard" if n == "wlp2s0" else "on"), "wifi_off"),
    (dict(radio=lambda n: "off_soft" if n != "wlp2s0" else "on"), None),  # another card is off
    (dict(scan_interface=None, radio=lambda n: "off_soft"), "wifi_off"),  # none picked, all off
    (dict(scan_interface=None, radio=lambda n: "off_soft" if n == "wlp2s0" else "on"), None),
    (dict(activity="autoscan"), "device_busy"),
    (dict(activity="walktest"), "device_busy"),
    (dict(scan_via="direct", running_as_root=False), "permission_insufficient"),
    (dict(scan_via="direct", running_as_root=True), None),
    (dict(radio=lambda n: "unknown"), None),  # unknown is not off
])
def test_new_measurement_reason(over, reason):
    m = measurement(build(**over))
    assert m["reason"] == reason and m["available"] is (reason is None)
    assert m["series"] is (reason is None)
    assert m["max_series_s"] == (3600 if reason is None else None)


def test_precedence_no_adapter_then_wifi_off_then_busy_then_permission():
    off = lambda n: "off_soft"  # noqa: E731
    assert measurement(build(interfaces=[], activity="snapshot", scan_via="direct"))["reason"] == "no_adapter"
    assert measurement(build(radio=off, activity="snapshot", scan_via="direct"))["reason"] == "wifi_off"
    assert measurement(build(activity="snapshot", scan_via="direct"))["reason"] == "device_busy"


@pytest.mark.parametrize("authorised, needs", [(True, False), (False, True), (None, None)])
def test_needs_authorisation(authorised, needs):
    assert measurement(build(authorised=authorised))["needs_authorisation"] is needs


def test_no_records_means_no_past_scan():
    assert build(has_records=False)["tools"]["past_scan"] == {
        "available": False, "reason": "no_data", "supports": list(PAST_SCAN_SUPPORTS)}


def test_supports_is_the_contract_list_also_when_failed():
    # 5.7.4: the record kinds this platform has at all - all four on Linux,
    # recorded or not, and in the minimal object too.
    assert PAST_SCAN_SUPPORTS == ("scan", "session", "snapshot", "walktest")
    assert failed_capabilities()["tools"]["past_scan"]["supports"] == list(PAST_SCAN_SUPPORTS)


def test_a_builder_failure_is_the_failed_object():
    def broken(name):
        raise RuntimeError("sysfs exploded")

    obj = build(radio=broken)
    assert obj == failed_capabilities()
    assert measurement(obj)["reason"] == "failed" and obj["tools"]["past_scan"]["reason"] == "failed"


def test_the_code_lists_are_closed_and_cover_what_the_builder_says():
    src = (Path(__file__).resolve().parents[1] / "glimta" / "core" / "capability.py").read_text()
    assert "PROPOSED" not in src  # no_data is settled (contract v1.3, 5.7.4)
    assert REASON_CODES == ("permission_missing", "permission_insufficient", "location_off", "wifi_off",
                            "throttled", "not_foreground", "device_busy", "no_adapter", "failed", "no_data")
    assert RESULT_CODES == ("completed", "partial", "user_declined", "failed")
    src = (Path(__file__).resolve().parents[1] / "glimta" / "core" / "capability.py").read_text()
    for said in re.findall(r'reason = "([a-z_]+)"', src):
        assert said in REASON_CODES


# --- privacy ----------------------------------------------------------------------

_MAC = re.compile(r"(?i)\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b")


def _private(obj, names, ssids=()) -> list[str]:
    text = json.dumps(obj)
    leaks = [n for n in names if n in text]
    leaks += [s for s in ssids if f'"{s}"' in text]
    if _MAC.search(text):
        leaks.append("mac")
    if "phy" in text:
        leaks.append("phy")
    return leaks


def test_the_builder_writes_no_name_mac_phy_or_ssid():
    obj = build()
    assert _private(obj, ["wlp2s0", "wlx025a563e91c4"], ["zpd"]) == []


class _TwoCardIw:
    """iw for the two-card machine of 2026-09-17: dev and phy recordings."""

    def __init__(self):
        self.dev = (FIXTURES / "ax210-ax56-iw-dev-paired.txt").read_text(encoding="utf-8")
        self.phy = (FIXTURES / "ax210-ax56-iw-phy-paired.txt").read_text(encoding="utf-8")

    def __call__(self, argv, timeout=None):
        if argv[1:] == ["dev"]:
            return 0, self.dev, ""
        if argv[1:] == ["phy"]:
            return 0, self.phy, ""
        return 1, "", "unexpected command"


def two_card_app():
    scanner = RealScanner(runner=_TwoCardIw(), scan_via=SCAN_VIA_DIRECT, exists=lambda _p: True,
                          sysfs_net="/nonexistent/glimta-sysfs")
    return create_app(scanner)


@pytest.mark.parametrize("make, names, ssids", [
    (lambda: create_app(MockScanner()), [], []),
    (two_card_app, ["wlx025a563e91c4", "wlp2s0"], ["zpd"]),
])
def test_the_endpoint_leaks_nothing(make, names, ssids):
    app = make()
    listed = TestClient(app).get("/api/interfaces").json()["interfaces"]
    names = names or [i["name"] for i in listed]
    ssids = ssids or [i["ssid"] for i in listed if i["ssid"]]
    obj = TestClient(app).get("/api/capabilities").json()
    assert obj["adapters"], obj
    assert _private(obj, names, ssids) == []


# --- the endpoint -------------------------------------------------------------------


def test_the_endpoint_on_the_recorded_two_card_machine(monkeypatch):
    # Not root, decided here: a package build can run the suite as root.
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    obj = TestClient(two_card_app()).get("/api/capabilities").json()
    assert [a["card"] for a in obj["adapters"]] == ["card_1", "card_2"]
    assert all(a["channels"] is not None for a in obj["adapters"])  # both phys recorded
    assert all(a["radio"] == "unknown" for a in obj["adapters"])   # no sysfs root given
    # direct scanning, not root
    assert measurement(obj)["reason"] == "permission_insufficient"
    assert obj["tools"]["past_scan"]["reason"] == "no_data"


def test_the_endpoint_running_as_root_scans_directly(monkeypatch):
    """The same machine with the server running as root (uid 0): direct
    scanning needs no permission it lacks, so a new measurement is there."""
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    obj = TestClient(two_card_app()).get("/api/capabilities").json()
    assert measurement(obj)["reason"] is None
    assert measurement(obj)["available"] is True


def test_the_endpoint_sees_records_and_activity(tmp_path):
    from glimta.core.recording import scans_root

    app = create_app(MockScanner())
    client = TestClient(app)
    assert client.get("/api/capabilities").json()["tools"]["past_scan"]["available"] is False
    manual = scans_root() / "manual"
    manual.mkdir(parents=True)
    (manual / "2026-10-01_10-00-00.json").write_text("{}")
    assert client.get("/api/capabilities").json()["tools"]["past_scan"]["available"] is True
    assert app.state.scan_activity.acquire("snapshot")
    assert measurement(client.get("/api/capabilities").json())["reason"] == "device_busy"


def test_a_session_meta_alone_is_not_a_record():
    from glimta.core.recording import scans_root

    session = scans_root() / "2026-10-01_10-00-00_5min"
    session.mkdir(parents=True)
    (session / "session-meta.json").write_text("{}")
    obj = TestClient(create_app(MockScanner())).get("/api/capabilities").json()
    assert obj["tools"]["past_scan"]["available"] is False


def test_the_authorisation_answer_is_cached(monkeypatch):
    from glimta.core import authorize

    calls = []
    monkeypatch.setattr(authorize, "is_authorised", lambda: calls.append(1) or False)

    class PkexecMock(MockScanner):
        scan_via = "pkexec"

    client = TestClient(create_app(PkexecMock()))
    for _ in range(3):
        assert measurement(client.get("/api/capabilities").json())["needs_authorisation"] is True
    assert calls == [1]


def test_the_endpoint_is_get_only():
    client = TestClient(create_app(MockScanner()))
    assert client.post("/api/capabilities", content="{}", headers={"Content-Type": "application/json"}).status_code == 405
    assert client.get("/api/capabilities", headers={"Host": "evil.example"}).status_code == 421


# --- the in-use card by query -------------------------------------------------------


def test_the_query_names_the_card_in_use():
    client = TestClient(two_card_app())
    default = client.get("/api/capabilities").json()
    picked = client.get("/api/capabilities", params={"interface": "wlx025a563e91c4"}).json()
    other = client.get("/api/capabilities", params={"interface": "wlp2s0"}).json()
    # card_1 is wlp2s0 (ifindex 3), card_2 the dongle (ifindex 5)
    assert [a["in_use"] for a in picked["adapters"]] == [False, True]
    assert [a["in_use"] for a in other["adapters"]] == [True, False]
    assert sum(a["in_use"] for a in default["adapters"]) <= 1
    for obj in (picked, other):
        assert _private(obj, ["wlp2s0", "wlx025a563e91c4"], ["zpd"]) == []


@pytest.mark.parametrize("name", ["wlan9", "../etc", "wlp2s0 ", ""])
def test_an_unknown_card_is_400_and_not_echoed(name):
    response = TestClient(two_card_app()).get("/api/capabilities", params={"interface": name})
    assert response.status_code == 400
    body = response.json()
    assert set(body) == {"error"} and body["error"] and "_" not in body["error"]
    if name.strip():
        assert name.strip() not in response.text


def test_max_series_s_is_one_hour_while_a_series_is_possible():
    assert MAX_SERIES_S == 3600
    assert measurement(build())["series"] is True and measurement(build())["max_series_s"] == 3600
    off = measurement(build(activity="autoscan"))
    assert off["series"] is False and off["max_series_s"] is None
    assert measurement(failed_capabilities())["max_series_s"] is None
    src = (Path(__file__).resolve().parents[1] / "glimta" / "core" / "capability.py").read_text()
    assert src.count("3600") == 1  # one place


def test_card_tokens_number_the_cards_as_the_object_does():
    assert card_tokens([DONGLE, INTERNAL]) == {"wlp2s0": "card_1", "wlx025a563e91c4": "card_2"}
    obj = build()
    names = {"card_1": "wlp2s0", "card_2": "wlx025a563e91c4"}
    assert [names[a["card"]] for a in obj["adapters"] if a["in_use"]] == ["wlp2s0"]
