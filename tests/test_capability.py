"""The capability object (glimta.core.capability) and
GET /api/capabilities.

The builder is pure, so most of this is a table: inputs in, object out. Then
a privacy sweep over the JSON - no interface name, MAC, phy name or SSID may
reach it - for the default mock and a recorded two-card machine, and the
endpoint itself."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core import capability
from glimta.core.capability import (
    BLOCKED_BY_DEFAULT,
    BLOCKED_BY_REASONS,
    MAX_SERIES_S,
    PAST_SCAN_SUPPORTS,
    REASON_CODES,
    RESULT_CODES,
    build_capabilities,
    card_tokens,
    failed_capabilities,
)
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.phy import PhyBands, PhyChannel
from glimta.core.scanner.base import ScanRoute
from glimta.core.scanner.errors import IwFailed, ScanTimedOut
from glimta.core.scanner.mock import MockScanner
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
        interfaces=[DONGLE, INTERNAL], scan_interface="wlp2s0", card_bands={INTERNAL.name: PHY0},
        radio=lambda name: "on", authorised=True, blocked_by=None,
        activity=None, has_records=True,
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
    assert second["channels"] is None  # no bands for the dongle: unknown, not borrowed
    assert measurement(obj) == {"available": True, "reason": None, "retry_after_s": None,
                                "needs_authorisation": False, "series": True, "max_series_s": 3600}
    assert obj["tools"]["past_scan"] == {"available": True, "reason": None,
                                         "supports": ["scan", "session", "snapshot", "walktest"]}


def test_order_falls_back_to_the_name_without_an_ifindex():
    a, b = card("wlb", None), card("wla", None)
    obj = build(interfaces=[a, b], scan_interface="wla", card_bands={})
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
    (dict(blocked_by="needs_root"), "permission_insufficient"),  # direct, not root
    (dict(blocked_by="synth_blocked"), "permission_insufficient"),  # a code with no row
    (dict(blocked_by=None), None),
    (dict(radio=lambda n: "unknown"), None),  # unknown is not off
])
def test_new_measurement_reason(over, reason):
    m = measurement(build(**over))
    assert m["reason"] == reason and m["available"] is (reason is None)
    assert m["series"] is (reason is None)
    assert m["max_series_s"] == (3600 if reason is None else None)


def test_precedence_no_adapter_then_wifi_off_then_busy_then_permission():
    off = lambda n: "off_soft"  # noqa: E731
    assert measurement(build(interfaces=[], activity="snapshot", blocked_by="needs_root"))["reason"] == "no_adapter"
    assert measurement(build(radio=off, activity="snapshot", blocked_by="needs_root"))["reason"] == "wifi_off"
    assert measurement(build(activity="snapshot", blocked_by="needs_root"))["reason"] == "device_busy"


# --- what blocks a scan (blocked_by) and its table --------------------------------------


@pytest.mark.parametrize("blocked_by", ["needs_root", "synth_blocked"])
def test_no_adapter_wins_over_a_blocked_route(blocked_by):
    assert measurement(build(interfaces=[], blocked_by=blocked_by))["reason"] == "no_adapter"


@pytest.mark.parametrize("blocked_by", ["needs_root", "synth_blocked"])
def test_wifi_off_wins_over_a_blocked_route(blocked_by):
    assert measurement(build(radio=lambda n: "off_hard", blocked_by=blocked_by))["reason"] == "wifi_off"


@pytest.mark.parametrize("blocked_by", ["needs_root", "synth_blocked"])
def test_device_busy_wins_over_a_blocked_route(blocked_by):
    assert measurement(build(activity="autoscan", blocked_by=blocked_by))["reason"] == "device_busy"


@pytest.mark.parametrize("blocked_by", ["needs_root", "synth_blocked"])
def test_a_blocked_route_is_permission_insufficient_below_device_busy(blocked_by):
    """Below device_busy, where scan_via "direct" without root stood."""
    m = measurement(build(blocked_by=blocked_by))
    assert m["reason"] == "permission_insufficient" and m["available"] is False
    assert m["needs_authorisation"] is False   # the authorisation answer is another input


def test_needs_root_has_no_row_in_the_table_and_is_the_default_permission_insufficient():
    """Empty of this platform's codes: its "needs_root" has no row, so it is
    the default, the code a direct scan without root has always given."""
    assert "needs_root" not in BLOCKED_BY_REASONS
    assert BLOCKED_BY_DEFAULT == "permission_insufficient"
    assert measurement(build(blocked_by="needs_root"))["reason"] == "permission_insufficient"


def test_location_off_is_the_one_row_of_the_table():
    """The platform's location permission is off: a reason of its own."""
    assert BLOCKED_BY_REASONS == {"location_off": "location_off"}
    assert "location_off" in REASON_CODES


@pytest.mark.parametrize("code, reason", [
    ("location_off", "location_off"),
    ("location_of", "permission_insufficient"),  # not a word of the table
    ("LOCATION_OFF", "permission_insufficient"),
], ids=["the word", "misspelled", "upper case"])
def test_a_route_blocked_by_location_off_says_so_and_no_other_word_does(code, reason):
    """The route carries the word as given, and the endpoint gives its reason."""
    scanner = _SaysBlocked(code)
    assert scanner.probe_route().blocked_by == code
    m = measurement(TestClient(create_app(scanner)).get("/api/capabilities").json())
    assert m["reason"] == reason and m["available"] is False


def test_every_reason_the_table_can_give_is_a_closed_reason_code():
    assert BLOCKED_BY_DEFAULT in REASON_CODES
    assert set(BLOCKED_BY_REASONS.values()) <= set(REASON_CODES)
    assert all(isinstance(code, str) for code in BLOCKED_BY_REASONS)


def test_a_row_gives_its_code_and_a_code_without_one_the_default(monkeypatch):
    """A synthetic row, added to a copy of the table: the module's own table
    is left as it is."""
    original = capability.BLOCKED_BY_REASONS
    monkeypatch.setattr(capability, "BLOCKED_BY_REASONS", {**original, "synth_blocked": "location_off"})
    assert measurement(build(blocked_by="synth_blocked"))["reason"] == "location_off"
    assert measurement(build(blocked_by="synth_other"))["reason"] == "permission_insufficient"
    assert measurement(build(blocked_by="needs_root"))["reason"] == "permission_insufficient"
    assert original == {"location_off": "location_off"}


@pytest.mark.parametrize("root, reason", [(False, "permission_insufficient"), (True, None)],
                         ids=["not-root", "root"])
def test_the_endpoint_follows_the_direct_probe(root, reason):
    scanner = RealScanner(runner=_TwoCardIw(), scan_via=SCAN_VIA_DIRECT, exists=lambda _p: True,
                          sysfs_net="/nonexistent/glimta-sysfs", running_as_root=lambda: root)
    obj = TestClient(create_app(scanner)).get("/api/capabilities").json()
    assert measurement(obj)["reason"] == reason
    assert measurement(obj)["available"] is (reason is None)


class _SaysBlocked(MockScanner):
    """The mock, its probe saying what blocks the route (or nothing)."""

    def __init__(self, blocked_by):
        super().__init__()
        self._blocked_by = blocked_by

    def probe_route(self, interface=None):
        return ScanRoute("synth_route", blocked_by=self._blocked_by)


@pytest.mark.parametrize("euid", [0, 1000], ids=["root", "not-root"])
@pytest.mark.parametrize("blocked_by, reason", [(None, None), ("synth_blocked", "permission_insufficient")])
def test_the_endpoint_reads_the_probe_and_not_the_processs_user(monkeypatch, euid, blocked_by, reason):
    """Root-ness is the scanner's to read: whatever this process's user,
    the capability object says what the probe says."""
    monkeypatch.setattr(os, "geteuid", lambda: euid, raising=False)
    obj = TestClient(create_app(_SaysBlocked(blocked_by))).get("/api/capabilities").json()
    assert measurement(obj)["reason"] == reason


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
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)  # none on Windows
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
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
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

        def probe_route(self, interface=None):
            return ScanRoute("pkexec", None, "per_scan", True)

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


# --- what one gathering writes to the log ---------------------------------------
#
# A scanner failure (glimta.core.scanner.errors.ScannerError and its
# subclasses) is expected: the gathering's own record is one WARNING line
# naming the class and its fields, without a traceback. Anything else is
# unexpected and keeps its traceback. The gathering's own logger is pinned
# case by case; the scanner layer's records (parsed() in
# glimta.core.scanner.iwtext) once, for an unreadable phy listing.

APP_LOG = "glimta.web.app"
GATHER = "capability inputs could not be gathered"

#: `iw dev` for one card; no address line, nothing here needs one.
_ONE_CARD = "phy#0\n\tInterface wlan0\n\t\tifindex 3\n\t\twdev 0x1\n\t\ttype managed\n"
_ONE_PHY = "Wiphy phy0\n\tBand 1:\n\t\tFrequencies:\n\t\t\t* 2412.0 MHz [1] (20.0 dBm)\n"


class _Iw:
    """iw with one card; `dev` and `phy` answer as each case plants."""

    def __init__(self, dev=None, phy=None):
        self.dev, self.phy = dev, phy

    def __call__(self, argv, timeout=None):
        for name, planted, text in (("dev", self.dev, _ONE_CARD), ("phy", self.phy, _ONE_PHY)):
            if argv[1:] == [name]:
                if isinstance(planted, BaseException):
                    raise planted
                if isinstance(planted, tuple):
                    return planted
                return 0, text, ""
        return 1, "", "unexpected command"


def _timeout(argv=("iw",)):
    return subprocess.TimeoutExpired(list(argv), 15.0)


def _real(**iw):
    return RealScanner(iw_path="/test/iw", runner=_Iw(**iw), scan_via=SCAN_VIA_DIRECT,
                       exists=lambda _p: True, sysfs_net="/nonexistent/glimta-sysfs")


class _Raising(MockScanner):
    """The default mock, with list_interfaces() or raw_phy() raising."""

    def __init__(self, list_error=None, phy_error=None):
        super().__init__()
        self._list_error, self._phy_error = list_error, phy_error

    def list_interfaces(self):
        if self._list_error is not None:
            raise self._list_error
        return super().list_interfaces()

    def raw_phy(self):
        if self._phy_error is not None:
            raise self._phy_error
        return super().raw_phy()


def _break(monkeypatch, *targets):
    import glimta.core.scanner.iwtext as iwtext
    import glimta.core.scanner.phy_parser as phy_parser
    import glimta.core.scanner.real as real

    def broken(text):
        raise ValueError("planted parser failure")

    modules = {"iwtext": iwtext, "phy_parser": phy_parser, "real": real}
    for where, name in targets:
        monkeypatch.setattr(modules[where], name, broken)


def _gather_log(caplog, scanner):
    caplog.set_level(logging.DEBUG)
    client = TestClient(create_app(scanner))
    caplog.clear()
    reason = client.get("/api/capabilities").json()["tools"]["new_measurement"]["reason"]
    return reason, [r for r in caplog.records if r.name == APP_LOG]


def test_log_ordinary_gathering_writes_nothing(caplog):
    reason, records = _gather_log(caplog, _real())
    assert reason != "failed" and records == []
    assert [r for r in caplog.records if r.name.startswith("glimta")] == []


@pytest.mark.parametrize("dev", [(1, "", "nl80211 not found.\n"), (0, "", "")],
                         ids=["no-nl80211", "no-card-listed"])
def test_log_no_hardware_writes_nothing(caplog, dev):
    reason, records = _gather_log(caplog, _real(dev=dev))
    assert reason == "no_adapter" and records == []
    assert [r for r in caplog.records if r.name.startswith("glimta")] == []


def test_log_a_phy_timeout_at_the_iw_scanner_writes_nothing(caplog):
    """RealScanner.raw_phy() answers None for any ScannerError: no record,
    the bands are unknown and the object is not "failed"."""
    reason, records = _gather_log(caplog, _real(phy=_timeout()))
    assert reason != "failed" and records == []
    assert [r for r in caplog.records if r.name.startswith("glimta")] == []


@pytest.mark.parametrize("make, cls", [
    (lambda: _real(dev=FileNotFoundError("iw")), "IwNotFound"),
    (lambda: _real(dev=_timeout()), "ScanTimedOut"),
    (lambda: _real(dev=(1, "", "command failed: Operation not supported (-95)\n")), "IwFailed"),
    (lambda: _Raising(phy_error=ScanTimedOut(command="iw phy", timeout_s=15.0)), "ScanTimedOut"),
], ids=["iw-not-found", "card-list-timeout", "card-list-iw-error", "phy-timeout-raised"])
def test_log_an_expected_failure_is_one_line_without_a_traceback(caplog, make, cls):
    reason, records = _gather_log(caplog, make())
    assert reason == "failed"
    assert len(records) == 1
    (record,) = records
    assert record.levelno == logging.WARNING
    assert not record.exc_info
    assert record.getMessage().startswith(f"{GATHER}: {cls}(")
    assert "\n" not in record.getMessage()
    # Nothing else in the application logged for it either.
    assert [r for r in caplog.records if r.name.startswith("glimta")] == records


@pytest.mark.parametrize("breaks, cls_source", [
    ((("iwtext", "parse_iw_phy"), ("phy_parser", "parse_iw_phy")), "'iw phy'"),
    ((("real", "parse_iw_dev"),), "'/test/iw dev'"),
], ids=["phy-listing-unreadable", "card-list-unreadable"])
def test_log_unreadable_output_is_one_line_from_the_gathering(caplog, monkeypatch, breaks, cls_source):
    """The gathering's own record only: the scanner layer's own records
    (parsed(), glimta.core.scanner.iwtext) are that layer's, not pinned here."""
    _break(monkeypatch, *breaks)
    reason, records = _gather_log(caplog, _real())
    assert reason == "failed"
    (record,) = records
    assert record.levelno == logging.WARNING and not record.exc_info
    assert record.getMessage().startswith(f"{GATHER}: IwOutputUnreadable(command={cls_source}")


def test_log_an_unreadable_phy_listing_is_one_scanner_line_and_the_gatherings(caplog, monkeypatch):
    """Of the two readers of the phy listing, interfaces()' join swallows
    the failure (bands unknown) and writes its ERROR line; card_bands()
    raises without one, and the gathering writes its WARNING."""
    _break(monkeypatch, ("iwtext", "parse_iw_phy"), ("phy_parser", "parse_iw_phy"))
    reason, _ = _gather_log(caplog, _real())
    assert reason == "failed"
    records = [r for r in caplog.records if r.name.startswith("glimta")]
    assert [(r.name, r.levelno) for r in records] == [
        ("glimta.core.scanner.iwtext", logging.ERROR), (APP_LOG, logging.WARNING)]
    assert not any(r.exc_info for r in records)


@pytest.mark.parametrize("make", [
    lambda: _Raising(list_error=RuntimeError("planted")),
    lambda: _Raising(phy_error=RuntimeError("planted")),
], ids=["card-list", "phy-listing"])
def test_log_an_unexpected_exception_keeps_its_traceback(caplog, make):
    reason, records = _gather_log(caplog, make())
    assert reason == "failed"
    (record,) = records
    assert record.levelno == logging.WARNING
    assert record.exc_info and record.exc_info[0] is RuntimeError
    assert record.getMessage() == GATHER


def test_log_the_gatherings_line_is_the_errors_str_cut_at_200(caplog):
    """The line's helper (glimta.core.logline.one_line) folds line breaks
    before it cuts; a scanner error's str() repr's its fields and holds no
    raw break, so the line for an iw answer full of breaks is str() cut at
    200 characters with "..." - the same line as without the fold."""
    detail = "synthetic first line\r\n" + "synthetic next line\n" * 30
    _, records = _gather_log(caplog, _real(dev=(1, "", detail)))
    (record,) = records
    text = str(IwFailed(command="/test/iw dev", detail=detail.strip(), exit_code_from_iw=1))
    assert len(text) > 200 and "\n" not in text and "\r" not in text
    assert record.getMessage() == f"{GATHER}: {text[:200]}..."


def test_log_a_multi_line_iw_answer_stays_on_one_short_line(caplog):
    detail = "command failed: first line\n" + "second line\n" * 40
    _, records = _gather_log(caplog, _real(dev=(1, "", detail)))
    (record,) = records
    message = record.getMessage()
    assert "\n" not in message and not record.exc_info
    assert message.endswith("...") and len(message) <= len(GATHER) + 2 + 200 + 3
