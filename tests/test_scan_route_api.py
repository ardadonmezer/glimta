"""What the server says about the route a scan would take: GET/POST
/api/authorize, /api/interfaces' scan_route, the capability object's
needs_authorisation, and the startup line.

The rule under test: the server reads a probed route (Scanner.probe_route,
through glimta.web.app.scan_route_of) for `authorisation` and `can_grant`
only, and hands its `blocked_by` to the capability object (None, or a
code its one table turns into a reason); whether a permanent grant
exists is asked in one place (permanently_authorised in create_app), and
`can_revoke` follows the grant, whatever the route. The replies carry the
route's four fields by name, not `blocked_by`.

Every scanner here answers from a script (test_nm_route.FakeSystem plus
`iw dev`), and authorize.is_authorised is replaced in every test that
reaches it: nothing runs busctl, pkcheck or iw for real.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta.core import authorize
from glimta.core.scanner.base import NO_ROUTE, ScanRoute
from glimta.core.scanner.errors import NoInterfaceFound
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import RealScanner
from glimta.web import serve
from glimta.web.app import create_app, scan_route_of
from test_nm_route import FakeSystem, ok, refused
from test_serve import fake_uvicorn  # noqa: F401  (fixture used by name)
from scanner_seam import build_with

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
CARD = "wlp7s0"   # the card of fixtures/iw-dev-one-card.txt


class Machine(FakeSystem):
    """FakeSystem with `iw dev`, `iw phy` and `iw link` as well."""

    def __init__(self, dev: str = "iw-dev-one-card.txt", **kwargs):
        super().__init__(**kwargs)
        self.dev = (FIXTURES / dev).read_text(encoding="utf-8")

    def _answer(self, argv):
        if os.path.basename(argv[0]) == "iw":
            if argv[1:] == ["dev"]:
                return ok(self.dev)
            if argv[1:] == ["phy"]:
                return (1, "", "")
            if argv[-1] == "link":
                return ok("Not connected.\n")
        return super()._answer(argv)


def real(machine: Machine, scan_via: str = "auto") -> RealScanner:
    return RealScanner(runner=machine, scan_via=scan_via, exists=lambda _p: True, iw_path="iw",
                       sysfs_net="/nonexistent/glimta-sysfs", process_triple=lambda: "4242,123456,1000")


#: The four scanners the answers are written down for.
SCANNERS = {
    "mock": lambda: MockScanner(),
    "pkexec": lambda: real(Machine(), "pkexec"),
    "auto+nm": lambda: real(Machine()),
    "auto, no nm": lambda: real(Machine(version=refused())),
}
ROUTES = {
    "mock": {"route": None, "reason": None, "authorisation": "none", "can_grant": False},
    "pkexec": {"route": "pkexec", "reason": None, "authorisation": "per_scan", "can_grant": True},
    "auto+nm": {"route": "nm", "reason": None, "authorisation": "none", "can_grant": False},
    "auto, no nm": {"route": "pkexec", "reason": "no_nm", "authorisation": "per_scan", "can_grant": True},
}


@pytest.fixture
def grant(monkeypatch):
    """Sets what polkit says about the permanent grant; records each ask."""
    state = {"value": False, "asked": 0}

    def answer():
        state["asked"] += 1
        return state["value"]

    monkeypatch.setattr(authorize, "is_authorised", answer)
    return state


# --- GET /api/authorize ---------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SCANNERS))
@pytest.mark.parametrize("active", [True, False, None])
def test_the_authorisation_answer(name, active, grant):
    grant["value"] = active
    with TestClient(create_app(SCANNERS[name]())) as client:
        body = client.get("/api/authorize").json()
    route = ROUTES[name]
    assert body == {"active": active, "authorisation": route["authorisation"],
                    "can_grant": route["can_grant"], "can_revoke": active is True,
                    "reason": route["reason"]}


def test_a_grant_can_be_withdrawn_while_scans_go_through_networkmanager(grant):
    grant["value"] = True
    with TestClient(create_app(real(Machine()))) as client:
        body = client.get("/api/authorize").json()
    assert body["authorisation"] == "none" and body["can_grant"] is False
    assert body["can_revoke"] is True


def test_the_answer_is_asked_on_every_request(grant):
    with TestClient(create_app(MockScanner())) as client:
        for _ in range(3):
            client.get("/api/authorize")
    assert grant["asked"] == 3


@pytest.mark.parametrize("action", ["grant", "revoke"])
def test_a_command_that_went_through_answers_with_the_same_body(action, grant, monkeypatch):
    monkeypatch.setattr(authorize, "request_via_pkexec", lambda _action: None)
    grant["value"] = action == "grant"
    with TestClient(create_app(real(Machine(version=refused())))) as client:
        posted = client.post("/api/authorize", json={"action": action})
        status = client.get("/api/authorize").json()
    assert posted.status_code == 200
    assert posted.json() == status


# --- which card is probed ---------------------------------------------------------


class Recording(MockScanner):
    """The mock, remembering which card each probe was for."""

    def __init__(self, default: str | None = "wlx025a563e91c4"):
        super().__init__()
        self.default = default
        self.probed: list[str | None] = []

    def resolve_interface(self, requested=None):
        if requested is None and self.default is None:
            raise NoInterfaceFound()
        return requested or self.default

    def probe_route(self, interface=None):
        self.probed.append(interface)
        return ScanRoute("pkexec", None, "per_scan", True)


def test_the_card_asked_for_wins(grant):
    scanner = Recording()
    with TestClient(create_app(scanner)) as client:
        client.get("/api/authorize", params={"interface": "wlan9"})
    assert scanner.probed == ["wlan9"]


def test_then_the_last_scanned_card_then_the_default_then_none(grant):
    from glimta.core.models import ScanResult

    scanner = Recording(default="wlan1")
    app = create_app(scanner)
    with TestClient(app) as client:
        client.get("/api/authorize")
        app.state.service.last_result = ScanResult(networks=[], interface="wlan5", source="mock")
        client.get("/api/authorize")
        client.get("/api/interfaces")
        app.state.service.last_result = None
        scanner.default = None
        client.get("/api/authorize")
    assert scanner.probed == ["wlan1", "wlan5", "wlan5", None]


def test_the_capability_object_probes_the_same_card(grant):
    scanner = Recording()
    with TestClient(create_app(scanner)) as client:
        client.get("/api/capabilities", params={"interface": "wlx025a563e91c4"})
        client.get("/api/capabilities")
    # The card asked for, then the default (the mock's recording's card).
    assert scanner.probed == ["wlx025a563e91c4", "wlx025a563e91c4"]


# --- a scanner without the method ----------------------------------------------------


class _NoProbe:
    """A stand-in scanner that is not a Scanner and has no probe_route."""

    scan_via = None
    last_route = None

    def resolve_interface(self, requested=None):
        return requested or "wlan0"

    def interfaces(self):
        return []


def test_a_scanner_without_probe_route_answers_the_default():
    assert scan_route_of(_NoProbe(), "wlan0") == NO_ROUTE
    assert scan_route_of(_NoProbe(), None) == NO_ROUTE
    assert NO_ROUTE == ScanRoute(None, None, "none", False)


def test_the_server_does_not_fall_over_a_scanner_without_probe_route(grant):
    with TestClient(create_app(_NoProbe())) as client:
        body = client.get("/api/authorize").json()
        interfaces = client.get("/api/interfaces").json()
    assert body["authorisation"] == "none" and body["can_grant"] is False
    assert interfaces["scan_route"] == ROUTES["mock"]


# --- /api/interfaces ------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SCANNERS))
def test_the_interfaces_report_carries_the_route(name, grant):
    with TestClient(create_app(SCANNERS[name]())) as client:
        body = client.get("/api/interfaces").json()
    assert body["scan_route"] == ROUTES[name]
    # The setting stays beside it.
    assert body["scan_via"] == {"mock": None, "pkexec": "pkexec"}.get(name, "auto")
    assert grant["asked"] == 0   # the report asks nothing of polkit's grant


#: The keys of the two replies that carry a probed route. A field added to
#: ScanRoute is not one of them.
SCAN_ROUTE_KEYS = {"route", "reason", "authorisation", "can_grant"}
AUTHORIZE_KEYS = {"active", "authorisation", "can_grant", "can_revoke", "reason"}


class _Blocked(MockScanner):
    """The mock, its probe saying that something blocks the route."""

    def probe_route(self, interface=None):
        return ScanRoute("synth_route", "synth_reason", blocked_by="synth_blocked")


@pytest.mark.parametrize("make", [lambda: MockScanner(), _Blocked], ids=["mock", "blocked"])
def test_the_replies_keep_their_keys_whatever_the_probe_carries(make, grant):
    with TestClient(create_app(make())) as client:
        route = client.get("/api/interfaces").json()["scan_route"]
        status = client.get("/api/authorize").json()
    assert set(route) == SCAN_ROUTE_KEYS
    assert set(status) == AUTHORIZE_KEYS
    assert "blocked_by" not in route and "blocked_by" not in status


@pytest.mark.parametrize("action", ["grant", "revoke"])
def test_a_command_answers_with_the_same_keys_whatever_the_probe_carries(action, grant, monkeypatch):
    monkeypatch.setattr(authorize, "request_via_pkexec", lambda _action: None)
    with TestClient(create_app(_Blocked())) as client:
        posted = client.post("/api/authorize", json={"action": action})
    assert posted.status_code == 200
    assert set(posted.json()) == AUTHORIZE_KEYS


def test_a_blocked_route_is_reported_by_its_four_fields(grant):
    with TestClient(create_app(_Blocked())) as client:
        route = client.get("/api/interfaces").json()["scan_route"]
        status = client.get("/api/authorize").json()
    assert route == {"route": "synth_route", "reason": "synth_reason", "authorisation": "none",
                     "can_grant": False}
    assert status == {"active": False, "authorisation": "none", "can_grant": False, "can_revoke": False,
                      "reason": "synth_reason"}


def test_the_interfaces_report_starts_no_scan(grant):
    machine = Machine()
    with TestClient(create_app(real(machine))) as client:
        client.get("/api/interfaces")
    assert not machine.asked("RequestScan") and not machine.asked("LastScan")
    assert "dump" not in [c[-1] for c in machine.calls]


# --- needs_authorisation -------------------------------------------------------------


def _needs(scanner) -> object:
    with TestClient(create_app(scanner)) as client:
        return client.get("/api/capabilities").json()["tools"]["new_measurement"]["needs_authorisation"]


@pytest.mark.parametrize("active, needs", [(True, False), (False, True), (None, None)])
def test_a_route_with_a_grant_needs_authorisation_until_granted(active, needs, grant):
    grant["value"] = active
    assert _needs(real(Machine(), "pkexec")) is needs
    assert _needs(real(Machine(version=refused()))) is needs


@pytest.mark.parametrize("make", [
    lambda: MockScanner(),
    lambda: real(Machine()),
    lambda: real(Machine(), "nm"),
    lambda: real(Machine(), "direct"),
], ids=["mock", "auto+nm", "nm", "direct"])
def test_a_route_that_asks_nothing_needs_no_authorisation(make, grant):
    """direct used to be "cannot tell" (null); its route asks nothing."""
    grant["value"] = False
    assert _needs(make()) is False
    assert grant["asked"] == 0


def test_a_route_that_asks_with_no_grant_to_give_cannot_tell(grant):
    """sudo asks on every scan, and polkit's grant is not for it."""
    grant["value"] = True
    assert _needs(real(Machine(), "sudo")) is None
    assert grant["asked"] == 0


def test_an_unknown_authorisation_value_counts_as_asking(grant):
    class Elsewhere(MockScanner):
        def probe_route(self, interface=None):
            return ScanRoute("another_platforms_route", None, "on_first_scan", True)

    grant["value"] = False
    assert _needs(Elsewhere()) is True


# --- the startup line -----------------------------------------------------------------


@pytest.fixture
def started(fake_uvicorn, monkeypatch):
    """serve.main with uvicorn (test_serve's fake) and the browser replaced,
    and the real scanner answering from `machine` - returns the exit code."""
    monkeypatch.setattr(serve.webbrowser, "open", lambda _url: True)

    def run(machine: Machine, *argv: str):
        build_with(monkeypatch, lambda settings: real(machine, settings.scan_via))
        code = serve.main(["--no-browser", "--port", "0", *argv])
        for sock in fake_uvicorn.get("sockets") or ():
            sock.close()
        return code

    return run


def _note(err: str) -> str:
    return next(line for line in err.splitlines() if line.startswith("Scans go through: "))


@pytest.mark.parametrize("machine, argv, how", [
    (lambda: Machine(), (), "auto: nm"),
    (lambda: Machine(version=refused()), (), "auto: pkexec"),
    (lambda: Machine("iw-dev-two-cards-none-connected.txt"), (), "auto"),
    (lambda: Machine("iw-dev-two-cards-none-connected.txt", version=refused()), (), "auto"),
    (lambda: Machine(), ("--scan-via", "pkexec"), "pkexec"),
    (lambda: Machine(), ("--scan-via", "nm"), "nm"),
])
def test_the_startup_line_says_the_setting_and_for_auto_the_route(started, capsys, machine, argv, how):
    system = machine()
    assert started(system, *argv) == 0
    assert _note(capsys.readouterr().err) == f"Scans go through: {how}"
    assert not system.asked("RequestScan")


def test_a_scanner_that_states_no_route_has_no_startup_line(started, monkeypatch, capsys):
    monkeypatch.setattr(RealScanner, "setting_with_route", lambda self, interface: None)
    assert started(Machine()) == 0
    err = capsys.readouterr().err
    assert "Scans go through" not in err and "None" not in err and "http://127.0.0.1:" in err


def test_the_startup_line_probes_the_card_named(started, capsys):
    system = Machine("iw-dev-two-cards-none-connected.txt")
    card = next(line.split()[1] for line in system.dev.splitlines() if line.strip().startswith("Interface"))
    assert started(system, "--interface", card) == 0
    assert _note(capsys.readouterr().err) == "Scans go through: auto: nm"
    assert any(card in call for call in system.calls if "GetDeviceByIpIface" in call)
