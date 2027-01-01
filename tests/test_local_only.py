"""Account, Hedy and deletion only from this computer.

With ``--host`` Glimta is open to the network, and the local API has no
identity: whoever reaches it is the user. Another device may look and
measure; it may not use Hedy, touch the licence, grant the scan
authorisation or delete anything (glimta.web.local_only). The peer address
decides: tests/conftest.py gives every TestClient a loopback one, these pass
a LAN one.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from glimta.web.local_only import deleting_action, is_loopback, local_only

REFUSED = "This works only on the computer Glimta is running on."
JSON = {"Content-Type": "application/json"}
LAN = ("192.168.1.20", 5000)


@pytest.fixture()
def lan():
    return TestClient(create_app(MockScanner()), client=LAN)


@pytest.fixture()
def local():
    return TestClient(create_app(MockScanner()), client=("127.0.0.1", 5000))


def _post(client, path, payload):
    return client.post(path, content=json.dumps(payload), headers=JSON)


REFUSED_REQUESTS = [
    ("GET", "/api/hedy/conversations", None),
    ("POST", "/api/hedy/turn", {"text": "x", "attach": {"kind": "live"}}),
    ("DELETE", "/api/hedy/conversations/0123456789abcdef0123456789abcdef", None),
    ("GET", "/api/license", None),
    ("POST", "/api/license/refresh", {}),
    ("POST", "/api/license/activate", {"key": "x"}),
    ("DELETE", "/api/license/activations/dev", None),
    ("POST", "/api/authorize", {"action": "grant"}),
    ("DELETE", "/api/walktests/2026-01-01_00-00-00", None),
    ("DELETE", "/api/history/record?ref=package:x", None),
    ("POST", "/api/sites", {"action": "delete_site", "site_id": "x"}),
    ("POST", "/api/snapshots", {"action": "delete_area", "area_id": "x"}),
]


@pytest.mark.parametrize("method, path, payload", REFUSED_REQUESTS,
                         ids=[f"{m}-{p}" for m, p, _ in REFUSED_REQUESTS])
def test_from_another_device_it_is_refused(lan, method, path, payload):
    response = lan.request(method, path, content=json.dumps(payload) if payload is not None else None,
                           headers=JSON if payload is not None else None)
    assert response.status_code == 403
    assert response.json() == {"error": REFUSED}


OPEN_REQUESTS = [
    ("GET", "/api/scan", None),
    ("GET", "/api/link", None),
    ("GET", "/api/interfaces", None),
    ("GET", "/api/snapshots", None),
    ("GET", "/api/walktests", None),
    ("GET", "/api/capabilities", None),
    ("POST", "/api/autoscan", {"action": "start", "minutes": 5}),
    ("POST", "/api/autoscan", {"action": "stop"}),
    ("POST", "/api/sites", {"action": "create_site", "name": "Garden"}),
    ("POST", "/api/snapshots", {"action": "create_area", "name": "Hall"}),
    ("POST", "/api/snapshots/run", {"action": "stop"}),
    ("POST", "/api/walktests/stop", {}),
    ("GET", "/", None),
    ("GET", "/hedy", None),
]


@pytest.mark.parametrize("method, path, payload", OPEN_REQUESTS,
                         ids=[f"{m}-{p}" for m, p, _ in OPEN_REQUESTS])
def test_looking_and_measuring_stay_open_to_the_network(lan, method, path, payload):
    with lan:
        response = lan.request(method, path, content=json.dumps(payload) if payload is not None else None,
                               headers=JSON if payload is not None else None)
    assert response.status_code != 403, response.text


def test_a_deleting_post_from_the_network_is_not_run_and_a_creating_one_is(lan):
    with lan:
        assert _post(lan, "/api/sites", {"action": "create_site", "name": "Garden"}).status_code == 200
        sites = lan.get("/api/sites").json()["sites"]
        garden = next(s["site_id"] for s in sites if s["site_name"] == "Garden")
        refused = _post(lan, "/api/sites", {"action": "delete_site", "site_id": garden})
        assert refused.status_code == 403
        assert any(s["site_id"] == garden for s in lan.get("/api/sites").json()["sites"])
        # a body that is not JSON goes on to the route, as before
        assert lan.post("/api/sites", content="x=1", headers=JSON).status_code == 422


# The same requests from this computer reach their routes. The authorisation
# one asks for an action that does not exist (400): a real "grant" would run
# pkexec on the developer's machine and open a polkit prompt.
LOCAL_REQUESTS = [(m, p, {"action": "nonsense"} if p == "/api/authorize" else b)
                  for m, p, b in REFUSED_REQUESTS[3:]]


@pytest.mark.parametrize("method, path, payload", LOCAL_REQUESTS,
                         ids=[f"{m}-{p}" for m, p, _ in LOCAL_REQUESTS])
def test_from_this_computer_nothing_changes(local, method, path, payload):
    with local:
        response = local.request(method, path, content=json.dumps(payload) if payload is not None else None,
                                 headers=JSON if payload is not None else None)
    assert response.status_code != 403, response.text


@pytest.mark.parametrize("client, expected", [
    (("127.0.0.1", 1), True), (("127.0.0.2", 1), True), (("127.255.255.255", 1), True),
    (("::1", 1), True), (("::ffff:127.0.0.1", 1), True), (None, True),
    (("192.168.1.20", 1), False), (("10.0.0.1", 1), False), (("::ffff:192.168.1.20", 1), False),
    (("fe80::1", 1), False), (("testclient", 1), False), (("", 1), False), (("localhost", 1), False),
])
def test_which_peers_are_this_computer(client, expected):
    assert is_loopback(client) is expected


def test_the_rule_table():
    assert local_only("DELETE", "/api/anything")
    assert local_only("GET", "/api/hedy") and local_only("PATCH", "/api/hedy/conversations/x")
    assert local_only("GET", "/api/license") and local_only("GET", "/api/license/activations")
    assert local_only("POST", "/api/authorize") and not local_only("GET", "/api/authorize")
    assert not local_only("GET", "/api/hedyx") and not local_only("GET", "/api/licensed")
    assert not local_only("POST", "/api/sites") and not local_only("GET", "/api/scan")
    assert deleting_action("POST", "/api/sites", b'{"action": "delete_site"}')
    assert deleting_action("POST", "/api/snapshots", b'{"action": "delete_area"}')
    assert not deleting_action("POST", "/api/snapshots", b'{"action": "create_area"}')
    assert not deleting_action("POST", "/api/snapshots", b"not json")
    assert not deleting_action("GET", "/api/sites", b'{"action": "delete_site"}')
