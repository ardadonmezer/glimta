"""The /api/authorize routes: status, grant, revoke over HTTP.

Same stubbing approach as test_cli_authorize.py - glimta.core.authorize's own
pkexec/rule-file plumbing has its own tests (test_authorize.py); this checks
that the routes read its answers correctly and translate a failure into a
JSON body a client can show, never a bare exit code.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from glimta.core import authorize
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app


def _client():
    return TestClient(create_app(MockScanner()))


def _mock(active):
    """The whole answer for the mock, which scans through no door: nothing
    asked, nothing to grant - and a grant that exists can be withdrawn."""
    return {"active": active, "authorisation": "none", "can_grant": False,
            "can_revoke": active is True, "reason": None}


def test_status_reports_a_grant(monkeypatch):
    monkeypatch.setattr(authorize, "is_authorised", lambda: True)
    with _client() as client:
        assert client.get("/api/authorize").json() == _mock(True)


def test_status_reports_no_grant(monkeypatch):
    monkeypatch.setattr(authorize, "is_authorised", lambda: False)
    with _client() as client:
        assert client.get("/api/authorize").json() == _mock(False)


def test_status_reports_null_when_polkit_could_not_be_asked(monkeypatch):
    """is_authorised() returning None (pkcheck missing, /proc unreadable, an
    error pkcheck itself reports) must reach the client as an honest "don't
    know" - JSON null - never silently coerced into false."""
    monkeypatch.setattr(authorize, "is_authorised", lambda: None)
    with _client() as client:
        assert client.get("/api/authorize").json() == _mock(None)


def test_grant_success_reports_the_new_status(monkeypatch):
    calls = []
    monkeypatch.setattr(authorize, "request_via_pkexec", lambda action: calls.append(action))
    monkeypatch.setattr(authorize, "is_authorised", lambda: True)
    with _client() as client:
        response = client.post("/api/authorize", json={"action": "grant"})
    assert response.status_code == 200
    assert response.json() == _mock(True)
    assert calls == ["grant"]


def test_revoke_success_reports_the_new_status(monkeypatch):
    calls = []
    monkeypatch.setattr(authorize, "request_via_pkexec", lambda action: calls.append(action))
    monkeypatch.setattr(authorize, "is_authorised", lambda: False)
    with _client() as client:
        response = client.post("/api/authorize", json={"action": "revoke"})
    assert response.status_code == 200
    assert response.json() == _mock(False)
    assert calls == ["revoke"]


def test_a_refusal_is_worded_never_a_bare_exit_code(monkeypatch):
    def fail(action):
        raise authorize.AuthorizeCommandFailed(action, 126, "Not authorized")

    monkeypatch.setattr(authorize, "request_via_pkexec", fail)
    with _client() as client:
        response = client.post("/api/authorize", json={"action": "grant"})
    assert response.status_code == 503
    assert "refused" in response.json()["error"]


def test_an_unknown_action_is_rejected_without_touching_pkexec(monkeypatch):
    def boom(action):
        raise AssertionError("must not be reached - rejected before pkexec")

    monkeypatch.setattr(authorize, "request_via_pkexec", boom)
    with _client() as client:
        response = client.post("/api/authorize", json={"action": "nonsense"})
    assert response.status_code == 400
    assert "nonsense" in response.json()["error"]
