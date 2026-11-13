"""glimta-scan-authorize: the unprivileged CLI over glimta/core/authorize.py.

Exercised the same way glimta.web's routes are - call main(), read stdout/
stderr and the exit code - with authorize.py's own pkexec/rule-file plumbing
stubbed out. That plumbing already has its own tests in test_authorize.py;
what this file checks is that the CLI reads its answers correctly and never
lets a raw exit code reach the screen unworded.
"""

from __future__ import annotations

import pytest

from glimta import cli_authorize
from glimta.core import authorize


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    # cli_authorize.main() calls i18n.use(args.lang) itself; nothing to force
    # here beyond making sure a stray LANG in the test environment cannot
    # change which locale renders.
    monkeypatch.delenv("LANG", raising=False)
    monkeypatch.delenv("LC_ALL", raising=False)


# --- status: read-only, no pkexec -------------------------------------------


def test_status_reports_a_grant(monkeypatch, capsys):
    monkeypatch.setattr(authorize, "current_username", lambda: "alex")
    monkeypatch.setattr(authorize, "is_authorised", lambda: True)
    code = cli_authorize.main(["status"])
    assert code == 0
    out = capsys.readouterr().out
    assert "alex" in out
    assert "polkit rule authorises it" in out


def test_status_reports_no_grant(monkeypatch, capsys):
    monkeypatch.setattr(authorize, "current_username", lambda: "alex")
    monkeypatch.setattr(authorize, "is_authorised", lambda: False)
    code = cli_authorize.main(["status"])
    assert code == 0
    out = capsys.readouterr().out
    assert "alex" in out
    assert "no polkit rule authorises it yet" in out


def test_status_reports_unknown_rather_than_guessing(monkeypatch, capsys):
    """is_authorised() returns None when polkit could not be asked at all
    (pkcheck missing, /proc unreadable, an error pkcheck itself reports) -
    this must read as a distinct "cannot tell", never silently as either
    granted or not."""
    monkeypatch.setattr(authorize, "current_username", lambda: "alex")
    monkeypatch.setattr(authorize, "is_authorised", lambda: None)
    code = cli_authorize.main(["status"])
    assert code == 0
    out = capsys.readouterr().out
    assert "alex" in out
    assert "Could not determine" in out
    assert "polkit rule authorises it" not in out
    assert "no polkit rule authorises it yet" not in out


def test_status_never_calls_pkexec(monkeypatch, capsys):
    def boom(*a, **k):
        raise AssertionError("status must not invoke pkexec")

    monkeypatch.setattr(authorize, "current_username", lambda: "alex")
    monkeypatch.setattr(authorize, "is_authorised", lambda: True)
    monkeypatch.setattr(authorize, "request_via_pkexec", boom)
    cli_authorize.main(["status"])


# --- grant / revoke: go through pkexec ---------------------------------------


def test_grant_success(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(authorize, "request_via_pkexec", lambda action: calls.append(action))
    code = cli_authorize.main(["grant"])
    assert code == 0
    assert calls == ["grant"]
    assert "authorised without a password prompt" in capsys.readouterr().out


def test_revoke_success(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(authorize, "request_via_pkexec", lambda action: calls.append(action))
    code = cli_authorize.main(["revoke"])
    assert code == 0
    assert calls == ["revoke"]
    assert "withdrawn" in capsys.readouterr().out


@pytest.mark.parametrize(
    "exc, fragment",
    [
        (authorize.AuthorizeCommandFailed("grant", None, None), "not installed"),
        (authorize.AuthorizeCommandFailed("grant", 126, "Not authorized"), "refused or cancelled"),
        (authorize.AuthorizeCommandFailed("grant", authorize.EXIT_NO_PKEXEC_UID, None), "did not report who invoked it"),
        (authorize.AuthorizeCommandFailed("grant", authorize.EXIT_UNKNOWN_UID, None), "does not exist on this machine"),
        (authorize.AuthorizeCommandFailed("grant", 9, "boom"), "boom"),
        (authorize.AuthorizeCommandFailed("grant", None, None, timed_out=True), "refused or cancelled"),
    ],
)
def test_grant_failure_is_worded_never_a_bare_exit_code(monkeypatch, capsys, exc, fragment):
    def fail(action):
        raise exc

    monkeypatch.setattr(authorize, "request_via_pkexec", fail)
    code = cli_authorize.main(["grant"])
    assert code == 1
    err = capsys.readouterr().err
    assert fragment in err
    assert "error:" in err  # cli.error_prefix - same shape as glimta-scan's own


def test_revoke_failure_uses_the_same_wording_path(monkeypatch, capsys):
    def fail(action):
        raise authorize.AuthorizeCommandFailed("revoke", 126, "Not authorized")

    monkeypatch.setattr(authorize, "request_via_pkexec", fail)
    code = cli_authorize.main(["revoke"])
    assert code == 1
    assert "refused or cancelled" in capsys.readouterr().err


# --- the calling convention ---------------------------------------------


def test_an_unknown_action_is_rejected_by_argparse():
    with pytest.raises(SystemExit):
        cli_authorize.main(["nonsense"])


def test_the_prog_name_is_what_the_user_types():
    assert cli_authorize.build_parser().prog == "glimta-scan-authorize"
