"""A route reason this code does not know gets neutral words.

ScanRoute.reason and ScanRouteUnavailable.reason are opaque text above
core, and a scanner on another platform brings reasons of its own. The
four NetworkManager codes ("no_nm", "unmanaged", "not_local", "refused")
keep their sentences; any other value - an invented one, an empty string,
something that is not a string at all - gets a sentence that names no
program and carries the value as the scanner gave it: on the web and the
command line (error.scan_route_unavailable.other), and in glimta-scan's
note after a scan that went through (cli.warn.scan_route_other). Whether
a reason is known is decided in glimta.messages alone.

Nothing here runs a real scanner: the CLI's scanner is a stand-in with a
hand-built last_route, the server's a MockScanner that raises.

NEGATIVE CONTROL (made, the tests for an invented reason failed, undone):
route_reason and scan_route_note sent every value they did not know to
the "refused" sentence and the NetworkManager note again.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from glimta import cli, i18n, messages
from glimta.core.models import ScanResult
from glimta.core.scanner import errors
from glimta.core.scanner.base import ScanRoute
from glimta.core.scanner.mock import MockScanner
from glimta.i18n import t
from glimta.web.app import create_app
from scanner_seam import build_with

LANGS = ("en", "tr", "de", "sv")
CARD = "wlan0"
INVENTED = "some_future_reason"
KNOWN = {
    "no_nm": ("error.scan_route_unavailable.no_nm", {}),
    "unmanaged": ("error.scan_route_unavailable.unmanaged", {"interface": CARD}),
    "not_local": ("error.scan_route_unavailable.not_local", {}),
    "refused": ("error.scan_route_unavailable.refused", {}),
}
#: The word for a password in each language the sentences are written in.
PASSWORD_WORDS = ("password", "parola", "şifre", "passwort", "lösenord")
#: Values a scanner might give that are not one of the four codes.
ODD = ["", " ", "Refused", "<b>x</b>", "{reason}", "100%", 42, 3.5, b"no_nm", ["no_nm"], {"a": 1}, object()]


@pytest.fixture
def lang(monkeypatch):
    """Switches the language for one test; the one before comes back after."""
    monkeypatch.setattr(i18n, "_current", i18n.current())
    return i18n.use


def _neutral(sentence: str) -> None:
    assert "NetworkManager" not in sentence
    assert not any(word in sentence.lower() for word in PASSWORD_WORDS), sentence


# --- the error sentence -----------------------------------------------------------


@pytest.mark.parametrize("code", LANGS)
@pytest.mark.parametrize("reason", sorted(KNOWN))
def test_each_known_reason_keeps_its_sentence_on_the_web_and_the_command_line(lang, code, reason):
    lang(code)
    key, params = KNOWN[reason]
    error = errors.ScanRouteUnavailable(reason, CARD)
    assert messages.describe_for_web(error) == t(key, **params)
    assert messages.describe(error) == t(key, **params)
    assert messages.route_reason(reason, CARD) == t(key, **params)


@pytest.mark.parametrize("code", LANGS)
def test_an_invented_reason_gets_the_neutral_sentence(lang, code):
    lang(code)
    error = errors.ScanRouteUnavailable(INVENTED, CARD)
    sentence = t("error.scan_route_unavailable.other", reason=INVENTED)
    assert messages.describe_for_web(error) == sentence
    assert messages.describe(error) == sentence
    assert INVENTED in sentence
    assert sentence != t("error.scan_route_unavailable.refused")
    _neutral(sentence)


def test_the_neutral_sentence_in_english():
    error = errors.ScanRouteUnavailable(INVENTED, CARD)
    assert messages.describe_for_web(error) == (
        "The scan could not be run the requested way (reason: some_future_reason).")


def test_the_command_line_keeps_the_scanners_words_first():
    """The ScanDeviceBusy shape holds for an invented reason too: the
    diagnostic on its own line, then the sentence."""
    error = errors.ScanRouteUnavailable(INVENTED, CARD, "the scanner's own words")
    assert messages.describe(error) == (
        "the scanner's own words\n" + t("error.scan_route_unavailable.other", reason=INVENTED))
    assert messages.diagnostic_for_web(error) == "the scanner's own words"


# repr() of a bare object() carries its address, a new id every run.
@pytest.mark.parametrize("reason", ODD, ids=lambda value: "object()" if type(value) is object else repr(value))
def test_an_odd_value_is_not_known_and_does_not_break_anything(reason):
    error = errors.ScanRouteUnavailable(reason, CARD)
    for sentence in (messages.describe(error), messages.describe_for_web(error),
                     messages.route_reason(reason, CARD)):
        assert sentence == t("error.scan_route_unavailable.other", reason=reason)
        _neutral(sentence)
    assert messages.scan_route_note(reason, CARD) == t("cli.warn.scan_route_other", reason=reason)


def test_the_value_goes_in_as_the_scanner_gave_it():
    for reason in ("", "<b>x</b>", "{reason}", "a" * 300):
        assert messages.route_reason(reason, CARD) == (
            f"The scan could not be run the requested way (reason: {reason}).")


def test_no_reason_keeps_the_refused_sentence_and_has_no_note():
    """None is not an invented reason: the error keeps the sentence it
    always had, and a scan that went through with no reason has no note."""
    assert messages.route_reason(None, CARD) == t("error.scan_route_unavailable.refused")
    assert messages.scan_route_note(None, CARD) is None


def test_the_auto_scan_panel_names_no_program_for_an_invented_reason():
    error = errors.ScanRouteUnavailable(INVENTED, CARD)
    assert messages.describe_for_panel(error, transient=False) == t("autoscan_error.structural_unknown")


# --- the note after a scan that went through ---------------------------------------


@pytest.mark.parametrize("code", LANGS)
def test_the_neutral_note_starts_the_way_the_networkmanager_note_does(lang, code):
    """The prefix ("note:" in English) is the same in both notes, in every
    language - and the neutral one is a note on its own, with no {why}."""
    lang(code)
    nm_note = t("cli.warn.scan_route", why="")
    other = t("cli.warn.scan_route_other", reason=INVENTED)
    prefix = nm_note.split(":", 1)[0] + ":"
    assert other.startswith(prefix + " ")
    assert INVENTED in other
    _neutral(other)


@pytest.mark.parametrize("code", LANGS)
@pytest.mark.parametrize("reason", sorted(KNOWN))
def test_a_known_reason_keeps_its_note(lang, code, reason):
    lang(code)
    assert messages.scan_route_note(reason, CARD) == t(
        "cli.warn.scan_route", why=messages.route_reason(reason, CARD))


class _Scanner:
    """What glimta-scan needs of a scanner: scan(), and the route the scan took."""

    last_scan_read_text = False

    def __init__(self, route: ScanRoute | None):
        self.last_route = route

    def scan(self, requested=None):
        return ScanResult(networks=[], interface=CARD, source="mock:route-reason")


@pytest.fixture
def glimta_scan(monkeypatch, capsys):
    """Runs glimta-scan with a scanner whose last route is `route`; returns
    (exit code, stdout, stderr)."""

    def run(route, *argv):
        build_with(monkeypatch, lambda settings: _Scanner(route))
        code = cli.main(["--lang", "en", *argv])
        out, err = capsys.readouterr()
        return code, out, err

    return run


def _route(reason):
    # "otherdoor": a route name this platform does not have - opaque above core.
    return ScanRoute(route="otherdoor", reason=reason, authorisation="per_scan", can_grant=False)


@pytest.mark.parametrize("argv", [(), ("--json",)])
def test_glimta_scan_says_the_neutral_note_for_an_invented_reason(glimta_scan, argv):
    code, out, err = glimta_scan(_route(INVENTED), *argv)
    assert code == 0
    assert err.splitlines() == [
        "note: this scan did not go the scanner's preferred way (reason: some_future_reason)."]
    assert "NetworkManager" not in err
    if argv:
        assert json.loads(out)["interface"] == CARD   # stdout is JSON and nothing else


@pytest.mark.parametrize("argv", [(), ("--json",)])
@pytest.mark.parametrize("reason", sorted(KNOWN))
def test_glimta_scan_keeps_the_networkmanager_note_for_a_known_reason(glimta_scan, reason, argv):
    code, out, err = glimta_scan(_route(reason), *argv)
    assert code == 0
    assert err.splitlines() == [t("cli.warn.scan_route", why=messages.route_reason(reason, CARD))]
    assert err.startswith("note: this scan did not go through NetworkManager")
    if argv:
        json.loads(out)


@pytest.mark.parametrize("argv", [(), ("--json",)])
@pytest.mark.parametrize("route", [_route(None), None], ids=["no reason", "no route"])
def test_glimta_scan_says_nothing_without_a_reason(glimta_scan, route, argv):
    code, _out, err = glimta_scan(route, *argv)
    assert code == 0
    assert err == ""


@pytest.mark.parametrize("reason", ["", 42, ["no_nm"]], ids=repr)
def test_glimta_scan_survives_an_odd_reason(glimta_scan, reason):
    code, _out, err = glimta_scan(_route(reason))
    assert code == 0
    assert err.splitlines() == [t("cli.warn.scan_route_other", reason=reason)]


def test_glimta_scan_exits_3_with_the_neutral_sentence(monkeypatch, capsys):
    """A scan that could not go the requested way: the exit code of every
    ScanRouteUnavailable, with the neutral sentence and no note."""

    class Refusing(_Scanner):
        def scan(self, requested=None):
            raise errors.ScanRouteUnavailable(INVENTED, CARD)

    build_with(monkeypatch, lambda settings: Refusing(None))
    code = cli.main(["--lang", "en"])
    _out, err = capsys.readouterr()
    assert code == 3
    assert err.splitlines() == [t("cli.error_prefix", message=(
        "The scan could not be run the requested way (reason: some_future_reason)."))]
    assert "NetworkManager" not in err


# --- the server and the page -------------------------------------------------------


class _RefusingMock(MockScanner):
    def __init__(self, reason):
        super().__init__()
        self.reason = reason

    def scan(self, requested=None):
        raise errors.ScanRouteUnavailable(self.reason, CARD, "")


@pytest.mark.parametrize("reason", [INVENTED, "<b>bold</b>"])
def test_the_server_sends_the_neutral_sentence_as_text(reason):
    """The value reaches the JSON body as it is - not escaped, not cut - and
    the exit code stays 3. Escaping is the page's job: it shows the
    sentence as text (test below)."""
    with TestClient(create_app(_RefusingMock(reason))) as client:
        response = client.get("/api/scan")
    assert response.status_code == 503
    body = response.json()
    assert body["error"] == f"The scan could not be run the requested way (reason: {reason})."
    assert body["exit_code"] == 3
    assert "detail" not in body


def test_the_page_shows_the_sentence_as_text_not_markup():
    """showError puts the server's sentence in the error box with
    textContent: a reason holding "<b>" stays characters, no element."""
    from test_web_api import _eval_index_js

    sentence = "The scan could not be run the requested way (reason: <b>bold</b><img src=x>)."
    prelude = (
        "document.body.insertAdjacentHTML('beforeend', '<div id=\"error\" hidden></div>');\n"
        "const el = (id) => document.getElementById(id);\n"
        "function markStale() {}\n"
    )
    out = _eval_index_js(
        ("showError",),
        [f"(showError({json.dumps(sentence)}), el('error').textContent)",
         "el('error').querySelectorAll('*').length",
         "el('error').hidden"],
        prelude=prelude,
    )
    assert out == [sentence, "0", "false"]
