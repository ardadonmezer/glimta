"""Every scanner error ends at a sentence, in each place a person reads it.

The places are the page (the body of /api/scan), the command line (stderr of
glimta-scan) and the auto-scan panel (the turn's panel_reason). The errors
are every class glimta/core/scanner/errors.py defines - the bases as another
platform's scanner may raise them, and the classes under them - and every
reason id it exports, on a class that gives no parameters at all. None may
show the name of a class, an empty pair of brackets or an id.

The classes are found by walking the module, and their instances come from
the table of tests/test_scanner_reason_ids.py, which a new class has to join.
"""

from __future__ import annotations

import inspect

import pytest
from fastapi.testclient import TestClient

from glimta import cli, i18n, messages
from glimta.core.scanner import errors
from glimta.core.scanner.mock import MockScanner
from glimta.i18n import t
from glimta.web import app as web_app
from glimta.web.app import ScanService, build_autoscan_turn, create_app

from scanner_seam import build_with
from test_scanner_reason_ids import ROWS

CLASSES = {name for name, cls in inspect.getmembers(errors, inspect.isclass) if cls.__module__ == errors.__name__}

#: The bases a platform's scanner may raise as they are, and the keys of the
#: sentence they end at: on the page and on the command line, and in the panel.
UNKNOWN_IN_THE_PANEL = "autoscan_error.structural_unknown"
BASES = [
    (lambda: errors.ScannerError(), "error.scanner_failed", UNKNOWN_IN_THE_PANEL),
    (lambda: errors.InterfaceError(), "error.no_card_chosen", UNKNOWN_IN_THE_PANEL),
    (lambda: errors.ScanFailed(), "error.scan_failed", UNKNOWN_IN_THE_PANEL),
    (lambda: errors.ScanBusy(), "error.scan_device_busy", "autoscan_error.scan_device_busy"),
    (lambda: errors.ScanRefused(), "error.scan_refused", "autoscan_error.scan_refused"),
    (lambda: errors.ScanRefused(by_user=True), "error.scan_not_authorised.polkit",
     "autoscan_error.scan_not_authorised.polkit"),
    (lambda: errors.RadioOff(), "error.scan_radio_off_soft", "error.scan_radio_off_soft"),
    (lambda: errors.RadioOff(switch="hard"), "error.scan_radio_off_hard", "error.scan_radio_off_hard"),
    (lambda: errors.InterfaceGone(), "error.interface_gone", "autoscan_error.interface_gone"),
    (lambda: errors.ScanUnanswered(), "error.scan_unanswered", "autoscan_error.scan_unanswered"),
]


class _Raises(MockScanner):
    """The mock, whose scan raises the error it was given."""

    def __init__(self, error):
        super().__init__()
        self._error = error

    def scan(self, requested=None):
        raise self._error


def _bare(reason_id):
    """A failure with this reason and no parameters."""
    return type("SynthError", (errors.ScanFailed,), {"reason_id": reason_id})()


def _three_places(error, monkeypatch, capsys, tmp_path):
    """What the page, the command line and the panel show, through the program itself."""
    monkeypatch.setattr(web_app, "AUTOSCAN_RETRY_BUDGET_S", 0.0)
    scanner = _Raises(error)
    with TestClient(create_app(scanner), base_url="http://127.0.0.1") as client:
        response = client.get("/api/scan")
    assert response.status_code == 503
    build_with(monkeypatch, lambda settings: scanner)
    capsys.readouterr()
    assert cli.main(["--lang", "en"]) == error.exit_code
    printed = capsys.readouterr().err.strip()
    _, run_turn = build_autoscan_turn(ScanService(scanner))
    turn = run_turn(1, tmp_path, ["json"], wait=lambda _s: False)
    return {"page": response.json()["error"], "command line": printed, "panel": turn.panel_reason}


def _is_a_sentence(text, error):
    assert text and text.strip() == text
    assert "()" not in text, text
    names = {c.__name__ for c in type(error).__mro__}
    assert not [name for name in names if name + "(" in text or name in text.split()], text
    words = set(text.replace(":", " ").replace(".", " ").split())
    assert not [i for i in errors.REASON_IDS | {"synth_unknown_reason"} if i in words], text


@pytest.fixture
def english(monkeypatch):
    monkeypatch.setattr(i18n, "_current", i18n.Translator("en"))


def test_the_table_of_errors_has_every_class_of_the_module():
    assert {row[0] for row in ROWS} == CLASSES


@pytest.mark.parametrize("build", [row[2] for row in ROWS], ids=[f"{row[0]}-{row[1]}" for row in ROWS])
def test_every_class_ends_at_a_sentence_in_every_place(build, english, monkeypatch, capsys, tmp_path):
    error = build()
    for text in _three_places(error, monkeypatch, capsys, tmp_path).values():
        _is_a_sentence(text, error)


@pytest.mark.parametrize("reason_id", [*sorted(errors.REASON_IDS), "synth_unknown_reason", None])
def test_every_reason_ends_at_a_sentence_in_every_place(reason_id, english, monkeypatch, capsys, tmp_path):
    error = _bare(reason_id)
    for text in _three_places(error, monkeypatch, capsys, tmp_path).values():
        _is_a_sentence(text, error)


@pytest.mark.parametrize("build, sentence, panel", BASES, ids=lambda v: v if isinstance(v, str) else None)
def test_a_base_raised_as_it_is_has_its_sentence(build, sentence, panel, english, monkeypatch, capsys, tmp_path):
    shown = _three_places(build(), monkeypatch, capsys, tmp_path)
    assert shown == {"page": t(sentence), "command line": t("cli.error_prefix", message=t(sentence)),
                     "panel": t(panel)}


@pytest.mark.parametrize("language", sorted(i18n.available()))
@pytest.mark.parametrize("build, sentence, panel", BASES, ids=lambda v: v if isinstance(v, str) else None)
def test_the_sentence_of_a_base_is_a_text_in_every_language(build, sentence, panel, language, monkeypatch):
    monkeypatch.setattr(i18n, "_current", i18n.Translator(language))
    error = build()
    transient = isinstance(error, web_app._TRANSIENT_SCANNER_ERRORS)
    for text, key in ((messages.describe(error), sentence), (messages.describe_for_web(error), sentence),
                      (messages.describe_for_panel(error, transient=transient), panel)):
        assert text == i18n.load(language)[key]
