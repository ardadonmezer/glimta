"""A parser failure is a scan failure.

The parsers are written never to raise, and the callers catch ScannerError
and nothing else - so an exception a parser did raise (the fuzzer found
several: a 310-digit frequency, a Unicode digit) was a traceback on the CLI
and a 500 on the web. glimta.core.scanner.iwtext.parsed is the one place every
parser is called from; it turns such an exception into IwOutputUnreadable,
an IwFailed: exit code 3, HTTP 503, the existing sentences, and one line in
the log without a traceback.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from glimta import cli
from glimta.core.logline import one_line
from glimta.core.scanner import errors, iwtext
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

SCAN_FAILED_WEB = ("The scan could not be completed. Try again. If it keeps failing, "
                   "the details shown with this error say why.")


def _boom(_text):
    raise ValueError("invalid literal for int() with base 10: '²'")


def test_parsed_turns_a_parser_exception_into_a_scan_failure(caplog):
    with caplog.at_level(logging.ERROR, logger="glimta.core.scanner.iwtext"):
        with pytest.raises(errors.IwOutputUnreadable) as info:
            iwtext.parsed(_boom, "BSS 00:11:22:33:44:55\n", "iw:wlp2s0")
    error = info.value
    assert isinstance(error, errors.IwFailed) and error.exit_code == 3
    assert error.command == "iw:wlp2s0"
    assert error.detail == "ValueError: invalid literal for int() with base 10: '²'"
    assert isinstance(error.__cause__, ValueError)
    record = caplog.records[-1]
    assert record.exc_info is None
    # The log says what kind and where; the text of the exception is in the error alone.
    assert record.getMessage().startswith("the output of iw could not be read: ValueError at glimta.core.scanner.iwtext:")
    assert "invalid literal" not in caplog.text and "wlp2s0" not in caplog.text


def test_parsed_lets_a_scanner_error_through_and_bounds_the_detail():
    def refuses(_text):
        raise errors.NoScanInterface()

    with pytest.raises(errors.NoScanInterface):
        iwtext.parsed(refuses, "", "iw:wlp2s0")

    def long_words(_text):
        raise ValueError("9" * 5000)

    with pytest.raises(errors.IwOutputUnreadable) as info:
        iwtext.parsed(long_words, "", "iw:wlp2s0")
    assert len(info.value.detail) == iwtext._DETAIL_MAX + 3 and info.value.detail.endswith("...")


def _failing_with(text):
    def parser(_text):
        raise ValueError(text)
    return parser


def _logged(caplog, text, source="test:card") -> logging.LogRecord:
    """The one record parsed() writes for a parser raising ValueError(text)."""
    caplog.set_level(logging.DEBUG)
    caplog.clear()
    with pytest.raises(errors.IwOutputUnreadable):
        iwtext.parsed(_failing_with(text), "", source)
    (record,) = [r for r in caplog.records if r.name.startswith("glimta")]
    return record


@pytest.mark.parametrize("text", ["no frequency in 'synthetic'", "synthetic\nsecond", "synthetic\u2028x", "synthetic" * 500])
def test_parsed_logs_one_line_without_the_parsers_text(caplog, text):
    record = _logged(caplog, text)
    assert record.levelno == logging.ERROR
    assert record.exc_info is None and record.stack_info is None
    message = record.getMessage()
    assert message.startswith("the output of iw could not be read: ValueError at glimta.core.scanner.iwtext:")
    assert "synthetic" not in message and len(message.splitlines()) == 1 and len(message) < 200


@pytest.mark.parametrize("source", [
    "iw:synth0", "iw phy", "/opt/somebody/iw dev synth0 station dump", "/opt/some body/iw dev synth0 link",
    "some body:synth0", "mock:recording.txt", ""])
def test_the_log_says_iw_and_nothing_of_the_source(caplog, source):
    record = _logged(caplog, "synthetic", source)
    assert record.getMessage().startswith("the output of iw could not be read: ValueError at glimta.")
    assert "body" not in record.getMessage() and "synth" not in record.getMessage()


@pytest.mark.parametrize("brk", ["\n", "\r\n", "\r", "\u2028"], ids=["lf", "crlf", "cr", "line-separator"])
def test_one_line_folds_a_line_break(brk):
    assert one_line(f"first part{brk}second part") == "first part second part"


def test_one_line_folds_before_it_bounds():
    # "x\r\n" is three characters before folding and two after: bounded
    # first and folded after, the line would come out shorter than the
    # bound and with its "..." in the wrong place.
    text = "x\r\n" * 150
    assert one_line(text) == " ".join(text.splitlines())[:200] + "..."
    assert one_line("9" * 5000) == "9" * 200 + "..."


def test_the_raised_error_keeps_the_parsers_text_as_it_was():
    """Only the log line is folded: the error's detail is the evidence."""
    with pytest.raises(errors.IwOutputUnreadable) as info:
        iwtext.parsed(_failing_with("first\nsecond"), "", "test:card")
    assert info.value.command == "test:card"
    assert info.value.detail == "ValueError: first\nsecond"


def _cli(parser: str, *args: str) -> subprocess.CompletedProcess:
    """glimta-scan in a child process with one parser made to raise: the
    real program, the real stderr. In-process the test runner's own logging
    handlers stand where the CLI has none, and that hid the last-resort
    handler printing the logged traceback on the terminal."""
    # The child assigns the name; an assignment to a name the module does
    # not have would only add one, and the parser would not fail at all.
    assert hasattr(iwtext, parser), f"{iwtext.__name__} has no {parser} to plant"
    code = (
        "import sys\n"
        "from glimta.core.scanner import iwtext\n"
        "def boom(_text): raise ValueError(\"invalid literal for int() with base 10: 'x'\")\n"
        f"iwtext.{parser} = boom\n"
        "from glimta import cli\n"
        f"sys.exit(cli.main({list(args)!r}))\n"
    )
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).resolve().parents[1])}
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=60)


def test_the_cli_exits_3_with_a_sentence_and_no_traceback():
    run = _cli("parse_scan", "--mock")
    assert run.returncode == 3
    assert run.stdout == ""
    assert "Traceback" not in run.stderr, run.stderr
    assert run.stderr.startswith("error: ") and "failed: ValueError:" in run.stderr and "mock:" in run.stderr


def test_the_cli_link_view_fails_the_same_way():
    run = _cli("parse_link", "--mock", "--link")
    assert run.returncode == 3
    assert "Traceback" not in run.stderr, run.stderr
    assert run.stderr.startswith("error: ")


@pytest.mark.parametrize("parser, path, sentence", [
    ("parse_scan", "/api/scan", SCAN_FAILED_WEB),
    ("parse_link", "/api/link", "The connection could not be read."),
], ids=["scan", "link"])
def test_the_web_answers_503_not_500(monkeypatch, parser, path, sentence):
    monkeypatch.setattr(iwtext, parser, _boom)
    with TestClient(create_app(MockScanner()), raise_server_exceptions=False) as c:
        response = c.get(path)
    assert response.status_code == 503
    body = response.json()
    assert body["exit_code"] == 3
    assert body["error"] == sentence
    assert body["detail"].startswith("`mock:") and "ValueError" in body["detail"]


def test_an_unreadable_interface_listing_is_503_too(monkeypatch):
    monkeypatch.setattr("glimta.core.scanner.mock.parse_iw_dev", _boom)
    with TestClient(create_app(MockScanner()), raise_server_exceptions=False) as c:
        response = c.get("/api/interfaces")
    assert response.status_code == 503 and response.json()["exit_code"] == 3


@pytest.mark.parametrize("parser, call, raises, logged", [
    ("parse_scan", lambda s: s.scan(), True, True),
    ("parse_link", lambda s: s.link(), True, True),
    ("bands_by_phy", lambda s: s.interfaces(), False, True),
    ("parse_iw_phy", lambda s: s.card_bands(), True, False),
    ("parse_station_dump", lambda s: s.stations(s.resolve_link_interface(None)), True, True),
], ids=["scan", "link", "interfaces-phy-join", "card-bands", "stations"])
def test_each_parse_path_logs_one_error_under_the_scanner_logger(monkeypatch, caplog, parser, call, raises,
                                                                logged):
    """Where a parse failure is logged is part of what the server prints
    (its log line carries the logger name): one ERROR line without a
    traceback, saying the kind and the place, under this logger name, on
    each path - except card_bands(), which raises the same error with no
    record at all: its callers decide whether the failure is worth a line."""
    monkeypatch.setattr(iwtext, parser, _boom)
    caplog.set_level(logging.DEBUG)
    scanner = MockScanner()
    if raises:
        with pytest.raises(errors.IwOutputUnreadable):
            call(scanner)
    else:
        call(scanner)
    records = [r for r in caplog.records if r.name.startswith("glimta")]
    if not logged:
        assert records == []
        return
    (record,) = records
    assert record.name == "glimta.core.scanner.iwtext"
    assert record.levelno == logging.ERROR
    assert record.msg == "the output of iw could not be read: %s"
    assert record.exc_info is None
    assert ": ValueError at glimta." in record.getMessage() and "invalid literal" not in record.getMessage()


@pytest.mark.parametrize("target, call", [
    ("glimta.core.scanner.iwtext.parse_scan", lambda s: s.scan()),
    ("glimta.core.scanner.iwtext.parse_link", lambda s: s.link()),
    ("glimta.core.scanner.iwtext.bands_by_phy", lambda s: s.interfaces()),
    ("glimta.core.scanner.iwtext.parse_station_dump", lambda s: s.stations(s.resolve_link_interface(None))),
    ("glimta.core.scanner.mock.parse_iw_dev", lambda s: s.list_interfaces()),
], ids=["scan", "link", "interfaces-phy-join", "stations", "list-interfaces"])
def test_a_parse_failure_is_logged_under_the_iw_text_scanner_module(monkeypatch, caplog, target, call):
    """The record's logger is the module parsed() lives in, whichever parse
    path failed - a server's log line names where the failure was read."""
    monkeypatch.setattr(target, _boom)
    caplog.set_level(logging.DEBUG)
    try:
        call(MockScanner())
    except errors.IwOutputUnreadable:
        pass
    errors_logged = [r.name for r in caplog.records if r.name.startswith("glimta") and r.levelno >= logging.ERROR]
    assert errors_logged == ["glimta.core.scanner.iwtext"]


def test_card_bands_raises_the_same_error_without_a_log_line(monkeypatch, caplog):
    """Its callers catch it and decide whether it is worth a line: the
    capability gathering writes one WARNING, scan_card_phy one DEBUG."""
    monkeypatch.setattr(iwtext, "parse_iw_phy", _boom)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(errors.IwOutputUnreadable) as info:
        MockScanner().card_bands()
    assert info.value.command == "iw phy"
    assert info.value.detail == "ValueError: invalid literal for int() with base 10: '²'"
    assert isinstance(info.value.__cause__, ValueError)
    assert [r for r in caplog.records if r.name.startswith("glimta")] == []


def test_the_iw_text_scanner_module_has_one_logger_under_its_own_name():
    loggers = [value for value in vars(iwtext).values() if isinstance(value, logging.Logger)]
    assert loggers == [logging.getLogger(iwtext.__name__)]
    assert iwtext.__name__ == "glimta.core.scanner.iwtext"


def test_an_unreadable_phy_listing_costs_the_bands_and_nothing_else(monkeypatch):
    """Band support is an enrichment: the cards are listed, bands unknown."""
    monkeypatch.setattr(iwtext, "bands_by_phy", _boom)
    listed = MockScanner().interfaces()
    assert listed and all(i.bands is None for i in listed)
