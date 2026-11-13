"""A parser failure is a scan failure.

The parsers are written never to raise, and the callers catch ScannerError
and nothing else - so an exception a parser did raise (the fuzzer found
several: a 310-digit frequency, a Unicode digit) was a traceback on the CLI
and a 500 on the web. glimta.core.scanner.base.parsed is the one place every
parser is called from; it turns such an exception into IwOutputUnreadable,
an IwFailed: exit code 3, HTTP 503, the existing sentences, the traceback in
the log.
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
from glimta.core.scanner import base, errors
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

SCAN_FAILED_WEB = ("The scan could not be completed. Try again. If it keeps failing, "
                   "the iw message shown with this error says why.")


def _boom(_text):
    raise ValueError("invalid literal for int() with base 10: '²'")


def test_parsed_turns_a_parser_exception_into_a_scan_failure(caplog):
    with caplog.at_level(logging.ERROR, logger="glimta.core.scanner.base"):
        with pytest.raises(errors.IwOutputUnreadable) as info:
            base.parsed(_boom, "BSS 00:11:22:33:44:55\n", "iw:wlp2s0")
    error = info.value
    assert isinstance(error, errors.IwFailed) and error.exit_code == 3
    assert error.command == "iw:wlp2s0"
    assert error.detail == "ValueError: invalid literal for int() with base 10: '²'"
    assert isinstance(error.__cause__, ValueError)
    record = caplog.records[-1]
    assert record.exc_info is not None and "iw:wlp2s0" in record.getMessage()


def test_parsed_lets_a_scanner_error_through_and_bounds_the_detail():
    def refuses(_text):
        raise errors.NoScanInterface()

    with pytest.raises(errors.NoScanInterface):
        base.parsed(refuses, "", "iw:wlp2s0")

    def long_words(_text):
        raise ValueError("9" * 5000)

    with pytest.raises(errors.IwOutputUnreadable) as info:
        base.parsed(long_words, "", "iw:wlp2s0")
    assert len(info.value.detail) == base._DETAIL_MAX + 3 and info.value.detail.endswith("...")


def _cli(parser: str, *args: str) -> subprocess.CompletedProcess:
    """glimta-scan in a child process with one parser made to raise: the
    real program, the real stderr. In-process the test runner's own logging
    handlers stand where the CLI has none, and that hid the last-resort
    handler printing the logged traceback on the terminal."""
    code = (
        "import sys\n"
        "from glimta.core.scanner import base\n"
        "def boom(_text): raise ValueError(\"invalid literal for int() with base 10: 'x'\")\n"
        f"base.{parser} = boom\n"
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


@pytest.mark.parametrize("parser, path", [
    ("parse_scan", "/api/scan"),
    ("parse_link", "/api/link"),
], ids=["scan", "link"])
def test_the_web_answers_503_not_500(monkeypatch, parser, path):
    monkeypatch.setattr(base, parser, _boom)
    with TestClient(create_app(MockScanner()), raise_server_exceptions=False) as c:
        response = c.get(path)
    assert response.status_code == 503
    body = response.json()
    assert body["exit_code"] == 3
    assert body["error"] == SCAN_FAILED_WEB
    assert body["detail"].startswith("`mock:") and "ValueError" in body["detail"]


def test_an_unreadable_interface_listing_is_503_too(monkeypatch):
    monkeypatch.setattr("glimta.core.scanner.mock.parse_iw_dev", _boom)
    with TestClient(create_app(MockScanner()), raise_server_exceptions=False) as c:
        response = c.get("/api/interfaces")
    assert response.status_code == 503 and response.json()["exit_code"] == 3


def test_an_unreadable_phy_listing_costs_the_bands_and_nothing_else(monkeypatch):
    """Band support is an enrichment: the cards are listed, bands unknown."""
    monkeypatch.setattr(base, "bands_by_phy", _boom)
    listed = MockScanner().interfaces()
    assert listed and all(i.bands is None for i in listed)
