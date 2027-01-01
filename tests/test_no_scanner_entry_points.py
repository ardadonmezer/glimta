"""glimta-scan and glimta on a platform with no scanner registered.

The platform is made a synthetic one for each test (choice.current_platform),
so this runs the same on every machine. Then:

- glimta-scan, with no flags, --link or --list-interfaces, prints the usual
  error prefix and the one sentence on stderr and exits 2, the error's exit
  code, having started nothing; --mock works as it does anywhere;
  --scan-via is not offered, so argparse refuses it.
- glimta prints the sentence alone on stderr and exits 2: no application is
  built, no socket bound, no banner printed, no server run. A menu launch
  (--detached) also gets the notification the command's other start-up
  failures give. --mock starts as it does anywhere.

Neither logs anything: the sentence is the only line on the terminal.
Nothing here binds a port or starts a program: the bind and the server are
replaced, and a child process fails the test.
"""

from __future__ import annotations

import logging
import subprocess

import pytest
import uvicorn

from glimta import cli, i18n
from glimta.core.scanner import choice, errors
from glimta.i18n import t
from glimta.version import version
from glimta.web import app as web_app
from glimta.web import serve

SYNTH = "synth-platform"
LANGUAGES = sorted(i18n.available())


@pytest.fixture(autouse=True)
def language_restored(monkeypatch):
    """The entry points switch the process's language; it comes back after."""
    monkeypatch.setattr(i18n, "_current", i18n.current())


@pytest.fixture
def started(monkeypatch):
    """Every child process the test tries to start: recorded, and refused."""
    attempts: list = []

    def refuse(self, args, *rest, **kwargs):
        attempts.append(args)
        raise FileNotFoundError("no program may start in this test")

    monkeypatch.setattr(subprocess.Popen, "__init__", refuse)
    return attempts


@pytest.fixture
def unregistered(monkeypatch):
    monkeypatch.setattr(choice, "current_platform", lambda: SYNTH)


def _in(language_code: str, key: str, **params) -> str:
    """The text of `key` in that language; the language is put back after."""
    previous = i18n.current()
    i18n.use(language_code)
    try:
        return t(key, **params)
    finally:
        i18n._current = previous


def _sentence(language_code: str) -> str:
    return _in(language_code, "error.no_scanner_for_platform")


def _glimta_records(caplog) -> list:
    return [r for r in caplog.records if r.name == "glimta" or r.name.startswith("glimta.")]


# --- glimta-scan ---------------------------------------------------------------------

@pytest.mark.parametrize("language_code", LANGUAGES)
@pytest.mark.parametrize("flags", [[], ["--link"], ["--list-interfaces"]], ids=["scan", "link", "list"])
def test_glimta_scan_says_so_and_exits_2(flags, language_code, unregistered, started, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    code = cli.main(["--lang", language_code, *flags])
    out, err = capsys.readouterr()
    assert code == 2
    assert err == _in(language_code, "cli.error_prefix", message=_sentence(language_code)) + "\n"
    assert out == ""
    assert started == []
    assert _glimta_records(caplog) == []


def test_glimta_scan_with_mock_works_as_anywhere(monkeypatch, started, capsys):
    monkeypatch.setattr(choice, "current_platform", lambda: "linux")
    assert cli.main(["--lang", "en", "--mock"]) == 0
    on_linux = capsys.readouterr()
    monkeypatch.setattr(choice, "current_platform", lambda: SYNTH)
    assert cli.main(["--lang", "en", "--mock"]) == 0
    assert capsys.readouterr() == on_linux
    assert on_linux.out.strip() != ""
    assert started == []


def test_glimta_scan_does_not_offer_scan_via(unregistered, started, capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["--lang", "en", "--scan-via", "direct"])
    assert stopped.value.code == 2
    err = capsys.readouterr().err
    assert "unrecognized arguments: --scan-via direct" in err
    assert _sentence("en") not in err
    assert started == []


def _help(entry, monkeypatch, platform: str) -> None:
    monkeypatch.setattr(choice, "current_platform", lambda: platform)
    with pytest.raises(SystemExit) as stopped:
        entry(["--lang", "en", "--help"])
    assert stopped.value.code == 0


def _options(text: str) -> set[str]:
    return {word.strip("[],") for word in text.split() if word.strip("[],").startswith("--")}


@pytest.mark.parametrize("entry", [cli.main, serve.main], ids=["glimta-scan", "glimta"])
def test_the_help_offers_scan_via_only_where_a_scanner_is_registered(entry, monkeypatch, capsys):
    _help(entry, monkeypatch, "linux")
    on_linux = capsys.readouterr().out
    _help(entry, monkeypatch, SYNTH)
    unregistered_help = capsys.readouterr().out
    assert "--scan-via" in on_linux
    assert "--scan-via" not in unregistered_help
    assert _options(unregistered_help) == _options(on_linux) - {"--scan-via"}


@pytest.mark.parametrize("name, entry", [("glimta-scan", cli.main), ("glimta", serve.main)])
def test_version_prints_the_version_and_ends_with_0(name, entry, unregistered, started, monkeypatch, capsys):
    """Before any card, socket or program: it answers where no scanner is registered."""
    with pytest.raises(SystemExit) as stopped:
        entry(["--version"])
    assert stopped.value.code == 0
    assert capsys.readouterr() == (f"{name} {version()}\n", "")
    assert started == []


# --- glimta ----------------------------------------------------------------------------

@pytest.fixture
def nothing_after_the_scanner(monkeypatch):
    """Each step that comes after building the scanner fails the test when
    it is reached: the application, the bind, the banner, the browser, the
    server, a notification."""

    def reached(what):
        def fail(*args, **kwargs):
            pytest.fail(f"{what} was reached")
        return fail

    monkeypatch.setattr(web_app, "create_app", reached("create_app"))
    monkeypatch.setattr(serve, "bind", reached("the bind"))
    monkeypatch.setattr(serve, "open_browser", reached("the browser"))
    monkeypatch.setattr(serve, "notify", reached("a notification"))
    monkeypatch.setattr(uvicorn, "Server", reached("the web server"))
    real_t = serve.t

    def no_banner(key, **params):
        if key == "serve.banner":
            pytest.fail("the banner was reached")
        return real_t(key, **params)

    monkeypatch.setattr(serve, "t", no_banner)


@pytest.mark.parametrize("language_code", LANGUAGES)
def test_glimta_says_so_alone_and_exits_2(language_code, unregistered, nothing_after_the_scanner, started,
                                           capsys, caplog):
    caplog.set_level(logging.DEBUG)
    code = serve.main(["--lang", language_code, "--no-browser"])
    out, err = capsys.readouterr()
    assert code == 2
    assert err == _sentence(language_code) + "\n"
    assert out == ""
    assert started == []
    assert _glimta_records(caplog) == []


def test_glimta_starts_nothing_with_the_browser_flag_left_out(unregistered, nothing_after_the_scanner, started,
                                                               capsys):
    assert serve.main(["--lang", "en"]) == 2
    assert capsys.readouterr().err == _sentence("en") + "\n"
    assert started == []


@pytest.mark.parametrize("language_code", LANGUAGES)
def test_a_menu_launch_gets_the_start_up_failure_notification(language_code, unregistered,
                                                              nothing_after_the_scanner, monkeypatch, capsys):
    sent: list[str] = []
    monkeypatch.setattr(serve, "notify", sent.append)
    assert serve.main(["--lang", language_code, "--no-browser", "--detached"]) == 2
    assert capsys.readouterr().err == _sentence(language_code) + "\n"
    assert sent == [_in(language_code, "notify.start_failed")]


def test_glimta_catches_this_error_only(monkeypatch, nothing_after_the_scanner, capsys):
    """Any other failure while the scanner is built is not turned into a
    sentence and an exit code here: it goes on as before."""
    class SynthFailure(errors.ScanFailed):
        pass

    def build(settings):
        raise SynthFailure()

    monkeypatch.setattr(choice, "current_platform", lambda: SYNTH)
    monkeypatch.setitem(choice.REGISTRY, SYNTH, choice.Registration(build))
    with pytest.raises(SynthFailure):
        serve.main(["--lang", "en", "--no-browser"])
    assert capsys.readouterr().err == ""


def test_glimta_does_not_offer_scan_via(unregistered, nothing_after_the_scanner, capsys):
    with pytest.raises(SystemExit) as stopped:
        serve.main(["--lang", "en", "--no-browser", "--scan-via", "direct"])
    assert stopped.value.code == 2
    assert "unrecognized arguments: --scan-via direct" in capsys.readouterr().err


class _FakeSocket:
    def close(self):
        pass

    def getsockname(self):
        return "127.0.0.1", serve.DEFAULT_PORT


@pytest.fixture
def served_without_a_port(monkeypatch):
    """The bind returns a stand-in and the server's run returns at once: no
    port is bound and nothing is served. Records what was handed over."""
    handed_over: dict = {}

    class FakeServer:
        def __init__(self, config):
            handed_over["app"] = config.app

        def run(self, sockets=None):
            handed_over["sockets"] = sockets

        def handle_exit(self, sig, frame):
            pass

        async def on_tick(self, counter):
            return True

    monkeypatch.setattr(serve, "bind", lambda host, port, backlog=128: _FakeSocket())
    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    return handed_over


def test_glimta_with_mock_starts_as_anywhere(monkeypatch, served_without_a_port, started, capsys):
    monkeypatch.setattr(choice, "current_platform", lambda: "linux")
    assert serve.main(["--lang", "en", "--mock", "--no-browser"]) == 0
    on_linux = capsys.readouterr()
    linux_scanner = type(served_without_a_port.pop("app").state.service.scanner)
    monkeypatch.setattr(choice, "current_platform", lambda: SYNTH)
    assert serve.main(["--lang", "en", "--mock", "--no-browser"]) == 0
    assert capsys.readouterr() == on_linux
    assert type(served_without_a_port["app"].state.service.scanner) is linux_scanner
    assert linux_scanner.__name__ == "MockScanner"
    assert "Glimta: http://" in on_linux.err
    assert started == []
