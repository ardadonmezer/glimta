"""The `glimta` command itself.

Found by measuring coverage after the core split: `serve.main` had never been
executed by a test - not the argument checks, not the bind, not the ordering of
what gets printed - and neither had `bind` or the reload watcher, both of which
were written recently and verified only by hand.

The server is never actually served here: uvicorn's run is replaced, so what is
exercised is everything main() does up to and including handing over the
listening socket.
"""

from __future__ import annotations

import io
import json
import os
import socket
import sys
from pathlib import Path
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from glimta.i18n import t
from glimta.web import serve
from scanner_seam import build_with

#: What FastAPI serves at /openapi.json, cut down to the part the probe reads.
GLIMTA_OPENAPI = json.dumps(
    {"openapi": "3.1.0", "info": {"title": "Glimta", "version": "0.1.0"}}
).encode()


@pytest.fixture()
def fake_uvicorn(monkeypatch):
    """Replaces the run, keeps the real Config so its validation still applies."""
    import uvicorn

    handed_over = {}

    class FakeServer:
        def __init__(self, config):
            handed_over["config"] = config

        def run(self, sockets=None):
            handed_over["sockets"] = sockets

        def handle_exit(self, sig, frame):  # main() wraps it to see Ctrl-C
            pass

        async def on_tick(self, counter):  # LocalServer wraps it to see stop()
            return True

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    return handed_over


@pytest.fixture()
def no_browser(monkeypatch):
    opened = []
    monkeypatch.setattr(serve.webbrowser, "open", opened.append)
    return opened


def taken_port() -> tuple[socket.socket, int]:
    """A port that is definitely in use, and the socket holding it."""
    holder = socket.socket()
    if sys.platform != "win32":
        # Windows: a holder with SO_REUSEADDR is not how a program holds a
        # port there, and it changes what a second bind is told.
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", 0))
    holder.listen(1)
    return holder, holder.getsockname()[1]


@pytest.fixture(autouse=True)
def quick_probe(monkeypatch):
    """Shorten the wait for a port that answers nothing.

    A raw listening socket completes the handshake and then says nothing, so
    asking it who it is costs the full timeout. That wait is real and wanted in
    production; here it is only the suite standing still.
    """
    monkeypatch.setattr(serve, "PROBE_TIMEOUT", 0.2)


@pytest.fixture()
def served(request):
    """A real HTTP server on a free port, for the probe to interrogate.

    Real rather than a patched urlopen: what is being tested is whether this
    application recognises another one over a socket, and a stubbed probe would
    prove only that the stub was called.
    """
    started = []

    def start(routes):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                status, body = routes.get(self.path, (404, b"not found"))
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass  # the suite's output is not a web server access log

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        # A short poll interval: shutdown() waits for the next tick, and the
        # default half-second would be spent in teardown by every test here.
        threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()
        started.append(server)
        return server.server_address[1]

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


# --- bind -------------------------------------------------------------------


def test_bind_returns_a_listening_socket():
    sock = serve.bind("127.0.0.1", 0)
    try:
        if sys.platform == "win32":
            # Exclusive there: SO_REUSEADDR would let a second glimta bind
            # the same listening port (serve.bind).
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE)
            assert not sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR)
        else:
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR)
        assert sock.getsockname()[0] == "127.0.0.1"
        # Listening, not merely bound: a client can connect straight away.
        with socket.create_connection(sock.getsockname(), timeout=2):
            pass
    finally:
        sock.close()


def test_bind_reports_a_taken_port_distinctly():
    """PortInUse rather than a bare OSError - it is the one bind failure with
    an obvious remedy, and main() prints that remedy."""
    holder, port = taken_port()
    try:
        with pytest.raises(serve.PortInUse):
            serve.bind("127.0.0.1", port)
    finally:
        holder.close()


def test_bind_handles_an_ipv6_host():
    """getaddrinfo picks the family, so ::1 needs no special case."""
    try:
        sock = serve.bind("::1", 0)
    except OSError as exc:  # pragma: no cover - machine without IPv6 loopback
        pytest.skip(f"no IPv6 loopback here: {exc}")
    try:
        assert sock.family == socket.AF_INET6
    finally:
        sock.close()


def test_bind_raises_other_errors_unchanged():
    """An address that cannot belong to this machine is not "port in use"."""
    with pytest.raises(OSError) as exc:
        serve.bind("192.0.2.1", 9)  # TEST-NET-1, never local
    assert not isinstance(exc.value, serve.PortInUse)


# --- main -------------------------------------------------------------------


def test_a_fixture_without_mock_is_refused():
    """--fixture only means something in mock mode; argparse exits 2."""
    with pytest.raises(SystemExit) as exc:
        serve.main(["--fixture", "whatever.txt"])
    assert exc.value.code == 2


def test_main_binds_and_hands_the_socket_to_uvicorn(fake_uvicorn, no_browser, capsys):
    assert serve.main(["--mock", "--no-browser", "--port", "0"]) == 0

    sockets = fake_uvicorn["sockets"]
    assert len(sockets) == 1
    address, port = sockets[0].getsockname()
    assert address == "127.0.0.1" and port != 0
    sockets[0].close()

    err = capsys.readouterr().err
    assert f"Glimta: http://127.0.0.1:{port}/\n" in err  # the port it got, not the 0 that was asked for
    # Mock mode names both recordings, since the two views read different ones.
    assert "mock mode:" in err and "mock link:" in err
    assert no_browser == []


def test_the_address_is_printed_only_after_a_successful_bind(fake_uvicorn, capsys):
    """The ordering guarantee: a URL on screen is one that was listening."""
    holder, port = taken_port()
    try:
        assert serve.main(["--mock", "--no-browser", "--port", str(port)]) == 1
    finally:
        holder.close()

    err = capsys.readouterr().err
    assert f"port {port} is already in use" in err
    assert f"--port {port + 1}" in err  # the remedy, not just the diagnosis
    assert "Glimta: http://" not in err
    assert "sockets" not in fake_uvicorn  # uvicorn was never reached


# --- edition selection ----------------------------------------------------
#
# The tier a startup runs at, chosen by --edition / GLIMTA_EDITION. The app
# handed to uvicorn is the whole answer: app.state.license.to_dict() is what
# /api/interfaces later reports.


def _license_of(handed_over) -> dict:
    app = handed_over["config"].app
    handed_over["sockets"][0].close()
    return app.state.license.to_dict()


def test_the_default_startup_is_the_community_edition(fake_uvicorn, no_browser, monkeypatch):
    monkeypatch.delenv("GLIMTA_EDITION", raising=False)
    assert serve.main(["--mock", "--no-browser", "--port", "0"]) == 0
    assert _license_of(fake_uvicorn) == {"tier": 1, "ai": False}


def test_edition_community_is_tier_1(fake_uvicorn, no_browser, monkeypatch):
    monkeypatch.delenv("GLIMTA_EDITION", raising=False)
    serve.main(["--mock", "--no-browser", "--port", "0", "--edition", "community"])
    assert _license_of(fake_uvicorn) == {"tier": 1, "ai": False}


def test_edition_hedy_starts_tier_2(fake_uvicorn, no_browser, monkeypatch):
    monkeypatch.delenv("GLIMTA_EDITION", raising=False)
    assert serve.main(
        ["--mock", "--no-browser", "--port", "0", "--edition", "hedy"]
    ) == 0
    assert _license_of(fake_uvicorn) == {"tier": 2, "ai": True}


def test_the_env_var_alone_selects_hedy(fake_uvicorn, no_browser, monkeypatch):
    monkeypatch.setenv("GLIMTA_EDITION", "hedy")
    serve.main(["--mock", "--no-browser", "--port", "0"])
    assert _license_of(fake_uvicorn) == {"tier": 2, "ai": True}


def test_the_cli_flag_beats_the_env_var(fake_uvicorn, no_browser, monkeypatch):
    """CLI wins, matching how i18n.resolve() picks the language."""
    monkeypatch.setenv("GLIMTA_EDITION", "hedy")
    serve.main(["--mock", "--no-browser", "--port", "0", "--edition", "community"])
    assert _license_of(fake_uvicorn) == {"tier": 1, "ai": False}


def test_an_unknown_edition_flag_is_refused():
    """choices= makes argparse do it, exit 2 like every other bad flag."""
    with pytest.raises(SystemExit) as exc:
        serve.main(["--mock", "--edition", "professional"])
    assert exc.value.code == 2


def test_an_unknown_edition_env_value_is_refused(monkeypatch, capsys):
    monkeypatch.setenv("GLIMTA_EDITION", "pro")
    with pytest.raises(SystemExit) as exc:
        serve.main(["--mock", "--no-browser", "--port", "0"])
    assert exc.value.code == 2
    assert "pro" in capsys.readouterr().err  # the offending value is named


def test_edition_is_a_hidden_developer_flag(capsys):
    """--edition overrides the activation for development; a user's edition
    is their activation, so --help does not offer it."""
    with pytest.raises(SystemExit):
        serve.main(["--help"])
    assert "--edition" not in capsys.readouterr().out


def _source_of(handed_over) -> str:
    app = handed_over["config"].app
    handed_over["sockets"][0].close()
    return app.state.license_service.source


def test_without_an_edition_the_activation_decides(fake_uvicorn, no_browser, monkeypatch):
    monkeypatch.delenv("GLIMTA_EDITION", raising=False)
    serve.main(["--mock", "--no-browser", "--port", "0"])
    assert _source_of(fake_uvicorn) == "activation"


@pytest.mark.parametrize("args, env", [(["--edition", "community"], None), ([], "hedy")])
def test_an_edition_from_either_place_is_a_dev_override(fake_uvicorn, no_browser, monkeypatch, args, env):
    if env:
        monkeypatch.setenv("GLIMTA_EDITION", env)
    else:
        monkeypatch.delenv("GLIMTA_EDITION", raising=False)
    serve.main(["--mock", "--no-browser", "--port", "0", *args])
    assert _source_of(fake_uvicorn) == "dev_override"


# --- a port that is taken by us -----------------------------------------------
#
# Clicking the desktop entry twice used to print "port 8765 is already in use"
# to a stderr nobody was reading (Terminal=false), so the second click looked
# like nothing happening at all. These cover the two halves of telling apart
# "taken by another glimta" from "taken by something else".


def test_a_second_launch_opens_the_running_one(fake_uvicorn, no_browser, served, capsys):
    """The whole point: the user asked to see Glimta and now sees Glimta.

    No second server is started - uvicorn is never reached - and the exit code
    is 0, because nothing failed. The address opened is the one asked for, not
    one this code went looking for.
    """
    port = served({"/openapi.json": (200, GLIMTA_OPENAPI)})
    url = f"http://127.0.0.1:{port}/"

    assert serve.main(["--mock", "--port", str(port)]) == 0
    assert "sockets" not in fake_uvicorn  # no second server
    assert no_browser == [url]

    err = capsys.readouterr().err
    assert f"already running on {url}" in err
    # Still announced, and still not announced as something it is not: the
    # banner belongs to a server this process started.
    assert "Glimta: http://" not in err


def test_the_second_launch_still_obeys_no_browser(fake_uvicorn, no_browser, served, capsys):
    """--no-browser is about this command opening a browser, not about which
    server it would have pointed at."""
    port = served({"/openapi.json": (200, GLIMTA_OPENAPI)})

    assert serve.main(["--mock", "--no-browser", "--port", str(port)]) == 0
    assert no_browser == []
    assert "already running" in capsys.readouterr().err


def test_a_server_that_is_not_glimta_is_still_a_failure(
    fake_uvicorn, no_browser, served, capsys
):
    """Something answers, and answers HTTP, and is still not us. Opening a
    browser at a stranger's port would be worse than the error it replaced."""
    port = served({})  # 404 for everything, /openapi.json included

    assert serve.main(["--mock", "--port", str(port)]) == 1
    assert no_browser == []
    err = capsys.readouterr().err
    assert f"port {port} is already in use" in err
    assert "already running" not in err


def test_someone_elses_openapi_document_is_not_ours(
    fake_uvicorn, no_browser, served, capsys
):
    """The closest thing to a false positive there is: a real FastAPI on the
    port this application wanted. It is recognised by the name in the document,
    so another one does not pass."""
    other = json.dumps({"openapi": "3.1.0", "info": {"title": "Something Else"}})
    port = served({"/openapi.json": (200, other.encode())})

    assert serve.main(["--mock", "--port", str(port)]) == 1
    assert no_browser == []
    assert "already running" not in capsys.readouterr().err


# --- the probe on its own -----------------------------------------------------


def test_the_probe_says_no_when_nothing_is_listening():
    """Connection refused is an answer, not an error to raise."""
    free = socket.socket()
    free.bind(("127.0.0.1", 0))
    port = free.getsockname()[1]
    free.close()

    assert serve.running_glimta(f"http://127.0.0.1:{port}/", timeout=0.2) is False


def test_the_probe_says_no_when_the_port_never_answers():
    """A socket that accepts and then says nothing. The launch must not hang on
    it, and the timeout must not surface as an exception."""
    holder, port = taken_port()
    try:
        assert serve.running_glimta(f"http://127.0.0.1:{port}/", timeout=0.2) is False
    finally:
        holder.close()


def test_the_probe_says_no_to_a_reply_that_is_not_json(served):
    """It speaks HTTP and answers 200 - the two things that would satisfy a
    lazier check - and sends a web page."""
    port = served({"/openapi.json": (200, b"<html>hello</html>")})
    assert serve.running_glimta(f"http://127.0.0.1:{port}/", timeout=0.5) is False


def test_the_probe_ignores_a_proxy_set_in_the_environment(served, monkeypatch):
    """A yes stays a yes when the environment names a proxy.

    Not an invented environment: these are the three variables dh-python's
    pybuild exports so that a package build cannot reach the network
    (pybuild 6.20250414, lines 61-69), and no_proxy really does say "localhost"
    alone, which does not cover the 127.0.0.1 this probe asks for. The first CI
    .deb build failed here - in main(), two tests away from the cause - and the
    same environment can belong to an office desktop, where it would tell a
    user that the port is in use rather than opening the Glimta already
    running.

    The values are pinned rather than generalised on purpose: this test says
    "in exactly this environment", which is the claim that was measured.
    """
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9/")
    monkeypatch.setenv("https_proxy", "https://127.0.0.1:9/")
    monkeypatch.setenv("no_proxy", "localhost")
    # urlopen builds one opener for the whole process and keeps it, proxies
    # frozen in at that moment, so whether an earlier test in this process
    # already called it would otherwise decide the answer here. Cleared, so
    # this test is about the code under it and not about test order.
    monkeypatch.setattr(serve.urllib.request, "_opener", None)

    port = served({"/openapi.json": (200, GLIMTA_OPENAPI)})
    assert serve.running_glimta(f"http://127.0.0.1:{port}/", timeout=1.0) is True


# --- saying it where a desktop user can see it --------------------------------


def test_a_detached_launch_reports_a_taken_port_to_the_desktop(
    monkeypatch, fake_uvicorn, capsys
):
    """--detached is the .desktop menu entry saying "no terminal here". Then,
    and only then, a launch that cannot bind raises a desktop notification -
    in its own words: the stderr line says --port, and a menu user has no
    place to type it. The stderr line itself is unchanged."""
    calls = []
    monkeypatch.setattr(serve.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(serve.subprocess, "run", lambda cmd, **kw: calls.append(cmd))

    holder, port = taken_port()
    try:
        assert (
            serve.main(["--mock", "--no-browser", "--detached", "--port", str(port)])
            == 1
        )
    finally:
        holder.close()

    assert len(calls) == 1
    argv = calls[0]
    assert argv[0] == "/usr/bin/notify-send"
    # The synchronous hint keys the notification so repeats replace rather than
    # stack. NOT --transient: a launch-failure notification has to be kept, not
    # flashed and dropped (see notify()).
    assert any(a.startswith("--hint=") and "synchronous" in a for a in argv)
    assert "--transient" not in argv
    # "Glimta" is the application's name, not a translated string; the body is
    # the notify.* sentence, and the terminal keeps its flag.
    assert argv[-2] == "Glimta"
    assert argv[-1] == t("notify.port_in_use", port=port)
    assert str(port) in argv[-1] and "--" not in argv[-1]
    err = capsys.readouterr().err
    assert err.strip() == t("serve.port_in_use", port=port, suggestion=port + 1)
    assert f"--port {port + 1}" in err


def test_a_detached_launch_reports_any_other_bind_failure_too(
    monkeypatch, fake_uvicorn, capsys
):
    """The other bind errors used to print to stderr and stop - from the menu,
    that is a click that does nothing. Now they notify as well, with the
    sentence that names no reason: which errnos reach here from a menu launch
    has not been measured, and a guessed reason is worse than "look in a
    terminal". The stderr line keeps the real reason."""
    calls = []
    monkeypatch.setattr(serve.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(serve.subprocess, "run", lambda cmd, **kw: calls.append(cmd))

    assert (
        serve.main(["--mock", "--no-browser", "--detached", "--host", "192.0.2.1"])
        == 1
    )

    assert len(calls) == 1
    assert calls[0][-2:] == ["Glimta", t("notify.start_failed")]
    assert "--" not in calls[0][-1]
    err = capsys.readouterr().err
    assert "could not listen on 192.0.2.1:8765" in err
    assert "Glimta: http://" not in err


def test_a_browser_that_cannot_be_opened_is_notified_and_the_server_goes_on(
    monkeypatch, fake_uvicorn, capsys
):
    """webbrowser.open answers False when it finds no browser; open_browser
    used to swallow that. The server still has to start - the page is up -
    but from the menu nobody sees the URL on stderr, so the address is sent
    as a notification. Only with --detached: a terminal already has the
    warning line."""
    calls = []
    monkeypatch.setattr(serve.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(serve.subprocess, "run", lambda cmd, **kw: calls.append(cmd))
    monkeypatch.setattr(serve.webbrowser, "open", lambda url: False)

    assert serve.main(["--mock", "--detached", "--port", "0"]) == 0

    assert fake_uvicorn["sockets"], "the server was not started"
    port = fake_uvicorn["sockets"][0].getsockname()[1]
    assert port != 0 and len(calls) == 1
    assert calls[0][-2:] == ["Glimta", t("notify.no_browser", port=port)]
    assert "--" not in calls[0][-1]
    err = capsys.readouterr().err
    assert t("serve.no_browser", url=f"http://127.0.0.1:{port}/") in err
    assert t("serve.banner", url=f"http://127.0.0.1:{port}/") in err

    # The same launch from a shell: the warning line, no popup.
    for sock in fake_uvicorn["sockets"]:
        sock.close()  # the first run's socket, or the second overwrites it unclosed
    calls.clear()
    assert serve.main(["--mock", "--port", "0"]) == 0
    assert calls == []
    assert "no web browser could be opened" in capsys.readouterr().err


def test_no_notification_sentence_names_a_command_line_flag():
    """The sibling of test_messages' web-wording tests: every notify.* text
    is read by a person who clicked a menu entry, and none of them may say
    --anything. Read from the file so a new key is covered on arrival."""
    from glimta import i18n

    keys = [key for key in i18n.load("en") if key.startswith("notify.")]
    assert keys, "no notify.* keys in en.json"
    for key in keys:
        sentence = t(key, port=8765, path="PATH")
        assert "--" not in sentence, f"{key}: {sentence}"
        assert "{" not in sentence, f"{key} has a placeholder left over"


def test_a_failed_launch_is_not_notified_without_detached(
    monkeypatch, fake_uvicorn, capsys
):
    """The regression guard. This path used to call notify() on every caller,
    so `pytest` and every terminal start of `glimta` fired real desktop
    notifications. Without --detached the run must stay off - reaching
    notify-send at all fails the test."""
    monkeypatch.setattr(serve.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        serve.subprocess, "run", lambda *a, **kw: pytest.fail("notify-send was run")
    )

    holder, port = taken_port()
    try:
        assert serve.main(["--mock", "--no-browser", "--port", str(port)]) == 1
    finally:
        holder.close()

    assert f"port {port} is already in use" in capsys.readouterr().err


def test_no_desktop_notification_when_stderr_is_a_terminal(monkeypatch, fake_uvicorn):
    """--detached and yet a terminal is attached - a developer running the
    .desktop command by hand. notify() returns before notify-send: the message
    is already on screen."""

    class Terminal(io.StringIO):
        def isatty(self):
            return True

    fake_err = Terminal()
    monkeypatch.setattr(serve.sys, "stderr", fake_err)
    monkeypatch.setattr(serve.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        serve.subprocess, "run", lambda *a, **kw: pytest.fail("notify-send was run")
    )

    holder, port = taken_port()
    try:
        assert (
            serve.main(["--mock", "--no-browser", "--detached", "--port", str(port)])
            == 1
        )
    finally:
        holder.close()

    assert f"port {port} is already in use" in fake_err.getvalue()


def test_nothing_is_notified_when_notify_send_is_missing(
    monkeypatch, fake_uvicorn, capsys
):
    """notify-send is not a dependency and must never become one. --detached is
    passed so notify() is genuinely entered; the run is made to explode so that
    reaching it past the missing-notifier check would fail the test."""
    monkeypatch.setattr(serve.shutil, "which", lambda name: None)
    monkeypatch.setattr(
        serve.subprocess, "run", lambda *a, **kw: pytest.fail("notify-send was run")
    )

    holder, port = taken_port()
    try:
        assert (
            serve.main(["--mock", "--no-browser", "--detached", "--port", str(port)])
            == 1
        )
    finally:
        holder.close()

    assert f"port {port} is already in use" in capsys.readouterr().err


def test_an_unbindable_address_is_reported_and_stops(fake_uvicorn, capsys):
    assert serve.main(["--mock", "--no-browser", "--host", "192.0.2.1"]) == 1
    err = capsys.readouterr().err
    assert "could not listen on 192.0.2.1:8765" in err
    assert "Glimta: http://" not in err


def test_a_non_local_host_warns_before_anything_else(fake_uvicorn, no_browser, capsys):
    """Raw scan data leaving the machine has to be stated, not discovered."""
    assert serve.main(["--mock", "--no-browser", "--host", "0.0.0.0", "--port", "0"]) == 0
    fake_uvicorn["sockets"][0].close()

    err = capsys.readouterr().err
    warning = err.index("warning: listening on 0.0.0.0")
    assert warning < err.index("Glimta: http://")


def test_the_browser_opens_unless_told_not_to(fake_uvicorn, no_browser):
    assert serve.main(["--mock", "--port", "0"]) == 0
    port = fake_uvicorn["sockets"][0].getsockname()[1]
    fake_uvicorn["sockets"][0].close()
    assert port != 0 and no_browser == [f"http://127.0.0.1:{port}/"]


def test_an_ipv6_address_is_written_in_brackets(fake_uvicorn, no_browser, capsys):
    assert serve.local_url("::1", 8765) == "http://[::1]:8765/"
    assert serve.local_url("localhost", 8765) == "http://localhost:8765/"
    try:
        serve.bind("::1", 0).close()
    except OSError:
        return  # no IPv6 here: there is no such server to announce
    assert serve.main(["--mock", "--host", "::1", "--port", "0"]) == 0
    port = fake_uvicorn["sockets"][0].getsockname()[1]
    fake_uvicorn["sockets"][0].close()
    assert no_browser == [f"http://[::1]:{port}/"]
    assert f"Glimta: http://[::1]:{port}/\n" in capsys.readouterr().err


def test_a_headless_browser_failure_does_not_stop_the_server(fake_uvicorn, monkeypatch):
    def explode(url):
        raise RuntimeError("no display")

    monkeypatch.setattr(serve.webbrowser, "open", explode)
    assert serve.main(["--mock", "--port", "0"]) == 0
    fake_uvicorn["sockets"][0].close()


def test_real_mode_prints_no_mock_notes(fake_uvicorn, no_browser, capsys, monkeypatch):
    """Without --mock the scanner is the real one, and nothing claims otherwise."""
    from glimta.core.scanner.real import RealScanner

    # Its commands answer from a script: the startup line asks the scanner
    # for a card and a route, and no test runs iw or busctl for real.
    def nothing_answers(argv, timeout=None):
        return 1, "", "not here"

    build_with(monkeypatch, lambda settings: RealScanner(
        runner=nothing_answers, scan_via=settings.scan_via, exists=lambda _p: False,
        sysfs_net="/nonexistent/glimta-sysfs"))
    assert serve.main(["--no-browser", "--port", "0"]) == 0
    fake_uvicorn["sockets"][0].close()
    assert "mock" not in capsys.readouterr().err
    assert isinstance(fake_uvicorn["config"].app.state.service.scanner, RealScanner)


def test_the_two_interface_flags_reach_the_app(fake_uvicorn, no_browser):
    assert serve.main([
        "--mock", "--no-browser", "--port", "0",
        "--interface", "wlx025a563e91c4", "--link-interface", "wlp7s0",
    ]) == 0
    fake_uvicorn["sockets"][0].close()

    state = fake_uvicorn["config"].app.state
    assert state.service.interface == "wlx025a563e91c4"
    assert state.link_service.interface == "wlp7s0"


# --- --reload ---------------------------------------------------------------


def test_no_watcher_thread_without_reload(fake_uvicorn, no_browser, monkeypatch):
    """A server that restarts itself is a surprise; it has to be asked for."""
    started = []
    monkeypatch.setattr(serve, "watch_and_restart", lambda paths: started.append(paths))
    assert serve.main(["--mock", "--no-browser", "--port", "0"]) == 0
    fake_uvicorn["sockets"][0].close()
    assert started == []


def test_reload_starts_a_daemon_watcher_on_the_package(fake_uvicorn, no_browser, monkeypatch):
    pytest.importorskip("watchfiles", reason="--reload needs watchfiles: the [reload] extra (also in [dev])")
    threads = []

    class FakeThread:
        def __init__(self, target, args, daemon):
            self.target, self.args, self.daemon = target, args, daemon
            threads.append(self)

        def start(self):
            self.started = True

    monkeypatch.setattr(serve.threading, "Thread", FakeThread)
    assert serve.main(["--mock", "--no-browser", "--port", "0", "--reload"]) == 0
    fake_uvicorn["sockets"][0].close()

    assert len(threads) == 1
    watcher = threads[0]
    assert watcher.target is serve.watch_and_restart
    # Daemon: it re-execs the process, so there is nothing to shut down cleanly.
    assert watcher.daemon is True
    assert watcher.args[0][0].endswith(os.sep + "glimta")


def test_the_watcher_re_execs_with_the_same_arguments(monkeypatch, capsys):
    """Not uvicorn's reloader: that needs an import string, and the options
    would then have to reach the child through the environment - which mock
    mode may not do."""
    stub = types.ModuleType("watchfiles")
    stub.watch = lambda *paths: iter([{("modified", "/x/app.py")}])
    monkeypatch.setitem(sys.modules, "watchfiles", stub)

    calls = []
    monkeypatch.setattr(serve.os, "execv", lambda path, argv: calls.append((path, argv)))
    monkeypatch.setattr(sys, "argv", ["glimta", "--mock", "--reload"])

    serve.watch_and_restart(["/x"])

    assert calls == [(sys.executable, [sys.executable, "glimta", "--mock", "--reload"])]
    assert "app.py changed, restarting" in capsys.readouterr().err


def test_nothing_is_announced_as_watched_when_watchfiles_is_missing(
    fake_uvicorn, no_browser, monkeypatch, capsys
):
    """The two lines must never both appear. They did: main() printed
    "reload: watching <path>" and the thread it started then failed to import
    watchfiles and printed the warning, so the server announced a watcher it
    did not have. Availability is settled first now, and only one of the two
    sentences is ever printed."""
    monkeypatch.setitem(sys.modules, "watchfiles", None)

    threads = []
    class FakeThread:
        def __init__(self, target, args, daemon):
            threads.append(self)

        def start(self):  # pragma: no cover - never reached when it works
            pass

    monkeypatch.setattr(serve.threading, "Thread", FakeThread)
    assert serve.main(["--mock", "--no-browser", "--port", "0", "--reload"]) == 0
    fake_uvicorn["sockets"][0].close()

    err = capsys.readouterr().err
    assert "--reload needs watchfiles" in err
    assert "reload: watching" not in err
    # And no watcher was started to find that out the hard way.
    assert threads == []


def test_the_watcher_says_so_when_watchfiles_is_missing(monkeypatch, capsys):
    """watchfiles is an optional extra of this package ([reload]), so a plain
    install really does arrive without it - a distribution package is expected
    to. The server should keep running without reload rather than fail."""
    monkeypatch.setitem(sys.modules, "watchfiles", None)
    serve.watch_and_restart(["/x"])
    assert "--reload needs watchfiles" in capsys.readouterr().err


# --- one logging setup for every start path --------------------------------


def test_configure_logging_gives_glimta_warnings_a_time_a_level_and_a_name(monkeypatch):
    """A warning from glimta.core used to reach stderr through logging's
    last-resort handler: the bare message. Now the "glimta" logger has one
    stderr handler with time, level and name - and only one, however many
    times the setup runs. (Earlier tests in the process may already have
    run main(); the logger is started clean here.)"""
    import io
    import logging
    import re

    monkeypatch.setattr(logging.getLogger("glimta"), "handlers", [])
    stream = io.StringIO()
    logger = serve.configure_logging(stream)
    serve.configure_logging(stream)  # idempotent
    ours = [h for h in logger.handlers if getattr(h, "_glimta_stderr", False)]
    assert len(ours) == 1
    logging.getLogger("glimta.core.snapshot_report").warning("snapshot x excluded: y")
    line = stream.getvalue().strip()
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} WARNING glimta\.core\.snapshot_report: snapshot x excluded: y", line), line


def test_main_configures_logging_before_anything_else():
    """Every start path enters through main(): the `glimta` command
    (pyproject's console script), `python -m glimta.web.serve`, and the
    desktop window's child process (glimta/desktop/main.py runs one of the
    two). main() begins with
    open_server(); one call at the top of that covers all three."""
    import inspect
    from pathlib import Path as _Path

    body = inspect.getsource(serve.open_server)
    assert body.index("configure_logging()") < body.index("build_parser()")
    desktop = (_Path(__file__).resolve().parents[1] / "glimta" / "desktop" / "main.py").read_text(encoding="utf-8")
    assert '[sys.executable, "-m", "glimta.web.serve"]' in desktop and 'shutil.which("glimta")' in desktop


# --- Ctrl-C is a quiet exit, code 130 -----------------------------------------


def _serve_until(signum: int) -> tuple[int, str]:
    """The real server as a child process (mock scanner, no browser), sent
    ``signum`` once it answers: its exit code and stderr. The child gets
    SIGINT's default disposition explicitly: a test runner started in the
    background has it ignored, and the child would inherit that and shrug
    the signal off."""
    import re
    import signal
    import socket
    import subprocess
    import time
    import urllib.request

    root = Path(__file__).resolve().parents[1]
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    # Windows: no preexec_fn, and Ctrl-C cannot be sent to one process
    # alone. The child gets its own process group, and SIGINT is sent as
    # CTRL_BREAK_EVENT - the console interrupt a group can receive. SIGTERM
    # there is Popen's TerminateProcess, as for the desktop's terminate().
    windows = sys.platform == "win32"
    if windows:
        group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    else:
        group = {"preexec_fn": lambda: signal.signal(signal.SIGINT, signal.SIG_DFL)}
    proc = subprocess.Popen(
        [sys.executable, "-m", "glimta.web.serve", "--mock", "--no-browser",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **group,
    )
    try:
        for _ in range(80):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/interfaces", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        else:
            proc.kill()
            pytest.fail("the server never answered: " + proc.communicate(timeout=5)[1][-500:])
        proc.send_signal(signal.CTRL_BREAK_EVENT if windows and signum == signal.SIGINT else signum)
        _out, err = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert re.search(r"^Glimta: http://127\.0\.0\.1:\d+/$", err, re.M), err  # it did start normally
    return proc.returncode, err


def test_sigint_ends_the_server_quietly_with_exit_code_130():
    """SIGINT once the server answers: no traceback on stderr, exit code
    130 - the shell's own code for an interrupted command - on every uvicorn
    Glimta supports. A recent uvicorn hands the interrupt back to main()
    after its own shutdown, and main() answers it instead of letting it
    print; uvicorn 0.27.1 (Ubuntu 24.04) returns from run() instead, and
    main() knows it was SIGINT from the signals it saw uvicorn's handler
    receive. NEGATIVE CONTROLS: drop the `except KeyboardInterrupt` around
    server.run() and a recent uvicorn's exit code is -2 (killed by SIGINT)
    with a traceback; drop the `signal.SIGINT in received` return and
    0.27.1's is 0."""
    import signal

    code, err = _serve_until(signal.SIGINT)
    assert code == 130, (code, err[-800:])
    assert "Traceback" not in err and "KeyboardInterrupt" not in err, err[-800:]


@pytest.mark.linux_only(reason="a catchable terminate signal: on Windows Popen.terminate() is TerminateProcess, "
                               "which ends the server without letting it run any code")
def test_sigterm_is_not_reported_as_an_interrupt():
    """SIGTERM - what the desktop window's terminate() sends - is not Ctrl-C:
    never 130, and no traceback. Its code is uvicorn's own and differs by
    version (0.27.1 returns from run(), 0; a recent uvicorn re-raises the
    signal after shutdown, -15), so either is accepted and 130 is not.
    NEGATIVE CONTROL: return 130 for any signal received and 0.27.1 fails
    here."""
    import signal

    code, err = _serve_until(signal.SIGTERM)
    assert code != 130 and code in (0, -signal.SIGTERM), (code, err[-800:])
    assert "Traceback" not in err, err[-800:]


def test_the_app_answers_the_host_it_was_told_to_listen_on(fake_uvicorn, no_browser):
    """glimta.web.host_check: the three local names always, and --host too -
    so `--host <LAN address>` still serves the page it announces."""
    serve.main(["--mock", "--no-browser", "--port", "0"])
    app = fake_uvicorn["config"].app
    fake_uvicorn["sockets"][0].close()
    from glimta.web.host_check import LocalHostOnly

    [check] = [m for m in app.user_middleware if m.cls is LocalHostOnly]
    # Starlette 0.31 (Ubuntu 24.04) keeps them as .options, later ones as .kwargs.
    options = check.kwargs if hasattr(check, "kwargs") else check.options
    assert options == {"extra_host": serve.DEFAULT_HOST}
