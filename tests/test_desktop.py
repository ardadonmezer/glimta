"""glimta/desktop/main.py, checked as text.

The GUI stack (python3-gi, WebKit 6.0) is not in the test virtualenv, so this
file is imported here only against a stand-in for GTK (the `desktop` fixture);
the rest is checked as text: the
?client=desktop mark, and the ::create -> system-browser hand-off. The real
proof is a live run.
"""

from __future__ import annotations

import re
from pathlib import Path

MAIN = (Path(__file__).resolve().parents[1] / "glimta" / "desktop" / "main.py").read_text(
    encoding="utf-8"
)


def _function(src: str, name: str) -> str:
    start = src.index(f"def {name}(")
    lines = src[start:].splitlines()
    body = [lines[0]]
    for line in lines[1:]:
        if line and not line[0].isspace() and not line.startswith(")"):
            break
        body.append(line)
    return "\n".join(body)


def test_the_desktop_mark_is_the_client_query_param():
    assert 'DESKTOP_MARK = "?client=desktop"' in MAIN


def test_the_mark_is_appended_only_on_the_way_into_the_view():
    build = _function(MAIN, "build_window")
    assert 'view.load_uri(f"{url}{DESKTOP_MARK}&owns={owns}")' in build
    # server.url itself (probes, "already running" checks) stays unmarked
    assert "url = local_url(window_host(host), port)" in MAIN
    assert "DESKTOP_MARK" not in _function(MAIN, "start_server")


def test_the_view_url_tells_the_page_who_owns_the_server():
    """The page's running-scan close warning depends on whether closing this
    window stops the server. server.owned knows that, and is settled before
    the window is built, so it rides in on the query string."""
    build = _function(MAIN, "build_window")
    assert 'owns = "server" if server.owned else "external"' in build
    assert 'DESKTOP_MARK}&owns={owns}' in build


def test_a_new_view_request_is_handed_to_the_system_browser():
    build = _function(MAIN, "build_window")
    assert 'view.connect("create", open_in_system_browser)' in build

    handler = _function(MAIN, "open_in_system_browser")
    assert "navigation_action.get_request().get_uri()" in handler  # the target URL
    assert "Gtk.UriLauncher(uri=uri).launch(" in handler           # off to the default browser
    assert "return None" in handler                                # ::create gets no new WebView


def test_only_an_openable_address_is_handed_over():
    """The rule itself is tests/test_links.py; here: it stands before the launch."""
    handler = _function(MAIN, "open_in_system_browser")
    assert "from glimta.core.links import openable" in MAIN
    assert handler.index("if not openable(uri):\n        return None") < handler.index("Gtk.UriLauncher(uri=uri)")


def test_no_second_webkit_view_is_ever_constructed_in_the_handler():
    """The hand-off replaces the new view, it does not also make one."""
    handler = _function(MAIN, "open_in_system_browser")
    assert "WebKit.WebView(" not in handler


# --- the auto-scan-aware close dialog ---------------------------------


def test_close_request_is_wired():
    build = _function(MAIN, "build_window")
    assert 'window.connect("close-request", lambda w: on_close_request(w, url, server))' in build


# What the dialog says and does is tested by running it: "the close dialog"
# below, against the stand-in GTK.


# --- a failed start is a dialog, not a click that does nothing -------------
#
# These run the code. The GUI stack is stood in for by a `gi` of plain Python
# objects that record what was asked of them - enough for main.py to import and
# for report_failure / start_server to run to their decisions, with no display
# and no WebKit. The live proof - dialog on screen with a port held by
# http.server, notification instead when no display can be opened - was a run
# on the Ubuntu 26 desktop, recorded in the commit that added these.

import importlib
import socket
import subprocess
import sys
import types

import pytest

from glimta.i18n import Translator, t


class _AlertDialog:
    def __init__(self):
        self.parent = self.callback = None

    def set_message(self, message):
        self.message = message

    def set_detail(self, detail):
        self.detail = detail

    def set_buttons(self, buttons):
        self.buttons = list(buttons)

    def set_cancel_button(self, index):
        self.cancel = index

    def set_default_button(self, index):
        self.default = index

    def choose(self, parent, cancellable, callback):
        self.parent, self.callback = parent, callback


class _Application:
    def __init__(self, application_id=None, flags=None):
        self.application_id = application_id
        self.handlers = {}
        self.held = 0

    def connect(self, name, handler):
        self.handlers[name] = handler

    def hold(self):
        self.held += 1

    def release(self):
        self.held -= 1

    def run(self, argv):
        # A real loop would block on the dialog; here activate runs once and
        # the "loop" ends, which is exactly what a held application must not
        # let happen before the dialog is answered - see the held count.
        self.handlers["activate"](self)
        return 0


@pytest.fixture()
def desktop(monkeypatch):
    """glimta.desktop.main imported against a stand-in gi.

    Yields the module and a dict the stand-ins write into: `dialogs` (every
    Gtk.AlertDialog built), `apps` (every Gtk.Application), and `display`,
    which the test sets to None to take the screen away.
    """
    seen = {"dialogs": [], "apps": [], "display": object()}

    def alert_dialog():
        dialog = _AlertDialog()
        seen["dialogs"].append(dialog)
        return dialog

    def application(**kwargs):
        app = _Application(**kwargs)
        seen["apps"].append(app)
        return app

    gtk = types.SimpleNamespace(
        AlertDialog=alert_dialog, Application=application, init_check=lambda: True
    )
    gdk = types.SimpleNamespace(
        Display=types.SimpleNamespace(get_default=lambda: seen["display"])
    )
    gio = types.SimpleNamespace(ApplicationFlags=types.SimpleNamespace(NON_UNIQUE=1))
    repository = types.ModuleType("gi.repository")
    repository.Gtk, repository.Gdk, repository.Gio = gtk, gdk, gio
    repository.WebKit = types.SimpleNamespace()
    repository.GLib = types.SimpleNamespace(
        UserDirectory=types.SimpleNamespace(DIRECTORY_DOWNLOAD=2),
        get_user_special_dir=lambda which: seen.get("downloads"))
    gi = types.ModuleType("gi")
    gi.require_version = lambda namespace, version: None
    gi.repository = repository
    monkeypatch.setitem(sys.modules, "gi", gi)
    monkeypatch.setitem(sys.modules, "gi.repository", repository)

    sys.modules.pop("glimta.desktop.main", None)
    main = importlib.import_module("glimta.desktop.main")
    try:
        yield main, seen
    finally:
        sys.modules.pop("glimta.desktop.main", None)


def test_a_failed_start_is_a_dialog_and_not_also_a_notification(desktop, monkeypatch, capsys):
    """The person who clicked the menu entry gets a window that stays until
    they close it - "Glimta", the sentence, one Close button. The stderr line
    still carries the detail. And no notification on top: one message, not
    the same one twice."""
    main, seen = desktop
    notified = []
    monkeypatch.setattr(main, "notify", notified.append)

    main.report_failure(main.StartFailed("the detail, with code 1", "What to do."))

    assert notified == []
    (dialog,) = seen["dialogs"]
    assert dialog.message == "Glimta"
    assert dialog.detail == "What to do."
    assert dialog.buttons == ["Close"]
    assert dialog.parent is None  # there is no window; that is the point
    (app,) = seen["apps"]
    assert app.held == 1  # kept alive until the dialog answers
    assert capsys.readouterr().err == "glimta-desktop: the detail, with code 1\n"


def test_without_a_display_the_notification_is_the_fallback(desktop, monkeypatch, capsys):
    """No screen, no dialog - and then the sentence must still get out. Gated
    on the default display, not init_check(): measured on GTK 4.22, the
    latter says True with no display and app.run() then segfaults."""
    main, seen = desktop
    seen["display"] = None
    notified = []
    monkeypatch.setattr(main, "notify", notified.append)

    main.report_failure(main.StartFailed("detail", "What to do."))

    assert seen["dialogs"] == []
    assert notified == ["What to do."]
    assert "glimta-desktop: detail" in capsys.readouterr().err


def test_a_dialog_that_blows_up_falls_back_to_the_notification(desktop, monkeypatch):
    main, seen = desktop
    notified = []
    monkeypatch.setattr(main, "notify", notified.append)

    def exploding(**kwargs):
        raise RuntimeError("no GTK today")

    monkeypatch.setattr(main.Gtk, "Application", exploding)
    main.report_failure(main.StartFailed("detail", "What to do."))
    assert notified == ["What to do."]


class _DeadChild:
    """A server child that has already exited."""

    def __init__(self, code):
        self.code = code

    def poll(self):
        return self.code

    def wait(self, timeout=None):
        return self.code


def _start_that_fails(main, monkeypatch, port, code=1):
    monkeypatch.setattr(main, "running_glimta", lambda *a, **kw: False)
    monkeypatch.setattr(main.subprocess, "Popen", lambda cmd: _DeadChild(code))
    monkeypatch.setattr(main, "RESIDUAL_GRACE", 0.0)
    monkeypatch.setattr(main, "POLL_INTERVAL", 0.0)
    with pytest.raises(main.StartFailed) as raised:
        main.start_server("127.0.0.1", port, [], timeout=1.0)
    return raised.value


def test_a_port_held_by_another_program_gets_the_port_sentence(desktop, monkeypatch):
    """The child exits 1 for a taken port and for every other bind failure
    alike, and its stderr is inherited rather than read - so the port itself
    is asked (port_taken), with the server's own bind()."""
    main, _ = desktop
    holder = socket.socket()
    if sys.platform != "win32":  # not how a program holds a port on Windows
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", 0))
    holder.listen(1)
    port = holder.getsockname()[1]
    try:
        failure = _start_that_fails(main, monkeypatch, port)
    finally:
        holder.close()

    assert failure.message == t("notify.port_in_use", port=port)
    assert str(port) in failure.message and "--" not in failure.message
    assert f"exited with code 1" in failure.detail


def test_a_child_that_dies_with_the_port_free_gets_the_start_failed_sentence(
    desktop, monkeypatch
):
    main, _ = desktop
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()  # free again, and port_taken() must leave it that way

    failure = _start_that_fails(main, monkeypatch, port, code=2)

    assert failure.message == t("notify.start_failed")
    assert "--" not in failure.message
    assert "exited with code 2" in failure.detail
    assert main.port_taken("127.0.0.1", port) is False  # nothing left bound


class _Serving:
    """A server child that stays: it answers the probe that follows its start."""

    def poll(self):
        return None

    def wait(self, timeout=None):
        raise subprocess.TimeoutExpired("glimta", timeout)


@pytest.mark.parametrize("asked, listens, address", [
    ([], "127.0.0.1", "http://127.0.0.1:8123/"),
    (["--host", "localhost"], "localhost", "http://localhost:8123/"),
    (["--host", "192.0.2.7"], "192.0.2.7", "http://192.0.2.7:8123/"),
    (["--host", "::1"], "::1", "http://[::1]:8123/"),
    (["--host", "0.0.0.0"], "0.0.0.0", "http://127.0.0.1:8123/"),
    (["--host", "::"], "::", "http://[::1]:8123/"),
    (["--host", "0:0::0"], "0:0::0", "http://[::1]:8123/"),
])
def test_the_server_gets_the_host_and_the_window_an_address_it_can_open(desktop, monkeypatch, asked, listens, address):
    """From the command line to both ends: the server listens where the user
    said and nowhere wider, and the window, its probes included, goes to the
    address that server answers on."""
    main, _ = desktop
    commands, probed, shown = [], [], []

    def probe(url, timeout=None):
        probed.append(url)
        return bool(commands)

    def run(url, server, guard):
        shown.append((url, server.owned))
        return 0

    monkeypatch.setattr(main.shutil, "which", lambda name: "glimta")
    monkeypatch.setattr(main.subprocess, "Popen", lambda command: commands.append(command) or _Serving())
    monkeypatch.setattr(main, "running_glimta", probe)
    monkeypatch.setattr(main, "run", run)
    monkeypatch.setattr(main.signal, "signal", lambda *a: None)

    assert main.main([*asked, "--port", "8123", "--mock"]) == 0
    assert commands == [["glimta", "--host", listens, "--port", "8123", "--no-browser", "--mock"]]
    assert set(probed) == {address} and shown == [(address, True)]


def test_a_host_that_cannot_be_looked_up_is_left_for_the_server_to_refuse(desktop, monkeypatch):
    main, _ = desktop

    def no_such_name(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "synth")

    monkeypatch.setattr(main.socket, "getaddrinfo", no_such_name)
    assert main.window_host("synth.invalid") == "synth.invalid"


def test_the_port_is_asked_on_the_host_the_server_was_given(desktop, monkeypatch):
    main, _ = desktop
    asked = []
    monkeypatch.setattr(main, "port_taken", lambda host, port: asked.append(host) or True)
    monkeypatch.setattr(main, "running_glimta", lambda *a, **kw: False)
    monkeypatch.setattr(main.subprocess, "Popen", lambda command: _DeadChild(1))
    monkeypatch.setattr(main, "RESIDUAL_GRACE", 0.0)
    with pytest.raises(main.StartFailed):
        main.start_server("0.0.0.0", 8123, [], timeout=1.0)
    assert asked == ["0.0.0.0"]


def test_the_window_speaks_the_language_of_the_page(desktop, monkeypatch):
    """The close dialog and the notifications come out of the
    same locale the page is shown in. The window process chooses its
    language the way the server child does - --lang first, else the
    environment (i18n.use(None) resolves it) - and the flag still travels
    to the child in passthrough, unparsed."""
    main, seen = desktop
    chosen, handed = [], {}

    def refuse(host, port, passthrough, timeout, guard):
        handed["passthrough"] = list(passthrough)
        raise main.StartFailed("detail", "What to do.")

    monkeypatch.setattr(main.i18n, "use", lambda lang: chosen.append(lang))
    monkeypatch.setattr(main, "start_server", refuse)
    monkeypatch.setattr(main.signal, "signal", lambda *a: None)

    assert main.main(["--lang", "xx", "--mock"]) == 1
    assert chosen == ["xx"]
    assert handed["passthrough"] == ["--lang", "xx", "--mock"]

    assert main.main(["--port", "8765"]) == 1
    assert chosen == ["xx", None]  # no flag: the environment, resolved inside use()


def test_main_reports_the_failure_and_exits_1(desktop, monkeypatch):
    main, seen = desktop

    def refuse(*args, **kwargs):
        raise main.StartFailed("detail", "What to do.")

    monkeypatch.setattr(main, "start_server", refuse)
    monkeypatch.setattr(main.signal, "signal", lambda *a: None)
    assert main.main([]) == 1
    assert [d.detail for d in seen["dialogs"]] == ["What to do."]


def test_the_dialog_text_names_no_flag_and_the_stderr_line_keeps_the_detail():
    """Read as text, like the rest of this file: the dialog only ever shows
    StartFailed.message, and every message is a notify.* sentence."""
    report = _function(MAIN, "report_failure")
    assert "show_failure_dialog(failure.message)" in report
    dialog = _function(MAIN, "show_failure_dialog")
    assert "dialog.set_detail(message)" in dialog
    assert '"--' not in dialog
    start = _function(MAIN, "start_server")
    assert start.count("StartFailed(") == 3
    assert start.count('t("notify.') == 4  # port_in_use once, start_failed thrice
    assert '"--' not in start


# --- the close dialog -------------------------------------------------------
#
# A stand-in server answers the three states the window asks for, in the shape
# the real status() methods give, and records what is posted to it. The last
# test of the section reads that shape from the server itself.

import http.server
import json
import threading
import time

AREAS = ["kitchen", "hall", "attic", "cellar"]


def _autoscan(count, planned):
    return {"api/autoscan": {"active": True, "activity": "autoscan",
                             "session": {"scan_count": count, "planned_max": planned}}}


def _walktest(current, phase, capture_mode="single", progress=None, status="running"):
    return {
        "api/autoscan": {"active": False, "session": None, "activity": "walktest"},
        "api/walktests/status": {"active": True, "walktest": {
            "status": status, "planned_areas": AREAS, "current_area": current,
            "phase": phase, "capture_mode": capture_mode, "closing_progress": progress}},
    }


def _snapshot(turn, total=7, status="running"):
    return {
        "api/autoscan": {"active": False, "session": None, "activity": "snapshot"},
        "api/snapshots/run": {"active": True, "snapshot": {
            "status": status, "turn": turn, "total": total}},
    }


class _Window:
    destroyed = 0

    def destroy(self):
        self.destroyed += 1


@pytest.fixture()
def close(desktop):
    """close(states, owned) runs the close handler against a server that
    answers `states`; gives what it returned, the dialog or None, the window
    and the list of posts."""
    main, seen = desktop
    servers = []

    def run(states, owned):
        posts = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self, code, body=b"{}"):
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                state = states.get(self.path[1:])
                if state is None:
                    self._answer(500)
                else:
                    self._answer(200, state if isinstance(state, bytes) else json.dumps(state).encode())

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                posts.append((self.path[1:], json.loads(body)))
                self._answer(200)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        servers.append(server)
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        window = _Window()
        before = len(seen["dialogs"])
        held = main.on_close_request(window, url, main.Server(url, None, owned))
        dialogs = seen["dialogs"][before:]
        assert held is bool(dialogs) and len(dialogs) <= 1
        return types.SimpleNamespace(dialog=dialogs[0] if dialogs else None, window=window, posts=posts)

    yield run
    for server in servers:
        server.shutdown()
        server.server_close()


def _answer(dialog, chosen):
    dialog.choose_finish = lambda result: chosen
    dialog.callback(dialog, None)


NOT_KEPT_AREA = "Closing this window will stop it. The area being recorded is not kept."
NOT_KEPT_SCANS = "Closing this window will stop it. The scans taken so far are not kept."


def test_the_auto_scans_question_is_the_one_it_was(close):
    dialog = close(_autoscan(12, 24), True).dialog
    assert dialog.message == "Auto-scan is running (12/24)."
    assert dialog.detail == "Closing this window will stop it."
    assert dialog.buttons == ["Cancel", "Close and stop"]
    dialog = close(_autoscan(3, 24), False).dialog
    assert dialog.message == "Auto-scan is running (3/24)."
    assert dialog.detail == "Closing this window will not stop it \u2014 the server keeps running."
    assert dialog.buttons == ["Cancel", "Close", "Stop scan and close"]
    assert (dialog.cancel, dialog.default) == (0, 0)


@pytest.mark.parametrize("states, message, detail", [
    (_walktest(None, None), "A walk test is running (area 1 of 4).", NOT_KEPT_AREA),
    (_walktest("kitchen", "sampling"), "A walk test is running (area 1 of 4).", NOT_KEPT_AREA),
    (_walktest("attic", "sampling", "snapshot"), "A walk test is running (area 3 of 4).", NOT_KEPT_AREA),
    (_walktest("hall", "closing_scan", "snapshot"), "A walk test is running (area 2 of 4).", NOT_KEPT_AREA),
    (_walktest("hall", "closing_scan", "snapshot", {"done": 5, "total": 7}),
     "A walk test is running (area 2 of 4).", NOT_KEPT_AREA),
    (_snapshot(0), "A snapshot is being taken (1/7).", NOT_KEPT_SCANS),
    (_snapshot(5), "A snapshot is being taken (6/7).", NOT_KEPT_SCANS),
])
def test_an_owned_window_asks_while_closing_would_lose_something(close, states, message, detail):
    asked = close(states, True)
    assert (asked.dialog.message, asked.dialog.detail) == (message, detail)
    assert asked.dialog.buttons == ["Cancel", "Stop it and close"]
    assert (asked.dialog.cancel, asked.dialog.default) == (0, 0)
    _answer(asked.dialog, 0)
    assert asked.window.destroyed == 0
    _answer(asked.dialog, 1)
    assert asked.window.destroyed == 1
    assert asked.posts == []  # the server ends with the window


KEPT = [
    _walktest("hall", "awaiting_next"),
    _walktest("hall", "awaiting_next", "snapshot", {"done": 7, "total": 7}),
    _walktest("hall", "closing_scan"),
    _walktest("hall", "closing_scan", "snapshot", {"done": 6, "total": 7}),
    _snapshot(6),
]


@pytest.mark.parametrize("states", KEPT)
def test_an_owned_window_does_not_ask_where_the_measurement_is_kept(close, states):
    """The sentence "is not kept" would be false there: the window closes, as
    it did before there was a question."""
    assert close(states, True).dialog is None


@pytest.mark.parametrize("states, message, stop_path", [
    (_walktest(None, None), "A walk test is running (area 1 of 4).", "api/walktests/stop"),
    (_walktest("hall", "awaiting_next"), "A walk test is running (area 2 of 4).", "api/walktests/stop"),
    (_walktest("hall", "closing_scan"), "A walk test is running (area 2 of 4).", "api/walktests/stop"),
    (_snapshot(2), "A snapshot is being taken (3/7).", "api/snapshots/run"),
    (_snapshot(6), "A snapshot is being taken (7/7).", "api/snapshots/run"),
    (_autoscan(3, 24), "Auto-scan is running (3/24).", "api/autoscan"),
])
def test_a_connected_window_offers_to_leave_it_running(close, states, message, stop_path):
    """Three answers: stay; close and leave it running; stop it, and close."""
    asked = close(states, False)
    assert asked.dialog.message == message
    if stop_path != "api/autoscan":
        # nothing about losing: closing alone stops nothing
        assert not hasattr(asked.dialog, "detail")
        assert asked.dialog.buttons == ["Cancel", "Close", "Stop it and close"]
    _answer(asked.dialog, 0)
    assert (asked.window.destroyed, asked.posts) == (0, [])
    _answer(asked.dialog, 1)
    assert (asked.window.destroyed, asked.posts) == (1, [])
    _answer(asked.dialog, 2)
    assert (asked.window.destroyed, asked.posts) == (2, [(stop_path, {"action": "stop"})])


@pytest.mark.parametrize("owned", [True, False])
@pytest.mark.parametrize("states", [
    {},
    {"api/autoscan": b"not json"},
    {"api/autoscan": []},
    {"api/autoscan": {"active": False, "session": None, "activity": None}},
    {"api/autoscan": {"active": True, "session": {}}},
    # the activity is named, its own state cannot be read, is over or is odd
    {"api/autoscan": {"active": False, "activity": "walktest"}},
    {"api/autoscan": {"active": False, "activity": "snapshot"}},
    {"api/autoscan": {"active": False, "activity": "walktest"},
     "api/walktests/status": {"active": False, "walktest": None}},
    {"api/autoscan": {"active": False, "activity": "snapshot"},
     "api/snapshots/run": {"active": True, "snapshot": None}},
    _walktest("a room not in the plan", "sampling"),
    _walktest("hall", "sampling", status="aborted"),
    _snapshot(2, status="done"),
])
def test_a_state_that_cannot_be_read_closes_the_window(close, states, owned):
    assert close(states, owned).dialog is None


def test_no_server_closes_the_window(desktop):
    main, seen = desktop
    with socket.socket() as taken:  # bound, not listening: refused at once
        taken.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{taken.getsockname()[1]}/"
        assert main.on_close_request(_Window(), url, main.Server(url, None, True)) is False
    assert seen["dialogs"] == []


@pytest.mark.parametrize("lang, walktest, snapshot, button", [
    ("en", "A walk test is running (area 3 of 4).", "A snapshot is being taken (3/7).", "Stop it and close"),
    ("tr", "Bir yürüyüş testi sürüyor (alan 3 / 4).", "Bir anlık görüntü alınıyor (3/7).", "Durdur ve kapat"),
    ("sv", "Ett gångtest körs (område 3 av 4).", "En ögonblicksbild tas (3/7).", "Stoppa och stäng"),
    ("de", "Ein Walk-Test läuft (Bereich 3 von 4).", "Eine Momentaufnahme läuft (3/7).", "Stoppen und schließen"),
])
def test_the_question_in_every_language(close, desktop, monkeypatch, lang, walktest, snapshot, button):
    main, _seen = desktop
    said = Translator(lang)
    monkeypatch.setattr(main, "t", said)
    for states, message, key in (
        (_walktest("attic", "sampling"), walktest, "desktop.close_walktest_detail"),
        (_snapshot(2), snapshot, "desktop.close_snapshot_detail"),
    ):
        dialog = close(states, True).dialog
        assert dialog.message == message
        assert dialog.detail == said(key)
        assert dialog.buttons == [said("desktop.close_cancel"), button]


def test_the_question_reads_what_the_real_server_answers(desktop, monkeypatch, tmp_path):
    """The states above are written by hand; these come from the server, with
    the mock scanner. The stop commands go to it as the window sends them."""
    from fastapi.testclient import TestClient

    from glimta.core.scanner.mock import MockScanner
    from glimta.web.app import create_app

    main, _seen = desktop
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    app = create_app(MockScanner())
    with TestClient(app) as client:
        monkeypatch.setattr(main, "server_state", lambda url, path: client.get("/" + path).json())

        def ask(owned):
            question = main.close_question("", owned)
            return question and question.message

        def until(predicate):
            deadline = time.monotonic() + 10
            while not predicate():
                assert time.monotonic() < deadline
                time.sleep(0.005)

        def stop():
            path = main.close_question("", False).stop_path
            assert client.post("/" + path, json={"action": "stop"}).status_code == 200
            until(lambda: client.get("/api/autoscan").json()["activity"] is None)

        assert ask(True) is None and ask(False) is None
        areas = [client.post("/api/snapshots", json={"action": "create_area", "name": name}).json()["area_id"]
                 for name in ("Hall", "Attic")]

        assert client.post("/api/walktests/run", json={
            "area_ids": areas, "ceiling_s": 100.0, "environment_scan": False, "capture_mode": "single",
        }).status_code == 200
        phase = lambda: client.get("/api/walktests/status").json()["walktest"]["phase"]  # noqa: E731
        until(lambda: phase() == "sampling")
        assert ask(True) == ask(False) == "A walk test is running (area 1 of 2)."
        assert client.post("/api/walktests/area/done").status_code == 200
        until(lambda: phase() == "awaiting_next")
        assert (ask(True), ask(False)) == (None, "A walk test is running (area 1 of 2).")
        assert client.post("/api/walktests/area/next").status_code == 200
        until(lambda: phase() == "sampling")
        assert ask(True) == "A walk test is running (area 2 of 2)."
        stop()
        kept = client.get("/api/walktests/status").json()["walktest"]["area_status"]
        assert kept[areas[0]] == "done" and kept.get(areas[1]) != "done"

        # The first scan is held until the question has been asked.
        going = threading.Event()
        real_scan = MockScanner.scan
        monkeypatch.setattr(MockScanner, "scan",
                            lambda self, *a, **kw: (going.wait(10), real_scan(self, *a, **kw))[1])
        assert client.post("/api/snapshots/run", json={
            "action": "start", "area_id": areas[0], "formats": ["json"]}).status_code == 200
        total = client.get("/api/snapshots/run").json()["snapshot"]["total"]
        assert ask(True) == ask(False) == f"A snapshot is being taken (1/{total})."
        path = main.close_question("", True).stop_path
        assert client.post("/" + path, json={"action": "stop"}).status_code == 200
        going.set()
        until(lambda: client.get("/api/autoscan").json()["activity"] is None)
        assert client.get("/api/snapshots/run").json()["snapshot"]["status"] == "aborted"


def test_no_english_sentence_is_left_in_the_close_dialogs_code():
    """NEGATIVE CONTROL: a literal sentence back in one branch fails here."""
    for name in ("on_close_request", "close_question", "_autoscan_question", "_walktest_question",
                 "_snapshot_question", "_neutral_buttons"):
        # the code only: docstrings and comments may name the buttons
        body = re.sub(r"#[^\n]*", "", re.sub(r'"""[\s\S]*?"""', "", _function(MAIN, name)))
        for literal in ("is running", "is being taken", "Closing this window", '"Cancel"', '"Close"',
                        "Close and stop", "and close", "keeps running", "not kept"):
            assert literal not in body, (name, literal)


# --- the WebView's background before the page -----------------------------


class _Recorder:
    """Any object whose every method call is recorded, in order."""

    def __init__(self, log, name):
        self._log, self._name = log, name

    def __getattr__(self, attr):
        def call(*args, **kwargs):
            self._log.append((self._name, attr, args))
            return _Recorder(self._log, "session") if attr == "get_network_session" else None
        return call


def test_the_view_gets_the_pages_background_before_anything_is_loaded(desktop):
    """build_window run against stand-ins that record every call: the
    colour is parsed from WEB_BACKGROUND and handed to the view BEFORE
    load_uri - a background set after the load would still let the first
    frame be white."""
    main, _seen = desktop
    log = []
    main.Gtk.ApplicationWindow = lambda application=None: _Recorder(log, "window")
    main.WebKit.WebView = lambda: _Recorder(log, "view")
    main.Gdk.RGBA = lambda: _Recorder(log, "rgba")
    main.build_window(object(), "http://127.0.0.1:1/", main.Server("http://127.0.0.1:1/", None, owned=False))
    names = [(who, what) for who, what, _args in log]
    assert ("rgba", "parse") in names and ("view", "set_background_color") in names
    assert names.index(("rgba", "parse")) < names.index(("view", "set_background_color")) < names.index(("view", "load_uri"))
    parsed = next(args for who, what, args in log if (who, what) == ("rgba", "parse"))
    assert parsed == (main.WEB_BACKGROUND,)
    loaded = next(args for who, what, args in log if (who, what) == ("view", "load_uri"))
    assert loaded == ("http://127.0.0.1:1/?client=desktop&owns=external",)  # the address is as before
    # every download of this view is named by the window (choose_destination)
    assert ("session", "connect", ("download-started", main.on_download_started)) in log


def test_the_desktop_background_is_the_stylesheets_bg_variable():
    """One colour, two files: the desktop constant must equal index.html's
    :root --bg, read from the stylesheet itself - so a palette change on
    the page side fails here instead of leaving a mismatched first frame."""
    index = (Path(__file__).resolve().parents[1] / "glimta" / "web" / "static" / "index.html").read_text(encoding="utf-8")
    bg = re.search(r"^\s*--bg: (#[0-9a-fA-F]{6});", index, re.M).group(1)
    constant = re.search(r'^WEB_BACKGROUND = "(#[0-9a-fA-F]{6})"$', MAIN, re.M).group(1)
    assert constant == bg == "#101216"
    assert MAIN.count("#101216") == 2  # the constant and its comment's measurement - nowhere else


# --- a download under a name that is taken --------------------------------------------


class _Download:
    destination = None

    def set_destination(self, path):
        self.destination = path


def test_a_second_download_of_the_same_name_gets_its_own_file(desktop, tmp_path):
    """A record's package has the same name every time. WebKit alone fails on
    a name that is taken, and the file that was there is gone."""
    main, seen = desktop
    seen["downloads"] = str(tmp_path)
    names = []
    for _ in range(3):
        download = _Download()
        assert main.choose_destination(download, "a-session.zip") is True
        path = Path(download.destination)
        assert path.parent == tmp_path and not path.exists()
        path.write_bytes(b"")
        names.append(path.name)
    assert names == ["a-session.zip", "a-session (1).zip", "a-session (2).zip"]


def test_a_suggested_name_is_never_a_path(desktop, tmp_path):
    main, _seen = desktop
    assert main.free_path(tmp_path, "../../x.zip") == tmp_path / "x.zip"
    assert main.free_path(tmp_path, "") == tmp_path / "download"


def test_without_a_download_folder_webkit_decides(desktop, tmp_path):
    main, seen = desktop
    for folder in (None, str(tmp_path / "gone")):
        seen["downloads"] = folder
        download = _Download()
        assert main.choose_destination(download, "a.zip") is False and download.destination is None


def test_a_started_download_asks_the_window_for_its_name(desktop):
    main, _seen = desktop
    log = []
    main.on_download_started(object(), _Recorder(log, "download"))
    assert log == [("download", "connect", ("decide-destination", main.choose_destination))]
