"""glimta/desktop/main.py, checked as text.

The GUI stack (python3-gi, WebKit 6.0) is not in the test virtualenv, so this
file is never imported here - the same reason test_layering keeps `glimta.web`
out of `glimta.core`. What can be checked without a display is the wiring: the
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
    assert 'url = f"http://{host}:{port}/"' in MAIN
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


def test_no_second_webkit_view_is_ever_constructed_in_the_handler():
    """The hand-off replaces the new view, it does not also make one."""
    handler = _function(MAIN, "open_in_system_browser")
    assert "WebKit.WebView(" not in handler


# --- the auto-scan-aware close dialog ---------------------------------


def test_close_request_is_wired_and_consults_the_autoscan_status():
    build = _function(MAIN, "build_window")
    assert 'window.connect("close-request", lambda w: on_close_request(w, url, server))' in build

    handler = _function(MAIN, "on_close_request")
    assert "_running_session(url)" in handler
    assert "if session is None:" in handler
    assert "return False" in handler  # nothing running -> close normally
    assert "return True" in handler   # dialog up -> hold the window


def test_the_running_session_helper_reads_active_and_session_from_the_api():
    helper = _function(MAIN, "_running_session")
    assert "autoscan_status(url)" in helper
    assert 'status.get("active")' in helper and 'status.get("session")' in helper


def test_autoscan_status_is_best_effort_and_returns_none_on_any_failure():
    helper = _function(MAIN, "autoscan_status")
    assert '"api/autoscan"' in helper
    assert "except Exception:" in helper and "return None" in helper


def test_the_owned_dialog_quotes_the_count_and_closing_stops_the_server():
    handler = _function(MAIN, "on_close_request")
    assert 'session["scan_count"], session["planned_max"]' in handler
    assert "_close_dialog_texts(" in handler and "if server.owned:" in handler
    finish = _function(MAIN, "_finish_owned_close")
    assert "window.destroy()" in finish  # "Close and stop" tears the window down


def test_the_unowned_dialog_offers_to_leave_the_scan_running():
    texts = _function(MAIN, "_close_dialog_texts")
    assert 't("desktop.close_detail_unowned")' in texts
    assert 't("desktop.close_stop_scan_and_close")' in texts
    finish = _function(MAIN, "_finish_unowned_close")
    assert "stop_autoscan(url)" in finish   # only on the "Stop scan and close" choice
    assert "window.destroy()" in finish


def test_stop_autoscan_posts_the_stop_command():
    helper = _function(MAIN, "stop_autoscan")
    assert 'b\'{"action": "stop"}\'' in helper
    assert 'method="POST"' in helper
    assert "except Exception:" in helper  # best effort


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
import sys
import types

import pytest

from glimta.i18n import t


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


# --- the close dialog through en.json ----------------------------------------


def test_the_close_dialog_texts_come_from_en_json_in_both_branches(desktop):
    """The auto-scan close dialog's words are en.json's (desktop.close_*),
    so the lock in test_i18n.py sees them: the owned branch has two
    buttons, the unowned one three, in the order the _finish_* handlers
    read. NEGATIVE CONTROL: a literal " - " sentence back in one branch
    fails the literal check below."""
    main, _seen = desktop
    message, detail, buttons = main._close_dialog_texts(True, 12, 24)
    assert message == "Auto-scan is running (12/24)."
    assert detail == "Closing this window will stop it."
    assert buttons == ["Cancel", "Close and stop"]
    message, detail, buttons = main._close_dialog_texts(False, 3, 24)
    assert message == "Auto-scan is running (3/24)."
    assert detail == "Closing this window will not stop it \u2014 the server keeps running."
    assert buttons == ["Cancel", "Close", "Stop scan and close"]
    # no user-facing English literal left in the dialog's code
    for name in ("on_close_request", "_close_dialog_texts"):
        # the code only: docstrings and comments may name the buttons
        body = re.sub(r"#[^\n]*", "", re.sub(r'"""[\s\S]*?"""', "", _function(MAIN, name)))
        for literal in ("Auto-scan is running", "Closing this window", '"Cancel"', '"Close"',
                        "Close and stop", "Stop scan and close", "keeps running"):
            assert literal not in body, (name, literal)


# --- the WebView's background before the page -----------------------------


class _Recorder:
    """Any object whose every method call is recorded, in order."""

    def __init__(self, log, name):
        self._log, self._name = log, name

    def __getattr__(self, attr):
        def call(*args, **kwargs):
            self._log.append((self._name, attr, args))
            return None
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


def test_the_desktop_background_is_the_stylesheets_bg_variable():
    """One colour, two files: the desktop constant must equal index.html's
    :root --bg, read from the stylesheet itself - so a palette change on
    the page side fails here instead of leaving a mismatched first frame."""
    index = (Path(__file__).resolve().parents[1] / "glimta" / "web" / "static" / "index.html").read_text(encoding="utf-8")
    bg = re.search(r"^\s*--bg: (#[0-9a-fA-F]{6});", index, re.M).group(1)
    constant = re.search(r'^WEB_BACKGROUND = "(#[0-9a-fA-F]{6})"$', MAIN, re.M).group(1)
    assert constant == bg == "#101216"
    assert MAIN.count("#101216") == 2  # the constant and its comment's measurement - nowhere else
