"""A GTK4 window around the local web interface.

The window bundles nothing. It runs the installed `glimta` command as a child
process, waits until that process answers on 127.0.0.1, and loads the page in a
WebKitGTK view - so there is one server implementation and one web interface,
and this file is a frame around them rather than a second copy of either.

The whole design turns on one question: WHO STARTED THE SERVER. A window that
kills the server on close is right when it started it and wrong when it did
not, and the difference cannot be recovered from the server - it exposes no
signal for this, and asking for one would be asking the wrong process. So the
answer is kept here, in Server.owned, set at the moment the decision is made
and never inferred afterwards. Nothing in this file looks a process up by name
or by PID; the only thing it can terminate is the Popen object it holds.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import NamedTuple

from glimta.core.own_dirs import require_own_dirs

require_own_dirs()  # here and not only in main(): importing Gtk reads the user's settings

import gi

from glimta import i18n
from glimta.core import streams
from glimta.core.links import openable
from glimta.i18n import t
from glimta.web.serve import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    PortInUse,
    bind,
    local_url,
    notify,
    running_glimta,
)

gi.require_version("Gtk", "4.0")
# Gdk only for Display.get_default(), the one honest "is there a screen?" the
# failure dialog needs (show_failure_dialog). Same major as Gtk, by definition.
gi.require_version("Gdk", "4.0")
# "WebKit", not "WebKit2": the 6.0 API is the GTK4 one and renamed its
# namespace. WebKit2 4.1 is the GTK3 library, and importing that one here would
# fail at the point the view is packed into a GTK4 window rather than at import.
gi.require_version("WebKit", "6.0")

from gi.repository import Gdk, Gio, GLib, Gtk, WebKit  # noqa: E402 - after require_version

#: How long to wait for a freshly started server to answer. Generous: this is
#: the interpreter starting, fastapi importing and a socket binding, on a cold
#: page cache, and the cost of guessing low is a window that refuses to open on
#: a slow machine.
READY_TIMEOUT = 15.0

#: How often to ask. The probe itself is a loopback HTTP request, so this is
#: not a busy loop worth tightening.
POLL_INTERVAL = 0.1

#: The probe's own timeout while waiting. Shorter than serve.PROBE_TIMEOUT's
#: 1.5s, because here it is asked repeatedly and a slow no costs the next ask.
READY_PROBE_TIMEOUT = 0.4

#: How long a terminated server gets to exit before it is killed.
STOP_TIMEOUT = 5.0

#: When a server answers but our child has not exited yet, how long to wait for
#: the child to settle before deciding who owns that server. A window that lost
#: the two-window bind race is finishing its own "already running" probe here
#: and exits 0 within a fraction of a second; a window whose child IS the server
#: never exits. Paid once, on the poll that first sees the server up.
OWNERSHIP_SETTLE = 0.5

#: After the child is found gone with no server answering, how long to keep
#: probing before giving up. Covers the tighter end of the same race: the
#: losing window hit "port in use" while the winner held the socket but was not
#: serving yet - a clean-start server was measured ready in 0.38-0.54s - so the
#: loser's own probe came back empty and it exited without ever showing a
#: window. Capped, and short enough that a child which failed for a real reason
#: still surfaces its exit code well inside the time a person waits before
#: deciding nothing happened.
RESIDUAL_GRACE = 1.0

WINDOW_TITLE = "Glimta"
WINDOW_SIZE = (1100, 800)

#: The web interface's own background - index.html's `--bg` - painted by the
#: WebView before the page arrives. Without it WebKit shows white until the
#: first page paints, about half a second on this machine, and the dark page
#: (or the opening, which starts on that very colour) lands on it as a flash
#: (measured 2026-10-06: the first frame's centre pixel was #ffffff; with
#: this, #101216 from the first snapshot on). One value, kept equal to the
#: stylesheet's by tests/test_desktop.py; the title bar is the theme's and is
#: not touched.
WEB_BACKGROUND = "#101216"

#: Appended to the URL loaded into the WebView, and to nothing else. It tells
#: the page it is inside this window rather than a browser tab, so it can show
#: the "Open in web browser" link. The server never sees it - it is added
#: here, on the way into the view, and read client-side from location.search.
DESKTOP_MARK = "?client=desktop"

#: Matches the .desktop file's Icon= and the installed hicolor name.
APP_ID = "net.glimta.Glimta"


class StartFailed(Exception):
    """No server to show, in two voices.

    `detail` is the stderr line: what happened, with the exit code or the
    address, for the person who ran this from a terminal or who reads the
    session log. `message` is what a person who clicked a menu entry is shown
    instead - one of the notify.* sentences, which say what to do next and
    name no command-line flag, because a dialog has nowhere to type one.
    """

    def __init__(self, detail: str, message: str) -> None:
        super().__init__(detail)
        self.detail = detail
        self.message = message


def port_taken(host: str, port: int) -> bool:
    """Is the port held by something that is not a glimta?

    Asked after the child has exited and no glimta answers on the port, to
    tell the two failures a menu user can act on differently apart: another
    program on the port (close it, try again) and everything else (run it in a
    terminal to see why). The child's exit code cannot say which - a bind
    failure of either kind exits 1 - and its stderr is inherited, not read, so
    the port itself is asked, with the same bind() the server uses: the answer
    it got a moment ago is the answer this gets now. A socket that binds is
    closed at once; the port was free and the child died of something else.
    """
    try:
        sock = bind(host, port, backlog=1)
    except PortInUse:
        return True
    except OSError:
        return False
    sock.close()
    return False


def show_failure_dialog(message: str) -> bool:
    """Put the sentence in a window that stays until it is closed.

    Returns whether the dialog was actually shown. GTK needs a display, and
    without one Gtk.Application.run() does not fail cleanly - measured on
    GTK 4.22: init_check() still answers True, and the run then crashes with
    a segmentation fault. What does tell the truth is the default display,
    which is None when none could be opened; so that is asked first, and a
    None there (or anything raised on the way) is reported as False so the
    caller can fall back to a notification instead of dying with the message
    unsaid.

    The same Gtk.AlertDialog the close-request handler uses (on_close_request),
    with no parent window: there is no window, that is the whole point. The
    application is held while the dialog is up, because an application with
    no window quits the moment activate returns.
    """
    shown = False
    try:
        if not Gtk.init_check() or Gdk.Display.get_default() is None:
            return False
        app = Gtk.Application(
            application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE
        )

        def on_activate(a):
            nonlocal shown
            dialog = Gtk.AlertDialog()
            dialog.set_message(WINDOW_TITLE)
            dialog.set_detail(message)
            dialog.set_buttons(["Close"])
            dialog.set_cancel_button(0)
            dialog.set_default_button(0)
            a.hold()
            dialog.choose(None, None, lambda d, r: _finish_failure_dialog(d, r, a))
            shown = True

        app.connect("activate", on_activate)
        app.run([])
    except Exception:
        return False
    return shown


def _finish_failure_dialog(dialog, result, app) -> None:  # pragma: no cover - GTK dialog
    try:
        dialog.choose_finish(result)
    except Exception:
        pass  # dismissed some other way: the answer is the same, done
    finally:
        app.release()


def report_failure(failure: StartFailed) -> None:
    """Say what went wrong where it will be seen.

    The stderr line first and always - it is the only copy with the detail in
    it, and from a terminal it is the one that is read. Then the dialog, which
    a menu user cannot miss; and only when no dialog could be shown, the
    desktop notification, so nobody gets the same sentence twice.
    """
    print(f"glimta-desktop: {failure.detail}", file=streams.err())
    if show_failure_dialog(failure.message):
        return
    notify(failure.message)


def window_host(host: str) -> str:
    """The host the window opens for a server that listens on `host`: the
    same, but for an address that means every interface, in any spelling. That
    one is for listening, not for connecting; the window is on this computer
    and goes to the loopback address of the same family. A host that cannot be
    looked up is left as it is: the server says what is wrong with it."""
    try:
        address = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
        ip = ipaddress.ip_address(address)
    except (OSError, ValueError):  # UnicodeError, for a name that cannot be one, is a ValueError
        return host
    if not ip.is_unspecified:
        return host
    return "127.0.0.1" if ip.version == 4 else "::1"


def server_command(host: str, port: int, passthrough: list[str]) -> list[str]:
    """The command line for the server child: the host and the port this
    window was given, and what it did not read itself.

    `glimta` on PATH is preferred, because that is what a packaged install
    provides and what a virtualenv provides during development - and in both
    cases it is a script whose shebang names an interpreter that HAS fastapi,
    which the interpreter running this file need not.

    The fallback runs this module's own interpreter against the source tree,
    for a checkout with nothing installed. It only works where fastapi is
    importable here too; when it is not, the failure surfaces as the child
    exiting non-zero, which start_server reports with its exit code.

    --no-browser is not optional. Without it the server opens the system
    browser as well, and the user gets a window and a browser tab showing the
    same page.
    """
    glimta = shutil.which("glimta")
    base = [glimta] if glimta else [sys.executable, "-m", "glimta.web.serve"]
    return [*base, "--host", host, "--port", str(port), "--no-browser", *passthrough]


class Server:
    """The server this window is showing, and whether the window owns it."""

    def __init__(self, url: str, process: subprocess.Popen | None, owned: bool):
        self.url = url
        self.process = process
        #: True only when this process started that process and it is still the
        #: one answering. Never re-derived from the outside world.
        self.owned = owned
        self._stopped = False

    def stop(self) -> None:
        """End the server, if and only if this window started it.

        The guard is the whole point. A window that attached to a server
        somebody else started - another window, a terminal, a menu entry - has
        no business ending it, and the person whose terminal it was would watch
        their server disappear when an unrelated window closed.

        Idempotent, because there are now two callers and both can run: a
        signal ends the server and then lets the main loop unwind, so GTK's
        shutdown arrives at an already-stopped server and must find nothing to
        do rather than terminate a pid that has since been reused.
        """
        if self._stopped:
            return
        self._stopped = True
        if not (self.owned and self.process is not None):
            return
        if self.process.poll() is not None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()



class SignalGuard:
    """Cleans the server up when this process is signalled rather than closed.

    GTK's shutdown handler runs when the main loop ends, which covers closing
    the window and nothing else. A signal does not end the loop - Python dies
    without unwinding, and the child is reparented to init still holding the
    port. Measured before this class existed: SIGTERM to the wrapper left the
    server listening on 8765 with a new parent.

    signal.signal, and that was measured rather than reasoned about. Inside the
    main loop the two candidates are indistinguishable - signal.signal and
    GLib.unix_signal_add both fired in under a millisecond and both let
    shutdown run, for SIGTERM and SIGINT alike. They differ BEFORE the loop
    starts, which is a window this program really has: start_server waits up to
    READY_TIMEOUT (15s) for the child. On the WSL2 box this was first measured
    on, a dead WSLg xdg-desktop-portal stretched Gtk.Application.register() to
    25s; a signal arriving in that gap found unix_signal_add with no loop to
    dispatch it, and it was SWALLOWED - the process ignored SIGTERM and ran on
    to a normal exit, which is worse than installing no handler at all.
    signal.signal ran immediately in the same test. A real desktop has no such
    stall (Ubuntu 26 and Fedora 44: register() returns in about a second, the
    page loads at once with the sandbox on), but the 15s READY_TIMEOUT wait
    still runs before the loop, so the pre-loop signal window - and this
    choice - remain.

    Two limits, both measured, neither worth code:

    SIGKILL cannot be caught, by anyone, ever. A kill -9 orphans the server,
    and the next launch finds the port taken, probes it, recognises a glimta
    and attaches to it - which is the same path a second window takes and is
    already covered.

    A signal arriving inside a long C call is deferred until that call returns:
    sent one second into that 25s register() on WSLg, the handler ran 25.037s
    later. It does run, and the child is cleaned up then. The 25s was WSLg's
    broken portal, not anything GTK does on a real desktop; the deferral itself
    is general.
    """

    def __init__(self) -> None:
        self.server: Server | None = None
        self.app: Gtk.Application | None = None
        #: Set by the handler so main() can exit the way a signalled process
        #: should, rather than reporting the clean 0 that app.run() returns.
        self.signum: int | None = None

    def install(self) -> None:
        """Take over SIGTERM and SIGINT.

        Called before the child exists, so that the whole of start_server is
        covered too - it is the part that can wait longest with a child already
        running.
        """
        for signum in (signal.SIGTERM, signal.SIGINT):
            signal.signal(signum, self._handle)

    def _handle(self, signum, frame) -> None:  # pragma: no cover - needs a signal
        self.signum = signum
        if self.server is not None:
            self.server.stop()
        if self.app is not None:
            # End the loop the ordinary way rather than exiting from here, so
            # GTK tears the window down as it would on a close. shutdown will
            # call stop() a second time and find it already done.
            self.app.quit()
            return
        # No loop to end yet. The child is dealt with, so leave as a process
        # killed by this signal would have.
        sys.exit(128 + signum)


def start_server(
    host: str,
    port: int,
    passthrough: list[str],
    timeout: float = READY_TIMEOUT,
    guard: SignalGuard | None = None,
) -> Server:
    """Find or start a server on `port`, or raise StartFailed saying why not.

    The caller opens no window then; it reports the failure instead.

    The port is fixed rather than picked from the ephemeral range, and that is
    what makes the first branch below mean anything: with a different port per
    launch every window would start its own server, and "attach to the one
    already running" would never happen.

    The server listens on `host`; the window's address is the server's own
    (serve.local_url), at window_host().
    """
    url = local_url(window_host(host), port)

    # Somebody is already serving here. It is not ours, and it never becomes
    # ours - there is no path in this file that sets owned=True afterwards.
    if running_glimta(url):
        found = Server(url, None, owned=False)
        if guard is not None:
            guard.server = found
        return found

    try:
        # stderr is inherited, not piped. A pipe nobody reads fills and blocks
        # the child, and the reader would have to be a thread this prototype
        # does not need: from a terminal the server's own messages belong on
        # the terminal, and from a menu entry they belong in the session log,
        # which is where an inherited stderr already goes.
        process = subprocess.Popen(server_command(host, port, passthrough))
    except OSError as exc:
        raise StartFailed(
            f"could not start the glimta server: {exc}", t("notify.start_failed")
        ) from exc

    # Handed over before the wait below, not after it. The wait is the longest
    # stretch in which a child exists and this process has not yet decided
    # anything, and a signal arriving there has to reach a Server that knows
    # about the child - otherwise the very case this guard exists for leaks one.
    server = Server(url, process, owned=True)
    if guard is not None:
        guard.server = server

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        code = process.poll()

        if code is None and running_glimta(url, timeout=READY_PROBE_TIMEOUT):
            # A server answers - but a probe cannot say WHOSE, and this is
            # where that used to go wrong. Measured on the WSL2 box: two
            # simultaneous launches both reached here with their own child
            # still alive - it had lost the bind but not yet finished its own
            # "already running" probe - so both returned owned=True for one
            # server. It did no damage (stop() re-checks poll() and can only
            # ever reach this Popen, our own losing child, long dead by the
            # time the window closes), but owned is a state variable and it
            # was carrying a value that had never been true.
            #
            # Closed by settling the question on the child, not the probe:
            # wait a beat. A losing child exits within a fraction of a second;
            # a child that IS the server never exits, so the wait ends in a
            # timeout and the server is ours. Verified by 40+ concurrent launch
            # pairs - the loser now reports owned=False every time. A rarer
            # form of the same race - the loser exiting before the winner was
            # serving at all - is caught where the child is found gone, below.
            try:
                code = process.wait(timeout=OWNERSHIP_SETTLE)
            except subprocess.TimeoutExpired:
                return server  # our child outlived the probe: it is the server

        if code is not None:
            # The child is gone before this window could call the server its
            # own. If a server is up now, this is the losing half of the race
            # above: two launches both saw nothing listening, both started a
            # server, and the loser bound second, found the winner with its own
            # probe and exited. Attach to it; do not touch it, the child that
            # would have been ours no longer exists.
            if running_glimta(url):
                server.process = None
                server.owned = False
                return server

            # No server, and the child is gone. Two cases wear one exit code
            # here and look identical from this side. It can be that same race
            # lost a step earlier: the loser hit "port in use" while the winner
            # held the socket but was not answering yet, so its probe came back
            # empty and it exited - and the winner is a measured half-second
            # from ready. Or the child failed for real (a rejected argument
            # exits 2, a bind failure 1). So keep probing for a short, capped
            # grace: if the winner appears, show it; if it does not, the child
            # failed for real and its own exit code is reported, not buried.
            grace = time.monotonic() + RESIDUAL_GRACE
            while time.monotonic() < grace:
                time.sleep(POLL_INTERVAL)
                if running_glimta(url):
                    server.process = None
                    server.owned = False
                    return server
            # Which failure it was is asked of the port, not the exit code:
            # see port_taken. Another program on the port gets the sentence
            # that names the remedy; anything else gets the one that says
            # where the reason is.
            message = (
                t("notify.port_in_use", port=port)
                if port_taken(host, port)
                else t("notify.start_failed")
            )
            raise StartFailed(
                f"the glimta server exited with code {code} before it was "
                f"ready; see its output above",
                message,
            )

        time.sleep(POLL_INTERVAL)

    # Still alive, still not answering. Ours to clean up, and reported rather
    # than left as a window that never appears.
    server.stop()
    raise StartFailed(
        f"the glimta server did not answer on {url} within {timeout:g}s",
        t("notify.start_failed"),
    )


#: Wait for each request the close handler makes. Best-effort, like the
#: readiness probe: a window coming down must not hang because the server is
#: slow, and the worst case of a missed answer is a dialog that does not appear
#: (the window closes) or a "stop" that does not land (the activity runs to its
#: own end).
CLOSE_PROBE_TIMEOUT = 1.0


def server_state(url: str, path: str) -> dict | None:
    """What GET `path` answers, or None.

    None means "could not tell" - no server, a slow answer, a shape we did not
    expect - and the caller treats that as "nothing running": a window must
    close on request even when the server has stopped talking.
    """
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url + path, timeout=CLOSE_PROBE_TIMEOUT) as reply:
            if reply.status != 200:
                return None
            state = json.loads(reply.read(64 * 1024))
            return state if isinstance(state, dict) else None
    except Exception:
        return None


def stop_activity(url: str, path: str) -> None:
    """POST the stop command, best effort. A failure here is not worth
    reporting: every activity ends by itself."""
    try:
        request = urllib.request.Request(
            url + path,
            data=b'{"action": "stop"}',
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        opener.open(request, timeout=CLOSE_PROBE_TIMEOUT).close()
    except Exception:
        pass


class CloseQuestion(NamedTuple):
    """What the close dialog says. The button ORDER is what the two _finish_*
    handlers read (index 0 cancels; owned: 1 stops and closes; unowned: 1
    closes, 2 stops and closes)."""

    message: str
    detail: str | None
    buttons: list[str]
    #: Where the stop command for this activity goes.
    stop_path: str


def close_question(url: str, owned: bool) -> CloseQuestion | None:
    """What to ask before the window closes, or None: nothing is running, or
    it could not be told.

    One activity at a time holds the radio, and /api/autoscan names it; a walk
    test and a snapshot are then asked for their own state."""
    try:
        status = server_state(url, "api/autoscan") or {}
        if status.get("active") and status.get("session"):
            session = status["session"]
            return _autoscan_question(owned, session["scan_count"], session["planned_max"])
        if status.get("activity") == "walktest":
            state = server_state(url, "api/walktests/status") or {}
            return _walktest_question(owned, state["walktest"]) if state.get("active") else None
        if status.get("activity") == "snapshot":
            state = server_state(url, "api/snapshots/run") or {}
            return _snapshot_question(owned, state["snapshot"]) if state.get("active") else None
    except (KeyError, TypeError, ValueError, AttributeError):
        pass  # an answer of another shape says nothing
    return None


def on_close_request(window, url: str, server: "Server") -> bool:
    """GTK ``close-request`` handler. Return True to hold the window open,
    False to let it close.

    It only steps in when something is being measured, and what it offers
    depends on who owns the server (Server.owned, decided once at start and
    never re-derived):

    - owned: closing this window ends the server, so it ends the measurement
      too. Confirm, and say how far it got - "(12/24)".
    - not owned: closing leaves the server, and the measurement, running.
      Offer to stop it as well, or to leave it be.
    """
    question = close_question(url, server.owned)
    if question is None:
        return False  # nothing to ask about: close normally

    dialog = Gtk.AlertDialog()
    dialog.set_message(question.message)
    if question.detail is not None:
        dialog.set_detail(question.detail)
    dialog.set_buttons(question.buttons)
    dialog.set_cancel_button(0)
    dialog.set_default_button(0)
    if server.owned:
        dialog.choose(window, None, lambda d, r: _finish_owned_close(d, r, window))
    else:
        dialog.choose(window, None, lambda d, r: _finish_unowned_close(d, r, window, url, question.stop_path))
    return True  # hold the window until the person answers


def _autoscan_question(owned: bool, done: int, planned: int) -> CloseQuestion:
    """The words come from en.json like every other screen text: the message
    with the session's count, the detail that says what closing does, and the
    buttons."""
    message = t("desktop.close_message", done=done, total=planned)
    if owned:
        return CloseQuestion(message, t("desktop.close_detail_owned"), [
            t("desktop.close_cancel"), t("desktop.close_and_stop"),
        ], "api/autoscan")
    return CloseQuestion(message, t("desktop.close_detail_unowned"), [
        t("desktop.close_cancel"), t("desktop.close_close"), t("desktop.close_stop_scan_and_close"),
    ], "api/autoscan")


def _neutral_buttons(owned: bool) -> list[str]:
    stop = t("desktop.close_stop_it_and_close")
    return [t("desktop.close_cancel"), stop] if owned else [t("desktop.close_cancel"), t("desktop.close_close"), stop]


def _walktest_question(owned: bool, run: dict) -> CloseQuestion | None:
    """The number is the area's place in the plan, from 1: the first before
    any area has begun, and between two areas the one just finished.

    An owned window asks only while closing would lose the area. A stop throws
    away one that is being sampled, or whose closing snapshot is being taken;
    one that is closing with a single scan or with none, or that waits for the
    next, is kept, and the sentence would be wrong."""
    if run["status"] != "running":
        return None
    planned, current, phase = run["planned_areas"], run["current_area"], run["phase"]
    if owned and current is not None and phase != "sampling" and not (
            phase == "closing_scan" and run["capture_mode"] == "snapshot"
            and _more_scans_to_come(run["closing_progress"])):
        return None
    message = t("desktop.close_walktest_message", total=len(planned),
                done=1 if current is None else planned.index(current) + 1)
    # No detail where closing stops nothing: the auto-scan's sentence for that
    # names the auto-scan in one language.
    return CloseQuestion(message, t("desktop.close_walktest_detail") if owned else None,
                         _neutral_buttons(owned), "api/walktests/stop")


def _snapshot_question(owned: bool, run: dict) -> CloseQuestion | None:
    """The number is the scan being taken, from 1, as the page behind the
    dialog counts it; `turn` is the number taken. An owned window does not ask
    during the last one: a stop is heeded before a scan and not after it, so
    the snapshot is then finished and kept."""
    taken, total = run["turn"], run["total"]
    if run["status"] != "running" or (owned and not _more_scans_to_come({"done": taken, "total": total})):
        return None
    return CloseQuestion(t("desktop.close_snapshot_message", done=min(taken + 1, total), total=total),
                         t("desktop.close_snapshot_detail") if owned else None,
                         _neutral_buttons(owned), "api/snapshots/run")


def _more_scans_to_come(progress: dict | None) -> bool:
    """Whether a scan follows the one being taken. None: the first has not
    begun."""
    return progress is None or progress["done"] < progress["total"] - 1


def _finish_owned_close(dialog, result, window) -> None:  # pragma: no cover - GTK dialog
    try:
        chosen = dialog.choose_finish(result)
    except Exception:
        return  # dismissed - stay open
    if chosen == 1:  # "Close and stop", "Stop it and close": the server dies with the window
        window.destroy()


def _finish_unowned_close(dialog, result, window, url, stop_path) -> None:  # pragma: no cover - GTK dialog
    try:
        chosen = dialog.choose_finish(result)
    except Exception:
        return
    if chosen == 2:  # "Stop scan and close", "Stop it and close"
        stop_activity(url, stop_path)
    if chosen in (1, 2):  # those, or "Close"
        window.destroy()


def open_in_system_browser(web_view: WebKit.WebView, navigation_action) -> None:
    """Hand a new-view request to the real default browser.

    The page's "Open in web browser" link is target=_blank, so activating it
    asks WebKit to CREATE a new web view (the ::create signal) rather than
    navigate this one. We create none: the URI goes to the system's default
    browser through Gtk.UriLauncher, this window keeps the page it has, and the
    two windows end up as independent clients of the same local server. Only an
    https address or one of this machine is handed over (glimta.core.links):
    what the system would do with any other kind is not the page's to decide.

    Returning None (NULL) is how ::create says "no new WebView" - WebKit then
    opens nothing and leaves this view where it was.
    """
    uri = navigation_action.get_request().get_uri()
    if not openable(uri):
        return None
    Gtk.UriLauncher(uri=uri).launch(web_view.get_root(), None, None)
    return None


def free_path(folder: Path, suggested: str) -> Path:
    """Where a download of this name can be saved without touching a file that
    is there: "a.zip", then "a (1).zip", as a browser counts."""
    name = Path(suggested).name or "download"
    path, number = folder / name, 0
    while os.path.lexists(path):
        number += 1
        path = folder / f"{Path(name).stem} ({number}){Path(name).suffix}"
    return path


def choose_destination(download, suggested: str) -> bool:
    """The download folder, under a name that is free. Left to itself WebKit
    fails on a name that is taken, says so nowhere, and removes the file that
    was there (2.52, seen 2026-12-30). False: no such folder, WebKit decides."""
    folder = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOWNLOAD)
    if not folder or not os.path.isdir(folder):
        return False
    download.set_destination(str(free_path(Path(folder), suggested)))
    return True


def on_download_started(_session, download) -> None:
    download.connect("decide-destination", choose_destination)


def build_window(
    app: Gtk.Application, url: str, server: "Server"
) -> Gtk.ApplicationWindow:
    window = Gtk.ApplicationWindow(application=app)
    window.set_title(WINDOW_TITLE)
    window.set_default_size(*WINDOW_SIZE)
    # A theme name, exactly as the .desktop file's Icon= - the same lookup,
    # against the hicolor renders the package installs.
    window.set_icon_name(APP_ID)
    # Closing while something is being measured asks first, and what it asks
    # depends on who owns the server.
    window.connect("close-request", lambda w: on_close_request(w, url, server))

    view = WebKit.WebView()
    # The page's background before the page: set before anything is loaded,
    # so no frame is ever white (WEB_BACKGROUND).
    background = Gdk.RGBA()
    background.parse(WEB_BACKGROUND)
    view.set_background_color(background)
    # A new-view request (target=_blank / window.open) can only be the "Open in
    # web browser" link: send it out to the real browser instead of opening a
    # second WebKit window or navigating this one in place.
    view.connect("create", open_in_system_browser)
    view.get_network_session().connect("download-started", on_download_started)
    # Also tell the page whether closing THIS window ends the server: an owned
    # window does (its close dialog stops the scan too), an attached one does
    # not. server.owned is settled in start_server and never re-derived, so it
    # is accurate here; the page picks its running-scan close warning from it.
    owns = "server" if server.owned else "external"
    view.load_uri(f"{url}{DESKTOP_MARK}&owns={owns}")
    window.set_child(view)
    return window


def run(url: str, server: Server, guard: SignalGuard | None = None) -> int:
    """The GTK main loop, with the server's fate tied to the window's.

    NON_UNIQUE on purpose. GTK's default single-instance handling would send a
    second launch to the first process and raise its window, which is pleasant
    behaviour and hides exactly what this prototype is here to exercise: two
    independent windows, one server, and the question of who may end it.
    Whether to keep the default is a packaging question, to be answered with
    the measurement in hand.
    """
    app = Gtk.Application(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
    if guard is not None:
        # From here a signal can end the loop instead of killing the process,
        # so the window comes down the same way it does on a close.
        guard.app = app
    app.connect("activate", lambda a: build_window(a, url, server).present())
    # Not in a finally: around app.run(). shutdown fires once the loop has
    # actually ended, including when the window manager closes the window,
    # which is the ordinary way this application exits.
    app.connect("shutdown", lambda a: server.stop())
    return app.run([])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="glimta-desktop",
        description="Show the Glimta web interface in a desktop window.",
        epilog=(
            "Any other option is passed through to the glimta server, so "
            "--mock, --fixture, --scan-via and --lang work as they do there."
        ),
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Address the server listens on (default: {DEFAULT_HOST}).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=(
            f"Port the server listens on (default: {DEFAULT_PORT}). Fixed "
            "rather than picked per launch, so a second window finds the first "
            "window's server instead of starting another."
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=READY_TIMEOUT,
        help=f"Seconds to wait for the server (default: {READY_TIMEOUT:g}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    require_own_dirs()
    # This process speaks the same language as the page it shows: --lang if
    # given, else the environment - the same i18n.resolve() the server child
    # runs, which keeps receiving the flag in passthrough.
    # The close dialog and the notifications are the only words this window
    # says itself; argparse's own help below stays English for the terminal.
    i18n.use(i18n.requested(argv))
    # parse_known_args, so every server option keeps working without being
    # declared twice here and drifting from the server's own parser.
    args, passthrough = build_parser().parse_known_args(argv)

    # Installed before anything is started, so that every moment in which a
    # child could exist is covered by it.
    guard = SignalGuard()
    guard.install()

    try:
        server = start_server(args.host, args.port, passthrough, args.timeout, guard)
    except StartFailed as failure:
        report_failure(failure)
        return 1

    code = run(server.url, server, guard)
    if guard.signum is not None:
        # app.run() returns 0 for a loop that was asked to quit, which is the
        # truth about the loop and not about the process: this one was
        # signalled, and says so the way a shell expects to hear it.
        return 128 + guard.signum
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
