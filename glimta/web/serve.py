"""The `glimta` command: starts the local web interface.

It binds to 127.0.0.1 by default. Raw scan data - neighbouring SSIDs, BSSIDs,
signal strengths - does not leave the machine; making it reachable from the
network has to be stated EXPLICITLY with --host.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import errno
import json
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

from glimta import i18n
from glimta.i18n import t
from glimta.core import streams
from glimta.core.license import EDITIONS, license_for
from glimta.core.logline import failure
from glimta.core.own_dirs import require_own_dirs
from glimta.core.scanner.choice import ScannerSettings, build_scanner, mock_default_fixture, scan_via_options
from glimta.core.scanner.errors import NoScannerForPlatform, ScannerError
from glimta.version import version

log = logging.getLogger(__name__)

#: The command's own name, not text.
PROG = "glimta"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765

_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

#: Seconds to wait when asking a taken port who it is. Short on purpose: this
#: runs on the failure path of a launch, so it is time the user spends staring
#: at nothing. Something local either answers at once or is not a glimta.
PROBE_TIMEOUT = 1.5

#: The most of a reply that is read before giving up on it. Whatever holds the
#: port need not be a well-behaved server, and an unbounded read from one that
#: answers forever would hang the launch the timeout was there to protect.
PROBE_MAX_BYTES = 64 * 1024

#: notify-send blocks until the notification daemon answers, and a session with
#: no daemon running is exactly the kind of session this is trying to reach.
NOTIFY_TIMEOUT = 5

#: How long LocalServer.stop() waits unless told otherwise. More than the
#: application's own shutdown takes at its slowest: OPEN_REQUESTS_GRACE, then
#: five seconds for a scan activity and a few for the licence's thread.
STOP_TIMEOUT = 15.0

#: How long the command holds its address line back for the line about the scan
#: route (_say_the_route), so that the two stand in their usual order. On Linux
#: the answer takes a few hundredths of a second.
ROUTE_NOTE_WAIT = 0.5

#: How long a request that is being answered may still take once stop() was
#: called. Without a bound one long request - a scan, an analysis - would keep
#: the server, and a walk test's record unwritten, for as long as it takes.
#: Ctrl-C on the command line has no such bound, as before.
OPEN_REQUESTS_GRACE = 3


def load_watch():
    """watchfiles' `watch`, or None when the [reload] extra is not installed.

    The one place the import is attempted, so that "can we reload?" is a
    question with a single answer and callers only have to ask it.
    """
    try:
        from watchfiles import watch
    except ImportError:
        return None
    return watch


def watch_and_restart(paths: list[str], watch=None) -> None:
    """Re-exec this process when a source file changes. Development only.

    Deliberately NOT uvicorn's own --reload: that needs an import string, so the
    command-line options would have to travel to the child through the
    environment, and mock mode is not allowed to arrive that way - which data is
    on screen has to be visible on the command line. Re-exec keeps argv exactly
    as it was typed.

    The listening socket is close-on-exec (PEP 446), so it is released before
    the new process rebinds; on Linux SO_REUSEADDR covers the moment in
    between (bind() says what Windows does instead).

    `watch` is passed in by main(), which has already established that there is
    one - it decides before it announces anything. The fallback stays for direct
    callers, and with it the warning: a watcher that cannot watch has to say so
    wherever it is started from.
    """
    if watch is None:
        watch = load_watch()
    if watch is None:
        print(t("serve.reload_unavailable"), file=streams.err())
        return

    for changes in watch(*paths):
        changed = sorted({Path(path).name for _, path in changes})
        print(t("serve.reloading", files=", ".join(changed)), file=streams.err())
        os.execv(sys.executable, [sys.executable, *sys.argv])


class PortInUse(OSError):
    """The port is taken - the one bind failure with an obvious remedy."""


def bind(host: str, port: int, backlog: int = 128) -> socket.socket:
    """Open the listening socket ourselves, so failures happen before the banner.

    getaddrinfo picks the family, so an IPv6 host such as ::1 works without a
    special case.
    """
    family, kind, proto, _, address = socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )[0]
    sock = socket.socket(family, kind, proto)
    if sys.platform == "win32":
        # Windows' SO_REUSEADDR is not the POSIX one: it lets a second
        # process bind a port that is already LISTENING, so a second glimta
        # would start beside the first instead of being told it runs. The
        # exclusive bind refuses that with EADDRINUSE (10048), the error the
        # "already running" / "port in use" path below expects, and a
        # restart right after a stop binds again without SO_REUSEADDR
        # (measured on Windows 11).
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        # Without SO_REUSEADDR a restart within TIME_WAIT of the previous one
        # fails, which reads as "port in use" while nothing is actually
        # listening.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(address)
    except OSError as exc:
        sock.close()
        if exc.errno == errno.EADDRINUSE:
            raise PortInUse(exc.errno, exc.strerror) from exc
        raise
    sock.listen(backlog)
    return sock


def local_url(host: str, port: int) -> str:
    """The address to load, by the name that was asked for: the one the Host
    check knows. An IPv6 address stands in brackets there."""
    return f"http://[{host}]:{port}/" if ":" in host else f"http://{host}:{port}/"


def running_glimta(url: str, timeout: float | None = None) -> bool:
    """Is a glimta already serving this address?

    Asked only after the bind failed, to tell the two meanings of a taken port
    apart: a second launch of this application, which has an obvious right
    answer, and some unrelated program, which does not.

    The proof is /openapi.json, which FastAPI serves without being asked and
    which names the application in its own words. A page title would do as well
    until somebody's other page happens to say Glimta; this document says what
    the server IS.

    Every way of failing means the same thing here - nothing listening, a
    connection refused between the bind and this call, a program that does not
    speak HTTP, one that speaks it and answers with something else, a body that
    is not JSON, a reply that never ends. All of them mean "not a glimta", and
    none of them may escape: this runs while the caller is deciding how to
    fail, and an exception here would replace a clear message with a traceback.
    """
    if timeout is None:
        # Read on the call rather than bound as a default argument, so a test
        # can shorten the one wait in this module that is measured in seconds.
        timeout = PROBE_TIMEOUT
    try:
        # Never through a proxy. urllib.request.urlopen reads http_proxy from
        # the environment, and this is a question this machine asks about
        # itself: a proxy is a detour to somewhere else, and a request to
        # 127.0.0.1 has no somewhere else to be sent to.
        #
        # The user this breaks is real. In an office where the session exports
        # http_proxy, the second launch would hand the probe to the proxy, the
        # proxy would fail a request for a loopback address it cannot reach,
        # and the answer would come back "not a glimta" - so the person who
        # clicked the menu entry twice would be told the port is in use instead
        # of being shown the window that is already running. That is exactly
        # the failure this function exists to prevent.
        #
        # Found by the first CI build rather than by reading the code:
        # dh-python's pybuild sets env["http_proxy"] = "http://127.0.0.1:9/"
        # to keep a package build off the network, and sets no_proxy to
        # "localhost" alone - not 127.0.0.1 (pybuild 6.20250414, lines 61-69).
        # Under that environment the two tests that need this probe to say yes
        # failed and nothing else did, because every other probe test expects a
        # no and a proxied request produces one. Neither machine that had built
        # this package could show it: the development box has no proxy, the
        # Fedora %check sets none, and the last real .deb build predates the
        # probe by a day.
        #
        # Built inside the try with everything else: the promise above is that
        # no failure here escapes, and that covers this line too.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url + "openapi.json", timeout=timeout) as reply:
            if reply.status != 200:
                return False
            document = json.loads(reply.read(PROBE_MAX_BYTES))
        return document["info"]["title"] == "Glimta"
    except Exception:
        return False


def notify(body: str) -> None:
    """Put a line where a desktop user can actually see it. Best effort.

    Started from the menu, this program has no terminal (Terminal=false) and no
    startup notification (StartupNotify=false), so everything it prints to
    stderr goes to the session log - which is to say, nowhere. That is fine for
    a server that starts; it is how a server that refuses to start becomes an
    icon that does nothing at all when clicked.

    Silent when stderr is a terminal. There the same text is already on screen
    and a tray popup is only a second copy - a developer running `glimta` or
    `glimta-desktop` from a shell, and the test suite, which captures stderr so
    isatty() is false but whose caller in main() also gates on --detached that
    no test passes. This is the whole of the "am I visible?" check: no
    inspection of pytest, CI or the environment.

    notify-send is used if it is installed and ignored if it is not. It is not
    a dependency and must not become one: the notification is an improvement on
    silence, never the only copy of the message. The stderr line is printed by
    the caller either way.

    What is sent is one of the notify.* sentences, not the stderr line. The
    stderr text is for a terminal and says "--port"; a menu user has no place
    to type a flag, so the notification says what to do instead - the same
    split the web pages make. Two audiences, two texts.

    Measured 2026-09-21 on GNOME / Ubuntu 26, launched from the .desktop menu
    entry with port 8765 held by another program: the banner DID appear and
    the notification stayed in the list afterwards. An earlier note here said
    GNOME dropped the banner because the process exits right after the
    notify-send call; that is not what happens today, and no delay or wait
    has been added for it. The real gap that measurement found was the text
    itself speaking CLI, which is what the notify.* sentences fix.
    """
    if streams.err().isatty():
        return
    notifier = shutil.which("notify-send")
    if notifier is None:
        return
    try:
        subprocess.run(
            [
                notifier,
                # The synchronous hint, and deliberately NOT --transient.
                #
                # The hint keys the notification so a repeat REPLACES the last
                # one instead of adding to a stack: click the dead menu entry
                # five times and one notification is left, not five. Honoured
                # by notify-osd and dunst; GNOME does not coalesce on it but
                # also does not stack visibly, so the outcome is acceptable
                # there. An unknown hint value is passed over D-Bus and dropped
                # by the daemon, so this is safe on any server.
                #
                # --transient was tried and removed. It stops a notification
                # from being KEPT: GNOME shows the banner and files nothing in
                # the notification list. For a launch FAILURE that is the wrong
                # trade - a user who looks up a few seconds later, having
                # noticed the app did not open, finds nothing, and the real
                # text has gone to the journal where they will not look. The
                # hint already prevents the pile-up --transient was meant to
                # solve; do not add it back.
                "--hint=string:x-canonical-private-synchronous:glimta",
                # "Glimta" rather than a translated string: it is the
                # application's name, the same one in .desktop and in the
                # OpenAPI document.
                "Glimta",
                body,
            ],
            check=False,
            timeout=NOTIFY_TIMEOUT,
        )
    except Exception:  # pragma: no cover - a notifier that hangs or dies
        pass


def open_browser(url: str) -> bool:
    """The one place a browser is opened, for the two paths that open one.

    Returns whether a browser was started, as far as webbrowser can tell: it
    answers False when it finds no browser at all, and an exception here is
    the same answer. The server does not stop for it - the page is up and the
    address is on stderr - but a menu launch has nobody reading stderr, and
    main() turns a False into a notification there.
    """
    try:
        return bool(webbrowser.open(url))
    except Exception:  # pragma: no cover - headless environment (no display)
        return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=t("cli.serve.description"),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {version()}")
    parser.add_argument(
        "--mock",
        action="store_true",
        help=t("cli.help.mock", default=mock_default_fixture()),
    )
    parser.add_argument("--fixture", metavar="FILE", help=t("cli.help.fixture"))
    parser.add_argument(
        "--link-fixture", metavar="FILE", help=t("cli.help.link_fixture")
    )
    parser.add_argument("--interface", metavar="NAME", help=t("cli.help.interface"))
    parser.add_argument(
        "--link-interface", metavar="NAME", help=t("cli.help.link_interface")
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=t("cli.help.host", default=DEFAULT_HOST),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=t("cli.help.port", default=DEFAULT_PORT),
    )
    parser.add_argument(
        "--no-browser", action="store_true", help=t("cli.help.no_browser")
    )
    # The scan routes of this platform's scanner, and its default.
    routes = scan_via_options()
    if routes is not None:
        parser.add_argument(
            "--scan-via",
            choices=routes.choices,
            default=routes.default,
            help=t("cli.help.scan_via", default=routes.default),
        )
    # A developer preview only, so hidden from --help: the edition a user runs
    # is their activation (glimta.web.license_service). Given here or in
    # GLIMTA_EDITION, it overrides that with a fixed tier and no network calls.
    # No default: None means "flag not given". choices= makes argparse reject a
    # bad flag value itself (exit 2).
    parser.add_argument("--edition", choices=EDITIONS, help=argparse.SUPPRESS)
    parser.add_argument("--lang", metavar="CODE", help=t("cli.help.lang"))
    parser.add_argument("--reload", action="store_true", help=t("cli.help.reload"))
    parser.add_argument(
        "--detached", action="store_true", help=t("cli.help.detached")
    )
    return parser


#: How a warning from the server's own code reads on stderr: when, how
#: serious, from where. uvicorn's own loggers keep their handlers and do not
#: propagate, so its lines are not printed twice.
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def configure_logging(stream=None) -> logging.Logger:
    """The one logging setup, for every way the server starts: the `glimta`
    command, `python -m glimta.web.serve`, and the desktop window's child
    process - all three enter through main(). Without it a warning from
    glimta.core (a broken record, an excluded snapshot) still reached stderr,
    through logging's last-resort handler, as a bare line with no time, no
    level and no logger name (measured 2026-09-25).

    Configures the "glimta" logger - the parent of every glimta.core.* and
    glimta.web.* logger - not the root: the root belongs to whoever embeds
    the app (a test runner's capture, uvicorn's own setup), and a handler on
    it would be one more copy of every line. Idempotent: a second call
    (a re-exec under --reload, a test) adds no second handler."""
    logger = logging.getLogger("glimta")
    stream = stream or sys.stderr
    if stream is None:
        # No stream to write to: the lines go to the handlers a package adds,
        # and without one nowhere, instead of to logging's last resort.
        if not logger.handlers:
            logger.addHandler(logging.NullHandler())
    elif not any(getattr(h, "_glimta_stderr", False) for h in logger.handlers):
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        handler._glimta_stderr = True  # type: ignore[attr-defined]
        logger.addHandler(handler)
    logger.setLevel(logging.WARNING)
    return logger


def uvicorn_log_config() -> dict:
    """uvicorn's own logging setup, less what needs a stream this process
    does not have: its handlers write to the two streams, and its formatters
    ask standard output whether it is a terminal, which None cannot answer.
    A package that wants uvicorn's lines adds a handler to the "uvicorn"
    logger after open_server()."""
    from uvicorn.config import LOGGING_CONFIG

    config = copy.deepcopy(LOGGING_CONFIG)
    for name, stream in (("default", sys.stderr), ("access", sys.stdout)):
        if stream is None:
            config["handlers"][name] = {"class": "logging.NullHandler"}
    if sys.stderr is None or sys.stdout is None:
        for formatter in config["formatters"].values():
            formatter["use_colors"] = False
    return config


def flush_logs() -> None:
    """Write out what the log handlers still hold, whoever added them."""
    for name in ("", "glimta", "uvicorn", "uvicorn.error"):
        for handler in logging.getLogger(name).handlers:
            try:
                handler.flush()
            except Exception:  # noqa: BLE001, S110 - a log that cannot be written must not stop a shutdown
                pass


class NotStarted(Exception):
    """open_server() has no server to hand over. `exit_code` is the command's;
    `reason` is "no_scanner", "already_running", "port_in_use" or
    "bind_failed"; `running_url` is the address of the Glimta that is there
    already, for the one reason that has one."""

    def __init__(self, exit_code: int, reason: str, running_url: str | None = None) -> None:
        super().__init__(reason)
        self.exit_code = exit_code
        self.reason = reason
        self.running_url = running_url


class LocalServer:
    """The server open_server() has bound: run() serves in this thread (the
    command), start() in a thread of its own (a window in the same process).
    It serves once; for another run, open_server() again.

    `host` and `port` are what the socket is bound to, `url` is the address to
    load. The methods may be called from any thread, in any order."""

    def __init__(self, app, sock: socket.socket, options: argparse.Namespace) -> None:
        # Here rather than at the top: see open_server's import of the app.
        import uvicorn

        self.app = app
        self.options = options
        self.host, self.port = sock.getsockname()[:2]
        self.url = local_url(options.host, self.port)
        self._sock = sock
        # The socket is already bound and listening; uvicorn takes it over rather
        # than opening its own, so nothing is announced that is not yet reachable.
        self._server = uvicorn.Server(
            uvicorn.Config(app, host=options.host, port=options.port, log_level="warning",
                           log_config=uvicorn_log_config())
        )
        self._on_tick = self._server.on_tick
        self._server.on_tick = self._tick
        self._lock = threading.Lock()
        self._begun = False
        self._stop_asked = False
        self._ready = False
        self._settled = threading.Event()  # answering, or over: what wait_ready() waits for
        self._ended = threading.Event()
        self._serving: int | None = None  # the serving thread's ident
        self._thread: threading.Thread | None = None
        self._loop: object = self  # the event loop, from its first tick; no thread's until then

    # -- serving --

    def start(self) -> LocalServer:
        """Serve in a thread of its own ("glimta-server") and return at once.
        No signal handler is installed there: Ctrl-C and SIGTERM stay with
        whoever has the main thread. A second call, or one after stop(), does
        nothing."""
        if self._begin():
            self._thread = threading.Thread(target=self._serve_in_thread, name="glimta-server", daemon=True)
            self._thread.start()
        return self

    def run(self) -> int:
        """Serve in this thread until a signal or stop() ends it; the
        command's exit code."""
        if not self._begin():
            return 0
        try:
            return self._serve()
        finally:
            self._over()

    @property
    def running(self) -> bool:
        """Whether it has been started and has not ended."""
        return self._begun and not self.ended

    @property
    def ended(self) -> bool:
        return self._ended.is_set()

    def wait_ready(self, timeout: float | None = None) -> bool:
        """Wait until requests are answered. False when the time is up, or as
        soon as the server has ended without getting there."""
        self._settled.wait(timeout)
        return self._ready and self.running

    # -- stopping --

    def stop(self, timeout: float = STOP_TIMEOUT) -> bool:
        """End the server the way its own shutdown ends it, and wait for that:
        a running scan activity is stopped and its record written, the
        scanner's activity listener hears the end, the logs are flushed and
        the port is free.

        True: all of it is done, and no thread of an activity or a request is
        left. False: not yet, when `timeout` ran out - a scan command that does
        not return cannot be interrupted - or when the caller is the serving thread
        itself, which cannot wait for its own end. The stop stays asked for
        either way, and calling again waits again. Never raises."""
        deadline = time.monotonic() + timeout
        with self._lock:
            self._stop_asked = True  # read by _tick, in the serving thread
            never_begun = not self._begun
        if never_begun:
            self._sock.close()
            self._over()
            return True
        if threading.get_ident() == self._serving:
            return False
        done = self._ended.wait(max(0.0, deadline - time.monotonic()))
        thread = self._thread
        if done and thread is not None:
            thread.join(max(0.0, deadline - time.monotonic()))
        # The shutdown waits a few seconds for an activity and then goes on
        # without it. The process stays here, so its record still gets its end.
        while done and self._work_left():
            if time.monotonic() >= deadline:
                done = False
            else:
                time.sleep(0.02)
        flush_logs()
        return done

    def _work_left(self) -> bool:
        """A scan activity that is still at it, or a request that was cut off
        and whose thread (the framework's, which knows its loop) still runs."""
        state = self.app.state
        return any(controller.active for controller in (state.autoscan, state.snapshot, state.walktest)) or any(
            getattr(thread, "loop", None) is self._loop for thread in threading.enumerate()
        )

    # -- inside --

    def _begin(self) -> bool:
        with self._lock:
            if self._begun or self._stop_asked:
                return False
            self._begun = True
            return True

    def _over(self) -> None:
        flush_logs()
        self._ended.set()
        self._settled.set()

    async def _tick(self, counter: int) -> bool:
        """uvicorn's own tick, ten times a second from the moment it answers.
        A stop is taken up here and not through should_exit, which an old
        uvicorn (0.27) reads between its start and its first tick as a reason
        to leave without shutting the application down."""
        self._loop = asyncio.get_running_loop()
        if self._stop_asked:
            self._server.config.timeout_graceful_shutdown = OPEN_REQUESTS_GRACE
            return True
        if not self._ready:
            self._ready = True
            self._settled.set()
        return await self._on_tick(counter)

    def _serve_in_thread(self) -> None:
        try:
            self._serve()
        except SystemExit:
            pass  # how a new uvicorn says what the line below says
        except Exception as exc:  # noqa: BLE001 - nobody above this to tell
            log.error("the server ended: %s", failure(exc))
        finally:
            if not self._ready and not self._stop_asked:
                # The application did not start; uvicorn has logged why.
                log.error("the server ended before it answered")
            self._sock.close()  # closed already unless it never got to its shutdown
            self._over()

    def _serve(self) -> int:
        self._serving = threading.get_ident()
        server = self._server
        # The signals uvicorn's own handler received. Every uvicorn this runs on
        # installs server.handle_exit(sig, frame) as that handler when serve()
        # starts, looking the method up on the instance then, so a wrapper set
        # here sees each signal and passes it on unchanged.
        received: list[int] = []
        handle_exit = server.handle_exit

        def record_and_handle_exit(sig, frame):
            received.append(sig)
            handle_exit(sig, frame)

        server.handle_exit = record_and_handle_exit
        # Windows: Ctrl-Break is the console's other stop key, and the one a
        # process group can be sent. uvicorn catches it like SIGINT, shuts down,
        # and then raises it again once its own handler is gone; with Python's
        # default handler for SIGBREAK that ends the process with code 3. Given
        # SIGINT's handler instead, the raise becomes the KeyboardInterrupt
        # below: the same quiet stop, 130. Linux has no SIGBREAK.
        sigbreak = getattr(signal, "SIGBREAK", None)
        previous_break = None
        if sigbreak is not None and threading.current_thread() is threading.main_thread():
            previous_break = signal.signal(sigbreak, signal.default_int_handler)
        try:
            server.run(sockets=[self._sock])
        except KeyboardInterrupt:
            # Ctrl-C. uvicorn catches the SIGINT, shuts down cleanly, and then
            # hands the interrupt back to its caller (asyncio's runner raises it
            # once the loop has stopped) - which, left alone, is a traceback on
            # the terminal for a deliberate, orderly stop (measured 2026-09-25,
            # Python 3.14, uvicorn 0.38 and 0.52 alike). A stop asked for is not
            # an error: quiet, and the shell's own code for "interrupted", 130.
            # SIGTERM is not touched - uvicorn re-raises it after shutdown and
            # the process ends by it, as the desktop window's terminate() expects.
            return 130
        finally:
            if previous_break is not None:
                signal.signal(sigbreak, previous_break)
        # An older uvicorn - 0.27.1, what Ubuntu 24.04 ships - hands nothing
        # back: run() returns after the shutdown whichever signal asked for it.
        # Ctrl-C still ends with 130 there; SIGTERM keeps returning 0, as it
        # always has on that version.
        if signal.SIGINT in received or (sigbreak is not None and sigbreak in received):
            return 130
        return 0


def open_server(argv: list[str] | None = None) -> LocalServer:
    """Everything the `glimta` command does before it serves; the server it
    would serve is returned, bound and not yet answering.

    `argv` is the command's own (None: sys.argv). For a program that has the
    server in its own process: pass --no-browser, then start() the result.
    May be called from any thread, and again after a stop().
    Raises NotStarted, with the command's exit code and the reason, when there
    is nothing to serve; options argparse refuses are its SystemExit, as ever.
    What went wrong is on stderr by then, in the words the command uses.
    Not done here: the address line, the browser, --reload (_announce).
    No card is asked for: the first request that needs one does that.
    A log handler of the caller's own is made after this call: uvicorn's
    logging setup, which happens here, closes the handlers it finds."""
    require_own_dirs()
    configure_logging()
    # Language before the parser, so --help speaks it (see glimta.cli.main);
    # the parsed value again afterwards, for the forms requested() does not read.
    i18n.use(i18n.requested(argv))
    parser = build_parser()
    args = parser.parse_args(argv)
    i18n.use(args.lang)

    if (args.fixture or args.link_fixture) and not args.mock:
        parser.error(t("cli.fixture_needs_mock"))

    # CLI flag wins over the environment - the same order i18n.resolve() uses
    # for the language. argparse has already checked a --edition value; only an
    # env value can still be wrong here. Neither given: the activation decides.
    edition = args.edition or os.environ.get("GLIMTA_EDITION") or None
    if edition is not None and edition not in EDITIONS:
        parser.error(t("cli.bad_edition", value=edition))

    try:
        scanner = build_scanner(
            ScannerSettings(scan_fixture=args.fixture, link_fixture=args.link_fixture,
                            scan_via=getattr(args, "scan_via", None)),
            mock=args.mock,
        )
    except NoScannerForPlatform as exc:
        # No scanner for this platform: said at start-up, and nothing after
        # it happens - no application, no socket, no banner, no server
        # answering every scan with an error. The sentence alone on stderr,
        # like this command's other start-up failures, and for a menu
        # launch the notification they give when the reason is on stderr.
        # The message layer is imported here, on this path only, so that
        # importing this module loads nothing more than before.
        from glimta import messages

        print(messages.describe(exc), file=streams.err())
        if args.detached:
            notify(t("notify.start_failed"))
        raise NotStarted(exc.exit_code, "no_scanner") from exc

    # Imported here rather than at the top, for the same reason `import uvicorn`
    # below is: it drags in the whole web stack, and not every caller of this
    # module wants one. running_glimta() is a plain HTTP probe, and a wrapper
    # process that only needs to start this server and ask whether it is up now
    # gets away with the standard library and glimta.core.
    from glimta.web.app import create_app

    app = create_app(
        scanner,
        args.interface,
        args.link_interface,
        license_for(edition) if edition is not None else None,
        host=args.host,
    )

    url = local_url(args.host, args.port)
    if args.host not in _LOCAL_HOSTS:
        print(t("serve.exposed_warning", host=args.host), file=streams.err())

    # Bind BEFORE announcing the address. Printing the URL first and failing
    # afterwards hands the user an address that was never listening.
    try:
        sock = bind(args.host, args.port)
    except PortInUse:
        # A taken port is two different situations wearing one errno, and until
        # now both were reported as the failure only one of them is. Clicking
        # the menu entry twice is the common one, and the second click used to
        # produce a message no desktop user could see - which looked exactly
        # like nothing happening.
        if running_glimta(url):
            # Not the silent fallback the project rules out: nothing is being
            # tried and quietly swapped for something else. The address asked
            # for is the address opened, the choice is still announced on
            # stderr, and the outcome is the one that was wanted.
            print(t("serve.already_running", url=url), file=streams.err())
            if not args.no_browser:
                open_browser(url)
            raise NotStarted(0, "already_running", url) from None
        print(
            t("serve.port_in_use", port=args.port, suggestion=args.port + 1),
            file=streams.err(),
        )
        if args.detached:
            # Only the .desktop menu entry passes --detached, and it is the one
            # launch with no terminal reading that stderr line. Every other
            # caller - a shell, a pipe, a package build, the test suite - sees
            # the message or keeps its own log, and a tray popup there is noise.
            # Its own sentence, not the stderr line: that one says --port.
            notify(t("notify.port_in_use", port=args.port))
        raise NotStarted(1, "port_in_use") from None
    except OSError as exc:
        print(
            t("serve.bind_failed", 
                host=args.host, port=args.port, reason=exc.strerror or exc
            ),
            file=streams.err(),
        )
        if args.detached:
            # No reason is given here. The errnos this branch can carry have
            # not been measured from a menu launch, and a sentence that guessed
            # one would be the kind of guess the project's description forbids.
            # The terminal has the reason; the notification says where.
            notify(t("notify.start_failed"))
        raise NotStarted(1, "bind_failed") from exc

    try:
        return LocalServer(app, sock, args)
    except BaseException:
        sock.close()
        raise


def _say_the_route(server: LocalServer) -> None:
    """The line with the scan setting, once the scanner has named a card. No
    card that can be chosen - an --interface that does not exist is one -
    gives the setting alone, and the page says what is wrong with the card at
    its first scan. A scanner that states no route (None) gets no line, nor
    does a server that has ended by then."""
    scanner = server.app.state.service.scanner
    try:
        try:
            card = scanner.resolve_interface(server.options.interface)
        except ScannerError:
            card = None
        how = scanner.setting_with_route(card)
    except Exception as exc:  # noqa: BLE001 - the server runs without this line
        log.error("the scan setting could not be read: %s", failure(exc))
        return
    if how is not None and not server.ended:
        print(t("serve.scan_via_note", how=how), file=streams.err())


def _announce(server: LocalServer) -> None:
    """What the command says and opens once the address is its own."""
    args = server.options
    scanner = server.app.state.service.scanner
    url = server.url  # with the port the socket has: --port 0 asks for any

    if args.mock:
        # Both recordings are named: the connected-network panel reads the link
        # fixture, not the scan one, and in this repository the two were captured
        # on different adapters.
        print(t("serve.mock_note", fixture=scanner.scan_fixture), file=streams.err())
        print(
            t("serve.mock_link_note", fixture=scanner.link_fixture),
            file=streams.err(),
        )
    else:
        # Said out loud at startup, and again in /api/interfaces: the
        # setting, printed where the person who chose it can check it. For
        # "auto", which decides per scan between NetworkManager and pkexec
        # by written rules, the route a scan would take now as well - asked
        # of the scanner, without scanning (Scanner.setting_with_route).
        # In a thread of its own: the card's name comes from the system's list
        # of cards, and a platform may hold that call for as long as a person
        # takes to answer a question. The server does not wait for it; a list
        # that is there at once still has its line above the address.
        note = threading.Thread(target=_say_the_route, args=(server,), name="glimta-route-note", daemon=True)
        note.start()
        note.join(ROUTE_NOTE_WAIT)
    print(t("serve.banner", url=url), file=streams.err())

    if not args.no_browser and not open_browser(url):
        # The server keeps going: the page is served and the URL is one line
        # up on stderr. From the menu that line is invisible, so the address
        # is said again where it can be seen.
        print(t("serve.no_browser", url=url), file=streams.err())
        if args.detached:
            notify(t("notify.no_browser", port=server.port))

    if args.reload:
        # Asked before anything is announced. The other order - announce, then
        # start a thread that discovers it cannot import watchfiles - printed
        # "reload: watching <path>" and "--reload needs watchfiles" one after
        # the other, which is the server contradicting itself in two lines.
        watch = load_watch()
        if watch is None:
            print(t("serve.reload_unavailable"), file=streams.err())
        else:
            # A daemon thread: it re-execs the whole process, so it never needs
            # to be joined or shut down cleanly.
            package = str(Path(__file__).resolve().parents[1])
            print(t("serve.reload_note", path=package), file=streams.err())
            threading.Thread(
                target=watch_and_restart, args=([package], watch), daemon=True
            ).start()


def main(argv: list[str] | None = None) -> int:
    try:
        server = open_server(argv)
    except NotStarted as refused:
        return refused.exit_code
    _announce(server)
    return server.run()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
