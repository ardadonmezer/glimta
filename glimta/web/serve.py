"""The `glimta` command: starts the local web interface.

It binds to 127.0.0.1 by default. Raw scan data - neighbouring SSIDs, BSSIDs,
signal strengths - does not leave the machine; making it reachable from the
network has to be stated EXPLICITLY with --host.
"""

from __future__ import annotations

import argparse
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
import urllib.request
import webbrowser
from pathlib import Path

from glimta import i18n
from glimta.i18n import t
from glimta.core.license import EDITIONS, license_for
from glimta.core.scanner.choice import ScannerSettings, build_scanner, mock_default_fixture, scan_via_options
from glimta.core.scanner.errors import NoScannerForPlatform, ScannerError
from glimta.version import version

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
        print(t("serve.reload_unavailable"), file=sys.stderr)
        return

    for changes in watch(*paths):
        changed = sorted({Path(path).name for _, path in changes})
        print(t("serve.reloading", files=", ".join(changed)), file=sys.stderr)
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
    if sys.stderr.isatty():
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
    if not any(getattr(h, "_glimta_stderr", False) for h in logger.handlers):
        handler = logging.StreamHandler(stream or sys.stderr)
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        handler._glimta_stderr = True  # type: ignore[attr-defined]
        logger.addHandler(handler)
    logger.setLevel(logging.WARNING)
    return logger


def main(argv: list[str] | None = None) -> int:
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

        print(messages.describe(exc), file=sys.stderr)
        if args.detached:
            notify(t("notify.start_failed"))
        return exc.exit_code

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

    url = f"http://{args.host}:{args.port}/"
    if args.host not in _LOCAL_HOSTS:
        print(t("serve.exposed_warning", host=args.host), file=sys.stderr)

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
            print(t("serve.already_running", url=url), file=sys.stderr)
            if not args.no_browser:
                open_browser(url)
            return 0
        print(
            t("serve.port_in_use", port=args.port, suggestion=args.port + 1),
            file=sys.stderr,
        )
        if args.detached:
            # Only the .desktop menu entry passes --detached, and it is the one
            # launch with no terminal reading that stderr line. Every other
            # caller - a shell, a pipe, a package build, the test suite - sees
            # the message or keeps its own log, and a tray popup there is noise.
            # Its own sentence, not the stderr line: that one says --port.
            notify(t("notify.port_in_use", port=args.port))
        return 1
    except OSError as exc:
        print(
            t("serve.bind_failed", 
                host=args.host, port=args.port, reason=exc.strerror or exc
            ),
            file=sys.stderr,
        )
        if args.detached:
            # No reason is given here. The errnos this branch can carry have
            # not been measured from a menu launch, and a sentence that guessed
            # one would be the kind of guess the project's description forbids.
            # The terminal has the reason; the notification says where.
            notify(t("notify.start_failed"))
        return 1

    if args.mock:
        # Both recordings are named: the connected-network panel reads the link
        # fixture, not the scan one, and in this repository the two were captured
        # on different adapters.
        print(t("serve.mock_note", fixture=scanner.scan_fixture), file=sys.stderr)
        print(
            t("serve.mock_link_note", fixture=scanner.link_fixture),
            file=sys.stderr,
        )
    else:
        # Said out loud at startup, and again in /api/interfaces: the
        # setting, printed where the person who chose it can check it. For
        # "auto", which decides per scan between NetworkManager and pkexec
        # by written rules, the route a scan would take now as well - asked
        # of the scanner, without scanning (Scanner.setting_with_route).
        # No card that can be chosen yet: the setting alone.
        try:
            card = scanner.resolve_interface(args.interface)
        except ScannerError:
            card = None
        print(t("serve.scan_via_note", how=scanner.setting_with_route(card)), file=sys.stderr)
    print(t("serve.banner", url=url), file=sys.stderr)

    if not args.no_browser and not open_browser(url):
        # The server keeps going: the page is served and the URL is one line
        # up on stderr. From the menu that line is invisible, so the address
        # is said again where it can be seen.
        print(t("serve.no_browser", url=url), file=sys.stderr)
        if args.detached:
            notify(t("notify.no_browser", port=args.port))

    if args.reload:
        # Asked before anything is announced. The other order - announce, then
        # start a thread that discovers it cannot import watchfiles - printed
        # "reload: watching <path>" and "--reload needs watchfiles" one after
        # the other, which is the server contradicting itself in two lines.
        watch = load_watch()
        if watch is None:
            print(t("serve.reload_unavailable"), file=sys.stderr)
        else:
            # A daemon thread: it re-execs the whole process, so it never needs
            # to be joined or shut down cleanly.
            package = str(Path(__file__).resolve().parents[1])
            print(t("serve.reload_note", path=package), file=sys.stderr)
            threading.Thread(
                target=watch_and_restart, args=([package], watch), daemon=True
            ).start()

    import uvicorn

    # The socket is already bound and listening; uvicorn takes it over rather
    # than opening its own, so nothing is announced that is not yet reachable.
    server = uvicorn.Server(
        uvicorn.Config(app, host=args.host, port=args.port, log_level="warning")
    )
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
        server.run(sockets=[sock])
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


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
