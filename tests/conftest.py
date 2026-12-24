"""Suite-wide guards.

The XDG_DATA_HOME override is not optional and not scoped. Code writes
recordings under ``$XDG_DATA_HOME/glimta/scans``, and a test that
exercises that path without the override would write into the developer's real
``~/.local/share``. Forcing it for EVERY test means a new test cannot
reintroduce that hole by forgetting to ask for a fixture.

XDG_CONFIG_HOME gets the same treatment: the licence state lives
at ``$XDG_CONFIG_HOME/glimta/license.json``, and a test that activated against
the developer's real ``~/.config`` would overwrite their real device token.
"""

from __future__ import annotations

import inspect
import logging
import os
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from glimta.core import xdg
from glimta.core.scanner import nl80211, real

from child_procs import end as _end_process

#: The developer's own Glimta directories, asked BEFORE anything below
#: replaces the environment: the licence state, and the recordings, sites and
#: Hedy conversations. No test may change them (_real_dirs_untouched).
_REAL_DIRS = (xdg.config_home() / "glimta", xdg.data_home() / "glimta")


def _stat_snapshot(roots=_REAL_DIRS) -> dict:
    """Every file and directory under the real directories: mtime, size,
    mode. A missing directory is an empty snapshot, and creating it shows."""
    found = {}
    for root in roots:
        for path in [root, *root.rglob("*")] if root.exists() else []:
            try:
                stat = path.lstat()
            except OSError:
                continue
            found[str(path)] = (stat.st_mtime_ns, stat.st_size, stat.st_mode)
    return found

#: Set before any test module is imported. The per-test fixtures below cover
#: every test, but not what runs before them: glimta.web.app builds a
#: module-level app at import, and module-scoped fixtures build theirs before
#: any function fixture - both read the licence state, and with a real
#: activation on the machine a lifespan would refresh it against the real
#: server. So the whole session gets a throwaway config home, and a server URL
#: that refuses at once; tests that want the fake server set their own.
_SESSION_CONFIG = tempfile.mkdtemp(prefix="glimta-tests-config-")
os.environ["XDG_CONFIG_HOME"] = _SESSION_CONFIG
#: The data home too, for the same reason: create_app() vivifies the default
#: site (sites/default/site.json) in its lifespan, and a module-scoped
#: TestClient (tests/test_license.py) does that before any function fixture
#: has pointed XDG_DATA_HOME away. On the desk the real default site already
#: exists, so nothing changed and _real_dirs_untouched stayed quiet; in the
#: Debian build's fresh HOME it was created, and the build's test step failed.
#: The per-test fixture below still overrides this per test.
_SESSION_DATA = tempfile.mkdtemp(prefix="glimta-tests-data-")
os.environ["XDG_DATA_HOME"] = _SESSION_DATA
os.environ["GLIMTA_SERVER_URL"] = "http://127.0.0.1:9"

#: This machine is never reached through a proxy. A package build blocks the
#: network by pointing http_proxy/https_proxy at 127.0.0.1:9 (debhelper), and
#: urllib then sends even a request for http://127.0.0.1:<port>/ - a child
#: server a test started - to that proxy: "connection refused" (four
#: tests failed under dpkg-buildpackage and passed in the venv). Child
#: processes inherit this; a test that wants a proxy sets its own.
_LOCAL = ["127.0.0.1", "localhost", "::1"]
for _name in ("no_proxy", "NO_PROXY"):
    _have = [h.strip() for h in os.environ.get(_name, "").split(",") if h.strip()]
    os.environ[_name] = ",".join(_have + [h for h in _LOCAL if h not in _have])


# Starlette's TestClient says "Host: testserver", which glimta.web.host_check
# rightly refuses. Every TestClient in the suite speaks as this machine
# instead - the one thing the real page does - rather than the product
# learning to accept a test-only name. Swapped here, before any test module
# imports it; a test that wants another Host passes it explicitly.
import fastapi.testclient  # noqa: E402
import starlette.testclient  # noqa: E402


#: Whether this Starlette's TestClient takes a ``client=`` peer address.
#: Older ones - 0.31.1, what Ubuntu 24.04 ships - do not; there the peer is
#: set by _WithPeer below instead.
_TAKES_CLIENT = "client" in inspect.signature(starlette.testclient.TestClient.__init__).parameters


class _WithPeer:
    """The app as seen from ``peer``: every http and websocket request's
    scope carries that address as its client. Lifespan passes untouched."""

    def __init__(self, app, peer):
        self.app = app
        self.peer = peer

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope = {**scope, "client": self.peer}
        await self.app(scope, receive, send)


class _LocalTestClient(starlette.testclient.TestClient):
    """Speaks as this machine twice over: Host 127.0.0.1 (above), and a
    loopback peer address - Starlette's default peer is ("testclient",
    50000), which glimta.web.local_only rightly does not treat as this
    computer. A test about the network passes its own ``client=``.

    On a Starlette whose TestClient has no ``client`` parameter the address
    goes in through _WithPeer, and ``.app`` is set back to the app the test
    gave, which is what tests read state from."""

    def __init__(self, app, base_url="http://127.0.0.1", *args, **kwargs):
        kwargs.setdefault("client", ("127.0.0.1", 50000))
        if _TAKES_CLIENT:
            super().__init__(app, base_url, *args, **kwargs)
            return
        peer = kwargs.pop("client")
        super().__init__(_WithPeer(app, peer), base_url, *args, **kwargs)
        self.app = app


fastapi.testclient.TestClient = _LocalTestClient


def pytest_unconfigure(config):
    shutil.rmtree(_SESSION_CONFIG, ignore_errors=True)


@pytest.fixture(scope="session", autouse=True)
def _browser_tmp(tmp_path_factory):
    """Where every test browser's TMPDIR goes (tests/browser_run.py): under
    pytest's own temp directory, never the system /tmp."""
    os.environ["GLIMTA_TEST_TMP"] = str(tmp_path_factory.mktemp("browsers"))


@pytest.fixture(scope="session", autouse=True)
def _real_dirs_untouched():
    """Fail the run if anything under the developer's real Glimta
    directories changed while it ran. The isolation below is what keeps the
    tests out of them; this is the check that it held - a test that undoes
    it (monkeypatch.undo() undoes the autouse fixtures' setenv too) writes
    there silently otherwise. A Glimta running on the same machine changes
    them as well: the message names the paths, so the two can be told apart."""
    before = _stat_snapshot()
    yield
    after = _stat_snapshot()
    changed = sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path))
    if changed:
        pytest.fail(
            "the real Glimta directories changed during the test session "
            f"({len(changed)} path(s)); a test escaped the XDG isolation, or Glimta was running:\n  "
            + "\n  ".join(changed[:20]), pytrace=False)


#: What no test may start for real: polkit's and sudo's front ends, and the
#: privileged helpers the packages install. Once a test ran the real
#: `pkexec /usr/libexec/glimta-scan-authorize-helper grant` - a password
#: prompt on the desk, and a polkit rule written had it been answered.
_PRIVILEGED_PROGRAMS = ("pkexec", "sudo")
_PRIVILEGED_PREFIX = "/usr/libexec/glimta-"
#: The marker a test that means to start one carries (none does today).
REAL_PRIVILEGED_MARKER = "real_privileged"
#: Every privileged launch refused, as (test id, argv) - read back after
#: each test (_privileged_launches_refused), in case the code under test
#: caught the failure on its way up.
_privileged_attempts: list[tuple[str | None, list[str]]] = []
_current_test: dict = {"id": None, "allowed": False}
#: Every process started through subprocess, as (test id, Popen) - the id
#: None for one a module- or session-scoped fixture started. Ended after
#: its test (_children_ended), or at the end of the session.
_started: list[tuple[str | None, subprocess.Popen]] = []


def _argv_of(args, executable=None) -> list[str]:
    """Popen's args as words: a list as it is, a shell string split."""
    if isinstance(args, (str, bytes, os.PathLike)):
        text = os.fsdecode(args)
        try:
            argv = shlex.split(text)
        except ValueError:
            argv = text.split()
    else:
        argv = [os.fsdecode(a) for a in args]
    if executable is not None:
        argv = [os.fsdecode(executable), *argv]
    return argv


def _privileged(argv: list[str]) -> bool:
    if argv and os.path.basename(argv[0]) in _PRIVILEGED_PROGRAMS:
        return True
    return any(word.startswith(_PRIVILEGED_PREFIX) for word in argv)


@pytest.fixture(scope="session", autouse=True)
def _no_privileged_subprocess():
    """Refuse, in this process, every subprocess that would start pkexec,
    sudo or a /usr/libexec/glimta-* helper. subprocess.run, check_output,
    call and asyncio's subprocesses all build a subprocess.Popen, so that is
    the one door. Session-scoped, so module- and session-scoped fixtures are
    covered as well. pytest.fail raises a BaseException, which the code
    under test's `except Exception` cannot swallow; one swallowed some other
    way still fails the test afterwards (_privileged_launches_refused).

    Child processes a test starts (a server, the CLI) are not covered: none
    of them runs a real scanner. A test that means a real call carries
    @pytest.mark.real_privileged."""
    original = subprocess.Popen.__init__

    def guarded(self, args, *rest, **kwargs):
        argv = _argv_of(args, kwargs.get("executable"))
        if _privileged(argv) and not _current_test["allowed"]:
            _privileged_attempts.append((_current_test["id"], argv))
            pytest.fail(
                f"a test tried to run a privileged command for real: {shlex.join(argv)!r} - "
                f"fake the runner (monkeypatch), or mark the test "
                f"@pytest.mark.{REAL_PRIVILEGED_MARKER} if it truly means it",
                pytrace=False)
        original(self, args, *rest, **kwargs)
        _started.append((_current_test["id"], self))

    subprocess.Popen.__init__ = guarded
    yield
    subprocess.Popen.__init__ = original
    for _test, proc in _started:
        _end_process(proc, grace=5)
    _started.clear()


@pytest.fixture(autouse=True)
def _no_real_scan_table(monkeypatch):
    """No test reads this machine's scan table: a RealScanner that scans is
    given its reader (scan_table, ifindex_of), or the reader its socket.
    pytest.fail raises a BaseException, so the scanner cannot take the
    refusal for a system without netlink and quietly read text instead."""
    def refused(*_args):
        pytest.fail("a test tried to read the kernel's scan table for real: give RealScanner "
                    "scan_table= and ifindex_of=, or scan_table() open_socket=", pytrace=False)

    monkeypatch.setattr(nl80211, "_name_to_index", refused)
    monkeypatch.setattr(nl80211, "_netlink_socket", refused)
    # Logged once per process: every test starts as a new one.
    monkeypatch.setattr(real, "_text_warning_logged", False)


@pytest.fixture(autouse=True)
def _privileged_launches_refused(request):
    _current_test["id"] = request.node.nodeid
    _current_test["allowed"] = request.node.get_closest_marker(REAL_PRIVILEGED_MARKER) is not None
    seen = len(_privileged_attempts)
    yield
    attempts = _privileged_attempts[seen:]
    _current_test["id"], _current_test["allowed"] = None, False
    if attempts:
        pytest.fail("a privileged command was attempted (and refused) during this test: "
                    + "; ".join(shlex.join(argv) for _test, argv in attempts), pytrace=False)


@pytest.fixture(autouse=True)
def _children_ended(request):
    """What a test started does not outlive it: a child server whose
    stop() timed out - or that a failed start never stopped - used to run
    on for days. After the test's own teardown, anything it started that
    is still running is ended, its process group with it. Ends; does not
    fail the test - the leak is the test's bug, the cleanup is the suite's."""
    test_id = request.node.nodeid
    yield
    keep = []
    for owner, proc in _started:
        if owner == test_id:
            if proc.poll() is None:
                _end_process(proc, grace=5)
        elif proc.poll() is None:
            keep.append((owner, proc))
    _started[:] = keep


@pytest.fixture(autouse=True)
def _glimta_logger_restored():
    """serve.main() and configure_logging() add a stream handler to the
    "glimta" logger, bound to whatever sys.stderr was at the time - in a
    test, pytest's capture for THAT test, closed when it ends. Left in
    place, a later test's warning went to a closed file. Each test gets the
    logger back as it found it."""
    logger = logging.getLogger("glimta")
    handlers, level, propagate = list(logger.handlers), logger.level, logger.propagate
    yield
    logger.handlers[:] = handlers
    logger.setLevel(level)
    logger.propagate = propagate


@pytest.fixture(autouse=True)
def _isolate_xdg_data_home(tmp_path, monkeypatch):
    """Point XDG_DATA_HOME at a per-test tmp directory.

    A test that wants a different value just calls ``monkeypatch.setenv`` again;
    the last write wins, and this one has already run.
    """
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))


@pytest.fixture(autouse=True)
def _isolate_xdg_config_home(tmp_path, monkeypatch):
    """Point XDG_CONFIG_HOME at a per-test tmp directory, for the same reason."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


@pytest.fixture(autouse=True)
def _no_language_list(monkeypatch):
    """No LANGUAGE from the shell the suite was started in. It outranks
    LC_ALL and LANG (i18n.resolve, as gettext), so a desktop session that
    exports one would decide every test's language over the LANG a test
    sets. A test about LANGUAGE sets it itself."""
    monkeypatch.delenv("LANGUAGE", raising=False)
