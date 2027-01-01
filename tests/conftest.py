"""Suite-wide guards.

The XDG_DATA_HOME override is not optional and not scoped. Code writes
recordings under ``$XDG_DATA_HOME/glimta/scans``, and a test that
exercises that path without the override would write into the developer's real
``~/.local/share``. Forcing it for EVERY test means a new test cannot
reintroduce that hole by forgetting to ask for a fixture.

XDG_CONFIG_HOME gets the same treatment: the licence state lives
at ``$XDG_CONFIG_HOME/glimta/license.json``, and a test that activated against
the developer's real ``~/.config`` would overwrite their real device token.

Windows reads no XDG variable (glimta/core/dirs.py): there GLIMTA_RECORDS_DIR
and GLIMTA_PRIVATE_DIR get the same treatment, for the session and per test.
"""

from __future__ import annotations

import inspect
import logging
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from glimta.core import card_label, dirs, own_dirs, xdg
from glimta.core.scanner import nl80211, real

from child_procs import end as _end_process

WINDOWS = sys.platform == "win32"


def _os_home() -> Path | None:
    """The home directory as the operating system reports it, not as the
    environment says: the passwd entry on Linux, the profile folder on
    Windows. A runner that points HOME or USERPROFILE elsewhere does not
    move it."""
    if WINDOWS:
        return _known_folder("5E6C858F-0E22-4760-9AFE-EA3317B67173")   # FOLDERID_Profile
    try:
        import pwd
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError, OSError):
        return None


def _known_folder(guid: str) -> Path | None:
    """A Windows known folder (SHGetKnownFolderPath), or None when the
    shell cannot resolve it - those under the profile are expanded through
    the environment, and fail when USERPROFILE points somewhere bare."""
    import ctypes
    import uuid
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    shell32, ole32 = ctypes.WinDLL("shell32"), ctypes.WinDLL("ole32")
    shell32.SHGetKnownFolderPath.argtypes = (ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_wchar_p))
    ole32.CoTaskMemFree.argtypes = (ctypes.c_void_p,)
    folder = GUID.from_buffer_copy(uuid.UUID(guid).bytes_le)
    found = ctypes.c_wchar_p()
    if shell32.SHGetKnownFolderPath(ctypes.byref(folder), 0, None, ctypes.byref(found)) != 0:
        return None
    try:
        return Path(found.value)
    finally:
        ole32.CoTaskMemFree(ctypes.cast(found, ctypes.c_void_p))


def _real_locations() -> tuple[Path, ...]:
    """Every place a Glimta of this user could keep its files, taken from
    the process environment as pytest started with it - before anything
    below replaces it - and from the operating system.

    The XDG homes; the fallback under the home directory that applies when
    XDG_DATA_HOME or XDG_CONFIG_HOME is unset or invalid (glimta/core/xdg.py),
    under the home the environment names and the one the OS reports; and on
    Windows %APPDATA%, %LOCALAPPDATA% and Documents, by variable, as known
    folders, and under the OS profile. A test that faked HOME but not
    USERPROFILE wrote sites/default/site.json under the runner's profile on
    Windows, twice, and the two XDG directories alone did not see it
    (2026-11-28)."""
    found = [xdg.config_home() / "glimta", xdg.data_home() / "glimta"]
    homes = [Path.home(), _os_home()]
    for home in filter(None, homes):
        found += [home / ".local" / "share" / "glimta", home / ".config" / "glimta"]
    if WINDOWS:
        for name in ("APPDATA", "LOCALAPPDATA"):
            if os.environ.get(name):
                found.append(Path(os.environ[name]) / "glimta")
        for guid in ("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D",     # FOLDERID_RoamingAppData
                     "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"):    # FOLDERID_LocalAppData
            folder = _known_folder(guid)
            if folder:
                found.append(folder / "glimta")
        documents = _known_folder("FDD39AD0-238F-46AF-ADB4-6C85480369C7")   # FOLDERID_Documents
        if documents:
            found.append(documents / "Glimta")
        for home in filter(None, homes):
            found += [home / "AppData" / "Roaming" / "glimta", home / "AppData" / "Local" / "glimta",
                      home / "Documents" / "Glimta"]
        # First, so they keep the module's own spelling: a WindowsPath
        # compares without case, and dict.fromkeys keeps the first.
        found = _dirs_roots() + found
    return tuple(dict.fromkeys(found))


def _dirs_roots() -> list[Path]:
    """glimta/core/dirs.py's two roots as it resolves them on Windows: with
    GLIMTA_RECORDS_DIR and GLIMTA_PRIVATE_DIR as the runner set them, and
    with both ignored - the defaults a Glimta started without them writes
    to (<Documents>\\Glimta, <LocalAppData>\\Glimta), spelled as the module
    spells them. Only resolved; resolving creates nothing."""
    roots = [dirs.records_root(), dirs.private_root()]
    saved = {name: os.environ.pop(name) for name in (dirs.RECORDS_ENV, dirs.PRIVATE_ENV)
             if name in os.environ}
    try:
        roots += [dirs.records_root(), dirs.private_root()]
    finally:
        os.environ.update(saved)
    return roots


#: The developer's own Glimta directories, asked BEFORE anything below
#: replaces the environment: the licence state, and the recordings, sites and
#: Hedy conversations. No test may change them (_real_dirs_untouched).
_REAL_DIRS = _real_locations()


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
#: has pointed XDG_DATA_HOME away. On the development machine the real default site already
#: exists, so nothing changed and _real_dirs_untouched stayed quiet; in the
#: Debian build's fresh HOME it was created, and the build's test step failed.
#: The per-test fixture below still overrides this per test.
_SESSION_DATA = tempfile.mkdtemp(prefix="glimta-tests-data-")
os.environ["XDG_DATA_HOME"] = _SESSION_DATA
#: Windows reads neither XDG variable (glimta/core/dirs.py): its two roots
#: get the session's throwaway directories instead, for the same reasons.
#: Child processes - a server a test starts - inherit them.
_SESSION_RECORDS = _SESSION_PRIVATE = None
if WINDOWS:
    _SESSION_RECORDS = tempfile.mkdtemp(prefix="glimta-tests-records-")
    _SESSION_PRIVATE = tempfile.mkdtemp(prefix="glimta-tests-private-")
    os.environ[dirs.RECORDS_ENV] = _SESSION_RECORDS
    os.environ[dirs.PRIVATE_ENV] = _SESSION_PRIVATE
os.environ["GLIMTA_SERVER_URL"] = "http://127.0.0.1:9"
#: And a start on the default directories is refused (glimta/core/own_dirs.py):
#: a test that loses the directories above, or gives a child process an
#: environment without them, fails instead of using the developer's own.
#: Children get it from here; one started with an environment that lacks it is
#: given it by _no_privileged_subprocess, the one door to a child process.
#: A test about the default places takes default_places_allowed.
os.environ[own_dirs.REQUIRE_ENV] = "1"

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
    shutil.rmtree(_SESSION_DATA, ignore_errors=True)
    for session_dir in filter(None, (_SESSION_RECORDS, _SESSION_PRIVATE)):
        shutil.rmtree(session_dir, ignore_errors=True)


#: The one marker for a test of a feature that does not exist on Windows:
#: polkit, rfkill, /proc, /sys, the packaging scripts, the iw scanner and its
#: helper. Its reason names the feature, and is what -rs prints there. A
#: feature Windows must have too is never marked: its test fails until it is
#: done there, or gets a Windows counterpart. tests/test_suite_guards.py
#: refuses a use without a reason.
LINUX_ONLY_MARKER = "linux_only"
#: Its twin, for a test of something that exists only on Windows: the
#: known-folder API, a file held open refusing a replace or a read. Off
#: Windows the test is skipped and -rs prints "only on Windows: <reason>".
#: The same rules: the reason names the feature, and a use without one is
#: refused. tests/test_suite_guards.py also refuses a platform skip written
#: by hand, so the tests carrying this mark are every test a run off Windows
#: skips for being Windows-only.
WINDOWS_ONLY_MARKER = "windows_only"


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        f"{LINUX_ONLY_MARKER}(reason): the feature under test does not exist on Windows; skipped there, "
        "and the reason names the feature")
    config.addinivalue_line(
        "markers",
        f"{WINDOWS_ONLY_MARKER}(reason): the feature under test exists only on Windows; skipped "
        "everywhere else, and the reason names the feature")


def linux_only_reason(mark) -> str:
    """The reason a linux_only or windows_only mark carries, "" when it has
    none."""
    reason = mark.kwargs.get("reason", mark.args[0] if mark.args else "")
    return reason.strip() if isinstance(reason, str) else ""


def pytest_collection_modifyitems(config, items):
    for item in items:
        for mark in item.iter_markers(LINUX_ONLY_MARKER):
            reason = linux_only_reason(mark)
            if not reason:
                raise pytest.UsageError(f"{item.nodeid}: @pytest.mark.{LINUX_ONLY_MARKER} needs a reason "
                                        "naming the feature that does not exist on Windows")
            if WINDOWS:
                item.add_marker(pytest.mark.skip(reason=f"not on Windows: {reason}"))
        for mark in item.iter_markers(WINDOWS_ONLY_MARKER):
            reason = linux_only_reason(mark)
            if not reason:
                raise pytest.UsageError(f"{item.nodeid}: @pytest.mark.{WINDOWS_ONLY_MARKER} needs a reason "
                                        "naming the feature that exists only on Windows")
            if not WINDOWS:
                item.add_marker(pytest.mark.skip(reason=f"only on Windows: {reason}"))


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
#: prompt on the development machine, and a polkit rule written had it been answered.
#: And the D-Bus clients that reach NetworkManager: its RequestScan asks for
#: no password, so a test could start a real scan on the development
#: machine's card without anybody seeing a prompt.
_PRIVILEGED_PROGRAMS = ("pkexec", "sudo", "busctl", "gdbus", "nmcli")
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
    sudo, busctl, gdbus, nmcli or a /usr/libexec/glimta-* helper. subprocess.run, check_output,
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
        if kwargs.get("env") is not None:
            kwargs["env"] = {own_dirs.REQUIRE_ENV: "1", **kwargs["env"]}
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
def _no_card_seen(monkeypatch):
    """Every test starts as a new process: no card has a number yet."""
    monkeypatch.setattr(card_label, "LABELS", card_label.CardLabels())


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


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    """A home directory for a test that needs one, <tmp>/home: the one way
    a test fakes it. HOME and USERPROFILE together - Path.home() reads HOME
    on Linux and USERPROFILE on Windows, and a test that set HOME alone
    wrote into the runner's profile on Windows (_real_locations).
    tests/test_suite_guards.py refuses either variable set anywhere else."""
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


@pytest.fixture
def default_places_allowed(monkeypatch):
    """For a test that starts the program on the default directories, under a
    made-up home: without the guard the suite sets."""
    monkeypatch.delenv(own_dirs.REQUIRE_ENV)


@pytest.fixture
def windows_dirs(tmp_path, monkeypatch, default_places_allowed):
    """glimta/core/dirs.py's Windows rule on any platform - the seam a
    Windows counterpart of a Linux-only XDG test uses, so it runs on Linux
    too: is_windows() is True, Windows reports Documents and LocalAppData
    where a profile at <tmp>/home has them, and neither override is set.
    Creates nothing. Compare the paths it yields as PureWindowsPath."""
    profile = tmp_path / "home"
    folders = SimpleNamespace(documents=profile / "Documents", local_app_data=profile / "AppData" / "Local")
    monkeypatch.setattr(dirs, "is_windows", lambda: True)
    monkeypatch.setattr(dirs, "_known_folder", {dirs.FOLDERID_DOCUMENTS: folders.documents,
                                                dirs.FOLDERID_LOCAL_APP_DATA: folders.local_app_data}.get)
    monkeypatch.delenv(dirs.RECORDS_ENV, raising=False)
    monkeypatch.delenv(dirs.PRIVATE_ENV, raising=False)
    return folders


@pytest.fixture
def acl_grant(tmp_path):
    """Windows: give a SID an explicit allow entry on a file or folder under
    this test's tmp_path, with Windows' own icacls - a wider file or folder
    for a private-file test to plant ("(OI)(CI)" in ``rights`` makes it
    inherited by everything below). Refuses any path outside tmp_path.
    Reading an ACL is tests/winacl.py's; this is the one place a test
    writes one."""

    def grant(path: Path, sid: str, rights: str) -> None:
        assert WINDOWS, "an ACL is planted on Windows only"
        path.resolve().relative_to(tmp_path.resolve())  # ValueError outside tmp_path
        subprocess.run(["icacls", str(path), "/grant", f"*{sid}:{rights}"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    return grant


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
def _isolate_windows_roots(tmp_path, monkeypatch):
    """On Windows, point GLIMTA_RECORDS_DIR and GLIMTA_PRIVATE_DIR at per-test
    tmp directories - the XDG fixtures above, for the platform that reads
    these instead (glimta/core/dirs.py). Linux reads neither: untouched."""
    if WINDOWS:
        monkeypatch.setenv(dirs.RECORDS_ENV, str(tmp_path / "records"))
        monkeypatch.setenv(dirs.PRIVATE_ENV, str(tmp_path / "private"))


@pytest.fixture(autouse=True)
def _no_language_list(monkeypatch):
    """No LANGUAGE from the shell the suite was started in. It outranks
    LC_ALL and LANG (i18n.resolve, as gettext), so a desktop session that
    exports one would decide every test's language over the LANG a test
    sets. A test about LANGUAGE sets it itself."""
    monkeypatch.delenv("LANGUAGE", raising=False)
