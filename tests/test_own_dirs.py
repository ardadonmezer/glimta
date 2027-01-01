"""GLIMTA_REQUIRE_OWN_DIRS (glimta/core/own_dirs.py): while it is set, no entry
point starts on directories it was not given, or on the default ones.

Every start here is a process of its own, with a home directory made for the
test. In it an audit hook notes what the process does before it ends: a refused
one opens no file and lists no directory under that home or the given
directories, connects nowhere and starts nothing."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from glimta import cli_authorize
from glimta.core import dirs, own_dirs

ROOT = Path(__file__).resolve().parents[1]
GUARD = own_dirs.REQUIRE_ENV
DATA, CONFIG = dirs.given_by()

#: Runs one entry point with an argument that ends it at once when it starts.
#: argv: the root that is watched, then the statement that calls it.
CHILD = """
import os, sys
watched, statement = sys.argv[1], sys.argv[2]
if os.environ.get("GLIMTA_REQUIRE_OWN_DIRS") == "":
    del os.environ["GLIMTA_REQUIRE_OWN_DIRS"]
def hook(event, args):
    if event in ("open", "os.listdir", "os.scandir", "os.mkdir", "os.rename", "os.remove"):
        if isinstance(args[0], (str, bytes, os.PathLike)) and os.fsdecode(args[0]).startswith(watched):
            print("TOUCHED", event)
    elif event in ("socket.connect", "socket.bind", "subprocess.Popen"):
        print("TOUCHED", event)
sys.addaudithook(hook)
exec(statement)
"""

#: A gi good enough to import the window's module; the refusal comes before it.
_GI = ("import types; from unittest.mock import MagicMock; gi = types.ModuleType('gi'); "
       "gi.require_version = lambda *_: None; repository = types.ModuleType('gi.repository')\n"
       "for name in ('Gtk', 'Gdk', 'Gio', 'GLib', 'WebKit'): setattr(repository, name, MagicMock())\n"
       "gi.repository = repository; sys.modules.update({'gi': gi, 'gi.repository': repository})\n")
ENTRY_POINTS = {
    "glimta": "from glimta.web.serve import main; sys.exit(main(['--version']))",
    "glimta-scan": "from glimta.cli import main; sys.exit(main(['--mock']))",
    "glimta-scan-authorize": "from glimta.cli_authorize import main; sys.exit(main(['--help']))",
    "glimta-desktop": _GI + "from glimta.desktop.main import main; sys.exit(main(['--help']))",
    "create_app": "from glimta.web.app import create_app\nfrom glimta.core.scanner.mock import MockScanner\n"
                  "create_app(MockScanner())",
}


@pytest.fixture
def home(tmp_path, fake_home):
    """The made-up home, with the default places in it."""
    for place in (".local/share", ".config", "Documents", "AppData/Local"):
        (fake_home / place).mkdir(parents=True)
    return fake_home


def default_place(home: Path, name: str) -> Path:
    """What `name` would have to say to mean the default directory."""
    if dirs.is_windows():
        return home / ("Documents" if name == DATA else "AppData/Local") / "Glimta"
    return home / (".local/share" if name == DATA else ".config")


def start(entry: str, tmp_path: Path, home: Path, guard: str = "1", **given: Path) -> subprocess.CompletedProcess:
    env = {name: value for name, value in os.environ.items() if name not in (DATA, CONFIG)}
    env.update({name: str(path) for name, path in given.items()})
    env.update({GUARD: guard, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8",
                "LANG": "en_US.UTF-8", "LC_ALL": "C.UTF-8"})
    if dirs.is_windows():
        env["LOCALAPPDATA"] = str(home / "AppData" / "Local")
    return subprocess.run([sys.executable, "-c", CHILD, str(tmp_path), ENTRY_POINTS[entry]], cwd=ROOT, env=env,
                          capture_output=True, text=True, encoding="utf-8", timeout=120)


def tree(root: Path) -> list[Path]:
    return sorted(root.rglob("*"))


def _cases(case: str, tmp_path: Path, home: Path) -> dict[str, Path]:
    data, config = tmp_path / "own-data", tmp_path / "own-config"
    if case == "both missing":
        return {}
    if case == "data missing":
        return {CONFIG: config}
    if case == "config missing":
        return {DATA: data}
    if case == "data in the default place":
        return {DATA: default_place(home, DATA), CONFIG: config}
    if case == "config in the default place":
        return {DATA: data, CONFIG: default_place(home, CONFIG)}
    name, other = (DATA, {CONFIG: config}) if case == "data through a link" else (CONFIG, {DATA: data})
    default_place(home, name).mkdir(exist_ok=True)
    link = tmp_path / "link"
    link.symlink_to(default_place(home, name), target_is_directory=True)
    return {name: link, **other}


CASES = ("both missing", "data missing", "config missing", "data in the default place",
         "config in the default place", "data through a link", "config through a link")


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("entry", ENTRY_POINTS)
def test_a_start_without_its_own_directories_is_refused_before_anything_else(entry, case, tmp_path, home):
    given = _cases(case, tmp_path, home)
    before = tree(tmp_path)
    done = start(entry, tmp_path, home, **given)
    assert (done.returncode, done.stdout) == (own_dirs.EXIT_NOT_OWN_DIRS, ""), done.stderr
    # Where Windows does not name a folder, the program's own warning comes with it.
    line, = [said for said in done.stderr.splitlines() if not said.startswith("Windows reported no ")]
    assert line.startswith("glimta: not started, ") and GUARD in line
    assert "data directory " in line and "config directory " in line
    for path in given.values():
        assert str(path) in line
    assert tree(tmp_path) == before


@pytest.mark.parametrize("entry", [
    pytest.param(name, marks=pytest.mark.linux_only(reason="the GTK desktop window")) if name == "glimta-desktop" else name
    for name in ENTRY_POINTS])
def test_a_start_with_its_own_directories_goes_on(entry, tmp_path, home):
    done = start(entry, tmp_path, home, **{DATA: tmp_path / "own-data", CONFIG: tmp_path / "own-config"})
    assert (done.returncode, done.stderr) == (0, "")


@pytest.mark.parametrize("entry", [
    pytest.param(name, marks=pytest.mark.linux_only(reason="the GTK desktop window")) if name == "glimta-desktop" else name
    for name in ENTRY_POINTS if name != "create_app"])
def test_without_the_variable_nothing_is_asked(entry, tmp_path, home):
    done = start(entry, tmp_path, home, guard="")
    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout.strip()


@pytest.mark.linux_only(reason="the XDG default directories under HOME")
def test_without_the_variable_a_server_uses_the_default_directories(tmp_path, home):
    env = {name: value for name, value in os.environ.items() if name not in (DATA, CONFIG)}
    env.update({GUARD: "", "GLIMTA_SERVER_URL": "http://127.0.0.1:9"})
    server = subprocess.Popen([sys.executable, "-m", "glimta.web.serve", "--mock", "--no-browser", "--port", "0"],
                              cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        made = home / ".local" / "share" / "glimta" / "sites" / "default" / "site.json"
        until = time.monotonic() + 60
        while not made.exists() and server.poll() is None and time.monotonic() < until:
            time.sleep(0.1)
        assert made.exists()
    finally:
        server.send_signal(signal.SIGTERM)
        server.communicate(timeout=30)


def test_a_folder_of_glimta_that_is_a_link_counts_both_ways(tmp_path, home, monkeypatch):
    """The given directory holds a link into the default place, or the default
    place is itself a link to where the given one is."""
    for name in (DATA, CONFIG):
        monkeypatch.setenv(name, str(tmp_path / name))
    inner = dirs.scans_dir()
    default = next(place for place in dirs.default_places(home) if place.name == "scans" and home in place.parents)
    inner.parent.mkdir(parents=True)
    default.mkdir(parents=True)
    assert own_dirs.refusal() is None
    inner.symlink_to(default, target_is_directory=True)
    assert "in a default place" in own_dirs.refusal()
    inner.unlink()
    inner.mkdir()
    default.rmdir()
    default.symlink_to(inner, target_is_directory=True)
    assert "in a default place" in own_dirs.refusal()


def test_the_home_the_system_knows_counts_whatever_home_says(tmp_path, home, monkeypatch):
    real = tmp_path / "real"
    monkeypatch.setattr(own_dirs, "_system_home", lambda: real)
    monkeypatch.setenv(CONFIG, str(tmp_path / "own-config"))
    monkeypatch.setenv(DATA, str(default_place(real, DATA)))
    assert "in a default place" in own_dirs.refusal()


@pytest.mark.parametrize("value", ["", "relative/data"])
def test_a_value_the_program_ignores_was_not_given(value, tmp_path, home, monkeypatch):
    monkeypatch.setenv(CONFIG, str(tmp_path / "own-config"))
    monkeypatch.setenv(DATA, value)
    assert f"({DATA}: not given)" in own_dirs.refusal()


def test_the_line_is_one_line_whatever_a_path_holds(tmp_path, home, monkeypatch):
    monkeypatch.setenv(CONFIG, str(tmp_path / "own-config"))
    monkeypatch.setattr(dirs, "records_root", lambda: Path("a\nb\x1b[1m"))
    monkeypatch.delenv(DATA, raising=False)
    line = own_dirs.refusal()
    assert line.isprintable() and "a?b?[1m" in line


def test_on_windows_the_temporary_directory_is_no_default_place(windows_dirs, home):
    """It is in LocalAppData, where Glimta's own folder is."""
    places = dirs.default_places(home)
    assert windows_dirs.local_app_data / "Glimta" in places and windows_dirs.documents / "Glimta" in places
    assert windows_dirs.local_app_data not in places
    assert not any((windows_dirs.local_app_data / "Temp" / "x").is_relative_to(place) for place in places)


def test_the_command_with_a_fixed_set_of_modules_spells_the_variable_right():
    assert f'"{GUARD}"' in Path(cli_authorize.__file__).read_text(encoding="utf-8")
