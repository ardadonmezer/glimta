"""Test browsers keep their temp files inside the test run: one way to
start them (tests/browser_run.py), and nothing of a launch is left in the
system temp directory."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

import pytest

import browser_run
from browser_run import browser, launch

TESTS = Path(__file__).resolve().parent
_LAUNCH_FLAG = re.compile(r"""["'](--headless|--dump-dom)["']""")


def test_every_browser_launch_goes_through_the_helper():
    offenders = []
    # rglob: tests in subdirectories are covered too.
    for path in sorted(TESTS.rglob("*.py")):
        if path.relative_to(TESTS) in (Path("browser_run.py"), Path(Path(__file__).name)):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if _LAUNCH_FLAG.search(line):
                offenders.append(f"{path.relative_to(TESTS)}:{number}")
    assert offenders == [], "start the browser with browser_run.launch(): " + ", ".join(offenders)


#: What Edge on Windows leaves in the temp directory it is given (TEMP and
#: TMP): files named by a GUID, "1a2b3c4d-....tmp", about 160 KB each.
_GUID_TMP = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp", re.IGNORECASE)


def _system_tmp_leftovers() -> set[str]:
    # The system's own temp directory - this process's TMPDIR, TEMP and TMP
    # are not changed, so it is also the one a browser would be given by
    # the environment.
    return {p.name for p in Path(tempfile.gettempdir()).glob("*") if "msedge_url_fetcher" in p.name or p.name.startswith(".com.microsoft.Edge")
            or p.name.startswith(".org.chromium.Chromium") or p.name.startswith(".com.google.Chrome")
            or _GUID_TMP.fullmatch(p.name)}


def test_a_launch_leaves_nothing_in_the_system_temp_directory():
    if not browser():
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    before = _system_tmp_leftovers()
    run = launch(page_html="<!doctype html><body><p id=x>ok</p></body>", budget=500, timeout=60)
    assert 'id="x"' in run.stdout
    assert _system_tmp_leftovers() - before == set()
    own = Path(os.environ["GLIMTA_TEST_TMP"])
    assert not [p for p in own.glob("browser-tmp-*")]  # its own TMPDIR is removed too
    assert not list(Path.home().glob(f"glimta-browser-{os.getpid()}-*"))  # and its profile


def test_a_failure_while_the_page_is_written_leaves_no_folder(monkeypatch):
    """The profile folder is made before the page is written; a failure at
    that point used to skip the removal."""
    def full_disk(self, *args, **kwargs):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patched:
        patched.setattr(browser_run, "browser", lambda: "/bin/true")  # never started: the write fails first
        patched.setattr(Path, "write_text", full_disk)
        with pytest.raises(OSError):
            launch(page_html="<!doctype html><body></body>", budget=500, timeout=60)
    assert not list(Path.home().glob(f"glimta-browser-{os.getpid()}-*"))
    assert not list(Path(os.environ["GLIMTA_TEST_TMP"]).glob("browser-tmp-*"))


def test_a_folder_that_survives_the_first_removal_is_removed_by_the_second(monkeypatch, tmp_path):
    folder = tmp_path / "profile-left"
    folder.mkdir()
    real, calls = browser_run.shutil.rmtree, []

    def flaky(path, ignore_errors=False):
        calls.append(path)
        if len(calls) > 1:  # the first pass removes nothing, as if a child still wrote there
            real(path, ignore_errors=ignore_errors)

    monkeypatch.setattr(browser_run.shutil, "rmtree", flaky)
    monkeypatch.setattr(browser_run.time, "sleep", lambda s: None)
    browser_run._remove(folder)
    assert not folder.exists() and len(calls) == 2


def test_a_page_with_text_outside_ascii_must_say_its_encoding(monkeypatch):
    """A file:// page has no server to name its encoding, and a browser that
    has to guess may read UTF-8 as cp1252. ASCII reads the same either way."""
    built = []

    def run(command, *args, **kwargs):  # never started: what is checked is whether it would be
        built.append(command)
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(browser_run, "browser", lambda: "/bin/true")
    monkeypatch.setattr(browser_run.subprocess, "run", run)
    said = "<!doctype html><meta charset=utf-8><body>0\u201311</body>"
    for page in ("<!doctype html><body>0\u201311</body>", "<!doctype html><!--" + "x" * 1024 + "-->" + said):
        with pytest.raises(AssertionError, match="charset"):
            launch(page_html=page, budget=500, timeout=60)
    assert built == []
    launch(page_html=said, budget=500, timeout=60)
    launch(page_html="<!doctype html><body>0-11</body>", budget=500, timeout=60)
    assert len(built) == 2


def test_every_launch_states_the_motion_preference(monkeypatch):
    """The page plays no animation under prefers-reduced-motion: reduce, so
    the motion preference is not left to the machine: on a Windows runner
    with client-area animations off the browser reports reduce by itself,
    and no preference with this setting. Every launch states it once, as
    Blink's own setting: no preference, unless the test's args ask for
    reduced motion with --force-prefers-reduced-motion."""
    built = []

    def run(command, *args, **kwargs):  # never started: the command line is what is checked
        built.append(command)
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(browser_run, "browser", lambda: "/bin/true")
    monkeypatch.setattr(browser_run.subprocess, "run", run)
    for args, stated in (((), "false"), (("--window-size=800,600",), "false"),
                         (("--force-prefers-reduced-motion",), "true")):
        launch(page_html="<!doctype html><body></body>", args=args, budget=500, timeout=60)
        settings = [a for a in built[-1] if "prefersReducedMotion" in a]
        assert settings == [f"--blink-settings=prefersReducedMotion={stated}"], (args, built[-1])
