"""Test browsers keep their temp files inside the test run: one way to
start them (tests/browser_run.py), and nothing of a launch is left in the
system temp directory."""

from __future__ import annotations

import os
import re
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


def _system_tmp_leftovers() -> set[str]:
    # The system's own temp directory - this process's TMPDIR is not changed.
    return {p.name for p in Path(tempfile.gettempdir()).glob("*") if "msedge_url_fetcher" in p.name or p.name.startswith(".com.microsoft.Edge")
            or p.name.startswith(".org.chromium.Chromium") or p.name.startswith(".com.google.Chrome")}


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
