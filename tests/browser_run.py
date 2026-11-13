"""Every headless-browser launch of the test suite goes through `launch()`.

A Chromium-family browser leaves a temp folder in $TMPDIR per launch
(msedge_url_fetcher_*, about 2.7 MB each) and never removes it: a full run
left about 800 MB in the system /tmp, and some 7000 launches over a few days
filled it. Here every launch gets its own TMPDIR under pytest's temp
directory (GLIMTA_TEST_TMP, set by conftest.py) and its own profile, and
both are removed when the browser has exited - nothing of a run is left in
the system /tmp.

The profile and a page written for `file://` stay where the launch sites kept
them before, in a plain-named folder in $HOME: a snap-packaged chromium (first
in BROWSERS, if installed) cannot read /tmp, nor dot-files in $HOME.

tests/test_browser_run.py fails when a test file starts a browser any other
way.
"""

from __future__ import annotations

import itertools
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

#: The browser the page tests run in: any Blink one that takes the same
#: headless flags, the first found on PATH: chromium (a snap on Ubuntu, if
#: installed), then Chrome, then Edge - the chromium snap was removed from the
#: development machine on 2026-09-23 and Edge (a .deb) is what is left.
BROWSERS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge")

#: The zone every headless-browser run is given (TZ in its environment, which
#: snap chromium honoured - checked 2026-09-23 - and the .deb Edge used on the
#: test machine honours too). A screen shows absolute times in the browser's
#: local zone, so a test that ran in the machine's own zone would pass
#: on a UTC box - CI, a server - without the conversion ever happening.
#: Stockholm is +02:00 in summer and +01:00 in winter, so a DST case is a
#: date, not a second zone. A test that wants another zone passes
#: env={"TZ": ...}.
BROWSER_TZ = "Europe/Stockholm"

_LAUNCHES = itertools.count(1)


def browser() -> str | None:
    for name in BROWSERS:
        found = shutil.which(name)
        if found:
            return found
    return None


def browser_env(env=None) -> dict:
    return {**os.environ, "TZ": BROWSER_TZ, **(env or {})}


def _test_tmp() -> Path:
    """pytest's temp directory for this run (conftest.py), or - outside
    pytest - the system's, still one folder per launch, removed after it."""
    base = os.environ.get("GLIMTA_TEST_TMP")
    return Path(base) if base else Path(tempfile.gettempdir())


def launch(url: str | None = None, *, page_html: str | None = None, args=(), budget: int = 5000,
           timeout: float = 90, env=None) -> subprocess.CompletedProcess:
    """One headless launch with --dump-dom: `url`, or `page_html` written to
    a file:// page. Skips the test when no browser is installed. Returns the
    finished process (stdout is the DOM, stderr the browser's log)."""
    found = browser()
    if not found:
        pytest.skip("no headless browser found (chromium, chrome or edge)")
    number = next(_LAUNCHES)
    work = Path.home() / f"glimta-browser-{os.getpid()}-{number}"
    tmp = _test_tmp() / f"browser-tmp-{os.getpid()}-{number}"
    # Everything that creates something is inside the try: a failure while
    # the folders are made or the page is written still reaches the removal
    # (a profile folder of 2026-10-03 was found left in $HOME).
    try:
        work.mkdir(parents=True, exist_ok=True)
        tmp.mkdir(parents=True, exist_ok=True)
        if page_html is not None:
            page = work / "page.html"
            page.write_text(page_html, encoding="utf-8")
            url = f"file://{page}"
        return subprocess.run(
            [found, "--headless", "--no-sandbox", "--disable-gpu", *args,
             f"--user-data-dir={work / 'profile'}", f"--virtual-time-budget={budget}", "--dump-dom", url],
            capture_output=True, text=True, timeout=timeout,
            env={**browser_env(env), "TMPDIR": str(tmp)},
        )
    finally:
        _remove(work, tmp)


def _remove(*folders: Path) -> None:
    """Remove a launch's folders. subprocess.run has returned or killed the
    browser by now, but a child of it can still be writing its profile for a
    moment: what is left after the first pass gets one more, a little later."""
    for folder in folders:
        shutil.rmtree(folder, ignore_errors=True)
    if any(folder.exists() for folder in folders):
        time.sleep(0.5)
        for folder in folders:
            shutil.rmtree(folder, ignore_errors=True)
