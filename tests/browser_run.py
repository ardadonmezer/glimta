"""Every headless-browser launch of the test suite goes through `launch()`.

A Chromium-family browser leaves a temp folder in $TMPDIR per launch
(msedge_url_fetcher_*, about 2.7 MB each) and never removes it: a full run
left about 800 MB in the system /tmp, and some 7000 launches over a few days
filled it. Here every launch gets its own TMPDIR under pytest's temp
directory (GLIMTA_TEST_TMP, set by conftest.py) and its own profile, and
both are removed when the browser has exited - nothing of a run is left in
the system /tmp. On Windows the browser reads TEMP and TMP instead (a
*.tmp file of about 160 KB stayed in %TEMP% every four to six launches),
so the same folder is given under those names too.

The profile and a page written for `file://` stay where the launch sites kept
them before, in a plain-named folder in $HOME: a snap-packaged chromium (first
in BROWSERS, if installed) cannot read /tmp, nor dot-files in $HOME.

tests/test_browser_run.py fails when a test file starts a browser any other
way.
"""

from __future__ import annotations

import itertools
import os
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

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
#: env={"TZ": ...}. A test never writes down what Stockholm shows: it asks
#: page_clock() for the zone the page reports, so it holds where TZ is not
#: honoured too (TZ_HONOURED).
BROWSER_TZ = "Europe/Stockholm"

#: Whether the browser takes its zone from TZ. Headless Edge on Windows does
#: not: it ignores TZ (and --time-zone-for-testing) and always runs in the
#: machine's own zone. There a test can only check the conversion for the
#: zone the page reports (page_zone); where TZ is honoured, page_zone also
#: checks that the page reports the zone that was asked for.
TZ_HONOURED = os.name != "nt"

#: What a test browser does on its own besides the page: no background
#: network (component, variations, sync, metrics, crash reports, pings,
#: domain reliability) and no first-run work (welcome, default-browser
#: check, default apps, extensions). The page loads nothing from outside,
#: so none of this changes what it renders. Measured with Edge on Windows
#: over the browser modules: without them about one launch in seven waited
#: a further 15 s and the test browsers reached about 110 outside
#: addresses; with them no launch waited and about half as many were
#: reached - Edge's own services, which no switch found turns off.
QUIET = ("--disable-background-networking", "--disable-component-update", "--disable-domain-reliability",
         "--metrics-recording-only", "--no-pings", "--disable-sync", "--disable-breakpad",
         "--no-first-run", "--no-default-browser-check", "--disable-default-apps", "--disable-extensions",
         "--disable-component-extensions-with-background-pages",
         # and no name resolves but the loopback the tests serve from: what is
         # left is the browser's own outside traffic (an unknown name fails at
         # once; an IP literal is mapped too, so 127.0.0.1 is excluded by name)
         "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1")

#: Every launch states the motion preference, as it states the time zone
#: (BROWSER_TZ), rather than leaving it to the machine: on a Windows runner
#: with client-area animations off the browser reports reduce by itself,
#: and no preference with this setting. The page plays no animation under
#: prefers-reduced-motion: reduce, so a test that watches an animation
#: needs motion allowed and one that checks the stillness needs reduce. A
#: test asks for reduced motion with
#: --force-prefers-reduced-motion in its args; that launch states reduce,
#: every other one no preference, in Blink's own setting
#: (--blink-settings=prefersReducedMotion).
REDUCE = "--force-prefers-reduced-motion"

#: How a page says which encoding it is in. Without it the browser guesses
#: from the text, and the guess can change with any sentence or style rule
#: the page carries: Edge on Windows read two UTF-8 test pages as cp1252.
_CHARSET = re.compile(r"<meta\s+charset=[\"']?utf-8\b", re.I)


def _motion(args) -> str:
    return f"--blink-settings=prefersReducedMotion={'true' if REDUCE in args else 'false'}"


_LAUNCHES = itertools.count(1)
_ZONES: dict[str, str] = {}


def browser() -> str | None:
    for name in BROWSERS:
        found = shutil.which(name)
        if found:
            return found
    if os.name == "nt":
        # Edge is not on PATH on Windows. Its stable channel installs to
        # <Program Files>\Microsoft\Edge\Application; Beta, Dev and Canary
        # use "Edge Beta", "Edge Dev" and "Edge SxS", so this never picks one.
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            if base:
                edge = Path(base, "Microsoft", "Edge", "Application", "msedge.exe")
                if edge.is_file():
                    return str(edge)
    return None


def browser_env(env=None) -> dict:
    return {**os.environ, "TZ": BROWSER_TZ, **(env or {})}


def page_zone(env=None) -> str:
    """The IANA zone a page sees in a browser started with `env` (as
    launch() takes it), read from a page once per zone asked for. A test
    that shows a time in the browser's zone computes what it expects with
    ZoneInfo(page_zone()). Where TZ is honoured the page must report the
    zone that was asked for - otherwise the conversion would go untested on
    a machine that happens to run in it."""
    asked = browser_env(env)["TZ"]
    if asked not in _ZONES:
        run = launch(page_html="<!doctype html><body><pre id=z></pre><script>document.getElementById('z')"
                     ".textContent = Intl.DateTimeFormat().resolvedOptions().timeZone;</script>",
                     budget=500, timeout=60, env=env)
        found = re.search(r'<pre id="z">([^<]+)</pre>', run.stdout)
        assert found, run.stdout[-500:]
        _ZONES[asked] = found.group(1)
    if TZ_HONOURED:
        assert _ZONES[asked] == asked, f"the page runs in {_ZONES[asked]}, not in the {asked} it was given"
    return _ZONES[asked]


def page_clock(when, env=None) -> datetime:
    """`when` - an aware datetime or a zoned ISO string - on the wall clock
    of the zone the page reports (page_zone): what localTime() shows."""
    if isinstance(when, str):
        when = datetime.fromisoformat(when)
    return when.astimezone(ZoneInfo(page_zone(env)))


def _test_tmp() -> Path:
    """pytest's temp directory for this run (conftest.py), or - outside
    pytest - the system's, still one folder per launch, removed after it."""
    base = os.environ.get("GLIMTA_TEST_TMP")
    return Path(base) if base else Path(tempfile.gettempdir())


def launch(url: str | None = None, *, page_html: str | None = None, args=(), budget: int | None = 5000,
           timeout: float = 90, env=None) -> subprocess.CompletedProcess:
    """One headless launch with --dump-dom: `url`, or `page_html` written to
    a file:// page. Such a page has no server to name its encoding, so one
    with a character outside ASCII must say it itself, in its first 1024
    bytes, where a browser looks for it. `budget` is virtual time, which
    stands still while a request is open; None is the real clock, and the DOM
    is then the one at the page's load event. Skips the test when no browser is
    installed. Returns the finished process (stdout is the DOM, stderr the
    browser's log)."""
    if page_html is not None and not page_html.isascii():
        head = page_html.encode("utf-8")[:1024].decode("utf-8", "ignore")
        assert _CHARSET.search(head), "a test page with text outside ASCII must declare <meta charset=utf-8>"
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
        done = subprocess.run(
            [found, "--headless", "--no-sandbox", "--disable-gpu", *QUIET, *args, _motion(args),
             f"--user-data-dir={work / 'profile'}",
             *(() if budget is None else (f"--virtual-time-budget={budget}",)), "--dump-dom", url],
            capture_output=True, timeout=timeout,
            env={**browser_env(env), "TMPDIR": str(tmp), "TEMP": str(tmp), "TMP": str(tmp)},
        )
        # The DOM is UTF-8 on every platform; text=True would read it in the
        # locale's encoding (cp1252 on Windows: a middle dot became two
        # characters). A DOM that is not UTF-8 is an error, not something to
        # paper over; the log on stderr is only searched, so it is read
        # with replacement. Line ends as text=True gave them: Edge on
        # Windows writes the dump with \r\n.
        return subprocess.CompletedProcess(done.args, done.returncode, _text(done.stdout.decode("utf-8")),
                                           _text(done.stderr.decode("utf-8", "replace")))
    finally:
        _remove(work, tmp)


def _text(decoded: str) -> str:
    """Universal newlines, as text=True reads a pipe."""
    return decoded.replace("\r\n", "\n").replace("\r", "\n")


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
