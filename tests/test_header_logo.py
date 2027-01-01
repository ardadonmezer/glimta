"""The header wordmark as an inline <svg> with its own animation layers.

The page's copy of packaging/icons/svg/wordmark-on-dark.svg differs from
the package file in exactly one way: the "i" is two elements, a body that
turns (#logo-arm) and a dot it turns around, where the package file has one
path with two subpaths. Everything else - the five other letter shapes, the
viewBox - is byte for byte the package file's. Behind the letters sit two
range rings and a fading trail, all with begin="indefinite": nothing moves
until the script asks.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from glimta import i18n

PACKAGE = Path(i18n.__file__).resolve().parent
ROOT = PACKAGE.parent
INDEX_HTML = PACKAGE / "web" / "static" / "index.html"
WORDMARK_SVG = ROOT / "packaging" / "icons" / "svg" / "wordmark-on-dark.svg"

#: The rotation centre every spin and both rings share: the dot's centre.
PIVOT = "1919.488 1704.316"

#: What the package file writes between the body's closing Z and the dot's
#: curves - a relative move from the body's first point to the dot's.
I_JOIN = "m53.1,-174.239"
DOT_START = "M1919.488,1727.114"

_SHAPE = re.compile(r"<(?:path|rect)\b[^>]*/>")


def _heading() -> str:
    html = INDEX_HTML.read_text(encoding="utf-8")
    return html[html.index("<h1>") : html.index("</h1>")]


def _d(element: str) -> str:
    return re.search(r'\sd="([^"]+)"', element).group(1)


def _attr(element: str, name: str) -> str | None:
    found = re.search(rf'\s{name}="([^"]*)"', element)
    return found.group(1) if found else None


# --- the package file, split once -----------------------------------------


def test_the_five_unsplit_letters_are_byte_for_byte_the_package_files():
    """G, l, m, t, a: the same element text, in the same order, as in
    packaging/icons/svg/wordmark-on-dark.svg. The "i" (the one teal shape)
    is taken out of both lists first - it is checked by the join test."""
    package = [s for s in _SHAPE.findall(WORDMARK_SVG.read_text(encoding="utf-8")) if "#30d5c8" not in s]
    # the letters carry the package file's style="fill:..."; the trail's
    # paths carry only a fill-opacity and are not letters
    page = [s for s in _SHAPE.findall(_heading()) if "#30d5c8" not in s and 'style="fill:' in s]
    assert len(package) == 5
    assert page == package


def test_the_split_i_joins_back_into_the_package_files_path():
    """Body + the package file's relative move + the dot's curves (its own
    opening M dropped) is the package file's "i" path, character for
    character; the fill is the same on all three."""
    package_i = [s for s in _SHAPE.findall(WORDMARK_SVG.read_text(encoding="utf-8")) if "#30d5c8" in s]
    assert len(package_i) == 1
    page_i = [s for s in _SHAPE.findall(_heading()) if "#30d5c8" in s]
    assert len(page_i) == 2, "the i is a body and a dot, nothing else teal"
    body, dot = page_i
    assert _d(body).endswith("Z")
    assert _d(dot).startswith(DOT_START)
    joined = _d(body) + I_JOIN + _d(dot)[len(DOT_START):]
    assert joined == _d(package_i[0])
    assert _attr(body, "style") == _attr(dot, "style") == _attr(package_i[0], "style")


def test_the_package_wordmark_itself_is_untouched():
    """The split lives in the page only: the package file still draws the i
    as one path with the join inside it, and knows nothing of the layers."""
    svg = WORDMARK_SVG.read_text(encoding="utf-8")
    assert I_JOIN in svg
    assert "logo-" not in svg and "animate" not in svg


# --- the layers and their order --------------------------------------------


def test_the_layers_sit_behind_the_letters_and_the_arm_and_dot_on_top():
    """Drawing order is stacking order in SVG: range rings and trail first
    (behind), then the five letters, then the turning body, then the dot."""
    h = _heading()
    first_letter = h.index('<path d="M1708.835')  # the G, the first letter shape
    body = h.index('<g id="logo-arm">')
    dot = h.index(f'<path d="{DOT_START}')
    assert h.index('<g id="logo-range"') < h.index('<g id="logo-trail"') < first_letter < body < dot
    assert dot == h.rindex("<path "), "the dot is the last shape"
    # the body is inside the arm group, with the arm's spin
    arm = h[body : h.index("</g>", body)]
    assert 'd="M1866.388,1901.353l25.444,-150l39.595,0l-25.439,150l-39.6,0Z"' in arm
    assert 'id="logo-arm-spin"' in arm


def test_every_animation_waits_to_be_begun_and_turns_about_the_dot():
    h = _heading()
    animations = re.findall(r"<animate(?:Transform)?\b[^>]*>", h)
    assert sorted(_attr(a, "id") for a in animations) == [
        "logo-arm-spin", "logo-range-fade", "logo-trail-fade", "logo-trail-spin",
    ]
    assert all(_attr(a, "begin") == "indefinite" for a in animations)
    spins = [a for a in animations if a.startswith("<animateTransform")]
    assert len(spins) == 2
    for spin in spins:
        assert _attr(spin, "type") == "rotate"
        assert _attr(spin, "from") == f"0 {PIVOT}" and _attr(spin, "to") == f"360 {PIVOT}"
    for circle in re.findall(r"<circle\b[^>]*>", h):
        assert _attr(circle, "cx") + " " + _attr(circle, "cy") == PIVOT
    assert all(d.startswith("M1919.488,1704.316L") for d in map(_d, re.findall(r"<path d=\"M1919.488,1704.316L[^>]*>", h)))


def test_the_svg_lets_the_layers_reach_outside_its_box_without_growing_it():
    """overflow="visible" is what lets a 210-unit ring show past the 77x30
    box; the box, viewBox and accessible name are exactly what they were."""
    h = _heading()
    svg = h[h.index("<svg") : h.index(">", h.index("<svg")) + 1]
    assert 'overflow="visible"' in svg
    assert 'viewBox="1626 1666 794 308"' in svg
    assert 'width="77.338"' in svg and 'height="30"' in svg
    assert 'role="img"' in svg and 'aria-label="Glimta"' in svg


# --- the first page served, once per process -----------------------------

import json
import threading

import starlette.testclient

from glimta.core import intro
from glimta.core.scanner.mock import MockScanner
from glimta.version import version
from glimta.web.app import FirstPage, create_app, render_page

#: The two shapes a first page's payload takes (core.intro.first_page):
#: the header's turn alone, or the full opening alone - never both.
TURN = {"header_intro": True, "splash": False}
SPLASH = {"header_intro": False, "splash": True}
NOTHING = {"header_intro": False, "splash": False}

_BOOT_RE = re.compile(r"window\.__GLIMTA_BOOT__ = (.*);</script>")
_I18N_RE = re.compile(r"window\.__GLIMTA_I18N__ = (.*);</script>")


def _client():
    # 127.0.0.1, not "testserver": the Host check would answer the page
    # request with a JSON refusal (glimta/web/host_check.py).
    return starlette.testclient.TestClient(create_app(MockScanner()), base_url="http://127.0.0.1")


def _boot(html: str) -> dict:
    return json.loads(_BOOT_RE.search(html).group(1))


def _seen():
    """This version's opening already seen, in the test's own config home -
    so the first page is the header's turn."""
    assert intro.mark_seen(version())


def test_render_page_writes_the_boot_flag_in_its_own_script_block():
    page = render_page("<x><!--i18n-->\n<!--boot--></x>", header_intro=True)
    assert _boot(page) == TURN
    assert json.loads(_I18N_RE.search(page).group(1))["lang"] == "en"
    # the two blocks are two lines: the i18n regex's greedy `.*` must not
    # swallow the boot block (tests/test_i18n.py reads it that way)
    assert page.count("<script>") == 2 and page.count("</script>\n<script>") == 1
    assert _boot(render_page("<!--boot-->")) == NOTHING
    assert _boot(render_page("<!--boot-->", splash=True)) == SPLASH


def test_the_first_page_served_gets_header_intro_and_no_later_page_does():
    _seen()
    with _client() as client:
        assert _boot(client.get("/").text) == TURN
        assert _boot(client.get("/history").text) == NOTHING
        assert _boot(client.get("/").text) == NOTHING
    # a new process (here: a new app) is a new launch
    with _client() as client:
        assert _boot(client.get("/snapshots").text) == TURN
        for path in ("/", "/walktests", "/hedy", "/license"):
            assert _boot(client.get(path).text) == NOTHING, path


def test_the_favicon_and_the_api_do_not_use_the_first_page_up():
    _seen()
    with _client() as client:
        assert client.get("/favicon.ico").status_code == 200
        assert client.get("/api/interfaces").status_code == 200
        assert client.get("/api/autoscan").status_code == 200
        assert client.get("/openapi.json").status_code == 200  # serve.running_glimta's probe
        assert _boot(client.get("/hedy").text) == TURN
        assert _boot(client.get("/").text) == NOTHING


def test_two_first_pages_at_once_are_not_both_first():
    flag = FirstPage()
    answers = []
    barrier = threading.Barrier(24)

    def ask():
        barrier.wait()
        answers.append(flag.take())

    threads = [threading.Thread(target=ask) for _ in range(24)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert answers.count(True) == 1 and len(answers) == 24


# --- the opening, once per installed version (core.intro) -----------------
#
# XDG_CONFIG_HOME is the test's own (conftest), so intro.json lands beside a
# licence state that does not exist, under tmp_path.


def _intro_file() -> dict | None:
    path = intro.intro_path()
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def test_intro_json_sits_beside_the_licence_state():
    from glimta.core.license_state import state_path
    assert intro.intro_path() == state_path().with_name("intro.json")
    assert intro.intro_path().parent == state_path().parent


def test_a_never_seen_version_plays_the_opening_once_and_is_written_down():
    assert _intro_file() is None
    with _client() as client:
        assert _boot(client.get("/").text) == SPLASH
        assert _intro_file() == {"seen_version": version()}
        assert _boot(client.get("/history").text) == NOTHING  # the same process: neither
    # the next launch has seen it: the header turns, nothing is rewritten
    before = intro.intro_path().stat().st_mtime_ns
    with _client() as client:
        assert _boot(client.get("/").text) == TURN
    assert intro.intro_path().stat().st_mtime_ns == before


def test_another_versions_file_means_the_opening_again_and_the_file_updated():
    intro.intro_path().parent.mkdir(parents=True)
    intro.intro_path().write_text('{"seen_version": "0.0.9"}\n', encoding="utf-8")
    with _client() as client:
        assert _boot(client.get("/walktests").text) == SPLASH
    assert _intro_file() == {"seen_version": version()}


def test_a_damaged_file_plays_the_opening_and_the_page_is_still_200():
    intro.intro_path().parent.mkdir(parents=True)
    intro.intro_path().write_text("{not json", encoding="utf-8")
    assert intro.seen_version() is None
    with _client() as client:
        response = client.get("/")
    assert response.status_code == 200
    assert _boot(response.text) == SPLASH
    assert _intro_file() == {"seen_version": version()}
    # a file of the right shape with the wrong type reads as unseen too
    intro.intro_path().write_text('{"seen_version": 1}', encoding="utf-8")
    assert intro.seen_version() is None


def test_an_unknown_version_turns_the_header_and_writes_nothing(monkeypatch):
    """A source tree that was never installed: nothing to remember the
    opening against, so it is not remembered - and not played either, since
    it would then play on every launch."""
    import glimta.web.app as web_app
    monkeypatch.setattr(web_app, "version", lambda: "unknown")
    with _client() as client:
        assert _boot(client.get("/").text) == TURN
        assert _boot(client.get("/").text) == NOTHING
    assert _intro_file() is None


def test_a_write_failure_is_logged_and_the_opening_still_plays(monkeypatch, caplog):
    def refuse(path, text):
        raise OSError(30, "Read-only file system")
    monkeypatch.setattr(intro, "atomic_write_text", refuse)
    with caplog.at_level("WARNING", logger="glimta.core.intro"):
        with _client() as client:
            response = client.get("/")
    assert response.status_code == 200
    assert _boot(response.text) == SPLASH
    assert _intro_file() is None
    # The kind of failure, not its text: that can name a path.
    (line,) = [record.getMessage() for record in caplog.records if record.name == "glimta.core.intro"]
    assert line.endswith(": OSError (EROFS)") and "Read-only" not in line


def test_reading_never_raises_and_writing_returns_whether_it_worked(tmp_path):
    missing = tmp_path / "nowhere" / "intro.json"
    assert intro.seen_version(missing) is None
    assert intro.mark_seen("1.2.3", missing) is True  # the directory is made
    assert intro.seen_version(missing) == "1.2.3"
    # a directory where the file should be: unreadable, unwritable, no raise
    as_dir = tmp_path / "dir.json"
    as_dir.mkdir()
    assert intro.seen_version(as_dir) is None
    assert intro.mark_seen("1.2.3", as_dir) is False


def test_the_page_treats_a_missing_boot_payload_as_nothing_special():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "window.__GLIMTA_BOOT__ || {}" in src
    assert src.count("<!--boot-->") == 1
    assert src.index("<!--i18n-->") < src.index("<!--boot-->") < src.index("<script>")


# --- what the page actually begins, counted in a browser -------------------
#
# Virtual time (the harness's --virtual-time-budget) does not advance SMIL
# sampling in Edge, so the animations' progress cannot be read
# here. What can: whether beginElement() was called, on which element, how
# many times - SVGAnimationElement.prototype.beginElement is wrapped to
# count by id before the page's functions run.

from test_web_api import _NEEDS_MOTION, _REDUCED, _eval_index_js  # noqa: E402

_LOGO_FUNCS = ("_playLogo", "playLogoSpin", "playLogoBeam", "playLogoOnOpen", "noteLiveScanShown",
               "load", "selectedInterface", "scanPickNeeded", "showPickNeededState")


def _module_line(src: str, name: str) -> str:
    """A module-level `const NAME = ...;` / `let NAME = ...;` line, from the
    page itself - so the test runs the page's values, not a copy."""
    return re.search(rf"^(?:const|let) {re.escape(name)} = .*;(?:\s*//.*)?$", src, re.M).group(0)


def _logo_prelude(header_intro: bool) -> str:
    src = INDEX_HTML.read_text(encoding="utf-8")
    heading = "<h1>" + _heading()[len("<h1>"):] + "</h1>"
    lines = [_module_line(src, n) for n in ("LOGO_SPIN", "LOGO_BEAM", "LOGO_SPIN_DELAY_MS", "liveScansShown")]
    return (
        f"document.body.insertAdjacentHTML('beforeend', {json.dumps(heading)} +"
        " '<span id=\"meta\"></span><button id=\"rescan\"></button><div id=\"error\" hidden></div>');\n"
        "const el = (id) => document.getElementById(id);\n"
        "function t(key) { return key; }\n"
        f"window.__GLIMTA_BOOT__ = {json.dumps({'header_intro': header_intro})};\n"
        + _module_line(src, "BOOT") + "\n"
        + "\n".join(lines) + "\n"
        # the counter: every beginElement() the page issues, by element id
        "const calls = {};\n"
        "const _begin = SVGAnimationElement.prototype.beginElement;\n"
        "SVGAnimationElement.prototype.beginElement = function () {"
        " calls[this.id] = (calls[this.id] || 0) + 1; return _begin.call(this); };\n"
        "const snap = () => JSON.parse(JSON.stringify(calls));\n"
        "const wait = (ms) => new Promise((r) => setTimeout(r, ms));\n"
        # load()'s surroundings, stubbed as the boot-gate tests stub them
        "const SLOW_SCAN_S = 15;\n"
        "const CARD_LIST_WAIT_MS = 500;\n"
        "let DATA = null; let scanDiagnostic = null; let scanExitCode = null; let scanInFlight = false; let scanBlock = null;\n"
        "let chosenInterface = null; let scanInterface = null; let INTERFACES = [{ name: 'wlp2s0' }];\n"
        "let pendingAutoscanScan = false;\n"
        "function renderScanControls() {} function renderScanDiagnostic() {} function renderScanExitCode() {}\n"
        "function hideError() {} function showError() {} function showNotice() {} function render() {}\n"
        "async function loadInterfaces() {}\n"
        "const OK = { ok: true, status: 200, json: async () => ({ interface: 'wlp2s0', networks: [] }) };\n"
        "const FAILED = { ok: false, status: 503, json: async () => ({ error: 'scan failed', detail: 'iw', exit_code: 3 }) };\n"
        "const PENDING = { ok: false, status: 202, json: async () => ({ error: 'auto-scan running' }) };\n"
        "let nextResponse = OK;\n"
        "window.fetch = async () => nextResponse;\n"
    )


_SPIN_ONCE = {"logo-arm-spin": 1, "logo-trail-spin": 1, "logo-trail-fade": 1, "logo-range-fade": 1}


def test_the_first_page_spins_once_then_beams_at_each_new_result_but_the_first():
    """One launch, header_intro true: the open spins every element of the
    spin set once (a); the first successful load adds nothing, the second
    adds the beam set once and leaves the arm alone (b); a failed load and
    a 202 add nothing (c)."""
    scenario = (
        "(async () => {"
        "  const reduced = " + _REDUCED + ";"
        "  playLogoOnOpen(); const beforeTimer = snap(); await wait(400); const opened = snap();"
        "  nextResponse = OK; await load({ onOpen: true }); const first = snap();"
        "  nextResponse = OK; await load({ onOpen: true }); const second = snap();"
        "  nextResponse = FAILED; await load(); const failed = snap();"
        "  nextResponse = PENDING; await load(); const pending = snap();"
        "  nextResponse = OK; await load(); const third = snap();"
        "  document.getElementById('o').textContent = JSON.stringify([reduced, beforeTimer, opened, first, second, failed, pending, third, liveScansShown]);"
        "})()"
    )
    reduced, before, opened, first, second, failed, pending, third, shown = _eval_index_js(
        _LOGO_FUNCS, [scenario], prelude=_logo_prelude(True))
    assert reduced is False, _NEEDS_MOTION
    assert before == {}  # a moment later, not in the same tick
    assert opened == _SPIN_ONCE
    assert first == _SPIN_ONCE  # the first result is the page opening
    assert second == {"logo-arm-spin": 1, "logo-trail-spin": 2, "logo-trail-fade": 2, "logo-range-fade": 2}
    assert failed == second and pending == second
    assert third == {"logo-arm-spin": 1, "logo-trail-spin": 3, "logo-trail-fade": 3, "logo-range-fade": 3}
    assert shown == 3


def test_a_later_page_begins_nothing_at_open():
    scenario = (
        "(async () => {"
        "  playLogoOnOpen(); await wait(400);"
        "  document.getElementById('o').textContent = JSON.stringify([snap()]);"
        "})()"
    )
    (opened,) = _eval_index_js(_LOGO_FUNCS, [scenario], prelude=_logo_prelude(False))
    assert opened == {}


def test_reduced_motion_begins_nothing_at_all():
    """--force-prefers-reduced-motion: the open and two results, zero calls."""
    scenario = (
        "(async () => {"
        "  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;"
        "  playLogoOnOpen(); await wait(400);"
        "  nextResponse = OK; await load({ onOpen: true }); await load(); await load();"
        "  document.getElementById('o').textContent = JSON.stringify([reduced, snap(), liveScansShown]);"
        "})()"
    )
    reduced, calls, shown = _eval_index_js(_LOGO_FUNCS, [scenario], prelude=_logo_prelude(True),
                                           args=["--force-prefers-reduced-motion"])
    assert reduced is True
    assert calls == {}
    assert shown == 3  # the results were counted; only the motion was withheld


def test_the_live_success_branch_alone_notes_a_shown_result():
    """Read, not run: the note sits right after render() in load()'s success
    branch, and nowhere in the failure or 202 branches."""
    from test_web_api import _function_body
    body = _function_body(INDEX_HTML.read_text(encoding="utf-8"), "load")
    assert body.count("noteLiveScanShown()") == 1
    assert body.index("render();") < body.index("noteLiveScanShown()") < body.index("} catch (err)")
    assert body.index("response.status === 202") < body.index("noteLiveScanShown()")
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "\nplayLogoOnOpen();" in src  # every page, outside the mode branches
    assert src.index("refreshAuthorizeStatus();  //") < src.index("\nplayLogoOnOpen();")


# --- the opening, in a browser ----------------------------------------------
#
# The lifted-function harness again (the real page's readiness probe in
# _render_page_dom GETs "/" and so uses the first page up before the browser
# arrives). Under the harness's virtual time requestAnimationFrame hardly
# advances (measured 2026-10-06: 2 frames in 9.5 virtual seconds), so the
# frames' arithmetic is not read here; what is: the cover is built as
# specified, goes on Escape, click, reduced motion, an error in a frame and
# the 12 s safety timer, and leaves no duplicate id behind.

from test_web_api import _launch, _whole_function  # noqa: E402

_SPLASH_FUNCS = ("playSplash", "playLogoOnOpen", "_playLogo", "playLogoSpin", "playLogoBeam", "t", "fmt")


def _eval_splash(scenario: str, *, splash: bool = True, budget: int = 3000, args=()) -> list:
    """_eval_index_js with a budget of our own (the safety timer is 12 s)."""
    src = INDEX_HTML.read_text(encoding="utf-8")
    en = json.loads((PACKAGE / "locales" / "en.json").read_text(encoding="utf-8"))
    heading = "<h1>" + _heading()[len("<h1>"):] + "</h1>"
    consts = [_module_line(src, n) for n in (
        "SVG", "LOGO_SPIN", "LOGO_BEAM", "LOGO_SPIN_DELAY_MS", "SPLASH_T", "SPLASH_CX", "SPLASH_CY", "SPLASH_R",
        "SPLASH_THETA0", "SPLASH_VIEWBOX", "SPLASH_ICONS", "SPLASH_SAFETY_MS", "SPLASH_OUT_MS")]
    prelude = (
        f"document.body.insertAdjacentHTML('beforeend', '<header>' + {json.dumps(heading)} + '</header>');\n"
        "const el = (id) => document.getElementById(id);\n"
        f"const LOCALE = {{ lang: 'en' }}; const MESSAGES = {json.dumps({'web.walktest_v_dbm': en['web.walktest_v_dbm']})};\n"
        f"window.__GLIMTA_BOOT__ = {json.dumps({'header_intro': False, 'splash': splash})};\n"
        + _module_line(src, "BOOT") + "\n" + "\n".join(consts) + "\n"
        "const calls = {};\n"
        "const _begin = SVGAnimationElement.prototype.beginElement;\n"
        "SVGAnimationElement.prototype.beginElement = function () {"
        " calls[this.id] = (calls[this.id] || 0) + 1; return _begin.call(this); };\n"
        "const wait = (ms) => new Promise((r) => setTimeout(r, ms));\n"
        "const cover = () => document.querySelector('.splash');\n"
        # Waits for the cover to be gone, 50 ms at a time, for at most `ms`
        # (virtual) milliseconds; returns what cover() says at the end.
        "const gone = async (ms) => { for (let t = 0; t < ms && cover(); t += 50) await wait(50); return cover(); };\n"
    )
    js = prelude + "".join(_whole_function(src, name) + "\n" for name in _SPLASH_FUNCS)
    js += ("(async () => { try {" + scenario + "} catch (e) { document.getElementById('o').textContent = 'ERR ' + e; } })();")
    out = _launch(page_html=f"<!doctype html><meta charset=utf-8><body><pre id=o></pre><script>{js}</script>",
                  args=args, budget=budget, timeout=90).stdout
    found = re.search(r'<pre id="o">(.*?)</pre>', out, re.S)
    assert found, out[:500]
    import html as _html
    text = _html.unescape(found.group(1))
    assert not text.startswith("ERR"), text
    return json.loads(text)


#: Put first in a splash scenario that needs motion: under reduce it
#: writes [true] and stops there (the rest would only throw on the cover
#: that reduce never builds); otherwise the scenario's list begins with
#: `reduced`, false.
_MOTION_FIRST = ("const reduced = " + _REDUCED + ";"
                 "if (reduced) { document.getElementById('o').textContent = JSON.stringify([reduced]); return; }")


# Two scenarios below need an animation frame to have run. The frames come on
# the browser's own real-time clock, while --virtual-time-budget runs the
# page's timers as fast as it can: a launch almost always gets its first
# frame within the first 30 virtual ms, or none in the whole run. Measured
# with headless Edge on Windows: no frame at all in 9 and 15 of
# 100 launches of the two pages (the two tests failed in 6 and 7 of 60 runs
# of this module), an hour later in 0 of 100. The budget is not what is
# short: every launch finished its scenario before the dump, and twice or
# five times the budget left 13 and 9, 10 and 13 of 100 without a frame. A
# launch without a frame did not run the scenario - its cover was never
# driven by the loop - so it is launched again; a launch with a frame is
# judged at once.
_FRAME_LAUNCHES = 8

#: Put first in such a scenario: counts the frame callbacks the page gets.
_COUNT_FRAMES = ("let frames = 0; const _raf = window.requestAnimationFrame;"
                 "window.requestAnimationFrame = (cb) => _raf((ts) => { frames += 1; cb(ts); });")


def _launches_until_a_frame(scenario: str, *, budget: int, node):
    """_eval_splash of _COUNT_FRAMES + `scenario`, whose JSON list ends with
    `frames`: yields (the rest of the list, frames) for each launch and stops
    after the first launch in which a frame ran. Fails when none of
    _FRAME_LAUNCHES launches got a frame: then the scenario never ran, and
    that is not a pass.

    The relaunch is not silent. Before the last launch is judged, the test
    (`node`) is told how many launches were made and how many of them had
    no frame (_say_launches), so a rising frameless rate shows instead of
    being absorbed by the relaunch."""
    frameless = 0
    for launch in range(1, _FRAME_LAUNCHES + 1):
        *result, frames = _eval_splash(_COUNT_FRAMES + scenario, budget=budget)
        if frames < 1:
            frameless += 1
        if frames >= 1 or launch == _FRAME_LAUNCHES:
            _say_launches(node, launch, frameless)
        yield result, frames
        if frames >= 1:
            return
    pytest.fail(f"no animation frame in {_FRAME_LAUNCHES} launches: the scenario never ran")


def _say_launches(node, launches: int, frameless: int) -> None:
    """The test's properties "launches" and "frameless_launches" (written
    into a junit file), and, only when a launch had no frame, one line in
    the test's output (shown by pytest -rA):
    "header-logo: frameless launches <k> of <n>".

    Appended to node.user_properties directly, as the record_property
    fixture does: the fixture also warns whenever a junit file is written
    with the default junit_family, and that would change the run's
    warning count."""
    node.user_properties.append(("launches", launches))
    node.user_properties.append(("frameless_launches", frameless))
    if frameless:
        print(f"header-logo: frameless launches {frameless} of {launches}")


def test_the_opening_is_built_from_the_header_as_specified():
    """a) the cover exists with the brand as its accessible name, is built
    from a clone that carries no id at all (the header keeps every one of
    its own), shows five marks labelled the walk-test's way, and the
    header itself is untouched."""
    scenario = (
        _MOTION_FIRST + "playSplash(); await wait(50);"
        "const c = cover(); const svg = c.querySelector('svg');"
        "document.getElementById('o').textContent = JSON.stringify([reduced,"
        "  c.getAttribute('role'), c.getAttribute('aria-label'),"
        "  svg.getAttribute('viewBox'), svg.getAttribute('preserveAspectRatio'), svg.getAttribute('aria-hidden'),"
        "  svg.hasAttribute('width'), svg.hasAttribute('role'),"
        "  c.querySelectorAll('[id]').length, c.querySelectorAll('animate, animateTransform').length,"
        "  [...c.querySelectorAll('text')].map((n) => n.textContent),"
        "  c.querySelectorAll('circle').length,"
        "  [...document.querySelectorAll('header [id]')].map((n) => n.id).sort(),"
        "  document.querySelectorAll('.splash').length, c.textContent.replace(/-\\d+ dBm/g, '').trim()"
        "]);"
    )
    reduced, *built = _eval_splash(scenario)
    assert reduced is False, _NEEDS_MOTION
    (role, label, viewbox, aspect, hidden, has_width, has_role, ids, anims, texts, circles, header_ids,
     covers, other_text) = built
    assert (role, label) == ("img", "Glimta")
    assert viewbox == "1429.5 1214.3 1187.7 1211.1" and aspect == "xMidYMid meet" and hidden == "true"
    assert has_width is False and has_role is False
    assert ids == 0 and anims == 0
    assert texts == ["-48 dBm", "-66 dBm", "-72 dBm", "-81 dBm", "-57 dBm"]
    assert circles == 3 + 5  # three rings, one base per mark
    assert header_ids == sorted(["logo-arm", "logo-arm-spin", "logo-range", "logo-range-fade",
                                 "logo-trail", "logo-trail-fade", "logo-trail-spin"])
    assert covers == 1 and other_text == ""  # no visible text but the five labels


def test_escape_and_a_click_each_take_the_cover_down():
    scenario = (
        _MOTION_FIRST + "playSplash(); await wait(50); const built = !!cover();"
        "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));"
        "const fading = cover() && cover().classList.contains('splash-out');"
        "const afterEscape = await gone(2000);"
        "playSplash(); await wait(50); const rebuilt = !!cover();"
        "cover().click(); const afterClick = await gone(2000);"
        "document.getElementById('o').textContent = JSON.stringify([reduced, built, fading, afterEscape, rebuilt, afterClick]);"
    )
    reduced, *result = _eval_splash(scenario)
    assert reduced is False, _NEEDS_MOTION
    assert result == [True, True, None, True, None]


def test_reduced_motion_builds_no_cover_at_all():
    scenario = (
        "const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;"
        "playSplash(); await wait(100);"
        "document.getElementById('o').textContent = JSON.stringify([reduced, cover()]);"
    )
    assert _eval_splash(scenario, args=["--force-prefers-reduced-motion"]) == [True, None]


def test_an_error_inside_a_frame_removes_the_cover(request):
    """The frame's first call reads the clock; a clock that throws is the
    error. Removed at once, not faded: nothing is left to fade.

    Waited for, not timed: under virtual time the first frame lands when
    the browser's clock lets it (see _FRAME_LAUNCHES), and a fixed 300 ms
    found the cover still up in one run of 2026-10-08. The poll stops at
    10 s, short of the 12 s safety timer, so the error path is the only way
    the cover can be gone when it returns. A launch in which no frame ran
    never reached the error and is launched again; in the launch where a
    frame ran, the cover must be gone."""
    scenario = (
        "const reduced = " + _REDUCED + "; playSplash(); const built = !!cover();"  # the clock breaks before the first frame
        "performance.now = () => { throw new Error('boom'); };"
        "const after = await gone(10000);"
        "document.getElementById('o').textContent = JSON.stringify([reduced, built, after, frames]);"
    )
    for result, frames in _launches_until_a_frame(scenario, budget=11000, node=request.node):
        assert result[0] is False, _NEEDS_MOTION
        assert result[1] is True  # built, in every launch
    assert result == [False, True, None]  # the launch with a frame: the error took the cover down


def test_the_cover_is_down_within_the_safety_window_whatever_drove_it(request):
    """e) Virtual time does not drive requestAnimationFrame here (frames
    come on the browser's real-time clock: one or two near the start of a
    launch, or none - see _FRAME_LAUNCHES), so which way out is taken
    varies: a frame that lands past 7.8 s ends the opening naturally,
    otherwise the 12 s safety timer does. Polled every half second: up at
    the start, fading then gone, and gone by 13.1 s in every case. The
    trace of 2026-10-06 took the safety way: one frame, fading at 12.5 s,
    gone at 13.0 s. The bounds are checked in every launch, also one in
    which no frame ran (the timer alone); such a launch is launched again,
    since the loop must have run."""
    scenario = (
        "const reduced = " + _REDUCED + "; const t0 = performance.now(); playSplash(); const log = [];"
        "for (let i = 0; i < 28; i++) { await wait(500); const c = cover();"
        "  log.push([Math.round(performance.now() - t0), !!c, !!(c && c.classList.contains('splash-out'))]); }"
        "document.getElementById('o').textContent = JSON.stringify([reduced, log, frames]);"
    )
    for (reduced, log), frames in _launches_until_a_frame(scenario, budget=16000, node=request.node):
        assert reduced is False, _NEEDS_MOTION
        assert log[0][1] is True, log[0]  # up half a second in
        gone = next(t for t, present, _ in log if not present)
        assert gone <= 13100, log
        assert all(not present for t, present, _ in log if t >= gone), log  # and it stays gone
    assert frames >= 1  # false only if the helper were changed to stop on a frameless launch instead of failing


def test_on_an_opening_page_the_header_begins_nothing():
    """f) splash true means header_intro false: the header's own turn stays
    quiet while the cover plays (the cover has the turn)."""
    scenario = (
        _MOTION_FIRST + "playLogoOnOpen(); if (BOOT.splash === true) playSplash(); await wait(400);"
        "document.getElementById('o').textContent = JSON.stringify([reduced, calls, !!cover()]);"
    )
    reduced, *result = _eval_splash(scenario)
    assert reduced is False, _NEEDS_MOTION
    assert result == [{}, True]


def test_the_boot_tail_plays_the_opening_only_when_the_server_asked():
    src = INDEX_HTML.read_text(encoding="utf-8")
    assert "\nif (BOOT.splash === true) playSplash();" in src
    assert src.index("\nplayLogoOnOpen();") < src.index("\nif (BOOT.splash === true) playSplash();")
    body = _function_body_of_play_splash = src[src.index("function playSplash()"):]
    body = body[: body.index("\n}\n") + 3]
    assert "requestAnimationFrame" in body and "cancelAnimationFrame" in body
    assert "setInterval" not in body
    assert 'event.key === "Escape"' in body and 'addEventListener("click", close)' in body
    assert "setTimeout(close, SPLASH_SAFETY_MS)" in body
    assert 't("web.walktest_v_dbm", { v: dbm })' in body  # the walk-test's key, no new one
