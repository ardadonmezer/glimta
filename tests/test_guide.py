"""docs/guide/linux.md, the Glimta guide Hedy reads.

The server puts this text into Hedy's instructions, and Hedy describes only
what it lists. So it has to stay small, clean, and named as the app is: a
section about a page carries the page's own label, read here from the page
and its locale rather than from a copy.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from fastapi.testclient import TestClient

from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "guide" / "linux.md"
PAGE = ROOT / "glimta" / "web" / "static" / "index.html"
LOCALE = ROOT / "glimta" / "locales" / "en.json"

#: The hard limit on the guide's size, in bytes.
MAX_BYTES = 10240

#: Everything below space except the line feed, and DEL.
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")

#: A section about a page is headed "## <the page's label> page".
_PAGE_HEADING = re.compile(r"^## (.+) page$", re.M)


def _nav_labels() -> set[str]:
    """The labels of the page's nav links, as the page fills them."""
    src = PAGE.read_text(encoding="utf-8")
    nav = src[src.index('<nav id="nav">'):src.index("</nav>")]
    ids = re.findall(r'<a href="[^"]*" id="([\w-]+)">', nav)
    assert ids, "no links found in the page's nav"
    en = json.loads(LOCALE.read_text(encoding="utf-8"))
    labels = set()
    for link in ids:
        key = re.search(r'el\("%s"\)\.textContent = t\("([\w.]+)"\)' % re.escape(link), src)
        assert key, f"the page never labels #{link}"
        labels.add(en[key.group(1)])
    return labels


def _licence_title() -> str:
    """The License page is not in the nav (the badge and the footer lead
    there); its name is the page's own title."""
    return json.loads(LOCALE.read_text(encoding="utf-8"))["web.license_title"]


def test_the_guide_exists_and_is_small_enough():
    assert GUIDE.is_file()
    assert GUIDE.stat().st_size <= MAX_BYTES


def test_the_guide_is_clean_text():
    text = GUIDE.read_bytes().decode("utf-8")  # raises on anything that is not UTF-8
    found = _CONTROL.search(text)
    assert not found, f"control character {found.group()!r} at offset {found.start()}"


def test_every_page_name_is_a_label_of_the_app():
    pages = _PAGE_HEADING.findall(GUIDE.read_text(encoding="utf-8"))
    assert pages, "the guide has no page sections"
    nav = _nav_labels()
    known = nav | {_licence_title()}
    assert [name for name in pages if name not in known] == []
    # and no page of the nav is left out
    assert sorted(nav - set(pages)) == []


#: The Live page's limit, as the guide words it; the test below is its proof.
RESCAN_LIMIT = '- Limit: a "Rescan" is not kept in "History" unless auto-scan is running.'


def test_a_rescan_is_kept_in_history_only_while_auto_scan_runs():
    """What the guide says about Rescan, against the real app: History's
    single scans gain no row from a rescan, an auto-scan session is a row of
    its own list, and a rescan taken while the session runs is a single scan."""
    assert RESCAN_LIMIT in GUIDE.read_text(encoding="utf-8")
    app = create_app(MockScanner())
    with TestClient(app) as client:
        try:
            assert client.get("/api/scan").status_code == 200  # Rescan, nothing running
            history = client.get("/api/history").json()
            assert history["manual"] == [] and history["sessions"] == []

            started = client.post("/api/autoscan", json={"action": "start", "interval_minutes": 5,
                                                         "formats": ["json"]})
            assert started.status_code == 200, started.text
            deadline = time.monotonic() + 20
            while client.get("/api/autoscan").json()["session"]["scan_count"] < 1:
                assert time.monotonic() < deadline, "the session's first scan never arrived"
                time.sleep(0.05)
            history = client.get("/api/history").json()
            assert len(history["sessions"]) == 1 and history["manual"] == []

            assert client.get("/api/scan").status_code == 200  # Rescan, session running
            history = client.get("/api/history").json()
            assert len(history["manual"]) == 1 and len(history["sessions"]) == 1
        finally:
            app.state.autoscan.shutdown(timeout=2.0)


# --- the guide's quoted UI strings -------------------------------------------
#
# The guide names buttons, menus and lines in double quotes, and Hedy repeats
# them to the user. Only the page names were tied to the app; a button renamed
# in en.json left the guide - and Hedy, who reads a copy of it on the server -
# naming something that is not on the screen, and nothing said so.

#: Every double-quoted string of the guide, line by line.
_QUOTED = re.compile(r'"([^"]+)"')

#: The one normalisation: the guide is typed with three dots where the screen
#: has its ellipsis character ("Choose file...") and where a value follows
#: ("Saved to ..." for "Saved to {path}"). So an en.json value ending in the
#: ellipsis or in one placeholder is also known with "..." in its place.
_TAIL = re.compile(r"(…|\{\w+\})$")

#: Quoted strings that are no en.json value, each with why:
#:   composed - built from several keys, or from a key with its values filled in
#:   not ui   - a version, a file name or other text that is not on a screen
#:   STALE?   - reads like a screen label, but no en.json value matches; the
#:              planning side decides (fix the guide, or the text)
#: An entry the guide no longer quotes fails the test, so the list cannot rot.
GUIDE_QUOTES_NOT_IN_EN = {
    "Auto-scan: n/24": "composed: web.autoscan_strip, {done} named n and {max} filled in (24)",
    "Turn n of 11": "composed: the start of web.snapshots_turn_measurement / _warmup, {turn} named, {total} 11",
    "Hedy credit left this month": "composed: the start of web.license_credit, before its values",
    "Hedy requests today": "composed: the start of web.license_daily, before its values",
    "Devices in use": "composed: the start of web.license_slots, before its values",
    "Trial — ends <date>": "composed: license.trial_active with <date> for {date}, without its full stop",
    "v0.2.1": "composed: web.footer_version with the version filled in",
}


def _en_forms() -> set[str]:
    """Every text en.json holds (both forms of a plural), plus the same text
    with "..." for a closing ellipsis or placeholder (_TAIL)."""
    forms = set()
    for value in json.loads(LOCALE.read_text(encoding="utf-8")).values():
        forms |= set(value.values()) if isinstance(value, dict) else {value}
    return forms | {_TAIL.sub("...", form) for form in forms if _TAIL.search(form)}


#: The second normalisation: an option is quoted as the screen
#: shows it, its number filled in ("5 min" for "{minutes} min", "30 seconds"
#: for the plural "{count} seconds"). Only digits fill a placeholder.
_PLACEHOLDER = re.compile(r"\{\w+\}")


def _en_filled() -> list[re.Pattern]:
    """Every en.json text with a placeholder, as a pattern that numbers fill."""
    patterns = []
    for value in json.loads(LOCALE.read_text(encoding="utf-8")).values():
        for form in value.values() if isinstance(value, dict) else [value]:
            if _PLACEHOLDER.search(form):
                parts = _PLACEHOLDER.split(form)
                patterns.append(re.compile(r"\d+".join(re.escape(part) for part in parts)))
    return patterns


def _on_screen(quote: str, known: set[str], filled: list[re.Pattern]) -> bool:
    return quote in known or any(pattern.fullmatch(quote) for pattern in filled)


def _guide_quotes() -> list[tuple[int, str]]:
    lines = GUIDE.read_text(encoding="utf-8").splitlines()
    return [(number, quote) for number, line in enumerate(lines, start=1) for quote in _QUOTED.findall(line)]


def test_every_quoted_string_in_the_guide_is_on_the_screen():
    known, filled = _en_forms(), _en_filled()
    quotes = _guide_quotes()
    assert len(quotes) > 100, "the guide's quoted strings were not found"
    unknown = [f"line {number}: {quote!r}" for number, quote in quotes
               if not _on_screen(quote, known, filled) and quote not in GUIDE_QUOTES_NOT_IN_EN]
    assert unknown == [], "quoted in the guide, but no en.json value says it"
    quoted = {quote for _, quote in quotes}
    # the exception list holds only what the guide still quotes and en.json still lacks
    assert sorted(set(GUIDE_QUOTES_NOT_IN_EN) - quoted) == []
    assert sorted(q for q in GUIDE_QUOTES_NOT_IN_EN if _on_screen(q, known, filled)) == []
    for quote, reason in GUIDE_QUOTES_NOT_IN_EN.items():
        assert reason.startswith(("composed: ", "not ui: ", "STALE?: ")), quote


def test_the_composed_quotes_are_the_name_tables_recipes():
    """tools/ui_names.py builds each of these from its key for every language,
    and keeps the old names of a label that was renamed."""
    from tools.ui_names import COMPOSED, RENAMED

    assert set(COMPOSED) == {quote for quote, why in GUIDE_QUOTES_NOT_IN_EN.items() if why.startswith("composed: ")}
    assert set(RENAMED) == {quote for quote, why in GUIDE_QUOTES_NOT_IN_EN.items() if why.startswith("STALE?: ")}


def test_an_option_is_quoted_with_its_number():
    known, filled = _en_forms(), _en_filled()
    for quote in ("5 min", "60 min", "30 seconds", "Signal, last 60 seconds"):
        assert _on_screen(quote, known, filled), quote
    for quote in ("five min", "5 minutes", "v0.2.1", "Auto-scan: n/24"):
        assert not _on_screen(quote, known, filled), quote


# --- page names in quotes --------------------------------------------------------
#
# Hedy writes a page's name as the user's screen shows it, in the screen's
# language and in quotes (contract 5.7.3); the guide is where it learns the
# names, so a page is quoted wherever the text names it - a menu path too.
# A section heading ("## History page") stays as it is.

#: Unquoted words that are a page's label but not the page.
PAGE_WORDS_NOT_THE_PAGE = {
    "- Limits: up to three devices. Licence actions need the internet": "the licence, not the Licence page",
}


def test_every_page_name_in_the_text_is_quoted():
    pages = _nav_labels() | {_licence_title()}
    named = re.compile(r"(?<![\w-])(%s)(?![\w-])" % "|".join(map(re.escape, sorted(pages, key=len, reverse=True))))
    lines = GUIDE.read_text(encoding="utf-8").splitlines()
    unquoted = []
    for number, line in enumerate(lines, start=1):
        if line.startswith("#") or any(line.startswith(allowed) for allowed in PAGE_WORDS_NOT_THE_PAGE):
            continue
        for found in named.finditer(_QUOTED.sub("", line)):
            unquoted.append(f"line {number}: {found.group()}")
    assert unquoted == [], "a page named without quotes"
    # the exceptions still match a line, and only there is a page word unquoted
    for allowed in PAGE_WORDS_NOT_THE_PAGE:
        line = next((line for line in lines if line.startswith(allowed)), None)
        assert line is not None and named.search(_QUOTED.sub("", line)), allowed
