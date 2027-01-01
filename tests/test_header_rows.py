"""The page header at the widths laptops have: one row, or the same two rows
at every width where one does not fit - the brand and the menu, then the status,
the choice of card and Rescan. Which of the two it is depends on the fonts of
the machine, so no width is said to have one row here."""

from __future__ import annotations

import pytest

from glimta import i18n
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app
from test_page_pins import render

LANGUAGES = ("en", "de", "sv", "tr")
WIDTHS = (1100, 1280, 1366, 1536, 1920)

LAID_OUT = """
    const el = (id) => d.getElementById(id);
    const header = d.querySelector("header");
    await wait(() => /\\d:\\d\\d/.test(el("meta").textContent) && el("iface").options.length === 2 && !el("rescan").disabled);
    const box = (e) => { const r = e.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width }; };
    const now = () => ({
      marked: header.classList.contains("wrapped"), header: box(header), brand: box(d.querySelector(".brand")),
      menu: [...d.querySelectorAll("#nav a")].map(box), status: box(el("meta")), card: box(el("iface")),
      rescan: box(el("rescan")), page: d.documentElement.clientWidth, runs: d.documentElement.scrollWidth });
    // The event is sent: under a virtual clock a headless browser may draw no
    // frame, and the event comes with one (test_web_api.py has the page listening).
    const resize = async (width) => {
      w.frameElement.style.width = width + "px";
      w.dispatchEvent(new w.Event("resize"));
      await settle();
    };
"""


@pytest.fixture(params=LANGUAGES)
def language(request):
    before = i18n.current().lang
    i18n.use(request.param)
    yield request.param
    i18n.use(before)


def _two_rows(now) -> bool:
    return now["status"]["top"] >= now["brand"]["bottom"] - 2


def _is_whole(now, width) -> None:
    """One row, or the one split; never past the window."""
    assert now["runs"] == now["page"], (width, now)
    first = now["brand"]
    for entry in now["menu"]:   # the menu is one piece, beside the brand
        assert entry["top"] < first["bottom"] and entry["bottom"] > first["top"], (width, now)
    assert len({entry["top"] for entry in now["menu"]}) == 1, (width, now)
    assert now["marked"] == _two_rows(now), (width, now)
    for part in ("card", "rescan"):   # these stand in the status line's row
        assert now[part]["top"] < now["status"]["bottom"] and now[part]["bottom"] > now["status"]["top"], (width, now)
    assert abs(now["rescan"]["right"] - now["header"]["right"]) < 1, (width, now)
    if now["marked"]:
        assert abs(now["status"]["left"] - first["left"]) < 1, (width, now)
    assert now["card"]["width"] <= 15 * 16 + 0.5, (width, now)


def test_one_row_or_the_same_two_at_every_width(language):
    out = render("/", LAID_OUT + f"""
    out.at = [];
    for (const width of {list(WIDTHS)}) {{ await resize(width); out.at.push(now()); }}
    // A width at which it is one row wherever the test runs, and back.
    for (const width of [2600, 1100]) {{ await resize(width); out.at.push(now()); }}
""", app=create_app(MockScanner()))
    for width, now in zip((*WIDTHS, 2600, 1100), out["at"], strict=True):
        _is_whole(now, width)
    rows = [_two_rows(now) for now in out["at"]]
    assert rows[:5] == sorted(rows[:5], reverse=True)   # two rows below some width, one above it
    assert rows[5:] == [False, True]


def test_the_rows_follow_what_the_header_holds():
    """The status and the card list come and go while the window stays as it
    is, and the header's own box can stay as it was."""
    out = render("/", LAID_OUT + """
    await resize(1100);
    out.full = now();
    const text = el("meta").textContent;
    el("meta").textContent = "";
    el("iface-picker").hidden = true;
    await settle();
    out.empty = now();
    el("meta").textContent = text;
    el("iface-picker").hidden = false;
    await settle();
    out.again = now();
""")
    assert [out[step]["marked"] for step in ("full", "empty", "again")] == [True, False, True]
    assert out["empty"]["rescan"]["top"] < out["empty"]["brand"]["bottom"]
    _is_whole(out["again"], 1100)


def test_a_long_card_line_is_cut_and_the_choice_stays_usable(language):
    """The line in full is in the title. The select is the browser's own, so
    the keyboard works on it as long as it can be focused."""
    out = render("/", LAID_OUT + """
    const select = el("iface");
    const seen = () => ({ title: select.title, chosen: select.options[select.selectedIndex].textContent });
    out.cut = w.getComputedStyle(select).textOverflow;
    out.at = [];
    for (const width of [600, 1100, 1536]) {
      await resize(width);
      d.activeElement.blur();
      select.focus();
      out.at.push([d.activeElement === select, select.tabIndex, box(select).width, now().runs - now().page]);
    }
    out.before = seen();
    select.selectedIndex = 1 - select.selectedIndex;
    select.dispatchEvent(new w.Event("change", { bubbles: true }));
    out.after = seen();
""")
    assert out["cut"] == "ellipsis"
    for focused, tab_index, width, past in out["at"]:
        assert focused and tab_index == 0 and 100 <= width <= 240.5 and past == 0, out["at"]
    assert out["before"]["title"] == out["before"]["chosen"] and "bvj" in out["before"]["title"]
    assert out["after"]["title"] == out["after"]["chosen"] != out["before"]["title"]
