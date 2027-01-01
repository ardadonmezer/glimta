"""What the pages draw, pinned (B5c-1): the live and history spectrum panels,
legend and tables, the Snapshots area summary table, and the walk-test site
and area charts - rendered by the real page from records on disk, in a
headless browser, and compared with tests/pins/pages.json.

The pins were written against the page BEFORE the B5c-1 refactor (charts and
tables drawing into any container); the refactor keeps them green. A pin is
the DOM's structure: tags, classes, ids, data attributes, colours and texts.
Coordinates and sizes are left out, so the pin does not depend on the fonts
of the machine it runs on; what a label says and which marks exist does.
So are the spectrum panels' labels of empty channels, which the page thins
by their width - the font decides which of them fit (SERIALISER).

A channel with a network on it is labelled with its number on all three
bands; a number that would come closer than 2px to one already placed
steps down to a second or a third row under the first, and only one that
fits in none of the three is left out (drawSpectrumPanel in index.html).
Those labels are pinned, without their row: the row is a y, and the font
decides it. On the pages pinned here one number steps down, on 5 GHz,
where 40 (one network) overlaps 36 (two) by about 4px in a panel about
400px wide; the panel's height grows with it, and is not pinned either.


GLIMTA_WRITE_PINS=1 rewrites the file (only ever on purpose, with the page
known to be right).
"""

from __future__ import annotations

import html as _html
import itertools
import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from fastapi.responses import HTMLResponse

from glimta.core.scanner.mock import MockScanner
from glimta.core.snapshots import DEFAULT_SITE_ID, create_area, ensure_default_site
from glimta.web.app import create_app

from test_hedy_attach import write_snapshot, write_walktest
from test_license_page import serving
from browser_run import BROWSER_TZ, launch, page_clock, page_zone

PINS = Path(__file__).resolve().parent / "pins" / "pages.json"
_HARNESS_NUMBERS = itertools.count(1)

# The DOM, reduced to what a reader sees: no coordinates, no sizes.
SERIALISER = r"""
const KEEP = /^(class|id|data-[\w-]+|fill|stroke|stroke-dasharray|fill-opacity|stroke-opacity|opacity|title|aria-[\w-]+|hidden|text-anchor|colspan|style)$/;
// A spectrum panel labels every channel with a network on it, a number
// that does not fit beside the others a row or two lower, and thins the
// empty channels' labels to what fits between those in the first row -
// by the labels' width, which only the font decides (drawSpectrumPanel in
// index.html). An occupied channel's label is drawn right after its own
// tick line, at its x, in whichever row (its y is not kept); the empty
// ones come after all tick lines. Those are left out of the pin. (Only the last tick's own label could sit there for an empty
// channel; it is then kept, which makes the pin stricter, not looser.)
function emptyChannelLabel(node) {
  if (node.tagName.toLowerCase() !== "text" || node.getAttribute("text-anchor") !== "middle") return false;
  const grid = node.parentNode;
  if (!grid || grid.getAttribute("class") !== "grid" || !grid.closest("#panels section.panel")) return false;
  const tick = node.previousElementSibling;
  return !(tick && tick.tagName.toLowerCase() === "line" && tick.getAttribute("x1") === node.getAttribute("x"));
}
function pin(node) {
  if (!node) return null;
  if (node.nodeType === 3) {
    const text = node.textContent.replace(/\s+/g, " ").trim();
    return text ? text : null;
  }
  if (node.nodeType !== 1) return null;
  if (emptyChannelLabel(node)) return null;
  const attrs = {};
  for (const a of node.attributes) {
    if (!KEEP.test(a.name)) continue;
    let value = a.value;
    if (a.name === "style") {
      // keep what colours a mark, drop what sizes it
      value = value.split(";").map((s) => s.trim()).filter((s) => s && !/^(height|width|display)\b/.test(s)).join("; ");
      if (!value) continue;
    }
    attrs[a.name] = value;
  }
  const kids = [...node.childNodes].map(pin).filter((k) => k !== null);
  return [node.tagName.toLowerCase(), attrs, kids];
}
"""

HARNESS = """<!doctype html><body><pre id="o"></pre>
<iframe id="f" src="%(src)s" style="width:%(width)spx;height:900px;border:0"></iframe>
<script>
%(serialiser)s
const out = {};
const frame = document.getElementById("f");
const wait = (cond, ms) => new Promise((resolve, reject) => {
  const t0 = Date.now();
  (function tick() {
    let v; try { v = cond(); } catch (e) { v = null; }
    if (v) return resolve(v);
    if (Date.now() - t0 > (ms || 8000)) return reject(new Error("timeout: " + cond));
    setTimeout(tick, 20);
  })();
});
const settle = () => new Promise((resolve) => setTimeout(resolve, 400));
frame.addEventListener("load", async () => {
  const d = frame.contentDocument, w = frame.contentWindow;
  const grab = (ids) => { for (const id of ids) out[id] = pin(d.getElementById(id)); };
  try {
%(steps)s
  } catch (e) { out.err = String(e); }
  document.getElementById("o").textContent = JSON.stringify(out);
}, { once: true });
</script>"""


def _dump(url: str, budget: int) -> str:
    return launch(url, args=("--window-size=1500,1000",), budget=budget, timeout=120).stdout


def render(src: str, steps: str, budget: int = 15000, app=None, width: int = 1400) -> dict:
    """Drive the page at `src` in an iframe of `width` px with the JS
    `steps` (d = its document, w = its window, out = what is returned).
    `app` defaults to a fresh mock app; every path it is asked for is kept
    in app.state.seen_paths."""
    app = app or create_app(MockScanner())
    if not hasattr(app.state, "seen_paths"):
        app.state.seen_paths = []

        async def _seen(request, call_next):
            app.state.seen_paths.append(request.url.path)
            return await call_next(request)

        try:
            app.middleware("http")(_seen)
        except RuntimeError:
            # A TestClient has already started this app: no log, nothing else changes.
            app.state.seen_paths = None

    # One route per call: a second render on the same app gets its own steps.
    path = f"/pin-harness-{next(_HARNESS_NUMBERS)}"

    @app.get(path, response_class=HTMLResponse)
    def harness() -> HTMLResponse:
        return HTMLResponse(HARNESS % {"src": src, "steps": steps, "serialiser": SERIALISER, "width": width})

    with serving(app, framed=True) as base:
        dom = _dump(base + path, budget)
    m = re.search(r'<pre id="o">(.*?)</pre>', dom, re.S)
    assert m, dom[:500]
    out = json.loads(_html.unescape(m.group(1)))
    assert "err" not in out, out.get("err")
    return out


def _as_shown_here(node, pieces: dict):
    """A pin with each whole text piece in `pieces` replaced."""
    if isinstance(node, str):
        return pieces.get(node, node)
    if isinstance(node, list) and len(node) == 3 and isinstance(node[1], dict):
        return [node[0], node[1], [_as_shown_here(kid, pieces) for kid in node[2]]]
    if isinstance(node, dict):
        return {key: _as_shown_here(value, pieces) for key, value in node.items()}
    return node


def check(name: str, got: dict, local=()) -> None:
    """`local`: the UTC stamps the page shows as local date and time pieces.
    Pins are written where the page runs in BROWSER_TZ; compared anywhere
    else, each pinned piece becomes the one the page shows for the same
    instant in the zone it reports (page_zone)."""
    pins = json.loads(PINS.read_text(encoding="utf-8")) if PINS.exists() else {}
    if os.environ.get("GLIMTA_WRITE_PINS") == "1":
        assert not local or page_zone() == BROWSER_TZ, f"pins with local times are written in {BROWSER_TZ}"
        pins[name] = got
        PINS.parent.mkdir(parents=True, exist_ok=True)
        PINS.write_text(json.dumps(pins, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
        return
    assert name in pins, f"no pin for {name}: run once with GLIMTA_WRITE_PINS=1"
    pieces = {}
    for stamp in local:
        pinned, here = datetime.fromisoformat(stamp).astimezone(ZoneInfo(BROWSER_TZ)), page_clock(stamp)
        for fmt in ("%Y-%m-%d", "%H:%M:%S"):
            pieces[pinned.strftime(fmt)] = here.strftime(fmt)
    for part, expected in _as_shown_here(pins[name], pieces).items():
        assert got.get(part) == expected, f"{name}: {part} differs from its pin"
    assert set(got) == set(pins[name])


SCAN_PARTS = '["panels", "legend", "unplaced", "table-title", "table", "vendor-title", "vendor-table"]'


def test_the_live_page():
    got = render("/", f"""
    await wait(() => d.querySelector("#table tbody tr") && d.querySelector("#panels svg g.bell"));
    await settle();
    grab({SCAN_PARTS});
""")
    assert got["table"] and got["panels"]
    check("live", got)


def _mock_session(scans: int = 3) -> str:
    """A recorded session of the mock recording's scans: real widths and
    channels, so the panels draw bells and stems."""
    from dataclasses import replace
    from datetime import timedelta, timezone

    from glimta.core.recording import SessionMeta, scans_root, write_scan, write_session_meta

    session_id = "2026-09-29_10-00-00_5min"
    folder = scans_root() / session_id
    folder.mkdir(parents=True)
    start = datetime(2026, 9, 29, 8, 0, 0, tzinfo=timezone.utc)
    scan = MockScanner().scan()
    for index in range(1, scans + 1):
        at = (start + timedelta(minutes=5 * (index - 1))).isoformat(timespec="seconds")
        write_scan(folder, index, replace(scan, scanned_at=at), ["json"])
    write_session_meta(folder, SessionMeta(
        session_id=session_id, started_at=start.isoformat(), interval_minutes=5, formats=["json"],
        scan_count=scans, status="completed", ended_at=(start + timedelta(minutes=15)).isoformat()))
    return session_id


def test_the_history_page_with_a_session_open():
    session_id = _mock_session()
    got = render("/history", f"""
    await wait(() => d.querySelector('#history-body button[data-ref="local:{session_id}"]:not(:disabled)'));
    d.querySelector('#history-body button[data-ref="local:{session_id}"]').click();
    await wait(() => !d.getElementById("history-selected").hidden && d.querySelector("#table tbody tr")
                     && d.querySelector("#panels svg g.bell, #panels svg g.stem"));
    await settle();
    grab({SCAN_PARTS});
""")
    check("history", got)


def test_the_snapshot_area_summary():
    ensure_default_site()
    area = create_area(DEFAULT_SITE_ID, "Ayse'nin odasi").area_id
    write_snapshot(DEFAULT_SITE_ID, area, scans=3, started=datetime(2026, 9, 29, 11, 0, 0))
    write_snapshot(DEFAULT_SITE_ID, area, scans=4, started=datetime(2026, 9, 30, 11, 0, 0))
    got = render("/snapshots", f"""
    await wait(() => d.querySelector("#snapshots-list tbody tr"));
    w.showSnapshotSummaryScreen({json.dumps(area)});
    await wait(() => d.querySelector("#snapshots-summary-table tbody tr"));
    await settle();
    grab(["snapshots-summary-table", "snapshots-summary-empty", "snapshots-sources-table"]);
""")
    check("snapshot_summary", got, local=("2026-09-29T11:00:00+00:00", "2026-09-30T11:00:00+00:00"))


def test_the_walktest_site_and_area_charts():
    ensure_default_site()
    salon = create_area(DEFAULT_SITE_ID, "Salon").area_id
    mutfak = create_area(DEFAULT_SITE_ID, "Mutfak").area_id
    walktest_id = write_walktest(DEFAULT_SITE_ID, [salon, mutfak])
    route = f"/walktests#/walktests/{DEFAULT_SITE_ID}/{walktest_id}"
    got = render(route, f"""
    await wait(() => d.querySelector("#walktests-site-chart polyline, #walktests-site-chart circle"));
    await settle();
    grab(["walktests-site-chart", "walktests-site-legend"]);
    w.location.hash = "#/walktests/{DEFAULT_SITE_ID}/{walktest_id}/{mutfak}";
    await wait(() => d.querySelector("#walktests-area-chart polyline, #walktests-area-chart circle")
                     && !d.getElementById("walktests-area-chart").closest("[hidden]"));
    await settle();
    grab(["walktests-area-chart", "walktests-area-legend"]);
""")
    assert got["walktests-site-chart"] and got["walktests-area-chart"]
    check("walktest_charts", got)
