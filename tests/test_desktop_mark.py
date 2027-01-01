"""The desktop window's mark on its way through the page's own links.

The window puts ?client=desktop&owns=... on the first address it loads. The
page takes it to every other page of its own, so "Open in web browser" stays
and the warning about closing keeps telling the truth. The real pages, in a
headless browser, following every link they hold.
"""

from __future__ import annotations

import html as _html
import json
import re
from pathlib import Path

import pytest
from fastapi.responses import HTMLResponse

import glimta
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

from browser_run import launch
from test_license_page import serving

INDEX = Path(glimta.__file__).parent / "web" / "static" / "index.html"
PAGES = ["/", "/history", "/snapshots", "/walktests", "/hedy", "/license"]
MARK = "?client=desktop&owns=server"

HARNESS = """<!doctype html><meta charset="utf-8"><body><pre id="o"></pre><script>
const PAGES = %(pages)s, MARK = %(mark)s, out = {};
const until = (cond) => new Promise((resolve, reject) => {
  const t0 = Date.now();
  (function tick() {
    let v; try { v = cond(); } catch (e) { v = null; }
    if (v) return resolve(v);
    if (Date.now() - t0 > 8000) return reject(new Error("timeout: " + cond));
    setTimeout(tick, 20);
  })();
});
// A page is there when its footer names the version: its whole script has run.
const there = (frame) => until(() => {
  const d = frame.contentDocument;
  return d.readyState === "complete" && !d.getElementById("footer-version").hidden && d;
});
async function open(address) {
  const frame = document.createElement("iframe");
  frame.style.cssText = "width:1000px;height:700px";
  frame.src = address;
  document.body.append(frame);
  await there(frame);
  return frame;
}
const seen = (frame) => {
  const link = frame.contentDocument.getElementById("open-in-browser"), at = frame.contentWindow.location;
  return { path: at.pathname, search: at.search, hash: at.hash, shown: !link.hidden, browser: link.href,
           stops: frame.contentWindow.eval("CLOSING_STOPS_THE_SCAN") };
};
// Every link to a page of this server, as the document has it: its href.
const internal = (d) => [...new Set([...d.querySelectorAll("a[href]")]
  .filter((a) => !a.target && !a.getAttribute("href").startsWith("#"))
  .map((a) => a.getAttribute("href")).filter((href) => href.startsWith("/") && !href.startsWith("/api/")))];
async function follow(page, href, mark) {
  const frame = await open(page + mark), d = frame.contentDocument, w = frame.contentWindow;
  if (![...d.querySelectorAll("a[href]")].some((a) => a.getAttribute("href") === href)) {
    const made = d.createElement("a");  // a link some later script adds
    made.href = href;
    d.body.append(made);
  }
  w.stillHere = true;
  [...d.querySelectorAll("a[href]")].find((a) => a.getAttribute("href") === href && !a.target).click();
  await until(() => !frame.contentWindow.stillHere || frame.contentWindow.location.hash);
  await there(frame);
  const got = seen(frame);
  frame.remove();
  return got;
}
(async () => {
  try {
%(steps)s
  } catch (e) { out.err = String(e); }
  document.getElementById("o").textContent = JSON.stringify(out);
})();
</script>"""


def _drive(steps: str) -> dict:
    app = create_app(MockScanner())

    @app.get("/harness", response_class=HTMLResponse)
    def harness() -> HTMLResponse:
        return HTMLResponse(HARNESS % {"pages": json.dumps(PAGES), "mark": json.dumps(MARK), "steps": steps})

    with serving(app, framed=True) as base:
        dom = launch(base + "/harness", budget=60000, timeout=90).stdout
    out = json.loads(_html.unescape(re.search(r'<pre id="o">(.*?)</pre>', dom, re.S).group(1)))
    assert "err" not in out, out
    return {"base": base, **out}


@pytest.mark.parametrize("page", PAGES)
def test_every_internal_link_keeps_the_mark(page):
    out = _drive(f"""
    const first = await open({page!r} + MARK);
    out.links = internal(first.contentDocument);
    first.remove();
    out.after = await Promise.all(out.links.map((href) => follow({page!r}, href, MARK)));""")
    assert {"/", "/history", "/snapshots", "/walktests", "/hedy", "/license"} <= set(out["links"])
    for href, after in zip(out["links"], out["after"], strict=True):
        assert after["path"] == href.split("#")[0], href
        assert after["search"] == MARK and after["shown"] and after["stops"], (href, after)
        assert after["browser"] == out["base"] + "/", href  # the plain address goes to the browser


def test_a_link_with_a_record_in_it_keeps_both_and_a_browser_tab_is_as_before():
    out = _drive("""
    out.record = await follow("/hedy", "/history#/history/nothing", MARK);
    out.attached = await follow("/", "/license", "?client=desktop&owns=external");
    out.tab = await follow("/", "/history", "");
    out.twice = await (async () => {
      const frame = await open("/" + MARK);
      for (const id of ["nav-history", "nav-snapshots", "nav-live"]) {
        frame.contentWindow.stillHere = true;
        frame.contentDocument.getElementById(id).click();
        await until(() => !frame.contentWindow.stillHere);
        await there(frame);
      }
      return seen(frame);
    })();""")
    assert (out["record"]["search"], out["record"]["hash"]) == (MARK, "#/history/nothing")
    assert out["attached"]["search"] == "?client=desktop&owns=external"
    assert out["attached"]["shown"] and not out["attached"]["stops"]
    assert (out["tab"]["search"], out["tab"]["shown"]) == ("", False)
    assert (out["twice"]["path"], out["twice"]["search"]) == ("/", MARK)


def test_what_leaves_the_window_does_not_carry_the_mark():
    """Another site, a link that opens elsewhere, a file of the API, a
    modifier key: the page's handler leaves the click to the browser, with
    the plain address. No href anywhere holds the mark."""
    out = _drive("""
    const frame = await open("/" + MARK), d = frame.contentDocument, w = frame.contentWindow;
    let taken = null;
    w.addEventListener("click", (event) => { taken = event.defaultPrevented; event.preventDefault(); });
    const click = (href, more, keys) => {
      const link = Object.assign(d.createElement("a"), { href, ...more });
      d.body.append(link);
      link.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true, ...keys }));
      return taken;
    };
    out.left = { site: click("https://glimta.app/"), blank: click("/history", { target: "_blank" }),
                 api: click("/api/export.json"), file: click("/history", { download: "x" }),
                 ctrl: click("/history", {}, { ctrlKey: true }), middle: click("/history", {}, { button: 1 }),
                 step: click("#/sites") };
    d.getElementById("open-in-browser").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
    out.left.browser = taken;
    out.marked = [...d.querySelectorAll("[href]")].map((a) => a.getAttribute("href")).filter((h) => h.includes("client="));
""")
    assert set(out["left"].values()) == {False}, out["left"]
    assert out["marked"] == []


def test_the_page_goes_nowhere_except_by_a_link():
    """A step taken by a script would pass the handler by: there is one, the
    handler's own."""
    source = INDEX.read_text(encoding="utf-8")
    steps = re.findall(r"location(?:\.href)?\s*=[^=]|location\.(?:assign|replace)\(|window\.open\(", source)
    assert steps == ["location.assign("]
