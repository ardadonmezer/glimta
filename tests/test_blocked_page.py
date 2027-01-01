"""The Live page while the system refuses scans, and after: a press on Rescan
is seen although the answer is the same, and the warning goes when a read that
the same block had refused works again. No scan is begun by the page itself."""

from __future__ import annotations

import pytest

from glimta import i18n
from glimta.core.scanner.errors import ScanFailed, ScanRefused
from glimta.web.app import create_app
from test_location_off_midway import _Switched
from test_page_pins import render

#: What stands above the results when a scan did not run.
WARNINGS = ("error", "stale", "scan-diagnostic", "scan-exit-code", "link-error")

SEEN = """
    const el = (id) => d.getElementById(id);
    const shows = (id) => { const e = el(id);
      return e.getClientRects().length && w.getComputedStyle(e).visibility === "visible" ? e.textContent : null; };
    const warnings = () => Object.fromEntries(%s.map((id) => [id, shows(id)]).filter(([, text]) => text !== null));
    const idle = () => !el("rescan").disabled;
    const scanned = () => idle() && d.querySelector("#table tbody tr");
    const later = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const system = (state) => fetch("/system/" + state);
    // Every state the button and the warning are in, from the press on.
    const press = async () => {
      const states = [], began = w.performance.now();
      const note = () => { const s = JSON.stringify([idle(), shows("error") !== null]);
        if (!states.length || states[states.length - 1][1] !== s) states.push([w.performance.now() - began, s]); };
      const watch = new w.MutationObserver(note);
      watch.observe(d.body, { subtree: true, childList: true, characterData: true, attributes: true });
      el("rescan").click();
      note();
      await wait(idle);
      await later(50);
      watch.disconnect();
      return states.map(([at, s]) => [at, ...JSON.parse(s)]);
    };
""" % list(WARNINGS)


class _System(_Switched):
    """What a system with location access answers. `keeps`: the reads work
    although the scans are refused. `connected` False: no network."""

    def __init__(self, error=None, *, keeps=False, connected=True, block="location_off"):
        super().__init__(error or ScanRefused(reason="location_off"), block=block)
        self.keeps, self.connected = keeps, connected

    def link(self, requested=None):
        if self.keeps:
            self.off, off = False, self.off
            try:
                return super().link(requested)
            finally:
                self.off = off
        link = super().link(requested)
        if not self.connected:
            from glimta.core.models.link import Link
            return Link(connected=False)
        return link


def _live(scanner, steps):
    app = create_app(scanner)

    @app.get("/system/{state}")
    def turned(state: str) -> dict:
        scanner.off = state == "off"
        return {}

    out = render("/", SEEN + steps, app=app, budget=30000)
    return out


BLOCKED_THEN_FREE = """
    await wait(scanned);
    await system("off");
    await press();
    await wait(() => shows("link-error"));
    out.blocked = warnings();
    await system("on");
    await wait(() => !shows("link-error"));
    await later(100);
    out.free = warnings();
    out.dimmed = d.querySelectorAll(".stale").length;
"""


@pytest.mark.parametrize("lang", ("en", "tr", "sv", "de"))
def test_the_warnings_go_when_the_block_does(lang, monkeypatch):
    monkeypatch.setattr(i18n, "_current", i18n.Translator(lang))
    scanner = _System()
    out = _live(scanner, BLOCKED_THEN_FREE)
    assert out["blocked"]["error"] == i18n.t("error.location_off_web")
    assert set(out["blocked"]) == {"error", "stale", "scan-exit-code", "link-error"}
    assert (out["free"], out["dimmed"]) == ({}, 0)
    assert scanner.scans == 2   # the page's first and the press


def test_a_page_opened_while_blocked_shows_no_warning_afterwards_and_scans_nothing():
    scanner = _System()
    scanner.off = True
    out = _live(scanner, """
    await wait(() => idle() && shows("error") && shows("link-error"));
    await system("on");
    await wait(() => !shows("link-error"));
    await later(3000);
    out.free = warnings();
    out.rows = d.querySelectorAll("#table tbody tr").length;
""")
    assert out == {"free": {}, "rows": 0} and scanner.scans == 1


@pytest.mark.parametrize("scanner", [
    lambda: _System(keeps=True),                          # the reads never were refused: they prove nothing
    lambda: _System(connected=False),                     # not connected: nothing of a network was read
    lambda: _System(ScanFailed(), block=None),            # no known block: a scan that failed
], ids=["reads never refused", "not connected", "no block"])
def test_a_warning_that_the_read_does_not_disprove_stays(scanner):
    scanner = scanner()
    out = _live(scanner, """
    await wait(scanned);
    await system("off");
    await press();
    await later(2500);
    out.blocked = shows("error");
    await system("on");
    await later(4500);
    out.free = warnings();
""")
    assert out["blocked"] and out["free"]["error"] == out["blocked"] and "stale" in out["free"]


def test_a_second_press_while_blocked_is_seen():
    """The first press brings the warning. The second takes it away, holds
    the button for a moment that is noticed, and shows it anew."""
    scanner = _System()
    out = _live(scanner, """
    await wait(scanned);
    await system("off");
    await press();
    out.text = shows("error");
    const where = el("autoscan").getBoundingClientRect().top;
    out.second = await press();
    out.again = shows("error");
    out.moved = el("autoscan").getBoundingClientRect().top - where;
    await system("on");
    out.third = await press();
    out.free = shows("error");
""")
    assert out["text"] == out["again"] == i18n.t("error.location_off_web") and out["moved"] == 0
    states = [tuple(state[1:]) for state in out["second"]]
    assert states[0] == (False, False) and states[-1] == (True, True), out["second"]
    assert out["second"][-1][0] >= 600, out["second"]
    assert out["free"] is None and tuple(out["third"][-1][1:]) == (True, False)
    assert out["third"][-1][0] < 600, "a scan that works is not held"


def test_a_failure_without_a_block_is_as_it_was():
    """As every failure on Linux: the warning stays where it is during the
    next try, and the answer is not held."""
    out = _live(_System(ScanFailed(), block=None), """
    await wait(scanned);
    await system("off");
    await press();
    out.second = await press();
""")
    assert all(shown for _at, _idle, shown in out["second"]), out["second"]
    assert out["second"][-1][0] < 600, out["second"]
