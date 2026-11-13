"""Charts and tables drawn into any container: two drawings on one page
share no hue map and no hover; a table has its own state and an optional
row limit; the snapshot table and the walk-test charts draw where they
are told. Run in the real page in a headless browser
(test_page_pins.render)."""

from __future__ import annotations

from datetime import datetime

from glimta.core.snapshots import DEFAULT_SITE_ID, create_area, ensure_default_site

from test_hedy_attach import write_snapshot, write_walktest
from test_page_pins import render

# Two containers of the page's own kind, appended to the live page's body.
_TWO = """
    await wait(() => d.querySelector("#panels svg g.bell"));
    const payload = await (await w.fetch("/api/scan?on_open=1")).json();
    const other = JSON.parse(JSON.stringify(payload));
    for (const panel of other.spectrum.panels) {
      for (const bell of panel.bells) bell.hue = (bell.hue + 180) % 360;
      for (const stem of panel.stems) stem.hue = (stem.hue + 180) % 360;
    }
    const box = (id) => { const c = d.createElement("div"); c.id = id; c.style.width = "1200px"; d.body.appendChild(c); return c; };
    const one = box("one"), two = box("two");
    const v1 = w.scanView(one), v2 = w.scanView(two);
    w.renderSpectrum(one, payload, v1);
    w.renderSpectrum(two, other, v2);
    await wait(() => one.querySelector("g.bell") && two.querySelector("g.bell"));
"""


def test_two_spectrum_drawings_share_no_hue_map_and_no_hover():
    out = render("/", _TWO + """
    const bssid = one.querySelector("g.bell").dataset.bssid;
    out.hue1 = v1.hues[bssid]; out.hue2 = v2.hues[bssid];
    out.separate = v1.hues !== v2.hues;
    one.querySelector("g.bell").dispatchEvent(new w.MouseEvent("mouseenter"));
    out.hoverOne = one.querySelector("svg").classList.contains("hovering");
    out.activeOne = one.querySelector('g.bell[data-bssid="' + bssid + '"]').classList.contains("active");
    out.hoverTwo = [...two.querySelectorAll("svg")].some((s) => s.classList.contains("hovering"));
    out.activeTwo = [...two.querySelectorAll(".active")].length;
    out.hoverPage = [...d.querySelectorAll("#panels svg")].some((s) => s.classList.contains("hovering"));
    out.rowsPage = d.querySelectorAll("#table tbody tr.hl").length;
    one.querySelector("g.bell").dispatchEvent(new w.MouseEvent("mouseleave"));
    out.after = one.querySelector("svg").classList.contains("hovering");
""")
    assert out["separate"] is True
    assert (out["hue2"] - out["hue1"]) % 360 == 180
    assert out["hoverOne"] is True and out["activeOne"] is True
    assert out["hoverTwo"] is False and out["activeTwo"] == 0
    assert out["hoverPage"] is False and out["rowsPage"] == 0
    assert out["after"] is False


def test_a_table_drawn_elsewhere_has_its_own_state_rows_and_limit():
    out = render("/", _TWO + """
    const table = d.createElement("table"); one.appendChild(table);
    v1.table = table;  // this drawing's rows join its hover
    const subset = payload.networks.filter((n) => n.band === "5");
    const state = { sortKey: "signal_dbm", sortDir: -1, band: "", limit: 3, showAll: false, view: v1 };
    w.renderNetworksTable(table, subset, state);
    out.subset = subset.length;
    out.limited = table.querySelectorAll("tbody tr").length;
    out.more = table.tFoot ? table.tFoot.textContent : null;
    out.pageRows = d.querySelectorAll("#table tbody tr").length;
    out.networks = payload.networks.length;
    // a swatch takes its drawing's hue
    const first = table.querySelector("tbody tr");
    out.swatch = first.querySelector(".swatch").style.background;
    const probe = d.createElement("span"); probe.style.background = "hsl(" + v1.hues[first.dataset.bssid] + " 70% 62%)";  // the page's color(hue, 70, 62)
    out.expected = probe.style.background;
    // sorting this table leaves the page's alone
    table.tHead.rows[0].children[0].click();
    out.sortKey = state.sortKey;
    out.pageArrow = [...d.querySelectorAll("#table thead th")].findIndex((th) => th.querySelector(".arrow"));
    // a row lights up its own drawing, not the page
    const row = table.querySelector("tbody tr");
    row.dispatchEvent(new w.MouseEvent("mouseenter"));
    out.rowHl = table.querySelectorAll("tbody tr.hl").length;
    out.pageHl = d.querySelectorAll("#table tbody tr.hl").length;
    out.bellActive = one.querySelectorAll("g.active").length > 0;
    row.dispatchEvent(new w.MouseEvent("mouseleave"));
    table.tFoot.querySelector("button").click();
    out.all = table.querySelectorAll("tbody tr").length;
    out.footAfter = Boolean(table.tFoot);
""")
    assert 3 < out["subset"] < out["networks"]
    assert out["limited"] == 3 and out["more"] == f"Show {out['subset'] - 3} more"
    assert out["pageRows"] == out["networks"]
    assert out["swatch"] and out["swatch"] == out["expected"]
    assert out["sortKey"] != "signal_dbm"
    assert out["pageArrow"] >= 0
    assert out["rowHl"] == 1 and out["pageHl"] == 0 and out["bellActive"] is True
    assert out["all"] == out["subset"] and out["footAfter"] is False


def test_the_snapshot_table_draws_where_it_is_told():
    ensure_default_site()
    area = create_area(DEFAULT_SITE_ID, "Salon").area_id
    write_snapshot(DEFAULT_SITE_ID, area, scans=3, started=datetime(2026, 9, 29, 11, 0, 0))
    out = render("/snapshots", f"""
    await wait(() => d.querySelector("#snapshots-list tbody tr"));
    const report = await (await w.fetch("/api/snapshots/area?area_id={area}&site_id={DEFAULT_SITE_ID}")).json();
    const table = d.createElement("table"), empty = d.createElement("p");
    d.body.append(table, empty);
    w.renderSnapshotSummaryApTable(report.aps, table, empty);
    out.rows = table.querySelectorAll("tbody tr").length;
    out.heads = [...table.querySelectorAll("thead th")].map((th) => th.textContent);
    out.page = d.querySelectorAll("#snapshots-summary-table tbody tr").length;
    out.aps = report.aps.length;
""")
    assert out["rows"] == out["aps"] == 3 and out["page"] == 0  # the warm-up AP at 0/N too
    assert out["heads"][0] == "Network"


def test_the_walktest_charts_draw_where_they_are_told():
    ensure_default_site()
    salon = create_area(DEFAULT_SITE_ID, "Salon").area_id
    mutfak = create_area(DEFAULT_SITE_ID, "Mutfak").area_id
    walktest_id = write_walktest(DEFAULT_SITE_ID, [salon, mutfak])
    out = render("/walktests", f"""
    await wait(() => d.getElementById("walktests-entry") || d.querySelector("#walktests-list"));
    const body = await (await w.fetch("/api/walktests/{walktest_id}?site_id={DEFAULT_SITE_ID}")).json();
    const wrap = d.createElement("div"); wrap.style.width = "900px"; d.body.appendChild(wrap);
    const svg = d.createElementNS("http://www.w3.org/2000/svg", "svg"), legend = d.createElement("ul");
    const svg2 = d.createElementNS("http://www.w3.org/2000/svg", "svg"), legend2 = d.createElement("ul");
    svg.style.width = svg2.style.width = "900px";
    wrap.append(svg, legend, svg2, legend2);
    const names = {{ {salon!r}: "Oturma odasi", {mutfak!r}: "Kiler" }};
    for (const a of body.areas) delete a.area_name;  // so the chart asks nameOf
    w.renderWalktestSiteChart(body, svg, legend, (id) => names[id]);
    w.renderWalktestAreaChart(body.areas[1].report, svg2, legend2);
    await wait(() => svg.querySelector("polyline, circle") && svg2.querySelector("polyline, circle"));
    out.names = [...svg.querySelectorAll("text")].map((t) => t.textContent).filter((x) => /[A-Za-z]{{4}}/.test(x));
    out.legend = legend.children.length;
    out.legend2 = legend2.children.length;
    out.pageSite = d.getElementById("walktests-site-chart").childNodes.length;
    out.pageArea = d.getElementById("walktests-area-chart").childNodes.length;
""")
    assert "Oturma odasi" in out["names"] and "Kiler" in out["names"]
    assert out["legend"] == 3 and out["legend2"] == 4
    assert out["pageSite"] == 0 and out["pageArea"] == 0


# --- the status badge ---------------------------------------------------------------------


def test_every_session_status_has_a_style():
    """A session's badge gets the class "status-" + its status. Every status
    a session can have on disk (recording.SESSION_STATUSES), the one a reader
    infers (run_state.INTERRUPTED) and the page's own "unreadable" badge has
    a rule in the page's <style>: "stopped" had none, neutral by omission."""
    import re
    from pathlib import Path

    import glimta
    from glimta.core.recording import SESSION_STATUSES
    from glimta.core.run_state import INTERRUPTED

    page = (Path(glimta.__file__).parent / "web" / "static" / "index.html").read_text(encoding="utf-8")
    style = page[page.index("<style>"):page.index("</style>")]
    assert 'span.className = "status-badge status-" + status;' in page
    assert '_statusBadge("unreadable")' in page
    for status in (*SESSION_STATUSES, INTERRUPTED, "unreadable"):
        assert re.search(r"^\s*\.status-%s \{ [^}]+\}" % re.escape(status), style, re.M), status
        assert f'case "{status}": return t("web.history_status_{status}");' in page, status
