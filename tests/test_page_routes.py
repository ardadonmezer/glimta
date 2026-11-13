"""Deep links: a Snapshots area summary with one snapshot marked, and a
History record, opened by the page's address - with back and forward - as
a Hedy card's "Open in its page" uses them."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import quote

from glimta.core.recording import write_manual_scan
from glimta.core.snapshots import DEFAULT_SITE_ID, create_area, ensure_default_site

from test_hedy_attach import _net, _scan, write_session, write_snapshot
from test_page_pins import render


def _area_with_two_snapshots():
    ensure_default_site()
    area = create_area(DEFAULT_SITE_ID, "Salon").area_id
    first = write_snapshot(DEFAULT_SITE_ID, area, started=datetime(2026, 9, 29, 11, 0, 0))
    second = write_snapshot(DEFAULT_SITE_ID, area, started=datetime(2026, 9, 30, 11, 0, 0))
    return area, first, second


def test_a_snapshot_link_opens_its_area_summary_with_the_snapshot_marked():
    area, first, second = _area_with_two_snapshots()
    out = render(f"/snapshots#/snapshots/{DEFAULT_SITE_ID}/{area}/{first}", """
    await wait(() => d.querySelector("#snapshots-sources-table tbody tr") && !d.getElementById("snapshots-summary").hidden);
    out.title = d.getElementById("snapshots-summary-title").textContent;
    out.marked = [...d.querySelectorAll("#snapshots-sources-table tbody tr.hl")].map((tr) => tr.querySelector("td").title);
    out.rows = d.querySelectorAll("#snapshots-sources-table tbody tr").length;
    // the crumb: back to the list, the address without the record
    d.getElementById("snapshots-crumb-root").click();
    await wait(() => !d.getElementById("snapshots-areas").hidden && d.querySelector("#snapshots-list tbody tr"));
    out.listHash = w.location.hash;
    out.summaryHidden = d.getElementById("snapshots-summary").hidden;
    // back: the summary again
    w.history.back();
    await wait(() => !d.getElementById("snapshots-summary").hidden && d.querySelector("#snapshots-sources-table tbody tr"));
    out.backHash = w.location.hash;
    // Details from the list pushes the area's own address
    w.history.forward();
    await wait(() => !d.getElementById("snapshots-areas").hidden && d.querySelector("#snapshots-list tbody tr"));
    [...d.querySelectorAll("#snapshots-list tbody tr button")].find((b) => b.textContent === "Details").click();
    await wait(() => !d.getElementById("snapshots-summary").hidden);
    out.detailsHash = w.location.hash;
""")
    # the first snapshot (2026-09-29 11:00 UTC) is the one marked
    assert out["title"] == "Salon" and out["rows"] == 2 and out["marked"] == ["2026-09-29T11:00:00+00:00"]
    assert out["listHash"] == "" and out["summaryHidden"] is True
    assert out["backHash"] == f"#/snapshots/{DEFAULT_SITE_ID}/{area}/{first}"
    assert out["detailsHash"] == f"#/snapshots/{DEFAULT_SITE_ID}/{area}"


def test_a_snapshot_link_to_nothing_says_so_and_the_page_works():
    ensure_default_site()
    # An area with nothing behind it: the page's own rule for a stale
    # Details click - the area list, not an empty summary.
    out = render(f"/snapshots#/snapshots/{DEFAULT_SITE_ID}/no-such-area", """
    await wait(() => !d.getElementById("snapshots-areas").hidden && !d.querySelector("#snapshots-list .loading"));
    out.list = !d.getElementById("snapshots-areas").hidden;
    out.summary = d.getElementById("snapshots-summary").hidden;
""")
    assert out["list"] is True and out["summary"] is True
    unknown_site = render("/snapshots#/snapshots/no-such-site/salon", """
    await wait(() => !d.getElementById("snapshots-summary-error").hidden);
    out.error = d.getElementById("snapshots-summary-error").textContent;
""")
    assert unknown_site["error"]


def test_a_history_link_opens_a_session_at_its_scan_and_back_goes_to_the_list():
    session_id = write_session(scans=3)
    ref = quote(f"local:{session_id}/2", safe="")
    out = render(f"/history#/history/{ref}", """
    await wait(() => !d.getElementById("history-selected").hidden && d.querySelector("#table tbody tr"));
    out.scrub = d.getElementById("scrub").value;
    out.scrubShown = !d.getElementById("history-scrub").hidden;
    d.getElementById("history-crumb-root").click();
    await wait(() => !d.getElementById("history").hidden);
    out.listHash = w.location.hash;
    w.history.back();
    await wait(() => !d.getElementById("history-selected").hidden);
    out.backHash = decodeURIComponent(w.location.hash);
""")
    assert out["scrub"] == "2" and out["scrubShown"] is True
    assert out["listHash"] == "" and out["backHash"] == f"#/history/local:{session_id}/2"


def test_a_history_link_opens_a_single_scan_and_an_unknown_one_says_not_found():
    write_manual_scan(_scan(datetime(2026, 9, 28, 9, 0), [_net("02:00:00:00:00:01", "Kafe")]),
                      ["json"], datetime(2026, 9, 28, 11, 0))
    ref = quote("manual:2026-09-28_11-00-00.json", safe="")
    out = render(f"/history#/history/{ref}", """
    await wait(() => !d.getElementById("history-selected").hidden && d.querySelector("#table tbody tr"));
    out.subtitle = d.getElementById("history-selected-subtitle").textContent;
    out.scrubShown = !d.getElementById("history-scrub").hidden;
""")
    assert "1 network" in out["subtitle"].replace("\xa0", " ") and out["scrubShown"] is False
    missing = render("/history#/history/" + quote("manual:no-such.json", safe=""), """
    await wait(() => !d.getElementById("history-open-error").hidden);
    out.error = d.getElementById("history-open-error").textContent;
""")
    assert missing["error"] == "No saved scan matches that reference."


def test_opening_a_record_from_the_list_puts_it_in_the_address():
    session_id = write_session(scans=3)
    out = render("/history", f"""
    await wait(() => d.querySelector('#history-body button[data-ref="local:{session_id}"]:not(:disabled)'));
    d.querySelector('#history-body button[data-ref="local:{session_id}"]').click();
    await wait(() => !d.getElementById("history-selected").hidden);
    out.hash = decodeURIComponent(w.location.hash);
""")
    assert out["hash"] == f"#/history/local:{session_id}"
