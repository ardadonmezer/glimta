"""The AI analysis page's data cards with charts and its request
boxes, driven in a headless browser against the real server; the fake
licence server answers /v1/hedy. The page's own fetch is wrapped to count
what it asks for."""

from __future__ import annotations

import shutil
import time

import pytest
from fastapi.testclient import TestClient

from glimta import i18n
from glimta.core import hedy_store
from glimta.core.recording import scans_root
from glimta.web import autoscan

from browser_run import page_clock

from test_hedy_api import activated, error, hedy_calls, ok, post
from test_hedy_attach import (  # noqa: F401  (fixtures used by name)
    _no_proxy_from_the_environment,
    licence_server,
    said,
    server,
    write_session,
)
from test_hedy_page import answer, hedy_app
from test_page_pins import render

# Open the first conversation in the list and count the page's requests.
OPEN = """
    const calls = [];
    const realFetch = w.fetch.bind(w);
    w.fetch = (url, options) => { calls.push(((options && options.method) || "GET") + " " + url); return realFetch(url, options); };
    await wait(() => d.querySelector("#hedy-list .hedy-open"));
    d.querySelector("#hedy-list .hedy-open").click();
    await wait(() => d.querySelector("#hedy-items > li"));
    const box = () => d.querySelector(".hedy-request-box");
    const click = (root, text) => [...root.querySelectorAll("button")].find((b) => b.textContent === text).click();
    const gets = () => calls.filter((c) => /^GET \\/api\\/hedy\\/conversations\\/[0-9a-f]{32}$/.test(c)).length;
"""

# The waits and budgets of the measuring tests below are page time: under
# --virtual-time-budget the page's clock runs ahead whenever it idles
# between polls, while what it waits for - a measurement, the server's
# answer - runs on the real server. A 30 s page-time wait once ended after
# about 3 s of real time (7 failures in 10 runs of a test alone, on
# Windows). So they are long: page time costs no real time while the page
# is quick, and at most the budget when it is broken.
#
# How long a series takes is the machine's: with scans of 3 s even a long wait
# ran out after a second or two of real time. A test that waits for the end of
# one asks the server for it first (served_when): page time stands still while
# a request is open. What the page then shows is still its own polling's.


def served_when(app, done, limit_s=60.0) -> str:
    """A path of `app` that answers once `done()` is true - or after
    `limit_s`, so that a page waiting for what never comes fails by its own
    wait. Asked for with the harness's fetch, which no test counts. A file that
    cannot be read just now (Windows, while it is replaced) is "not yet"."""
    def is_done() -> bool:
        try:
            return done()
        except (OSError, hedy_store.ConversationUnreadable):
            return False

    @app.get("/when-done")
    def when_done() -> dict:
        until = time.monotonic() + limit_s
        while not is_done() and time.monotonic() < until:
            time.sleep(0.1)
        return {}

    return "/when-done"


def conversation(app, server, reply, text="first", attach=None):
    server.answer("POST", "/v1/hedy", 200, ok(reply))
    body = {"text": text}
    if attach:
        body["attach"] = attach
    response = post(TestClient(app), "/api/hedy/turn", body)
    assert response.status_code == 200, response.text
    return response.json()["id"]


def measurement(mode="single", **params):
    return {"tool_request": {"id": "m1", "tool": "new_measurement", "reason": "To see bvj now.",
                             "params": {"mode": mode, "instruction": None, **params}}}


# --- data cards -------------------------------------------------------------------------


def test_a_scan_card_opens_its_charts_fetched_once(server):
    activated()
    app, tok = hedy_app()
    cid = conversation(app, server, answer(tok), attach={"kind": "live"})
    server.answer("POST", "/v1/hedy", 200, ok(answer(tok)))
    out = render("/hedy", OPEN + f"""
    const card = d.querySelector(".hedy-user .hedy-card");
    const toggle = [...card.querySelectorAll("button")].find((b) => b.textContent === "Show charts");
    out.closed = card.querySelector(".hedy-charts").hidden;
    out.link = card.querySelector(".hedy-card-actions a");
    toggle.click();
    await wait(() => card.querySelector(".hedy-charts svg g.bell") && card.querySelector(".hedy-charts tbody tr"));
    out.panels = card.querySelectorAll(".hedy-charts section.panel").length;
    out.rows = card.querySelectorAll(".hedy-charts tbody tr").length;
    out.more = card.querySelector(".hedy-charts tfoot button").textContent;
    out.label = toggle.textContent;
    toggle.click();
    out.hidden = card.querySelector(".hedy-charts").hidden;
    toggle.click();
    await settle();
    // the conversation drawn again (a follow-up): the open card is drawn from what it has
    d.getElementById("hedy-text").value = "and now?";
    d.getElementById("hedy-send").click();
    await wait(() => d.querySelectorAll("#hedy-items .hedy-answer").length === 2);
    const again = d.querySelector(".hedy-user .hedy-card");
    await wait(() => again.querySelector(".hedy-charts svg g.bell"));
    out.reopened = !again.querySelector(".hedy-charts").hidden;
    out.cardFetches = calls.filter((c) => c.endsWith("/cards/0")).length;
    out.pagePanels = d.querySelectorAll("#panels section").length;
""", app=app)
    assert out["closed"] is True and out["link"] is None  # a live scan is no record: no page to open
    assert out["panels"] == 3 and out["rows"] == 10 and out["more"] == "Show 10 more"
    assert out["label"] == "Hide charts" and out["hidden"] is True
    assert out["reopened"] is True and out["cardFetches"] == 1 and out["pagePanels"] == 0


def test_a_session_card_and_a_gone_record(server):
    activated()
    app, tok = hedy_app()
    session_id = write_session(scans=3)
    cid = conversation(app, server, answer(tok), attach={"kind": "session", "ref": f"local:{session_id}"})
    out = render("/hedy", OPEN + """
    const card = d.querySelector(".hedy-user .hedy-card");
    out.link = card.querySelector(".hedy-card-actions a").getAttribute("href");
    click(card, "Show charts");
    await wait(() => card.querySelector(".hedy-charts tbody tr") && card.querySelector(".hedy-charts section.panel"));
    out.heads = [...card.querySelectorAll(".hedy-charts thead th")].map((th) => th.textContent);
    out.row = [...card.querySelector(".hedy-charts tbody tr").children].map((td) => td.textContent);
""", app=app)
    assert out["link"] == "/history#/history/" + __import__("urllib.parse").parse.quote(f"local:{session_id}", safe="")
    assert out["heads"] == ["Network", "Seen", "Band", "Channel", "Mean signal", "Min-max", "Own network"]
    assert out["row"][0] in ("Ev Agi", "Komsu 5G") and out["row"][1] == "3/3"
    shutil.rmtree(scans_root() / session_id)
    gone = render("/hedy", OPEN + """
    const card = d.querySelector(".hedy-user .hedy-card");
    click(card, "Show charts");
    await wait(() => card.querySelector(".hedy-charts p.meta:not(.loading)"));
    out.note = card.querySelector(".hedy-charts p.meta").textContent;
    out.items = d.querySelectorAll("#hedy-items > li").length;
""", app=app)
    assert gone["note"] == "This record is no longer on this computer, so its charts can't be shown."
    assert gone["items"] == 2


# --- request boxes ----------------------------------------------------------------------


def test_approve_a_single_measurement(server):
    activated()
    app, tok = hedy_app()
    conversation(app, server, measurement())
    server.answer("POST", "/v1/hedy", 200, ok(said("Measured: network_1 is fine.")))
    out = render("/hedy", OPEN + """
    out.estimate = box().querySelector(".hedy-estimate").textContent;
    out.buttons = [...box().querySelectorAll("button")].map((b) => b.textContent);
    click(box(), "Approve");
    await wait(() => d.querySelectorAll("#hedy-items .hedy-answer").length === 1);
    out.state = box().querySelector(".hedy-request-state").textContent;
    out.result = d.querySelector(".hedy-tool-result p").textContent;
    out.resultCard = Boolean(d.querySelector(".hedy-tool-result .hedy-card"));
""", app=app)
    assert out["estimate"] == "One measurement, about half a minute."
    assert out["buttons"] == ["Approve", "Decline"]
    assert out["state"] == "Answered" and out["result"] == "Measurement sent to Hedy." and out["resultCard"] is True
    assert hedy_calls(server)[-1]["json"]["conversation"][-1]["result"] == "completed"


def test_decline(server):
    activated()
    app, _ = hedy_app()
    conversation(app, server, measurement())
    server.answer("POST", "/v1/hedy", 200, ok(said("Fine.")))
    out = render("/hedy", OPEN + """
    click(box(), "Decline");
    await wait(() => d.querySelector(".hedy-answer"));
    out.state = box().querySelector(".hedy-request-state").textContent;
    out.result = d.querySelector(".hedy-tool-result p").textContent;
""", app=app)
    assert out == {"state": "Declined", "result": "You declined."}


def test_unavailable_keeps_the_box_with_its_text(server):
    activated()
    app, _ = hedy_app()
    conversation(app, server, measurement())
    assert app.state.scan_activity.acquire("snapshot")
    calls = len(hedy_calls(server))
    out = render("/hedy", OPEN + """
    click(box(), "Approve");
    await wait(() => box().querySelector(".hedy-box-error"));
    out.error = box().querySelector(".hedy-box-error").textContent;
    out.state = box().querySelector(".hedy-request-state").textContent;
    out.buttons = [...box().querySelectorAll("button")].map((b) => b.textContent);
""", app=app)
    assert out["error"] == "Another measurement is running. Approve again when it has finished."
    assert out["state"] == "Waiting for your answer" and out["buttons"] == ["Approve", "Decline"]
    assert len(hedy_calls(server)) == calls


def test_a_series_measures_polls_and_stops_polling_when_done(server, monkeypatch):
    # No wait between turns: the browser's clock is virtual (it jumps while the
    # page only waits), so a series that takes real seconds would outrun no
    # wait here; the approve answer already shows the request measuring.
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 0.0)
    activated()
    app, _ = hedy_app()
    cid = conversation(app, server, measurement("series", count=3, interval_s=30))
    server.answer("POST", "/v1/hedy", 200, ok(said("Steady over the series.")))
    ended = served_when(app, lambda: hedy_store.load(cid).measurement is None)
    out = render("/hedy", OPEN + f"const ended = {ended!r};" + """
    out.estimate = box().querySelector(".hedy-estimate").textContent;
    click(box(), "Approve");
    await wait(() => box() && box().querySelector(".hedy-request-state").textContent.startsWith("Measuring"));
    out.measuring = box().querySelector(".hedy-request-state").textContent;
    out.stop = [...box().querySelectorAll("button")].map((b) => b.textContent);
    d.getElementById("hedy-text").value = "and?";
    d.getElementById("hedy-send").click();
    out.composer = d.getElementById("hedy-error").textContent;
    await fetch(ended);
    await wait(() => d.querySelector(".hedy-answer"), 600000);
    const polls = gets();
    await new Promise((r) => setTimeout(r, 300000));
    out.pollsAfter = gets() - polls;
    out.polls = polls;
    out.result = d.querySelector(".hedy-tool-result p").textContent;
""", app=app, budget=1200000)
    assert out["estimate"] == "3 scans, one every 30 seconds; about 2m in total."
    assert out["measuring"].startswith("Measuring: scan ") and " of 3, finished around " in out["measuring"]
    assert out["stop"] == ["Stop measuring"]
    assert out["composer"] == "A measurement for Hedy is running. Stop it or wait until it has finished."
    assert out["polls"] >= 1 and out["pollsAfter"] == 0
    assert out["result"] == "Measurement sent to Hedy."
    assert [c["json"]["conversation"][-1].get("text") for c in hedy_calls(server)][-1] is None  # no "and?" sent


def test_the_estimate_of_a_series_says_the_plan_not_the_asked_numbers(server):
    """20 scans every 120 s is 40 minutes, and 120 s is no interval the app
    offers: the series will be 8 scans every 5 minutes, and that is what the
    box says before Approve. The numbers come with the request
    (item.plan); the page has no rounding of its own."""
    activated()
    app, _ = hedy_app()
    conversation(app, server, measurement("series", count=20, interval_s=120))
    out = render("/hedy", OPEN + """
    out.estimate = box().querySelector(".hedy-estimate").textContent;
    out.buttons = [...box().querySelectorAll("button")].map((b) => b.textContent);
""", app=app)
    assert out["estimate"] == "8 scans, one every 5 min; about 40m in total."
    assert out["buttons"] == ["Approve", "Decline"]


def test_stop_measuring_sends_the_partial_result(server, monkeypatch):
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 1000.0)  # the first scan, then a long wait
    activated()
    app, _ = hedy_app()
    conversation(app, server, measurement("series", count=4, interval_s=30))
    server.answer("POST", "/v1/hedy", 200, ok(said("Partial.")))
    out = render("/hedy", OPEN + """
    click(box(), "Approve");
    await wait(() => box() && [...box().querySelectorAll("button")].some((b) => b.textContent === "Stop measuring"));
    await new Promise((r) => setTimeout(r, 6000));
    click(box(), "Stop measuring");
    await wait(() => d.querySelector(".hedy-answer"), 300000);
    out.result = d.querySelector(".hedy-tool-result p").textContent;
""", app=app, budget=600000)
    assert out["result"] in ("Part of the measurement was sent to Hedy.", "The measurement failed.")
    assert hedy_calls(server)[-1]["json"]["conversation"][-1]["result"] in ("partial", "failed")
    assert not app.state.autoscan.active


def test_result_ready_is_sent_with_send_to_hedy(server, monkeypatch):
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 0.0)
    activated()
    app, _ = hedy_app()
    cid = conversation(app, server, measurement("series", count=2, interval_s=30))
    server.answer_in_turn("POST", "/v1/hedy", (503, error("upstream_unavailable")), (200, ok(said("Got it."))))
    kept = served_when(app, lambda: hedy_store.load(cid).pending_result is not None)
    out = render("/hedy", OPEN + f"const kept = {kept!r};" + """
    click(box(), "Approve");
    await wait(() => box() && box().querySelector(".hedy-request-state").textContent.startsWith("Measuring"));
    await fetch(kept);
    await wait(() => box() && box().querySelector(".hedy-request-state").textContent.startsWith("Result ready"), 300000);
    out.state = box().querySelector(".hedy-request-state").textContent;
    out.error = box().querySelector(".hedy-box-error").textContent;
    click(box(), "Send to Hedy");
    await wait(() => d.querySelector(".hedy-answer"), 300000);
    out.after = box().querySelector(".hedy-request-state").textContent;
""", app=app, budget=600000)
    assert out["state"] == "Result ready to send The measurement is finished but could not be sent to Hedy yet."
    assert out["error"] == "Hedy can't be reached right now. Your scans are not affected. Please try again in a moment."
    assert out["after"] == "Answered"


def test_a_past_scan_request_picks_a_record(server):
    activated()
    app, _ = hedy_app()
    session_id = write_session(scans=3)
    conversation(app, server, {"tool_request": {"id": "p1", "tool": "past_scan", "reason": "To compare.",
                                                "params": {"what": "session", "looking_for": "drops"}}})
    server.answer("POST", "/v1/hedy", 200, ok(said("The session looks steady.")))
    out = render("/hedy", OPEN + """
    out.title = box().querySelector("p").textContent;
    out.buttons = [...box().querySelectorAll("button")].map((b) => b.textContent);
    click(box(), "Choose a record");
    await wait(() => box().querySelector(".hedy-picker-list button"));
    out.entries = [...box().querySelectorAll(".hedy-picker-list button")].map((b) => b.textContent);
    box().querySelector(".hedy-picker-list button").click();
    await wait(() => d.querySelector(".hedy-answer"));
    out.state = box().querySelector(".hedy-request-state").textContent;
""", app=app)
    assert out["title"] == "Hedy asks for a recorded auto-scan session"
    assert out["buttons"] == ["Choose a record", "Decline"]
    entry = out["entries"][0].replace("\xa0", " ")
    assert len(out["entries"]) == 1 and "3 scans" in entry and "completed" in entry
    assert out["state"] == "Answered"
    sent = hedy_calls(server)[-1]["json"]["conversation"][-1]
    assert sent["result"] == "completed" and "session" in sent["data"]


def test_no_polling_when_nothing_measures(server):
    activated()
    app, tok = hedy_app()
    conversation(app, server, answer(tok))
    out = render("/hedy", OPEN + """
    const before = gets();
    await new Promise((r) => setTimeout(r, 300000));
    out.polls = gets() - before;
""", app=app, budget=600000)
    assert out["polls"] == 0


def test_snapshot_and_walktest_cards_draw_and_link(server):
    from glimta.core.snapshots import create_area, create_site

    from test_hedy_attach import write_snapshot, write_walktest

    activated()
    app, tok = hedy_app()
    site_id = create_site("Ev").site_id
    salon = create_area(site_id, "Salon").area_id
    mutfak = create_area(site_id, "Mutfak").area_id
    snapshot_id = write_snapshot(site_id, salon)
    walktest_id = write_walktest(site_id, [salon, mutfak])
    cid = conversation(app, server, answer(tok),
                       attach={"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": snapshot_id})
    server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
    post(TestClient(app), "/api/hedy/turn", {"conversation_id": cid, "text": "and the walk",
                                              "attach": {"kind": "walktest", "site_id": site_id, "walktest_id": walktest_id}})
    out = render("/hedy", OPEN + """
    const cards = [...d.querySelectorAll(".hedy-user .hedy-card")];
    out.links = cards.map((c) => c.querySelector(".hedy-card-actions a").getAttribute("href"));
    for (const c of cards) click(c, "Show charts");
    await wait(() => cards[0].querySelector(".hedy-charts tbody tr") && cards[1].querySelector(".hedy-charts svg polyline, .hedy-charts svg circle"));
    out.snapshotRows = cards[0].querySelectorAll(".hedy-charts tbody tr").length;
    out.snapshotHead = cards[0].querySelector(".hedy-charts thead th").textContent;
    out.walkNames = [...cards[1].querySelectorAll(".hedy-charts svg text")].map((t) => t.textContent);
    out.walkLegend = cards[1].querySelectorAll(".hedy-charts ul li").length;
""", app=app)
    assert out["links"] == [f"/snapshots#/snapshots/{site_id}/{salon}/{snapshot_id}",
                            f"/walktests#/walktests/{site_id}/{walktest_id}"]
    assert out["snapshotRows"] == 3 and out["snapshotHead"] == "Network"
    assert out["walkLegend"] == 3 and "(copy)" in out["walkNames"]


@pytest.mark.parametrize("without, lines", [((3, 4), 2), ((), 1)], ids=["a hole", "no hole"])
def test_a_walktest_card_explains_a_gap_under_its_chart_as_the_walktest_page_does(server, without, lines):
    from glimta.core.snapshots import create_area, create_site

    from test_hedy_attach import write_walktest

    activated()
    app, tok = hedy_app()
    site_id = create_site("Ev").site_id
    walktest_id = write_walktest(site_id, [create_area(site_id, "Salon").area_id], without=without)
    conversation(app, server, answer(tok), attach={"kind": "walktest", "site_id": site_id, "walktest_id": walktest_id})
    out = render("/hedy", OPEN + """
    const card = d.querySelector(".hedy-user .hedy-card");
    click(card, "Show charts");
    await wait(() => card.querySelector(".hedy-charts svg polyline"));
    out.lines = card.querySelectorAll(".hedy-charts svg polyline.walktest-line").length;
    const note = card.querySelector(".hedy-charts .walktest-gap-note");
    out.note = [note.hidden, note.textContent];
""", app=app)
    assert out["lines"] == lines
    assert out["note"] == [lines == 1, i18n.load("en")["web.walktest_gap_note"] if lines > 1 else ""]


# --- buttons are live as soon as nothing is in flight ----------------------------------


def test_approve_is_enabled_right_after_the_answer_arrives(server):
    """A turn whose answer is a request drew its buttons while the
    turn was still marked in flight - disabled until the next redraw."""
    activated()
    app, tok = hedy_app()
    conversation(app, server, answer(tok))
    server.answer("POST", "/v1/hedy", 200, ok(measurement()))
    out = render("/hedy", OPEN + """
    d.getElementById("hedy-text").value = "measure please";
    d.getElementById("hedy-send").click();
    await wait(() => box() && !d.getElementById("hedy-send").disabled);
    out.disabled = [...box().querySelectorAll("button")].map((b) => b.textContent + ":" + b.disabled);
    out.list = [...d.querySelectorAll("#hedy-list button")].filter((b) => b.disabled).length;
    click(box(), "Approve");
    await wait(() => calls.some((c) => c.startsWith("POST /api/hedy/approve")));
    out.approved = true;
""", app=app)
    assert out["disabled"] == ["Approve:false", "Decline:false"]
    assert out["list"] == 0 and out["approved"] is True


def test_stop_is_enabled_while_measuring(server, monkeypatch):
    monkeypatch.setattr(autoscan, "SECONDS_PER_MINUTE", 1000.0)
    activated()
    app, _ = hedy_app()
    conversation(app, server, measurement("series", count=4, interval_s=30))
    server.answer("POST", "/v1/hedy", 200, ok(said("stopped")))
    out = render("/hedy", OPEN + """
    click(box(), "Approve");
    await wait(() => box() && [...box().querySelectorAll("button")].some((b) => b.textContent === "Stop measuring"));
    await new Promise((r) => setTimeout(r, 6000));  // a poll redraws the box meanwhile
    const stop = [...box().querySelectorAll("button")].find((b) => b.textContent === "Stop measuring");
    out.stop = stop.disabled;
    stop.click();
    await wait(() => calls.some((c) => c.startsWith("POST /api/hedy/cancel")));
    await wait(() => d.querySelector(".hedy-answer"), 300000);
    out.cancelled = true;
""", app=app, budget=600000)
    assert out["stop"] is False and out["cancelled"] is True


def test_cards_show_a_record_by_its_start_time(server):
    """A snapshot or session card showed its last scan's time; the
    picker, the chip and the record's own page show its start. Cards show
    start-end (local), a scan card its scan time."""
    from glimta.core.snapshots import create_area, create_site

    from test_hedy_attach import write_snapshot

    activated()
    app, tok = hedy_app()
    site_id = create_site("Ev").site_id
    salon = create_area(site_id, "Salon").area_id
    snapshot_id = write_snapshot(site_id, salon)  # 11:00:00Z to 11:00:30Z, last scan 11:00:09Z
    session_id = write_session(scans=3)            # 08:00:00Z to 08:15:00Z, last scan 08:10:00Z
    cid = conversation(app, server, answer(tok),
                       attach={"kind": "snapshot", "site_id": site_id, "area_id": salon, "snapshot_id": snapshot_id})
    for attach in ({"kind": "session", "ref": f"local:{session_id}"}, {"kind": "scan", "ref": f"local:{session_id}/2"}):
        server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
        post(TestClient(app), "/api/hedy/turn", {"conversation_id": cid, "text": "and", "attach": attach})
    out = render("/hedy", OPEN + """
    out.lines = [...d.querySelectorAll(".hedy-user .hedy-card > p.meta")].map((p) => p.textContent);
""", app=app)
    snapshot, session, scan = out["lines"]
    # in the zone the page reports (Europe/Stockholm: UTC+2 in September)
    def at(stamp, fmt="%Y-%m-%d %H:%M:%S"):
        return page_clock(f"2026-09-29T{stamp}+00:00").strftime(fmt)

    assert f"{at('11:00:00')}-{at('11:00:30', '%H:%M:%S')}" in snapshot and at("11:00:09", "%H:%M:%S") not in snapshot
    assert f"{at('08:00:00')}-{at('08:15:00', '%H:%M:%S')}" in session and at("08:10:00", "%H:%M:%S") not in session
    assert at("08:05:00") in scan
