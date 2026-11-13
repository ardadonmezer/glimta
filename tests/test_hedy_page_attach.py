"""The AI analysis page's attach menu, record picker and preview (B5c-3),
in a headless browser against the real server; the fake licence server
answers /v1/hedy."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from glimta.core.recording import write_manual_scan
from glimta.core.snapshots import create_area, create_site

from test_hedy_api import activated, hedy_calls, ok
from test_hedy_attach import (  # noqa: F401  (fixtures used by name)
    _net,
    _no_proxy_from_the_environment,
    _scan,
    licence_server,
    said,
    server,
    write_session,
    write_snapshot,
    write_walktest,
)
from test_hedy_page import READY, hedy_app
from test_page_pins import render

_MAC = re.compile(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")

ATTACH = """
    const attachKind = async (kind, pick) => {
      d.getElementById("hedy-attach-button").click();
      d.querySelector('#hedy-attach-menu button[data-kind="' + kind + '"]').click();
      if (kind === "live") return;
      await wait(() => d.querySelector("#hedy-attach-picker .hedy-picker-list button, #hedy-attach-picker p.meta:not(.loading)"));
      const buttons = [...d.querySelectorAll("#hedy-attach-picker .hedy-picker-list button")];
      (pick ? buttons.find(pick) : buttons[0]).click();
    };
    const chip = () => d.getElementById("hedy-attachment").hidden ? null : d.getElementById("hedy-attachment-label").textContent;
    const send = async (text) => {
      const answers = d.querySelectorAll("#hedy-items .hedy-answer").length;
      d.getElementById("hedy-text").value = text;
      d.getElementById("hedy-send").click();
      await wait(() => d.querySelectorAll("#hedy-items .hedy-answer").length === answers + 1);
    };
"""


def records():
    site_id = create_site("Ev").site_id
    salon = create_area(site_id, "Salon").area_id
    mutfak = create_area(site_id, "Mutfak").area_id
    write_manual_scan(_scan(datetime(2026, 9, 28, 9, 0, tzinfo=timezone.utc), [_net("02:00:00:00:00:01", "Kafe")]),
                      ["json"], datetime(2026, 9, 28, 11, 0))
    write_session(scans=3)
    write_snapshot(site_id, salon)
    write_walktest(site_id, [salon, mutfak])


def test_every_kind_attaches_through_the_menu_and_is_sent(server):
    activated()
    app, _ = hedy_app()
    records()
    server.answer_in_turn("POST", "/v1/hedy", *[(200, ok(said(f"answer {i}"))) for i in range(5)])
    out = render("/hedy", READY + ATTACH + """
    out.menu = [...d.querySelectorAll("#hedy-attach-menu button")].map((b) => b.textContent);
    out.chips = [];
    out.pickers = {};
    for (const kind of ["live", "scan", "session", "snapshot", "walktest"]) {
      if (kind !== "live") {
        d.getElementById("hedy-attach-button").click();
        d.querySelector('#hedy-attach-menu button[data-kind="' + kind + '"]').click();
        await wait(() => d.querySelector("#hedy-attach-picker .hedy-picker-list button"));
        out.pickers[kind] = [...d.querySelectorAll("#hedy-attach-picker .hedy-picker-list button")].map((b) => b.textContent);
        const buttons = [...d.querySelectorAll("#hedy-attach-picker .hedy-picker-list button")];
        (kind === "scan" ? buttons.find((b) => !b.textContent.startsWith("Latest scan")) : buttons[0]).click();
      } else {
        await attachKind("live");
      }
      out.chips.push(chip());
      await send("what about this " + kind + "?");
      out["after_" + kind] = chip();
    }
""", app=app, budget=60000)
    assert out["menu"] == ["Latest scan", "Recorded scan", "Auto-scan session", "Snapshot", "Walk-test"]
    assert out["chips"][0] == "Attached: Latest scan"
    assert out["chips"][1].startswith("Attached: Recorded scan · ")
    assert out["chips"][2].startswith("Attached: Auto-scan session · ")
    assert out["chips"][3].startswith("Attached: Snapshot · Ev / Salon · ")
    assert out["chips"][4].startswith("Attached: Walk-test · Ev · Salon, Mutfak · ")
    assert all(out["after_" + k] is None for k in ("live", "scan", "session", "snapshot", "walktest"))
    assert out["pickers"]["scan"][0].startswith("Latest scan")  # the live one first, then the records
    kinds = [call["json"]["kind"] for call in hedy_calls(server)]
    assert kinds == ["scan", "scan", "session", "snapshot", "walktest"]
    blocks = [call["json"]["conversation"][-1]["data"] for call in hedy_calls(server)]
    assert "link" in blocks[0] and "link" not in blocks[1]  # the live scan, then a recorded one


def test_one_attachment_per_message(server):
    activated()
    app, _ = hedy_app()
    write_session(scans=3)
    server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
    out = render("/hedy", READY + ATTACH + """
    await attachKind("live");
    await attachKind("session");
    out.chips = [...d.querySelectorAll("#hedy-attachment .tag")].map((t) => t.textContent);
    await send("which one?");
""", app=app)
    assert len(out["chips"]) == 1 and out["chips"][0].startswith("Attached: Auto-scan session")
    assert hedy_calls(server)[-1]["json"]["kind"] == "session"


def test_remove_and_an_empty_picker(server):
    activated()
    app, _ = hedy_app()
    server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
    out = render("/hedy", READY + ATTACH + """
    await attachKind("live");
    d.getElementById("hedy-attachment-remove").click();
    out.chip = chip();
    d.getElementById("hedy-attach-button").click();
    d.querySelector('#hedy-attach-menu button[data-kind="walktest"]').click();
    await wait(() => d.querySelector("#hedy-attach-picker p.meta:not(.loading)"));
    out.empty = d.querySelector("#hedy-attach-picker p.meta").textContent;
    await send("no data");
""", app=app)
    assert out["chip"] is None and out["empty"] == "Nothing of this kind is recorded yet."
    assert "data" not in hedy_calls(server)[-1]["json"]["conversation"][-1]


def test_the_preview_is_the_tokenised_body_that_is_sent_next(server):
    activated()
    app, _ = hedy_app()
    server.answer("POST", "/v1/hedy", 200, ok(said("ok")))
    out = render("/hedy", READY + ATTACH + """
    d.getElementById("hedy-preview").click();
    out.empty = { shown: !d.getElementById("hedy-preview-panel").hidden,
                  text: d.getElementById("hedy-preview-empty").hidden ? null : d.getElementById("hedy-preview-empty").textContent };
    d.getElementById("hedy-preview-close").click();
    out.closed = d.getElementById("hedy-preview-panel").hidden;
    await attachKind("live");
    d.getElementById("hedy-text").value = "Why is bvj slower than HauMfqt? 04:d9:f5:83:7a:50";
    d.getElementById("hedy-preview").click();
    await wait(() => !d.getElementById("hedy-preview-body").hidden);
    out.title = d.getElementById("hedy-preview-title").textContent;
    out.explain = d.getElementById("hedy-preview-text").textContent;
    out.pre = d.getElementById("hedy-preview-body").textContent;
    out.scroll = w.getComputedStyle(d.getElementById("hedy-preview-body")).overflowY;
    d.getElementById("hedy-send").click();
    await wait(() => d.querySelector("#hedy-items .hedy-answer"));
    out.afterSend = d.getElementById("hedy-preview-panel").hidden;
""", app=app)
    assert out["empty"] == {"shown": True, "text": "Write a question or attach data to see the request."}
    assert out["closed"] is True
    assert out["title"] == "What would be sent to Hedy"
    assert out["explain"].startswith("This is the exact request, with placeholders")
    pre = out["pre"]
    for name in ("bvj", "HauMfqt", "JnlqeItwt-786A", "#Eephi-58E9D0", "wlx025a563e91c4", "wlp7s0"):
        assert json.dumps(name) not in pre and f" {name} " not in pre and f" {name}?" not in pre, name
    assert not _MAC.search(pre)
    assert out["scroll"] == "auto"
    assert json.loads(pre) == hedy_calls(server)[-1]["json"]
    assert out["afterSend"] is True


# --- B5e 7: a way back out of the picker ---------------------------------------------------


def test_the_attach_picker_has_back_cancel_and_escape(server):
    activated()
    app, _ = hedy_app()
    records()
    out = render("/hedy", READY + ATTACH + """
    const shown = (id) => !d.getElementById(id).hidden;
    const pickerButtons = () => [...d.querySelectorAll("#hedy-attach-picker .hedy-picker-actions button")].map((b) => b.textContent);
    d.getElementById("hedy-attach-button").click();
    d.querySelector('#hedy-attach-menu button[data-kind="snapshot"]').click();
    await wait(() => d.querySelector("#hedy-attach-picker .hedy-picker-list button"));
    out.buttons = pickerButtons();
    // Back: the menu again, to choose another kind
    [...d.querySelectorAll("#hedy-attach-picker .hedy-picker-actions button")].find((b) => b.textContent === "Back").click();
    out.back = { picker: shown("hedy-attach-picker"), menu: shown("hedy-attach-menu") };
    d.querySelector('#hedy-attach-menu button[data-kind="session"]').click();
    await wait(() => d.querySelector("#hedy-attach-picker .hedy-picker-list button"));
    out.sessionList = d.querySelector("#hedy-attach-picker .hedy-picker-list button").textContent;
    // Cancel: nothing attached, picker and menu closed
    [...d.querySelectorAll("#hedy-attach-picker .hedy-picker-actions button")].find((b) => b.textContent === "Cancel").click();
    out.cancel = { picker: shown("hedy-attach-picker"), menu: shown("hedy-attach-menu"), chip: chip() };
    // Escape closes it the same way
    d.getElementById("hedy-attach-button").click();
    d.querySelector('#hedy-attach-menu button[data-kind="walktest"]').click();
    await wait(() => d.querySelector("#hedy-attach-picker .hedy-picker-list button"));
    d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    out.escape = { picker: shown("hedy-attach-picker"), menu: shown("hedy-attach-menu"), chip: chip() };
    // the "Attach data" button toggles its menu closed
    d.getElementById("hedy-attach-button").click();
    out.menuOpen = shown("hedy-attach-menu");
    d.getElementById("hedy-attach-button").click();
    out.menuClosed = !shown("hedy-attach-menu");
""", app=app)
    assert out["buttons"] == ["Back", "Cancel"]
    assert out["back"] == {"picker": False, "menu": True}
    assert "scans" in out["sessionList"].replace("\xa0", " ")
    assert out["cancel"] == {"picker": False, "menu": False, "chip": None}
    assert out["escape"] == {"picker": False, "menu": False, "chip": None}
    assert out["menuOpen"] is True and out["menuClosed"] is True


def test_the_request_box_picker_cancels_back_to_the_box(server):
    from test_hedy_page_cards import OPEN, conversation

    activated()
    app, _ = hedy_app()
    write_session(scans=3)
    conversation(app, server, {"tool_request": {"id": "p1", "tool": "past_scan", "reason": "To compare.",
                                                "params": {"what": "session", "looking_for": "drops"}}})
    calls = len(hedy_calls(server))
    out = render("/hedy", OPEN + """
    click(box(), "Choose a record");
    await wait(() => box().querySelector(".hedy-picker-list button"));
    out.inside = [...box().querySelectorAll(".hedy-picker-actions button")].map((b) => b.textContent);
    click(box().querySelector(".hedy-picker-actions"), "Cancel");
    out.after = { picker: Boolean(box().querySelector(".hedy-picker")),
                  buttons: [...box().querySelectorAll("button")].map((b) => b.textContent),
                  state: box().querySelector(".hedy-request-state").textContent };
    click(box(), "Choose a record");
    await wait(() => box().querySelector(".hedy-picker-list button"));
    d.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    out.escaped = Boolean(box().querySelector(".hedy-picker"));
    out.posts = calls.filter((c) => c.startsWith("POST")).length;
""", app=app)
    assert out["inside"] == ["Cancel"]
    assert out["after"] == {"picker": False, "buttons": ["Choose a record", "Decline"], "state": "Waiting for your answer"}
    assert out["escaped"] is False and out["posts"] == 0
    assert len(hedy_calls(server)) == calls
