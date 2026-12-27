"""The AI analysis page (/hedy): the Hedy chat screen, driven in a
headless browser against the real server, with the fake licence server
answering /v1/hedy."""

from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient

from glimta.core.hedy_payload import build_scan_payload
from glimta.core.license import HedyLicense
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

from test_hedy_api import activated, error, hedy_calls, ok, post
from test_hedy_attach import (  # noqa: F401  (fixtures used by name)
    _no_proxy_from_the_environment,
    licence_server,
    server,
)
from test_page_pins import render

from browser_run import page_clock

TOKEN = re.compile(r"\b(network|ap|area|card)_\d+\b")
READY = """
    await wait(() => !d.getElementById("hedy-main").hidden && !d.getElementById("hedy-list-empty").hidden
                     || d.querySelector("#hedy-list li"));
"""


def hedy_app(**kwargs):
    """An AI Edition app that has scanned once (the latest scan to attach),
    with the tokens that scan's networks get in a new conversation."""
    app = create_app(MockScanner(), **kwargs)
    app.state.service.scan(None)
    app.state.link_service.link(None)
    _, mapping = build_scan_payload(app.state.service.last_result.networks, link=app.state.link_service.last_link)
    tokens = {"own": mapping.token_for_ssid("bvj"), "other": mapping.token_for_ssid("HauMfqt"),
              "ap": mapping.token_for_bssid(app.state.link_service.last_link.bssid)}
    return app, tokens


def answer(tok, summary="{own} is on a crowded channel."):
    return {"answer": {
        "summary": [{"text": summary.format(**tok), "label": "observed", "sources": []}],
        "observations": [
            {"text": "{other} is stronger on 5 GHz.".format(**tok), "label": "observed", "sources": []},
            {"text": "You said the router is upstairs.", "label": "user", "sources": []},
        ],
        "recommendations": [{"text": "Move closer to {ap}.".format(**tok), "label": "general",
                             "sources": ["wfa-6"]}],
        "uncertainties": [],
    }}


def ok_with_sources(turn):
    body = ok(turn)
    body["sources"] = {"wfa-6": {"title": "Wi-Fi 6", "publisher": "Wi-Fi Alliance",
                                 "url": "https://www.wi-fi.org/discover-wi-fi/wi-fi-certified-6"}}
    return body


ITEMS = """
    const items = () => [...d.querySelectorAll("#hedy-items > li")].map((li) => ({
      cls: li.className,
      text: li.innerText,
      badges: [...li.querySelectorAll(".hedy-badge")].map((b) => b.textContent),
      sections: [...li.querySelectorAll("h3")].map((h) => h.textContent),
      sources: [...li.querySelectorAll(".hedy-sources a")].map((a) => ({ text: a.textContent, href: a.href,
                                                                           target: a.target, rel: a.rel })),
      tags: [...li.querySelectorAll(".hedy-card .tag")].map((t) => t.textContent),
      card: li.querySelector(".hedy-card") ? li.querySelector(".hedy-card p").textContent : null,
      userItem: [...li.querySelectorAll("li")].filter((x) => x.textContent.includes("upstairs"))
                  .map((x) => x.querySelectorAll(".hedy-badge").length),
    }));
"""


# --- the views and the tiers ------------------------------------------------------------


COMMUNITY = """
    await wait(() => !d.getElementById("hedy-community").hidden);
    await wait(() => d.getElementById("hedy-community-subscribe").textContent);
    await settle();
    out.community = d.getElementById("hedy-community").innerText;
    out.state = d.getElementById("hedy-community-state").hidden ? null : d.getElementById("hedy-community-state").textContent;
    out.subscribe = { text: d.getElementById("hedy-community-subscribe").textContent,
                      href: d.getElementById("hedy-community-subscribe").getAttribute("href"),
                      target: d.getElementById("hedy-community-subscribe").target };
    out.link = { text: d.getElementById("hedy-community-link").textContent,
                 href: d.getElementById("hedy-community-link").getAttribute("href") };
    out.main = d.getElementById("hedy-main").hidden;
"""


def test_the_community_page_shows_the_way_to_the_ai_edition_and_calls_no_hedy_route():
    app = create_app(MockScanner())
    out = render("/hedy", COMMUNITY + """
    out.title = d.getElementById("hedy-intro").innerText;
    out.about = d.getElementById("hedy-about-title").textContent;
    out.nav = d.getElementById("nav-hedy").textContent;
    out.navCurrent = d.getElementById("nav-hedy").getAttribute("aria-current");
""", app=app)
    assert "AI analysis is part of the AI Edition." in out["community"]
    assert out["state"] is None  # not activated: no state line
    assert out["subscribe"] == {"text": "Subscribe to AI Edition", "href": "https://glimta.app/buy", "target": "_blank"}
    assert out["link"] == {"text": "Already have a licence key? Activate it on the Licence page.", "href": "/license"}
    assert out["main"] is True
    assert out["title"].startswith("Hedy — your WiFi assistant") and out["about"] == "About Hedy"
    assert out["nav"] == "AI analysis" and out["navCurrent"] == "page"
    assert not [p for p in app.state.seen_paths if p.startswith("/api/hedy")]


def _stored_licence(licence: dict) -> None:
    from datetime import datetime, timezone

    from glimta.core.license_state import LicenseState, save
    from test_license_client import DEVICE, TOKEN

    save(LicenseState(DEVICE, TOKEN, "Desk", licence, datetime.now(timezone.utc).isoformat(timespec="seconds")))


@pytest.mark.parametrize("state, licence, line", [
    ("ended trial", {"kind": "promo", "plan": "promo", "status": "inactive", "promo_ends_at": "2026-10-01T09:30:00Z"},
     "Your trial ended on {date}. Subscribe to keep using AI Edition (Hedy)."),
    ("suspended trial", {"kind": "promo", "plan": "promo", "status": "inactive", "promo_ends_at": "2027-01-15T09:30:00Z"},
     "This trial is not active."),
    ("inactive subscription", {"status": "inactive"},
     "Your subscription is not active. Subscribe again to use Hedy."),
])
def test_the_community_panel_says_the_licence_state(server, state, licence, line):
    from test_hedy_api import LICENSE

    full = {**LICENSE, **licence}
    _stored_licence(full)
    server.answer("GET", "/v1/license", 200, {**full, "server_version": "abc1234"})
    out = render("/hedy", COMMUNITY, app=create_app(MockScanner()))
    if "{date}" in line:  # the end date as the page shows it, in the zone it reports
        line = line.replace("{date}", page_clock(licence["promo_ends_at"]).strftime("%Y-%m-%d"))
    assert out["state"] == line, state
    assert out["subscribe"]["text"] == "Subscribe to AI Edition" and out["subscribe"]["href"] == "https://glimta.app/buy"
    assert out["link"]["href"] == "/license" and out["main"] is True


def test_the_about_note_links_out_like_every_external_link():
    app = create_app(MockScanner())
    out = render("/hedy", """
    await wait(() => d.getElementById("hedy-about-link").href);
    const link = d.getElementById("hedy-about-link");
    out.link = { href: link.href, target: link.target, rel: link.rel, text: link.textContent };
    out.text = d.getElementById("hedy-about-text").textContent;
    out.open = d.getElementById("hedy-about").open;
""", app=app)
    assert out["link"] == {"href": "https://en.wikipedia.org/wiki/Hedy_Lamarr", "target": "_blank",
                           "rel": "noopener", "text": "Hedy Lamarr on Wikipedia"}
    assert "Hedy Lamarr" in out["text"] and "1942" in out["text"] and out["open"] is False


def test_every_external_link_opens_outside_the_app(server):
    """Every http(s) link of the page - written in the markup or given its
    address by the script - is target=_blank + rel=noopener: a browser tab
    opens it beside the app, the desktop window hands it to the system
    browser (glimta.desktop.main.open_in_system_browser). A plain external
    link would navigate the desktop window away from the app (the
    footer's glimta.app link was one)."""
    from glimta.web.app import INDEX_HTML

    src = INDEX_HTML.read_text(encoding="utf-8")
    # 1. the markup: every <a> with a literal http(s) href
    static = re.findall(r"<a\b[^>]*href=\"https?://[^>]*>", src)
    assert static, "no external link in the markup"
    for tag in static:
        assert 'target="_blank"' in tag and 'rel="noopener"' in tag, tag
    # 2. the pages where the script fills an address: the licence page of a
    # trial (Subscribe) and of a subscription (Manage), the Community panel
    # (Subscribe), and About Hedy (the Wikipedia link)
    from test_license_client import DEVICE, LICENSE, TOKEN
    from glimta.core.license_state import LicenseState, save
    from datetime import datetime, timezone

    found = {}
    steps = """
    await wait(() => d.querySelector('a[href^="http"]'));
    await settle();
    out.links = [...d.querySelectorAll('a[href^="http"]')].map((a) => [a.id, a.href, a.target, a.rel]);
"""
    found["hedy"] = render("/hedy", steps, app=create_app(MockScanner()))["links"]
    for name, licence in (("trial", {**LICENSE, "kind": "promo", "plan": "promo", "promo_ends_at": "2027-01-15T09:30:00Z"}),
                          ("subscription", LICENSE)):
        save(LicenseState(DEVICE, TOKEN, "Desk", licence, datetime.now(timezone.utc).isoformat(timespec="seconds")))
        server.answer("GET", "/v1/license", 200, {**licence, "server_version": "abc1234"})
        server.answer("GET", "/v1/activations", 200, {"activations": [], "server_version": "abc1234"})
        found[name] = render("/license", steps, app=create_app(MockScanner()))["links"]
    seen = {link[0] for links in found.values() for link in links}
    assert {"footer-home", "hedy-about-link", "hedy-community-subscribe",
            "license-subscribe-link", "license-manage-link"} <= seen, seen
    for page, links in found.items():
        for element_id, href, target, rel in links:
            assert (target, rel) == ("_blank", "noopener"), (page, element_id, href)


# --- a conversation in the page ---------------------------------------------------------


def test_a_full_conversation_in_the_page(server):
    activated()
    app, tok = hedy_app()
    server.answer("POST", "/v1/hedy", 200, ok_with_sources(answer(tok)), delay=1.0)
    out = render("/hedy", READY + ITEMS + """
    out.emptyList = d.getElementById("hedy-list-empty").textContent;
    out.emptyChat = d.getElementById("hedy-chat-empty").textContent;
    d.getElementById("hedy-text").value = "Why is bvj slow?";
    d.getElementById("hedy-attach-button").click();
    d.querySelector('#hedy-attach-menu button[data-kind="live"]').click();
    d.getElementById("hedy-send").click();
    // hedySend sets its state before its first await: read it at once
    out.inFlight = { send: d.getElementById("hedy-send").disabled,
                     thinking: !d.getElementById("hedy-thinking").hidden,
                     words: d.getElementById("hedy-thinking").textContent,
                     dots: d.getElementById("hedy-thinking").classList.contains("loading") };
    await wait(() => d.querySelector("#hedy-items .hedy-answer") && !d.getElementById("hedy-send").disabled);
    out.after = { send: d.getElementById("hedy-send").disabled, thinking: !d.getElementById("hedy-thinking").hidden,
                  text: d.getElementById("hedy-text").value, attach: !d.getElementById("hedy-attachment").hidden };
    out.first = items();
    await wait(() => d.querySelector("#hedy-list .hedy-open"));
    out.list = [...d.querySelectorAll("#hedy-list .hedy-open")].map((b) => ({ text: b.textContent,
                                                                              current: b.getAttribute("aria-current") }));
    out.credit = d.getElementById("hedy-credit").textContent;
    // a follow-up, sent with Enter
    d.getElementById("hedy-text").value = "And now?";
    d.getElementById("hedy-text").dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    await wait(() => d.querySelectorAll("#hedy-items .hedy-answer").length === 2);
    // Shift+Enter is a new line, not a send
    d.getElementById("hedy-text").value = "line one";
    const shift = new w.KeyboardEvent("keydown", { key: "Enter", shiftKey: true, bubbles: true, cancelable: true });
    d.getElementById("hedy-text").dispatchEvent(shift);
    await settle();
    out.shiftPrevented = shift.defaultPrevented;
    out.count = d.querySelectorAll("#hedy-items > li").length;
    out.all = items();
    out.page = d.body.innerText;
""", app=app, budget=30000)
    assert out["emptyList"] == "No conversations yet."
    assert out["emptyChat"] == "Ask a question, or attach a scan and ask about it."
    assert out["inFlight"] == {"send": True, "thinking": True, "words": "Hedy is thinking", "dots": True}
    assert out["after"] == {"send": False, "thinking": False, "text": "", "attach": False}
    user, said = out["first"]
    assert "Why is bvj slow?" in user["text"]
    assert user["card"].startswith("Scan · ") and "20 networks" in user["card"] and "connected to bvj" in user["card"]
    assert "Signal: usable" in user["tags"]
    assert said["text"].startswith("Observed\nbvj is on a crowded channel.") or "bvj is on a crowded channel." in said["text"]
    assert said["sections"] == ["What the data shows", "What to try"]  # the empty list is not shown
    assert said["badges"] == ["Observed", "Observed", "General"]  # none for what the user said
    assert said["userItem"] == [0]
    assert said["sources"] == [{"text": "Wi-Fi 6 — Wi-Fi Alliance",
                                "href": "https://www.wi-fi.org/discover-wi-fi/wi-fi-certified-6",
                                "target": "_blank", "rel": "noopener"}]
    assert out["list"] == [{"text": out["list"][0]["text"], "current": "true"}]
    assert out["list"][0]["text"].startswith("Why is bvj slow?")
    renews = page_clock("2026-10-28T00:00:00+00:00").strftime("%Y-%m-%d")  # CREDIT period_resets_at, in the page's zone
    assert out["credit"] == f"Hedy credit: 84% left, renews {renews} · Today: 3 of 50 requests"
    assert out["count"] == 4 and out["shiftPrevented"] is False
    assert len(hedy_calls(server)) == 2
    assert hedy_calls(server)[1]["json"]["conversation"][-1]["text"] == "And now?"
    # real names on the page, never a token, never an amount
    page = out["page"]
    assert "HauMfqt is stronger on 5 GHz." in page and "Move closer to bvj · 2.4 GHz/6 (\u20267a:50)." in page
    assert not TOKEN.search(page), TOKEN.search(page)
    assert "$" not in page and "4.2" not in page and "remaining_usd" not in page
    # the body sent carries the tokens, the page the names
    assert tok["own"] in hedy_calls(server)[0]["json"]["conversation"][0]["text"]


def test_rename_and_delete_inline(server):
    activated()
    app, tok = hedy_app()
    server.answer("POST", "/v1/hedy", 200, ok(answer(tok)))
    client = TestClient(app)
    cid = post(client, "/api/hedy/turn", {"text": "first question"}).json()["id"]
    out = render("/hedy", READY + f"""
    await wait(() => d.querySelector("#hedy-list li"));
    const entry = () => d.querySelector('#hedy-list li[data-id="{cid}"]');
    [...entry().querySelectorAll("button")].find((b) => b.textContent === "Rename").click();
    const input = entry().querySelector("input.txt");
    out.editing = {{ value: input.value, buttons: [...entry().querySelectorAll("button")].map((b) => b.textContent) }};
    input.value = "Kitchen wifi";
    [...entry().querySelectorAll("button")].find((b) => b.textContent === "Save").click();
    await wait(() => entry() && entry().querySelector(".hedy-open") && entry().querySelector(".hedy-open").textContent.startsWith("Kitchen wifi"));
    out.renamed = entry().querySelector(".hedy-open").textContent;
    [...entry().querySelectorAll("button")].find((b) => b.textContent === "Delete").click();
    out.confirm = entry().querySelector(".walktest-confirm").innerText;
    [...entry().querySelectorAll(".walktest-confirm button")].find((b) => b.textContent === "Cancel").click();
    out.stillThere = Boolean(entry());
    [...entry().querySelectorAll("button")].find((b) => b.textContent === "Delete").click();
    entry().querySelector(".walktest-confirm button.danger").click();
    await wait(() => !entry());
    out.empty = !d.getElementById("hedy-list-empty").hidden;
""", app=app)
    assert out["editing"] == {"value": "first question", "buttons": ["Save", "Cancel"]}
    assert out["renamed"].startswith("Kitchen wifi")
    assert out["confirm"].startswith("Delete this conversation? It is removed from this computer.")
    assert out["stillThere"] is True and out["empty"] is True
    assert client.get(f"/api/hedy/conversations/{cid}").status_code == 404


def test_a_broken_conversation_offers_only_delete(server):
    activated()
    app, _ = hedy_app()
    from glimta.core import hedy_store
    hedy_store.hedy_root().mkdir(parents=True)
    (hedy_store.hedy_root() / ("f" * 32 + ".json")).write_text("{")
    out = render("/hedy", READY + """
    await wait(() => d.querySelector("#hedy-list li"));
    const li = d.querySelector("#hedy-list li");
    out.text = li.querySelector(".meta").textContent;
    out.buttons = [...li.querySelectorAll("button")].map((b) => b.textContent);
""", app=app)
    assert out == {"text": "This conversation can't be read.", "buttons": ["Delete"]}


def test_the_narrow_layout_folds_the_list(server):
    activated()
    app, tok = hedy_app()
    server.answer("POST", "/v1/hedy", 200, ok(answer(tok)))
    post(TestClient(app), "/api/hedy/turn", {"text": "one"})
    out = render("/hedy", READY + """
    await wait(() => d.querySelector("#hedy-list li"));
    const shown = (id) => w.getComputedStyle(d.getElementById(id)).display !== "none";
    out.narrow = { toggle: shown("hedy-side-toggle"), list: shown("hedy-side-body"),
                   label: d.getElementById("hedy-side-toggle").textContent,
                   expanded: d.getElementById("hedy-side-toggle").getAttribute("aria-expanded") };
    const side = d.getElementById("hedy-side").getBoundingClientRect(), chat = d.getElementById("hedy-chat").getBoundingClientRect();
    out.above = side.bottom <= chat.top + 1;
    d.getElementById("hedy-side-toggle").click();
    out.open = { list: shown("hedy-side-body"), expanded: d.getElementById("hedy-side-toggle").getAttribute("aria-expanded") };
""", app=app, width=600)
    assert out["narrow"] == {"toggle": True, "list": False, "label": "Conversations (1)", "expanded": "false"}
    assert out["above"] is True and out["open"] == {"list": True, "expanded": "true"}
    wide = render("/hedy", READY + """
    await wait(() => d.querySelector("#hedy-list li"));
    const shown = (id) => w.getComputedStyle(d.getElementById(id)).display !== "none";
    out.wide = { toggle: shown("hedy-side-toggle"), list: shown("hedy-side-body") };
""", app=app)
    assert wide["wide"] == {"toggle": False, "list": True}


# --- errors ---------------------------------------------------------------------------------


def test_credit_exhausted_is_said_with_its_date(server):
    activated()
    app, _ = hedy_app()
    server.answer("POST", "/v1/hedy", 402, error("credit_exhausted", credit={
        "remaining_usd": "0.000000", "remaining_pct": 0, "period_resets_at": "2026-10-28T00:00:00Z"}))
    out = render("/hedy", READY + """
    d.getElementById("hedy-text").value = "hi";
    d.getElementById("hedy-send").click();
    await wait(() => !d.getElementById("hedy-error").hidden);
    out.error = d.getElementById("hedy-error").innerText;
    out.send = d.getElementById("hedy-send").disabled;
    out.page = d.body.innerText;
""", app=app)
    renews = page_clock("2026-10-28T00:00:00+00:00").strftime("%Y-%m-%d")
    assert out["error"] == f"This month's Hedy credit is used up. It renews on {renews}."
    assert out["send"] is False and "$" not in out["page"]


def test_not_activated_says_so_and_links_to_the_licence(server):
    app, _ = hedy_app(license=HedyLicense())  # the developer override: AI tier, no activation
    out = render("/hedy", READY + """
    d.getElementById("hedy-text").value = "hi";
    d.getElementById("hedy-send").click();
    await wait(() => !d.getElementById("hedy-error").hidden);
    out.error = d.getElementById("hedy-error").innerText;
    out.link = d.querySelector("#hedy-error a").getAttribute("href");
""", app=app)
    assert out["error"] == "AI analysis needs an activated licence on this computer. Licence"
    assert out["link"] == "/license"
    assert hedy_calls(server) == []


def test_the_notes_under_the_composer(server):
    activated()
    app, _ = hedy_app()
    out = render("/hedy", READY + """
    out.preview = d.getElementById("hedy-preview").textContent;
    out.notes = [d.getElementById("hedy-note-private").textContent, d.getElementById("hedy-note-shared").textContent];
""", app=app)
    assert out["preview"] == "Show what would be sent"
    assert out["notes"][0] == "Don't write passwords or personal details in your question."
    assert out["notes"][1].startswith("Attached records are shared anonymised:")


def test_a_trial_that_ended_is_shown_in_the_chat_with_the_way_to_the_licence_page(server):
    """Contract v1.6: a turn answered 403 promo_ended. The sentence stands
    under the composer with a link to the Licence page; the question is not
    sent again by itself."""
    activated()
    app, _ = hedy_app()
    server.answer("POST", "/v1/hedy", 403, error("promo_ended"))
    out = render("/hedy", READY + """
    d.getElementById("hedy-text").value = "Why is it slow?";
    d.getElementById("hedy-send").click();
    await wait(() => !d.getElementById("hedy-error").hidden);
    await new Promise((resolve) => setTimeout(resolve, 600));
    const box = d.getElementById("hedy-error");
    out.text = box.textContent;
    const link = box.querySelector("a");
    out.link = link ? { href: link.getAttribute("href"), text: link.textContent } : null;
    out.answers = d.querySelectorAll("#hedy-items .hedy-answer").length;
""", app=app, budget=30000)
    assert out["text"] == "This trial has ended. Licence"
    assert out["link"] == {"href": "/license", "text": "Licence"}
    assert out["answers"] == 0
    assert len([r for r in server.requests if r["path"] == "/v1/hedy"]) == 1   # asked once, not retried


def test_the_server_count_pieces_read_one_and_other_in_the_page():
    """The page's own t() picks the form by Intl.PluralRules from "count";
    the licence texts go through licenseText, which hands the count on as
    a string and leaves a missing one as "unknown"."""
    out = render("/hedy", """
    await wait(() => d.getElementById("hedy-intro").textContent);
    out.daily1 = w.t("web.hedy_daily", { used: 0, count: 1 });
    out.daily3 = w.t("web.hedy_daily", { used: 2, count: 3 });
    out.est1 = w.t("web.hedy_estimate_series", { count: 1, interval: "5 min", duration: "5m" });
    out.est3 = w.t("web.hedy_estimate_series", { count: 3, interval: "5 min", duration: "15m" });
    out.limit1 = w.t("web.hedy_error_daily_limit", { count: 1, time: "02:00" });
    out.limit3 = w.t("web.hedy_error_daily_limit", { count: 3, time: "02:00" });
    out.devices1 = w.licenseText("license.device_limit", { count: 1 });
    out.devices3 = w.licenseText("license.device_limit", { count: 3 });
    out.devicesNone = w.licenseText("license.device_limit", { count: null });
""")
    assert out["daily1"] == "Today: 0 of 1 request" and out["daily3"] == "Today: 2 of 3 requests"
    assert out["est1"].startswith("1 scan, one every 5 min") and out["est3"].startswith("3 scans, one every 5 min")
    assert out["limit1"].startswith("Today's limit of 1 Hedy request is") and out["limit3"].startswith("Today's limit of 3 Hedy requests are".replace(" are", " is"))
    assert out["devices1"].startswith("This licence is already active on 1 device.")
    assert out["devices3"].startswith("This licence is already active on 3 devices.")
    assert out["devicesNone"].startswith("This licence is already active on unknown devices.")


def test_the_fallback_sentences_without_a_number_in_the_page():
    """The page shows the two sentences as they are, with nothing to fill
    in; the counted forms still read the number."""
    out = render("/hedy", """
    await wait(() => d.getElementById("hedy-intro").textContent);
    out.devices = w.licenseText("license.device_limit_unknown", {});
    out.devices3 = w.licenseText("license.device_limit", { count: 3 });
    out.daily = w.t("web.hedy_error_daily_limit_unknown", w.hedyErrorParams({}));
    out.daily3 = w.t("web.hedy_error_daily_limit", w.hedyErrorParams({ count: 3, time: "2026-10-02T00:00:00Z" }));
""")
    assert out["devices"] == "This licence is already active on all of its devices. Free one of them to activate this one."
    assert out["devices3"].startswith("This licence is already active on 3 devices.")
    assert out["daily"] == "Today's limit of Hedy requests is reached."
    assert out["daily3"].startswith("Today's limit of 3 Hedy requests is reached. The count restarts at ")
    for text in out.values():
        assert "null" not in text and "unknown" not in text and "{" not in text


def test_the_three_clause_less_sentences_in_the_page():
    out = render("/hedy", """
    await wait(() => d.getElementById("hedy-intro").textContent);
    out.credit = w.t("web.hedy_error_credit_exhausted_unknown", w.hedyErrorParams({}));
    out.credit3 = w.t("web.hedy_error_credit_exhausted", w.hedyErrorParams({ date: "2026-10-28T00:00:00Z" }));
    out.rate = w.licenseText("license.rate_limited_unknown", {});
    out.rate2 = w.licenseText("license.rate_limited", { minutes: 2 });
    out.due = w.licenseText("license.past_due_unknown", {});
    out.due2 = w.licenseText("license.past_due", { date: "2026-10-20T00:00:00Z" });
""")
    assert out["credit"] == "This month's Hedy credit is used up."
    assert out["credit3"].startswith("This month's Hedy credit is used up. It renews on 2026-10-")
    assert out["rate"] == "Too many attempts." and out["rate2"] == "Too many attempts. Try again in 2 min."
    assert out["due"] == "Your last payment didn't go through. Update your payment details."
    assert out["due2"].startswith("Your last payment didn't go through. Hedy keeps working until 2026-10-")
    for key in ("credit", "rate", "due"):
        assert "null" not in out[key] and "unknown" not in out[key] and "{" not in out[key]
