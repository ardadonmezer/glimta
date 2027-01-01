"""Live and the card the user picked in it: the page remembers the pick while
the card is away, and says so. And the row of the counters when only one of
the two numbers is known.

The page runs whole. Its answers are the application's own, asked beforehand
for every state of the cards a story goes through: a story is a list of steps
(the cards as they are now, a pick from the menu), one poll after each.
"""

from __future__ import annotations

import json

import pytest

from glimta import cli, i18n
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.link import Link
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.selection import select_link_interface
from glimta.web.app import LinkService, create_app, link_payload
from test_scanner_without_text import Textless, client_for
from test_web_api import _full_page_js

A, B = "synth0", "synth1"
GONE = "The card is no longer there. Connect it again, or pick another card."


@pytest.fixture(autouse=True)
def english(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    i18n.use("en")


class Cards(Textless):
    """Two cards at most; `state` is {name: whether it is connected}."""

    def __init__(self, state):
        self.state = state

    def list_interfaces(self):
        return [WirelessInterface(name=name, type="managed", ssid=f"net-{name}" if connected else None)
                for name, connected in self.state.items()]

    def resolve_interface(self, requested=None):
        return requested or A

    def resolve_link_interface(self, requested=None):
        chosen = select_link_interface(self.interfaces(), requested)
        return chosen.name if chosen else None

    def read_link(self, interface):
        if not self.state[interface]:
            return Link(connected=False, interface=interface, source=self.link_source_label(interface))
        return Link(connected=True, interface=interface, ssid=f"net-{interface}", signal_dbm=-50.0,
                    source=self.link_source_label(interface))


BOTH, B_ONLY = {A: True, B: True}, {B: True}
A_IDLE = {A: False, B: True}
NONE_LISTED: dict = {}


def answers(state):
    """What the application answers for `state`, by URL."""
    with client_for(create_app(Cards(state))) as client:
        urls = ["/api/interfaces", "/api/link", *(f"/api/link?interface={name}" for name in (A, B))]
        replies = {url: client.get(url) for url in urls}
    return {url: [reply.status_code, reply.json()] for url, reply in replies.items()}


def story(*steps):
    """What Live shows after the poll that follows each step."""
    worlds = [answers(step) if isinstance(step, dict) else None for step in steps]
    picks = [None if isinstance(step, dict) else step for step in steps]
    return _full_page_js(
        "stopLinkPolling();\n"
        f"const WORLDS = {json.dumps(worlds)}, PICKS = {json.dumps(picks)};\n"
        "let world = null; const asked = [];\n"
        "window.fetch = async (url) => { asked.push(url); const [status, body] = world[url];"
        "  return { ok: status < 400, status, json: async () => body }; };\n"
        "(async () => { const seen = [];\n"
        "  for (let i = 0; i < WORLDS.length; i += 1) {\n"
        "    if (WORLDS[i]) world = WORLDS[i];\n"
        "    else { const menu = el('link-iface'); if (![...menu.options].some((o) => o.value === PICKS[i])) throw new Error('not offered');"
        "      linkInterface = menu.value = PICKS[i]; }\n"
        "    await pollLink();\n"
        "    const box = el('link-error'), menu = el('link-iface-picker');\n"
        "    seen.push({ error: box.hidden ? null : box.textContent, status: el('link-status').textContent,\n"
        "      shown: LINK && LINK.interface, menu: menu.hidden ? null : [...el('link-iface').options].map((o) => o.value),\n"
        "      chosen: menu.hidden ? null : el('link-iface').value, note: el('link-body').hidden ? null\n"
        "        : [...el('link-notes').querySelectorAll('p')].map((p) => p.textContent).join(' ') });\n"
        "  }\n"
        "  el('o').textContent = JSON.stringify(seen);\n"
        "})().catch((e) => { el('o').textContent = 'ERR ' + (e.stack || e); });", "0", 1200)


def test_the_picked_card_leaves_the_list_and_comes_back():
    """The story seen on real hardware: gone, listed again without its
    connection, connected again. The pick holds through all of it."""
    start, picked, gone, idle, back = story(BOTH, A, B_ONLY, A_IDLE, BOTH)
    assert start["shown"] is None and start["menu"] == ["", A, B]  # two connections: the core does not choose
    assert (picked["shown"], picked["chosen"], picked["error"]) == (A, A, None)
    assert (gone["error"], gone["shown"], gone["status"]) == (GONE, None, "")
    assert (gone["menu"], gone["chosen"]) == ([A, B], A)  # another card can be picked meanwhile
    assert (idle["error"], idle["shown"], idle["status"], idle["chosen"]) == (None, A, "Not connected", A)
    assert (back["shown"], back["status"], back["chosen"]) == (A, f"net-{A} | -", A)


def test_a_card_that_is_gone_for_good_is_said_on_every_poll():
    _, _, *away = story(BOTH, A, B_ONLY, B_ONLY, B_ONLY)
    assert [(s["error"], s["chosen"], s["menu"]) for s in away] == [(GONE, A, [A, B])] * 3


def test_the_menu_is_current_while_the_card_is_away():
    """Two more cards since, one of them connected: that one can be picked."""
    *_, gone = story(BOTH, A, {B: True, "synth2": True, "synth3": False})
    assert (gone["error"], gone["menu"]) == (GONE, [A, B, "synth2"])


def test_the_pick_holds_while_there_is_no_menu():
    """The only card left, without its connection: nothing to choose between."""
    *_, alone, back = story(BOTH, A, {A: False}, BOTH)
    assert (alone["menu"], alone["shown"], alone["status"]) == (None, A, "Not connected")
    assert (back["shown"], back["chosen"]) == (A, A)


def test_another_pick_wins_and_the_first_card_does_not_come_back_over_it():
    *_, other, both, idle = story(BOTH, A, B_ONLY, B, BOTH, A_IDLE)
    assert [(s["shown"], s["error"]) for s in (other, both, idle)] == [(B, None)] * 3
    assert both["chosen"] == B


def test_without_a_pick_the_page_goes_on_deciding_for_itself():
    """Nobody picked: one connection left is followed, two are not chosen between."""
    shown = story(BOTH, A_IDLE, BOTH)
    assert [s["shown"] for s in shown] == [None, B, None]
    assert [s["menu"] for s in shown] == [["", A, B], None, ["", A, B]]


def test_an_empty_list_is_not_a_card_that_is_gone():
    *_, empty, back = story(BOTH, A, NONE_LISTED, BOTH)
    assert empty["error"] and empty["error"] != GONE
    assert (back["shown"], back["chosen"]) == (A, A)


def test_an_answer_about_the_card_before_the_pick_is_not_drawn():
    shown = _full_page_js(
        "stopLinkPolling();\n"
        f"const ANSWERS = {json.dumps(answers(BOTH))}; const held = [];\n"
        "window.fetch = (url) => new Promise((done) => held.push(() => done({ ok: true, status: 200, json: async () => ANSWERS[url][1] })));\n"
        f"(async () => {{ linkInterface = {json.dumps(A)}; const first = pollLink(); linkInterface = {json.dumps(B)}; const second = pollLink();\n"
        "  held[1](); await second; held[0](); await first; el('o').textContent = JSON.stringify([LINK.interface]); })();", "0", 1200)
    assert shown == [B]


# --- the counters' row -----------------------------------------------------------


@pytest.mark.parametrize("known, row", [
    ({"rx_bytes": 10, "rx_packets": 2}, "10 bytes (2 packets)"),
    ({"rx_packets": 2}, "- bytes (2 packets)"),
    ({"rx_bytes": 10}, "10 bytes (- packets)"),
    ({"rx_bytes": 0, "rx_packets": 0}, "0 bytes (0 packets)"),
    ({}, "-"),
])
def test_the_counters_row_shows_the_number_that_is_known(known, row):
    link = Link(connected=True, interface=A, ssid="synth-a", **known)
    shown = _full_page_js(
        "LINK = " + json.dumps(link_payload(link, LinkService(MockScanner()))) + "; renderLink();",
        "[...el('link-fields').querySelectorAll('dt')].filter((dt) => dt.textContent === 'RX total')"
        ".map((dt) => dt.nextElementSibling.textContent)", 1200)
    assert shown == [row]
    assert cli._counters_cell(link.rx_bytes, link.rx_packets) == row
