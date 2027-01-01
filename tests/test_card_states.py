"""What is said of a card whose connection could not be read, and of one whose
radio is off: neither is "not connected".

The first is learned while the cards are listed (link_unread), the second only
where a scanner's own listing says so (radio_off); nobody asks for it.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from glimta import cli, i18n, messages
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.link import Link
from glimta.core.scanner.errors import IwFailed, LinkInterfaceUnread
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.selection import select_link_interface
from glimta.web.app import build_walktest_sample_factory, create_app
from glimta.web.walktest_runner import WalkTestRejected
from test_link_unreadable import build_with
from test_scanner_without_text import Textless, client_for
from test_web_api import _full_page_js

UNREAD_NOTE = ("The connection could not be read just now. Nothing is drawn until it can be "
               "— this is not a dropout.")


@pytest.fixture(autouse=True)
def english(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    i18n.use("en")


def card(name, **facts):
    return WirelessInterface(name=name, type="managed", **facts)


class Cards(Textless):
    """The cards as given; the link view follows the one the core chooses."""

    def __init__(self, *cards):
        self.cards = cards

    def list_interfaces(self):
        return list(self.cards)

    def resolve_interface(self, requested=None):
        return requested or self.cards[0].name

    def resolve_link_interface(self, requested=None):
        chosen = select_link_interface(self.interfaces(), requested)
        return chosen.name if chosen else None

    def read_link(self, interface):
        found = next(c for c in self.cards if c.name == interface)
        return Link(connected=found.connected, interface=interface, ssid=found.ssid,
                    signal_dbm=-50.0 if found.connected else None, source=self.link_source_label(interface))


def live(*cards, lang="en"):
    """Live after one poll: (answer, title's status, notes, history)."""
    with client_for(create_app(Cards(*cards))) as client:
        reply = client.get("/api/link")
        listed = client.get("/api/interfaces").json()
    assert reply.status_code == 200, reply.text
    seen = _full_page_js(
        "stopLinkPolling();\n"
        f"const LINKED = {json.dumps(reply.json())}, LISTED = {json.dumps(listed)};\n"
        "window.fetch = async (url) => ({ ok: true, status: 200,"
        " json: async () => url.startsWith('/api/link') ? LINKED : LISTED });\n"
        "(async () => { await pollLink(); const status = el('link-status');\n"
        "  el('o').textContent = JSON.stringify({ status: status.hidden ? null : status.textContent,\n"
        "    notes: [...el('link-notes').querySelectorAll('p')].map((p) => p.textContent),\n"
        "    cards: LINK.interfaces.all.map((i) => describeInterface(i)),\n"
        "    menu: INTERFACES.map((i) => describeInterface(i)) });\n"
        "})().catch((e) => { el('o').textContent = 'ERR ' + (e.stack || e); });", "0", 1200, lang=lang)
    return reply.json(), json.loads(seen) if isinstance(seen, str) else seen


def test_the_entry_has_the_new_keys_only_where_they_say_something():
    plain = card("synth0").to_dict()
    assert "link_unread" not in plain and "radio_off" not in plain
    assert card("synth0", link_unread=True).to_dict() == {**plain, "link_unread": True}
    assert card("synth0", radio_off=True).to_dict() == {**plain, "radio_off": True}
    named = card("synth0", ssid="net", link_unread=True).to_dict()
    assert "link_unread" not in named, "a card whose name is known was read"


def test_the_scanner_of_iw_marks_the_card_it_could_not_read(monkeypatch):
    """The channel says associated, the name is missing, the reading fails."""
    scanner = MockScanner()
    cards = [card("synth0", channel=36), card("synth1")]

    def fails(interface):
        raise IwFailed("iw dev synth0 link")

    monkeypatch.setattr(scanner, "read_link", fails)
    scanner._complete_ssids(cards)
    assert [c.link_unread for c in cards] == [True, False], "a card without a connection was read as such"
    assert [c.radio_off for c in cards] == [False, False]


def test_the_core_does_not_say_none_is_connected_where_one_was_not_read():
    idle, unread, on = card("synth0"), card("synth1", link_unread=True), card("synth2", ssid="net")
    assert select_link_interface([idle, card("synth3")]) is None
    with pytest.raises(LinkInterfaceUnread):
        select_link_interface([idle, unread])
    assert select_link_interface([unread, on]).name == "synth2", "one is known to be connected"
    assert select_link_interface([unread]).name == "synth1", "the only card is still the card"
    assert select_link_interface([idle, unread], "synth0").name == "synth0"


def test_live_says_that_the_connection_could_not_be_read():
    body, seen = live(card("synth0", link_unread=True), card("synth1", link_unread=True))
    assert body["interfaces"]["choice"] == "unread" and body["rssi"]["history"]["sample_count"] == 0
    assert seen["notes"] == [UNREAD_NOTE] and seen["status"] is None
    assert all("could not be read" in line and "not connected" not in line for line in seen["cards"])


def test_idle_cards_have_the_note_they_had():
    body, seen = live(card("synth0"), card("synth1"))
    assert body["interfaces"]["choice"] == "none"
    assert i18n.t("web.note_link_none") in seen["notes"] and UNREAD_NOTE not in seen["notes"]
    assert seen["status"] == i18n.t("web.link_no_interface_connected")
    assert all("not connected" in line for line in seen["cards"])


@pytest.mark.parametrize("lang", ["en", "tr"])
def test_a_card_on_a_network_without_a_name_is_listed_as_connected(lang):
    body, seen = live(card("synth0"), card("synth1", associated=True), lang=lang)
    assert body["interfaces"]["choice"] == "auto" and body["interface"] == "synth1"
    idle, connected = (i18n.load(lang)[key] for key in ("error.interface_idle", "web.walktest_tag_connected"))
    assert seen["menu"][0].endswith(idle) and seen["menu"][1].endswith(f", {connected}")


def test_a_poll_without_a_reading_leaves_no_sample():
    """A failed listing between two readings is no dropout in the graph."""
    cards = Cards(card("synth0", ssid="net"), card("synth1"))
    with client_for(create_app(cards)) as client:
        first = client.get("/api/link").json()["rssi"]["history"]
        cards.cards = (card("synth0", link_unread=True), card("synth1"))
        between = client.get("/api/link").json()["rssi"]["history"]
    assert first["sample_count"] == between["sample_count"] == 1


@pytest.mark.parametrize("cards, status", [
    ((card("synth0", radio_off=True),), "WiFi is turned off."),
    ((card("synth0", radio_off=True), card("synth1", radio_off=True)), "WiFi is turned off."),
    ((card("synth0", radio_off=True), card("synth1")), "No interface is connected"),
    ((card("synth0"),), "Not connected"),
], ids=["the-card-read", "every-card", "one-of-two", "on"])
def test_live_says_that_wifi_is_off_where_the_list_says_so(cards, status):
    _body, seen = live(*cards)
    assert seen["status"] == status


def test_the_cli_says_it_too(monkeypatch, capsys):
    cards = Cards(card("synth0"), card("synth1", link_unread=True))
    build_with(monkeypatch, lambda settings: cards)
    assert cli.main(["--lang", "en", "--link"]) == 2
    assert "The connection could not be read." in capsys.readouterr().err
    listed = messages.describe_interfaces(cards.list_interfaces())
    assert "could not be read" in listed and "not connected" in listed


def test_a_walk_test_chooses_its_card_once_and_refuses_at_the_start():
    """The refusal comes before anything is recorded; a card that cannot be
    read later in the walk is not asked which card it is."""
    unread = Cards(card("synth0"), card("synth1", link_unread=True))
    service = SimpleNamespace(scanner=unread)
    with pytest.raises(WalkTestRejected, match="The connection could not be read."):
        build_walktest_sample_factory(service)
    walked = Cards(card("synth0", ssid="net"), card("synth1"))
    chosen, sample = build_walktest_sample_factory(SimpleNamespace(scanner=walked))
    walked.cards = (card("synth0", link_unread=True), card("synth1"))
    assert chosen == "synth0" and sample().connected is False


@pytest.mark.parametrize("key", ["autoscan_error.aborted_unknown", "autoscan_error.turn_error",
                                 "web.run_error_internal", "web.run_error_scan_failed"])
def test_the_log_is_glimtas_own(key):
    text = i18n.t(key, detail="x", reason="x", error="x")
    assert text.endswith("Glimta's log has the details.") and "server" not in text
