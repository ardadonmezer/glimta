"""Scanner.card_bands(): the bands of each card, keyed by interface name, as
a model (glimta.core.models.phy.PhyBands) and never as text.

IwTextScanner's version - raw_phy() parsed and joined to
list_interfaces() by phy number - is pinned here case by case: the
mock's recordings, a scanner with no band listing, and each way the listing
or the card list can fail. Then the layers above: the capabilities route
(and the gathering behind it) and hedy_payload.scan_card_phy take the bands
from card_bands() alone, so a scanner with no band text is served, and each
failure still costs each caller what it cost before. Names here are made up
(wlan0, wlan1)."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import glimta.core.scanner.iwtext as iwtext
import glimta.core.scanner.phy_parser as phy_parser
from glimta.core.hedy_payload import scan_card_phy
from glimta.core.models.interface import WirelessInterface
from glimta.core.models.phy import PhyBands, PhyChannel
from glimta.core.scanner.base import Scanner
from glimta.core.scanner.iwtext import IwTextScanner
from glimta.core.scanner.errors import IwFailed, IwOutputUnreadable, NoWirelessHardware
from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.mock import MockScanner
from glimta.web.app import create_app

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

PHY0 = ("Wiphy phy0\n\tBand 1:\n\t\tFrequencies:\n"
        "\t\t\t* 2412.0 MHz [1] (20.0 dBm)\n\t\t\t* 2467.0 MHz [12] (no IR)\n"
        "\t\t\t* 2484.0 MHz [14] (disabled)\n\tBand 2:\n\t\tFrequencies:\n"
        "\t\t\t* 5180.0 MHz [36] (23.0 dBm)\n\t\t\t* 5260.0 MHz [52] (no IR, radar detection)\n")
PHY1 = "Wiphy phy1\n\tBand 1:\n\t\tFrequencies:\n\t\t\t* 2437.0 MHz [6] (20.0 dBm)\n"


class Cards(IwTextScanner):
    """Two cards, wlan0 on phy#0 and wlan1 on phy#1, and a band listing
    (or a failure) given per test. Counts what it is asked."""

    def __init__(self, phy_text=None, phy_error=None, list_error=None, cards=None):
        self.phy_text = phy_text
        self.phy_error = phy_error
        self.list_error = list_error
        self.cards = cards if cards is not None else [("wlan0", "phy#0", 3), ("wlan1", "phy#1", 5)]
        self.asked = {"raw_phy": 0, "list_interfaces": 0}

    def list_interfaces(self):
        self.asked["list_interfaces"] += 1
        if self.list_error is not None:
            raise self.list_error
        return [WirelessInterface(name=n, phy=p, ifindex=i, type="managed") for n, p, i in self.cards]

    def resolve_interface(self, requested=None):
        return requested or "wlan0"

    def raw_scan(self, interface):
        return ""

    def raw_link(self, interface):
        return "Not connected.\n"

    def source_label(self, interface):
        return "test"

    def raw_phy(self):
        self.asked["raw_phy"] += 1
        if self.phy_error is not None:
            raise self.phy_error
        return self.phy_text


def summary(bands: dict) -> dict:
    return {name: (entry.phy, sorted(entry.channels)) for name, entry in bands.items()}


# --- what it answers ----------------------------------------------------------


def test_each_card_with_an_entry_gets_its_own_model():
    bands = Cards(PHY0 + PHY1).card_bands()
    assert summary(bands) == {"wlan0": ("phy0", ["2.4", "5"]), "wlan1": ("phy1", ["2.4"])}
    assert all(isinstance(entry, PhyBands) for entry in bands.values())
    assert bands["wlan0"].bands == ["2.4", "5"]
    assert bands["wlan0"].channels["5"][1] == PhyChannel(5260, 52, disabled=False, no_ir=True, radar=True)


def test_the_mock_answers_for_the_cards_interfaces_gives_bands():
    """The default mock: its scan card is on a phy the recorded `iw phy`
    does not list (tests/test_hedy_payload.py), so that card is absent -
    and card_bands() agrees with interfaces() card by card."""
    scanner = MockScanner()
    bands = scanner.card_bands()
    listed = scanner.interfaces()
    assert {i.name for i in listed if i.bands is not None} == set(bands)
    assert len(bands) < len(listed)  # at least one card unknown, not borrowed
    for iface in listed:
        if iface.name in bands:
            assert bands[iface.name].bands == iface.bands


def test_the_paired_recordings_give_every_card_its_entry():
    scanner = MockScanner(
        scan_fixture=FIXTURES / "ax210-scan-paired.txt",
        dev_fixture=FIXTURES / "ax210-ax56-iw-dev-paired.txt",
        link_fixture=FIXTURES / "ax210-link-paired.txt",
        phy_fixture=FIXTURES / "ax210-ax56-iw-phy-paired.txt",
    )
    bands = scanner.card_bands()
    listed = scanner.interfaces()
    assert set(bands) == {i.name for i in listed} and len(bands) == 2
    for iface in listed:
        assert bands[iface.name].bands == iface.bands
        assert bands[iface.name].channels  # the flags, not only the band names


# --- unknown is absent ------------------------------------------------------------


@pytest.mark.parametrize("text", [None, ""])
def test_no_band_listing_is_an_empty_answer_and_the_cards_are_not_asked(text):
    scanner = Cards(text)
    assert scanner.card_bands() == {}
    assert scanner.asked == {"raw_phy": 1, "list_interfaces": 0}


def test_the_base_default_knows_no_bands():
    """A scanner that has neither raw_phy() nor its own card_bands()."""

    class Minimal(IwTextScanner):
        def list_interfaces(self):
            raise AssertionError("not asked when there is no band listing")

        def resolve_interface(self, requested=None):
            return None

        def raw_scan(self, interface):
            return ""

        def raw_link(self, interface):
            return ""

        def source_label(self, interface):
            return "test"

    assert Minimal().card_bands() == {}


def test_a_card_whose_phy_has_no_entry_is_absent():
    assert summary(Cards(PHY0).card_bands()) == {"wlan0": ("phy0", ["2.4", "5"])}


def test_text_the_parser_reads_nothing_from_is_an_empty_answer():
    assert Cards("this is not iw output\n").card_bands() == {}


def test_a_phy_without_a_number_joins_nothing():
    """The same rule as interfaces()' join (bands_by_phy): a card or a phy
    entry without a number is unknown, never matched to another."""
    nameless = "Wiphy phyX\n\tBand 1:\n\t\tFrequencies:\n\t\t\t* 2422.0 MHz [3] (20.0 dBm)\n"
    scanner = Cards(PHY0 + nameless, cards=[("wlan0", "phy#0", 3), ("wlan1", None, 5)])
    assert summary(scanner.card_bands()) == {"wlan0": ("phy0", ["2.4", "5"])}


def test_a_phy_number_listed_twice_takes_the_later_entry():
    """bands_by_phy's rule, so interfaces() and card_bands() agree."""
    earlier = "Wiphy phy0\n\tBand 1:\n\t\tFrequencies:\n\t\t\t* 2462.0 MHz [11] (20.0 dBm)\n"
    scanner = Cards(earlier + PHY0)
    assert summary(scanner.card_bands()) == {"wlan0": ("phy0", ["2.4", "5"])}
    assert scanner.card_bands()["wlan0"].bands == scanner.interfaces()[0].bands


# --- a failure is not unknown -------------------------------------------------------


def test_a_failing_band_listing_passes_its_error_through():
    error = IwFailed("iw phy", "planted", 1)
    scanner = Cards(phy_error=error)
    with pytest.raises(IwFailed) as caught:
        scanner.card_bands()
    assert caught.value is error
    assert scanner.asked["list_interfaces"] == 0


def test_a_listing_the_parser_cannot_read_is_iw_output_unreadable(monkeypatch):
    def broken(text):
        raise ValueError("planted parser failure")

    monkeypatch.setattr(iwtext, "parse_iw_phy", broken)
    scanner = Cards(PHY0)
    with pytest.raises(IwOutputUnreadable):
        scanner.card_bands()
    assert scanner.asked["list_interfaces"] == 0  # the listing is read before the cards


def test_a_card_list_that_fails_passes_its_error_through():
    error = NoWirelessHardware("planted")
    scanner = Cards(PHY0, list_error=error)
    with pytest.raises(NoWirelessHardware) as caught:
        scanner.card_bands()
    assert caught.value is error
    assert scanner.asked == {"raw_phy": 1, "list_interfaces": 1}


# --- a scanner with no `iw phy` text -------------------------------------------------


class Structural(Scanner):
    """A scanner that answers card_bands() itself and has no band text at
    all: a neutral Scanner, its cards those of Cards. raw_phy() must never
    be asked."""

    def __init__(self):
        self._cards = Cards()

    def list_interfaces(self):
        return self._cards.list_interfaces()

    def resolve_interface(self, requested=None):
        return self._cards.resolve_interface(requested)

    def source_label(self, interface):
        return "test"

    def scan(self, requested=None):
        raise AssertionError("scan() was called")

    def read_link(self, interface):
        raise AssertionError("read_link() was called")

    def stations(self, interface):
        raise AssertionError("stations() was called")

    def raw_phy(self):
        raise AssertionError("raw_phy() was called")

    def card_bands(self):
        return {"wlan0": PhyBands(phy="radio-a", bands=["2.4", "5"], channels={
            "2.4": [PhyChannel(2412, 1, False, False, False)],
            "5": [PhyChannel(5260, 52, False, True, True)],
        })}


def test_a_scanner_may_answer_card_bands_without_any_text():
    assert summary(Structural().card_bands()) == {"wlan0": ("radio-a", ["2.4", "5"])}


def test_interfaces_takes_the_bands_of_a_scanner_that_answers_card_bands():
    """A scanner that answers card_bands() itself gets its cards' bands from
    that answer, by interface name, through the neutral interfaces() - and
    raw_phy() is never asked; a card absent from the answer has bands None."""
    listed = Structural().interfaces()
    assert [(i.name, i.bands) for i in listed] == [("wlan0", ["2.4", "5"]), ("wlan1", None)]


def test_interfaces_keeps_its_own_iw_join_for_the_default():
    """The default card_bands() is not asked by interfaces(): the cards are
    listed once, as before."""
    scanner = Cards(PHY0 + PHY1)
    assert [i.bands for i in scanner.interfaces()] == [["2.4", "5"], ["2.4"]]
    assert scanner.asked == {"raw_phy": 1, "list_interfaces": 1}


# --- the layers above the scanner take the bands from card_bands() alone -----------


def capabilities(scanner) -> dict:
    with TestClient(create_app(scanner)) as client:
        response = client.get("/api/capabilities")
    assert response.status_code == 200
    return response.json()


def test_the_upper_layers_serve_a_scanner_with_no_band_text():
    """The capabilities route, the gathering behind it and scan_card_phy
    work for a scanner whose raw_phy() raises if it is asked at all: each
    takes the bands from card_bands(), by interface name."""
    obj = capabilities(Structural())
    first, second = obj["adapters"]  # wlan0 (ifindex 3), then wlan1 (5)
    assert first["card"] == "card_1" and first["bands"] == ["2.4", "5"]
    assert first["channels"] == {"2.4": {"allowed": [1], "radar": [], "no_ir": []},
                                 "5": {"allowed": [52], "radar": [52], "no_ir": [52]}}
    assert second["bands"] is None and second["channels"] is None  # absent: unknown
    assert obj["tools"]["new_measurement"]["reason"] is None

    app = create_app(Structural())
    assert app.state.gather_capabilities(None) == obj
    assert app.state.gather_capabilities("wlan1")["adapters"][1]["in_use"] is True

    assert scan_card_phy(Structural(), "wlan0").phy == "radio-a"
    assert scan_card_phy(Structural(), "wlan1") is None
    assert scan_card_phy(Structural(), None) is None


# --- each failure, at each caller: what the callers did before card_bands() ------


def _broken_parser(monkeypatch):
    """The parser fails wherever the scanner calls it: card_bands() (iwtext)
    and interfaces()' join (bands_by_phy, in phy_parser)."""
    def broken(text):
        raise ValueError("planted parser failure")

    monkeypatch.setattr(iwtext, "parse_iw_phy", broken)
    monkeypatch.setattr(phy_parser, "parse_iw_phy", broken)


def channels(obj) -> list:
    return [None if a["channels"] is None else sorted(a["channels"]) for a in obj["adapters"]]


@pytest.mark.parametrize("make, reason, cards, flags", [
    # (the scanner, the route's reason, channels per card, scan_card_phy for wlan0)
    (lambda: Cards(PHY0 + PHY1), None, [["2.4", "5"], ["2.4"]], "phy0"),
    (lambda: Cards(None), None, [None, None], None),
    (lambda: Cards(""), None, [None, None], None),
    (lambda: Cards("this is not iw output\n"), None, [None, None], None),
    (lambda: Cards(PHY0), None, [["2.4", "5"], None], "phy0"),
    (lambda: Cards(phy_error=IwFailed("iw phy", "planted", 1)), "failed", [], None),
    (lambda: Cards(phy_error=OSError("planted")), "failed", [], None),
    (lambda: Cards(PHY0, list_error=NoWirelessHardware("planted")), "no_adapter", [], None),
    (lambda: Cards(PHY0, list_error=IwFailed("iw dev", "planted", 1)), "failed", [], None),
    # No card list AND a failing band listing: the listing still fails the object.
    (lambda: Cards(phy_error=IwFailed("iw phy", "planted", 1), list_error=NoWirelessHardware("planted")),
     "failed", [], None),
], ids=["both", "none", "empty", "unreadable", "one-missing", "phy-iw-error", "phy-os-error",
        "no-hardware", "dev-iw-error", "no-hardware-and-phy-error"])
def test_each_caller_keeps_its_answer_to_each_case(make, reason, cards, flags):
    obj = capabilities(make())
    assert obj["tools"]["new_measurement"]["reason"] == reason
    assert channels(obj) == cards
    found = scan_card_phy(make(), "wlan0")
    assert (found.phy if found is not None else None) == flags


def test_a_parser_failure_fails_the_object_and_costs_the_card_flags(monkeypatch):
    _broken_parser(monkeypatch)
    obj = capabilities(Cards(PHY0 + PHY1))
    assert obj["tools"]["new_measurement"]["reason"] == "failed" and obj["adapters"] == []
    assert scan_card_phy(Cards(PHY0 + PHY1), "wlan0") is None
    # interfaces() keeps its own answer: unreadable bands are unknown.
    assert [i.bands for i in Cards(PHY0 + PHY1).interfaces()] == [None, None]


def test_scan_card_phy_writes_only_its_own_debug_line_for_an_unreadable_listing(monkeypatch, caplog):
    """card_bands() raises without a log line; scan_card_phy's DEBUG line
    is the one record of reading one card's bands for a scan."""
    _broken_parser(monkeypatch)
    caplog.set_level(logging.DEBUG)
    assert scan_card_phy(Cards(PHY0 + PHY1), "wlan0") is None
    records = [r for r in caplog.records if r.name.startswith("glimta")]
    assert [(r.name, r.levelno) for r in records] == [("glimta.core.hedy_payload", logging.DEBUG)]
    assert records[0].getMessage() == "no card flags for wlan0"


# --- shapes a real `iw dev` / `iw phy` pair takes ------------------------------------
#
# Three listings real machines print, pinned at each caller as they were
# answered before card_bands() (measured on a9fa689 and on this branch: the
# same answer at the capabilities gathering, scan_card_phy and interfaces()).


class Listed(Cards):
    """Cards listed from `iw dev` text through the iw parser, as the iw and
    mock scanners list them."""

    def __init__(self, dev_text, phy_text):
        super().__init__(phy_text)
        self.dev_text = dev_text

    def list_interfaces(self):
        self.asked["list_interfaces"] += 1
        return parse_iw_dev(self.dev_text)


def _dev(*blocks: str) -> str:
    return "".join(blocks)


def _card(name: str, ifindex: int, kind: str = "managed") -> str:
    return (f"\tInterface {name}\n\t\tifindex {ifindex}\n\t\twdev 0x{ifindex}\n"
            f"\t\taddr 02:00:00:00:00:{ifindex:02x}\n\t\ttype {kind}\n")


#: `iw dev`'s record of a P2P device (Intel cards print one): no name.
UNNAMED = ("\tUnnamed/non-netdev interface\n\t\twdev 0x99\n"
           f"\t\taddr 02:00:00:00:00:{0x99:02x}\n\t\ttype P2P-device\n")


def test_two_interfaces_on_one_phy_both_get_its_bands():
    """A managed card and a monitor interface on the same phy: one `iw phy`
    entry, two cards, and each of them gets that entry."""
    make = lambda: Listed(_dev("phy#0\n", _card("mon0", 7, "monitor"), _card("wlan0", 3)), PHY0)
    bands = make().card_bands()
    assert set(bands) == {"mon0", "wlan0"} and bands["mon0"] == bands["wlan0"]
    assert bands["wlan0"].phy == "phy0"
    assert [(i.name, i.bands) for i in make().interfaces()] == [("mon0", ["2.4", "5"]), ("wlan0", ["2.4", "5"])]
    assert channels(capabilities(make())) == [["2.4", "5"], ["2.4", "5"]]
    assert scan_card_phy(make(), "mon0").phy == scan_card_phy(make(), "wlan0").phy == "phy0"


def test_an_unnamed_record_is_no_card_and_no_key():
    """An "Unnamed/non-netdev interface" record, before one card and after
    another: list_interfaces() lists the two named cards only, and
    card_bands() gets no empty, None or shared key from the records."""
    make = lambda: Listed(_dev("phy#1\n", UNNAMED, _card("wlan1", 5), "phy#0\n", _card("wlan0", 3), UNNAMED),
                          PHY0 + PHY1)
    assert [(i.name, i.phy, i.type) for i in make().list_interfaces()] == [
        ("wlan1", "phy#1", "managed"), ("wlan0", "phy#0", "managed")]
    bands = make().card_bands()
    assert summary(bands) == {"wlan0": ("phy0", ["2.4", "5"]), "wlan1": ("phy1", ["2.4"])}
    assert [(i.name, i.bands) for i in make().interfaces()] == [("wlan1", ["2.4"]), ("wlan0", ["2.4", "5"])]
    assert channels(capabilities(make())) == [["2.4", "5"], ["2.4"]]  # wlan0 (ifindex 3), then wlan1
    assert scan_card_phy(make(), "wlan0").phy == "phy0"


def test_a_renamed_phy_joins_nothing():
    """`iw phy` prints a renamed phy ("Wiphy mywifi", no number) while `iw
    dev` still prints "phy#0": the card on it is not joined - its bands are
    unknown at every caller - and the other card keeps its own entry."""
    renamed = PHY0.replace("Wiphy phy0", "Wiphy mywifi")
    make = lambda: Listed(_dev("phy#1\n", _card("wlan1", 5), "phy#0\n", _card("wlan0", 3)), renamed + PHY1)
    assert summary(make().card_bands()) == {"wlan1": ("phy1", ["2.4"])}
    assert [(i.name, i.bands) for i in make().interfaces()] == [("wlan1", ["2.4"]), ("wlan0", None)]
    assert channels(capabilities(make())) == [None, ["2.4"]]
    assert scan_card_phy(make(), "wlan0") is None
    assert scan_card_phy(make(), "wlan1").phy == "phy1"
