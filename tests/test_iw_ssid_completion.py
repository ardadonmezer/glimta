"""IwTextScanner.interfaces(): a managed card whose `iw dev` block has no
ssid line gets its network name from its own `iw dev <if> link`.

Measured on kernel 7.0 with iw 6.17: an associated iwlwifi card printed
type and channel in `iw dev` but no ssid line, while `iw dev <if> link` said
connected - so the card list, the capability object and the autoscan note
called it not connected. The scanner fills the name in from the link reading,
and a link without a name is a connection too (WirelessInterface.associated).

Pinned here command by command with a recording fake iw: which cards are
asked (managed, no ssid line, not known to be down), what is written, that a
failed reading costs nothing but one DEBUG line, and that the two paths give
the same name for the same bytes. Names are made up; addresses are built
from parts at run time.
"""

from __future__ import annotations

import logging
import subprocess

import pytest
from fastapi.testclient import TestClient

import glimta.core.scanner.iwtext as iwtext
from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.mock import MockScanner
from glimta.core.scanner.real import SCAN_VIA_DIRECT, RealScanner
from glimta.messages import describe_interfaces
from glimta.web.app import create_app

COMPLETION_LOG = "glimta.core.scanner.iwtext"
APP_LOG = "glimta.web.app"


def _mac(*parts: int) -> str:
    return ":".join(f"{b:02x}" for b in parts)


AP_A = _mac(2, 0, 0x5E, 0x10, 0x20, 0x31)
AP_B = _mac(2, 0, 0x5E, 0x10, 0x20, 0x32)
OWN_A = _mac(2, 0, 0x5E, 0x40, 0x50, 0x61)
OWN_B = _mac(2, 0, 0x5E, 0x40, 0x50, 0x62)


def _block(name: str, phy: int, own: str, *, ssid: str | None = None, type_: str = "managed",
           channel: bool = True) -> str:
    """One `iw dev` block in the shape iw 6.17 prints; the ssid line only
    when `ssid` is given - the measured iwlwifi block has none. The channel
    line unless `channel` is False: an associated card prints one, the
    measured iwlwifi block included; an idle managed card prints none."""
    lines = [f"phy#{phy}", f"\tInterface {name}", f"\t\tifindex {phy + 3}",
             f"\t\twdev 0x{phy + 1:x}", f"\t\taddr {own}"]
    if ssid is not None:
        lines.append(f"\t\tssid {ssid}")
    lines.append(f"\t\ttype {type_}")
    if channel:
        lines.append("\t\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz")
    lines.append("\t\ttxpower 22.00 dBm")
    return "\n".join(lines) + "\n"


def _connected(name: str, ap: str, ssid: str) -> str:
    return (f"Connected to {ap} (on {name})\n\tSSID: {ssid}\n\tfreq: 5180.0\n"
            "\tRX: 1000 bytes (10 packets)\n\tTX: 2000 bytes (20 packets)\n"
            "\tsignal: -52 dBm\n\trx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n"
            "\ttx bitrate: 650.0 MBit/s VHT-MCS 7 80MHz short GI VHT-NSS 2\n\n"
            "\tbss flags: short-slot-time\n\tdtim period: 1\n\tbeacon int: 100\n")


NOT_CONNECTED = "Not connected.\n"
PHY = "Wiphy phy0\n\tBand 2:\n\t\tFrequencies:\n\t\t\t* 5180.0 MHz [36] (22.0 dBm)\n"


class Iw:
    """A fake iw: `dev`, `phy`, and `dev <if> link` per card. A link answer
    is text, an (exit code, stdout, stderr) triple, or an exception to
    raise. Records every argv after the program name."""

    def __init__(self, dev: str, links: dict | None = None):
        self.dev = dev
        self.links = links or {}
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout=None):
        args = list(argv[1:])
        self.calls.append(args)
        if args == ["dev"]:
            return 0, self.dev, ""
        if args == ["phy"]:
            return 0, PHY, ""
        if len(args) == 3 and args[0] == "dev" and args[2] == "link":
            answer = self.links.get(args[1], NOT_CONNECTED)
            if isinstance(answer, BaseException):
                raise answer
            if isinstance(answer, tuple):
                return answer
            return 0, answer, ""
        raise AssertionError(f"command this test did not plan: {args}")

    def link_calls(self) -> list[list[str]]:
        return [c for c in self.calls if len(c) == 3 and c[0] == "dev" and c[2] == "link"]


def _scanner(iw: Iw, sysfs) -> RealScanner:
    return RealScanner(iw_path="/test/iw", runner=iw, scan_via=SCAN_VIA_DIRECT,
                       exists=lambda _p: True, sysfs_net=str(sysfs))


@pytest.fixture
def sysfs(tmp_path):
    """An empty sysfs: admin_up and operstate are unknown (None) for every
    card unless a test writes its flags."""
    root = tmp_path / "sysfs-net"
    root.mkdir()
    return root


def _flags(sysfs, name: str, value: str) -> None:
    (sysfs / name).mkdir()
    (sysfs / name / "flags").write_text(value + "\n", encoding="ascii")


# --- 3.1 - 3.5: which card is asked, and what is written ---------------------


def test_a_card_without_its_ssid_line_takes_the_name_from_its_link(sysfs):
    iw = Iw(_block("wlp3s0", 0, OWN_A), {"wlp3s0": _connected("wlp3s0", AP_A, "bvj")})
    (card,) = _scanner(iw, sysfs).interfaces()
    assert card.connected is True
    assert card.ssid == "bvj"
    assert iw.link_calls() == [["dev", "wlp3s0", "link"]]
    # Only the name: the rest of the card is still what `iw dev` printed.
    assert (card.channel, card.freq_mhz, card.width_mhz) == (36, 5180, 80)


HIDDEN = {"empty": "", "zeros": "\\x00\\x00\\x00"}


@pytest.mark.parametrize("ssid", HIDDEN.values(), ids=HIDDEN)
def test_a_card_on_a_network_that_hides_its_name_is_connected(sysfs, ssid):
    iw = Iw(_block("wlp3s0", 0, OWN_A) + _block("wlx0", 1, OWN_B, channel=False),
            {"wlp3s0": _connected("wlp3s0", AP_A, ssid)})
    scanner = _scanner(iw, sysfs)
    cards = scanner.interfaces()
    assert [(c.connected, c.ssid) for c in cards] == [(True, None), (False, None)]
    assert "associated" not in cards[0].to_dict() and cards[0].to_dict()["ssid"] is None
    assert scanner.resolve_link_interface() == "wlp3s0"
    with TestClient(create_app(scanner)) as client:
        body = client.get("/api/link").json()
        adapters = client.get("/api/capabilities").json()["adapters"]
    assert body["connected"] is True and body["interfaces"]["connected"] == ["wlp3s0"]
    assert [a["connected"] for a in adapters] == [True, False]
    lines = describe_interfaces(cards).splitlines()
    assert any("wlp3s0" in line and "not connected" not in line and "connected" in line for line in lines)
    assert any("wlx0" in line and "not connected" in line for line in lines)


def test_the_mock_says_the_same_of_a_network_that_hides_its_name(tmp_path):
    dev, link = tmp_path / "dev.txt", tmp_path / "link.txt"
    dev.write_text(_block("wlp3s0", 0, OWN_A), encoding="utf-8")
    for answer, connected in ((_connected("wlp3s0", AP_A, ""), True), (NOT_CONNECTED, False)):
        link.write_text(answer, encoding="utf-8")
        (card,) = MockScanner(dev_fixture=dev, link_fixture=link).interfaces()
        assert (card.connected, card.ssid) == (connected, None)


def test_a_card_whose_link_says_not_connected_stays_not_connected(sysfs):
    iw = Iw(_block("wlp3s0", 0, OWN_A), {"wlp3s0": NOT_CONNECTED})
    (card,) = _scanner(iw, sysfs).interfaces()
    assert card.connected is False and card.ssid is None
    assert iw.link_calls() == [["dev", "wlp3s0", "link"]]


def test_a_card_with_its_ssid_line_is_not_asked_and_keeps_that_name(sysfs):
    # The link would say another name: it is never read.
    iw = Iw(_block("wlp3s0", 0, OWN_A, ssid="bvj"), {"wlp3s0": _connected("wlp3s0", AP_A, "Komsu 5G")})
    (card,) = _scanner(iw, sysfs).interfaces()
    assert card.ssid == "bvj"
    assert iw.link_calls() == []


@pytest.mark.parametrize("type_", ["monitor", "AP", "P2P-client", "IBSS", "mesh point"])
def test_a_card_that_is_not_managed_is_not_asked(sysfs, type_):
    iw = Iw(_block("wlp3s0", 0, OWN_A, type_=type_), {"wlp3s0": _connected("wlp3s0", AP_A, "bvj")})
    (card,) = _scanner(iw, sysfs).interfaces()
    assert card.ssid is None
    assert iw.link_calls() == []


def test_a_card_that_is_down_is_not_asked(sysfs):
    _flags(sysfs, "wlp3s0", "0x1002")
    iw = Iw(_block("wlp3s0", 0, OWN_A), {"wlp3s0": _connected("wlp3s0", AP_A, "bvj")})
    (card,) = _scanner(iw, sysfs).interfaces()
    assert card.admin_up is False and card.ssid is None
    assert iw.link_calls() == []


def test_a_card_that_is_up_is_asked(sysfs):
    _flags(sysfs, "wlp3s0", "0x1003")
    iw = Iw(_block("wlp3s0", 0, OWN_A), {"wlp3s0": _connected("wlp3s0", AP_A, "bvj")})
    (card,) = _scanner(iw, sysfs).interfaces()
    assert card.admin_up is True and card.ssid == "bvj"
    assert iw.link_calls() == [["dev", "wlp3s0", "link"]]


@pytest.mark.parametrize("channel, asked", [(True, True), (False, False)], ids=["channel", "no-channel"])
def test_only_a_card_with_a_channel_line_is_asked(sysfs, caplog, channel, asked):
    """A card with no ssid line is asked only when its block has a
    channel line - an associated card has one, an idle one has none. The
    idle card stays not connected, as `iw dev` says, with no record."""
    caplog.set_level(logging.DEBUG)
    iw = Iw(_block("wlp3s0", 0, OWN_A, channel=channel), {"wlp3s0": _connected("wlp3s0", AP_A, "bvj")})
    (card,) = _scanner(iw, sysfs).interfaces()
    assert iw.link_calls() == ([["dev", "wlp3s0", "link"]] if asked else [])
    assert card.connected is asked
    assert [r for r in caplog.records if r.name.startswith("glimta")] == []


def test_a_reading_that_names_another_card_is_not_this_cards(sysfs):
    """The guard the mock needs: its one link recording answers every card."""
    iw = Iw(_block("wlp3s0", 0, OWN_A), {"wlp3s0": _connected("wlp4s0", AP_A, "bvj")})
    (card,) = _scanner(iw, sysfs).interfaces()
    assert card.ssid is None and card.connected is False


def test_the_mock_keeps_its_recorded_cards_as_they_were():
    """The default dev recording lists a second managed card with no ssid
    line; the link recording belongs to the first. Nothing is borrowed."""
    cards = MockScanner().interfaces()
    assert [(c.name, c.connected) for c in cards] == [
        (c.name, c.ssid is not None) for c in MockScanner().list_interfaces()]
    assert [c.connected for c in cards] == [True, False]


# --- 3.6 / 3.7: a failed reading -----------------------------------------------


def _unreadable(monkeypatch):
    def broken(text):
        raise ValueError("planted\nparser failure")
    monkeypatch.setattr(iwtext, "parse_link", broken)
    return NOT_CONNECTED


@pytest.mark.parametrize("make, cls", [
    (lambda mp: (1, "", "command failed: No such device (-19)\nsecond line\n" + "x" * 400), "ScanInterfaceGone"),
    (lambda mp: subprocess.TimeoutExpired(["/test/iw", "dev", "wlp3s0", "link"], 15.0), "ScanTimedOut"),
    (_unreadable, "IwOutputUnreadable"),
], ids=["iw-error", "timeout", "unreadable"])
def test_a_link_failure_leaves_the_card_not_connected_with_one_debug_line(sysfs, caplog, monkeypatch, make, cls):
    iw = Iw(_block("wlp3s0", 0, OWN_A), {"wlp3s0": make(monkeypatch)})
    scanner = _scanner(iw, sysfs)
    caplog.set_level(logging.DEBUG)
    client = TestClient(create_app(scanner))
    caplog.clear()

    (card,) = scanner.interfaces()
    assert card.connected is False

    # parsed() writes under the same module's logger; the completion's own
    # line is the one about the network name.
    (record,) = [r for r in caplog.records if r.name == COMPLETION_LOG and r.msg.startswith("the link of ")]
    assert record.levelno == logging.DEBUG
    assert not record.exc_info and not record.stack_info
    message = record.getMessage()
    assert "\n" not in message and "\r" not in message
    assert message.startswith(f"the link of wlp3s0 could not be read for its network name: {cls}(")
    detail = message.split(": ", 1)[1]
    assert len(detail) <= iwtext._DETAIL_MAX + len("...")

    # The routes that list the cards write nothing above DEBUG for it and
    # still answer. (/api/link is left out: its own reading is this same
    # failing command, which it reports as it did before.)
    caplog.clear()
    assert client.get("/api/interfaces").status_code == 200
    capabilities = client.get("/api/capabilities")
    assert capabilities.status_code == 200
    assert [a["connected"] for a in capabilities.json()["adapters"]] == [False]
    assert [r for r in caplog.records if r.name == APP_LOG and r.levelno >= logging.WARNING] == []
    assert all(r.levelno == logging.DEBUG for r in caplog.records
               if r.name == COMPLETION_LOG and r.msg.startswith("the link of "))
    if cls == "IwOutputUnreadable":
        # parsed() still writes its own ERROR line for text a parser could
        # not read - the scanner layer's record.
        assert any(r.name == "glimta.core.scanner.iwtext" and r.levelno == logging.ERROR
                   for r in caplog.records)


def test_an_unexpected_exception_of_the_link_reading_passes_through(sysfs):
    iw = Iw(_block("wlp3s0", 0, OWN_A), {"wlp3s0": RuntimeError("not a scanner failure")})
    with pytest.raises(RuntimeError, match="not a scanner failure"):
        _scanner(iw, sysfs).interfaces()


def test_an_ordinary_listing_writes_no_record(sysfs, caplog):
    caplog.set_level(logging.DEBUG)
    iw = Iw(_block("wlp4s0", 1, OWN_B, ssid="Komsu 5G") + _block("wlp3s0", 0, OWN_A),
            {"wlp3s0": NOT_CONNECTED})
    _scanner(iw, sysfs).interfaces()
    assert [r for r in caplog.records if r.name.startswith("glimta")] == []


# --- 3.8: two cards ----------------------------------------------------------


def test_two_cards_one_with_its_line_one_without_are_both_connected(sysfs):
    iw = Iw(_block("wlp4s0", 1, OWN_B, ssid="Komsu 5G") + _block("wlp3s0", 0, OWN_A),
            {"wlp3s0": _connected("wlp3s0", AP_A, "bvj"),
             "wlp4s0": _connected("wlp4s0", AP_B, "Komsu 5G")})
    cards = _scanner(iw, sysfs).interfaces()
    assert [(c.name, c.connected, c.ssid) for c in cards] == [
        ("wlp4s0", True, "Komsu 5G"), ("wlp3s0", True, "bvj")]
    assert iw.link_calls() == [["dev", "wlp3s0", "link"]]
    # The commands of one listing, in order: one more than before, for the
    # card without its line.
    assert iw.calls == [["dev"], ["dev", "wlp3s0", "link"], ["phy"]]


# --- 3.9: the same bytes give the same name on both paths ---------------------

#: As iw's print_ssid_escaped prints them - the one function behind both
#: `iw dev`'s "ssid" and `iw link`'s "SSID:" (iw 6.17 util.c, interface.c,
#: scan.c print_ssid).
ESCAPED = [
    "bvj",
    "Komsu 5G",                               # an inner space stays a space
    r"\x20Hemman\xc3\xa4tet\x5c",             # edge spaces, UTF-8, a backslash
    r"Komsu\xff5G",                           # not UTF-8: stays escaped
    r"\x1b[31mbvj",                           # a control byte: stays escaped
    r"\xe2\x80\xaebvj",                       # a bidi override: stays escaped
]


@pytest.mark.parametrize("escaped", ESCAPED)
def test_the_dev_and_link_paths_give_the_same_name(sysfs, escaped):
    from_dev = parse_iw_dev(_block("wlp3s0", 0, OWN_A, ssid=escaped))[0].ssid
    from_link = parse_link(_connected("wlp3s0", AP_A, escaped)).ssid
    assert from_dev is not None and from_dev == from_link

    # And end to end: one card printed with its line, one completed.
    iw = Iw(_block("wlp4s0", 1, OWN_B, ssid=escaped) + _block("wlp3s0", 0, OWN_A),
            {"wlp3s0": _connected("wlp3s0", AP_A, escaped)})
    with_line, completed = _scanner(iw, sysfs).interfaces()
    assert completed.ssid == with_line.ssid == from_dev


# --- 3.10: the layers above, one card -------------------------------------------


def test_a_one_card_machine_reads_as_connected_above_the_scanner(sysfs):
    iw = Iw(_block("wlp3s0", 0, OWN_A), {"wlp3s0": _connected("wlp3s0", AP_A, "bvj")})
    client = TestClient(create_app(_scanner(iw, sysfs)))

    (listed,) = client.get("/api/interfaces").json()["interfaces"]
    assert listed["name"] == "wlp3s0" and listed["ssid"] == "bvj"

    link = client.get("/api/link").json()
    assert link["connected"] is True and link["interface"] == "wlp3s0"
    note = link["interfaces"]
    assert note["connected"] == ["wlp3s0"] and note["choice"] == "single"
    assert [i["ssid"] for i in note["all"]] == ["bvj"]

    (adapter,) = client.get("/api/capabilities").json()["adapters"]
    assert adapter["connected"] is True and adapter["in_use"] is True


# --- one answer to "is it connected" --------------------------------------------
#
# The completion above runs where the answer depends on it: interfaces()
# (the card list, the note, the capability object), and RealScanner's two
# resolvers - the link and walk-test choice when it depends on which card
# is connected, the scan choice's AmbiguousInterface message. So the note
# and the card that is read never contradict each other.

S1 = (_block("wlp3s0", 0, OWN_A), {"wlp3s0": _connected("wlp3s0", AP_A, "bvj")})
S2 = (_block("wlp3s0", 0, OWN_A) + _block("wlx0", 1, OWN_B, channel=False),
      {"wlp3s0": _connected("wlp3s0", AP_A, "bvj"), "wlx0": NOT_CONNECTED})
S3 = (_block("wlp3s0", 0, OWN_A, ssid="bvj") + _block("wlx0", 1, OWN_B, ssid="Komsu 5G"),
      {"wlp3s0": _connected("wlp3s0", AP_A, "bvj"), "wlx0": _connected("wlx0", AP_B, "Komsu 5G")})
S4 = (_block("wlp3s0", 0, OWN_A) + _block("wlx0", 1, OWN_B, ssid="Komsu 5G"),
      {"wlp3s0": _connected("wlp3s0", AP_A, "bvj"), "wlx0": _connected("wlx0", AP_B, "Komsu 5G")})
#: Both cards idle, neither with an ssid or a channel line.
S5 = (_block("wlp3s0", 0, OWN_A, channel=False) + _block("wlx0", 1, OWN_B, channel=False),
      {"wlp3s0": NOT_CONNECTED, "wlx0": NOT_CONNECTED})
SCENARIOS = {"S1": S1, "S2": S2, "S3": S3, "S4": S4}


def _outcome(scenario, sysfs):
    """What each view says with no card named and no scan yet: the link
    reading and its note, the walk-test choice, the scan choice, the card
    list and the capability object - and the commands of one /api/link."""
    from glimta.core.scanner.errors import ScannerError
    from glimta.web.app import build_walktest_sample_factory
    from glimta.web.walktest_runner import WalkTestRejected

    dev, links = scenario
    iw = Iw(dev, links)
    scanner = _scanner(iw, sysfs)
    app = create_app(scanner)
    client = TestClient(app)

    iw.calls.clear()
    response = client.get("/api/link")
    link_commands = list(iw.calls)
    body = response.json()
    try:
        walk = build_walktest_sample_factory(app.state.service, None)[0]
    except WalkTestRejected as exc:
        walk = ("rejected", str(exc))
    try:
        scan = scanner.resolve_interface(None)
    except ScannerError as exc:
        scan = (type(exc).__name__, [(i.name, i.connected) for i in exc.interfaces])
    listed = client.get("/api/interfaces")
    capabilities = client.get("/api/capabilities")
    return {
        "link_http": response.status_code,
        "read": body["interface"] if body["connected"] else None,
        "choice": body["interfaces"]["choice"],
        "note_connected": body["interfaces"]["connected"],
        "walk": walk,
        "scan": scan,
        "listed": [(i["name"], i["ssid"] is not None) for i in listed.json()["interfaces"]],
        "capability_connected": [a["connected"] for a in capabilities.json()["adapters"]],
        "http": (listed.status_code, capabilities.status_code),
        "link_commands": link_commands,
    }


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_the_note_and_the_card_read_agree(sysfs, name):
    """Whatever the note says, the reading and the walk test follow it: one
    connected card is the card read and the walk test's card; two is a
    choice for the user, with nothing read and the walk test refused."""
    out = _outcome(SCENARIOS[name], sysfs)
    assert out["link_http"] == 200
    connected = out["note_connected"]
    assert connected == [n for n, is_connected in out["listed"] if is_connected]
    if len(connected) == 1:
        assert out["choice"] in ("single", "auto")
        assert out["read"] == out["walk"] == connected[0]
    else:
        assert len(connected) == 2 and out["choice"] == "ambiguous"
        assert out["read"] is None
        assert out["walk"][0] == "rejected"


def test_s1_one_card_without_its_line_is_the_connected_single_card(sysfs):
    out = _outcome(S1, sysfs)
    assert (out["read"], out["choice"], out["note_connected"]) == ("wlp3s0", "single", ["wlp3s0"])
    assert out["walk"] == out["scan"] == "wlp3s0"
    assert out["capability_connected"] == [True]


def test_s2_the_typical_two_card_machine_follows_the_onboard_card(sysfs):
    """The connected onboard card with no ssid line and an idle USB card:
    no ambiguity - the panel reads the onboard card, the walk test samples
    it, and the scan choice still asks which card to scan, saying which
    one is connected."""
    out = _outcome(S2, sysfs)
    assert (out["read"], out["choice"], out["note_connected"]) == ("wlp3s0", "auto", ["wlp3s0"])
    assert out["walk"] == "wlp3s0"
    assert out["scan"] == ("AmbiguousInterface", [("wlp3s0", True), ("wlx0", False)])
    assert out["capability_connected"] == [True, False]


def test_s4_reads_exactly_as_s3(sysfs, tmp_path):
    """Two connected cards, one without its ssid line, behave as two
    connected cards that both have it: same choice, same refusal, same scan
    answer, same HTTP codes - the commands aside."""
    other = tmp_path / "sysfs-s3"
    other.mkdir()
    s3, s4 = _outcome(S3, other), _outcome(S4, sysfs)
    del s3["link_commands"], s4["link_commands"]
    assert s4 == s3
    assert s4["choice"] == "ambiguous" and s4["note_connected"] == ["wlp3s0", "wlx0"]


def _links(calls):
    return [c[1] for c in calls if len(c) == 3 and c[2] == "link"]


def test_the_commands_of_one_link_poll(sysfs):
    """Pinned so a change in cost is seen. One card: the reading and one
    completion (interfaces()); the resolver does not ask, as one card is
    chosen connected or not. S2 before any scan: the connected card
    without its line is completed by the link choice and by the card list
    - no cache between calls - and read once; the scan choice's message
    is caught by the note and never read. The idle card has no
    channel line and is never asked. S4: the two completions, no reading
    (two connected cards)."""
    assert sorted(_links(_outcome(S1, sysfs)["link_commands"])) == ["wlp3s0"] * 2
    s2 = _links(_outcome(S2, sysfs)["link_commands"])
    assert (s2.count("wlp3s0"), s2.count("wlx0")) == (3, 0)
    assert _links(_outcome(S3, sysfs)["link_commands"]) == []
    assert _links(_outcome(S4, sysfs)["link_commands"]) == ["wlp3s0"] * 2


def test_s2_the_idle_card_is_never_asked(sysfs):
    """In S2 the idle USB card - no ssid line, no channel line - is
    asked its link by no view: not by the link poll, not by the card list,
    not by the capability object, not by the scan choice's message."""
    iw = Iw(*S2)
    scanner = _scanner(iw, sysfs)
    client = TestClient(create_app(scanner))
    assert client.get("/api/link").json()["interfaces"]["choice"] == "auto"
    assert client.get("/api/interfaces").status_code == 200
    assert client.get("/api/capabilities").status_code == 200
    from glimta import messages
    from glimta.core.scanner.errors import AmbiguousInterface
    with pytest.raises(AmbiguousInterface) as caught:
        scanner.resolve_interface()
    assert "wlx0" in messages.describe(caught.value)
    assert ["dev", "wlx0", "link"] not in iw.calls


def test_s5_two_idle_cards_cost_no_link_command(sysfs):
    """Both cards idle and without their lines: nothing is asked, nothing
    is read, the note says none - as before the completion existed."""
    iw = Iw(*S5)
    client = TestClient(create_app(_scanner(iw, sysfs)))
    body = client.get("/api/link").json()
    assert (body["connected"], body["interface"]) == (False, None)
    assert (body["interfaces"]["choice"], body["interfaces"]["connected"]) == ("none", [])
    assert client.get("/api/capabilities").json()["adapters"][0]["connected"] is False
    assert iw.link_calls() == []


def test_the_scan_choice_message_is_completed_only_when_read(sysfs):
    """resolve_interface's AmbiguousInterface completes its cards
    when the message is worded, not when it is raised. The link poll's note
    (LinkService.scan_interface) and the default scan card
    (ScanService.default_interface) catch it and keep only "no card": they
    ask nothing. The message, when read, still says which card is
    connected - completed once, however often it is read."""
    from glimta import messages
    from glimta.core.scanner.errors import AmbiguousInterface

    iw = Iw(*S4)
    scanner = _scanner(iw, sysfs)
    app = create_app(scanner)
    iw.calls.clear()
    assert app.state.service.default_interface() is None
    from glimta.web.app import LinkService
    assert LinkService(scanner, scan_service=app.state.service).scan_interface() is None
    assert iw.link_calls() == []

    with pytest.raises(AmbiguousInterface) as caught:
        scanner.resolve_interface()
    exc = caught.value
    assert iw.link_calls() == []
    assert str(exc) == "AmbiguousInterface(candidates=['wlp3s0', 'wlx0'])"
    assert exc.candidates == ["wlp3s0", "wlx0"] and len(exc.interfaces) == 2
    repr(exc.interfaces)
    assert iw.link_calls() == []
    text = messages.describe(exc)
    assert iw.link_calls() == [["dev", "wlp3s0", "link"]]
    assert "bvj" in text and "Komsu 5G" in text and "not connected" not in text
    assert messages.describe(exc) == text
    assert [(i.name, i.connected) for i in exc.interfaces] == [("wlp3s0", True), ("wlx0", True)]
    assert iw.link_calls() == [["dev", "wlp3s0", "link"]]


def test_a_named_card_or_a_single_card_costs_the_resolver_no_command(sysfs):
    iw = Iw(*S2)
    scanner = _scanner(iw, sysfs)
    assert scanner.resolve_link_interface("wlx0") == "wlx0"
    assert scanner.resolve_interface("wlx0") == "wlx0"
    iw_one = Iw(*S1)
    one = _scanner(iw_one, sysfs)
    assert one.resolve_link_interface() == one.resolve_interface() == "wlp3s0"
    assert iw.link_calls() == iw_one.link_calls() == []


#: S2 with the idle card's block given a channel line, so the guards below
#: are what keeps a card from being asked - not the missing channel.
S2_IDLE_WITH_CHANNEL = (_block("wlp3s0", 0, OWN_A) + _block("wlx0", 1, OWN_B), S2[1])


def test_the_resolvers_keep_the_completion_guards(sysfs):
    """Down, not managed, another card's reading: the same rule as
    interfaces() - the resolvers read admin_up themselves for it."""
    _flags(sysfs, "wlp3s0", "0x1002")
    iw = Iw(*S2_IDLE_WITH_CHANNEL)
    assert _scanner(iw, sysfs).resolve_link_interface() is None
    assert iw.link_calls() == [["dev", "wlx0", "link"]]

    iw = Iw(_block("wlp4s0", 2, OWN_A) + _block("wlx0", 1, OWN_B),
            {"wlp4s0": _connected("wlp9s0", AP_A, "bvj")})
    assert _scanner(iw, sysfs).resolve_link_interface() is None


def test_a_link_failure_in_the_resolver_is_one_debug_line(sysfs, caplog):
    caplog.set_level(logging.DEBUG)
    iw = Iw(*S2_IDLE_WITH_CHANNEL)
    iw.links = dict(iw.links, wlx0=(1, "", "command failed: No such device (-19)"))
    assert _scanner(iw, sysfs).resolve_link_interface() == "wlp3s0"
    (record,) = [r for r in caplog.records if r.name == COMPLETION_LOG]
    assert record.levelno == logging.DEBUG
    assert record.getMessage().startswith(
        "the link of wlx0 could not be read for its network name: ScanInterfaceGone(")


def test_the_mock_note_and_reading_agree():
    client = TestClient(create_app(MockScanner()))
    body = client.get("/api/link").json()
    assert body["connected"] is True
    assert body["interfaces"]["connected"] == [body["interface"]]
