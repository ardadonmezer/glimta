"""iw's text of a multi-link (WiFi 7) connection: `iw link` and
`iw station dump`, and its card in `iw dev`."""

from __future__ import annotations

import re

import pytest

from glimta.core.scanner.iface import parse_iw_dev
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.real import SCAN_VIA_DIRECT, RealScanner
from glimta.core.scanner.station_parser import parse_station_dump
from fixture_files import every_recording, fixture

LINK = fixture("wifi7-client-link-three-links.txt").read_text(encoding="utf-8")
STATION = fixture("wifi7-client-station-dump-multi-link.txt").read_text(encoding="utf-8")
#: The address of the whole and those of the links, as the texts give them.
MLD, *BSSIDS = dict.fromkeys(re.findall(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", LINK))


def without_link(text: str, number: int) -> str:
    """The text without the two lines of one link."""
    return re.sub(rf"^\tLink {number} BSSID .*\n\t\tfreq: .*\n", "", text, flags=re.M)


def one_link() -> str:
    return without_link(without_link(LINK, 0), 2)


def test_three_links_are_read_and_the_values_are_put_beside_none_of_them():
    link = parse_link(LINK)
    assert link.connected and link.ssid == "bvj" and link.interface == "wifi7"
    assert link.mld_address == link.key == MLD
    assert [(p.link_id, p.bssid, p.freq_mhz) for p in link.links] == [
        (0, BSSIDS[0], 2412), (1, BSSIDS[1], 5500), (2, BSSIDS[2], 6295)]
    assert (link.bssid, link.freq_mhz, link.band, link.channel, link.channel_source) == (None,) * 5
    assert (link.signal_dbm, link.rx.mbps, link.tx.mbps) == (-69, 34.4, 86.0)
    assert (link.rx_bytes, link.rx_packets, link.tx_bytes, link.tx_packets) == (176224, 685, 34937, 200)
    assert (link.dtim_period, link.beacon_int_tu, link.bss_flags) == (1, 200, None)


def test_the_only_link_has_every_value_and_its_own_bssid():
    link = parse_link(one_link())
    assert (link.bssid, link.freq_mhz, link.band, link.channel) == (BSSIDS[1], 5500, "5", 100)
    assert link.mld_address == link.key == MLD and len(link.links) == 1
    assert link.signal_dbm == -69 and link.rx_packets == 685


def test_the_statistics_of_the_whole_alone_say_that_the_address_is_no_bssid():
    text = LINK
    for number in range(3):
        text = without_link(text, number)
    link = parse_link(text)
    assert link.bssid is None and link.links == () and link.mld_address == MLD
    assert link.signal_dbm == -69


@pytest.mark.parametrize("printed", ["-1", "15", "999"])
def test_a_link_id_that_is_none_is_unknown(printed):
    link = parse_link(LINK.replace("\tLink 1 BSSID", f"\tLink {printed} BSSID"))
    assert [p.link_id for p in link.links] == [0, None, 2]
    assert [p.bssid for p in link.links] == BSSIDS


def test_a_link_without_a_frequency_does_not_take_the_next_ones():
    link = parse_link(LINK.replace("\t\tfreq: 2412.0\n", ""))
    assert [p.freq_mhz for p in link.links] == [None, 5500, 6295]
    alone = parse_link(one_link().replace("\t\tfreq: 5500.0\n", ""))
    assert (alone.bssid, alone.freq_mhz, alone.band, alone.channel) == (BSSIDS[1], None, None, None)


def test_the_address_of_the_whole_can_be_that_of_one_link():
    link = parse_link(LINK.replace(MLD, BSSIDS[0]))
    assert link.bssid is None and link.freq_mhz is None and link.link_unknown
    assert link.mld_address == BSSIDS[0] and [p.bssid for p in link.links] == BSSIDS


def test_a_line_about_inconsistent_addresses_changes_nothing():
    odd = LINK.replace("\tLink 1", "\t!! inconsistent MLD address information\n\tLink 1")
    assert parse_link(odd).links == parse_link(LINK).links


@pytest.mark.parametrize("path", [p for p in every_recording() if "-link-" in p.name and "wifi7-client" not in p.name],
                         ids=lambda path: path.name)
def test_an_ordinary_connection_has_its_bssid_and_no_link(path):
    link = parse_link(path.read_text(encoding="utf-8"))
    assert link.mld_address is None and link.links == ()
    assert link.bssid and link.freq_mhz and link.key == link.bssid
    assert not {"mld_address", "links"} & set(link.to_dict())


def test_the_station_entry_carries_the_address_of_the_whole():
    (station,) = parse_station_dump(STATION)
    assert station.mac == parse_link(LINK).key == MLD
    assert (station.signal_dbm, station.signal_avg_dbm, station.rx_packets) == (-69, -68, 685)


#: Per-link blocks after the station's own fields, made up by hand: each has
#: its address and fields of the same names, two tabs deep.
LINK_BLOCKS = "".join(
    f"\tLink {number}:\n\t\taddress: {address}\n\t\tsignal:  \t{dbm} dBm\n\t\tsignal avg:\t{dbm} dBm\n"
    f"\t\trx packets:\t{number + 7}\n\t\tbeacon rx:\t{number + 90}\n\t\ttx bitrate:\t6.0 MBit/s\n"
    for number, address, dbm in zip((0, 1, 2), BSSIDS, (-50, -60, -70), strict=True))


def test_blocks_of_the_links_leave_the_stations_own_values():
    (with_blocks,), (alone,) = parse_station_dump(STATION + LINK_BLOCKS), parse_station_dump(STATION)
    assert with_blocks == alone


@pytest.mark.parametrize("number", ["0", "-1"])
def test_a_value_only_a_link_has_is_unknown_for_the_connection(number):
    own = "".join(line for line in STATION.splitlines(keepends=True)
                  if not re.match(r"\t(signal|signal avg|tx bitrate|rx packets):", line))
    (station,) = parse_station_dump(own + LINK_BLOCKS.replace("\tLink 0:", f"\tLink {number}:"))
    assert (station.signal_dbm, station.signal_avg_dbm, station.rx_packets, station.beacon_rx) == (None,) * 4
    assert station.tx_bitrate.mbps is None and station.rx_bytes == 176224


def test_the_station_after_one_with_link_blocks_is_read_in_full():
    second = STATION.replace(MLD, BSSIDS[2]).replace("-69 dBm", "-41 dBm")
    first, other = parse_station_dump(STATION + LINK_BLOCKS + second)
    assert first.signal_dbm == -69 and (other.mac, other.signal_dbm) == (BSSIDS[2], -41)


# --- the card in the `iw dev` listing ------------------------------------------------

#: The card's block as `iw dev` prints it: one tab deeper than `info`.
DEV = "phy#0\n" + "".join(
    f"\t{line}" for line in fixture("wifi7-client-iw-dev-info-multi-link.txt")
    .read_text(encoding="utf-8").splitlines(keepends=True) if "wiphy" not in line)
#: The same block without its name line, and an idle card beside it.
NAMELESS_DEV = re.sub(r"^\t\tssid .*\n", "", DEV, flags=re.M)
IDLE_DEV = "phy#1\n\tInterface wlx1\n\t\tifindex 4\n\t\ttype managed\n\t\ttxpower 20.00 dBm\n"


class Iw:
    """A fake iw that answers `dev` with one text and every card's link with
    another, and records which cards were asked."""

    def __init__(self, dev: str, link: str = LINK):
        self.dev, self.link, self.asked = dev, link, []

    def __call__(self, argv, timeout=None):
        args = list(argv[1:])
        if args == ["dev"]:
            return 0, self.dev, ""
        if args == ["phy"]:
            return 0, "", ""
        assert args[0] == "dev" and args[2] == "link", args
        self.asked.append(args[1])
        return 0, self.link, ""


def scanner(iw: Iw, tmp_path) -> RealScanner:
    return RealScanner(iw_path="/test/iw", runner=iw, scan_via=SCAN_VIA_DIRECT, exists=lambda _p: True,
                       sysfs_net=str(tmp_path))


def test_the_links_of_a_card_are_not_its_channel():
    (card,) = parse_iw_dev(DEV)
    assert card.multi_link and card.ssid == "bvj" and card.name == "wifi7"
    assert (card.channel, card.freq_mhz, card.width_mhz) == (None, None, None)
    assert "multi_link" not in card.to_dict()


def test_a_multi_link_card_without_a_name_line_is_connected(tmp_path):
    iw = Iw(NAMELESS_DEV + IDLE_DEV)
    assert [card.ssid for card in parse_iw_dev(iw.dev)] == [None, None]
    cards = scanner(iw, tmp_path).interfaces()
    assert [(card.name, card.ssid, card.connected) for card in cards] == [("wifi7", "bvj", True), ("wlx1", None, False)]
    assert iw.asked == ["wifi7"]


def test_the_link_view_finds_the_multi_link_card_without_a_name_line(tmp_path):
    assert scanner(Iw(NAMELESS_DEV + IDLE_DEV), tmp_path).resolve_link_interface(None) == "wifi7"


def test_a_multi_link_card_that_is_not_connected_stays_so(tmp_path):
    (card,) = scanner(Iw(NAMELESS_DEV, "Not connected.\n"), tmp_path).interfaces()
    assert not card.connected


@pytest.mark.parametrize("path", [p for p in every_recording() if "-iw-dev-" in p.name and "wifi7-client" not in p.name],
                         ids=lambda path: path.name)
def test_no_ordinary_card_is_a_multi_link_one(path):
    cards = parse_iw_dev(path.read_text(encoding="utf-8"))
    assert cards and not any(card.multi_link for card in cards)
