"""Bitrate.mark and Bitrate.cut: fields nothing fills in yet, and no key of
the output while they are None."""

from __future__ import annotations

import pytest

from fixture_files import every_recording
from glimta.core.models.link import Bitrate, Link
from glimta.core.models.station import Station
from glimta.core.rates import MARKS
from glimta.core.scanner.link_parser import parse_link
from glimta.core.scanner.station_parser import parse_station_dump

KEYS = ["mbps", "mcs", "nss", "width_mhz", "short_gi", "raw"]


def test_a_rate_without_them_is_written_as_before():
    assert list(Bitrate(mbps=300.0, mcs=15).to_dict()) == KEYS
    assert list(Link().to_dict()["rx"]) == list(Station().to_dict()["tx_bitrate"]) == KEYS


@pytest.mark.parametrize("mark", MARKS)
@pytest.mark.parametrize("cut", [True, False])
def test_a_rate_with_them_is_written_with_them(mark, cut):
    written = Bitrate(mbps=300.0, mark=mark, cut=cut).to_dict()
    assert list(written) == [*KEYS, "mark", "cut"]
    assert (written["mark"], written["cut"]) == (mark, cut)


def test_no_parser_fills_them_in():
    rates = []
    for path in every_recording():
        text = path.read_text(encoding="utf-8")
        if "-link-" in path.name:
            link = parse_link(text)
            rates += [link.rx, link.tx]
        elif "station-dump" in path.name:
            rates += [rate for station in parse_station_dump(text) for rate in (station.rx_bitrate, station.tx_bitrate)]
    assert len(rates) > 10
    assert {(rate.mark, rate.cut) for rate in rates} == {(None, None)}
