"""Band and channel from a frequency - the band edges in particular.

5 GHz runs to 5924 MHz and 6 GHz starts at 5925. Before that fix 5 GHz
ended at 5895, and 5905 MHz - channel 181, U-NII-4 - fell into no band at
all.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from glimta.core.models.frequency import band_for_freq, channel_for_freq
from glimta.core.scanner.phy_parser import parse_iw_phy

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
PHY_PAIRED = FIXTURES / "ax210-ax56-iw-phy-paired.txt"


@pytest.mark.parametrize("freq, band", [
    (5895, "5"),   # the old upper edge, still 5 GHz
    (5905, "5"),   # channel 181, U-NII-4
    (5924, "5"),   # last megahertz below the 6 GHz edge
    (5925, "6"),   # the 6 GHz band edge
])
def test_the_5_and_6_ghz_edge(freq, band):
    assert band_for_freq(freq) == band


def test_5905_mhz_is_5_ghz_channel_181():
    assert channel_for_freq(5905) == 181


def test_6_ghz_channel_181_is_a_different_frequency():
    """The same number on 6 GHz is 6855 MHz; the band tells them apart."""
    assert band_for_freq(6855) == "6"
    assert channel_for_freq(6855) == 181


def test_the_ax210_keeps_its_channel_181_line():
    """The live-style recording prints "* 5905.0 MHz [181] (disabled)" on the
    AX210 (phy0). It used to be dropped as a frequency in no band; now it is
    the 37th 5 GHz line, disabled, in iw's order after channel 177."""
    assert "* 5905.0 MHz [181] (disabled)" in PHY_PAIRED.read_text(encoding="utf-8")
    phys = {p.phy: p for p in parse_iw_phy(PHY_PAIRED.read_text(encoding="utf-8"))}
    five = phys["phy0"].channels["5"]
    assert len(five) == 37
    assert [(c.channel, c.freq_mhz, c.disabled) for c in five[-2:]] == [
        (177, 5885, True),
        (181, 5905, True),
    ]
    assert phys["phy0"].counts["5"]["disabled"] == 11
