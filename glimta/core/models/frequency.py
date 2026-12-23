"""Frequency -> band / channel conversions.

The parser applies its own priority order when deriving a channel:
DS Parameter set -> HT operation primary channel -> frequency (this module).
Frequency is the last resort; in the fixture the 5200 and 5825 MHz BSSes carry
neither of the other two sources (edge case 10).
"""

from __future__ import annotations

BAND_2_4 = "2.4"
BAND_5 = "5"
BAND_6 = "6"
#: Every band value, in order: the closed set a "band" field can hold.
BANDS = (BAND_2_4, BAND_5, BAND_6)

# Band boundaries (edge case 11). 5 GHz runs to 5924: its top sub-band, U-NII-4
# (5850-5925), carries channel 177 at 5885 and channel 181 at 5905 MHz, and
# 6 GHz starts at the band edge 5925. Ending 5 GHz at 5895 left 5905 in no band
# at all, so a card's "5905.0 MHz [181]" line was dropped. The channel number
# alone does not name a frequency: 6 GHz channel 181 is 6855 MHz, a different
# one.
_BAND_RANGES = (
    (2401, 2495, BAND_2_4),
    (5150, 5924, BAND_5),
    (5925, 7125, BAND_6),
)


def band_edges(band: str) -> tuple[int, int]:
    """The lowest and the highest megahertz of one of BANDS."""
    return next((low, high) for low, high, name in _BAND_RANGES if name == band)


def band_for_freq(freq_mhz: int | None) -> str | None:
    """Band label for a frequency. None when unknown - never guessed."""
    if freq_mhz is None:
        return None
    for low, high, band in _BAND_RANGES:
        if low <= freq_mhz <= high:
            return band
    return None


def channel_for_freq(freq_mhz: int | None) -> int | None:
    """Channel number for a frequency, or None when it cannot be derived."""
    band = band_for_freq(freq_mhz)
    if band is None or freq_mhz is None:
        return None

    if band == BAND_2_4:
        if freq_mhz == 2484:  # channel 14 does not follow the formula
            return 14
        if 2412 <= freq_mhz <= 2472 and (freq_mhz - 2412) % 5 == 0:
            return (freq_mhz - 2407) // 5
        return None

    if band == BAND_5:
        if (freq_mhz - 5000) % 5 == 0:
            return (freq_mhz - 5000) // 5
        return None

    # 6 GHz
    if freq_mhz == 5935:  # channel 2 does not follow the formula
        return 2
    if 5955 <= freq_mhz <= 7115 and (freq_mhz - 5955) % 5 == 0:
        return (freq_mhz - 5950) // 5
    return None
