"""Parsing `iw phy` output: which bands a wireless card can actually use.

`iw dev` says which channel an interface is on right now; it says nothing about
what the hardware is capable of. That lives in `iw phy` (the same output as
`iw list`), which prints one block per physical card:

    Wiphy phy2
        Band 1:
                * 2412 MHz [1] (30.0 dBm)
                * 2484 MHz [14] (disabled)
        Band 2:
                * 5260 MHz [52] (30.0 dBm) (radar detection)
                * 5260.0 MHz [52] (22.0 dBm) (no IR, radar detection)
                * 5845 MHz [169] (disabled)

Flags come in two shapes, both in real output: one group each -
"(no IR) (radar detection)" style - and several in one group separated by
commas, "(no IR, radar detection)", which iw 6.17 prints for the AX210. Both
are read the same way.

The flags are kept per channel, not only counted per band. The Hedy capability
object carries, for each band, which channels are allowed and which are DFS or
no-IR; that comes from here, from the card's own
regulatory view, and not from the Country element an AP advertises, which has
been seen carrying bogus values.

Two decisions are worth spelling out.

**Bands come from the frequencies, not from the "Band N:" heading.** The index
is an ordinal within the driver's own list; nothing guarantees Band 2 means
5 GHz. The frequency does, and `band_for_freq` already knows how to read one.

**"Supported" means at least one frequency that is not `disabled`.** `no IR` and
`radar detection` do NOT disqualify a frequency, and the distinction matters:
both restrict TRANSMITTING (no initiating radiation; radar-detect channels need
DFS before use), while neither prevents listening. Glimta scans passively, so
listening is all it needs. Only `disabled` means the channel is unavailable
outright - a regulatory domain switching it off entirely.

`iw phy` needs no root, like `iw link` and unlike `iw scan`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from glimta.core import bounds
from glimta.core.models.frequency import band_for_freq

_WIPHY = re.compile(r"^Wiphy\s+(\S+)")
# The frequency lines sit three tabs deep, but the depth is not load-bearing:
# what identifies them is "* <n> MHz [<channel>]".
#
# The number is optionally decimal: iw 5.19 prints "2412 MHz", 6.17 prints
# "2412.0 MHz". Requiring an integer made every line stop matching on 6.17, and
# the failure was silent - each card simply reported no bands at all, which
# this tool treats as a legitimate answer.
# Digits bounded in length: a frequency or channel longer than
# ten digits is no frequency line at all, and a phy "number" longer than
# that is none (phy_index: None). See glimta.core.scanner.numbers.
_FREQ = re.compile(r"^\s*\*\s*([0-9]{1,10}(?:\.[0-9]{1,6})?)\s*MHz\s*\[([0-9]{1,10})\](.*)$")
_PARENS = re.compile(r"\(([^)]*)\)")
_INDEX = re.compile(r"(?<!\d)(\d{1,10})(?!\d)")

DISABLED = "disabled"
NO_IR = "no ir"
RADAR = "radar detection"


@dataclass(frozen=True)
class PhyChannel:
    """One frequency line of `iw phy`, with its regulatory flags."""

    freq_mhz: int
    channel: int
    disabled: bool
    no_ir: bool
    radar: bool


@dataclass
class PhyBands:
    """What one physical card can do, as far as listening is concerned."""

    phy: str
    index: int | None = None
    bands: list[str] = field(default_factory=list)
    # Per band, every frequency line in iw's order - disabled ones included,
    # marked as such. The one source of truth; `counts` is derived from it.
    channels: dict[str, list[PhyChannel]] = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, dict[str, int]]:
        """Per band: how many frequencies are usable, and how many were
        excluded or merely restricted. "5 GHz, but every channel needs DFS" is
        a different situation from "5 GHz, wide open", and the counts say so.
        no_ir and radar are counted among the usable ones only."""
        counts: dict[str, dict[str, int]] = {}
        for band, channels in self.channels.items():
            usable = [c for c in channels if not c.disabled]
            counts[band] = {
                "usable": len(usable),
                "disabled": len(channels) - len(usable),
                "no_ir": sum(c.no_ir for c in usable),
                "radar": sum(c.radar for c in usable),
            }
        return counts


def phy_index(name: str | None) -> int | None:
    """The number out of "phy#1", "phy2" or "1". None when there is none.

    `iw dev` prints "phy#1" and `iw phy` prints "phy2"; the number is the only
    thing the two have in common. It is also NOT stable across replugs - a USB
    adapter comes back with a higher number - which is why a recording taken at
    a different moment may simply not match, and must then say nothing rather
    than guess.
    """
    if not name:
        return None
    m = _INDEX.search(name)
    return int(m.group(1)) if m else None


def _flags(rest: str) -> set[str]:
    """The parenthesised annotations after a frequency, lowercased.

    A group may hold several flags separated by commas - "(no IR, radar
    detection)" - so every group is split. The transmit power - "(30.0 dBm)" -
    is one of them and is simply not a flag we act on; it is left in the set
    rather than filtered, since nothing matches it by accident.
    """
    return {
        flag.strip().lower()
        for group in _PARENS.findall(rest)
        for flag in group.split(",")
        if flag.strip()
    }


def parse_iw_phy(text: str) -> list[PhyBands]:
    """Return one entry per physical card, in the order they appear."""
    phys: list[PhyBands] = []
    current: PhyBands | None = None

    for line in text.splitlines():
        m = _WIPHY.match(line)
        if m:
            current = PhyBands(phy=m.group(1), index=phy_index(m.group(1)))
            phys.append(current)
            continue
        if current is None:
            continue

        m = _FREQ.match(line)
        if not m:
            continue
        # iw prints whole megahertz ("5260.0"); a fractional one would be
        # rounded to the nearest, not truncated.
        freq = bounds.frequency_mhz(round(float(m.group(1))))
        channel = bounds.octet(int(m.group(2)))
        band = band_for_freq(freq)
        if band is None or channel is None:
            continue  # a frequency in no band we name - not invented into one

        flags = _flags(m.group(3))
        current.channels.setdefault(band, []).append(
            PhyChannel(
                freq_mhz=freq,
                channel=channel,
                disabled=DISABLED in flags,
                no_ir=NO_IR in flags,
                radar=RADAR in flags,
            )
        )

    for phy in phys:
        # Order by frequency, so a card reads "2.4/5" rather than "5/2.4".
        phy.bands = sorted(
            (band for band, c in phy.counts.items() if c["usable"]),
            key=lambda b: float(b),
        )
    return phys


def bands_by_phy(text: str) -> dict[int, list[str]]:
    """phy number -> supported bands, for joining onto `iw dev` output.

    A phy with no number, or one absent from this recording, is simply not in
    the mapping: the caller then reports the band support as unknown instead of
    borrowing another card's.
    """
    return {p.index: p.bands for p in parse_iw_phy(text) if p.index is not None}
