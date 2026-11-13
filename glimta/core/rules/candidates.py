"""channel.candidates: ranked channel suggestions for the subject's band.

The rule ranks channels on the subject's band and says whether a change is
worth it; choosing one is Hedy's job, so the result has no class.

Allowed channels come from the scanning card's `iw phy` flags when the card
lists the band (basis adapter_flags): every channel not disabled. no_ir does
not exclude a channel - it restricts what this client may transmit on its
own initiative, not where an access point may run. A radar channel is DFS:
blocks touching one go to a separate list. Without the card's flags (basis
none) there is no knowing the regulatory domain, so the lists come per
region, and 5 GHz is limited to 36-48: DFS is never offered on a guess.

Scoring uses the same geometry and exclusions as overlap.connected: foreign
BSSes only, at or above FLOOR_DBM, of known width. A candidate's score is
(strong primary, medium primary, secondary only); lower is better, compared
in that order, and a tie goes to the lower channel.
"""

from __future__ import annotations

from glimta.core.models import BAND_2_4, BAND_5, BAND_6, Network
from glimta.core.rules import constants as c
from glimta.core.rules.geometry import Range, any_intersects, occupied, primary20
from glimta.core.rules.model import (
    BASIS_ADAPTER,
    NO_CONNECTED_BSS,
    WIDTH_UNKNOWN,
    Result,
    Subject,
    computed,
    unknown,
)
from glimta.core.rules.overlap import PLAN_1_5_9_13, PLAN_1_6_11, plan_channel_24
from glimta.core.scanner.phy_parser import PhyBands

BASIS_NONE = "none"
CANDIDATE_BASES = (BASIS_ADAPTER, BASIS_NONE)
REGIONS = ("eu", "us")
TOP = 3

# Allowed 20 MHz channels without the card's flags.
_REGION_CHANNELS = {
    BAND_2_4: {"eu": set(range(1, 14)), "us": set(range(1, 12))},
    BAND_5: {"eu": {36, 40, 44, 48}, "us": {36, 40, 44, 48}},
    BAND_6: {"eu": set(range(1, 94, 4)), "us": set(range(1, 234, 4))},
}

_5GHZ_20 = [*range(36, 65, 4), *range(100, 145, 4), *range(149, 178, 4)]
_5GHZ_BLOCKS = {
    40: [(36, 40), (44, 48), (52, 56), (60, 64), (100, 104), (108, 112), (116, 120),
         (124, 128), (132, 136), (140, 144), (149, 153), (157, 161)],
    80: [(36, 48), (52, 64), (100, 112), (116, 128), (132, 144), (149, 161)],
    160: [(36, 64), (100, 128)],
}
_6GHZ_LAST = 233
# 320 MHz on 6 GHz: both standard sets, by centre channel. Each block is 16
# 20 MHz channels, centre - 30 to centre + 30.
_6GHZ_320_CENTRES = (31, 95, 159, 63, 127, 191)
_NARROWER = {320: 160, 160: 80, 80: 40, 40: 20}
PSC_FIRST, PSC_STEP = 5, 16


def _freq(band: str, channel: int) -> int:
    if band == BAND_2_4:
        return 2407 + 5 * channel
    if band == BAND_5:
        return 5000 + 5 * channel
    return 5950 + 5 * channel


def _span(first: int, last: int, step: int = 4) -> tuple[int, ...]:
    return tuple(range(first, last + 1, step))


def _blocks(band: str, width: int, plan_channels: set[int]) -> list[tuple[int, ...]]:
    """Every block of `width` on `band`, as its 20 MHz channels."""
    if band == BAND_2_4:
        return [(ch,) for ch in sorted(plan_channels)] if width == 20 else []
    if band == BAND_5:
        if width == 20:
            return [(ch,) for ch in _5GHZ_20]
        return [_span(a, b) for a, b in _5GHZ_BLOCKS.get(width, [])]
    if band == BAND_6:
        if width == 320:
            return [_span(centre - 30, centre + 30) for centre in _6GHZ_320_CENTRES]
        n = width // 20
        if n not in (1, 2, 4, 8):
            return []
        blocks = []
        first = 1
        while first + 4 * (n - 1) <= _6GHZ_LAST:
            blocks.append(_span(first, first + 4 * (n - 1)))
            first += 4 * n
        return blocks
    return []


def _block_range(band: str, block: tuple[int, ...]) -> Range:
    return (_freq(band, block[0]) - 10, _freq(band, block[-1]) + 10)


def _foreign(s: Subject, networks: list[Network], band: str) -> list[tuple[float, list[Range]]]:
    out = []
    for n in networks:
        if n.band != band or n is s.bss or any(n is o for o in s.own):
            continue
        if n.signal_dbm is None or n.signal_dbm < c.FLOOR_DBM:
            continue
        ranges = occupied(n)
        if ranges:
            out.append((n.signal_dbm, ranges))
    return out


def score(primary: Range, block: list[Range], foreign) -> tuple[int, int, int]:
    strong = medium = secondary = 0
    for signal, ranges in foreign:
        if any_intersects(ranges, primary):
            if signal >= c.STRONG_DBM:
                strong += 1
            else:
                medium += 1
        elif any(any_intersects(ranges, r) for r in block):
            secondary += 1
    return strong, medium, secondary


def _ranked(band, width, allowed, radar, plan_channels, foreign):
    """(main, dfs) candidate lists at one width, best first."""
    main, dfs = [], []
    for block in _blocks(band, width, plan_channels):
        if not all(ch in allowed for ch in block):
            continue
        target = dfs if any(ch in radar for ch in block) else main
        rng = [_block_range(band, block)]
        for ch in block:
            f = _freq(band, ch)
            target.append({
                "channel": ch,
                "block": [block[0], block[-1]],
                "score": list(score((f - 10, f + 10), rng, foreign)),
            })
    key = lambda cand: (cand["score"], cand["channel"])  # noqa: E731
    return sorted(main, key=key), sorted(dfs, key=key)


def _clean(cand) -> bool:
    """No overlap at all: nothing on the primary, nothing on a secondary part."""
    return sum(cand["score"]) == 0


def _worthwhile(best, current) -> bool | None:
    if best is None:
        return None
    b, cur = best["score"], current["score"]
    return b[0] < cur[0] or (b[0] == cur[0] and b[1] <= cur[1] - c.CHANGE_MEDIUM_DELTA)


def _lists(band, width, allowed, radar, plan_channels, foreign, current):
    main, dfs = _ranked(band, width, allowed, radar, plan_channels, foreign)
    narrower = False
    if not any(_clean(x) for x in main) and width in _NARROWER:
        if band != BAND_2_4:
            narrow_main, _ = _ranked(band, _NARROWER[width], allowed, radar, plan_channels, foreign)
            narrower = any(_clean(x) for x in narrow_main)
    return {
        "candidates": main[:TOP],
        "dfs_candidates": dfs[:TOP],
        "change_worthwhile": _worthwhile(main[0] if main else None, current),
        "narrower_width_option": narrower,
    }


def channel_candidates(s: Subject, networks: list[Network], phy: PhyBands | None = None) -> Result:
    if not s.connected:
        return unknown(NO_CONNECTED_BSS)
    if s.bss is None or s.bss.width_mhz is None:
        return unknown(WIDTH_UNKNOWN)
    primary, span = primary20(s.bss), occupied(s.bss)
    if primary is None or not span:
        return unknown(WIDTH_UNKNOWN)
    band, width = s.bss.band, s.bss.width_mhz
    # 2.4 GHz candidates are 20 MHz channels whatever the subject uses now.
    block_width = 20 if band == BAND_2_4 else width
    networks = list(networks)
    foreign = _foreign(s, networks, band)
    current = {"channel": s.bss.channel, "width": width, "score": list(score(primary, span, foreign))}

    plan = plan_channel_24(s, networks).cls if band == BAND_2_4 else None
    plan_sets = {
        region: set(PLAN_1_5_9_13 if plan == "1_5_9_13" and region != "us" else PLAN_1_6_11)
        for region in (*REGIONS, BASIS_ADAPTER)
    }

    card = phy.channels.get(band) if phy is not None else None
    if card:
        allowed = {ch.channel for ch in card if not ch.disabled}
        radar = {ch.channel for ch in card if ch.radar and not ch.disabled}
        lists = _lists(band, block_width, allowed, radar, plan_sets[BASIS_ADAPTER], foreign, current)
        basis = BASIS_ADAPTER
    else:
        per_region = {
            region: _lists(band, block_width, _REGION_CHANNELS[band][region], set(),
                           plan_sets[region], foreign, current)
            for region in REGIONS
        }
        lists = {key: {region: per_region[region][key] for region in REGIONS}
                 for key in per_region[REGIONS[0]]}
        basis = BASIS_NONE

    psc = None
    if band == BAND_6 and s.bss.channel is not None:
        psc = s.bss.channel >= PSC_FIRST and (s.bss.channel - PSC_FIRST) % PSC_STEP == 0
    value = {"basis": basis, "current": current, **lists, "psc": psc}
    return computed(value)
