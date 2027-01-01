"""Basic single-scan rules: signal, generation, width, DFS and the like.

Each rule is a small function of the subject (and, for channel.dfs, the
scanning card's regulatory data) returning one Result. A rule whose input is
missing does not compute: it returns unknown with a reason code.

Signals: signal.* rules describe the connection, so they read the link's own
signal first. Every comparison BETWEEN two BSSes (own.*, band.*) uses scan
signals on both sides - a link reading against a scan reading would compare
two different measurements.
"""

from __future__ import annotations

from glimta.core.anonymise import utilisation_pct
from glimta.core.models import BAND_2_4, BAND_5, BAND_6, Network, channel_for_freq
from glimta.core.rules import constants as c
from glimta.core.models.vocabulary import LEGACY_RATES
from glimta.core.rules.geometry import occupied, parts20
from glimta.core.rules.model import (
    BASIS_ADAPTER,
    FIELD_NOT_RECORDED,
    GENERATION_UNKNOWN,
    NO_BSS_LOAD,
    CONNECTED_LINK_UNKNOWN,
    NO_CONNECTED_BSS,
    NO_OWN_NETWORK,
    SIGNAL_UNKNOWN,
    WIDTH_APPROXIMATE,
    WIDTH_UNKNOWN,
    WRONG_BAND,
    Result,
    Subject,
    computed,
    not_applicable,
    unknown,
)
from glimta.core.models.phy import PhyBands

BANDS = (BAND_2_4, BAND_5, BAND_6)
HIGH_BANDS = (BAND_5, BAND_6)
_SIGNAL_BOUNDARIES = (c.ADEQUATE_DBM, c.USABLE_DBM, c.WEAK_DBM)
# Without the card's own flags, DFS is read from the channel number: 52-144 is
# the DFS range on 5 GHz (U-NII-2A and U-NII-2C).
_DFS_RANGE = (52, 144)
#: Closed sets of the single-scan rules' own string values: where the
#: connected signal was read, which part of a BSS's channel is DFS, and what
#: a DFS verdict rests on (the card's flags, or the 52-144 range).
SIGNAL_SOURCE_LINK = "link"
SIGNAL_SOURCE_SCAN = "scan"
SIGNAL_SOURCES = (SIGNAL_SOURCE_LINK, SIGNAL_SOURCE_SCAN)
DFS_PART_PRIMARY = "primary"
DFS_PART_SECONDARY = "secondary"
DFS_PARTS = (DFS_PART_PRIMARY, DFS_PART_SECONDARY)
DFS_BASIS_RANGE = "range_52_144"
DFS_BASES = (BASIS_ADAPTER, DFS_BASIS_RANGE)


def _ap(n: Network) -> dict:
    return {"ap": n.bssid, "band": n.band, "signal_dbm": n.signal_dbm}


def _strongest(networks) -> Network | None:
    heard = [n for n in networks if n.signal_dbm is not None]
    return max(heard, key=lambda n: n.signal_dbm) if heard else None


def _connection_signal(s: Subject) -> tuple[float | None, str | None]:
    if s.link is not None and s.link.signal_dbm is not None:
        return s.link.signal_dbm, SIGNAL_SOURCE_LINK
    if s.bss is not None and s.bss.signal_dbm is not None:
        return s.bss.signal_dbm, SIGNAL_SOURCE_SCAN
    return None, None


def signal_class(dbm: float) -> str:
    if dbm >= c.ADEQUATE_DBM:
        return "adequate"
    if dbm >= c.USABLE_DBM:
        return "usable"
    if dbm >= c.WEAK_DBM:
        return "weak"
    return "very_weak"


def signal_connected(s: Subject) -> Result:
    if not s.connected:
        return unknown(NO_CONNECTED_BSS)
    dbm, source = _connection_signal(s)
    if dbm is None:
        return unknown(SIGNAL_UNKNOWN)
    flags = ["near_edge"] if any(abs(dbm - b) <= c.NEAR_EDGE_DB for b in _SIGNAL_BOUNDARIES) else []
    return computed({"signal_dbm": dbm, "source": source}, signal_class(dbm), flags)


def signal_drop_prone(s: Subject) -> Result:
    if not s.connected:
        return unknown(NO_CONNECTED_BSS)
    dbm, source = _connection_signal(s)
    if dbm is None:
        return unknown(SIGNAL_UNKNOWN)
    cls = "drop_prone" if dbm < c.DROP_PRONE_DBM else "ok"
    return computed({"signal_dbm": dbm, "source": source}, cls)


def link_width_vs_advertised(s: Subject) -> Result:
    """narrower when both directions are known and both are below the BSS's
    width. One direction at the BSS width is enough to say equal; one unknown
    direction below it is not enough to say narrower. A width that was worked
    out from the rate (Bitrate.approximate) is compared with nothing: the BSS's
    own width was one of the limits it was worked out under."""
    if not s.connected:
        return unknown(NO_CONNECTED_BSS)
    if s.link_unknown:
        return unknown(CONNECTED_LINK_UNKNOWN)
    bss_width = s.bss.width_mhz if s.bss is not None else None
    rx, tx = s.link.rx.width_mhz, s.link.tx.width_mhz
    if bss_width is None or (rx is None and tx is None):
        return unknown(WIDTH_UNKNOWN)
    if any(rate.width_mhz is not None and rate.approximate for rate in (s.link.rx, s.link.tx)):
        return unknown(WIDTH_APPROXIMATE)
    value = {"rx_width_mhz": rx, "tx_width_mhz": tx, "bss_width_mhz": bss_width}
    known = [w for w in (rx, tx) if w is not None]
    if max(known) >= bss_width:
        return computed(value, "equal")
    if rx is None or tx is None:
        return unknown(WIDTH_UNKNOWN)
    return computed(value, "narrower")


def band_better_option(s: Subject) -> Result:
    if not s.connected or s.band is None:
        return unknown(s.no_bss_reason)
    if s.band != BAND_2_4:
        return not_applicable(WRONG_BAND)
    if s.own_nameless:
        return unknown(s.own_nameless)
    options = [
        _ap(n) for n in s.alternatives
        if n.band in HIGH_BANDS and n.signal_dbm is not None and n.signal_dbm >= c.ALT_BAND_DBM
    ]
    return computed({"options": options}, "available" if options else "none")


def band_weak_high_band_tradeoff(s: Subject) -> Result:
    if not s.connected or s.band is None:
        return unknown(s.no_bss_reason)
    if s.band not in HIGH_BANDS:
        return not_applicable(WRONG_BAND)
    if s.own_nameless:
        return unknown(s.own_nameless)
    if s.bss is None or s.bss.signal_dbm is None:
        return unknown(SIGNAL_UNKNOWN)
    here = s.bss.signal_dbm
    best = _strongest(n for n in s.alternatives if n.band == BAND_2_4)
    delta = best.signal_dbm - here if best is not None else None
    applies = (
        here < c.WEAK_HIGH_BAND_DBM and delta is not None and delta >= c.OWN_BETTER_DB
    )
    value = {
        "signal_dbm": here,
        "best_2_4": _ap(best) if best is not None else None,
        "delta_db": delta,
    }
    return computed(value, "applies" if applies else "no")


def width_narrow_high_band(s: Subject) -> Result:
    if not s.connected or s.band is None:
        return unknown(s.no_bss_reason)
    if s.band not in HIGH_BANDS:
        return not_applicable(WRONG_BAND)
    width = s.bss.width_mhz if s.bss is not None else None
    if width is None:
        return unknown(WIDTH_UNKNOWN)
    return computed({"width_mhz": width}, "narrow" if width == 20 else "no")


def generation_class(generation: int) -> str:
    if generation <= c.LEGACY_MAX_GENERATION:
        return "legacy"
    if generation == c.LIMITED_GENERATION:
        return "limited"
    return "current"


def _legacy_rates(n: Network) -> bool:
    """An 802.11a/b/g BSS: no generation, and the parser saw legacy rates
    and nothing newer. A BSS that advertised nothing at all stays
    unknown - absence of evidence is not legacy."""
    return n.generation is None and (n.generation_basis or {}).get("ie") == LEGACY_RATES


def generation_connected(s: Subject, networks: list[Network]) -> Result:
    if not s.connected:
        return unknown(NO_CONNECTED_BSS)
    if s.link_unknown:
        return unknown(CONNECTED_LINK_UNKNOWN)
    bss = s.bss
    legacy = bss is not None and _legacy_rates(bss)
    generation = bss.generation if bss is not None else None
    if generation is None and not legacy:
        return unknown(GENERATION_UNKNOWN)
    visible: dict[str, int] = {}
    for n in networks:
        if n.generation is not None:
            key = str(n.generation)
        else:
            key = "legacy" if _legacy_rates(n) else "unknown"
        visible[key] = visible.get(key, 0) + 1
    value = {"generation": generation, "visible": dict(sorted(visible.items()))}
    return computed(value, "legacy" if legacy else generation_class(generation))


def _own_or_reason(s: Subject) -> str | None:
    if s.own_nameless:
        return s.own_nameless
    if not s.own:
        return NO_OWN_NETWORK
    return None


def own_summary(s: Subject) -> Result:
    reason = _own_or_reason(s)
    if reason:
        return unknown(reason)
    per_band = {}
    for band in BANDS:
        here = [n for n in s.own if n.band == band]
        if not here:
            continue
        pairs = [
            [a.bssid, b.bssid]
            for i, a in enumerate(here)
            for b in here[i + 1:]
            if a.channel is not None and a.channel == b.channel
        ]
        per_band[band] = {
            "count": len(here),
            "channels": sorted({n.channel for n in here if n.channel is not None}),
            "same_channel_pairs": [{"aps": pair} for pair in pairs],
        }
    value = {
        "per_band": per_band,
        "bands_heard": [b for b in BANDS if b in per_band],
        "bands_not_heard": [b for b in BANDS if b not in per_band],
    }
    return computed(value)


def _subject_scan_signal(s: Subject) -> tuple[float | None, str | None]:
    """The subject's scan signal, or the reason there is none."""
    if not s.connected:
        return None, NO_CONNECTED_BSS
    if s.own_nameless:
        return None, s.own_nameless
    if s.link_unknown:
        return None, CONNECTED_LINK_UNKNOWN
    if s.bss is None or s.bss.signal_dbm is None:
        return None, SIGNAL_UNKNOWN
    return s.bss.signal_dbm, None


def own_stronger_same_band(s: Subject) -> Result:
    here, reason = _subject_scan_signal(s)
    if reason:
        return unknown(reason)
    best = _strongest(n for n in s.alternatives if n.band == s.bss.band)
    if best is None:
        return computed({"best": None, "delta_db": None}, "no")
    delta = best.signal_dbm - here
    cls = "stronger_available" if delta >= c.OWN_BETTER_DB else "no"
    return computed({"best": _ap(best), "delta_db": delta}, cls)


def own_stronger_other_band(s: Subject) -> Result:
    """A note, not a finding: another band being louder is often the design."""
    here, reason = _subject_scan_signal(s)
    if reason:
        return unknown(reason)
    best = _strongest(n for n in s.alternatives if n.band is not None and n.band != s.bss.band)
    if best is None or best.signal_dbm <= here:
        return computed({"best": None, "delta_db": None}, "no")
    return computed({"best": _ap(best), "delta_db": best.signal_dbm - here}, "note")


def own_all_weak(s: Subject) -> Result:
    reason = _own_or_reason(s)
    if reason:
        return unknown(reason)
    strongest = _strongest(s.own)
    value = {
        "count": len(s.own),
        "strongest_dbm": strongest.signal_dbm if strongest is not None else None,
    }
    if strongest is not None and strongest.signal_dbm >= c.USABLE_DBM:
        return computed(value, "no")
    if any(n.signal_dbm is None for n in s.own):
        # All the heard ones are weak, but one was not measured: "all" is not known.
        return unknown(SIGNAL_UNKNOWN)
    return computed(value, "edge_of_coverage")


def load_class(pct: int) -> str:
    if pct < c.LOAD_BUSY_PCT:
        return "low"
    if pct <= c.LOAD_HEAVY_PCT:
        return "busy"
    return "heavy"


def load_connected(s: Subject) -> Result:
    if not s.connected or s.bss is None:
        return unknown(s.no_bss_reason)
    pct = utilisation_pct(s.bss.channel_utilisation)
    if pct is None:
        # A record that says nothing about the element does not say that the
        # access point leaves it out.
        return unknown(FIELD_NOT_RECORDED if "channel_utilisation" in s.bss.unsaid else NO_BSS_LOAD)
    value = {"channel_utilisation_pct": pct, "station_count": s.bss.station_count}
    return computed(value, load_class(pct))


def _radar_by_freq(phy: PhyBands | None) -> dict[int, bool]:
    if phy is None:
        return {}
    return {ch.freq_mhz: ch.radar for ch in phy.channels.get(BAND_5, [])}


def _part_dfs(freq, channel, radar: dict[int, bool]) -> tuple[bool | None, str | None]:
    """One 20 MHz part: the card's radar flag when the card lists that
    frequency, the 52-144 range otherwise, nothing when neither is known."""
    if freq is not None and freq in radar:
        return radar[freq], BASIS_ADAPTER
    if channel is not None:
        return _DFS_RANGE[0] <= channel <= _DFS_RANGE[1], DFS_BASIS_RANGE
    return None, None


def channel_dfs(s: Subject, phy: PhyBands | None = None) -> Result:
    """Per own 5 GHz BSS, whether any 20 MHz part of its occupied span is a
    DFS channel: 160 MHz on channel 36 covers 36-64,
    and 52-64 are DFS. dfs_part says where: "primary", "secondary" (only a
    non-primary part), or null. A BSS of unknown width is judged by its
    primary channel alone and says so (width_unknown). basis is
    adapter_flags only when the card decided every part; one part read from
    the range makes it range_52_144."""
    if not s.own:
        return unknown(NO_OWN_NETWORK)
    five = [net for net in s.own if net.band == BAND_5]
    if not five:
        return not_applicable(WRONG_BAND)
    radar = _radar_by_freq(phy)
    rows = []
    for n in five:
        primary = _part_dfs(n.freq_mhz, n.channel, radar)
        ranges = occupied(n)
        secondary = [
            _part_dfs(f, channel_for_freq(int(f)), radar)
            for rng in ranges
            for f in parts20(rng)
            if f != n.freq_mhz
        ]
        if primary[0]:
            dfs, part = True, DFS_PART_PRIMARY
        elif any(d for d, _ in secondary):
            dfs, part = True, DFS_PART_SECONDARY
        elif primary[0] is None:
            dfs, part = None, None
        else:
            dfs, part = False, None
        bases = [b for _, b in (primary, *secondary) if b is not None]
        if not bases:
            basis = None
        elif all(b == BASIS_ADAPTER for b in bases):
            basis = BASIS_ADAPTER
        else:
            basis = DFS_BASIS_RANGE
        row = {"ap": n.bssid, "channel": n.channel, "dfs": dfs, "dfs_part": part, "basis": basis}
        if not ranges:
            row["width_unknown"] = True
        rows.append(row)
    flags = ["dfs"] if any(r["dfs"] for r in rows) else []
    return computed({"bss": rows}, flags=flags)
