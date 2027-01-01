"""Single-scan rules for overlap, 2.4 GHz 40 MHz, the 2.4 GHz channel plan
and band density.

"Foreign" is every BSS outside the user's own network; with no own network
known, every BSS is foreign. Counts that apply a floor use FLOOR_DBM,
inclusive: a BSS at exactly -82 dBm counts.
"""

from __future__ import annotations

from glimta.core.models import BAND_2_4, Network
from glimta.core.network_name import HIDDEN, UNNAMED, name_state
from glimta.core.rules import constants as c
from glimta.core.rules.geometry import any_intersects, occupied, primary20
from glimta.core.rules.model import (
    NO_CONNECTED_BSS,
    WIDTH_UNKNOWN,
    WRONG_BAND,
    Result,
    Subject,
    computed,
    not_applicable,
    unknown,
)
from glimta.core.rules.single import BANDS

PLAN_1_6_11 = (1, 6, 11)
PLAN_1_5_9_13 = (1, 5, 9, 13)
# The channels that tell the two plans apart (channel 1 is in both).
_PLAN_EVIDENCE_1_6_11 = (6, 11)
_PLAN_EVIDENCE_1_5_9_13 = (5, 9, 13)


def _is_own(s: Subject, n: Network) -> bool:
    return any(n is o for o in s.own)


def _above_floor(n: Network) -> bool:
    return n.signal_dbm is not None and n.signal_dbm >= c.FLOOR_DBM


def overlap_connected(s: Subject, networks: list[Network]) -> Result:
    """Who shares the subject's channel, on the subject's band. No class: the
    counts are the finding. Lists of foreign BSSIDs per bucket ride along
    under "aps" for the tokenising step."""
    if not s.connected:
        return unknown(NO_CONNECTED_BSS)
    if s.bss is None:
        return unknown(WIDTH_UNKNOWN)
    primary = primary20(s.bss)
    span = occupied(s.bss)
    if primary is None or not span:
        return unknown(WIDTH_UNKNOWN)

    is_24 = s.bss.band == BAND_2_4
    aps: dict[str, list[str]] = {
        "primary_foreign": [],
        "primary_foreign_strong": [],
        "co_channel_foreign": [],
        "secondary_only_foreign": [],
    }
    if is_24:
        aps["adjacent_24_foreign"] = []
    counts = {"primary_own": 0, "excluded_unknown_width": 0,
              "excluded_unknown_signal": 0, "below_floor": 0}

    for n in networks:
        if n is s.bss or n.band != s.bss.band:
            continue
        if n.signal_dbm is None:
            counts["excluded_unknown_signal"] += 1
            continue
        if n.signal_dbm < c.FLOOR_DBM:
            counts["below_floor"] += 1
            continue
        ranges = occupied(n)
        if not ranges:
            counts["excluded_unknown_width"] += 1
            continue
        if any_intersects(ranges, primary):
            if _is_own(s, n):
                counts["primary_own"] += 1
                continue
            aps["primary_foreign"].append(n.bssid)
            if n.signal_dbm >= c.STRONG_DBM:
                aps["primary_foreign_strong"].append(n.bssid)
            if n.channel is not None and n.channel == s.bss.channel:
                aps["co_channel_foreign"].append(n.bssid)
            elif is_24:
                aps["adjacent_24_foreign"].append(n.bssid)
        elif any(any_intersects(ranges, r) for r in span) and not _is_own(s, n):
            aps["secondary_only_foreign"].append(n.bssid)

    value = {bucket: len(bssids) for bucket, bssids in aps.items()}
    if not is_24:
        value["adjacent_24_foreign"] = None
    value.update(counts)
    value["aps"] = aps
    return computed(value)


def overlap_width_24_40(s: Subject) -> Result:
    if not s.connected or s.band is None:
        return unknown(s.no_bss_reason)
    if s.band != BAND_2_4:
        return not_applicable(WRONG_BAND)
    width = s.bss.width_mhz if s.bss is not None else None
    if width is None:
        return unknown(WIDTH_UNKNOWN)
    return computed({"width_mhz": width}, "yes" if width == 40 else "no")


def plan_channel_24(s: Subject, networks: list[Network]) -> Result:
    """Which 2.4 GHz plan the neighbours follow (section 3c). Channel 1 is in
    both plans; 1_5_9_13 needs at least one BSS on 5, 9 or 13, so an
    all-channel-1 neighbourhood is 1_6_11. When both shares reach PLAN_SHARE
    (a crowd on channel 1 does that), the channels that tell the plans apart
    decide: foreign BSSes on {6, 11} against {5, 9, 13}, the larger wins, a
    tie goes to 1_6_11.

    The result's class is the plan: 1_6_11 / 1_5_9_13 / mixed, or none when
    no foreign 2.4 GHz BSS reaches the floor. The subject's position is
    value["subject_class"]: on_plan / off_plan for a detected plan, null for
    mixed, none, or no connection."""
    if s.connected and s.band is not None and s.band != BAND_2_4:
        return not_applicable(WRONG_BAND)
    counted = [
        n for n in networks
        if n.band == BAND_2_4 and not _is_own(s, n) and _above_floor(n) and n.channel is not None
    ]
    total = len(counted)
    on_1_6_11 = sum(n.channel in PLAN_1_6_11 for n in counted)
    on_1_5_9_13 = sum(n.channel in PLAN_1_5_9_13 for n in counted)
    on_5_9_13 = sum(n.channel in _PLAN_EVIDENCE_1_5_9_13 for n in counted)
    on_6_11 = sum(n.channel in _PLAN_EVIDENCE_1_6_11 for n in counted)

    if total == 0:
        plan = "none"
    else:
        fits_1_6_11 = on_1_6_11 / total >= c.PLAN_SHARE
        fits_1_5_9_13 = on_1_5_9_13 / total >= c.PLAN_SHARE and on_5_9_13 > 0
        if fits_1_6_11 and fits_1_5_9_13:
            plan = "1_5_9_13" if on_5_9_13 > on_6_11 else "1_6_11"
        elif fits_1_6_11:
            plan = "1_6_11"
        elif fits_1_5_9_13:
            plan = "1_5_9_13"
        else:
            plan = "mixed"

    subject_channel = None
    if s.connected and not s.link_unknown:
        subject_channel = s.bss.channel if s.bss is not None else s.link.channel
    subject_class = None
    if plan in ("1_6_11", "1_5_9_13") and subject_channel is not None:
        members = PLAN_1_6_11 if plan == "1_6_11" else PLAN_1_5_9_13
        subject_class = "on_plan" if subject_channel in members else "off_plan"

    value = {
        "on_1_6_11": on_1_6_11,
        "on_1_5_9_13": on_1_5_9_13,
        "total": total,
        "subject_channel": subject_channel,
        "subject_class": subject_class,
    }
    return computed(value, plan)


def density_band(s: Subject, networks: list[Network]) -> Result:
    per_band = {}
    for band in BANDS:
        here = [n for n in networks if n.band == band]
        above = [n for n in here if _above_floor(n)]
        foreign = [n for n in above if not _is_own(s, n)]
        states = [name_state(n.ssid, n.hidden) for n in here]
        entry = {
            "total": len(here),
            "above_floor": len(above),
            "foreign_above_floor": len(foreign),
            # A count of distinct names, never the names. Not called "ssids":
            # that word is the token map's field, and the payload sweep keeps it out.
            "distinct_networks": len({n.ssid for n in here if n.ssid is not None and not n.hidden}),
            # Without a name: hidden ones, and those of which nothing says so.
            "hidden": states.count(HIDDEN),
            "unnamed": states.count(UNNAMED),
        }
        if band == BAND_2_4:
            on_plan = sum(1 for n in foreign if n.channel in PLAN_1_6_11)
            entry["share_1_6_11"] = on_plan / len(foreign) if foreign else None
        per_band[band] = entry
    dense = per_band[BAND_2_4]["foreign_above_floor"] >= c.DENSE_24_COUNT
    return computed({"per_band": per_band}, "dense" if dense else "not_dense")
