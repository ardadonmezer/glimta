"""Which MCS, spatial streams, guard interval and channel width give a link rate.

A link rate in Mbps and the PHY kind it was sent with name a combination of
MCS, streams, guard interval and width only when exactly one combination of
the standard's rate tables lies within 0.1 Mbps of it under the limits given:
the access point's operating width, and the smaller of the card's and the
access point's stream counts (one missing: the other; both missing: no stream
limit; no width: no width limit). Then resolve() answers "single" with the
values and the mark "approximate". Otherwise it answers "several" or "none"
and gives no value at all: no best guess, no first candidate, no list.

The PHY kinds are "ht", "vht", "he" and "eht" (PHY_KINDS); any other value is
a programming error and raises ValueError.

A legacy rate gets no answer. The twelve rates older than ht (LEGACY_MBPS) are
sent without an MCS, and a driver can report one of them, for a frame sent that
way, on a link of any kind. So resolve() answers "none" for a rate within
0.1 Mbps of one of them, whatever the PHY kind, also when a combination of the
tables has that rate (ht and vht at 40 MHz have one at 54 Mbps).

Some drivers report whole Mbps only, the fraction cut off: 1441 for 1441.176.
Such a driver gives no sign that it cuts, and a cut rate can lie within 0.1 Mbps
of another rate of the tables: 68.8 cut to 68 lies beside 68.056. So for a whole
number two readings count together: the combinations within 0.1 Mbps of it (the
plain reading), and those whose exact rate, cut to a whole number, is the rate
given (the cut reading). A combination both find counts once. The limits and the
count decide as before, and a "single" answer that only the cut reading finds
has `cut` True. This rests on rates measured with their true combination, taken
as measured and cut by hand: no "single" answer was wrong, and wherever there
were candidates the true combination was among them. The weak point: a rate
reported a little too low before the cut falls into the wrong whole number and
gets no answer (117.0 reported as 116.9, cut to 116).

A kind not in VERIFIED_PHY (none for now) answers "unverified" with no
value, whatever its candidates say: its answers have not yet been compared
with rates read from real hardware. Its candidates and rates are computed all
the same, and resolve(..., unverified_for_measurement=True) returns the answer
anyway - for measuring the formula against real samples, never for showing to
a user.

"eht" is in VERIFIED_PHY on rates measured on a real link at 20 MHz (MCS 0 to
9, one and two streams) and once at 80 MHz: every "single" answer was right.
Its higher MCS and its other widths rest on the same formula as he and were
not measured.

The rate of one combination, in Mbps, with the symbol duration in microseconds:

    data subcarriers(width) * bits per subcarrier(MCS) * coding rate(MCS)
        * streams / symbol duration(guard interval)

    ht   subcarriers 52 / 108 at 20 / 40 MHz; symbol 4.0 us with the 800 ns
         guard interval, 3.6 us with the 400 ns one; MCS index 0-31, which is
         MCS 0-7 per stream with 1-4 streams (index = MCS + 8 * (streams - 1)).
    vht  subcarriers 52 / 108 / 234 / 468 at 20 / 40 / 80 / 160 MHz; symbol as
         ht; MCS 0-9 with 1-8 streams, without the combinations the standard
         marks not valid: MCS 9 at 20 MHz except with 3 or 6 streams, MCS 6 at
         80 MHz with 3 or 7 streams, MCS 9 at 80 MHz with 6 streams, MCS 9 at
         160 MHz with 3 streams.
    he   subcarriers 234 / 468 / 980 / 1960 at 20 / 40 / 80 / 160 MHz; symbol
         12.8 us plus the guard interval: 13.6 / 14.4 / 16.0 us with 800 /
         1600 / 3200 ns; MCS 0-11 with 1-8 streams.
    eht  as he, and 3920 subcarriers at 320 MHz; MCS 0-13 with 1-8 streams.

Dual carrier modulation halves the rate: he MCS 0, 1, 3 and 4 with at most 2
streams, and eht MCS 15 (one stream, half the rate of MCS 0). These candidates
are included unless dcm=False. They only add candidates, so an answer that
would be "single" without them is, with them, either the same answer or
"several", for a whole number too.

Left out: ht MCS 32 and the unequal modulation MCS 33-76, vht MCS 10 and 11
(vendor extensions), eht MCS 14 (the duplicate mode). A rate sent with one of
them comes back "none", "several", or as another combination it happens to fit.

An access point operating at 80+80 MHz is passed as 160: the limit is a
width, and 80+80 carries the subcarriers of 160.

The MCS is numbered as the PHY kind numbers it: for "ht" the index 0-31 (it
says the streams too), for the others the MCS of one stream. The guard
interval is given in nanoseconds.

MARKS lists the marks a value can carry: "measured", "calculated",
"approximate". This module gives only "approximate".

Pure: standard library only, nothing from the rest of the package; no file,
process, environment, log or network.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from fractions import Fraction

#: The PHY kinds a rate can be resolved for, a closed list.
PHY_KINDS = ("ht", "vht", "he", "eht")

#: The kinds whose answers resolve() gives. Opening another one is a
#: deliberate change of this line and of its test.
VERIFIED_PHY = ("ht", "vht", "he", "eht")

#: What resolve() answers, a closed list.
STATUSES = ("single", "several", "none", "unverified")

#: The marks a value can carry, a closed list. Only "approximate" is given here.
MARKS = ("measured", "calculated", "approximate")

#: How far a candidate's rate may lie from the given rate and still fit.
TOLERANCE_MBPS = Fraction(1, 10)

#: The legacy rates in Mbps, all older than ht and sent without an MCS: 1, 2,
#: 5.5 and 11 (802.11b), and 6 to 54 (802.11a and g). resolve() answers "none" for them.
LEGACY_MBPS = (1, 2, Fraction(11, 2), 6, 9, 11, 12, 18, 24, 36, 48, 54)

# Bits per subcarrier and coding rate, by the MCS of one stream.
_MODULATION = (
    (1, Fraction(1, 2)),   # 0: BPSK
    (2, Fraction(1, 2)),   # 1: QPSK
    (2, Fraction(3, 4)),   # 2: QPSK
    (4, Fraction(1, 2)),   # 3: 16-QAM
    (4, Fraction(3, 4)),   # 4: 16-QAM
    (6, Fraction(2, 3)),   # 5: 64-QAM
    (6, Fraction(3, 4)),   # 6: 64-QAM
    (6, Fraction(5, 6)),   # 7: 64-QAM
    (8, Fraction(3, 4)),   # 8: 256-QAM
    (8, Fraction(5, 6)),   # 9: 256-QAM
    (10, Fraction(3, 4)),  # 10: 1024-QAM
    (10, Fraction(5, 6)),  # 11: 1024-QAM
    (12, Fraction(3, 4)),  # 12: 4096-QAM
    (12, Fraction(5, 6)),  # 13: 4096-QAM
)

# Data subcarriers by channel width in MHz.
_SUBCARRIERS = {
    "ht": {20: 52, 40: 108},
    "vht": {20: 52, 40: 108, 80: 234, 160: 468},
    "he": {20: 234, 40: 468, 80: 980, 160: 1960},
    "eht": {20: 234, 40: 468, 80: 980, 160: 1960, 320: 3920},
}

# Symbol duration in microseconds by guard interval in nanoseconds.
_SYMBOL_US = {
    "ht": {800: Fraction(4), 400: Fraction(18, 5)},
    "vht": {800: Fraction(4), 400: Fraction(18, 5)},
    "he": {800: Fraction(68, 5), 1600: Fraction(72, 5), 3200: Fraction(16)},
    "eht": {800: Fraction(68, 5), 1600: Fraction(72, 5), 3200: Fraction(16)},
}

# The highest MCS of one stream, and the most streams.
_MAX_MCS = {"ht": 7, "vht": 9, "he": 11, "eht": 13}
_MAX_STREAMS = {"ht": 4, "vht": 8, "he": 8, "eht": 8}

# (width MHz, MCS, streams) the standard marks not valid for vht.
_VHT_NOT_VALID = frozenset({
    (20, 9, 1), (20, 9, 2), (20, 9, 4), (20, 9, 5), (20, 9, 7), (20, 9, 8),
    (80, 6, 3), (80, 6, 7), (80, 9, 6),
    (160, 9, 3),
})

# Dual carrier modulation: the he MCS that may carry it and their most streams;
# the eht MCS that is it.
_HE_DCM_MCS = (0, 1, 3, 4)
_HE_DCM_MAX_STREAMS = 2
_EHT_DCM_MCS = 15


@dataclass(frozen=True)
class Candidate:
    """One combination of the rate tables, and its exact rate in Mbps."""

    phy: str
    mcs: int
    nss: int
    width_mhz: int
    gi_ns: int
    dcm: bool
    mbps: Fraction


@dataclass(frozen=True)
class RateAnswer:
    """What resolve() answers. Only a "single" answer carries values (all of
    them, and a mark); any other status carries none. `cut` is True when
    only the cut reading finds the combination (its rate is not within
    TOLERANCE_MBPS), and False in every other answer."""

    status: str
    mcs: int | None = None
    nss: int | None = None
    width_mhz: int | None = None
    gi_ns: int | None = None
    dcm: bool | None = None
    mark: str | None = None
    cut: bool = False

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"not a status: {self.status!r}")
        values = (self.mcs, self.nss, self.width_mhz, self.gi_ns, self.dcm, self.mark)
        if self.status == "single":
            if any(value is None for value in values) or self.mark not in MARKS:
                raise ValueError("a single answer carries every value and a mark")
        elif any(value is not None for value in values):
            raise ValueError(f"a {self.status!r} answer carries no value")
        elif self.cut:
            raise ValueError(f"a {self.status!r} answer has no value from the cut reading")


def _check_phy(phy: object) -> None:
    if not isinstance(phy, str) or phy not in PHY_KINDS:
        raise ValueError(f"not a PHY kind: {phy!r} (one of {PHY_KINDS})")


def _check_int(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {value!r}")


def _check_limit(name: str, value: object) -> None:
    if value is None:
        return
    _check_int(name, value)
    if value < 1:
        raise ValueError(f"{name} must be at least 1 or None, not {value!r}")


def _check_bool(name: str, value: object) -> None:
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be True or False, not {value!r}")


def _exact(mbps: object) -> Fraction:
    """The given rate as an exact number; a float is read as it is written."""
    if isinstance(mbps, bool) or not isinstance(mbps, (int, float, Fraction)):
        raise TypeError(f"a rate is an int, a float or a Fraction, not {mbps!r}")
    if isinstance(mbps, float) and not math.isfinite(mbps):
        raise ValueError(f"not a rate: {mbps!r}")
    value = Fraction(repr(mbps)) if isinstance(mbps, float) else Fraction(mbps)
    if value < 0:
        raise ValueError(f"not a rate: {mbps!r}")
    return value


def rate(phy: str, mcs: int, nss: int, width_mhz: int, gi_ns: int, dcm: bool = False) -> Fraction:
    """The exact rate in Mbps of one combination.

    `mcs` is numbered as the PHY kind numbers it: for "ht" the index 0-31,
    and `nss` must be the streams that index says; for the others the MCS of
    one stream. `dcm` may be True for he MCS 0, 1, 3 and 4 with at most 2
    streams, and must be True for eht MCS 15 (one stream). A combination
    outside the rate tables, or one the standard marks not valid, raises
    ValueError.
    """
    _check_phy(phy)
    for name, value in (("mcs", mcs), ("nss", nss), ("width_mhz", width_mhz), ("gi_ns", gi_ns)):
        _check_int(name, value)
    _check_bool("dcm", dcm)
    subcarriers = _SUBCARRIERS[phy].get(width_mhz)
    if subcarriers is None:
        raise ValueError(f"{phy}: no width {width_mhz} MHz (one of {tuple(_SUBCARRIERS[phy])})")
    symbol_us = _SYMBOL_US[phy].get(gi_ns)
    if symbol_us is None:
        raise ValueError(f"{phy}: no guard interval {gi_ns} ns (one of {tuple(_SYMBOL_US[phy])})")
    if not 1 <= nss <= _MAX_STREAMS[phy]:
        raise ValueError(f"{phy}: streams {nss} not in 1-{_MAX_STREAMS[phy]}")
    if phy == "eht" and mcs == _EHT_DCM_MCS:
        if not dcm or nss != 1:
            raise ValueError("eht MCS 15 is dual carrier modulation with one stream")
        bits, coding = _MODULATION[0]
        return subcarriers * bits * coding * nss / symbol_us / 2
    per_stream = mcs
    if phy == "ht":
        if not 0 <= mcs <= 8 * _MAX_STREAMS["ht"] - 1:
            raise ValueError(f"ht: MCS index {mcs} not in 0-31")
        if mcs // 8 + 1 != nss:
            raise ValueError(f"ht: MCS index {mcs} has {mcs // 8 + 1} streams, not {nss}")
        per_stream = mcs % 8
    elif not 0 <= mcs <= _MAX_MCS[phy]:
        raise ValueError(f"{phy}: MCS {mcs} not in 0-{_MAX_MCS[phy]}")
    if phy == "vht" and (width_mhz, mcs, nss) in _VHT_NOT_VALID:
        raise ValueError(f"vht: MCS {mcs} with {nss} streams at {width_mhz} MHz is not valid")
    if dcm and not (phy == "he" and mcs in _HE_DCM_MCS and nss <= _HE_DCM_MAX_STREAMS):
        raise ValueError(f"{phy}: no dual carrier modulation for MCS {mcs} with {nss} streams")
    bits, coding = _MODULATION[per_stream]
    value = subcarriers * bits * coding * nss / symbol_us
    return value / 2 if dcm else value


def _combinations(phy: str, dcm: bool):
    """(mcs, streams, width, guard interval, dcm) of every row of the kind's tables."""
    for width_mhz in _SUBCARRIERS[phy]:
        for nss in range(1, _MAX_STREAMS[phy] + 1):
            for per_stream in range(_MAX_MCS[phy] + 1):
                mcs = per_stream + 8 * (nss - 1) if phy == "ht" else per_stream
                if phy == "vht" and (width_mhz, mcs, nss) in _VHT_NOT_VALID:
                    continue
                for gi_ns in _SYMBOL_US[phy]:
                    yield mcs, nss, width_mhz, gi_ns, False
                    if dcm and phy == "he" and mcs in _HE_DCM_MCS and nss <= _HE_DCM_MAX_STREAMS:
                        yield mcs, nss, width_mhz, gi_ns, True
            if dcm and phy == "eht" and nss == 1:
                for gi_ns in _SYMBOL_US[phy]:
                    yield _EHT_DCM_MCS, 1, width_mhz, gi_ns, True


def candidates(phy: str, mbps: int | float | Fraction, max_width: int | None = None,
               max_nss: int | None = None, *, dcm: bool = True, cut: bool = False) -> list[Candidate]:
    """Every combination whose rate lies within TOLERANCE_MBPS of `mbps`, with
    a width not above `max_width` and streams not above `max_nss` (None: no
    limit), in table order. Dual carrier modulation rows are included unless
    dcm=False. The answer of a kind outside VERIFIED_PHY is computed too.

    With cut=True `mbps` is read as a rate cut to whole Mbps instead: every
    combination whose rate, cut to a whole number, equals it, with no
    tolerance; none at all when `mbps` is not a whole number. A legacy rate is
    treated like any other here: only resolve() screens it out."""
    _check_phy(phy)
    target = _exact(mbps)
    _check_limit("max_width", max_width)
    _check_limit("max_nss", max_nss)
    _check_bool("dcm", dcm)
    _check_bool("cut", cut)
    if cut and target.denominator != 1:
        return []
    found = []
    for mcs, nss, width_mhz, gi_ns, with_dcm in _combinations(phy, dcm):
        if max_width is not None and width_mhz > max_width:
            continue
        if max_nss is not None and nss > max_nss:
            continue
        value = rate(phy, mcs, nss, width_mhz, gi_ns, with_dcm)
        fits = math.floor(value) == target if cut else abs(value - target) <= TOLERANCE_MBPS
        if fits:
            found.append(Candidate(phy, mcs, nss, width_mhz, gi_ns, with_dcm, value))
    return found


def _is_legacy(target: Fraction) -> bool:
    return any(abs(target - legacy) <= TOLERANCE_MBPS for legacy in LEGACY_MBPS)


def _stream_limit(card_nss: int | None, ap_nss: int | None) -> int | None:
    if card_nss is None:
        return ap_nss
    if ap_nss is None:
        return card_nss
    return min(card_nss, ap_nss)


def resolve(phy: str, mbps: int | float | Fraction, ap_width: int | None, card_nss: int | None,
            ap_nss: int | None, *, dcm: bool = True, unverified_for_measurement: bool = False,
            cut_reading: bool = True) -> RateAnswer:
    """The MCS, streams, width and guard interval of a link rate, when exactly
    one combination fits.

    `ap_width` is the access point's operating width in MHz (80+80 is passed
    as 160), or None for no width limit. `card_nss` and `ap_nss` are the
    card's and the access point's stream counts; the limit is the smaller of
    the two, the other one when one is None, and none when both are.

    Exactly one candidate: status "single" with its values and the mark
    "approximate". More than one: "several"; none: "none" - both with no
    value. A kind outside VERIFIED_PHY: "unverified" with no value, unless
    `unverified_for_measurement` is True, which is for measuring that kind's
    answers against real samples and never for presenting them.

    A legacy rate (LEGACY_MBPS): "none". When `mbps` is a whole number, the
    combinations whose rate is cut to it count together with those within the
    tolerance, each once; `cut_reading` False leaves them out. A "single"
    answer outside the tolerance has `cut` True.
    """
    _check_phy(phy)
    target = _exact(mbps)
    for name, value in (("ap_width", ap_width), ("card_nss", card_nss), ("ap_nss", ap_nss)):
        _check_limit(name, value)
    _check_bool("dcm", dcm)
    _check_bool("unverified_for_measurement", unverified_for_measurement)
    _check_bool("cut_reading", cut_reading)
    if phy not in VERIFIED_PHY and not unverified_for_measurement:
        return RateAnswer("unverified")
    if _is_legacy(target):
        return RateAnswer("none")
    max_nss = _stream_limit(card_nss, ap_nss)
    plain = candidates(phy, mbps, ap_width, max_nss, dcm=dcm)
    found = list(plain)
    if cut_reading and target.denominator == 1:
        cut = candidates(phy, mbps, ap_width, max_nss, dcm=dcm, cut=True)
        found += [candidate for candidate in cut if candidate not in plain]
    if len(found) == 1:
        only = found[0]
        return RateAnswer("single", only.mcs, only.nss, only.width_mhz, only.gi_ns, only.dcm, "approximate",
                          only not in plain)
    return RateAnswer("several" if found else "none")
