"""Geometry for the spectrum chart: occupied ranges, axes, bell curve.

This module computes numbers only - it produces no HTML or SVG and knows nothing
about FastAPI. The point is testability: the chart maths can be checked with
pytest, and the presentation layer only has to draw what comes out of here.

Two principles:

1. A bell is centred on the CENTRE frequency, not on the primary channel. A
   160 MHz network transmitting at 5500 MHz occupies 5490-5650, not 5420-5580;
   centring it on the primary would be a 70 MHz error.
2. A network of unknown width does NOT get an assumed 20 MHz. It comes back with
   known=False and an empty range list, and the presentation layer draws it as a
   dashed stem instead of a bell.
"""

from __future__ import annotations

import math

from glimta.core.bounds import CHANNEL_WIDTHS_MHZ, signal_dbm as possible_signal
from glimta.core.models import Network
from glimta.core.models.frequency import BAND_2_4, BAND_5, BAND_6, band_edges

# --- dBm axis --------------------------------------------------------------
#
# The base range is fixed: it is NOT scaled to the data. That is a matter of
# honesty - an axis that shifts from scan to scan makes two screenshots
# incomparable and can make a weak network look strong.
#
# The -40 ceiling is deliberate: in practice anything stronger than -40 dBm only
# happens right next to the antenna, and going all the way to -30 left the top
# fifth of the panel permanently empty. Nothing is clipped, though - as on the
# MHz axis, a value outside the range widens the axis - up to the range a
# signal can have at all (glimta.core.bounds.SIGNAL_DBM): a model holding a
# value no receiver reports must not decide how many grid lines are made.
DBM_FLOOR = -100.0
DBM_TOP = -40.0
DBM_STEP = 10  # grid spacing

# --- MHz axes --------------------------------------------------------------
#
# One panel per band. 5 and 6 GHz used to share one, which was fine while no
# 6 GHz network had ever been parsed: the shared axis covered 5150-5895 and
# nothing reached past it. The first real 6 GHz network stretched it to 6440 -
# some 1290 MHz - and squeezed twenty 5 GHz networks into the left third.
#
# A broken axis was considered and rejected. Cutting the empty 5.9-6.2 GHz gap
# out would make two frequencies that are 300 MHz apart look adjacent, and this
# chart's whole claim is that distance on it means distance in the spectrum.
PANEL_2_4 = "2.4"
PANEL_5 = "5"
PANEL_6 = "6"

#: Panel order, left to right. Everything that iterates panels reads this, so a
#: band gets its panel by being listed here and nowhere else.
PANELS = (PANEL_2_4, PANEL_5, PANEL_6)

# Base range. Content that falls outside is never CLIPPED, the axis grows
# instead: a clipped bell makes the user think the network is narrower than it is.
#
# 6 GHz is based on 5945-6425, the range allocated in the EU, rather than the
# full 5925-7125 the band has elsewhere. That is a display default, not a claim
# about what exists: a network above it widens the axis like any other content,
# so a US 6 GHz AP at 6700 MHz is drawn correctly - just on a wider panel. The
# alternative left three quarters of the panel permanently empty here. If the
# default turns out to be wrong for a real user, the regulatory domain is
# already readable with `iw reg get`; it is not read now because nobody has
# needed it.
_PANEL_BASE = {
    PANEL_2_4: (2400, 2500),
    PANEL_5: (5150, 5895),
    PANEL_6: (5945, 6425),
}
_PANEL_BANDS = {
    PANEL_2_4: (BAND_2_4,),
    PANEL_5: (BAND_5,),
    PANEL_6: (BAND_6,),
}

# How far beyond its band a panel may be widened, on either side. The widest
# real case is a channel whose centre comes from the largest segment index an
# octet holds, with half of a 320 MHz channel beyond it: 511 MHz above the
# 5 GHz band. Twice the widest channel leaves room to spare; content further
# out is not in this panel's band whatever the model says, and does not
# stretch the axis.
AXIS_REACH_MHZ = 2 * CHANNEL_WIDTHS_MHZ[-1]

# Breathing room left when the axis is widened, so content never touches the edge.
_AXIS_MARGIN_MHZ = 10
_AXIS_ROUND_MHZ = 10


def panel_for_band(band: str | None) -> str | None:
    """Panel name for a band label. An unknown band belongs to no panel."""
    for panel, bands in _PANEL_BANDS.items():
        if band in bands:
            return panel
    return None


def axis_limits(panel: str) -> tuple[int, int]:
    """The widest range this panel's axis can cover."""
    edges = [edge for band in _PANEL_BANDS[panel] for edge in band_edges(band)]
    return min(edges) - AXIS_REACH_MHZ, max(edges) + AXIS_REACH_MHZ


def span_for(network: Network) -> dict:
    """The area one network occupies in the spectrum.

    Contract (this shape goes straight into the API): the span list is one to one
    with BSSIDs. A network transmitting 80+80 returns a SINGLE entry carrying TWO
    ranges - two entries would corrupt network counts and lose the fact that both
    ranges belong to the same radio. That is why `ranges` is always a list, even
    for an ordinary 20/40/80/160 MHz network.

    When the width cannot be derived, known=False and ranges=[] come back;
    primary_mhz is still filled in so the network keeps its place on the axis
    even though it is drawn as "unknown".
    """
    ranges: list[dict] = []
    if network.width_mhz is not None and network.center_freq_mhz is not None:
        ranges.append(_range(network.center_freq_mhz, network.width_mhz))
        if network.center_freq2_mhz is not None:
            # 80+80: the second segment is the same width, in a separate range.
            ranges.append(_range(network.center_freq2_mhz, network.width_mhz))

    return {
        "bssid": network.bssid,
        "band": network.band,
        "panel": panel_for_band(network.band),
        "primary_mhz": network.freq_mhz,
        "signal_dbm": network.signal_dbm,
        "known": bool(ranges),
        "ranges": ranges,
    }


def _range(center_mhz: int, width_mhz: int) -> dict:
    half = width_mhz / 2
    return {
        "center_mhz": center_mhz,
        "width_mhz": width_mhz,
        "low_mhz": _mhz(center_mhz - half),
        "high_mhz": _mhz(center_mhz + half),
    }


def _mhz(value: float) -> int | float:
    """Keep whole megahertz as ints, so JSON reads 5490 rather than 5490.0."""
    return int(value) if float(value).is_integer() else value


def spans(networks: list[Network]) -> list[dict]:
    return [span_for(n) for n in networks]


def axis_for(spans_: list[dict], panel: str) -> dict:
    """A panel's MHz axis: the base range, WIDENED to fit the content.

    It never narrows - the base range is always fully visible, so panels stay at
    the same scale from one scan to the next. Content outside axis_limits()
    does not widen it.
    """
    low, high = _PANEL_BASE[panel]
    lowest, highest = axis_limits(panel)
    extended = False

    for span in spans_:
        if span["panel"] != panel:
            continue
        edges = [span["primary_mhz"]] if span["primary_mhz"] is not None else []
        for rng in span["ranges"]:
            edges.extend((rng["low_mhz"], rng["high_mhz"]))
        for edge in edges:
            if not lowest <= edge <= highest:
                continue
            if edge < low:
                low = _floor_to(edge - _AXIS_MARGIN_MHZ, _AXIS_ROUND_MHZ)
                extended = True
            if edge > high:
                high = _ceil_to(edge + _AXIS_MARGIN_MHZ, _AXIS_ROUND_MHZ)
                extended = True

    return {"low_mhz": low, "high_mhz": high, "extended": extended}


def _floor_to(value: float, step: int) -> int:
    return int(math.floor(value / step) * step)


def _ceil_to(value: float, step: int) -> int:
    return int(math.ceil(value / step) * step)


def dbm_axis(signals=()) -> dict:
    """The dBm axis and its grid lines.

    The base range (-100 / -40) never NARROWS to fit the data; it only widens, in
    10 dB steps, when a signal falls outside it. That way a -84 dBm network sits
    at the same height in every scan, while a -35 dBm one is still not clipped.
    A value outside glimta.core.bounds.SIGNAL_DBM does not widen it, so there
    are never more than seventeen grid lines.
    """
    floor, top = DBM_FLOOR, DBM_TOP
    extended = False
    for signal in signals:
        if possible_signal(signal) is None:
            continue
        if signal > top:
            top = float(_ceil_to(signal, DBM_STEP))
            extended = True
        if signal < floor:
            floor = float(_floor_to(signal, DBM_STEP))
            extended = True
    ticks = list(range(int(floor), int(top) + 1, DBM_STEP))
    return {"floor_dbm": floor, "top_dbm": top, "ticks": ticks, "extended": extended}


def dbm_axis_for(networks) -> dict:
    return dbm_axis([n.signal_dbm for n in networks])


def clamp_dbm(signal_dbm: float | None, axis: dict | None = None) -> float | None:
    """Pull an out-of-range signal to the boundary. None stays None, not zero.

    Since the axis widens to fit the content this normally never fires; it is a
    safety net for a hand-supplied axis or a signal added after the fact.
    """
    if signal_dbm is None:
        return None
    axis = axis or dbm_axis()
    return max(axis["floor_dbm"], min(axis["top_dbm"], signal_dbm))


def bell_points(
    rng: dict,
    signal_dbm: float | None,
    axis: dict | None = None,
    samples: int = 33,
) -> list[tuple[float, float]]:
    """The (mhz, dbm) points of one range's bell curve.

        y(x) = floor + (signal - floor) * cos^2(pi * (x - centre) / width)

    cos^2 goes to zero at the edges of the range, so the curve lands exactly on
    the floor there and the occupied boundaries can be read off without guessing.
    A network with an unknown signal produces no curve (an empty list) - a value
    such as zero dBm is never invented.
    """
    if signal_dbm is None or samples < 2:
        return []

    axis = axis or dbm_axis()
    floor = axis["floor_dbm"]
    peak = clamp_dbm(signal_dbm, axis)
    center = rng["center_mhz"]
    width = rng["width_mhz"]
    low, high = rng["low_mhz"], rng["high_mhz"]

    points = []
    for i in range(samples):
        x = low + (high - low) * i / (samples - 1)
        shape = math.cos(math.pi * (x - center) / width) ** 2
        points.append((x, floor + (peak - floor) * shape))
    return points


def unknown_width(spans_: list[dict]) -> list[dict]:
    """Networks whose width could not be derived - listed separately on screen."""
    return [s for s in spans_ if not s["known"]]


def unplaced(spans_: list[dict]) -> list[dict]:
    """Networks that belong to no panel, because their band is unknown.

    Every other "we could not derive this" case still puts the network
    somewhere: an unknown width becomes a dashed stem, an unknown signal a stem
    with no ring. A network with no band has nowhere to be drawn at all - every
    panel is defined by a frequency range - so it would appear in the table
    and in no chart, with nothing on screen accounting for the difference.

    `iw` always prints a frequency, but a frequency is not always in a band:
    anything outside every range in glimta.core.models.frequency (below 2401,
    the gap between 2495 and 5150, above 7125) gets band None and lands here.
    It is here because the count on screen should add up whatever fills the
    model.
    """
    return [s for s in spans_ if s["panel"] is None]
