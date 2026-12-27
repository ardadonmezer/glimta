"""Coordinates for the SVG spectrum chart.

Drawing coordinates are computed HERE rather than in the browser, for one
reason: testability. Verifying that a polygon generated in JavaScript has its
x-extremes on span.low_mhz/high_mhz would take a browser; computing them here
takes pytest. index.html only turns these numbers into SVG nodes and does no
geometry of its own, so the two never drift apart.

Coordinate system: as in SVG itself, y grows DOWNWARDS. The top of the dBm axis
is at the top of the plot, the floor at the bottom.
"""

from __future__ import annotations

import hashlib

from glimta.core.models.frequency import BAND_5, BAND_6, band_for_freq, channel_for_freq
from glimta.core import spectrum
from glimta.i18n import t

# viewBox dimensions. The page scales the drawing to its own width, so these
# numbers set proportions, not pixels.
VIEW_WIDTH = 1000
VIEW_HEIGHT = 320
PAD_LEFT = 46  # room for the dBm labels
PAD_RIGHT = 14
# The top padding makes room for the "dBm" unit label, which overlapped the
# topmost tick label when this was 12.
PAD_TOP = 28
PAD_BOTTOM = 34  # room for the channel labels
UNIT_LABEL_Y = 12  # baseline of the unit label, above the plot area

PLOT_X = PAD_LEFT
PLOT_Y = PAD_TOP
PLOT_W = VIEW_WIDTH - PAD_LEFT - PAD_RIGHT

# The narrowest a scan band is drawn. A 1.5 s scan in a 60 s window is 2.5% of
# the plot; a 0.2 s one would round to nothing at all.
PLOT_H = VIEW_HEIGHT - PAD_TOP - PAD_BOTTOM

BELL_SAMPLES = 41

# Dash length for overlapping curves (see _resolve_overlaps).
_DASH_UNIT = 9

# The panel's heading is the band's own label, the one every screen uses
# (band.2_4 / band.5 / band.6) - read at call time, so a
# --lang given after import is honoured like everywhere else.
PANEL_TITLE_KEYS = {
    spectrum.PANEL_2_4: "band.2_4",
    spectrum.PANEL_5: "band.5",
    spectrum.PANEL_6: "band.6",
}

# Labelling every 20 MHz channel on 5 and 6 GHz would be unreadable (32 channels
# from 36 to 177). A grid line is drawn on every channel; these lists are the
# labels of the EMPTY ones: the band boundaries, the landmarks a user already
# knows (the starts of U-NII-1/2A/2C/3). A channel with a network on it is
# labelled by the page whether or not it is listed here (drawSpectrumPanel in
# index.html). The 6 GHz list keeps the same 32-channel spacing, so an empty
# panel showing the EU allocation is labelled 1, 33 and 65.
_LABELLED_5 = (36, 52, 100, 149, 165)
_LABELLED_6 = (1, 33, 65, 97, 129, 161, 193, 225)

# The 5 GHz 20 MHz channel centres do not follow a single modulo pattern: U-NII-1
# and 2 are multiples of four (36..144) but U-NII-3 starts at 149 (149..177), so
# a "channel % 4" rule gives the wrong answer. The list is spelled out.
_CHANNELS_5 = frozenset(
    list(range(36, 65, 4)) + list(range(100, 145, 4)) + list(range(149, 178, 4))
)


def x_for_mhz(mhz: float, axis: dict) -> float:
    low, high = axis["low_mhz"], axis["high_mhz"]
    return PLOT_X + (mhz - low) / (high - low) * PLOT_W


def _y(dbm: float, dbm_axis: dict, plot_y: float, plot_h: float) -> float:
    top, floor = dbm_axis["top_dbm"], dbm_axis["floor_dbm"]
    return plot_y + (top - dbm) / (top - floor) * plot_h


def y_for_dbm(dbm: float, dbm_axis: dict | None = None) -> float:
    return _y(dbm, dbm_axis or spectrum.dbm_axis(), PLOT_Y, PLOT_H)


def hue_for(bssid: str) -> int:
    """A stable hue derived from the BSSID: the same network keeps its colour.

    SHA-1 as a spreading function, not as a hash anyone relies on - said so
    to hashlib (and to bandit, which flagged it as a weak hash)."""
    digest = hashlib.sha1(bssid.encode("utf-8"), usedforsecurity=False).hexdigest()
    return int(digest[:4], 16) % 360


def _r(value: float) -> float:
    return round(value, 2)


# --- axis marks ------------------------------------------------------------


def channel_ticks(panel: str, axis: dict) -> list[dict]:
    """The 20 MHz channel centres on this axis. label=None means grid line only.

    Only the part of the axis within spectrum.axis_limits() is walked: an axis
    made elsewhere cannot decide how long this takes."""
    ticks: list[dict] = []
    lowest, highest = spectrum.axis_limits(panel)
    low, high = max(axis["low_mhz"], lowest), min(axis["high_mhz"], highest)
    # Step of 1 MHz: the 2.4 GHz channel centres (2412, 2417, ...) do not sit on
    # a 5 MHz grid, so stepping by five from an axis starting at 2400 misses them all.
    for mhz in range(int(low), int(high) + 1):
        channel = channel_for_freq(mhz)
        if channel is None:
            continue
        band = band_for_freq(mhz)
        if band == BAND_5 and channel not in _CHANNELS_5:
            continue
        if band == BAND_6 and channel % 4 != 1:
            continue  # 20 MHz channels on 6 GHz are 1, 5, 9, ...
        if band == BAND_5:
            labelled = channel in _LABELLED_5
        elif band == BAND_6:
            labelled = channel in _LABELLED_6
        else:
            labelled = True  # 2.4 GHz has room for all of its labels
        ticks.append(
            {
                "mhz": mhz,
                "channel": channel,
                "x": _r(x_for_mhz(mhz, axis)),
                "label": str(channel) if labelled else None,
            }
        )
    return ticks


def dbm_grid(dbm_axis: dict | None = None, y_fn=y_for_dbm) -> list[dict]:
    """Grid lines for a dBm axis. y_fn picks which plot box they are drawn in."""
    dbm_axis = dbm_axis or spectrum.dbm_axis()
    return [
        {"dbm": dbm, "y": _r(y_fn(dbm, dbm_axis)), "label": str(dbm)}
        for dbm in dbm_axis["ticks"]
    ]


# --- bells -----------------------------------------------------------------


def _resolve_overlaps(bells: list[dict]) -> None:
    """Tell exactly coincident curves apart.

    In the fixture four networks at 5500 MHz occupy the same range (5490-5650) at
    the same signal (-70): their curves are identical pixel for pixel. Fill
    transparency does not separate them, and neither does a stroke, because the
    strokes coincide too. Two measures are applied together:

    1. Each gets a dash pattern of the same length but a different phase, so the
       strokes fill each other's gaps and every one of them stays visible.
    2. The hues inside the group are spread evenly around the colour wheel.
       BSSID-derived hues can land arbitrarily close together (216 and 218 in the
       fixture - indistinguishable). Networks outside such a group keep the hue
       derived from their own BSSID.

    The y values are NOT touched: shifting a curve vertically would misreport
    signal strength.
    """
    groups: dict[tuple, list[dict]] = {}
    for bell in bells:
        key = (bell["x_low"], bell["x_high"], bell["signal_dbm"])
        groups.setdefault(key, []).append(bell)

    for members in groups.values():
        if len(members) < 2:
            continue
        n = len(members)
        members.sort(key=lambda b: b["bssid"])  # same assignment on every scan
        base = members[0]["hue"]
        for index, bell in enumerate(members):
            bell["dash"] = {
                "array": [_DASH_UNIT, _DASH_UNIT * (n - 1)],
                "offset": _DASH_UNIT * index,
            }
            bell["overlap"] = n
            bell["hue"] = (base + index * (360 // n)) % 360


def _bell(span: dict, rng: dict, axis: dict, network: dict, dbm_axis: dict) -> dict:
    points = spectrum.bell_points(rng, span["signal_dbm"], dbm_axis, samples=BELL_SAMPLES)
    coords = [(x_for_mhz(mhz, axis), y_for_dbm(dbm, dbm_axis)) for mhz, dbm in points]
    return {
        "bssid": span["bssid"],
        "ssid": network["ssid"],
        "hidden": network["hidden"],
        "signal_dbm": span["signal_dbm"],
        "channel": network["channel"],
        "width_mhz": rng["width_mhz"],
        "low_mhz": rng["low_mhz"],
        "high_mhz": rng["high_mhz"],
        "center_mhz": rng["center_mhz"],
        "hue": hue_for(span["bssid"]),
        "x_low": _r(x_for_mhz(rng["low_mhz"], axis)),
        "x_high": _r(x_for_mhz(rng["high_mhz"], axis)),
        "points": " ".join(f"{_r(x)},{_r(y)}" for x, y in coords),
        "dash": None,
        "overlap": 1,
    }


def _stem(span: dict, axis: dict, network: dict, dbm_axis: dict) -> dict:
    """A network of unknown width: a dashed stem and a ring instead of a bell.

    No occupied range is invented; only the primary frequency and the signal
    strength are shown. The distinction rests on shape - a dashed line and a
    hollow ring - rather than on colour.
    """
    y_top = (
        y_for_dbm(spectrum.clamp_dbm(span["signal_dbm"], dbm_axis), dbm_axis)
        if span["signal_dbm"] is not None
        else PLOT_Y
    )
    return {
        "bssid": span["bssid"],
        "ssid": network["ssid"],
        "hidden": network["hidden"],
        "signal_dbm": span["signal_dbm"],
        "channel": network["channel"],
        "primary_mhz": span["primary_mhz"],
        "hue": hue_for(span["bssid"]),
        "x": _r(x_for_mhz(span["primary_mhz"], axis)),
        "y_top": _r(y_top),
        "y_base": _r(PLOT_Y + PLOT_H),
        "signal_known": span["signal_dbm"] is not None,
    }


def panel(
    panel_name: str,
    spans: list[dict],
    networks: list[dict],
    axis: dict,
    dbm_axis: dict | None = None,
) -> dict:
    dbm_axis = dbm_axis or spectrum.dbm_axis()
    by_bssid = {n["bssid"]: n for n in networks}
    mine = [s for s in spans if s["panel"] == panel_name]

    bells: list[dict] = []
    stems: list[dict] = []
    for span in mine:
        network = by_bssid.get(span["bssid"], {})
        if span["known"] and span["signal_dbm"] is not None:
            for rng in span["ranges"]:
                bells.append(_bell(span, rng, axis, network, dbm_axis))
        elif span["primary_mhz"] is not None:
            stems.append(_stem(span, axis, network, dbm_axis))

    # Wide bells go to the back so narrow ones do not disappear underneath them.
    bells.sort(key=lambda b: (-(b["x_high"] - b["x_low"]), b["signal_dbm"]))
    _resolve_overlaps(bells)

    return {
        "panel": panel_name,
        "title": t(PANEL_TITLE_KEYS[panel_name]),
        "axis": axis,
        "view": {
            "width": VIEW_WIDTH,
            "height": VIEW_HEIGHT,
            "plot": {"x": PLOT_X, "y": PLOT_Y, "width": PLOT_W, "height": PLOT_H},
            "unit_label_y": UNIT_LABEL_Y,
        },
        "dbm_axis": dbm_axis,
        "dbm_grid": dbm_grid(dbm_axis),
        "channel_ticks": channel_ticks(panel_name, axis),
        "bells": bells,
        "stems": stems,
        "count": len(mine),
    }


def panels(
    spans: list[dict], networks: list[dict], axes: dict, dbm_axis: dict | None = None
) -> list[dict]:
    return [
        panel(name, spans, networks, axes[name], dbm_axis)
        for name in spectrum.PANELS
    ]


# --- RSSI over time --------------------------------------------------------



