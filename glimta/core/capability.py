"""The capability object: what this device can do for Hedy right now, built
at run time from the device itself.

Hedy asks; the client measures. Before it asks for a new measurement, Hedy
needs to know whether one can happen at all, and if not, why - in a closed
vocabulary, the same for every platform. The server keeps no "platform/version
-> abilities" table: two cards in one Glimta build differ (an AX210 hears 6 GHz,
the AX56 dongle does not), so the object describes the cards in front of
it.

**A pure builder.** Every input is passed in - the interface list, each
card's bands by interface name (Scanner.card_bands()), the radio state, the
authorisation answer, what blocks a scan on the probed route
(ScanRoute.blocked_by, the scanner's word), the activity flag - and nothing
here reads a file or runs a command. The web layer gathers the inputs
(GET /api/capabilities); the tests feed tables.

**Private by construction.** Cards are ``card_1``, ``card_2``... in a
stable order (ifindex, then name). No interface name, MAC address, phy name
or SSID is written: the object goes to the server, and the server has no use
for which machine it came from. Channel numbers and bands only.

**Never raises.** A builder that fails returns the minimal object with both
tools unavailable and reason ``failed`` - a request to Hedy must not be lost
because the client could not describe itself.
"""

from __future__ import annotations

import logging
from typing import Callable, Iterable

from glimta.core.logline import failure
from glimta.core.models.phy import PhyBands
from glimta.core.models.vocabulary import RADIO_OFF_HARD, RADIO_OFF_SOFT, RADIO_STATES, RADIO_UNKNOWN

log = logging.getLogger(__name__)

CAPABILITY_VERSION = 1

#: Why a tool is not available (a closed list). Unknown values are shown as
#: "unknown" by the reader, never refused.
REASON_CODES = (
    "permission_missing",
    "permission_insufficient",
    "location_off",
    "wifi_off",
    "throttled",
    "not_foreground",
    "device_busy",
    "no_adapter",
    "failed",
    # past_scan with nothing recorded yet (contract v1.3, 5.7.4).
    "no_data",
)

#: How a requested measurement ended. Defined here so the list lives with the
#: reasons.
RESULT_CODES = ("completed", "partial", "user_declined", "failed")

#: The longest measurement series this client runs, in seconds (one hour).
#: Said in new_measurement while a series is possible, null when it is not.
MAX_SERIES_S = 3600

#: The record kinds past_scan can offer on Linux (contract v1.3, 5.7.4): all
#: four exist here, whether or not one has been recorded yet - "none recorded"
#: is the tool's reason `no_data`, not a shorter list.
PAST_SCAN_SUPPORTS = ("scan", "session", "snapshot", "walktest")

#: The ScanActivity owners that make a new measurement wait.
ACTIVITIES = ("autoscan", "snapshot", "walktest")

#: What blocks a scan on the probed route (ScanRoute.blocked_by, a short
#: opaque code the scanner chooses) -> the new_measurement reason it gives.
#: A scanner of another platform adds its code's row here; every value must
#: be one of REASON_CODES (tests/test_capability.py pins it). A code that has
#: no row - this platform's "needs_root" among them - gives
#: BLOCKED_BY_DEFAULT. The one place above the scanner where a blocked_by
#: value is read: everywhere else it is only asked whether it is None.
BLOCKED_BY_REASONS: dict[str, str] = {
    # The platform's location permission is off, so the platform refuses scans.
    "location_off": "location_off",
}
BLOCKED_BY_DEFAULT = "permission_insufficient"
#: Every new_measurement reason a block on the route can give.
BLOCKED_REASONS = frozenset({*BLOCKED_BY_REASONS.values(), BLOCKED_BY_DEFAULT})


class UnknownCard(ValueError):
    """A card was named that is not on this computer. Carries no name: the
    caller already has it, and nothing built from this may echo it."""


def _channels(phy: PhyBands | None) -> dict | None:
    """Per band: the channels this card may use (not disabled), and which of
    those are radar (DFS) and no-IR. Numbers only."""
    if phy is None:
        return None
    out = {}
    for band, channels in phy.channels.items():
        allowed = [c for c in channels if not c.disabled]
        out[band] = {
            "allowed": [c.channel for c in allowed],
            "radar": [c.channel for c in allowed if c.radar],
            "no_ir": [c.channel for c in allowed if c.no_ir],
        }
    return out


def _order(interfaces: Iterable) -> list:
    return sorted(
        interfaces,
        key=lambda i: (i.ifindex is None, i.ifindex if i.ifindex is not None else 0, i.name),
    )


def card_tokens(interfaces: Iterable) -> dict[str, str]:
    """Interface name -> its card token, in the object's own order: the one
    numbering a user's "wlp2s0" and the object's ``card_1`` share."""
    return {iface.name: f"card_{number}" for number, iface in enumerate(_order(list(interfaces)), start=1)}


def _tool(available: bool, reason: str | None) -> dict:
    return {"available": available, "reason": None if available else reason}


def _past_scan(available: bool, reason: str | None) -> dict:
    return {**_tool(available, reason), "supports": list(PAST_SCAN_SUPPORTS)}


def _reason(*, blocked_by: str | None, otherwise: str | None) -> str | None:
    """The table's word for a blocked_by - the one place that reads the value."""
    return BLOCKED_BY_REASONS.get(blocked_by, otherwise)


def known_block(*, blocked_by: str | None) -> str | None:
    """The reason of a block that has a row in the table; None for any other
    value, "needs_root" included. For a read that failed: a known block keeps
    the connection from being read as well, any other explains no failure."""
    return _reason(blocked_by=blocked_by, otherwise=None)


def failed_capabilities(blocked_by: str | None = None) -> dict:
    """The minimal object: nothing could be described, nothing is offered.

    `blocked_by` is ScanRoute.blocked_by where the route was asked after the
    failure: a code with a row in BLOCKED_BY_REASONS is why a new measurement
    cannot be made - the same block can keep the cards from being listed. Any
    other value, "needs_root" included, explains no such failure."""
    return {
        "capability_version": CAPABILITY_VERSION,
        "adapters": [],
        "tools": {
            "new_measurement": {
                **_tool(False, _reason(blocked_by=blocked_by, otherwise="failed")),
                "retry_after_s": None,
                "needs_authorisation": None,
                "series": False,
                "max_series_s": None,
            },
            "past_scan": _past_scan(False, "failed"),
        },
    }


def build_capabilities(
    *,
    interfaces: Iterable,
    scan_interface: str | None,
    card_bands: dict,
    radio: Callable[[str], str],
    authorised: bool | None,
    blocked_by: str | None,
    activity: str | None,
    has_records: bool,
) -> dict:
    """The capability object. Never raises: see failed_capabilities().

    `card_bands` is Scanner.card_bands()' answer, {interface name:
    PhyBands}: a card absent from it has "channels" null - unknown, never
    another card's.

    `blocked_by` is the probed route's ScanRoute.blocked_by: None when
    nothing outside the application keeps a scan from happening; any other
    value is a reason through BLOCKED_BY_REASONS."""
    try:
        return _build(
            interfaces=interfaces, scan_interface=scan_interface, card_bands=card_bands, radio=radio,
            authorised=authorised, blocked_by=blocked_by,
            activity=activity, has_records=has_records,
        )
    except Exception as exc:  # noqa: BLE001 - the docstring's promise
        log.warning("capability object could not be built: %s", failure(exc))
        return failed_capabilities()


def _build(*, interfaces, scan_interface, card_bands, radio, authorised, blocked_by,
           activity, has_records) -> dict:
    cards = _order(list(interfaces))
    tokens = card_tokens(cards)
    adapters = []
    radios = {}
    for iface in cards:
        state = radio(iface.name)
        radios[iface.name] = state if state in RADIO_STATES else RADIO_UNKNOWN
        adapters.append({
            "card": tokens[iface.name],
            "in_use": iface.name == scan_interface,
            "bands": list(iface.bands) if iface.bands is not None else None,
            "connected": bool(iface.connected),
            "radio": radios[iface.name],
            "channels": _channels(card_bands.get(iface.name)),
        })

    off = (RADIO_OFF_SOFT, RADIO_OFF_HARD)
    if not cards:
        reason = "no_adapter"
    elif scan_interface in radios and radios[scan_interface] in off:
        reason = "wifi_off"
    elif scan_interface not in radios and all(its_state in off for its_state in radios.values()):
        # No card picked for scanning yet: off only if every card is.
        reason = "wifi_off"
    elif activity is not None:
        reason = "device_busy"
    elif blocked_by is not None:
        # The probed route says a scan cannot happen until something
        # outside the application is fixed; which reason that is, is the
        # table's to say.
        reason = _reason(blocked_by=blocked_by, otherwise=BLOCKED_BY_DEFAULT)
    else:
        reason = None
    available = reason is None

    return {
        "capability_version": CAPABILITY_VERSION,
        "adapters": adapters,
        "tools": {
            "new_measurement": {
                **_tool(available, reason),
                "retry_after_s": None,
                "needs_authorisation": None if authorised is None else authorised is False,
                # Linux can measure in series (auto-scan exists) whenever it can measure.
                "series": available,
                "max_series_s": MAX_SERIES_S if available else None,
            },
            "past_scan": _past_scan(bool(has_records), "no_data"),
        },
    }
