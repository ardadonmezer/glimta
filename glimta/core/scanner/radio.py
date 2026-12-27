"""Whether a card's radio is switched off - read from sysfs, no root.

Measured 2026-09-30: with WiFi
switched off, rfkill takes the interfaces down and `iw scan` answers
"Network is down" - the same words a crashed firmware produced on
2026-09-17. iw cannot tell the two apart; the kernel's rfkill state can:

    /sys/class/net/<if>/phy80211          -> the card's phyN
    /sys/class/ieee80211/phyN/rfkillM     -> its rfkill switch
    /sys/class/rfkill/rfkillM/{soft,hard} -> "0" or "1"

A hard switch (a key or slider the software cannot override) wins over a
soft one. Anything missing or unreadable is "unknown" - never "on", and
never guessed from another card. Nothing here switches anything: reading
only.
"""

from __future__ import annotations

from pathlib import Path

# The states radio_state() answers, RADIO_ON ... RADIO_UNKNOWN, and their closed
# set RADIO_STATES live with the models, in glimta.core.models.vocabulary; they
# are imported here and stay reachable here.
from glimta.core.models.vocabulary import (
    RADIO_OFF_HARD,
    RADIO_OFF_SOFT,
    RADIO_ON,
    RADIO_STATES,
    RADIO_UNKNOWN,
)

SYSFS_ROOT = Path("/sys")


def _flag(path: Path) -> bool | None:
    try:
        value = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    if value == "1":
        return True
    if value == "0":
        return False
    return None


def radio_state(interface: str, sysfs_root: Path | str = SYSFS_ROOT) -> str:
    """"on", "off_soft", "off_hard" or "unknown" for one interface."""
    root = Path(sysfs_root)
    try:
        phy = (root / "class" / "net" / interface / "phy80211").resolve(strict=True).name
        switches = sorted(
            entry.name for entry in (root / "class" / "ieee80211" / phy).iterdir()
            if entry.name.startswith("rfkill")
        )
    except (OSError, ValueError):
        return RADIO_UNKNOWN
    if not switches:
        return RADIO_UNKNOWN
    hard = soft = False
    for name in switches:
        state = root / "class" / "rfkill" / name
        is_hard, is_soft = _flag(state / "hard"), _flag(state / "soft")
        if is_hard is None or is_soft is None:
            return RADIO_UNKNOWN
        hard, soft = hard or is_hard, soft or is_soft
    if hard:
        return RADIO_OFF_HARD
    if soft:
        return RADIO_OFF_SOFT
    return RADIO_ON
